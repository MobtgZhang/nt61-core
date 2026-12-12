#[test]
fn child_process_apis_validate_output_and_preserve_both_handle_lifetimes() {
    use arch::common::btl::{io::{IoHost, IoServices}, nt61::{ChildProcess, ChildRequest}};
    use std::sync::{Arc, atomic::{AtomicU64, Ordering}};

    struct ProcessHost {
        child: Option<GuestImage>,
        exit: Arc<AtomicU64>,
        thread_exit: Arc<AtomicU64>,
        uptime: u64,
    }

    impl IoHost for ProcessHost {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { unreachable!() }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
        fn clocks(&mut self) -> Result<(u64, u64), u32> { Ok((0, self.uptime)) }

        fn create_process(&mut self, request: ChildRequest) -> Result<ChildProcess, u32> {
            assert!(self.child.is_none());
            assert_eq!(request.application.as_deref(), Some("tést.exe"));
            assert_eq!(request.directory, "C:\\tests");
            assert_eq!(request.parent_directory, "C:\\tests");
            let mut child = win32_image(request.abi == GuestAbi::X86_64);
            child.set_process_parameters_with_environment(
                "C:\\tests\\tést.exe", "tést.exe", &request.directory, request.environment.as_deref(),
            ).unwrap();
            child.win32.set_process_error_mode(request.error_mode);
            child.assign_process_identity().unwrap();
            let process = ChildProcess {
                process_id: child.process_id(), thread_id: child.thread_id(), exit: Arc::clone(&self.exit),
                thread_exit: Arc::clone(&self.thread_exit),
            };
            self.child = Some(child);
            Ok(process)
        }
    }

    for (x64, wide, as_user) in [false, true].into_iter().flat_map(|x64| {
        [false, true].into_iter().flat_map(move |wide| {
            [false, true].into_iter().map(move |as_user| (x64, wide, as_user))
        })
    }) {
        let mut image = win32_image(x64);
        let creation_flags = if wide { 0x0400_0000 } else { 0 };
        assert_eq!(win32_value(&mut image, "kernel32.dll", "SetErrorMode", &[0x8001]), 0);
        image.set_process_parameters("C:\\tests\\parent.exe", "parent.exe", "C:\\tests").unwrap();
        image.assign_process_identity().unwrap();
        let stack = image.thread.context.reg(X86Reg::Rsp) - 0x80;
        image.thread.context.set_reg(X86Reg::Rsp, stack);
        let address = image.thread.context.reg(X86Reg::Rsp) - 0x500;
        let width = if x64 { 8 } else { 4 };
        let startup = address + 0x100;
        let output = address + 0x200;
        let code = address + 0x300;
        let env = address + 0x380;
        let name = if wide {
            "tést.exe\0".encode_utf16().flat_map(u16::to_le_bytes).collect()
        } else { b"t\xe9st.exe\0".to_vec() };
        assert!(image.memory.write_virt(address, &name));
        assert!(image.memory.write_virt(env, b"FLAG=\xe9\0\0"));
        let (startup_size, position_offset, flags_offset, std_handles_offset) =
            if x64 { (104u32, 32, 60, 80) } else { (68u32, 16, 44, 56) };
        assert!(image.memory.write_virt(startup, &startup_size.to_le_bytes()));
        let unused = 0xdead_beefu32.to_le_bytes();
        assert!(image.memory.write_virt(startup + position_offset, &unused));
        assert!(image.memory.write_virt(startup + std_handles_offset, &unused));

        let mut services = IoServices::new(ProcessHost { child: None, exit: Arc::new(AtomicU64::new(u64::MAX)), thread_exit: Arc::new(AtomicU64::new(u64::MAX)), uptime: 0 });
        let call = |image: &mut GuestImage, services: &mut IoServices<ProcessHost>, name, args: &[u64]| {
            assert_eq!(win32_call_with_services(image, "kernel32.dll", name, args, services), ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };
        let (dll, api) = match (as_user, wide) {
            (false, false) => ("kernel32.dll", "CreateProcessA"),
            (false, true) => ("kernel32.dll", "CreateProcessW"),
            (true, false) => ("advapi32.dll", "CreateProcessAsUserA"),
            (true, true) => ("advapi32.dll", "CreateProcessAsUserW"),
        };
        let start = |image: &mut GuestImage, services: &mut IoServices<ProcessHost>, token, result| {
            let args = [token, address, 0, 0, 0, 0, creation_flags, env, 0, startup, result];
            assert_eq!(win32_call_with_services(image, dll, api, &args[usize::from(!as_user)..], services), ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };
        if as_user {
            let own_process = if x64 { u64::MAX } else { u64::from(u32::MAX) };
            assert_eq!(start(&mut image, &mut services, 0x123, output), 0);
            assert_eq!(call(&mut image, &mut services, "GetLastError", &[]), 6);
            for (access, expected) in [(0x8, 5), (0xb, 1314)] {
                assert_eq!(win32_value(&mut image, "advapi32.dll", "OpenProcessToken", &[own_process, access, code]), 1);
                let token = u64::from(win32_u32(&mut image, code));
                assert_eq!(start(&mut image, &mut services, token, output), 0);
                assert_eq!(call(&mut image, &mut services, "GetLastError", &[]), expected);
                assert_eq!(win32_u32(&mut image, output), 0);
                assert_eq!(call(&mut image, &mut services, "CloseHandle", &[token]), 1);
            }
        }
        // Standard handles matter only when STARTF_USESTDHANDLES is set.
        assert!(image.memory.write_virt(startup + flags_offset, &0x100u32.to_le_bytes()));
        assert_eq!(start(&mut image, &mut services, 0, output), 0);
        assert_eq!(call(&mut image, &mut services, "GetLastError", &[]), 120);
        assert!(services.host.child.is_none());
        assert_eq!(win32_u32(&mut image, output), 0);
        assert!(image.memory.write_virt(startup + flags_offset, &0u32.to_le_bytes()));
        assert_eq!(start(&mut image, &mut services, 0, 1), 0);
        assert!(services.host.child.is_none());
        assert_eq!(call(&mut image, &mut services, "GetLastError", &[]), 998);
        assert_eq!(start(&mut image, &mut services, 0, output), 1);
        let ph = u64::from(win32_u32(&mut image, output));
        let th = u64::from(win32_u32(&mut image, output + width));
        let pid = u64::from(win32_u32(&mut image, output + 2 * width));
        let tid = u64::from(win32_u32(&mut image, output + 2 * width + 4));
        assert_ne!(pid, u64::from(image.process_id()));
        assert_ne!(tid, u64::from(image.thread_id()));
        assert_eq!(call(&mut image, &mut services, "GetProcessId", &[ph]), pid);
        assert_eq!(call(&mut image, &mut services, "GetThreadId", &[th]), tid);
        assert_eq!(call(&mut image, &mut services, "GetProcessIdOfThread", &[th]), pid);
        assert_eq!(call(&mut image, &mut services, "GetExitCodeProcess", &[ph, code]), 1);
        assert_eq!(win32_u32(&mut image, code), 259);
        assert_eq!(call(&mut image, &mut services, "WaitForSingleObject", &[ph, 0]), 0x102);
        assert_eq!(call(&mut image, &mut services, "WaitForSingleObject", &[th, 0]), 0x102);
        services.host.thread_exit.store(29, Ordering::Release);
        assert_eq!(call(&mut image, &mut services, "WaitForSingleObject", &[th, 0]), 0);
        assert_eq!(call(&mut image, &mut services, "WaitForSingleObject", &[ph, 0]), 0x102);
        call(&mut image, &mut services, "WaitForSingleObject", &[ph, 15]);
        assert_eq!(image.thread_counts(), (0, 1, 0));
        services.host.uptime = 149_999;
        assert_eq!(image.run(1, &mut services), ImageRunResult::Yielded);
        assert_eq!(image.thread_counts(), (0, 1, 0));
        services.host.uptime = 150_000;
        assert_eq!(image.run(1, &mut services), ImageRunResult::Yielded);
        assert_eq!(image.thread_counts(), (1, 0, 0));
        assert_eq!(image.thread.context.reg(X86Reg::Rax), 0x102);
        call(&mut image, &mut services, "WaitForSingleObject", &[ph, 15]);
        assert_eq!(image.thread_counts(), (0, 1, 0));

        let mut child = services.host.child.take().unwrap();
        assert_eq!(win32_value(&mut child, "kernel32.dll", "GetErrorMode", &[]), if wide { 0 } else { 0x8001 });
        let child_scratch = child.thread.context.reg(X86Reg::Rsp) - 0x100;
        let var = [b'F', 0, b'L', 0, b'A', 0, b'G', 0, 0, 0];
        assert!(child.memory.write_virt(child_scratch, &var));
        assert_eq!(win32_value(&mut child, "kernel32.dll", "GetEnvironmentVariableW", &[child_scratch, child_scratch + 16, 2]), 1);
        assert_eq!(win32_u32(&mut child, child_scratch + 16), 0xe9);
        let ImageRunResult::Exited(child_status) = win32_call(&mut child, "kernel32.dll", "ExitProcess", &[37]) else {
            panic!("child did not exit");
        };
        services.host.exit.store(u64::from(child_status), Ordering::Release);
        assert_eq!(image.run(1, &mut services), ImageRunResult::Yielded);
        assert_eq!(image.thread_counts(), (1, 0, 0));
        assert_eq!(image.thread.context.reg(X86Reg::Rax), 0);
        assert_eq!(call(&mut image, &mut services, "WaitForSingleObject", &[ph, 0]), 0);
        assert_eq!(call(&mut image, &mut services, "GetExitCodeProcess", &[ph, code]), 1);
        assert_eq!(win32_u32(&mut image, code), 37);
        assert_eq!(call(&mut image, &mut services, "CloseHandle", &[ph]), 1);
        assert_eq!(call(&mut image, &mut services, "GetExitCodeThread", &[th, code]), 1);
        assert_eq!(win32_u32(&mut image, code), 29);
        assert_eq!(call(&mut image, &mut services, "CloseHandle", &[th]), 1);
        assert_eq!(call(&mut image, &mut services, "GetProcessId", &[ph]), 0);
        assert_eq!(call(&mut image, &mut services, "GetLastError", &[]), 6);
    }
}
