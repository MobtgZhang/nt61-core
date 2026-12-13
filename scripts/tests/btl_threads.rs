// Source-generated machine code exercises actual guest scheduling in both ABIs.
fn thread_test_image(x64: bool, worker: &[u8]) -> GuestImage {
    let gateway: &[u8] = if x64 { &[0x49,0x89,0xca,0x0f,0x05,0xeb,0xfe] }
        else { &[0x8d,0x54,0x24,0x04,0xcd,0x2e,0xeb,0xfe] };
    let mut code = vec![0x90; 0x180];
    code[..gateway.len()].copy_from_slice(gateway);
    code[0x40..0x40+worker.len()].copy_from_slice(worker);
    GuestImage::load(&pe_fixture(x64, &code)).unwrap()
}

#[test]
fn guest_threads_suspend_resume_join_return_and_keep_closed_handles_invalid() {
    for x64 in [false, true] {
        // DWORD WINAPI worker(void *p) { *(DWORD*)p=42; return 37; }
        let worker: &[u8] = if x64 { &[0xc7,0x01,42,0,0,0,0xb8,37,0,0,0,0xc3] }
            else { &[0x8b,0x4c,0x24,4,0xc7,0x01,42,0,0,0,0xb8,37,0,0,0,0xc2,4,0] };
        let mut image = thread_test_image(x64, worker);
        let output = image.thread.context.reg(X86Reg::Rsp) - 0x100;
        let entry = image.image_base + 0x1040;
        let handle = win32_value(&mut image, "kernel32.dll", "CreateThread", &[0,0,entry,output,4,output+8]);
        assert_ne!(handle, 0);
        assert_ne!(win32_u32(&mut image, output+8), 1);
        assert_eq!(win32_u32(&mut image, output), 0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetExitCodeThread",&[handle,output+12]),1);
        assert_eq!(win32_u32(&mut image, output+12),259);
        assert_eq!(win32_value(&mut image,"kernel32.dll","WaitForSingleObject",&[handle,0]),0x102);
        assert_eq!(win32_value(&mut image,"kernel32.dll","ResumeThread",&[handle]),1);
        assert_eq!(win32_call(&mut image,"kernel32.dll","WaitForSingleObject",&[handle,u32::MAX as u64]),ImageRunResult::Yielded);
        assert_eq!(image.run(1000,&mut BasicServices),ImageRunResult::Yielded);
        assert_eq!(image.thread.context.reg(X86Reg::Rax),0);
        assert_eq!(win32_u32(&mut image, output),42);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetCurrentThreadId",&[]),1);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetExitCodeThread",&[handle,output+12]),1);
        assert_eq!(win32_u32(&mut image, output+12),37);
        assert_eq!(win32_value(&mut image,"kernel32.dll","CloseHandle",&[handle]),1);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetExitCodeThread",&[handle,output+12]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),6);
    }
}

#[test]
fn thread_times_keep_creation_and_exit_with_the_handle_in_both_abis() {
    #[derive(Default)]
    struct Clock { elapsed: u64 }
    impl GuestServices for Clock {
        fn thread_wall_time(&mut self) -> Option<u64> { Some(132_000_000_000_000_000 + self.elapsed) }
        fn thread_counter(&mut self) -> Option<u64> {
            self.elapsed += 50;
            Some(self.elapsed)
        }
        fn call(&mut self, _: GuestAbi, _: Service, _: &[u64], _: &mut dyn GuestMemory) -> ServiceResult {
            unreachable!()
        }
    }
    const DLL: &str = "kernel32.dll";
    for x64 in [false, true] {
        let worker: &[u8] = if x64 { &[0x31, 0xc0, 0xc3] } else { &[0x31, 0xc0, 0xc2, 4, 0] };
        let mut image = thread_test_image(x64, worker);
        let mut clock = Clock::default();
        let fields = image.thread.context.reg(X86Reg::Rsp) - 0x200;
        let worker_entry = image.image_base + 0x1040;
        let call = |image: &mut GuestImage, clock: &mut Clock, name, args: &[u64]| {
            assert_eq!(win32_call_with_services(image, DLL, name, args, clock), ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };
        let thread = call(&mut image, &mut clock, "CreateThread", &[0, 0, worker_entry, 0, 4, fields + 32]);
        assert_ne!(thread, 0);
        let tid = win32_u32(&mut image, fields + 32);
        let wait_only = call(&mut image, &mut clock, "OpenThread", &[0x0010_0000, 0, u64::from(tid)]);
        let args = [thread, fields, fields + 8, fields + 16, fields + 24];
        assert!(image.memory.write_virt(fields, &[0xa5; 32]));
        assert_eq!(call(&mut image, &mut clock, "GetThreadTimes",
            &[wait_only, fields, fields + 8, fields + 16, fields + 24]), 0);
        assert_eq!(win32_value(&mut image, DLL, "GetLastError", &[]), 5);
        assert_eq!(call(&mut image, &mut clock, "GetThreadTimes",
            &[thread, fields, fields + 8, fields + 16, 1]), 0);
        assert_eq!(win32_value(&mut image, DLL, "GetLastError", &[]), 998);
        let read = |image: &mut GuestImage| {
            let mut data = [0; 32];
            assert_eq!(image.memory.read_virt(fields, &mut data), data.len());
            core::array::from_fn::<_, 4, _>(|i| u64::from_le_bytes(data[i * 8..(i + 1) * 8].try_into().unwrap()))
        };
        assert_eq!(read(&mut image), [0xa5a5_a5a5_a5a5_a5a5; 4]);
        assert_eq!(call(&mut image, &mut clock, "GetThreadTimes", &args), 1);
        let before = read(&mut image);
        assert!(before[0] > 132_000_000_000_000_000);
        assert_eq!(before[1..], [0, 0, 0]);

        assert_eq!(call(&mut image, &mut clock, "ResumeThread", &[thread]), 1);
        call(&mut image, &mut clock, "WaitForSingleObject", &[wait_only, u64::from(u32::MAX)]);
        assert_eq!(image.run(1000, &mut clock), ImageRunResult::Yielded);
        assert_eq!(call(&mut image, &mut clock, "GetThreadTimes", &args), 1);
        let after = read(&mut image);
        assert_eq!(after[0], before[0]);
        assert!(after[1] > after[0]);
        assert_eq!(after[2], 0);
        assert!(after[3] >= 50);
    }
}

#[test]
fn cancel_synchronous_io_checks_thread_handle_and_terminate_access() {
    let kernel = "kernel32.dll";
    for x64 in [false, true] {
        let mut image = thread_test_image(x64, &[]);
        let thread_id = win32_value(&mut image, kernel, "GetCurrentThreadId", &[]);
        let current = win32_value(&mut image, kernel, "GetCurrentThread", &[]);
        let query = win32_value(&mut image, kernel, "OpenThread", &[0x40, 0, thread_id]);
        let terminate = win32_value(&mut image, kernel, "OpenThread", &[1, 0, thread_id]);
        assert_ne!(query, 0);
        assert_ne!(terminate, 0);
        for (handle, error) in [(0, 6), (query, 5), (current, 1168), (terminate, 1168)] {
            assert_eq!(win32_value(&mut image, kernel, "CancelSynchronousIo", &[handle]), 0);
            assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), error);
        }
        assert_eq!(win32_value(&mut image, kernel, "CloseHandle", &[terminate]), 1);
        assert_eq!(win32_value(&mut image, kernel, "CancelSynchronousIo", &[terminate]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 6);
    }
}

#[test]
fn completion_port_batches_packets_and_resumes_a_waiting_guest_thread() {
    const DLL: &str = "kernel32.dll";
    for x64 in [false, true] {
        let mut image = thread_test_image(x64, &[]);
        let invalid = if x64 { u64::MAX } else { u64::from(u32::MAX) };
        let width = if x64 { 8 } else { 4 };
        let entry_size = 4 * width;
        let entries = image.thread.context.reg(X86Reg::Rsp) - 0x200;
        let removed = entries + 0x100;
        let port = win32_value(&mut image, DLL, "CreateIoCompletionPort", &[invalid, 0, 0, 0]);
        assert_ne!(port, 0);
        let key = if x64 { 0x1122_3344_5566_7788 } else { 0x5566_7788 };
        for (bytes, key, overlapped) in [(11, key, 0x3450), (17, 23, 0x6670)] {
            assert_eq!(win32_value(&mut image, DLL, "PostQueuedCompletionStatus", &[port, bytes, key, overlapped]), 1);
        }
        assert!(image.memory.write_virt(entries, &[0xa5; 96]));
        assert_eq!(win32_value(&mut image, DLL, "GetQueuedCompletionStatusEx", &[port, entries, 3, 1, 0, 0]), 0);
        assert_eq!(win32_value(&mut image, DLL, "GetLastError", &[]), 998);
        assert_eq!(win32_value(&mut image, DLL, "GetQueuedCompletionStatusEx", &[port, entries, 3, removed, 0, 0]), 1);
        assert_eq!(win32_u32(&mut image, removed), 2);
        let mut bytes = [0; 96];
        assert_eq!(image.memory.read_virt(entries, &mut bytes), bytes.len());
        assert_eq!(&bytes[..width], &key.to_le_bytes()[..width]);
        assert_eq!(&bytes[width..2 * width], &0x3450u64.to_le_bytes()[..width]);
        assert_eq!(&bytes[2 * width..3 * width], &[0; 8][..width]);
        assert_eq!(bytes[3 * width], 11);
        assert_eq!(bytes[entry_size + 3 * width], 17);
        assert_eq!(&bytes[2 * entry_size..], &[0xa5; 96][2 * entry_size..]);
        assert_eq!(win32_value(&mut image, DLL, "GetQueuedCompletionStatusEx", &[port, entries, 1, removed, 0, 0]), 0);
        assert_eq!(win32_value(&mut image, DLL, "GetLastError", &[]), 258);

        let mut code = Vec::new();
        thread_inline_api(&mut code, x64, "PostQueuedCompletionStatus", &[port, 29, 31, 0x7780]);
        code.extend_from_slice(if x64 { &[0xc3] } else { &[0xc2, 4, 0] });
        let worker = win32_value(&mut image, DLL, "VirtualAlloc", &[0, 4096, 0x3000, 0x40]);
        assert!(image.memory.write_virt(worker, &code));
        assert_ne!(win32_value(&mut image, DLL, "CreateThread", &[0, 0, worker, 0, 0, 0]), 0);
        assert_eq!(win32_call(&mut image, DLL, "GetQueuedCompletionStatusEx", &[port, entries, 1, removed, u64::from(u32::MAX), 0]), ImageRunResult::Yielded);
        assert_eq!(image.run(1000, &mut BasicServices), ImageRunResult::Yielded);
        assert_eq!(image.thread_id(), 1);
        assert_eq!(image.thread.context.reg(X86Reg::Rax), 1);
        assert_eq!(win32_u32(&mut image, removed), 1);
        assert_eq!(win32_u32(&mut image, entries), 31);
        assert_eq!(win32_u32(&mut image, entries + (3 * width) as u64), 29);
        assert_eq!(win32_value(&mut image, DLL, "CloseHandle", &[port]), 1);
        assert_eq!(win32_value(&mut image, DLL, "PostQueuedCompletionStatus", &[port, 0, 0, 0]), 0);
        assert_eq!(win32_value(&mut image, DLL, "GetLastError", &[]), 6);
    }
}

#[test]
fn unnamed_mutex_tracks_guest_thread_ownership_and_abandonment() {
    let kernel = "kernel32.dll";
    for x64 in [false, true] {
        let mut image = thread_test_image(x64, &[]);
        let mutex = win32_value(&mut image, kernel, "CreateMutexA", &[0, 1, 0]);
        assert_ne!(mutex, 0);
        assert_eq!(win32_value(&mut image, kernel, "WaitForSingleObject", &[mutex, 0]), 0);
        assert_eq!(win32_value(&mut image, kernel, "ReleaseMutex", &[mutex]), 1);

        let output = image.thread.context.reg(X86Reg::Rsp) - 0x200;
        let mut worker_code = if x64 { vec![0x48, 0x89, 0xcb] } else { vec![0x8b, 0x5c, 0x24, 4] };
        worker_code.extend_from_slice(&[0xc7, 3, 1, 0, 0, 0]);
        thread_inline_api(&mut worker_code, x64, "WaitForSingleObject", &[mutex, u32::MAX as u64]);
        worker_code.extend_from_slice(&[0x89, 0x43, 4, 0xc7, 3, 42, 0, 0, 0]);
        worker_code.extend_from_slice(if x64 { &[0xc3] } else { &[0xc2, 4, 0] });
        let worker = win32_value(&mut image, kernel, "VirtualAlloc", &[0, 4096, 0x3000, 0x40]);
        assert!(image.memory.write_virt(worker, &worker_code));
        let thread = win32_value(&mut image, kernel, "CreateThread", &[0, 0, worker, output, 0, 0]);
        assert_ne!(thread, 0);
        assert_eq!(image.run(9000, &mut BasicServices), ImageRunResult::Yielded);
        assert_eq!(win32_u32(&mut image, output), 1);
        assert_eq!(image.thread_id(), 1);

        let mut main_code = if x64 { vec![0x48, 0xbb] } else { vec![0xbb] };
        main_code.extend_from_slice(&output.to_le_bytes()[..if x64 { 8 } else { 4 }]);
        thread_inline_api(&mut main_code, x64, "ReleaseMutex", &[mutex]);
        main_code.extend_from_slice(&[0x89, 0x43, 8]);
        thread_inline_api(&mut main_code, x64, "WaitForSingleObject", &[thread, u32::MAX as u64]);
        main_code.extend_from_slice(&[0x89, 0x43, 12, 0xc7, 0x43, 16, 1, 0, 0, 0, 0xeb, 0xfe]);
        let main = worker + 0x100;
        assert!(image.memory.write_virt(main, &main_code));
        image.thread.context.rip = main;
        assert_eq!(image.run(1000, &mut BasicServices), ImageRunResult::Yielded);
        assert_eq!(image.thread_id(), 1);
        assert_eq!(win32_u32(&mut image, output), 42);
        assert_eq!(win32_u32(&mut image, output + 4), 0);
        assert_eq!(win32_u32(&mut image, output + 8), 1);
        assert_eq!(win32_u32(&mut image, output + 12), 0);
        assert_eq!(win32_u32(&mut image, output + 16), 1);
        assert_eq!(win32_value(&mut image, kernel, "ReleaseMutex", &[mutex]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 288);
        assert_eq!(win32_value(&mut image, kernel, "WaitForSingleObject", &[mutex, 0]), 0x80);
        assert_eq!(win32_value(&mut image, kernel, "ReleaseMutex", &[mutex]), 1);
        assert_eq!(win32_value(&mut image, kernel, "CloseHandle", &[mutex]), 1);
        assert_eq!(win32_value(&mut image, kernel, "WaitForSingleObject", &[mutex, 0]), u32::MAX as u64);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 6);
    }
}

#[test]
fn semaphore_waits_consume_counts_without_partially_acquiring_wait_all() {
    let kernel = "kernel32.dll";
    for x64 in [false, true] {
        let mut image = thread_test_image(x64, &[]);
        let invalid = win32_value(&mut image, kernel, "CreateSemaphoreA", &[0, 2, 1, 0]);
        assert_eq!(invalid, 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 87);
        let first = win32_value(&mut image, kernel, "CreateSemaphoreA", &[0, 1, 2, 0]);
        let second = win32_value(&mut image, kernel, "CreateSemaphoreW", &[0, 0, 1, 0]);
        assert_ne!(first, 0);
        assert_ne!(second, 0);
        assert_ne!(first, second);

        let width = if x64 { 8 } else { 4 };
        let handles = image.thread.context.reg(X86Reg::Rsp) - 0x180;
        assert!(image.memory.write_virt(handles, &first.to_le_bytes()[..width]));
        assert!(image.memory.write_virt(handles + width as u64, &second.to_le_bytes()[..width]));
        let previous = handles + 0x20;
        assert!(image.memory.write_virt(previous, &[0xaa; 8]));
        assert_eq!(win32_value(&mut image, kernel, "WaitForMultipleObjects", &[2, handles, 1, 0]), 0x102);
        assert_eq!(win32_value(&mut image, kernel, "ReleaseSemaphore", &[first, 2, previous]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 298);
        assert_eq!(win32_u32(&mut image, previous), 0xaaaa_aaaa);
        assert_eq!(win32_value(&mut image, kernel, "ReleaseSemaphore", &[first, 1, 1]), 0);
        assert_eq!(win32_value(&mut image, kernel, "ReleaseSemaphore", &[first, 1, previous]), 1);
        assert_eq!(win32_u32(&mut image, previous), 1);
        assert_eq!(win32_u32(&mut image, previous + 4), 0xaaaa_aaaa);
        assert_eq!(win32_value(&mut image, kernel, "ReleaseSemaphore", &[second, 1, 0]), 1);
        assert_eq!(win32_value(&mut image, kernel, "WaitForMultipleObjects", &[2, handles, 1, 0]), 0);
        assert_eq!(win32_value(&mut image, kernel, "WaitForSingleObject", &[second, 0]), 0x102);
        assert_eq!(win32_value(&mut image, kernel, "WaitForSingleObject", &[first, 0]), 0);
        assert_eq!(win32_value(&mut image, kernel, "ReleaseSemaphore", &[second, 1, 0]), 1);
        assert_eq!(win32_value(&mut image, kernel, "WaitForMultipleObjects", &[2, handles, 0, 0]), 1);
        assert_eq!(win32_value(&mut image, kernel, "WaitForSingleObject", &[second, 0]), 0x102);
        assert_eq!(win32_value(&mut image, kernel, "ReleaseMutex", &[first]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 6);
        assert_eq!(win32_value(&mut image, kernel, "CloseHandle", &[first]), 1);
        assert_eq!(win32_value(&mut image, kernel, "ReleaseSemaphore", &[first, 1, 0]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 6);
    }
}

#[test]
fn named_semaphore_aliases_share_count_and_enforce_rights_within_one_guest() {
    let kernel = "kernel32.dll";
    for x64 in [false, true] {
        let mut image = thread_test_image(x64, &[]);
        let mut other = thread_test_image(x64, &[]);
        let name = image.thread.context.reg(X86Reg::Rsp) - 0x180;
        let other_name = other.thread.context.reg(X86Reg::Rsp) - 0x180;
        assert!(image.memory.write_virt(name, b"N\xe9\0"));
        assert!(image.memory.write_virt(name + 8, b"N\0\xe9\0\0\0"));
        assert!(other.memory.write_virt(other_name, b"N\xe9\0"));
        let sync = 0x0010_0000;
        let modify = 2;
        let timeout = 0x102;
        assert_eq!(win32_value(&mut image, kernel, "OpenSemaphoreA", &[sync, 0, name]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 2);
        let first = win32_value(&mut image, kernel, "CreateSemaphoreA", &[0, 1, 2, name]);
        assert_ne!(first, 0);
        let waiter = win32_value(&mut image, kernel, "OpenSemaphoreW", &[sync, 0, name + 8]);
        let releaser = win32_value(&mut image, kernel, "OpenSemaphoreA", &[modify, 0, name]);
        let second = win32_value(&mut image, kernel, "CreateSemaphoreW", &[0, 4, 4, name + 8]);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 183);
        let mut handles = [first, waiter, releaser, second];
        handles.sort_unstable();
        assert_ne!(handles[0], 0);
        assert!(handles.windows(2).all(|pair| pair[0] != pair[1]));
        assert_eq!(win32_value(&mut other, kernel, "OpenSemaphoreA", &[sync, 0, other_name]), 0);
        assert_eq!(win32_value(&mut other, kernel, "GetLastError", &[]), 2);
        assert_eq!(win32_value(&mut image, kernel, "OpenSemaphoreA", &[sync, 1, name]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 120);
        assert_eq!(win32_value(&mut image, kernel, "OpenSemaphoreA", &[0x8000, 0, name]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 5);
        assert_eq!(win32_value(&mut image, kernel, "WaitForSingleObject", &[releaser, 0]), u32::MAX as u64);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 5);
        assert_eq!(win32_value(&mut image, kernel, "ReleaseSemaphore", &[waiter, 1, 0]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 5);
        assert_eq!(win32_value(&mut image, kernel, "WaitForSingleObject", &[waiter, 0]), 0);
        assert_eq!(win32_value(&mut image, kernel, "WaitForSingleObject", &[second, 0]), timeout);
        assert_eq!(win32_value(&mut image, kernel, "CloseHandle", &[first]), 1);
        assert_eq!(win32_value(&mut image, kernel, "ReleaseSemaphore", &[releaser, 2, name + 0x20]), 1);
        assert_eq!(win32_u32(&mut image, name + 0x20), 0);
        assert_eq!(win32_value(&mut image, kernel, "ReleaseSemaphore", &[releaser, 1, 0]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 298);
        let width = if x64 { 8 } else { 4 };
        let array = name + 0x30;
        assert!(image.memory.write_virt(array, &second.to_le_bytes()[..width]));
        assert!(image.memory.write_virt(array + width as u64, &waiter.to_le_bytes()[..width]));
        assert_eq!(win32_value(&mut image, kernel, "WaitForMultipleObjects", &[2, array, 1, 0]), u32::MAX as u64);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 87);
        assert_eq!(win32_value(&mut image, kernel, "WaitForMultipleObjects", &[2, array, 0, 0]), 0);
        assert_eq!(win32_value(&mut image, kernel, "WaitForSingleObject", &[waiter, 0]), 0);
        assert_eq!(win32_value(&mut image, kernel, "WaitForSingleObject", &[second, 0]), timeout);
        for handle in [second, waiter, releaser] {
            assert_eq!(win32_value(&mut image, kernel, "CloseHandle", &[handle]), 1);
        }
        assert_eq!(win32_value(&mut image, kernel, "OpenSemaphoreW", &[sync, 0, name + 8]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 2);
        let recreated = win32_value(&mut image, kernel, "CreateSemaphoreW", &[0, 0, 1, name + 8]);
        assert_ne!(recreated, 0);
        assert!(!handles.contains(&recreated));
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 0);
    }
}

#[test]
fn wait_multiple_preserves_auto_reset_state_until_the_entire_set_is_ready() {
    struct Events([bool; 2]);
    impl GuestServices for Events {
        fn call(&mut self, _: GuestAbi, _: Service, _: &[u64], _: &mut dyn GuestMemory) -> ServiceResult {
            ServiceResult::Return(0xc000_0002)
        }

        fn validate_wait_event(&self, handle: u64) -> Result<(), u32> {
            if (0x200..=0x201).contains(&handle) { Ok(()) } else { Err(0xc000_0008) }
        }

        fn poll_events(&mut self, handles: &[u64], all: bool) -> Result<u32, u32> {
            let index = |handle: u64| (handle - 0x200) as usize;
            if all {
                if !handles.iter().all(|&handle| self.0[index(handle)]) { return Ok(0x102); }
                for &handle in handles { self.0[index(handle)] = false; }
                return Ok(0);
            }
            let Some(ready) = handles.iter().position(|&handle| self.0[index(handle)]) else { return Ok(0x102); };
            self.0[index(handles[ready])] = false;
            Ok(ready as u32)
        }
    }

    for x64 in [false, true] {
        let worker: &[u8] = if x64 { &[0xc3] } else { &[0xc2, 4, 0] };
        let mut image = thread_test_image(x64, worker);
        let wait_array = image.thread.context.reg(X86Reg::Rsp) - 0x100;
        let entry = image.image_base + 0x1040;
        let thread = win32_value(&mut image, "kernel32.dll", "CreateThread", &[0, 0, entry, 0, 4, 0]);
        assert_ne!(thread, 0);
        let write_handles = |image: &mut GuestImage, handles: &[u64]| {
            let width = if x64 { 8 } else { 4 };
            for (index, handle) in handles.iter().enumerate() {
                assert!(image.memory.write_virt(wait_array + (index * width) as u64, &handle.to_le_bytes()[..width]));
            }
        };
        let wait = |image: &mut GuestImage, events: &mut Events, args: &[u64]| {
            assert_eq!(win32_call_with_services(image, "kernel32.dll", "WaitForMultipleObjects", args, events), ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };
        let mut events = Events([true, false]);
        write_handles(&mut image, &[0x200, 0x202]);
        assert_eq!(wait(&mut image, &mut events, &[2, wait_array, 0, 0]), u64::from(u32::MAX));
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 6);
        write_handles(&mut image, &[0x200, 0x200]);
        assert_eq!(wait(&mut image, &mut events, &[2, wait_array, 1, 0]), u64::from(u32::MAX));
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 87);
        assert_eq!(events.0, [true, false]);

        write_handles(&mut image, &[thread, 0x200, 0x201]);
        assert_eq!(wait(&mut image, &mut events, &[3, wait_array, 1, 0]), 0x102);
        assert_eq!(wait(&mut image, &mut events, &[3, wait_array, 0, 0]), 1);
        assert_eq!(events.0, [false, false]);
        events.0[0] = true;
        assert_eq!(wait(&mut image, &mut events, &[2, wait_array + if x64 { 8 } else { 4 }, 1, 0]), 0x102);
        assert_eq!(events.0, [true, false]);
        events.0[1] = true;
        assert_eq!(win32_value(&mut image, "kernel32.dll", "ResumeThread", &[thread]), 1);
        assert_eq!(win32_call_with_services(&mut image, "kernel32.dll", "WaitForMultipleObjectsEx",
            &[3, wait_array, 1, u64::from(u32::MAX), 0], &mut events), ImageRunResult::Yielded);
        assert_eq!(image.run(100, &mut events), ImageRunResult::Yielded);
        assert_eq!(image.thread.context.reg(X86Reg::Rax), 0);
        assert_eq!(events.0, [false, false]);
    }
}

#[test]
fn exit_thread_keeps_other_guest_threads_running_and_returns_last_thread_status() {
    for x64 in [false,true] {
        let worker: &[u8] = if x64 { &[0xb8,73,0,0,0,0xc3] }
            else { &[0xb8,73,0,0,0,0xc2,4,0] };
        let mut image=thread_test_image(x64,worker);
        let entry=image.image_base+0x1040;
        assert_ne!(win32_value(&mut image,"kernel32.dll","CreateThread",&[0,0,entry,0,0,0]),0);
        let result=win32_call(&mut image,"kernel32.dll","ExitThread",&[12]);
        assert_ne!(result,ImageRunResult::Exited(12));
        assert_eq!(image.run(100,&mut BasicServices),ImageRunResult::Exited(73));
    }
}

#[test]
fn free_library_and_exit_thread_unloads_before_terminating_in_both_abis() {
    use arch::common::btl::io::{IoHost, IoServices};

    struct LibraryHost(Vec<u8>);
    impl IoHost for LibraryHost {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { unreachable!() }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
        fn read_library(&mut self, _: &str, _: DecodeMode) -> Result<Vec<u8>, u32> {
            Ok(self.0.clone())
        }
    }

    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let main = image.image_base;
        win32_call(&mut image, "kernel32.dll", "FreeLibraryAndExitThread", &[main, 19]);
        assert_eq!(image.run(100, &mut BasicServices), ImageRunResult::Exited(19));

        let mut image = win32_image(x64);
        let name = image.thread.context.reg(X86Reg::Rsp) - 0x100;
        let marker = name + 0x20;
        let mut dll = library_fixture(x64, None);
        put32(&mut dll, 0x98 + 16, 0x1040);
        let mut entry = if x64 { vec![0x48, 0xb8] } else { vec![0xb8] };
        entry.extend_from_slice(&marker.to_le_bytes()[..if x64 { 8 } else { 4 }]);
        if !x64 { entry.extend_from_slice(&[0x8b, 0x54, 0x24, 0x08]); }
        entry.extend_from_slice(&[0x89, 0x10, 0xb8, 1, 0, 0, 0]);
        entry.extend_from_slice(if x64 { &[0xc3] } else { &[0xc2, 12, 0] });
        dll[0x240..0x240 + entry.len()].copy_from_slice(&entry);

        let mut services = IoServices::new(LibraryHost(dll));
        assert!(image.memory.write_virt(name, b"sample.dll\0"));
        win32_call_with_services(&mut image, "kernel32.dll", "LoadLibraryA", &[name], &mut services);
        assert_eq!(image.run(100, &mut services), ImageRunResult::Yielded);
        let module = image.thread.context.reg(X86Reg::Rax);
        assert_ne!(module, 0);
        assert_eq!(win32_u32(&mut image, marker), 1);
        win32_call_with_services(&mut image, "kernel32.dll", "FreeLibraryAndExitThread", &[module, 37], &mut services);
        assert_eq!(image.run(100, &mut services), ImageRunResult::Exited(37));
        assert_eq!(win32_u32(&mut image, marker), 0);
        assert_eq!(image.memory.read_virt(module, &mut [0]), 0);
    }
}

fn thread_inline_api(code: &mut Vec<u8>, x64: bool, name: &str, args: &[u64]) {
    if x64 {
        for (i,a) in args.iter().enumerate() {
            code.extend_from_slice(&[[0x49,0xba],[0x48,0xba],[0x49,0xb8],[0x49,0xb9]][i]);
            code.extend_from_slice(&a.to_le_bytes());
        }
    } else {
        for a in args.iter().rev() { code.push(0x68); code.extend_from_slice(&(*a as u32).to_le_bytes()); }
        code.extend_from_slice(&[0x89,0xe2]);
    }
    code.push(0xb8);
    let dll = match name {
        "PostQuitMessage" | "PeekMessageW" | "SendMessageW" => "user32.dll",
        _ => "kernel32.dll",
    };
    code.extend_from_slice(&(win32_catalog::GATEWAY_BASE | win32_test_api_id(dll, name)).to_le_bytes());
    code.extend_from_slice(if x64 {&[0x0f,0x05]} else {&[0xcd,0x2e]});
    if !x64 && !args.is_empty() { code.extend_from_slice(&[0x83,0xc4,(args.len()*4) as u8]); }
}

#[test]
fn guest_threads_isolate_dynamic_tls_last_error_teb_and_client_id() {
    for x64 in [false,true] {
        let mut code=if x64 {vec![0x48,0x89,0xcb]} else {vec![0x8b,0x5c,0x24,4]};
        thread_inline_api(&mut code,x64,"TlsGetValue",&[0]);
        code.extend_from_slice(&[0x89,0x03]);
        thread_inline_api(&mut code,x64,"TlsSetValue",&[0,55]);
        thread_inline_api(&mut code,x64,"SetLastError",&[77]);
        thread_inline_api(&mut code,x64,"GetCurrentThreadId",&[]);
        code.extend_from_slice(&[0x89,0x43,4]);
        thread_inline_api(&mut code,x64,"GetLastError",&[]);
        code.extend_from_slice(&[0x89,0x43,8,0x31,0xc0]);
        code.extend_from_slice(if x64 {&[0x65,0x48,0x8b,0x40,0x30,0x48,0x89,0x43,16]} else {&[0x64,0x8b,0x40,0x18,0x89,0x43,16]});
        code.extend_from_slice(if x64 {&[0xb8,42,0,0,0,0xc3]} else {&[0xb8,42,0,0,0,0xc2,4,0]});
        let mut image=thread_test_image(x64,&code);
        let output=image.thread.context.reg(X86Reg::Rsp)-0x100;
        let main_teb=image.teb;
        assert_eq!(win32_value(&mut image,"kernel32.dll","TlsAlloc",&[]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","TlsSetValue",&[0,99]),1);
        let entry=image.image_base+0x1040;
        let handle=win32_value(&mut image,"kernel32.dll","CreateThread",&[0,0,entry,output,0,0]);
        assert_ne!(handle,0);
        win32_value(&mut image,"kernel32.dll","SetLastError",&[88]);
        assert_eq!(win32_call(&mut image,"kernel32.dll","WaitForSingleObject",&[handle,u32::MAX as u64]),ImageRunResult::Yielded);
        assert_eq!(image.run(1000,&mut BasicServices),ImageRunResult::Yielded);
        assert_eq!(win32_u32(&mut image,output),0);
        assert_eq!(win32_u32(&mut image,output+4),2);
        assert_eq!(win32_u32(&mut image,output+8),77);
        assert_eq!(image.teb,main_teb);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),88);
        assert_eq!(win32_value(&mut image,"kernel32.dll","TlsGetValue",&[0]),99);
    }
}

#[test]
fn guest_thread_gets_fresh_static_tls_and_runs_thread_attach_and_detach_callbacks() {
    for x64 in [false,true] {
        let mut file=tls_fixture(x64);
        let gateway: &[u8]=if x64 {&[0x49,0x89,0xca,0x0f,0x05,0xeb,0xfe]} else {&[0x8d,0x54,0x24,4,0xcd,0x2e,0xeb,0xfe]};
        file[0x200..0x200+gateway.len()].copy_from_slice(gateway);
        // The worker returns the per-thread template modified by both TLS callbacks.
        let worker: &[u8]=if x64 {&[0x31,0xc0,0x65,0x48,0x8b,0x40,0x58,0x48,0x8b,0,0x8b,0,0xc3]}
            else {&[0x31,0xc0,0x64,0x8b,0x40,0x2c,0x8b,0,0x8b,0,0xc2,4,0]};
        file[0x2a0..0x2a0+worker.len()].copy_from_slice(worker);
        let mut image=GuestImage::load(&file).unwrap();
        assert_eq!(image.run(100,&mut BasicServices),ImageRunResult::Yielded);
        let width=if x64 {8} else {4};
        let mut ptr=[0;8];
        let main_teb=image.teb;
        image.memory.read_virt(main_teb+if x64{0x58}else{0x2c},&mut ptr[..width]);
        let vector=u64::from_le_bytes(ptr);ptr=[0;8];image.memory.read_virt(vector,&mut ptr[..width]);
        let data=u64::from_le_bytes(ptr);
        image.memory.write_virt(data,&91u32.to_le_bytes());
        let output=image.thread.context.reg(X86Reg::Rsp)-0x100;
        let entry=image.image_base+0x10a0;
        let handle=win32_value(&mut image,"kernel32.dll","CreateThread",&[0,0,entry,0,0,0]);
        assert_ne!(handle,0);
        win32_call(&mut image,"kernel32.dll","WaitForSingleObject",&[handle,u32::MAX as u64]);
        assert_eq!(image.run(1000,&mut BasicServices),ImageRunResult::Yielded);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetExitCodeThread",&[handle,output]),1);
        assert_eq!(win32_u32(&mut image,output),43);
        assert_eq!(win32_u32(&mut image,data),91);
        assert_eq!(image.teb,main_teb);
    }
}

#[test]
fn closed_completed_threads_can_be_created_again_without_leaking_stack_or_teb() {
    for x64 in [false,true] {
        let worker: &[u8] = if x64 {&[0x31,0xc0,0xc3]} else {&[0x31,0xc0,0xc2,4,0]};
        let mut image=thread_test_image(x64,worker);
        let entry=image.image_base+0x1040;
        let mut retired=0;
        for _ in 0..150 {
            let handle=win32_value(&mut image,"kernel32.dll","CreateThread",&[0,0,entry,0,0,0]);
            assert_ne!(handle,0);
            win32_call(&mut image,"kernel32.dll","WaitForSingleObject",&[handle,u32::MAX as u64]);
            assert_eq!(image.run(100,&mut BasicServices),ImageRunResult::Yielded);
            assert_eq!(win32_value(&mut image,"kernel32.dll","CloseHandle",&[handle]),1);
            assert!(image.retired()>retired);retired=image.retired();
        }
    }
}

#[test]
fn sleep_zero_yields_to_a_worker_without_requiring_a_clock_backend() {
    for x64 in [false,true] {
        let worker: &[u8] = if x64 {&[0xc7,1,42,0,0,0,0x31,0xc0,0xc3]} else {&[0x8b,0x4c,0x24,4,0xc7,1,42,0,0,0,0x31,0xc0,0xc2,4,0]};
        let mut image=thread_test_image(x64,worker);
        let output=image.thread.context.reg(X86Reg::Rsp)-0x100;
        let entry=image.image_base+0x1040;
        assert_ne!(win32_value(&mut image,"kernel32.dll","CreateThread",&[0,0,entry,output,0,0]),0);
        assert_eq!(win32_call(&mut image,"kernel32.dll","Sleep",&[0]),ImageRunResult::Yielded);
        assert_eq!(image.run(100,&mut BasicServices),ImageRunResult::Yielded);
        assert_eq!(win32_u32(&mut image,output),42);
    }
}

#[test]
fn empty_getmessage_returns_control_to_host_and_preserves_thread_message_ownership() {
    for x64 in [false,true] {
        let mut code=Vec::new();
        thread_inline_api(&mut code,x64,"PostQuitMessage",&[37]);
        code.extend_from_slice(if x64 {&[0x31,0xc0,0xc3]} else {&[0x31,0xc0,0xc2,4,0]});
        let mut image=thread_test_image(x64,&code);
        let output=image.thread.context.reg(X86Reg::Rsp)-0x100;
        let entry=image.image_base+0x1040;
        let handle=win32_value(&mut image,"kernel32.dll","CreateThread",&[0,0,entry,0,0,0]);
        win32_call(&mut image,"kernel32.dll","WaitForSingleObject",&[handle,u32::MAX as u64]);
        assert_eq!(image.run(100,&mut BasicServices),ImageRunResult::Yielded);
        assert_eq!(win32_value(&mut image,"user32.dll","PeekMessageW",&[output,0,0,0,1]),0);
        assert_eq!(win32_call(&mut image,"user32.dll","GetMessageW",&[output,0,0,0]),ImageRunResult::Yielded);
        assert_eq!(image.run(100,&mut BasicServices),ImageRunResult::Yielded);
        assert_eq!(win32_value(&mut image,"user32.dll","PostQuitMessage",&[73]),0);
        assert_eq!(win32_value(&mut image,"user32.dll","GetMessageW",&[output,0,0,0]),0);
        assert_eq!(win32_u32(&mut image,output+if x64 {16} else {8}),73);
    }
}

#[test]
fn contended_critical_section_allows_owner_to_run_and_release_in_both_abis() {
    for x64 in [false,true] {
        let mut image=thread_test_image(x64,&[]);
        let output=image.thread.context.reg(X86Reg::Rsp)-0x200;
        let cs=output+0x40;
        win32_value(&mut image,"kernel32.dll","InitializeCriticalSection",&[cs]);
        win32_value(&mut image,"kernel32.dll","EnterCriticalSection",&[cs]);
        let mut code=Vec::new();
        thread_inline_api(&mut code,x64,"EnterCriticalSection",&[cs]);
        code.push(0xbb);code.extend_from_slice(&(output as u32).to_le_bytes());
        code.extend_from_slice(&[0xc7,3,42,0,0,0]);
        thread_inline_api(&mut code,x64,"LeaveCriticalSection",&[cs]);
        code.extend_from_slice(if x64 {&[0x31,0xc0,0xc3]} else {&[0x31,0xc0,0xc2,4,0]});
        let entry=image.image_base+0x1040;
        // Source fixture's .text is RX; install the worker through a guest RWX allocation.
        let worker=win32_value(&mut image,"kernel32.dll","VirtualAlloc",&[0,4096,0x3000,0x40]);
        assert!(image.memory.write_virt(worker,&code));
        let handle=win32_value(&mut image,"kernel32.dll","CreateThread",&[0,0,worker,0,0,0]);
        assert_ne!(handle,0);let _=entry;
        assert_eq!(image.run(9000,&mut BasicServices),ImageRunResult::Yielded);
        assert_eq!(image.thread_id(),1);
        assert_eq!(win32_u32(&mut image,output),0);
        win32_value(&mut image,"kernel32.dll","LeaveCriticalSection",&[cs]);
        assert_eq!(image.run(100, &mut BasicServices), ImageRunResult::Yielded);
        assert_eq!(image.thread_id(), 1);
        win32_call(&mut image,"kernel32.dll","WaitForSingleObject",&[handle,u32::MAX as u64]);
        assert_eq!(image.run(1000,&mut BasicServices),ImageRunResult::Yielded);
        assert_eq!(win32_u32(&mut image,output),42);
    }
}

#[test]
fn thread_boost_control_changes_event_wakeup_preemption_in_both_abis() {
    struct Event(bool);
    impl GuestServices for Event {
        fn call(&mut self, abi: GuestAbi, service: Service, args: &[u64], memory: &mut dyn GuestMemory) -> ServiceResult {
            BasicServices.call(abi, service, args, memory)
        }

        fn wait_event(&mut self, handle: u64, timeout: Option<i64>) -> Result<u32, u32> {
            assert_eq!((handle, timeout), (0x200, Some(0)));
            Ok(if self.0 { 0 } else { 0x102 })
        }
    }

    for x64 in [false, true] {
        for disabled in [false, true] {
            let mut image = thread_test_image(x64, &[0xeb, 0xfe]);
            let worker = image.image_base + 0x1040;
            let main = win32_value(&mut image, "kernel32.dll", "GetCurrentThread", &[]);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "SetThreadPriorityBoost", &[main, u64::from(disabled)]), 1);
            assert_ne!(win32_value(&mut image, "kernel32.dll", "CreateThread", &[0, 0, worker, 0, 0, 0]), 0);
            let mut event = Event(false);
            assert_eq!(win32_call_with_services(&mut image, "kernel32.dll", "WaitForSingleObject",
                &[0x200, u32::MAX.into()], &mut event), ImageRunResult::Yielded);
            assert_eq!(image.run(16, &mut event), ImageRunResult::Yielded);
            assert_eq!(image.thread_id(), 2);
            event.0 = true;
            assert_eq!(image.run(1, &mut event), ImageRunResult::Yielded);
            assert_eq!(image.thread_id(), if disabled { 2 } else { 1 });
            if !disabled {
                assert_eq!(image.run(4096, &mut event), ImageRunResult::Yielded);
                assert_eq!(image.thread_id(), 2);
            }
        }
    }
}

#[test]
fn thread_stack_reservation_overflow_returns_out_of_memory_without_allocating() {
    let mut image = thread_test_image(true, &[0x31, 0xc0, 0xc3]);
    let entry = image.image_base + 0x1040;
    assert_eq!(win32_value(&mut image, "kernel32.dll", "CreateThread", &[0, u64::MAX, entry, 0, 0x10000, 0]), 0);
    assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 8);
    assert_ne!(win32_value(&mut image, "kernel32.dll", "CreateThread", &[0, 0, entry, 0, 4, 0]), 0);
}

#[test]
fn guest_thread_priority_checks_rights_and_preempts_in_both_abis() {
    for x64 in [false, true] {
        let worker: &[u8] = if x64 { &[0xb8, 73, 0, 0, 0, 0xc3] }
            else { &[0xb8, 73, 0, 0, 0, 0xc2, 4, 0] };
        let mut image = thread_test_image(x64, worker);
        let entry = image.image_base + 0x1040;
        let output = image.thread.context.reg(X86Reg::Rsp) - 0x100;
        let process = win32_value(&mut image, "kernel32.dll", "GetCurrentProcess", &[]);
        let handle = win32_value(&mut image, "kernel32.dll", "CreateThread", &[0, 0, entry, 0, 4, 0]);
        assert_ne!(handle, 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetThreadPriority", &[handle]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "DuplicateHandle", &[process, handle, process, output, 0x40, 0, 0]), 1);
        let query = u64::from(win32_u32(&mut image, output));
        assert_eq!(win32_value(&mut image, "kernel32.dll", "SetThreadPriority", &[query, 1]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 5);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetThreadPriority", &[0]), i32::MAX as u64);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 6);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "SetThreadPriority", &[handle, 0x89ab_cdef_ffff_fff1]), 1);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetThreadPriority", &[query]), (-15i32 as u32) as u64);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "ResumeThread", &[handle]), 1);
        assert_eq!(image.run(5000, &mut BasicServices), ImageRunResult::Yielded);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetExitCodeThread", &[handle, output]), 1);
        assert_eq!(win32_u32(&mut image, output), 259);
        assert_eq!(win32_call(&mut image, "kernel32.dll", "SetThreadPriority", &[handle, 2]), ImageRunResult::Yielded);
        assert_eq!(image.run(100, &mut BasicServices), ImageRunResult::Yielded);
        assert_eq!(image.thread.context.reg(X86Reg::Rax), 1);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetExitCodeThread", &[handle, output]), 1);
        assert_eq!(win32_u32(&mut image, output), 73);
    }
}

#[test]
fn duplicate_thread_pseudo_handle_creates_independent_handles_with_requested_access() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let process = win32_value(&mut image, "kernel32.dll", "GetCurrentProcess", &[]);
        let thread = win32_value(&mut image, "kernel32.dll", "GetCurrentThread", &[]);
        let p = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let width = if x64 {8} else {4};
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);
        // Firefox requests QUERY_INFORMATION | GET_CONTEXT | SUSPEND_RESUME.
        assert_eq!(win32_value(&mut image, "kernel32.dll", "DuplicateHandle", &[process,thread,process,p,0x4a,0,0]), 1);
        let mut bytes = [0;8];
        assert_eq!(image.memory.read_virt(p, &mut bytes[..width]), width);
        let a = u64::from_le_bytes(bytes);
        assert_ne!(a, thread);
        assert_ne!(a, 0);
        if x64 {
            // Win64 leaves upper halves of DWORD/BOOL stack arguments
            // unspecified. The real Firefox call has these exact high bits.
            assert_eq!(win32_value(&mut image, "kernel32.dll", "DuplicateHandle", &[process,thread,process,p,0x10000004a,0x100000000,0x100000000]), 1);
            image.memory.read_virt(p, &mut bytes);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "CloseHandle", &[u64::from_le_bytes(bytes)]), 1);
        }
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x1234);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetThreadId", &[a]), 1);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "WaitForSingleObject", &[a,0]), u32::MAX as u64);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 5);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "DuplicateHandle", &[process,a,process,p,0,0,2]), 1);
        image.memory.read_virt(p, &mut bytes[..width]);
        let b = u64::from_le_bytes(bytes);
        assert_ne!(b, a);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "CloseHandle", &[a]), 1);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetThreadId", &[a]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetThreadId", &[b]), 1);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "CloseHandle", &[b]), 1);
        // A pseudo-handle remains usable after every real duplicate is closed.
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetThreadId", &[thread]), 1);
    }
}

#[test]
fn duplicate_thread_handles_retain_exited_objects_and_close_source_on_failed_output() {
    for x64 in [false, true] {
        let worker: &[u8] = if x64 { &[0xb8,37,0,0,0,0xc3] } else { &[0xb8,37,0,0,0,0xc2,4,0] };
        let mut image = thread_test_image(x64, worker);
        let p = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let entry = image.image_base + 0x1040;
        let process = win32_value(&mut image, "kernel32.dll", "GetCurrentProcess", &[]);
        let original = win32_value(&mut image, "kernel32.dll", "CreateThread", &[0,0,entry,0,4,0]);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "DuplicateHandle", &[process,original,process,p,0,0,2]), 1);
        let mut bytes = [0;8];
        image.memory.read_virt(p,&mut bytes[..if x64 {8} else {4}]);
        let duplicate = u64::from_le_bytes(bytes);
        assert_eq!(win32_value(&mut image,"kernel32.dll","ResumeThread",&[original]),1);
        assert_eq!(win32_call(&mut image,"kernel32.dll","WaitForSingleObject",&[original,u32::MAX as u64]),ImageRunResult::Yielded);
        assert_eq!(image.run(1000,&mut BasicServices),ImageRunResult::Yielded);
        assert_eq!(win32_value(&mut image,"kernel32.dll","CloseHandle",&[original]),1);
        // Creating another thread invokes the reaper; the duplicated handle
        // must keep the first thread's exit status available.
        assert_ne!(win32_value(&mut image,"kernel32.dll","CreateThread",&[0,0,entry,0,4,0]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetExitCodeThread",&[duplicate,p+16]),1);
        assert_eq!(win32_u32(&mut image,p+16),37);
        assert_eq!(win32_value(&mut image,"kernel32.dll","SetHandleInformation",&[duplicate,2,2]),1);
        assert_eq!(win32_value(&mut image,"kernel32.dll","CloseHandle",&[duplicate]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),5);
        assert_eq!(win32_value(&mut image,"kernel32.dll","SetHandleInformation",&[duplicate,2,0]),1);
        assert_eq!(win32_value(&mut image,"kernel32.dll","DuplicateHandle",&[process,duplicate,process,1,0,0,3]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),998);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetExitCodeThread",&[duplicate,p+16]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),6);
    }
}
