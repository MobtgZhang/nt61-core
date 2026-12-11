mod file_security_thunk_tests {
    use super::*;
    use arch::common::btl::io::{IoHost, IoServices, OpenedFile};

    #[derive(Default)]
    struct Disk {
        queries: Vec<(String, u32)>,
        updates: Vec<(String, u32, Vec<u8>)>,
        deny_updates: bool,
        open_count: usize,
        handle_updates: Vec<Vec<u8>>,
    }

    fn null_dacl() -> [u8; 20] {
        let mut bytes = [0; 20];
        bytes[..4].copy_from_slice(&[1, 0, 4, 0x80]);
        bytes
    }

    impl IoHost for Disk {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { unreachable!() }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }

        fn open_file_with_access(&mut self, _: &str, _: u32, _: u32, desired: u32, _: u32) -> Result<OpenedFile, u32> {
            self.open_count += 1;
            let granted = if desired == 0x0200_0000 { 0x0002_0000 } else { desired };
            Ok(OpenedFile { information: 1, directory: false, identity: Some(42), granted, share: None })
        }

        fn close_tracked_file(&mut self, record: u64) {
            assert_eq!(record, 42);
            self.open_count -= 1;
        }

        fn query_open_file_security(&mut self, record: u64, granted: u32, information: u32) -> Result<Vec<u8>, u32> {
            assert_eq!((record, information), (42, 4));
            if granted & 0x0002_0000 == 0 { return Err(0xc000_0022); }
            Ok(null_dacl().to_vec())
        }

        fn check_set_open_file_security(&mut self, record: u64, granted: u32, information: u32) -> Result<(), u32> {
            assert_eq!((record, information), (42, 4));
            if granted & 0x0004_0000 == 0 { return Err(0xc000_0022); }
            Ok(())
        }

        fn set_open_file_security(&mut self, record: u64, granted: u32, information: u32, descriptor: &[u8]) -> Result<(), u32> {
            assert_eq!((record, information), (42, 4));
            assert_ne!(granted & 0x0004_0000, 0);
            self.handle_updates.push(descriptor.to_vec());
            Ok(())
        }

        fn query_file_security(&mut self, path: &str, information: u32) -> Result<Vec<u8>, u32> {
            self.queries.push((path.to_owned(), information));
            Ok(null_dacl().to_vec())
        }

        fn set_file_security(&mut self, path: &str, information: u32, descriptor: &[u8]) -> Result<(), u32> {
            if self.deny_updates {
                return Err(0xc000_0022);
            }
            self.updates.push((path.to_owned(), information, descriptor.to_vec()));
            Ok(())
        }
    }

    fn call(image: &mut GuestImage, disk: &mut IoServices<Disk>, name: &str, args: &[u64]) -> u64 {
        assert_eq!(win32_call_with_services(image, "advapi32.dll", name, args, disk), ImageRunResult::Yielded);
        image.thread.context.reg(X86Reg::Rax)
    }

    #[test]
    fn file_security_thunks_capture_both_abis_and_preserve_failed_outputs() {
        for x64 in [false, true] {
            let mut image = win32_image(x64);
            let mut disk = IoServices::new(Disk::default());
            let path = image.thread.context.reg(X86Reg::Rsp) - 0x500;
            let descriptor = path + 0x100;
            let needed = path + 0x200;
            let name = "C:\\Windows\\System32\\test.bin\0".encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
            assert!(image.memory.write_virt(path, &name));
            let expected_path = if x64 { "C:\\Windows\\System32\\test.bin" } else { "C:\\Windows\\SysWOW64\\test.bin" };

            assert!(image.memory.write_virt(descriptor, &[0xcc; 40]));
            assert_eq!(call(&mut image, &mut disk, "GetFileSecurityW", &[path, 4, descriptor, 19, needed]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 122);
            assert_eq!(memory_read(&mut image, descriptor, 40), [0xcc; 40]);
            assert_eq!(memory_read(&mut image, needed, 4), 20u32.to_le_bytes());

            win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);
            assert_eq!(call(&mut image, &mut disk, "GetFileSecurityW", &[path, 4, descriptor, 40, needed]), 1);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x1234);
            assert_eq!(memory_read(&mut image, descriptor, 20), null_dacl());
            assert_eq!(disk.host.queries, [(expected_path.to_owned(), 4), (expected_path.to_owned(), 4)]);

            let mut absolute = [0; 40];
            absolute[..4].copy_from_slice(&[1, 0, 4, 0]);
            assert!(image.memory.write_virt(descriptor, &absolute[..if x64 { 40 } else { 20 }]));
            assert_eq!(call(&mut image, &mut disk, "SetFileSecurityW", &[path, 4, descriptor]), 1);
            assert_eq!(disk.host.updates, [(expected_path.to_owned(), 4, null_dacl().to_vec())]);

            assert_eq!(call(&mut image, &mut disk, "SetFileSecurityW", &[path, 4, 0]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);
            disk.host.deny_updates = true;
            assert_eq!(call(&mut image, &mut disk, "SetFileSecurityW", &[path, 4, descriptor]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 5);
            assert_eq!(disk.host.updates.len(), 1);
        }
    }

    #[test]
    fn file_security_nt_thunks_use_granted_access_and_capture_guest_width() {
        for x64 in [false, true] {
            let mut image = win32_image(x64);
            let mut disk = IoServices::new(Disk::default());
            let path = image.thread.context.reg(X86Reg::Rsp) - 0x600;
            let descriptor = path + 0x100;
            let needed = path + 0x200;
            let acl = path + 0x300;
            let utf16: Vec<u8> = "C:\\fixture.bin\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
            assert!(image.memory.write_virt(path, &utf16));

            let mut invoke = |dll, name, args: &[u64]| {
                assert_eq!(win32_call_with_services(&mut image, dll, name, args, &mut disk), ImageRunResult::Yielded);
                image.thread.context.reg(X86Reg::Rax)
            };
            let weak = invoke("kernel32.dll", "CreateFileW", &[path, 0x0200_0000, 0, 0, 3, 0x80, 0]);
            let strong = invoke("kernel32.dll", "CreateFileW", &[path, 0x0004_0000, 0, 0, 3, 0x80, 0]);
            assert!((0x100..0x1000).contains(&weak));
            assert!((0x100..0x1000).contains(&strong));
            assert_eq!(invoke("ntdll.dll", "NtSetSecurityObject", &[weak, 4, 0]), 0xc000_0022);
            assert_eq!(invoke("ntdll.dll", "NtSetSecurityObject", &[strong, 4, 0]), 0xc000_0005);
            assert_eq!(invoke("ntdll.dll", "NtQuerySecurityObject", &[strong, 4, 0, 0, 0]), 0xc000_0022);
            assert_eq!(invoke("ntdll.dll", "NtQuerySecurityObject", &[weak, 4, 0, 0, needed]), 0xc000_0023);
            assert_eq!(invoke("ntdll.dll", "NtQuerySecurityObject", &[weak, 4, descriptor, 20, needed]), 0);
            assert_eq!(memory_read(&mut image, needed, 4), 20u32.to_le_bytes());
            assert_eq!(memory_read(&mut image, descriptor, 20), null_dacl());

            let width = if x64 { 8 } else { 4 };
            let mut absolute = [0; 40];
            absolute[..4].copy_from_slice(&[1, 0, 4, 0]);
            absolute[width * 4..width * 5].copy_from_slice(&acl.to_le_bytes()[..width]);
            assert!(image.memory.write_virt(acl, &[2, 0, 8, 0, 0, 0, 0, 0]));
            assert!(image.memory.write_virt(descriptor, &absolute[..width * 5]));
            assert_eq!(win32_call_with_services(&mut image, "ntdll.dll", "NtSetSecurityObject", &[strong, 4, descriptor], &mut disk), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), 0);
            let actual = &disk.host.handle_updates[0];
            assert_eq!(actual.len(), 28);
            assert_eq!(actual[16..20], 20u32.to_le_bytes());
            assert_eq!(actual[20..], [2, 0, 8, 0, 0, 0, 0, 0]);

            assert_eq!(win32_call_with_services(&mut image, "ntdll.dll", "NtClose", &[strong], &mut disk), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), 0);
            assert_eq!(disk.host.open_count, 1);
            assert_eq!(win32_call_with_services(&mut image, "ntdll.dll", "NtSetSecurityObject", &[strong, 4, descriptor], &mut disk), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), 0xc000_0008);
            assert_eq!(disk.host.handle_updates.len(), 1);
        }
    }
}
