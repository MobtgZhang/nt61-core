mod file_security_thunk_tests {
    use super::*;
    use arch::common::btl::io::{IoHost, IoServices, OpenedFile};

    #[derive(Default)]
    struct Disk {
        queries: Vec<(String, u32)>,
        updates: Vec<(String, u32, Vec<u8>)>,
        deny_updates: bool,
        deny_queries: bool,
        open_count: usize,
        handle_updates: Vec<Vec<u8>>,
        basic_updates: Vec<([Option<u64>; 4], Option<u32>)>,
        dispositions: Vec<bool>,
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

        fn set_open_file_basic_information(&mut self, record: u64, times: [Option<u64>; 4],
                                           attributes: Option<u32>) -> Result<(), u32> {
            assert_eq!(record, 42);
            self.basic_updates.push((times, attributes));
            Ok(())
        }

        fn set_open_file_disposition(&mut self, path: &str, record: u64, delete: bool) -> Result<(), u32> {
            assert_eq!(record, 42);
            assert_eq!(path, r"C:\tests\metadata.bin");
            self.dispositions.push(delete);
            Ok(())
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
            if self.deny_queries {
                return Err(0xc000_0022);
            }
            let mut bytes = null_dacl().to_vec();
            if information & 1 != 0 {
                bytes[4..8].copy_from_slice(&20u32.to_le_bytes());
                bytes.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
            }
            Ok(bytes)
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
    fn set_file_information_checks_access_and_reads_fixed_guest_layouts() {
        const KERNEL: &str = "kernel32.dll";
        for x64 in [false, true] {
            let mut image = win32_image(x64);
            let mut services = IoServices::new(Disk::default());
            let path = win32_value(&mut image, KERNEL, "VirtualAlloc", &[0, 4096, 0x3000, 4]);
            let data = path + 4096 - 40;
            let filename = "C:\\tests\\metadata.bin\0".encode_utf16()
                .flat_map(u16::to_le_bytes).collect::<Vec<_>>();
            assert!(image.memory.write_virt(path, &filename));
            let kernel = |image: &mut GuestImage, services: &mut IoServices<Disk>, name, args: &[u64]| {
                assert_eq!(win32_call_with_services(image, KERNEL, name, args, services), ImageRunResult::Yielded);
                image.thread.context.reg(X86Reg::Rax)
            };
            let reader = kernel(&mut image, &mut services, "CreateFileW", &[path, 1, 7, 0, 3, 0, 0]);
            let editor = kernel(&mut image, &mut services, "CreateFileW", &[path, 0x10100, 7, 0, 3, 0, 0]);
            assert_eq!(services.host.open_count, 2);
            let mut info = [0; 40];
            info[..8].copy_from_slice(&0x1_0000_0002u64.to_le_bytes());
            info[24..32].copy_from_slice(&500u64.to_le_bytes());
            info[32..36].copy_from_slice(&0x20u32.to_le_bytes());
            assert!(image.memory.write_virt(data, &info));
            for (handle, address, size, error) in [(editor, data, 39, 87), (editor, data + 1, 40, 998), (reader, data, 40, 5)] {
                assert_eq!(kernel(&mut image, &mut services, "SetFileInformationByHandle", &[handle, 0, address, size]), 0);
                assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), error);
            }
            assert!(services.host.basic_updates.is_empty());
            assert_eq!(kernel(&mut image, &mut services, "SetFileInformationByHandle", &[editor, 0, data, 40]), 1);
            assert_eq!(services.host.basic_updates, [
                ([Some(0x1_0000_0002), None, None, Some(500)], Some(0x20)),
            ]);
            let disposition = data + 39;
            assert!(image.memory.write_virt(disposition, &[1]));
            assert_eq!(kernel(&mut image, &mut services, "SetFileInformationByHandle", &[reader, 4, disposition, 1]), 0);
            assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 5);
            assert_eq!(kernel(&mut image, &mut services, "SetFileInformationByHandle", &[editor, 4, disposition, 1]), 1);
            assert!(image.memory.write_virt(disposition, &[0]));
            assert_eq!(kernel(&mut image, &mut services, "SetFileInformationByHandle", &[editor, 4, disposition, 1]), 1);
            assert_eq!(services.host.dispositions, [true, false]);
            for handle in [editor, reader] {
                assert_eq!(kernel(&mut image, &mut services, "CloseHandle", &[handle]), 1);
            }
            assert_eq!(services.host.open_count, 0);
        }
    }

    #[test]
    fn named_file_security_returns_localfree_owned_descriptor_in_both_abis() {
        for x64 in [false, true] {
            let mut image = win32_image(x64);
            let mut disk = IoServices::new(Disk::default());
            let path = image.thread.context.reg(X86Reg::Rsp) - 0x500;
            let owner = path + 0x100;
            let group = owner + 8;
            let dacl = owner + 16;
            let output = owner + 24;
            let name = "C:\\Windows\\System32\\test.bin\0".encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
            assert!(image.memory.write_virt(path, &name));
            assert!(image.memory.write_virt(owner, &[0xcc; 32]));
            win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);
            let args = [path, 1, 5, owner, group, dacl, 0, output];
            let mut invalid = args;
            invalid[7] = 0;
            assert_eq!(call(&mut image, &mut disk, "GetNamedSecurityInfoW", &invalid), 87);
            invalid[7] = 1;
            assert_eq!(call(&mut image, &mut disk, "GetNamedSecurityInfoW", &invalid), 998);
            assert!(disk.host.queries.is_empty());
            disk.host.deny_queries = true;
            assert_eq!(call(&mut image, &mut disk, "GetNamedSecurityInfoW", &args), 5);
            assert_eq!(memory_read(&mut image, owner, 32), [0xcc; 32]);
            disk.host.deny_queries = false;
            assert_eq!(call(&mut image, &mut disk, "GetNamedSecurityInfoW", &args), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x1234);
            let read_pointer = |image: &mut GuestImage, addr| {
                if x64 { win32_u64(image, addr) } else { u64::from(win32_u32(image, addr)) }
            };
            let descriptor = read_pointer(&mut image, output);
            assert_eq!(read_pointer(&mut image, owner), descriptor + 20);
            assert_eq!(memory_read(&mut image, group, 8), [0xcc; 8]);
            assert_eq!(read_pointer(&mut image, dacl), 0);
            assert_eq!(memory_read(&mut image, descriptor + 20, 12), [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "LocalFree", &[descriptor]), 0);
            let expected_path = if x64 { "C:\\Windows\\System32\\test.bin" } else { "C:\\Windows\\SysWOW64\\test.bin" };
            assert_eq!(disk.host.queries, [(expected_path.to_owned(), 5), (expected_path.to_owned(), 5)]);
        }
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

            let acl = descriptor + 0x40;
            let empty_acl = [2, 0, 8, 0, 0, 0, 0, 0];
            assert!(image.memory.write_virt(acl, &empty_acl));
            let named = "SetNamedSecurityInfoW";
            let protect = 0x8000_0004;
            let args = [path, 1, protect, 1, 1, acl, 1];
            win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);
            assert_eq!(call(&mut image, &mut disk, named, &args), 5);
            assert_eq!(call(&mut image, &mut disk, named, &[path, 1, 1, 1, 0, 0, 0]), 50);
            assert_eq!(disk.host.updates.len(), 1);
            disk.host.deny_updates = false;
            assert_eq!(call(&mut image, &mut disk, named, &args), 0);
            let mut encoded = null_dacl().to_vec();
            encoded[16..20].copy_from_slice(&20u32.to_le_bytes());
            encoded.extend_from_slice(&empty_acl);
            assert_eq!(disk.host.updates[1], (expected_path.to_owned(), protect as u32, encoded));
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x1234);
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
            assert_eq!(invoke("advapi32.dll", "GetSecurityInfo", &[strong, 1, 4, 0, 0, 0, 0, acl]), 5);
            assert_eq!(invoke("advapi32.dll", "GetSecurityInfo", &[0, 1, 4, 0, 0, 0, 0, acl]), 6);
            assert_eq!(invoke("advapi32.dll", "GetSecurityInfo", &[weak, 1, 4, 0, 0, 0, 0, acl]), 0);
            let result = if x64 { win32_u64(&mut image, acl) } else { u64::from(win32_u32(&mut image, acl)) };
            assert_eq!(memory_read(&mut image, result, 20), null_dacl());
            assert_eq!(win32_value(&mut image, "kernel32.dll", "LocalFree", &[result]), 0);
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
            let expected = actual.clone();
            let set = "SetSecurityInfo";
            assert_eq!(call(&mut image, &mut disk, set, &[weak, 1, 4, 0, 0, acl, 0]), 5);
            assert_eq!(call(&mut image, &mut disk, set, &[strong, 1, 4, 0, 0, acl, 0]), 0);
            assert_eq!(disk.host.handle_updates[1], expected);

            assert_eq!(win32_call_with_services(&mut image, "ntdll.dll", "NtClose", &[strong], &mut disk), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), 0);
            assert_eq!(disk.host.open_count, 1);
            assert_eq!(win32_call_with_services(&mut image, "ntdll.dll", "NtSetSecurityObject", &[strong, 4, descriptor], &mut disk), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), 0xc000_0008);
            assert_eq!(call(&mut image, &mut disk, set, &[strong, 1, 4, 0, 0, acl, 0]), 6);
            assert_eq!(disk.host.handle_updates.len(), 2);
        }
    }
}
