mod file_mapping_tests {
    use super::*;
    use arch::common::btl::io::{IoHost, IoServices};

    struct Disk {
        bytes: Vec<u8>,
        opens: usize,
        fail_write: bool,
        synced: bool,
    }

    impl IoHost for Disk {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { Ok(()) }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
        fn open_tracked_file(&mut self, path: &str, disposition: u32, _: bool, _: bool) -> Result<(u64, bool, Option<u64>), u32> {
            assert_eq!(path, "C:\\tests\\mapped.dat");
            assert_eq!(disposition, 1);
            self.opens += 1;
            Ok((1, false, Some(20)))
        }
        fn close_tracked_file(&mut self, record: u64) {
            assert_eq!(record, 20);
            self.opens -= 1;
        }
        fn file_size(&mut self, _: &str) -> Result<u64, u32> { Ok(self.bytes.len() as u64) }
        fn read_mapped_file(&mut self, _: &str, record: Option<u64>, offset: u64, length: usize) -> Result<Vec<u8>, u32> {
            assert_eq!(record, Some(20));
            let start = offset as usize;
            Ok(self.bytes[start..start + length].to_vec())
        }
        fn write_mapped_file(&mut self, _: &str, record: Option<u64>, offset: u64, bytes: &[u8]) -> Result<usize, u32> {
            assert_eq!(record, Some(20));
            assert!(self.opens > 0);
            if self.fail_write { return Err(0xc0000185); }
            let start = offset as usize;
            self.bytes[start..start + bytes.len()].copy_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush_file_buffers(&mut self) -> Result<(), u32> { self.synced = true; Ok(()) }
        fn resize_open_file(&mut self, _: &str, key: Option<arch::common::btl::io::FileLockKey>, size: u64) -> Result<(), u32> {
            assert_eq!(key.unwrap().record, 20);
            if self.fail_write { return Err(0xc0000185); }
            self.bytes.resize(size as usize, 0);
            Ok(())
        }
    }

    fn disk() -> IoServices<Disk> {
        IoServices::new(Disk { bytes: vec![b'x'; 0x12000], opens: 0, fail_write: false, synced: false })
    }

    fn call(image: &mut GuestImage, disk: &mut IoServices<Disk>, name: &str, args: &[u64]) -> u64 {
        assert_eq!(win32_call_with_services(image, "kernel32.dll", name, args, disk), ImageRunResult::Yielded);
        image.thread.context.reg(X86Reg::Rax)
    }

    fn open_file(image: &mut GuestImage, disk: &mut IoServices<Disk>, access: u64) -> u64 {
        let path = image.thread.context.reg(X86Reg::Rsp) - 0x300;
        let wide: Vec<u8> = "C:\\tests\\mapped.dat\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(image.memory.write_virt(path, &wide));
        let file = call(image, disk, "CreateFileW", &[path, access, 3, 0, 3, 0x80, 0]);
        assert!((0x100..0x1000).contains(&file));
        file
    }

    #[test]
    fn set_end_of_file_checks_rights_mappings_and_preserves_cursor() {
        for x64 in [false, true] {
            let mut image = win32_image(x64);
            let mut disk = disk();
            let read_handle = open_file(&mut image, &mut disk, 0x80000000);
            let file = open_file(&mut image, &mut disk, 0xc0000000);
            assert_eq!(call(&mut image, &mut disk, "SetEndOfFile", &[read_handle]), 0);
            assert_eq!(call(&mut image, &mut disk, "GetLastError", &[]), 5);
            assert_eq!(call(&mut image, &mut disk, "SetFilePointer", &[file, 4, 0, 0]), 4);
            let mapping = call(&mut image, &mut disk, "CreateFileMappingA", &[read_handle, 0, 2, 0, 0, 0]);
            assert_ne!(mapping, 0);
            assert_eq!(call(&mut image, &mut disk, "SetEndOfFile", &[file]), 0);
            assert_eq!(call(&mut image, &mut disk, "GetLastError", &[]), 1224);
            assert_eq!(call(&mut image, &mut disk, "CloseHandle", &[mapping]), 1);
            disk.host.fail_write = true;
            assert_eq!(call(&mut image, &mut disk, "SetEndOfFile", &[file]), 0);
            assert_eq!(disk.host.bytes.len(), 0x12000);
            disk.host.fail_write = false;
            assert_eq!(call(&mut image, &mut disk, "SetEndOfFile", &[file]), 1);
            assert_eq!(&disk.host.bytes, b"xxxx");
            assert_eq!(call(&mut image, &mut disk, "SetFilePointer", &[file, 0, 0, 1]), 4);
            assert_eq!(call(&mut image, &mut disk, "SetFilePointer", &[file, 9, 0, 0]), 9);
            assert_eq!(call(&mut image, &mut disk, "SetEndOfFile", &[file]), 1);
            assert_eq!(&disk.host.bytes, b"xxxx\0\0\0\0\0");
            assert_eq!(call(&mut image, &mut disk, "CloseHandle", &[file]), 1);
            assert_eq!(call(&mut image, &mut disk, "SetEndOfFile", &[file]), 0);
            assert_eq!(call(&mut image, &mut disk, "GetLastError", &[]), 6);
        }
    }

    #[test]
    fn exclusive_byte_ranges_follow_the_open_not_the_handle_value() {
        use arch::common::btl::io::{FileLockKey, FileRangeLocks};
        use std::{cell::RefCell, rc::Rc};

        struct LockedDisk(Rc<RefCell<FileRangeLocks>>);
        impl IoHost for LockedDisk {
            fn open_read(&mut self, _: &str) -> Result<(), u32> { Ok(()) }
            fn open_tracked_file(&mut self, _: &str, _: u32, _: bool, _: bool) -> Result<(u64, bool, Option<u64>), u32> {
                Ok((1, false, Some(20)))
            }
            fn read_at(&mut self, _: &str, _: u64, len: usize) -> Result<Vec<u8>, u32> { Ok(vec![b'x'; len]) }
            fn read_open_file(&mut self, _: &str, key: Option<FileLockKey>, offset: u64, len: usize) -> Result<Vec<u8>, u32> {
                self.0.borrow().check(key.unwrap(), offset, len as u64)?;
                Ok(vec![b'x'; len])
            }
            fn write_open_file(&mut self, _: &str, key: Option<FileLockKey>, offset: u64, bytes: &[u8]) -> Result<usize, u32> {
                self.0.borrow().check(key.unwrap(), offset, bytes.len() as u64)?;
                Ok(bytes.len())
            }
            fn set_file_range_lock(&mut self, key: FileLockKey, offset: u64, length: u64, lock: bool) -> Result<(), u32> {
                self.0.borrow_mut().set(key, offset, length, lock)
            }
            fn release_file_range_locks(&mut self, key: FileLockKey) { self.0.borrow_mut().release(key); }
            fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
        }

        fn invoke(image: &mut GuestImage, disk: &mut IoServices<LockedDisk>, name: &str, args: &[u64]) -> u64 {
            assert_eq!(win32_call_with_services(image, "kernel32.dll", name, args, disk), ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        }

        for x64 in [false, true] {
            let shared = Rc::new(RefCell::new(FileRangeLocks::new()));
            let mut first = IoServices::new(LockedDisk(shared.clone()));
            let mut second = IoServices::new(LockedDisk(shared));
            let mut owner = win32_image(x64);
            let mut other = win32_image(x64);
            let buffer = owner.thread.context.reg(X86Reg::Rsp) - 0x300;
            let path: Vec<u8> = "C:\\tests\\locked.dat\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
            assert!(owner.memory.write_virt(buffer, &path));
            assert!(other.memory.write_virt(buffer, &path));
            let args = [buffer, 0xc0000000, 3, 0, 3, 0x80, 0];
            let handle = invoke(&mut owner, &mut first, "CreateFileW", &args);
            assert_eq!(handle, invoke(&mut other, &mut second, "CreateFileW", &args));
            let another_handle = invoke(&mut owner, &mut first, "CreateFileW", &args);
            assert_ne!(another_handle, handle);
            assert_eq!(invoke(&mut owner, &mut first, "LockFile", &[handle, 0, 0, 4, 0]), 1);
            assert_eq!(invoke(&mut owner, &mut first, "LockFile", &[another_handle, 0, 0, 4, 0]), 0);
            assert_eq!(invoke(&mut owner, &mut first, "GetLastError", &[]), 33);
            assert_eq!(invoke(&mut other, &mut second, "UnlockFile", &[handle, 0, 0, 4, 0]), 0);
            assert_eq!(invoke(&mut other, &mut second, "GetLastError", &[]), 158);
            assert_eq!(invoke(&mut owner, &mut first, "UnlockFile", &[handle, 0, 0, 3, 0]), 0);
            let io = [handle, buffer, 1, buffer + 64, 0];
            for name in ["ReadFile", "WriteFile"] {
                assert_eq!(invoke(&mut other, &mut second, name, &io), 0);
                assert_eq!(invoke(&mut other, &mut second, "GetLastError", &[]), 33);
                assert_eq!(invoke(&mut owner, &mut first, name, &io), 1);
            }
            assert_eq!(invoke(&mut other, &mut second, "LockFile", &[handle, 4, 0, 4, 0]), 1);
            assert_eq!(invoke(&mut other, &mut second, "LockFile", &[handle, 0, 1, 4, 0]), 1);
            assert_eq!(invoke(&mut owner, &mut first, "LockFile", &[handle, 0, 1, 4, 0]), 0);
            assert_eq!(invoke(&mut owner, &mut first, "CloseHandle", &[handle]), 1);
            assert_eq!(invoke(&mut other, &mut second, "LockFile", &[handle, 0, 0, 4, 0]), 1);
            assert_eq!(invoke(&mut other, &mut second, "UnlockFile", &[handle, 0, 0, 4, 0]), 1);
            drop(second);
            assert_eq!(invoke(&mut owner, &mut first, "LockFile", &[another_handle, 4, 0, 4, 0]), 1);
        }
    }

    #[test]
    fn file_mapping_writeback_survives_handle_close_and_publishes_only_modified_bytes() {
        for x64 in [false, true] {
            let mut image = win32_image(x64);
            let mut disk = disk();
            let file = open_file(&mut image, &mut disk, 0xc0000000);
            let mapping = call(&mut image, &mut disk, "CreateFileMappingW", &[file, 0, 4, 0, 0, 0]);
            assert_ne!(mapping, 0);
            assert_eq!(call(&mut image, &mut disk, "MapViewOfFile", &[mapping, 2, 0, 1, 0]), 0);
            assert_eq!(call(&mut image, &mut disk, "GetLastError", &[]), 1132);
            let base = call(&mut image, &mut disk, "MapViewOfFileEx", &[mapping, 2, 0, 0x10000, 0, 0x30000000]);
            assert_eq!(base, 0x30000000);
            assert_eq!(memory_read(&mut image, base, 4), b"xxxx");
            assert_eq!(call(&mut image, &mut disk, "CloseHandle", &[mapping]), 1);
            assert_eq!(call(&mut image, &mut disk, "CloseHandle", &[file]), 1);
            assert_eq!(disk.host.opens, 1);
            assert_eq!(call(&mut image, &mut disk, "MapViewOfFile", &[mapping, 2, 0, 0, 0]), 0);
            assert!(image.memory.write_virt(base + 16, b"map"));
            assert!(image.memory.write_virt(base + 4098, b"end"));
            assert_eq!(call(&mut image, &mut disk, "FlushViewOfFile", &[base + 8191, 2]), 0);
            disk.host.bytes[0x10004] = b'y';
            disk.host.fail_write = true;
            assert_eq!(call(&mut image, &mut disk, "FlushViewOfFile", &[base + 16, 1]), 0);
            assert_eq!(call(&mut image, &mut disk, "GetLastError", &[]), 1117);
            assert_eq!(&disk.host.bytes[0x10010..0x10013], b"xxx");
            disk.host.fail_write = false;
            assert_eq!(call(&mut image, &mut disk, "FlushViewOfFile", &[base + 16, 1]), 1);
            assert_eq!(&disk.host.bytes[0x10010..0x10013], b"map");
            assert_eq!(disk.host.bytes[0x10004], b'y');
            assert_eq!(&disk.host.bytes[0x11002..0x11005], b"xxx");
            assert_eq!(call(&mut image, &mut disk, "UnmapViewOfFile", &[base + 1]), 0);
            assert_eq!(call(&mut image, &mut disk, "UnmapViewOfFile", &[base]), 1);
            assert_eq!(&disk.host.bytes[0x11002..0x11005], b"end");
            assert!(!image.memory.probe_write(base, 1));
            assert_eq!(disk.host.opens, 0);
            assert_eq!(call(&mut image, &mut disk, "FlushFileBuffers", &[file]), 0);
            let file = open_file(&mut image, &mut disk, 0xc0000000);
            assert!(!disk.host.synced);
            assert_eq!(call(&mut image, &mut disk, "FlushFileBuffers", &[file]), 1);
            assert!(disk.host.synced);
        }
    }

    #[test]
    fn file_mapping_checks_rights_and_never_persists_copy_on_write() {
        for x64 in [false, true] {
            let mut image = win32_image(x64);
            let mut disk = disk();
            let file = open_file(&mut image, &mut disk, 0x80000000);
            assert_eq!(call(&mut image, &mut disk, "FlushFileBuffers", &[file]), 0);
            assert_eq!(call(&mut image, &mut disk, "CreateFileMappingA", &[file, 0, 4, 0, 0, 0]), 0);
            assert_eq!(disk.host.opens, 1);
            let mapping = call(&mut image, &mut disk, "CreateFileMappingA", &[file, 0, 2, 0, 0, 0]);
            assert_ne!(mapping, 0);
            assert_eq!(call(&mut image, &mut disk, "MapViewOfFile", &[mapping, 2, 0, 0, 0]), 0);
            let read_view = call(&mut image, &mut disk, "MapViewOfFile", &[mapping, 4, 0, 0, 16]);
            assert_ne!(read_view, 0);
            assert!(!image.memory.write_virt(read_view, b"!"));
            let output = image.thread.context.reg(X86Reg::Rsp) - 0x300;
            assert_eq!(call(&mut image, &mut disk, "VirtualProtect", &[read_view, 1, 4, output]), 0);
            assert_eq!(call(&mut image, &mut disk, "UnmapViewOfFile", &[read_view]), 1);
            let copy_view = call(&mut image, &mut disk, "MapViewOfFile", &[mapping, 1, 0, 0, 16]);
            assert!(image.memory.write_virt(copy_view, b"!"));
            assert_eq!(call(&mut image, &mut disk, "FlushViewOfFile", &[copy_view, 0]), 1);
            assert_eq!(call(&mut image, &mut disk, "UnmapViewOfFile", &[copy_view]), 1);
            assert_eq!(disk.host.bytes[0], b'x');
            assert_eq!(call(&mut image, &mut disk, "CloseHandle", &[mapping]), 1);
            assert_eq!(call(&mut image, &mut disk, "CloseHandle", &[file]), 1);
            assert_eq!(disk.host.opens, 0);
        }
    }
}
