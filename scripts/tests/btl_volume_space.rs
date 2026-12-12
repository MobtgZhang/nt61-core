mod volume_space_tests {
    use super::*;
    use arch::common::btl::{io::{IoHost, IoServices}, nt61::{VolumeAllocation, VolumeInformation}};

    struct Disk {
        calls: Vec<String>,
        total: u64,
    }

    impl IoHost for Disk {
        fn open_read(&mut self, path: &str) -> Result<(), u32> {
            assert_eq!(path, "C:\\file");
            Ok(())
        }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }

        fn file_volume_information(&mut self, _: Option<u64>) -> Result<VolumeInformation, u32> {
            Ok(VolumeInformation {
                label: "NT6".encode_utf16().collect(),
                serial: 0x1234_5678,
                max_component_length: 255,
                filesystem_flags: 14,
                filesystem_name: "NTFS",
            })
        }

        fn volume_allocation(&mut self, path: &str) -> Result<VolumeAllocation, u32> {
            self.calls.push(path.to_string());
            if !path.starts_with("C:\\") { return Err(0xc000_0034); }
            Ok(VolumeAllocation {
                bytes_per_sector: 512, sectors_per_cluster: 8, total_clusters: self.total, free_clusters: 27,
            })
        }
    }

    fn call(image: &mut GuestImage, disk: &mut IoServices<Disk>, name: &str, args: &[u64]) -> u64 {
        assert_eq!(win32_call_with_services(image, "kernel32.dll", name, args, disk), ImageRunResult::Yielded);
        image.thread.context.reg(X86Reg::Rax)
    }

    #[test]
    fn volume_information_accepts_owned_files_and_validates_optional_buffers() {
        for x64 in [false, true] {
            let mut image = win32_image(x64);
            let mut disk = IoServices::new(Disk { calls: Vec::new(), total: 83 });
            let path = image.thread.context.reg(X86Reg::Rsp) - 0x300;
            let out = path + 0x100;
            assert!(image.memory.write_virt(path, b"C:\\file\0"));
            let handle = call(&mut image, &mut disk, "CreateFileA", &[path, 0x8000_0000, 0, 0, 3, 0, 0]);
            let args = [handle, out, 8, out + 16, out + 20, out + 24, out + 28, 5];
            assert!(image.memory.write_virt(out, &[0x55; 40]));
            let mut short = args;
            short[7] = 4;
            assert_eq!(call(&mut image, &mut disk, "GetVolumeInformationByHandleW", &short), 0);
            assert_eq!(call(&mut image, &mut disk, "GetLastError", &[]), 234);
            assert_eq!(memory_read(&mut image, out, 40), [0x55; 40]);

            assert_eq!(call(&mut image, &mut disk, "GetVolumeInformationByHandleW", &args), 1);
            assert_eq!(memory_read(&mut image, out, 8), b"N\x00T\x006\x00\x00\x00");
            assert_eq!(memory_read(&mut image, out + 16, 12), [
                0x1234_5678u32.to_le_bytes(), 255u32.to_le_bytes(), 14u32.to_le_bytes(),
            ].concat());
            assert_eq!(memory_read(&mut image, out + 28, 10), b"N\x00T\x00F\x00S\x00\x00\x00");
            assert_eq!(call(&mut image, &mut disk, "GetVolumeInformationByHandleW",
                &[handle, 0, 0, 0, 0, 0, 0, 0]), 1);

            assert_eq!(call(&mut image, &mut disk, "CloseHandle", &[handle]), 1);
            assert_eq!(call(&mut image, &mut disk, "GetVolumeInformationByHandleW", &args), 0);
            assert_eq!(call(&mut image, &mut disk, "GetLastError", &[]), 6);
        }
    }

    #[test]
    fn volume_space_uses_guest_directory_and_real_geometry_without_partial_outputs() {
        for x64 in [false, true] {
            let mut image = win32_image(x64);
            let mut disk = IoServices::new(Disk { calls: Vec::new(), total: 83 });
            let root = image.thread.context.reg(X86Reg::Rsp) - 0x300;
            let output = root + 0x100;
            assert!(image.memory.write_virt(root, b"C:\\\0"));
            let args = [root, output, output + 4, output + 8, output + 12];
            assert_eq!(call(&mut image, &mut disk, "GetDiskFreeSpaceA", &args), 1);
            assert_eq!(memory_read(&mut image, output, 16), [8u32, 512, 27, 83].into_iter()
                .flat_map(u32::to_le_bytes).collect::<Vec<_>>());
            assert_eq!(disk.host.calls, ["C:\\"]);

            assert!(image.memory.write_virt(output, &[0xff; 16]));
            let mut bad_args = args;
            bad_args[4] = 1;
            assert_eq!(call(&mut image, &mut disk, "GetDiskFreeSpaceA", &bad_args), 0);
            assert_eq!(call(&mut image, &mut disk, "GetLastError", &[]), 998);
            assert_eq!(disk.host.calls.len(), 1);
            assert_eq!(memory_read(&mut image, output, 16), [0xff; 16]);

            let folder: Vec<_> = "C:\\目录\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
            assert!(image.memory.write_virt(root, &folder));
            disk.host.total = u64::from(u32::MAX) + 5;
            assert_eq!(call(&mut image, &mut disk, "GetDiskFreeSpaceExW", &[root, 0, output, output + 8]), 1);
            assert_eq!(memory_read(&mut image, output, 16), [disk.host.total * 4096, 27 * 4096].into_iter()
                .flat_map(u64::to_le_bytes).collect::<Vec<_>>());
            assert_eq!(disk.host.calls.last().unwrap(), "C:\\目录");

            assert!(image.memory.write_virt(root, b"D:\\\0"));
            assert_eq!(call(&mut image, &mut disk, "GetDiskFreeSpaceA", &args), 0);
            assert_eq!(call(&mut image, &mut disk, "GetLastError", &[]), 15);
            assert!(image.memory.write_virt(root, b"C:\\\0"));
            assert_eq!(call(&mut image, &mut disk, "GetDiskFreeSpaceA", &args), 0);
            assert_eq!(call(&mut image, &mut disk, "GetLastError", &[]), 534);
        }
    }
}
