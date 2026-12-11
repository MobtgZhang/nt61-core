mod volume_space_tests {
    use super::*;
    use arch::common::btl::{io::{IoHost, IoServices}, nt61::VolumeAllocation};

    struct Disk {
        calls: Vec<String>,
        total: u64,
    }

    impl IoHost for Disk {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { unreachable!() }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }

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
