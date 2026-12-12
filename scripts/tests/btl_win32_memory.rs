// GlobalMemoryStatus operates on guest layouts, never host pointers or usize.
use arch::common::btl::nt61::MemoryStatus;

struct MemoryStatusServices {
    sample: Result<MemoryStatus, u32>,
    calls: usize,
}
impl GuestServices for MemoryStatusServices {
    fn memory_status(&mut self) -> Result<MemoryStatus, u32> {
        self.calls += 1;
        self.sample
    }
    fn call(&mut self, abi: arch::common::btl::abi::GuestAbi, service: Service,
            args: &[u64], memory: &mut dyn GuestMemory) -> ServiceResult {
        BasicServices.call(abi, service, args, memory)
    }
}
fn memory_services() -> MemoryStatusServices {
    MemoryStatusServices {
        sample: Ok(MemoryStatus { physical_total: 8 << 30, physical_available: 3 << 30,
                                  paging_total: 16 << 30, paging_available: 10 << 30 }),
        calls: 0,
    }
}
fn memory_output(image: &mut GuestImage, extended: bool) -> u64 {
    let output = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
    assert!(image.memory.write_virt(output, &[0xa5; 80]));
    if extended { assert!(image.memory.write_virt(output, &64u32.to_le_bytes())); }
    output
}
fn memory_read(image: &mut GuestImage, address: u64, length: usize) -> Vec<u8> {
    let mut bytes = vec![0; length];
    assert_eq!(image.memory.read_virt(address, &mut bytes), length);
    bytes
}
fn memory_u64(image: &mut GuestImage, address: u64) -> u64 {
    u64::from_le_bytes(memory_read(image, address, 8).try_into().unwrap())
}
fn memory_query(image: &mut GuestImage, extended: bool, output: u64,
                services: &mut dyn GuestServices) -> u64 {
    let name = if extended { "GlobalMemoryStatusEx" } else { "GlobalMemoryStatus" };
    assert_eq!(win32_call_with_services(image, "kernel32.dll", name, &[output], services), ImageRunResult::Yielded);
    image.thread.context.reg(X86Reg::Rax)
}

#[test]
fn memory_resource_notification_stays_signaled_until_memory_changes_in_both_abis() {
    const KERNEL: &str = "kernel32.dll";
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let output = memory_output(&mut image, false);
        let mut services = memory_services();
        let call = |image: &mut GuestImage, services: &mut MemoryStatusServices, name, args: &[u64]| {
            assert_eq!(win32_call_with_services(image, KERNEL, name, args, services), ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };
        let low = call(&mut image, &mut services, "CreateMemoryResourceNotification", &[0]);
        let high = call(&mut image, &mut services, "CreateMemoryResourceNotification", &[1]);
        assert_ne!(low, 0);
        assert_ne!(low, high);
        assert_eq!(call(&mut image, &mut services, "CreateMemoryResourceNotification", &[2]), 0);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 87);
        for _ in 0..2 {
            assert_eq!(call(&mut image, &mut services, "WaitForSingleObject", &[high, 0]), 0);
            assert_eq!(call(&mut image, &mut services, "WaitForSingleObject", &[low, 0]), 258);
        }
        let mut sample = services.sample.unwrap();
        sample.physical_available = 0;
        services.sample = Ok(sample);
        assert_eq!(call(&mut image, &mut services, "QueryMemoryResourceNotification", &[low, output]), 1);
        assert_eq!(win32_u32(&mut image, output), 1);
        assert_eq!(win32_u32(&mut image, output + 4), 0xa5a5_a5a5);
        assert_eq!(call(&mut image, &mut services, "WaitForSingleObject", &[high, 0]), 258);
        assert_eq!(call(&mut image, &mut services, "WaitForSingleObject", &[low, 0]), 0);
        let before = services.calls;
        assert_eq!(call(&mut image, &mut services, "QueryMemoryResourceNotification", &[low, 0]), 0);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 998);
        assert_eq!(services.calls, before);
        services.sample = Err(0xc000_0002);
        assert_eq!(call(&mut image, &mut services, "QueryMemoryResourceNotification", &[low, output]), 0);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 120);
        assert_eq!(win32_u32(&mut image, output), 1);
        assert_eq!(call(&mut image, &mut services, "CloseHandle", &[low]), 1);
        assert_eq!(call(&mut image, &mut services, "QueryMemoryResourceNotification", &[low, output]), 0);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 6);
    }
}

#[test]
fn win32_memory_status_layouts_saturate_legacy_x86_and_preserve_guards() {
    for x64 in [false, true] {
        for extended in [false, true] {
            let mut image = win32_image(x64);
            let output = memory_output(&mut image, extended);
            let mut services = memory_services();
            assert_eq!(memory_query(&mut image, extended, output, &mut services), extended as u64);
            assert_eq!(services.calls, 1);
            let width = if extended || x64 { 8 } else { 4 };
            let size = if extended { 64 } else { 8 + 6 * width };
            assert_eq!(win32_u32(&mut image, output), size as u32);
            assert_eq!(win32_u32(&mut image, output + 4), 62);
            for (index, expected) in [8u64 << 30, 3 << 30, 24 << 30, 13 << 30, 256 << 20].iter().enumerate() {
                let address = output + 8 + (index * width) as u64;
                let actual = if width == 4 { win32_u32(&mut image, address) as u64 } else { memory_u64(&mut image, address) };
                assert_eq!(actual, if width == 4 { (*expected).min(u32::MAX as u64) } else { *expected });
            }
            let available = if width == 4 { win32_u32(&mut image, output + 28) as u64 } else { memory_u64(&mut image, output + 48) };
            assert!(available > 0 && available < 256 << 20, "image/stack mappings consume the budget");
            if extended { assert_eq!(memory_u64(&mut image, output + 56), 0); }
            assert_eq!(memory_read(&mut image, output + size as u64, 80-size), vec![0xa5; 80-size]);
        }
    }
}

#[test]
fn win32_memory_status_large_samples_do_not_overflow_load_or_commit() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let output = memory_output(&mut image, true);
        let mut services = MemoryStatusServices {
            sample: Ok(MemoryStatus { physical_total: u64::MAX, physical_available: u64::MAX / 4,
                                      paging_total: u64::MAX, paging_available: u64::MAX }), calls: 0,
        };
        assert_eq!(memory_query(&mut image, true, output, &mut services), 1);
        assert_eq!(win32_u32(&mut image, output + 4), 75);
        assert_eq!(memory_u64(&mut image, output + 8), u64::MAX);
        assert_eq!(memory_u64(&mut image, output + 24), u64::MAX);
        assert_eq!(memory_u64(&mut image, output + 32), u64::MAX);
    }
}

#[test]
fn win32_memory_status_load_reports_empty_and_fully_available_physical_memory() {
    for x64 in [false, true] {
        for available in [0, 10] {
            let mut image = win32_image(x64);
            let output = memory_output(&mut image, true);
            let mut services = MemoryStatusServices {
                sample: Ok(MemoryStatus { physical_total: 10, physical_available: available,
                                          paging_total: 0, paging_available: 0 }), calls: 0,
            };
            assert_eq!(memory_query(&mut image, true, output, &mut services), 1);
            assert_eq!(win32_u32(&mut image, output + 4), if available == 0 { 100 } else { 0 });
            assert_eq!(memory_u64(&mut image, output + 24), 10);
            assert_eq!(memory_u64(&mut image, output + 32), available);
        }
    }
}

#[test]
fn win32_memory_status_invalid_samples_and_host_errors_preserve_output() {
    let samples = [Err(0xc0000002),
        Ok(MemoryStatus { physical_total: 0, physical_available: 0, paging_total: 0, paging_available: 0 }),
        Ok(MemoryStatus { physical_total: 100, physical_available: 101, paging_total: 0, paging_available: 0 }),
        Ok(MemoryStatus { physical_total: 100, physical_available: 50, paging_total: 3, paging_available: 4 })];
    for x64 in [false, true] {
        for extended in [false, true] {
            for sample in samples {
                let mut image = win32_image(x64);
                let output = memory_output(&mut image, extended);
                let before = memory_read(&mut image, output, 80);
                let mut services = MemoryStatusServices { sample, calls: 0 };
                assert_eq!(memory_query(&mut image, extended, output, &mut services), 0);
                assert_eq!(memory_read(&mut image, output, 80), before);
                assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 120);
            }
        }
    }
}

#[test]
fn win32_memory_status_ex_requires_exact_length_before_querying_host() {
    for x64 in [false, true] {
        for length in [0u32, 32, 56, 63, 65, u32::MAX] {
            let mut image = win32_image(x64);
            let output = memory_output(&mut image, true);
            assert!(image.memory.write_virt(output, &length.to_le_bytes()));
            let before = memory_read(&mut image, output, 80);
            let mut services = memory_services();
            assert_eq!(memory_query(&mut image, true, output, &mut services), 0);
            assert_eq!(services.calls, 0);
            assert_eq!(memory_read(&mut image, output, 80), before);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 87);
        }
    }
}

#[test]
fn win32_memory_status_requires_entire_writable_buffer() {
    for x64 in [false, true] {
        for extended in [false, true] {
            let mut image = win32_image(x64);
            let mut services = memory_services();
            assert_eq!(memory_query(&mut image, extended, 0, &mut services), 0);
            assert_eq!(services.calls, 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);
            let page = win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[0, 4096, 0x3000, 4]);
            assert_ne!(page, 0);
            let output = page + 4096 - 16;
            assert!(image.memory.write_virt(output, &[0xa5; 16]));
            assert_eq!(memory_query(&mut image, extended, output, &mut services), 0);
            assert_eq!(services.calls, 0);
            assert_eq!(memory_read(&mut image, output, 16), vec![0xa5; 16]);
            let old = image.thread.context.reg(X86Reg::Rsp) - 0x100;
            assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualProtect", &[page, 4096, 2, old]), 1);
            assert_eq!(memory_query(&mut image, extended, page, &mut services), 0);
            assert_eq!(services.calls, 0);
        }
    }
}

#[test]
fn win32_memory_status_virtual_budget_tracks_reservations_and_release() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let output = memory_output(&mut image, true);
        let mut services = memory_services();
        assert_eq!(memory_query(&mut image, true, output, &mut services), 1);
        let available = memory_u64(&mut image, output + 48);
        // Reserved and decommitted guest pages still consume backing/VA budget.
        let page = win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[0, 8192, 0x2000, 4]);
        assert_ne!(page, 0);
        assert_eq!(memory_query(&mut image, true, output, &mut services), 1);
        assert_eq!(memory_u64(&mut image, output + 48), available - 8192);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualFree", &[page, 0, 0x8000]), 1);
        assert_eq!(memory_query(&mut image, true, output, &mut services), 1);
        assert_eq!(memory_u64(&mut image, output + 48), available);
        // Allocation must enforce the same limit reported by the query.
        let chunk = 64 << 20;
        assert_eq!(available / chunk, 3);
        for index in 1..=3 {
            assert_ne!(win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[0, chunk, 0x2000, 4]), 0);
            assert_eq!(memory_query(&mut image, true, output, &mut services), 1);
            assert_eq!(memory_u64(&mut image, output + 48), available - index * chunk);
        }
        assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[0, chunk, 0x2000, 4]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 8);
    }
}

#[test]
fn win32_memory_status_default_services_fail_and_success_preserves_last_error() {
    use arch::common::btl::io::{IoHost, IoServices};
    struct Host;
    impl IoHost for Host {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { Err(0xc0000002) }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { Err(0xc0000002) }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { Err(0xc0000002) }
    }
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let output = memory_output(&mut image, true);
        let before = memory_read(&mut image, output, 80);
        assert_eq!(memory_query(&mut image, true, output, &mut BasicServices), 0);
        assert_eq!(memory_read(&mut image, output, 80), before);
        assert_eq!(memory_query(&mut image, true, output, &mut IoServices::new(Host)), 0);
        assert_eq!(memory_read(&mut image, output, 80), before);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x12345678]), 0);
        assert_eq!(memory_query(&mut image, true, output, &mut memory_services()), 1);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x12345678);
    }
}

#[test]
fn win32_virtual_alloc_zero_length_cannot_create_a_region_from_address_padding() {
    for x64 in [false, true] {
        for kind in [0x2000, 0x3000] {
            let mut image = win32_image(x64);
            // The address rounds down by 4097 bytes. That prefix must never
            // turn an empty request into a successful one-page allocation.
            assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[0x33001001, 0, kind, 4]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 87);
            assert!(!image.memory.probe_write(0x33000000, 1));
            let p = win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[0x33000000, 8192, 0x2000, 4]);
            assert_eq!(p, 0x33000000, "failed zero-size request must not reserve the address");
            assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[p + 1, 0, 0x1000, 4]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 87);
            assert!(!image.memory.probe_write(p, 1), "zero-size commit cannot change page state");
        }
    }
}

#[test]
fn win32_private_virtual_memory_rejects_copy_on_write_without_mutating_state() {
    for x64 in [false, true] {
        for cow in [8, 0x80] {
            let mut image = win32_image(x64);
            let fixed = 0x34000000;
            assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[fixed, 4096, 0x3000, cow]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 87);
            let p = win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[fixed, 4096, 0x3000, 4]);
            assert_eq!(p, fixed);
            assert!(image.memory.write_virt(p, b"preserved"));
            let old = image.thread.context.reg(X86Reg::Rsp) - 0x100;
            assert!(image.memory.write_virt(old, &0xdeadbeefu32.to_le_bytes()));
            assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualProtect", &[p, 4096, cow, old]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 87);
            assert_eq!(win32_u32(&mut image, old), 0xdeadbeef, "failed protect cannot publish old permissions");
            assert_eq!(memory_read(&mut image, p, 9), b"preserved");
            assert!(image.memory.write_virt(p, b"writable"));
            assert_eq!(win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x12345678]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualProtect", &[p, 4096, 2, old]), 1);
            assert_eq!(win32_u32(&mut image, old), 4, "failed COW request must leave the old protection intact");
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x12345678);
            assert!(!image.memory.write_virt(p, b"denied"));
        }
    }
}
