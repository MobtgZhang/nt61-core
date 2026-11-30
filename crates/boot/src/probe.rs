#![no_std]
#![no_main]

use core::ptr;
use nt61_arch::mips64el::boot::{
    efi::Pool,
    memory_map::{MemoryRange, RANGE_SIZE},
    write_virt_uart, KSEG0, LOW_RAM_END, PAGE,
};
use nt61_boot_types::boot_types::BootInfo;

#[global_allocator]
static ALLOCATOR: Pool = Pool;

static mut ZERO_FILL: u64 = 0;

#[no_mangle]
unsafe extern "C" fn probe_entry(handoff: *const BootInfo) -> ! {
    let handoff = &*handoff;
    if valid_handoff(handoff) && ptr::read_volatile(ptr::addr_of!(ZERO_FILL)) == 0 {
        write_virt_uart(b"NT61 MIPS64EL HANDOFF OK (probe, not NT kernel)\r\n");
    } else {
        write_virt_uart(b"NT61 MIPS64EL HANDOFF INVALID\r\n");
    }
    stop()
}

unsafe fn valid_handoff(info: &BootInfo) -> bool {
    if !info.is_valid()
        || info.memory_map == 0
        || info.memory_map_entries == 0
        || info.memory_descriptor_size as usize != RANGE_SIZE
        || info.memory_map_entries.checked_mul(RANGE_SIZE as u64)
            != Some(info.memory_map_size_bytes)
        || info.kernel_physical_base >= LOW_RAM_END
        || info.kernel_virtual_base != KSEG0 + info.kernel_physical_base
        || info.kernel_size == 0
        || info
            .kernel_physical_base
            .checked_add(info.kernel_size)
            .and_then(|end| end.checked_add(PAGE))
            != Some(info.kernel_stack_base)
    {
        return false;
    }
    let Some(stack_end) = info.kernel_stack_base.checked_add(info.kernel_stack_size) else {
        return false;
    };
    if info.kernel_stack_size == 0 || stack_end > LOW_RAM_END {
        return false;
    }
    let map = info.memory_map as *const MemoryRange;
    (0..info.memory_map_entries as usize).any(|index| {
        let range = ptr::read_unaligned(map.add(index));
        range.memory_type == 2
            && range.base_address <= info.kernel_physical_base
            && range
                .base_address
                .checked_add(range.length)
                .is_some_and(|end| end >= stack_end)
    })
}

fn stop() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    stop()
}
