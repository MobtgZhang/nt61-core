//! Initial user heap storage; allocator metadata belongs in user mode.

use crate::mm::vas;

#[cfg(target_arch = "riscv64")]
const HEAP_BASE: u64 = 0x0000_003F_C000_0000;
#[cfg(target_arch = "mips64")]
const HEAP_BASE: u64 = 0x0000_0000_7C00_0000;
#[cfg(not(any(target_arch = "riscv64", target_arch = "mips64")))]
const HEAP_BASE: u64 = 0x0000_7FFF_C000_0000;
const HEAP_SIZE: u64 = 0x0010_0000;

pub(crate) fn init_user_heap(root: u64) -> Option<u64> {
    if !vas::private_range_empty(root, HEAP_BASE, HEAP_SIZE) {
        return None;
    }
    let flags = vas::PTE_RW | vas::PTE_US | vas::PTE_NX;
    (vas::map_user_pages(root, HEAP_BASE, HEAP_SIZE, flags) == vas::MmStatus::Ok)
        .then_some(HEAP_BASE)
}

pub(crate) fn release_user_heap(root: u64) {
    let _ = vas::unmap_user_pages(root, HEAP_BASE, HEAP_SIZE);
}
