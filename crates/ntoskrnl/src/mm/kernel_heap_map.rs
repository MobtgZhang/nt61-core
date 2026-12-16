//! Permanent supervisor aliases for the managed physical bank.
//!
//! Install these before the first process page root is copied. The mapping
//! never changes afterwards: global Rust allocations may outlive the process
//! which allocated them, and must not rely on that process's low identity map.
use crate::ke::sync::Spinlock;

#[cfg(target_arch = "riscv64")]
const BASE: u64 = 0xffff_ffd0_0000_0000; // canonical Sv39 supervisor address
#[cfg(target_arch = "mips64")]
const BASE: u64 = crate::arch::mips64el::paging::ram_alias(0);
#[cfg(not(any(target_arch = "riscv64", target_arch = "mips64")))]
const BASE: u64 = 0xffff_a000_0000_0000;
const CAPACITY: u64 = super::MAX_RAM_SPAN;
const PAGE: u64 = 4096;
const MAX_RANGES: usize = 256;

struct RamAliases {
    base: u64,
    count: usize,
    ranges: [(u64, u64); MAX_RANGES],
}

static ALIASES: Spinlock<RamAliases> = Spinlock::new(RamAliases {
    base: 0,
    count: 0,
    ranges: [(0, 0); MAX_RANGES],
});

/// Called once during MM initialization, before process creation or SMP.
/// Partial failure leaves the page backend disabled. Installed aliases do not
/// own their target frames; only the page-table pages remain reserved by MM.
pub(super) fn init(physical: u64, bytes: u64, ram: impl Iterator<Item = (u64, u64)>) -> bool {
    if bytes == 0
        || bytes > CAPACITY
        || physical % PAGE != 0
        || bytes % PAGE != 0
        || physical.checked_add(bytes).is_none()
    {
        return false;
    }
    let mut aliases = RamAliases {
        base: physical,
        count: 0,
        ranges: [(0, 0); MAX_RANGES],
    };
    for (start, end) in ram {
        let start = start.max(physical);
        let end = end.min(physical + bytes);
        if end <= start {
            continue;
        }
        if aliases.count == MAX_RANGES || start % PAGE != 0 || end % PAGE != 0 {
            return false;
        }
        aliases.ranges[aliases.count] = (start, end);
        aliases.count += 1;
    }
    aliases.ranges[..aliases.count].sort_unstable();
    let mut merged = 0;
    for index in 0..aliases.count {
        let (start, end) = aliases.ranges[index];
        if merged != 0 && start <= aliases.ranges[merged - 1].1 {
            aliases.ranges[merged - 1].1 = aliases.ranges[merged - 1].1.max(end);
        } else {
            aliases.ranges[merged] = (start, end);
            merged += 1;
        }
    }
    aliases.count = merged;
    #[cfg(target_arch = "aarch64")]
    for &(start, end) in &aliases.ranges[..aliases.count] {
        if !crate::arch::aarch64::paging::map_kernel_ram_alias(
            BASE + (start - physical),
            start,
            end - start,
            crate::mm::pte::PTE_P | crate::mm::pte::PTE_RW | crate::mm::pte::PTE_NX,
        ) {
            return false;
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "mips64")))]
    for &(start, end) in &aliases.ranges[..aliases.count] {
        for page in (start..end).step_by(PAGE as usize) {
            if !crate::arch::map_page(BASE + (page - physical), page, 0x8000_0000_0000_0003) {
                return false;
            }
        }
    }
    *ALIASES.lock() = aliases;
    true
}

/// Return a stable kernel pointer only for a completely mapped extent.
pub(super) fn address(physical: u64, bytes: u64) -> Option<u64> {
    let end = physical.checked_add(bytes)?;
    let aliases = ALIASES.lock();
    let ranges = &aliases.ranges[..aliases.count];
    let index = ranges
        .partition_point(|range| range.0 <= physical)
        .checked_sub(1)?;
    (ranges[index].1 >= end).then(|| {
        extent_address(
            aliases.base,
            ranges[index].1 - aliases.base,
            physical,
            bytes,
        )
    })?
}

fn extent_address(bank: u64, mapped: u64, physical: u64, bytes: u64) -> Option<u64> {
    let offset = physical.checked_sub(bank)?;
    if mapped == 0 || bytes == 0 || offset.checked_add(bytes)? > mapped {
        return None;
    }
    #[cfg(target_arch = "mips64")]
    return BASE.checked_add(physical);
    #[cfg(not(target_arch = "mips64"))]
    BASE.checked_add(offset)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_only_complete_owned_bank_extents() {
        let bank = 0x1_2000_0000;
        assert_eq!(extent_address(bank, 0x20_0000, bank, 0x20_0000), Some(BASE));
        assert_eq!(
            extent_address(bank, 0x20_0000, bank + 4096, 4096),
            Some(BASE + 4096)
        );
        for (mapped, physical, bytes) in [
            (0, bank, 4096),
            (4096, bank, 0),
            (4096, bank - 1, 1),
            (4096, bank, 4097),
            (4096, bank + 4096, 1),
            (4096, u64::MAX, 4096),
        ] {
            assert_eq!(extent_address(bank, mapped, physical, bytes), None);
        }
    }
}
