use super::MmStatus;
use super::user_page_protection::Architecture;
use core::sync::atomic::{AtomicU64, Ordering};

#[cfg(target_arch = "x86_64")]
const ARCHITECTURE: Architecture = Architecture::X64;
#[cfg(target_arch = "aarch64")]
const ARCHITECTURE: Architecture = Architecture::Arm64;
#[cfg(target_arch = "riscv64")]
const ARCHITECTURE: Architecture = Architecture::Riscv64;
#[cfg(target_arch = "loongarch64")]
const ARCHITECTURE: Architecture = Architecture::Loong64;
#[cfg(target_arch = "mips64")]
const ARCHITECTURE: Architecture = Architecture::Mips64;

fn read_entry(table: u64, index: usize) -> Option<u64> {
    let mapped = crate::mm::vm::direct_map_phys(table, 4096).ok()?;
    let value = unsafe { (&*((mapped as *const AtomicU64).add(index))).load(Ordering::Acquire) };
    crate::mm::vm::direct_unmap_va(mapped, 4096);
    Some(value)
}

pub(super) fn empty_slot(root: u64, va: u64) -> bool {
    ARCHITECTURE.empty_slot(root, va, read_entry)
}

#[cfg(target_arch = "x86_64")]
pub(super) fn private_root_slot(system_root: u64, va: u64) -> bool {
    let index = ((va >> 39) & 511) as usize;
    index == 0 || (system_root != 0 && read_entry(system_root, index) == Some(0))
}

/// Protect existing user 4 KiB leaves in the architecture's native format.
/// The caller must serialize mapping/unmapping and retain the root/tables.
/// The complete range is checked before writes. Concurrent leaf changes fail
/// closed; a changed prefix is possible. Large pages, COW and guards require
/// their own MM machinery and are rejected rather than partially emulated.
pub fn protect_user_range(root_phys: u64, va: u64, size: u64, new_protect: u32) -> MmStatus {
    use super::user_mapping_available;
    use super::user_page_protection::protect_range;
    if size == 0 {
        return MmStatus::Ok;
    }
    if !user_mapping_available(va, size) {
        return MmStatus::InvalidAddress;
    }
    let success = protect_range(
        ARCHITECTURE,
        root_phys,
        va,
        size,
        new_protect,
        read_entry,
        |leaf, value| {
            let mapped = match crate::mm::vm::direct_map_phys(leaf.table, 4096) {
                Ok(mapped) => mapped,
                Err(_) => return false,
            };
            // SAFETY: a retained page-table page is mapped and the index is
            // below 512. Naturally aligned atomic replacement refuses a racing
            // mapping change instead of overwriting it or losing A/D state.
            let changed = unsafe {
                let entry = &*((mapped as *const AtomicU64).add(leaf.index));
                entry
                    .compare_exchange(leaf.value, value, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            };
            crate::mm::vm::direct_unmap_va(mapped, 4096);
            if changed {
                // Downgrades cannot return while a remote CPU can still use
                // stale write/user permissions; no lazy timeout is allowed.
                crate::ke::tlb_shootdown::invalidate_va_all_cpus_complete(leaf.va);
            }
            changed
        },
    );
    if success {
        MmStatus::Ok
    } else {
        MmStatus::InvalidAddress
    }
}
