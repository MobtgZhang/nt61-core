use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

pub const ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;
pub const USER_LIMIT: u64 = 1 << 40;
pub const KSEG0: u64 = 0xffff_ffff_8000_0000;
pub const XKSEG: u64 = 0xc000_0000_0000_0000;
const XKPHYS_CACHED: u64 = 0x9800_0000_0000_0000;
const NX: u64 = 1 << 63;
const PRESENT: u64 = 1;
const WRITE: u64 = 2;
const USER: u64 = 4;
const UNCACHED: u64 = 16;
const IMAGE_ZERO: u64 = USER | (1 << 9);
const SHIFTS: [u32; 4] = [39, 30, 21, 12];

#[repr(C, align(4096))]
struct BootRoot([u64; 512]);

static mut BOOT_ROOT: BootRoot = BootRoot([0; 512]);
static ROOT_PFN: [AtomicU64; super::smp::MAX_CPUS] =
    [const { AtomicU64::new(0) }; super::smp::MAX_CPUS];

pub const fn ram_alias(pa: u64) -> u64 {
    XKPHYS_CACHED | pa
}

pub const fn io_alias(pa: u64) -> u64 {
    0x9000_0000_0000_0000 | pa
}

pub fn direct_phys(va: u64) -> Option<u64> {
    match va {
        KSEG0..=0xffff_ffff_bfff_ffff => Some(va & 0x1fff_ffff),
        0x8000_0000_0000_0000..=0xbfff_ffff_ffff_ffff => Some(va & 0x07ff_ffff_ffff_ffff),
        _ => None,
    }
}

fn virtual_key(va: u64) -> Option<u64> {
    if va < USER_LIMIT {
        Some(va)
    } else if (XKSEG..XKSEG + USER_LIMIT).contains(&va) {
        Some((va - XKSEG) | (1 << 47))
    } else {
        None
    }
}

pub fn init() {
    let physical =
        direct_phys(core::ptr::addr_of!(BOOT_ROOT) as u64).expect("MIPS boot root in KSEG0");
    let _ = ROOT_PFN[0].compare_exchange(0, physical >> 12, Ordering::Release, Ordering::Relaxed);
}

pub fn set_secondary_root(cpu: usize, root_pfn: u64) {
    ROOT_PFN[cpu].store(root_pfn, Ordering::Release);
}

struct IrqGuard(bool);

impl IrqGuard {
    fn new() -> Self {
        let enabled = super::interrupts_enabled();
        crate::arch::disable_interrupts();
        Self(enabled)
    }
}

impl Drop for IrqGuard {
    fn drop(&mut self) {
        if self.0 {
            crate::arch::enable_interrupts();
        }
    }
}

fn allocate_table() -> Option<u64> {
    let physical = if crate::mm::pfn::frame_sync_is_initialized() {
        crate::mm::pfn::allocate_pfn()? << 12
    } else {
        crate::mm::frame::allocate_frame()?
    };
    unsafe { (ram_alias(physical) as *mut u8).write_bytes(0, 4096) };
    Some(physical)
}

fn free_table(physical: u64) {
    if crate::mm::pfn::frame_sync_is_initialized() {
        crate::mm::pfn::free_pfn(physical >> 12);
    } else {
        crate::mm::frame::free_frame(physical);
    }
}

fn table_slot(physical: u64, index: usize) -> &'static AtomicU64 {
    unsafe { &*(ram_alias(physical) as *const AtomicU64).add(index) }
}

pub fn clone_system_root(physical: u64) -> Option<u64> {
    let destination = allocate_table()?;
    if clone_tables(physical, destination, 4) {
        Some(destination)
    } else {
        release_private_tables(destination, 4);
        None
    }
}

fn clone_tables(source: u64, destination: u64, level: u8) -> bool {
    for index in 0..512 {
        let entry = table_slot(source, index).load(Ordering::Acquire);
        if entry == 0 || (level == 1 && entry & USER != 0) {
            continue;
        }
        if level == 1 || (level == 4 && index >= 256) {
            table_slot(destination, index).store(entry, Ordering::Release);
        } else {
            let Some(next) = allocate_table() else {
                return false;
            };
            table_slot(destination, index).store(next | PRESENT, Ordering::Release);
            if !clone_tables(entry & ADDRESS_MASK, next, level - 1) {
                return false;
            }
        }
    }
    true
}

fn release_private_tables(physical: u64, level: u8) {
    if level > 1 {
        for index in 0..if level == 4 { 256 } else { 512 } {
            let next = table_slot(physical, index).load(Ordering::Acquire) & ADDRESS_MASK;
            if next != 0 {
                release_private_tables(next, level - 1);
            }
        }
    }
    free_table(physical);
}

fn leaf_slot(root_pfn: u64, va: u64, create: bool) -> Option<&'static AtomicU64> {
    let key = virtual_key(va)?;
    let mut table = root_pfn << 12;
    if table == 0 {
        return None;
    }
    for shift in SHIFTS {
        let slot = table_slot(table, ((key >> shift) & 511) as usize);
        if shift == 12 {
            return Some(slot);
        }
        let entry = slot.load(Ordering::Acquire);
        table = if entry != 0 {
            entry & ADDRESS_MASK
        } else if create {
            let physical = allocate_table()?;
            match slot.compare_exchange(0, physical | PRESENT, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => physical,
                Err(winner) => {
                    free_table(physical);
                    winner & ADDRESS_MASK
                }
            }
        } else {
            return None;
        };
    }
    None
}

fn leaf_in(root_pfn: u64, va: u64) -> Option<u64> {
    let entry = leaf_slot(root_pfn, va, false)?.load(Ordering::Acquire);
    (entry & PRESENT != 0).then_some(entry)
}

pub fn leaf_entry(va: u64) -> Option<u64> {
    leaf_in(read_page_root_pfn(), va)
}

pub fn translate_virt(va: u64) -> Option<u64> {
    direct_phys(va).or_else(|| Some((leaf_entry(va)? & ADDRESS_MASK) | (va & 4095)))
}

pub fn page_is_mapped_in_root(root_pfn: u64, va: u64) -> bool {
    direct_phys(va).is_some() || leaf_in(root_pfn, va).is_some()
}

pub fn page_user_accessible(entry: u64, write: bool) -> bool {
    entry & (PRESENT | USER) == (PRESENT | USER) && (!write || entry & WRITE != 0)
}

pub fn read_page_root_pfn() -> u64 {
    ROOT_PFN[super::smp::current_cpu()].load(Ordering::Acquire)
}

pub fn load_page_root(root_pfn: u64) {
    let _guard = IrqGuard::new();
    if ROOT_PFN[super::smp::current_cpu()].swap(root_pfn, Ordering::AcqRel) != root_pfn {
        flush_tlb_inner();
    }
}

fn install(root_pfn: u64, va: u64, pa: u64, flags: u64, replace: bool) -> Option<bool> {
    if va & 4095 != 0 || pa & !ADDRESS_MASK != 0 || (flags & USER != 0 && va >= USER_LIMIT) {
        return None;
    }
    let _guard = IrqGuard::new();
    let slot = leaf_slot(root_pfn, va, true)?;
    let entry = pa | PRESENT | (flags & (WRITE | USER | UNCACHED | NX));
    let previous = if replace {
        slot.swap(entry, Ordering::AcqRel)
    } else if slot
        .compare_exchange(0, entry, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        0
    } else {
        return Some(false);
    };
    if root_pfn == read_page_root_pfn() && previous != 0 {
        invalidate_tlb_inner(va);
    }
    Some(true)
}

pub fn map_page_in_root(root_pfn: u64, va: u64, pa: u64, flags: u64) -> bool {
    install(root_pfn, va, pa, flags, true) == Some(true)
}

pub fn map_page(va: u64, pa: u64, flags: u64) -> bool {
    map_page_in_root(read_page_root_pfn(), va, pa, flags)
}

pub fn reserve_image_zero(root_pfn: u64, va: u64) -> bool {
    if va & 4095 != 0 || va >= USER_LIMIT {
        return false;
    }
    let _guard = IrqGuard::new();
    let Some(slot) = leaf_slot(root_pfn, va, true) else {
        return false;
    };
    slot.compare_exchange(0, IMAGE_ZERO, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

pub fn commit_image_zero(va: u64) -> bool {
    let _guard = IrqGuard::new();
    let Some(slot) = leaf_slot(read_page_root_pfn(), va, false) else {
        return false;
    };
    let entry = slot.load(Ordering::Acquire);
    if entry != IMAGE_ZERO {
        return entry & (PRESENT | USER) == PRESENT | USER;
    }
    let Some(pfn) = crate::mm::pfn::allocate_pfn() else {
        super::serial::write_string_always(
            "[MIPS64EL] no free physical pages for image demand-zero fault\r\n",
        );
        return false;
    };
    let physical = pfn << 12;
    unsafe {
        (ram_alias(physical) as *mut u8).write_bytes(0, 4096);
    }
    match slot.compare_exchange(
        IMAGE_ZERO,
        physical | PRESENT | USER | WRITE | NX,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => true,
        Err(winner) => {
            crate::mm::pfn::free_pfn(pfn);
            winner & (PRESENT | USER) == PRESENT | USER
        }
    }
}

pub fn unmap_page_in_root(root_pfn: u64, va: u64, user_only: bool) -> Option<u64> {
    let _guard = IrqGuard::new();
    let slot = leaf_slot(root_pfn, va, false)?;
    let entry = slot
        .try_update(Ordering::AcqRel, Ordering::Acquire, |entry| {
            (entry == IMAGE_ZERO || entry & PRESENT != 0 && (!user_only || entry & USER != 0))
                .then_some(0)
        })
        .ok()?;
    if entry == IMAGE_ZERO {
        return None;
    }
    if root_pfn == read_page_root_pfn() {
        invalidate_tlb_inner(va);
    }
    Some(entry & ADDRESS_MASK)
}

pub fn unmap_page(va: u64) -> Option<u64> {
    unmap_page_in_root(read_page_root_pfn(), va, false)
}

pub fn identity_map_region(pa: u64, size: u64) -> bool {
    let Some(end) = pa
        .checked_add(size)
        .and_then(|end| end.checked_next_multiple_of(4096))
    else {
        return false;
    };
    (pa & !4095..end).step_by(4096).all(|page| {
        leaf_entry(page).is_some_and(|entry| entry & (ADDRESS_MASK | USER | WRITE) == page | WRITE)
            || (leaf_entry(page).is_none() && map_page(page, page, NX | WRITE))
    })
}

pub fn fault_root() -> u64 {
    read_page_root_pfn() << 12
}

pub fn fault_leaf(va: u64) -> u64 {
    leaf_entry(va).unwrap_or(0)
}

pub fn fault_install_page(va: u64, pa: u64, flags: u64) -> Option<bool> {
    install(read_page_root_pfn(), va, pa, flags, false)
}

pub fn fault_update_leaf(va: u64, expected: u64, updated: u64) -> bool {
    expected == updated && leaf_entry(va) == Some(expected)
}

pub fn flush_tlb() {
    let _guard = IrqGuard::new();
    flush_tlb_inner();
}

fn flush_tlb_inner() {
    let config: u32;
    unsafe { asm!("mfc0 {config}, $16, 1", config = out(reg) config, options(nomem, nostack)) };
    for index in 0..=config >> 25 & 63 {
        remove_entry(index);
    }
}

fn remove_entry(index: u32) {
    let unique = KSEG0 + (u64::from(index) << 13);
    unsafe {
        asm!("mtc0 {index}, $0", "dmtc0 {unique}, $10", "dmtc0 $0, $2", "dmtc0 $0, $3",
             "mtc0 $0, $5", "ehb", "tlbwi", "ehb",
             index = in(reg) index, unique = in(reg) unique, options(nostack));
    }
}

fn probe(pair: u64) -> i32 {
    let index: i32;
    unsafe {
        asm!("dmtc0 {pair}, $10", "ehb", "tlbp", "ehb", "mfc0 {index}, $0",
             pair = in(reg) pair, index = out(reg) index, options(nostack));
    }
    index
}

fn invalidate_tlb_inner(va: u64) {
    if virtual_key(va).is_some() {
        let index = probe(va & !8191);
        if index >= 0 {
            remove_entry(index as u32);
        }
    }
}

pub fn invalidate_tlb(va: u64) {
    let _guard = IrqGuard::new();
    invalidate_tlb_inner(va);
}

fn entry_lo(entry: u64) -> u64 {
    let cache = if entry & UNCACHED == 0 { 3 } else { 2 };
    let dirty = if entry & WRITE != 0 { 4 } else { 0 };
    let execute_inhibit = (entry & NX) >> 1;
    ((entry & ADDRESS_MASK) >> 6) | (cache << 3) | dirty | 2 | execute_inhibit
}

pub fn refill(va: u64, user: bool, write: bool, execute: bool) -> bool {
    let allows = |entry: &u64| !user || entry & USER != 0;
    let Some(entry) = leaf_entry(va).filter(allows) else {
        return false;
    };
    if (write && entry & WRITE == 0) || (execute && entry & NX != 0) {
        return false;
    }
    let pair = va & !8191;
    let even = leaf_entry(pair).filter(allows).map_or(0, entry_lo);
    let odd = leaf_entry(pair + 4096).filter(allows).map_or(0, entry_lo);
    let index = probe(pair);
    unsafe {
        asm!("dmtc0 {even}, $2", "dmtc0 {odd}, $3", "mtc0 $0, $5", "ehb",
             even = in(reg) even, odd = in(reg) odd, options(nostack));
        if index < 0 {
            asm!("tlbwr", "ehb", options(nostack));
        } else {
            asm!("tlbwi", "ehb", options(nostack));
        }
    }
    true
}
