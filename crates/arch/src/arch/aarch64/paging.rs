//! aarch64 paging
//
//! AArch64 4-KiB granule 4-level page table (L0..L3). The L0 table
//! is the root pointed at by `TTBR1_EL1` for the kernel half and
//! `TTBR0_EL1` for the user half.
//
//! # Table walk
//!
//! The original implementation obtained the L0..L3 entries via the
//! NT 6.1 self-map windows (`PXE_BASE`, `PPE_BASE`, …) defined in
//! `mm::vas`. That works on x86_64 because `MmSystemAddressSpace::init`
//! installs a recursive self-map into `PML4[0x1ED]`. The aarch64
//! equivalent (a 4-level recursive walk that ends at the page-root
//! page itself) is *not* installed: `mm::vas::init` is a no-op on
//! non-x86_64 architectures, and `PXE_BASE`/`PPE_BASE`/... therefore
//! resolve to high kernel VAs that have no translation tables
//! behind them. Dereferencing them from `map_page` causes a
//! synchronous data abort (ESR=0x25 / "Translation fault, zeroth
//! level") at the FAR value `0xFFFFF6FB7DBED000` — exactly the
//! `PXE_BASE + 0x1ED * 8`.
//
//! To get around this, `map_page` / `unmap_page` / `translate_virt`
//! here walk the kernel's translation tables by *physical address* —
//! they read the root PA from the non-zero `TTBR1_EL1` or
//! `TTBR0_EL1` value (the root page is identity-mapped at PA by
//! the boot stub) and follow each intermediate table PA through the
//! descriptor bits. The leaf write/install still uses the
//! `arch::aarch64::paging::PTE` layout so the format is identical
//! to x86_64's.
//!
//! `load_page_root` writes the supplied PFN to `TTBR1_EL1`.

use core::arch::asm;
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::mm::pte::pfn_to_phys;

pub const PAGE_SIZE: u64 = 4096;
pub const PAGE_SHIFT: u64 = 12;
pub const PAGE_MASK: u64 = !(PAGE_SIZE - 1);

pub type VirtAddr = u64;
pub type PhysAddr = u64;

pub struct PageTableEntry {
    pub value: u64,
}
impl PageTableEntry {
    pub const fn empty() -> Self {
        Self { value: 0 }
    }
    pub fn present(&self) -> bool {
        (self.value & 1) != 0
    }
    pub fn writable(&self) -> bool {
        (self.value & 2) != 0
    }
    pub fn user(&self) -> bool {
        (self.value & 4) != 0
    }
    pub fn frame(&self) -> u64 {
        self.value & 0x000F_FFFF_FFFF_F000
    }
    pub fn set(&mut self, addr: u64, flags: u64) {
        self.value = (addr & 0x000F_FFFF_FFFF_F000) | (flags & 0xFFF);
    }
}

/// AArch64 L0..L3 table descriptor / page descriptor encoding.
///
/// * Page descriptor: bits[1:0] = 0b11, bits[54:2] = physical address.
/// * Table descriptor: bits[1:0] = 0b11, bits[47:12] = next table
///   address (a block descriptor is 0b01 for 4 KiB pages).
#[path = "leaf_descriptor.rs"]
mod leaf_descriptor;

fn make_page_desc(pa: u64, pte_flags: u64) -> u64 {
    leaf_descriptor::encode(pa, pte_flags)
}

fn is_valid_page(e: u64) -> bool {
    (e & 0x3) == 0x1 || (e & 0x3) == 0x3
}

/// Ensure a newly installed descriptor (intermediate table or leaf
/// PTE) is visible to subsequent MMU walks. The TLB caches intermediate
/// descriptors as well as leaf entries; after writing a new one we must
/// issue DSB, TLB invalidation, and ISB before the mapping can be
/// relied upon by any address translation.
#[inline]
fn sync_new_page_table() {
    unsafe {
        asm!("dsb ish", options(nostack));
        asm!("dsb ishst", "tlbi vmalle1", options(nostack));
        asm!("isb", options(nostack));
    }
}

/// Static, pre-mapped page-table frames. The kernel image already has
/// translations for these bytes, so installing a new L1/L2/L3 must
/// never allocate another page-table frame to map its own storage.
const SPARE_PAGE_TABLE_COUNT: usize = 1024;
const SPARE_PAGE_TABLE_ENTRIES: usize = 512;
#[repr(C, align(4096))]
struct SparePageTables([u64; SPARE_PAGE_TABLE_COUNT * SPARE_PAGE_TABLE_ENTRIES]);

static mut SPARE_PAGE_TABLES: SparePageTables =
    SparePageTables([0; SPARE_PAGE_TABLE_COUNT * SPARE_PAGE_TABLE_ENTRIES]);
static SPARE_PAGE_TABLE_INDEX: AtomicUsize = AtomicUsize::new(0);

#[repr(C, align(4096))]
struct CrossRootScratchPage([u64; 512]);

static mut CROSS_ROOT_SCRATCH: CrossRootScratchPage = CrossRootScratchPage([0; 512]);

/// Virtual address of the leaf PTE that maps `CROSS_ROOT_SCRATCH`.
///
/// Cross-root table edits remap this scratch page repeatedly.  Walking the
/// active root for every remap can fault when one of the *current* root's
/// dynamically allocated page-table pages is not identity-mapped.  Caching
/// the leaf PTE once keeps the hot path independent of that identity map.
static CROSS_ROOT_SCRATCH_PTE: AtomicUsize = AtomicUsize::new(0);

/// Report the physical extent occupied by the preallocated page tables.
/// The PFN database reserves this extent immediately after it is seeded so
/// `alloc_zeroed_page` can never zero a live page-table frame.
pub fn static_page_table_range() -> Option<(u64, u64)> {
    let start_va = ptr::addr_of!(SPARE_PAGE_TABLES) as u64;
    let end_va = start_va + (SPARE_PAGE_TABLE_COUNT * SPARE_PAGE_TABLE_ENTRIES * 8) as u64;
    let start_pa = translate_virt(start_va)? & !0xFFF;
    let last_pa = translate_virt(end_va - 1)? & !0xFFF;
    Some((start_pa, last_pa + PAGE_SIZE - start_pa))
}

pub fn cross_root_scratch_range() -> Option<(u64, u64)> {
    let start_va = ptr::addr_of!(CROSS_ROOT_SCRATCH) as u64;
    Some((start_va, 4096))
}

/// Map the live kernel image into an arbitrary root before a context switch.
///
/// Process roots inherit the system mappings, but the root-switch path needs
/// a guaranteed complete view of ntoskrnl code and data.  Mapping the image
/// range explicitly avoids silent faults on pages that happen to live in a
/// page-table page which is not identity-mapped in the destination root.
fn map_kernel_image_into_root(root_pfn: u64) {
    let (mut image_base, mut image_size) = crate::arch::kernel_image_range();
    let code_page = (map_kernel_image_into_root as *const () as u64) & PAGE_MASK;
    let code_visible = image_base != 0
        && code_page >= image_base
        && code_page < image_base.saturating_add(image_size);
    if !code_visible {
        // EDK2 relocates AArch64 loaders, while the LoadedImage protocol can
        // still report the PE preferred base.  The switch path only needs the
        // live image's code and static data, so map a deterministic window
        // around the executing function when the supplied range is invalid.
        image_base = code_page & !0x00FF_FFFF;
        image_size = 0x0100_0000;
    }
    if image_base == 0 || image_size == 0 {
        crate::hal::serial::write_string_always("[TTBR] kernel image range missing\r\n");
        return;
    }
    crate::hal::serial::write_string_always("[TTBR] kernel image map begin base=0x");
    crate::hal::serial::write_hex_u64_always(image_base);
    crate::hal::serial::write_string_always(" size=0x");
    crate::hal::serial::write_hex_u64_always(image_size);
    crate::hal::serial::write_string_always("\r\n");
    let start = image_base & PAGE_MASK;
    let end = (image_base.checked_add(image_size).unwrap_or(start))
        .next_multiple_of(PAGE_SIZE);
    let mut page = start;
    while page < end {
        let Some(physical) = translate_virt(page) else {
            page = page.saturating_add(PAGE_SIZE);
            continue;
        };
        if !unsafe { map_page_in_root_raw(
            root_pfn,
            page,
            physical,
            super::paging_enhanced::flags::KERNEL_CODE,
        ) } {
            crate::hal::serial::write_string_always("[TTBR] kernel image map failed at 0x");
            crate::hal::serial::write_hex_u64_always(page);
            crate::hal::serial::write_string_always("\r\n");
            return;
        }
        page = page.saturating_add(PAGE_SIZE);
    }
    crate::hal::serial::write_string_always("[TTBR] kernel image map done\r\n");
}

/// Map the cross-root scratch page to `pa` in the active root.
///
/// The scratch page is used as an alias for page-table pages belonging to a
/// different root.  Its PTE is cached after the first successful walk so the
/// cross-root writer never needs to walk the active root again.
fn map_cross_root_scratch(pa: u64) -> bool {
    let va = ptr::addr_of!(CROSS_ROOT_SCRATCH) as u64;
    let desc = make_page_desc(pa, 0x40C);
    let cached_pte = CROSS_ROOT_SCRATCH_PTE.load(Ordering::Acquire) as *mut u64;
    if !cached_pte.is_null() {
        unsafe {
            core::ptr::write_volatile(cached_pte, desc);
            asm!("dsb ishst", options(nostack));
            asm!("tlbi vae1is, {}", in(reg) (va >> 12) & 0x0000_0FFF_FFFF_FFFF, options(nostack));
            asm!("dsb ish", options(nostack));
            asm!("isb", options(nostack));
        }
        return true;
    }

    let pte = unsafe { leaf_pte_ptr_for(va) };
    if pte.is_null() {
        return false;
    }
    CROSS_ROOT_SCRATCH_PTE.store(pte as usize, Ordering::Release);
    unsafe {
        core::ptr::write_volatile(pte, desc);
        asm!("dsb ishst", options(nostack));
        asm!("tlbi vae1is, {}", in(reg) (va >> 12) & 0x0000_0FFF_FFFF_FFFF, options(nostack));
        asm!("dsb ish", options(nostack));
        asm!("isb", options(nostack));
    }
    true
}

fn alloc_page_table_frame() -> Option<(u64, u64)> {
    let index = SPARE_PAGE_TABLE_INDEX.fetch_add(1, Ordering::Relaxed);
    if index >= SPARE_PAGE_TABLE_COUNT {
        crate::hal::serial::write_string_always("K:a64-page-table-reserve-exhausted\r\n");
        return None;
    }
    let va = unsafe {
        ptr::addr_of!(SPARE_PAGE_TABLES)
            .cast::<SparePageTables>()
            .cast::<u64>()
            .add(index * SPARE_PAGE_TABLE_ENTRIES) as u64
    };
    let Some(pa) = translate_virt(va) else {
        crate::hal::serial::write_string_always("K:a64-page-table-reserve-unmapped\r\n");
        return None;
    };
    let pa = pa & !0xFFF;
    unsafe {
        ptr::write_bytes(va as *mut u8, 0, 4096);
    }
    Some((va, pa))
}

/// Address (PA) of the active root translation table. The page root
/// itself is left identity-mapped by the boot stub (the root page is
/// allocated from physical memory whose PA == VA mapping is preserved
/// across `ExitBootServices`), so we can dereference it directly
/// without going through any translation.
///
/// On EDK2 / QEMU virt the boot stub typically installs a single
/// page table into TTBR0_EL1 and zeroes TTBR1_EL1 (the kernel
/// half). We honour whichever one is non-zero.
#[inline]
pub fn current_l0_phys() -> u64 {
    let ttbr1: u64;
    let ttbr0: u64;
    unsafe {
        asm!("mrs {}, TTBR1_EL1", out(reg) ttbr1, options(nostack));
        asm!("mrs {}, TTBR0_EL1", out(reg) ttbr0, options(nostack));
    }
    // Always synchronise TTBR1 with TTBR0 so the kernel half (VA
    // bit 63 = 1) and the user half share the same root page table.
    // If the firmware set TTBR1 to a different (stale) root, high
    // VA translations (e.g. system PTE region 0xFFFFF900_0000_0000)
    // would fault because the mappings were installed in TTBR0's
    // tree.
    let ttbr0_pa = ttbr0 & 0x0000_FFFF_FFFF_F000;
    let ttbr1_pa = ttbr1 & 0x0000_FFFF_FFFF_F000;
    if ttbr0_pa != 0 && ttbr0_pa != ttbr1_pa {
        unsafe {
            asm!("msr TTBR1_EL1, {}", in(reg) ttbr0, options(nostack));
            asm!("dsb nsh", options(nostack));
            asm!("isb", options(nostack));
            asm!("dsb ishst", "tlbi vmalle1", options(nostack));
        }
    }
    // After the sync above, TTBR1 always matches TTBR0 (or TTBR0 is
    // the only valid root). Use TTBR0 as the authoritative root.
    if ttbr0_pa != 0 {
        ttbr0_pa
    } else {
        ttbr1_pa
    }
}

/// Compute the AArch64 descriptor bits that point an intermediate
/// table at `pa`. Returns the raw 8-byte descriptor value.
#[inline]
fn table_desc_at(pa: u64) -> u64 {
    (pa & 0x0000_FFFF_FFFF_F000) | 0x3 | (1u64 << 10)
}

/// Convert a block descriptor's attribute bits into the attribute
/// bits of the page / smaller-block descriptors that replace it when
/// the block is split. AttrIndx, NS, AP, SH and NG (bits[11:2]) plus
/// XN / PXN (bits 54 / 53) carry over unchanged; AF (bit 10) is
/// forced on because only leaf descriptors are access-flag checked,
/// and a split page must not inherit AF=0 from an intermediate block.
#[inline]
fn split_block_attrs(desc: u64) -> u64 {
    let mut attrs = desc & 0xFFF;
    attrs &= !0x3;
    if attrs & (1u64 << 10) == 0 {
        attrs |= 1u64 << 10;
    }
    attrs |= desc & 0x0060_0000_0000_0000;
    attrs
}

/// Convert portable PTE flags into AArch64 stage-1 leaf flags.
#[inline]
fn arch_flags_for(flags: u64) -> u64 {
    let user_access =
        flags & (crate::mm::pte::PTE_US | crate::arch::common::paging::PageFlags::USER.bits()) != 0;
    leaf_descriptor::attributes(
        user_access,
        flags & crate::mm::pte::PTE_RW != 0,
        flags & crate::mm::pte::PTE_NX != 0,
    )
}

unsafe fn level2_entry(root_phys: u64, va: u64, use_alias: bool, sync: bool) -> *mut u64 {
    let l0_phys = root_phys & 0x0000_FFFF_FFFF_F000;
    let l0_idx = ((va >> 39) & 0x1FF) as usize;
    let l1_idx = ((va >> 30) & 0x1FF) as usize;
    let l2_idx = ((va >> 21) & 0x1FF) as usize;
    let scratch = ptr::addr_of!(CROSS_ROOT_SCRATCH) as u64;
    let root_visible = !use_alias || map_cross_root_scratch(l0_phys);
    if !root_visible {
        return core::ptr::null_mut();
    }
    let l0_ptr = if use_alias {
        scratch as *mut u64
    } else {
        l0_phys as *mut u64
    };

    let l0e = core::ptr::read_volatile(l0_ptr.add(l0_idx));
    let l1_phys = if (l0e & 0x3) == 0x3 {
        l0e & 0x0000_FFFF_FFFF_F000
    } else {
        let Some((_new_va, new_phys)) = alloc_page_table_frame() else {
            crate::hal::serial::write_string_always("K:a64-walk-l0-alloc-failed\r\n");
            return core::ptr::null_mut();
        };
        let new_desc = table_desc_at(new_phys);
        core::ptr::write_volatile(l0_ptr.add(l0_idx), new_desc);
        if sync {
            sync_new_page_table();
        }
        new_phys
    };

    let l1 = if use_alias {
        if !map_cross_root_scratch(l1_phys) {
            return core::ptr::null_mut();
        }
        scratch as *mut u64
    } else {
        l1_phys as *mut u64
    };
    let l1e = core::ptr::read_volatile(l1.add(l1_idx));
    let l2_phys = if (l1e & 0x3) == 0x3 {
        l1e & 0x0000_FFFF_FFFF_F000
    } else {
        let Some((new_va, new_phys)) = alloc_page_table_frame() else {
            crate::hal::serial::write_string_always("K:a64-walk-l1-alloc-failed\r\n");
            return core::ptr::null_mut();
        };
        if (l1e & 0x3) == 0x1 {
            // 1 GiB block descriptor: splitting it into a fresh L2
            // table must preserve the block's coverage, otherwise
            // every 2 MiB region except the one being mapped loses
            // its translation. Populate the new L2 with 2 MiB block
            // descriptors cloned from the 1 GiB block.
            let block_pa = l1e & 0x0000_FFFF_C000_0000;
            let attrs = split_block_attrs(l1e);
            let l2_new = new_va as *mut u64;
            for i in 0..512usize {
                let sub_pa = block_pa + (i as u64) * 0x20_0000;
                core::ptr::write_volatile(
                    l2_new.add(i),
                    (sub_pa & 0x0000_FFFF_FFE0_0000) | attrs | 0x1,
                );
            }
        }
        let new_desc = table_desc_at(new_phys);
        core::ptr::write_volatile(l1.add(l1_idx), new_desc);
        if sync {
            sync_new_page_table();
        }
        new_phys
    };

    let l2 = if use_alias {
        if !map_cross_root_scratch(l2_phys) {
            return core::ptr::null_mut();
        }
        scratch as *mut u64
    } else {
        l2_phys as *mut u64
    };
    l2.add(l2_idx)
}

/// Walk an arbitrary page-table root and return a writable pointer to
/// the leaf PTE that maps `va`. Allocates any missing intermediates.
unsafe fn leaf_pte_ptr_for_root(root_phys: u64, va: u64, sync: bool) -> *mut u64 {
    let use_alias = !sync && (root_phys & 0x0000_FFFF_FFFF_F000) != current_l0_phys();
    let l2_entry = level2_entry(root_phys, va, use_alias, sync);
    if l2_entry.is_null() {
        return ptr::null_mut();
    }
    let l2e = core::ptr::read_volatile(l2_entry);
    let l3_phys = if (l2e & 0x3) == 0x3 {
        l2e & 0x0000_FFFF_FFFF_F000
    } else {
        let Some((new_va, new_phys)) = alloc_page_table_frame() else {
            crate::hal::serial::write_string_always("K:a64-walk-l2-alloc-failed\r\n");
            return core::ptr::null_mut();
        };
        if (l2e & 0x3) == 0x1 {
            // 2 MiB block descriptor: splitting it into a fresh L3
            // table must preserve the block's coverage, otherwise
            // every 4 KiB page except the one being mapped loses its
            // translation. This is what broke access to page-table
            // pages after refresh_kernel_mappings walked a root page
            // inside a firmware block: the new L3 contained a single
            // PTE, so identity VAs for neighbouring pages (process
            // table pages) started faulting with an L3 translation
            // fault. Populate the new L3 with one page descriptor per
            // 4 KiB page of the block, keeping the block's attributes
            // so device regions stay device.
            let block_pa = l2e & 0x0000_FFFF_FFE0_0000;
            let attrs = split_block_attrs(l2e);
            let l3_new = new_va as *mut u64;
            for i in 0..512usize {
                let sub_pa = block_pa + (i as u64) * 0x1000;
                core::ptr::write_volatile(
                    l3_new.add(i),
                    (sub_pa & 0x0000_FFFF_FFFF_F000) | attrs | 0x3,
                );
            }
        }
        let new_desc = table_desc_at(new_phys);
        core::ptr::write_volatile(l2_entry, new_desc);
        if sync {
            sync_new_page_table();
        }
        new_phys
    };

    let l3 = if use_alias {
        if !map_cross_root_scratch(l3_phys) {
            return core::ptr::null_mut();
        }
        ptr::addr_of!(CROSS_ROOT_SCRATCH) as *mut u64
    } else {
        l3_phys as *mut u64
    };
    l3.add(((va >> 12) & 0x1FF) as usize)
}

/// Map a page-table page used by a foreign root into the active root.
/// Physical pointers are only valid here when the page is also an
/// identity-mapped virtual address.

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// Walk the currently active page tables and return a writable pointer to
/// the leaf PTE that maps `va`. Allocates any missing
/// intermediates along the way. The caller writes the leaf PTE
/// (this function intentionally does NOT touch the leaf, only the
/// chain leading up to it). On allocation failure returns a null
/// pointer.
unsafe fn leaf_pte_ptr_for(va: u64) -> *mut u64 {
    leaf_pte_ptr_for_root(current_l0_phys(), va, true)
}

pub fn map_page(va: u64, pa: u64, flags: u64) -> bool {
    let l3_pte = unsafe { leaf_pte_ptr_for(va) };
    if l3_pte.is_null() {
        return false;
    }
    // Callers use the portable/x86-style PTE flags. Convert the
    // protection bits to an AArch64 stage-1 descriptor: AP[1:0]=11
    // gives privileged and user read/write access, while AF must be
    // set before the first access.
    let arch_flags = arch_flags_for(flags);
    // write the leaf as an AArch64 page descriptor (bits[1:0] = 0b11).
    let desc = make_page_desc(pa, arch_flags);
    unsafe {
        core::ptr::write_volatile(l3_pte, desc);
        // Order PTE writes before subsequent translations.
        asm!("dsb ishst", options(nostack));
        // Invalidate any cached translation-fault entry for this VA
        // from a walk that happened before the leaf was installed.
        asm!("tlbi vae1, {}", in(reg) (va >> 12) & 0x0000_0FFF_FFFF_FFFF, options(nostack));
        asm!("isb", options(nostack));
        // Verify the write actually landed — read it back. On
        // systems where the L3 page itself is in unmapped memory,
        // the write itself faults and we never reach this read.
        let verify = core::ptr::read_volatile(l3_pte);
        debug_assert_eq!(verify, desc);
    }
    true
}

/// Map a previously unused supervisor RAM alias before secondary CPUs start.
pub(crate) fn map_kernel_ram_alias(mut va: u64, mut pa: u64, mut len: u64, flags: u64) -> bool {
    const BLOCK: u64 = 0x20_0000;
    let root = current_l0_phys();
    while len != 0 {
        let mapped = if (va | pa) & (BLOCK - 1) == 0 && len >= BLOCK {
            unsafe {
                let entry = level2_entry(root, va, false, true);
                if entry.is_null() || is_valid_page(ptr::read_volatile(entry)) {
                    return false;
                }
                let descriptor = make_page_desc(pa, arch_flags_for(flags)) & !0x2;
                ptr::write_volatile(entry, descriptor);
            }
            BLOCK
        } else if map_page(va, pa, flags) {
            PAGE_SIZE
        } else {
            return false;
        };
        va += mapped;
        pa += mapped;
        len -= mapped;
    }
    sync_new_page_table();
    true
}

/// Map a page in an arbitrary AArch64 root without switching the
/// hardware translation regime. This is required because the active
/// kernel may execute from a mapping that is not present in the target
/// root; briefly selecting that root would immediately fault.
pub unsafe fn map_page_in_root(root_pfn: u64, va: u64, pa: u64, flags: u64) -> bool {
    let root_phys = pfn_to_phys(root_pfn);
    let current_root = current_l0_phys();
    if root_phys == current_root {
        return map_page(va, pa, flags);
    }

    let l3_pte = leaf_pte_ptr_for_root(root_phys, va, false);
    if l3_pte.is_null() {
        crate::hal::serial::write_string_always("K:a64-maproot-null\r\n");
        return false;
    }
    let desc = make_page_desc(pa, arch_flags_for(flags));
    core::ptr::write_volatile(l3_pte, desc);
    asm!("dsb ishst", options(nostack));
    true
}

/// Map a page into an arbitrary AArch64 root using native descriptor flags.
///
/// Critical bootstrap mappings use this when the portable-flag conversion is
/// insufficient: MMIO pages must retain device attributes, not normal-memory
/// attributes.
pub unsafe fn map_page_in_root_raw(root_pfn: u64, va: u64, pa: u64, native_flags: u64) -> bool {
    let root_phys = pfn_to_phys(root_pfn);
    let current_root = current_l0_phys();
    if root_phys == current_root {
        return map_page_raw(va, pa, native_flags);
    }
    let l3_pte = leaf_pte_ptr_for_root(root_phys, va, false);
    if l3_pte.is_null() {
        return false;
    }
    core::ptr::write_volatile(l3_pte, make_page_desc(pa, native_flags));
    asm!("dsb ishst", options(nostack));
    true
}

/// Map a page using architecture-native descriptor bits.
///
/// `identity_map_region` needs to preserve the firmware's heap/
/// framebuffer attribute index; the portable `map_page` interface
/// intentionally selects a different MAIR entry for kernel mappings.
pub fn map_page_raw(va: u64, pa: u64, raw_flags: u64) -> bool {
    let l3_pte = unsafe { leaf_pte_ptr_for(va) };
    if l3_pte.is_null() {
        return false;
    }
    let desc = make_page_desc(pa, raw_flags);
    unsafe {
        core::ptr::write_volatile(l3_pte, desc);
        asm!("dsb ishst", options(nostack));
        asm!("tlbi vae1is, {}", in(reg) (va >> 12) & 0x0000_0FFF_FFFF_FFFF, options(nostack));
        asm!("dsb ish", options(nostack));
        asm!("isb", options(nostack));
    }
    true
}

pub fn unmap_page(va: u64) -> Option<u64> {
    let l3_pte = unsafe { leaf_pte_ptr_for(va) };
    if l3_pte.is_null() {
        return None;
    }
    unsafe {
        let pte = core::ptr::read_volatile(l3_pte);
        if !is_valid_page(pte) {
            return None;
        }
        let pa = pte & 0x0000_FFFF_FFFF_F000;
        core::ptr::write_volatile(l3_pte, 0);
        asm!("dsb ishst", "tlbi VAE1, {}", in(reg) (va >> 12) & 0x0000_0FFF_FFFF_FFFF, options(nostack));
        asm!("dsb nsh", options(nostack));
        asm!("isb", options(nostack));
        Some(pa)
    }
}

pub fn translate_virt(va: u64) -> Option<u64> {
    unsafe {
        let l0_phys = current_l0_phys();
        let l0_idx = ((va >> 39) & 0x1FF) as usize;
        let l1_idx = ((va >> 30) & 0x1FF) as usize;
        let l2_idx = ((va >> 21) & 0x1FF) as usize;
        let l3_idx = ((va >> 12) & 0x1FF) as usize;
        let l0 = l0_phys as *const u64;
        let l0e = core::ptr::read_volatile(l0.add(l0_idx));
        if (l0e & 0x3) != 0x3 {
            return None;
        }
        let l1_phys = l0e & 0x0000_FFFF_FFFF_F000;
        let l1 = l1_phys as *const u64;
        let l1e = core::ptr::read_volatile(l1.add(l1_idx));
        if (l1e & 0x3) == 0x1 {
            return Some((l1e & 0x0000_FFFF_C000_0000) | (va & 0x3FFF_FFFF));
        }
        if (l1e & 0x3) != 0x3 {
            return None;
        }
        let l2_phys = l1e & 0x0000_FFFF_FFFF_F000;
        let l2 = l2_phys as *const u64;
        let l2e = core::ptr::read_volatile(l2.add(l2_idx));
        if (l2e & 0x3) == 0x1 {
            return Some((l2e & 0x0000_FFFF_FFE0_0000) | (va & 0x1F_FFFF));
        }
        if (l2e & 0x3) != 0x3 {
            return None;
        }
        let l3_phys = l2e & 0x0000_FFFF_FFFF_F000;
        let l3 = l3_phys as *const u64;
        let l3e = core::ptr::read_volatile(l3.add(l3_idx));
        if !is_valid_page(l3e) {
            return None;
        }
        Some((l3e & 0x0000_FFFF_FFFF_F000) | (va & 0xFFF))
    }
}

/// Report whether a page is mapped in an arbitrary AArch64 translation root.
pub fn page_is_mapped_in_root(root_pfn: u64, va: u64) -> bool {
    let l0_phys = pfn_to_phys(root_pfn);
    let l0 = l0_phys as *const u64;
    unsafe {
        let l0e = core::ptr::read_volatile(l0.add(((va >> 39) & 0x1FF) as usize));
        if (l0e & 0x3) != 0x3 {
            return false;
        }
        let l1e = core::ptr::read_volatile(
            ((l0e & 0x0000_FFFF_FFFF_F000) as *const u64).add(((va >> 30) & 0x1FF) as usize),
        );
        if (l1e & 0x3) == 0x1 {
            return true;
        }
        if (l1e & 0x3) != 0x3 {
            return false;
        }
        let l2e = core::ptr::read_volatile(
            ((l1e & 0x0000_FFFF_FFFF_F000) as *const u64).add(((va >> 21) & 0x1FF) as usize),
        );
        if (l2e & 0x3) == 0x1 {
            return true;
        }
        if (l2e & 0x3) != 0x3 {
            return false;
        }
        let l3e = core::ptr::read_volatile(
            ((l2e & 0x0000_FFFF_FFFF_F000) as *const u64).add(((va >> 12) & 0x1FF) as usize),
        );
        is_valid_page(l3e)
    }
}

/// Return the L3 page descriptor covering `va`.
pub fn leaf_entry(va: u64) -> Option<u64> {
    unsafe {
        let l0 = current_l0_phys() as *const u64;
        let l0e = core::ptr::read_volatile(l0.add(((va >> 39) & 0x1FF) as usize));
        if (l0e & 0x3) != 0x3 {
            return None;
        }
        let l1 = (l0e & 0x0000_FFFF_FFFF_F000) as *const u64;
        let l1e = core::ptr::read_volatile(l1.add(((va >> 30) & 0x1FF) as usize));
        if (l1e & 0x3) != 0x3 {
            return None;
        }
        let l2 = (l1e & 0x0000_FFFF_FFFF_F000) as *const u64;
        let l2e = core::ptr::read_volatile(l2.add(((va >> 21) & 0x1FF) as usize));
        if (l2e & 0x3) != 0x3 {
            return None;
        }
        let l3 = (l2e & 0x0000_FFFF_FFFF_F000) as *const u64;
        let l3e = core::ptr::read_volatile(l3.add(((va >> 12) & 0x1FF) as usize));
        if is_valid_page(l3e) {
            Some(l3e)
        } else {
            None
        }
    }
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
pub unsafe fn load_page_root(pml4_pfn: u64) {
    let pa = pfn_to_phys(pml4_pfn);
    crate::hal::serial::write_string_always("[TTBR] load begin ");
    crate::hal::serial::write_hex_u64_always(pa);
    crate::hal::serial::write_string_always("\r\n");
    // The process root was built by copying the system root's kernel
    // half (see create_user_address_space / refresh_kernel_mappings),
    // so every kernel mapping is already present.  Just switch the
    // translation registers and flush stale translations.
    asm!(
        "mrs {daif}, daif",
        "msr daifset, #2",
        "dsb ishst",
        "msr ttbr1_el1, {root}",
        "msr ttbr0_el1, {root}",
        "isb",
        "tlbi vmalle1",
        "dsb nsh",
        "isb",
        "msr daif, {daif}",
        root = in(reg) pa,
        daif = out(reg) _,
        options(nostack),
    );
    crate::hal::serial::write_string_always("[TTBR] root stored\r\n");
}

/// Make every page-table page of the destination root reachable through the
/// active root. AArch64's cross-root writer uses physical addresses directly;
/// unlike RISC-V, this kernel does not keep a full RAM identity map on all
/// process roots, so the intermediate tables can fault during writes.

/// Configure the translation regime for the 48-bit user/kernel split
/// used by the portable memory manager. QEMU/EDK2 may leave TTBR0
/// configured for a smaller VA range, which makes the 47-bit user
/// addresses used by processes unreachable even when their PTEs are
/// present.
pub fn init() {
    const WALK_DISABLED: u64 = 1 << 23;
    const T1_CONFIG: u64 = (0x3f << 16) | WALK_DISABLED | (0xff << 24);
    const T1_48_BIT_4_KIB: u64 = (16 << 16) | (0b01 << 24) | (0b01 << 26)
        | (0b11 << 28) | (0b10 << 30);
    let mut tcr: u64;
    current_l0_phys();
    unsafe {
        asm!("mrs {}, tcr_el1", out(reg) tcr, options(nostack));
    }
    tcr = (tcr & !(0x3f | T1_CONFIG)) | 16 | T1_48_BIT_4_KIB;
    unsafe {
        asm!("msr tcr_el1, {}", in(reg) tcr, options(nostack));
        asm!("isb", "tlbi vmalle1", "dsb ish", "isb", options(nostack));
    }
}

pub fn read_page_root_pfn() -> u64 {
    let ttbr1: u64;
    let ttbr0: u64;
    unsafe {
        asm!("mrs {}, TTBR1_EL1", out(reg) ttbr1, options(nostack));
        asm!("mrs {}, TTBR0_EL1", out(reg) ttbr0, options(nostack));
    }
    let active = if (ttbr1 & 0x0000_FFFF_FFFF_F000) != 0 {
        ttbr1
    } else {
        ttbr0
    };
    active >> 12
}

/// Invalidate a single TLB entry for the given virtual address.
pub fn invalidate_tlb(va: u64) {
    unsafe {
        asm!("dsb ishst", "tlbi VAE1, {}", in(reg) (va >> 12) & 0x0000_0FFF_FFFF_FFFF, options(nostack));
        asm!("dsb nsh", options(nostack));
        asm!("isb", options(nostack));
    }
}

/// Flush the entire TLB (all entries).
pub fn flush_tlb() {
    unsafe {
        // VMALLE1 invalidates all stage-1 TLB entries for EL1.
        asm!("dsb ishst", "tlbi vmalle1", options(nostack));
        asm!("dsb nsh", options(nostack));
        asm!("isb", options(nostack));
    }
}

/// Identity-map `[pa, pa + size)` into the kernel's translation
/// tables, so that virtual address `pa` resolves to physical
/// address `pa`.
///
/// This is required on aarch64 / riscv64 because the firmware
/// does not always leave the entire RAM region 1:1-mapped after
/// `ExitBootServices` (especially on the QEMU `virt` machine
/// where all RAM is above 4 GiB). The kernel's buddy allocator
/// hands out pages at physical addresses above the bootloader's
/// initial identity-map range, and `mm::heap::init` uses one of
/// those pages as the kernel heap. The first pool allocation then
/// dereferences a pointer that is not in the kernel's TTBR1_EL1
/// translation tables, raising a synchronous data-abort.
///
/// We work around that by walking the page table once for every
/// page in the heap region and installing an identity mapping
/// (VA == PA) at the same attributes the kernel heap expects
/// (read-write, inner-shareable, writeback).
///
/// `pa` must be page-aligned and `size` is rounded up to the next
/// page boundary. Returns `true` on success, `false` if any
/// `map_page` call in the range failed (for example because the
/// pfn allocator is exhausted — in that case the caller should
/// fall back to its existing fast-path).
pub fn identity_map_region(pa: u64, size: u64) -> bool {
    const PAGE_SIZE: u64 = 4096;
    // Access Flag (AF, bit 10) MUST be set on every descriptor we
    // install, otherwise the MMU raises an Access Flag Fault on
    // first access. Our trap handler does not service Access Flag
    // Faults (it only handles translation faults by parking the
    // CPU), so any page we map must arrive with AF=1.
    //
    // Bit breakdown:
    //   bits [4:2] = 011 = AttrIndx = 3 (matches firmware's RAM
    //                 descriptors; see MAIR_EL1 init in
    //                 `arch::aarch64::init`).
    //   bit 10  = AF (required to avoid Access Flag Fault).
    //   bits [1:0] are overridden to 0b11 by make_page_desc.
    //   AP[2:0] = 001 → RW at EL1, no access at EL0.
    //   SH[1:0] = 00 → non-shareable.
    //   UXN/PXN live in bits [54:53], not in the 12-bit flags word.
    const HEAP_FLAGS: u64 = 0x40C;

    let pa_aligned = pa & !(PAGE_SIZE - 1);
    let end = pa.saturating_add(size);
    let mut cur = pa_aligned;
    unsafe {
        let l0_phys = current_l0_phys();
        let l0 = l0_phys as *mut u64;

        while cur < end {
            let l0_idx = ((cur >> 39) & 0x1FF) as usize;
            let l1_idx = ((cur >> 30) & 0x1FF) as usize;
            let l2_idx = ((cur >> 21) & 0x1FF) as usize;

            // Walk L0 → L1 → L2 ourselves. If the firmware has
            // already installed a 2 MiB block descriptor at L2
            // covering this 2 MiB region (very common — EDK2's
            // RAM map typically installs one block per region),
            // the page is already RW and we don't have to touch
            // anything. Touching L2 just to install a table+page
            // descriptor on top would (a) waste memory and (b)
            // replace a working block mapping with a broken
            // sub-mapping.
            let l0e = core::ptr::read_volatile(l0.add(l0_idx));
            if (l0e & 0x3) != 0x3 {
                // L0 missing — install a fresh L1.
                if !map_page_raw(cur, cur, HEAP_FLAGS) {
                    return false;
                }
                cur = cur.saturating_add(PAGE_SIZE);
                continue;
            }
            let l1_phys = l0e & 0x0000_FFFF_FFFF_F000;
            let l1 = l1_phys as *mut u64;
            let l1e = core::ptr::read_volatile(l1.add(l1_idx));
            if (l1e & 0x3) != 0x3 {
                if !map_page_raw(cur, cur, HEAP_FLAGS) {
                    return false;
                }
                cur = cur.saturating_add(PAGE_SIZE);
                continue;
            }
            let l2_phys = l1e & 0x0000_FFFF_FFFF_F000;
            let l2 = l2_phys as *mut u64;
            let l2e = core::ptr::read_volatile(l2.add(l2_idx));

            // If L2 already has a 2 MiB block descriptor for this
            // address and the requested range starts inside it, the
            // existing firmware mapping may remain in place.  A block
            // that begins inside the requested range, however, must be
            // replaced with 4 KiB pages because we cannot rely on the
            // next block's permissions (QEMU's ramfb framebuffer
            // crosses such a boundary at 0x46400000).
            if (l2e & 0x3) == 0x1 {
                let block_base = l2e & 0xFFFF_FFFF_FFE0_0000;
                if cur != block_base {
                    let block_end = block_base.saturating_add(2 * 1024 * 1024);
                    // Advance `cur` to the next 2 MiB boundary (or `end`)
                    let next_2mb =
                        (cur & !((2u64 * 1024 * 1024) - 1)).saturating_add(2 * 1024 * 1024);
                    let advance = next_2mb.min(end).min(block_end);
                    cur = advance;
                    continue;
                }
            }

            // L2 has no block descriptor — install a 4 KiB page
            // mapping via the existing leaf_pte_ptr_for path.
            let mapped = map_page_raw(cur, cur, HEAP_FLAGS);
            if !mapped {
                return false;
            }
            cur = cur.saturating_add(PAGE_SIZE);
        }
    }

    flush_tlb();
    true
}

// Native fault-only leaf access. Walks without allocating, and preserves
// nonzero invalid descriptors so the fault engine cannot erase backing state.
unsafe fn fault_leaf_ptr(va: u64) -> Option<(*mut u64, bool)> {
    let mut table = current_l0_phys() as *mut u64;
    if table.is_null() {
        return None;
    }
    for shift in [39, 30, 21, 12] {
        let slot = table.add(((va >> shift) & 0x1ff) as usize);
        let raw = core::ptr::read_volatile(slot);
        if raw == 0 {
            return None;
        }
        if shift == 12 {
            return Some((slot, raw & 3 == 3));
        }
        if raw & 3 != 3 {
            return Some((slot, shift != 39 && raw & 3 == 1));
        }
        let next = raw & 0x0000_ffff_ffff_f000;
        if next == 0 {
            return Some((slot, false));
        }
        table = next as *mut u64;
    }
    None
}

pub fn fault_leaf(va: u64) -> u64 {
    unsafe {
        fault_leaf_ptr(va).map_or(0, |(slot, leaf)| {
            if leaf {
                core::ptr::read_volatile(slot)
            } else {
                2
            }
        })
    }
}

/// Compare-and-update only the descriptor observed by the fault handler.
/// Never widens permissions or overwrites a concurrent mapping.
pub fn fault_update_leaf(va: u64, expected: u64, updated: u64) -> bool {
    unsafe {
        let Some((slot, true)) = fault_leaf_ptr(va) else {
            return false;
        };
        let atomic = &*slot.cast::<core::sync::atomic::AtomicU64>();
        if atomic
            .compare_exchange(
                expected,
                updated,
                core::sync::atomic::Ordering::AcqRel,
                core::sync::atomic::Ordering::Acquire,
            )
            .is_err()
        {
            return false;
        }
        asm!("dsb ishst", options(nostack));
        asm!("tlbi vae1is, {}", in(reg) (va >> 12) & 0x0000_0fff_ffff_ffff, options(nostack));
        asm!("dsb ish", "isb", options(nostack));
        true
    }
}

/// Install an anonymous page only into an empty native leaf. Returns None on
/// table allocation failure, Some(false) if another descriptor owns the slot.
pub fn fault_install_page(va: u64, pa: u64, flags: u64) -> Option<bool> {
    unsafe {
        if fault_leaf(va) != 0 {
            return Some(false);
        }
        let slot = leaf_pte_ptr_for(va);
        if slot.is_null() {
            return None;
        }
        let atomic = &*slot.cast::<core::sync::atomic::AtomicU64>();
        let installed = atomic
            .compare_exchange(
                0,
                make_page_desc(pa, arch_flags_for(flags)),
                core::sync::atomic::Ordering::AcqRel,
                core::sync::atomic::Ordering::Acquire,
            )
            .is_ok();
        if installed {
            asm!("dsb ishst", options(nostack));
            asm!("tlbi vae1is, {}", in(reg) (va >> 12) & 0x0000_0fff_ffff_ffff, options(nostack));
            asm!("dsb ish", "isb", options(nostack));
        }
        Some(installed)
    }
}

/// Native root currently serving lower-half user addresses.
pub fn fault_root() -> u64 {
    current_l0_phys()
}
