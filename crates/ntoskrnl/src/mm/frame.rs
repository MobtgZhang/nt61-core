//! Physical Frame Management
//
//! Physical page frame allocation using a buddy system.
//
//! The buddy system keeps one free-list per power-of-two block size
//! (per "order"). `MAX_BUDDY_ORDER` is the largest block we are
//! willing to hand out, which in this kernel is 2^21 pages = 8 GiB -
//! enough to map the lower half of physical memory in a single
//! allocation, which in turn is what `mm::vm` does for the kernel's
//! direct-map region.
//
//! # Free-list representation
//! We do not use intrusive list entries inside each frame (that would
//! destroy the user's data). Instead we use a single contiguous
//! `BuddyNode` table indexed by frame number; each node has explicit
//! `next` and `prev` indices. The table itself lives in a static
//! storage array - it is small (8 bytes per frame; 64 KiB of table
//! per 32 MiB of RAM) so this scales fine for the QEMU default.

use crate::ke::sync::Spinlock;
use crate::mm::constants::PAGE_SIZE;
use core::sync::atomic::{AtomicU64, Ordering};

/// Frame info flags.
pub const FRAME_FREE: u8 = 0;
pub const FRAME_USED: u8 = 1;
pub const FRAME_RESERVED: u8 = 2;
pub const FRAME_BOOT: u8 = 3;
pub const FRAME_MMIO: u8 = 4;

/// Maximum buddy order. 2^21 pages = 8 GiB.
pub const MAX_BUDDY_ORDER: usize = 21;

/// Frame information.
#[derive(Debug, Clone, Copy)]
pub struct FrameInfo {
    pub order: u8,
    pub flags: u8,
    pub reference_count: u32,
    pub zone: u8,
}

impl FrameInfo {
    pub const fn new(order: u8, flags: u8, zone: u8) -> Self {
        Self {
            order,
            flags,
            reference_count: 0,
            zone,
        }
    }
    pub fn is_free(&self) -> bool {
        self.flags == FRAME_FREE
    }
}

/// Memory zone types. NT actually has a richer set (MmLowmem,
/// MmUsual, etc.) - the relevant thing for the bootstrap is "below
/// 4 GiB" vs "above 4 GiB" because that's what determines the
/// 32-bit DMA pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryZone {
    Usual = 0,
    Lowmem = 1,
    Movable = 2,
    Reserve = 3,
}

/// Free-list node, stored in a flat array indexed by frame number.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct BuddyNode {
    next: u32,
    prev: u32,
    /// Set to 1 when this slot is on the free list for its order.
    on_list: u32,
}

const FREE_LIST_END: u32 = u32::MAX;

/// Return the buddy order for a count of `count` pages.
fn order_of(count: u64) -> usize {
    if count <= 1 {
        return 0;
    }
    let mut order = 0usize;
    let mut n = count;
    while n > 1 {
        n >>= 1;
        order += 1;
    }
    if count > (1u64 << order) {
        order += 1;
    }
    order
}

/// Buddy allocator. The free lists are protected by the spinlocks in
/// `free_lists`; `frame_infos` is read-mostly after init and we just
/// use `Ordering::Relaxed` for stats.
pub struct BuddyAllocator {
    free_lists: [Spinlock<FreeListHead>; MAX_BUDDY_ORDER],
    frame_infos: *mut FrameInfo,
    buddy_nodes: *mut BuddyNode,
    num_frames: u64,
    base_address: u64,
    free_frames: AtomicU64,
    last_allocation_pages: u64,
    /// Has the allocator been initialised?
    initialised: bool,
}

#[derive(Clone, Copy)]
struct FreeListHead {
    head: u32,
    count: u32,
}

impl FreeListHead {
    const fn empty() -> Self {
        Self {
            head: FREE_LIST_END,
            count: 0,
        }
    }
}

impl BuddyAllocator {
    pub const fn new() -> Self {
        const EMPTY: Spinlock<FreeListHead> = Spinlock::new(FreeListHead::empty());
        Self {
            free_lists: [EMPTY; MAX_BUDDY_ORDER],
            frame_infos: core::ptr::null_mut(),
            buddy_nodes: core::ptr::null_mut(),
            num_frames: 0,
            base_address: 0,
            free_frames: AtomicU64::new(0),
            initialised: false,
            last_allocation_pages: 0,
        }
    }

    /// # Safety
    ///
    /// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
    /// Hand the allocator a contiguous region of physical memory. The
    /// region is described by a slice of (base, length) pairs.
    ///
    /// For the bootstrap we accept a single region - the QEMU virt
    /// machine reports a single contiguous block of usable memory so
    /// this is sufficient.
    pub unsafe fn init(
        &mut self,
        region_base: u64,
        region_size: u64,
        frame_table: *mut u8,
        frame_table_size: usize,
    ) {
        self.base_address = (region_base + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        let region_end = (region_base + region_size) & !(PAGE_SIZE - 1);
        self.num_frames = if region_end > self.base_address {
            (region_end - self.base_address) / PAGE_SIZE
        } else {
            0
        };
        // The bookkeeping buffer is split as follows:
        //   - First  num_frames * sizeof(FrameInfo) bytes : FrameInfo array
        //   - Next   num_frames * sizeof(BuddyNode)  bytes : BuddyNode array
        // The caller passes a buffer that is large enough for
        // both (the dynamic path always passes enough; the
        // static path passes a single static BSS that is sized
        // for the static coverage limit).
        let required_size = self.num_frames as usize
            * (core::mem::size_of::<FrameInfo>() + core::mem::size_of::<BuddyNode>());
        if required_size > frame_table_size {
            // The caller passed too small a buffer. Clamp
            // num_frames so we don't write past the end of the
            // buffer. The caller is expected to detect this
            // and re-init with a bigger buffer.
            let max_frames = frame_table_size
                / (core::mem::size_of::<FrameInfo>() + core::mem::size_of::<BuddyNode>());
            self.num_frames = max_frames as u64;
            // kprintln bypassed — use the unified serial facade.
            crate::hal::serial::write_string("AI0_CLAMP\r\n");
        }
        let fi_size = self.num_frames as usize * core::mem::size_of::<FrameInfo>();
        let bn_size = self.num_frames as usize * core::mem::size_of::<BuddyNode>();
        if fi_size + bn_size > frame_table_size {
            crate::hal::serial::write_string("AI0_LAYOUT_ERROR\r\n");
            return;
        }
        self.frame_infos = frame_table as *mut FrameInfo;
        self.buddy_nodes = unsafe { frame_table.add(fi_size) as *mut BuddyNode };
        // Mark all frames as free in the meta-data.
        unsafe {
            core::ptr::write_bytes(self.frame_infos, 0, self.num_frames as usize);
            core::ptr::write_bytes(self.buddy_nodes, 0, self.num_frames as usize);
        }
        // Each free block belongs to exactly one order. Leaving every
        // frame on order zero as well aliases the large blocks and lets
        // later small allocations overwrite live heap/page-table storage.
        for list in &self.free_lists {
            let mut list = list.lock();
            list.head = FREE_LIST_END;
            list.count = 0;
        }
        // Seed each order with the blocks that remain after maximal
        // coalescing. For N frames, the block count at order k is
        // floor(N / 2^k) - 2 * floor(N / 2^(k+1)). This directly
        // reproduces the same buddy tree as pairwise merging while
        // avoiding an O(num_frames * MAX_BUDDY_ORDER) scan on large RAM.
        let total_frames = self.num_frames;
        for k in 0..MAX_BUDDY_ORDER {
            let shift = 1u64 << k;
            let larger_shift = shift << 1;
            let block_count = (total_frames / shift) - 2 * (total_frames / larger_shift);
            if block_count == 0 {
                continue;
            }

            let first_block = (total_frames / larger_shift) * larger_shift;
            let mut lock = self.free_lists[k].lock();
            for block_index in 0..block_count {
                let frame = first_block + block_index * shift;
                (*self.frame_infos.add(frame as usize)).order = k as u8;
                push_head(&mut lock, frame as u32, self.buddy_nodes);
            }
        }

        self.free_frames.store(self.num_frames, Ordering::SeqCst);
        self.initialised = true;
        crate::hal::serial::write_string("AI1_INIT_DONE\r\n");
        // Dump free list counts per order for debugging
        crate::hal::serial::write_string("[frame] free-list dump:\r\n");
        for k in 0..MAX_BUDDY_ORDER {
            let count = {
                let lock = self.free_lists[k].lock();
                lock.count
            };
            if count > 0 {
                crate::hal::serial::write_string("  order=0x");
                crate::hal::serial::write_hex_u64(k as u64);
                crate::hal::serial::write_string(" count=0x");
                crate::hal::serial::write_hex_u64(count as u64);
                crate::hal::serial::write_string("\r\n");
            }
        }
    }

    /// Allocate `count` contiguous frames (rounded up to a power of
    /// two). Returns the base physical address or `None` if no
    /// suitable block is free.
    pub fn allocate(&mut self, count: u64) -> Option<u64> {
        self.allocate_in(count, 0, u64::MAX)
    }

    fn allocate_in(&mut self, count: u64, min: u64, end: u64) -> Option<u64> {
        if !self.initialised || count == 0 {
            return None;
        }
        let order = order_of(count);
        if order >= MAX_BUDDY_ORDER || (1u64 << order) > self.num_frames {
            return None;
        }

        for current_order in order..MAX_BUDDY_ORDER {
            // Claim the requested extent in the PFN database before publishing
            // it. PFN-owned page tables may still appear free in buddy metadata.
            let candidate = {
                let mut lock = self.free_lists[current_order].lock();
                self.take_allocatable(&mut lock, current_order, order, min, end)
            };
            let Some((frame, selected)) = candidate else {
                continue;
            };
            // Split toward the selected sub-block; either half can contain the
            // first free extent when the other half belongs to the PFN allocator.
            let mut cur_frame = frame;
            let mut cur_order = current_order;
            while cur_order > order {
                cur_order -= 1;
                let upper = cur_frame + (1u32 << cur_order);
                let buddy = if selected < upper {
                    upper
                } else {
                    let lower = cur_frame;
                    cur_frame = upper;
                    lower
                };
                let mut sub_lock = self.free_lists[cur_order].lock();
                unsafe {
                    (*self.frame_infos.add(buddy as usize)).order = cur_order as u8;
                }
                push_head(&mut sub_lock, buddy, self.buddy_nodes);
            }
            // Mark the block as used.
            unsafe {
                for i in 0..(1u64 << order) {
                    let idx = (cur_frame as u64) + i;
                    if idx < self.num_frames {
                        let info = &mut *self.frame_infos.add(idx as usize);
                        *info = FrameInfo::new(order as u8, FRAME_USED, MemoryZone::Usual as u8);
                    }
                }
            }
            self.free_frames.fetch_sub(1u64 << order, Ordering::SeqCst);
            self.last_allocation_pages = 1u64 << order;
            return Some(self.base_address + (cur_frame as u64) * 4096);
        }
        None
    }

    /// Find a requested-order extent within a free block and atomically claim
    /// its PFNs. Keep the rest available, including around live PFN allocations.
    /// Lock order is buddy -> PFN; the PFN allocator never takes the buddy lock.
    fn take_allocatable(
        &self,
        list: &mut FreeListHead,
        order: usize,
        requested: usize,
        min: u64,
        end: u64,
    ) -> Option<(u32, u32)> {
        let mut cur = list.head;
        while cur != FREE_LIST_END {
            let pages = 1u64 << requested;
            for offset in (0..1u64 << order).step_by(pages as usize) {
                let selected = cur + offset as u32;
                let physical = self.base_address + u64::from(selected) * PAGE_SIZE;
                if physical >= min
                    && physical + pages * PAGE_SIZE <= end
                    && !self.block_contains_reserved(selected, requested)
                    && crate::mm::pfn::frame_sync_claim(physical / PAGE_SIZE, pages)
                {
                    remove_node(list, cur, self.buddy_nodes);
                    return Some((cur, selected));
                }
            }
            unsafe {
                cur = (*self.buddy_nodes.add(cur as usize)).next;
            }
        }
        None
    }

    /// True if any 4 KiB page inside the order-`order` block that
    /// starts at `frame` is marked FRAME_RESERVED.
    fn block_contains_reserved(&self, frame: u32, order: usize) -> bool {
        if self.frame_infos.is_null() {
            return false;
        }
        let pages = 1u64 << order;
        unsafe {
            for i in 0..pages {
                let idx = frame as u64 + i;
                if idx >= self.num_frames {
                    break;
                }
                if (*self.frame_infos.add(idx as usize)).flags == FRAME_RESERVED {
                    return true;
                }
            }
        }
        false
    }

    /// Free a previously-allocated block of `count` pages.
    pub fn free(&mut self, phys_addr: u64, count: u64) {
        if !self.initialised || phys_addr < self.base_address {
            return;
        }
        let frame = (phys_addr - self.base_address) / 4096;
        let order = order_of(count).min(MAX_BUDDY_ORDER - 1);
        let block_pages = 1u64 << order;
        if frame >= self.num_frames || frame.saturating_add(block_pages) > self.num_frames {
            return;
        }
        let frame = frame as u32;

        unsafe {
            for i in 0..(1u32 << order) {
                let idx = (frame as u64) + i as u64;
                if idx < self.num_frames {
                    let info = &mut *self.frame_infos.add(idx as usize);
                    *info = FrameInfo::new(order as u8, FRAME_FREE, MemoryZone::Usual as u8);
                }
            }
        }

        // Try to coalesce with the buddy.
        let mut cur_frame = frame;
        let mut cur_order = order;
        while cur_order < MAX_BUDDY_ORDER - 1 {
            let buddy = cur_frame ^ (1u32 << cur_order);
            if (buddy as u64) >= self.num_frames {
                break;
            }
            let on_list = {
                let _lock = self.free_lists[cur_order].lock();
                unsafe { (*self.buddy_nodes.add(buddy as usize)).on_list }
            };
            if on_list == 0
                || unsafe { (*self.frame_infos.add(buddy as usize)).order } as usize != cur_order
            {
                break;
            }
            // Remove buddy from the free list and merge.
            {
                let mut lock = self.free_lists[cur_order].lock();
                remove_node(&mut lock, buddy, self.buddy_nodes);
            }
            cur_order += 1;
            cur_frame = core::cmp::min(cur_frame, buddy);
        }
        unsafe {
            (*self.frame_infos.add(cur_frame as usize)).order = cur_order as u8;
        }
        let mut lock = self.free_lists[cur_order].lock();
        push_head(&mut lock, cur_frame, self.buddy_nodes);
        drop(lock);

        self.free_frames.fetch_add(1u64 << order, Ordering::SeqCst);
    }

    /// Rebuild disjoint free blocks after carving firmware reservations.
    fn rebuild_free_lists(&mut self) {
        for list in &self.free_lists {
            let mut list = list.lock();
            list.head = FREE_LIST_END;
            list.count = 0;
        }
        unsafe {
            core::ptr::write_bytes(self.buddy_nodes, 0, self.num_frames as usize);
        }
        let mut frame = 0u64;
        let mut free = 0u64;
        while frame < self.num_frames {
            if unsafe { (*self.frame_infos.add(frame as usize)).flags } != FRAME_FREE {
                frame += 1;
                continue;
            }
            let mut order = 0;
            while order + 1 < MAX_BUDDY_ORDER {
                let pages = 1u64 << (order + 1);
                if frame % pages != 0 || frame + pages > self.num_frames {
                    break;
                }
                if (frame..frame + pages)
                    .any(|i| unsafe { (*self.frame_infos.add(i as usize)).flags != FRAME_FREE })
                {
                    break;
                }
                order += 1;
            }
            let pages = 1u64 << order;
            unsafe {
                (*self.frame_infos.add(frame as usize)).order = order as u8;
            }
            push_head(
                &mut self.free_lists[order].lock(),
                frame as u32,
                self.buddy_nodes,
            );
            frame += pages;
            free += pages;
        }
        self.free_frames.store(free, Ordering::SeqCst);
    }

    /// Number of free frames.
    pub fn free_count(&self) -> u64 {
        self.free_frames.load(Ordering::SeqCst)
    }

    /// Total frame count.
    pub fn total_count(&self) -> u64 {
        self.num_frames
    }
}

impl Default for BuddyAllocator {
    fn default() -> Self {
        Self::new()
    }
}

fn push_head(list: &mut FreeListHead, frame: u32, nodes: *mut BuddyNode) {
    unsafe {
        let node = &mut *nodes.add(frame as usize);
        node.prev = FREE_LIST_END;
        node.next = list.head;
        node.on_list = 1;
        if list.head != FREE_LIST_END {
            let old_head = &mut *nodes.add(list.head as usize);
            old_head.prev = frame;
        }
        list.head = frame;
        list.count += 1;
    }
}

fn remove_node(list: &mut FreeListHead, frame: u32, nodes: *mut BuddyNode) {
    unsafe {
        let node = &mut *nodes.add(frame as usize);
        let next = node.next;
        let prev = node.prev;
        if prev != FREE_LIST_END {
            (*nodes.add(prev as usize)).next = next;
        } else {
            list.head = next;
        }
        if next != FREE_LIST_END {
            (*nodes.add(next as usize)).prev = prev;
        }
        node.next = FREE_LIST_END;
        node.prev = FREE_LIST_END;
        node.on_list = 0;
    }
    list.count = list.count.saturating_sub(1);
}

/// Global buddy allocator instance.
static BUDDY_ALLOCATOR: Spinlock<BuddyAllocator> = Spinlock::new(BuddyAllocator::new());

static TOTAL_PAGES: AtomicU64 = AtomicU64::new(0);
static FREE_PAGES: AtomicU64 = AtomicU64::new(0);

/// Statically-allocated bookkeeping table for the bootstrap phase.
/// Sized to describe a 512 MiB region (131072 frames). The
/// buffer holds BOTH the FrameInfo and BuddyNode arrays side
/// by side: the buddy's `init` splits the buffer using
/// `num_frames * sizeof(FrameInfo)` for the first half and
/// `num_frames * sizeof(BuddyNode)` for the second half, so
/// the buffer must be at least
///   num_frames * (sizeof(FrameInfo) + sizeof(BuddyNode))
/// bytes.
const FRAME_TABLE_ENTRIES: usize = 131072;
pub(super) const STATIC_COVERAGE: u64 = FRAME_TABLE_ENTRIES as u64 * PAGE_SIZE;
const ENTRY_BYTES: usize = core::mem::size_of::<FrameInfo>() + core::mem::size_of::<BuddyNode>();
const FRAME_TABLE_BYTES: usize = FRAME_TABLE_ENTRIES * ENTRY_BYTES;

// Static bookkeeping buffer.  Kept as `static mut` (rather than
// `static` + interior mutability) because every accessor already
// takes the buddy spinlock — no aliasing concerns beyond what the
// spinlock already serialises.
//
// IMPORTANT: this buffer lives in winload.efi's `.bss`.  The size
// here MUST be smaller than the unused `.bss` capacity of the
// winload image, or the kernel will fault on access when the buddy
// tries to zero it.  `FRAME_TABLE_ENTRIES = 32768` keeps us at
// ~640 KiB which is far below the ~5 MiB available.
#[link_section = ".bss"]
static mut FRAME_TABLE: FrameTable = FrameTable([0u8; FRAME_TABLE_BYTES]);

#[repr(align(8))]
struct FrameTable([u8; FRAME_TABLE_BYTES]);

static DYNAMIC_TABLE_PHYS: AtomicU64 = AtomicU64::new(0);

// NOTE: the "dynamic bookkeeping tables" (DYN_FRAME_INFOS,
// DYN_BUDDY_NODES, DYN_LEN, ...) were removed. They were only ever
// assigned inside `legacy_init` as bridge values and read nowhere:
// the promised two-phase re-init never materialised, so the statics
// were dead state that implied a second allocation path exists. The
// static `FRAME_TABLE` below is the single bookkeeping buffer until
// a real two-phase init is implemented.

/// Initialise the frame allocator. The UEFI stub reports a single
/// contiguous usable region; we consume that here.
pub fn init() {
    // Legacy bootstrap: 256 MiB at 1 MiB, static tables.
    // The FRAME_TABLE supports 65536 entries (= 256 MiB), so we can
    // safely manage the full bootstrap window. The previous 64 MiB
    // limit caused the RISC-V64 kernel to panic when loading the
    // ~23 MiB hal.dll PE image because the 32 MiB kernel heap left
    // insufficient headroom for both the image buffer and metadata.
    init_with_range(0x0010_0000u64, BOOTSTRAP_REGION);
}

/// Bootstrap region limit for the buddy's static-bookkeeping path.
/// 131072 frames × 4 KiB = 512 MiB. The kernel heap (up to 32 MiB)
/// fits comfortably inside this window.  The dynamic phase-2 init can
/// re-configure the buddy over a larger range once the dynamic
/// bookkeeping tables have been allocated.
pub const BOOTSTRAP_REGION: u64 = 512 * 1024 * 1024; // 512 MiB

/// Initialise the frame allocator with the static bootstrap table.
/// The firmware-map path uses `init_dynamic` for larger spans.
pub fn init_with_range(region_base: u64, region_size: u64) {
    legacy_init(region_base, region_size);
}

pub(super) fn table_bytes(region_size: u64) -> u64 {
    (region_size / PAGE_SIZE * ENTRY_BYTES as u64).next_multiple_of(PAGE_SIZE)
}

pub(super) fn init_dynamic(base: u64, size: u64, physical: u64) -> bool {
    let bytes = table_bytes(size);
    let Some(mapped) = super::bootstrap_ram_address(physical, bytes) else {
        return false;
    };
    unsafe {
        BUDDY_ALLOCATOR
            .lock()
            .init(base, size, mapped as *mut u8, bytes as usize)
    };
    reserve_range_deferred(physical, bytes);
    DYNAMIC_TABLE_PHYS.store(physical, Ordering::Relaxed);
    true
}

pub(super) fn protect_table() -> bool {
    let physical = DYNAMIC_TABLE_PHYS.load(Ordering::Relaxed);
    if physical == 0 {
        return true;
    }
    let mut buddy = BUDDY_ALLOCATOR.lock();
    let Some(alias) =
        super::kernel_heap_map::address(physical, table_bytes(buddy.num_frames * PAGE_SIZE))
    else {
        return false;
    };
    buddy.frame_infos = alias as *mut FrameInfo;
    buddy.buddy_nodes =
        (alias + buddy.num_frames * core::mem::size_of::<FrameInfo>() as u64) as *mut BuddyNode;
    true
}

/// Legacy single-phase init used as phase 1 of `init_with_range`
/// and as the only path for tiny regions (< 16 MiB).
fn legacy_init(region_base: u64, region_size: u64) {
    // DEBUG: Pure serial output via the unified facade.
    crate::hal::serial::write_string("LI0\r\n");
    crate::hal::serial::write_string("LI_INIT_RNG_OK\r\n");

    unsafe {
        let table_ptr = core::ptr::addr_of_mut!(FRAME_TABLE.0).cast::<u8>();
        crate::hal::serial::write_string("LI2\r\n");

        let mut alloc = BUDDY_ALLOCATOR.lock();

        crate::hal::serial::write_string("LI3\r\n");

        alloc.init(region_base, region_size, table_ptr, FRAME_TABLE_BYTES);
        TOTAL_PAGES.store(alloc.total_count(), Ordering::SeqCst);
        FREE_PAGES.store(alloc.free_count(), Ordering::SeqCst);
    }
    crate::boot_debug_println!("FRAME_INIT_DONE_LEGACY");
}

/// Allocate a single physical frame.
pub fn allocate_frame() -> Option<u64> {
    allocate_pages(1)
}

/// Free a single physical frame.
pub fn free_frame(phys_addr: u64) {
    free_pages(phys_addr, 1);
}

/// Reserve a physical range so the buddy allocator never hands it out.
/// Used to protect the kernel stack from PFN-database zeroing and
/// other bulk writes during early boot.
pub fn reserve_range(base: u64, size: u64) {
    let mut alloc = BUDDY_ALLOCATOR.lock();
    if mark_reserved(&mut alloc, base, size) {
        rebuild_free_lists(&mut alloc, false);
    }
}

pub(super) fn reserve_range_deferred(base: u64, size: u64) {
    mark_reserved(&mut BUDDY_ALLOCATOR.lock(), base, size);
}

fn mark_reserved(alloc: &mut BuddyAllocator, base: u64, size: u64) -> bool {
    let aligned_base = base & !0xFFF;
    let Some(aligned_end) = base
        .checked_add(size)
        .and_then(|end| end.checked_next_multiple_of(4096))
    else {
        return false;
    };
    let start_frame = aligned_base / 4096;
    let end_frame = aligned_end / 4096;
    if size == 0 || alloc.frame_infos.is_null() || alloc.num_frames == 0 {
        return false;
    }
    let region_base = alloc.base_address;
    let region_end = region_base + alloc.num_frames * 4096;
    // Only mark frames that fall inside the managed region.
    let lo = start_frame.max(region_base / 4096);
    let hi = end_frame.min(region_end / 4096);
    if lo >= hi {
        return false;
    }
    for frame in lo..hi {
        let idx = (frame - region_base / 4096) as usize;
        unsafe {
            (*alloc.frame_infos.add(idx)).flags = FRAME_RESERVED;
        }
    }
    true
}

pub(super) fn finish_boot_reservations(publish_total: bool) {
    rebuild_free_lists(&mut BUDDY_ALLOCATOR.lock(), publish_total);
}

fn rebuild_free_lists(alloc: &mut BuddyAllocator, publish_total: bool) {
    alloc.rebuild_free_lists();
    let free = alloc.free_count();
    FREE_PAGES.store(free, Ordering::SeqCst);
    if publish_total {
        TOTAL_PAGES.store(free, Ordering::SeqCst);
    }
}

/// Allocate `count` contiguous physical frames.
pub fn allocate_pages(count: u64) -> Option<u64> {
    allocate_pages_in(count, 0, u64::MAX)
}

pub(super) fn allocate_pages_in(count: u64, min: u64, end: u64) -> Option<u64> {
    let mut alloc = BUDDY_ALLOCATOR.lock();
    let result = alloc.allocate_in(count, min, end);
    if let Some(addr) = result {
        let allocation_pages = alloc.last_allocation_pages;
        FREE_PAGES.fetch_sub(
            allocation_pages.min(FREE_PAGES.load(Ordering::SeqCst)),
            Ordering::SeqCst,
        );
        // BuddyAllocator::allocate already claimed the entire rounded PFN
        // extent under the same ownership check that selected this block.
        Some(addr)
    } else {
        None
    }
}

/// Free `count` contiguous physical frames at `phys_addr`.
pub fn free_pages(phys_addr: u64, count: u64) {
    let mut alloc = BUDDY_ALLOCATOR.lock();
    let order = crate::mm::frame::order_of(count).min(MAX_BUDDY_ORDER - 1);
    let allocation_pages = 1u64 << order;
    alloc.free(phys_addr, count);
    FREE_PAGES.fetch_add(allocation_pages, Ordering::SeqCst);
    // Mirror the allocation-side reservation into the PFN database so
    // a freed buddy block becomes allocatable through the PFN allocator
    // again instead of leaking as permanently Active.
    if crate::mm::pfn::frame_sync_is_initialized() {
        let pfn_base = phys_addr / 4096;
        for offset in 0..allocation_pages {
            crate::mm::pfn::frame_sync_release(pfn_base + offset);
        }
    }
}

/// Invoke `cb` with the physical address of every frame the buddy
/// allocator considers allocated (any non-free flag). The PFN
/// database uses this at initialization time to reserve the frames
/// that were handed out before the PFN allocator came online (page
/// tables, the PFN database storage itself, and the frame
/// bookkeeping tables).
pub fn for_each_allocated_frame(mut cb: impl FnMut(u64)) {
    let buddy = BUDDY_ALLOCATOR.lock();
    if !buddy.initialised {
        return;
    }
    unsafe {
        for idx in 0..buddy.num_frames {
            let info = &*buddy.frame_infos.add(idx as usize);
            if info.flags != FRAME_FREE {
                cb(buddy.base_address + idx * 4096);
            }
        }
    }
}

/// Allocate from a specific zone.
///
/// Zone semantics enforced on top of the buddy allocator:
///
/// * `Usual` / `Movable` — plain allocation. The buddy allocator has
///   no page-migration support yet, so `Movable` is a hint only
///   (documented limitation).
/// * `Lowmem` — the whole range must land below the 4 GiB boundary;
///   an allocation that spills above it is freed again and the
///   request fails, so callers never receive frames a 32-bit DMA
///   engine cannot address.
/// * `Reserve` — reserved frames are never consumed by ordinary
///   allocation, and no reserved backing pool exists yet, so the
///   request fails closed instead of silently draining ordinary free
///   memory.
pub fn allocate_zone(zone: MemoryZone, count: u64) -> Option<u64> {
    match zone {
        MemoryZone::Reserve => None,
        MemoryZone::Usual | MemoryZone::Movable => allocate_pages(count),
        MemoryZone::Lowmem => allocate_pages_in(count, 0, 0x1_0000_0000),
    }
}

/// Increase reference count (page sharing).
///
/// Backed by the PFN database's real per-frame reference count (see
/// `pfn::reference_pfn`). Returns `false` when the frame is out of
/// range or not an active allocation.
pub fn reference(phys_addr: u64) -> bool {
    crate::mm::pfn::reference_pfn(phys_addr / 4096)
}

/// Decrease reference count (page sharing).
///
/// Backed by the PFN database's real per-frame reference count (see
/// `pfn::dereference_pfn`). Returns `true` when the caller dropped
/// the last reference and is responsible for freeing the frame.
pub fn dereference(phys_addr: u64) -> bool {
    crate::mm::pfn::dereference_pfn(phys_addr / 4096)
}

/// Get total physical memory.
pub fn get_total_physical() -> u64 {
    TOTAL_PAGES.load(Ordering::SeqCst) * 4096
}

/// Get free physical memory.
pub fn get_free_physical() -> u64 {
    FREE_PAGES.load(Ordering::SeqCst) * 4096
}

/// Convert physical address to frame index.
pub fn phys_to_frame(phys: u64) -> u64 {
    phys / 4096
}

/// Convert frame index to physical address.
pub fn frame_to_phys(frame: u64) -> u64 {
    frame * 4096
}
