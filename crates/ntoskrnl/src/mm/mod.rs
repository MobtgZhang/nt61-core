//! Memory Manager
//
//! Virtual and physical memory management. NT 6.1 layout with a
//! full page-table management implementation, a PFN database,
//! recursive self-map, MmAccessFault dispatcher, COW path, and
//! page file support.
//
//! Subsystem layout:
//!   * `constants` — unified memory management constants
//!   * `pte` — _MMPTE union and protection code translation
//!   * `pfn` — PFN database, state machine, allocation
//!   * `vas` — address spaces and the recursive self-map
//!   * `syspte` — system PTE pool
//!   * `hyperspace` — temporary mapping window
//!   * `access_fault` — page fault dispatcher
//!   * `cow` — copy-on-write
//!   * `working_set` — working set management
//!   * `zeropage` — zero-page thread
//!   * `writer` — modified/mapped page writer
//!   * `pagefile` — page file support
//!   * `frame` — old flat buddy allocator (kept as a fallback)
//!   * `heap` — kernel heap (bump)
//!   * `pool` — kernel pool
//!   * `vm` — virtual memory policy layer
//!   * `vad` — VAD tree
//!   * `mdl` — MDL
//!   * `logging` — log level system
//!   * `perf` — performance counters
//!   * `smoke` — smoke tests
//!   * `pager` — pager subsystem
//!   * `hiber` — hibernate support
//!   * `memtest` — memory test engine

/// Print a u64 in decimal via the unified serial facade. Used by
/// early-boot debug breadcrumbs inside `init()` where the `kprintln!`
/// buffered writer is not yet safe to call.
pub(crate) fn write_decimal_u64(mut x: u64) {
    if x == 0 {
        crate::hal::serial::write_string_always("0");
        return;
    }
    let mut buf = [0u8; 20];
    let mut d = 0;
    while x > 0 {
        buf[d] = b'0' + (x % 10) as u8;
        x /= 10;
        d += 1;
    }
    for i in (0..d).rev() {
        if let Ok(s) = core::str::from_utf8(&buf[i..i + 1]) {
            crate::hal::serial::write_string_always(s);
        }
    }
}

pub mod access_fault;
mod bootstrap_region;
pub mod constants;
pub mod cow;
pub mod dynamic_paging;
pub mod hiber; // Hibernate support - S3/S4 power states
pub mod hyperspace;
pub mod memtest;
pub mod pagefile;
pub mod pager; // Pager subsystem - memory pressure detection and pageout
pub mod pfn;
pub mod private_vm;
pub mod pte;
pub mod smoke;
pub mod syspte;
pub mod vas;
pub mod working_set;
pub mod writer;
pub mod zeropage; // Memory test engine for Windows Memory Diagnostic

pub mod frame;
pub mod heap;
pub mod jit_code;
mod kernel_heap_map;
mod large_heap;

/// Stable supervisor address for a complete extent of the managed RAM bank.
/// Bootstrap/firmware memory outside this bank has no alias here.
pub fn kernel_physical_alias(physical: u64, bytes: u64) -> Option<u64> {
    kernel_heap_map::address(physical, bytes)
}
pub mod logging;
pub mod mdl;
pub mod perf;
pub mod pool;
pub mod user_copy;
pub mod vad;
pub mod vm;

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

// Re-export the canonical `BootInfo` so existing `mm::BootInfo`
// imports continue to compile. The real definition lives in
// `crate::boot_types` so the loader, the kernel, and the memory
// manager all share the same struct layout.
pub use crate::boot_types::BootInfo;

#[derive(Debug, Clone, Copy)]
pub enum MemoryType {
    Usable = 7,
    Reserved = 0,
    LoaderCode = 1,
    LoaderData = 2,
    BootServicesCode = 3,
    BootServicesData = 4,
    RuntimeServicesCode = 5,
    RuntimeServicesData = 6,
    Unusable = 8,
    ACPIReclaimable = 9,
    ACPINVS = 10,
    MMIO = 11,
}

pub(super) const fn firmware_ram_available(memory_type: u32) -> bool {
    matches!(memory_type, 3 | 4 | 7)
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MemoryDescriptor {
    pub base_address: u64,
    pub length: u64,
    pub memory_type: u32,
    pub acpi_extended: u32,
}

pub struct FrameDatabase {
    pub total_frames: u64,
    pub free_frames: u64,
    pub reserved_frames: u64,
    pub highest_frame: u64,
}

impl FrameDatabase {
    pub const fn new() -> Self {
        Self {
            total_frames: 0,
            free_frames: 0,
            reserved_frames: 0,
            highest_frame: 0,
        }
    }
    pub fn free_count(&self) -> u64 {
        self.free_frames
    }
    pub fn total_count(&self) -> u64 {
        self.total_frames
    }
}

impl Default for FrameDatabase {
    fn default() -> Self {
        Self::new()
    }
}

/// Default boot RAM base. The kernel image is loaded at 1 MiB by
/// both grub (multiboot) and the UEFI stub.
pub const BOOT_RAM_BASE: u64 = 0x0010_0000; // 1 MiB

/// Default boot RAM size. The QEMU command line passes
/// `-m 8G` but the buddy allocator and the PFN database must
/// scale to whatever the firmware reports. The hard upper bound
/// the bookkeeping is designed for is 192 GiB; below that the
/// tables are sized dynamically at boot. QEMU's default 8 GiB
/// fit comfortably; in production the same code handles
/// 2 GiB / 8 GiB / 32 GiB / 192 GiB machines with no change to
/// the init sequence.
pub const BOOT_RAM_SIZE: u64 = 8 * 1024 * 1024 * 1024; // 8 GiB (QEMU default)

pub use constants::{MAX_RAM_BYTES, MAX_RAM_FRAMES};

#[cfg(target_arch = "mips64")]
const MAX_RAM_SPAN: u64 = MAX_RAM_BYTES + crate::arch::mips64el::platform::QEMU_RAM_HOLE;
#[cfg(not(target_arch = "mips64"))]
const MAX_RAM_SPAN: u64 = MAX_RAM_BYTES;

static INSTALLED_RAM_BYTES: AtomicU64 = AtomicU64::new(0);

pub(super) fn bootstrap_ram_address(physical: u64, bytes: u64) -> Option<u64> {
    #[cfg(target_arch = "mips64")]
    {
        physical.checked_add(bytes)?;
        Some(crate::arch::mips64el::paging::ram_alias(physical))
    }
    #[cfg(not(target_arch = "mips64"))]
    {
        crate::arch::identity_map_region(physical, bytes).then_some(physical)
    }
}

fn bootstrap_kernel_physical_range(start: u64, bytes: u64) -> Option<core::ops::Range<u64>> {
    let last = start.checked_add(bytes.checked_sub(1)?)?;
    #[cfg(target_arch = "mips64")]
    let (start, last) = {
        use crate::arch::mips64el::paging::direct_phys;
        (direct_phys(start)?, direct_phys(last)?)
    };
    (start.checked_add(bytes - 1)? == last).then_some(start..last.checked_add(1)?)
}

fn ensure_bootstrap_heap_access(base: u64, size: u64) -> bool {
    #[cfg(target_arch = "mips64")]
    return bootstrap_kernel_physical_range(base, size).is_some();
    #[cfg(not(target_arch = "mips64"))]
    crate::arch::identity_map_region(base, size)
}

/// Initialise the entire memory manager.
///
/// `boot_info` supplies the firmware-provided memory map. We use
/// it to determine the actual RAM range, which can be anything
/// from 2 GiB up to `MAX_RAM_BYTES` (192 GiB). The default QEMU
/// memory size is 8 GiB.
///
/// The order is:
/// 1. Buddy frame allocator — sized
///    from the memory map, not a hard-coded constant.
/// 2. Virtual memory subsystem: install the recursive self-map and
///    the PML4 for the system address space.
/// 3. PFN database: build a database for the entire physical memory
///    and seed the free list with the usable PFNs.
/// 4. System PTE pool, hyperspace window, working-set,
///    zero-page, writer, page file.
pub fn init(boot_info: &BootInfo) {
    // ============================================================
    // FULL MM INITIALIZATION
    // ============================================================
    //
    // This is the *authoritative* Phase 0 of the Windows 6.1 boot
    // sequence.  We bring up the buddy allocator, install the
    // recursive self-map, build the PFN database, and finally
    // expose the system PTE pool, hyperspace window, working-set
    // manager, zero-page thread, modified writer and page-file
    // subsystem.  The `INITIALIZED` flag is flipped to true *only*
    // once every subsystem is up — the page-fault dispatcher reads
    // this flag to decide between `early_pf_halt` (no MM) and the
    // full PFN/VAD resolution path (MM up).
    //
    // The init order is:
    //   1.  Raw UART debug breadcrumb (`MM1`).
    //   2.  Pick the largest *usable* (EfiConventionalMemory) range
    //       from the boot map → hand it to `frame::init_with_range`.
    //       If the map is missing or empty we fall back to the
    //       legacy 16 MiB region at 1 MiB.
    //   3.  Virtual address space: install the recursive PML4
    //       self-map.  Until this completes the kernel cannot
    //       dereference kernel-VA pointers through the new layout.
    //   4.  PFN database: sized from the chosen range, seeded with
    //       the free PFNs.
    //   5.  System PTE pool, hyperspace window.
    //   6.  Kernel heap, kernel pool.
    //   7.  Working-set manager, zero-page, modified writer,
    //       page-file support.
    //   8.  Set `INITIALIZED = true`.  Only after this point is the
    //       page-fault handler allowed to consult the PFN DB.
    //
    // The whole init is wrapped in a single `kprintln!` banner so
    // failures show up immediately in the serial log.

    crate::boot_debug_println!("MM1");

    // Direct UART output for diagnostic messages — bypasses kprintln
    // (which itself triggers a page fault if any of its static state
    // is unmapped). Now unified through `crate::hal::serial::write_string`.
    crate::hal::serial::write_string("MM2\r\n");

    // ------------------------------------------------------------------
    // 1. Pick a sane physical region from the boot map.
    //
    //    The largest usable descriptor is the fallback before selecting
    //    a bank spanning multiple firmware RAM descriptors.
    // ------------------------------------------------------------------
    let mut chosen_base: u64 = BOOT_RAM_BASE;
    let mut chosen_size: u64 = BOOT_RAM_SIZE; // 8 GiB default

    if boot_info.memory_map != 0 && boot_info.memory_map_entries != 0 {
        // The descriptor size is u32 in BootInfo.  Default to the
        // 24-byte NT layout if the bootloader didn't supply one
        // (older stub).
        let desc_size: usize = if boot_info.memory_descriptor_size != 0 {
            boot_info.memory_descriptor_size as usize
        } else {
            core::mem::size_of::<MemoryDescriptor>()
        };
        let count = boot_info.memory_map_entries as usize;
        let base_ptr = boot_info.memory_map as *const u8;
        // Safety: the bootloader guarantees the memory map is
        // identity-mapped physical memory that we can read.
        unsafe {
            let mut best_size: u64 = 0;
            let mut best_high_base: u64 = 0;
            let mut best_high_size: u64 = 0;
            let mut best_usable_base: u64 = 0;
            let mut best_usable_size: u64 = 0;
            for i in 0..count {
                let p = base_ptr.add(i * desc_size) as *const MemoryDescriptor;
                let entry = core::ptr::read_unaligned(p);
                let ty = entry.memory_type;
                // The HAL reads ACPI tables on demand, so their RAM is not reusable.
                let usable = firmware_ram_available(ty);
                if !usable {
                    continue;
                }
                // Sanity-check the range: the base must be page-
                // aligned. Regions inside the bootstrap identity
                // window are preferred; regions above the window are
                // tracked as a fallback because
                // `ensure_low_identity_map` maps arbitrary physical
                // ranges on demand (its PML4/PDPT/PD walk is not
                // bounded by the 4 GiB bootstrap window).
                if entry.base_address & 0xFFF != 0 {
                    continue;
                }
                if entry.length > best_usable_size {
                    best_usable_size = entry.length;
                    best_usable_base = entry.base_address;
                }
                match crate::arch::identity_mapping_limit() {
                    Some(limit) if entry.base_address >= limit => {
                        if entry.length > best_high_size {
                            best_high_size = entry.length;
                            best_high_base = entry.base_address;
                        }
                    }
                    _ => {
                        if entry.length > best_size {
                            best_size = entry.length;
                            chosen_base = entry.base_address;
                            chosen_size = entry.length;
                        }
                    }
                }
            }
            if best_size == 0 {
                if best_high_size > 0 {
                    // No region inside the bootstrap window: use the
                    // largest region above it. `ensure_low_identity_map`
                    // maps the range on demand, so the PFN database can
                    // live in high memory.
                    crate::hal::serial::write_string(
                        "[mm] No low-memory region; using high memory for bootstrap\r\n",
                    );
                    chosen_base = best_high_base;
                    chosen_size = best_high_size;
                } else {
                    // No usable entries at all — fall back.
                    crate::hal::serial::write_string(
                        "[mm] No usable memory in map, falling back\r\n",
                    );
                    chosen_base = BOOT_RAM_BASE;
                    chosen_size = 16 * 1024 * 1024;
                }
            }

            crate::hal::serial::write_string_always("[mm] map entries=");
            write_decimal_u64(count as u64);
            crate::hal::serial::write_string_always(" descriptor=");
            write_decimal_u64(desc_size as u64);
            crate::hal::serial::write_string_always("\r\n");
            for i in 0..count.min(80) {
                let p = base_ptr.add(i * desc_size) as *const MemoryDescriptor;
                let entry = core::ptr::read_unaligned(p);
                crate::hal::serial::write_string_always("[mm] map[");
                write_decimal_u64(i as u64);
                crate::hal::serial::write_string_always("] base=");
                crate::hal::serial::write_hex_u64_always(entry.base_address);
                crate::hal::serial::write_string_always(" size=");
                crate::hal::serial::write_hex_u64_always(entry.length);
                crate::hal::serial::write_string_always(" type=");
                write_decimal_u64(entry.memory_type as u64);
                crate::hal::serial::write_string_always("\r\n");
            }
            crate::hal::serial::write_string_always("[mm] best low=");
            write_decimal_u64(best_size);
            crate::hal::serial::write_string_always(" high=");
            write_decimal_u64(best_high_size);
            crate::hal::serial::write_string_always("\r\n");

            // A tiny low-memory island cannot host both the heap and
            // the page allocator. Prefer a large high-memory region in
            // that case; AArch64/RISC-V/LoongArch map such pages on
            // demand, and x86_64 can already address them directly.
            if best_size < 64 * 1024 * 1024 && best_high_size >= 64 * 1024 * 1024 {
                crate::hal::serial::write_string_always(
                    "[mm] low region too small; using high memory for bootstrap\r\n",
                );
                chosen_base = best_high_base;
                chosen_size = best_high_size;
            }

            if best_usable_size >= 64 * 1024 * 1024 {
                chosen_base = best_usable_base;
                chosen_size = best_usable_size;
            }
        }
    }

    // EDK2/AArch64 can report only a tiny low-memory island in its UEFI
    // memory map even when QEMU's Device Tree advertises the full RAM.
    // Use the FDT `memory` node as the authoritative fallback so PFN
    // initialization does not exhaust the 16 MiB island.
    if boot_info.device_tree_base != 0 && boot_info.device_tree_size != 0 {
        let fdt_base = boot_info.device_tree_base;
        let fdt_size = boot_info.device_tree_size;
        if crate::arch::identity_map_region(fdt_base, fdt_size as u64) {
            // SAFETY: the loader captures a runtime-surviving FDT and we
            // have just mapped it into the kernel identity window.
            if let Some(tree) = unsafe {
                crate::arch::common::device_tree::DeviceTree::new(fdt_base as *const u8, fdt_size)
            } {
                let mut fdt_base = 0u64;
                let mut fdt_size = 0u64;
                tree.for_each_property(|node, name, value, address_cells, size_cells| {
                    if name != b"reg" || !node.starts_with(b"memory") {
                        return false;
                    }
                    let ranges = crate::arch::common::device_tree::parse_reg_ranges_public(
                        value,
                        address_cells,
                        size_cells,
                    );
                    for range in ranges.iter().filter(|range| range.size != 0) {
                        if range.size > fdt_size {
                            fdt_base = range.base;
                            fdt_size = range.size;
                        }
                    }
                    false
                });
                crate::hal::serial::write_string_always("[mm] fdt memory=");
                crate::hal::serial::write_hex_u64_always(fdt_base);
                crate::hal::serial::write_string_always(" size=");
                crate::hal::serial::write_hex_u64_always(fdt_size);
                crate::hal::serial::write_string_always("\r\n");
                if fdt_size >= 64 * 1024 * 1024
                    && chosen_size < 64 * 1024 * 1024
                    && fdt_size > chosen_size
                {
                    chosen_base = fdt_base;
                    chosen_size = fdt_size;
                    crate::hal::serial::write_string_always(
                        "[mm] using FDT memory for bootstrap\r\n",
                    );
                }
            }
        }
    }

    // Round down to a 4 KiB boundary and make sure we have at
    // least 16 MiB.
    chosen_size &= !0xFFFu64;
    if chosen_size < 16 * 1024 * 1024 {
        chosen_size = 16 * 1024 * 1024;
    }

    chosen_size = chosen_size.min(MAX_RAM_BYTES);

    let stride = if boot_info.memory_descriptor_size != 0 {
        boot_info.memory_descriptor_size as usize
    } else {
        core::mem::size_of::<MemoryDescriptor>()
    };
    let count = if boot_info.memory_map == 0 {
        0
    } else {
        boot_info.memory_map_entries as usize
    };
    let descriptor = |index| unsafe {
        core::ptr::read_unaligned(
            (boot_info.memory_map as *const u8)
                .add(index * stride)
                .cast::<MemoryDescriptor>(),
        )
    };
    let installed = if boot_info.installed_ram_bytes != 0 {
        boot_info.installed_ram_bytes
    } else {
        (0..count)
            .map(descriptor)
            .filter(|entry| matches!(entry.memory_type, 1..=10 | 14))
            .fold(0u64, |sum, entry| sum.saturating_add(entry.length))
    };
    INSTALLED_RAM_BYTES.store(installed, Ordering::Relaxed);

    #[cfg(target_arch = "mips64")]
    let span_limit = if (1..=MAX_RAM_BYTES).contains(&boot_info.installed_ram_bytes) {
        MAX_RAM_SPAN
    } else {
        MAX_RAM_BYTES
    };
    #[cfg(not(target_arch = "mips64"))]
    let span_limit = MAX_RAM_SPAN;

    // A single firmware descriptor can be much smaller than available RAM
    // after the loader has allocated images and volume snapshots. Select a
    // bounded bank covering multiple usable islands. The reservation passes
    // below exclude every non-usable descriptor and unlisted hole again.
    if count != 0 {
        if let Some(region) = bootstrap_region::select(
            count,
            |index| {
                let entry = descriptor(index);
                (entry.base_address, entry.length, entry.memory_type)
            },
            span_limit,
        ) {
            if region.usable >= chosen_size || region.size > frame::STATIC_COVERAGE {
                chosen_base = region.base;
                chosen_size = region.size;
                crate::hal::serial::write_string_always("[mm] multi-descriptor usable bytes=");
                write_decimal_u64(region.usable);
                crate::hal::serial::write_string_always("\r\n");
            }
        }
    }

    let live_ranges = [
        (boot_info.ntoskrnl_image_base, boot_info.ntoskrnl_image_size),
        (boot_info.kernel_physical_base, boot_info.kernel_size),
        (boot_info.hal_image_base, boot_info.hal_image_size),
        (boot_info.bootvid_image_base, boot_info.bootvid_image_size),
        (boot_info.kernel_stack_base, boot_info.kernel_stack_size),
        (boot_info.framebuffer_base, boot_info.framebuffer_size),
    ];

    {
        // Print the chosen region. The hex formatting and decimal
        // MB count stay local; the serial output goes through the
        // unified facade.
        crate::hal::serial::write_string_always("[mm] region=");
        let hex = b"0123456789abcdef";
        for shift in (0..16u32).rev() {
            let c = hex[((chosen_base >> (shift * 4)) & 0xF) as usize];
            let arr = [c];
            if let Ok(s) = core::str::from_utf8(&arr) {
                crate::hal::serial::write_string_always(s);
            }
        }
        crate::hal::serial::write_string_always(" size=");
        let size_mb = chosen_size / (1024 * 1024);
        write_decimal_u64(size_mb);
        crate::hal::serial::write_string_always("M\r\n");
    }

    // ------------------------------------------------------------------
    // 2. Frame allocator (buddy). This is the first thing we bring
    //    up: every later subsystem (PFN DB, heap, pool) needs to be
    //    able to allocate physical frames.
    //
    //    Small banks fit the bootstrap table. For larger banks, reserve
    //    bookkeeping storage directly from firmware-confirmed RAM.
    // ------------------------------------------------------------------
    if chosen_size <= frame::STATIC_COVERAGE {
        frame::init_with_range(chosen_base, chosen_size);
    } else {
        let bytes = frame::table_bytes(chosen_size);
        let storage_in = |floor: u64, ceiling: u64| {
            (0..count)
                .map(descriptor)
                .filter(|entry| entry.memory_type == 7)
                .filter_map(|entry| {
                    let start = entry
                        .base_address
                        .max(chosen_base)
                        .max(floor)
                        .checked_next_multiple_of(4096)?;
                    let mut end = entry
                        .base_address
                        .checked_add(entry.length)?
                        .min(chosen_base + chosen_size)
                        .min(ceiling)
                        & !4095;
                    loop {
                        let physical = end.checked_sub(bytes)?;
                        if physical < start {
                            return None;
                        }
                        let overlap = live_ranges.iter().copied().find(|&(base, size)| {
                            size != 0 && base < end && base.saturating_add(size) > physical
                        });
                        if let Some((base, _)) = overlap {
                            end = base & !4095;
                        } else {
                            return Some((end - start, physical));
                        }
                    }
                })
                .max()
                .is_some_and(|(_, physical)| {
                    frame::init_dynamic(chosen_base, chosen_size, physical)
                })
        };
        // The firmware may already provide page tables for RAM above 4 GiB.
        // Use that range if snapshots and boot images leave no usable low run.
        #[cfg(target_arch = "x86_64")]
        let initialized = storage_in(0, 1 << 32) || storage_in(1 << 32, u64::MAX);
        #[cfg(not(target_arch = "x86_64"))]
        let initialized = storage_in(0, u64::MAX);
        assert!(
            initialized,
            "cannot map physical frame metadata for {chosen_size:#x} bytes of RAM"
        );
    }

    // The loader places ntoskrnl/HAL/BOOTVID inside the same physical
    // bank the buddy allocator manages. Those images are live before
    // the PFN database exists, so reserve them before any buddy
    // allocation can hand out one of their frames.
    for (image_base, image_size) in live_ranges {
        if image_base != 0 && image_size != 0 {
            crate::hal::serial::write_string_always("[mm] loader image reserve base=0x");
            crate::hal::serial::write_hex_u64_always(image_base);
            crate::hal::serial::write_string_always(" size=0x");
            crate::hal::serial::write_hex_u64_always(image_size);
            crate::hal::serial::write_string_always("\r\n");
            frame::reserve_range_deferred(image_base, image_size);
        }
    }
    if cfg!(target_arch = "aarch64")
        && boot_info.kernel_physical_base != 0
        && boot_info.kernel_size != 0
    {
        crate::arch::set_kernel_image_range(boot_info.kernel_physical_base, boot_info.kernel_size);
    } else if boot_info.ntoskrnl_image_base != 0 && boot_info.ntoskrnl_image_size != 0 {
        crate::arch::set_kernel_image_range(
            boot_info.ntoskrnl_image_base,
            boot_info.ntoskrnl_image_size,
        );
    }

    crate::mm::vas::reserve_boot_stack(boot_info.kernel_stack_base, boot_info.kernel_stack_size);

    // The FDT can describe a broad RAM bank, while UEFI exposes reserved,
    // ACPI, NVS and MMIO holes inside that bank. Reserve those holes before
    // anything allocates from the buddy; otherwise the PFN allocator can
    // later zero a live firmware page and silently corrupt boot state.
    if boot_info.memory_map != 0 && boot_info.memory_map_entries != 0 {
        let desc_size = if boot_info.memory_descriptor_size != 0 {
            boot_info.memory_descriptor_size as usize
        } else {
            core::mem::size_of::<MemoryDescriptor>()
        };
        let count = boot_info.memory_map_entries as usize;
        let base_ptr = boot_info.memory_map as *const u8;
        for index in 0..count {
            let entry = unsafe {
                core::ptr::read_unaligned(base_ptr.add(index * desc_size) as *const MemoryDescriptor)
            };
            if firmware_ram_available(entry.memory_type) {
                continue;
            }
            let start = entry.base_address.max(chosen_base);
            let end = entry
                .base_address
                .saturating_add(entry.length)
                .min(chosen_base.saturating_add(chosen_size));
            if end > start {
                frame::reserve_range_deferred(start, end - start);
            }
        }

        // UEFI descriptors do not necessarily tile the FDT's RAM bank.
        // A descriptor list can leave an unlisted hole between ranges
        // (QEMU/EDK2 ends the 8 GiB bank with one at 0x47FF0000). The
        // buddy allocator must never treat such a hole as allocatable.
        let mut usable_ranges = [(0u64, 0u64); 256];
        let mut usable_count = 0usize;
        let chosen_end = chosen_base.saturating_add(chosen_size);
        for index in 0..count {
            let entry = unsafe {
                core::ptr::read_unaligned(base_ptr.add(index * desc_size) as *const MemoryDescriptor)
            };
            if !firmware_ram_available(entry.memory_type) {
                continue;
            }
            let start = entry.base_address.max(chosen_base);
            let end = entry
                .base_address
                .saturating_add(entry.length)
                .min(chosen_end);
            if end > start && usable_count < usable_ranges.len() {
                usable_ranges[usable_count] = (start, end);
                usable_count += 1;
            }
        }
        for index in 0..usable_count {
            let mut best = index;
            for candidate in index + 1..usable_count {
                if usable_ranges[candidate].0 < usable_ranges[best].0 {
                    best = candidate;
                }
            }
            usable_ranges.swap(index, best);
        }
        let mut cursor = chosen_base;
        for index in 0..usable_count {
            let (start, end) = usable_ranges[index];
            if start > cursor {
                frame::reserve_range_deferred(cursor, start - cursor);
            }
            cursor = cursor.max(end);
        }
        if chosen_end > cursor {
            frame::reserve_range_deferred(cursor, chosen_end - cursor);
        }
    }

    #[cfg(target_arch = "aarch64")]
    crate::arch::aarch64::paging::visit_bootstrap_table_frames(|physical| {
        frame::reserve_range_deferred(physical, 4096);
    });

    frame::finish_boot_reservations(true);
    crate::hal::serial::write_string("MM3 frame_init_done\r\n");

    // The kernel heap owns a contiguous run of physical pages before the
    // PFN allocator is initialized. Allocating it first lets `pfn::init`
    // reserve those pages immediately after seeding the database; otherwise
    // the PFN allocator can hand the same page to user mappings and zero
    // over live kernel-pool objects such as EPROCESS.
    crate::hal::serial::write_string("[mm] heap::init/about\r\n");
    heap::init();
    crate::hal::serial::write_string("[mm] heap::init done\r\n");

    // Map the heap immediately after its contiguous run is configured.
    // On AArch64/RISC-V/LoongArch this is required before any heap-backed
    // allocator can be touched; deferring the map until after `pfn::init`
    // makes the PFN database initialization fault on its first allocation.
    if let Some((base, size)) = heap::KERNEL_HEAP.configured_region() {
        let mapped = ensure_bootstrap_heap_access(base as u64, size as u64);
        crate::hal::serial::write_string_always("[mm] bootstrap heap mapping result=");
        crate::hal::serial::write_string_always(if mapped { "ok" } else { "fail" });
        crate::hal::serial::write_string_always("\r\n");
        if !mapped {
            crate::hal::serial::write_string(
                "[mm] WARN: bootstrap heap is not mapped; pool operations may fault\r\n",
            );
        }
    }

    // CRITICAL FIX: Initialize PFN database BEFORE vas::init().
    // `vas::init` calls `pfn::allocate_pfn()` to get pages for the
    // self-map page-table chain, so PFN DB must come up first.
    crate::hal::serial::write_string("[mm] pfn::init starting\r\n");
    // Reserve the current kernel stack so the PFN database zeroing
    // (which can span several MB) does not overwrite it. On
    // LoongArch64 the buddy allocator's region includes the stack
    // set up by the trampoline; without this reservation, the
    // first multi-MB allocation from the buddy can overlap it.
    #[cfg(any(
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "aarch64"
    ))]
    {
        let sp: u64;
        unsafe {
            #[cfg(target_arch = "riscv64")]
            core::arch::asm!("mv {}, sp", out(reg) sp, options(nostack, preserves_flags));
            #[cfg(target_arch = "loongarch64")]
            core::arch::asm!("move {}, $sp", out(reg) sp, options(nostack, preserves_flags));
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!("mov {}, sp", out(reg) sp, options(nostack, preserves_flags));
        }
        crate::hal::serial::write_string_always("[mm] stack sp=0x");
        crate::hal::serial::write_hex_u64_always(sp);
        crate::hal::serial::write_string_always("\r\n");
        // Reserve 4 MiB below the current SP (the stack grows down)
        // plus 64 KiB above it (alignment slop).
        let stack_base = sp.saturating_sub(4 * 1024 * 1024);
        let stack_size = 4 * 1024 * 1024 + 64 * 1024;
        crate::mm::frame::reserve_range(stack_base, stack_size);
        crate::hal::serial::write_string("[mm] stack reserved: base=0x");
        crate::hal::serial::write_hex_u64_always(stack_base);
        crate::hal::serial::write_string(" size=0x");
        crate::hal::serial::write_hex_u64_always(stack_size);
        crate::hal::serial::write_string("\r\n");
    }
    let base_pfn = chosen_base / 4096;
    let pfn_count = chosen_size / 4096;
    crate::hal::serial::write_string_always("[MM] pfn args base=0x");
    write_decimal_u64(base_pfn);
    crate::hal::serial::write_string_always(" count=");
    write_decimal_u64(pfn_count);
    crate::hal::serial::write_string_always("\r\n");
    pfn::init(base_pfn, pfn_count);

    // `pfn::init` seeds every PFN in the chosen bank as free. Mirror the
    // buddy allocator's firmware-hole exclusions into the PFN database;
    // otherwise the zero-page worker can hand out and zero a reserved or
    // unlisted frame even though the buddy allocator protected it.
    if boot_info.memory_map != 0 && boot_info.memory_map_entries != 0 {
        let desc_size = if boot_info.memory_descriptor_size != 0 {
            boot_info.memory_descriptor_size as usize
        } else {
            core::mem::size_of::<MemoryDescriptor>()
        };
        let count = boot_info.memory_map_entries as usize;
        let base_ptr = boot_info.memory_map as *const u8;
        for index in 0..count {
            let entry = unsafe {
                core::ptr::read_unaligned(base_ptr.add(index * desc_size) as *const MemoryDescriptor)
            };
            if firmware_ram_available(entry.memory_type) {
                continue;
            }
            let start = entry.base_address.max(chosen_base);
            let end = entry
                .base_address
                .saturating_add(entry.length)
                .min(chosen_base.saturating_add(chosen_size));
            if end > start {
                let start_pfn = start >> 12;
                let end_pfn = end >> 12;
                if end_pfn > start_pfn {
                    crate::mm::pfn::reserve_pfn_range(start_pfn, end_pfn - start_pfn);
                }
            }
        }
    }

    crate::hal::serial::write_string_always("[MM] buddy sweep about\r\n");

    // Reserve every frame the buddy allocator has already handed out
    // (page tables, the PFN database storage itself, the frame
    // bookkeeping tables). `seed_free` marked the full tracked range
    // free; without this sweep the PFN allocator can hand out a live
    // bootstrap page and let its new contents overwrite the PFN
    // database (observed as PFN_LIST_CORRUPT / STOP 0xE2 on riscv64
    // during the first `identity_map_region` after `vas::init`).
    {
        let mut reserved = 0u64;
        let mut unique = 0u64;
        let mut duplicate = 0u64;
        let mut min_pfn = u64::MAX;
        let mut max_pfn = 0u64;
        crate::mm::frame::for_each_allocated_frame(|pa| {
            let pfn = pa / 4096;
            min_pfn = min_pfn.min(pfn);
            max_pfn = max_pfn.max(pfn);
            if let Some(entry) = crate::mm::pfn::get_entry(pfn) {
                if unsafe { (*entry).state() } == crate::mm::pfn::MMPFNSTATE::Free {
                    unique += 1;
                } else {
                    duplicate += 1;
                }
            }
            if crate::mm::pfn::reserve_pfn(pa / 4096) {
                reserved += 1;
            }
        });
        crate::hal::serial::write_string_always("[MM] buddy sweep done\r\n");
        crate::hal::serial::write_string_always("[mm] reserved buddy frames: 0x");
        write_decimal_u64(reserved);
        crate::hal::serial::write_string_always(" unique=");
        write_decimal_u64(unique);
        crate::hal::serial::write_string_always(" dup=");
        write_decimal_u64(duplicate);
        crate::hal::serial::write_string_always(" range=");
        write_decimal_u64(min_pfn);
        crate::hal::serial::write_string_always("..");
        write_decimal_u64(max_pfn);
        let (head, count) = crate::mm::pfn::get_free_list_stats();
        crate::hal::serial::write_string_always(" free_head=");
        write_decimal_u64(head);
        crate::hal::serial::write_string_always(" free_list_count=");
        write_decimal_u64(count);
        crate::hal::serial::write_string_always("\r\n");
    }

    crate::hal::serial::write_string_always("MM3b pfn_init_done\r\n");

    crate::hal::serial::write_string_always("MM4a vas_init_about\r\n");
    vas::init();

    {
        let (head, count) = pfn::get_free_list_stats();
        crate::hal::serial::write_string_always("[MMCHK] after vas head=");
        write_decimal_u64(head);
        crate::hal::serial::write_string_always(" count=");
        write_decimal_u64(count);
        crate::hal::serial::write_string_always("\r\n");
    }
    crate::hal::serial::write_string_always("MM4 vas_init_done\r\n");
    #[cfg(target_arch = "loongarch64")]
    crate::arch::loongarch64::paging::vector_page_check("mm4");

    // ------------------------------------------------------------------
    // 5. System PTE pool, hyperspace window.
    // ------------------------------------------------------------------
    syspte::init();
    hyperspace::init();

    {
        let (head, count) = pfn::get_free_list_stats();
        crate::hal::serial::write_string_always("[MMCHK] after syspte/hyper head=");
        write_decimal_u64(head);
        crate::hal::serial::write_string_always(" count=");
        write_decimal_u64(count);
        crate::hal::serial::write_string_always("\r\n");
    }

    crate::hal::serial::write_string_always("MM6 syspte_hyperspace_done\r\n");
    #[cfg(target_arch = "loongarch64")]
    crate::arch::loongarch64::paging::vector_page_check("mm6");

    // ------------------------------------------------------------------
    pool::init();
    crate::hal::serial::write_string_always("MM7 heap_pool_done\r\n");
    #[cfg(target_arch = "loongarch64")]
    crate::arch::loongarch64::paging::vector_page_check("mm7");

    {
        let (head, count) = pfn::get_free_list_stats();
        crate::hal::serial::write_string_always("[MMCHK] after pool head=");
        write_decimal_u64(head);
        crate::hal::serial::write_string_always(" count=");
        write_decimal_u64(count);
        crate::hal::serial::write_string_always("\r\n");
    }

    working_set::init();
    zeropage::init();
    writer::init();
    pagefile::init();

    {
        let (head, count) = pfn::get_free_list_stats();
        crate::hal::serial::write_string_always("[MMCHK] after pagefile head=");
        write_decimal_u64(head);
        crate::hal::serial::write_string_always(" count=");
        write_decimal_u64(count);
        crate::hal::serial::write_string_always("\r\n");
    }

    crate::hal::serial::write_string_always("MM8 subsystems_done\r\n");
    #[cfg(target_arch = "loongarch64")]
    crate::arch::loongarch64::paging::vector_page_check("mm8");

    #[cfg(target_arch = "riscv64")]
    unsafe {
        let handoff_ranges = [
            (
                boot_info as *const BootInfo as u64,
                core::mem::size_of::<BootInfo>() as u64,
            ),
            (boot_info.memory_map, boot_info.memory_map_size_bytes),
            (
                boot_info.device_tree_base,
                u64::from(boot_info.device_tree_size),
            ),
            (
                boot_info.boot_driver_records,
                u64::from(boot_info.boot_driver_records_count.min(64))
                    * core::mem::size_of::<crate::boot_types::BootDriverLoadRecord>() as u64,
            ),
        ];
        for (base, size) in handoff_ranges {
            if base != 0 && size != 0 {
                assert!(
                    vas::ensure_low_identity_map(base, size),
                    "Sv39 boot handoff at {base:#x}"
                );
            }
        }
        let root = crate::arch::riscv64::paging::read_page_root_pfn();
        crate::arch::riscv64::paging::load_page_root(root);
    }

    // Every future process inherits these immutable supervisor aliases.
    // Allocate backing frames on demand, without adding root-local mappings
    // from inside the global allocator after process creation.
    let ram = (0..count)
        .map(descriptor)
        .filter(|entry| matches!(entry.memory_type, 1..=10 | 14))
        .map(|entry| {
            (
                entry.base_address,
                entry.base_address.saturating_add(entry.length),
            )
        });
    let fallback = (count == 0).then_some((chosen_base, chosen_base + chosen_size));
    if kernel_heap_map::init(chosen_base, chosen_size, ram.chain(fallback)) {
        crate::hal::serial::write_string_always("[mm] shared kernel heap aliases ready\r\n");
    } else {
        crate::hal::serial::write_string_always("[mm] shared kernel heap aliases unavailable\r\n");
    }

    // No PFN entry pointers escape this boot phase. User image mappings may
    // replace the low identity addresses, including the database's storage.
    if !frame::protect_table() || !unsafe { pfn::protect_database() } {
        crate::hal::serial::write_string_always("[FATAL] PFN kernel alias unavailable\r\n");
        crate::ke::bugcheck::bugcheck_with(
            crate::ke::bugcheck::BugCheckCode::PfnListCorrupt,
            pfn::get_database_phys(),
            pfn::get_database_bytes() as u64,
            chosen_base,
            chosen_size,
        );
    }
    crate::hal::serial::write_string_always("[mm] PFN storage protected by kernel mapping\r\n");
    report_boot_ram();
    if jit_code::init(chosen_base) {
        crate::hal::serial::write_string_always("[mm] guest JIT code window ready\r\n");
    }

    // ------------------------------------------------------------------
    // 8. Mark MM as fully initialized.  After this point the
    //    page-fault handler will consult the PFN DB to resolve
    //    demand-zero faults.
    // ------------------------------------------------------------------
    INITIALIZED.store(true, Ordering::SeqCst);

    // CRITICAL-001 root cause fix: flip the early/late logging gate.
    // `kprintln!` previously pulled in `BufferWriter::copy_from_slice`
    // which LLVM lowered to a `memcpy` thunk; that thunk went through
    // PLT indirection that wasn't always resolved at the very start
    // of the boot sequence.  Now that the MM is up (and the page
    // fault handler has the PFN database + zero-page allocator
    // wired up), `kprintln!` is safe to use in its full form.
    crate::rtl::klog::mark_post_mm();

    crate::hal::serial::write_string_always("MM9 full_init_done\r\n");
}

/// True once `init()` has successfully completed. The page fault
/// handler reads this to detect fatal pre-MM faults.
static INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Returns true if the memory manager has been fully initialised.
pub fn is_initialized() -> bool {
    INITIALIZED.load(Ordering::SeqCst)
}

/// CRITICAL-007: Fatal out-of-memory handler. Emits a structured
/// diagnostic to the serial console and then halts the CPU.
///
/// This function does not return. Callers (e.g. the per-CPU area
/// allocator, the IST stack allocator) use it instead of silently
/// returning `null` from `pool::allocate()`, which would otherwise
/// leave the kernel running with corrupted per-CPU state.
#[cold]
#[inline(never)]
pub fn fatal_alloc<T>(tag: &'static str) -> *mut T {
    crate::hal::serial::write_string_always("[MM-FATAL] OOM at ");
    crate::hal::serial::write_string(tag);
    crate::hal::serial::write_string("\r\n");
    crate::arch::halt_loop();
}

pub fn get_total_physical() -> u64 {
    frame::get_total_physical()
}
pub fn get_installed_physical() -> u64 {
    INSTALLED_RAM_BYTES.load(Ordering::Relaxed)
}
pub fn get_free_physical() -> u64 {
    if pfn::is_initialized() {
        pfn::get_free_pfns() * 4096
    } else {
        frame::get_free_physical()
    }
}

fn report_boot_ram() {
    crate::hal::serial::write_string_always("[mm] installed bytes=");
    write_decimal_u64(get_installed_physical());
    crate::hal::serial::write_string_always(" managed bytes=");
    write_decimal_u64(get_total_physical());
    crate::hal::serial::write_string_always(" free bytes=");
    write_decimal_u64(get_free_physical());
    crate::hal::serial::write_string_always("\r\n");

    if let Some(physical) = frame::allocate_pages_in(1, 1 << 32, u64::MAX) {
        let high_page =
            kernel_physical_alias(physical, 4096).expect("missing high RAM alias") as *mut u64;
        unsafe {
            high_page.write_volatile(physical);
            assert_eq!(high_page.read_volatile(), physical);
            high_page.write_volatile(0);
        }
        frame::free_frame(physical);
        crate::hal::serial::write_string_always("[mm] high RAM read/write verified at 0x");
        crate::hal::serial::write_hex_u64_always(physical);
        crate::hal::serial::write_string_always("\r\n");
    }
}
pub fn virt_to_phys(virt: u64) -> Option<u64> {
    vm::virt_to_phys(virt)
}
pub fn allocate_pages(count: u64) -> Option<u64> {
    frame::allocate_pages(count)
}
pub fn free_pages(phys: u64, count: u64) {
    frame::free_pages(phys, count)
}

/// End-to-end smoke test for the memory manager. The full
/// implementation lives in the `smoke` submodule; this is a
/// re-export so callers can write `mm::smoke_test()`.
pub fn smoke_test() -> bool {
    smoke::smoke_test()
}

/// Re-export pager subsystem functions for external access
pub use pager::{
    check_and_pageout, emergency_pageout, get_memory_pressure, get_stats as get_pager_stats,
    print_status as print_pager_status, MemoryPressure, PagerStats,
};

/// Re-export hibernate subsystem functions for external access
pub use hiber::{
    check_hiberfil, enter_power_state, get_stats as get_hibernate_stats,
    print_status as print_hibernate_status, HibernateStats, HibernateType, PowerState,
};

/// Re-export logging subsystem functions for external access
pub use logging::{get_log_level, set_log_level, should_log, LogLevel};

/// Re-export performance counter functions for external access
pub use perf::{
    get_page_fault_stats, get_pfn_stats, print_stats as print_perf_stats, record_cr3_switch,
    record_page_fault, record_pfn_alloc, record_pfn_free, record_syspte_alloc, record_syspte_free,
    record_tlb_invalidate, record_vad_insert, record_vad_remove, PerfCounters, PERF,
};

/// Walk the firmware memory map and pick the largest usable RAM
/// range. We use the largest range because that is what QEMU
/// reports (one contiguous block above 1 MiB) and what real
/// firmware reports on most servers. The selected range is
/// clamped to `MAX_RAM_BYTES` (192 GiB).
///
/// Falls back to `BOOT_RAM_BASE`/`BOOT_RAM_SIZE` (8 GiB at
/// 1 MiB) if the memory map is missing or has no usable range.
pub fn discover_ram(boot_info: &BootInfo) -> (u64, u64) {
    if boot_info.memory_map == 0 || boot_info.memory_map_entries == 0 {
        return (BOOT_RAM_BASE, BOOT_RAM_SIZE);
    }
    unsafe {
        let entries = boot_info.memory_map as *const MemoryDescriptor;
        let n = boot_info.memory_map_entries as usize;
        let mut best_base = BOOT_RAM_BASE;
        let mut best_size = BOOT_RAM_SIZE;
        for i in 0..n {
            let e = core::ptr::read_unaligned(entries.add(i));
            if !firmware_ram_available(e.memory_type) {
                continue;
            }
            // Skip the low 1 MiB (real-mode IVT, BDA, VGA).
            let base = if e.base_address < BOOT_RAM_BASE {
                BOOT_RAM_BASE
            } else {
                e.base_address
            };
            let end = e.base_address.saturating_add(e.length);
            let size = end.saturating_sub(base);
            if size > best_size {
                best_base = base;
                best_size = size;
            }
        }
        if best_size > MAX_RAM_BYTES {
            // // kprintln!("  [mm] clamping discovered RAM 0x{:x} to MAX_RAM_BYTES 0x{:x}",
            // //                       best_size, MAX_RAM_BYTES);
            best_size = MAX_RAM_BYTES;
        }
        (best_base, best_size)
    }
}

pub mod frame_safe;
pub mod init_state;
pub mod page_cache;
pub mod pfn_safe;
pub mod section;
pub mod tests;
