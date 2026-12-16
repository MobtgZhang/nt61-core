//! PCI (Peripheral Component Interconnect) Bus Enumeration
//
//! Implements the surface area of the `hal.dll` PCI exports:
//! bus enumeration, configuration-space access, and a small
//! helper to find a device by (vendor, device) id.
//
//! Configuration access methods:
//! - **ECAM (PCIe MMIO)**: Preferred. The MCFG ACPI table
//!   provides a physical MMIO address through which all PCI
//!   config space is accessible. This is the standard method
//!   on PCIe systems (q35/QEMU, real hardware).
//! - **Legacy CF8/CFC**: Fallback for pre-PCIe systems.
//!   r#type 1 configuration cycles via I/O ports 0xCF8/0xCFC.

// HAL PCI helpers follow the WDK naming convention
// (`PCI_COMMON_HEADER`, `HalGetBusData`, ...).
//
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

// use crate::kprintln;
use crate::hal::common::acpi::get_mcfg_info;

// =====================================================================
// Configuration access method
// =====================================================================

// One segment-zero ECAM window, with configuration mechanism #1 on x86
// for buses outside that window.
static PCI_ECAM_BASE: AtomicU64 = AtomicU64::new(0);
static PCI_ECAM_BUS_RANGE: AtomicUsize = AtomicUsize::new(0);

pub fn setup_config_method() {
    if ecam_base().is_some() {
        return;
    }
    let (base, start_bus, end_bus) = if let Some((base, start, end)) = get_mcfg_info() {
        (base, start, end)
    } else {
        let platform_window = crate::arch::common::device_tree::hardware()
            .pci_ecam
            .map(|range| (range.base, range.size));
        #[cfg(target_arch = "mips64")]
        let platform_window = platform_window.or(Some(crate::arch::mips64el::QEMU_PCIE_ECAM));
        let Some((base, size)) = platform_window else {
            return;
        };
        let buses = (size >> 20).min(256);
        if buses == 0 {
            return;
        }
        (base, 0, (buses - 1) as u8)
    };
    if base == 0 || start_bus > end_bus || base & 0xfffff != 0 {
        return;
    }
    let size = (u64::from(end_bus) - u64::from(start_bus) + 1) << 20;
    let Some(first_bus_base) = base.checked_add(u64::from(start_bus) << 20) else {
        return;
    };
    if first_bus_base.checked_add(size).is_none() {
        return;
    }
    #[cfg(not(target_arch = "mips64"))]
    if !crate::arch::identity_map_region(first_bus_base, size) {
        crate::boot_debug_println!(
            "[PCI] ECAM identity map FAILED base=0x{:x} size={}",
            first_bus_base,
            size
        );
        return;
    }
    #[cfg(target_arch = "mips64")]
    let base = crate::arch::mips64el::paging::io_alias(base);

    PCI_ECAM_BUS_RANGE.store(
        usize::from(start_bus) | (usize::from(end_bus) << 8),
        Ordering::Relaxed,
    );
    PCI_ECAM_BASE.store(base, Ordering::Release);
}

/// Bus-zero reference address for the published ECAM window.
pub fn ecam_base() -> Option<u64> {
    match PCI_ECAM_BASE.load(Ordering::Acquire) {
        0 => None,
        base => Some(base),
    }
}

fn ecam_bus_range() -> core::ops::RangeInclusive<u8> {
    let range = PCI_ECAM_BUS_RANGE.load(Ordering::Relaxed);
    (range as u8)..=((range >> 8) as u8)
}

/// Return the ECAM address for a function, or zero outside the mapped window.
pub fn ecam_address_for(bus: u8, dev: u8, func: u8) -> u64 {
    match ecam_base() {
        Some(base) if dev < 32 && func < 8 && ecam_bus_range().contains(&bus) => {
            base + (u64::from(bus) << 20) + (u64::from(dev) << 15) + (u64::from(func) << 12)
        }
        _ => 0,
    }
}

/// Enable memory-space and bus-master decoding for one function.
pub fn enable_memory_bus_master(bus: u8, device: u8, function: u8) {
    let cmd = read_config_word(bus, device, function, 0x04);
    write_config_word(bus, device, function, 0x04, cmd | 0x02 | 0x04);
}

#[cfg(target_arch = "x86_64")]
use crate::hal::x86_64::io_port::{
    read_port_uchar, read_port_ulong, read_port_ushort, write_port_uchar, write_port_ulong,
    write_port_ushort,
};

pub const PCI_CONFIG_ADDRESS: u16 = 0xCF8;
pub const PCI_CONFIG_DATA: u16 = 0xCFC;

#[cfg(target_arch = "x86_64")]
static CONFIG_PORT_LOCK: spin::Mutex<()> = spin::Mutex::new(());

#[cfg(target_arch = "x86_64")]
fn legacy_cycle<T>(slot: u32, offset: u16, operation: impl FnOnce(u16) -> T) -> T {
    // Keep local interrupt handlers out of the lock and prevent a different
    // CPU from changing the selected address between the two port operations.
    let interrupts_enabled = crate::arch::interrupts_enabled();
    if interrupts_enabled {
        crate::arch::disable_interrupts();
    }
    let result = {
        let _guard = CONFIG_PORT_LOCK.lock();
        write_port_ulong(PCI_CONFIG_ADDRESS, slot | (u32::from(offset) & 0xfc));
        operation(PCI_CONFIG_DATA + (offset & 3))
    };
    if interrupts_enabled {
        crate::arch::enable_interrupts();
    }
    result
}

enum ConfigAccess {
    Ecam(u64),
    #[cfg(target_arch = "x86_64")]
    Legacy(u32),
}

impl ConfigAccess {
    fn new(bus: u8, dev: u8, func: u8) -> Option<Self> {
        if dev >= 32 || func >= 8 {
            return None;
        }
        match ecam_address_for(bus, dev, func) {
            #[cfg(target_arch = "x86_64")]
            0 => Some(Self::Legacy(
                0x8000_0000
                    | (u32::from(bus) << 16)
                    | (u32::from(dev) << 11)
                    | (u32::from(func) << 8),
            )),
            #[cfg(not(target_arch = "x86_64"))]
            0 => None,
            base => Some(Self::Ecam(base)),
        }
    }

    fn limit(&self) -> u16 {
        match self {
            Self::Ecam(_) => 4096,
            #[cfg(target_arch = "x86_64")]
            Self::Legacy(_) => 256,
        }
    }

    // The callers align each transaction to its own width.
    fn read(&self, offset: u16, width: u16) -> u32 {
        match *self {
            Self::Ecam(base) => {
                let address = base + u64::from(offset);
                // SAFETY: This address is in the published ECAM MMIO window.
                unsafe {
                    match width {
                        4 => u32::from_le(core::ptr::read_volatile(address as *const u32)),
                        2 => u32::from(u16::from_le(core::ptr::read_volatile(
                            address as *const u16,
                        ))),
                        _ => u32::from(core::ptr::read_volatile(address as *const u8)),
                    }
                }
            }
            #[cfg(target_arch = "x86_64")]
            Self::Legacy(slot) => legacy_cycle(slot, offset, |port| match width {
                4 => read_port_ulong(port),
                2 => u32::from(read_port_ushort(port)),
                _ => u32::from(read_port_uchar(port)),
            }),
        }
    }

    fn write(&self, offset: u16, width: u16, value: u32) {
        match *self {
            Self::Ecam(base) => {
                let address = base + u64::from(offset);
                // SAFETY: This address is in the published ECAM MMIO window.
                unsafe {
                    match width {
                        4 => core::ptr::write_volatile(address as *mut u32, value.to_le()),
                        2 => core::ptr::write_volatile(address as *mut u16, (value as u16).to_le()),
                        _ => core::ptr::write_volatile(address as *mut u8, value as u8),
                    }
                }
            }
            #[cfg(target_arch = "x86_64")]
            Self::Legacy(slot) => legacy_cycle(slot, offset, |port| match width {
                4 => write_port_ulong(port, value),
                2 => write_port_ushort(port, value as u16),
                _ => write_port_uchar(port, value as u8),
            }),
        }
    }
}

/// Read aligned PCI configuration registers within the first 256 bytes.
pub fn read_config_dword(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    ConfigAccess::new(bus, dev, func)
        .map_or(u32::MAX, |config| config.read(u16::from(offset & !3), 4))
}

pub fn write_config_dword(bus: u8, dev: u8, func: u8, offset: u8, value: u32) {
    if let Some(config) = ConfigAccess::new(bus, dev, func) {
        config.write(u16::from(offset & !3), 4, value);
    }
}

/// Decode BUS_DATA_TYPE, BusNumber and PCI_SLOT_NUMBER for the supported segment.
fn config_slot(bus_data_type: u32, bus_number: u32, slot_number: u32) -> Option<ConfigAccess> {
    const PCI_CONFIGURATION: u32 = 4;
    if bus_data_type != PCI_CONFIGURATION || bus_number > 255 || slot_number > 255 {
        return None;
    }
    ConfigAccess::new(
        bus_number as u8,
        (slot_number & 31) as u8,
        (slot_number >> 5) as u8,
    )
}

fn transfer_config(
    offset: u32,
    length: usize,
    limit: u16,
    mut transfer: impl FnMut(u16, u16, usize),
) -> u32 {
    if offset >= u32::from(limit) {
        return 0;
    }
    let mut register = offset as u16;
    let end = register + length.min(usize::from(limit - register)) as u16;
    while register < end {
        let width = if register & 3 == 0 && end - register >= 4 {
            4
        } else if register & 1 == 0 && end - register >= 2 {
            2
        } else {
            1
        };
        transfer(register, width, usize::from(register) - offset as usize);
        register += width;
    }
    u32::from(end) - offset
}

pub fn get_bus_data(
    bus_data_type: u32,
    bus: u32,
    slot: u32,
    offset: u32,
    buffer: &mut [u8],
) -> u32 {
    let Some(config) = config_slot(bus_data_type, bus, slot) else {
        return 0;
    };
    if buffer.is_empty() || offset >= u32::from(config.limit()) {
        return 0;
    }
    if config.read(0, 2) == 0xffff {
        if offset != 0 {
            return 0;
        }
        let count = buffer.len().min(2);
        buffer[..count].fill(0xff);
        return count as u32;
    }
    transfer_config(offset, buffer.len(), config.limit(), |reg, width, index| {
        let value = config.read(reg, width).to_le_bytes();
        let width = usize::from(width);
        buffer[index..index + width].copy_from_slice(&value[..width]);
    })
}

pub fn set_bus_data(bus_data_type: u32, bus: u32, slot: u32, offset: u32, buffer: &[u8]) -> u32 {
    let Some(config) = config_slot(bus_data_type, bus, slot) else {
        return 0;
    };
    if buffer.is_empty() || offset >= u32::from(config.limit()) || config.read(0, 2) == 0xffff {
        return 0;
    }
    // The WDK contract protects the bridge header from native callers.
    if offset < 256 && config.read(0x0e, 1) & 0x7f == 1 {
        return 0;
    }
    transfer_config(offset, buffer.len(), config.limit(), |reg, width, index| {
        let mut value = [0; 4];
        let count = usize::from(width);
        value[..count].copy_from_slice(&buffer[index..index + count]);
        config.write(reg, width, u32::from_le_bytes(value));
    })
}

/// Decoded PCI base address register.
pub struct BarInfo {
    /// Base address (memory BARs: physical MMIO; I/O BARs: port no).
    pub base: u64,
    /// Decoded BAR size in bytes (0 when the BAR is not writable).
    pub size: u64,
    /// True when the BAR decodes I/O port space.
    pub io: bool,
}

/// Read one base address register and decode its size.
///
/// Decoding writes all-ones into the BAR and restores the original
/// value afterwards, so the firmware-assigned address survives the
/// probe (the same dance Linux `pci_size()` performs inside
/// `pci_read_bases`). 64-bit memory BARs consume the following dword
/// as the high half of the address; dropping it would decode a base
/// of 0 for every window assigned above 4 GiB.
pub fn probe_bar(bus: u8, dev: u8, func: u8, index: u8) -> Option<BarInfo> {
    if index > 5 {
        return None;
    }
    let off = 0x10 + index * 4;
    let low = read_config_dword(bus, dev, func, off);
    if low == 0 || low == 0xFFFF_FFFF {
        return None;
    }
    let io = low & 0x1 != 0;
    let is_64 = !io && (low & 0x4 != 0);
    let low_mask = if io { 0x3 } else { 0xF };

    // Save the firmware-assigned high dword before the probe so the
    // restore below puts back the real address, not the probed one.
    let mut high_orig = 0u32;
    if is_64 {
        high_orig = read_config_dword(bus, dev, func, off + 4);
    }
    crate::hal::serial::write_string_always("[PCI-BAR] index=");
    crate::hal::serial::write_hex_u64_always(index as u64);
    crate::hal::serial::write_string_always(" low=");
    crate::hal::serial::write_hex_u64_always(low as u64);
    crate::hal::serial::write_string_always(" high_orig=");
    crate::hal::serial::write_hex_u64_always(high_orig as u64);
    crate::hal::serial::write_string_always(" is64=");
    crate::hal::serial::write_hex_u64_always(is_64 as u64);
    crate::hal::serial::write_string_always("\r\n");

    // Probe the writable bits (and the high dword of 64-bit BARs).
    write_config_dword(bus, dev, func, off, 0xFFFF_FFFF);
    let probed_low = read_config_dword(bus, dev, func, off);
    let mut probed_high = 0u32;
    if is_64 {
        let high_off = off + 4;
        write_config_dword(bus, dev, func, high_off, 0xFFFF_FFFF);
        probed_high = read_config_dword(bus, dev, func, high_off);
        write_config_dword(bus, dev, func, high_off, high_orig);
    }
    crate::hal::serial::write_string_always("[PCI-BAR] probe low=");
    crate::hal::serial::write_hex_u64_always(probed_low as u64);
    crate::hal::serial::write_string_always(" high=");
    crate::hal::serial::write_hex_u64_always(probed_high as u64);
    crate::hal::serial::write_string_always("\r\n");
    // Restore the firmware-assigned addresses.
    write_config_dword(bus, dev, func, off, low);

    if probed_low == 0 {
        // Nothing writable: size unknown, report the address only.
        let base = u64::from(low & !(low_mask as u32));
        return Some(BarInfo { base, size: 0, io });
    }
    // For a 64-bit BAR whose size fits below 4 GiB, the low dword
    // already contains the complete size mask. This also avoids a
    // QEMU/OVMF configuration access quirk on high dwords. Only use
    // the high dword when the low dword is entirely writable.
    let low_mask_value = probed_low & !(low_mask as u32);
    // BAR size = ~(writable bits) + 1. For a 64-bit BAR combine both
    // probed dwords into a single u64 before inverting so the result
    // stays small and positive. A u64 negation of only the low dword
    // would produce a huge wrapped value (0xFFFFFFFF_xxxxxxxx) that
    // blows up identity_map_region.
    let combined = (u64::from(probed_high) << 32) | u64::from(low_mask_value);
    let size = (!combined).wrapping_add(1);
    let mut base = u64::from(low & !(low_mask as u32));
    if is_64 {
        base |= u64::from(high_orig) << 32;
    }
    Some(BarInfo { base, size, io })
}

pub fn read_config_word(bus: u8, dev: u8, func: u8, offset: u8) -> u16 {
    ConfigAccess::new(bus, dev, func).map_or(u16::MAX, |config| {
        config.read(u16::from(offset & !1), 2) as u16
    })
}

pub fn write_config_word(bus: u8, dev: u8, func: u8, offset: u8, value: u16) {
    if let Some(config) = ConfigAccess::new(bus, dev, func) {
        config.write(u16::from(offset & !1), 2, u32::from(value));
    }
}

pub fn read_config_byte(bus: u8, dev: u8, func: u8, offset: u8) -> u8 {
    ConfigAccess::new(bus, dev, func)
        .map_or(u8::MAX, |config| config.read(u16::from(offset), 1) as u8)
}

pub fn write_config_byte(bus: u8, dev: u8, func: u8, offset: u8, value: u8) {
    if let Some(config) = ConfigAccess::new(bus, dev, func) {
        config.write(u16::from(offset), 1, u32::from(value));
    }
}

// =====================================================================
// Device descriptor
// =====================================================================

/// A discovered PCI device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciDevice {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    /// Type 0 subsystem vendor and device, respectively.
    pub subsystem: Option<(u16, u16)>,
    pub class_code: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub header_type: u8,
    pub irq: u8,
    pub revision: u8,
}

impl PciDevice {
    pub fn is_multifunction(&self) -> bool {
        self.header_type & 0x80 != 0
    }
    pub fn is_p2p_bridge(&self) -> bool {
        self.class_code == 0x06 && self.subclass == 0x04
    }
    pub fn subordinate_bus(&self) -> u8 {
        read_config_byte(self.bus, self.device, self.function, 0x19)
    }
}

// =====================================================================
// Device cache
// =====================================================================

const MAX_PCI_DEVICES: usize = 64;
pub const MAX_BUSES: usize = 256;

/// PciDevice cache. We use a struct that includes a `valid` flag
/// rather than `Option<PciDevice>` so the array is a plain
/// `PciDevice` and we can use a `Copy`-friendly layout. This is
/// the same pattern Windows 7 uses for its internal device list.
///
/// The cache is guarded by `PCI_CACHE.lock`: enumeration runs while
/// the lock is held, and the populated count is published through the
/// `valid` flag with Release ordering so lock-free readers that
/// observe `valid == true` also observe the fully populated device
/// array. (Audit hal_rtl P0-2: the previous `static mut` cache could
/// be enumerated concurrently from multiple CPUs and tear.)
struct PciDeviceCache {
    lock: AtomicBool,
    count: AtomicUsize,
    valid: AtomicBool,
    devices: UnsafeCell<[PciDevice; MAX_PCI_DEVICES]>,
}

// SAFETY: the device array is only accessed through `UnsafeCell::get`
// while `lock` is held (during enumeration) or after `valid` has been
// published with Release ordering (read-only snapshot).
unsafe impl Sync for PciDeviceCache {}

static PCI_CACHE: PciDeviceCache = PciDeviceCache {
    lock: AtomicBool::new(false),
    count: AtomicUsize::new(0),
    valid: AtomicBool::new(false),
    devices: UnsafeCell::new(
        [PciDevice {
            bus: 0,
            device: 0,
            function: 0,
            vendor_id: 0,
            device_id: 0,
            subsystem: None,
            class_code: 0,
            subclass: 0,
            prog_if: 0,
            header_type: 0,
            irq: 0,
            revision: 0,
        }; MAX_PCI_DEVICES],
    ),
};

fn cache_push(d: PciDevice) {
    // SAFETY: `cache_push` is only called from the enumeration scan
    // path, which runs while `PCI_CACHE.lock` is held by
    // `enumerate`. The store to `count` uses Release so a reader
    // that later observes `valid` also observes this entry.
    unsafe {
        let slots = &mut *PCI_CACHE.devices.get();
        let count = PCI_CACHE.count.load(Ordering::Relaxed);
        if count < MAX_PCI_DEVICES {
            slots[count] = d;
            PCI_CACHE.count.store(count + 1, Ordering::Release);
        }
    }
}

/// Snapshot of the published device cache. Safe without the lock:
/// `valid` is only set with Release ordering after every entry and
/// the final count are visible.
fn published_devices() -> &'static [PciDevice] {
    let count = PCI_CACHE.count.load(Ordering::Acquire).min(MAX_PCI_DEVICES);
    unsafe { core::slice::from_raw_parts((*PCI_CACHE.devices.get()).as_ptr(), count) }
}

// =====================================================================
// Low-level probe
// =====================================================================

/// Probe one (bus, dev, func) slot.
fn probe_slot(bus: u8, dev: u8, func: u8) -> Option<PciDevice> {
    let reg0 = read_config_dword(bus, dev, func, 0);
    if reg0 as u16 == 0xffff {
        return None;
    }
    let reg2 = read_config_dword(bus, dev, func, 8);
    let reg3 = read_config_dword(bus, dev, func, 0x0C);
    let reg15 = read_config_dword(bus, dev, func, 0x3C);
    let header_type = (reg3 >> 16) as u8;
    let subsystem = (header_type & 0x7f == 0).then(|| {
        let id = read_config_dword(bus, dev, func, 0x2c);
        (id as u16, (id >> 16) as u16)
    });
    Some(PciDevice {
        bus,
        device: dev,
        function: func,
        vendor_id: (reg0 & 0xFFFF) as u16,
        device_id: ((reg0 >> 16) & 0xFFFF) as u16,
        subsystem,
        class_code: ((reg2 >> 24) & 0xFF) as u8,
        subclass: ((reg2 >> 16) & 0xFF) as u8,
        prog_if: ((reg2 >> 8) & 0xFF) as u8,
        header_type,
        irq: ((reg15 & 0xFF) as u8).min(23),
        revision: (reg2 & 0xFF) as u8,
    })
}

// =====================================================================
// Enumeration — no heap allocation
// =====================================================================

fn scan_bus(bus: u8, mut discovered: impl FnMut(PciDevice)) {
    for dev in 0..32u8 {
        let Some(device) = probe_slot(bus, dev, 0) else {
            continue;
        };
        discovered(device);
        if device.is_multifunction() {
            for func in 1..8u8 {
                if let Some(function) = probe_slot(bus, dev, func) {
                    discovered(function);
                }
            }
        }
    }
}

/// Walk firmware-configured PCI-to-PCI bridges without assigning bus numbers.
fn enumerate_recursive() {
    let root_bus = ecam_base().map_or(0, |_| *ecam_bus_range().start());
    let mut seen = [false; MAX_BUSES];
    let mut queue = [0u8; MAX_BUSES];
    queue[0] = root_bus;
    seen[usize::from(root_bus)] = true;
    let mut queued = 1;
    let mut next = 0;
    while next < queued {
        let bus = queue[next];
        next += 1;
        scan_bus(bus, |device| {
            cache_push(device);
            if device.is_p2p_bridge() && device.header_type & 0x7f == 1 {
                let buses = read_config_dword(bus, device.device, device.function, 0x18);
                let primary = buses as u8;
                let secondary = (buses >> 8) as u8;
                let subordinate = (buses >> 16) as u8;
                if primary == bus
                    && secondary > bus
                    && secondary <= subordinate
                    && !seen[usize::from(secondary)]
                {
                    seen[usize::from(secondary)] = true;
                    queue[queued] = secondary;
                    queued += 1;
                }
            }
        });
    }
}

/// Enumerate all PCI buses and cache results. Safe to call multiple
/// times — subsequent calls return the cached slice instantly.
pub fn enumerate() -> &'static [PciDevice] {
    crate::hal::serial::write_string_always("[PCI] enum enter\r\n");
    if PCI_CACHE.valid.load(Ordering::Acquire) {
        crate::hal::serial::write_string_always("[PCI] enum cached\r\n");
        return published_devices();
    }

    // Serialize enumeration: two CPUs racing here would otherwise
    // push duplicate devices into the cache.
    while PCI_CACHE
        .lock
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    if PCI_CACHE.valid.load(Ordering::Relaxed) {
        PCI_CACHE.lock.store(false, Ordering::Release);
        return published_devices();
    }

    // Lazy configuration-method bring-up. Some HALs (aarch64,
    // riscv64, loongarch64) reach enumeration through the
    // virtio/drivers path without calling `init` first; without
    // this, ECAM reads on those targets return all-zero garbage.
    crate::hal::serial::write_string_always("[PCI] enum setup enter\r\n");
    setup_config_method();
    crate::hal::serial::write_string_always("[PCI] enum setup done\r\n");

    //     // // kprintln!("  [PCI] starting enumeration... (scanning bus 0)");
    crate::hal::serial::write_string_always("[PCI] enum scan enter\r\n");
    enumerate_recursive();
    crate::hal::serial::write_string_always("[PCI] enum scan done\r\n");
    crate::hal::serial::write_string_always("[PCI] enum return enter\r\n");
    //     // // kprintln!("  [PCI] enumeration complete: {} device(s) found", count);

    // Publish: every entry and the final count are already visible
    // (Release stores above), so lock-free readers are safe from here.
    PCI_CACHE.valid.store(true, Ordering::Release);
    PCI_CACHE.lock.store(false, Ordering::Release);
    crate::hal::serial::write_string_always("[PCI] enum return done\r\n");
    published_devices()
}

/// Find a device by (vendor, device) id.
pub fn find_device(vendor: u16, device: u16) -> Option<PciDevice> {
    for d in enumerate() {
        if d.vendor_id == vendor && d.device_id == device {
            return Some(*d);
        }
    }
    None
}

/// Look up a device by (bus, device, function).
pub fn get_device(bus: u8, device: u8, function: u8) -> Option<PciDevice> {
    probe_slot(bus, device, function)
}

// =====================================================================
// BAR access
// =====================================================================

/// read a BAR (Base Address Register).
pub fn read_bar(dev: &PciDevice, index: u8) -> u64 {
    if index >= 6 {
        return 0;
    }
    let off = 0x10 + index * 4;
    let raw = read_config_dword(dev.bus, dev.device, dev.function, off);
    if raw & 1 == 0 {
        if raw & 0x04 != 0 && index < 5 {
            let hi = read_config_dword(dev.bus, dev.device, dev.function, off + 4);
            ((hi as u64) << 32) | ((raw & !0x0F) as u64)
        } else {
            (raw & !0x0F) as u64
        }
    } else {
        (raw & !0x03) as u64
    }
}

/// Enable bus-mastering DMA.
pub fn enable_bus_mastering(dev: &PciDevice) {
    let cmd = read_config_word(dev.bus, dev.device, dev.function, 0x04);
    write_config_word(dev.bus, dev.device, dev.function, 0x04, cmd | 0x04);
}

/// Disable bus-mastering DMA.
pub fn disable_bus_mastering(dev: &PciDevice) {
    let cmd = read_config_word(dev.bus, dev.device, dev.function, 0x04);
    write_config_word(dev.bus, dev.device, dev.function, 0x04, cmd & !0x04);
}

// =====================================================================
// Init
// =====================================================================

/// Initialize the PCI configuration access method.
pub fn init() {
    setup_config_method();
}

#[cfg(test)]
mod tests {
    #[test]
    fn address_encoding() {
        // Standard PCI configuration address encoding:
        //   bit 31:    enable
        //   bits 16-23: bus number (8 bits)
        //   bits 11-15: device number (5 bits)
        //   bits 8-10:  function number (3 bits)
        //   bits 2-7:   register offset (6 bits)
        //   bits 0-1:   0
        let addr = (1u32 << 31) | (1u32 << 16) | (2u32 << 11) | (3u32 << 8);
        assert_eq!(addr, 0x8001_1300);
    }
}
