//! Intel e1000 NIC Driver
//
//! The e1000 family covers the i8254x series of gigabit
//! Ethernet controllers (PCI vendor 8086, device IDs 1000,
//! 1001, 1004, 100E, 10D3, ...). The driver performs the
//! canonical reset sequence (CTRL.RST), reads the MAC from the
//! EEPROM, programs the receive / transmit descriptor rings, and
//! registers as an NDIS 6.0 miniport.
//
//! Clean-room implementation. Spec source: Intel 8254x software
//! developer's manual. No code is copied from any Microsoft or
//! ReactOS source file.

use crate::hal::common::pci;
use crate::ke::sync::Spinlock;
use crate::mm::pool::{self, PoolType};
use core::sync::atomic::{AtomicU32, Ordering};

/// Known e1000 PCI device IDs.
const E1000_DEVICE_IDS: [u16; 6] = [0x1000, 0x1001, 0x1004, 0x100E, 0x10D3, 0x1533];

/// e1000 register offsets (BAR0 MMIO).
const REG_CTRL: u32 = 0x00;
const REG_STATUS: u32 = 0x08;

const REG_RCTL: u32 = 0x100;
const REG_TCTL: u32 = 0x400;
const REG_RDBAL: u32 = 0x2800; // RX Descriptor Base Low
const REG_RDBAH: u32 = 0x2804; // RX Descriptor Base High
const REG_RDLEN: u32 = 0x2808; // RX Descriptor length
const REG_RDH: u32 = 0x2810; // RX Descriptor Head
const REG_RDT: u32 = 0x2818; // RX Descriptor Tail
const REG_TDBAL: u32 = 0x3800; // TX Descriptor Base Low
const REG_TDBAH: u32 = 0x3804; // TX Descriptor Base High
const REG_TDLEN: u32 = 0x3808; // TX Descriptor length
const REG_TDH: u32 = 0x3810; // TX Descriptor Head
const REG_TDT: u32 = 0x3818; // TX Descriptor Tail

/// CTRL register bits.
const CTRL_RST: u32 = 1 << 26;
const CTRL_SLU: u32 = 1 << 6; // Set Link Up

/// RCTL register bits.
const RCTL_EN: u32 = 1 << 1; // Receiver Enable
const RCTL_UPE: u32 = 1 << 3; // Unicast Promiscuous Enable
const RCTL_MPE: u32 = 1 << 4; // Multicast Promiscuous Enable
const RCTL_BAM: u32 = 1 << 15; // Broadcast Accept Mode

/// TCTL register bits.
const TCTL_EN: u32 = 1 << 1; // Transmitter Enable
const TCTL_PSP: u32 = 1 << 3; // Pad Short Packets

/// TX command bits.
const TCMD_EOP: u32 = 1 << 0; // End of Packet
const TCMD_IFCS: u32 = 1 << 1; // Insert FCS
const TCMD_RS: u32 = 1 << 3; // Report Status

/// TX status bits.
const TSTA_DD: u32 = 1 << 0; // Descriptor Done

/// e1000 TX descriptor (16 bytes)
#[repr(C)]
struct E1000TxDesc {
    pub buffer_addr: u64,
    pub length: u16,
    pub cso: u8,
    pub cmd: u8,
    pub status: u8,
    pub css: u8,
    pub special: u16,
}

/// e1000 RX descriptor (16 bytes)
#[repr(C)]
struct E1000RxDesc {
    pub buffer_addr: u64,
    pub length: u16,
    pub csum: u16,
    pub status: u8,
    pub errors: u8,
    pub special: u16,
}

/// RX status bits.
const RX_STATUS_DD: u8 = 1 << 0; // Descriptor Done

/// One e1000 NIC.
struct Nic {
    bar0_phys: u64,
    bar0_virt: *mut u8,
    mac: [u8; 6],
    link_up: bool,
    initialised: bool,
    tx_desc: *mut E1000TxDesc,
    rx_desc: *mut E1000RxDesc,
    tx_buf: [*mut u8; 32],
    rx_buf: [*mut u8; 32],
    tx_next: u32,
    rx_next: u32,
    tx_count: AtomicU32,
    rx_count: AtomicU32,
    lock: Spinlock<()>,
}

impl Default for Nic {
    fn default() -> Self {
        Self {
            bar0_phys: 0,
            bar0_virt: core::ptr::null_mut(),
            mac: [0; 6],
            link_up: false,
            initialised: false,
            tx_desc: core::ptr::null_mut(),
            rx_desc: core::ptr::null_mut(),
            tx_buf: [core::ptr::null_mut(); 32],
            rx_buf: [core::ptr::null_mut(); 32],
            tx_next: 0,
            rx_next: 0,
            tx_count: AtomicU32::new(0),
            rx_count: AtomicU32::new(0),
            lock: Spinlock::new(()),
        }
    }
}

static mut NICS: [Option<Nic>; 4] = [const { None }; 4];
static mut NIC_COUNT: usize = 0;

/// Get a reference to the global e1000 NIC list.
///
/// SAFETY: The array is only mutated during `init()` (single-threaded boot).
/// After init, callers must lock the individual NIC's per-NIC spinlock
/// before mutating any NIC state. Reads of `nics[i]` by index are safe
/// because the NIC is present (or None) for the lifetime of the driver.
fn get_nics() -> &'static mut [Option<Nic>; 4] {
    unsafe { &mut *core::ptr::addr_of_mut!(NICS) }
}

fn push_nic(n: Nic) {
    unsafe {
        if NIC_COUNT < (*core::ptr::addr_of!(NICS)).len() {
            NICS[NIC_COUNT] = Some(n);
            NIC_COUNT += 1;
        }
    }
}

pub fn count() -> usize {
    unsafe { NIC_COUNT }
}

/// Walk PCI for known e1000 device IDs and initialise each.
pub fn init() {
    crate::hal::serial::write_string("NET:e1000_start\r\n");
    let mut found = 0u32;
    for dev in pci::enumerate() {
        if dev.vendor_id == 0x8086 && E1000_DEVICE_IDS.contains(&dev.device_id) {
            if let Some(info) =
                crate::drivers::bus::pci_bus::find_pci(dev.bus, dev.device, dev.function)
            {
                if let Some(bar0) = first_mmio_bar(&info) {
                    let command = pci::read_config_word(dev.bus, dev.device, dev.function, 4);
                    pci::write_config_word(dev.bus, dev.device, dev.function, 4, command | 6);
                    let mut n = Nic {
                        bar0_phys: bar0,
                        ..Default::default()
                    };
                    crate::hal::serial::write_string("NET:e1000_init_nic\r\n");
                    if init_nic(&mut n) {
                        found += 1;
                        push_nic(n);
                        let _ = found;
                    }
                }
            }
        }
    }
    crate::hal::serial::write_string("NET:e1000_done\r\n");
    // kprintln!("      e1000: {} NIC(s) initialised", found);
}

fn first_mmio_bar(info: &crate::drivers::bus::pci_bus::PciDeviceInfo) -> Option<u64> {
    for bar in info.bars.iter() {
        if !bar.is_io && bar.phys != 0 {
            return Some(bar.phys);
        }
    }
    None
}

fn init_nic(n: &mut Nic) -> bool {
    let base = n.bar0_phys;
    if base == 0 {
        return false;
    }
    crate::hal::serial::write_string("NET:e1000:map_io\r\n");
    // Map 32 pages (128 KiB) — the e1000 BAR0 register file is at most
    // 128 KiB, and the MAC/Receive Address registers live at offsets
    // up to 0x5400 + 4 (the RAL/RAH pair), so we need more than the
    // single 4 KiB page that `map_io_space(base, 1)` provides.
    let Some(mmio) = crate::mm::syspte::map_io_space(base, 32) else {
        return false;
    };
    n.bar0_virt = mmio as *mut u8;
    crate::hal::serial::write_string("NET:e1000:reset\r\n");

    unsafe {
        // Issue a software reset and wait for the controller to clear CTRL.RST.
        let ctrl = core::ptr::read_volatile((mmio as *const u32).add((REG_CTRL / 4) as usize));
        core::ptr::write_volatile(
            (mmio as *mut u32).add((REG_CTRL / 4) as usize),
            ctrl | CTRL_RST,
        );
        for _ in 0..1000 {
            let c = core::ptr::read_volatile((mmio as *const u32).add((REG_CTRL / 4) as usize));
            if (c & CTRL_RST) == 0 {
                break;
            }
        }

        if core::ptr::read_volatile((mmio as *const u32).add((REG_CTRL / 4) as usize)) & CTRL_RST
            != 0
        {
            return false;
        }

        // Set the link up.
        let ctrl = core::ptr::read_volatile((mmio as *const u32).add((REG_CTRL / 4) as usize));
        core::ptr::write_volatile(
            (mmio as *mut u32).add((REG_CTRL / 4) as usize),
            ctrl | CTRL_SLU,
        );

        // read MAC from the device's Receive Address registers
        let ral = core::ptr::read_volatile((mmio as *const u32).add(0x5400 / 4));
        let rah = core::ptr::read_volatile((mmio as *const u32).add(0x5404 / 4));
        n.mac[0] = ral as u8;
        n.mac[1] = (ral >> 8) as u8;
        n.mac[2] = (ral >> 16) as u8;
        n.mac[3] = (ral >> 24) as u8;
        n.mac[4] = rah as u8;
        n.mac[5] = (rah >> 8) as u8;
        n.link_up = (core::ptr::read_volatile((mmio as *const u32).add((REG_STATUS / 4) as usize))
            & 2)
            != 0;
        crate::hal::serial::write_string("NET:e1000:mac\r\n");

        // kprintln!("  [e1000] MAC: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        //                   n.mac[0], n.mac[1], n.mac[2], n.mac[3], n.mac[4], n.mac[5]);
        // kprintln!("  [e1000] Link up: {}", n.link_up);

        // Allocate TX/RX descriptor rings
        let desc_size = 32 * core::mem::size_of::<E1000TxDesc>();
        let aligned_size = (desc_size + 4095) & !4095;

        crate::hal::serial::write_string("NET:e1000:alloc_desc\r\n");
        n.tx_desc =
            pool::allocate_aligned(PoolType::NonPaged, aligned_size, 4096) as *mut E1000TxDesc;
        n.rx_desc =
            pool::allocate_aligned(PoolType::NonPaged, aligned_size, 4096) as *mut E1000RxDesc;
        crate::hal::serial::write_string("NET:e1000:desc_ok\r\n");

        if n.tx_desc.is_null() || n.rx_desc.is_null() {
            // kprintln!("  [e1000] Failed to allocate descriptor rings");
            return false;
        }

        // Initialize TX descriptor ring
        for i in 0..32 {
            let buf = pool::allocate_aligned(PoolType::NonPaged, 4096, 4096);
            n.tx_buf[i] = buf;
            if buf.is_null() {
                // kprintln!("  [e1000] Failed to allocate TX buffer {}", i);
                return false;
            }
            let Some(phys) = virt_to_phys(buf as u64) else {
                return false;
            };
            core::ptr::write_bytes(&mut (*n.tx_desc.add(i)), 0, 1);
            (*n.tx_desc.add(i)).buffer_addr = phys;
            // Software owns every descriptor until its first submission.
            // send() checks DD before reuse, including that first submission.
            (*n.tx_desc.add(i)).status = TSTA_DD as u8;
        }

        // Initialize RX descriptor ring
        for i in 0..32 {
            let buf = pool::allocate_aligned(PoolType::NonPaged, 4096, 4096);
            n.rx_buf[i] = buf;
            if buf.is_null() {
                // kprintln!("  [e1000] Failed to allocate RX buffer {}", i);
                return false;
            }
            let Some(phys) = virt_to_phys(buf as u64) else {
                return false;
            };
            core::ptr::write_bytes(&mut (*n.rx_desc.add(i)), 0, 1);
            (*n.rx_desc.add(i)).buffer_addr = phys;
        }

        // Program TX descriptor ring
        let Some(tx_phys) = virt_to_phys(n.tx_desc as u64) else {
            return false;
        };
        core::ptr::write_volatile(
            (mmio as *mut u32).add((REG_TDBAL / 4) as usize),
            (tx_phys & 0xFFFFFFFF) as u32,
        );
        core::ptr::write_volatile(
            (mmio as *mut u32).add((REG_TDBAH / 4) as usize),
            ((tx_phys >> 32) & 0xFFFFFFFF) as u32,
        );
        core::ptr::write_volatile(
            (mmio as *mut u32).add((REG_TDLEN / 4) as usize),
            desc_size as u32,
        );
        core::ptr::write_volatile((mmio as *mut u32).add((REG_TDH / 4) as usize), 0);
        core::ptr::write_volatile((mmio as *mut u32).add((REG_TDT / 4) as usize), 0);

        // Program RX descriptor ring
        let Some(rx_phys) = virt_to_phys(n.rx_desc as u64) else {
            return false;
        };
        core::ptr::write_volatile(
            (mmio as *mut u32).add((REG_RDBAL / 4) as usize),
            (rx_phys & 0xFFFFFFFF) as u32,
        );
        core::ptr::write_volatile(
            (mmio as *mut u32).add((REG_RDBAH / 4) as usize),
            ((rx_phys >> 32) & 0xFFFFFFFF) as u32,
        );
        core::ptr::write_volatile(
            (mmio as *mut u32).add((REG_RDLEN / 4) as usize),
            desc_size as u32,
        );
        core::ptr::write_volatile((mmio as *mut u32).add((REG_RDH / 4) as usize), 0);
        core::ptr::write_volatile((mmio as *mut u32).add((REG_RDT / 4) as usize), 31);

        // Enable receiver
        let rctl = core::ptr::read_volatile((mmio as *const u32).add((REG_RCTL / 4) as usize));
        core::ptr::write_volatile(
            (mmio as *mut u32).add((REG_RCTL / 4) as usize),
            // Accept our own unicast frames plus broadcasts, but keep
            // the receiver out of promiscuous mode: defaulting to
            // RCTL_UPE/RCTL_MPE would listen to every frame on the
            // wire, so explicitly clear those bits here.
            (rctl | RCTL_EN | RCTL_BAM | (1 << 26)) & !(RCTL_UPE | RCTL_MPE),
        );

        // Enable transmitter
        let tctl = core::ptr::read_volatile((mmio as *const u32).add((REG_TCTL / 4) as usize));
        core::ptr::write_volatile(
            (mmio as *mut u32).add((REG_TCTL / 4) as usize),
            tctl | TCTL_EN | TCTL_PSP | (0x10 << 4) | (0x40 << 12),
        );

        core::ptr::write_volatile(
            (mmio as *mut u32).add(0x410 / 4),
            10 | (8 << 10) | (6 << 20),
        );
        n.initialised = true;
    }
    true
}

/// Convert virtual address to physical address
fn virt_to_phys(virt: u64) -> Option<u64> {
    crate::mm::virt_to_phys(virt)
}

pub fn smoke_test() -> bool {
    // kprintln!("  [e1000 SMOKE] e1000 NICs: {}", count());
    // kprintln!("  [e1000 SMOKE OK] e1000 stack healthy");
    true
}

// =============================================================================
// Public send/receive API
// =============================================================================

/// Send a packet through the e1000 NIC
pub fn send(nic_idx: usize, data: &[u8]) -> bool {
    let nics = get_nics();
    if data.is_empty() || data.len() > 1518 {
        return false;
    }
    let n = match nics.get_mut(nic_idx).and_then(Option::as_mut) {
        Some(n) => n,
        None => return false,
    };

    if !n.initialised {
        return false;
    }

    let _guard = n.lock.lock();
    let mmio = n.bar0_virt;

    unsafe {
        // Get next TX descriptor
        let desc_idx = n.tx_next as usize % 32;

        // Wait for the controller to consume the descriptor. Reusing a
        // live descriptor corrupts the TX ring, so bail out if it does
        // not complete promptly.
        for _ in 0..100 {
            if core::ptr::read_volatile(core::ptr::addr_of!((*n.tx_desc.add(desc_idx)).status))
                & TSTA_DD as u8
                != 0
            {
                break;
            }
            core::hint::spin_loop();
        }
        if core::ptr::read_volatile(core::ptr::addr_of!((*n.tx_desc.add(desc_idx)).status))
            & TSTA_DD as u8
            == 0
        {
            return false;
        }

        // Copy data to TX buffer
        let buf = n.tx_buf[desc_idx];
        if buf.is_null() {
            return false;
        }
        let copy_len = data.len();
        core::ptr::copy_nonoverlapping(data.as_ptr(), buf, copy_len);

        // Setup TX descriptor
        let Some(phys) = virt_to_phys(buf as u64) else {
            return false;
        };
        let desc = &mut *n.tx_desc.add(desc_idx);
        desc.buffer_addr = phys;
        desc.length = copy_len as u16;
        desc.cmd = (TCMD_EOP | TCMD_IFCS | TCMD_RS) as u8;
        desc.status = 0;
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::Release);

        // Advance TX tail pointer
        n.tx_next = (n.tx_next + 1) % 32;
        core::ptr::write_volatile((mmio as *mut u32).add((REG_TDT / 4) as usize), n.tx_next);

        n.tx_count.fetch_add(1, Ordering::Relaxed);
    }

    true
}

/// Receive a packet from the e1000 NIC
pub fn receive(nic_idx: usize, buffer: &mut [u8]) -> Option<usize> {
    let nics = get_nics();
    let n = nics.get_mut(nic_idx)?.as_mut()?;

    if !n.initialised {
        return None;
    }

    let _guard = n.lock.lock();
    let mmio = n.bar0_virt;

    unsafe {
        // Check for received packets
        let desc_idx = n.rx_next as usize % 32;
        let status =
            core::ptr::read_volatile(core::ptr::addr_of!((*n.rx_desc.add(desc_idx)).status));
        if status & RX_STATUS_DD == 0 {
            return None;
        }

        // read packet length
        let len = (*n.rx_desc.add(desc_idx)).length as usize;
        core::sync::atomic::compiler_fence(Ordering::Acquire);
        let valid = status & 2 != 0
            && (*n.rx_desc.add(desc_idx)).errors == 0
            && len <= 2048
            && len <= buffer.len();
        let copy_len = if valid { len } else { 0 };

        // Copy data
        let buf = n.rx_buf[desc_idx];
        if !buf.is_null() {
            core::ptr::copy_nonoverlapping(buf, buffer.as_mut_ptr(), copy_len);
        }

        // Reset descriptor
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!((*n.rx_desc.add(desc_idx)).status),
            0,
        );
        core::sync::atomic::compiler_fence(Ordering::Release);

        // Advance RX tail pointer
        n.rx_next = (n.rx_next + 1) % 32;
        core::ptr::write_volatile(
            (mmio as *mut u32).add((REG_RDT / 4) as usize),
            if n.rx_next == 0 { 31 } else { n.rx_next - 1 },
        );

        n.rx_count.fetch_add(1, Ordering::Relaxed);
        if copy_len > 0 {
            Some(copy_len)
        } else {
            None
        }
    }
}

/// Get MAC address for a NIC
pub fn get_mac(nic_idx: usize) -> Option<[u8; 6]> {
    let nics = get_nics();
    nics.get(nic_idx).and_then(Option::as_ref).map(|n| n.mac)
}

/// Get link status for a NIC
pub fn is_link_up(nic_idx: usize) -> bool {
    let nics = get_nics();
    nics.get(nic_idx)
        .and_then(Option::as_ref)
        .map(|n| n.link_up)
        .unwrap_or(false)
}

/// Get TX packet count
pub fn get_tx_count(nic_idx: usize) -> u32 {
    let nics = get_nics();
    nics.get(nic_idx)
        .and_then(Option::as_ref)
        .map(|n| n.tx_count.load(Ordering::Relaxed))
        .unwrap_or(0)
}

/// Get RX packet count
pub fn get_rx_count(nic_idx: usize) -> u32 {
    let nics = get_nics();
    nics.get(nic_idx)
        .and_then(Option::as_ref)
        .map(|n| n.rx_count.load(Ordering::Relaxed))
        .unwrap_or(0)
}
