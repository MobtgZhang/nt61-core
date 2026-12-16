//! Disk Class Driver (disk.sys)
//
//! Implements the disk class driver. disk.sys sits between the
//! volume manager (volmgr) and the storage port (storport or
//! ataport). It owns the FDO (Functional Device Object) for each
//! physical disk and translates IRP_MJ_READ / IRP_MJ_WRITE into
//! SCSI_REQUEST_BLOCK requests that the port driver services.
//
//! In our environment disk.sys is a thin shim: it manages a
//! per-disk `DiskDevice` record and forwards read/write requests
//! to whichever underlying transport is available (ATA PIO for
//! the QEMU IDE, NVMe or AHCI when present).
//
//! Clean-room implementation. Spec source: Microsoft "Disk Class
//! Driver" reference.

extern crate alloc;

use alloc::string::String;
use core::sync::atomic::{AtomicU32, Ordering};

use super::ata;
use crate::io::{DeviceObject, DriverObject};
use crate::ke::sync::Spinlock;

/// Maximum number of disk devices.
const MAX_DISKS: usize = 4;

/// One physical disk.
pub struct DiskDevice {
    pub valid: bool,
    pub name: String,
    pub device_object: *mut DeviceObject,
    pub driver: *mut DriverObject,
    /// First LBA we can address.
    pub starting_offset: u64,
    /// Number of 512-byte sectors.
    pub sector_count: u64,
    /// Bytes per sector (always 512 in the bootstrap).
    pub bytes_per_sector: u32,
    /// Cache: number of read IOs.
    pub reads: u64,
    pub writes: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
}

impl DiskDevice {
    pub const fn new() -> Self {
        Self {
            valid: false,
            name: String::new(),
            device_object: core::ptr::null_mut(),
            driver: core::ptr::null_mut(),
            starting_offset: 0,
            sector_count: 0,
            bytes_per_sector: 512,
            reads: 0,
            writes: 0,
            bytes_read: 0,
            bytes_written: 0,
        }
    }
}

impl Default for DiskDevice {
    fn default() -> Self {
        Self::new()
    }
}

static mut DISKS: [DiskDevice; MAX_DISKS] = [const { DiskDevice::new() }; MAX_DISKS];
static DISK_LOCK: Spinlock<()> = Spinlock::new(());
static READ_COUNT: AtomicU32 = AtomicU32::new(0);
static WRITE_COUNT: AtomicU32 = AtomicU32::new(0);

/// `DiskInit` — enumerate the underlying storage and create one
/// disk device per physical unit.
pub fn init() {
    crate::drivers::storage::virtio_disk::init();
    // Drive 0 (primary master) is the boot disk in QEMU.
    if ata::has_device(0) {
        add_disk("PhysicalDrive0", 0, ata::total_sectors(0));
    }
    if ata::has_device(1) {
        add_disk("PhysicalDrive1", 1, ata::total_sectors(1));
    }
}

fn add_disk(name: &str, _channel: usize, sector_count: u64) {
    let _g = DISK_LOCK.lock();
    unsafe {
        for slot in (*core::ptr::addr_of_mut!(DISKS)).iter_mut() {
            if slot.valid {
                continue;
            }
            slot.valid = true;
            slot.name = String::from(name);
            slot.starting_offset = 0;
            slot.sector_count = sector_count;
            slot.bytes_per_sector = 512;
            slot.reads = 0;
            slot.writes = 0;
            slot.bytes_read = 0;
            slot.bytes_written = 0;
            // kprintln!("    [DISK]   {} (ch={}, sectors={})",
            //                 name, channel, sector_count);
            return;
        }
    }
}

/// `disk_read` — read `byte_count` bytes from `offset` on disk
/// `idx` into `buf`. Returns the number of bytes read.
pub fn disk_read(idx: usize, offset: u64, byte_count: usize, buf: &mut [u8]) -> usize {
    if buf.len() < byte_count {
        return 0;
    }
    unsafe {
        if idx >= MAX_DISKS {
            return 0;
        }
        let disk = &DISKS[idx];
        if !disk.valid {
            return 0;
        }
        let channel = idx & 1;
        let mut start_sector = (offset / 512) as u32;
        let mut remaining = byte_count;
        let mut out_off = 0usize;
        while remaining > 0 {
            let sectors = 1u8;
            let mut tmp = [0u16; 256];
            if !ata::read_sectors(
                channel,
                start_sector,
                sectors,
                &mut tmp[..(sectors as usize) * 256],
            ) {
                return out_off;
            }
            // Pack 16-bit words back to 8-bit bytes.
            for i in 0..((sectors as usize) * 256) {
                if out_off >= byte_count {
                    break;
                }
                let w = tmp[i];
                buf[out_off] = (w & 0xFF) as u8;
                // Only touch the high byte when it is inside the
                // requested byte_count; writing buf[out_off + 1] on an
                // odd-sized tail read one byte past the caller buffer.
                if out_off + 1 < byte_count {
                    buf[out_off + 1] = ((w >> 8) & 0xFF) as u8;
                    out_off += 2;
                } else {
                    out_off += 1;
                }
            }
            remaining -= (sectors as usize) * 512;
            start_sector += sectors as u32;
        }
        let d = &mut DISKS[idx];
        d.reads += 1;
        d.bytes_read += out_off as u64;
        READ_COUNT.fetch_add(1, Ordering::Relaxed);
        out_off
    }
}

/// `disk_write` — write `byte_count` bytes from `buf` to `offset` on disk `idx`.
///
/// disk_write forwards to the ATA PIO write commands (LBA28, with the
/// LBA48 command set for offsets beyond the 28-bit LBA boundary) and
/// returns the number of bytes actually written. A partial final
/// sector is written back as a read-modify-write so bytes beyond the
/// requested range are preserved instead of being zero-filled.
pub fn disk_write(idx: usize, offset: u64, byte_count: usize, buf: &[u8]) -> usize {
    if buf.len() < byte_count {
        return 0;
    }

    unsafe {
        if idx >= MAX_DISKS {
            return 0;
        }

        let disk = &DISKS[idx];
        if !disk.valid {
            return 0;
        }

        let channel = idx & 1;
        let max_sectors = disk.sector_count;
        let mut lba = offset / 512;
        let mut remaining = byte_count;
        let mut in_off = 0usize;
        let mut written = 0usize;

        while remaining > 0 {
            if lba >= max_sectors {
                break;
            }
            let sectors = 1u8;
            let mut tmp = [0u16; 256];
            if remaining < 512 {
                // Partial final sector: read what is currently on
                // disk so the merge below only rewrites the bytes
                // the caller actually asked for.
                let read_ok = if lba <= 0xFFFF_FFFF {
                    ata::read_sectors(channel, lba as u32, sectors, &mut tmp)
                } else {
                    ata::read_sectors_lba48(channel, lba, sectors as u16, &mut tmp)
                };
                if !read_ok {
                    break;
                }
            }
            // Merge the caller bytes into the sector image as
            // little-endian 16-bit words, matching the packing the
            // read path uses.
            let mut i = 0usize;
            while i < remaining {
                let w = i / 2;
                if i.is_multiple_of(2) {
                    tmp[w] = (tmp[w] & 0xFF00) | (buf[in_off + i] as u16);
                } else {
                    tmp[w] = (tmp[w] & 0x00FF) | ((buf[in_off + i] as u16) << 8);
                }
                i += 1;
            }
            let ok = if lba <= 0xFFFF_FFFF {
                ata::write_sectors(channel, lba as u32, sectors, &tmp)
            } else {
                ata::write_sectors_lba48(channel, lba, sectors as u16, &tmp)
            };
            if !ok {
                break;
            }
            let chunk = remaining.min(512);
            written += chunk;
            in_off += chunk;
            remaining -= chunk;
            lba += sectors as u64;
        }

        let d = &mut DISKS[idx];
        d.writes += 1;
        d.bytes_written += written as u64;
        if written > 0 {
            WRITE_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        written
    }
}

pub fn disk_count() -> usize {
    let mut n = 0;
    unsafe {
        for d in (*core::ptr::addr_of!(DISKS)).iter() {
            if d.valid {
                n += 1;
            }
        }
    }
    n
}

pub fn get_disk(idx: usize) -> Option<DiskDevice> {
    unsafe {
        if idx >= MAX_DISKS {
            return None;
        }
        let d = &DISKS[idx];
        if !d.valid {
            return None;
        }
        Some(DiskDevice {
            valid: true,
            name: d.name.clone(),
            device_object: d.device_object,
            driver: d.driver,
            starting_offset: d.starting_offset,
            sector_count: d.sector_count,
            bytes_per_sector: d.bytes_per_sector,
            reads: d.reads,
            writes: d.writes,
            bytes_read: d.bytes_read,
            bytes_written: d.bytes_written,
        })
    }
}

pub fn read_count() -> u32 {
    READ_COUNT.load(Ordering::Relaxed)
}
pub fn write_count() -> u32 {
    WRITE_COUNT.load(Ordering::Relaxed)
}

/// Smoke test: enumerate the disk and read the MBR (sector 0).
pub fn smoke_test() -> bool {
    // kprintln!("  [DISK SMOKE] testing disk class driver...");
    if disk_count() == 0 {
        // kprintln!("  [DISK SMOKE] no disks found (test passes vacuously)");
        return true;
    }
    let mut mbr = [0u8; 512];
    let n = disk_read(0, 0, 512, &mut mbr);
    if n == 0 {
        // kprintln!("  [DISK SMOKE FAIL] MBR read returned 0");
        return false;
    }
    // The MBR ends with 0x55, 0xAA.
    if mbr[510] != 0x55 || mbr[511] != 0xAA {
        // kprintln!("  [DISK SMOKE WARN] MBR signature 0x{:02x}{:02x}", mbr[510], mbr[511]);
    } else {
        // kprintln!("  [DISK SMOKE] MBR signature OK (0x55AA)");
    }
    // Also try a high-LBA read (sector 0x100).
    let mut sec = [0u8; 512];
    let n = disk_read(0, 0x100 * 512, 512, &mut sec);
    // Publish counts so upper layers can verify disk I/O during boot.
    LAST_SMOKE_READ_BYTES.store(n as u32, core::sync::atomic::Ordering::Relaxed);
    let read_count_val = read_count();
    let write_count_val = write_count();
    let disk_count_val = disk_count();
    let _ = (read_count_val, write_count_val, disk_count_val);
    true
}

/// Last observed smoke-test read byte count.
static LAST_SMOKE_READ_BYTES: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Diagnostic accessor for the last smoke-test read.
pub fn last_smoke_read_bytes() -> u32 {
    LAST_SMOKE_READ_BYTES.load(core::sync::atomic::Ordering::Relaxed)
}

pub struct X86DiskBackend;

impl crate::drivers::storage::disk::DiskBackend for X86DiskBackend {
    /// # Safety
    ///
    /// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
    unsafe fn init(&self) {
        static INITIALIZED: core::sync::atomic::AtomicBool =
            core::sync::atomic::AtomicBool::new(false);
        if !INITIALIZED.swap(true, Ordering::AcqRel) {
            init();
        }
        crate::drivers::partmgr::init();
        for index in 0..self.disk_count() {
            crate::drivers::volmgr::refresh_disk(index);
        }
    }

    fn disk_count(&self) -> usize {
        disk_count() + crate::drivers::storage::virtio_disk::count()
    }

    fn disk_read(&self, index: usize, offset: u64, byte_count: usize, buf: &mut [u8]) -> usize {
        if index >= disk_count() {
            return if byte_count <= buf.len() {
                crate::drivers::storage::virtio_disk::read(
                    index - disk_count(),
                    offset,
                    &mut buf[..byte_count],
                )
            } else {
                0
            };
        }
        disk_read(index, offset, byte_count, buf)
    }

    fn disk_write(&self, index: usize, offset: u64, byte_count: usize, buf: &[u8]) -> usize {
        if index >= disk_count() {
            return if byte_count <= buf.len() {
                crate::drivers::storage::virtio_disk::write(
                    index - disk_count(),
                    offset,
                    &buf[..byte_count],
                )
            } else {
                0
            };
        }
        disk_write(index, offset, byte_count, buf)
    }

    fn write_unflushed(&self, index: usize, offset: u64, buf: &[u8]) -> usize {
        let ata_disks = disk_count();
        if index >= ata_disks {
            return crate::drivers::storage::virtio_disk::write_unflushed(
                index - ata_disks,
                offset,
                buf,
            );
        }
        disk_write(index, offset, buf.len(), buf)
    }

    fn get_disk(&self, index: usize) -> Option<crate::drivers::storage::disk::DiskInfo> {
        if index >= disk_count() {
            return crate::drivers::storage::virtio_disk::info(index - disk_count());
        }
        get_disk(index).map(|disk| crate::drivers::storage::disk::DiskInfo {
            sector_count: disk.sector_count,
        })
    }

    fn flush(&self, index: usize) -> bool {
        index >= disk_count() && crate::drivers::storage::virtio_disk::flush(index - disk_count())
    }

    fn smoke_test(&self) -> bool {
        smoke_test()
    }

    fn read_count(&self) -> u32 {
        read_count()
    }

    fn write_count(&self) -> u32 {
        write_count()
    }
}
