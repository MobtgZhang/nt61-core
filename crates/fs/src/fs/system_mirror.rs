//! Explicit writeback for the boot-time NTFS system-volume mirror.
//!
//! Ordinary mutations remain in the shared mirror. A persistence boundary
//! writes only dirty sectors to a uniquely identified backing volume. This
//! is synchronous writeback, not NTFS journal/crash recovery.
use crate::{drivers::storage::disk, ke::sync::Spinlock};
use alloc::{vec, vec::Vec};
use nt61_boot_types::ntfs::{clean_writeback_pair, writeback_dirty_flag, writeback_volume_records};

const IO_ERROR: u32 = 0xc0000001;
const UNSUPPORTED: u32 = 0xc00000bb;
const SECTOR: usize = 512;

struct DirtySectors {
    bits: Vec<u64>,
    sectors: usize,
    armed: bool,
}

static DIRTY: Spinlock<DirtySectors> = Spinlock::new(DirtySectors {
    bits: Vec::new(),
    sectors: 0,
    armed: false,
});

pub(super) fn reset(size: usize) {
    let sectors = size / SECTOR;
    *DIRTY.lock() = DirtySectors {
        bits: vec![0; sectors.div_ceil(64)],
        sectors,
        armed: false,
    };
}

/// Caller holds SYS_RAMDISK, which serializes mutations against flush.
pub(super) fn mark(offset: usize, length: usize) {
    if length == 0 {
        return;
    }
    let mut dirty = DIRTY.lock();
    let end = offset
        .saturating_add(length)
        .div_ceil(SECTOR)
        .min(dirty.sectors);
    for sector in offset / SECTOR..end {
        dirty.bits[sector / 64] |= 1 << (sector % 64);
    }
}

/// Match the complete original NTFS boot sector, including volume serial,
/// geometry and its partition offset. Never assume C: means disk zero.
/// NTFS volumes beyond the BPB's 32-bit hidden-sector range are unsupported.
fn backing(boot: &[u8; SECTOR], size: usize) -> Result<(usize, u64), u32> {
    if &boot[3..11] != b"NTFS    "
        || boot[11..13] != [0, 2]
        || boot[510..] != [0x55, 0xaa]
        || !size.is_multiple_of(SECTOR)
    {
        return Err(UNSUPPORTED);
    }
    let first = u32::from_le_bytes([boot[28], boot[29], boot[30], boot[31]]) as u64;
    let end = first.checked_add((size / SECTOR) as u64).ok_or(IO_ERROR)?;
    let offset = first.checked_mul(SECTOR as u64).ok_or(IO_ERROR)?;
    let mut found = None;
    for index in 0..disk::disk_count() {
        if disk::get_disk(index).is_none_or(|info| end > info.sector_count) {
            continue;
        }
        let mut candidate = [0; SECTOR];
        if disk::disk_read(index, offset, SECTOR, &mut candidate) != SECTOR || candidate != *boot {
            continue;
        }
        if found.is_some() {
            return Err(UNSUPPORTED); // Cloned volumes are ambiguous.
        }
        found = Some((index, offset));
    }
    found.ok_or(UNSUPPORTED)
}

/// Flush all pending system-volume metadata and data together. Retain the
/// complete dirty set on a partial failure so the caller can retry. Holding
/// SYS_RAMDISK keeps writers from publishing newer bytes during this flush.
pub(super) fn flush() -> Result<(), u32> {
    writeback(false)
}

pub(super) fn flush_pending() -> Result<(), u32> {
    writeback(true)
}

fn writeback(pending_only: bool) -> Result<(), u32> {
    let guard = super::SYS_RAMDISK.lock();
    let mut dirty = DIRTY.lock();
    let pending = dirty.bits.iter().any(|word| *word != 0);
    if pending_only && !pending {
        return Ok(());
    }
    let mirror = guard.as_ref().ok_or(UNSUPPORTED)?;
    if mirror.size < SECTOR || mirror.block_size != SECTOR as u32 {
        return Err(UNSUPPORTED);
    }
    let mut buffer = [0; SECTOR];
    // SAFETY: the mounted mirror is mapped for its recorded size; its lock
    // excludes sector writers until all copies and I/O are complete.
    unsafe {
        for (index, byte) in buffer.iter_mut().enumerate() {
            *byte = core::ptr::read_volatile(mirror.base.add(index));
        }
    }
    let (device, offset) = backing(&buffer, mirror.size)?;
    if !disk::flush(device) {
        return Err(UNSUPPORTED);
    }
    if !pending {
        return Ok(());
    }
    let backup_sector = mirror.size / SECTOR - 1;
    if dirty.bits[0] & 1 != 0 || dirty.bits[backup_sector / 64] & (1 << (backup_sector % 64)) != 0 {
        return Err(UNSUPPORTED);
    }
    let (records, record_bytes) =
        writeback_volume_records(&buffer, mirror.size).ok_or(UNSUPPORTED)?;
    let mut backup = [0; SECTOR];
    if disk::disk_read(
        device,
        offset + (backup_sector * SECTOR) as u64,
        SECTOR,
        &mut backup,
    ) != SECTOR
    {
        return Err(IO_ERROR);
    }
    if backup != buffer {
        return Err(UNSUPPORTED);
    }
    let mut clean = [vec![0; record_bytes], vec![0; record_bytes]];
    let mut actual = vec![0; record_bytes];
    let mut flags = [0; 2];
    for (index, &at) in records.iter().enumerate() {
        for sector in at / SECTOR..(at + record_bytes) / SECTOR {
            if dirty.bits[sector / 64] & (1 << (sector % 64)) != 0 {
                return Err(UNSUPPORTED);
            }
        }
        for (byte_index, byte) in clean[index].iter_mut().enumerate() {
            *byte = unsafe { core::ptr::read_volatile(mirror.base.add(at + byte_index)) };
        }
        let flag = writeback_dirty_flag(&clean[index]).ok_or(UNSUPPORTED)?;
        if clean[index][flag] != 0 {
            return Err(UNSUPPORTED);
        }
        flags[index] = flag;
        for (sector, chunk) in actual.chunks_exact_mut(SECTOR).enumerate() {
            let address = offset + (at + sector * SECTOR) as u64;
            if disk::disk_read(device, address, SECTOR, chunk) != SECTOR {
                return Err(IO_ERROR);
            }
        }
        if dirty.armed && actual[flag] == 1 {
            actual[flag] = 0;
        }
        if actual != clean[index] {
            return Err(UNSUPPORTED);
        }
    }
    if clean_writeback_pair(&clean[0], &clean[1]).is_none() {
        return Err(UNSUPPORTED);
    }
    dirty.armed = true;
    for (index, &at) in records.iter().enumerate() {
        clean[index][flags[index]] = 1;
        write_volume_state(device, offset + at as u64, &clean[index])?;
        clean[index][flags[index]] = 0;
    }
    for (word_index, word) in dirty.bits.iter().enumerate() {
        let mut bits = *word;
        while bits != 0 {
            let sector = word_index * 64 + bits.trailing_zeros() as usize;
            let at = sector * SECTOR;
            // SAFETY: mark only sets bits within the mounted mirror; reset
            // initializes the bitset when this same mirror is mounted.
            unsafe {
                for (index, byte) in buffer.iter_mut().enumerate() {
                    *byte = core::ptr::read_volatile(mirror.base.add(at + index));
                }
            }
            let address = offset.checked_add(at as u64).ok_or(IO_ERROR)?;
            // The on-disk volume stays dirty until the shared flush below
            // completes, so data sectors need no individual cache flush.
            if disk::write_unflushed(device, address, &buffer) != SECTOR {
                return Err(IO_ERROR);
            }
            bits &= bits - 1;
        }
    }
    if !disk::flush(device) {
        return Err(IO_ERROR);
    }
    for (index, &at) in records.iter().enumerate().rev() {
        write_volume_state(device, offset + at as u64, &clean[index])?;
    }
    dirty.bits.fill(0);
    dirty.armed = false;
    Ok(())
}

fn write_volume_state(device: usize, address: u64, record: &[u8]) -> Result<(), u32> {
    if disk::disk_write(device, address, SECTOR, &record[..SECTOR]) != SECTOR {
        return Err(IO_ERROR);
    }
    if !disk::flush(device) {
        return Err(IO_ERROR);
    }
    Ok(())
}
