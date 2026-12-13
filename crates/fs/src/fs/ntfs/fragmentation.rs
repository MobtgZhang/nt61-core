//! Read-only analysis of ordinary NTFS file data streams.
use super::{
    find_attribute_in_record, mft_bitmap_byte, read_mft_record, read_mft_slot, read_mounted_sector,
    system_records, MftBitmapByte, NtfsFileSystem,
};
use nt61_boot_types::ntfs::{allocated_runs, restore_file_record};

const MAX_MFT_SLOTS: u64 = 131_072;

pub(super) fn analyze(fs: &NtfsFileSystem) -> Option<[u64; 7]> {
    let data = &fs.ntfs_data;
    let initialized = data.mft.lock().as_ref()?.initialized;
    let slots = initialized.checked_div(u64::from(data.mft_record_size))?;
    let mft = read_mft_record(data, 0)?;
    let (total, free) = super::query_space_bytes(fs)?;
    let mut result = [total, free, 0, 0, 0, slots.saturating_sub(MAX_MFT_SLOTS), 0];
    let mut bitmap = None;
    for number in system_records::FIRST_USER_RECORD..slots.min(MAX_MFT_SLOTS) {
        result[6] += 1;
        let mask = 1 << (number % 8);
        match mft_bitmap_byte(data, &mft, number)? {
            MftBitmapByte::Sector(sector, offset) => {
                if bitmap.as_ref().is_none_or(|(index, _)| *index != sector) {
                    let mut bytes = [0; 512];
                    if !read_mounted_sector(data, sector, &mut bytes) {
                        return None;
                    }
                    bitmap = Some((sector, bytes));
                }
                if bitmap.as_ref()?.1[offset] & mask == 0 {
                    continue;
                }
            }
            MftBitmapByte::Resident(offset) if mft[offset] & mask == 0 => continue,
            _ => {}
        }
        let mut record = read_mft_slot(data, number)?;
        if record.iter().all(|&byte| byte == 0) {
            continue;
        }
        restore_file_record(&mut record)?;
        let flags = u16::from_le_bytes(record[22..24].try_into().ok()?);
        if flags & 3 != 1 || record[32..40] != [0; 8] {
            continue;
        }
        result[2] += 1;
        if find_attribute_in_record(&record, 0x20).is_some() {
            result[5] += 1;
            continue;
        }
        let Some(offset) = find_attribute_in_record(&record, 0x80) else {
            continue;
        };
        match fragmented(&record[offset..], data.total_clusters) {
            Some(Some(fragmented)) => {
                result[3] += 1;
                result[4] += u64::from(fragmented);
            }
            Some(None) => {}
            None => result[5] += 1,
        }
    }
    Some(result)
}

// Only the ordinary, unnamed and fully allocated data stream is measured.
fn fragmented(attribute: &[u8], volume_clusters: u64) -> Option<Option<bool>> {
    let size = u32::from_le_bytes(attribute.get(4..8)?.try_into().ok()?) as usize;
    let attribute = attribute.get(..size)?;
    if *attribute.get(9)? != 0 {
        return None;
    }
    if attribute[8] == 0 {
        return Some(None);
    }
    if attribute[8] != 1 || attribute.get(12..14)? != [0, 0] || attribute.get(16..24)? != [0; 8] {
        return None;
    }
    let end = u64::from_le_bytes(attribute.get(24..32)?.try_into().ok()?).checked_add(1)?;
    let offset = usize::from(u16::from_le_bytes(attribute.get(32..34)?.try_into().ok()?));
    if offset < 64 {
        return None;
    }
    let runs = allocated_runs(attribute.get(offset..)?, volume_clusters, end)?;
    Some(Some(
        runs.windows(2)
            .any(|pair| pair[0].0 + pair[0].1 != pair[1].0),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adjacent_runs_are_contiguous_and_sparse_streams_are_excluded() {
        let mut attribute = [0; 71];
        attribute[4..8].copy_from_slice(&71u32.to_le_bytes());
        attribute[8] = 1;
        attribute[24] = 3;
        attribute[32] = 64;
        attribute[64..].copy_from_slice(&[0x11, 2, 40, 0x11, 2, 2, 0]);
        assert_eq!(fragmented(&attribute, 100), Some(Some(false)));
        attribute[69] = 8;
        assert_eq!(fragmented(&attribute, 100), Some(Some(true)));
        attribute[67] = 0x01;
        assert_eq!(fragmented(&attribute, 100), None);
    }
}
