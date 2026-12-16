extern crate alloc;

use alloc::vec::Vec;

pub const SECTOR_BYTES: u64 = 512;

pub const VOLUME_INFORMATION_ATTRIBUTE: u32 = 0x70;
pub const CLEAN_VOLUME_INFORMATION: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 3, 1, 0, 0];
pub const SYSTEM_MIRROR_PROFILE: [u8; 16] = *b"NT61-MIRROR-V001";
pub const SYSTEM_MIRROR_PROFILE_OFFSET: usize = 0x54;

pub fn has_system_mirror_profile(boot: &[u8]) -> bool {
    boot.get(
        SYSTEM_MIRROR_PROFILE_OFFSET..SYSTEM_MIRROR_PROFILE_OFFSET + SYSTEM_MIRROR_PROFILE.len(),
    ) == Some(SYSTEM_MIRROR_PROFILE.as_slice())
}

fn volume_information_offset(record: &[u8]) -> Option<usize> {
    if record.get(..4)? != b"FILE" || record.get(22..24)? != [1, 0] || record.get(32..40)? != [0; 8]
    {
        return None;
    }
    let used = u32::from_le_bytes(record.get(24..28)?.try_into().ok()?) as usize;
    let mut offset = u16::from_le_bytes(record.get(20..22)?.try_into().ok()?) as usize;
    let record = record.get(..used)?;
    if offset < 48 || offset % 8 != 0 {
        return None;
    }
    let mut value = None;
    loop {
        let kind = u32::from_le_bytes(record.get(offset..offset + 4)?.try_into().ok()?);
        if kind == u32::MAX {
            return value;
        }
        if kind == 0x20 {
            return None;
        }
        let length =
            u32::from_le_bytes(record.get(offset + 4..offset + 8)?.try_into().ok()?) as usize;
        if length < 24 || length % 8 != 0 {
            return None;
        }
        let attribute_offset = offset;
        offset = offset.checked_add(length)?;
        let attribute = record.get(attribute_offset..offset)?;
        if kind != VOLUME_INFORMATION_ATTRIBUTE {
            continue;
        }
        if value.is_some()
            || attribute[8..10] != [0, 0]
            || attribute[12..14] != [0, 0]
            || attribute[16..20] != [12, 0, 0, 0]
        {
            return None;
        }
        let start = u16::from_le_bytes(attribute[20..22].try_into().ok()?) as usize;
        if start < 24 {
            return None;
        }
        attribute.get(start..start + 12)?;
        value = Some(attribute_offset + start);
    }
}

pub fn volume_allows_writes(record: &[u8]) -> bool {
    volume_information_offset(record)
        .is_some_and(|offset| record[offset + 8..offset + 12] == CLEAN_VOLUME_INFORMATION[8..])
}

pub fn writeback_volume_records(
    boot: &[u8; 512],
    volume_bytes: usize,
) -> Option<([usize; 2], usize)> {
    let cluster_bytes = usize::from(boot[13]).checked_mul(512)?;
    let declared_bytes = usize::try_from(u64::from_le_bytes(boot[40..48].try_into().ok()?))
        .ok()?
        .checked_mul(512)?;
    if &boot[3..11] != b"NTFS    "
        || boot[11..13] != [0, 2]
        || !cluster_bytes.is_power_of_two()
        || boot[510..] != [0x55, 0xaa]
        || declared_bytes != volume_bytes
        || !has_system_mirror_profile(boot)
    {
        return None;
    }
    let record_bytes = match boot[64] as i8 {
        size @ -12..=-9 => 1usize << size.unsigned_abs(),
        size @ 1..=8 => (size as usize).checked_mul(cluster_bytes)?,
        _ => return None,
    };
    if record_bytes > 4096 || !record_bytes.is_power_of_two() {
        return None;
    }
    let start = |field: usize| {
        let cluster =
            usize::try_from(u64::from_le_bytes(boot[field..field + 8].try_into().ok()?)).ok()?;
        let offset = cluster
            .checked_mul(cluster_bytes)?
            .checked_add(3 * record_bytes)?;
        (cluster != 0 && offset.checked_add(record_bytes)? <= volume_bytes).then_some(offset)
    };
    let primary = start(0x30)?;
    let mirror = start(0x38)?;
    (primary.abs_diff(mirror) >= 4 * record_bytes).then_some(([primary, mirror], record_bytes))
}

pub fn clean_writeback_pair(primary: &[u8], mirror: &[u8]) -> Option<usize> {
    let flag = writeback_dirty_flag(primary)?;
    (primary == mirror && primary[flag] == 0).then_some(flag)
}

pub fn writeback_dirty_flag(record: &[u8]) -> Option<usize> {
    if !matches!(record.len(), 512 | 1024 | 2048 | 4096) {
        return None;
    }
    let usa = u16::from_le_bytes([record[4], record[5]]) as usize;
    let attributes = u16::from_le_bytes([record[20], record[21]]) as usize;
    let entries = record.len() / 512 + 1;
    if record[6..8] != (entries as u16).to_le_bytes()
        || usa < 42
        || usa % 2 != 0
        || usa + entries * 2 > attributes
        || usa + entries * 2 > 510
    {
        return None;
    }
    let sequence = &record[usa..usa + 2];
    if sequence == [0, 0]
        || !record
            .chunks_exact(512)
            .all(|sector| sector[510..] == *sequence)
    {
        return None;
    }
    let flag = volume_information_offset(&record[..510])?.checked_add(10)?;
    (record[flag - 2..flag] == [3, 1] && record[flag] <= 1 && record[flag + 1] == 0).then_some(flag)
}

#[cfg(test)]
#[test]
fn volume_writes_require_one_supported_clean_resident_attribute() {
    let mut record = [0; 128];
    record[..4].copy_from_slice(b"FILE");
    record[20] = 48;
    record[22] = 1;
    record[24] = 92;
    record[48] = 0x70;
    record[52] = 40;
    record[64] = 12;
    record[68] = 24;
    record[72..84].copy_from_slice(&CLEAN_VOLUME_INFORMATION);
    record[88..92].fill(0xff);
    assert!(volume_allows_writes(&record));
    for (offset, byte) in [
        (82, 1),
        (83, 0x80),
        (81, 2),
        (56, 1),
        (68, 32),
        (48, 0x60),
        (24, 84),
        (88, 0x70),
        (22, 0),
        (48, 0x20),
    ] {
        let mut damaged = record;
        damaged[offset] = byte;
        assert!(!volume_allows_writes(&damaged));
    }
}

#[derive(Debug)]
pub struct MftStream {
    pub runs: Vec<(u64, u64)>,
    pub allocated: u64,
    pub size: u64,
    pub initialized: u64,
}

impl MftStream {
    pub fn from_record(
        record: &[u8],
        sectors_per_cluster: u64,
        first_lcn: u64,
        volume_clusters: u64,
    ) -> Option<Self> {
        let record_size = record.len() as u64;
        let cluster_size = sectors_per_cluster.checked_mul(SECTOR_BYTES)?;
        if record.get(..4)? != b"FILE"
            || !record_size.is_multiple_of(SECTOR_BYTES)
            || !cluster_size.is_power_of_two()
        {
            return None;
        }
        volume_clusters.checked_mul(cluster_size)?;
        let used = u32::from_le_bytes(record.get(24..28)?.try_into().ok()?) as usize;
        let mut offset = u16::from_le_bytes(record.get(20..22)?.try_into().ok()?) as usize;
        let record = record.get(..used)?;
        if offset < 42 {
            return None;
        }
        let mut stream = None;
        loop {
            let kind = u32::from_le_bytes(
                record
                    .get(offset..offset.checked_add(4)?)?
                    .try_into()
                    .ok()?,
            );
            if kind == u32::MAX {
                return stream;
            }
            if kind == 0x20 {
                return None;
            }
            let length =
                u32::from_le_bytes(record.get(offset + 4..offset + 8)?.try_into().ok()?) as usize;
            if length < 24 || length % 8 != 0 {
                return None;
            }
            let attribute = record.get(offset..offset.checked_add(length)?)?;
            offset += length;
            if kind != 0x80 || attribute[9] != 0 {
                continue;
            }
            if stream.is_some()
                || attribute.len() < 64
                || attribute[8] != 1
                || attribute[12..14] != [0, 0]
                || attribute[16..24] != [0; 8]
            {
                return None;
            }
            let end_vcn = u64::from_le_bytes(attribute[24..32].try_into().ok()?).checked_add(1)?;
            let mapping = u16::from_le_bytes(attribute[32..34].try_into().ok()?) as usize;
            if mapping < 64 {
                return None;
            }
            let runs = allocated_runs(attribute.get(mapping..)?, volume_clusters, end_vcn)?;
            if runs.first()?.0 != first_lcn || runs[0].1.checked_mul(cluster_size)? < record_size {
                return None;
            }
            let allocated = u64::from_le_bytes(attribute[40..48].try_into().ok()?);
            let size = u64::from_le_bytes(attribute[48..56].try_into().ok()?);
            let initialized = u64::from_le_bytes(attribute[56..64].try_into().ok()?);
            if allocated != end_vcn.checked_mul(cluster_size)?
                || size > allocated
                || initialized > size
                || initialized < record_size
                || !size.is_multiple_of(record_size)
                || !initialized.is_multiple_of(record_size)
            {
                return None;
            }
            stream = Some(Self {
                runs,
                allocated,
                size,
                initialized,
            });
        }
    }

    pub fn record_sectors(
        &self,
        number: u64,
        record_size: u64,
        sectors_per_cluster: u64,
    ) -> Option<impl Iterator<Item = u64> + '_> {
        let start = number.checked_mul(record_size)?;
        if record_size == 0
            || !record_size.is_multiple_of(SECTOR_BYTES)
            || start.checked_add(record_size)? > self.initialized
            || sectors_per_cluster == 0
        {
            return None;
        }
        let first = start / SECTOR_BYTES;
        let count = record_size / SECTOR_BYTES;
        let mut logical = 0;
        Some(self.runs.iter().flat_map(move |&(lcn, clusters)| {
            let next = logical + clusters * sectors_per_cluster;
            let physical = lcn * sectors_per_cluster;
            let from = first.max(logical).min(next) - logical;
            let to = (first + count).max(logical).min(next) - logical;
            logical = next;
            physical + from..physical + to
        }))
    }
}

pub fn allocated_runs(
    mut bytes: &[u8],
    volume_clusters: u64,
    end_vcn: u64,
) -> Option<Vec<(u64, u64)>> {
    let mut runs: Vec<(u64, u64)> = Vec::new();
    let mut vcn = 0u64;
    let mut lcn = 0u64;
    loop {
        let (&tag, remaining) = bytes.split_first()?;
        if tag == 0 {
            return (vcn == end_vcn).then_some(runs);
        }
        let length_width = usize::from(tag & 15);
        let offset_width = usize::from(tag >> 4);
        if !(1..=8).contains(&length_width) || !(1..=8).contains(&offset_width) {
            return None;
        }
        let mut length = [0; 8];
        length[..length_width].copy_from_slice(remaining.get(..length_width)?);
        let length = u64::from_le_bytes(length);
        let delta_bytes = remaining.get(length_width..length_width + offset_width)?;
        let mut delta = [if delta_bytes.last()? & 0x80 == 0 {
            0
        } else {
            0xff
        }; 8];
        delta[..offset_width].copy_from_slice(delta_bytes);
        lcn = lcn.checked_add_signed(i64::from_le_bytes(delta))?;
        let end = lcn.checked_add(length)?;
        vcn = vcn.checked_add(length)?;
        if lcn == 0
            || length == 0
            || end > volume_clusters
            || vcn > end_vcn
            || runs
                .iter()
                .any(|&(start, count)| start < end && lcn < start + count)
        {
            return None;
        }
        runs.push((lcn, length));
        bytes = &remaining[length_width + offset_width..];
    }
}

pub fn restore_file_record(record: &mut [u8]) -> Option<()> {
    if record.get(..4)? != b"FILE" || !record.len().is_multiple_of(SECTOR_BYTES as usize) {
        return None;
    }
    let offset = u16::from_le_bytes(record.get(4..6)?.try_into().ok()?) as usize;
    let count = u16::from_le_bytes(record.get(6..8)?.try_into().ok()?) as usize;
    let first_attribute = u16::from_le_bytes(record.get(20..22)?.try_into().ok()?) as usize;
    if count != record.len() / SECTOR_BYTES as usize + 1
        || offset < 8
        || offset + count * 2 > first_attribute.min(record.len())
    {
        return None;
    }
    let signature = [record[offset], record[offset + 1]];
    for sector in 1..count {
        let tail = sector * SECTOR_BYTES as usize - 2;
        if record[tail..tail + 2] != signature {
            return None;
        }
        let saved = offset + sector * 2;
        record.copy_within(saved..saved + 2, tail);
    }
    Some(())
}
