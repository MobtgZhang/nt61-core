extern crate alloc;

use alloc::vec::Vec;

pub const SECTOR_BYTES: u64 = 512;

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
        if record.get(..4)? != b"FILE" || !record_size.is_multiple_of(SECTOR_BYTES)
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
            let kind = u32::from_le_bytes(record.get(offset..offset.checked_add(4)?)?.try_into().ok()?);
            if kind == u32::MAX {
                return stream;
            }
            if kind == 0x20 {
                return None;
            }
            let length = u32::from_le_bytes(record.get(offset + 4..offset + 8)?.try_into().ok()?) as usize;
            if length < 24 || length % 8 != 0 {
                return None;
            }
            let attribute = record.get(offset..offset.checked_add(length)?)?;
            offset += length;
            if kind != 0x80 || attribute[9] != 0 {
                continue;
            }
            if stream.is_some() || attribute.len() < 64 || attribute[8] != 1
                || attribute[12..14] != [0, 0] || attribute[16..24] != [0; 8]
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
            if allocated != end_vcn.checked_mul(cluster_size)? || size > allocated
                || initialized > size || initialized < record_size
                || !size.is_multiple_of(record_size) || !initialized.is_multiple_of(record_size)
            {
                return None;
            }
            stream = Some(Self { runs, allocated, size, initialized });
        }
    }

    pub fn record_sectors(
        &self,
        number: u64,
        record_size: u64,
        sectors_per_cluster: u64,
    ) -> Option<impl Iterator<Item = u64> + '_> {
        let start = number.checked_mul(record_size)?;
        if record_size == 0 || !record_size.is_multiple_of(SECTOR_BYTES)
            || start.checked_add(record_size)? > self.initialized || sectors_per_cluster == 0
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

pub fn allocated_runs(mut bytes: &[u8], volume_clusters: u64, end_vcn: u64) -> Option<Vec<(u64, u64)>> {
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
        let mut delta = [if delta_bytes.last()? & 0x80 == 0 { 0 } else { 0xff }; 8];
        delta[..offset_width].copy_from_slice(delta_bytes);
        lcn = lcn.checked_add_signed(i64::from_le_bytes(delta))?;
        let end = lcn.checked_add(length)?;
        vcn = vcn.checked_add(length)?;
        if lcn == 0 || length == 0 || end > volume_clusters || vcn > end_vcn
            || runs.iter().any(|&(start, count)| start < end && lcn < start + count)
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
    if count != record.len() / SECTOR_BYTES as usize + 1 || offset < 8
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
