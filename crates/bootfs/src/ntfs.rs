//! NTFS boot reader shared by firmware loaders and host image validation.

use alloc::vec::Vec;
use nt61_boot_types::ntfs::{restore_file_record, MftStream};

/// Minimal NTFS boot-sector data we need for MFT traversal.
/// (Same struct as in boot/src/main.rs.)
struct NtfsBoot {
    sectors_per_cluster: u8,
    mft: MftStream,
    mft_record_size: u32,
    index_record_size: u32,
}

impl NtfsBoot {
    /// Parse the NTFS boot sector (first 512 bytes of the partition).
    fn parse(buf: &[u8; 512], reader: &dyn crate::SectorReader) -> Option<Self> {
        if &buf[3..11] != b"NTFS    " {
            return None;
        }
        let bytes_per_sector = u16::from_le_bytes([buf[0x0B], buf[0x0C]]);
        let sectors_per_cluster = buf[0x0D];
        let mft_start_lcn = u64::from_le_bytes([
            buf[0x30], buf[0x31], buf[0x32], buf[0x33], buf[0x34], buf[0x35], buf[0x36], buf[0x37],
        ]);
        // MFT record size: byte 0x40 holds a signed value.
        // Positive = val clusters. Negative = 2^|val| bytes.
        let mft_raw = buf[0x40] as i8;
        let mft_record_size: u32 = if mft_raw >= 0 {
            let cluster_bytes =
                (sectors_per_cluster as u32).checked_mul(bytes_per_sector as u32)?;
            cluster_bytes.checked_mul(mft_raw as u32)?
        } else {
            1u32.checked_shl(-mft_raw as u32)?
        };
        if bytes_per_sector != 512 || !sectors_per_cluster.is_power_of_two() {
            return None;
        }
        if mft_record_size < 1024 || mft_record_size > 64 * 1024 {
            return None;
        }
        let index_raw = buf[0x44] as i8;
        let index_record_size = if index_raw > 0 {
            (index_raw as u32).checked_mul(sectors_per_cluster as u32 * bytes_per_sector as u32)?
        } else {
            1u32.checked_shl(-(index_raw as i32) as u32)?
        };
        if index_record_size < 512 || index_record_size > 64 * 1024 {
            return None;
        }
        let sectors = u64::from(sectors_per_cluster);
        let total = u64::from_le_bytes(buf[0x28..0x30].try_into().ok()?);
        let first = mft_start_lcn.checked_mul(sectors)?;
        let count = mft_record_size / 512;
        if first.checked_add(u64::from(count))? > total {
            return None;
        }
        let mut record = reader.read_sectors(first, count)?;
        restore_file_record(&mut record)?;
        let mft = MftStream::from_record(&record, sectors, mft_start_lcn, total / sectors)?;
        Some(NtfsBoot {
            sectors_per_cluster,
            mft,
            mft_record_size,
            index_record_size,
        })
    }
}

/// read a single MFT record into a fresh buffer.
fn read_mft_record(
    reader: &dyn crate::SectorReader,
    ntfs: &NtfsBoot,
    record_num: u64,
) -> Option<Vec<u8>> {
    let sectors = ntfs.mft.record_sectors(
        record_num,
        u64::from(ntfs.mft_record_size),
        u64::from(ntfs.sectors_per_cluster),
    )?;
    let mut buf = Vec::with_capacity(ntfs.mft_record_size as usize);
    let mut sectors = sectors.peekable();
    while let Some(start) = sectors.next() {
        let mut count = 1;
        while sectors.next_if_eq(&(start + u64::from(count))).is_some() {
            count += 1;
        }
        buf.extend(reader.read_sectors(start, count)?);
    }
    if buf.len() != ntfs.mft_record_size as usize {
        return None;
    }
    restore_file_record(&mut buf)?;
    Some(buf)
}

/// Apply the NTFS multi-sector transfer fixup array to an MFT record.
///
/// The array layout is authoritative in the kernel driver:
/// the first `u16` at `fixup_offset` is the update sequence number,
/// and each saved sector tail follows it.
fn apply_mft_fixup(record: &mut [u8]) -> bool {
    if record.len() < 512 {
        return false;
    }

    let fixup_offset = u16::from_le_bytes([record[4], record[5]]) as usize;
    let fixup_size = u16::from_le_bytes([record[6], record[7]]) as usize;

    if fixup_size == 0 || fixup_offset < 8 || fixup_offset >= record.len() {
        return false;
    }

    let fixup_count = fixup_size - 1;
    if fixup_count != record.len() / 512 || fixup_offset + 2 + fixup_count * 2 > record.len() {
        return false;
    }

    let usn = u16::from_le_bytes([record[fixup_offset], record[fixup_offset + 1]]);

    for sector_index in 0..fixup_count {
        let fixup_entry_offset = fixup_offset + 2 + sector_index * 2;
        let sector_tail_offset = ((sector_index + 1) * 512) - 2;

        if fixup_entry_offset + 2 > record.len() || sector_tail_offset + 2 > record.len() {
            return false;
        }

        let current =
            u16::from_le_bytes([record[sector_tail_offset], record[sector_tail_offset + 1]]);
        if current != usn {
            return false;
        }

        let saved_tail = [record[fixup_entry_offset], record[fixup_entry_offset + 1]];
        record[sector_tail_offset..sector_tail_offset + 2].copy_from_slice(&saved_tail);
    }

    true
}

/// Apply the fixup array to an index-allocation buffer.  Unlike MFT
/// records, boot images generated by the in-tree builder may omit the
/// fixup array entirely, so malformed metadata is left unchanged rather
/// than failing the whole directory lookup.
fn apply_indx_fixup_if_present(buffer: &mut [u8]) -> bool {
    if buffer.len() < 512 {
        return false;
    }
    let fixup_offset = u16::from_le_bytes([buffer[4], buffer[5]]) as usize;
    let fixup_size = u16::from_le_bytes([buffer[6], buffer[7]]) as usize;
    if fixup_size == 0 || fixup_offset < 8 || fixup_offset >= buffer.len() {
        return true;
    }
    let fixup_count = fixup_size.saturating_sub(1);
    if fixup_count != buffer.len() / 512
        || fixup_offset.saturating_add(2 + fixup_count.saturating_mul(2)) > buffer.len()
    {
        return true;
    }
    apply_mft_fixup(buffer)
}

// =====================================================================
// MFT path resolution
// =====================================================================

/// Resolve `\Windows\System32\...` path to an MFT record number.
fn resolve_mft_record(
    reader: &dyn crate::SectorReader,
    ntfs: &NtfsBoot,
    path: &str,
) -> Option<u64> {
    let parts: alloc::vec::Vec<&str> = path
        .trim_start_matches(['\\', '/'])
        .split(['\\', '/'])
        .filter(|s| !s.is_empty())
        .collect();

    let mut current = 5u64;
    for part in parts.iter() {
        match find_child_in_index(reader, ntfs, current, part) {
            Some(next) => {
                current = next;
            }
            None => {
                return None;
            }
        }
    }
    Some(current)
}

/// Scan the `$INDEX_ROOT` of `parent_record` for an entry whose filename matches `name`.
fn find_child_in_index(
    reader: &dyn crate::SectorReader,
    ntfs: &NtfsBoot,
    parent_record: u64,
    name: &str,
) -> Option<u64> {
    let record = read_mft_record(reader, ntfs, parent_record)?;
    if &record[0..4] != b"FILE" {
        return None;
    }

    // Walk attributes. First attribute offset at byte 0x14.
    let mut off = u16::from_le_bytes([record[0x14], record[0x15]]) as usize;
    let end = ntfs.mft_record_size as usize;

    let mut index_alloc_data: Option<Vec<u8>> = None;

    while off + 8 <= end {
        let attr_type = u32::from_le_bytes([
            record[off],
            record[off + 1],
            record[off + 2],
            record[off + 3],
        ]);
        if attr_type == 0xFFFFFFFF {
            break;
        }
        let attr_len = u32::from_le_bytes([
            record[off + 4],
            record[off + 5],
            record[off + 6],
            record[off + 7],
        ]) as usize;
        if attr_len == 0 {
            break;
        }
        if off + attr_len > end {
            off += attr_len;
            continue;
        }

        if attr_type == 0x90 {
            // $INDEX_ROOT attribute.
            // Resident attribute header = 24 bytes. Value starts at off + 0x18.
            // INDEX_HEADER starts at value offset 0x10.
            let body =
                off + u16::from_le_bytes(record[off + 20..off + 22].try_into().ok()?) as usize;
            if body + 0x20 > end {
                off += attr_len;
                continue;
            }
            let ih_off = body + 0x10; // INDEX_HEADER at value+0x10
            let first_entry_offset = u32::from_le_bytes([
                record[ih_off + 0x00],
                record[ih_off + 0x01],
                record[ih_off + 0x02],
                record[ih_off + 0x03],
            ]) as usize;
            let total_size = u32::from_le_bytes([
                record[ih_off + 0x04],
                record[ih_off + 0x05],
                record[ih_off + 0x06],
                record[ih_off + 0x07],
            ]) as usize;
            // INDEX_HEADER flags are at value+0x1C (= ih_off + 0x0C);
            // bit 0 == LARGE_INDEX (entries also live in
            // $INDEX_ALLOCATION). The 4 bytes at value+0x0C..0x0F are
            // "clusters per index record" (which our build-tool
            // happens to write as 1), not the LARGE_INDEX flag — the
            // previous implementation read it from the wrong offset
            // and always treated the root as a large index, which
            // caused it to look for an INDEX_ALLOCATION attribute that
            // the build-tool does not emit on this image.
            let index_root_flags = u32::from_le_bytes([
                record[ih_off + 0x0C],
                record[ih_off + 0x0D],
                record[ih_off + 0x0E],
                record[ih_off + 0x0F],
            ]);
            let has_allocation = (index_root_flags & 0x01) != 0;

            // entries_off is RELATIVE TO ih_off (= body + 0x10), not body.
            let entries_off = ih_off + first_entry_offset;
            if entries_off < end {
                if let Some(found) = walk_index_entries(
                    &record,
                    entries_off,
                    total_size.checked_sub(first_entry_offset)?,
                    (ih_off + total_size).min(off + attr_len),
                    name,
                ) {
                    return Some(found);
                }
            }
            // Stash the LARGE_INDEX flag so we fall through to the
            // $INDEX_ALLOCATION path below if the entry is not in
            // the root.
            if has_allocation && index_alloc_data.is_none() {
                index_alloc_data = Some(Vec::new()); // marker
            }
        }

        if attr_type == 0xA0 {
            // $INDEX_ALLOCATION attribute — non-resident. Walk its
            // run list and read each index node (typically one
            // 4 KiB record per cluster).
            if record[off + 8] == 1 {
                if attr_len < 64 {
                    return None;
                }
                let alloc_size =
                    u64::from_le_bytes(record[off + 0x28..off + 0x30].try_into().ok()?);
                let run_list_off =
                    u16::from_le_bytes(record[off + 0x20..off + 0x22].try_into().ok()?) as usize;
                if alloc_size > 0 && run_list_off > 0 && (off + run_list_off) < end {
                    let spc = ntfs.sectors_per_cluster as u64;
                    let index_buffer_size = ntfs.index_record_size as usize;
                    let sectors_per_index = (index_buffer_size + 511) / 512;
                    let mut rp = off + run_list_off;
                    let mut lcn: i64 = 0;
                    while rp < end {
                        let hdr = record[rp];
                        if hdr == 0 {
                            break;
                        }
                        let len_len = (hdr & 0x0F) as usize;
                        let off_len = ((hdr >> 4) & 0x0F) as usize;
                        if len_len == 0
                            || len_len > 8
                            || off_len > 8
                            || rp + 1 + len_len + off_len > off + attr_len
                        {
                            break;
                        }
                        let mut len_bytes = [0u8; 8];
                        for i in 0..len_len {
                            len_bytes[i] = record[rp + 1 + i];
                        }
                        let run_len_clusters = parse_varnum(&len_bytes, len_len);
                        let mut off_bytes = [0u8; 8];
                        for i in 0..off_len {
                            off_bytes[i] = record[rp + 1 + len_len + i];
                        }
                        let delta = parse_varnum_signed(&off_bytes, off_len);
                        lcn += delta;
                        if lcn < 0 {
                            break;
                        }
                        let lcn_u = lcn as u64;
                        let data_start_lba = lcn_u * spc;
                        let cluster_count = run_len_clusters as u32;
                        // read each cluster's worth of sectors as an
                        // INDEX_NODE (4 KiB).
                        let total_sectors = cluster_count * spc as u32;
                        if let Some(data) = reader.read_sectors(data_start_lba, total_sectors) {
                            if let Some(found) = scan_index_allocation_buffer(
                                &data,
                                index_buffer_size,
                                sectors_per_index,
                                name,
                            ) {
                                return Some(found);
                            }
                        }
                        rp += 1 + len_len + off_len;
                    }
                }
            }
        }

        off += attr_len;
    }
    None
}

/// Walk the entries inside an INDEX_HEADER buffer (used for both
/// the resident $INDEX_ROOT and each node of the non-resident
/// $INDEX_ALLOCATION).
fn walk_index_entries(
    record: &[u8],
    entries_off: usize,
    total_size: usize,
    end: usize,
    name: &str,
) -> Option<u64> {
    let mut p = entries_off;
    let end_p = entries_off + total_size;
    while p + 16 <= end_p && p + 16 <= end {
        let entry_len = u16::from_le_bytes([record[p + 8], record[p + 9]]) as usize;
        let key_len = u16::from_le_bytes([record[p + 0x0A], record[p + 0x0B]]) as usize;
        let entry_flags = u16::from_le_bytes([record[p + 0x0C], record[p + 0x0D]]);
        if entry_len < 16 || p + entry_len > end_p.min(end) || key_len > entry_len - 16 {
            break;
        }
        if (entry_flags & 0x0002) != 0 {
            break;
        }
        if key_len < 66 {
            p += entry_len;
            continue;
        }
        // INDEX_ENTRY layout (boot/src/main.rs reference):
        //   +0x00: MFT ref (8)
        //   +0x08: entry_len (2)
        //   +0x0A: key_len (2)
        //   +0x0C: flags (2)
        //   +0x10: FILE_NAME attribute header (24 bytes) starts here
        //   The FILE_NAME value then begins 24 bytes later and has
        //   the standard layout:
        //     +0x00: parent_ref (8)
        //     +0x08..+0x27: times (32 bytes)
        //     +0x28: allocated_length (8)
        //     +0x30: file_size (8)
        //     +0x38: file_attributes (4)
        //     +0x3C: reparse/ea (4 — see [MS-FSCC] §2.6)
        //     +0x40: name_length
        //     +0x41: name_namespace
        //     +0x42+: filename (UTF-16LE)
        //
        // The previous implementation read name_length from
        // value+0x3E (the wrong offset), which made every decoded
        // filename look empty even though the build-tool wrote a
        // valid FILE_NAME. The build-tool's `build_file_name_attr_for_record`
        // emits at value+0x40/0x41/0x42 — same layout as NTFS itself.
        let fname_attr_off = p + 0x10;
        let fname_value_off = fname_attr_off;
        let name_len_offset = fname_value_off + 0x40;
        if name_len_offset >= end {
            break;
        }
        let name_len_chars = record[name_len_offset] as usize;
        if name_len_chars == 0 || name_len_chars > 255 {
            p += entry_len;
            continue;
        }
        let name_start = fname_value_off + 0x42;
        if name_start + name_len_chars * 2 > end {
            p += entry_len;
            continue;
        }
        let mut fname = alloc::string::String::new();
        for i in 0..name_len_chars {
            let c =
                u16::from_le_bytes([record[name_start + i * 2], record[name_start + i * 2 + 1]]);
            if c == 0 {
                continue;
            }
            if let Some(ch) = char::from_u32(c as u32) {
                fname.push(ch);
            }
        }
        if fname.eq_ignore_ascii_case(name) {
            let child_ref = u64::from_le_bytes([
                record[p],
                record[p + 1],
                record[p + 2],
                record[p + 3],
                record[p + 4],
                record[p + 5],
                record[p + 6],
                record[p + 7],
            ]);
            return Some(child_ref & 0x0000_FFFF_FFFF_FFFF);
        }
        p += entry_len;
    }
    None
}

/// Scan a $INDEX_ALLOCATION buffer for a child matching `name`.
///
/// The buffer may contain multiple 4 KiB index records back to
/// back; each one starts with the 4-byte signature "INDX" and
/// has its own INDEX_HEADER at offset 0x18 (after the signature,
/// VCN, and parent VCN fields). For our simplified winload we
/// do a linear scan over every 4 KiB slice; the children of any
/// given node are not followed (the boot drivers live in the
/// leaf so a single-level scan is enough for the bring-up
/// directory layout generated by `tools/src/fs/build.rs`).
fn scan_index_allocation_buffer(
    data: &[u8],
    index_buffer_size: usize,
    _sectors_per_index: usize,
    name: &str,
) -> Option<u64> {
    if index_buffer_size < 512 {
        return None;
    }
    for raw in data.chunks_exact(index_buffer_size) {
        let mut node = raw.to_vec();
        if &node[..4] != b"INDX" || !apply_indx_fixup_if_present(&mut node) {
            continue;
        }
        let first = u32::from_le_bytes(node[24..28].try_into().ok()?) as usize;
        let size = u32::from_le_bytes(node[28..32].try_into().ok()?) as usize;
        if first < 16 || first > size || 24 + size > node.len() {
            continue;
        }
        if let Some(found) = walk_index_entries(&node, 24 + first, size - first, 24 + size, name) {
            return Some(found);
        }
    }
    None
}

// =====================================================================
// Data stream reading
// =====================================================================

/// read the `$DATA` stream of a record.
fn read_data_stream(
    reader: &dyn crate::SectorReader,
    ntfs: &NtfsBoot,
    record_num: u64,
    max_bytes: u64,
) -> Option<Vec<u8>> {
    let record = read_mft_record(reader, ntfs, record_num)?;
    if &record[0..4] != b"FILE" {
        return None;
    }

    let mut off = u16::from_le_bytes([record[0x14], record[0x15]]) as usize;
    let end = ntfs.mft_record_size as usize;
    while off + 8 <= end {
        let attr_type = u32::from_le_bytes([
            record[off],
            record[off + 1],
            record[off + 2],
            record[off + 3],
        ]);
        if attr_type == 0xFFFFFFFF {
            break;
        }
        let attr_len = u32::from_le_bytes([
            record[off + 4],
            record[off + 5],
            record[off + 6],
            record[off + 7],
        ]) as usize;
        if attr_len == 0 || off + attr_len > end {
            break;
        }

        if attr_type == 0x80 {
            let non_resident = record[off + 8];
            if non_resident == 0 {
                // Resident $DATA: data is at off + value_offset.
                let value_offset =
                    u16::from_le_bytes([record[off + 0x14], record[off + 0x15]]) as usize;
                let content_size = u32::from_le_bytes([
                    record[off + 0x10],
                    record[off + 0x11],
                    record[off + 0x12],
                    record[off + 0x13],
                ]) as usize;
                if content_size as u64 <= max_bytes && off + value_offset + content_size <= end {
                    return Some(
                        record[off + value_offset..off + value_offset + content_size].to_vec(),
                    );
                }
            } else {
                // Non-resident $DATA.  Real NTFS places the run-list
                // offset at +0x20, allocated size at +0x28, and real size
                // at +0x30.  Some boot images made by this project's
                // NTFS emitter move sizes forward by eight bytes, so fall
                // back to that layout when the standard run offset is not
                // a valid in-record run list.
                let standard_run_offset =
                    u16::from_le_bytes([record[off + 0x20], record[off + 0x21]]) as usize;
                let real_size = u64::from_le_bytes([
                    record[off + 0x30],
                    record[off + 0x31],
                    record[off + 0x32],
                    record[off + 0x33],
                    record[off + 0x34],
                    record[off + 0x35],
                    record[off + 0x36],
                    record[off + 0x37],
                ]);
                if real_size <= max_bytes && standard_run_offset > 0 && standard_run_offset < end {
                    if let Some(data) = read_nonresident_runs(
                        reader,
                        ntfs,
                        &record,
                        off,
                        standard_run_offset,
                        off + attr_len,
                        real_size,
                    ) {
                        return Some(data);
                    }
                }

                let builder_real_size = u64::from_le_bytes([
                    record[off + 0x28],
                    record[off + 0x29],
                    record[off + 0x2A],
                    record[off + 0x2B],
                    record[off + 0x2C],
                    record[off + 0x2D],
                    record[off + 0x2E],
                    record[off + 0x2F],
                ]);
                let builder_run_offset =
                    u16::from_le_bytes([record[off + 0x38], record[off + 0x39]]) as usize;
                if builder_real_size <= max_bytes
                    && builder_run_offset > 0
                    && builder_run_offset < end
                {
                    if let Some(data) = read_nonresident_runs(
                        reader,
                        ntfs,
                        &record,
                        off,
                        builder_run_offset,
                        off + attr_len,
                        builder_real_size,
                    ) {
                        return Some(data);
                    }
                }
            }
        }
        off += attr_len;
    }
    None
}

/// Parse a variable-length unsigned integer from a byte slice.
fn parse_varnum(bytes: &[u8], len: usize) -> u64 {
    let mut val = 0u64;
    for i in 0..len {
        val |= (bytes[i] as u64) << (i * 8);
    }
    val
}

/// Parse a variable-length signed integer from a byte slice (two's complement).
///
/// NTFS variable-length integers are little-endian, so the most
/// significant byte sits at `bytes[len - 1]`. Sign extension to a
/// full 64-bit `i64` only depends on the high bit of that byte —
/// not on whatever shifted bit position the previous version of
/// this code computed from `(8 - len)`. With that previous logic a
/// length-2 offset whose MSB happened to be 0 (e.g. `0x0021`) was
/// mis-sign-extended to a wild negative number (`-30859` in that
/// case), which made the MFT walker's `run_start_lcn` come back as
/// `0xffffffffffffffe8` and the read silently read the wrong
/// sectors. Use `(bytes[len - 1] & 0x80) != 0` to decide
/// sign-extension and pad the upper bytes with `0xFF` accordingly.
fn parse_varnum_signed(bytes: &[u8], len: usize) -> i64 {
    let mut val = 0i64;
    for i in 0..len {
        val |= (bytes[i] as i64) << (i * 8);
    }
    if len > 0 && (bytes[len - 1] & 0x80) != 0 {
        for i in len..8 {
            val |= 0xFFi64 << (i * 8);
        }
    }
    val
}

/// Parse all mapping pairs from an NTFS run list.  Returns
/// `(first_vcn, cluster_count, first_lcn)` triples. Sparse runs have no LCN
/// and leave the previous physical run's starting LCN unchanged.
fn parse_ntfs_runs(
    data: &[u8],
    run_offset: usize,
    run_end: usize,
) -> Option<Vec<(u64, u64, Option<u64>)>> {
    let mut runs = alloc::vec::Vec::new();
    let mut rp = run_offset;
    let mut vcn = 0u64;
    let mut lcn = 0u64;
    while rp < run_end {
        if rp >= data.len() {
            return None;
        }
        let header = data[rp];
        if header == 0 || header == 0xFF {
            break;
        }
        let len_len = (header & 0x0F) as usize;
        let off_len = ((header >> 4) & 0x0F) as usize;
        if len_len == 0
            || len_len > 8
            || off_len > 8
            || rp + 1 + len_len + off_len > run_end
            || rp + 1 + len_len + off_len > data.len()
        {
            return None;
        }
        let length_start = rp + 1;
        let offset_start = length_start + len_len;
        let next_pair = offset_start + off_len;
        let cluster_count = parse_varnum(&data[length_start..offset_start], len_len);
        if cluster_count == 0 {
            return None;
        }
        let next_vcn = vcn.checked_add(cluster_count)?;
        let first_lcn = if off_len == 0 {
            None
        } else {
            let delta = parse_varnum_signed(&data[offset_start..next_pair], off_len);
            lcn = lcn.checked_add_signed(delta)?;
            Some(lcn)
        };
        runs.push((vcn, cluster_count, first_lcn));
        vcn = next_vcn;
        rp = next_pair;
    }
    if runs.is_empty() {
        None
    } else {
        Some(runs)
    }
}

/// Read a non-resident attribute's runs into one byte vector.
fn read_nonresident_runs(
    reader: &dyn crate::SectorReader,
    ntfs: &NtfsBoot,
    data: &[u8],
    attr_off: usize,
    run_offset: usize,
    run_end: usize,
    real_size: u64,
) -> Option<alloc::vec::Vec<u8>> {
    const MAX_BOOT_FILE_SIZE: u64 = 256 * 1024 * 1024;
    if real_size == 0 || real_size > MAX_BOOT_FILE_SIZE {
        return None;
    }
    let runs = parse_ntfs_runs(data, attr_off + run_offset, run_end)?;
    let sectors_per_cluster = ntfs.sectors_per_cluster as u64;
    let mut out = alloc::vec![0u8; real_size as usize];
    let mut write_pos = 0usize;
    for (vcn, cluster_count, first_lcn) in runs {
        let start = (vcn.saturating_mul(sectors_per_cluster)).saturating_mul(512);
        if start > out.len() as u64 {
            return None;
        }
        write_pos = start as usize;
        let byte_count = cluster_count
            .saturating_mul(ntfs.sectors_per_cluster as u64)
            .saturating_mul(512);
        let Some(first_lcn) = first_lcn else {
            write_pos = write_pos
                .saturating_add(byte_count.min(out.len() as u64 - write_pos as u64) as usize);
            continue;
        };
        let sector_count = cluster_count.saturating_mul(sectors_per_cluster);
        let sector_count = u32::try_from(sector_count).ok()?;
        let bytes =
            reader.read_sectors(first_lcn.checked_mul(sectors_per_cluster)?, sector_count)?;
        let take = byte_count.min(out.len() as u64 - write_pos as u64) as usize;
        if take == 0 {
            break;
        }
        if take > bytes.len() {
            return None;
        }
        out[write_pos..write_pos + take as usize].copy_from_slice(&bytes[..take as usize]);
        write_pos += take as usize;
        if write_pos == out.len() {
            break;
        }
    }
    if write_pos != out.len() {
        return None;
    }
    Some(out)
}

// =====================================================================

/// Read a volume-relative path using 512-byte sectors.
pub fn read_file(reader: &dyn crate::SectorReader, path: &str) -> Option<Vec<u8>> {
    read_file_with_limit(reader, path, u64::MAX)
}

pub fn read_file_with_limit(
    reader: &dyn crate::SectorReader,
    path: &str,
    max_bytes: u64,
) -> Option<Vec<u8>> {
    let sector = reader.read_sectors(0, 1)?;
    let ntfs = NtfsBoot::parse(sector.as_slice().try_into().ok()?, reader)?;
    let record = resolve_mft_record(reader, &ntfs, path)?;
    read_data_stream(reader, &ntfs, record, max_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Volume(Vec<u8>);
    impl crate::SectorReader for Volume {
        fn read_sectors(&self, lba: u64, count: u32) -> Option<Vec<u8>> {
            let start = usize::try_from(lba.checked_mul(512)?).ok()?;
            Some(
                self.0
                    .get(start..start.checked_add(count as usize * 512)?)?
                    .to_vec(),
            )
        }
    }
    fn put16(b: &mut [u8], off: usize, v: u16) {
        b[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put64(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn protect(record: &mut [u8]) {
        let off = u16::from_le_bytes(record[4..6].try_into().unwrap()) as usize;
        put16(record, 6, (record.len() / 512 + 1) as u16);
        put16(record, off, 0xabcd);
        for sector in 0..record.len() / 512 {
            let tail = (sector + 1) * 512 - 2;
            let original = u16::from_le_bytes(record[tail..tail + 2].try_into().unwrap());
            put16(record, off + 2 + sector * 2, original);
            put16(record, tail, 0xabcd);
        }
    }

    #[test]
    fn reads_nonresident_file_with_signed_deltas_and_sparse_runs() {
        let mut volume = Volume(vec![0; 20 * 512]);
        for (lcn, byte) in [(0, b'a'), (8, b'b'), (16, b'c'), (12, b'd')] {
            volume.0[lcn * 512..(lcn + 1) * 512].fill(byte);
        }
        let ntfs = NtfsBoot {
            sectors_per_cluster: 1,
            mft: MftStream {
                runs: Vec::new(),
                allocated: 0,
                size: 0,
                initialized: 0,
            },
            mft_record_size: 1024,
            index_record_size: 4096,
        };
        let pairs = [
            0x11, 1, 8, // LCN 8
            0x11, 1, 8, // LCN 16
            0x01, 1, // sparse
            0x11, 1, 0xfc, // LCN 12
            0x11, 1, 0xf4, // LCN 0
            0,
        ];
        let read =
            read_nonresident_runs(&volume, &ntfs, &pairs, 0, 0, pairs.len(), 4 * 512 + 7).unwrap();
        let expected: Vec<_> = [b'b', b'c', 0, b'd', b'a']
            .into_iter()
            .flat_map(|byte| [byte; 512])
            .collect();
        assert_eq!(read, expected[..4 * 512 + 7]);
        let invalid = [0x11, 1, 0xff, 0];
        assert!(parse_ntfs_runs(&invalid, 0, invalid.len()).is_none());
    }

    #[test]
    fn reads_4k_index_nodes_with_1k_mft_records() {
        let mut volume = Volume(vec![0; 33 * 4096]);
        let boot = &mut volume.0[..512];
        boot[3..11].copy_from_slice(b"NTFS    ");
        put16(boot, 11, 512);
        boot[13] = 8;
        put64(boot, 0x28, 33 * 8);
        put64(boot, 0x30, 1);
        boot[0x40] = (-10i8) as u8;
        boot[0x44] = (-12i8) as u8;
        let mft = &mut volume.0[4096..5120];
        mft[..4].copy_from_slice(b"FILE");
        put16(mft, 4, 48);
        put16(mft, 20, 56);
        put32(mft, 24, 136);
        put32(mft, 56, 0x80);
        put32(mft, 60, 72);
        mft[64] = 1;
        put64(mft, 80, 4);
        put16(mft, 88, 64);
        for offset in [96, 104, 112] {
            put64(mft, offset, 5 * 4096);
        }
        mft[120..127].copy_from_slice(&[0x11, 1, 1, 0x11, 4, 9, 0]);
        put32(mft, 128, 0xffffffff);
        protect(mft);
        let root = &mut volume.0[10 * 4096 + 1024..10 * 4096 + 2048];
        root[..4].copy_from_slice(b"FILE");
        put16(root, 4, 48);
        put16(root, 20, 56);
        put32(root, 56, 0xa0);
        put32(root, 60, 72);
        root[64] = 1;
        put16(root, 56 + 0x20, 64);
        put64(root, 56 + 0x28, 4096);
        root[120..124].copy_from_slice(&[0x11, 1, 32, 0]);
        put32(root, 128, 0xffffffff);
        protect(root);
        let file = &mut volume.0[13 * 4096..13 * 4096 + 1024];
        file[..4].copy_from_slice(b"FILE");
        put16(file, 4, 48);
        put16(file, 20, 56);
        put32(file, 56, 0x80);
        put32(file, 60, 32);
        put32(file, 72, 7);
        put16(file, 76, 24);
        file[80..87].copy_from_slice(b"payload");
        put32(file, 88, 0xffffffff);
        protect(file);
        let node = &mut volume.0[32 * 4096..33 * 4096];
        node[..4].copy_from_slice(b"INDX");
        put16(node, 4, 40);
        // The valid key lies beyond the first MFT-sized slice.
        put32(node, 24, 2048 - 24);
        put32(node, 28, 2048 + 104 + 16 - 24);
        put64(node, 2048, 16);
        put16(node, 2056, 104);
        put16(node, 2058, 82);
        node[2048 + 16 + 64] = 8;
        for (i, c) in "last.exe".encode_utf16().enumerate() {
            put16(node, 2048 + 16 + 66 + i * 2, c);
        }
        put16(node, 2048 + 104 + 8, 16);
        put16(node, 2048 + 104 + 12, 2);
        protect(node);
        assert_eq!(read_file(&volume, "/last.exe"), Some(b"payload".to_vec()));
        assert_eq!(read_file_with_limit(&volume, "/last.exe", 6), None);
        assert_eq!(
            read_file_with_limit(&volume, "/last.exe", 7),
            Some(b"payload".to_vec())
        );
    }
}
