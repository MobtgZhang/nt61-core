//! Read-only disk and volume inventory for the desktop console.
use crate::drivers::{partmgr, storage::disk, volmgr};
use crate::fs::{self, mount, system_volume};
use alloc::{string::String, vec, vec::Vec};
use nt61_abi::session_bridge::*;

struct Region {
    number: u32,
    start: u64,
    length: u64,
    kind: u8,
    active: bool,
}

const EFI: &[u8; 16] = b"\x28\x73\x2a\xc1\x1f\xf8\xd2\x11\xba\x4b\x00\xa0\xc9\x3e\xc9\x3b";
const RESERVED: &[u8; 16] = b"\x16\xe3\xc9\xe3\x5c\x0b\xb8\x4d\x81\x7d\xf9\x2d\xf0\x02\x15\xae";
const RECOVERY: &[u8; 16] = b"\xa4\xbb\x94\xde\xd1\x06\x40\x4d\xa1\x6a\xbf\xd5\x01\x79\xd6\xac";

fn dword(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn qword(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn read_gpt(index: usize, sectors: u64, header_lba: u64) -> Option<(u64, u64, Vec<Region>)> {
    let mut header = [0; 512];
    if disk::disk_read(index, header_lba * 512, 512, &mut header) != 512
        || &header[..8] != b"EFI PART"
        || qword(&header, 24) != header_lba
    {
        return None;
    }
    let header_len = dword(&header, 12) as usize;
    let header_crc = dword(&header, 16);
    header[16..20].fill(0);
    if !(92..=512).contains(&header_len) || crc32(&header[..header_len]) != header_crc {
        return None;
    }
    let first = qword(&header, 40);
    let end = qword(&header, 48).checked_add(1)?;
    let table_lba = qword(&header, 72);
    let count = dword(&header, 80) as usize;
    let entry_size = dword(&header, 84) as usize;
    if first < 2
        || first >= end
        || end >= sectors
        || !(1..=DISK_PARTITION_LIMIT).contains(&count)
        || !matches!(entry_size, 128 | 256 | 512)
    {
        return None;
    }
    let table_len = count * entry_size;
    let table_sectors = table_len.div_ceil(512);
    let table_end = table_lba.checked_add(table_sectors as u64)?;
    let reserved =
        (table_lba > 1 && table_end <= first) || (table_lba >= end && table_end < sectors);
    if !reserved {
        return None;
    }
    let mut table = vec![0; table_sectors * 512];
    if disk::disk_read(index, table_lba * 512, table.len(), &mut table) != table.len()
        || crc32(&table[..table_len]) != dword(&header, 88)
    {
        return None;
    }
    let mut regions = Vec::new();
    for (number, entry) in table[..table_len].chunks_exact(entry_size).enumerate() {
        let guid: &[u8; 16] = entry[..16].try_into().unwrap();
        if guid == &[0; 16] {
            continue;
        }
        let start = qword(entry, 32);
        let last = qword(entry, 40);
        if start < first || last < start || last >= end {
            return None;
        }
        let kind = match guid {
            EFI => PARTITION_TYPE_EFI,
            RESERVED => PARTITION_TYPE_RESERVED,
            RECOVERY => PARTITION_TYPE_RECOVERY,
            _ => 0x07,
        };
        regions.push(Region {
            number: number as u32 + 1,
            start,
            length: last - start + 1,
            kind,
            active: false,
        });
    }
    Some((first, end, regions))
}

fn write_string_size(bytes: &mut Vec<u8>, value: &str) -> usize {
    let limit = value.floor_char_boundary(u8::MAX as usize);
    bytes.push(limit as u8);
    limit
}

pub(super) fn snapshot() -> Vec<u8> {
    let disks: Vec<_> = (0..disk::disk_count())
        .filter_map(|index| disk::get_disk(index).map(|info| (index, info.sector_count)))
        .filter(|&(_, sectors)| sectors > 0 && sectors <= u64::MAX / 512)
        .take(DISK_LIMIT)
        .collect();
    let mounts = mount::list_all_mount_points();
    let volumes = volmgr::list_all();
    let mut system_sector = [0; 512];
    let mut esp_sector = [0; 512];
    let have_system = fs::sys_ramdisk_read(0, &mut system_sector) == 512;
    let have_esp = fs::esp_ramdisk_read(0, &mut esp_sector) == 512;

    let mut output = b"DSK1".to_vec();
    output.extend_from_slice(&(disks.len() as u32).to_le_bytes());
    for (index, sectors) in disks {
        let partitions = partmgr::list_for_disk(index);
        let gpt = partitions.iter().any(|p| p.partition_type == 0xee);
        let mut flags = if gpt { DISK_GPT } else { 0 };
        let (first, end, mut regions) = if gpt {
            read_gpt(index, sectors, 1)
                .or_else(|| read_gpt(index, sectors, sectors - 1))
                .unwrap_or_else(|| {
                    flags |= DISK_LAYOUT_UNKNOWN;
                    (0, sectors, Vec::new())
                })
        } else {
            let regions: Vec<_> = partitions
                .into_iter()
                .map(|p| Region {
                    number: p.partition_number,
                    start: p.starting_offset,
                    length: p.sector_count,
                    kind: p.partition_type,
                    active: p.boot_indicator == 0x80,
                })
                .collect();
            (0, sectors, regions)
        };
        regions.sort_unstable_by_key(|p| p.start);
        let mut previous_end = first;
        if regions.iter().any(|p| {
            let valid =
                p.start >= previous_end && p.length > 0 && p.length <= end.saturating_sub(p.start);
            previous_end = p.start.saturating_add(p.length);
            !valid
        }) {
            flags |= DISK_LAYOUT_UNKNOWN;
            regions.clear();
        }
        for word in [index as u32, flags, regions.len() as u32] {
            output.extend_from_slice(&word.to_le_bytes());
        }
        for value in [sectors, first, end] {
            output.extend_from_slice(&value.to_le_bytes());
        }
        for p in regions {
            let point = mounts
                .iter()
                .find(|m| m.mounted && m.disk_index == index && m.partition_index == p.number);
            let volume = volumes
                .iter()
                .find(|v| v.valid && v.disk_index == index && v.starting_lba == p.start);
            let mut boot_sector = [0; 512];
            let read = disk::disk_read(index, p.start * 512, 512, &mut boot_sector) == 512;
            let boot = read && have_system && boot_sector == system_sector;
            let system = read && have_esp && boot_sector == esp_sector;
            let flags = (if p.active { PARTITION_ACTIVE } else { 0 })
                | (if boot { PARTITION_BOOT } else { 0 })
                | (if system { PARTITION_SYSTEM } else { 0 });
            let probed;
            let filesystem =
                if p.kind == PARTITION_TYPE_RESERVED || matches!(p.kind, 0x05 | 0x0f | 0x85) {
                    ""
                } else if let Some(point) = point {
                    point.filesystem_type.as_str()
                } else if let Some(volume) = volume {
                    &volume.fs_name
                } else {
                    probed = mount::detect_filesystem(index, p.start);
                    if probed == mount::FilesystemType::Unknown {
                        ""
                    } else {
                        probed.as_str()
                    }
                };
            let mut label = point.map_or_else(String::new, |m| m.volume_label.clone());
            let mut free = point.and_then(|m| (m.total_bytes > 0).then_some(m.free_bytes));
            let mut letter = point.map_or('\0', |m| m.drive_letter);
            if boot {
                letter = 'C';
                if let Ok(info) = system_volume::volume_information("C:\\") {
                    label = String::from_utf16_lossy(&info.label);
                } else if filesystem == "FAT32" {
                    label = String::from_utf8_lossy(&boot_sector[71..82]).trim().into();
                    if label == "NO NAME" {
                        label.clear();
                    }
                }
                free = system_volume::space("C:\\")
                    .ok()
                    .map(|(_, free)| free)
                    .or(free);
            }
            for word in [p.number, flags] {
                output.extend_from_slice(&word.to_le_bytes());
            }
            for value in [p.start, p.length, free.unwrap_or(u64::MAX)] {
                output.extend_from_slice(&value.to_le_bytes());
            }
            output.push(p.kind);
            output.push(if letter.is_ascii_alphabetic() {
                letter as u8
            } else {
                0
            });
            let fs_len = write_string_size(&mut output, filesystem);
            let name_len = write_string_size(&mut output, &label);
            output.extend_from_slice(&filesystem.as_bytes()[..fs_len]);
            output.extend_from_slice(&label.as_bytes()[..name_len]);
        }
    }
    output
}
