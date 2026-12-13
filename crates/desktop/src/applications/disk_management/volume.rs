use alloc::{format, string::String, vec::Vec};
use nt61_abi::session_bridge::*;

pub type Selection = (u32, u32);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Partition {
    pub number: u32,
    pub flags: u32,
    pub start: u64,
    pub length: u64,
    pub free: Option<u64>,
    pub kind: u8,
    pub drive: Option<char>,
    pub filesystem: String,
    pub name: String,
}

impl Partition {
    pub fn is_volume(&self) -> bool {
        !matches!(self.kind, PARTITION_TYPE_RESERVED | 0x05 | 0x0f | 0x85)
    }

    pub fn title(&self) -> String {
        match self.drive {
            Some(drive) if self.name.is_empty() => format!("({drive}:)"),
            Some(drive) => format!("{} ({drive}:)", self.name),
            None => self.name.clone(),
        }
    }

    pub fn status(&self) -> String {
        match self.kind {
            PARTITION_TYPE_EFI => return "Healthy (EFI System Partition)".into(),
            PARTITION_TYPE_RECOVERY => return "Healthy (Recovery Partition)".into(),
            PARTITION_TYPE_RESERVED => return "Healthy (Reserved Partition)".into(),
            0x05 | 0x0f | 0x85 => return "Extended Partition".into(),
            _ => {}
        }
        let mut roles = Vec::new();
        for (flag, name) in [
            (PARTITION_SYSTEM, "System"),
            (PARTITION_BOOT, "Boot"),
            (PARTITION_ACTIVE, "Active"),
        ] {
            if self.flags & flag != 0 {
                roles.push(name);
            }
        }
        roles.push("Primary Partition");
        format!("Healthy ({})", roles.join(", "))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disk {
    pub index: u32,
    pub flags: u32,
    pub sectors: u64,
    first: u64,
    end: u64,
    pub partitions: Vec<Partition>,
}

pub enum Region<'a> {
    Partition(&'a Partition),
    Free(u64),
    Unknown,
}

impl Region<'_> {
    pub fn length(&self) -> u64 {
        match *self {
            Self::Partition(p) => p.length,
            Self::Free(sectors) => sectors,
            Self::Unknown => 1,
        }
    }
}

impl Disk {
    pub fn regions(&self) -> Vec<Region<'_>> {
        if self.flags & DISK_LAYOUT_UNKNOWN != 0 {
            return alloc::vec![Region::Unknown];
        }
        let mut regions = Vec::new();
        let mut lba = self.first;
        for p in &self.partitions {
            // Windows' map leaves alignment gaps below 1 MiB out of the diagram.
            if p.start.saturating_sub(lba) >= 2048 {
                regions.push(Region::Free(p.start - lba));
            }
            regions.push(Region::Partition(p));
            lba = p.start + p.length;
        }
        if self.end > lba && (self.partitions.is_empty() || self.end - lba >= 2048) {
            regions.push(Region::Free(self.end - lba));
        }
        regions
    }
}

fn word(header: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(header[offset..offset + 4].try_into().unwrap())
}

fn wide(header: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(header[offset..offset + 8].try_into().unwrap())
}

pub fn decode(bytes: &[u8]) -> Option<Vec<Disk>> {
    let mut bytes = bytes.strip_prefix(b"DSK1")?;
    let (count, rest) = bytes.split_at_checked(4)?;
    let count = word(count, 0) as usize;
    if count > DISK_LIMIT {
        return None;
    }
    bytes = rest;
    let mut disks: Vec<Disk> = Vec::with_capacity(count);
    for _ in 0..count {
        let (header, rest) = bytes.split_at_checked(36)?;
        bytes = rest;
        let index = word(header, 0);
        let flags = word(header, 4);
        let count = word(header, 8) as usize;
        let sectors = wide(header, 12);
        let first = wide(header, 20);
        let end = wide(header, 28);
        if count > DISK_PARTITION_LIMIT
            || first >= end
            || end > sectors
            || sectors > u64::MAX / 512
            || disks.iter().any(|disk| disk.index == index)
        {
            return None;
        }
        let mut partitions: Vec<Partition> = Vec::with_capacity(count);
        let mut lba = first;
        for _ in 0..count {
            let (header, rest) = bytes.split_at_checked(36)?;
            let (filesystem, rest) = rest.split_at_checked(header[34] as usize)?;
            let (name, rest) = rest.split_at_checked(header[35] as usize)?;
            bytes = rest;
            let number = word(header, 0);
            let start = wide(header, 8);
            let length = wide(header, 16);
            let free = wide(header, 24);
            if number == 0
                || start < lba
                || length == 0
                || length > end.checked_sub(start)?
                || partitions
                    .iter()
                    .any(|partition| partition.number == number)
            {
                return None;
            }
            lba = start + length;
            partitions.push(Partition {
                number,
                flags: word(header, 4),
                start,
                length,
                free: (free <= length * 512).then_some(free),
                kind: header[32],
                drive: header[33]
                    .is_ascii_alphabetic()
                    .then_some(char::from(header[33])),
                filesystem: core::str::from_utf8(filesystem).ok()?.into(),
                name: core::str::from_utf8(name).ok()?.into(),
            });
        }
        disks.push(Disk {
            index,
            flags,
            sectors,
            first,
            end,
            partitions,
        });
    }
    bytes.is_empty().then_some(disks)
}

pub fn capacity(bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    if bytes >= GIB {
        let centigib = ((u128::from(bytes) * 100 + u128::from(GIB / 2)) / u128::from(GIB)) as u64;
        format!("{}.{:02} GB", centigib / 100, centigib % 100)
    } else if bytes >= MIB {
        format!("{} MB", bytes.div_ceil(MIB))
    } else {
        format!("{} KB", bytes.div_ceil(1024))
    }
}
