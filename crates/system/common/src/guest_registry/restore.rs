use super::{
    decode_hive, flush_software, lock, read_exact, read_hive_bytes, system_volume, MAX_HIVE, PATH,
};
use alloc::{format, string::String, vec::Vec};
use nt61_abi::{desktop_bridge::*, session_bridge::*};

const DIRECTORY: &str = r"C:\Windows\System32\config\RestorePoints";
const MAGIC: &[u8] = b"NRP1";
const HEADER_SIZE: usize = 6;
const MAX_HEADER: usize = HEADER_SIZE + RESTORE_DESCRIPTION_LIMIT;
const REGISTRY_CORRUPT: u32 = 0xc000_014c;
const REGISTRY_IO_FAILED: u32 = 0xc000_014d;
const DISK_FULL: u32 = 0xc000_007f;

fn supported() -> Result<(), u32> {
    if crate::fs::detect_system_partition_type() == crate::fs::FsType::Ntfs {
        Ok(())
    } else {
        Err(STATUS_NOT_SUPPORTED)
    }
}

fn valid_description(description: &str) -> bool {
    !description.trim().is_empty()
        && description.len() <= RESTORE_DESCRIPTION_LIMIT
        && !description.chars().any(char::is_control)
}

fn point_path(id: u64) -> String {
    format!(r"{DIRECTORY}\{id:016x}.rpt")
}

fn ids() -> Result<Vec<u64>, u32> {
    let entries = match system_volume::list(DIRECTORY) {
        Ok(entries) => entries,
        Err(STATUS_NOT_FOUND | 0xc000_003a) => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut ids: Vec<_> = entries
        .into_iter()
        .filter(|entry| !entry.directory)
        .filter_map(|entry| {
            let (stem, extension) = entry.name.split_once('.')?;
            if stem.len() != 16 || !extension.eq_ignore_ascii_case("rpt") {
                return None;
            }
            u64::from_str_radix(stem, 16).ok().filter(|&id| id != 0)
        })
        .collect();
    ids.sort_unstable_by(|left, right| right.cmp(left));
    Ok(ids)
}

fn decode(bytes: &[u8]) -> Result<(&str, &[u8]), u32> {
    let bytes = bytes.strip_prefix(MAGIC).ok_or(REGISTRY_CORRUPT)?;
    let (length, bytes) = bytes.split_at_checked(2).ok_or(REGISTRY_CORRUPT)?;
    let length = u16::from_le_bytes(length.try_into().unwrap()) as usize;
    let (name, hive) = bytes.split_at_checked(length).ok_or(REGISTRY_CORRUPT)?;
    let name = core::str::from_utf8(name).map_err(|_| REGISTRY_CORRUPT)?;
    if !valid_description(name) {
        return Err(REGISTRY_CORRUPT);
    }
    Ok((name, hive))
}

fn save_point(id: u64, description: &str, hive: &[u8]) -> Result<(), u32> {
    match system_volume::mkdir(DIRECTORY) {
        Ok(()) | Err(STATUS_OBJECT_NAME_COLLISION) => {}
        Err(error) => return Err(error),
    }
    let mut record = Vec::with_capacity(HEADER_SIZE + description.len() + hive.len());
    record.extend_from_slice(MAGIC);
    record.extend_from_slice(&(description.len() as u16).to_le_bytes());
    record.extend_from_slice(description.as_bytes());
    record.extend_from_slice(hive);
    let path = point_path(id);
    system_volume::create(&path, &record)?;
    if let Err(error) = system_volume::flush() {
        let _ = system_volume::remove(&path);
        return Err(error);
    }
    Ok(())
}

fn next_id(ids: &[u64]) -> u64 {
    crate::rtl::eventlog::current_filetime()
        .max(ids.first().copied().unwrap_or(0).saturating_add(1))
}

fn stored_software() -> Result<Vec<u8>, u32> {
    let bytes = read_hive_bytes()
        .map_err(|_| REGISTRY_CORRUPT)?
        .ok_or(STATUS_NOT_FOUND)?;
    decode_hive(&bytes).map_err(|_| REGISTRY_CORRUPT)?;
    Ok(bytes)
}

pub(crate) fn restore_points(action: &str) -> Result<Vec<u8>, u32> {
    supported()?;
    let mut registry = lock();
    let ids = ids()?;
    if let Some(description) = action.strip_prefix("create:") {
        let description = description.trim();
        if !valid_description(description) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        // Keep one slot for the undo point saved before applying a restore.
        if ids.len() >= RESTORE_POINT_LIMIT - 1 {
            return Err(DISK_FULL);
        }
        flush_software(&mut registry).map_err(|_| REGISTRY_IO_FAILED)?;
        save_point(next_id(&ids), description, &stored_software()?)?;
        return Ok(Vec::new());
    }
    if let Some(id) = action.strip_prefix("delete:") {
        let id = id.parse().map_err(|_| STATUS_INVALID_PARAMETER)?;
        if !ids.contains(&id) {
            return Err(STATUS_NOT_FOUND);
        }
        system_volume::remove(&point_path(id))?;
        system_volume::flush()?;
        return Ok(Vec::new());
    }
    if action != "list" {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut list = Vec::new();
    for id in ids.into_iter().take(RESTORE_POINT_LIMIT) {
        let header = system_volume::read_at(&point_path(id), 0, MAX_HEADER)?;
        let description = decode(&header).map_or("Unreadable restore point", |(name, _)| name);
        list.extend_from_slice(&id.to_le_bytes());
        list.extend_from_slice(&(description.len() as u16).to_le_bytes());
        list.extend_from_slice(description.as_bytes());
    }
    Ok(list)
}

pub(crate) fn apply_for_restart(id: u64) -> Result<Vec<u8>, u32> {
    supported()?;
    // No registry writer may republish the live hive between the restore and
    // the firmware reboot. The lock is held until control passes to firmware.
    let mut registry = lock();
    let ids = ids()?;
    if !ids.contains(&id) {
        return Err(STATUS_NOT_FOUND);
    }
    if ids.len() >= RESTORE_POINT_LIMIT {
        return Err(DISK_FULL);
    }
    let path = point_path(id);
    let length = system_volume::file_size(&path)?;
    if length > (MAX_HEADER + MAX_HIVE) as u64 {
        return Err(REGISTRY_CORRUPT);
    }
    let record = read_exact(&path, length as usize).map_err(|_| REGISTRY_IO_FAILED)?;
    let (_, hive) = decode(&record)?;
    if hive.len() > MAX_HIVE {
        return Err(REGISTRY_CORRUPT);
    }
    let root = decode_hive(hive).map_err(|_| REGISTRY_CORRUPT)?;
    let mut imported = super::RegistryStore::new();
    super::import(&mut imported, None, "", root).map_err(|_| REGISTRY_CORRUPT)?;
    flush_software(&mut registry).map_err(|_| REGISTRY_IO_FAILED)?;
    let original = stored_software()?;
    save_point(
        next_id(&ids),
        "Before restoring the machine SOFTWARE hive",
        &original,
    )?;
    if let Err(error) = system_volume::write(PATH, hive).and_then(|()| system_volume::flush()) {
        system_volume::write(PATH, &original).and_then(|()| system_volume::flush())?;
        return Err(error);
    }
    crate::hal::serial::write_string_always("[RESTORE] Machine SOFTWARE hive restored\r\n");
    crate::hal::common::power::return_to_firmware(crate::hal::common::power::FirmwareAction::Reboot)
}
