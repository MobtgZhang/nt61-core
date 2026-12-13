//! Machine SOFTWARE and per-account NTUSER.DAT for the translated registry.
use crate::arch::common::btl::pe::win32::RegistryStore;
use crate::fs::system_volume;
use crate::registry::{
    hive::{Hive, ValueType},
    hive_writer::{HiveKey, HiveValue, HiveWriter},
};
use crate::se::token::Token;
use alloc::{string::String, vec::Vec};
use nt61_boot_types::unicode::eq_ignore_case;
use spin::{Mutex, MutexGuard};

#[path = "guest_registry/restore.rs"]
mod restore;
pub(crate) use restore::{apply_for_restart, restore_points};

const PATH: &str = "C:\\Windows\\System32\\config\\SOFTWARE";
const MAX_HIVE: usize = 4 * 1024 * 1024;
const CORRUPT: u32 = 1015;
const IO_FAILED: u32 = 1016;

static REGISTRY: Mutex<Option<RegistryStore>> = Mutex::new(None);

fn lock() -> MutexGuard<'static, Option<RegistryStore>> {
    // The thread holding the registry can be preempted on this CPU.
    loop {
        if let Some(guard) = REGISTRY.try_lock() {
            return guard;
        }
        crate::ke::scheduler::yield_();
    }
}

fn read_hive() -> Result<Option<HiveKey>, u32> {
    read_hive_bytes()?
        .map(|bytes| decode_hive(&bytes))
        .transpose()
}

fn read_hive_bytes() -> Result<Option<Vec<u8>>, u32> {
    let size = match system_volume::file_size(PATH) {
        Ok(size) if size <= MAX_HIVE as u64 => size as usize,
        Ok(_) => return Err(CORRUPT),
        Err(0xc000_0034 | 0xc000_003a) => return Ok(None),
        Err(_) => return Err(IO_FAILED),
    };
    read_exact(PATH, size).map(Some)
}

fn read_exact(path: &str, size: usize) -> Result<Vec<u8>, u32> {
    const CHUNK: usize = 64 * 1024;
    let mut bytes = Vec::with_capacity(size);
    while bytes.len() < size {
        let amount = (size - bytes.len()).min(CHUNK);
        let chunk =
            system_volume::read_at(path, bytes.len() as u64, amount).map_err(|_| IO_FAILED)?;
        if chunk.len() != amount {
            return Err(IO_FAILED);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn decode_hive(bytes: &[u8]) -> Result<HiveKey, u32> {
    let hive = Hive::parse(bytes).map_err(|_| CORRUPT)?;
    HiveKey::from_hive(&hive, 4096).map_err(|_| CORRUPT)
}

fn import(
    store: &mut RegistryStore,
    sid: Option<&[u8]>,
    path: &str,
    node: HiveKey,
) -> Result<(), u32> {
    let mut units = node.class.chunks_exact(2);
    let class = String::from_utf16_lossy(
        &units
            .by_ref()
            .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
            .collect::<Vec<_>>(),
    );
    if !units.remainder().is_empty() {
        return Err(CORRUPT);
    }
    let values = node
        .values
        .into_iter()
        .map(|v| (v.name, v.value_type.to_u32(), v.data));
    if let Some(sid) = sid {
        store.import_user_key(sid, path, &class, values)?;
    } else {
        store.import_software_key(path, &class, values)?;
    }
    for child in node.subkeys {
        let relative = if path.is_empty() {
            child.name.clone()
        } else {
            alloc::format!("{path}\\{}", child.name)
        };
        import(store, sid, &relative, child)?;
    }
    Ok(())
}

fn has_profile(token: &Token) -> bool {
    crate::fs::detect_system_partition_type() == crate::fs::FsType::Ntfs
        && crate::se::users::lookup_by_sid(&token.user)
            .is_some_and(|account| account.enabled && !matches!(account.rid, 18 | 544 | 546))
}

fn parse_user_hive(bytes: &[u8]) -> Result<HiveKey, u32> {
    let hive = Hive::parse(bytes).map_err(|_| CORRUPT)?;
    HiveKey::from_hive(&hive, 4096).map_err(|_| CORRUPT)
}

pub(super) fn access(
    token: &Token,
    sid: &[u8],
    machine_write: bool,
    operation: &mut crate::arch::common::btl::nt61::RegistryAccess<'_>,
) -> Result<(), u32> {
    let mut current = lock();
    if current.is_none() {
        let mut store = RegistryStore::new();
        if let Some(hive) = read_hive()? {
            import(&mut store, None, "", hive)?;
            store.software_flushed();
        }
        *current = Some(store);
    }
    let store = current.as_mut().unwrap();
    if has_profile(token) {
        store.load_user(sid, |staged| {
            if let Some(bytes) = system_volume::read_profile_hive(token).map_err(profile_error)? {
                let root = parse_user_hive(&bytes)?;
                import(staged, Some(sid), "", root)?;
            }
            Ok(())
        })?;
    }
    operation(store, sid, machine_write);
    Ok(())
}

fn find_key<'a>(mut key: &'a mut HiveKey, path: &str, create: bool) -> Option<&'a mut HiveKey> {
    for part in path.split('\\').filter(|part| !part.is_empty()) {
        let index = match key
            .subkeys
            .iter()
            .position(|child| eq_ignore_case(&child.name, part))
        {
            Some(index) => index,
            None if create => {
                let child = HiveKey {
                    security: key.security.clone(),
                    ..HiveKey::new(part)
                };
                key.subkeys.push(child);
                key.subkeys.len() - 1
            }
            None => return None,
        };
        key = &mut key.subkeys[index];
    }
    Some(key)
}

fn updated_hive(mut root: HiveKey, store: &RegistryStore) -> Result<Vec<u8>, u32> {
    let changes: Vec<_> = store.software_changes().collect();
    // Delete leaves first so a redirected parent can retain shared or
    // unmapped physical descendants.
    for change in changes
        .iter()
        .rev()
        .filter(|change| change.values.is_none())
    {
        let (parent, name) = change.path.rsplit_once('\\').unwrap_or(("", &change.path));
        if !name.is_empty() {
            if let Some(parent) = find_key(&mut root, parent, false) {
                parent.subkeys.retain_mut(|child| {
                    if !eq_ignore_case(&child.name, name) {
                        return true;
                    }
                    child.values.clear();
                    child.class.clear();
                    !child.subkeys.is_empty()
                });
            }
        }
    }
    for change in changes {
        if let Some(values) = change.values {
            let key = find_key(&mut root, &change.path, true).unwrap();
            if let Some(class) = change.new_class {
                key.class = class.encode_utf16().flat_map(u16::to_le_bytes).collect();
            }
            key.values = values
                .into_iter()
                .map(|(name, kind, data)| HiveValue {
                    name: String::from(name),
                    value_type: ValueType::from_u32(kind),
                    data: data.into(),
                })
                .collect();
        }
    }
    let bytes = HiveWriter::new()
        .serialise(&root, 0)
        .map_err(|_| IO_FAILED)?;
    if bytes.len() > MAX_HIVE {
        return Err(IO_FAILED);
    }
    Ok(bytes)
}

pub(super) fn flush() -> Result<(), u32> {
    flush_software(&mut lock())
}

fn flush_software(current: &mut Option<RegistryStore>) -> Result<(), u32> {
    let Some(store) = current else {
        return Ok(());
    };
    if !store.software_dirty() {
        return Ok(());
    }
    let root = read_hive()?.unwrap_or_else(|| HiveKey::new("SOFTWARE"));
    let bytes = updated_hive(root, store)?;
    system_volume::write(PATH, &bytes).map_err(|_| IO_FAILED)?;
    system_volume::flush().map_err(|_| IO_FAILED)?;
    store.software_flushed();
    Ok(())
}

fn profile_error(status: u32) -> u32 {
    match status {
        0xc000_0022 => 5,
        0xc000_007f => 112,
        0xc000_00bb => 120,
        _ => IO_FAILED,
    }
}

pub(super) fn flush_user(token: &Token, sid: &[u8]) -> Result<(), u32> {
    if !has_profile(token) {
        return Err(120);
    }
    let mut current = lock();
    let Some(store) = current.as_mut() else {
        return Ok(());
    };
    let changes: Vec<_> = store.user_changes(sid).collect();
    if changes.is_empty() {
        return Ok(());
    }
    let mut hive_error = None;
    let result = system_volume::update_profile_hive(token, |bytes| {
        let write = || {
            let mut root = bytes
                .map(parse_user_hive)
                .transpose()?
                .unwrap_or_else(|| HiveKey::new("NTUSER"));
            for change in changes.iter().filter(|change| change.deleted) {
                let (parent, name) = change.path.rsplit_once('\\').unwrap_or(("", &change.path));
                if !name.is_empty() {
                    if let Some(parent) = find_key(&mut root, parent, false) {
                        parent
                            .subkeys
                            .retain(|child| !eq_ignore_case(&child.name, name));
                    }
                }
            }
            for change in changes.into_iter().filter(|change| !change.deleted) {
                let key = find_key(&mut root, &change.path, true).unwrap();
                if let Some(class) = change.new_class {
                    key.class = class.encode_utf16().flat_map(u16::to_le_bytes).collect();
                }
                for (name, value) in change.values {
                    key.values
                        .retain(|previous| !eq_ignore_case(&previous.name, name));
                    if let Some((kind, data)) = value {
                        key.values.push(HiveValue {
                            name: name.into(),
                            value_type: ValueType::from_u32(kind),
                            data: data.into(),
                        });
                    }
                }
            }
            HiveWriter::new().serialise(&root, 0).map_err(|_| IO_FAILED)
        };
        write().map_err(|error| {
            hive_error = Some(error);
            0xc000_0185
        })
    });
    result.map_err(|status| hive_error.unwrap_or_else(|| profile_error(status)))?;
    store.user_flushed(sid);
    Ok(())
}
