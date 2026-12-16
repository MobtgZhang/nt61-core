//! Machine SOFTWARE and per-account NTUSER.DAT for the translated registry.
use crate::arch::common::btl::pe::win32::RegistryStore;
use crate::fs::system_volume;
use crate::netstack::wfp::{self, FirewallPolicy};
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

#[path = "guest_registry/firewall.rs"]
mod firewall;

const FIREWALL_SETTINGS: &str = r"Software\NT61\Firewall";

pub(crate) fn firewall_policy() -> Result<FirewallPolicy, u32> {
    read_firewall_policy(&mut lock())
}

pub(crate) fn firewall_rules() -> Result<Vec<u8>, u32> {
    let policy = firewall_policy()?;
    let mut bytes = Vec::new();
    firewall::append_rules(&policy.rules, &mut bytes);
    Ok(bytes)
}

pub(crate) fn change_firewall_rule(add: bool, bytes: &[u8]) -> Result<(), u32> {
    let (rule, []) = firewall::decode_rule(bytes).ok_or(87u32)? else {
        return Err(87);
    };
    update_firewall_policy(|policy| {
        if add {
            if policy.rules.len() >= wfp::MAX_FIREWALL_RULES {
                return Err(8);
            }
            policy.rules.push(rule);
        } else {
            let index = policy
                .rules
                .iter()
                .position(|item| *item == rule)
                .ok_or(1168u32)?;
            policy.rules.remove(index);
        }
        Ok(())
    })
}

fn read_firewall_policy(current: &mut Option<RegistryStore>) -> Result<FirewallPolicy, u32> {
    const REG_BINARY: u32 = 3;
    let store = load_software(current)?;
    store
        .machine_software_value(FIREWALL_SETTINGS, "Policy", REG_BINARY)
        .map_or_else(|| Ok(FirewallPolicy::new()), firewall::decode)
}

pub(crate) fn update_firewall_policy(
    edit: impl FnOnce(&mut FirewallPolicy) -> Result<(), u32>,
) -> Result<(), u32> {
    const REG_BINARY: u32 = 3;
    if crate::fs::detect_system_partition_type() != crate::fs::FsType::Ntfs {
        return Err(50);
    }
    let mut current = lock();
    let mut policy = read_firewall_policy(&mut current)?;
    edit(&mut policy)?;
    let store = current.as_ref().unwrap();
    let changes = [("Policy", REG_BINARY, firewall::encode(&policy))];
    let mut staged = Some(store.stage_software_values(FIREWALL_SETTINGS, changes)?);
    flush_software(&mut staged)?;
    staged.as_mut().unwrap().publish_changes();
    *current = staged;
    wfp::apply_firewall_policy(policy);
    Ok(())
}

pub(crate) fn restore_firewall_policy() -> Result<(), u32> {
    if crate::fs::detect_system_partition_type() == crate::fs::FsType::Ntfs {
        let mut current = lock();
        wfp::apply_firewall_policy(read_firewall_policy(&mut current)?);
    }
    Ok(())
}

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
    let store = load_software(&mut current)?;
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

fn load_software(current: &mut Option<RegistryStore>) -> Result<&mut RegistryStore, u32> {
    if current.is_none() {
        let mut store = RegistryStore::new();
        if let Some(hive) = read_hive()? {
            import(&mut store, None, "", hive)?;
            store.software_flushed();
        }
        *current = Some(store);
    }
    Ok(current.as_mut().unwrap())
}

const UAC_POLICY: &str = r"Software\Microsoft\Windows\CurrentVersion\Policies\System";
const UAC_VALUES: [&str; 3] = [
    "ConsentPromptBehaviorAdmin",
    "PromptOnSecureDesktop",
    "EnableLUA",
];
const UAC_LEVELS: [[u32; 3]; 4] = [[2, 1, 1], [5, 1, 1], [5, 0, 1], [0, 0, 0]];

pub(crate) fn uac_level() -> Result<u8, u32> {
    let mut current = lock();
    let store = load_software(&mut current).map_err(machine_setting_status)?;
    let defaults = UAC_LEVELS[nt61_abi::session_bridge::UAC_DEFAULT_LEVEL as usize];
    let [consent, secure, enabled] = core::array::from_fn(|index| {
        store
            .machine_software_dword(UAC_POLICY, UAC_VALUES[index])
            .unwrap_or(defaults[index])
    });
    Ok(match (consent, secure, enabled) {
        (0, _, _) | (_, _, 0) => 3,
        (2, 1, _) => 0,
        (_, 0, _) => 2,
        _ => nt61_abi::session_bridge::UAC_DEFAULT_LEVEL,
    })
}

pub(crate) fn set_uac_level(level: u8) -> Result<(), u32> {
    use nt61_abi::desktop_bridge::STATUS_INVALID_PARAMETER;
    let values = UAC_LEVELS
        .get(level as usize)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let updates = core::array::from_fn::<_, 3, _>(|index| (UAC_VALUES[index], values[index]));
    write_machine_settings(UAC_POLICY, &updates)
}

const OPTIONAL_FEATURES: &str = r"Software\NT61\OptionalFeatures";
use crate::servers::services::{self, OptionalService};
use nt61_abi::session_bridge::{
    FEATURE_IIS_WEB_SERVER, FEATURE_TELNET_CLIENT, FEATURE_TELNET_SERVER, FEATURE_TFTP_CLIENT,
    FEATURE_XPS_SERVICES,
};
const OPTIONAL_COMPONENTS: &[(u8, &str, bool)] = &[
    (FEATURE_TFTP_CLIENT, "TFTPClient", false),
    (FEATURE_TELNET_CLIENT, "TelnetClient", false),
    (FEATURE_TELNET_SERVER, "TelnetServer", false),
    (FEATURE_XPS_SERVICES, "XPSServices", true),
    (FEATURE_IIS_WEB_SERVER, "IISWebServer", false),
];
const OPTIONAL_SERVICES: &[(u8, OptionalService)] = &[
    (FEATURE_TELNET_SERVER, OptionalService::Telnet),
    (FEATURE_IIS_WEB_SERVER, OptionalService::Web),
];

pub(crate) fn tftp_client_enabled() -> Result<bool, u32> {
    Ok(optional_features()? & FEATURE_TFTP_CLIENT != 0)
}

pub(crate) fn optional_features() -> Result<u8, u32> {
    let mut current = lock();
    let store = load_software(&mut current).map_err(machine_setting_status)?;
    Ok(OPTIONAL_COMPONENTS
        .iter()
        .fold(0, |mask, &(flag, name, default)| {
            let enabled = store
                .machine_software_dword(OPTIONAL_FEATURES, name)
                .unwrap_or(u32::from(default));
            mask | if enabled == 1 { flag } else { 0 }
        }))
}

pub(crate) fn set_tftp_client_enabled(enabled: bool) -> Result<(), u32> {
    set_optional_features(FEATURE_TFTP_CLIENT, FEATURE_TFTP_CLIENT * u8::from(enabled))
}

pub(crate) fn restore_optional_services() -> Result<(), u32> {
    if crate::fs::detect_system_partition_type() == crate::fs::FsType::Ntfs {
        let enabled = optional_features()?;
        let changes = optional_service_changes(enabled, enabled);
        services::update_optional_services(&changes, || Ok(()))?;
    }
    Ok(())
}

/// Start installed optional services once the BSP can queue system threads.
pub fn start_optional_services() {
    if services::open_service("W3SVC").is_some() {
        start_installed_web_service();
    }
}

fn optional_service_changes(changed: u8, enabled: u8) -> Vec<(OptionalService, bool)> {
    OPTIONAL_SERVICES
        .iter()
        .filter_map(|&(bit, component)| {
            (changed & bit != 0).then_some((component, enabled & bit != 0))
        })
        .collect()
}

fn start_installed_web_service() {
    if let Err(error) = services::start_service_result("W3SVC") {
        crate::kprintln!(subsystem: "SCM", "W3SVC start failed: {}", error);
    }
}

pub(crate) fn set_optional_features(changed: u8, enabled: u8) -> Result<(), u32> {
    let supported = OPTIONAL_COMPONENTS
        .iter()
        .fold(0, |mask, &(flag, _, _)| mask | flag);
    if changed == 0 || changed & !supported != 0 || enabled & !changed != 0 {
        return Err(nt61_abi::desktop_bridge::STATUS_INVALID_PARAMETER);
    }
    let updates: Vec<_> = OPTIONAL_COMPONENTS
        .iter()
        .filter_map(|&(flag, name, _)| {
            (changed & flag != 0).then_some((name, u32::from(enabled & flag != 0)))
        })
        .collect();
    let mut current = lock();
    let changes = optional_service_changes(changed, enabled);
    let restart_on_failure =
        if changed & FEATURE_IIS_WEB_SERVER != 0 && enabled & FEATURE_IIS_WEB_SERVER == 0 {
            match services::stop_service_result("W3SVC") {
                Ok(()) => true,
                Err(1060 | 1062) => false,
                Err(_) => return Err(0xc000_0184),
            }
        } else {
            false
        };
    let result = services::update_optional_services(&changes, || {
        write_machine_settings_locked(&mut current, OPTIONAL_FEATURES, &updates)
    });
    if (result.is_ok() && enabled & FEATURE_IIS_WEB_SERVER != 0)
        || (result.is_err() && restart_on_failure)
    {
        start_installed_web_service();
    }
    result
}

fn write_machine_settings(path: &str, updates: &[(&str, u32)]) -> Result<(), u32> {
    write_machine_settings_locked(&mut lock(), path, updates)
}

fn write_machine_settings_locked(
    current: &mut Option<RegistryStore>,
    path: &str,
    updates: &[(&str, u32)],
) -> Result<(), u32> {
    if crate::fs::detect_system_partition_type() != crate::fs::FsType::Ntfs {
        return Err(nt61_abi::desktop_bridge::STATUS_NOT_SUPPORTED);
    }
    let store = load_software(current).map_err(machine_setting_status)?;
    let mut staged = Some(
        store
            .stage_software_dwords(path, updates)
            .map_err(machine_setting_status)?,
    );
    flush_software(&mut staged).map_err(machine_setting_status)?;
    staged.as_mut().unwrap().publish_changes();
    *current = staged;
    Ok(())
}

fn machine_setting_status(status: u32) -> u32 {
    match status {
        8 => 0xc000_009a,         // STATUS_INSUFFICIENT_RESOURCES
        CORRUPT => 0xc000_014c,   // STATUS_REGISTRY_CORRUPT
        IO_FAILED => 0xc000_014d, // STATUS_REGISTRY_IO_FAILED
        _ => nt61_abi::desktop_bridge::STATUS_INVALID_PARAMETER,
    }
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
