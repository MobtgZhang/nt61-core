//! Configuration Manager (CM).
//
//! The CM holds the set of mounted hives, each as a borrowed
//! `Hive<'static>` over a memory region that survives the
//! hand-off from `winload.efi` to the kernel. The kernel never
//! opens or reads a hive file directly: the loader has already
//! loaded every hive into a low-memory buffer, populated the
//! `LoadedHiveList` in `BootInfo.hives`, and the kernel mounts
//! them here in `init`.
//
//! # Static lifetime
//
//! The hive bytes live in physical memory that the UEFI loader
//! reserved before `ExitBootServices` and whose physical
//! address is baked into `BootInfo.hives`. The kernel's
//! physical-memory manager maps that range at its physical
//! base, so the bytes are visible at the same physical
//! address. We pin the address using a static mutable slice
//! that is filled in once at `init` time and never modified
//! after that.

extern crate alloc;
use crate::kprintln;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use super::hive::{Hive, KeyNode, Value};
use super::hive_writer::{HiveKey, HiveValue, HiveWriter};
use super::path::{Hive as HiveId, ParsedPath};
use crate::boot_types::BootInfo;
use crate::ke::sync::Spinlock;

/// Maximum number of simultaneously-mounted hives. We only
/// mount the standard five plus BCD, so eight is plenty.
pub const MAX_HIVES: usize = 8;

/// Maximum number of loaded hives the loader can pass in
/// `BootInfo`. Must match the same constant in
/// `winload/src/main.rs` (`MAX_HIVES` there).
pub const BOOTINFO_MAX_HIVES: usize = 8;

/// A single hive image as passed by the loader.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct LoadedHive {
    /// 32-byte ASCII name (e.g. `System`, `Software`, `BCD`).
    /// NUL-terminated.
    pub name: [u8; 32],
    pub name_len: u32,
    /// Physical address of the hive bytes.
    pub ptr: u64,
    /// Size in bytes.
    pub len: u32,
    /// Reserved for future use (flags, hive class, ...).
    pub reserved: u32,
}

impl LoadedHive {
    pub const fn empty() -> Self {
        Self {
            name: [0; 32],
            name_len: 0,
            ptr: 0,
            len: 0,
            reserved: 0,
        }
    }

    pub fn name_str(&self) -> &str {
        let n = (self.name_len as usize).min(self.name.len());
        core::str::from_utf8(&self.name[..n]).unwrap_or("")
    }
}

/// A mounted hive. We hold a static reference to the byte
/// slice for the lifetime of the kernel. The bytes are
/// assumed to remain valid (pinned physical memory).
struct MountedHive {
    hive: Hive<'static>,
}

/// The set of mounted hives, indexed by `HiveId`.
static mut MOUNTED: [Option<MountedHive>; MAX_HIVES] = [const { None }; MAX_HIVES];

/// True after `init` has run.
static mut INITIALIZED: bool = false;

/// A runtime-created SAM account persisted under
/// `HKLM\SAM\Domains\Account\Users\<RID>`.
#[derive(Debug, Clone)]
pub struct SamRuntimeUser {
    pub administrator: bool,
    pub picture: u32,
    pub rid: u32,
    pub name: String,
    pub enabled: bool,
    pub salt: [u8; 16],
    pub password_hash: [u8; 32],
}

static SAM_RUNTIME_USERS: Spinlock<Vec<SamRuntimeUser>> = Spinlock::new(Vec::new());

const SAM_USERS_PATH: &str = "\\Registry\\Machine\\SAM\\Domains\\Account\\Users";

pub fn allow_blank_interactive_password() -> bool {
    query_dword(
        "\\Registry\\Machine\\SAM\\Domains\\Account",
        "AllowBlankInteractivePassword",
    ) == Some(1)
}

/// Mount every hive listed in `BootInfo.hives`. Call this once
/// from `kernel_main` after Phase 1 (memory manager) and before
/// Phase 4 (I/O). Subsequent calls are no-ops.
pub fn init(boot_info: &BootInfo) {
    // SAFETY: This runs once on the BSP before any other CM
    // call. All writes are to static mutable state that we own.
    unsafe {
        if INITIALIZED {
            return;
        }

        kprintln!(
            subsystem: "CM",
            "    [CM] init: hives=0x{:x} count={}",
            boot_info.hives,
            boot_info.hive_count
        );

        let count = if boot_info.hive_count as usize <= BOOTINFO_MAX_HIVES {
            boot_info.hive_count as usize
        } else {
            BOOTINFO_MAX_HIVES
        };

        if boot_info.hives == 0 || count == 0 {
            kprintln!(
                subsystem: "CM",
                "    [CM] no hives to mount (hives=0x{:x} count={})",
                boot_info.hives,
                boot_info.hive_count
            );
            INITIALIZED = true;
            return;
        }

        // Establish these mappings before process address spaces copy the
        // system page tables. Firmware mappings alone are not a kernel
        // lifetime guarantee, especially for the ESP BCD buffer on RISC-V.
        let records_bytes = count * core::mem::size_of::<LoadedHive>();
        if !crate::arch::identity_map_region(boot_info.hives, records_bytes as u64) {
            kprintln!(subsystem: "CM", "    [CM] cannot map hive records");
            INITIALIZED = true;
            return;
        }

        // The loader publishes physical addresses. The explicit identity
        // mappings above and below make them valid kernel pointers on every
        // architecture, independent of the firmware's sparse mappings.
        let records_pa = boot_info.hives;

        // Sanity check: the first 6 bytes of the first record
        // should be the ASCII bytes of "System\0" (followed by
        // 0xAF 0xAF for the name_len field). If they are not,
        // the UEFI loader has handed us a bad pointer.
        let p = records_pa as *const u8;
        let b0 = core::ptr::read_volatile(p.add(0));
        let b1 = core::ptr::read_volatile(p.add(1));
        let b2 = core::ptr::read_volatile(p.add(2));
        let b3 = core::ptr::read_volatile(p.add(3));
        kprintln!(
            subsystem: "CM",
            "    [CM] sanity: PA=0x{:x} bytes [0..4] = 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x}",
            records_pa, b0, b1, b2, b3
        );
        if b0 != b'S' || b1 != b'y' || b2 != b's' || b3 != b't' {
            kprintln!(
                subsystem: "CM",
                "    [CM] FATAL: first record is not 'System' (got 0x{:02x}{:02x}{:02x}{:02x})",
                b0, b1, b2, b3
            );
            INITIALIZED = true;
            return;
        }

        let base = records_pa as *const LoadedHive;

        for i in 0..count {
            kprintln!(
                subsystem: "CM",
                "    [CM] parsing hive {} of {}",
                i + 1,
                count
            );
            // SAFETY: the mapped records array contains count C-layout
            // LoadedHive records, each with its ABI alignment and padding.
            let lh = &*base.add(i);
            kprintln!(
                subsystem: "CM",
                "    [CM]   name={:?} ptr=0x{:x} len={}",
                lh.name_str(),
                lh.ptr,
                lh.len
            );
            if lh.ptr == 0 || lh.len == 0 {
                kprintln!(subsystem: "CM", "    [CM]   skipped (empty)");
                continue;
            }
            if !crate::arch::identity_map_region(lh.ptr, lh.len as u64) {
                kprintln!(subsystem: "CM", "    [CM] cannot map hive {}", lh.name_str());
                continue;
            }
            // Each hive has its own physical buffer and mapping.
            kprintln!(
                subsystem: "CM",
                "    [CM]   hive bytes PA=0x{:x} len={}",
                lh.ptr,
                lh.len
            );
            // SAFETY: the loader guaranteed the bytes are valid
            // for the entire kernel lifetime (it placed them
            // in memory that survives ExitBootServices and is
            // not reused by the kernel's allocator). The kernel
            // explicitly identity-mapped this physical range above.
            let bytes: &'static [u8] =
                core::slice::from_raw_parts(lh.ptr as *const u8, lh.len as usize);
            kprintln!(
                subsystem: "CM",
                "    [CM]   about to call Hive::parse on {} bytes",
                bytes.len()
            );
            match Hive::parse(bytes) {
                Ok(hive) => {
                    let name = lh.name_str();
                    let idx = match name {
                        "System" => 0,
                        "Software" => 1,
                        "Security" => 2,
                        "SAM" => 3,
                        "Default" => 4,
                        "BCD" => 5,
                        _ => continue, // unknown hive name
                    };
                    kprintln!(
                        subsystem: "CM",
                        "    [CM] mounted {} ({} bytes, {} cells)",
                        name,
                        lh.len,
                        hive.cell_count()
                    );
                    MOUNTED[idx] = Some(MountedHive { hive });
                }
                Err(e) => {
                    kprintln!(
                        subsystem: "CM",
                        "    [CM] hive parse FAILED for '{}': {}",
                        lh.name_str(),
                        e
                    );
                }
            }
        }

        INITIALIZED = true;
        select_control_set(
            nt61_boot_types::boot_options::BootOptions(boot_info.boot_flags)
                .has(nt61_boot_types::boot_options::BootOptions::LAST_GOOD),
        );
        load_sam_runtime_users();
        kprintln!(subsystem: "CM", "    [CM] configuration manager initialized");
    }
}

static ACTIVE_CONTROL_SET: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);

/// Resolve CurrentControlSet using SYSTEM\Select, including F8 LastKnownGood.
fn resolve_control_set(mut path: ParsedPath) -> ParsedPath {
    if path.hive == HiveId::System
        && path
            .subkeys
            .first()
            .map(|s| s.eq_ignore_ascii_case("CurrentControlSet"))
            .unwrap_or(false)
    {
        path.subkeys[0] = alloc::format!(
            "ControlSet{:03}",
            ACTIVE_CONTROL_SET.load(core::sync::atomic::Ordering::Acquire)
        );
    }
    path
}
fn select_control_set(last_good: bool) {
    let name = if last_good {
        "LastKnownGood"
    } else {
        "Current"
    };
    let selected = query_dword("System\\Select", name).unwrap_or(1);
    if selected > 0 && selected <= 999 {
        let control_set = alloc::format!("ControlSet{:03}", selected);
        if mounted(HiveId::System)
            .and_then(|m| m.hive.open_path(&[control_set.as_str()]).ok().flatten())
            .is_some()
        {
            ACTIVE_CONTROL_SET.store(selected, core::sync::atomic::Ordering::Release);
        }
    }
}

fn mounted(h: HiveId) -> Option<&'static MountedHive> {
    let idx = match h {
        HiveId::System => 0,
        HiveId::Software => 1,
        HiveId::Security => 2,
        HiveId::SAM => 3,
        HiveId::Default => 4,
        HiveId::BCD => 5,
    };
    // SAFETY: We never write to MOUNTED after init.
    unsafe { MOUNTED[idx].as_ref() }
}

/// Look up a value by full path. Returns `None` if any
/// component of the path is missing.
pub fn query_value(path: &str, name: &str) -> Option<Value> {
    kprintln!(subsystem: "CM", "    [CM] query_value: path='{}' name='{}'", path, name);
    let parsed = match ParsedPath::parse(path) {
        Ok(p) => p,
        Err(e) => {
            kprintln!(subsystem: "CM", "    [CM] query_value: path parse error: {}", e);
            return None;
        }
    };
    kprintln!(
        subsystem: "CM",
        "    [CM] query_value: hive={:?} subkeys={:?}",
        parsed.hive,
        parsed.subkeys
    );
    let parsed = resolve_control_set(parsed);
    let m = mounted(parsed.hive)?;
    let path_strs: Vec<&str> = parsed.subkeys.iter().map(|s| s.as_str()).collect();
    let node = m.hive.open_path(&path_strs).ok().flatten()?;
    let result = m.hive.find_value(&node, name).ok().flatten();
    kprintln!(
        subsystem: "CM",
        "    [CM] query_value: result={:?}",
        result.is_some()
    );
    result
}

/// Convenience: query a DWORD value.
pub fn query_dword(path: &str, name: &str) -> Option<u32> {
    kprintln!(
        subsystem: "CM",
        "    [CM] query_dword: path='{}' name='{}'",
        path,
        name
    );
    let result = query_value(path, name).and_then(|v| v.as_u32());
    kprintln!(
        subsystem: "CM",
        "    [CM] query_dword: result={:?}",
        result
    );
    result
}

/// Convenience: query a UTF-16 string value.
pub fn query_string(path: &str, name: &str) -> Option<String> {
    query_value(path, name).and_then(|v| v.as_utf16_string())
}

/// Convert one parsed registry key into the serialiser's key tree.
fn export_key(hive: &Hive<'_>, node: &KeyNode) -> Option<HiveKey> {
    let mut key = HiveKey::new(&node.name);
    key.flags = node.flags;
    key.last_write_time = hive.last_write_time(node).ok()?;
    key.security = hive.key_security(node).ok()?.map(<[u8]>::to_vec);
    key.class = hive.key_class(node).ok()?.to_vec();

    for value in hive.values(node).ok()? {
        key.values.push(HiveValue {
            name: value.name,
            value_type: value.value_type,
            data: value.data,
        });
    }

    for child in hive.subkeys(node).ok()? {
        key.subkeys.push(export_key(hive, &child)?);
    }

    Some(key)
}

/// Serialise a mounted hive into the standard `regf` format.
pub fn export_hive(hive_id: super::path::Hive) -> Option<Vec<u8>> {
    let mounted = mounted(hive_id)?;
    let root = mounted.hive.root().ok()?;
    let mut root_key = export_key(&mounted.hive, &root)?;
    root_key.name = String::new();

    if matches!(hive_id, super::path::Hive::SAM) {
        merge_sam_runtime_users(&mut root_key);
    }

    let mut writer = HiveWriter::new();
    writer.serialise(&root_key, 0).ok()
}

/// Serialise a mounted hive by its stable index (`0..=5`).
pub fn export_hive_by_id(hive_id: usize) -> Option<Vec<u8>> {
    let hive = match hive_id {
        0 => super::path::Hive::System,
        1 => super::path::Hive::Software,
        2 => super::path::Hive::Security,
        3 => super::path::Hive::SAM,
        4 => super::path::Hive::Default,
        5 => super::path::Hive::BCD,
        _ => return None,
    };
    export_hive(hive)
}

/// Register a runtime SAM account in the CM's write-back overlay.
pub fn add_sam_runtime_user(user: SamRuntimeUser) -> bool {
    let mut users = SAM_RUNTIME_USERS.lock();
    if let Some(existing) = users.iter_mut().find(|existing| existing.rid == user.rid) {
        *existing = user;
        return true;
    }
    users.push(user);
    true
}

/// Restore an account overlay when writing its hive failed. Used while the
/// SAM mutation lock is held, so an unsuccessful save never reports success.
pub fn restore_sam_runtime_user(rid: u32, previous: Option<SamRuntimeUser>) {
    let mut users = SAM_RUNTIME_USERS.lock();
    users.retain(|u| u.rid != rid);
    if let Some(user) = previous {
        users.push(user);
    }
}

/// Snapshot the runtime SAM accounts loaded from the hive.
pub fn sam_runtime_users() -> Vec<SamRuntimeUser> {
    SAM_RUNTIME_USERS.lock().clone()
}

fn ensure_hive_key_mut<'a>(key: &'a mut HiveKey, path: &[&str]) -> &'a mut HiveKey {
    let Some((name, rest)) = path.split_first() else {
        return key;
    };

    let index = match key
        .subkeys
        .iter()
        .position(|child| nt61_boot_types::unicode::eq_ignore_case(&child.name, name))
    {
        Some(index) => index,
        None => {
            key.subkeys.push(HiveKey {
                security: key.security.clone(),
                ..HiveKey::new(name)
            });
            key.subkeys.len() - 1
        }
    };
    ensure_hive_key_mut(&mut key.subkeys[index], rest)
}

fn merge_sam_runtime_users(root: &mut HiveKey) {
    let users = SAM_RUNTIME_USERS.lock().clone();
    if users.is_empty() {
        return;
    }

    let users_key = ensure_hive_key_mut(root, &["Domains", "Account", "Users"]);
    for user in users {
        let rid_key = ensure_hive_key_mut(users_key, &[&user.rid.to_string()]);
        rid_key.values.clear();
        for (name, value) in [
            ("Administrator", user.administrator as u32),
            ("Picture", user.picture),
        ] {
            rid_key.values.push(HiveValue {
                name: String::from(name),
                value_type: super::hive::ValueType::DWord,
                data: value.to_le_bytes().to_vec(),
            });
        }
        rid_key.values.push(HiveValue {
            name: String::from("AccountName"),
            value_type: super::hive::ValueType::String,
            data: user
                .name
                .encode_utf16()
                .chain(core::iter::once(0))
                .flat_map(|unit| unit.to_le_bytes())
                .collect(),
        });
        rid_key.values.push(HiveValue {
            name: String::from("Enabled"),
            value_type: super::hive::ValueType::DWord,
            data: (user.enabled as u32).to_le_bytes().to_vec(),
        });
        rid_key.values.push(HiveValue {
            name: String::from("Salt"),
            value_type: super::hive::ValueType::Binary,
            data: user.salt.to_vec(),
        });
        rid_key.values.push(HiveValue {
            name: String::from("PasswordHash"),
            value_type: super::hive::ValueType::Binary,
            data: user.password_hash.to_vec(),
        });
    }
}

/// Load runtime SAM accounts created by a prior boot.
pub fn load_sam_runtime_users() -> usize {
    let Some(rids) = enumerate_subkeys(SAM_USERS_PATH) else {
        return 0;
    };

    let mut loaded = 0;
    for rid in rids {
        let path = alloc::format!("{}\\{}", SAM_USERS_PATH, rid);
        let Some(name) = query_string(&path, "AccountName") else {
            continue;
        };
        let Some(enabled) = query_dword(&path, "Enabled") else {
            continue;
        };
        let Some(salt_value) = query_value(&path, "Salt") else {
            continue;
        };
        let Some(hash_value) = query_value(&path, "PasswordHash") else {
            continue;
        };
        let Ok(salt) = <[u8; 16]>::try_from(salt_value.data) else {
            continue;
        };
        let Ok(password_hash) = <[u8; 32]>::try_from(hash_value.data) else {
            continue;
        };
        let Ok(rid) = rid.parse::<u32>() else {
            continue;
        };

        if add_sam_runtime_user(SamRuntimeUser {
            administrator: query_dword(&path, "Administrator").unwrap_or(u32::from(rid == 500))
                != 0,
            picture: query_dword(&path, "Picture").unwrap_or(0),
            rid,
            name,
            enabled: enabled != 0,
            salt,
            password_hash,
        }) {
            loaded += 1;
        }
    }
    loaded
}

/// Enumerate the names of immediate subkeys under `path`.
pub fn enumerate_subkeys(path: &str) -> Option<Vec<String>> {
    kprintln!(
        subsystem: "CM",
        "    [CM] enumerate_subkeys: path='{}'",
        path
    );
    let parsed = ParsedPath::parse(path).ok()?;
    let parsed = resolve_control_set(parsed);
    let m = mounted(parsed.hive)?;
    let path_strs: Vec<&str> = parsed.subkeys.iter().map(|s| s.as_str()).collect();
    let node = m.hive.open_path(&path_strs).ok()??;
    let subs = m.hive.subkeys(&node).ok()?;
    let result: Vec<String> = subs.into_iter().map(|k: KeyNode| k.name).collect();
    kprintln!(
        subsystem: "CM",
        "    [CM] enumerate_subkeys: count={}",
        result.len()
    );
    Some(result)
}

/// Enumerate value names on `path`.
pub fn enumerate_values(path: &str) -> Option<Vec<String>> {
    kprintln!(subsystem: "CM", "    [CM] enumerate_values: path='{}'", path);
    let parsed = ParsedPath::parse(path).ok()?;
    let parsed = resolve_control_set(parsed);
    let m = mounted(parsed.hive)?;
    let path_strs: Vec<&str> = parsed.subkeys.iter().map(|s| s.as_str()).collect();
    let node = m.hive.open_path(&path_strs).ok()??;
    let vs = m.hive.values(&node).ok()?;
    let result: Vec<String> = vs.into_iter().map(|v: Value| v.name).collect();
    kprintln!(
        subsystem: "CM",
        "    [CM] enumerate_values: count={}",
        result.len()
    );
    Some(result)
}

/// Return whether a hive is mounted.
pub fn is_mounted(h: HiveId) -> bool {
    mounted(h).is_some()
}

/// Re-export the value type for callers.
pub use super::hive::ValueType as CmValueType;
