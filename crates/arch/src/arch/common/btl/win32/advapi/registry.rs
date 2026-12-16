//! Bounded guest registry with process-owned handles. The mounted guest publishes
//! machine keys and per-SID user keys through the kernel service. Standalone
//! interpreters use an isolated tree. Per-key ACLs, HKCR's
//! merged view and transactions are unsupported.
//! A strings use the runtime's ASCII subset; W data preserves raw UTF-16 units.
//! Name comparison uses one-to-one UTF-16 uppercase mappings.
//! Last-write FILETIMEs are zero (unknown), not invented host timestamps.
//!
//! Microsoft contracts consulted 2026-11-14:
//! https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regcopytreew
//! https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regdeletekeyvaluew
//! https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regsetkeyvaluew
//! CopyTree merges data snapshots; every key has the same private default
//! descriptor. It cannot copy Windows ACLs. Exact self-copy is a no-op; copying
//! into a descendant in the same view is rejected with ERROR_INVALID_PARAMETER.
//! https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regenumkeyw
//! https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryvaluew
//! https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regsetvaluew
//! https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regquerymultiplevaluesw
//! https://learn.microsoft.com/en-us/windows/win32/api/winreg/ns-winreg-valentw
//! https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regcreatekeyexw
//! https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regopenkeyexw
//! https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regclosekey
//! https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regsetvalueexw
//! https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryvalueexw
//! https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regdeletekeyexw
//! https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regenumkeyexw
//! https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regenumvaluew
//! https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeyw
//! https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-reggetvaluew
//! https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regdeletetreew
//! https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regflushkey
//! https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights
//! https://learn.microsoft.com/en-us/windows/win32/winprog64/shared-registry-keys
use super::super::{status_error, sync, ApiError, PROGRAM_FILES, PROGRAM_FILES_X86};
use crate::arch::common::btl::{
    ir::DecodeMode,
    memory::GuestMemory,
    nt61::GuestServices,
    pe::{
        threads::{Target, Wait},
        win32::{put, read, string, word, write_string},
        GuestImage,
    },
};
use alloc::{
    string::{String, ToString},
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use core::sync::atomic::{AtomicBool, Ordering};
use nt61_boot_types::unicode::eq_ignore_case as equal;

const INVALID: u32 = 87;
const DENIED: u32 = 5;
const BAD_HANDLE: u32 = 6;
const NOT_FOUND: u32 = 2;
const MORE: u32 = 234;
const NO_MORE: u32 = 259;
const DELETED: u32 = 1018;
const UNSUPPORTED: u32 = 50;
const NOACCESS: u32 = 998;
const MAX_DATA: usize = 1024 * 1024;
const MAX_TOTAL: usize = 16 * MAX_DATA;
const MAX_KEYS: usize = 4096;
const MAX_VALUES_PER_KEY: usize = 16_384;
const MAX_HANDLES: usize = 4096;
const MAX_CHANGED_VALUES: usize = 4096;
const ALL: u32 = 0xf003f;
const QUERY: u32 = 1;
const SET: u32 = 2;
const CREATE: u32 = 4;
const ENUM: u32 = 8;
const NOTIFY: u32 = 0x10;
const CHANGE_NAME: u32 = 1;
const CHANGE_LAST_SET: u32 = 4;
const DELETE: u32 = 0x10000;

#[derive(Clone)]
struct Value {
    name: String,
    kind: u32,
    data: Vec<u8>,
}
#[derive(Clone)]
struct Key {
    root: u8,
    owner: Option<Arc<[u8]>>,
    path: String,
    view: u8,
    class: String,
    live: bool,
    modified: bool,
    new_class: bool,
    volatile: bool,
    values: Vec<Value>,
    changed_values: Vec<String>,
}
#[derive(Clone, Copy)]
struct Handle {
    value: u64,
    key: usize,
    rights: u32,
    view: u8,
}
#[derive(Clone)]
struct Location {
    root: u8,
    path: String,
    view: u8,
    key: usize,
    rights: u32,
}
#[derive(Clone)]
struct Subscription {
    key: usize,
    view: u8,
    subtree: bool,
    filter: u32,
    ready: Weak<AtomicBool>,
}

#[derive(Clone)]
struct PendingNotification {
    handle: u64,
    thread: u32,
    event: Option<u64>,
    ready: Arc<AtomicBool>,
}

#[derive(Clone, Default)]
pub struct RegistryStore {
    keys: Vec<Key>,
    bytes: usize,
    subscriptions: Vec<Subscription>,
    changes: Vec<(usize, u32)>,
}

/// A machine SOFTWARE key relative to the hive root, including its physical
/// WOW64 path. A deleted key has no values.
pub struct SoftwareChange<'a> {
    pub path: String,
    pub new_class: Option<&'a str>,
    pub values: Option<Vec<(&'a str, u32, &'a [u8])>>,
}

pub struct UserHiveChange<'a> {
    pub path: String,
    pub new_class: Option<&'a str>,
    pub deleted: bool,
    pub values: Vec<(&'a str, Option<(u32, &'a [u8])>)>,
}

#[derive(Clone)]
pub struct State {
    store: RegistryStore,
    handles: Vec<Handle>,
    notifications: Vec<PendingNotification>,
    next: u64,
    owner: Option<Arc<[u8]>>,
    machine_write: bool,
}
impl State {
    pub fn new() -> Self {
        let mut s = Self {
            store: RegistryStore::default(),
            handles: Vec::new(),
            notifications: Vec::new(),
            next: 0x5e00_0000,
            owner: None,
            machine_write: true,
        };
        // HKCR is intentionally an isolated classes tree;
        // it does not silently claim the Windows user/machine merged behavior.
        for root in 0..5 {
            s.insert(root, "", 64, "");
        }
        for (r, p) in [
            (1, "Software"),
            (2, "Software"),
            (2, "System"),
            (3, ".DEFAULT"),
        ] {
            s.insert(r, p, 64, "");
            if r == 2 && p == "Software" {
                s.insert(r, p, 32, "");
            }
        }
        for (view, directory) in [(32, PROGRAM_FILES_X86), (64, PROGRAM_FILES)] {
            s.insert(2, "Software\\Microsoft", view, "");
            s.insert(2, "Software\\Microsoft\\Windows", view, "");
            let key = s.insert(2, "Software\\Microsoft\\Windows\\CurrentVersion", view, "");
            let data = directory
                .encode_utf16()
                .chain(core::iter::once(0))
                .flat_map(u16::to_le_bytes)
                .collect();
            s.set_value(key, "ProgramFilesDir".to_string(), 1, data)
                .expect("initial directory fits registry limits");
        }
        s.store.software_flushed();
        s
    }
    fn owner_for(&self, root: u8) -> Option<Arc<[u8]>> {
        if matches!(root, 0 | 1) {
            self.owner.clone()
        } else {
            None
        }
    }

    fn owned(&self, key: &Key) -> bool {
        !matches!(key.root, 0 | 1) || key.owner == self.owner
    }

    fn check_access(&self, root: u8, rights: u32) -> Result<(), u32> {
        const WRITE: u32 = SET | CREATE | 0x20 | DELETE | 0xc0000;
        if matches!(root, 0 | 1) || self.machine_write || rights & WRITE == 0 {
            Ok(())
        } else {
            Err(DENIED)
        }
    }

    fn mount_user(&mut self, sid: &[u8]) -> Result<(), u32> {
        if sid.is_empty() {
            return Err(DENIED);
        }
        self.owner = Some(sid.into());
        if self.find(1, "", 64).is_none() {
            if self.store.keys.len() + 3 > MAX_KEYS
                || self.store.bytes + "Software".len() > MAX_TOTAL
            {
                return Err(8);
            }
            self.insert(0, "", 64, "");
            self.insert(1, "", 64, "");
            self.insert(1, "Software", 64, "");
        }
        Ok(())
    }

    fn insert(&mut self, root: u8, path: &str, view: u8, class: &str) -> usize {
        let owner = self.owner_for(root);
        let id = self.store.keys.len();
        self.store.bytes += path.len() + class.len();
        self.store.keys.push(Key {
            root,
            owner,
            path: path.to_string(),
            view: physical_view(root, path, view),
            class: class.to_string(),
            live: true,
            modified: true,
            new_class: true,
            volatile: false,
            values: Vec::new(),
            changed_values: Vec::new(),
        });
        self.store.record_change(id, CHANGE_NAME);
        id
    }
    fn find(&self, root: u8, path: &str, view: u8) -> Option<usize> {
        let v = physical_view(root, path, view);
        self.store.keys.iter().position(|k| {
            k.live && k.root == root && k.view == v && self.owned(k) && equal(&k.path, path)
        })
    }
    pub(super) fn class_id(&self, prog_id: &str, view: u8) -> Option<&[u8]> {
        if prog_id.is_empty() || prog_id.contains('\\') {
            return None;
        }
        let key = self.find(0, &alloc::format!("{prog_id}\\CLSID"), view)?;
        self.store.keys[key]
            .values
            .iter()
            .find(|value| value.name.is_empty() && value.kind == 1)
            .map(|value| value.data.as_slice())
    }
    fn locate(&self, h: u64, default: u8, need: u32) -> Result<Location, u32> {
        if let Some(root) = predefined(h) {
            self.check_access(root, need)?;
            let key = self.find(root, "", default).ok_or(BAD_HANDLE)?;
            return Ok(Location {
                root,
                path: String::new(),
                view: default,
                key,
                rights: ALL,
            });
        }
        let h = self
            .handles
            .iter()
            .find(|v| v.value == h)
            .ok_or(BAD_HANDLE)?;
        let k = &self.store.keys[h.key];
        if !k.live {
            return Err(DELETED);
        }
        if !self.owned(k) {
            return Err(BAD_HANDLE);
        }
        self.check_access(k.root, need)?;
        if h.rights & need != need {
            return Err(DENIED);
        }
        Ok(Location {
            root: k.root,
            path: k.path.clone(),
            view: h.view,
            key: h.key,
            rights: h.rights,
        })
    }
    fn handle(&mut self, key: usize, view: u8, rights: u32) -> Result<u64, u32> {
        if self.handles.len() >= MAX_HANDLES || self.next > 0x7fff_fffc {
            return Err(8);
        }
        let h = self.next;
        self.next += 4;
        self.handles.push(Handle {
            value: h,
            key,
            view,
            rights,
        });
        Ok(h)
    }
    fn children(&self, l: &Location) -> Vec<usize> {
        self.store
            .keys
            .iter()
            .enumerate()
            .filter_map(|(i, k)| {
                if !k.live
                    || k.root != l.root
                    || !self.owned(k)
                    || k.view != physical_view(k.root, &k.path, l.view)
                {
                    return None;
                }
                let (parent, _) = k.path.rsplit_once('\\').unwrap_or(("", k.path.as_str()));
                if !k.path.is_empty() && equal(parent, &l.path) {
                    Some(i)
                } else {
                    None
                }
            })
            .collect()
    }
    fn ensure_path(&mut self, l: &Location, sub: &str, class: &str) -> Result<(usize, bool), u32> {
        self.ensure_path_with_options(l, sub, class, false)
    }

    fn ensure_path_with_options(
        &mut self,
        l: &Location,
        sub: &str,
        class: &str,
        volatile: bool,
    ) -> Result<(usize, bool), u32> {
        let target = joined(&l.path, sub)?;
        if let Some(id) = self.find(l.root, &target, l.view) {
            return Ok((id, false));
        }
        self.check_access(l.root, CREATE)?;
        let parts: Vec<&str> = sub.split('\\').filter(|x| !x.is_empty()).collect();
        if parts.len() > 32 {
            return Err(161);
        }
        let mut p = l.path.clone();
        let mut missing = Vec::new();
        let mut volatile_parent = self.store.keys[l.key].volatile;
        for part in parts {
            p = joined(&p, part)?;
            if let Some(id) = self.find(l.root, &p, l.view) {
                volatile_parent = self.store.keys[id].volatile;
            } else {
                if volatile_parent && !volatile {
                    return Err(1021); // ERROR_CHILD_MUST_BE_VOLATILE
                }
                missing.push(p.clone());
                volatile_parent = volatile;
            }
        }
        if self.store.keys.len() + missing.len() > MAX_KEYS
            || self.store.bytes + missing.iter().map(|p| p.len()).sum::<usize>() + class.len()
                > MAX_TOTAL
        {
            return Err(8);
        }
        for p in missing {
            let id = self.insert(
                l.root,
                &p,
                l.view,
                if equal(&p, &target) { class } else { "" },
            );
            self.store.keys[id].volatile = volatile;
        }
        Ok((self.find(l.root, &target, l.view).ok_or(NOT_FOUND)?, true))
    }
    fn set_value(&mut self, key: usize, name: String, kind: u32, data: Vec<u8>) -> Result<(), u32> {
        self.update_value(key, name, kind, data, true)
    }

    fn update_value(
        &mut self,
        key: usize,
        name: String,
        kind: u32,
        data: Vec<u8>,
        track: bool,
    ) -> Result<(), u32> {
        if data.len() > MAX_DATA {
            return Err(8);
        }
        let old = self.store.keys[key]
            .values
            .iter()
            .position(|v| equal(&v.name, &name));
        let old_size = old
            .map(|i| {
                let v = &self.store.keys[key].values[i];
                v.data.len() + v.name.len()
            })
            .unwrap_or(0);
        let bytes = data.len() + name.len();
        if self.store.bytes - old_size + bytes > MAX_TOTAL
            || old.is_none() && self.store.keys[key].values.len() >= MAX_VALUES_PER_KEY
        {
            return Err(8);
        }
        if track {
            self.record_value_name(key, &name, self.store.bytes - old_size + bytes)?;
        }
        self.store.bytes = self.store.bytes - old_size + bytes;
        let v = Value { name, kind, data };
        if let Some(i) = old {
            self.store.keys[key].values[i] = v;
        } else {
            self.store.keys[key].values.push(v);
        }
        if track {
            self.values_changed(key);
        }
        Ok(())
    }
    fn values_changed(&mut self, key: usize) {
        self.store.keys[key].modified = true;
        self.store.record_change(key, CHANGE_LAST_SET);
    }

    fn record_value_name(
        &mut self,
        key: usize,
        name: &str,
        resulting_bytes: usize,
    ) -> Result<(), u32> {
        let entry = &mut self.store.keys[key];
        if entry.root == 1
            && !entry.volatile
            && !entry
                .changed_values
                .iter()
                .any(|existing| equal(existing, name))
        {
            if entry.changed_values.len() >= MAX_CHANGED_VALUES
                || resulting_bytes + name.len() > MAX_TOTAL
            {
                return Err(8);
            }
            entry.changed_values.push(name.into());
            self.store.bytes += name.len();
        }
        Ok(())
    }

    fn delete_value(&mut self, key: usize, index: usize) -> Result<(), u32> {
        let old = &self.store.keys[key].values[index];
        let bytes = self.store.bytes - old.name.len() - old.data.len();
        let name = old.name.clone();
        self.record_value_name(key, &name, bytes)?;
        let removed = self.store.keys[key].values.remove(index);
        self.store.bytes -= removed.name.len() + removed.data.len();
        self.values_changed(key);
        Ok(())
    }

    fn remove(&mut self, id: usize) {
        self.store.bytes -= self.store.keys[id]
            .values
            .iter()
            .map(|v| v.data.len() + v.name.len())
            .sum::<usize>();
        self.store.keys[id].values.clear();
        self.store.bytes -= self.store.keys[id]
            .changed_values
            .iter()
            .map(String::len)
            .sum::<usize>();
        self.store.keys[id].changed_values.clear();
        self.store.keys[id].live = false;
        self.store.keys[id].modified = true;
        self.store.record_change(id, CHANGE_NAME);
    }

    fn remove_subkeys(&mut self, parent: &Location) {
        let mut pending = self.children(parent);
        let mut victims = Vec::new();
        while let Some(key) = pending.pop() {
            let location = Location {
                path: self.store.keys[key].path.clone(),
                key,
                ..parent.clone()
            };
            pending.extend(self.children(&location));
            victims.push(key);
        }
        for key in victims.into_iter().rev() {
            self.remove(key);
        }
    }
}
impl State {
    pub fn desktop_key(&self, root: u8, path: &str) -> Result<usize, u32> {
        self.check_access(root, QUERY | ENUM)?;
        self.find(root, path, 64).ok_or(NOT_FOUND)
    }

    pub fn desktop_snapshot(&self, root: u8, path: &str, write: &mut Vec<u8>) -> Result<(), u32> {
        self.check_access(root, QUERY | ENUM)?;
        let (path, view) = match root {
            2 => {
                if let Some(relative) = registry_suffix(path, "Software\\Wow6432Node") {
                    (joined("Software", relative)?, 32)
                } else if let Some(relative) =
                    registry_suffix(path, "Software\\Classes\\Wow6432Node")
                {
                    (joined("Software\\Classes", relative)?, 32)
                } else {
                    (path.into(), 64)
                }
            }
            _ => (path.into(), 64),
        };
        let key = self.find(root, &path, view).ok_or(NOT_FOUND)?;
        let location = Location {
            root,
            path,
            view,
            key,
            rights: QUERY | ENUM,
        };
        let children = self.children(&location);
        let values = &self.store.keys[key].values;
        write.extend_from_slice(&(children.len() as u32).to_le_bytes());
        write.extend_from_slice(&(values.len() as u32).to_le_bytes());
        for child in children {
            let name = self.store.keys[child]
                .path
                .rsplit('\\')
                .next()
                .unwrap_or("");
            desktop_field(write, name.as_bytes())?;
        }
        for value in values {
            write.extend_from_slice(&value.kind.to_le_bytes());
            desktop_field(write, value.name.as_bytes())?;
            desktop_field(write, &value.data)?;
        }
        Ok(())
    }

    pub fn desktop_edit(
        &mut self,
        root: u8,
        path: &str,
        action: u32,
        name: &str,
        data: &[u8],
    ) -> Result<(), u32> {
        use nt61_abi::session_bridge::{
            REGISTRY_CREATE_KEY, REGISTRY_CREATE_VALUE, REGISTRY_DELETE_KEY, REGISTRY_DELETE_VALUE,
            REGISTRY_SET_VALUE,
        };
        let key = self.desktop_key(root, path)?;
        let rights = match action {
            REGISTRY_CREATE_KEY => CREATE,
            REGISTRY_DELETE_KEY => DELETE,
            _ => SET,
        };
        self.check_access(root, rights)?;
        if name.contains('\0') || name.encode_utf16().count() > 255 {
            return Err(INVALID);
        }
        match action {
            REGISTRY_CREATE_KEY if !name.is_empty() && !name.contains('\\') => {
                let location = Location {
                    root,
                    path: path.into(),
                    view: 64,
                    key,
                    rights: CREATE,
                };
                self.ensure_path(&location, name, "")?;
                Ok(())
            }
            REGISTRY_DELETE_KEY if !name.is_empty() && !name.contains('\\') && data.is_empty() => {
                let target = joined(path, name)?;
                let key = self.find(root, &target, 64).ok_or(NOT_FOUND)?;
                self.remove_subkeys(&Location {
                    root,
                    path: target,
                    view: 64,
                    key,
                    rights,
                });
                self.remove(key);
                Ok(())
            }
            REGISTRY_DELETE_VALUE if data.is_empty() => {
                let index = self.store.keys[key]
                    .values
                    .iter()
                    .position(|value| equal(&value.name, name))
                    .ok_or(NOT_FOUND)?;
                self.delete_value(key, index)
            }
            REGISTRY_SET_VALUE | REGISTRY_CREATE_VALUE if data.len() >= 4 => {
                let (kind, raw) = data.split_at(4);
                let kind = u32::from_le_bytes(kind.try_into().unwrap());
                match kind {
                    1 | 2 if raw.len() % 2 == 0 && raw.ends_with(&[0, 0]) => {}
                    3 => {}
                    4 if raw.len() == 4 => {}
                    7 if raw.len() % 2 == 0 && raw.ends_with(&[0, 0, 0, 0]) => {}
                    11 if raw.len() == 8 => {}
                    _ => return Err(INVALID),
                }
                if let Some(existing) = self.store.keys[key]
                    .values
                    .iter()
                    .find(|value| equal(&value.name, name))
                {
                    if action == REGISTRY_CREATE_VALUE {
                        return Err(183); // ERROR_ALREADY_EXISTS
                    }
                    if existing.kind != kind {
                        return Err(50);
                    }
                }
                self.set_value(key, name.into(), kind, raw.to_vec())
            }
            _ => Err(INVALID),
        }
    }
}

fn desktop_field(output: &mut Vec<u8>, data: &[u8]) -> Result<(), u32> {
    if output.len() + 4 + data.len() > nt61_abi::desktop_bridge::MAX_TRANSFER {
        return Err(8);
    }
    output.extend_from_slice(&(data.len() as u32).to_le_bytes());
    output.extend_from_slice(data);
    Ok(())
}

impl RegistryStore {
    pub fn new() -> Self {
        State::new().store
    }

    /// Enumerate string commands from the Run key in the specified registry view.
    pub fn run_commands(
        &self,
        user: Option<&[u8]>,
        view: u8,
    ) -> impl Iterator<Item = (&str, String)> {
        const RUN: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
        let root = if user.is_some() { 1 } else { 2 };
        let view = physical_view(root, RUN, view);
        self.keys
            .iter()
            .find(|key| {
                key.live
                    && key.root == root
                    && key.owner.as_deref() == user
                    && key.view == view
                    && equal(&key.path, RUN)
            })
            .into_iter()
            .flat_map(|key| &key.values)
            .filter_map(|value| {
                if !matches!(value.kind, 1 | 2) || value.data.len() % 2 != 0 {
                    return None;
                }
                let units: Vec<_> = value
                    .data
                    .chunks_exact(2)
                    .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
                    .take_while(|&unit| unit != 0)
                    .collect();
                let command = String::from_utf16(&units).ok()?;
                (!command.is_empty()).then_some((value.name.as_str(), command))
            })
    }

    pub fn desktop_access<R>(
        &mut self,
        sid: &[u8],
        machine_write: bool,
        operation: impl FnOnce(&mut State) -> Result<R, u32>,
    ) -> Result<R, u32> {
        let mut state = State {
            store: core::mem::take(self),
            handles: Vec::new(),
            notifications: Vec::new(),
            next: 0,
            owner: None,
            machine_write,
        };
        let result = state.mount_user(sid).and_then(|()| operation(&mut state));
        state.store.publish_changes();
        *self = state.store;
        result
    }

    pub fn machine_software_dword(&self, path: &str, name: &str) -> Option<u32> {
        let value = self.machine_software_value(path, name, 4)?;
        Some(u32::from_le_bytes(value.try_into().ok()?))
    }

    pub fn machine_software_value(&self, path: &str, name: &str, kind: u32) -> Option<&[u8]> {
        let view = physical_view(2, path, 64);
        let key = self
            .keys
            .iter()
            .find(|key| key.live && key.root == 2 && key.view == view && equal(&key.path, path))?;
        let value = key
            .values
            .iter()
            .find(|value| value.kind == kind && equal(&value.name, name))?;
        Some(&value.data)
    }

    /// Stage changes on a private copy. The caller publishes this store only after saving it.
    pub fn stage_software_dwords(&self, path: &str, values: &[(&str, u32)]) -> Result<Self, u32> {
        self.stage_software_values(
            path,
            values
                .iter()
                .map(|&(name, value)| (name, 4, value.to_le_bytes().to_vec())),
        )
    }

    pub fn stage_software_values<'a>(
        &self,
        path: &str,
        values: impl IntoIterator<Item = (&'a str, u32, Vec<u8>)>,
    ) -> Result<Self, u32> {
        let mut state = State {
            store: self.clone(),
            handles: Vec::new(),
            notifications: Vec::new(),
            next: 0,
            owner: None,
            machine_write: true,
        };
        let root = Location {
            root: 2,
            path: String::new(),
            view: 64,
            key: state.desktop_key(2, "")?,
            rights: CREATE | SET,
        };
        let (key, _) = state.ensure_path(&root, path, "")?;
        for (name, kind, value) in values {
            state.set_value(key, name.into(), kind, value)?;
        }
        Ok(state.store)
    }

    fn record_change(&mut self, key: usize, kind: u32) {
        if !self.subscriptions.is_empty() {
            self.changes.push((key, kind));
        }
    }

    pub fn publish_changes(&mut self) {
        if self.changes.is_empty() {
            return;
        }
        self.subscriptions.retain(|watch| {
            let Some(ready) = watch.ready.upgrade() else {
                return false;
            };
            if ready.load(Ordering::Acquire) {
                return false;
            }
            let watched = &self.keys[watch.key];
            let matched = !watched.live
                || self.changes.iter().any(|&(index, kind)| {
                    let key = &self.keys[index];
                    if watch.filter & kind == 0
                        || key.root != watched.root
                        || key.owner != watched.owner
                        || key.view != physical_view(key.root, &key.path, watch.view)
                    {
                        return false;
                    }
                    // A name change affects the parent; a value change affects the key itself.
                    let path = if kind == CHANGE_NAME {
                        key.path.rsplit_once('\\').map_or("", |(parent, _)| parent)
                    } else {
                        &key.path
                    };
                    equal(&watched.path, path)
                        || watch.subtree && (watched.path.is_empty() || below(path, &watched.path))
                });
            if matched {
                ready.store(true, Ordering::Release);
            }
            !matched
        });
        self.changes.clear();
    }

    pub fn import_software_key(
        &mut self,
        path: &str,
        class: &str,
        values: impl IntoIterator<Item = (String, u32, Vec<u8>)>,
    ) -> Result<(), u32> {
        let (logical, view) = if let Some(path) = registry_suffix(path, "Wow6432Node") {
            (joined("Software", path)?, 32)
        } else if let Some(path) = registry_suffix(path, "Classes\\Wow6432Node") {
            (joined("Software\\Classes", path)?, 32)
        } else {
            (joined("Software", path)?, 64)
        };
        // Redirected branches can contain historical copies of shared keys.
        if view == 32 && physical_view(2, &logical, view) != 32 {
            return Ok(());
        }
        self.import_key(None, 0x8000_0002, &logical, view, class, values)
    }

    pub fn load_user(
        &mut self,
        sid: &[u8],
        import: impl FnOnce(&mut RegistryStore) -> Result<(), u32>,
    ) -> Result<(), u32> {
        if self.keys.iter().any(|key| {
            key.root == 1 && key.live && key.path.is_empty() && key.owner.as_deref() == Some(sid)
        }) {
            return Ok(());
        }
        let mut user = RegistryStore::default();
        user.import_user_key(sid, "", "", core::iter::empty())?;
        import(&mut user)?;
        if self.keys.len() + user.keys.len() > MAX_KEYS || self.bytes + user.bytes > MAX_TOTAL {
            return Err(8);
        }
        user.user_flushed(sid);
        self.bytes += user.bytes;
        self.keys.append(&mut user.keys);
        Ok(())
    }

    pub fn import_user_key(
        &mut self,
        sid: &[u8],
        path: &str,
        class: &str,
        values: impl IntoIterator<Item = (String, u32, Vec<u8>)>,
    ) -> Result<(), u32> {
        let (logical, view) =
            if let Some(relative) = registry_suffix(path, "Software\\Classes\\Wow6432Node") {
                let logical = joined("Software\\Classes", relative)?;
                if physical_view(1, &logical, 32) != 32 {
                    return Ok(());
                }
                (logical, 32)
            } else {
                (path.into(), 64)
            };
        self.import_key(Some(sid), 0x8000_0001, &logical, view, class, values)
    }

    fn import_key(
        &mut self,
        owner: Option<&[u8]>,
        root: u64,
        path: &str,
        view: u8,
        class: &str,
        values: impl IntoIterator<Item = (String, u32, Vec<u8>)>,
    ) -> Result<(), u32> {
        let mut state = State {
            store: core::mem::take(self),
            handles: Vec::new(),
            notifications: Vec::new(),
            next: 0,
            owner: None,
            machine_write: true,
        };
        let add = (|| {
            if let Some(sid) = owner {
                state.mount_user(sid)?;
            }
            let root = state.locate(root, view, 0)?;
            let (key, _) = state.ensure_path(&root, path, class)?;
            let entry = &mut state.store.keys[key];
            if entry.class != class {
                let bytes = state.store.bytes - entry.class.len() + class.len();
                if bytes > MAX_TOTAL {
                    return Err(8u32);
                }
                state.store.bytes = bytes;
                entry.class = class.into();
            }
            for (name, kind, data) in values {
                state.update_value(key, name, kind, data, false)?;
            }
            Ok(())
        })();
        *self = state.store;
        add
    }

    pub fn user_changes<'a>(&'a self, sid: &'a [u8]) -> impl Iterator<Item = UserHiveChange<'a>> {
        self.keys.iter().filter_map(move |key| {
            if key.root != 1 || key.owner.as_deref() != Some(sid) || !key.modified || key.volatile {
                return None;
            }
            let path = if key.view == 32 {
                let relative = registry_suffix(&key.path, "Software\\Classes")?;
                alloc::format!("Software\\Classes\\Wow6432Node\\{relative}")
            } else {
                key.path.clone()
            };
            let values = key
                .changed_values
                .iter()
                .map(|name| {
                    let value = key.values.iter().find(|value| equal(&value.name, name));
                    (
                        name.as_str(),
                        value.map(|value| (value.kind, value.data.as_slice())),
                    )
                })
                .collect();
            Some(UserHiveChange {
                path,
                new_class: key.new_class.then_some(key.class.as_str()),
                deleted: !key.live,
                values,
            })
        })
    }

    pub fn user_flushed(&mut self, sid: &[u8]) {
        for key in &mut self.keys {
            if key.root == 1 && key.owner.as_deref() == Some(sid) {
                key.modified = false;
                key.new_class = false;
                self.bytes -= key
                    .changed_values
                    .drain(..)
                    .map(|name| name.len())
                    .sum::<usize>();
            }
        }
    }

    pub fn software_changes(&self) -> impl Iterator<Item = SoftwareChange<'_>> {
        self.keys.iter().filter_map(|key| {
            if key.root != 2 || !key.modified || key.volatile {
                return None;
            }
            let path = registry_suffix(&key.path, "Software")?;
            let path = if key.view != 32 {
                path.into()
            } else if let Some(path) = registry_suffix(path, "Classes") {
                alloc::format!("Classes\\Wow6432Node\\{path}")
            } else if path.is_empty() {
                "Wow6432Node".into()
            } else {
                alloc::format!("Wow6432Node\\{path}")
            };
            let values = key.live.then(|| {
                key.values
                    .iter()
                    .map(|v| (v.name.as_str(), v.kind, v.data.as_slice()))
                    .collect()
            });
            let new_class = key.new_class.then_some(key.class.as_str());
            Some(SoftwareChange {
                path,
                new_class,
                values,
            })
        })
    }

    pub fn software_flushed(&mut self) {
        for key in &mut self.keys {
            if key.root == 2 && below(&key.path, "Software") {
                key.modified = false;
                key.new_class = false;
            }
        }
    }

    pub fn software_dirty(&self) -> bool {
        self.keys.iter().any(|key| {
            key.root == 2 && key.modified && !key.volatile && below(&key.path, "Software")
        })
    }
}

fn with_store<R>(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    mut operation: impl FnMut(&mut GuestImage) -> R,
) -> Result<R, u32> {
    let mut output = None;
    services.registry_access(&mut |store, sid, machine_write| {
        let state = &mut image.win32.advapi.registry;
        core::mem::swap(&mut state.store, store);
        state.machine_write = machine_write;
        output = Some(state.mount_user(sid).map(|()| operation(image)));
        let state = &mut image.win32.advapi.registry;
        state.store.publish_changes();
        core::mem::swap(&mut state.store, store);
        state.owner = None;
        state.machine_write = true;
    })?;
    output.unwrap_or_else(|| {
        let result = operation(image);
        image.win32.advapi.registry.store.publish_changes();
        Ok(result)
    })
}

pub(in super::super) fn shared_class_id(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    prog_id: &str,
    view: u8,
) -> Option<Vec<u8>> {
    with_store(image, services, |image| {
        image
            .win32
            .advapi
            .registry
            .class_id(prog_id, view)
            .map(<[u8]>::to_vec)
    })
    .ok()
    .flatten()
}

fn predefined(h: u64) -> Option<u8> {
    // A PE32+ HKEY pseudo-handle is sign extended. Accept the zero-extended
    // SDK constant too, but never accept arbitrary high words sharing low bits.
    if h > u32::MAX as u64 && h >> 32 != u32::MAX as u64 {
        return None;
    }
    match h as u32 {
        0x80000000 => Some(0),
        0x80000001 => Some(1),
        0x80000002 => Some(2),
        0x80000003 => Some(3),
        0x80000005 => Some(4),
        _ => None,
    }
}
fn registry_suffix<'path>(path: &'path str, prefix: &str) -> Option<&'path str> {
    let mut remaining = path;
    for component in prefix.split('\\') {
        let (current, suffix) = remaining.split_once('\\').unwrap_or((remaining, ""));
        if !equal(current, component) {
            return None;
        }
        remaining = suffix;
    }
    Some(remaining)
}
fn below(path: &str, prefix: &str) -> bool {
    registry_suffix(path, prefix).is_some()
}
fn physical_view(root: u8, path: &str, view: u8) -> u8 {
    // Windows 7's most common shared/redirected boundaries. Shared children
    // remain shared even beneath the redirected HKLM\\Software parent.
    let class_path = if root == 0 {
        Some(path)
    } else if root == 1 || root == 2 {
        registry_suffix(path, "software\\classes")
    } else {
        None
    };
    if let Some(c) = class_path {
        return if [
            "clsid",
            "directshow",
            "interface",
            "media type",
            "mediafoundation",
        ]
        .iter()
        .any(|x| below(c, x))
        {
            view
        } else {
            0
        };
    }
    if root == 2 && below(path, "software") {
        const SHARED: &[&str] = &[
            "software\\clients",
            "software\\policies",
            "software\\registeredapplications",
            "software\\microsoft\\com3",
            "software\\microsoft\\cryptography\\calais\\current",
            "software\\microsoft\\cryptography\\calais\\readers",
            "software\\microsoft\\cryptography\\services",
            "software\\microsoft\\ctf\\systemshared",
            "software\\microsoft\\ctf\\tip",
            "software\\microsoft\\dfs",
            "software\\microsoft\\driver signing",
            "software\\microsoft\\enterprisecertificates",
            "software\\microsoft\\eventsystem",
            "software\\microsoft\\msmq",
            "software\\microsoft\\non-driver signing",
            "software\\microsoft\\notepad\\defaultfonts",
            "software\\microsoft\\ole",
            "software\\microsoft\\ras",
            "software\\microsoft\\rpc",
            "software\\microsoft\\shared tools\\msinfo",
            "software\\microsoft\\systemcertificates",
            "software\\microsoft\\termservlicensing",
            "software\\microsoft\\transactionserver",
            "software\\microsoft\\windows\\currentversion\\app paths",
            "software\\microsoft\\windows\\currentversion\\control panel\\cursors\\schemes",
            "software\\microsoft\\windows\\currentversion\\explorer\\autoplayhandlers",
            "software\\microsoft\\windows\\currentversion\\explorer\\driveicons",
            "software\\microsoft\\windows\\currentversion\\explorer\\kindmap",
            "software\\microsoft\\windows\\currentversion\\group policy",
            "software\\microsoft\\windows\\currentversion\\policies",
            "software\\microsoft\\windows\\currentversion\\previewhandlers",
            "software\\microsoft\\windows\\currentversion\\setup",
            "software\\microsoft\\windows\\currentversion\\telephony\\locations",
        ];
        if SHARED.iter().any(|prefix| below(path, prefix)) {
            return 0;
        }
        if let Some(nt) = registry_suffix(path, "software\\microsoft\\windows nt\\currentversion") {
            if [
                "console",
                "fontdpi",
                "fontlink",
                "fontmapper",
                "fonts",
                "fontsubstitutes",
                "gre_initialize",
                "image file execution options",
                "language pack",
                "networkcards",
                "perflib",
                "ports",
                "print",
                "profilelist",
                "time zones",
            ]
            .iter()
            .any(|x| below(nt, x))
            {
                return 0;
            }
        }
        return view;
    }
    0
}
fn requested_view(mask: u32, fallback: u8) -> Result<u8, u32> {
    match mask & 0x300 {
        0 => Ok(fallback),
        0x100 => Ok(64),
        0x200 => Ok(32),
        _ => Err(INVALID),
    }
}
fn rights(mask: u32) -> Result<u32, u32> {
    // MAXIMUM_ALLOWED and generic rights are normalized to this private model.
    if mask & !(ALL | 0x300 | 0x0200_0000 | 0xf000_0000) != 0 {
        return Err(DENIED);
    }
    let mut r = mask & ALL;
    if mask & 0x1200_0000 != 0 {
        r |= ALL
    }
    if mask & 0x8000_0000 != 0 {
        r |= 0x20019
    }
    if mask & 0x4000_0000 != 0 {
        r |= 0x20006
    }
    if mask & 0x2000_0000 != 0 {
        r |= 0x20019
    }
    Ok(r)
}
fn optional_name(image: &mut GuestImage, p: u64, wide: bool) -> Result<String, u32> {
    let s = if p == 0 {
        String::new()
    } else {
        string(&mut image.memory, p, wide)?
    };
    if s.encode_utf16().count() > 16383 {
        return Err(INVALID);
    }
    Ok(s)
}
fn path(image: &mut GuestImage, p: u64, wide: bool) -> Result<String, u32> {
    let s = if p == 0 {
        String::new()
    } else {
        string(&mut image.memory, p, wide)?
    };
    if s.starts_with('\\')
        || s.ends_with('\\')
        || s.contains("\\\\")
        || s.split('\\').any(|x| x.encode_utf16().count() > 255)
    {
        return Err(161);
    }
    Ok(s)
}
fn joined(base: &str, part: &str) -> Result<String, u32> {
    let mut p = base.to_string();
    if !part.is_empty() {
        if !p.is_empty() {
            p.push('\\')
        }
        p.push_str(part)
    }
    if p.len() > 32768 || p.split('\\').count() > 512 {
        return Err(161);
    }
    Ok(p)
}
fn check_output(image: &mut GuestImage, p: u64, n: usize) -> Result<(), u32> {
    if p == 0 || !image.memory.probe_write(p, n) {
        Err(NOACCESS)
    } else {
        Ok(())
    }
}
fn count(s: &str, wide: bool) -> Result<usize, u32> {
    if wide {
        Ok(s.encode_utf16().count())
    } else if s.is_ascii() {
        Ok(s.len())
    } else {
        Err(1113)
    }
}
fn string_kind(k: u32) -> bool {
    matches!(k, 1 | 2 | 7)
}
fn store_data(data: Vec<u8>, kind: u32, wide: bool) -> Result<Vec<u8>, u32> {
    if !string_kind(kind) {
        return Ok(data);
    }
    if wide {
        if data.len() % 2 != 0 {
            return Err(INVALID);
        }
        return Ok(data);
    }
    if !data.is_ascii() {
        return Err(1113);
    }
    Ok(data
        .into_iter()
        .flat_map(|x| (x as u16).to_le_bytes())
        .collect())
}
fn load_data(v: &Value, wide: bool) -> Result<Vec<u8>, u32> {
    if !string_kind(v.kind) || wide {
        return Ok(v.data.clone());
    }
    let mut b = Vec::with_capacity(v.data.len() / 2);
    for c in v.data.chunks_exact(2) {
        let x = u16::from_le_bytes([c[0], c[1]]);
        if x > 127 {
            return Err(1113);
        }
        b.push(x as u8)
    }
    Ok(b)
}
fn output_value(
    image: &mut GuestImage,
    v: &Value,
    wide: bool,
    typ: u64,
    data: u64,
    size: u64,
    get: bool,
    flags: u32,
) -> Result<u64, u32> {
    if data != 0 && size == 0 {
        return Err(INVALID);
    }
    let capacity = if size != 0 {
        word(&mut image.memory, size, 4)? as usize
    } else {
        0
    };
    let mut b = load_data(v, wide)?;
    let kind = v.kind;
    if get {
        let filter = flags & 0xffff;
        let bit = match kind {
            0 => 1,
            1 => 2,
            2 => 4,
            3 => 8,
            4 => 16,
            7 => 32,
            11 => 64,
            _ => 0,
        };
        if filter != 0 && filter != 0xffff && filter & bit == 0 {
            return Err(1630);
        }
        if (filter == 0x18 && b.len() != 4) || (filter == 0x48 && b.len() != 8) {
            return Err(13);
        }
        if kind == 2 && flags & 0x1000_0000 == 0 {
            // No host environment is ever substituted. Expansion is not yet
            // backed by a guest environment provider; fail explicitly.
            return Err(UNSUPPORTED);
        }
        if string_kind(kind) {
            let unit = if wide { 2 } else { 1 };
            let needed = if kind == 7 { 2 } else { 1 };
            let trailing = b
                .chunks_exact(unit)
                .rev()
                .take_while(|c| c.iter().all(|x| *x == 0))
                .count();
            for _ in trailing..needed {
                b.extend(core::iter::repeat_n(0, unit))
            }
        }
    }
    if typ != 0 {
        put(&mut image.memory, typ, kind as u64, 4)?
    }
    if size != 0 {
        put(&mut image.memory, size, b.len() as u64, 4)?
    }
    if data != 0 {
        if capacity < b.len() {
            return Err(MORE);
        }
        if !b.is_empty() && !image.memory.write_virt(data, &b) {
            return Err(NOACCESS);
        }
    }
    Ok(0)
}
fn output_name(
    image: &mut GuestImage,
    s: &str,
    wide: bool,
    p: u64,
    size: u64,
    required: bool,
) -> Result<(), u32> {
    if size == 0 {
        return if p == 0 && !required {
            Ok(())
        } else {
            Err(INVALID)
        };
    }
    let cap = word(&mut image.memory, size, 4)? as usize;
    let n = count(s, wide)?;
    put(&mut image.memory, size, n as u64, 4)?;
    if p == 0 {
        return if required { Err(INVALID) } else { Ok(()) };
    }
    if cap <= n {
        return Err(MORE);
    }
    write_string(&mut image.memory, p, s, wide)?;
    Ok(())
}
fn execute(image: &mut GuestImage, name: &str, a: &[u64]) -> Result<u64, u32> {
    let wide = name.ends_with('W');
    let op = name
        .strip_suffix('W')
        .or_else(|| name.strip_suffix('A'))
        .unwrap_or(name);
    let default = if image.thread.context.mode == DecodeMode::X64 {
        64
    } else {
        32
    };
    let width = if default == 64 { 8 } else { 4 };
    let arg = |i: usize| a.get(i).copied().unwrap_or(0);
    let h = arg(0);
    match op {
        "RegOpenCurrentUser" => {
            let mask = arg(0) as u32;
            let output = arg(1);
            check_output(image, output, width)?;
            let rights = rights(mask)?;
            let view = requested_view(mask, default)?;
            let registry = &mut image.win32.advapi.registry;
            let root = registry.find(1, "", view).ok_or(NOT_FOUND)?;
            let handle = registry.handle(root, view, rights)?;
            put(&mut image.memory, output, handle, width)?;
            Ok(0)
        }
        "RegCreateKey" | "RegCreateKeyEx" | "RegOpenKey" | "RegOpenKeyEx" => {
            let create = op.starts_with("RegCreate");
            let ex = op.ends_with("Ex");
            let sub = path(image, arg(1), wide)?;
            if create && arg(1) == 0 {
                return Err(INVALID);
            }
            let output = if ex {
                if create {
                    arg(7)
                } else {
                    arg(4)
                }
            } else {
                arg(2)
            };
            check_output(image, output, width)?;
            let disposition = if create && ex { arg(8) } else { 0 };
            if disposition != 0 {
                check_output(image, disposition, 4)?
            }
            let mask = if ex {
                if create {
                    arg(5) as u32
                } else {
                    arg(3) as u32
                }
            } else {
                ALL
            };
            let r = rights(mask)?;
            let mut l = image.win32.advapi.registry.locate(h, default, 0)?;
            l.view = requested_view(mask, l.view)?;
            image.win32.advapi.registry.check_access(l.root, r)?;
            let class = if create && ex && arg(3) != 0 {
                string(&mut image.memory, arg(3), wide)?
            } else {
                String::new()
            };
            if class.encode_utf16().count() > 255 {
                return Err(INVALID);
            }
            if ex {
                if arg(2) != 0 {
                    return Err(INVALID);
                }
                if create {
                    if arg(4) & !1 != 0 || arg(6) != 0 {
                        return Err(UNSUPPORTED);
                    }
                }
            }
            let (id, created) = if create {
                if image.win32.advapi.registry.handles.len() >= MAX_HANDLES {
                    return Err(8);
                }
                image.win32.advapi.registry.ensure_path_with_options(
                    &l,
                    &sub,
                    &class,
                    ex && arg(4) as u32 == 1,
                )?
            } else {
                let target = joined(&l.path, &sub)?;
                (
                    image
                        .win32
                        .advapi
                        .registry
                        .find(l.root, &target, l.view)
                        .ok_or(NOT_FOUND)?,
                    false,
                )
            };
            let handle = if !create && sub.is_empty() && predefined(h).is_some() {
                h
            } else {
                image.win32.advapi.registry.handle(id, l.view, r)?
            };
            put(&mut image.memory, output, handle, width)?;
            if disposition != 0 {
                put(
                    &mut image.memory,
                    disposition,
                    if created { 1 } else { 2 },
                    4,
                )?
            }
            Ok(0)
        }
        "RegEnumKey" => {
            let l = image.win32.advapi.registry.locate(h, default, ENUM)?;
            let children = image.win32.advapi.registry.children(&l);
            let id = *children.get(arg(1) as u32 as usize).ok_or(NO_MORE)?;
            let name = image.win32.advapi.registry.store.keys[id]
                .path
                .rsplit('\\')
                .next()
                .unwrap_or("")
                .to_string();
            if arg(2) == 0 {
                return Err(INVALID);
            }
            if (arg(3) as u32 as usize) <= count(&name, wide)? {
                return Err(MORE);
            }
            write_string(&mut image.memory, arg(2), &name, wide)?;
            Ok(0)
        }
        "RegQueryValue" => {
            let mut l = image.win32.advapi.registry.locate(h, default, QUERY)?;
            let sub = path(image, arg(1), wide)?;
            if !sub.is_empty() {
                let target = joined(&l.path, &sub)?;
                l.key = image
                    .win32
                    .advapi
                    .registry
                    .find(l.root, &target, l.view)
                    .ok_or(NOT_FOUND)?;
            }
            let v = image.win32.advapi.registry.store.keys[l.key]
                .values
                .iter()
                .find(|v| v.name.is_empty())
                .cloned()
                .unwrap_or(Value {
                    name: String::new(),
                    kind: 1,
                    data: vec![0, 0],
                });
            if v.kind != 1 {
                return Err(13);
            }
            output_value(image, &v, wide, 0, arg(2), arg(3), false, 0)
        }
        "RegSetValue" => {
            let l = image.win32.advapi.registry.locate(h, default, SET)?;
            if arg(2) as u32 != 1 || arg(3) == 0 {
                return Err(INVALID);
            }
            let sub = path(image, arg(1), wide)?;
            // Legacy cbData is explicitly ignored: the NUL-terminated string
            // determines the complete data including its terminator.
            let text = string(&mut image.memory, arg(3), wide)?;
            let data: Vec<u8> = text
                .encode_utf16()
                .chain(core::iter::once(0))
                .flat_map(u16::to_le_bytes)
                .collect();
            let (key, _) = image.win32.advapi.registry.ensure_path(&l, &sub, "")?;
            image
                .win32
                .advapi
                .registry
                .set_value(key, String::new(), 1, data)?;
            Ok(0)
        }
        "RegQueryMultipleValues" => {
            let l = image.win32.advapi.registry.locate(h, default, QUERY)?;
            let number = arg(2) as u32 as usize;
            let stride = if width == 8 { 32usize } else { 16usize };
            let pointer_offset = if width == 8 { 16u64 } else { 8u64 };
            let type_offset = if width == 8 { 24u64 } else { 12u64 };
            if number == 0 || arg(1) == 0 || arg(4) == 0 {
                return Err(INVALID);
            }
            let list_bytes = number.checked_mul(stride).ok_or(8u32)?;
            if list_bytes > MAX_DATA {
                return Err(8);
            }
            // Stage names, payloads and ABI metadata before publishing anything.
            // A missing value or inaccessible output cannot partially update
            // this process-private snapshot's VALENT array or value buffer.
            check_output(image, arg(1), list_bytes)?;
            check_output(image, arg(4), 4)?;
            let capacity = word(&mut image.memory, arg(4), 4)? as usize;
            if arg(3) == 0 && capacity != 0 {
                return Err(INVALID);
            }
            let mut values = Vec::new();
            let mut total = 0usize;
            for i in 0..number {
                let entry = arg(1).checked_add((i * stride) as u64).ok_or(NOACCESS)?;
                let namep = word(&mut image.memory, entry, width)?;
                let value_name = optional_name(image, namep, wide)?;
                let value = image.win32.advapi.registry.store.keys[l.key]
                    .values
                    .iter()
                    .find(|v| equal(&v.name, &value_name))
                    .cloned()
                    .ok_or(NOT_FOUND)?;
                let data = load_data(&value, wide)?;
                let offset = total;
                total = total.checked_add(data.len()).ok_or(8u32)?;
                if list_bytes + total > MAX_DATA {
                    return Err(8);
                }
                values.push((entry, value.kind, offset, data));
            }
            if arg(3) == 0 || capacity < total {
                put(&mut image.memory, arg(4), total as u64, 4)?;
                return Err(MORE);
            }
            if total != 0 {
                check_output(image, arg(3), total)?;
            }
            // Ensure all output pointers fit the guest ABI before any writes.
            for (_, _, offset, _) in &values {
                let valuep = arg(3).checked_add(*offset as u64).ok_or(NOACCESS)?;
                if width == 4 && valuep > u32::MAX as u64 {
                    return Err(NOACCESS);
                }
            }
            let mut bytes = Vec::with_capacity(total);
            for (_, _, _, data) in &values {
                bytes.extend_from_slice(data);
            }
            if total != 0 && !image.memory.write_virt(arg(3), &bytes) {
                return Err(NOACCESS);
            }
            for (entry, kind, offset, data) in values {
                put(
                    &mut image.memory,
                    entry + width as u64,
                    data.len() as u64,
                    4,
                )?;
                put(
                    &mut image.memory,
                    entry + pointer_offset,
                    arg(3) + offset as u64,
                    width,
                )?;
                put(&mut image.memory, entry + type_offset, kind as u64, 4)?;
            }
            put(&mut image.memory, arg(4), total as u64, 4)?;
            Ok(0)
        }
        "RegCloseKey" => {
            if predefined(h).is_some() {
                return Ok(0);
            }
            let s = &mut image.win32.advapi.registry;
            let i = s
                .handles
                .iter()
                .position(|x| x.value == h)
                .ok_or(BAD_HANDLE)?;
            s.handles.remove(i);
            for pending in s.notifications.iter().filter(|pending| pending.handle == h) {
                pending.ready.store(true, Ordering::Release);
            }
            Ok(0)
        }
        "RegSetKeyValue" => {
            let l = image.win32.advapi.registry.locate(h, default, SET)?;
            let sub = path(image, arg(1), wide)?;
            let value_name = optional_name(image, arg(2), wide)?;
            let kind = arg(3) as u32;
            let n = arg(5) as u32 as usize;
            if n > MAX_DATA || arg(4) == 0 && n != 0 {
                return Err(INVALID);
            }
            // Validate and copy every input before creating any missing key.
            let data = if n == 0 {
                Vec::new()
            } else {
                read(&mut image.memory, arg(4), n)?
            };
            let data = store_data(data, kind, wide)?;
            if data.len() > MAX_DATA {
                return Err(8);
            }
            let mut staged = image.win32.advapi.registry.clone();
            let (key, _) = staged.ensure_path(&l, &sub, "")?;
            staged.set_value(key, value_name, kind, data)?;
            image.win32.advapi.registry = staged;
            Ok(0)
        }
        "RegDeleteKeyValue" => {
            let mut l = image.win32.advapi.registry.locate(h, default, SET)?;
            let sub = path(image, arg(1), wide)?;
            let value_name = optional_name(image, arg(2), wide)?;
            if !sub.is_empty() {
                let target = joined(&l.path, &sub)?;
                l.key = image
                    .win32
                    .advapi
                    .registry
                    .find(l.root, &target, l.view)
                    .ok_or(NOT_FOUND)?;
            }
            let s = &mut image.win32.advapi.registry;
            let i = s.store.keys[l.key]
                .values
                .iter()
                .position(|v| equal(&v.name, &value_name))
                .ok_or(NOT_FOUND)?;
            s.delete_value(l.key, i)?;
            Ok(0)
        }
        "RegCopyTree" => {
            let mut source = image.win32.advapi.registry.locate(h, default, 0x20019)?;
            let sub = path(image, arg(1), wide)?;
            let destination = image.win32.advapi.registry.locate(arg(2), default, 4)?;
            if !sub.is_empty() {
                source.path = joined(&source.path, &sub)?;
                source.key = image
                    .win32
                    .advapi
                    .registry
                    .find(source.root, &source.path, source.view)
                    .ok_or(NOT_FOUND)?;
            }
            if source.key == destination.key {
                return Ok(0);
            }
            let s = &image.win32.advapi.registry;
            if source.root == destination.root
                && (source.path.is_empty()
                    || destination
                        .path
                        .split('\\')
                        .zip(source.path.split('\\'))
                        .all(|(destination, source)| equal(destination, source))
                        && destination.path.split('\\').count() > source.path.split('\\').count())
                && s.find(source.root, &destination.path, source.view) == Some(destination.key)
            {
                return Err(INVALID);
            }
            // Enumerate the complete source view before mutating the destination.
            // This also makes copying into an ancestor finite and independent
            // of the new entries created while the snapshot is merged.
            let mut pending = vec![(source.clone(), String::new())];
            let mut snapshot = Vec::new();
            while let Some((location, relative)) = pending.pop() {
                let key = &s.store.keys[location.key];
                snapshot.push((relative.clone(), key.class.clone(), key.values.clone()));
                for id in s.children(&location) {
                    let child = &s.store.keys[id];
                    let component = child.path.rsplit('\\').next().unwrap_or("");
                    let rel = joined(&relative, component)?;
                    pending.push((
                        Location {
                            path: child.path.clone(),
                            key: id,
                            ..location.clone()
                        },
                        rel,
                    ));
                }
            }
            let mut staged = s.clone();
            for (relative, class, values) in snapshot {
                // Build one component at a time; a tree may exceed the 32-level
                // limit of a single RegCreateKeyEx path without being invalid.
                let mut cursor = destination.clone();
                let parts: Vec<&str> = relative.split('\\').filter(|x| !x.is_empty()).collect();
                for (index, part) in parts.iter().enumerate() {
                    let last = index + 1 == parts.len();
                    let (id, _) =
                        staged.ensure_path(&cursor, part, if last { &class } else { "" })?;
                    cursor.path = joined(&cursor.path, part)?;
                    cursor.key = id;
                }
                for value in values {
                    staged.set_value(cursor.key, value.name, value.kind, value.data)?;
                }
            }
            image.win32.advapi.registry = staged;
            Ok(0)
        }
        "RegSetValueEx" => {
            if arg(2) != 0 {
                return Err(INVALID);
            }
            let l = image.win32.advapi.registry.locate(h, default, SET)?;
            let name = optional_name(image, arg(1), wide)?;
            let n = usize::try_from(arg(5)).map_err(|_| INVALID)?;
            if n > MAX_DATA || arg(4) == 0 && n != 0 {
                return Err(INVALID);
            }
            let data = if n == 0 {
                Vec::new()
            } else {
                read(&mut image.memory, arg(4), n)?
            };
            let data = store_data(data, arg(3) as u32, wide)?;
            if data.len() > MAX_DATA {
                return Err(8);
            }
            image
                .win32
                .advapi
                .registry
                .set_value(l.key, name, arg(3) as u32, data)?;
            Ok(0)
        }
        "RegQueryValueEx" | "RegGetValue" => {
            let get = op == "RegGetValue";
            let mut l = image.win32.advapi.registry.locate(h, default, QUERY)?;
            let (namep, flags, typ, data, size) = if get {
                let flags = arg(3) as u32;
                if flags & !0x3003_ffff != 0 {
                    return Err(INVALID);
                }
                l.view = requested_view((flags >> 8) & 0x300, l.view)?;
                let sub = path(image, arg(1), wide)?;
                if !sub.is_empty() {
                    let p = joined(&l.path, &sub)?;
                    l.key = image
                        .win32
                        .advapi
                        .registry
                        .find(l.root, &p, l.view)
                        .ok_or(NOT_FOUND)?;
                }
                (arg(2), flags, arg(4), arg(5), arg(6))
            } else {
                if arg(2) != 0 {
                    return Err(INVALID);
                }
                (arg(1), 0, arg(3), arg(4), arg(5))
            };
            let name = optional_name(image, namep, wide)?;
            let v = image.win32.advapi.registry.store.keys[l.key]
                .values
                .iter()
                .find(|v| equal(&v.name, &name))
                .cloned()
                .ok_or(NOT_FOUND)?;
            output_value(image, &v, wide, typ, data, size, get, flags)
        }
        "RegDeleteValue" => {
            let l = image.win32.advapi.registry.locate(h, default, SET)?;
            let name = optional_name(image, arg(1), wide)?;
            let s = &mut image.win32.advapi.registry;
            let i = s.store.keys[l.key]
                .values
                .iter()
                .position(|v| equal(&v.name, &name))
                .ok_or(NOT_FOUND)?;
            s.delete_value(l.key, i)?;
            Ok(0)
        }
        "RegDeleteKey" | "RegDeleteKeyEx" | "RegDeleteTree" => {
            let tree = op == "RegDeleteTree";
            let need = if tree { DELETE | ENUM | QUERY } else { 0 };
            let mut l = image.win32.advapi.registry.locate(h, default, need)?;
            image.win32.advapi.registry.check_access(l.root, DELETE)?;
            if op == "RegDeleteKeyEx" {
                if arg(3) != 0 || arg(2) & !0x300 != 0 {
                    return Err(INVALID);
                }
                l.view = requested_view(arg(2) as u32, l.view)?;
            }
            let sub = path(image, arg(1), wide)?;
            if !tree && (arg(1) == 0 || sub.is_empty()) {
                return Err(INVALID);
            }
            let target = joined(&l.path, &sub)?;
            let id = image
                .win32
                .advapi
                .registry
                .find(l.root, &target, l.view)
                .ok_or(NOT_FOUND)?;
            let dest = Location {
                path: target.clone(),
                key: id,
                ..l.clone()
            };
            if tree {
                if !image.win32.advapi.registry.store.keys[id].values.is_empty()
                    && l.rights & SET == 0
                {
                    return Err(DENIED);
                }
                let s = &mut image.win32.advapi.registry;
                s.remove_subkeys(&dest);
                if !sub.is_empty() {
                    s.remove(id)
                } else {
                    while let Some(index) = s.store.keys[id].values.len().checked_sub(1) {
                        s.delete_value(id, index)?;
                    }
                }
            } else {
                if !image.win32.advapi.registry.children(&dest).is_empty() {
                    return Err(DENIED);
                }
                image.win32.advapi.registry.remove(id)
            }
            Ok(0)
        }
        "RegEnumKeyEx" => {
            if arg(4) != 0 {
                return Err(INVALID);
            }
            let l = image.win32.advapi.registry.locate(h, default, ENUM)?;
            let list = image.win32.advapi.registry.children(&l);
            let id = *list
                .get(usize::try_from(arg(1)).map_err(|_| NO_MORE)?)
                .ok_or(NO_MORE)?;
            let key = &image.win32.advapi.registry.store.keys[id];
            let name = key.path.rsplit('\\').next().unwrap_or("").to_string();
            let class = key.class.clone();
            // Probe capacities before writing either string.
            let n = count(&name, wide)?;
            let c = count(&class, wide)?;
            if arg(3) == 0 || arg(2) == 0 || arg(5) != 0 && arg(6) == 0 {
                return Err(INVALID);
            }
            let nc = word(&mut image.memory, arg(3), 4)? as usize;
            let cc = if arg(6) != 0 {
                word(&mut image.memory, arg(6), 4)? as usize
            } else {
                0
            };
            if nc <= n || arg(5) != 0 && cc <= c {
                put(&mut image.memory, arg(3), n as u64, 4)?;
                if arg(6) != 0 {
                    put(&mut image.memory, arg(6), c as u64, 4)?
                }
                return Err(MORE);
            }
            output_name(image, &name, wide, arg(2), arg(3), true)?;
            output_name(image, &class, wide, arg(5), arg(6), false)?;
            if arg(7) != 0 {
                put(&mut image.memory, arg(7), 0, 8)?
            }
            Ok(0)
        }
        "RegEnumValue" => {
            if arg(4) != 0 {
                return Err(INVALID);
            }
            let l = image.win32.advapi.registry.locate(h, default, QUERY)?;
            let v = image.win32.advapi.registry.store.keys[l.key]
                .values
                .get(usize::try_from(arg(1)).map_err(|_| NO_MORE)?)
                .cloned()
                .ok_or(NO_MORE)?;
            output_name(image, &v.name, wide, arg(2), arg(3), true)?;
            output_value(image, &v, wide, arg(5), arg(6), arg(7), false, 0)
        }
        "RegQueryInfoKey" => {
            if arg(3) != 0 {
                return Err(INVALID);
            }
            let l = image.win32.advapi.registry.locate(h, default, QUERY)?;
            // No ACL provider exists; do not invent a descriptor length.
            if arg(10) != 0 {
                return Err(UNSUPPORTED);
            }
            let s = &image.win32.advapi.registry;
            let key = &s.store.keys[l.key];
            let children = s.children(&l);
            let stats = [
                children.len(),
                children
                    .iter()
                    .map(|i| {
                        s.store.keys[*i]
                            .path
                            .rsplit('\\')
                            .next()
                            .unwrap_or("")
                            .encode_utf16()
                            .count()
                    })
                    .max()
                    .unwrap_or(0),
                children
                    .iter()
                    .map(|i| s.store.keys[*i].class.encode_utf16().count())
                    .max()
                    .unwrap_or(0),
                key.values.len(),
                key.values
                    .iter()
                    .map(|v| v.name.encode_utf16().count())
                    .max()
                    .unwrap_or(0),
                key.values.iter().map(|v| v.data.len()).max().unwrap_or(0),
            ];
            let class = key.class.clone();
            for (i, n) in stats.iter().enumerate() {
                if arg(4 + i) != 0 {
                    put(&mut image.memory, arg(4 + i), *n as u64, 4)?
                }
            }
            if arg(11) != 0 {
                put(&mut image.memory, arg(11), 0, 8)?
            }
            output_name(image, &class, wide, arg(1), arg(2), false)?;
            Ok(0)
        }
        "RegFlushKey" => {
            let l = image.win32.advapi.registry.locate(h, default, QUERY)?;
            match l.root {
                1 => Ok(1), // Translated to ERROR_SUCCESS after the user hive is flushed.
                2 if l.path.is_empty() || below(&l.path, "Software") => Ok(0),
                _ => Err(120),
            }
        }
        _ => Err(120),
    }
}
pub(in super::super) fn notify(
    image: &mut GuestImage,
    args: &[u64],
    services: &mut dyn GuestServices,
) -> Result<u64, ApiError> {
    let filter = args[2] as u32;
    let event = (args[4] as u32 != 0).then_some(args[3]);
    let result = (|| {
        if filter == 0 || filter & !0xf != 0 {
            return Err(INVALID);
        }
        let default = if image.thread.context.mode == DecodeMode::X64 {
            64
        } else {
            32
        };
        let thread = image.thread_id();
        let ready = Arc::new(AtomicBool::new(false));
        let registered = with_store(image, services, |image| {
            let state = &mut image.win32.advapi.registry;
            let key = state.locate(args[0], default, NOTIFY)?;
            state
                .store
                .subscriptions
                .retain(|watch| watch.ready.strong_count() != 0);
            if state.store.subscriptions.len() >= MAX_HANDLES
                || state.notifications.len() >= MAX_HANDLES
            {
                return Err(8);
            }
            if state.notifications.iter().any(|pending| {
                pending.handle == args[0]
                    && pending.thread == thread
                    && !pending.ready.load(Ordering::Acquire)
            }) {
                return Err(INVALID);
            }
            state.store.subscriptions.push(Subscription {
                key: key.key,
                view: key.view,
                subtree: args[1] as u32 != 0,
                filter,
                ready: Arc::downgrade(&ready),
            });
            Ok(())
        })?;
        registered?;
        if let Some(event) = event {
            if sync::is_wait_handle(event) {
                *sync::local_event(&mut image.win32.sync, event)? = false;
            } else {
                services.change_event(event, false).map_err(status_error)?;
            }
        }
        image
            .win32
            .advapi
            .registry
            .notifications
            .push(PendingNotification {
                handle: args[0],
                thread,
                event,
                ready: ready.clone(),
            });
        Ok(ready)
    })();
    match result {
        Err(error) => Ok(u64::from(error)),
        Ok(ready) if event.is_none() => Err(ApiError::Pending(Wait::lock(Target::Registry(ready)))),
        Ok(_) => Ok(0),
    }
}

pub(in super::super) fn poll_notifications(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
) {
    let sync = &mut image.win32.sync;
    image.win32.advapi.registry.notifications.retain(|pending| {
        let ready = pending.ready.load(Ordering::Acquire);
        if let Some(event) = pending.event {
            if sync::is_wait_handle(event) {
                if let Ok(signaled) = sync::local_event(sync, event) {
                    if !ready {
                        return true;
                    }
                    *signaled = true;
                }
            } else if ready {
                let _ = services.change_event(event, true);
            } else if services.validate_wait_event(event).is_ok() {
                return true;
            }
        } else if !ready {
            return true;
        }
        false
    });
}

pub(in super::super) fn cancel_thread_notifications(image: &mut GuestImage) {
    let thread = image.thread_id();
    for pending in image
        .win32
        .advapi
        .registry
        .notifications
        .iter()
        .filter(|pending| pending.thread == thread)
    {
        pending.ready.store(true, Ordering::Release);
    }
}

/// All Reg* APIs return LSTATUS directly, including pointer/permission errors.
/// In particular an error is never propagated to the BOOL/LastError gateway.
pub fn invoke(
    image: &mut GuestImage,
    name: &str,
    a: &[u64],
    services: &mut dyn GuestServices,
) -> Option<Result<u64, u32>> {
    if !name.starts_with("Reg") || name.starts_with("Register") {
        return None;
    }
    if matches!(name, "RegCreateKeyTransactedA" | "RegCreateKeyTransactedW") {
        // The guest cannot issue a transaction handle. Routing this to
        // RegCreateKeyEx would leave writes behind after a failed commit.
        const ERROR_INVALID_TRANSACTION: u64 = 6700;
        return Some(Ok(ERROR_INVALID_TRANSACTION));
    }
    let zero = name.starts_with("RegGetValue") && a.get(3).copied().unwrap_or(0) & 0x2000_0000 != 0;
    let buffer = a.get(5).copied().unwrap_or(0);
    let capacity = if zero && buffer != 0 {
        a.get(6)
            .and_then(|p| word(&mut image.memory, *p, 4).ok())
            .filter(|n| *n <= MAX_DATA as u64)
    } else {
        None
    };
    let mut execute = |image: &mut GuestImage| {
        let result = with_store(image, services, |image| execute(image, name, a))??;
        if name == "RegFlushKey" {
            if result == 1 {
                services.flush_registry_user()?;
            } else {
                services.flush_registry_software()?;
            }
            return Ok(0);
        }
        Ok(result)
    };
    let result = if zero && buffer != 0 {
        match a.get(6).copied().filter(|p| *p != 0) {
            Some(p) => match word(&mut image.memory, p, 4) {
                Ok(n) if n <= MAX_DATA as u64 => execute(image),
                Ok(_) => Err(INVALID),
                Err(e) => Err(e),
            },
            None => Err(INVALID),
        }
    } else {
        execute(image)
    };
    if result.is_err() && zero {
        if let Some(n) = capacity {
            let zeros = vec![0; n as usize];
            if !image.memory.write_virt(buffer, &zeros) {
                return Some(Ok(NOACCESS as u64));
            }
        }
    }
    Some(Ok(result.unwrap_or_else(|e| e as u64)))
}
