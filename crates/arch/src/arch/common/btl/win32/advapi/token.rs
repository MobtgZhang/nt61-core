use super::super::{error, put, status_error, string, word, GuestImage};
use crate::arch::common::btl::{
    ir::DecodeMode,
    memory::GuestMemory,
    nt61::{GuestServices, LogonToken},
};
use alloc::vec::Vec;

const HANDLE_BASE: u64 = 0x7200_0000;
const HANDLE_END: u64 = 0x7300_0000;
const MAX_HANDLES: usize = 4096;
const TOKEN_ASSIGN_PRIMARY: u32 = 0x0001;
const TOKEN_DUPLICATE: u32 = 0x0002;
const TOKEN_IMPERSONATE: u32 = 0x0004;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
const READ_CONTROL: u32 = 0x0002_0000;
const GENERIC_READ: u32 = 0x8000_0000;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const INVALID_HANDLE: u32 = 6;
const ACCESS_DENIED: u32 = 5;
const NOT_ENOUGH_MEMORY: u32 = 8;
const NOT_SUPPORTED: u32 = 50;
const INVALID_PARAMETER: u32 = 87;
const INSUFFICIENT_BUFFER: u32 = 122;
const NOT_ALL_ASSIGNED: u32 = 1300;
const NO_TOKEN: u32 = 1008;
const PRIVILEGE_NOT_HELD: u32 = 1314;
const NO_IMPERSONATION_TOKEN: u32 = 1309;
const BAD_IMPERSONATION_LEVEL: u32 = 1346;
const NOACCESS: u32 = 998;
const TOKEN_PRIMARY: u32 = 1;
const TOKEN_IMPERSONATION: u32 = 2;
const TOKEN_USER: u32 = 1;
const TOKEN_OWNER: u32 = 4;
const LOGON32_LOGON_INTERACTIVE: u32 = 2;
const LOGON32_PROVIDER_DEFAULT: u32 = 0;
const LOGON32_PROVIDER_WINNT50: u32 = 3;
const NO_SUCH_DOMAIN: u32 = 1355;
const TOKEN_ELEVATION_TYPE_DEFAULT: u32 = 1;
const CHANGE_NOTIFY_LUID: u64 = 23;
const ENABLED_BY_DEFAULT: u32 = 1;
const ENABLED: u32 = 2;
const REMOVED: u32 = 4;
const PRIVILEGE_ENTRY_SIZE: usize = 12;
const PRIVILEGE_HEADER_SIZE: usize = 4;
const PRIVILEGE_STATE_SIZE: usize = PRIVILEGE_HEADER_SIZE + PRIVILEGE_ENTRY_SIZE;

struct TokenHandle {
    value: u64,
    access: u32,
    impersonation_level: Option<u32>,
    logon: Option<LogonToken>,
    change_notify: Option<u32>,
}

impl TokenHandle {
    fn uses_process_privileges(&self) -> bool {
        self.impersonation_level.is_none() && self.logon.is_none()
    }

    fn change_notify(&self, process: Option<u32>) -> Option<u32> {
        if self.uses_process_privileges() {
            process
        } else {
            self.change_notify
        }
    }
}

pub(in super::super) struct State {
    handles: Vec<TokenHandle>,
    issued: u32,
    change_notify: Option<u32>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            handles: Vec::new(),
            issued: 0,
            change_notify: Some(ENABLED_BY_DEFAULT | ENABLED),
        }
    }
}

impl State {
    fn handle_index(&self, handle: u64, required: u32) -> Result<usize, u32> {
        let index = self
            .handles
            .iter()
            .position(|entry| entry.value == handle)
            .ok_or(INVALID_HANDLE)?;
        if self.handles[index].access & required != required {
            return Err(ACCESS_DENIED);
        }
        Ok(index)
    }

    pub(in super::super) fn check_process_creation_token(&self, handle: u64) -> Result<(), u32> {
        self.handle_index(handle, TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY)?;
        // The BTL token model exposes only SeChangeNotifyPrivilege. Do not
        // launch with the caller's identity in place of a supplied token.
        Err(PRIVILEGE_NOT_HELD)
    }

    pub(in super::super) fn close(&mut self, handle: u64) -> Option<bool> {
        if !(HANDLE_BASE..HANDLE_END).contains(&handle) {
            return None;
        }
        let index = self.handles.iter().position(|entry| entry.value == handle);
        Some(index.is_some_and(|index| {
            self.handles.swap_remove(index);
            true
        }))
    }
}

fn open(image: &mut GuestImage, process: u64, access: u32, output: u64) -> Result<u64, u32> {
    let current = match image.thread.context.mode {
        DecodeMode::X86 => u64::from(u32::MAX),
        DecodeMode::X64 => u64::MAX,
    };
    if process != current {
        return Err(INVALID_HANDLE);
    }
    let generic_read_access = TOKEN_QUERY | READ_CONTROL;
    let allowed =
        generic_read_access | TOKEN_ADJUST_PRIVILEGES | TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE;
    let requested = if access & GENERIC_READ != 0 {
        (access & !GENERIC_READ) | generic_read_access
    } else {
        access
    };
    if requested & !(allowed | MAXIMUM_ALLOWED) != 0 {
        return Err(ACCESS_DENIED);
    }
    let granted = if requested & MAXIMUM_ALLOWED != 0 {
        allowed
    } else {
        requested
    };
    issue_handle(image, output, granted, None, None, None)
}

fn open_thread(image: &mut GuestImage, thread: u64, output: u64) -> Result<u64, u32> {
    let width = if image.thread.context.mode == DecodeMode::X64 {
        8
    } else {
        4
    };
    if output == 0 || !image.memory.probe_write(output, width) {
        return Err(NOACCESS);
    }
    crate::arch::common::btl::pe::threads::check_query_access(image, thread)?;
    // Translated threads never acquire an impersonation token. The
    // process primary token cannot satisfy a thread token request.
    Err(NO_TOKEN)
}

fn issue_handle(
    image: &mut GuestImage,
    output: u64,
    access: u32,
    impersonation_level: Option<u32>,
    logon: Option<LogonToken>,
    change_notify: Option<u32>,
) -> Result<u64, u32> {
    let width = if image.thread.context.mode == DecodeMode::X64 {
        8
    } else {
        4
    };
    if output == 0 || !image.memory.probe_write(output, width) {
        return Err(NOACCESS);
    }
    let state = &mut image.win32.tokens;
    let handle = HANDLE_BASE + u64::from(state.issued) * 4;
    if state.handles.len() >= MAX_HANDLES || handle >= HANDLE_END {
        return Err(NOT_ENOUGH_MEMORY);
    }
    state
        .handles
        .try_reserve(1)
        .map_err(|_| NOT_ENOUGH_MEMORY)?;
    put(&mut image.memory, output, handle, width)?;
    state.handles.push(TokenHandle {
        value: handle,
        access,
        impersonation_level,
        logon,
        change_notify,
    });
    state.issued += 1;
    Ok(1)
}

fn duplicate(image: &mut GuestImage, source: u64, level: u32, output: u64) -> Result<u64, u32> {
    if level > 3 {
        return Err(INVALID_PARAMETER);
    }
    let state = &image.win32.tokens;
    let index = state.handle_index(source, TOKEN_DUPLICATE)?;
    let token = &state.handles[index];
    if token
        .impersonation_level
        .is_some_and(|maximum| level > maximum)
    {
        return Err(BAD_IMPERSONATION_LEVEL);
    }
    let change_notify = token.change_notify(state.change_notify);
    let logon = token.logon.clone();
    issue_handle(
        image,
        output,
        TOKEN_QUERY | TOKEN_IMPERSONATE,
        Some(level),
        logon,
        change_notify,
    )
}

const MAX_PASSWORD_UNITS: usize = 256;

struct Password {
    bytes: [u8; MAX_PASSWORD_UNITS * 3],
    len: usize,
}

impl Password {
    fn read(&mut self, memory: &mut dyn GuestMemory, address: u64) -> Result<(), u32> {
        let mut units = (0..=MAX_PASSWORD_UNITS).map(|offset| {
            let address = address.checked_add(2 * offset as u64).ok_or(NOACCESS)?;
            word(memory, address, 2).map(|value| value as u16)
        });
        while let Some(unit) = units.next().transpose()? {
            if unit == 0 {
                return Ok(());
            }
            let character = if (0xd800..=0xdbff).contains(&unit) {
                let low = units.next().transpose()?.ok_or(INVALID_PARAMETER)?;
                core::char::decode_utf16([unit, low])
                    .next()
                    .unwrap()
                    .map_err(|_| 1113u32)?
            } else {
                char::from_u32(u32::from(unit)).ok_or(1113u32)?
            };
            let end = self.len + character.len_utf8();
            let output = self.bytes.get_mut(self.len..end).ok_or(INVALID_PARAMETER)?;
            character.encode_utf8(output);
            self.len = end;
        }
        Err(INVALID_PARAMETER)
    }
}

impl Drop for Password {
    fn drop(&mut self) {
        for byte in &mut self.bytes {
            // SAFETY: the byte belongs to this live, exclusively borrowed buffer.
            unsafe { core::ptr::write_volatile(byte, 0) };
        }
    }
}

fn logon(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    args: &[u64],
) -> Result<u64, u32> {
    let output = args[5];
    let width = if image.thread.context.mode == DecodeMode::X64 {
        8
    } else {
        4
    };
    if args[0] == 0 || args[2] == 0 {
        return Err(INVALID_PARAMETER);
    }
    if output == 0 || !image.memory.probe_write(output, width) {
        return Err(NOACCESS);
    }
    let provider = args[4] as u32;
    if provider > LOGON32_PROVIDER_WINNT50 {
        return Err(INVALID_PARAMETER);
    }
    if args[3] as u32 != LOGON32_LOGON_INTERACTIVE
        || !matches!(
            provider,
            LOGON32_PROVIDER_DEFAULT | LOGON32_PROVIDER_WINNT50
        )
    {
        return Err(NOT_SUPPORTED);
    }
    let name = string(&mut image.memory, args[0], true)?;
    if args[1] != 0 && !matches!(string(&mut image.memory, args[1], true)?.as_str(), "." | "") {
        return Err(NO_SUCH_DOMAIN);
    }
    if name.is_empty() || name.contains(['\\', '@']) {
        return Err(INVALID_PARAMETER);
    }
    let mut password = Password {
        bytes: [0; MAX_PASSWORD_UNITS * 3],
        len: 0,
    };
    password.read(&mut image.memory, args[2])?;
    let identity = services.logon_local_user(&name, &password.bytes[..password.len])?;
    let access = TOKEN_ASSIGN_PRIMARY
        | TOKEN_DUPLICATE
        | TOKEN_IMPERSONATE
        | TOKEN_QUERY
        | TOKEN_ADJUST_PRIVILEGES
        | READ_CONTROL;
    issue_handle(
        image,
        output,
        access,
        None,
        Some(identity),
        Some(ENABLED_BY_DEFAULT | ENABLED),
    )
}

fn lookup_account_name(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    args: &[u64],
) -> Result<u64, u32> {
    let &[system, name, sid, sid_length, domain, domain_length, use_type, ..] = args else {
        return Err(INVALID_PARAMETER);
    };
    let memory = &mut image.memory;
    if name == 0 || sid_length == 0 || domain_length == 0 || use_type == 0 {
        return Err(INVALID_PARAMETER);
    }
    let sid_capacity = word(memory, sid_length, 4)? as usize;
    let domain_capacity = word(memory, domain_length, 4)? as usize;
    let system = if system == 0 {
        alloc::string::String::new()
    } else {
        string(memory, system, true)?
    };
    let name = string(memory, name, true)?;
    let account = services.lookup_account_name(&system, &name)?;
    let domain_units = account.domain.encode_utf16().count();
    if !memory.probe_write(sid_length, 4) || !memory.probe_write(domain_length, 4) {
        return Err(NOACCESS);
    }
    if sid_capacity < account.bytes.len() || domain_capacity <= domain_units {
        put(memory, sid_length, account.bytes.len() as u64, 4)?;
        put(memory, domain_length, (domain_units + 1) as u64, 4)?;
        return Err(INSUFFICIENT_BUFFER);
    }
    if sid == 0
        || domain == 0
        || !memory.probe_write(sid, account.bytes.len())
        || !memory.probe_write(domain, (domain_units + 1) * 2)
        || !memory.probe_write(use_type, 4)
    {
        return Err(NOACCESS);
    }
    if !memory.write_virt(sid, &account.bytes) {
        return Err(NOACCESS);
    }
    super::super::write_string(memory, domain, account.domain, true)?;
    put(memory, use_type, u64::from(account.use_type), 4)?;
    put(memory, sid_length, account.bytes.len() as u64, 4)?;
    put(memory, domain_length, domain_units as u64, 4)?;
    Ok(1)
}

fn query(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    args: &[u64],
) -> Result<u64, u32> {
    let class = args[1] as u32;
    let state = &image.win32.tokens;
    let index = state.handle_index(args[0], TOKEN_QUERY)?;
    let token = &state.handles[index];
    let impersonation = token.impersonation_level;
    let width = if image.thread.context.mode == DecodeMode::X64 {
        8
    } else {
        4
    };
    let sid_offset = if class == TOKEN_USER {
        width * 2
    } else {
        width
    };
    let mut bytes = [0; 16 + 8 + 15 * 4];
    let size = match class {
        TOKEN_USER | TOKEN_OWNER => {
            // The translated token model uses the account SID as the default
            // owner. It does not model an elevated token's group owner.
            let (sid, attributes) = match &token.logon {
                Some(identity) => identity.token_user(),
                None => services.process_token_user(),
            }
            .map_err(status_error)?;
            let size = sid_offset + sid.len();
            if size > bytes.len() {
                return Err(INVALID_PARAMETER);
            }
            if class == TOKEN_USER {
                bytes[width..width + 4].copy_from_slice(&attributes.to_le_bytes());
            }
            bytes[sid_offset..size].copy_from_slice(&sid);
            size
        }
        3 => {
            let change_notify = token.change_notify(state.change_notify);
            encode_privileges(&mut bytes[..PRIVILEGE_STATE_SIZE], change_notify)
        }
        8 | 9 | 18 | 20 => {
            let value = match class {
                8 if impersonation.is_some() => TOKEN_IMPERSONATION,
                8 => TOKEN_PRIMARY,
                9 => impersonation.ok_or(INVALID_PARAMETER)?,
                18 => TOKEN_ELEVATION_TYPE_DEFAULT,
                _ => 0,
            };
            bytes[..4].copy_from_slice(&value.to_le_bytes());
            4
        }
        1..=28 => return Err(NOT_SUPPORTED),
        _ => return Err(INVALID_PARAMETER),
    };
    let return_length = args[4];
    if return_length == 0 || !image.memory.probe_write(return_length, 4) {
        return Err(NOACCESS);
    }
    if (args[3] as u32) < size as u32 {
        put(&mut image.memory, return_length, size as u64, 4)?;
        return Err(INSUFFICIENT_BUFFER);
    }
    let output = args[2];
    if output == 0 || !image.memory.probe_write(output, size) {
        return Err(NOACCESS);
    }
    if matches!(class, TOKEN_USER | TOKEN_OWNER) {
        let sid = output.checked_add(sid_offset as u64).ok_or(NOACCESS)?;
        if width == 4 && sid > u64::from(u32::MAX) {
            return Err(NOACCESS);
        }
        bytes[..width].copy_from_slice(&sid.to_le_bytes()[..width]);
    }
    if !image.memory.write_virt(output, &bytes[..size]) {
        return Err(NOACCESS);
    }
    put(&mut image.memory, return_length, size as u64, 4)?;
    Ok(1)
}

fn encode_privileges(bytes: &mut [u8], change_notify: Option<u32>) -> usize {
    bytes[..4].copy_from_slice(&u32::from(change_notify.is_some()).to_le_bytes());
    if let Some(attributes) = change_notify {
        bytes[4..12].copy_from_slice(&CHANGE_NOTIFY_LUID.to_le_bytes());
        bytes[12..16].copy_from_slice(&attributes.to_le_bytes());
        PRIVILEGE_STATE_SIZE
    } else {
        PRIVILEGE_HEADER_SIZE
    }
}

fn adjust(image: &mut GuestImage, args: &[u64]) -> Result<u64, u32> {
    let &[handle, disable_all, new_state, buffer_length, previous, return_length, ..] = args else {
        return Err(INVALID_PARAMETER);
    };
    let access = TOKEN_ADJUST_PRIVILEGES | if previous != 0 { TOKEN_QUERY } else { 0 };
    let tokens = &image.win32.tokens;
    let index = tokens.handle_index(handle, access)?;
    let original = tokens.handles[index].change_notify(tokens.change_notify);
    let mut updated = original;
    let mut all_assigned = true;
    if disable_all as u32 != 0 {
        updated = original.map(|attributes| attributes & !ENABLED);
    } else {
        if new_state == 0 {
            return Err(INVALID_PARAMETER);
        }
        let count = word(&mut image.memory, new_state, 4).map_err(|_| NOACCESS)?;
        if count > 4096 {
            return Err(INVALID_PARAMETER);
        }
        let first = new_state
            .checked_add(PRIVILEGE_HEADER_SIZE as u64)
            .ok_or(NOACCESS)?;
        first
            .checked_add(count * PRIVILEGE_ENTRY_SIZE as u64)
            .ok_or(NOACCESS)?;
        let mut bytes = [0; PRIVILEGE_ENTRY_SIZE];
        for index in 0..count {
            let entry = first + index * PRIVILEGE_ENTRY_SIZE as u64;
            if image.memory.read_virt(entry, &mut bytes) != bytes.len() {
                return Err(NOACCESS);
            }
            let luid = u64::from_le_bytes(bytes[..8].try_into().unwrap());
            let attributes = u32::from_le_bytes(bytes[8..].try_into().unwrap());
            if luid != CHANGE_NOTIFY_LUID || updated.is_none() {
                all_assigned = false;
            } else if attributes & REMOVED != 0 {
                updated = None;
            } else {
                updated = updated.map(|old| (old & !ENABLED) | (attributes & ENABLED));
            }
        }
    }
    if previous != 0 {
        let changed = updated.is_some() && updated != original;
        let mut bytes = [0; PRIVILEGE_STATE_SIZE];
        let size = encode_privileges(&mut bytes, if changed { original } else { None });
        if return_length == 0 || !image.memory.probe_write(return_length, 4) {
            return Err(NOACCESS);
        }
        if (buffer_length as u32) < size as u32 {
            put(&mut image.memory, return_length, size as u64, 4)?;
            return Err(INSUFFICIENT_BUFFER);
        }
        if !image.memory.write_virt(previous, &bytes[..size]) {
            return Err(NOACCESS);
        }
        put(&mut image.memory, return_length, size as u64, 4)?;
    }
    let tokens = &mut image.win32.tokens;
    if tokens.handles[index].uses_process_privileges() {
        tokens.change_notify = updated;
    } else {
        tokens.handles[index].change_notify = updated;
    }
    error(image, if all_assigned { 0 } else { NOT_ALL_ASSIGNED });
    Ok(1)
}

fn check_membership(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    args: &[u64],
) -> Result<u64, u32> {
    let handle = args[0];
    let output = args[2];
    if output == 0 || !image.memory.probe_write(output, 4) {
        return Err(NOACCESS);
    }
    let sid = super::security::sid(&mut image.memory, args[1])?;
    let member = if handle != 0 {
        let state = &image.win32.tokens;
        let index = state.handle_index(handle, TOKEN_QUERY)?;
        let token = &state.handles[index];
        if token.impersonation_level.ok_or(NO_IMPERSONATION_TOKEN)? == 0 {
            return Err(BAD_IMPERSONATION_LEVEL);
        }
        token.logon.as_ref().ok_or(NOT_SUPPORTED)?.enabled_sid(&sid)
    } else {
        services
            .effective_token_membership(&sid)
            .map_err(status_error)?
    };
    put(&mut image.memory, output, u64::from(member), 4)?;
    Ok(1)
}

pub(in super::super) fn invoke(
    image: &mut GuestImage,
    name: &str,
    args: &[u64],
    services: &mut dyn GuestServices,
) -> Option<Result<u64, u32>> {
    Some(match name {
        "LogonUserW" => logon(image, services, args),
        "LookupAccountNameW" => lookup_account_name(image, services, args),
        "OpenProcessToken" => open(image, args[0], args[1] as u32, args[2]),
        "OpenThreadToken" => open_thread(image, args[0], args[3]),
        // There is no assigned thread token in the translated token model.
        // When assignment is supported, clear that token here.
        "RevertToSelf" => Ok(1),
        "DuplicateToken" => duplicate(image, args[0], args[1] as u32, args[2]),
        "GetTokenInformation" => query(image, services, args),
        "CheckTokenMembership" => check_membership(image, services, args),
        "AdjustTokenPrivileges" => adjust(image, args),
        _ => return None,
    })
}
