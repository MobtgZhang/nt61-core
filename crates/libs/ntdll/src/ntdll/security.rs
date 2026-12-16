//! ntdll — Security and Token Management (NT 6.1.7601)
//!
//! Security-related Native API functions for Windows 7:
//! - Token operations (nt_open_process_token, nt_open_thread_token)
//! - Privilege management (nt_adjust_privileges_token)
//! - Access checking (nt_access_check, nt_privilege_check)
//! - Security descriptors (nt_query_security_object, nt_set_security_object)
//! - Impersonation (nt_impersonate_thread)
//!
//! Integrates with the kernel security subsystem (se/).
//!
//! References:
//!   * MSDN Library "Windows 7" — Security Functions
//!   * Windows Internals 7th Ed. - Chapter 7 (Security)

use super::file::{alloc_token_handle, free_handle, lookup_handle, HandleKind};
use super::status::{
    STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_NO_TOKEN,
    STATUS_SUCCESS,
};
use super::types::{HANDLE, NTSTATUS};
use alloc::vec::Vec;

use crate::fs::system_volume;
use crate::mm::user_copy::{
    copy_from_user, copy_to_user, probe_user_read, probe_user_write, write_user_object,
};
use crate::se::token::Token;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TOKENTYPE {
    TokenPrimary = 1,
    TokenImpersonation = 2,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenInformationClass {
    TOKENUSER = 1,
    TOKENGROUPS = 2,
    TOKENPRIVILEGES = 3,
    TOKENOWNER = 4,
    TOKENPRIMARYGROUP = 5,
    TOKENDEFAULTDACL = 6,
    TOKENSOURCE = 7,
    TOKENTYPE = 8,
    TOKENIMPERSONATIONLEVEL = 9,
    TOKENSTATISTICS = 10,
    TOKENRESTRICTEDSIDS = 11,
    TOKENSESSIONID = 12,
    TOKENGROUPSANDPRIVILEGES = 13,
    TOKENSESSIONREFERENCE = 14,
    TOKENSANDBOXINERT = 15,
}

pub const SE_PRIVILEGE_ENABLED_BY_DEFAULT: u32 = 0x00000001;
pub const SE_PRIVILEGE_ENABLED: u32 = 0x00000002;
pub const SE_PRIVILEGE_REMOVED: u32 = 0x00000004;
pub const SE_PRIVILEGE_USED_FOR_ACCESS: u32 = 0x80000000;

pub use super::token_privileges::{
    check_privileges_for_caller, nt_adjust_privileges_token, nt_adjust_privileges_token_kernel,
    nt_privilege_check, nt_privilege_check_kernel, LuidAndAttributes, PrivilegeSet,
    TOKEN_PRIVILEGES,
};

pub use super::token_filter::nt_filter_token;
pub use super::token_groups::{nt_adjust_groups_token, SidAndAttributes, TOKEN_GROUPS};

pub use super::access_check::{
    check_access_for_caller, nt_access_check, nt_access_check_kernel, GenericMapping,
    SecurityDescriptor,
};

pub const OWNER_SECURITY_INFORMATION: u32 = 0x00000001;
pub const GROUP_SECURITY_INFORMATION: u32 = 0x00000002;
pub const DACL_SECURITY_INFORMATION: u32 = 0x00000004;
pub const SACL_SECURITY_INFORMATION: u32 = 0x00000008;

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
pub unsafe extern "C" fn nt_open_process_token(
    process_handle: HANDLE,
    desired_access: u32,
    token_handle: *mut HANDLE,
) -> NTSTATUS {
    open_token_to_user(token_handle, || {
        open_process_token(process_handle, desired_access, 0)
    })
}

/// Trusted-kernel entry point for `nt_open_process_token`.
pub fn nt_open_process_token_kernel(
    process_handle: HANDLE,
    desired_access: u32,
    token_handle: &mut HANDLE,
) -> NTSTATUS {
    match open_process_token(process_handle, desired_access, 0) {
        Ok(handle) => {
            *token_handle = handle;
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
pub unsafe extern "C" fn nt_open_thread_token(
    thread_handle: HANDLE,
    desired_access: u32,
    _open_as_self: u8,
    token_handle: *mut HANDLE,
) -> NTSTATUS {
    open_token_to_user(token_handle, || {
        open_thread_token(thread_handle, desired_access, 0)
    })
}

/// Trusted-kernel entry point for `nt_open_thread_token`.
pub fn nt_open_thread_token_kernel(
    thread_handle: HANDLE,
    desired_access: u32,
    _open_as_self: u8,
    _token_handle: &mut HANDLE,
) -> NTSTATUS {
    open_thread_token(thread_handle, desired_access, 0)
        .err()
        .unwrap_or(STATUS_NO_TOKEN)
}

#[path = "security/file_object.rs"]
pub(crate) mod file_object;
pub use super::access_check::{check_file_descriptor, map_file_access};
pub use super::token_duplicate::{
    nt_duplicate_token, nt_duplicate_token_kernel, SecurityQualityOfService,
};

pub fn query_guest_open_file_security(
    record: u64,
    granted: u32,
    information: u32,
) -> Result<Vec<u8>, u32> {
    let required = file_object::query_access(information).map_err(|status| status as u32)?;
    if granted & required != required {
        return Err(super::status::STATUS_ACCESS_DENIED as u32);
    }
    let target = system_volume::guest_file_security_target(record)?;
    file_object::query(target, information).map_err(|status| status as u32)
}

fn guest_open_file_security_for_set(
    record: u64,
    granted: u32,
    information: u32,
) -> Result<crate::fs::ntfs::security_target::FileSecurityTarget, u32> {
    let required = file_object::set_access(information).map_err(|status| status as u32)?;
    if granted & required != required {
        return Err(super::status::STATUS_ACCESS_DENIED as u32);
    }
    system_volume::guest_file_security_target(record)
}

pub fn check_set_guest_open_file_security(
    record: u64,
    granted: u32,
    information: u32,
) -> Result<(), u32> {
    guest_open_file_security_for_set(record, granted, information).map(|_| ())
}

pub fn set_guest_open_file_security(
    record: u64,
    granted: u32,
    information: u32,
    descriptor: &[u8],
) -> Result<(), u32> {
    let target = guest_open_file_security_for_set(record, granted, information)?;
    file_object::set(target, information, descriptor).map_err(|status| status as u32)
}

pub fn query_guest_file_security<'a>(
    path: &str,
    information: u32,
    token: impl FnOnce() -> Result<&'a Token, u32>,
) -> Result<Vec<u8>, u32> {
    let access = file_object::query_access(information).map_err(|status| status as u32)?;
    let (file, _, _, _lease) = system_volume::open_native_file(path, 1, 0, token()?, access, 7)?;
    let target = file
        .security_target
        .ok_or(super::status::STATUS_NOT_SUPPORTED as u32)?;
    file_object::query(target, information).map_err(|status| status as u32)
}

pub fn set_guest_file_security<'a>(
    path: &str,
    information: u32,
    descriptor: &[u8],
    token: impl FnOnce() -> Result<&'a Token, u32>,
) -> Result<(), u32> {
    let access = file_object::set_access(information).map_err(|status| status as u32)?;
    let (file, _, _, _lease) = system_volume::open_native_file(path, 1, 0, token()?, access, 7)?;
    let target = file
        .security_target
        .ok_or(super::status::STATUS_NOT_SUPPORTED as u32)?;
    file_object::set(target, information, descriptor).map_err(|status| status as u32)
}

/// # Safety
///
/// Raw addresses designate caller memory and are accessed through user copy.
pub unsafe extern "C" fn nt_query_security_object(
    handle: HANDLE,
    security_information: u32,
    security_descriptor: *mut SecurityDescriptor,
    length: u32,
    length_needed: *mut u32,
) -> NTSTATUS {
    use super::status::STATUS_ACCESS_VIOLATION;
    let descriptor = match nt_query_security_object_kernel(handle, security_information) {
        Ok(descriptor) => descriptor,
        Err(status) => return status,
    };
    let needed = descriptor.len() as u32;
    if write_user_object(length_needed as u64, &needed).is_err() {
        return STATUS_ACCESS_VIOLATION;
    }
    if length < needed {
        return STATUS_BUFFER_TOO_SMALL;
    }
    copy_to_user(security_descriptor as u64, &descriptor)
        .err()
        .unwrap_or(STATUS_SUCCESS)
}

pub fn nt_query_security_object_kernel(
    handle: HANDLE,
    information: u32,
) -> Result<alloc::vec::Vec<u8>, NTSTATUS> {
    let access = file_object::query_access(information)?;
    if super::registry::is_key_handle(handle) {
        return super::registry::key_security::query(handle, access, information);
    }
    let reference = super::file::reference_file_with_access(handle, access)?;
    let target = super::file::pinned_ntfs_security_target(&reference)?;
    file_object::query(target, information)
}

/// # Safety
///
/// The descriptor and its fields designate caller memory and are captured through user copy.
pub unsafe extern "C" fn nt_set_security_object(
    handle: HANDLE,
    information: u32,
    security_descriptor: *const SecurityDescriptor,
) -> NTSTATUS {
    let result = (|| {
        let access = file_object::set_access(information)?;
        let key = super::registry::is_key_handle(handle);
        let reference = if key {
            super::registry::key_security::check_access(handle, access)?;
            None
        } else {
            Some(super::file::reference_file_with_access(handle, access)?)
        };
        if information == 0 {
            return Ok(());
        }
        let target = reference
            .as_ref()
            .map(super::file::pinned_ntfs_security_target)
            .transpose()?;
        let descriptor = crate::fs::ntfs::relative_security_descriptor::capture(
            security_descriptor as u64,
            core::mem::size_of::<usize>(),
            copy_from_user,
            file_object::STATUS_INVALID_SECURITY_DESCR,
            super::status::STATUS_NO_MEMORY,
        )?;
        if let Some(target) = target {
            file_object::set(target, information, &descriptor)
        } else {
            super::registry::key_security::set(handle, access, information, &descriptor)
        }
    })();
    result.err().unwrap_or(STATUS_SUCCESS)
}

pub fn nt_set_security_object_kernel(
    handle: HANDLE,
    information: u32,
    descriptor: &[u8],
) -> NTSTATUS {
    let result = (|| {
        let access = file_object::set_access(information)?;
        if super::registry::is_key_handle(handle) {
            return super::registry::key_security::set(handle, access, information, descriptor);
        }
        let reference = super::file::reference_file_with_access(handle, access)?;
        if information == 0 {
            return Ok(());
        }
        let target = super::file::pinned_ntfs_security_target(&reference)?;
        file_object::set(target, information, descriptor)
    })();
    result.err().unwrap_or(STATUS_SUCCESS)
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
pub unsafe extern "C" fn nt_impersonate_thread(
    server_thread_handle: HANDLE,
    client_thread_handle: HANDLE,
    security_qos: *const SecurityQualityOfService,
) -> NTSTATUS {
    if server_thread_handle.is_null() || client_thread_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }

    let _server = match lookup_handle(server_thread_handle) {
        Some(e) if e.kind == HandleKind::Thread => e,
        _ => return STATUS_INVALID_HANDLE,
    };

    let _client = match lookup_handle(client_thread_handle) {
        Some(e) if e.kind == HandleKind::Thread => e,
        _ => return STATUS_INVALID_HANDLE,
    };

    if !security_qos.is_null()
        && probe_user_read(
            security_qos as u64,
            core::mem::size_of::<SecurityQualityOfService>(),
        )
        .is_err()
    {
        return crate::libs::ntdll::status::STATUS_ACCESS_VIOLATION;
    }

    let _ = security_qos;

    STATUS_SUCCESS
}

pub use super::token_information::{
    nt_query_information_token, nt_query_information_token_kernel, nt_set_information_token,
    nt_set_information_token_kernel,
};

fn token_open_access(access: u32, attributes: u32) -> Result<u32, NTSTATUS> {
    if attributes & !2 != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    super::token_duplicate::map_token_access(access)
}

fn open_process_token(process: HANDLE, access: u32, attributes: u32) -> Result<HANDLE, NTSTATUS> {
    let granted = token_open_access(access, attributes)?;
    let token = super::process::query_process_target(process)?.get_token();
    if token.is_null() {
        return Err(STATUS_NO_TOKEN);
    }
    alloc_token_handle(token as u64, granted, attributes & 2 != 0)
}

fn open_thread_token(thread: HANDLE, access: u32, attributes: u32) -> Result<HANDLE, NTSTATUS> {
    token_open_access(access, attributes)?;
    super::thread::current_thread_from_handle(
        thread,
        super::thread::THREAD_QUERY_LIMITED_INFORMATION,
    )?;
    Err(STATUS_NO_TOKEN)
}

fn open_token_to_user(
    output: *mut HANDLE,
    open: impl FnOnce() -> Result<HANDLE, NTSTATUS>,
) -> NTSTATUS {
    if let Err(status) = probe_user_write(output as u64, core::mem::size_of::<HANDLE>()) {
        return status;
    }
    let handle = match open() {
        Ok(handle) => handle,
        Err(status) => return status,
    };
    if let Err(status) = write_user_object(output as u64, &handle) {
        free_handle(handle);
        return status;
    }
    STATUS_SUCCESS
}

/// # Safety
/// Output points to caller memory.
pub unsafe extern "C" fn nt_open_process_token_ex(
    process: HANDLE,
    access: u32,
    attributes: u32,
    output: *mut HANDLE,
) -> NTSTATUS {
    open_token_to_user(output, || open_process_token(process, access, attributes))
}

/// # Safety
/// Output points to caller memory.
pub unsafe extern "C" fn nt_open_thread_token_ex(
    thread: HANDLE,
    access: u32,
    _as_self: u8,
    attributes: u32,
    output: *mut HANDLE,
) -> NTSTATUS {
    open_token_to_user(output, || open_thread_token(thread, access, attributes))
}

/// Compare security content, ignoring token IDs and modification counters.
pub extern "C" fn nt_compare_tokens(first: HANDLE, second: HANDLE, output: *mut u8) -> NTSTATUS {
    use super::status::*;
    let result = super::file::with_sync_handles_access(&[first, second], 8, |entries| {
        if entries.iter().any(|entry| entry.kind != HandleKind::Token) {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        }
        // The table guard pins both payloads, including owned duplicated tokens,
        // and prevents close/reuse while comparing security content.
        let (Some(a), Some(b)) = (
            unsafe { (entries[0].target as *const crate::se::token::Token).as_ref() },
            unsafe { (entries[1].target as *const crate::se::token::Token).as_ref() },
        ) else {
            return Err(STATUS_INVALID_HANDLE);
        };
        let equal = a.user_attributes == b.user_attributes
            && a.restricted_count == b.restricted_count
            && a.restricted_groups[..a.restricted_count]
                .iter()
                .all(|group| {
                    b.restricted_groups[..b.restricted_count]
                        .iter()
                        .any(|other| {
                            group.sid.equals(&other.sid) && group.attributes == other.attributes
                        })
                })
            && a.user.equals(&b.user)
            && a.primary_group.equals(&b.primary_group)
            && a.authentication_id == b.authentication_id
            && a.token_type == b.token_type
            && a.impersonation_level == b.impersonation_level
            && a.session_id == b.session_id
            && a.flags == b.flags
            && a.integrity_level_rid == b.integrity_level_rid
            && equal_token_acl(a.default_dacl, b.default_dacl)
            && a.group_count == b.group_count
            && a.privilege_count == b.privilege_count
            && a.groups[..a.group_count.min(a.groups.len())]
                .iter()
                .all(|group| {
                    b.groups[..b.group_count.min(b.groups.len())]
                        .iter()
                        .any(|other| {
                            group.sid.equals(&other.sid) && group.attributes == other.attributes
                        })
                })
            && a.privileges[..a.privilege_count.min(a.privileges.len())]
                .iter()
                .all(|privilege| {
                    b.privileges[..b.privilege_count.min(b.privileges.len())]
                        .iter()
                        .any(|other| {
                            privilege.luid == other.luid && privilege.attributes == other.attributes
                        })
                });
        Ok(u8::from(equal))
    });
    match result {
        Ok(equal) => write_user_object(output as u64, &equal)
            .err()
            .unwrap_or(STATUS_SUCCESS),
        Err(status) => status,
    }
}

fn equal_token_acl(first: *const crate::se::acl::Acl, second: *const crate::se::acl::Acl) -> bool {
    if first == second {
        return true;
    }
    // SAFETY: token-owned ACL storage has the same lifetime as the tokens.
    let (Some(a), Some(b)) = (unsafe { first.as_ref() }, unsafe { second.as_ref() }) else {
        return false;
    };
    let length = usize::from(a.acl_size).saturating_sub(8);
    a.acl_size >= 8
        && b.acl_size == a.acl_size
        && a.revision == b.revision
        && a.ace_count == b.ace_count
        && length <= a.data.len()
        && a.data[..length] == b.data[..length]
}
