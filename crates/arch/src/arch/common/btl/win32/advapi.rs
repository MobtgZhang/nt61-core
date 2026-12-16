//! ADVAPI32 services for an isolated guest process. Guest buffers and ABI-sized
//! pointers are checked by the same memory layer as the PE interpreter.
//! Registry and service configuration stay within the guest. Security data
//! operations do not grant host or kernel permissions.

use alloc::vec::Vec;

use super::super::GuestImage;
use super::{
    directory, heap_allocate, heap_free, process, put, status_error, word, write_string, ApiError,
    GuestAbi, GuestMemory, GuestServices, NOACCESS,
};

#[path = "advapi/absolute.rs"]
mod absolute;
#[path = "advapi/credential.rs"]
pub(super) mod credential;
#[path = "advapi/crypto.rs"]
mod crypto;
#[path = "advapi/etw.rs"]
pub(super) mod etw;
#[path = "advapi/registry.rs"]
mod registry;
pub use registry::RegistryStore;
pub(super) use registry::{
    cancel_thread_notifications, notify, poll_notifications, shared_class_id,
};
#[path = "advapi/security.rs"]
mod security;
#[path = "advapi/service.rs"]
mod service;
#[path = "advapi/text.rs"]
mod text;
#[path = "advapi/token.rs"]
pub(super) mod token;

pub(super) fn capture_directory_security(
    image: &mut GuestImage,
    attributes: u64,
) -> Result<Option<Vec<u8>>, u32> {
    let width = if image.thread.context.mode == super::DecodeMode::X86 {
        4
    } else {
        8
    };
    let bytes = super::read(&mut image.memory, attributes, width * 3)?;
    if u32::from_le_bytes(bytes[..4].try_into().unwrap()) != (width * 3) as u32 {
        return Err(87);
    }
    let mut pointer = [0; 8];
    pointer[..width].copy_from_slice(&bytes[width..2 * width]);
    let pointer = u64::from_le_bytes(pointer);
    // CreateDirectory has no returned handle to inherit.
    if pointer == 0 {
        return Ok(None);
    }
    Ok(Some(security::relative_sd(&security::descriptor(
        image, pointer,
    )?)))
}

pub(super) fn get_user_name(
    image: &mut GuestImage,
    args: &[u64],
    services: &mut dyn GuestServices,
    wide: bool,
) -> Result<u64, ApiError> {
    let [buffer, length] = [args[0], args[1]];
    let capacity = word(&mut image.memory, length, 4)? as usize;
    if !image.memory.probe_write(length, 4) {
        return Err(NOACCESS.into());
    }
    let name = services.effective_account_name()?;
    let required = if wide {
        name.encode_utf16().count()
    } else {
        name.len()
    } + 1;
    if capacity < required {
        put(&mut image.memory, length, required as u64, 4)?;
        return Err(122u32.into());
    }
    let bytes = required * if wide { 2 } else { 1 };
    if !image.memory.probe_write(buffer, bytes) {
        return Err(NOACCESS.into());
    }
    write_string(&mut image.memory, buffer, &name, wide)?;
    put(&mut image.memory, length, required as u64, 4)?;
    Ok(1)
}

pub(super) fn file_security(
    image: &mut GuestImage,
    name: &str,
    args: &[u64],
    services: &mut dyn GuestServices,
) -> Result<u64, ApiError> {
    let abi = match image.thread.context.mode {
        super::DecodeMode::X86 => GuestAbi::X86_32,
        super::DecodeMode::X64 => GuestAbi::X86_64,
    };
    let path = process::process_string(&mut image.memory, args[0], true)?.ok_or(87u32)?;
    if path.is_empty() {
        return Err(123u32.into());
    }
    let path = directory::path(image, &path)?;
    let information = args[1] as u32;
    if information == 0 {
        return Err(5u32.into());
    }
    if name == "SetFileSecurityW" {
        if args[2] == 0 {
            return Err(NOACCESS.into());
        }
        let descriptor = security::descriptor(image, args[2])?;
        let bytes = security::relative_sd(&descriptor);
        services
            .set_file_security(abi, &path, information, &bytes)
            .map_err(status_error)?;
    } else {
        let bytes = services
            .query_file_security(abi, &path, information)
            .map_err(status_error)?;
        let capacity = args[3] as u32 as usize;
        if capacity < bytes.len() {
            put(&mut image.memory, args[4], bytes.len() as u64, 4)?;
            return Err(122u32.into());
        }
        if !image.memory.probe_write(args[4], 4) || !image.memory.probe_write(args[2], bytes.len())
        {
            return Err(NOACCESS.into());
        }
        if !image.memory.write_virt(args[2], &bytes) {
            return Err(NOACCESS.into());
        }
        put(&mut image.memory, args[4], bytes.len() as u64, 4)?;
    }
    Ok(1)
}

pub(super) fn query_file_security_info(
    image: &mut GuestImage,
    args: &[u64],
    services: &mut dyn GuestServices,
    named: bool,
) -> Result<(), u32> {
    const SE_FILE_OBJECT: u32 = 1;
    const INVALID_PARAMETER: u32 = 87;
    const INVALID_SECURITY_DESCR: u32 = 1338;
    if args[1] as u32 != SE_FILE_OBJECT {
        return Err(50);
    }
    let information = args[2] as u32;
    let outputs = &args[3..7];
    let descriptor_output = args[7];
    if information == 0 || descriptor_output == 0 && outputs.iter().any(|&address| address != 0) {
        return Err(INVALID_PARAMETER);
    }
    let (abi, width) = match image.thread.context.mode {
        super::DecodeMode::X86 => (GuestAbi::X86_32, 4),
        super::DecodeMode::X64 => (GuestAbi::X86_64, 8),
    };
    let fields = [(1, 4), (2, 8), (4, 16), (8, 12)];
    for (&output, (flag, _)) in outputs.iter().zip(fields) {
        if information & flag != 0 && output != 0 && !image.memory.probe_write(output, width) {
            return Err(NOACCESS);
        }
    }
    if descriptor_output != 0 && !image.memory.probe_write(descriptor_output, width) {
        return Err(NOACCESS);
    }
    let bytes = if named {
        let path =
            process::process_string(&mut image.memory, args[0], true)?.ok_or(INVALID_PARAMETER)?;
        if path.is_empty() {
            return Err(123);
        }
        let path = directory::path(image, &path).map_err(|error| match error {
            ApiError::Windows(code) => code,
            _ => NOACCESS,
        })?;
        services.query_file_security(abi, &path, information)
    } else {
        services.query_file_handle_security(args[0], information)
    }
    .map_err(status_error)?;
    if descriptor_output == 0 {
        return Ok(());
    }
    if bytes.len() < 20 || bytes[0] != 1 || bytes[3] & 0x80 == 0 {
        return Err(INVALID_SECURITY_DESCR);
    }
    let mut offsets = [0; 4];
    for (index, (_, field)) in fields.into_iter().enumerate() {
        let offset = u32::from_le_bytes(bytes[field..field + 4].try_into().unwrap()) as usize;
        if offset != 0 && (!(20..bytes.len()).contains(&offset) || offset % 4 != 0) {
            return Err(INVALID_SECURITY_DESCR);
        }
        offsets[index] = offset as u64;
    }
    let allocation = heap_allocate(image, bytes.len() as u64)?;
    let write = (|| {
        if !image.memory.write_virt(allocation, &bytes) {
            return Err(NOACCESS);
        }
        for ((&output, (flag, _)), offset) in outputs.iter().zip(fields).zip(offsets) {
            if information & flag != 0 && output != 0 {
                let pointer = if offset == 0 { 0 } else { allocation + offset };
                put(&mut image.memory, output, pointer, width)?;
            }
        }
        put(&mut image.memory, descriptor_output, allocation, width)
    })();
    if write.is_err() {
        heap_free(image, allocation)?;
    }
    write
}

pub(super) fn set_file_security_info(
    image: &mut GuestImage,
    args: &[u64],
    services: &mut dyn GuestServices,
    named: bool,
) -> Result<(), u32> {
    const SE_FILE_OBJECT: u32 = 1;
    const DACL: u32 = 4;
    const PROTECTED_DACL: u32 = 0x8000_0000;
    let information = args[2] as u32;
    if args[1] as u32 != SE_FILE_OBJECT || information & !(DACL | PROTECTED_DACL) != 0 {
        return Err(50);
    }
    if information & DACL == 0 {
        return Err(87);
    }
    let bytes = security::relative_dacl(image, args[5])?;
    if named {
        let path = process::process_string(&mut image.memory, args[0], true)?.ok_or(87u32)?;
        if path.is_empty() {
            return Err(123);
        }
        let path = directory::path(image, &path).map_err(|error| match error {
            ApiError::Windows(code) => code,
            _ => NOACCESS,
        })?;
        let abi = match image.thread.context.mode {
            super::DecodeMode::X86 => GuestAbi::X86_32,
            super::DecodeMode::X64 => GuestAbi::X86_64,
        };
        services.set_file_security(abi, &path, information, &bytes)
    } else {
        services.set_file_handle_security(args[0], information, &bytes)
    }
    .map_err(status_error)
}

pub(super) struct State {
    registry: registry::State,
    security: security::State,
    service: service::State,
    crypto: crypto::State,
    etw: etw::State,
    credential_buffers: alloc::vec::Vec<u64>,
}

impl State {
    pub(super) fn new() -> Self {
        Self {
            registry: registry::State::new(),
            security: security::State::new(),
            service: service::State::new(),
            crypto: crypto::State::new(),
            etw: etw::State::default(),
            credential_buffers: alloc::vec::Vec::new(),
        }
    }
}

fn lsa_ntstatus_to_win_error(mut status: u32) -> u32 {
    const ERROR_MR_MID_NOT_FOUND: u32 = 317;
    if status == 0 || status & 0x2000_0000 != 0 {
        return status;
    }
    if status >> 28 == 0xd {
        status &= !0x1000_0000;
    }
    match status {
        0x8007_0000..=0x8007_ffff | 0xc001_0000..=0xc001_ffff | 0xc007_0000..=0xc007_ffff => {
            status & 0xffff
        }
        // STATUS_UNKNOWN_REVISION through STATUS_INVALID_SECURITY_DESCR
        // map in the same order to ERROR_UNKNOWN_REVISION through 1338.
        0xc000_0058..=0xc000_0079 => 1305 + (status - 0xc000_0058),
        0x0000_0106 => 1300, // STATUS_NOT_ALL_ASSIGNED
        0x0000_0107 => 1301, // STATUS_SOME_NOT_MAPPED
        0xc000_0002 => 1,    // STATUS_NOT_IMPLEMENTED
        0xc000_0005 => 998,  // STATUS_ACCESS_VIOLATION
        0xc000_0034 => 2,    // STATUS_OBJECT_NAME_NOT_FOUND
        0xc000_007c => 1008, // STATUS_NO_TOKEN
        0xc000_00bb => 50,   // STATUS_NOT_SUPPORTED
        0xc000_00df => 1355, // STATUS_NO_SUCH_DOMAIN
        0xc000_0193 => 1793, // STATUS_ACCOUNT_EXPIRED
        0xc000_0224 => 1907, // STATUS_PASSWORD_MUST_CHANGE
        0xc000_0234 => 1909, // STATUS_ACCOUNT_LOCKED_OUT
        _ => match nt61_abi::error::ntstatus_to_win32(i64::from(status)) {
            0 | nt61_abi::error::ERROR_UNHANDLED_EXCEPTION => ERROR_MR_MID_NOT_FOUND,
            error => error,
        },
    }
}

pub(super) fn invoke(
    image: &mut GuestImage,
    name: &str,
    a: &[u64],
    services: &mut dyn GuestServices,
) -> Option<Result<u64, u32>> {
    if name == "LsaNtStatusToWinError" {
        return Some(Ok(u64::from(lsa_ntstatus_to_win_error(a[0] as u32))));
    }
    // The Win64 ABI does not require the upper register bits of DWORD/BOOL/INT
    // arguments to be clear. Preserve pointer-sized handles and addresses while
    // narrowing documented scalar parameters before any validation or indexing.
    let scalars: u32 = match name {
        "RegCreateKeyExA" | "RegCreateKeyExW" => (1 << 2) | (1 << 4) | (1 << 5),
        "RegOpenKeyExA" | "RegOpenKeyExW" => (1 << 2) | (1 << 3),
        "RegOpenCurrentUser" => 1,
        "RegDeleteKeyExA" | "RegDeleteKeyExW" => (1 << 2) | (1 << 3),
        "RegSetValueExA" | "RegSetValueExW" => (1 << 2) | (1 << 3) | (1 << 5),
        "RegSetKeyValueA" | "RegSetKeyValueW" => (1 << 3) | (1 << 5),
        "AreAllAccessesGranted" | "AreAnyAccessesGranted" => 3,
        "RegSetValueA" | "RegSetValueW" => (1 << 2) | (1 << 4),
        "RegEnumKeyA" | "RegEnumKeyW" => (1 << 1) | (1 << 3),
        "RegEnumKeyExA" | "RegEnumKeyExW" | "RegEnumValueA" | "RegEnumValueW" => 1 << 1,
        "RegQueryMultipleValuesA" | "RegQueryMultipleValuesW" => 1 << 2,
        "RegGetValueA" | "RegGetValueW" => 1 << 3,
        "OpenSCManagerA" | "OpenSCManagerW" | "OpenServiceA" | "OpenServiceW" => 1 << 2,
        "CreateServiceA" | "CreateServiceW" => (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6),
        "ChangeServiceConfigA" | "ChangeServiceConfigW" => (1 << 1) | (1 << 2) | (1 << 3),
        "QueryServiceConfigA" | "QueryServiceConfigW" => 1 << 2,
        "QueryServiceStatusEx" => (1 << 1) | (1 << 3),
        "EnumServicesStatusA" | "EnumServicesStatusW" => (1 << 1) | (1 << 2) | (1 << 4),
        "EnumServicesStatusExA" | "EnumServicesStatusExW" => {
            (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5)
        }
        "StartServiceA" | "StartServiceW" | "ControlService" => 1 << 1,
        "CryptAcquireContextA" | "CryptAcquireContextW" => (1 << 3) | (1 << 4),
        "CryptReleaseContext" => 1 << 1,
        "CryptContextAddRef" => 1 << 2,
        "CryptCreateHash" => (1 << 1) | (1 << 3),
        "CryptHashData" => (1 << 2) | (1 << 3),
        "CryptGetHashParam" | "CryptGetProvParam" => (1 << 1) | (1 << 4),
        "CryptSetHashParam" => (1 << 1) | (1 << 3),
        "CryptDuplicateHash" => 1 << 2,
        "CryptGenRandom" => 1 << 1,
        "GetSidLengthRequired" | "CopySid" | "CreateWellKnownSid" => 1,
        "IsWellKnownSid" | "GetSidSubAuthority" | "DeleteAce" => 1 << 1,
        "InitializeSid" | "GetAce" => {
            if name == "GetAce" {
                1 << 1
            } else {
                1 << 2
            }
        }
        "InitializeAcl" => (1 << 1) | (1 << 2),
        "InitializeSecurityDescriptor" => 1 << 1,
        "GetAclInformation" | "SetAclInformation" => (1 << 2) | (1 << 3),
        "AddAce" => (1 << 1) | (1 << 2) | (1 << 4),
        "AddAccessAllowedAce" | "AddAccessDeniedAce" => (1 << 1) | (1 << 2),
        "AddMandatoryAce"
        | "AddAccessAllowedAceEx"
        | "AddAccessDeniedAceEx"
        | "AddAccessAllowedObjectAce"
        | "AddAccessDeniedObjectAce" => (1 << 1) | (1 << 2) | (1 << 3),
        "AddAuditAccessObjectAce" => (1 << 1) | (1 << 2) | (1 << 3) | (1 << 7) | (1 << 8),
        "AddAuditAccessAce" => (1 << 1) | (1 << 2) | (1 << 4) | (1 << 5),
        "AddAuditAccessAceEx" => (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5) | (1 << 6),
        "SetSecurityDescriptorOwner" | "SetSecurityDescriptorGroup" => 1 << 2,
        "SetSecurityDescriptorDacl" | "SetSecurityDescriptorSacl" => (1 << 1) | (1 << 3),
        "SetSecurityDescriptorControl" => (1 << 1) | (1 << 2),
        "AllocateAndInitializeSid" => 0x3fe,
        "IsTextUnicode" => 1 << 1,
        _ => 0,
    };
    let mut narrowed = [0; crate::arch::common::btl::nt61::MAX_ARGUMENTS];
    if a.len() > narrowed.len() {
        return Some(Err(87));
    }
    for (index, value) in a.iter().enumerate() {
        narrowed[index] = if name == "SetSecurityDescriptorControl" && index > 0 {
            u64::from(*value as u16)
        } else if scalars & (1 << index) != 0 {
            u64::from(*value as u32)
        } else {
            *value
        };
    }
    let a = &narrowed[..a.len()];
    registry::invoke(image, name, a, services)
        .or_else(|| security::invoke(image, name, a))
        .or_else(|| absolute::invoke(image, name, a))
        .or_else(|| service::invoke(image, name, a))
        .or_else(|| crypto::invoke(image, name, a))
        .or_else(|| text::invoke(image, name, a))
}
