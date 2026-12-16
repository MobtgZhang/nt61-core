use super::*;
use crate::fs::ntfs::relative_security_descriptor::RelativeDescriptor;
use crate::libs::ntdll::status::{STATUS_NOT_SUPPORTED, STATUS_NO_MEMORY};
use crate::se::acl::Acl;
use crate::se::descriptor::{
    SE_DACL_AUTO_INHERITED, SE_DACL_AUTO_INHERIT_REQ, SE_DACL_DEFAULTED, SE_DACL_PRESENT,
    SE_DACL_PROTECTED,
};
use crate::se::seaccess::SecurityDescriptor;
use crate::se::sid::{sid, SID_MAX_SUB_AUTHORITIES};
use alloc::{sync::Arc, vec::Vec};

const DACL: u32 = 4;
const PROTECTED_DACL: u32 = 0x8000_0000;
const UNPROTECTED_DACL: u32 = 0x2000_0000;
const DACL_INFORMATION: u32 = DACL | PROTECTED_DACL | UNPROTECTED_DACL;
const DACL_CONTROL: u16 =
    SE_DACL_PRESENT | SE_DACL_DEFAULTED | SE_DACL_AUTO_INHERIT_REQ | SE_DACL_AUTO_INHERITED;
const STATUS_INVALID_SECURITY_DESCR: NTSTATUS = 0xc000_0079u32 as i32;

pub(super) struct KeyDacl {
    acl: Option<Acl>,
    control: u16,
}

pub(super) fn effective_descriptor(key: &mut RegistryKey) -> Result<SecurityDescriptor, NTSTATUS> {
    if key.security.is_null() {
        key.security = registry_default_security();
    }
    let base = unsafe { key.security.as_ref() }.ok_or(STATUS_NO_MEMORY)?;
    let mut descriptor = SecurityDescriptor { ..*base };
    if let Some(dacl) = &key.security_override {
        descriptor.control = dacl.control;
        descriptor.dacl = dacl
            .acl
            .as_ref()
            .map_or(core::ptr::null(), core::ptr::from_ref);
    }
    Ok(descriptor)
}

fn key_with_security_access(handle: HANDLE, required: u32) -> Result<*mut RegistryKey, NTSTATUS> {
    let entry = key_handle_entry(handle)?;
    if entry.desired_access & required != required {
        return Err(STATUS_ACCESS_DENIED);
    }
    Ok(entry.key_ptr)
}

pub(crate) fn check_access(handle: HANDLE, required: u32) -> Result<(), NTSTATUS> {
    let _operation = REGISTRY_OPERATIONS.lock();
    key_with_security_access(handle, required).map(|_| ())
}

pub(crate) fn query(handle: HANDLE, required: u32, information: u32) -> Result<Vec<u8>, NTSTATUS> {
    let _operation = REGISTRY_OPERATIONS.lock();
    let key = key_with_security_access(handle, required)?;
    let descriptor = effective_descriptor(unsafe { &mut *key })?;
    let owner = sid_buffer(&descriptor.owner);
    let group = sid_buffer(&descriptor.group);
    let dacl = unsafe { descriptor.dacl.as_ref() }
        .map(encode_acl)
        .transpose()?;
    RelativeDescriptor {
        resource_manager_control: descriptor.sbz1,
        control: descriptor.control,
        components: [
            Some(&owner[..descriptor.owner.size()]),
            Some(&group[..descriptor.group.size()]),
            None,
            dacl.as_deref(),
        ],
    }
    .select(information)
    .encode()
    .ok_or(STATUS_NO_MEMORY)
}

pub(crate) fn set(
    handle: HANDLE,
    required: u32,
    information: u32,
    bytes: &[u8],
) -> Result<(), NTSTATUS> {
    let _operation = REGISTRY_OPERATIONS.lock();
    let key_ptr = key_with_security_access(handle, required)?;
    if information == 0 {
        return Ok(());
    }
    if information & !DACL_INFORMATION != 0 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let descriptor = RelativeDescriptor::parse(bytes).ok_or(STATUS_INVALID_SECURITY_DESCR)?;
    if descriptor.control & SE_DACL_PRESENT == 0 {
        return Err(STATUS_INVALID_SECURITY_DESCR);
    }
    descriptor
        .validate_discretionary_acl()
        .ok_or(STATUS_INVALID_SECURITY_DESCR)?;
    let acl = descriptor.components[3].map(decode_acl).transpose()?;
    let key = unsafe { &mut *key_ptr };
    let current = effective_descriptor(key)?;
    let protection = match information & (PROTECTED_DACL | UNPROTECTED_DACL) {
        PROTECTED_DACL => SE_DACL_PROTECTED,
        UNPROTECTED_DACL => 0,
        _ => current.control & SE_DACL_PROTECTED,
    };
    let control = (current.control & !(DACL_CONTROL | SE_DACL_PROTECTED))
        | (descriptor.control & DACL_CONTROL)
        | protection;
    key.security_override = Some(Arc::new(KeyDacl { acl, control }));
    key.last_write_time = crate::ke::time::get_system_time() as i64;
    notify_registry_change(key_ptr, NOTIFY_SECURITY);
    Ok(())
}

fn sid_buffer(value: &sid) -> [u8; 8 + SID_MAX_SUB_AUTHORITIES * 4] {
    let mut bytes = [0; 8 + SID_MAX_SUB_AUTHORITIES * 4];
    bytes[0] = value.revision;
    bytes[1] = value.sub_authority_count;
    bytes[2..8].copy_from_slice(&value.identifier_authority);
    for (authority, target) in value
        .sub_authority
        .iter()
        .zip(bytes[8..].chunks_exact_mut(4))
    {
        target.copy_from_slice(&authority.to_le_bytes());
    }
    bytes
}

fn encode_acl(acl: &Acl) -> Result<Vec<u8>, NTSTATUS> {
    let mut bytes = Vec::new();
    let length = acl.used_size().ok_or(STATUS_INVALID_SECURITY_DESCR)?;
    bytes
        .try_reserve_exact(length)
        .map_err(|_| STATUS_NO_MEMORY)?;
    bytes.extend_from_slice(&[acl.revision, acl.sbz1]);
    bytes.extend_from_slice(&acl.acl_size.to_le_bytes());
    bytes.extend_from_slice(&acl.ace_count.to_le_bytes());
    bytes.extend_from_slice(&acl.sbz2.to_le_bytes());
    bytes.extend_from_slice(&acl.data[8..length]);
    Ok(bytes)
}

fn decode_acl(bytes: &[u8]) -> Result<Acl, NTSTATUS> {
    let mut acl = Acl::new();
    let entries = acl
        .data
        .get_mut(8..bytes.len())
        .ok_or(STATUS_NOT_SUPPORTED)?;
    entries.copy_from_slice(&bytes[8..]);
    acl.revision = bytes[0];
    acl.sbz1 = bytes[1];
    acl.acl_size = u16::from_le_bytes([bytes[2], bytes[3]]);
    acl.ace_count = u16::from_le_bytes([bytes[4], bytes[5]]);
    acl.sbz2 = u16::from_le_bytes([bytes[6], bytes[7]]);
    if !acl.is_valid() {
        return Err(STATUS_INVALID_SECURITY_DESCR);
    }
    Ok(acl)
}
