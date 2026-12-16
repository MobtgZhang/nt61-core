//! Kernel-side helpers for modules already mapped in the current native process.

use super::file::wide_to_string;
use super::status::{
    STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_NOT_FOUND, STATUS_NOT_IMPLEMENTED,
    STATUS_SUCCESS,
};
use super::types::{UnicodeString, HANDLE, NTSTATUS, PVOID};
use crate::loader::NativeModuleTable;

fn with_modules<T>(operation: impl FnOnce(&NativeModuleTable) -> T) -> Option<T> {
    let process = crate::arch::common::percpu::get_current_process();
    let modules = unsafe { &process.as_ref()?.bootstrap_system_dlls };
    Some(operation(modules))
}

/// # Safety
/// Input and output pointers must refer to valid kernel-owned storage.
pub unsafe extern "C" fn ldr_load_dll(
    _dll_characteristics: u32,
    dll_path: *mut UnicodeString,
    dll_file_name: *mut UnicodeString,
    dll_handle: *mut HANDLE,
) -> NTSTATUS {
    if !dll_path.is_null() {
        return STATUS_NOT_IMPLEMENTED;
    }
    lookup_module(dll_file_name, dll_handle, true)
}

/// # Safety
/// Input and output pointers must refer to valid kernel-owned storage.
pub unsafe extern "C" fn ldr_get_dll_handle(
    _dll_characteristics: u32,
    dll_path: *mut UnicodeString,
    dll_file_name: *mut UnicodeString,
    dll_handle: *mut HANDLE,
) -> NTSTATUS {
    if !dll_path.is_null() {
        return STATUS_NOT_IMPLEMENTED;
    }
    lookup_module(dll_file_name, dll_handle, false)
}

unsafe fn lookup_module(
    dll_file_name: *const UnicodeString,
    dll_handle: *mut HANDLE,
    acquire: bool,
) -> NTSTATUS {
    let (Some(file_name), Some(handle)) = (dll_file_name.as_ref(), dll_handle.as_mut()) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(name) = wide_to_string(file_name).filter(|name| !name.is_empty()) else {
        return STATUS_INVALID_PARAMETER;
    };
    let base = with_modules(|modules| {
        let module = modules.by_name(&name)?;
        if acquire && !module.acquire() {
            return None;
        }
        Some(module.mapping.image_base)
    })
    .flatten();
    let Some(base) = base else {
        return if acquire {
            STATUS_NOT_IMPLEMENTED
        } else {
            STATUS_NOT_FOUND
        };
    };
    *handle = base as HANDLE;
    STATUS_SUCCESS
}

/// # Safety
/// Input and output pointers must refer to valid kernel-owned storage. This
/// wrapper's Unicode name is used by the built-in Rust Win32 callers.
pub unsafe extern "C" fn ldr_get_procedure_address(
    dll_handle: HANDLE,
    function_name: *mut UnicodeString,
    ordinal: u32,
    function_address: *mut PVOID,
) -> NTSTATUS {
    let Some(output) = function_address.as_mut() else {
        return STATUS_INVALID_PARAMETER;
    };
    if dll_handle.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    let (name, ordinal) = if let Some(input) = function_name.as_ref() {
        let Some(name) = wide_to_string(input).filter(|name| !name.is_empty()) else {
            return STATUS_INVALID_PARAMETER;
        };
        (Some(name), 0)
    } else {
        let Ok(ordinal) = u16::try_from(ordinal) else {
            return STATUS_INVALID_PARAMETER;
        };
        (None, ordinal)
    };
    let address =
        with_modules(|modules| modules.procedure(dll_handle as u64, name.as_deref(), ordinal))
            .flatten();
    let Some(address) = address else {
        return STATUS_NOT_FOUND;
    };
    *output = address as PVOID;
    STATUS_SUCCESS
}

pub unsafe extern "C" fn ldr_enumerate_loaded_modules(
    _flags: u32,
    callback: PVOID,
    _context: PVOID,
) -> NTSTATUS {
    if callback.is_null() {
        STATUS_INVALID_PARAMETER
    } else {
        STATUS_NOT_IMPLEMENTED
    }
}

pub unsafe extern "C" fn ldr_unload_dll(dll_handle: HANDLE) -> NTSTATUS {
    let released = with_modules(|modules| {
        modules
            .by_base(dll_handle as u64)
            .is_some_and(|module| module.release())
    })
    .unwrap_or(false);
    if released {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_HANDLE
    }
}

/// # Safety
/// A non-null buffer must be valid kernel-owned storage for `buffer_length` bytes.
pub unsafe extern "C" fn ldr_get_dll_directory(buffer: PVOID, buffer_length: u32) -> u32 {
    let path = "C:\\Windows\\System32";
    let length = (path.len() * 2) as u32;
    if !buffer.is_null() && buffer_length >= length + 2 {
        for (index, unit) in path.encode_utf16().chain(core::iter::once(0)).enumerate() {
            (buffer as *mut u16).add(index).write_unaligned(unit);
        }
    }
    length
}

pub unsafe extern "C" fn ldr_set_dll_directory(_path: *mut UnicodeString) -> NTSTATUS {
    STATUS_NOT_IMPLEMENTED
}
