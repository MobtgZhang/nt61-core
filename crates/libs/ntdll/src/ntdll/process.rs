//! ntdll — Nt* process APIs
//
//! `nt_create_process`, `nt_open_process`, `nt_terminate_process`,
//! `nt_query_information_process`. The kernel-side process
//! subsystem lives in `ps::process`; this module is a thin
//! adapter that gives every Nt* call the SDK signature and
//! routes to the underlying state.
//
//! References: MSDN Library "Windows 7" — `ntdll.dll` process
//! APIs.

use super::file::{
    alloc_process_handle, exited_process_information, free_handle, reference_process_with_access,
    ProcessInformation, PROCESS_QUERY_LIMITED_INFORMATION,
};
use super::status::{
    STATUS_ACCESS_DENIED, STATUS_INVALID_HANDLE, STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY, STATUS_SUCCESS,
};
use super::types::{client_id, obj, ObjectAttributes, HANDLE, NTSTATUS, PVOID};
use crate::mm::user_copy::{copy_to_user, probe_user_write, read_user_object, write_user_object};
use crate::ps::process as ps;

const PROCESS_BASIC_INFO_SIZE: usize = 48; // NT 6.1 64-bit PROCESS_BASIC_INFORMATION
const PROCESS_TERMINATE: u32 = 0x0001;
const PROCESS_SET_INFORMATION: u32 = 0x0200;

/// Current-process pseudo-handle.
///
/// The NT/Win32 DDI defines `nt_current_process()` as `(HANDLE)-1`: it is not a
/// real entry in the object table, it is recognised by the `Nt*` entry points
/// as "the calling process".
pub fn nt_current_process() -> HANDLE {
    (-1isize) as HANDLE
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `nt_create_process` — create a new process. We route to
/// `ps::process::create_user_process`.
pub unsafe extern "C" fn nt_create_process(
    process_handle: *mut HANDLE,
    desired_access: u32,
    object_attributes: *mut super::types::ObjectAttributes,
    parent_process: HANDLE,
    inherit_object_table: u8,
    section_handle: HANDLE,
    debug_port: PVOID,
    exception_port: PVOID,
) -> NTSTATUS {
    if process_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if let Err(status) = probe_user_write(process_handle as u64, core::mem::size_of::<HANDLE>()) {
        return status;
    }
    if !parent_process.is_null() && parent_process != nt_current_process() {
        return STATUS_ACCESS_DENIED;
    }
    if inherit_object_table != 0
        || !section_handle.is_null()
        || !debug_port.is_null()
        || !exception_port.is_null()
    {
        return super::status::STATUS_NOT_IMPLEMENTED;
    }
    let name = if object_attributes.is_null() {
        None
    } else {
        let attributes = match crate::mm::user_copy::read_user_object::<
            super::types::ObjectAttributes,
        >(object_attributes as u64)
        {
            Ok(attributes) => attributes,
            Err(status) => return status,
        };
        if attributes.length as usize != core::mem::size_of::<super::types::ObjectAttributes>() {
            return STATUS_INVALID_PARAMETER;
        }
        if !attributes.root_directory.is_null()
            || !attributes.security_descriptor.is_null()
            || !attributes.security_quality_of_service.is_null()
            || attributes.attributes != 0
        {
            return super::status::STATUS_NOT_IMPLEMENTED;
        }
        if attributes.object_name.is_null() {
            None
        } else {
            let units = match crate::mm::user_copy::read_user_unicode_string(
                attributes.object_name as u64,
                65_534,
            ) {
                Ok(units) => units,
                Err(status) => return status,
            };
            match alloc::string::String::from_utf16(&units) {
                Ok(name) if !name.contains('\0') => Some(name),
                _ => return STATUS_INVALID_PARAMETER,
            }
        }
    };
    let image_name = name
        .as_deref()
        .unwrap_or("\\SystemRoot\\System32\\newproc.exe");
    create_process_with_output(image_name, desired_access, |handle| {
        write_user_object(process_handle as u64, &handle)
    })
    .map_or_else(|status| status, |_| STATUS_SUCCESS)
}

pub fn create_process_kernel(image_name: &str, access: u32) -> Result<(HANDLE, u64), NTSTATUS> {
    create_process_with_output(image_name, access, |_| Ok(()))
}

pub fn create_process_with_output(
    image_name: &str,
    access: u32,
    write_output: impl FnOnce(HANDLE) -> Result<(), NTSTATUS>,
) -> Result<(HANDLE, u64), NTSTATUS> {
    let pid = ps::next_user_pid().ok_or(STATUS_NO_MEMORY)?;
    let handle = match alloc_process_handle(pid, access, false) {
        Ok(handle) => handle,
        Err(status) => {
            ps::free_pid(pid);
            return Err(status);
        }
    };
    let mut output = Ok(());
    if ps::create_user_process_from_path_with_publish(image_name, pid, || {
        output = write_output(handle);
        output.is_ok()
    })
    .is_none()
    {
        free_handle(handle);
        ps::free_pid(pid);
        return Err(output.err().unwrap_or(STATUS_NO_MEMORY));
    }
    Ok((handle, pid))
}
/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
pub unsafe extern "C" fn nt_create_process_ex(
    process_handle: *mut HANDLE,
    desired_access: u32,
    object_attributes: *mut super::types::ObjectAttributes,
    parent_process: HANDLE,
    flags: u32,
    section_handle: HANDLE,
    debug_port: PVOID,
    exception_port: PVOID,
    job_member: u32,
) -> NTSTATUS {
    if flags != 0 || job_member != 0 {
        return super::status::STATUS_NOT_IMPLEMENTED;
    }
    nt_create_process(
        process_handle,
        desired_access,
        object_attributes,
        parent_process,
        0,
        section_handle,
        debug_port,
        exception_port,
    )
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `nt_open_process` — open by `CLIENT_ID`.
pub unsafe extern "C" fn nt_open_process(
    process_handle: *mut HANDLE,
    desired_access: u32,
    object_attributes: *mut super::types::ObjectAttributes,
    client_id: *mut client_id,
) -> NTSTATUS {
    if process_handle.is_null() || client_id.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if let Err(status) = probe_user_write(process_handle as u64, core::mem::size_of::<HANDLE>()) {
        return status;
    }
    let inherit = match client_open_attributes(object_attributes) {
        Ok(inherit) => inherit,
        Err(status) => return status,
    };
    let cid: client_id = match read_user_object(client_id as u64) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let pid = cid.unique_process as u64;
    if !cid.unique_thread.is_null() {
        let current = crate::ps::thread::get_current_ethread();
        let matches_current = unsafe { current.as_ref() }.is_some_and(|thread| {
            thread.client_id.unique_process == pid
                && thread.client_id.unique_thread == cid.unique_thread as u64
        });
        if !matches_current {
            return if current_process().is_ok_and(|process| process.unique_process_id == pid)
                || !ps::process_exists(pid)
            {
                STATUS_INVALID_CID
            } else {
                STATUS_ACCESS_DENIED
            };
        }
    }
    let h = match open_current_process_handle(pid, desired_access, inherit) {
        Ok(handle) => handle,
        Err(status) => return status,
    };
    if let Err(status) = crate::mm::user_copy::write_user_object(process_handle as u64, &h) {
        free_handle(h);
        return status;
    }
    STATUS_SUCCESS
}

const STATUS_INVALID_CID: NTSTATUS = 0xc000000b_u32 as i32;
const STATUS_INVALID_PARAMETER_MIX: NTSTATUS = 0xc0000030_u32 as i32;

pub(crate) fn client_open_attributes(address: *const ObjectAttributes) -> Result<bool, NTSTATUS> {
    if address.is_null() {
        return Ok(false);
    }
    let attributes: ObjectAttributes = read_user_object(address as u64)?;
    if attributes.length as usize != core::mem::size_of::<ObjectAttributes>() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if !attributes.object_name.is_null() {
        return Err(STATUS_INVALID_PARAMETER_MIX);
    }
    if !attributes.root_directory.is_null()
        || !attributes.security_descriptor.is_null()
        || !attributes.security_quality_of_service.is_null()
        || attributes.attributes & !(obj::OBJ_INHERIT | obj::OBJ_CASE_INSENSITIVE) != 0
    {
        return Err(super::status::STATUS_NOT_IMPLEMENTED);
    }
    Ok(attributes.attributes & obj::OBJ_INHERIT != 0)
}

/// Open a registered process for trusted kernel callers without passing
/// kernel-local output pointers through the native user-copy contract.
pub fn open_current_process_handle(
    pid: u64,
    access: u32,
    inherit: bool,
) -> Result<HANDLE, NTSTATUS> {
    if current_process()?.unique_process_id == pid {
        return alloc_process_handle(pid, access, inherit);
    }
    if !ps::process_exists(pid) {
        return Err(STATUS_INVALID_CID);
    }
    Err(STATUS_ACCESS_DENIED)
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `nt_terminate_process` — set the EPROCESS exit status and mark
/// the current thread as Terminated so the next syscall return
/// (or the next preempt) will be the last one.
pub unsafe extern "C" fn nt_terminate_process(
    process_handle: HANDLE,
    exit_status: i32,
) -> NTSTATUS {
    let thread = crate::ps::thread::get_current_ethread();
    let Some(thread) = thread.as_mut() else {
        return STATUS_INVALID_HANDLE;
    };
    let Some(process) = thread.kthread.process.as_mut() else {
        return STATUS_INVALID_HANDLE;
    };
    if process_handle != nt_current_process() {
        match reference_process_with_access(process_handle, PROCESS_TERMINATE) {
            Ok(pid) if pid == process.unique_process_id => (),
            Ok(_) => return STATUS_ACCESS_DENIED,
            Err(status) => return status,
        }
    }
    process.exit_status = exit_status;
    thread.kthread.state = crate::ps::thread::KThreadState::Terminated;
    STATUS_SUCCESS
}

/// # Safety
/// Must be invoked for the active user thread from a syscall dispatcher.
pub unsafe extern "C" fn nt_terminate_process_from_user(
    process_handle: HANDLE,
    exit_status: i32,
) -> NTSTATUS {
    let status = unsafe { nt_terminate_process(process_handle, exit_status) };
    if status == STATUS_SUCCESS {
        crate::ps::process::process_exit(exit_status as u32);
    }
    status
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `nt_query_information_process`.
pub unsafe extern "C" fn nt_query_information_process(
    process_handle: HANDLE,
    process_information_class: u32,
    process_information: PVOID,
    process_information_length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    let process = match query_process_information(process_handle) {
        Ok(information) => information,
        Err(status) => return status,
    };
    let required = match process_information_class {
        0 => PROCESS_BASIC_INFO_SIZE,
        26 => core::mem::size_of::<usize>(),
        // EPROCESS retains a truncated basename, not the full native image
        // path. Do not invent a UNICODE_STRING or copy ASCII past the buffer.
        27 => return super::status::STATUS_NOT_IMPLEMENTED,
        _ => return STATUS_INVALID_INFO_CLASS,
    };
    if !return_length.is_null() {
        if let Err(status) = probe_user_write(return_length as u64, 4) {
            return status;
        }
    }
    if process_information_length as usize != required {
        if let Err(status) = write_return_length(return_length, required) {
            return status;
        }
        return super::status::STATUS_INFO_LENGTH_MISMATCH;
    }
    if let Err(status) = probe_user_write(process_information as u64, required) {
        return status;
    }
    match process_information_class {
        0 => {
            // Explicit serialization initializes ABI padding and avoids
            // leaking Rust struct padding into a user buffer.
            let mut output = [0u8; PROCESS_BASIC_INFO_SIZE];
            output[0..4].copy_from_slice(&process.exit_status.to_le_bytes());
            output[8..16].copy_from_slice(&process.peb.to_le_bytes());
            output[16..24].copy_from_slice(&process.affinity.to_le_bytes());
            output[24..28].copy_from_slice(&process.base_priority.to_le_bytes());
            output[32..40].copy_from_slice(&process.pid.to_le_bytes());
            output[40..48].copy_from_slice(&process.parent_pid.to_le_bytes());
            if let Err(status) = copy_to_user(process_information as u64, &output) {
                return status;
            }
        }
        26 => {
            if let Err(status) =
                copy_to_user(process_information as u64, &process.wow64_peb.to_le_bytes())
            {
                return status;
            }
        }
        _ => unreachable!(),
    }
    match write_return_length(return_length, required) {
        Ok(()) => STATUS_SUCCESS,
        Err(status) => status,
    }
}

pub(crate) fn process_information(
    process: &ps::Eprocess,
    exit_status: NTSTATUS,
) -> ProcessInformation {
    ProcessInformation {
        pid: process.unique_process_id,
        parent_pid: process.spare5,
        peb: process.peb as u64,
        wow64_peb: if process.is_wow64_process() {
            process.get_wow64_peb32_va() as usize
        } else {
            0
        },
        affinity: process.affinity.mask[0],
        base_priority: i32::from(process.base_priority),
        exit_status,
    }
}

fn query_process_information(handle: HANDLE) -> Result<ProcessInformation, NTSTATUS> {
    if handle != nt_current_process() {
        if let Some(information) =
            exited_process_information(handle, PROCESS_QUERY_LIMITED_INFORMATION)?
        {
            return Ok(information);
        }
    }
    let process = query_process_target(handle)?;
    Ok(process_information(process, process.exit_status))
}

pub(crate) fn query_process_target(handle: HANDLE) -> Result<&'static ps::Eprocess, NTSTATUS> {
    let process = current_process()?;
    if handle != nt_current_process() {
        let pid = reference_process_with_access(handle, PROCESS_QUERY_LIMITED_INFORMATION)?;
        if pid != process.unique_process_id {
            return Err(STATUS_ACCESS_DENIED);
        }
    }
    Ok(process)
}

fn current_process() -> Result<&'static ps::Eprocess, NTSTATUS> {
    let thread = unsafe { crate::ps::thread::get_current_ethread().as_ref() }
        .ok_or(STATUS_INVALID_HANDLE)?;
    unsafe { thread.kthread.process.as_ref() }.ok_or(STATUS_INVALID_HANDLE)
}

fn write_return_length(return_length: *mut u32, length: usize) -> Result<(), i32> {
    if return_length.is_null() {
        return Ok(());
    }
    copy_to_user(return_length as u64, &(length as u32).to_le_bytes())
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// Validate the target and buffer without reporting an unimplemented change as successful.
pub unsafe extern "C" fn nt_set_information_process(
    process_handle: HANDLE,
    process_information_class: u32,
    process_information: PVOID,
    process_information_length: u32,
) -> NTSTATUS {
    const PROCESS_BREAK_ON_TERMINATION: u32 = 14;
    if process_information_class != PROCESS_BREAK_ON_TERMINATION {
        return STATUS_INVALID_INFO_CLASS;
    }
    let process = match current_process() {
        Ok(process) => process,
        Err(status) => return status,
    };
    if process_handle != nt_current_process() {
        match reference_process_with_access(process_handle, PROCESS_SET_INFORMATION) {
            Ok(pid) if pid == process.unique_process_id => (),
            Ok(_) => return STATUS_ACCESS_DENIED,
            Err(status) => return status,
        }
    }
    if process_information_length as usize != core::mem::size_of::<u32>() {
        return super::status::STATUS_INFO_LENGTH_MISMATCH;
    }
    if let Err(status) = read_user_object::<u32>(process_information as u64) {
        return status;
    }
    super::status::STATUS_NOT_IMPLEMENTED
}
