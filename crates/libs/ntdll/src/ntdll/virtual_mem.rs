//! ntdll — Nt* virtual memory APIs
//
//! `nt_allocate_virtual_memory`, `nt_free_virtual_memory`,
//! `nt_protect_virtual_memory`, `nt_query_virtual_memory`. The
//! implementation routes private allocations to the current process VM.
//
//! References: MSDN Library "Windows 7" — `ntdll.dll`
//! virtual memory APIs.

extern crate alloc;

use super::file::reference_process_with_access;
use super::status::{
    STATUS_ACCESS_DENIED, STATUS_ACCESS_VIOLATION, STATUS_BUFFER_TOO_SMALL,
    STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY, STATUS_SUCCESS,
};
use super::types::{SizeT, HANDLE, NTSTATUS, PVOID};
use crate::mm::private_vm::with_current;
use alloc::vec::Vec;

const PROCESS_VM_OPERATION: u32 = 0x0008;
const PROCESS_VM_READ: u32 = 0x0010;
const PROCESS_VM_WRITE: u32 = 0x0020;
const PROCESS_QUERY_INFORMATION: u32 = 0x0400;

fn check_current_process(handle: HANDLE, access: u32) -> Result<(), NTSTATUS> {
    if handle == -1isize as HANDLE {
        return Ok(());
    }
    let pid = reference_process_with_access(handle, access)?;
    let current = crate::arch::common::percpu::get_current_process();
    if unsafe { current.as_ref() }.is_some_and(|process| process.unique_process_id == pid) {
        Ok(())
    } else {
        Err(STATUS_ACCESS_DENIED)
    }
}

fn query_target(handle: HANDLE) -> Result<Option<u64>, NTSTATUS> {
    if handle == -1isize as HANDLE {
        return Ok(None);
    }
    let pid = reference_process_with_access(handle, PROCESS_QUERY_INFORMATION)?;
    let current = crate::arch::common::percpu::get_current_process();
    let is_current =
        unsafe { current.as_ref() }.is_some_and(|process| process.unique_process_id == pid);
    Ok((!is_current).then_some(pid))
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `nt_allocate_virtual_memory`.
///
/// Allocates virtual memory in the specified process address space.
/// For user-mode processes, this integrates with the kernel's mm::vas module.
pub unsafe extern "C" fn nt_allocate_virtual_memory(
    process_handle: HANDLE,
    base_address: *mut PVOID,
    zero_bits: usize,
    region_size: *mut SizeT,
    allocation_type: u32,
    protect: u32,
) -> NTSTATUS {
    use crate::mm::user_copy::{probe_user_write, read_user_object, write_user_object};

    if let Err(status) = check_current_process(process_handle, PROCESS_VM_OPERATION) {
        return status;
    }
    // Parameter validation
    if base_address.is_null() || region_size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if probe_user_write(base_address as u64, core::mem::size_of::<PVOID>()).is_err()
        || probe_user_write(region_size as u64, core::mem::size_of::<SizeT>()).is_err()
    {
        return STATUS_ACCESS_VIOLATION;
    }

    let requested_size = match read_user_object::<SizeT>(region_size as u64) {
        Ok(value) => value,
        Err(_) => return STATUS_INVALID_PARAMETER,
    };
    if requested_size == 0 || requested_size.checked_next_multiple_of(4096).is_none() {
        return STATUS_INVALID_PARAMETER;
    }

    // Determine the target address
    let base_pointer = match read_user_object::<PVOID>(base_address as u64) {
        Ok(value) => value,
        Err(_) => return STATUS_INVALID_PARAMETER,
    };
    let (virt_addr, actual_size) = match with_current(|vm, root| {
        vm.allocate(
            root,
            base_pointer as u64,
            requested_size as u64,
            allocation_type,
            protect,
            zero_bits,
        )
    }) {
        Ok(result) => result,
        Err(status) => return status,
    };

    // Update output parameters
    if write_user_object(base_address as u64, &(virt_addr as PVOID)).is_err() {
        return STATUS_ACCESS_VIOLATION;
    }
    if write_user_object(region_size as u64, &(actual_size as SizeT)).is_err() {
        return STATUS_ACCESS_VIOLATION;
    }

    STATUS_SUCCESS
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
pub unsafe fn nt_allocate_virtual_memory_kernel(
    process_handle: HANDLE,
    base_address: &mut PVOID,
    zero_bits: usize,
    region_size: &mut SizeT,
    allocation_type: u32,
    protect: u32,
) -> NTSTATUS {
    if let Err(status) = check_current_process(process_handle, PROCESS_VM_OPERATION) {
        return status;
    }
    match with_current(|vm, root| {
        vm.allocate(
            root,
            *base_address as u64,
            *region_size as u64,
            allocation_type,
            protect,
            zero_bits,
        )
    }) {
        Ok((base, size)) => {
            *base_address = base as PVOID;
            *region_size = size as SizeT;
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `nt_free_virtual_memory`.
///
/// Frees virtual memory that was allocated with nt_allocate_virtual_memory.
pub unsafe extern "C" fn nt_free_virtual_memory(
    process_handle: HANDLE,
    base_address: *mut PVOID,
    region_size: *mut SizeT,
    free_type: u32,
) -> NTSTATUS {
    use crate::mm::user_copy::{probe_user_write, read_user_object, write_user_object};

    if let Err(status) = check_current_process(process_handle, PROCESS_VM_OPERATION) {
        return status;
    }
    // Parameter validation
    if base_address.is_null() || region_size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if probe_user_write(base_address as u64, core::mem::size_of::<PVOID>()).is_err()
        || probe_user_write(region_size as u64, core::mem::size_of::<SizeT>()).is_err()
    {
        return STATUS_ACCESS_VIOLATION;
    }

    let base_pointer = match read_user_object::<PVOID>(base_address as u64) {
        Ok(value) => value,
        Err(_) => return STATUS_INVALID_PARAMETER,
    };
    if base_pointer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok(size) = read_user_object::<SizeT>(region_size as u64) else {
        return STATUS_ACCESS_VIOLATION;
    };
    let (base, size) =
        match with_current(|vm, root| vm.free(root, base_pointer as u64, size as u64, free_type)) {
            Ok(result) => result,
            Err(status) => return status,
        };
    if write_user_object(base_address as u64, &(base as PVOID)).is_err()
        || write_user_object(region_size as u64, &(size as SizeT)).is_err()
    {
        return STATUS_ACCESS_VIOLATION;
    }

    STATUS_SUCCESS
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
pub unsafe fn nt_free_virtual_memory_kernel(
    process_handle: HANDLE,
    base_address: &mut PVOID,
    region_size: &mut SizeT,
    free_type: u32,
) -> NTSTATUS {
    if let Err(status) = check_current_process(process_handle, PROCESS_VM_OPERATION) {
        return status;
    }
    match with_current(|vm, root| {
        vm.free(root, *base_address as u64, *region_size as u64, free_type)
    }) {
        Ok((base, size)) => {
            *base_address = base as PVOID;
            *region_size = size as SizeT;
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `nt_protect_virtual_memory` — change page protection.
///
/// This function changes the protection on a region of pages.
/// The protection cannot be changed on a region of pages that has been
/// decommitted using nt_free_virtual_memory with MEM_DECOMMIT.
pub unsafe extern "C" fn nt_protect_virtual_memory(
    process_handle: HANDLE,
    base_address: *mut PVOID,
    region_size: *mut SizeT,
    new_protect: u32,
    old_protect: *mut u32,
) -> NTSTATUS {
    use crate::mm::user_copy::{probe_user_write, read_user_object, write_user_object};

    if let Err(status) = check_current_process(process_handle, PROCESS_VM_OPERATION) {
        return status;
    }
    // Parameter validation
    if base_address.is_null() || region_size.is_null() || old_protect.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if probe_user_write(base_address as u64, core::mem::size_of::<PVOID>()).is_err()
        || probe_user_write(region_size as u64, core::mem::size_of::<SizeT>()).is_err()
        || probe_user_write(old_protect as u64, core::mem::size_of::<u32>()).is_err()
    {
        return STATUS_ACCESS_VIOLATION;
    }

    let base_pointer = match read_user_object::<PVOID>(base_address as u64) {
        Ok(value) => value,
        Err(_) => return STATUS_INVALID_PARAMETER,
    };
    if base_pointer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let region_size_value = match read_user_object::<SizeT>(region_size as u64) {
        Ok(value) => value,
        Err(_) => return STATUS_INVALID_PARAMETER,
    };
    if region_size_value == 0 {
        return STATUS_INVALID_PARAMETER;
    }

    let (base, size, old) = match with_current(|vm, root| {
        vm.protect(
            root,
            base_pointer as u64,
            region_size_value as u64,
            new_protect,
        )
    }) {
        Ok(result) => result,
        Err(status) => return status,
    };
    if write_user_object(base_address as u64, &(base as PVOID)).is_err()
        || write_user_object(region_size as u64, &(size as SizeT)).is_err()
        || write_user_object(old_protect as u64, &old).is_err()
    {
        return STATUS_ACCESS_VIOLATION;
    }

    STATUS_SUCCESS
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
pub unsafe fn nt_protect_virtual_memory_kernel(
    process_handle: HANDLE,
    base_address: &mut PVOID,
    region_size: &mut SizeT,
    new_protect: u32,
    old_protect: &mut u32,
) -> NTSTATUS {
    if let Err(status) = check_current_process(process_handle, PROCESS_VM_OPERATION) {
        return status;
    }
    match with_current(|vm, root| {
        vm.protect(root, *base_address as u64, *region_size as u64, new_protect)
    }) {
        Ok((base, size, old)) => {
            *base_address = base as PVOID;
            *region_size = size as SizeT;
            *old_protect = old;
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// `MEMORY_BASIC_INFORMATION` — information about a region of pages.
#[repr(C)]
#[derive(Default)]
pub struct MemoryBasicInformation {
    pub base_address: PVOID,
    pub allocation_base: PVOID,
    pub allocation_protect: u32,
    pub _pad1: u32,
    pub region_size: u64,
    pub state: u32,
    pub protect: u32,
    pub type_: u32,
    pub _pad2: u32,
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `nt_query_virtual_memory` — returns information about a region of pages.
pub unsafe extern "C" fn nt_query_virtual_memory(
    process_handle: HANDLE,
    base_address: PVOID,
    memory_information_class: u32,
    memory_information: PVOID,
    memory_information_length: SizeT,
    return_length: *mut SizeT,
) -> NTSTATUS {
    use super::status::STATUS_ACCESS_VIOLATION;
    use crate::mm::user_copy::{copy_to_user, probe_user_write, write_user_object};

    let remote_pid = match query_target(process_handle) {
        Ok(pid) => pid,
        Err(status) => return status,
    };
    if memory_information.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if probe_user_write(
        memory_information as u64,
        core::mem::size_of::<MemoryBasicInformation>(),
    )
    .is_err()
    {
        return STATUS_ACCESS_VIOLATION;
    }
    if !return_length.is_null()
        && probe_user_write(return_length as u64, core::mem::size_of::<SizeT>()).is_err()
    {
        return STATUS_ACCESS_VIOLATION;
    }

    let (status, mbi, required_size) = query_virtual_memory_common(
        remote_pid,
        base_address,
        memory_information_class,
        memory_information_length,
    );
    if status != STATUS_SUCCESS {
        if let Some(required_size) = required_size {
            if !return_length.is_null()
                && write_user_object(return_length as u64, &required_size).is_err()
            {
                return STATUS_ACCESS_VIOLATION;
            }
        }
        return status;
    }

    if copy_to_user(
        memory_information as u64,
        mbi_as_bytes(mbi.as_ref().unwrap()),
    )
    .is_err()
    {
        return STATUS_ACCESS_VIOLATION;
    }
    if !return_length.is_null()
        && write_user_object(return_length as u64, &required_size.unwrap()).is_err()
    {
        return STATUS_ACCESS_VIOLATION;
    }
    status
}

fn query_virtual_memory_common(
    remote_pid: Option<u64>,
    base_address: PVOID,
    memory_information_class: u32,
    memory_information_length: SizeT,
) -> (NTSTATUS, Option<MemoryBasicInformation>, Option<usize>) {
    // Only MemoryBasicInformation (class 0) is supported
    if memory_information_class != 0 {
        return (STATUS_INVALID_INFO_CLASS, None, None);
    }

    let required_size = core::mem::size_of::<MemoryBasicInformation>();
    if memory_information_length < required_size {
        return (STATUS_BUFFER_TOO_SMALL, None, Some(required_size));
    }

    use super::types::mem;
    let address = base_address as u64;
    let region = match remote_pid {
        Some(pid) => crate::ps::process::query_private_memory(pid, address),
        None => with_current(|vm, root| vm.query(root, address)),
    };
    let region = match region {
        Ok(region) => region,
        Err(status) => return (status, None, None),
    };
    let information = MemoryBasicInformation {
        base_address: region.base as PVOID,
        allocation_base: region.allocation_base as PVOID,
        allocation_protect: region.allocation_protect,
        _pad1: 0,
        region_size: region.size,
        state: region.state,
        protect: region.protect,
        type_: if region.state == mem::MEM_FREE {
            0
        } else {
            mem::MEM_PRIVATE
        },
        _pad2: 0,
    };
    (STATUS_SUCCESS, Some(information), Some(required_size))
}

fn mbi_as_bytes(mbi: &MemoryBasicInformation) -> &[u8] {
    unsafe {
        core::slice::from_raw_parts(
            mbi as *const MemoryBasicInformation as *const u8,
            core::mem::size_of::<MemoryBasicInformation>(),
        )
    }
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `nt_read_virtual_memory` — copy bytes from the current process.
pub unsafe extern "C" fn nt_read_virtual_memory(
    process_handle: HANDLE,
    base_address: PVOID,
    buffer: PVOID,
    number_of_bytes_to_read: SizeT,
    number_of_bytes_read: *mut SizeT,
) -> NTSTATUS {
    if buffer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    rw_virtual_memory_impl(
        process_handle,
        base_address,
        buffer,
        number_of_bytes_to_read,
        number_of_bytes_read,
        true,
    )
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
pub unsafe extern "C" fn nt_write_virtual_memory(
    process_handle: HANDLE,
    base_address: PVOID,
    buffer: PVOID,
    number_of_bytes_to_write: SizeT,
    number_of_bytes_written: *mut SizeT,
) -> NTSTATUS {
    if buffer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    rw_virtual_memory_impl(
        process_handle,
        base_address,
        buffer,
        number_of_bytes_to_write,
        number_of_bytes_written,
        false,
    )
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// Stage a self-process transfer through the checked user-copy primitives.
unsafe fn rw_virtual_memory_impl(
    process_handle: HANDLE,
    base_address: PVOID,
    buffer: PVOID,
    size: SizeT,
    bytes_transferred: *mut SizeT,
    is_read: bool,
) -> NTSTATUS {
    use crate::mm::user_copy::{
        copy_from_user, copy_to_user, probe_user_read, probe_user_write, write_user_object,
    };

    let access = if is_read {
        PROCESS_VM_READ
    } else {
        PROCESS_VM_WRITE
    };
    if let Err(status) = check_current_process(process_handle, access) {
        return status;
    }
    if !bytes_transferred.is_null()
        && probe_user_write(bytes_transferred as u64, core::mem::size_of::<SizeT>()).is_err()
    {
        return STATUS_ACCESS_VIOLATION;
    }
    let (source, destination) = if is_read {
        (base_address as u64, buffer as u64)
    } else {
        (buffer as u64, base_address as u64)
    };
    if size != 0 {
        if probe_user_read(source, size).is_err() || probe_user_write(destination, size).is_err() {
            return STATUS_ACCESS_VIOLATION;
        }
        let mut data = Vec::new();
        if data.try_reserve_exact(size).is_err() {
            return STATUS_NO_MEMORY;
        }
        data.resize(size, 0);
        if copy_from_user(&mut data, source).is_err() || copy_to_user(destination, &data).is_err() {
            return STATUS_ACCESS_VIOLATION;
        }
    }

    if !bytes_transferred.is_null() && write_user_object(bytes_transferred as u64, &size).is_err() {
        return STATUS_ACCESS_VIOLATION;
    }
    STATUS_SUCCESS
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
pub unsafe fn nt_query_virtual_memory_kernel(
    process_handle: HANDLE,
    base_address: PVOID,
    memory_information_class: u32,
    memory_information: &mut MemoryBasicInformation,
    memory_information_length: SizeT,
    return_length: &mut SizeT,
) -> NTSTATUS {
    let remote_pid = match query_target(process_handle) {
        Ok(pid) => pid,
        Err(status) => return status,
    };
    let (status, information, required) = query_virtual_memory_common(
        remote_pid,
        base_address,
        memory_information_class,
        memory_information_length,
    );
    if let Some(information) = information {
        *memory_information = information;
    }
    if let Some(required) = required {
        *return_length = required;
    }
    status
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
pub unsafe fn nt_read_virtual_memory_kernel(
    process_handle: HANDLE,
    base_address: PVOID,
    buffer: &mut [u8],
    number_of_bytes_read: &mut SizeT,
) -> NTSTATUS {
    if base_address.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let length = buffer.len();
    unsafe {
        core::ptr::copy_nonoverlapping(base_address as *const u8, buffer.as_mut_ptr(), length);
    }
    *number_of_bytes_read = length;
    let _ = process_handle;
    STATUS_SUCCESS
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
pub unsafe fn nt_write_virtual_memory_kernel(
    process_handle: HANDLE,
    base_address: PVOID,
    buffer: &[u8],
    number_of_bytes_written: &mut SizeT,
) -> NTSTATUS {
    if base_address.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let length = buffer.len();
    unsafe {
        core::ptr::copy_nonoverlapping(buffer.as_ptr(), base_address as *mut u8, length);
    }
    *number_of_bytes_written = length;
    let _ = process_handle;
    STATUS_SUCCESS
}
