//! ntdll — Nt* thread APIs
//
//! `nt_create_thread`, `nt_open_thread`, `nt_terminate_thread`,
//! `nt_query_information_thread`, `nt_yield_execution`. The
//! underlying thread objects live in `ps::thread`; we wrap them
//! in the ntdll handle table so kernel32's get_thread_id etc.
//! can find them.
//
//! References: MSDN Library "Windows 7" — `ntdll.dll` thread
//! APIs.

use super::file::{
    alloc_thread_handle, exited_thread_information, free_handle, reference_thread_with_access,
    signal_thread_exit,
};
use super::status::{
    STATUS_ACCESS_DENIED, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_HANDLE,
    STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED, STATUS_PENDING,
    STATUS_SUCCESS,
};
use super::types::{client_id, ThreadBasicInformation, HANDLE, NTSTATUS, PVOID};
use crate::mm::user_copy::{copy_to_user, probe_user_write, read_user_object, write_user_object};
use crate::ps::thread::{get_current_ethread, Ethread};

const STATUS_INVALID_CID: NTSTATUS = 0xC000000Bu32 as i32;
const THREAD_TERMINATE: u32 = 0x0001;
const THREAD_SUSPEND_RESUME: u32 = 0x0002;
const THREAD_GET_CONTEXT: u32 = 0x0008;
const THREAD_SET_CONTEXT: u32 = 0x0010;
const THREAD_SET_INFORMATION: u32 = 0x0020;
const THREAD_QUERY_INFORMATION: u32 = 0x0040;
pub(crate) const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;
const THREAD_ALL_ACCESS: u32 = 0x001f_ffff;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;

/// AMD64 CONTEXT for NtGetContextThread and NtSetContextThread.
#[repr(C, align(16))]
#[derive(Default, Clone, Copy)]
pub struct Context {
    pub p1_home: u64,
    pub p2_home: u64,
    pub p3_home: u64,
    pub p4_home: u64,
    pub p5_home: u64,
    pub p6_home: u64,
    /// Context flags - determines which registers are valid
    pub context_flags: u32,
    /// Segment registers
    pub mx_csr: u32,
    pub seg_cs: u16,
    pub seg_ds: u16,
    pub seg_es: u16,
    pub seg_fs: u16,
    pub seg_gs: u16,
    pub seg_ss: u16,
    pub eflags: u32,
    /// Integer registers
    pub dr0: u64,
    pub dr1: u64,
    pub dr2: u64,
    pub dr3: u64,
    pub dr6: u64,
    pub dr7: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rbx: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub float_save: XSaveFormat,
    pub vector_register: [M128A; 26],
    pub vector_control: u64,
    pub debug_control: u64,
    pub last_branch_to_rip: u64,
    pub last_branch_from_rip: u64,
    pub last_exception_to_rip: u64,
    pub last_exception_from_rip: u64,
}

/// A 128-bit vector register value.
#[repr(C, align(16))]
#[derive(Default, Clone, Copy)]
pub struct M128A {
    pub low: u64,
    pub high: u64,
}

/// x64 `XSAVE_FORMAT` / `XMM_SAVE_AREA32` used by `CONTEXT`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct XSaveFormat {
    pub control_word: u16,
    pub status_word: u16,
    pub tag_word: u8,
    pub reserved1: u8,
    pub error_opcode: u16,
    pub error_offset: u32,
    pub error_selector: u16,
    pub reserved2: u16,
    pub data_offset: u32,
    pub data_selector: u16,
    pub reserved3: u16,
    pub mx_csr: u32,
    pub mx_csr_mask: u32,
    pub float_registers: [M128A; 8],
    pub xmm_registers: [M128A; 16],
    pub reserved4: [u8; 96],
}

impl Default for XSaveFormat {
    fn default() -> Self {
        Self {
            control_word: 0,
            status_word: 0,
            tag_word: 0,
            reserved1: 0,
            error_opcode: 0,
            error_offset: 0,
            error_selector: 0,
            reserved2: 0,
            data_offset: 0,
            data_selector: 0,
            reserved3: 0,
            mx_csr: 0,
            mx_csr_mask: 0,
            float_registers: [M128A::default(); 8],
            xmm_registers: [M128A::default(); 16],
            reserved4: [0; 96],
        }
    }
}

const _: () = {
    use core::mem::{align_of, offset_of, size_of};
    assert!(size_of::<Context>() == 0x4d0 && align_of::<Context>() == 16);
    assert!(offset_of!(Context, context_flags) == 0x30);
    assert!(offset_of!(Context, rax) == 0x78 && offset_of!(Context, rcx) == 0x80);
    assert!(offset_of!(Context, rdx) == 0x88 && offset_of!(Context, rbx) == 0x90);
    assert!(offset_of!(Context, rsp) == 0x98 && offset_of!(Context, rbp) == 0xa0);
    assert!(offset_of!(Context, rsi) == 0xa8 && offset_of!(Context, rdi) == 0xb0);
    assert!(offset_of!(Context, rip) == 0xf8);
    assert!(offset_of!(Context, float_save) == 0x100 && size_of::<XSaveFormat>() == 0x200);
    assert!(offset_of!(XSaveFormat, xmm_registers) == 0xa0);
    assert!(offset_of!(Context, vector_register) == 0x300);
};

pub const CONTEXT_AMD64: u32 = 0x0010_0000;
pub const CONTEXT_CONTROL: u32 = CONTEXT_AMD64 | 0x01;
pub const CONTEXT_INTEGER: u32 = CONTEXT_AMD64 | 0x02;
pub const CONTEXT_SEGMENTS: u32 = CONTEXT_AMD64 | 0x04;
pub const CONTEXT_FLOATING_POINT: u32 = CONTEXT_AMD64 | 0x08;
pub const CONTEXT_DEBUG_REGISTERS: u32 = CONTEXT_AMD64 | 0x10;
pub const CONTEXT_FULL: u32 = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT;
pub const CONTEXT_XSTATE: u32 = CONTEXT_AMD64 | 0x40;

/// Return the NT pseudo-handle for the calling thread.
pub unsafe extern "C" fn nt_current_thread() -> HANDLE {
    -2isize as HANDLE
}

fn current_thread() -> Result<*mut Ethread, NTSTATUS> {
    let current = get_current_ethread();
    if current.is_null() {
        Err(STATUS_INVALID_HANDLE)
    } else {
        Ok(current)
    }
}

pub(crate) fn current_thread_from_handle(
    handle: HANDLE,
    access: u32,
) -> Result<*mut Ethread, NTSTATUS> {
    let current = current_thread()?;
    if handle == unsafe { nt_current_thread() } {
        return Ok(current);
    }
    let tid = reference_thread_with_access(handle, access)?;
    if tid != unsafe { (*current).client_id.unique_thread } {
        return Err(STATUS_ACCESS_DENIED);
    }
    Ok(current)
}

fn unavailable_thread_operation(handle: HANDLE, access: u32) -> NTSTATUS {
    current_thread_from_handle(handle, access)
        .map_or_else(|status| status, |_| STATUS_NOT_IMPLEMENTED)
}

fn unavailable_thread_creation(
    thread_handle: *mut HANDLE,
    entry: *const core::ffi::c_void,
) -> NTSTATUS {
    if thread_handle.is_null() || entry.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    probe_user_write(thread_handle as u64, core::mem::size_of::<HANDLE>())
        .map_or_else(|status| status, |()| STATUS_NOT_IMPLEMENTED)
}

/// Legacy thread creation uses the caller's initial CONTEXT and INITIAL_TEB.
///
/// # Safety
/// Pointer arguments are untrusted user addresses.
pub unsafe extern "C" fn nt_create_thread(
    thread_handle: *mut HANDLE,
    _desired_access: u32,
    _object_attributes: *mut super::types::ObjectAttributes,
    _process_handle: HANDLE,
    _client_id: *mut client_id,
    context: *const Context,
    initial_teb: PVOID,
    _create_suspended: u8,
) -> NTSTATUS {
    if context.is_null() || initial_teb.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unavailable_thread_creation(thread_handle, context.cast())
}

/// Open the calling thread. Other threads require a pinned lifetime and access policy.
///
/// # Safety
/// Pointer arguments are untrusted user addresses.
pub unsafe extern "C" fn nt_open_thread(
    thread_handle: *mut HANDLE,
    desired_access: u32,
    object_attributes: *mut super::types::ObjectAttributes,
    client_id: *mut client_id,
) -> NTSTATUS {
    if thread_handle.is_null() || client_id.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if let Err(status) = probe_user_write(thread_handle as u64, core::mem::size_of::<HANDLE>()) {
        return status;
    }
    let inherit = match super::process::client_open_attributes(object_attributes) {
        Ok(inherit) => inherit,
        Err(status) => return status,
    };
    let requested: client_id = match read_user_object(client_id as u64) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let current = match current_thread() {
        Ok(thread) => unsafe { (*thread).client_id },
        Err(status) => return status,
    };
    if !requested.unique_process.is_null()
        && requested.unique_process as u64 != current.unique_process
    {
        return STATUS_ACCESS_DENIED;
    }
    if requested.unique_thread as u64 != current.unique_thread || current.unique_thread == 0 {
        return STATUS_INVALID_CID;
    }
    let mut granted = desired_access;
    if granted & MAXIMUM_ALLOWED != 0 {
        granted = (granted & !MAXIMUM_ALLOWED) | THREAD_ALL_ACCESS;
    }
    if granted & !THREAD_ALL_ACCESS != 0 {
        return STATUS_ACCESS_DENIED;
    }
    if granted & THREAD_QUERY_INFORMATION != 0 {
        granted |= THREAD_QUERY_LIMITED_INFORMATION;
    }
    let handle = match alloc_thread_handle(current.unique_thread, granted, inherit) {
        Ok(handle) => handle,
        Err(status) => return status,
    };
    if let Err(status) = write_user_object(thread_handle as u64, &handle) {
        free_handle(handle);
        return status;
    }
    STATUS_SUCCESS
}

/// # Safety
/// Must be called from the active native user thread's syscall dispatcher.
pub unsafe extern "C" fn nt_terminate_thread(thread_handle: HANDLE, exit_status: u32) -> NTSTATUS {
    let handle = if thread_handle.is_null() {
        unsafe { nt_current_thread() }
    } else {
        thread_handle
    };
    match current_thread_from_handle(handle, THREAD_TERMINATE) {
        Ok(thread) if crate::ps::process::is_only_user_thread(thread) => {
            crate::ps::process::process_exit(exit_status)
        }
        Ok(_) => STATUS_NOT_IMPLEMENTED,
        Err(status) => status,
    }
}

/// # Safety
/// The optional output pointer is an untrusted user address and is never written on failure.
pub unsafe extern "C" fn nt_suspend_thread(
    thread_handle: HANDLE,
    _previous_suspend_count: *mut u32,
) -> NTSTATUS {
    unavailable_thread_operation(thread_handle, THREAD_SUSPEND_RESUME)
}

/// # Safety
/// The optional output pointer is an untrusted user address and is never written on failure.
pub unsafe extern "C" fn nt_resume_thread(
    thread_handle: HANDLE,
    _previous_suspend_count: *mut u32,
) -> NTSTATUS {
    unavailable_thread_operation(thread_handle, THREAD_SUSPEND_RESUME)
}

/// # Safety
/// Pointer arguments are untrusted user addresses.
pub unsafe extern "C" fn nt_query_information_thread(
    thread_handle: HANDLE,
    thread_information_class: u32,
    thread_information: PVOID,
    thread_information_length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    let retained = if thread_handle == unsafe { nt_current_thread() } {
        None
    } else {
        match exited_thread_information(thread_handle, THREAD_QUERY_LIMITED_INFORMATION) {
            Ok(info) => info,
            Err(status) => return status,
        }
    };
    let output = match retained {
        Some(info) => info,
        None => match current_thread_from_handle(thread_handle, THREAD_QUERY_LIMITED_INFORMATION) {
            Ok(thread) => basic_information_bytes(
                unsafe { &*thread },
                STATUS_PENDING,
                nt_current_teb() as u64,
            ),
            Err(status) => return status,
        },
    };
    match thread_information_class {
        0 => (),
        4 => return STATUS_NOT_IMPLEMENTED,
        _ => return STATUS_INVALID_INFO_CLASS,
    }
    const LENGTH: usize = core::mem::size_of::<ThreadBasicInformation>();
    const _: () = assert!(LENGTH == 48);
    if thread_information_length as usize != LENGTH {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    if !return_length.is_null() {
        if let Err(status) = probe_user_write(return_length as u64, core::mem::size_of::<u32>()) {
            return status;
        }
    }
    if let Err(status) = copy_to_user(thread_information as u64, &output) {
        return status;
    }
    if !return_length.is_null() {
        if let Err(status) = write_user_object(return_length as u64, &(LENGTH as u32)) {
            return status;
        }
    }
    STATUS_SUCCESS
}

fn basic_information_bytes(thread: &Ethread, status: NTSTATUS, teb: u64) -> [u8; 48] {
    let mut output = [0u8; 48];
    output[0..4].copy_from_slice(&status.to_le_bytes());
    output[8..16].copy_from_slice(&teb.to_le_bytes());
    output[16..24].copy_from_slice(&thread.client_id.unique_process.to_le_bytes());
    output[24..32].copy_from_slice(&thread.client_id.unique_thread.to_le_bytes());
    output[32..40].copy_from_slice(&thread.kthread.affinity_mask.to_le_bytes());
    output[40..44].copy_from_slice(&i32::from(thread.kthread.priority).to_le_bytes());
    output[44..48].copy_from_slice(&i32::from(thread.kthread.base_priority).to_le_bytes());
    output
}

pub(crate) fn publish_thread_exit(thread: &Ethread, status: u32, teb: u64) {
    signal_thread_exit(
        thread.client_id.unique_thread,
        basic_information_bytes(thread, status as NTSTATUS, teb),
    );
}

/// `nt_yield_execution` — yield the timeslice of the current
/// thread. Routed to the kernel scheduler.
pub extern "C" fn nt_yield_execution() -> NTSTATUS {
    crate::ke::scheduler::yield_();
    STATUS_SUCCESS
}

/// `nt_current_teb` — returns the TEB pointer for the current
/// thread. Useful for the kernel32 layer.
///
/// On x86_64, the TEB is stored at GS:0, which points to the
/// current Thread environment Block.
pub extern "C" fn nt_current_teb() -> PVOID {
    crate::arch::current_teb().unwrap_or(0) as PVOID
}

/// # Safety
/// Pointer arguments are untrusted user addresses.
pub unsafe extern "C" fn nt_create_thread_ex(
    thread_handle: *mut HANDLE,
    _desired_access: u32,
    _object_attributes: *mut super::types::ObjectAttributes,
    _process_handle: HANDLE,
    start_routine: PVOID,
    _start_context: PVOID,
    _create_flags: u32,
    _zero_bits: usize,
    _stack_size: usize,
    _maximum_stack_size: usize,
    _attribute_list: PVOID,
) -> NTSTATUS {
    unavailable_thread_creation(thread_handle, start_routine)
}

/// # Safety
/// The context is a user address; no kernel scheduler context is exported.
pub unsafe extern "C" fn nt_get_context_thread(
    thread_handle: HANDLE,
    _context: *mut Context,
) -> NTSTATUS {
    unavailable_thread_operation(thread_handle, THREAD_GET_CONTEXT)
}

/// # Safety
/// The context is a user address; no kernel scheduler context is mutated.
pub unsafe extern "C" fn nt_set_context_thread(
    thread_handle: HANDLE,
    _context: *const Context,
) -> NTSTATUS {
    unavailable_thread_operation(thread_handle, THREAD_SET_CONTEXT)
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `nt_queue_apc_thread` — shares the native APC boundary. Delivery is explicitly
/// unsupported until a user-return trampoline and context restoration exist.
pub unsafe extern "C" fn nt_queue_apc_thread(
    thread_handle: HANDLE,
    apc_routine: PVOID,
    apc_argument1: PVOID,
    apc_argument2: PVOID,
    apc_argument3: PVOID,
) -> NTSTATUS {
    // SAFETY: the APC boundary treats all arguments as untrusted scalar values.
    unsafe {
        super::apc::nt_queue_apc_thread(
            thread_handle,
            apc_routine,
            apc_argument1,
            apc_argument2,
            apc_argument3,
        )
    }
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `nt_set_information_thread` — set thread information.
pub unsafe extern "C" fn nt_set_information_thread(
    thread_handle: HANDLE,
    thread_information_class: u32,
    _thread_information: PVOID,
    _thread_information_length: u32,
) -> NTSTATUS {
    match thread_information_class {
        17 | 19 => unavailable_thread_operation(thread_handle, THREAD_SET_INFORMATION),
        _ => STATUS_INVALID_INFO_CLASS,
    }
}
