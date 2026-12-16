//! kernel32 — process management
//
//! `create_process_w`, `exit_process`, `terminate_process`,
//! `get_current_process`, `get_current_process_id`,
//! `get_exit_code_process`, `wait_for_single_object`,
//! `get_process_id`.

extern crate alloc;

use super::error::set_last_error;
use super::types::{BOOL, DWORD, FALSE, HANDLE, HANDLE_CURRENT_PROCESS, LPSTR, TRUE};
use crate::libs::ntdll::process as ntdll_process;
use crate::libs::ntdll::status::STATUS_SUCCESS;
use alloc::string::String;
use core::ptr;

pub mod creation {
    pub const DEBUG_PROCESS: u32 = 0x0000_0001;
    pub const DEBUG_ONLY_THIS_PROCESS: u32 = 0x0000_0002;
    pub const CREATE_SUSPENDED: u32 = 0x0000_0004;
    pub const DETACHED_PROCESS: u32 = 0x0000_0008;
    pub const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
    pub const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    pub const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
    pub const CREATE_SEPARATE_WOW_VDM: u32 = 0x0000_0800;
    pub const CREATE_SHARED_WOW_VDM: u32 = 0x0000_1000;
    pub const CREATE_FORCEDOS: u32 = 0x0000_2000;
    pub const CREATE_IGNORE_SYSTEM_DEFAULT: u32 = 0x8000_0000;
    pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    pub const CREATE_DEFAULT_ERROR_MODE: u32 = 0x0400_0000;
    pub const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
}

/// `STARTUPINFO` (subset).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct StartupInfoW {
    pub cb: DWORD,
    pub lp_reserved: LPSTR,
    pub lp_desktop: LPSTR,
    pub lp_title: LPSTR,
    pub dw_x: DWORD,
    pub dw_y: DWORD,
    pub dw_x_size: DWORD,
    pub dw_y_size: DWORD,
    pub dw_x_count_chars: DWORD,
    pub dw_y_count_chars: DWORD,
    pub dw_fill_attribute: DWORD,
    pub dw_flags: DWORD,
    pub w_show_window: u16,
    pub cb_reserved2: u16,
    pub lp_reserved2: *mut u8,
    pub h_std_input: HANDLE,
    pub h_std_output: HANDLE,
    pub h_std_error: HANDLE,
}

impl Default for StartupInfoW {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

/// `PROCESS_INFORMATION`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ProcessInformation {
    pub h_process: HANDLE,
    pub h_thread: HANDLE,
    pub dw_process_id: DWORD,
    pub dw_thread_id: DWORD,
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
unsafe fn wide_to_string(p: *const u16) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let mut len = 0;
    while *p.add(len) != 0 {
        len += 1;
    }
    let slice = core::slice::from_raw_parts(p, len);
    let mut out = String::new();
    for &c in slice {
        if let Some(ch) = char::from_u32(c as u32) {
            out.push(ch);
        }
    }
    Some(out)
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `create_process_w`.
pub unsafe extern "C" fn create_process_w(
    application_name: *const u16,
    command_line: *mut u16,
    _process_attrs: *const u8,
    _thread_attrs: *const u8,
    inherit_handles: BOOL,
    creation_flags: DWORD,
    _environment: *const u16,
    _current_directory: *const u16,
    startup_info: *const StartupInfoW,
    process_info: *mut ProcessInformation,
) -> BOOL {
    let name_ptr = if application_name.is_null() {
        command_line
    } else {
        application_name
    };
    if name_ptr.is_null() {
        set_last_error(87);
        return FALSE;
    }
    let display_name = match wide_to_string(name_ptr) {
        Some(s) => s,
        None => {
            set_last_error(123);
            return FALSE;
        }
    };
    let _ = (creation_flags, startup_info);
    if inherit_handles != FALSE || process_info.is_null() {
        set_last_error(50);
        return FALSE;
    }
    let (handle, pid) = match ntdll_process::create_process_kernel(&display_name, 0x001f_0fff) {
        Ok(created) => created,
        Err(status) => {
            set_last_error(crate::libs::ntdll::status::nt_status_to_dos_error(status));
            return FALSE;
        }
    };
    *process_info = ProcessInformation {
        h_process: handle,
        h_thread: ptr::null_mut(),
        dw_process_id: pid as u32,
        dw_thread_id: 0,
    };
    TRUE
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `exit_process` — terminate the current process with the
/// supplied exit code.
pub unsafe extern "C" fn exit_process(exit_code: u32) -> ! {
    ntdll_process::nt_terminate_process(HANDLE_CURRENT_PROCESS, exit_code as i32);
    loop {
        core::hint::spin_loop();
    }
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `terminate_process`.
pub unsafe extern "C" fn terminate_process(process: HANDLE, exit_code: u32) -> BOOL {
    if ntdll_process::nt_terminate_process(process, exit_code as i32) == STATUS_SUCCESS {
        TRUE
    } else {
        set_last_error(6);
        FALSE
    }
}

/// `get_current_process` / `get_current_process_id`.
pub extern "C" fn get_current_process() -> HANDLE {
    HANDLE_CURRENT_PROCESS
}
pub extern "C" fn get_current_process_id() -> DWORD {
    crate::ps::process::PID_SYSTEM as u32
}
pub extern "C" fn get_process_id(process: HANDLE) -> DWORD {
    if process.is_null() {
        return 0;
    }
    crate::ps::process::PID_SYSTEM as u32
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `get_exit_code_process` — we always report `STILL_ACTIVE`.
pub unsafe extern "C" fn get_exit_code_process(_process: HANDLE, exit_code: *mut DWORD) -> BOOL {
    if exit_code.is_null() {
        set_last_error(87);
        return FALSE;
    }
    *exit_code = 259; // STILL_ACTIVE
    TRUE
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `open_process`.
pub unsafe extern "C" fn open_process(
    desired_access: DWORD,
    inherit_handle: BOOL,
    process_id: DWORD,
) -> HANDLE {
    if process_id == 0 {
        set_last_error(87);
        return ptr::null_mut();
    }
    match ntdll_process::open_current_process_handle(
        u64::from(process_id),
        desired_access,
        inherit_handle != FALSE,
    ) {
        Ok(handle) => handle,
        Err(status) => {
            let error = if status == 0xC000000Bu32 as i32 {
                87 // ERROR_INVALID_PARAMETER for an unknown process ID.
            } else {
                crate::libs::ntdll::status::nt_status_to_dos_error(status)
            };
            set_last_error(error);
            ptr::null_mut()
        }
    }
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `wait_for_single_object` re-exported for process wait.
///
/// Preserve the Win32 timeout through the shared synchronization wrapper.
pub unsafe extern "C" fn wait_for_single_object(handle: HANDLE, ms: DWORD) -> DWORD {
    super::sync::wait_for_single_object(handle, ms)
}
