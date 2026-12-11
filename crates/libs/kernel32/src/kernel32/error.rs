//! kernel32 — error handling
//
//! `get_last_error` / `set_last_error` and `format_message_w`. Each
//! native user thread has its own last-error value. Bootstrap callers
//! without a native user thread use a separate fallback value.

use super::types::{BOOL, DWORD, TRUE};
use crate::ke::sync::Spinlock;
use alloc::string::String;
use alloc::vec::Vec;
use core::ptr;

extern crate alloc;

pub const TLS_OUT_OF_INDEXES: u32 = 0xFFFFFFFF;

const IGNORE_INSERTS: DWORD = 0x0200;
const FROM_STRING: DWORD = 0x0400;
const FROM_HMODULE: DWORD = 0x0800;
const FROM_SYSTEM: DWORD = 0x1000;
const ARGUMENT_ARRAY: DWORD = 0x2000;
const WIDTH_MASK: DWORD = 0xff;
const MAX_MESSAGE_UNITS: usize = 32_767;

static LAST_ERROR: Spinlock<u32> = Spinlock::new(0);

/// `get_last_error`.
pub extern "C" fn get_last_error() -> DWORD {
    crate::libs::ntdll::tls::native_last_error().unwrap_or_else(|| *LAST_ERROR.lock())
}

/// `set_last_error`.
pub extern "C" fn set_last_error(code: DWORD) {
    if !crate::libs::ntdll::tls::set_native_last_error(code) {
        *LAST_ERROR.lock() = code;
    }
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `format_message_w` renders supported system and literal messages as UTF-16.
pub unsafe extern "C" fn format_message_w(
    flags: DWORD,
    source: usize,
    message_id: DWORD,
    language_id: u32,
    buffer: *mut u16,
    buffer_size: DWORD,
    arguments: *const usize,
) -> DWORD {
    if buffer.is_null() {
        set_last_error(87);
        return 0;
    }
    if buffer_size == 0 {
        set_last_error(122);
        return 0;
    }
    let message = match message_text(flags, source, message_id, language_id, arguments, false) {
        Ok(message) => message,
        Err(error) => {
            set_last_error(error);
            return 0;
        }
    };
    let copy = message.len().min(buffer_size as usize - 1);
    ptr::copy_nonoverlapping(message.as_ptr(), buffer, copy);
    *buffer.add(copy) = 0;
    if copy != message.len() {
        set_last_error(122);
        return 0;
    }
    copy as DWORD
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `format_message_a` renders ASCII system messages and preserves ANSI literal bytes.
pub unsafe extern "C" fn format_message_a(
    flags: DWORD,
    source: usize,
    message_id: DWORD,
    language_id: u32,
    buffer: *mut i8,
    buffer_size: DWORD,
    arguments: *const usize,
) -> DWORD {
    if buffer.is_null() {
        set_last_error(87);
        return 0;
    }
    if buffer_size == 0 {
        set_last_error(122);
        return 0;
    }
    let message = match message_text(flags, source, message_id, language_id, arguments, true) {
        Ok(message) => message,
        Err(error) => {
            set_last_error(error);
            return 0;
        }
    };
    let copy = message.len().min(buffer_size as usize - 1);
    for (index, &unit) in message[..copy].iter().enumerate() {
        *buffer.add(index) = unit as i8;
    }
    *buffer.add(copy) = 0;
    if copy != message.len() {
        set_last_error(122);
        return 0;
    }
    copy as DWORD
}

unsafe fn literal_message(source: usize, ansi: bool) -> Result<Vec<u16>, DWORD> {
    if source == 0 {
        return Err(87);
    }
    let mut units = Vec::new();
    for index in 0..=MAX_MESSAGE_UNITS {
        let unit = if ansi {
            u16::from(*(source as *const u8).add(index))
        } else {
            *(source as *const u16).add(index)
        };
        if unit == 0 {
            return Ok(units);
        }
        units.push(unit);
    }
    Err(87)
}

unsafe fn message_text(
    flags: DWORD,
    source: usize,
    message_id: DWORD,
    language_id: DWORD,
    arguments: *const usize,
    ansi: bool,
) -> Result<Vec<u16>, DWORD> {
    let mode = flags & (FROM_STRING | FROM_HMODULE | FROM_SYSTEM);
    if !matches!(mode, FROM_STRING | FROM_SYSTEM) {
        return Err(87);
    }
    let allowed = mode | IGNORE_INSERTS | ARGUMENT_ARRAY | WIDTH_MASK;
    let width = flags & WIDTH_MASK;
    if flags & !allowed != 0 || !matches!(width, 0 | WIDTH_MASK) {
        return Err(50);
    }
    let template = if mode == FROM_STRING {
        literal_message(source, ansi)?
    } else {
        if !matches!(language_id, 0 | 0x0409) {
            return Err(1815);
        }
        let text = match message_id {
            0 => "The operation completed successfully.",
            1 => "Incorrect function.",
            2 => "The system cannot find the file specified.",
            3 => "The system cannot find the path specified.",
            5 => "Access is denied.",
            6 => "The handle is invalid.",
            8 => "Not enough storage is available to process this command.",
            14 => "Not enough storage is available to complete this operation.",
            21 => "The device is not ready.",
            32 => "The process cannot access the file because it is being used by another process.",
            80 => "The file exists.",
            87 => "The parameter is incorrect.",
            112 => "There is not enough space on the disk.",
            122 => "The data area passed to a system call is too small.",
            123 => "The filename, directory name, or volume label syntax is incorrect.",
            126 => "The specified module could not be found.",
            127 => "The specified procedure could not be found.",
            183 => "Cannot create a file when that file already exists.",
            193 => "%1 is not a valid Win32 application.",
            487 => "Attempt to access invalid address.",
            998 => "Invalid access to memory location.",
            _ => return Err(317),
        };
        text.encode_utf16().chain([13, 10]).collect()
    };
    let mut result = Vec::new();
    let mut cursor = 0;
    while let Some(&unit) = template.get(cursor) {
        cursor += 1;
        match unit {
            10 | 13 => {
                if unit == 13 && template.get(cursor) == Some(&10) {
                    cursor += 1;
                }
                if width == 0 {
                    result.extend([13, 10]);
                } else {
                    result.push(32);
                }
            }
            37 if flags & IGNORE_INSERTS == 0 => {
                let escape = *template.get(cursor).ok_or(87u32)?;
                cursor += 1;
                match escape {
                    48 => break,
                    49..=57 => {
                        let mut number = usize::from(escape - 48);
                        if let Some(&next @ 48..=57) = template.get(cursor) {
                            number = number * 10 + usize::from(next - 48);
                            cursor += 1;
                        }
                        if template.get(cursor) == Some(&33) {
                            let format = &template[cursor + 1..];
                            let end = format.iter().position(|&unit| unit == 33).ok_or(87u32)?;
                            if format[..end] != [115] {
                                return Err(50);
                            }
                            cursor += end + 2;
                        }
                        if arguments.is_null() {
                            return Err(87);
                        }
                        if flags & ARGUMENT_ARRAY == 0 {
                            return Err(50);
                        }
                        result.extend(literal_message(*arguments.add(number - 1), ansi)?);
                    }
                    98 => result.push(32),
                    110 => result.extend([13, 10]),
                    114 => result.push(13),
                    116 => result.push(9),
                    _ => result.push(escape),
                }
            }
            _ => result.push(unit),
        }
        if result.len() > MAX_MESSAGE_UNITS {
            return Err(122);
        }
    }
    Ok(result)
}

/// `tls_alloc` / `tls_free` / `tls_get_value` / `tls_set_value` —
/// thread local storage. The bootstrap returns a fixed slot.
pub extern "C" fn tls_alloc() -> DWORD {
    0
}
pub extern "C" fn tls_free(_index: DWORD) -> BOOL {
    TRUE
}
pub extern "C" fn tls_get_value(_index: DWORD) -> usize {
    0
}
pub extern "C" fn tls_set_value(_index: DWORD, _value: usize) -> BOOL {
    TRUE
}

/// `get_last_error` again, the last-error accessor is its
/// own sub-module so the smoke test can verify the
/// value is sticky.///
/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `output_debug_string_w` — emit a string to the kernel
/// debugger (we route to `kprintln!`).
pub unsafe extern "C" fn output_debug_string_w(message: *const u16) {
    if message.is_null() {
        return;
    }
    let mut len = 0;
    while *message.add(len) != 0 {
        len += 1;
    }
    let slice = core::slice::from_raw_parts(message, len);
    // Naive UTF-16 → UTF-8 conversion.
    let mut buf = String::new();
    for &c in slice {
        if let Some(ch) = char::from_u32(c as u32) {
            buf.push(ch);
        }
    }
    // crate::kprintln!("[ODS] {}", buf);
}

pub fn u16_w(s: &str) -> alloc::vec::Vec<u16> {
    let mut v = alloc::vec::Vec::with_capacity(s.len() + 1);
    for c in s.encode_utf16() {
        v.push(c);
    }
    v.push(0);
    v
}
