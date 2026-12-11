//! kernel32 — time APIs
//
//! `get_system_time`, `get_local_time`, `get_tick_count`,
//! `get_tick_count64`, `query_performance_counter`,
//! `query_performance_frequency`, `get_system_time_as_file_time`.
//! All values are sourced from the kernel's time source.

use super::types::DWORD;

#[path = "system_time.rs"]
mod system_time;
pub use system_time::SystemTime;
use system_time::system_time_from_filetime;

/// `FILETIME` — 8-byte struct (100ns since 1601-01-01).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FileTime {
    pub low: u32,
    pub high: u32,
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `get_system_time`.
pub unsafe extern "C" fn get_system_time(out: *mut SystemTime) {
    if out.is_null() {
        return;
    }
    *out = system_time_from_filetime(crate::ke::time::get_system_time());
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `get_local_time` — same as `get_system_time` since we
/// have no concept of time zones.
pub unsafe extern "C" fn get_local_time(out: *mut SystemTime) {
    get_system_time(out);
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `get_system_time_as_file_time`.
pub unsafe extern "C" fn get_system_time_as_file_time(out: *mut FileTime) {
    if out.is_null() {
        return;
    }
    let ft = crate::ke::time::get_system_time();
    (*out).low = ft as u32;
    (*out).high = (ft >> 32) as u32;
}

/// `get_tick_count` — milliseconds since boot, lower 32 bits.
pub extern "C" fn get_tick_count() -> DWORD {
    get_tick_count64() as DWORD
}

/// `get_tick_count64` — milliseconds since boot, full 64 bits.
pub extern "C" fn get_tick_count64() -> u64 {
    crate::ke::time::get_interrupt_time() / 10_000
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `query_performance_counter`.
pub unsafe extern "C" fn query_performance_counter(counter: *mut i64) -> i32 {
    if counter.is_null() {
        return 0;
    }
    *counter = crate::libs::ntdll::clock::sample_performance_counter().0 as i64;
    1
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// `query_performance_frequency` — native clock rate (currently 1000 Hz).
pub unsafe extern "C" fn query_performance_frequency(freq: *mut i64) -> i32 {
    if freq.is_null() {
        return 0;
    }
    *freq = crate::libs::ntdll::clock::sample_performance_counter().1 as i64;
    1
}

/// Delay for the requested milliseconds; zero yields the current quantum.
pub extern "C" fn sleep(ms: DWORD) {
    let _ = super::sleep::sleep_ex(ms, false);
}

/// `sleep_ex` — same as `sleep` plus the alertable flag.
pub extern "C" fn sleep_ex(ms: DWORD, alertable: i32) -> DWORD {
    super::sleep::sleep_ex(ms, alertable != 0)
}
