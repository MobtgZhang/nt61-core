//! Native HAL export wrappers.
#![allow(non_snake_case)]

use crate::hal::common::pit::{performance_counter, performance_frequency};

/// WDK TIME_FIELDS: eight signed SHORTs; weekday is Sunday=0.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimeFields {
    pub year: i16,
    pub month: i16,
    pub day: i16,
    pub hour: i16,
    pub minute: i16,
    pub second: i16,
    pub milliseconds: i16,
    pub weekday: i16,
}

macro_rules! define_hal_exports {
    ($abi:literal) => {
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_HalQueryRealTimeClock(out: *mut TimeFields) -> u8 {
    if out.is_null() {
        return 0;
    }
    let Some(time) = crate::hal::common::cmos::query_real_time_clock() else {
        return 0;
    };
    if !(1601..=9999).contains(&time.year)
        || !(1..=12).contains(&time.month)
        || !(1..=31).contains(&time.day)
        || time.hour > 23
        || time.minute > 59
        || time.second() > 59
        || !(1..=7).contains(&time.weekday)
    {
        return 0;
    }
    let leap = time.year % 4 == 0 && (time.year % 100 != 0 || time.year % 400 == 0);
    let month_days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if time.day > month_days[usize::from(time.month - 1)] {
        return 0;
    }
    out.write(TimeFields {
        year: time.year as i16,
        month: i16::from(time.month),
        day: i16::from(time.day),
        hour: i16::from(time.hour),
        minute: i16::from(time.minute),
        second: i16::from(time.second()),
        // The supplied Win7 x64 HAL rounds its seconds-resolution RTC to
        // the middle of the second (RVA 0x1506: MOV 0x1f4 -> TIME_FIELDS+12).
        milliseconds: if cfg!(target_arch = "x86_64") { 500 } else { 0 },
        weekday: i16::from(time.weekday - 1),
    });
    1
}

#[used]
static EXPORT_ROOT: unsafe extern $abi fn(*mut TimeFields) -> u8 =
    nt61_export_HalQueryRealTimeClock;

/// # Safety
/// Buffer must be a writable nonpageable region of at least Length bytes.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_HalGetBusDataByOffset(
    bus_data_type: u32, bus: u32, slot: u32, buffer: *mut u8, offset: u32, length: u32,
) -> u32 {
    if buffer.is_null() || length == 0 {
        return 0;
    }
    let buffer = unsafe { core::slice::from_raw_parts_mut(buffer, length.min(4096) as usize) };
    crate::hal::common::pci::get_bus_data(bus_data_type, bus, slot, offset, buffer)
}

/// # Safety
/// Buffer must be a readable nonpageable region of at least Length bytes.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_HalSetBusDataByOffset(
    bus_data_type: u32, bus: u32, slot: u32, buffer: *const u8, offset: u32, length: u32,
) -> u32 {
    if buffer.is_null() || length == 0 {
        return 0;
    }
    let buffer = unsafe { core::slice::from_raw_parts(buffer, length.min(4096) as usize) };
    crate::hal::common::pci::set_bus_data(bus_data_type, bus, slot, offset, buffer)
}

#[used]
static GET_BUS_DATA_ROOT: unsafe extern $abi fn(u32, u32, u32, *mut u8, u32, u32) -> u32 =
    nt61_export_HalGetBusDataByOffset;
#[used]
static SET_BUS_DATA_ROOT: unsafe extern $abi fn(u32, u32, u32, *const u8, u32, u32) -> u32 =
    nt61_export_HalSetBusDataByOffset;

/// # Safety
/// A non-null frequency pointer must be writable for a `LARGE_INTEGER`.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_KeQueryPerformanceCounter(frequency: *mut i64) -> i64 {
    if !frequency.is_null() {
        unsafe { frequency.write(performance_frequency() as i64) };
    }
    performance_counter() as i64
}

#[no_mangle]
#[inline(never)]
pub extern $abi fn nt61_export_KeStallExecutionProcessor(microseconds: u32) {
    if microseconds == 0 {
        return;
    }
    let frequency = u128::from(performance_frequency());
    let ticks = (frequency * u128::from(microseconds)).div_ceil(1_000_000) as u64;
    let start = performance_counter();
    while performance_counter().wrapping_sub(start) < ticks {
        core::hint::spin_loop();
    }
}

#[used]
static QUERY_COUNTER_ROOT: unsafe extern $abi fn(*mut i64) -> i64 =
    nt61_export_KeQueryPerformanceCounter;
#[used]
static STALL_ROOT: extern $abi fn(u32) = nt61_export_KeStallExecutionProcessor;

    };
}

#[cfg(not(target_arch = "mips64"))]
define_hal_exports!("efiapi");
#[cfg(target_arch = "mips64")]
define_hal_exports!("C");

pub fn retain() {
    unsafe {
        core::ptr::read_volatile(&EXPORT_ROOT);
        core::ptr::read_volatile(&GET_BUS_DATA_ROOT);
        core::ptr::read_volatile(&SET_BUS_DATA_ROOT);
        core::ptr::read_volatile(&QUERY_COUNTER_ROOT);
        core::ptr::read_volatile(&STALL_ROOT);
    }
}
