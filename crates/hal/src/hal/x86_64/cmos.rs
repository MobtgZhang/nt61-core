//! CMOS / RTC (Real-Time Clock) Driver
//
//! The PC's CMOS memory bank is the legacy location of the wall-clock
//! time, configuration data, and a small non-volatile storage area.
//! Windows 6.1's `hal.dll` exports `hal_query_real_time_clock` and
//! `hal_set_real_time_clock`; this module provides those, plus helpers to
//! read and write raw CMOS registers.
//
//! # Programming model
//
//! The CMOS is accessed through two I/O ports: 0x70 (index) and
//! 0x71 (data). Bit 7 of the index byte is the NMI mask (1 = NMI
//! disabled); we set it to 1 around every access and restore it to
//! 0 (NMI enabled) afterwards. The RTC owns registers 0x00..0x0D;
//! the rest of the 64-byte bank is general non-volatile storage.
//
//! # Time format
//
//! The RTC stores time either in BCD or in binary, and either in
//! 12-hour or 24-hour mode. We auto-detect both from the Status
//! Register B and convert to the in-kernel `TimeFields` struct.

#![cfg(target_arch = "x86_64")]

use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(target_arch = "x86_64")]
use crate::hal::x86_64::io_port::{read_port_uchar, write_port_uchar};

/// I/O ports used to access the CMOS/RTC bank.
const CMOS_INDEX_PORT: u16 = 0x70;
const CMOS_DATA_PORT: u16 = 0x71;

/// The NMI-disable bit in the CMOS index port.
const NMI_DISABLE_BIT: u8 = 0x80;

/// Standard RTC register addresses.
pub mod reg {
    pub const SECONDS: u8 = 0x00;
    pub const MINUTES: u8 = 0x02;
    pub const HOURS: u8 = 0x04;
    pub const WEEKDAY: u8 = 0x06;
    pub const DAY: u8 = 0x07;
    pub const MONTH: u8 = 0x08;
    pub const YEAR: u8 = 0x09;
    pub const STATUS_A: u8 = 0x0A;
    pub const STATUS_B: u8 = 0x0B;
    pub const STATUS_C: u8 = 0x0C;
    pub const STATUS_D: u8 = 0x0D;
}

/// Status Register B bits (selected ones).
mod status_b {
    pub const HOUR_FORMAT_24: u8 = 0x02;
    pub const BINARY_MODE: u8 = 0x04;
}

/// Status Register A bit 7 — "update in progress" (UIP).
mod status_a {
    pub const UPDATE_IN_PROGRESS: u8 = 0x80;
}

/// Wall-clock fields. Matches the fields `hal.dll` reads from / writes
/// to the RTC. Year is the full four-digit year (e.g. 2024), not the
/// two-digit year stored in CMOS.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TimeFields {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    second: u8,
    pub weekday: u8,
}

impl TimeFields {
    pub const fn new(
        year: u16,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        weekday: u8,
    ) -> Self {
        Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
            weekday,
        }
    }
    pub fn second(&self) -> u8 {
        self.second
    }
    pub fn get_second(&self) -> u8 {
        self.second
    }
}

/// A latch that prevents re-entering the CMOS access paths while a
/// previous call is in flight. The hardware has no concept of
/// interrupts-disabled critical sections for port 0x70/0x71; we
/// just spin here for the duration of a few-port access.
static CMOS_LOCK: AtomicBool = AtomicBool::new(false);

/// Acquire the CMOS spinlock. Returns `false` if already held.
fn try_lock() -> bool {
    CMOS_LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
}

fn unlock() {
    CMOS_LOCK.store(false, Ordering::Release);
}

/// Wait until the RTC is no longer in the middle of an update cycle
/// (status A bit 7). Per the datasheet the update takes up to 2 ms.
fn wait_for_update_complete() -> bool {
    for _ in 0..65_536 {
        if read_register_raw(reg::STATUS_A) & status_a::UPDATE_IN_PROGRESS == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

fn read_register_raw(reg: u8) -> u8 {
    write_port_uchar(CMOS_INDEX_PORT, NMI_DISABLE_BIT | (reg & 0x7F));
    let value = read_port_uchar(CMOS_DATA_PORT);
    write_port_uchar(CMOS_INDEX_PORT, reg & 0x7F); // re-enable NMI
    value
}

fn write_register_raw(reg: u8, value: u8) {
    write_port_uchar(CMOS_INDEX_PORT, NMI_DISABLE_BIT | (reg & 0x7F));
    write_port_uchar(CMOS_DATA_PORT, value);
    write_port_uchar(CMOS_INDEX_PORT, reg & 0x7F); // re-enable NMI
}

/// Convert a BCD-encoded value to binary. The high nibble is tens,
/// the low nibble is ones.
fn bcd_to_bin(b: u8) -> u8 {
    ((b >> 4) & 0x0F) * 10 + (b & 0x0F)
}

/// Convert a binary value (0..99) to BCD.
fn bin_to_bcd(b: u8) -> u8 {
    ((b / 10) << 4) | (b % 10)
}

/// read a CMOS register with the spinlock held. `reg` must be 0..0x7F.
pub fn read_register(reg: u8) -> u8 {
    if !try_lock() {
        return 0xFF;
    }
    let v = read_register_raw(reg);
    unlock();
    v
}

/// write a CMOS register with the spinlock held.
pub fn write_register(reg: u8, value: u8) {
    if !try_lock() {
        return;
    }
    write_register_raw(reg, value);
    unlock();
}

/// read the current wall-clock time. Returns `None` if the CMOS is
/// inaccessible (boot-time probe failure).
pub fn hal_query_real_time_clock() -> Option<TimeFields> {
    let century = crate::hal::common::acpi::rtc_century_register();
    if !try_lock() {
        return None;
    }
    let result = read_stable_clock_with_century(read_register_raw, century);
    unlock();
    result
}

/// Read two complete, equal snapshots with UIP clear before and after each.
/// Sampling seconds alone cannot detect a minute/date rollover or mode change.
fn read_stable_clock(mut read: impl FnMut(u8) -> u8) -> Option<TimeFields> {
    read_stable_clock_with_century(&mut read, None)
}

fn read_stable_clock_with_century(
    mut read: impl FnMut(u8) -> u8,
    century_register: Option<u8>,
) -> Option<TimeFields> {
    let mut previous = None;
    for _ in 0..8 {
        let mut ready = false;
        for _ in 0..65_536 {
            if read(reg::STATUS_A) & status_a::UPDATE_IN_PROGRESS == 0 {
                ready = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !ready {
            return None;
        }
        // VRT clear means battery-backed RAM/time is not valid.
        if read(reg::STATUS_D) & 0x80 == 0 {
            return None;
        }
        let mode = read(reg::STATUS_B);
        let sample = [
            mode,
            read(reg::SECONDS),
            read(reg::MINUTES),
            read(reg::HOURS),
            read(reg::DAY),
            read(reg::MONTH),
            read(reg::YEAR),
        ];
        let century = century_register.map(&mut read);
        if read(reg::STATUS_A) & status_a::UPDATE_IN_PROGRESS != 0 || read(reg::STATUS_B) != mode {
            previous = None;
            continue;
        }
        if previous == Some((sample, century)) {
            return decode_clock_with_century(sample, century);
        }
        previous = Some((sample, century));
    }
    None
}

fn decode_clock(sample: [u8; 7]) -> Option<TimeFields> {
    decode_clock_with_century(sample, None)
}

fn decode_clock_with_century(sample: [u8; 7], century: Option<u8>) -> Option<TimeFields> {
    let [mode, second, minute, raw_hour, day, month, year] = sample;
    let binary = mode & status_b::BINARY_MODE != 0;
    let hour_24 = mode & status_b::HOUR_FORMAT_24 != 0;
    let decode = |value: u8| {
        if binary {
            Some(value)
        } else if value & 15 < 10 && value >> 4 < 10 {
            Some(bcd_to_bin(value))
        } else {
            None
        }
    };
    let mut hour = decode(raw_hour & 0x7f)?;
    if hour_24 {
        if raw_hour & 0x80 != 0 || hour > 23 {
            return None;
        }
    } else {
        if !(1..=12).contains(&hour) {
            return None;
        }
        hour = hour % 12 + if raw_hour & 0x80 != 0 { 12 } else { 0 };
    }
    let year = u16::from(decode(year)?);
    if year > 99 {
        return None;
    }
    // FADT supplies a CMOS index, never a hard-coded board-specific register.
    // Only absent century metadata uses the NT/PC 1980 pivot fallback.
    let year = if let Some(century) = century {
        u16::from(decode(century)?)
            .checked_mul(100)?
            .checked_add(year)?
    } else if year < 80 {
        2000 + year
    } else {
        1900 + year
    };
    let mut time = TimeFields::new(
        year,
        decode(month)?,
        decode(day)?,
        hour,
        decode(minute)?,
        decode(second)?,
        1,
    );
    if !valid_calendar(&time) {
        return None;
    }
    // The MC146818 weekday register is freely programmable, unlike the date.
    // Derive Sunday=1 from the Gregorian date instead of trusting stale CMOS.
    time.weekday = ((days_from_1601(&time) + 1) % 7 + 1) as u8;
    Some(time)
}

fn valid_calendar(time: &TimeFields) -> bool {
    if !(1601..=9999).contains(&time.year)
        || !(1..=12).contains(&time.month)
        || time.hour > 23
        || time.minute > 59
        || time.second > 59
    {
        return false;
    }
    let leap = time.year % 4 == 0 && (time.year % 100 != 0 || time.year % 400 == 0);
    let days = [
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
    time.day != 0 && time.day <= days[usize::from(time.month - 1)]
}

fn encode_hour(hour: u8, binary: bool, hour_24: bool) -> u8 {
    let value = if hour_24 {
        hour
    } else {
        let h = hour % 12;
        if h == 0 {
            12
        } else {
            h
        }
    };
    let encoded = if binary { value } else { bin_to_bcd(value) };
    // PM is a separate flag, never a BCD digit.
    encoded | if !hour_24 && hour >= 12 { 0x80 } else { 0 }
}

/// Program the CMOS RTC with the supplied wall-clock time. The
/// caller supplies a valid Gregorian date. Without a FADT century register,
/// dates outside the 1980..2079 pivot window fail without programming CMOS.
///
/// This routine disables the RTC update cycle in Status B, writes
/// the new fields, and re-enables updates. It also performs a
/// pre-write read of Status B to keep the other bits intact.
pub fn hal_set_real_time_clock(time: &TimeFields) -> bool {
    let century_register = crate::hal::common::acpi::rtc_century_register();
    if !valid_calendar(time)
        || (century_register.is_none() && !(1980..=2079).contains(&time.year))
        || !(1..=7).contains(&time.weekday)
    {
        return false;
    }
    if !try_lock() {
        return false;
    }

    if !wait_for_update_complete() {
        unlock();
        return false;
    }
    let prev_status_b = read_register_raw(reg::STATUS_B);
    write_register_raw(reg::STATUS_B, prev_status_b | 0x80);

    let binary_mode = (prev_status_b & status_b::BINARY_MODE) != 0;
    let hour_24 = (prev_status_b & status_b::HOUR_FORMAT_24) != 0;

    let mut year2 = (time.year % 100) as u8;
    let mut century = (time.year / 100) as u8;
    let mut month = time.month;
    let mut day = time.day;
    let hour = encode_hour(time.hour, binary_mode, hour_24);
    let mut minute = time.minute;
    let mut second = time.second;
    let weekday = time.weekday & 0x07;

    if !binary_mode {
        year2 = bin_to_bcd(year2);
        century = bin_to_bcd(century);
        month = bin_to_bcd(month);
        day = bin_to_bcd(day);
        minute = bin_to_bcd(minute);
        second = bin_to_bcd(second);
    }

    write_register_raw(reg::SECONDS, second);
    write_register_raw(reg::MINUTES, minute);
    write_register_raw(reg::HOURS, hour);
    write_register_raw(reg::WEEKDAY, weekday);
    write_register_raw(reg::DAY, day);
    write_register_raw(reg::MONTH, month);
    write_register_raw(reg::YEAR, year2);
    if let Some(register) = century_register {
        write_register_raw(register, century);
    }

    // Resume updates with the caller's previous SET state.
    write_register_raw(reg::STATUS_B, prev_status_b);

    unlock();
    true
}

/// Days-from-1601 helper. Used by callers that need to convert
/// `TimeFields` into a Windows-style 100-ns FILETIME.
///
/// The algorithm: count days in completed years since 1601, plus
/// days in completed months of the current year, plus the current
/// day-of-month. Leap years follow the Gregorian rule (every 4,
/// not every 100, but every 400).
pub fn days_from_1601(time: &TimeFields) -> u64 {
    fn is_leap(y: u16) -> bool {
        (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
    }

    let mut days: u64 = 0;
    for y in 1601..time.year {
        days += if is_leap(y) { 366 } else { 365 };
    }

    let month_days = if is_leap(time.year) {
        [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    } else {
        [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    };

    let m = (time.month as usize).saturating_sub(1).min(11);
    for d in &month_days[..m] {
        days += *d as u64;
    }
    days += (time.day as u64).saturating_sub(1);
    days
}

/// Convert `TimeFields` into a 100-ns-since-1601 count (Windows
/// `SYSTEMTIME` / `FILETIME` compatible).
pub fn time_fields_to_100ns(time: &TimeFields) -> u64 {
    let days = days_from_1601(time);
    let secs = (time.hour as u64) * 3600 + (time.minute as u64) * 60 + (time.second as u64);
    // 1 second = 10_000_000 100-ns intervals.
    days * 86_400 * 10_000_000 + secs * 10_000_000
}

/// Convert a 100-ns-since-1601 count (Windows `FILETIME`) back into
/// `TimeFields`. Returns `None` when the value does not correspond to
/// a representable wall-clock date (year outside 1601..=9999), so
/// callers can reject bad input instead of programming garbage into
/// the CMOS.
pub fn time_fields_from_100ns(ft: u64) -> Option<TimeFields> {
    const TICKS_PER_SECOND: u64 = 10_000_000;
    const SECONDS_PER_DAY: u64 = 86_400;
    const DAYS_1601_TO_1970: i64 = 134_774;

    let total_secs = ft / TICKS_PER_SECOND;
    let days_1601 = (total_secs / SECONDS_PER_DAY) as i64;
    let secs_of_day = total_secs % SECONDS_PER_DAY;
    let days_unix = days_1601 - DAYS_1601_TO_1970;
    let (year, month, day) = civil_from_days(days_unix)?;
    if !(1601..=9999).contains(&year) {
        return None;
    }
    let hour = (secs_of_day / 3600) as u8;
    let minute = ((secs_of_day % 3600) / 60) as u8;
    let second = (secs_of_day % 60) as u8;
    // 1970-01-01 was a Thursday. CMOS weekday registers use
    // 1 = Sunday .. 7 = Saturday.
    let weekday = ((((days_unix + 4) % 7 + 7) % 7) + 1) as u8;
    Some(TimeFields::new(
        year as u16,
        month,
        day,
        hour,
        minute,
        second,
        weekday,
    ))
}

/// Days-since-1970-01-01 to a proleptic-Gregorian (year, month, day),
/// after Howard Hinnant's civil-from-days algorithm.
fn civil_from_days(z: i64) -> Option<(i64, u8, u8)> {
    let z = z.checked_add(719_468)?;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    Some((year, m as u8, d))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bcd_round_trip() {
        for v in 0u8..100 {
            assert_eq!(bcd_to_bin(bin_to_bcd(v)), v);
        }
    }

    #[test]
    fn days_from_1601_jan_1_1970() {
        // Unix epoch is 1970-01-01, which is 134774 days after
        // 1601-01-01.
        let t = TimeFields::new(1970, 1, 1, 0, 0, 0, 4);
        assert_eq!(days_from_1601(&t), 134774);
    }

    #[test]
    fn filetime_round_trip() {
        // 2000-01-01 12:00:00 (a Saturday, so weekday 7).
        let t = TimeFields::new(2000, 1, 1, 12, 0, 0, 7);
        let ft = time_fields_to_100ns(&t);
        let back = time_fields_from_100ns(ft).expect("round trip");
        assert_eq!(back.year, 2000);
        assert_eq!(back.month, 1);
        assert_eq!(back.day, 1);
        assert_eq!(back.hour, 12);
        assert_eq!(back.minute, 0);
        assert_eq!(back.weekday, 7);
        assert_eq!(time_fields_to_100ns(&back), ft);
    }

    #[test]
    fn filetime_out_of_range_rejected() {
        // One tick before 1601-01-01 has no representable date.
        assert!(time_fields_from_100ns(0).is_some()); // 1601-01-01 00:00
        assert!(time_fields_from_100ns(u64::MAX).is_none());
    }
}

#[cfg(test)]
mod protocol_tests {
    use super::*;

    #[test]
    fn firmware_century_is_decoded_in_the_selected_mode_and_stabilized() {
        assert_eq!(
            decode_clock_with_century([2, 0, 0, 0, 1, 1, 0x80], Some(0x20))
                .unwrap()
                .year,
            2080
        );
        assert_eq!(
            decode_clock_with_century([6, 0, 0, 0, 1, 1, 0], Some(21))
                .unwrap()
                .year,
            2100
        );
        assert!(decode_clock_with_century([2, 0, 0, 0, 1, 1, 0], Some(0x2a)).is_none());
        assert!(decode_clock_with_century([6, 0, 0, 0, 1, 1, 0], Some(100)).is_none());
        assert!(decode_clock_with_century([2, 0, 0, 0, 0x29, 2, 0], Some(0x21)).is_none());
        let mut centuries = 0;
        let time = read_stable_clock_with_century(
            |r| match r {
                reg::STATUS_A => 0,
                reg::STATUS_B => 6,
                reg::STATUS_D => 0x80,
                reg::SECONDS | reg::MINUTES | reg::HOURS | reg::YEAR => 0,
                reg::DAY | reg::MONTH => 1,
                0x32 => {
                    centuries += 1;
                    if centuries == 1 {
                        20
                    } else {
                        21
                    }
                }
                _ => unreachable!(),
            },
            Some(0x32),
        )
        .unwrap();
        assert_eq!(time.year, 2100);
        assert_eq!(centuries, 3);
    }

    #[test]
    fn all_hours_round_trip_in_bcd_binary_and_12_24_hour_modes() {
        for binary in [false, true] {
            for h24 in [false, true] {
                let mode = if binary { 4 } else { 0 } | if h24 { 2 } else { 0 };
                for hour in 0..24 {
                    let encode = |v| if binary { v } else { bin_to_bcd(v) };
                    let raw = encode_hour(hour, binary, h24);
                    let time =
                        decode_clock([mode, 0, 0, raw, encode(29), encode(2), encode(24)]).unwrap();
                    assert_eq!(time.hour, hour, "raw={raw:x} binary={binary} h24={h24}");
                    assert_eq!(time.year, 2024);
                    assert_eq!(time.weekday, 5); // Thursday
                }
            }
        }
    }

    #[test]
    fn invalid_bcd_calendar_hours_and_leap_days_fail() {
        for sample in [
            [2, 0x6a, 0, 0, 1, 1, 0x24],
            [2, 0x60, 0, 0, 1, 1, 0x24],
            [2, 0, 0x60, 0, 1, 1, 0x24],
            [2, 0, 0, 0x24, 1, 1, 0x24],
            [2, 0, 0, 0x80, 1, 1, 0x24],
            [0, 0, 0, 0, 1, 1, 0x24],
            [0, 0, 0, 0x13, 1, 1, 0x24],
            [2, 0, 0, 0, 0x29, 2, 0x23],
            [2, 0, 0, 0, 0x31, 4, 0x24],
            [2, 0, 0, 0, 0, 1, 0x24],
            [2, 0, 0, 0, 1, 0x13, 0x24],
            [6, 0, 0, 0, 1, 1, 100],
        ] {
            assert!(decode_clock(sample).is_none(), "{sample:?}");
        }
        assert!(decode_clock([2, 0, 0, 0, 0x29, 2, 0]).is_some()); // 2000 is leap
        assert!(!valid_calendar(&TimeFields::new(1900, 2, 29, 0, 0, 0, 1)));
        assert!(valid_calendar(&TimeFields::new(2000, 2, 29, 0, 0, 0, 1)));
        assert!(!valid_calendar(&TimeFields::new(2100, 2, 29, 0, 0, 0, 1)));
    }

    #[test]
    fn snapshots_retry_rollover_and_uip_and_fail_boundedly() {
        // Both samples straddle a year rollover; accept only the two matching
        // post-rollover reads, never mixed seconds/date from the first sample.
        let old = [2, 0x59, 0x59, 0x23, 0x31, 0x12, 0x23];
        let new = [2, 0, 0, 0, 1, 1, 0x24];
        let mut pass = 0;
        let mut mode_reads = 0;
        let time = read_stable_clock(|reg| {
            let sample = if pass == 0 { old } else { new };
            match reg {
                reg::STATUS_A => 0,
                reg::STATUS_D => 0x80,
                reg::STATUS_B => {
                    mode_reads += 1;
                    if mode_reads % 2 == 0 {
                        pass += 1;
                    }
                    sample[0]
                }
                reg::SECONDS => sample[1],
                reg::MINUTES => sample[2],
                reg::HOURS => sample[3],
                reg::DAY => sample[4],
                reg::MONTH => sample[5],
                reg::YEAR => sample[6],
                _ => unreachable!(),
            }
        })
        .unwrap();
        assert_eq!(
            (
                time.year,
                time.month,
                time.day,
                time.hour,
                time.minute,
                time.second
            ),
            (2024, 1, 1, 0, 0, 0)
        );
        assert_eq!(pass, 3);
        let mut reads = 0;
        assert!(read_stable_clock(|r| {
            reads += 1;
            assert_eq!(r, reg::STATUS_A);
            0x80
        })
        .is_none());
        assert_eq!(reads, 65_536);
        assert!(read_stable_clock(|r| if r == reg::STATUS_D { 0 } else { 0 }).is_none());
        let mut status = 0;
        assert!(read_stable_clock(|r| match r {
            reg::STATUS_A => {
                status += 1;
                if status % 2 == 0 {
                    0x80
                } else {
                    0
                }
            }
            reg::STATUS_D => 0x80,
            reg::STATUS_B => 2,
            reg::DAY | reg::MONTH => 1,
            _ => 0,
        })
        .is_none());
    }
}
