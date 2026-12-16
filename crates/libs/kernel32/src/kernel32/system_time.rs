//! Gregorian calendar conversion shared by native and translated Win32.

/// `SYSTEMTIME` — 16-byte struct.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SystemTime {
    pub year: u16,
    pub month: u16,
    pub day_of_week: u16,
    pub day: u16,
    pub hour: u16,
    pub minute: u16,
    pub second: u16,
    pub milliseconds: u16,
}

/// Decode NT epoch 100-ns units using the proleptic Gregorian calendar.
pub fn system_time_from_filetime(filetime: u64) -> SystemTime {
    let seconds = filetime / 10_000_000;
    let days = seconds / 86_400;
    // 1601 begins a full Gregorian 400-year cycle. Skipping complete cycles
    // also bounds the conversion cost for values near the u64 FILETIME limit.
    let cycles = days / 146_097;
    let mut year = 1601 + cycles as i64 * 400;
    let mut remaining = (days % 146_097) as i64;
    loop {
        let year_days = if is_leap(year) { 366 } else { 365 };
        if remaining < year_days {
            break;
        }
        remaining -= year_days;
        year += 1;
    }
    let month_days = if is_leap(year) {
        [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    } else {
        [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    };
    let mut month = 0;
    while remaining >= month_days[month] {
        remaining -= month_days[month];
        month += 1;
    }
    let today = seconds % 86_400;
    SystemTime {
        year: year as u16,
        month: month as u16 + 1,
        // SYSTEMTIME numbers Sunday as zero; 1601-01-01 was Monday.
        day_of_week: ((days + 1) % 7) as u16,
        day: remaining as u16 + 1,
        hour: (today / 3600) as u16,
        minute: ((today % 3600) / 60) as u16,
        second: (today % 60) as u16,
        milliseconds: ((filetime / 10_000) % 1000) as u16,
    }
}

/// Convert Gregorian calendar fields to NT epoch 100-ns units.
pub fn filetime_from_system_time(time: SystemTime) -> Option<u64> {
    let year = i64::from(time.year);
    let month = usize::from(time.month);
    let day = u64::from(time.day);
    if year < 1601
        || !(1..=12).contains(&month)
        || day == 0
        || time.hour >= 24
        || time.minute >= 60
        || time.second >= 60
        || time.milliseconds >= 1000
    {
        return None;
    }
    let months = [
        31,
        if is_leap(year) { 29 } else { 28 },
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
    if day > months[month - 1] {
        return None;
    }
    let days_before_year = |year: i64| {
        let last = year - 1;
        last * 365 + last / 4 - last / 100 + last / 400
    };
    let days = (days_before_year(year) - days_before_year(1601)) as u64
        + months[..month - 1].iter().sum::<u64>()
        + day
        - 1;
    let seconds = days * 86_400
        + u64::from(time.hour) * 3600
        + u64::from(time.minute) * 60
        + u64::from(time.second);
    seconds
        .checked_mul(10_000_000)?
        .checked_add(u64::from(time.milliseconds) * 10_000)
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}
