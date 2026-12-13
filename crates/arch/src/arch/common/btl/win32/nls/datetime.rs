//! Gregorian en-US date and time formatting for the installed NLS profile.
use super::*;

const DAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

fn system_time(
    image: &mut GuestImage,
    address: u64,
    date: bool,
    services: &mut dyn GuestServices,
) -> Result<system_time::SystemTime, ApiError> {
    if address == 0 {
        let abi = if image.thread.context.mode == DecodeMode::X86 {
            GuestAbi::X86_32
        } else {
            GuestAbi::X86_64
        };
        let scratch = allocate(image, 0, 8, READ | WRITE)?;
        let value =
            match services.call(abi, Service::QuerySystemTime, &[scratch], &mut image.memory) {
                ServiceResult::Return(0) => {
                    word(&mut image.memory, scratch, 8).map_err(ApiError::from)
                }
                ServiceResult::Return(status) => Err(status_error(status).into()),
                _ => Err(ApiError::Unsupported),
            };
        free(image, scratch)?;
        return Ok(system_time::system_time_from_filetime(value?));
    }
    let raw = read(&mut image.memory, address, 16)?;
    let field = |offset| u16::from_le_bytes([raw[offset], raw[offset + 1]]);
    let fields = if date {
        system_time::SystemTime {
            year: field(0),
            month: field(2),
            day: field(6),
            ..Default::default()
        }
    } else {
        system_time::SystemTime {
            year: 1601,
            month: 1,
            day: 1,
            hour: field(8),
            minute: field(10),
            second: field(12),
            ..Default::default()
        }
    };
    let filetime = system_time::filetime_from_system_time(fields).ok_or(INVALID_PARAMETER)?;
    Ok(system_time::system_time_from_filetime(filetime))
}

fn render(pattern: &str, time: system_time::SystemTime, date: bool) -> Result<String, u32> {
    use core::fmt::Write;
    let mut out = String::new();
    let mut chars = pattern.chars().peekable();
    let mut quoted = false;
    while let Some(ch) = chars.next() {
        if ch == '\'' {
            if chars.next_if_eq(&'\'').is_some() {
                out.push('\'');
            } else {
                quoted = !quoted;
            }
            continue;
        }
        if quoted || !(if date { "dMyg" } else { "hHmst" }).contains(ch) {
            out.push(ch);
            continue;
        }
        let mut count = 1;
        while chars.next_if_eq(&ch).is_some() {
            count += 1;
        }
        let value = match (ch, count) {
            ('d', 1 | 2) => time.day,
            ('M', 1 | 2) => time.month,
            ('y', 1 | 2) => time.year % 100,
            ('h', 1 | 2) => (time.hour + 11) % 12 + 1,
            ('H', 1 | 2) => time.hour,
            ('m', 1 | 2) => time.minute,
            ('s', 1 | 2) => time.second,
            ('y', 3..=5) => time.year,
            ('d' | 'M', 3 | 4) => {
                let word = if ch == 'd' {
                    DAYS[usize::from(time.day_of_week)]
                } else {
                    MONTHS[usize::from(time.month - 1)]
                };
                out.push_str(if count == 3 { &word[..3] } else { word });
                continue;
            }
            ('t', 1 | 2) => {
                let marker = if time.hour < 12 { "AM" } else { "PM" };
                out.push_str(&marker[..count]);
                continue;
            }
            ('g', 1 | 2) => {
                out.push_str("A.D.");
                continue;
            }
            _ => return Err(INVALID_PARAMETER),
        };
        write!(out, "{value:0count$}").expect("writing into a String is infallible");
    }
    if quoted {
        return Err(INVALID_PARAMETER);
    }
    Ok(out)
}

pub(super) fn invoke(
    image: &mut GuestImage,
    name: &str,
    a: &[u64],
    services: &mut dyn GuestServices,
) -> Result<u64, ApiError> {
    let date = name.starts_with("GetDate");
    let wide = !name.ends_with('A');
    if name.ends_with("Ex") {
        if a[0] != 0 && !string(&mut image.memory, a[0], true)?.eq_ignore_ascii_case("en-US") {
            return Err(INVALID_PARAMETER.into());
        }
        if date && a[6] != 0 {
            return Err(INVALID_PARAMETER.into());
        }
    } else if !matches!(a[0] as u32, 0x0400 | 0x0800 | DEFAULT_FORMAT_LOCALE) {
        return Err(INVALID_PARAMETER.into());
    }
    let flags = (a[1] as u32) & !(LOCALE_USE_CP_ACP | LOCALE_NOUSEROVERRIDE);
    let pattern = if a[3] != 0 {
        if flags != 0 {
            return Err(INVALID_FLAGS.into());
        }
        string(&mut image.memory, a[3], wide)?
    } else {
        String::from(match (date, flags) {
            (true, 0 | 1) => "M/d/yyyy",
            (true, 2) => "dddd, MMMM d, yyyy",
            (true, 8) => "MMMM, yyyy",
            (false, 0) => "h:mm:ss tt",
            (false, 1) => "h tt",
            (false, 2) => "h:mm tt",
            (false, 3) => "h tt",
            (false, 4) => "h:mm:ss",
            (false, 5 | 7) => "h",
            (false, 6) => "h:mm",
            (false, 8 | 12) => "HH:mm:ss",
            (false, 9 | 11 | 13 | 15) => "HH",
            (false, 10 | 14) => "HH:mm",
            _ => return Err(INVALID_FLAGS.into()),
        })
    };
    let time = system_time(image, a[2], date, services)?;
    let output = render(&pattern, time, date)?;
    let bytes: Vec<_> = if wide {
        output
            .encode_utf16()
            .chain(core::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect()
    } else {
        output
            .encode_utf16()
            .map(|unit| encode_ansi(unit).unwrap_or(b'?'))
            .chain(core::iter::once(0))
            .collect()
    };
    destination(image, a[4], a[5], &bytes, if wide { 2 } else { 1 }).map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_leap_day_and_twelve_hour_clock() {
        let time = system_time::SystemTime {
            year: 2024,
            month: 2,
            day: 29,
            day_of_week: 4,
            hour: 0,
            minute: 9,
            second: 3,
            ..Default::default()
        };
        assert_eq!(
            render("dddd, MMMM d, yyyy", time, true).unwrap(),
            "Thursday, February 29, 2024"
        );
        assert_eq!(render("h:mm:ss tt", time, false).unwrap(), "12:09:03 AM");
        assert_eq!(render("HH:mm 'UTC'", time, false).unwrap(), "00:09 UTC");
    }
}
