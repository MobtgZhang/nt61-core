//! Bounded byte/UTF-16 CRT primitives shared by NTDLL and MSVCRT facades.
//! C byte strings are not ANSI text: every nonzero byte is accepted. No guest
//! pointer is dereferenced by the host. Invalid memory faults, rather than
//! returning a fabricated C result or changing Win32 LastError.
use super::{word, ApiError, GuestImage, GuestMemory, MAX_BUFFER};
use crate::arch::common::btl::ir::{DecodeMode, X86Reg};
use alloc::{format, vec, vec::Vec};

pub(super) fn handles(name: &str) -> bool {
    matches!(
        name,
        "strlen"
            | "memchr"
            | "strstr"
            | "wcsstr"
            | "strpbrk"
            | "wcspbrk"
            | "strspn"
            | "wcsspn"
            | "strcspn"
            | "wcscspn"
            | "strnlen"
            | "strcmp"
            | "strncmp"
            | "strchr"
            | "strrchr"
            | "wcslen"
            | "wcsnlen"
            | "wcscmp"
            | "wcsncmp"
            | "wcschr"
            | "wcsrchr"
            | "strcpy"
            | "strncpy"
            | "strcat"
            | "strncat"
            | "wcscpy"
            | "wcsncpy"
            | "wcscat"
            | "wcsncat"
    )
}

fn search_string(image: &mut GuestImage, name: &str, args: &[u64]) -> Result<u64, ApiError> {
    if name == "memchr" {
        let count = usize::try_from(args[2]).map_err(|_| ApiError::Unsupported)?;
        if count > MAX_BUFFER {
            return Err(ApiError::Unsupported);
        }
        for index in 0..count {
            if unit(&mut image.memory, args[0], index, false)? as u8 == args[1] as u8 {
                return args[0]
                    .checked_add(index as u64)
                    .ok_or(ApiError::MemoryFault);
            }
        }
        return Ok(0);
    }
    let wide = name.starts_with("wcs");
    let width = if wide { 2 } else { 1 };
    let limit = MAX_BUFFER / width;
    if name.ends_with("str") {
        // KMP keeps repeated-prefix needles linear in the bounded input size.
        // Read only through the match, so success at a page boundary does not
        // require an unrelated suffix of the haystack to be mapped.
        let mut needle = Vec::new();
        for index in 0..limit {
            let value = unit(&mut image.memory, args[1], index, wide)?;
            if value == 0 {
                break;
            }
            needle.push(value);
        }
        if needle.len() == limit {
            return Err(ApiError::Unsupported);
        }
        if needle.is_empty() {
            return Ok(args[0]);
        }
        let mut prefix = vec![0usize; needle.len()];
        let mut matched = 0;
        for index in 1..needle.len() {
            while matched != 0 && needle[index] != needle[matched] {
                matched = prefix[matched - 1];
            }
            if needle[index] == needle[matched] {
                matched += 1;
            }
            prefix[index] = matched;
        }
        matched = 0;
        for index in 0..limit {
            let value = unit(&mut image.memory, args[0], index, wide)?;
            if value == 0 {
                return Ok(0);
            }
            while matched != 0 && value != needle[matched] {
                matched = prefix[matched - 1];
            }
            if value == needle[matched] {
                matched += 1;
                if matched == needle.len() {
                    return args[0]
                        .checked_add(((index + 1 - matched) * width) as u64)
                        .ok_or(ApiError::MemoryFault);
                }
            }
        }
        return Err(ApiError::Unsupported);
    }
    // Byte/UTF-16 membership is locale-independent and linear even for large
    // duplicate sets. NUL terminates the set and is never a member.
    let mut members = vec![0u64; if wide { 1024 } else { 4 }];
    let mut terminated = false;
    for index in 0..limit {
        let value = unit(&mut image.memory, args[1], index, wide)? as usize;
        if value == 0 {
            terminated = true;
            break;
        }
        members[value / 64] |= 1u64 << (value % 64);
    }
    if !terminated {
        return Err(ApiError::Unsupported);
    }
    let find_member = name.ends_with("pbrk");
    let complement = name.ends_with("cspn");
    for index in 0..limit {
        let value = unit(&mut image.memory, args[0], index, wide)? as usize;
        if value == 0 {
            return Ok(if find_member { 0 } else { index as u64 });
        }
        let member = members[value / 64] & (1u64 << (value % 64)) != 0;
        if find_member && member {
            return args[0]
                .checked_add((index * width) as u64)
                .ok_or(ApiError::MemoryFault);
        }
        if !find_member && member == complement {
            return Ok(index as u64);
        }
    }
    Err(ApiError::Unsupported)
}

fn copy_string(image: &mut GuestImage, name: &str, args: &[u64]) -> Result<u64, ApiError> {
    let wide = name.starts_with("wcs");
    let width = if wide { 2 } else { 1 };
    let bounded = matches!(name, "strncpy" | "strncat" | "wcsncpy" | "wcsncat");
    let append = name.ends_with("cat");
    let count = if bounded { args[2] } else { u64::MAX };
    let limit = MAX_BUFFER / width;
    if bounded && count > limit as u64 {
        return Err(ApiError::Unsupported);
    }
    // strncpy(..., 0) does not access either pointer. Concatenation still
    // locates the destination terminator and appends a terminator.
    if bounded && !append && count == 0 {
        return Ok(args[0]);
    }
    let mut offset = 0;
    if append {
        loop {
            if offset >= limit {
                return Err(ApiError::Unsupported);
            }
            if unit(&mut image.memory, args[0], offset, wide)? == 0 {
                break;
            }
            offset += 1;
        }
    }
    let mut bytes = Vec::new();
    let mut terminated = false;
    for i in 0..count.min(limit as u64) as usize {
        let value = unit(&mut image.memory, args[1], i, wide)?;
        bytes.extend_from_slice(&value.to_le_bytes()[..width]);
        if value == 0 {
            terminated = true;
            break;
        }
    }
    if !terminated && !bounded {
        return Err(ApiError::Unsupported);
    }
    if bounded && !append {
        bytes.resize(count as usize * width, 0);
    } else if !terminated {
        bytes.resize(
            bytes
                .len()
                .checked_add(width)
                .ok_or(ApiError::Unsupported)?,
            0,
        );
    }
    if offset * width + bytes.len() > MAX_BUFFER {
        return Err(ApiError::Unsupported);
    }
    let destination = args[0]
        .checked_add((offset * width) as u64)
        .filter(|_| args[0] != 0)
        .ok_or(ApiError::MemoryFault)?;
    if !image.memory.probe_write(destination, bytes.len())
        || !image.memory.write_virt(destination, &bytes)
    {
        return Err(ApiError::MemoryFault);
    }
    Ok(args[0])
}

fn unit(
    memory: &mut dyn GuestMemory,
    base: u64,
    index: usize,
    wide: bool,
) -> Result<u16, ApiError> {
    let width = if wide { 2 } else { 1 };
    let offset = index.checked_mul(width).ok_or(ApiError::MemoryFault)?;
    let address = base
        .checked_add(offset as u64)
        .filter(|_| base != 0)
        .ok_or(ApiError::MemoryFault)?;
    let mut bytes = [0; 2];
    if memory.read_virt(address, &mut bytes[..width]) != width {
        return Err(ApiError::MemoryFault);
    }
    Ok(u16::from_le_bytes(bytes))
}

struct PrintArguments {
    registers: [u64; 2],
    register_count: usize,
    index: usize,
    stack: u64,
    width: usize,
}

impl PrintArguments {
    fn next(&mut self, memory: &mut dyn GuestMemory) -> Result<u64, ApiError> {
        if self.index < self.register_count {
            let value = self.registers[self.index];
            self.index += 1;
            return Ok(value);
        }
        let end = self
            .stack
            .checked_add(self.width as u64)
            .ok_or(ApiError::MemoryFault)?;
        if self.width == 4 && end > 0x1_0000_0000 {
            return Err(ApiError::MemoryFault);
        }
        let value = word(memory, self.stack, self.width).map_err(|_| ApiError::MemoryFault)?;
        self.stack = end;
        Ok(value)
    }
}

pub(super) fn wsprintf(image: &mut GuestImage, args: &[u64], wide: bool) -> Result<u64, ApiError> {
    let context = &image.thread.context;
    let x86 = context.mode == DecodeMode::X86;
    let stack = if x86 {
        context.reg(X86Reg::Rdx) as u32 as u64 + 8
    } else {
        context
            .reg(X86Reg::Rsp)
            .checked_add(0x28)
            .ok_or(ApiError::MemoryFault)?
    };
    let mut arguments = PrintArguments {
        registers: [context.reg(X86Reg::R8), context.reg(X86Reg::R9)],
        register_count: if x86 { 0 } else { 2 },
        index: 0,
        stack,
        width: if x86 { 4 } else { 8 },
    };
    render_wsprintf(&mut image.memory, args[0], args[1], wide, &mut arguments)
}

fn print_field_size(spec: &mut core::iter::Peekable<impl Iterator<Item = u16>>) -> usize {
    let mut size = 0usize;
    while let Some(digit) = spec.next_if(|unit| (48..=57).contains(unit)) {
        size = (size * 10 + usize::from(digit - 48)).min(1024);
    }
    size
}

fn render_wsprintf(
    memory: &mut dyn GuestMemory,
    destination: u64,
    format: u64,
    wide: bool,
    arguments: &mut PrintArguments,
) -> Result<u64, ApiError> {
    const LIMIT: usize = 1024;
    let mut pattern = Vec::new();
    for index in 0..MAX_BUFFER / if wide { 2 } else { 1 } {
        let character = unit(memory, format, index, wide)?;
        if character == 0 {
            break;
        }
        pattern.push(character);
    }
    if destination == 0 || pattern.len() == MAX_BUFFER / if wide { 2 } else { 1 } {
        return Err(ApiError::MemoryFault);
    }
    let mut pattern = pattern.into_iter().peekable();
    let mut output = Vec::new();
    while let Some(character) = pattern.next() {
        if output.len() == LIMIT {
            break;
        }
        if character != u16::from(b'%') {
            output.push(character);
            continue;
        }
        let left = pattern.next_if_eq(&u16::from(b'-')).is_some();
        let alternate = pattern.next_if_eq(&u16::from(b'#')).is_some();
        let zero = pattern.next_if_eq(&u16::from(b'0')).is_some();
        let field_width = print_field_size(&mut pattern);
        let precision = pattern
            .next_if_eq(&u16::from(b'.'))
            .map(|_| print_field_size(&mut pattern));
        let modifier = pattern.next_if(|unit| matches!(*unit, 104 | 108 | 119));
        let spec = pattern
            .next()
            .and_then(|unit| u8::try_from(unit).ok())
            .ok_or(ApiError::Unsupported)?;
        if spec == b'%' {
            output.push(character);
            continue;
        }
        let mut prefix = "";
        let mut digits = Vec::new();
        let mut numeric = false;
        match spec {
            b'c' | b'C' | b's' | b'S' => {
                let source_wide = match modifier {
                    Some(104) => false,
                    Some(108 | 119) => true,
                    _ => wide == spec.is_ascii_lowercase(),
                };
                let convert = |unit| match (source_wide, wide) {
                    (true, false) => u16::from(super::nls::encode_ansi(unit).unwrap_or(b'?')),
                    (false, true) => super::nls::decode_ansi(unit as u8),
                    (false, false) => u16::from(unit as u8),
                    (true, true) => unit,
                };
                let value = arguments.next(memory)?;
                if spec.eq_ignore_ascii_case(&b'c') {
                    digits.push(convert(value as u16));
                } else if value == 0 {
                    digits.extend("(null)".encode_utf16().take(precision.unwrap_or(LIMIT)));
                } else {
                    for index in 0..precision.unwrap_or(LIMIT).min(LIMIT - output.len()) {
                        let character = unit(memory, value, index, source_wide)?;
                        if character == 0 {
                            break;
                        }
                        digits.push(convert(character));
                    }
                }
            }
            b'd' | b'i' | b'u' | b'x' | b'X' | b'p' => {
                let value = arguments.next(memory)?;
                let number = value as u32;
                numeric = true;
                let number_text = match spec {
                    b'd' | b'i' => {
                        let signed = if modifier == Some(u16::from(b'h')) {
                            number as i16 as i32
                        } else {
                            number as i32
                        };
                        if signed < 0 {
                            prefix = "-";
                        }
                        format!("{}", signed.unsigned_abs())
                    }
                    b'u' if modifier == Some(u16::from(b'h')) => format!("{}", number as u16),
                    b'u' => format!("{number}"),
                    b'x' | b'X' => {
                        let number = if modifier == Some(u16::from(b'h')) {
                            u32::from(number as u16)
                        } else {
                            number
                        };
                        if alternate && number != 0 {
                            prefix = if spec == b'x' { "0x" } else { "0X" };
                        }
                        if spec == b'x' {
                            format!("{number:x}")
                        } else {
                            format!("{number:X}")
                        }
                    }
                    _ => format!("{value:0digits$X}", digits = arguments.width * 2),
                };
                digits.extend(number_text.encode_utf16());
            }
            _ => return Err(ApiError::Unsupported),
        }
        let zeroes = if numeric {
            precision.unwrap_or(0).saturating_sub(digits.len())
        } else {
            0
        };
        let padding = field_width.saturating_sub(prefix.len() + digits.len() + zeroes);
        let zero_pad = numeric && zero && !left && precision.is_none();
        let field = core::iter::repeat_n(
            u16::from(b' '),
            if !left && !zero_pad { padding } else { 0 },
        )
        .chain(prefix.encode_utf16())
        .chain(core::iter::repeat_n(
            u16::from(b'0'),
            zeroes + if zero_pad { padding } else { 0 },
        ))
        .chain(digits)
        .chain(core::iter::repeat_n(
            u16::from(b' '),
            if left { padding } else { 0 },
        ));
        output.extend(field.take(LIMIT - output.len()));
    }
    let result = output.len().min(LIMIT - 1);
    output.truncate(result);
    output.push(0);
    let bytes: Vec<_> = if wide {
        output.into_iter().flat_map(u16::to_le_bytes).collect()
    } else {
        output.into_iter().map(|unit| unit as u8).collect()
    };
    if !memory.probe_write(destination, bytes.len()) || !memory.write_virt(destination, &bytes) {
        return Err(ApiError::MemoryFault);
    }
    Ok(result as u64)
}

pub(super) fn vsnwprintf(image: &mut GuestImage, args: &[u64]) -> Result<u64, ApiError> {
    const MAX_UNITS: usize = MAX_BUFFER / 2;
    let count = usize::try_from(args[1]).map_err(|_| ApiError::Unsupported)?;
    if count > MAX_UNITS || args[0] == 0 {
        return Err(ApiError::Unsupported);
    }
    let width = if image.thread.context.mode == DecodeMode::X86 {
        4
    } else {
        8
    };
    let mut next_arg = args[3];
    let mut read_arg = |memory: &mut dyn GuestMemory| -> Result<u64, ApiError> {
        let value = word(memory, next_arg, width).map_err(|_| ApiError::MemoryFault)?;
        next_arg = next_arg
            .checked_add(width as u64)
            .ok_or(ApiError::MemoryFault)?;
        Ok(value)
    };
    let mut offset = 0;
    let mut next_format = |memory: &mut dyn GuestMemory| -> Result<u16, ApiError> {
        if offset == MAX_UNITS {
            return Err(ApiError::Unsupported);
        }
        let value = unit(memory, args[2], offset, true)?;
        offset += 1;
        Ok(value)
    };
    let mut output = Vec::new();
    let truncated = 'render: loop {
        let value = next_format(&mut image.memory)?;
        if value == 0 {
            break false;
        }
        if value != u16::from(b'%') {
            if output.len() == count {
                break true;
            }
            output.push(value);
            continue;
        }
        let mut spec =
            u8::try_from(next_format(&mut image.memory)?).map_err(|_| ApiError::Unsupported)?;
        let zero = spec == b'0';
        let mut padding = 0usize;
        while spec.is_ascii_digit() {
            padding = padding * 10 + usize::from(spec - b'0');
            if padding > 64 {
                return Err(ApiError::Unsupported);
            }
            spec =
                u8::try_from(next_format(&mut image.memory)?).map_err(|_| ApiError::Unsupported)?;
        }
        let long = spec == b'l';
        if long {
            spec =
                u8::try_from(next_format(&mut image.memory)?).map_err(|_| ApiError::Unsupported)?;
        }
        match spec {
            b'%' if !zero && padding == 0 && !long => {
                if output.len() == count {
                    break true;
                }
                output.push(value);
            }
            b'c' if !zero && padding == 0 => {
                if output.len() == count {
                    break true;
                }
                output.push(read_arg(&mut image.memory)? as u16);
            }
            b's' if !zero && padding == 0 => {
                let address = read_arg(&mut image.memory)?;
                for index in 0..=count - output.len() {
                    let character = unit(&mut image.memory, address, index, true)?;
                    if character == 0 {
                        break;
                    }
                    if output.len() == count {
                        break 'render true;
                    }
                    output.push(character);
                }
            }
            b'd' | b'i' | b'u' | b'x' | b'X' => {
                let number = read_arg(&mut image.memory)? as u32;
                let digits = match spec {
                    b'd' | b'i' if zero => format!("{:0padding$}", number as i32),
                    b'd' | b'i' => format!("{:padding$}", number as i32),
                    b'u' if zero => format!("{number:0padding$}"),
                    b'u' => format!("{number:padding$}"),
                    b'x' if zero => format!("{number:0padding$x}"),
                    b'x' => format!("{number:padding$x}"),
                    b'X' if zero => format!("{number:0padding$X}"),
                    _ => format!("{number:padding$X}"),
                };
                let available = count - output.len();
                output.extend(digits.bytes().take(available).map(u16::from));
                if digits.len() > available {
                    break true;
                }
            }
            _ => return Err(ApiError::Unsupported),
        }
    };
    let result = if truncated {
        u32::MAX
    } else {
        output.len() as u32
    };
    if output.len() < count {
        output.push(0);
    }
    if !output.is_empty() {
        let bytes: Vec<_> = output.into_iter().flat_map(u16::to_le_bytes).collect();
        if !image.memory.probe_write(args[0], bytes.len())
            || !image.memory.write_virt(args[0], &bytes)
        {
            return Err(ApiError::MemoryFault);
        }
    }
    Ok(u64::from(result))
}

pub(super) fn invoke(image: &mut GuestImage, name: &str, args: &[u64]) -> Result<u64, ApiError> {
    if matches!(
        name,
        "memchr"
            | "strstr"
            | "wcsstr"
            | "strpbrk"
            | "wcspbrk"
            | "strspn"
            | "wcsspn"
            | "strcspn"
            | "wcscspn"
    ) {
        return search_string(image, name, args);
    }
    if matches!(
        name,
        "strcpy" | "strncpy" | "strcat" | "strncat" | "wcscpy" | "wcsncpy" | "wcscat" | "wcsncat"
    ) {
        return copy_string(image, name, args);
    }
    let wide = name.starts_with("wcs");
    let bounded = matches!(name, "strnlen" | "wcsnlen" | "strncmp" | "wcsncmp");
    let compare = name.ends_with("cmp");
    let search = name.ends_with("chr");
    let reverse = matches!(name, "strrchr" | "wcsrchr");
    let bound = if bounded {
        args[if compare { 2 } else { 1 }]
    } else {
        u64::MAX
    };
    let limit = (MAX_BUFFER / if wide { 2 } else { 1 }) as u64;
    let target = if wide {
        args[1] as u16
    } else {
        args[1] as u8 as u16
    };
    let mut found = 0;
    for i in 0..bound.min(limit) as usize {
        let left = unit(&mut image.memory, args[0], i, wide)?;
        if compare {
            let right = unit(&mut image.memory, args[1], i, wide)?;
            if left != right {
                // Original SP1 MSVCRT differs by function and guest bitness:
                // strcmp/wcscmp return a sign; x86 strncmp and both wcsncmp
                // return the unsigned-unit difference. x64 strncmp is signed.
                let difference = i32::from(left) - i32::from(right);
                let sign_only = name == "strcmp"
                    || name == "wcscmp"
                    || name == "strncmp" && image.thread.context.mode == super::DecodeMode::X64;
                return Ok(if sign_only {
                    difference.signum()
                } else {
                    difference
                } as u32 as u64);
            }
        }
        if search && left == target {
            found = args[0]
                .checked_add((i * if wide { 2 } else { 1 }) as u64)
                .ok_or(ApiError::MemoryFault)?;
            if !reverse {
                return Ok(found);
            }
        }
        if left == 0 {
            return Ok(if search {
                found
            } else if compare {
                0
            } else {
                i as u64
            });
        }
    }
    if bound <= limit {
        Ok(if compare { 0 } else { bound })
    } else {
        Err(ApiError::Unsupported)
    }
}
