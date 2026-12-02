use super::{ApiError, GuestImage, GuestMemory, INVALID_PARAMETER, NOACCESS};
use alloc::vec::Vec;

const FROM_STRING: u32 = 0x0400;
const ARGUMENT_ARRAY: u32 = 0x2000;
const WIDTH_MASK: u32 = 0xff;
const INSUFFICIENT_BUFFER: u32 = 122;
const MAX_UNITS: usize = 32_767;

fn wide_string(memory: &mut dyn GuestMemory, address: u64) -> Result<Vec<u16>, ApiError> {
    let mut units = Vec::new();
    for index in 0..=MAX_UNITS {
        let pointer = address.checked_add((index * 2) as u64).ok_or(NOACCESS)?;
        let mut bytes = [0; 2];
        if memory.read_virt(pointer, &mut bytes) != bytes.len() {
            return Err(NOACCESS.into());
        }
        let unit = u16::from_le_bytes(bytes);
        if unit == 0 {
            return Ok(units);
        }
        units.push(unit);
    }
    Err(INVALID_PARAMETER.into())
}

fn digit(unit: u16) -> Option<usize> {
    unit.checked_sub(u16::from(b'0'))
        .filter(|&value| value <= 9)
        .map(usize::from)
}

fn insert(
    memory: &mut dyn GuestMemory,
    array: u64,
    pointer_width: usize,
    number: usize,
) -> Result<Vec<u16>, ApiError> {
    if array == 0 {
        return Err(INVALID_PARAMETER.into());
    }
    let slot = array
        .checked_add(((number - 1) * pointer_width) as u64)
        .ok_or(NOACCESS)?;
    let mut pointer = [0; 8];
    if memory.read_virt(slot, &mut pointer[..pointer_width]) != pointer_width {
        return Err(NOACCESS.into());
    }
    wide_string(memory, u64::from_le_bytes(pointer))
}

pub(super) fn wide(
    image: &mut GuestImage,
    arguments: &[u64],
    pointer_width: usize,
) -> Result<u64, ApiError> {
    let flags = arguments[0] as u32;
    let source = arguments[1];
    let output = arguments[4];
    let capacity = arguments[5] as u32 as usize;
    let width = flags & WIDTH_MASK;
    if flags & FROM_STRING == 0
        || flags & !(FROM_STRING | ARGUMENT_ARRAY | WIDTH_MASK) != 0
        || !matches!(width, 0 | WIDTH_MASK)
    {
        return Err(ApiError::Unsupported);
    }
    if source == 0 || output == 0 {
        return Err(INVALID_PARAMETER.into());
    }
    if capacity == 0 {
        return Err(INSUFFICIENT_BUFFER.into());
    }
    let template = wide_string(&mut image.memory, source)?;
    let limit = (capacity - 1).min(MAX_UNITS);
    let mut result = Vec::<u16>::new();
    let mut cursor = 0;
    while let Some(&unit) = template.get(cursor) {
        cursor += 1;
        match unit {
            0x0a | 0x0d => {
                if unit == 0x0d && template.get(cursor) == Some(&0x0a) {
                    cursor += 1;
                }
                if width == 0 {
                    result.extend([0x0d, 0x0a]);
                } else {
                    result.push(0x20);
                }
            }
            0x25 => {
                let escape = *template.get(cursor).ok_or(INVALID_PARAMETER)?;
                cursor += 1;
                match escape {
                    0x30 => break,
                    0x31..=0x39 => {
                        let mut number = digit(escape).ok_or(INVALID_PARAMETER)?;
                        if let Some(next) = template.get(cursor).copied().and_then(digit) {
                            number = number * 10 + next;
                            cursor += 1;
                        }
                        if template.get(cursor) == Some(&0x21) {
                            let format = &template[cursor + 1..];
                            let end = format
                                .iter()
                                .position(|&character| character == 0x21)
                                .ok_or(INVALID_PARAMETER)?;
                            if format[..end] != [0x73] {
                                return Err(ApiError::Unsupported);
                            }
                            cursor += end + 2;
                        }
                        if flags & ARGUMENT_ARRAY == 0 && arguments[6] != 0 {
                            return Err(ApiError::Unsupported);
                        }
                        result.extend(insert(
                            &mut image.memory,
                            arguments[6],
                            pointer_width,
                            number,
                        )?);
                    }
                    0x62 => result.push(0x20),
                    0x6e => result.extend([0x0d, 0x0a]),
                    0x72 => result.push(0x0d),
                    0x74 => result.push(0x09),
                    _ => result.push(escape),
                }
            }
            _ => result.push(unit),
        }
        if result.len() > limit {
            break;
        }
    }
    let truncated = result.len() > limit;
    result.truncate(limit);
    let length = result.len();
    let bytes: Vec<u8> = result
        .into_iter()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    if !image.memory.write_virt(output, &bytes) {
        return Err(NOACCESS.into());
    }
    if truncated {
        return Err(INSUFFICIENT_BUFFER.into());
    }
    Ok(length as u64)
}
