use super::{
    heap_allocate, heap_free, put, ApiError, GuestImage, GuestMemory, INVALID_PARAMETER, NOACCESS,
};
use alloc::vec::Vec;

const ALLOCATE_BUFFER: u32 = 0x0100;
const IGNORE_INSERTS: u32 = 0x0200;
const FROM_STRING: u32 = 0x0400;
const FROM_SYSTEM: u32 = 0x1000;
const ARGUMENT_ARRAY: u32 = 0x2000;
const WIDTH_MASK: u32 = 0xff;
const INSUFFICIENT_BUFFER: u32 = 122;
const MR_MID_NOT_FOUND: u32 = 317;
const RESOURCE_LANG_NOT_FOUND: u32 = 1815;
const MAX_UNITS: usize = 32_767;

fn system_message(id: u32, language: u32) -> Result<Vec<u16>, ApiError> {
    if !matches!(language, 0 | 0x0409) {
        return Err(RESOURCE_LANG_NOT_FOUND.into());
    }
    let code = if id & 0xffff_0000 == 0x8007_0000 {
        id & 0xffff
    } else {
        id
    };
    let message = match code {
        1 => "Incorrect function.",
        2 => "The system cannot find the file specified.",
        3 => "The system cannot find the path specified.",
        5 => "Access is denied.",
        6 => "The handle is invalid.",
        80 => "The file exists.",
        87 => "The parameter is incorrect.",
        112 => "There is not enough space on the disk.",
        120 => "This function is not supported on this system.",
        183 => "Cannot create a file when that file already exists.",
        _ => return Err(MR_MID_NOT_FOUND.into()),
    };
    Ok(message.encode_utf16().chain([0x0d, 0x0a]).collect())
}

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
    let allocate_buffer = flags & ALLOCATE_BUFFER != 0;
    let width = flags & WIDTH_MASK;
    let mode = flags & (FROM_STRING | FROM_SYSTEM);
    let allowed = match mode {
        FROM_STRING => FROM_STRING | ARGUMENT_ARRAY | WIDTH_MASK,
        FROM_SYSTEM => FROM_SYSTEM | IGNORE_INSERTS | ARGUMENT_ARRAY | WIDTH_MASK,
        _ => return Err(ApiError::Unsupported),
    };
    if flags & !(allowed | ALLOCATE_BUFFER) != 0 || !matches!(width, 0 | WIDTH_MASK) {
        return Err(ApiError::Unsupported);
    }
    if (mode == FROM_STRING && source == 0) || output == 0 {
        return Err(INVALID_PARAMETER.into());
    }
    if allocate_buffer && !image.memory.probe_write(output, pointer_width) {
        return Err(NOACCESS.into());
    }
    if !allocate_buffer && capacity == 0 {
        return Err(INSUFFICIENT_BUFFER.into());
    }
    let template = if mode == FROM_SYSTEM {
        system_message(arguments[2] as u32, arguments[3] as u32)?
    } else {
        wide_string(&mut image.memory, source)?
    };
    let limit = if allocate_buffer {
        MAX_UNITS
    } else {
        (capacity - 1).min(MAX_UNITS)
    };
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
    if allocate_buffer {
        if truncated {
            return Err(INSUFFICIENT_BUFFER.into());
        }
        let size = (capacity as u64 * 2).max(bytes.len() as u64);
        let buffer = heap_allocate(image, size)?;
        if !image.memory.write_virt(buffer, &bytes) {
            heap_free(image, buffer)?;
            return Err(NOACCESS.into());
        }
        if let Err(error) = put(&mut image.memory, output, buffer, pointer_width) {
            heap_free(image, buffer)?;
            return Err(error.into());
        }
    } else if !image.memory.write_virt(output, &bytes) {
        return Err(NOACCESS.into());
    }
    if truncated {
        return Err(INSUFFICIENT_BUFFER.into());
    }
    Ok(length as u64)
}
