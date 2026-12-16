//! Win7 version comparisons for the isolated process's compatibility identity.
use super::*;

const OLD_VERSION: u32 = 1150;
const BAD_ARGUMENTS: u32 = 160;

pub(super) fn rtl_get_version(image: &mut GuestImage, output: u64) -> Result<u64, ApiError> {
    if output == 0 {
        return Err(ApiError::MemoryFault);
    }
    let (version, csd_pointer, pointer_width) = if image.thread.context.mode == DecodeMode::X86 {
        (image.peb + 0xa4, image.peb + 0x1f4, 4)
    } else {
        (image.peb + 0x118, image.peb + 0x2f0, 8)
    };
    let memory = &mut image.memory;
    let store = |memory: &mut dyn GuestMemory, offset, value, width| {
        let address = output.checked_add(offset).ok_or(ApiError::MemoryFault)?;
        put(memory, address, value, width).map_err(|_| ApiError::MemoryFault)
    };
    for (source, destination, width) in [(0, 4, 4), (4, 8, 4), (8, 12, 2), (12, 16, 4)] {
        let value = word(memory, version + source, width).map_err(|_| ApiError::MemoryFault)?;
        store(memory, destination, value, 4)?;
    }
    let text = word(memory, csd_pointer, pointer_width).map_err(|_| ApiError::MemoryFault)?;
    for index in 0..128 {
        let offset = index * 2;
        let unit = if text == 0 {
            0
        } else {
            let address = text.checked_add(offset).ok_or(ApiError::MemoryFault)?;
            word(memory, address, 2).map_err(|_| ApiError::MemoryFault)?
        };
        if index == 127 && unit != 0 {
            store(memory, 20 + offset, 0, 2)?;
            store(memory, 20, 0, 2)?;
            break;
        }
        store(memory, 20 + offset, unit, 2)?;
        if unit == 0 {
            break;
        }
    }
    if word(memory, output, 4).map_err(|_| ApiError::MemoryFault)? == 284 {
        let csd = word(memory, version + 10, 2).map_err(|_| ApiError::MemoryFault)?;
        for (offset, value, width) in [
            (276, csd >> 8, 2),
            (278, csd & 0xff, 2),
            (280, 0x0100, 2),
            (282, 1, 1),
        ] {
            store(memory, offset, value, width)?;
        }
    }
    Ok(0)
}

struct VersionNode {
    end: usize,
    value: usize,
    length: usize,
    children: usize,
    text: bool,
}

fn node(bytes: &[u8], start: usize, bound: usize) -> Option<(VersionNode, &[u8])> {
    let header = bytes.get(start..start.checked_add(6)?)?;
    let size = usize::from(u16::from_le_bytes([header[0], header[1]]));
    let length = usize::from(u16::from_le_bytes([header[2], header[3]]));
    let text = match &header[4..6] {
        [0, 0] => false,
        [1, 0] => true,
        _ => return None,
    };
    let end = start.checked_add(size)?;
    if end > bound || size < 8 {
        return None;
    }
    let names = bytes.get(start + 6..end)?;
    let key_length = names.chunks_exact(2).position(|pair| pair == [0, 0])? * 2;
    let value = (start + 8 + key_length).next_multiple_of(4);
    let value_end = value + length * if text { 2 } else { 1 };
    if value_end > end && length != 0 {
        return None;
    }
    Some((
        VersionNode {
            end,
            value,
            length,
            children: value_end.next_multiple_of(4),
            text,
        },
        &names[..key_length],
    ))
}

fn query(bytes: &[u8], path: &str) -> Option<(usize, usize)> {
    let (mut current, name) = node(bytes, 0, bytes.len())?;
    if !name
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .eq("VS_VERSION_INFO".encode_utf16())
    {
        return None;
    }
    if !path.starts_with('\\') {
        return None;
    }
    for part in path.split('\\').filter(|part| !part.is_empty()) {
        let mut offset = current.children;
        let child = loop {
            let (candidate, key) = node(bytes, offset, current.end)?;
            let units = key
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
            let key = String::from_utf16(&units.collect::<Vec<_>>()).ok()?;
            if part.eq_ignore_ascii_case(&key) {
                break candidate;
            }
            offset = candidate.end.next_multiple_of(4);
        };
        current = child;
    }
    if current.length == 0 || current.value >= current.end {
        return None;
    }
    if current.text
        && bytes.get(current.value + current.length * 2 - 2..current.value + current.length * 2)?
            != [0, 0]
    {
        return None;
    }
    Some((current.value, current.length))
}

pub(super) fn invoke(
    image: &mut GuestImage,
    name: &str,
    args: &[u64],
    services: &mut dyn GuestServices,
) -> Result<u64, ApiError> {
    if name == "VerQueryValueW" {
        let path = string(&mut image.memory, args[1], true)?;
        let length = word(&mut image.memory, args[0], 2)? as usize;
        let bytes = read(&mut image.memory, args[0], length)?;
        let Some((offset, length)) = query(&bytes, &path) else {
            return Ok(0);
        };
        let width = if image.thread.context.mode == DecodeMode::X86 {
            4
        } else {
            8
        };
        if !image.memory.probe_write(args[2], width) || !image.memory.probe_write(args[3], 4) {
            return Err(NOACCESS.into());
        }
        put(
            &mut image.memory,
            args[2],
            args[0].checked_add(offset as u64).ok_or(NOACCESS)?,
            width,
        )?;
        put(&mut image.memory, args[3], length as u64, 4)?;
        return Ok(1);
    }
    let args = if matches!(name, "GetFileVersionInfoSizeExW" | "GetFileVersionInfoExW") {
        if args[0] as u32 & !7 != 0 {
            return Err(INVALID_PARAMETER.into());
        }
        &args[1..]
    } else {
        args
    };
    let path = string(&mut image.memory, args[0], true)?;
    let file = services
        .read_library(&path, image.thread.context.mode)
        .map_err(status_error)?;
    let language = image
        .win32
        .local
        .ui_languages
        .first()
        .copied()
        .unwrap_or(nls::DEFAULT_UI_LANGUAGE);
    let data = resources::file_version(&file, language)?;
    if matches!(
        name,
        "GetFileVersionInfoSizeW" | "GetFileVersionInfoSizeExW"
    ) {
        if args[1] != 0 {
            put(&mut image.memory, args[1], 0, 4)?;
        }
        return Ok(data.len() as u64);
    }
    let length = data.len().min(args[2] as u32 as usize);
    if length == 0 {
        return Err(122u32.into());
    }
    if !image.memory.probe_write(args[3], length)
        || !image.memory.write_virt(args[3], &data[..length])
    {
        return Err(NOACCESS.into());
    }
    Ok(1)
}

fn compare(current: u64, requested: u64, condition: u8) -> Result<(), ApiError> {
    let matches = match condition {
        1 => current == requested,
        2 => current > requested,
        3 => current >= requested,
        4 => current < requested,
        5 => current <= requested,
        _ => false,
    };
    if matches {
        Ok(())
    } else {
        Err(OLD_VERSION.into())
    }
}

fn hierarchy_condition(inherited: &mut u8, requested: u8) -> u8 {
    // Lower-order fields may refine an equal condition or a comparison in
    // the same direction. Conflicting directions inherit the prior one.
    // A missing condition freezes inheritance for subsequent fields.
    let compatible = matches!(
        (*inherited, requested),
        (1, 1..=5) | (2 | 3, 1..=3) | (4 | 5, 1 | 4 | 5)
    );
    if *inherited == 0 || (*inherited == 1 && compatible) {
        *inherited = requested;
    }
    if compatible {
        return requested;
    }
    if requested == 0 {
        *inherited |= 16;
    }
    *inherited & 15
}

pub(super) fn verify(
    image: &mut GuestImage,
    pointer: u64,
    types: u32,
    mask: u64,
    wide: bool,
) -> Result<u64, ApiError> {
    if types == 0 || mask == 0 {
        return Err(BAD_ARGUMENTS.into());
    }
    // The service-pack fields follow the unused 128-element CSD string.
    let service_pack = if wide { 276 } else { 148 };
    let condition = |bit: u32| ((mask >> (bit * 3)) & 7) as u8;
    let mut field = |offset: u64, width| {
        let address = pointer.checked_add(offset).ok_or(ApiError::MemoryFault)?;
        word(&mut image.memory, address, width).map_err(|_| ApiError::MemoryFault)
    };
    // Product, suite, platform and build are independent constraints. Match
    // the loader's order so invalid conditions and mismatches keep priority.
    if types & 0x80 != 0 {
        compare(1, field(service_pack + 6, 1)?, condition(7))?;
    }
    if types & 0x40 != 0 {
        let requested = field(service_pack + 4, 2)?;
        let matches = match condition(6) {
            6 => requested & 0x100 == requested,
            7 => requested == 0 || requested & 0x100 != 0,
            _ => return Err(BAD_ARGUMENTS.into()),
        };
        if !matches {
            return Err(OLD_VERSION.into());
        }
    }
    if types & 8 != 0 {
        compare(2, field(16, 4)?, condition(3))?;
    }
    if types & 4 != 0 {
        compare(7601, field(12, 4)?, condition(2))?;
    }
    let mut inherited = 0;
    let mut result = Ok(());
    // Major, minor and service-pack fields form one ordered comparison;
    // a decisive earlier field suppresses subsequent version checks.
    for (bit, offset, width, current) in [
        (1, 4, 4, 6),
        (0, 8, 4, 1),
        (5, service_pack, 2, 1),
        (4, service_pack + 2, 2, 0),
    ] {
        if types & (1 << bit) == 0 {
            continue;
        }
        let requested = field(offset, width)?;
        let op = hierarchy_condition(&mut inherited, condition(bit));
        result = compare(current, requested, op);
        if current != requested || !(1..=5).contains(&op) {
            break;
        }
    }
    result?;
    Ok(1)
}
