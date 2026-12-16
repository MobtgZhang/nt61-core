use alloc::vec::Vec;
use core::cmp::Ordering;

use super::{
    allocate, free, put, word, ApiError, DecodeMode, GuestImage, GuestMemory, GuestServices, READ,
    WRITE,
};

const RPC_S_OUT_OF_MEMORY: u64 = 14;
const RPC_S_INVALID_ARG: u64 = 87;
const RPC_S_INVALID_STRING_BINDING: u64 = 1700;
const RPC_S_PROTSEQ_NOT_SUPPORTED: u64 = 1703;
const RPC_S_INVALID_RPC_PROTSEQ: u64 = 1704;
const RPC_S_INVALID_STRING_UUID: u64 = 1705;
const RPC_S_INVALID_ENDPOINT_FORMAT: u64 = 1706;
const RPC_S_OUT_OF_RESOURCES: u64 = 1721;
const HEX: &[u8; 16] = b"0123456789abcdef";
const MAX_BINDING_FIELD_UNITS: usize = 0x7fff;

#[derive(Default)]
pub(super) struct State {
    strings: Vec<u64>,
}

fn windows_byte_order(uuid: &mut [u8; 16]) {
    uuid[..4].reverse();
    uuid[4..6].reverse();
    uuid[6..8].reverse();
}

fn parse(
    memory: &mut dyn GuestMemory,
    pointer: u64,
    wide: bool,
) -> Result<Option<[u8; 16]>, ApiError> {
    if pointer == 0 {
        return Ok(Some([0; 16]));
    }
    let width = if wide { 2 } else { 1 };
    parse_uuid(|index| binding_unit(memory, pointer, index, width))
}

fn parse_uuid(
    mut read: impl FnMut(usize) -> Result<u16, ApiError>,
) -> Result<Option<[u8; 16]>, ApiError> {
    let mut uuid = [0; 16];
    let mut digit = 0;
    for index in 0..=36 {
        let unit = read(index)?;
        if index == 36 {
            if unit != 0 {
                return Ok(None);
            }
        } else if matches!(index, 8 | 13 | 18 | 23) {
            if unit != 45 {
                return Ok(None);
            }
        } else {
            let nibble = match unit {
                48..=57 => unit - 48,
                65..=70 => unit - 65 + 10,
                97..=102 => unit - 97 + 10,
                _ => return Ok(None),
            } as u8;
            uuid[digit / 2] = (uuid[digit / 2] << 4) | nibble;
            digit += 1;
        }
    }
    windows_byte_order(&mut uuid);
    Ok(Some(uuid))
}

fn format(mut uuid: [u8; 16], wide: bool) -> ([u8; 74], usize) {
    windows_byte_order(&mut uuid);
    let mut text = [0; 74];
    let width = if wide { 2 } else { 1 };
    let mut offset = 0;
    for (index, byte) in uuid.into_iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            text[offset] = b'-';
            offset += width;
        }
        for nibble in [byte >> 4, byte & 15] {
            text[offset] = HEX[nibble as usize];
            offset += width;
        }
    }
    (text, offset + width)
}

fn write_uuid(memory: &mut dyn GuestMemory, output: u64, uuid: &[u8; 16]) -> Result<u64, ApiError> {
    if !memory.probe_write(output, uuid.len()) || !memory.write_virt(output, uuid) {
        return Err(ApiError::MemoryFault);
    }
    Ok(0)
}

fn read_uuid_or_nil(memory: &mut dyn GuestMemory, pointer: u64) -> Result<[u8; 16], ApiError> {
    let mut uuid = [0; 16];
    if pointer != 0 && memory.read_virt(pointer, &mut uuid) != uuid.len() {
        return Err(ApiError::MemoryFault);
    }
    Ok(uuid)
}

fn query_uuid(memory: &mut dyn GuestMemory, name: &str, args: &[u64]) -> Result<u64, ApiError> {
    let binary = matches!(name, "UuidCompare" | "UuidEqual");
    put(memory, args[if binary { 2 } else { 1 }], 0, 4).map_err(|_| ApiError::MemoryFault)?;
    let mut left = read_uuid_or_nil(memory, args[0])?;
    match name {
        "UuidIsNil" => Ok(u64::from(left == [0; 16])),
        "UuidHash" => Ok(u64::from(left.chunks_exact(2).fold(0, |hash, pair| {
            hash ^ u16::from_le_bytes([pair[0], pair[1]])
        }))),
        "UuidEqual" => Ok(u64::from(left == read_uuid_or_nil(memory, args[1])?)),
        "UuidCompare" => {
            let mut right = read_uuid_or_nil(memory, args[1])?;
            windows_byte_order(&mut left);
            windows_byte_order(&mut right);
            Ok(match left.cmp(&right) {
                Ordering::Less => u64::from(u32::MAX),
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            })
        }
        _ => unreachable!(),
    }
}

fn allocate_string(image: &mut GuestImage, text: &[u8]) -> Result<u64, ApiError> {
    let pointer = allocate(image, 0, text.len() as u64, READ | WRITE)
        .map_err(|_| ApiError::Windows(RPC_S_OUT_OF_MEMORY as u32))?;
    if !image.memory.write_virt(pointer, text) {
        free(image, pointer).map_err(|_| ApiError::MemoryFault)?;
        return Err(ApiError::MemoryFault);
    }
    Ok(pointer)
}

fn publish_strings<const COUNT: usize>(
    image: &mut GuestImage,
    slots: &[u64; COUNT],
    width: usize,
    texts: [&[u8]; COUNT],
) -> Result<u64, ApiError> {
    let count = slots.iter().filter(|slot| **slot != 0).count();
    if slots
        .iter()
        .any(|slot| *slot != 0 && !image.memory.probe_write(*slot, width))
    {
        return Err(ApiError::MemoryFault);
    }
    if image.win32.rpc.strings.try_reserve(count).is_err() {
        return Ok(RPC_S_OUT_OF_MEMORY);
    }
    let mut pointers = [0; COUNT];
    for (index, (slot, text)) in slots.iter().zip(texts).enumerate() {
        if *slot != 0 {
            match allocate_string(image, text) {
                Ok(pointer) => pointers[index] = pointer,
                Err(error) => {
                    for pointer in pointers[..index]
                        .iter()
                        .copied()
                        .filter(|pointer| *pointer != 0)
                    {
                        free(image, pointer).map_err(|_| ApiError::MemoryFault)?;
                    }
                    return match error {
                        ApiError::Windows(status) => Ok(u64::from(status)),
                        _ => Err(error),
                    };
                }
            }
        }
    }
    for (index, (&slot, pointer)) in slots.iter().zip(pointers).enumerate() {
        if pointer == 0 {
            continue;
        }
        if put(&mut image.memory, slot, pointer, width).is_err() {
            for pending in pointers[index..]
                .iter()
                .copied()
                .filter(|pending| *pending != 0)
            {
                free(image, pending).map_err(|_| ApiError::MemoryFault)?;
            }
            return Err(ApiError::MemoryFault);
        }
        image.win32.rpc.strings.push(pointer);
    }
    Ok(0)
}

fn binding_unit(
    memory: &mut dyn GuestMemory,
    pointer: u64,
    offset: usize,
    width: usize,
) -> Result<u16, ApiError> {
    if pointer == 0 {
        return Ok(0);
    }
    let address = pointer
        .checked_add((offset * width) as u64)
        .ok_or(ApiError::MemoryFault)?;
    let mut bytes = [0; 2];
    if memory.read_virt(address, &mut bytes[..width]) != width {
        return Err(ApiError::MemoryFault);
    }
    Ok(u16::from_le_bytes(bytes))
}

fn validate_protocol(
    memory: &mut dyn GuestMemory,
    source: u64,
    wide: bool,
) -> Result<u64, ApiError> {
    if source == 0 {
        return Err(ApiError::MemoryFault);
    }
    let width = if wide { 2 } else { 1 };
    let mut name = [0; b"ncadg_cluster".len()];
    let mut length = 0;
    while length < name.len() {
        let unit = binding_unit(memory, source, length, width)?;
        if unit == 0 {
            break;
        }
        name[length] = u8::try_from(unit).unwrap_or(0xff);
        length += 1;
    }
    let full = length == name.len();
    let name = &name[..length];
    let connection = name.strip_prefix(b"ncacn_");
    let datagram = name.strip_prefix(b"ncadg_");
    let supported = (name == b"ncalrpc")
        || connection.is_some_and(|suffix| {
            [b"ip_tcp".as_slice(), b"np", b"http"]
                .iter()
                .any(|candidate| suffix.eq_ignore_ascii_case(candidate))
        })
        || datagram.is_some_and(|suffix| {
            [b"ip_udp".as_slice(), b"cluster"]
                .iter()
                .any(|candidate| suffix.eq_ignore_ascii_case(candidate))
        });
    if supported && (!full || binding_unit(memory, source, length, width)? == 0) {
        Ok(0)
    } else if connection.is_some() || datagram.is_some() {
        Ok(RPC_S_PROTSEQ_NOT_SUPPORTED)
    } else {
        Ok(RPC_S_INVALID_RPC_PROTSEQ)
    }
}

fn append(text: &mut Vec<u8>, unit: u16, width: usize) -> Result<(), ApiError> {
    text.try_reserve(width)
        .map_err(|_| ApiError::Windows(RPC_S_OUT_OF_MEMORY as u32))?;
    text.extend_from_slice(&unit.to_le_bytes()[..width]);
    Ok(())
}

fn append_binding_field(
    memory: &mut dyn GuestMemory,
    text: &mut Vec<u8>,
    pointer: u64,
    width: usize,
) -> Result<(), ApiError> {
    for index in 0..=MAX_BINDING_FIELD_UNITS {
        let unit = binding_unit(memory, pointer, index, width)?;
        if unit == 0 {
            return Ok(());
        }
        if index == MAX_BINDING_FIELD_UNITS {
            break;
        }
        if unit <= 0x7f && b"\\[]@:,".contains(&(unit as u8)) {
            append(text, u16::from(b'\\'), width)?;
        }
        append(text, unit, width)?;
    }
    Err(ApiError::Windows(RPC_S_INVALID_ARG as u32))
}

fn compose_binding(
    memory: &mut dyn GuestMemory,
    args: &[u64],
    wide: bool,
) -> Result<Vec<u8>, ApiError> {
    let width = if wide { 2 } else { 1 };
    let mut text = Vec::new();
    if binding_unit(memory, args[0], 0, width)? != 0 {
        let Some(uuid) = parse(memory, args[0], wide)? else {
            return Err(ApiError::Windows(RPC_S_INVALID_STRING_UUID as u32));
        };
        if uuid != [0; 16] {
            let (formatted, len) = format(uuid, wide);
            text.try_reserve(len)
                .map_err(|_| ApiError::Windows(RPC_S_OUT_OF_MEMORY as u32))?;
            text.extend_from_slice(&formatted[..len - width]);
            append(&mut text, u16::from(b'@'), width)?;
        }
    }
    append_binding_field(memory, &mut text, args[1], width)?;
    append(&mut text, u16::from(b':'), width)?;
    append_binding_field(memory, &mut text, args[2], width)?;
    let endpoint = binding_unit(memory, args[3], 0, width)? != 0;
    let options = binding_unit(memory, args[4], 0, width)? != 0;
    if endpoint || options {
        append(&mut text, u16::from(b'['), width)?;
        append_binding_field(memory, &mut text, args[3], width)?;
        if options {
            append(&mut text, u16::from(b','), width)?;
            append_binding_field(memory, &mut text, args[4], width)?;
        }
        append(&mut text, u16::from(b']'), width)?;
    }
    append(&mut text, 0, width)?;
    Ok(text)
}

fn delimiter(text: &[u16], target: u8) -> Option<usize> {
    let mut units = text.iter().enumerate();
    while let Some((index, &unit)) = units.next() {
        if unit == u16::from(b'\\') {
            units.next();
        } else if unit == u16::from(target) {
            return Some(index);
        }
    }
    None
}

fn unescape(text: &[u16], width: usize) -> Result<Vec<u8>, ApiError> {
    let mut result = Vec::new();
    let mut units = text.iter().copied();
    while let Some(unit) = units.next() {
        let value = if unit == u16::from(b'\\') {
            units
                .next()
                .ok_or(ApiError::Windows(RPC_S_INVALID_STRING_BINDING as u32))?
        } else {
            unit
        };
        append(&mut result, value, width)?;
    }
    append(&mut result, 0, width)?;
    Ok(result)
}

fn parse_binding(
    memory: &mut dyn GuestMemory,
    source: u64,
    wide: bool,
) -> Result<[Vec<u8>; 5], ApiError> {
    let invalid_binding = || ApiError::Windows(RPC_S_INVALID_STRING_BINDING as u32);
    let width = if wide { 2 } else { 1 };
    if source == 0 && wide {
        return Err(ApiError::Windows(RPC_S_INVALID_ARG as u32));
    }
    let mut text = Vec::new();
    for index in 0..=MAX_BINDING_FIELD_UNITS {
        let unit = binding_unit(memory, source, index, width)?;
        if unit == 0 {
            break;
        }
        if index == MAX_BINDING_FIELD_UNITS {
            return Err(invalid_binding());
        }
        text.try_reserve(1)
            .map_err(|_| ApiError::Windows(RPC_S_OUT_OF_MEMORY as u32))?;
        text.push(unit);
    }

    let (uuid, binding) = if let Some(at) = delimiter(&text, b'@') {
        let raw = &text[..at];
        let uuid = parse_uuid(|index| Ok(raw.get(index).copied().unwrap_or(0)))?
            .ok_or(ApiError::Windows(RPC_S_INVALID_STRING_UUID as u32))?;
        (uuid, &text[at + 1..])
    } else {
        ([0; 16], text.as_slice())
    };
    let colon = delimiter(binding, b':').ok_or_else(invalid_binding)?;
    let (protocol, address) = (&binding[..colon], &binding[colon + 1..]);
    let (network, endpoint, options) = if let Some(open) = delimiter(address, b'[') {
        let tail = &address[open + 1..];
        let close = delimiter(tail, b']').ok_or_else(|| {
            if delimiter(tail, b',').is_some() {
                invalid_binding()
            } else {
                ApiError::Windows(RPC_S_INVALID_ENDPOINT_FORMAT as u32)
            }
        })?;
        let fields = &tail[..close];
        let comma = delimiter(fields, b',');
        let first = &fields[..comma.unwrap_or(fields.len())];
        let rest = comma.map_or(&[][..], |index| &fields[index + 1..]);
        let (endpoint, options) = match delimiter(first, b'=') {
            Some(equal)
                if equal == b"endpoint".len()
                    && first[..equal]
                        .iter()
                        .zip(b"endpoint")
                        .all(|(&unit, expected)| {
                            u8::try_from(unit).is_ok_and(|byte| byte.eq_ignore_ascii_case(expected))
                        }) =>
            {
                (&first[equal + 1..], rest)
            }
            Some(_) => (&[][..], fields),
            None => (first, rest),
        };
        (&address[..open], endpoint, options)
    } else {
        (address, &[][..], &[][..])
    };

    let mut uuid_text = Vec::new();
    if uuid == [0; 16] {
        append(&mut uuid_text, 0, width)?;
    } else {
        let (formatted, len) = format(uuid, wide);
        uuid_text
            .try_reserve(len)
            .map_err(|_| ApiError::Windows(RPC_S_OUT_OF_MEMORY as u32))?;
        uuid_text.extend_from_slice(&formatted[..len]);
    }
    Ok([
        uuid_text,
        unescape(protocol, width)?,
        unescape(network, width)?,
        unescape(endpoint, width)?,
        unescape(options, width)?,
    ])
}

pub(super) fn invoke(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    name: &str,
    args: &[u64],
) -> Result<u64, ApiError> {
    let width = if image.thread.context.mode == DecodeMode::X86 {
        4
    } else {
        8
    };
    match name {
        "RpcNetworkIsProtseqValidA" | "RpcNetworkIsProtseqValidW" => {
            validate_protocol(&mut image.memory, args[0], name.ends_with('W'))
        }
        "UuidCreateNil" => write_uuid(&mut image.memory, args[0], &[0; 16]),
        "UuidCompare" | "UuidEqual" | "UuidHash" | "UuidIsNil" => {
            query_uuid(&mut image.memory, name, args)
        }
        "UuidCreate" => {
            if !image.memory.probe_write(args[0], 16) {
                return Err(ApiError::MemoryFault);
            }
            let mut uuid = [0; 16];
            if services.random_bytes(&mut uuid).is_err() {
                return Ok(RPC_S_OUT_OF_RESOURCES);
            }
            uuid[7] = (uuid[7] & 15) | 0x40;
            uuid[8] = (uuid[8] & 63) | 0x80;
            write_uuid(&mut image.memory, args[0], &uuid)
        }
        "UuidFromStringA" | "UuidFromStringW" => {
            let Some(uuid) = parse(&mut image.memory, args[0], name.ends_with('W'))? else {
                return Ok(RPC_S_INVALID_STRING_UUID);
            };
            write_uuid(&mut image.memory, args[1], &uuid)
        }
        "UuidToStringA" | "UuidToStringW" => {
            let mut uuid = [0; 16];
            if image.memory.read_virt(args[0], &mut uuid) != uuid.len() {
                return Err(ApiError::MemoryFault);
            }
            let (text, len) = format(uuid, name.ends_with('W'));
            if args[1] == 0 {
                return Err(ApiError::MemoryFault);
            }
            publish_strings(image, &[args[1]], width, [&text[..len]])
        }
        "RpcStringBindingComposeA" | "RpcStringBindingComposeW" => {
            let wide = name.ends_with('W');
            let slot = args[5];
            if wide && slot == 0 {
                return Ok(0);
            }
            let text = match compose_binding(&mut image.memory, args, wide) {
                Ok(text) => text,
                Err(ApiError::Windows(status)) => return Ok(u64::from(status)),
                Err(error) => return Err(error),
            };
            publish_strings(image, &[slot], width, [&text])
        }
        "RpcStringBindingParseA" | "RpcStringBindingParseW" => {
            let parsed = match parse_binding(&mut image.memory, args[0], name.ends_with('W')) {
                Ok(parsed) => parsed,
                Err(ApiError::Windows(status)) => return Ok(u64::from(status)),
                Err(error) => return Err(error),
            };
            let slots = [args[1], args[2], args[3], args[4], args[5]];
            publish_strings(image, &slots, width, parsed.each_ref().map(Vec::as_slice))
        }
        "RpcStringFreeA" | "RpcStringFreeW" => {
            if args[0] == 0 {
                return Ok(RPC_S_INVALID_ARG);
            }
            if !image.memory.probe_write(args[0], width) {
                return Err(ApiError::MemoryFault);
            }
            let pointer =
                word(&mut image.memory, args[0], width).map_err(|_| ApiError::MemoryFault)?;
            if let Some(index) = image
                .win32
                .rpc
                .strings
                .iter()
                .position(|entry| *entry == pointer)
            {
                free(image, pointer).map_err(|_| ApiError::MemoryFault)?;
                image.win32.rpc.strings.swap_remove(index);
            }
            put(&mut image.memory, args[0], 0, width).map_err(|_| ApiError::MemoryFault)?;
            Ok(0)
        }
        "NdrOleAllocate" => Ok(super::shell::task_alloc(image, args[0]).unwrap_or(0)),
        "NdrOleFree" => {
            super::shell::task_free(image, args[0])?;
            Ok(0)
        }
        _ => Err(ApiError::Unsupported),
    }
}
