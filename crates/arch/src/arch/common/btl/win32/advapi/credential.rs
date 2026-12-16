//! Checked guest CREDENTIALA/W marshalling for generic session credentials.

use super::super::{allocate, free, nls, put, read, word, GuestImage, READ, WRITE};
use crate::arch::common::btl::{
    ir::DecodeMode,
    memory::GuestMemory,
    nt61::{CredentialRequest, GuestServices, SessionCredential},
};
use alloc::{vec, vec::Vec};

const INVALID_PARAMETER: u32 = 87;
const NOT_SUPPORTED: u32 = 50;
const NOACCESS: u32 = 998;
const NOT_FOUND: u32 = 1168;
const TARGET_LIMIT: usize = 32767;
const FIELD_LIMIT: usize = 256;
const USERNAME_LIMIT: usize = 513;
const BLOB_LIMIT: usize = 2560;
const GENERIC: u32 = 1;
const SESSION: u32 = 1;

struct Layout {
    pointer: usize,
    comment: usize,
    timestamp: usize,
    blob_size: usize,
    blob: usize,
    persist: usize,
    alias: usize,
    username: usize,
    size: usize,
}

impl Layout {
    fn for_image(image: &GuestImage) -> Self {
        if image.thread.context.mode == DecodeMode::X86 {
            Self {
                pointer: 4,
                comment: 12,
                timestamp: 16,
                blob_size: 24,
                blob: 28,
                persist: 32,
                alias: 44,
                username: 48,
                size: 52,
            }
        } else {
            Self {
                pointer: 8,
                comment: 16,
                timestamp: 24,
                blob_size: 32,
                blob: 40,
                persist: 48,
                alias: 64,
                username: 72,
                size: 80,
            }
        }
    }
}

fn string(image: &mut GuestImage, pointer: u64, wide: bool, limit: usize) -> Result<Vec<u16>, u32> {
    if pointer == 0 {
        return Ok(Vec::new());
    }
    let width = if wide { 2 } else { 1 };
    let mut units = Vec::new();
    for index in 0..=limit {
        let address = pointer
            .checked_add((index * width) as u64)
            .ok_or(NOACCESS)?;
        let unit = word(&mut image.memory, address, width)? as u16;
        if unit == 0 {
            return Ok(units);
        }
        if index < limit {
            units.push(if wide {
                unit
            } else {
                nls::decode_ansi(unit as u8)
            });
        }
    }
    Err(INVALID_PARAMETER)
}

fn check_type(kind: u32) -> Result<(), u32> {
    match kind {
        GENERIC => Ok(()),
        2..=6 => Err(NOT_SUPPORTED),
        _ => Err(INVALID_PARAMETER),
    }
}

fn capture(
    image: &mut GuestImage,
    input: u64,
    wide: bool,
    layout: &Layout,
) -> Result<SessionCredential, u32> {
    let header = read(&mut image.memory, input, layout.size)?;
    let field = |offset: usize, size: usize| {
        let mut value = [0; 8];
        value[..size].copy_from_slice(&header[offset..offset + size]);
        u64::from_le_bytes(value)
    };
    check_type(field(4, 4) as u32)?;
    if field(0, 4) != 0 || field(layout.persist + 4, 4) != 0 {
        return Err(NOT_SUPPORTED);
    }
    match field(layout.persist, 4) as u32 {
        SESSION => (),
        2 | 3 => return Err(NOT_SUPPORTED),
        _ => return Err(INVALID_PARAMETER),
    }
    let target = string(image, field(8, layout.pointer), wide, TARGET_LIMIT)?;
    let blob_size = field(layout.blob_size, 4) as usize;
    if target.is_empty() || blob_size > BLOB_LIMIT {
        return Err(INVALID_PARAMETER);
    }
    let comment = string(
        image,
        field(layout.comment, layout.pointer),
        wide,
        FIELD_LIMIT,
    )?;
    let alias = string(
        image,
        field(layout.alias, layout.pointer),
        wide,
        FIELD_LIMIT,
    )?;
    let username = string(
        image,
        field(layout.username, layout.pointer),
        wide,
        USERNAME_LIMIT,
    )?;
    let blob = if blob_size == 0 {
        Vec::new()
    } else {
        read(
            &mut image.memory,
            field(layout.blob, layout.pointer),
            blob_size,
        )?
    };
    Ok(SessionCredential {
        target,
        comment,
        alias,
        username,
        blob,
        last_written: 0,
    })
}

fn append_credential(
    bytes: &mut Vec<u8>,
    pointers: &mut Vec<(usize, usize)>,
    entry: &SessionCredential,
    wide: bool,
    layout: &Layout,
) -> usize {
    let header = bytes.len().next_multiple_of(layout.pointer);
    bytes.resize(header + layout.size, 0);
    bytes[header + 4..header + 8].copy_from_slice(&GENERIC.to_le_bytes());
    let timestamp = header + layout.timestamp;
    bytes[timestamp..timestamp + 8].copy_from_slice(&entry.last_written.to_le_bytes());
    let persist = header + layout.persist;
    bytes[persist..persist + 4].copy_from_slice(&SESSION.to_le_bytes());
    let blob_size = header + layout.blob_size;
    bytes[blob_size..blob_size + 4].copy_from_slice(&(entry.blob.len() as u32).to_le_bytes());
    for (offset, string) in [
        (8, &entry.target),
        (layout.comment, &entry.comment),
        (layout.alias, &entry.alias),
        (layout.username, &entry.username),
    ] {
        if string.is_empty() {
            continue;
        }
        pointers.push((header + offset, bytes.len()));
        for unit in string.iter().copied().chain(core::iter::once(0)) {
            if wide {
                bytes.extend_from_slice(&unit.to_le_bytes());
            } else {
                bytes.push(nls::encode_ansi(unit).unwrap_or(b'?'));
            }
        }
    }
    if !entry.blob.is_empty() {
        pointers.push((header + layout.blob, bytes.len()));
        bytes.extend_from_slice(&entry.blob);
    }
    header
}

fn publish(
    image: &mut GuestImage,
    mut bytes: Vec<u8>,
    pointers: Vec<(usize, usize)>,
    width: usize,
    output: u64,
) -> Result<u64, u32> {
    image
        .win32
        .advapi
        .credential_buffers
        .try_reserve(1)
        .map_err(|_| 8u32)?;
    let base = allocate(image, 0, bytes.len() as u64, READ | WRITE)?;
    for (field, offset) in pointers {
        let address = base + offset as u64;
        bytes[field..field + width].copy_from_slice(&address.to_le_bytes()[..width]);
    }
    if !image.memory.write_virt(base, &bytes)
        || put(&mut image.memory, output, base, width).is_err()
    {
        let _ = free(image, base);
        return Err(NOACCESS);
    }
    image.win32.advapi.credential_buffers.push(base);
    Ok(base)
}

fn enumerate(
    image: &mut GuestImage,
    args: &[u64],
    wide: bool,
    layout: &Layout,
    services: &mut dyn GuestServices,
) -> Result<(), u32> {
    let flags = args[1] as u32;
    if flags != 0 {
        return Err(if flags == 1 && args[0] == 0 {
            NOT_SUPPORTED
        } else {
            INVALID_PARAMETER
        });
    }
    let filter = string(image, args[0], wide, TARGET_LIMIT + 1)?;
    let prefix = if args[0] == 0 {
        &[][..]
    } else {
        filter
            .strip_suffix(&[u16::from(b'*')])
            .ok_or(INVALID_PARAMETER)?
    };
    if prefix.contains(&u16::from(b'*')) {
        return Err(INVALID_PARAMETER);
    }
    let [count, output] = [args[2], args[3]];
    if count == 0
        || output == 0
        || !image.memory.probe_write(count, 4)
        || !image.memory.probe_write(output, layout.pointer)
        || (count < output.saturating_add(layout.pointer as u64)
            && output < count.saturating_add(4))
    {
        return Err(NOACCESS);
    }

    let entries = services.enumerate_session_credentials(prefix)?;
    if entries.is_empty() {
        return Err(NOT_FOUND);
    }
    let mut bytes = vec![0; entries.len() * layout.pointer];
    let mut pointers = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        let header = append_credential(&mut bytes, &mut pointers, entry, wide, layout);
        pointers.push((index * layout.pointer, header));
    }
    let base = publish(image, bytes, pointers, layout.pointer, output)?;
    if let Err(error) = put(&mut image.memory, count, entries.len() as u64, 4) {
        let _ = free(image, base);
        image.win32.advapi.credential_buffers.pop();
        let _ = put(&mut image.memory, output, 0, layout.pointer);
        return Err(error);
    }
    Ok(())
}

pub(in super::super) fn invoke(
    image: &mut GuestImage,
    name: &str,
    args: &[u64],
    services: &mut dyn GuestServices,
) -> Option<Result<u64, u32>> {
    if !matches!(
        name,
        "CredFree"
            | "CredWriteA"
            | "CredWriteW"
            | "CredReadA"
            | "CredReadW"
            | "CredDeleteA"
            | "CredDeleteW"
            | "CredEnumerateA"
            | "CredEnumerateW"
    ) {
        return None;
    }
    let layout = Layout::for_image(image);
    let wide = name.ends_with('W');
    Some((|| {
        match name {
            "CredFree" => {
                if let Some(index) = image
                    .win32
                    .advapi
                    .credential_buffers
                    .iter()
                    .position(|&base| base == args[0])
                {
                    let _ = free(image, args[0]);
                    image.win32.advapi.credential_buffers.swap_remove(index);
                }
                return Ok(0);
            }
            "CredWriteA" | "CredWriteW" => {
                if args[1] as u32 != 0 {
                    return Err(NOT_SUPPORTED);
                }
                let entry = capture(image, args[0], wide, &layout)?;
                services.session_credential(CredentialRequest::Write(entry))?;
            }
            "CredEnumerateA" | "CredEnumerateW" => {
                enumerate(image, args, wide, &layout, services)?;
            }
            "CredReadA" | "CredReadW" | "CredDeleteA" | "CredDeleteW" => {
                check_type(args[1] as u32)?;
                if args[2] as u32 != 0 {
                    return Err(INVALID_PARAMETER);
                }
                let target = string(image, args[0], wide, TARGET_LIMIT)?;
                if target.is_empty() {
                    return Err(INVALID_PARAMETER);
                }
                if name.starts_with("CredRead") {
                    if args[3] == 0 || !image.memory.probe_write(args[3], layout.pointer) {
                        return Err(NOACCESS);
                    }
                    let entry = services
                        .session_credential(CredentialRequest::Read(&target))?
                        .ok_or(NOT_FOUND)?;
                    let mut bytes = Vec::new();
                    let mut pointers = Vec::with_capacity(5);
                    append_credential(&mut bytes, &mut pointers, &entry, wide, &layout);
                    publish(image, bytes, pointers, layout.pointer, args[3])?;
                } else {
                    services.session_credential(CredentialRequest::Delete(&target))?;
                }
            }
            _ => unreachable!(),
        }
        Ok(1)
    })())
}
