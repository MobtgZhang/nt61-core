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

fn publish(
    image: &mut GuestImage,
    entry: SessionCredential,
    output: u64,
    wide: bool,
    layout: &Layout,
) -> Result<(), u32> {
    let mut bytes = vec![0; layout.size];
    bytes[4..8].copy_from_slice(&GENERIC.to_le_bytes());
    bytes[layout.timestamp..layout.timestamp + 8]
        .copy_from_slice(&entry.last_written.to_le_bytes());
    bytes[layout.persist..layout.persist + 4].copy_from_slice(&SESSION.to_le_bytes());
    bytes[layout.blob_size..layout.blob_size + 4]
        .copy_from_slice(&(entry.blob.len() as u32).to_le_bytes());
    let mut pointers = Vec::with_capacity(5);
    for (offset, string) in [
        (8, &entry.target),
        (layout.comment, &entry.comment),
        (layout.alias, &entry.alias),
        (layout.username, &entry.username),
    ] {
        if string.is_empty() {
            continue;
        }
        pointers.push((offset, bytes.len()));
        for unit in string.iter().copied().chain(core::iter::once(0)) {
            if wide {
                bytes.extend_from_slice(&unit.to_le_bytes());
            } else {
                bytes.push(nls::encode_ansi(unit).unwrap_or(b'?'));
            }
        }
    }
    if !entry.blob.is_empty() {
        pointers.push((layout.blob, bytes.len()));
        bytes.extend_from_slice(&entry.blob);
    }

    image
        .win32
        .advapi
        .credential_buffers
        .try_reserve(1)
        .map_err(|_| 8u32)?;
    let base = allocate(image, 0, bytes.len() as u64, READ | WRITE)?;
    for (field, offset) in pointers {
        let address = base + offset as u64;
        bytes[field..field + layout.pointer]
            .copy_from_slice(&address.to_le_bytes()[..layout.pointer]);
    }
    if !image.memory.write_virt(base, &bytes)
        || put(&mut image.memory, output, base, layout.pointer).is_err()
    {
        let _ = free(image, base);
        return Err(NOACCESS);
    }
    image.win32.advapi.credential_buffers.push(base);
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
                    publish(image, entry, args[3], wide, &layout)?;
                } else {
                    services.session_credential(CredentialRequest::Delete(&target))?;
                }
            }
            _ => unreachable!(),
        }
        Ok(1)
    })())
}
