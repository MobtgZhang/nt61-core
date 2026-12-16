use super::{status, Row};
use crate::platform::services;
use alloc::{format, string::String, vec::Vec};
use nt61_abi::session_bridge::{RESTORE_DESCRIPTION_LIMIT, RESTORE_POINT_LIMIT, SYSTEM_RESTORE};

pub(super) fn list() -> Result<Vec<Row>, String> {
    let bytes = services::transfer(SYSTEM_RESTORE, "list", &[]).map_err(error)?;
    decode(&bytes).ok_or_else(|| "The restore point list is invalid.".into())
}

fn decode(mut bytes: &[u8]) -> Option<Vec<Row>> {
    let mut rows = Vec::new();
    while !bytes.is_empty() && rows.len() < RESTORE_POINT_LIMIT {
        let (header, remaining) = bytes.split_at_checked(10)?;
        let id = u64::from_le_bytes(header[..8].try_into().unwrap());
        let length = u16::from_le_bytes(header[8..].try_into().unwrap()) as usize;
        if length > RESTORE_DESCRIPTION_LIMIT {
            return None;
        }
        let (description, remaining) = remaining.split_at_checked(length)?;
        let description = core::str::from_utf8(description).ok()?;
        let mut row = Row::new(
            description,
            "SOFTWARE",
            super::super::event_viewer::date_time(id),
        );
        row.restore_id = Some(id);
        rows.push(row);
        bytes = remaining;
    }
    bytes.is_empty().then_some(rows)
}

pub(super) fn create(description: &str) -> Result<String, String> {
    let description = description.trim();
    if description.is_empty()
        || description.len() > RESTORE_DESCRIPTION_LIMIT
        || description.chars().any(char::is_control)
    {
        return Err("Enter a description of up to 96 bytes.".into());
    }
    services::transfer(SYSTEM_RESTORE, &format!("create:{description}"), &[]).map_err(error)?;
    Ok("The restore point was created.".into())
}

pub(super) fn delete(id: u64) -> Result<String, String> {
    services::transfer(SYSTEM_RESTORE, &format!("delete:{id}"), &[]).map_err(error)?;
    Ok("The restore point was deleted.".into())
}

fn error(code: u32) -> String {
    match code {
        0xc000_007f => "Free disk space or delete an old restore point and try again.".into(),
        0xc000_014c => "The registry hive or restore point is damaged.".into(),
        _ => status(code),
    }
}
