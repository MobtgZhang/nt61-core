//! AMD64 lookup for PE exception directories and process-owned dynamic tables.
use super::*;

fn within(rva: u64, size: u64, image_size: usize) -> Result<(), ApiError> {
    if rva
        .checked_add(size)
        .is_some_and(|end| end <= image_size as u64)
    {
        Ok(())
    } else {
        Err(ApiError::MemoryFault)
    }
}

fn dword(image: &mut GuestImage, address: u64) -> Result<u64, ApiError> {
    word(&mut image.memory, address, 4).map_err(|_| ApiError::MemoryFault)
}

#[derive(Clone, Copy)]
pub(super) struct DynamicTable {
    address: u64,
    count: u64,
    base: u64,
    first: u64,
    limit: u64,
}

pub(super) fn add(image: &mut GuestImage, args: &[u64]) -> Result<u64, ApiError> {
    if image.thread.context.mode != DecodeMode::X64 {
        return Err(ApiError::Unsupported);
    }
    let address = args[0];
    let count = u64::from(args[1] as u32);
    let base = args[2];
    let tables = &image.win32.function_tables;
    if address == 0
        || address % 4 != 0
        || count == 0
        || count * 12 > MAX_BUFFER as u64
        || tables.len() >= 1024
        || tables.iter().any(|table| table.address == address)
        || address.checked_add(count * 12).is_none()
    {
        return Ok(0);
    }

    let mut first = 0;
    let mut limit = 0;
    for index in 0..count {
        let entry = address + 12 * index;
        let mut record = [0; 12];
        if image.memory.read_virt(entry, &mut record) != record.len() {
            return Ok(0);
        }
        let start = u32::from_le_bytes(record[..4].try_into().unwrap()) as u64;
        let end = u32::from_le_bytes(record[4..8].try_into().unwrap()) as u64;
        let unwind = u32::from_le_bytes(record[8..].try_into().unwrap()) as u64;
        if start < limit
            || start >= end
            || base.checked_add(end).is_none()
            || base.checked_add(unwind & !1).is_none()
        {
            return Ok(0);
        }
        if index == 0 {
            first = start;
        }
        limit = end;
    }
    if image.win32.function_tables.try_reserve(1).is_err() {
        return Ok(0);
    }
    image.win32.function_tables.push(DynamicTable {
        address,
        count,
        base,
        first,
        limit,
    });
    Ok(1)
}

pub(super) fn delete(image: &mut GuestImage, address: u64) -> Result<u64, ApiError> {
    if image.thread.context.mode != DecodeMode::X64 {
        return Err(ApiError::Unsupported);
    }
    let tables = &mut image.win32.function_tables;
    let Some(index) = tables.iter().position(|table| table.address == address) else {
        return Ok(0);
    };
    tables.remove(index);
    Ok(1)
}

fn search(
    image: &mut GuestImage,
    table: u64,
    count: u64,
    relative: u64,
) -> Result<Option<u64>, ApiError> {
    let (mut low, mut high) = (0, count);
    while low < high {
        let mid = low + (high - low) / 2;
        let entry = table + mid * 12;
        let start = dword(image, entry)?;
        let end = dword(image, entry + 4)?;
        if relative < start {
            high = mid;
        } else if relative >= end {
            low = mid + 1;
        } else {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

fn follow_indirect(
    image: &mut GuestImage,
    base: u64,
    mut entry: u64,
    image_size: Option<usize>,
) -> Result<u64, ApiError> {
    let mut visited = Vec::new();
    for _ in 0..64 {
        if let Some(size) = image_size {
            within(entry - base, 12, size)?;
        }
        if visited.contains(&entry) {
            return Err(ApiError::Unsupported);
        }
        visited.push(entry);
        let unwind = dword(image, entry.checked_add(8).ok_or(ApiError::MemoryFault)?)?;
        if unwind & 1 == 0 {
            return Ok(entry);
        }
        entry = base.checked_add(unwind & !1).ok_or(ApiError::MemoryFault)?;
    }
    Err(ApiError::Unsupported)
}

pub(super) fn lookup(image: &mut GuestImage, a: &[u64]) -> Result<u64, ApiError> {
    // The history table is a caller-visible cache, not an inert reserved arg.
    // Do not silently pretend to implement its updates or x86 unwind metadata.
    if image.thread.context.mode != DecodeMode::X64 || a[2] != 0 {
        return Err(ApiError::Unsupported);
    }
    let module = image
        .module_metadata
        .iter()
        .copied()
        .find(|m| a[0] >= m.base && a[0] - m.base < m.size as u64);
    let base = module.map_or(0, |m| m.base);
    put(&mut image.memory, a[1], base, 8).map_err(|_| ApiError::MemoryFault)?;
    if let Some(module) = module {
        let (table, size) = module.directories[3];
        if table != 0 && size != 0 {
            within(u64::from(table), u64::from(size), module.size)?;
            if size % 12 != 0 || size as usize > MAX_BUFFER {
                return Err(ApiError::Unsupported);
            }
            if let Some(entry) = search(
                image,
                base + u64::from(table),
                u64::from(size / 12),
                a[0] - base,
            )? {
                return follow_indirect(image, base, entry, Some(module.size));
            }
        }
    }
    for index in 0..image.win32.function_tables.len() {
        let table = image.win32.function_tables[index];
        let Some(relative) = a[0].checked_sub(table.base) else {
            continue;
        };
        if !(table.first..table.limit).contains(&relative) {
            continue;
        }
        if let Some(entry) = search(image, table.address, table.count, relative)? {
            let entry = follow_indirect(image, table.base, entry, None)?;
            put(&mut image.memory, a[1], table.base, 8).map_err(|_| ApiError::MemoryFault)?;
            return Ok(entry);
        }
    }
    Ok(0)
}
