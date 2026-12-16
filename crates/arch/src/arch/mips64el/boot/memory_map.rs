use core::{mem, ptr};

use super::{FIRMWARE_RAM_ALIAS, PAGE};

const PHYSICAL_LIMIT: u64 = 1 << 59;
const EFI_DESCRIPTOR_SIZE: usize = 40;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct MemoryRange {
    pub base_address: u64,
    pub length: u64,
    pub memory_type: u32,
    pub acpi_extended: u32,
}

pub const RANGE_SIZE: usize = mem::size_of::<MemoryRange>();
const _: () = assert!(RANGE_SIZE == 24);

fn memory_range(memory_type: u32, start: u64, pages: u64) -> Option<MemoryRange> {
    let base_address = start.checked_sub(FIRMWARE_RAM_ALIAS).unwrap_or(start);
    let length = pages.checked_mul(PAGE)?;
    if length == 0 || base_address % PAGE != 0 || base_address.checked_add(length)? > PHYSICAL_LIMIT
    {
        return None;
    }
    Some(MemoryRange {
        base_address,
        length,
        memory_type,
        acpi_extended: 0,
    })
}

/// Converts the pinned firmware's EFI v1 map into the packed NT memory-map format.
///
/// # Safety
/// `buffer` must be writable for `size` bytes, with the EFI type, address and
/// page-count fields of each descriptor initialized. The buffer may be unaligned.
pub unsafe fn compact(buffer: *mut u8, size: usize, stride: usize, version: u32) -> Option<usize> {
    if buffer.is_null()
        || version != 1
        || stride < EFI_DESCRIPTOR_SIZE
        || size == 0
        || size % stride != 0
    {
        return None;
    }
    for index in 0..size / stride {
        let descriptor = buffer.add(index * stride);
        let memory_type = ptr::read_unaligned(descriptor.cast::<u32>());
        let start = ptr::read_unaligned(descriptor.add(8).cast::<u64>());
        let pages = ptr::read_unaligned(descriptor.add(24).cast::<u64>());
        let range = memory_range(memory_type, start, pages)?;
        ptr::write_unaligned(buffer.add(index * RANGE_SIZE).cast::<MemoryRange>(), range);
    }
    Some(size / stride)
}

pub unsafe fn append_unreported_ram(
    buffer: *mut u8,
    count: usize,
    capacity: usize,
    start: u64,
    length: u64,
) -> usize {
    let Some(range) = memory_range(7, start, length / PAGE) else {
        return count;
    };
    let entries = buffer.cast::<MemoryRange>();
    if count >= capacity / RANGE_SIZE
        || (0..count).any(|index| {
            let previous = entries.add(index).read_unaligned();
            previous.base_address < range.base_address + range.length
                && range.base_address < previous.base_address + previous.length
        })
    {
        return count;
    }
    entries.add(count).write_unaligned(range);
    count + 1
}
