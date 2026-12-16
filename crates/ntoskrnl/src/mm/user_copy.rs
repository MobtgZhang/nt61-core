//! User pointer helpers.
//!
//! Syscalls receive raw pointers from user-mode code. Constructing a Rust
//! reference or slice directly over such a pointer is a privilege-escalation
//! hazard: an attacker can supply an unmapped address (causing a kernel
//! page fault and system-wide crash) or a kernel address (allowing
//! writes into kernel memory through a user-mode call). SMAP/SMEP are
//! enforced by `arch::x86_64::cpu_flags::enable_user_boundary_protection()`
//! (CR4 bit 10 / bit 9), so a missed probe raises #PF instead of silently
//! corrupting user memory. The software probe below is still required:
//! SMAP makes the access fault, it does not validate the range.
//!
//! These helpers check page-table entries directly: they
//! reject pointers outside the canonical user range, reject overflow,
//! reject non-canonical VAs, and require the resolved physical page to
//! be present. They also check the writable bit for output paths and
//! the user bit so kernel-only mappings cannot be touched.
//!
//! They are deliberately conservative: on any failure they return
//! `STATUS_ACCESS_VIOLATION`. The caller is responsible for translating
//! the failure into the appropriate NTSTATUS / Win32 error.

use crate::libs::ntdll::status::STATUS_ACCESS_VIOLATION;
use crate::libs::ntdll::types::UnicodeString;
use crate::mm::constants::{KERNEL_BASE, USER_BASE, USER_LIMIT};

const MAX_UTF16_PATH_CHARS: usize = 32_767;

fn copy_user_by_page(
    user_va: u64,
    kernel_data: *mut u8,
    len: usize,
    to_user: bool,
) -> Result<(), i32> {
    use crate::mm::pfn::{MMPFNSTATE, PFN_DB};

    if !is_user_range(user_va, len) {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    let mut offset = 0usize;
    while offset < len {
        let va = user_va + offset as u64;
        let page_offset = va & 0xFFF;
        let chunk = (len - offset).min((0x1000 - page_offset) as usize);
        let frames = PFN_DB.lock();
        let physical =
            crate::arch::user_copy_physical(va, to_user).ok_or(STATUS_ACCESS_VIOLATION)?;
        let frame = frames
            .entry(physical >> 12)
            .ok_or(STATUS_ACCESS_VIOLATION)?;
        if unsafe { (*frame).state() } != MMPFNSTATE::Active {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        let alias = crate::mm::kernel_physical_alias(physical, chunk as u64)
            .ok_or(STATUS_ACCESS_VIOLATION)? as *const u8;
        let target = if to_user {
            alias as *mut u8
        } else {
            unsafe { kernel_data.add(offset) }
        };
        let source = if to_user {
            unsafe { kernel_data.add(offset) }
        } else {
            alias
        };
        unsafe {
            core::ptr::copy_nonoverlapping(source as *const u8, target as *mut u8, chunk);
        }
        drop(frames);
        offset += chunk;
    }
    Ok(())
}

/// True iff `va..va+len` lies entirely inside the user address range
/// and does not overflow.
pub fn is_user_range(va: u64, len: usize) -> bool {
    if !(USER_BASE..=USER_LIMIT).contains(&va) {
        return false;
    }
    len as u64 <= USER_LIMIT - va + 1
}

/// Check that `[ptr, ptr+len)` is readable user memory.
///
/// Returns `Ok(())` if every page in the range is present and mapped
/// user-readable. Returns `Err(STATUS_ACCESS_VIOLATION)` otherwise.
pub fn probe_user_read(ptr: u64, len: usize) -> Result<(), i32> {
    if !is_user_range(ptr, len) {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    if len == 0 {
        return Ok(());
    }
    let end = ptr + len as u64;
    let mut va = ptr & !0xFFF;
    while va < end {
        if !page_is_user_accessible(va, false) {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        va += 0x1000;
    }
    Ok(())
}

/// Check that `[ptr, ptr+len)` is writable user memory.
///
/// Same rules as `probe_user_read`, plus the writable bit must be set
/// on every leaf PTE we cover.
pub fn probe_user_write(ptr: u64, len: usize) -> Result<(), i32> {
    if !is_user_range(ptr, len) {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    if len == 0 {
        return Ok(());
    }
    let end = ptr + len as u64;
    let mut va = ptr & !0xFFF;
    while va < end {
        if !page_is_user_accessible(va, true) {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        va += 0x1000;
    }
    Ok(())
}

/// Copy `len` bytes from user-space `src` into kernel-owned `dst`.
/// Returns `Ok(())` on success.
pub fn copy_from_user(dst: &mut [u8], src: u64) -> Result<(), i32> {
    let len = dst.len();
    if len == 0 {
        return Ok(());
    }
    copy_user_by_page(src, dst.as_mut_ptr(), len, false)
}

/// Copy `len` bytes from kernel-owned `src` into user-space `dst`.
/// Returns `Ok(())` on success.
pub fn copy_to_user(dst: u64, src: &[u8]) -> Result<(), i32> {
    let len = src.len();
    if len == 0 {
        return Ok(());
    }
    copy_user_by_page(dst, src.as_ptr() as *mut u8, len, true)
}

/// Copy a single `T` from user space into `dst`.
pub fn read_user<T: Copy>(src: u64, dst: &mut T) -> Result<(), i32> {
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(dst as *mut T as *mut u8, core::mem::size_of::<T>())
    };
    copy_from_user(bytes, src)
}

/// write a single `T` from `src` into user space.
pub fn write_user<T: Copy>(dst: u64, src: &T) -> Result<(), i32> {
    let bytes = unsafe {
        core::slice::from_raw_parts(src as *const T as *const u8, core::mem::size_of::<T>())
    };
    copy_to_user(dst, bytes)
}

/// Read one fixed-size `Copy` object from user space.
pub fn read_user_object<T: Copy>(src: u64) -> Result<T, i32> {
    let mut value = core::mem::MaybeUninit::<T>::uninit();
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(value.as_mut_ptr() as *mut u8, core::mem::size_of::<T>())
    };
    copy_from_user(bytes, src)?;
    Ok(unsafe { value.assume_init() })
}

/// Write one fixed-size `Copy` object to user space.
pub fn write_user_object<T: Copy>(dst: u64, value: &T) -> Result<(), i32> {
    let bytes = unsafe {
        core::slice::from_raw_parts(value as *const T as *const u8, core::mem::size_of::<T>())
    };
    copy_to_user(dst, bytes)
}

/// Read a counted UTF-16 string header and its buffer from user space.
///
/// `max_bytes` limits the trusted `length` field before any buffer read.
pub fn read_user_unicode_string(src: u64, max_bytes: usize) -> Result<alloc::vec::Vec<u16>, i32> {
    let header: UnicodeString = read_user_object(src)?;
    if header.length == 0
        || !header.length.is_multiple_of(2)
        || header.length > header.maximum_length
    {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    if header.length as usize > max_bytes || header.buffer.is_null() {
        return Err(STATUS_ACCESS_VIOLATION);
    }

    let chars = header.length as usize / 2;
    let mut value = alloc::vec![0u16; chars];
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(value.as_mut_ptr() as *mut u8, header.length as usize)
    };
    copy_from_user(bytes, header.buffer as u64)?;
    Ok(value)
}

/// Read a counted UTF-16 array directly from user memory.
pub fn read_user_utf16(src: u64, char_count: u64) -> Result<alloc::vec::Vec<u16>, i32> {
    if char_count == 0 {
        return Ok(alloc::vec![]);
    }
    let count = usize::try_from(char_count).map_err(|_| STATUS_ACCESS_VIOLATION)?;
    if count > MAX_UTF16_PATH_CHARS {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    let byte_count = count * core::mem::size_of::<u16>();
    probe_user_read(src, byte_count)?;
    let mut value = alloc::vec![0u16; count];
    let bytes =
        unsafe { core::slice::from_raw_parts_mut(value.as_mut_ptr() as *mut u8, byte_count) };
    copy_from_user(bytes, src)?;
    Ok(value)
}

/// True iff `va` is backed by a present, user-owned mapping.
///
/// Check the actual leaf PTE, not merely whether a translation exists.
/// This rejects kernel-only mappings and enforces write permission for
/// user-space output buffers on all supported ISAs.
#[cfg(any(test, feature = "test-support"))]
fn page_is_user_accessible(_va: u64, _require_write: bool) -> bool {
    false
}

#[cfg(not(any(test, feature = "test-support")))]
fn page_is_user_accessible(va: u64, require_write: bool) -> bool {
    #[cfg(test)]
    {
        return false;
    }
    let _frames = crate::mm::pfn::PFN_DB.lock();
    crate::arch::user_copy_physical(va, require_write).is_some()
}

/// Returns true iff `va` is in the kernel virtual address range.
pub fn is_kernel_pointer(va: u64) -> bool {
    va >= KERNEL_BASE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_range_includes_the_last_byte_only() {
        assert!(is_user_range(USER_LIMIT, 1));
        assert!(!is_user_range(USER_LIMIT, 2));
        assert!(!is_user_range(USER_BASE - 1, 1));
        assert!(!is_user_range(USER_BASE, usize::MAX));
    }

    #[test]
    fn counted_path_rejects_unbounded_allocation() {
        assert_eq!(
            read_user_utf16(USER_BASE, u64::MAX),
            Err(STATUS_ACCESS_VIOLATION)
        );
    }
}
