//! Small, fully implemented native PE API surface. `efiapi` selects Microsoft
//! x64 on x86_64 (the kernel's internal C ABI is SysV), and the supported platform
//! calling convention elsewhere. Each pointer must obey the WDK caller contract.
#![allow(non_snake_case)]

// Compile the same allocation-free bitmap implementation used by ntdll. This
// module also remains independently host-testable without kernel hardware code.
#[path = "../../libs/ntdll/src/ntdll/rtl_bitmap.rs"]
#[allow(dead_code)]
mod bitmap;
pub use bitmap::{RtlBitmap, RtlBitmapRun};
#[path = "ke/clock_rate.rs"]
mod clock_rate;
#[path = "rtl/crc32.rs"]
pub mod crc32;
#[path = "../../libs/ntdll/src/ntdll/rtl_epoch.rs"]
mod epoch;
#[path = "../../libs/ntdll/src/ntdll/rtl_integer.rs"]
mod integer;
#[cfg(test)]
#[path = "../../boot-types/src/unicode.rs"]
mod unicode;
#[cfg(not(test))]
use nt61_boot_types::unicode;

#[cfg(not(test))]
mod driver;
#[cfg(not(test))]
mod spin_lock;

const NT_VERSION: [u32; 3] = [6, 1, 7601];
static SERVICE_PACK: [u16; 15] = [
    83, 101, 114, 118, 105, 99, 101, 32, 80, 97, 99, 107, 32, 49, 0,
];

#[repr(C)]
struct AbsoluteSecurityDescriptor {
    revision: u8,
    reserved: u8,
    control: u16,
    owner: *mut u8,
    group: *mut u8,
    sacl: *mut u8,
    dacl: *mut u8,
}

#[repr(C)]
struct VersionInfo {
    size: u32,
    identity: [u32; 4],
    csd: [u16; 128],
    service_pack_major: u16,
    service_pack_minor: u16,
    suite: u16,
    product_type: u8,
    reserved: u8,
}

unsafe fn time_to_seconds(time: *const i64, seconds: *mut u32, epoch: i64) -> u8 {
    let Some(value) = epoch::to_seconds(unsafe { time.read_unaligned() }, epoch) else {
        return 0;
    };
    unsafe { seconds.write_unaligned(value) };
    1
}

fn nt_time_fields(time: i64) -> [i16; 8] {
    const MILLIS_PER_DAY: i64 = 86_400_000;
    let millis = time / 10_000;
    let days = (millis / MILLIS_PER_DAY) as u32;
    let elapsed = (millis % MILLIS_PER_DAY) as u32;
    let mut day = days % 146_097;
    let centuries = (day / 36_524).min(3);
    day -= centuries * 36_524;
    let four_years = day / 1_461;
    day %= 1_461;
    let years = (day / 365).min(3);
    day -= years * 365;
    let year = 1601 + (days / 146_097) * 400 + centuries * 100 + four_years * 4 + years;
    let february = if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) {
        29
    } else {
        28
    };
    let mut month = 1;
    for length in [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31] {
        if day < length {
            break;
        }
        day -= length;
        month += 1;
    }
    [
        year as i16,
        month,
        (day + 1) as i16,
        (elapsed / 3_600_000) as i16,
        (elapsed / 60_000 % 60) as i16,
        (elapsed / 1000 % 60) as i16,
        (elapsed % 1000) as i16,
        (days.wrapping_add(1) % 7) as i16,
    ]
}

fn acl_sid_size(bytes: &[u8]) -> Option<usize> {
    let header = bytes.get(..8)?;
    let size = 8 + 4 * usize::from(header[1]);
    (header[0] == 1 && header[1] <= 15 && size <= bytes.len()).then_some(size)
}

fn valid_acl_ace(ace: &[u8], revision: u8) -> bool {
    let sid_at = |offset| ace.get(offset..).and_then(acl_sid_size);
    match ace[0] {
        0..=3 => ace.len() % 4 == 0 && sid_at(8).is_some(),
        4 => {
            revision >= 3
                && ace.len() % 4 == 0
                && ace.get(8..10) == Some(&[1, 0])
                && sid_at(12)
                    .is_some_and(|size| size + 24 <= ace.len() && sid_at(12 + size).is_some())
        }
        5..=8 => {
            let Some(flags) = ace.get(8) else {
                return false;
            };
            let sid_offset = 12 + 16 * ((flags & 3).count_ones() as usize);
            revision == 4
                && ace.len() % 4 == 0
                && ace.len() >= sid_offset + 12
                && sid_at(sid_offset).is_some()
        }
        _ => true,
    }
}

unsafe fn acl_used_bytes(
    acl: *const u8,
    capacity: usize,
    count: u16,
    revision: u8,
) -> Option<usize> {
    let mut used = 8;
    for _ in 0..count {
        if used % 2 != 0 || used + 4 >= capacity {
            return None;
        }
        let ace = unsafe { acl.add(used) };
        let size = usize::from(u16::from_le_bytes(unsafe {
            ace.add(2).cast::<[u8; 2]>().read()
        }));
        if size < 4 || used + size > capacity {
            return None;
        }
        if !valid_acl_ace(unsafe { core::slice::from_raw_parts(ace, size) }, revision) {
            return None;
        }
        used += size;
    }
    Some(used)
}

/// Read at most `limit` units and stop before the first terminator.
unsafe fn c_string_length<T: Copy + PartialEq + Default>(source: *const T, limit: usize) -> usize {
    (0..limit)
        .find(|&index| unsafe { source.add(index).read() } == T::default())
        .unwrap_or(limit)
}

unsafe fn c_string_search<T: Copy + PartialEq + Default>(
    haystack: *const T,
    needle: *const T,
) -> *const T {
    let needle_len = unsafe { c_string_length(needle, usize::MAX) };
    if needle_len == 0 {
        return haystack;
    }
    let haystack_len = unsafe { c_string_length(haystack, usize::MAX) };
    let pattern = unsafe { core::slice::from_raw_parts(needle, needle_len) };
    let text = unsafe { core::slice::from_raw_parts(haystack, haystack_len) };
    text.windows(needle_len)
        .position(|window| window == pattern)
        .map_or(core::ptr::null(), |index| unsafe { haystack.add(index) })
}

unsafe fn c_string_copy_padded<T: Copy + PartialEq + Default>(
    destination: *mut T,
    source: *const T,
    count: usize,
) -> *mut T {
    if count != 0 {
        let length = unsafe { c_string_length(source, count) };
        unsafe { core::ptr::copy_nonoverlapping(source, destination, length) };
        for index in length..count {
            unsafe { destination.add(index).write(T::default()) };
        }
    }
    destination
}

fn ascii_lowercase(value: u16) -> u16 {
    match value {
        0x41..=0x5a => value + 0x20,
        _ => value,
    }
}

unsafe fn c_string_compare_ascii<T: Copy + Into<u16>>(
    left: *const T,
    right: *const T,
    count: usize,
) -> i32 {
    for index in 0..count {
        let left = ascii_lowercase(unsafe { left.add(index).read() }.into());
        let right = ascii_lowercase(unsafe { right.add(index).read() }.into());
        if left != right || left == 0 {
            return i32::from(left) - i32::from(right);
        }
    }
    0
}

macro_rules! define_native_exports {
    ($abi:literal) => {
#[no_mangle]
#[inline(never)]
pub extern $abi fn nt61_export_KeQueryTimeIncrement() -> u32 {
    clock_rate::CLOCK_INCREMENT_100NS
}

/// # Safety
/// Each non-null output must point to writable storage for its type.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_PsGetVersion(
    major: *mut u32,
    minor: *mut u32,
    build: *mut u32,
    csd: *mut UnicodeString,
) -> u8 {
    for (output, value) in [major, minor, build].into_iter().zip(NT_VERSION) {
        if !output.is_null() {
            unsafe { output.write_unaligned(value) };
        }
    }
    if !csd.is_null() {
        unsafe {
            csd.write_unaligned(UnicodeString {
                length: (SERVICE_PACK.len() as u16 - 1) * 2,
                maximum_length: SERVICE_PACK.len() as u16 * 2,
                buffer: SERVICE_PACK.as_ptr(),
            });
        }
    }
    // Windows 7 SP1 free build.
    0
}

/// # Safety
/// `version` must point to a readable size and writable version fields. When
/// the size is 284, it must also have writable extended version fields.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlGetVersion(version: *mut u8) -> i32 {
    use core::ptr::{addr_of, addr_of_mut};

    let info = version.cast::<VersionInfo>();
    unsafe {
        let size = addr_of!((*info).size).read_unaligned();
        let [major, minor, build] = NT_VERSION;
        addr_of_mut!((*info).identity).write_unaligned([major, minor, build, 2]);
        if size as usize == core::mem::size_of::<VersionInfo>() {
            addr_of_mut!((*info).service_pack_major).write_unaligned(1);
            addr_of_mut!((*info).service_pack_minor).write_unaligned(0);
            addr_of_mut!((*info).suite).write_unaligned(0x0100);
            addr_of_mut!((*info).product_type).write(1);
            addr_of_mut!((*info).reserved).write(0);
        }
    }
    0
}

/// # Safety
/// On success, `acl` must point to writable caller-owned storage of `length` bytes.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlCreateAcl(acl: *mut u8, length: u32, revision: u32) -> i32 {
    if length < 8 {
        return 0xc000_0023_u32 as i32;
    }
    if length > 0xfffc || !(2..=4).contains(&revision) {
        return 0xc000_000d_u32 as i32;
    }
    let [size_low, size_high] = ((length & !3) as u16).to_le_bytes();
    unsafe { acl.cast::<[u8; 8]>().write([revision as u8, 0, size_low, size_high, 0, 0, 0, 0]); }
    0
}

/// # Safety
/// The SID must be null or initialized for its declared subauthorities. The ACL
/// must have initialized header and existing ACEs, be writable for its declared
/// capacity, and must not overlap the SID. The unused ACL tail need not be initialized.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlAddAccessAllowedAce(
    acl: *mut u8, revision: u32, access: u32, sid: *const u8,
) -> i32 {
    const INVALID_ACL: i32 = 0xc000_0077_u32 as i32;
    if sid.is_null() || unsafe { sid.read() } & 0x0f != 1 {
        return 0xc000_0078_u32 as i32;
    }
    let sid_count = unsafe { sid.add(1).read() };
    if sid_count > 15 {
        return 0xc000_0078_u32 as i32;
    }
    let current = unsafe { acl.read() };
    if u32::from(current) > 4 || revision > 4 {
        return 0xc000_0059_u32 as i32;
    }
    if current < 2 || acl.addr() % 2 != 0 {
        return INVALID_ACL;
    }
    let capacity = usize::from(u16::from_le_bytes(unsafe { acl.add(2).cast::<[u8; 2]>().read() }));
    if capacity < 8 {
        return INVALID_ACL;
    }
    let count = u16::from_le_bytes(unsafe { acl.add(4).cast::<[u8; 2]>().read() });
    let Some(used) = (unsafe { acl_used_bytes(acl, capacity, count, current) }) else { return INVALID_ACL };
    let sid_size = 8 + 4 * usize::from(sid_count);
    let ace_size = sid_size + 8;
    if used + ace_size > capacity {
        return 0xc000_0099_u32 as i32;
    }
    unsafe {
        let ace = acl.add(used);
        ace.cast::<[u8; 2]>().write([0, 0]);
        ace.add(2).cast::<[u8; 2]>().write((ace_size as u16).to_le_bytes());
        ace.add(4).cast::<[u8; 4]>().write(access.to_le_bytes());
        core::ptr::copy_nonoverlapping(sid, ace.add(8), sid_size);
        acl.add(4).cast::<[u8; 2]>().write((count + 1).to_le_bytes());
        acl.write(current.max(revision as u8));
    }
    0
}

/// # Safety
/// For revision 1, `descriptor` must point to writable storage for an absolute descriptor.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlCreateSecurityDescriptor(descriptor: *mut u8, revision: u32) -> i32 {
    if revision != 1 {
        return 0xc000_0058_u32 as i32;
    }
    unsafe {
        descriptor.write_bytes(0, core::mem::size_of::<AbsoluteSecurityDescriptor>());
        descriptor.write(1);
    }
    0
}

/// # Safety
/// `descriptor` must be readable in its indicated layout and the outputs must
/// be writable, disjoint storage. `dacl` and `defaulted` are only written when present.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlGetDaclSecurityDescriptor(
    descriptor: *const u8,
    present: *mut u8,
    dacl: *mut *mut u8,
    defaulted: *mut u8,
) -> i32 {
    unsafe {
        if descriptor.read() != 1 {
            return 0xc000_0058_u32 as i32;
        }
        let absolute = descriptor.cast::<AbsoluteSecurityDescriptor>();
        let control = core::ptr::addr_of!((*absolute).control).read_unaligned();
        let has_dacl = control & 0x0004 != 0;
        present.write(u8::from(has_dacl));
        if has_dacl {
            let value = if control & 0x8000 == 0 {
                core::ptr::addr_of!((*absolute).dacl).read_unaligned()
            } else {
                let offset = descriptor.add(16).cast::<u32>().read_unaligned();
                if offset == 0 {
                    core::ptr::null_mut()
                } else {
                    descriptor.wrapping_add(offset as usize).cast_mut()
                }
            };
            dacl.write_unaligned(value);
            defaulted.write(u8::from(control & 0x0008 != 0));
        }
    }
    0
}

/// # Safety
/// The descriptor header must be readable. A valid absolute descriptor must
/// point to writable caller-owned storage for all of its fields.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlSetDaclSecurityDescriptor(
    descriptor: *mut u8,
    present: u8,
    dacl: *mut u8,
    defaulted: u8,
) -> i32 {
    const PRESENT: u16 = 0x0004;
    const DEFAULTED: u16 = 0x0008;
    const SELF_RELATIVE: u16 = 0x8000;
    let descriptor = descriptor.cast::<AbsoluteSecurityDescriptor>();
    unsafe {
        if core::ptr::addr_of!((*descriptor).revision).read() != 1 {
            return 0xc000_0058_u32 as i32;
        }
        let control_field = core::ptr::addr_of_mut!((*descriptor).control);
        let control = control_field.read_unaligned();
        if control & SELF_RELATIVE != 0 {
            return 0xc000_0079_u32 as i32;
        }
        if present == 0 {
            control_field.write_unaligned(control & !PRESENT);
        } else {
            let mut control = (control | PRESENT) & !DEFAULTED;
            if defaulted != 0 {
                control |= DEFAULTED;
            }
            control_field.write_unaligned(control);
            core::ptr::addr_of_mut!((*descriptor).dacl).write_unaligned(dacl);
        }
    }
    0
}

#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlInitializeSid(
    sid: *mut u8,
    identifier_authority: *const u8,
    sub_authority_count: u8,
) -> i32 {
    if sub_authority_count > 15 {
        return 0xc000_000d_u32 as i32;
    }
    unsafe {
        sid.add(1).write(sub_authority_count);
        sid.write(1);
        let prefix = identifier_authority.cast::<u32>().read_unaligned();
        sid.add(2).cast::<u32>().write_unaligned(prefix);
        let suffix = identifier_authority.add(4).cast::<u16>().read_unaligned();
        sid.add(6).cast::<u16>().write_unaligned(suffix);
    }
    0
}

#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlLengthSid(sid: *const u8) -> u32 {
    8 + 4 * u32::from(unsafe { sid.add(1).read() })
}

#[no_mangle]
#[inline(never)]
pub extern $abi fn nt61_export_RtlSubAuthoritySid(sid: *mut u8, index: u32) -> *mut u32 {
    sid.wrapping_add(8 + 4 * index as usize).cast()
}

/// # Safety
/// `time` is readable and `seconds` is writable on a successful conversion.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlTimeToSecondsSince1970(time: *const i64, seconds: *mut u32) -> u8 {
    unsafe { time_to_seconds(time, seconds, epoch::EPOCH_1970) }
}

/// # Safety
/// `time` is readable and `seconds` is writable on a successful conversion.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlTimeToSecondsSince1980(time: *const i64, seconds: *mut u32) -> u8 {
    unsafe { time_to_seconds(time, seconds, epoch::EPOCH_1980) }
}

/// # Safety
/// `time` must be readable for eight bytes and `fields` writable for 16 bytes.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlTimeToTimeFields(time: *const i64, fields: *mut [i16; 8]) {
    let value = unsafe { time.read_unaligned() };
    unsafe { fields.write_unaligned(nt_time_fields(value)) };
}

/// # Safety
/// `time` must be writable for eight bytes.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlSecondsSince1970ToTime(seconds: u32, time: *mut i64) {
    unsafe { time.write_unaligned(epoch::from_seconds(seconds, epoch::EPOCH_1970)) };
}

/// # Safety
/// `time` must be writable for eight bytes.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlSecondsSince1980ToTime(seconds: u32, time: *mut i64) {
    unsafe { time.write_unaligned(epoch::from_seconds(seconds, epoch::EPOCH_1980)) };
}

/// # Safety
/// The header must be writable and the ULONG-aligned buffer must cover `size`
/// bits. The caller synchronizes later bitmap access.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlInitializeBitMap(
    header: *mut RtlBitmap,
    buffer: *mut u32,
    size: u32,
) {
    unsafe { bitmap::rtl_initialize_bit_map(header, buffer, size) }
}

/// # Safety
/// The initialized header and backing buffer must be readable and synchronized.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlFindClearBits(
    header: *mut RtlBitmap,
    count: u32,
    hint: u32,
) -> u32 {
    unsafe { bitmap::rtl_find_clear_bits(header, count, hint) }
}

/// # Safety
/// The initialized header and backing buffer must be readable and synchronized.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlFindSetBits(
    header: *mut RtlBitmap,
    count: u32,
    hint: u32,
) -> u32 {
    unsafe { bitmap::rtl_find_set_bits(header, count, hint) }
}

#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlFindClearRuns(
    header: *const RtlBitmap,
    runs: *mut RtlBitmapRun,
    capacity: u32,
    longest_first: u8,
) -> u32 {
    unsafe { bitmap::find_clear_runs(&*header, runs, capacity as usize, longest_first != 0) }
}

#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlFindFirstRunClear(
    header: *const RtlBitmap,
    start: *mut u32,
) -> u32 {
    unsafe { nt61_export_RtlFindNextForwardRunClear(header, 0, start) }
}

#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlFindNextForwardRunClear(
    header: *const RtlBitmap,
    from: u32,
    start: *mut u32,
) -> u32 {
    let (index, length) = unsafe { bitmap::next_clear_run(&*header, from) };
    unsafe { start.write(index) };
    length
}

#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlFindLastBackwardRunClear(
    header: *const RtlBitmap,
    from: u32,
    start: *mut u32,
) -> u32 {
    let (index, length) = unsafe { bitmap::previous_clear_run(&*header, from) };
    unsafe { start.write(index) };
    length
}

#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlFindLongestRunClear(
    header: *const RtlBitmap,
    start: *mut u32,
) -> u32 {
    let (index, length) = unsafe { bitmap::longest_clear_run(&*header) };
    unsafe { start.write(index) };
    length
}

#[no_mangle]
#[inline(never)]
pub extern $abi fn nt61_export_RtlFindLeastSignificantBit(value: u64) -> i8 {
    if value == 0 { -1 } else { value.trailing_zeros() as i8 }
}

#[no_mangle]
#[inline(never)]
pub extern $abi fn nt61_export_RtlFindMostSignificantBit(value: u64) -> i8 {
    63 - value.leading_zeros() as i8
}

/// # Safety
/// The header and its synchronized bitmap buffer must be readable.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlAreBitsClear(header: *const RtlBitmap, start: u32, count: u32) -> u8 {
    unsafe { bitmap::rtl_are_bits_clear(header, start, count) }
}

/// # Safety
/// The header must be readable and its synchronized bitmap buffer writable.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlClearAllBits(header: *mut RtlBitmap) {
    unsafe { bitmap::rtl_clear_all_bits(header) }
}

/// # Safety
/// The header must be readable and its synchronized bitmap buffer writable.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlClearBits(header: *mut RtlBitmap, start: u32, count: u32) {
    unsafe { bitmap::rtl_clear_bits(header, start, count) }
}

/// # Safety
/// The header must be readable and the caller must synchronize the bitmap search and update.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlFindClearBitsAndSet(header: *mut RtlBitmap, count: u32, hint: u32) -> u32 {
    let start = unsafe { bitmap::rtl_find_clear_bits(header, count, hint) };
    if start != u32::MAX && count != 0 {
        unsafe { bitmap::rtl_set_bits(header, start, count) };
    }
    start
}

/// # Safety
/// The header must be readable and the caller must synchronize the bitmap search and update.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlFindSetBitsAndClear(header: *mut RtlBitmap, count: u32, hint: u32) -> u32 {
    let start = unsafe { bitmap::rtl_find_set_bits(header, count, hint) };
    if start != u32::MAX && count != 0 {
        unsafe { bitmap::rtl_clear_bits(header, start, count) };
    }
    start
}

/// # Safety
/// The header must be readable and its synchronized bitmap buffer writable.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlSetBits(header: *mut RtlBitmap, start: u32, count: u32) {
    unsafe { bitmap::rtl_set_bits(header, start, count) }
}

/// # Safety
/// The header and its synchronized bitmap buffer must be readable.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlTestBit(header: *mut RtlBitmap, index: u32) -> u8 {
    unsafe { bitmap::rtl_test_bit(header, index) }
}

/// # Safety
/// The header and its synchronized bitmap buffer must be readable.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlAreBitsSet(header: *const RtlBitmap, start: u32, count: u32) -> u8 {
    unsafe { bitmap::rtl_are_bits_set(header, start, count) }
}

/// # Safety
/// The header must be readable and its synchronized bitmap buffer writable.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlClearBit(header: *mut RtlBitmap, index: u32) {
    unsafe { bitmap::rtl_clear_bit(header, index) }
}

/// # Safety
/// The header and its synchronized bitmap buffer must be readable.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlNumberOfClearBits(header: *mut RtlBitmap) -> u32 {
    unsafe { bitmap::rtl_number_of_clear_bits(header) }
}

/// # Safety
/// The header and its synchronized bitmap buffer must be readable.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlNumberOfSetBits(header: *mut RtlBitmap) -> u32 {
    unsafe { bitmap::rtl_number_of_set_bits(header) }
}

#[no_mangle]
#[inline(never)]
pub extern $abi fn nt61_export_RtlNumberOfSetBitsUlongPtr(value: usize) -> u32 {
    value.count_ones()
}

/// # Safety
/// The header must be readable and its synchronized bitmap buffer writable.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlSetAllBits(header: *mut RtlBitmap) {
    unsafe { bitmap::rtl_set_all_bits(header) }
}

/// # Safety
/// The header must be readable and its synchronized bitmap buffer writable.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlSetBit(header: *mut RtlBitmap, index: u32) {
    unsafe { bitmap::rtl_set_bit(header, index) }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct UnicodeString {
    pub length: u16,
    pub maximum_length: u16,
    pub buffer: *const u16,
}

/// # Safety
/// Both descriptors and their counted UTF-16 buffers must be readable.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlCompareUnicodeString(
    left: *const UnicodeString,
    right: *const UnicodeString,
    insensitive: u8,
) -> i32 {
    let left = unsafe { left.read_unaligned() };
    let right = unsafe { right.read_unaligned() };
    let left_len = i32::from(left.length / 2);
    let right_len = i32::from(right.length / 2);
    for index in 0..left_len.min(right_len) as usize {
        let mut a = unsafe { left.buffer.add(index).read_unaligned() };
        let mut b = unsafe { right.buffer.add(index).read_unaligned() };
        if a != b && insensitive != 0 {
            a = unicode::uppercase_unit(a);
            b = unicode::uppercase_unit(b);
        }
        if a != b {
            return i32::from(a) - i32::from(b);
        }
    }
    left_len - right_len
}

/// # Safety
/// Both descriptors and their counted buffers must be readable. In an
/// insensitive comparison an odd length must include a readable final WCHAR.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlEqualUnicodeString(
    left: *const UnicodeString,
    right: *const UnicodeString,
    insensitive: u8,
) -> u8 {
    let left = unsafe { left.read_unaligned() };
    let right = unsafe { right.read_unaligned() };
    if left.length != right.length {
        return 0;
    }
    let bytes = usize::from(left.length);
    if insensitive == 0 {
        for index in 0..bytes {
            if unsafe { left.buffer.cast::<u8>().add(index).read() }
                != unsafe { right.buffer.cast::<u8>().add(index).read() }
            {
                return 0;
            }
        }
    } else {
        for index in 0..bytes.div_ceil(2) {
            let a = unsafe { left.buffer.add(index).read_unaligned() };
            let b = unsafe { right.buffer.add(index).read_unaligned() };
            if a != b && unicode::uppercase_unit(a) != unicode::uppercase_unit(b) {
                return 0;
            }
        }
    }
    1
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AnsiString {
    pub length: u16,
    pub maximum_length: u16,
    pub buffer: *const u8,
}

const STATUS_BUFFER_TOO_SMALL: i32 = 0xc0000023u32 as i32;

fn guid_hex(input: &mut impl Iterator<Item = u16>, width: usize) -> Option<u32> {
    let mut value = 0;
    for _ in 0..width {
        value = (value << 4) | match input.next()? {
            code @ 0x30..=0x39 => u32::from(code - 0x30),
            code @ 0x41..=0x46 => u32::from(code - 0x41 + 10),
            code @ 0x61..=0x66 => u32::from(code - 0x61 + 10),
            _ => return None,
        };
    }
    Some(value)
}

/// # Safety
/// `string` and its counted UTF-16 buffer must be readable, and `output` must
/// be writable for 16 bytes. Invalid input can write the leading GUID fields.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlGUIDFromString(
    string: *const UnicodeString,
    output: *mut [u8; 16],
) -> i32 {
    const INVALID_PARAMETER: i32 = 0xc000000du32 as i32;
    let descriptor = unsafe { string.read_unaligned() };
    let mut input = (0..usize::from(descriptor.length / 2))
        .map(|offset| unsafe { descriptor.buffer.add(offset).read_unaligned() });
    let output = output.cast::<u8>();
    let mut parse = || -> Option<()> {
        if input.next() != Some(u16::from(b'{')) {
            return None;
        }
        unsafe { output.cast::<u32>().write_unaligned(guid_hex(&mut input, 8)?.to_le()) };
        for offset in [4, 6] {
            if input.next() != Some(u16::from(b'-')) {
                return None;
            }
            let value = guid_hex(&mut input, 4)? as u16;
            unsafe { output.add(offset).cast::<u16>().write_unaligned(value.to_le()) };
        }
        let mut tail = [0; 8];
        for (index, byte) in tail.iter_mut().enumerate() {
            if matches!(index, 0 | 2) && input.next() != Some(u16::from(b'-')) {
                return None;
            }
            *byte = guid_hex(&mut input, 2)? as u8;
        }
        if input.next() != Some(u16::from(b'}')) || !matches!(input.next(), None | Some(0)) {
            return None;
        }
        unsafe { output.add(8).cast::<[u8; 8]>().write_unaligned(tail) };
        Some(())
    };
    if parse().is_some() { 0 } else { INVALID_PARAMETER }
}

/// # Safety
/// The descriptors must be valid. Nonempty source bytes must be readable and
/// the destination buffer must be writable through its maximum length.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlAppendStringToString(
    destination: *mut AnsiString,
    source: *const AnsiString,
) -> i32 {
    let source = unsafe { source.read() };
    if source.length == 0 { return 0; }
    let length = unsafe { (*destination).length };
    let total = u32::from(length) + u32::from(source.length);
    if total > u32::from(unsafe { (*destination).maximum_length }) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    unsafe {
        let start = (*destination).buffer.cast_mut().add(usize::from(length));
        core::ptr::copy(source.buffer, start, usize::from(source.length));
        (*destination).length = total as u16;
    }
    0
}

unsafe fn append_unicode(destination: *mut UnicodeString, source: *const u16, bytes: u16) -> i32 {
    let length = unsafe { (*destination).length };
    let maximum = u32::from(unsafe { (*destination).maximum_length });
    let total = u32::from(length) + u32::from(bytes);
    if total > maximum { return STATUS_BUFFER_TOO_SMALL; }
    unsafe {
        let buffer = (*destination).buffer.cast_mut();
        if bytes != 0 {
            let start = buffer.add(usize::from(length / 2)).cast::<u8>();
            core::ptr::copy(source.cast::<u8>(), start, usize::from(bytes));
        }
        (*destination).length = total as u16;
        if total + 2 <= maximum {
            buffer.add(usize::from(length / 2) + usize::from(bytes / 2)).write(0);
        }
    }
    0
}

/// # Safety
/// The descriptors must be valid. Nonempty source bytes must be readable and
/// the destination buffer must be writable through its maximum length.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlAppendUnicodeStringToString(
    destination: *mut UnicodeString,
    source: *const UnicodeString,
) -> i32 {
    let source = unsafe { source.read() };
    if source.length == 0 { return 0; }
    unsafe { append_unicode(destination, source.buffer, source.length) }
}

/// # Safety
/// The destination descriptor and its indicated buffer must be writable.
/// Source may be null or must point to a readable NUL-terminated UTF-16 string.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlAppendUnicodeToString(
    destination: *mut UnicodeString,
    source: *const u16,
) -> i32 {
    if source.is_null() { return 0; }
    for units in 0..=0x7ffe {
        if unsafe { source.add(units).read() } == 0 {
            return unsafe { append_unicode(destination, source, (units * 2) as u16) };
        }
    }
    STATUS_BUFFER_TOO_SMALL
}

unsafe fn compare_ansi_bytes(left: &AnsiString, right: &AnsiString, count: u16, ignore_case: u8) -> i32 {
    for offset in 0..usize::from(count) {
        let mut first = unsafe { left.buffer.add(offset).read() };
        let mut second = unsafe { right.buffer.add(offset).read() };
        if ignore_case != 0 {
            first = first.to_ascii_uppercase();
            second = second.to_ascii_uppercase();
        }
        if first != second {
            return i32::from(first) - i32::from(second);
        }
    }
    0
}

/// # Safety
/// Both descriptors and their nonempty counted buffers must be readable.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlCompareString(
    left: *const AnsiString,
    right: *const AnsiString,
    ignore_case: u8,
) -> i32 {
    let (left, right) = unsafe { (&*left, &*right) };
    let difference = unsafe { compare_ansi_bytes(left, right, left.length.min(right.length), ignore_case) };
    if difference != 0 {
        difference
    } else {
        i32::from(left.length) - i32::from(right.length)
    }
}

/// # Safety
/// Both descriptors and their nonempty counted buffers must be readable.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlEqualString(
    left: *const AnsiString,
    right: *const AnsiString,
    ignore_case: u8,
) -> u8 {
    let (left, right) = unsafe { (&*left, &*right) };
    u8::from(left.length == right.length
        && unsafe { compare_ansi_bytes(left, right, left.length, ignore_case) } == 0)
}

/// # Safety
/// Both descriptors and their nonempty counted buffers must be readable.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlPrefixString(
    prefix: *const AnsiString,
    string: *const AnsiString,
    ignore_case: u8,
) -> u8 {
    let (prefix, string) = unsafe { (&*prefix, &*string) };
    u8::from(prefix.length <= string.length
        && unsafe { compare_ansi_bytes(prefix, string, prefix.length, ignore_case) } == 0)
}

/// # Safety
/// The descriptor must be writable and source must be null or a readable
/// NUL-terminated byte string. The descriptor borrows source's storage.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlInitAnsiString(
    dst: *mut AnsiString,
    source: *const u8,
) {
    // NT 6.1 scans the complete source, then clamps the byte lengths. Setting
    // Buffer and clearing lengths precedes scanning in the original routine.
    dst.write(AnsiString {
        length: 0,
        maximum_length: 0,
        buffer: source,
    });
    if !source.is_null() {
        let mut length = 0usize;
        while source.add(length).read() != 0 {
            length += 1;
        }
        let length = length.min(0xfffe) as u16;
        (*dst).length = length;
        (*dst).maximum_length = length + 1;
    }
}

/// # Safety
/// The destination descriptor must be writable. Source must be null or a
/// readable NUL-terminated byte string that outlives the descriptor's use.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlInitString(
    dst: *mut AnsiString,
    source: *const u8,
) {
    unsafe { nt61_export_RtlInitAnsiString(dst, source) }
}

/// # Safety
/// The destination descriptor and its indicated buffer must be writable.
/// Source may be null. Otherwise its descriptor and indicated buffer must be readable.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlCopyString(
    dst: *mut AnsiString,
    source: *const AnsiString,
) {
    unsafe { (*dst).length = 0 };
    if !source.is_null() {
        let length = unsafe { (*source).length.min((*dst).maximum_length) };
        unsafe { (*dst).length = length };
        if length != 0 {
            unsafe { core::ptr::copy((*source).buffer, (*dst).buffer.cast_mut(), usize::from(length)) };
        }
    }
}

/// # Safety
/// Descriptors must be valid, with a writable destination buffer covering
/// MaximumLength bytes and a readable source buffer covering Length bytes.
/// Source may be null; buffers must not overlap. Buffer alignment must permit
/// UTF-16 writes. This follows the supplied NT 6.1 image even for odd byte counts.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlCopyUnicodeString(
    dst: *mut UnicodeString,
    source: *const UnicodeString,
) {
    if source.is_null() {
        // A null descriptor empties Length without touching the buffer.
        (*dst).length = 0;
        return;
    }
    let length = (*source).length.min((*dst).maximum_length);
    let source_buffer = (*source).buffer.cast::<u8>();
    let destination = (*dst).buffer.cast::<u8>().cast_mut();
    (*dst).length = length;
    if length != 0 {
        core::ptr::copy_nonoverlapping(source_buffer, destination, usize::from(length));
    }
    if usize::from(length) + 2 <= usize::from((*dst).maximum_length) {
        // Original shifts Length right by 1 for WCHAR indexing. An odd byte
        // count therefore has its final copied byte overwritten by this NUL.
        destination
            .add(usize::from(length & !1))
            .cast::<u16>()
            .write(0);
    }
}

/// # Safety
/// Each input must be readable through its first NUL or `count` bytes, whichever comes first.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_strncmp(left: *const u8, right: *const u8, count: usize) -> i32 {
    for offset in 0..count {
        let left = unsafe { left.add(offset).read() };
        let right = unsafe { right.add(offset).read() };
        if left < right {
            return -1;
        }
        if left > right {
            return 1;
        }
        if left == 0 {
            break;
        }
    }
    0
}

/// # Safety
/// Each pointer must reference a readable NUL-terminated byte string.
#[no_mangle]
pub unsafe extern $abi fn nt61_export_strcmp(left: *const u8, right: *const u8) -> i32 {
    unsafe { nt61_export_strncmp(left, right, usize::MAX) }
}

/// # Safety
/// The pointer must reference a readable NUL-terminated byte string.
#[no_mangle]
pub unsafe extern $abi fn nt61_export_strlen(source: *const u8) -> usize {
    unsafe { c_string_length(source, usize::MAX) }
}

/// # Safety
/// The pointer must reference a readable NUL-terminated byte string.
#[no_mangle]
pub unsafe extern $abi fn nt61_export_strchr(mut source: *const u8, needle: i32) -> *const u8 {
    loop {
        let byte = unsafe { source.read() };
        if byte == needle as u8 {
            return source;
        }
        if byte == 0 {
            return core::ptr::null();
        }
        source = unsafe { source.add(1) };
    }
}

/// # Safety
/// Both pointers must reference readable NUL-terminated byte strings.
#[no_mangle]
pub unsafe extern $abi fn nt61_export_strstr(haystack: *const u8, needle: *const u8) -> *const u8 {
    unsafe { c_string_search(haystack, needle) }
}

/// # Safety
/// Both pointers must reference readable NUL-terminated WCHAR strings.
#[no_mangle]
pub unsafe extern $abi fn nt61_export_wcsstr(haystack: *const u16, needle: *const u16) -> *const u16 {
    unsafe { c_string_search(haystack, needle) }
}

/// # Safety
/// Destination must have room for the source string and its terminator, without overlap.
#[no_mangle]
pub unsafe extern $abi fn nt61_export_strcpy(destination: *mut u8, source: *const u8) -> *mut u8 {
    let length = unsafe { nt61_export_strlen(source) };
    unsafe { core::ptr::copy_nonoverlapping(source, destination, length + 1) };
    destination
}

/// # Safety
/// Destination must hold `count` bytes. Source is readable through the first
/// NUL or `count` bytes, whichever comes first, and must not overlap it.
#[no_mangle]
pub unsafe extern $abi fn nt61_export_strncpy(
    destination: *mut u8,
    source: *const u8,
    count: usize,
) -> *mut u8 {
    unsafe { c_string_copy_padded(destination, source, count) }
}

/// # Safety
/// Destination must hold `count` WCHARs. Source is readable through the first
/// NUL or `count` WCHARs, whichever comes first, and must not overlap it.
#[no_mangle]
pub unsafe extern $abi fn nt61_export_wcsncpy(
    destination: *mut u16,
    source: *const u16,
    count: usize,
) -> *mut u16 {
    unsafe { c_string_copy_padded(destination, source, count) }
}

/// # Safety
/// Both strings are NUL-terminated. Destination must hold both strings and
/// the terminator. The buffers must not overlap.
#[no_mangle]
pub unsafe extern $abi fn nt61_export_strcat(destination: *mut u8, source: *const u8) -> *mut u8 {
    let end = unsafe { destination.add(nt61_export_strlen(destination)) };
    unsafe { nt61_export_strcpy(end, source) };
    destination
}

/// # Safety
/// Source is readable through its first NUL or `count` bytes. Destination is
/// NUL-terminated with space for the appended bytes and a NUL, without overlap.
#[no_mangle]
pub unsafe extern $abi fn nt61_export_strncat(
    destination: *mut u8,
    source: *const u8,
    count: usize,
) -> *mut u8 {
    if count != 0 {
        let end = unsafe { destination.add(nt61_export_strlen(destination)) };
        let length = unsafe { c_string_length(source, count) };
        unsafe {
            core::ptr::copy_nonoverlapping(source, end, length);
            end.add(length).write(0);
        }
    }
    destination
}

/// # Safety
/// Both strings must be readable through the first NUL or `count` bytes.
#[no_mangle]
pub unsafe extern $abi fn nt61_export__strnicmp(left: *const u8, right: *const u8, count: usize) -> i32 {
    unsafe { c_string_compare_ascii(left, right, count) }
}

/// # Safety
/// Both strings must be readable through the first NUL or `count` WCHARs.
#[no_mangle]
pub unsafe extern $abi fn nt61_export__wcsnicmp(left: *const u16, right: *const u16, count: usize) -> i32 {
    unsafe { c_string_compare_ascii(left, right, count) }
}

#[no_mangle]
pub extern $abi fn nt61_export_tolower(character: i32) -> i32 {
    if (0..=0xff).contains(&character) {
        i32::from(ascii_lowercase(character as u16))
    } else {
        character
    }
}

#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlCompareMemory(
    a: *const u8,
    b: *const u8,
    len: usize,
) -> usize {
    for i in 0..len {
        if a.add(i).read() != b.add(i).read() {
            return i;
        }
    }
    len
}

/// # Safety
/// `source` must be readable through the last complete ULONG in `length`.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlCompareMemoryUlong(
    source: *const u8,
    length: usize,
    pattern: u32,
) -> usize {
    let length = length & !3;
    for offset in (0..length).step_by(4) {
        if unsafe { source.add(offset).cast::<u32>().read_unaligned() } != pattern {
            return offset;
        }
    }
    length
}

/// # Safety
/// For nonzero length, `buffer` must be readable for `length` bytes.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlComputeCrc32(initial: u32, buffer: *const u8, length: u32) -> u32 {
    if length == 0 { return initial; }
    let bytes = unsafe { core::slice::from_raw_parts(buffer, length as usize) };
    crc32::compute(initial, bytes)
}

#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlCopyMemory(dst: *mut u8, src: *const u8, len: usize) {
    if len != 0 {
        core::ptr::copy_nonoverlapping(src, dst, len);
    }
}

#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlMoveMemory(dst: *mut u8, src: *const u8, len: usize) {
    if len != 0 {
        core::ptr::copy(src, dst, len);
    }
}

#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlFillMemory(dst: *mut u8, len: usize, value: u8) {
    if len != 0 {
        core::ptr::write_bytes(dst, value, len);
    }
}

#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlZeroMemory(dst: *mut u8, len: usize) {
    if len != 0 {
        core::ptr::write_bytes(dst, 0, len);
    }
}

unsafe fn string_length(source: *const u16) -> usize {
    if source.is_null() {
        return 0;
    }
    let mut units = 0;
    while source.add(units).read() != 0 {
        units += 1;
    }
    units
}

#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlInitUnicodeString(
    dst: *mut UnicodeString,
    source: *const u16,
) {
    // NT's void initializer truncates lengths exceeding USHORT_MAX - WCHAR.
    let units = string_length(source).min(0x7ffe);
    dst.write(UnicodeString {
        length: (units * 2) as u16,
        maximum_length: if source.is_null() {
            0
        } else {
            (units * 2 + 2) as u16
        },
        buffer: source,
    });
}

#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlInitUnicodeStringEx(
    dst: *mut UnicodeString,
    source: *const u16,
) -> i32 {
    // The supplied 6.1.7601 image zeros lengths and stores Buffer even on
    // STATUS_NAME_TOO_LONG (0xc0000106), not STATUS_INVALID_PARAMETER.
    dst.write(UnicodeString {
        length: 0,
        maximum_length: 0,
        buffer: source,
    });
    let units = string_length(source);
    if units > 0x7ffe {
        return 0xc000_0106u32 as i32;
    }
    dst.write(UnicodeString {
        length: (units * 2) as u16,
        maximum_length: if source.is_null() {
            0
        } else {
            (units * 2 + 2) as u16
        },
        buffer: source,
    });
    0
}

/// # Safety
/// A non-null descriptor must be readable. Its buffer is never dereferenced.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlValidateUnicodeString(
    flags: u32,
    string: *const UnicodeString,
) -> u32 {
    const INVALID_PARAMETER: u32 = 0xc000000d;
    if flags != 0 {
        return INVALID_PARAMETER;
    }
    let Some(string) = (unsafe { string.as_ref() }) else {
        return 0;
    };
    if (string.length | string.maximum_length) & 1 != 0
        || string.length > string.maximum_length
        || (string.buffer.is_null() && string.maximum_length != 0)
    {
        return INVALID_PARAMETER;
    }
    0
}

/// # Safety
/// Source must be NUL-terminated and readable. Value must be writable.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlCharToInteger(
    mut source: *const u8,
    radix: u32,
    value: *mut u32,
) -> u32 {
    let units = core::iter::from_fn(|| {
        let unit = unsafe { source.read() };
        source = unsafe { source.add(1) };
        Some(unit)
    });
    match integer::parse_ansi(units, radix) {
        Ok(result) => {
            unsafe { value.write(result) };
            0
        }
        Err(status) => status,
    }
}

/// # Safety
/// Destination must cover the indicated field in bytes when the conversion fits.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlIntegerToChar(
    value: u32,
    radix: u32,
    capacity: i32,
    destination: *mut u8,
) -> u32 {
    let mut storage = [0; 32];
    let digits = match integer::digits(value, radix, &mut storage) {
        Ok(digits) => digits,
        Err(status) => return status,
    };
    let (padding, terminate) = match integer::field(capacity, digits.len()) {
        Ok(field) => field,
        Err(status) => return status,
    };
    unsafe {
        destination.write_bytes(b'0', padding);
        let start = destination.add(padding);
        core::ptr::copy_nonoverlapping(digits.as_ptr(), start, digits.len());
        if terminate {
            start.add(digits.len()).write(0);
        }
    }
    0
}

/// # Safety
/// Destination must cover the indicated field in UTF-16 units when it fits.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlIntegerToUnicode(
    value: u32,
    radix: u32,
    capacity: i32,
    destination: *mut u16,
) -> u32 {
    let mut storage = [0; 32];
    let digits = match integer::digits(value, radix, &mut storage) {
        Ok(digits) => digits,
        Err(status) => return status,
    };
    let (padding, terminate) = match integer::field(capacity, digits.len()) {
        Ok(field) => field,
        Err(status) => return status,
    };
    let output = core::iter::repeat_n(b'0', padding)
        .chain(digits.iter().copied())
        .chain(terminate.then_some(0));
    for (index, unit) in output.enumerate() {
        unsafe { destination.add(index).write(u16::from(unit)) };
    }
    0
}

/// # Safety
/// Destination must be a writable descriptor backed by its indicated buffer.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlIntegerToUnicodeString(
    value: u32,
    radix: u32,
    destination: *mut UnicodeString,
) -> u32 {
    let mut storage = [0; 32];
    let digits = match integer::digits(value, radix, &mut storage) {
        Ok(digits) => digits,
        Err(status) => return status,
    };
    let length = (digits.len() * 2) as u16;
    unsafe { (*destination).length = length };
    if unsafe { (*destination).maximum_length } < length + 2 {
        return integer::BUFFER_OVERFLOW;
    }
    let buffer = unsafe { (*destination).buffer.cast_mut() };
    for (index, unit) in digits.iter().copied().chain(Some(0)).enumerate() {
        unsafe { buffer.add(index).write(u16::from(unit)) };
    }
    0
}

/// # Safety
/// The descriptor and its counted UTF-16 buffer must be readable, and value writable.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_RtlUnicodeStringToInteger(
    string: *const UnicodeString,
    base: u32,
    value: *mut u32,
) -> u32 {
    let length = unsafe { (*string).length };
    if length == 0 || length & 1 != 0 || !matches!(base, 0 | 2 | 8 | 10 | 16) {
        unsafe { value.write(0) };
        return integer::INVALID_PARAMETER;
    }
    let units = unsafe { core::slice::from_raw_parts((*string).buffer, usize::from(length / 2)) };
    let result = integer::parse(units.iter().copied().skip_while(|&unit| unit <= 0x20), base);
    unsafe { value.write(result.unwrap_or_default()) };
    result.err().unwrap_or_default()
}

/// # Safety
/// `string` is a readable, NUL-terminated UTF-16 array.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_wcschr(mut string: *const u16, unit: u16) -> *const u16 {
    loop {
        let value = unsafe { string.read() };
        if value == unit {
            return string;
        }
        if value == 0 {
            return core::ptr::null();
        }
        string = unsafe { string.add(1) };
    }
}

/// # Safety
/// `string` is a readable, NUL-terminated UTF-16 array.
#[no_mangle]
#[inline(never)]
pub unsafe extern $abi fn nt61_export_wcsrchr(mut string: *const u16, unit: u16) -> *const u16 {
    let mut found = core::ptr::null();
    loop {
        let value = unsafe { string.read() };
        if value == unit {
            found = string;
        }
        if value == 0 {
            return found;
        }
        string = unsafe { string.add(1) };
    }
}

    };
}

#[cfg(not(target_arch = "mips64"))]
define_native_exports!("efiapi");
#[cfg(target_arch = "mips64")]
define_native_exports!("C");

// A reached volatile read roots these relocations through LTO and --gc-sections.
// The common erased pointer type is used for retention only, never for calling.
struct ExportRoot(*const ());
unsafe impl Sync for ExportRoot {}
#[used]
static EXPORT_ROOTS: &[ExportRoot] = &[
    ExportRoot(nt61_export_KeQueryTimeIncrement as *const ()),
    ExportRoot(nt61_export_PsGetVersion as *const ()),
    ExportRoot(nt61_export_RtlAddAccessAllowedAce as *const ()),
    ExportRoot(nt61_export_RtlAppendStringToString as *const ()),
    ExportRoot(nt61_export_RtlAppendUnicodeStringToString as *const ()),
    ExportRoot(nt61_export_RtlAppendUnicodeToString as *const ()),
    ExportRoot(nt61_export_RtlAreBitsClear as *const ()),
    ExportRoot(nt61_export_RtlAreBitsSet as *const ()),
    ExportRoot(nt61_export_RtlCharToInteger as *const ()),
    ExportRoot(nt61_export_RtlClearAllBits as *const ()),
    ExportRoot(nt61_export_RtlClearBit as *const ()),
    ExportRoot(nt61_export_RtlClearBits as *const ()),
    ExportRoot(nt61_export_RtlCompareMemory as *const ()),
    ExportRoot(nt61_export_RtlCompareMemoryUlong as *const ()),
    ExportRoot(nt61_export_RtlCompareString as *const ()),
    ExportRoot(nt61_export_RtlCompareUnicodeString as *const ()),
    ExportRoot(nt61_export_RtlComputeCrc32 as *const ()),
    ExportRoot(nt61_export_RtlCopyMemory as *const ()),
    ExportRoot(nt61_export_RtlCopyString as *const ()),
    ExportRoot(nt61_export_RtlCopyUnicodeString as *const ()),
    ExportRoot(nt61_export_RtlCreateAcl as *const ()),
    ExportRoot(nt61_export_RtlCreateSecurityDescriptor as *const ()),
    ExportRoot(nt61_export_RtlEqualString as *const ()),
    ExportRoot(nt61_export_RtlEqualUnicodeString as *const ()),
    ExportRoot(nt61_export_RtlFillMemory as *const ()),
    ExportRoot(nt61_export_RtlFindClearBits as *const ()),
    ExportRoot(nt61_export_RtlFindClearBitsAndSet as *const ()),
    ExportRoot(nt61_export_RtlFindClearRuns as *const ()),
    ExportRoot(nt61_export_RtlFindFirstRunClear as *const ()),
    ExportRoot(nt61_export_RtlFindLastBackwardRunClear as *const ()),
    ExportRoot(nt61_export_RtlFindLeastSignificantBit as *const ()),
    ExportRoot(nt61_export_RtlFindLongestRunClear as *const ()),
    ExportRoot(nt61_export_RtlFindMostSignificantBit as *const ()),
    ExportRoot(nt61_export_RtlFindNextForwardRunClear as *const ()),
    ExportRoot(nt61_export_RtlFindSetBits as *const ()),
    ExportRoot(nt61_export_RtlFindSetBitsAndClear as *const ()),
    ExportRoot(nt61_export_RtlGUIDFromString as *const ()),
    ExportRoot(nt61_export_RtlGetDaclSecurityDescriptor as *const ()),
    ExportRoot(nt61_export_RtlGetVersion as *const ()),
    ExportRoot(nt61_export_RtlInitializeBitMap as *const ()),
    ExportRoot(nt61_export_RtlInitializeSid as *const ()),
    ExportRoot(nt61_export_RtlInitAnsiString as *const ()),
    ExportRoot(nt61_export_RtlInitString as *const ()),
    ExportRoot(nt61_export_RtlInitUnicodeString as *const ()),
    ExportRoot(nt61_export_RtlInitUnicodeStringEx as *const ()),
    ExportRoot(nt61_export_RtlIntegerToChar as *const ()),
    ExportRoot(nt61_export_RtlIntegerToUnicode as *const ()),
    ExportRoot(nt61_export_RtlIntegerToUnicodeString as *const ()),
    ExportRoot(nt61_export_RtlLengthSid as *const ()),
    ExportRoot(nt61_export_RtlMoveMemory as *const ()),
    ExportRoot(nt61_export_RtlNumberOfClearBits as *const ()),
    ExportRoot(nt61_export_RtlNumberOfSetBits as *const ()),
    ExportRoot(nt61_export_RtlNumberOfSetBitsUlongPtr as *const ()),
    ExportRoot(nt61_export_RtlPrefixString as *const ()),
    ExportRoot(nt61_export_RtlSecondsSince1970ToTime as *const ()),
    ExportRoot(nt61_export_RtlSecondsSince1980ToTime as *const ()),
    ExportRoot(nt61_export_RtlSetAllBits as *const ()),
    ExportRoot(nt61_export_RtlSetBit as *const ()),
    ExportRoot(nt61_export_RtlSetBits as *const ()),
    ExportRoot(nt61_export_RtlSetDaclSecurityDescriptor as *const ()),
    ExportRoot(nt61_export_RtlSubAuthoritySid as *const ()),
    ExportRoot(nt61_export_RtlTestBit as *const ()),
    ExportRoot(nt61_export_RtlTimeToSecondsSince1970 as *const ()),
    ExportRoot(nt61_export_RtlTimeToSecondsSince1980 as *const ()),
    ExportRoot(nt61_export_RtlTimeToTimeFields as *const ()),
    ExportRoot(nt61_export_RtlUnicodeStringToInteger as *const ()),
    ExportRoot(nt61_export_RtlValidateUnicodeString as *const ()),
    ExportRoot(nt61_export_RtlZeroMemory as *const ()),
    ExportRoot(nt61_export__strnicmp as *const ()),
    ExportRoot(nt61_export__wcsnicmp as *const ()),
    ExportRoot(nt61_export_strcat as *const ()),
    ExportRoot(nt61_export_strchr as *const ()),
    ExportRoot(nt61_export_strcmp as *const ()),
    ExportRoot(nt61_export_strcpy as *const ()),
    ExportRoot(nt61_export_strlen as *const ()),
    ExportRoot(nt61_export_strncat as *const ()),
    ExportRoot(nt61_export_strncmp as *const ()),
    ExportRoot(nt61_export_strncpy as *const ()),
    ExportRoot(nt61_export_strstr as *const ()),
    ExportRoot(nt61_export_tolower as *const ()),
    ExportRoot(nt61_export_wcschr as *const ()),
    ExportRoot(nt61_export_wcsncpy as *const ()),
    ExportRoot(nt61_export_wcsrchr as *const ()),
    ExportRoot(nt61_export_wcsstr as *const ()),
];

pub fn retain() {
    #[cfg(not(test))]
    driver::retain();
    for root in EXPORT_ROOTS {
        unsafe {
            core::ptr::read_volatile(&root.0);
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[cfg(not(test))]
pub(crate) fn boot_lookup_smoke(hal_base: u64, hal_size: u64) -> bool {
    driver::boot_lookup_smoke(hal_base, hal_size)
}
