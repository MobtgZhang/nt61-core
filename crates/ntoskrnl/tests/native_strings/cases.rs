//! Shared behavior tests for native string export implementations.
use super::api::{AnsiString, UnicodeString};
use core::ptr::null;
type InitAnsi = unsafe extern "efiapi" fn(*mut AnsiString, *const u8);
type CopyUnicode = unsafe extern "efiapi" fn(*mut UnicodeString, *const UnicodeString);
const INIT: InitAnsi = super::api::nt61_export_RtlInitAnsiString;
const COPY: CopyUnicode = super::api::nt61_export_RtlCopyUnicodeString;

#[test]
fn display_driver_crt_string_exports_observe_counts_and_terminators() {
    use super::api::*;

    let mut bytes = [0x55; 9];
    let mut wide = [0x5555; 5];
    let copy: unsafe extern "efiapi" fn(*mut u8, *const u8, usize) -> *mut u8 =
        nt61_export_strncpy;
    let text = b"AB\xE9\0unused";
    unsafe {
        assert_eq!(nt61_export_strlen(text.as_ptr()), 3);
        assert_eq!(nt61_export_strchr(text.as_ptr(), 0), text.as_ptr().add(3));
        assert!(nt61_export_strchr(text.as_ptr(), i32::from(b'u')).is_null());
        assert_eq!(nt61_export_strcmp(b"\xFF\0".as_ptr(), b"\x7F\0".as_ptr()), 1);
        assert_eq!(nt61_export__strnicmp(text.as_ptr(), b"ab\xC9\0".as_ptr(), 2), 0);
        assert_eq!(nt61_export__strnicmp(text.as_ptr(), b"ab\xC9\0".as_ptr(), 3), 32);
        assert_eq!(nt61_export_strstr(text.as_ptr(), b"B\xE9\0".as_ptr()), text.as_ptr().add(1));
        assert!(nt61_export_strstr(text.as_ptr(), b"unused\0".as_ptr()).is_null());

        assert_eq!(copy(bytes.as_mut_ptr(), text.as_ptr(), 5), bytes.as_mut_ptr());
        assert_eq!(&bytes, b"AB\xE9\0\0UUUU");
        assert_eq!(copy(bytes.as_mut_ptr(), b"xy".as_ptr(), 2), bytes.as_mut_ptr());
        assert_eq!(&bytes, b"xy\xE9\0\0UUUU");
        nt61_export_strcpy(bytes.as_mut_ptr(), b"one\0".as_ptr());
        nt61_export_strcat(bytes.as_mut_ptr(), b"two\0".as_ptr());
        nt61_export_strncat(bytes.as_mut_ptr(), b"12".as_ptr(), 1);
        assert_eq!(&bytes, b"onetwo1\0U");

        let text = [0x41, 0xe9, 0, 0x61];
        nt61_export_wcsncpy(wide.as_mut_ptr(), text.as_ptr(), 4);
        assert_eq!(wide, [0x41, 0xe9, 0, 0, 0x5555]);
        assert_eq!(nt61_export__wcsnicmp(text.as_ptr(), [0x61, 0xe9, 0].as_ptr(), 3), 0);
        assert_eq!(nt61_export__wcsnicmp(text.as_ptr(), [0x61, 0xc9, 0].as_ptr(), 3), 32);
        assert_eq!(nt61_export_wcsstr(text.as_ptr(), [0xe9, 0].as_ptr()), text.as_ptr().add(1));
        assert_eq!(nt61_export_wcsstr(text.as_ptr(), [0].as_ptr()), text.as_ptr());
    }
    assert_eq!(nt61_export_tolower(i32::from(b'Z')), i32::from(b'z'));
    assert_eq!(nt61_export_tolower(-1), -1);
}

#[test]
fn native_version_and_counted_unicode_contracts_used_by_display_drivers() {
    let (mut major, mut minor, mut build) = (0, 0, 0);
    let mut csd = UnicodeString { length: 0, maximum_length: 0, buffer: null() };
    let checked = unsafe {
        super::api::nt61_export_PsGetVersion(&mut major, &mut minor, &mut build, &mut csd)
    };
    assert_eq!((major, minor, build, checked), (6, 1, 7601, 0));
    let service_pack = unsafe { core::slice::from_raw_parts(csd.buffer, usize::from(csd.length / 2)) };
    assert_eq!(String::from_utf16(service_pack).unwrap(), "Service Pack 1");
    assert_eq!(csd.maximum_length, csd.length + 2);

    let a = [0xe9, 0, 0x61];
    let b = [0xc9, 0, 0x41, 0x42];
    let left = UnicodeString { length: 6, maximum_length: 6, buffer: a.as_ptr() };
    let right = UnicodeString { length: 8, maximum_length: 8, buffer: b.as_ptr() };
    let compare = super::api::nt61_export_RtlCompareUnicodeString;
    assert_eq!(unsafe { compare(&left, &right, 0) }, 32);
    assert_eq!(unsafe { compare(&left, &right, 1) }, -1);
    let right_same_size = UnicodeString { length: 7, ..right };
    assert_eq!(unsafe { compare(&left, &right_same_size, 1) }, 0);
    let right_different_suffix = UnicodeString { buffer: b[1..].as_ptr(), ..left };
    assert_eq!(unsafe { compare(&left, &right_different_suffix, 1) }, 0xC9);

    let equal = super::api::nt61_export_RtlEqualUnicodeString;
    let right_same_count = UnicodeString { length: 6, ..right };
    assert_eq!(unsafe { equal(&left, &right_same_count, 0) }, 0);
    assert_eq!(unsafe { equal(&left, &right_same_count, 1) }, 1);
    assert_eq!(unsafe { equal(&left, &right_same_size, 1) }, 0);
    assert_eq!(unsafe { equal(&left, &right_different_suffix, 1) }, 0);
    let empty = UnicodeString { length: 0, maximum_length: 0, buffer: null() };
    assert_eq!(unsafe { equal(&empty, &empty, 0) }, 1);

    let odd_left = UnicodeString { length: 1, maximum_length: 2, buffer: [0x0061].as_ptr() };
    let odd_right = UnicodeString { buffer: [0x0161].as_ptr(), ..odd_left };
    assert_eq!(unsafe { equal(&odd_left, &odd_right, 0) }, 1);
    assert_eq!(unsafe { equal(&odd_left, &odd_right, 1) }, 0);
}

#[test]
fn add_access_allowed_ace_accepts_an_uninitialized_acl_tail() {
    use core::mem::MaybeUninit;

    let create = super::api::nt61_export_RtlCreateAcl;
    let add: unsafe extern "efiapi" fn(*mut u8, u32, u32, *const u8) -> i32 =
        super::api::nt61_export_RtlAddAccessAllowedAce;
    let mut storage = MaybeUninit::<[u16; 16]>::uninit();
    let acl = storage.as_mut_ptr().cast::<u8>();
    let sid = [1, 1, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0];
    let expected = [
        3, 0, 32, 0, 1, 0, 0, 0, 0, 0, 20, 0, 0x78, 0x56, 0x34, 0x12, 1, 1, 0, 0, 0, 0, 0, 5, 32,
        0, 0, 0,
    ];
    unsafe {
        assert_eq!(create(acl, 32, 2), 0);
        assert_eq!(add(acl, 3, 0x1234_5678, sid.as_ptr()), 0);
        assert_eq!(core::slice::from_raw_parts(acl, expected.len()), expected);
        assert_eq!(add(acl, 4, 0, sid.as_ptr()), 0xc000_0099_u32 as i32);
        assert_eq!(core::slice::from_raw_parts(acl, expected.len()), expected);
    }
}

#[test]
fn counted_guid_parses_mixed_case_and_preserves_partial_field_writes() {
    let convert: unsafe extern "efiapi" fn(*const UnicodeString, *mut [u8; 16]) -> i32 =
        super::api::nt61_export_RtlGUIDFromString;
    let guid = [
        0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 0xa1, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ];
    let text: Vec<u16> = "{12345678-9ABC-DeF0-a123-456789abcdef}\0suffix"
        .encode_utf16()
        .collect();
    for (length, written) in [
        (16, 0),
        (18, 4),
        (28, 6),
        (74, 8),
        (76, 16),
        (77, 16),
        (90, 16),
    ] {
        let descriptor = UnicodeString {
            length,
            maximum_length: 0,
            buffer: text.as_ptr(),
        };
        let mut bytes = [0xa5u8; 18];
        let status = unsafe { convert(&descriptor, bytes.as_mut_ptr().add(1).cast()) };
        assert_eq!(
            status,
            if written == 16 {
                0
            } else {
                0xc000000du32 as i32
            }
        );
        assert_eq!(&bytes[1..1 + written], &guid[..written]);
        assert_eq!(bytes[0], 0xa5);
        assert!(bytes[1 + written..].iter().all(|&byte| byte == 0xa5));
    }
}

#[test]
fn ansi_64_bit_descriptor_layout_and_byte_semantics() {
    assert_eq!(core::mem::size_of::<AnsiString>(), 16);
    assert_eq!(core::mem::offset_of!(AnsiString, buffer), 8);
    let source = [0x80, 0xff, b'A', 0, b'B'];
    let saved = source;
    let mut out = AnsiString {
        length: 99,
        maximum_length: 99,
        buffer: null(),
    };
    unsafe {
        INIT(&mut out, source.as_ptr());
    }
    assert_eq!((out.length, out.maximum_length), (3, 4));
    assert_eq!(out.buffer, source.as_ptr());
    assert_eq!(source, saved);
    unsafe {
        INIT(&mut out, null());
    }
    assert_eq!((out.length, out.maximum_length), (0, 0));
    assert!(out.buffer.is_null());
    unsafe {
        INIT(&mut out, source.as_ptr().add(3));
    }
    assert_eq!((out.length, out.maximum_length), (0, 1));
    assert_eq!(out.buffer, unsafe { source.as_ptr().add(3) });
}
#[test]
fn ansi_long_strings_clamp_without_replacing_or_changing_buffer() {
    for length in [0xfffdusize, 0xfffe, 0xffff, 0x10000, 0x10101] {
        let mut source = vec![0x81; length + 1];
        source[length] = 0;
        let mut out = AnsiString {
            length: 99,
            maximum_length: 99,
            buffer: null(),
        };
        unsafe {
            INIT(&mut out, source.as_ptr());
        }
        assert_eq!(usize::from(out.length), length.min(0xfffe));
        assert_eq!(out.maximum_length, out.length + 1);
        assert_eq!(out.buffer, source.as_ptr());
        assert!(source[..length].iter().all(|&b| b == 0x81));
        assert_eq!(source[length], 0);
    }
}
fn copy_case(source_length: u16, maximum: u16) -> (UnicodeString, [u16; 6]) {
    let input = [0x2211u16, 0x4433, 0x6655, 0x8877];
    let mut output = [0xaaaau16; 6];
    let source = UnicodeString {
        length: source_length,
        maximum_length: 8,
        buffer: input.as_ptr(),
    };
    let mut destination = UnicodeString {
        length: 77,
        maximum_length: maximum,
        buffer: output.as_mut_ptr(),
    };
    let buffer = destination.buffer;
    unsafe {
        COPY(&mut destination, &source);
    }
    assert_eq!(destination.maximum_length, maximum);
    assert_eq!(destination.buffer, buffer);
    (destination, output)
}
#[test]
fn copy_unicode_copies_bytes_truncates_and_only_terminates_with_space() {
    assert_eq!(
        copy_case(4, 8).1,
        [0x2211, 0x4433, 0, 0xaaaa, 0xaaaa, 0xaaaa]
    );
    let (dst, output) = copy_case(8, 4);
    assert_eq!(dst.length, 4);
    assert_eq!(output, [0x2211, 0x4433, 0xaaaa, 0xaaaa, 0xaaaa, 0xaaaa]);
    let (dst, output) = copy_case(8, 3);
    assert_eq!(dst.length, 3);
    assert_eq!(output, [0x2211, 0xaa33, 0xaaaa, 0xaaaa, 0xaaaa, 0xaaaa]);
    assert_eq!(
        copy_case(4, 5).1,
        [0x2211, 0x4433, 0xaaaa, 0xaaaa, 0xaaaa, 0xaaaa]
    );
}
#[test]
fn copy_unicode_odd_source_length_retains_original_wchar_terminator_position() {
    let (dst, output) = copy_case(3, 8);
    assert_eq!(dst.length, 3);
    // Original copies 11 22 33 then writes WCHAR NUL at byte offset 2.
    assert_eq!(output, [0x2211, 0, 0xaaaa, 0xaaaa, 0xaaaa, 0xaaaa]);
    assert_eq!(
        copy_case(3, 4).1,
        [0x2211, 0xaa33, 0xaaaa, 0xaaaa, 0xaaaa, 0xaaaa]
    );
    assert_eq!(
        copy_case(1, 3).1,
        [0, 0xaaaa, 0xaaaa, 0xaaaa, 0xaaaa, 0xaaaa]
    );
}
#[test]
fn null_source_descriptor_and_empty_nonnull_descriptor_have_distinct_effects() {
    let mut output = [0xaaaau16; 2];
    let mut destination = UnicodeString {
        length: 3,
        maximum_length: 4,
        buffer: output.as_mut_ptr(),
    };
    unsafe {
        COPY(&mut destination, null());
    }
    assert_eq!(destination.length, 0);
    assert_eq!(output, [0xaaaa; 2]);
    let empty = UnicodeString {
        length: 0,
        maximum_length: 0,
        buffer: null(),
    };
    unsafe {
        COPY(&mut destination, &empty);
    }
    assert_eq!(output, [0, 0xaaaa]);
    destination.buffer = null();
    destination.maximum_length = 0;
    unsafe {
        COPY(&mut destination, &empty);
    }
    assert_eq!(destination.length, 0);
}
#[test]
fn ke_query_time_increment_uses_the_native_abi_and_fixed_clock_interval() {
    let query: extern "efiapi" fn() -> u32 = super::api::nt61_export_KeQueryTimeIncrement;
    assert_eq!(query(), 10_000);
}
