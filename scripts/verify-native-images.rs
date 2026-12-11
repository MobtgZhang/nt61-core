//! Validate final disk PE images with the production boot mapper and independent
//! EAT reader. On Linux x86_64, additionally execute our x64 RTL exports after
//! relocation at an arbitrary host VA, using the Microsoft x64 calling ABI.
//! Never executes Microsoft reference binaries or privileged HAL routines.
//! rustc --edition=2021 scripts/verify-native-images.rs -o /tmp/nt61-native-images
//! /tmp/nt61-native-images [repository-root] [reference-system32]
#![allow(dead_code)]
#[path = "../crates/boot-types/src/boot_image.rs"]
mod boot_image;
#[path = "../crates/tools/src/fs/pe_read.rs"]
mod pe_read;
#[path = "../crates/boot-types/src/native_exports.rs"]
mod native_exports;

fn main() {
    let mut args = std::env::args_os().skip(1);
    let root = std::path::PathBuf::from(args.next().unwrap_or_else(|| ".".into()));
    if let Some(reference) = args.next() {
        verify_reference(&std::path::PathBuf::from(reference));
    }
    let mut count = 0;
    for (arch, machine) in [("x86_64", 0x8664), ("aarch64", 0xaa64),
        ("riscv64", 0x5064), ("loongarch64", 0x6264)] {
        let dir = root.join(format!("build/{arch}/ntfs/system/Windows/System32"));
        for entry in std::fs::read_dir(&dir).unwrap()
            .chain(std::fs::read_dir(dir.join("drivers")).unwrap()) {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().to_ascii_lowercase();
            if !["winload.efi", "ntoskrnl.exe", "hal.dll", "bootvid.dll"].contains(&name.as_str())
                && !name.ends_with(".sys") { continue; }
            let raw = std::fs::read(&path).unwrap();
            let header = boot_image::Header::parse(&raw, machine)
                .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            let mut mapped = vec![0; header.image_size];
            header.map(&raw, &mut mapped).unwrap();
            let relocations = header.relocate(&mut mapped, 0x2000_0000).unwrap();
            if let Some(manifest) = match name.as_str() {
                "ntoskrnl.exe" => Some(native_exports::NTOS_EXPORTS),
                "hal.dll" => Some(native_exports::HAL_EXPORTS),
                _ => None,
            } {
                let pe = pe_read::parse(&raw).unwrap();
                assert_eq!(pe.exports_by_name.len(), manifest.len());
                for export in manifest {
                    let rva = pe.exports_by_name[export.name];
                    assert_eq!(pe.exports_by_ordinal[&export.ordinal], rva);
                    assert!(pe.sections.iter().any(|s| rva >= s.virtual_address
                        && u64::from(rva) < u64::from(s.virtual_address) + u64::from(s.virtual_size)
                        && s.characteristics & 0x2000_0000 != 0));
                }
                #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
                if arch == "x86_64" && name == "ntoskrnl.exe" {
                    unsafe { host::execute(&raw, header, &pe); }
                }
                println!("{arch} {name}: {} verified name/ordinal targets", manifest.len());
            }
            println!("{}: mapped/rebased {} bytes, {relocations} relocations", path.display(), header.image_size);
            count += 1;
        }
    }
    println!("PASS: {count} production images mapped and rebased");
}

fn verify_reference(system32: &std::path::Path) {
    let slide = 0x10_0000;
    for (name, subsystem, entry, expected_relocations) in [
        ("winload.efi", 16, 0x1000, 673),
        ("ntoskrnl.exe", 1, 0x2b66f0, 4003),
    ] {
        let path = system32.join(name);
        let raw = std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let header = boot_image::Header::parse(&raw, 0x8664).unwrap();
        assert_eq!((header.subsystem, header.entry_rva), (subsystem, entry), "{name}");
        let mut mapped = vec![0; header.image_size];
        header.map(&raw, &mut mapped).unwrap();
        let before = mapped.clone();
        let load_base = header.image_base.checked_add(slide).unwrap();
        header.validate_relocations(&mut mapped, load_base).unwrap();
        assert!(mapped == before, "{name}: validation modifies image");
        let relocations = header.relocate(&mut mapped, load_base).unwrap();
        assert_eq!(relocations, expected_relocations, "{name}");
        assert!(mapped != before, "{name}: no relocation writes");
        header.relocate(&mut mapped, header.image_base.checked_sub(slide).unwrap()).unwrap();
        assert!(mapped == before, "{name}: inverse relocation changes image");
        println!("Reference {name}: subsystem {subsystem}, RVA {entry:#x}, {relocations} verified relocations");
    }
    for (name, manifest) in [
        ("ntoskrnl.exe", native_exports::NTOS_EXPORTS),
        ("hal.dll", native_exports::HAL_EXPORTS),
    ] {
        let raw = std::fs::read(system32.join(name)).unwrap();
        let pe = pe_read::parse(&raw).unwrap();
        for export in manifest {
            assert_eq!(pe.exports_by_name[export.name], pe.exports_by_ordinal[&export.ordinal],
                "Reference {name} export {} differs at ordinal {}", export.name, export.ordinal);
        }
        println!("Reference {name}: {} manifest name/ordinal pairs confirmed", manifest.len());
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod host {
    use super::*;
    use std::ffi::c_void;
    extern "C" {
        fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut c_void;
        fn munmap(addr: *mut c_void, len: usize) -> i32;
    }
    #[repr(C)]
    struct Unicode { length: u16, capacity: u16, buffer: *const u16 }
    #[repr(C)]
    struct Ansi { length: u16, capacity: u16, buffer: *const u8 }
    #[repr(C)]
    struct Bitmap { size: u32, buffer: *mut u32 }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[repr(C)]
    struct BitmapRun { start: u32, length: u32 }

    pub unsafe fn execute(raw: &[u8], header: boot_image::Header, pe: &pe_read::PeImage) {
        let memory = mmap(std::ptr::null_mut(), header.image_size, 7, 0x22, -1, 0);
        assert_ne!(memory as usize, usize::MAX, "mmap failed");
        let mapped = std::slice::from_raw_parts_mut(memory.cast::<u8>(), header.image_size);
        header.map(raw, mapped).unwrap();
        header.relocate(mapped, memory as u64).unwrap();
        macro_rules! export {
            ($name:expr, $signature:ty) => {
                std::mem::transmute::<*const u8, $signature>(memory.cast::<u8>().add(pe.exports_by_name[$name] as usize))
            };
        }
        let copy = export!("RtlCopyMemory", unsafe extern "win64" fn(*mut u8, *const u8, usize));
        let mov = export!("RtlMoveMemory", unsafe extern "win64" fn(*mut u8, *const u8, usize));
        let fill = export!("RtlFillMemory", unsafe extern "win64" fn(*mut u8, usize, u8));
        let zero = export!("RtlZeroMemory", unsafe extern "win64" fn(*mut u8, usize));
        let compare = export!("RtlCompareMemory", unsafe extern "win64" fn(*const u8, *const u8, usize) -> usize);
        let compare_ulong = export!("RtlCompareMemoryUlong", unsafe extern "win64" fn(*const u8, usize, u32) -> usize);
        let crc32 = export!("RtlComputeCrc32", unsafe extern "win64" fn(u32, *const u8, u32) -> u32);
        let crc_sample = b"123456789";
        assert_eq!(crc32(0, crc_sample.as_ptr(), 9), 0xcbf4_3926);
        assert_eq!(crc32(crc32(0, crc_sample.as_ptr(), 4), crc_sample.as_ptr().add(4), 5), 0xcbf4_3926);
        assert_eq!(crc32(0x1234_5678, std::ptr::null(), 0), 0x1234_5678);
        let least_bit = export!("RtlFindLeastSignificantBit", unsafe extern "win64" fn(u64) -> i8);
        let most_bit = export!("RtlFindMostSignificantBit", unsafe extern "win64" fn(u64) -> i8);
        let count_bits = export!("RtlNumberOfSetBitsUlongPtr", unsafe extern "win64" fn(usize) -> u32);
        assert_eq!(count_bits(0), 0);
        assert_eq!((least_bit(0), most_bit(0)), (-1, -1));
        for bit in 0..64 {
            assert_eq!(count_bits(usize::MAX << bit), 64 - bit);
            assert_eq!(least_bit(u64::MAX << bit), bit as i8);
            assert_eq!(most_bit(u64::MAX >> (63 - bit)), bit as i8);
        }
        let words = *b"_abcdabcdabcxabcd";
        let pattern = u32::from_le_bytes(*b"abcd");
        assert_eq!(compare_ulong(words.as_ptr().add(1), 16, pattern), 8);
        assert_eq!(compare_ulong(words.as_ptr().add(1), 11, pattern), 8);
        assert_eq!(compare_ulong(std::ptr::null(), 3, pattern), 0);
        let mut a = *b"abcdefgh";
        let mut b = [0; 8];
        copy(b.as_mut_ptr(), a.as_ptr(), 8); assert_eq!(a, b);
        mov(a.as_mut_ptr().add(2), a.as_ptr(), 6); assert_eq!(&a, b"ababcdef");
        assert_eq!(compare(a.as_ptr(), b.as_ptr(), 8), 2);
        fill(a.as_mut_ptr(), 8, 0x5a); assert_eq!(a, [0x5a; 8]);
        zero(a.as_mut_ptr(), 8); assert_eq!(a, [0; 8]);
        let init = export!("RtlInitUnicodeString", unsafe extern "win64" fn(*mut Unicode, *const u16));
        let init_ex = export!("RtlInitUnicodeStringEx", unsafe extern "win64" fn(*mut Unicode, *const u16) -> i32);
        let mut out = Unicode { length: 1, capacity: 1, buffer: std::ptr::null() };
        let mut text = vec![0x41u16; 0x8000]; text[0x7fff] = 0;
        init(&mut out, text.as_ptr()); assert_eq!((out.length, out.capacity), (0xfffc, 0xfffe));
        assert_eq!(init_ex(&mut out, text.as_ptr()) as u32, 0xc0000106);
        assert_eq!((out.length, out.capacity, out.buffer), (0, 0, text.as_ptr()));
        assert_eq!(init_ex(&mut out, std::ptr::null()), 0);
        assert_eq!((out.length, out.capacity), (0, 0));
        let ansi = export!("RtlInitAnsiString", unsafe extern "win64" fn(*mut Ansi, *const u8));
        let mut string = Ansi { length: 1, capacity: 1, buffer: std::ptr::null() };
        let mut bytes = vec![b'A'; 0x10001]; bytes[0x10000] = 0;
        ansi(&mut string, bytes.as_ptr());
        assert_eq!((string.length, string.capacity, string.buffer), (0xfffe, 0xffff, bytes.as_ptr()));
        ansi(&mut string, std::ptr::null());
        assert_eq!((string.length, string.capacity, string.buffer), (0, 0, std::ptr::null()));
        let init_string = export!("RtlInitString", unsafe extern "win64" fn(*mut Ansi, *const u8));
        let copy_ansi = export!("RtlCopyString", unsafe extern "win64" fn(*mut Ansi, *const Ansi));
        init_string(&mut string, bytes.as_ptr());
        assert_eq!((string.length, string.capacity, string.buffer), (0xfffe, 0xffff, bytes.as_ptr()));
        let mut destination = *b"xxxxx";
        let mut ansi_target = Ansi { length: 0, capacity: 3, buffer: destination.as_mut_ptr() };
        copy_ansi(&mut ansi_target, &string);
        assert_eq!((ansi_target.length, &destination), (3, b"AAAxx"));
        copy_ansi(&mut ansi_target, std::ptr::null());
        assert_eq!((ansi_target.length, &destination), (0, b"AAAxx"));
        let append_ansi = export!("RtlAppendStringToString", unsafe extern "win64" fn(*mut Ansi, *const Ansi) -> i32);
        let suffix = Ansi { length: 2, capacity: 2, buffer: b"bc".as_ptr() };
        ansi_target.length = 1;
        assert_eq!(append_ansi(&mut ansi_target, &suffix), 0);
        assert_eq!((ansi_target.length, &destination), (3, b"Abcxx"));
        assert_eq!(append_ansi(&mut ansi_target, &suffix) as u32, 0xc0000023);
        assert_eq!((ansi_target.length, &destination), (3, b"Abcxx"));
        let append_counted = export!("RtlAppendUnicodeStringToString", unsafe extern "win64" fn(*mut Unicode, *const Unicode) -> i32);
        let append_terminated = export!("RtlAppendUnicodeToString", unsafe extern "win64" fn(*mut Unicode, *const u16) -> i32);
        let suffix = [0x42, 0];
        let counted = Unicode { length: 2, capacity: 2, buffer: suffix.as_ptr() };
        let mut destination = [0x41, 0x5555, 0x5555, 0x5555];
        let mut unicode_target = Unicode { length: 2, capacity: 6, buffer: destination.as_mut_ptr() };
        assert_eq!(append_counted(&mut unicode_target, &counted), 0);
        assert_eq!((unicode_target.length, destination), (4, [0x41, 0x42, 0, 0x5555]));
        assert_eq!(append_terminated(&mut unicode_target, suffix.as_ptr()), 0);
        assert_eq!((unicode_target.length, destination), (6, [0x41, 0x42, 0x42, 0x5555]));
        assert_eq!(append_terminated(&mut unicode_target, suffix.as_ptr()) as u32, 0xc0000023);
        assert_eq!((unicode_target.length, destination), (6, [0x41, 0x42, 0x42, 0x5555]));
        let compare_ansi = export!("RtlCompareString", unsafe extern "win64" fn(*const Ansi, *const Ansi, u8) -> i32);
        let equal_ansi = export!("RtlEqualString", unsafe extern "win64" fn(*const Ansi, *const Ansi, u8) -> u8);
        let prefix_ansi = export!("RtlPrefixString", unsafe extern "win64" fn(*const Ansi, *const Ansi, u8) -> u8);
        let left = Ansi { length: 3, capacity: 3, buffer: b"a\0\x80".as_ptr() };
        let right = Ansi { length: 3, capacity: 3, buffer: b"A\0\x80Z".as_ptr() };
        let longer = Ansi { length: 4, capacity: 4, buffer: right.buffer };
        assert_eq!(compare_ansi(&left, &right, 0), 32);
        assert_eq!(compare_ansi(&left, &longer, 1), -1);
        assert_eq!(equal_ansi(&left, &right, 1), 1);
        assert_eq!(equal_ansi(&left, &longer, 1), 0);
        assert_eq!(prefix_ansi(&left, &longer, 1), 1);
        assert_eq!(prefix_ansi(&longer, &left, 1), 0);
        let copy_string = export!("RtlCopyUnicodeString", unsafe extern "win64" fn(*mut Unicode, *const Unicode));
        let mut storage = [0x5555u16; 4];
        let source = Unicode { length: 3, capacity: 4, buffer: text.as_ptr() };
        let mut target = Unicode { length: 9, capacity: 8, buffer: storage.as_mut_ptr() };
        copy_string(&mut target, &source);
        assert_eq!(target.length, 3);
        assert_eq!(storage, [0x41, 0, 0x5555, 0x5555]);
        copy_string(&mut target, std::ptr::null());
        assert_eq!(target.length, 0);
        assert_eq!(storage, [0x41, 0, 0x5555, 0x5555]);
        let validate = export!("RtlValidateUnicodeString", unsafe extern "win64" fn(u32, *const Unicode) -> u32);
        let to_integer = export!("RtlUnicodeStringToInteger", unsafe extern "win64" fn(*const Unicode, u32, *mut u32) -> u32);
        let number: Vec<u16> = " -0x2A!".encode_utf16().collect();
        let length = (number.len() * 2) as u16;
        let valid = Unicode { length, capacity: length, buffer: number.as_ptr() };
        let mut value = 0;
        assert_eq!(validate(0, &valid), 0);
        assert_eq!(validate(1, &valid), 0xc000000d);
        assert_eq!(validate(0, &source), 0xc000000d);
        assert_eq!(to_integer(&valid, 0, &mut value), 0);
        assert_eq!(value, 0u32.wrapping_sub(42));
        assert_eq!(to_integer(&source, 10, &mut value), 0xc000000d);
        assert_eq!(value, 0);
        let parse_ansi = export!("RtlCharToInteger", unsafe extern "win64" fn(*const u8, u32, *mut u32) -> u32);
        let format_ansi = export!("RtlIntegerToChar", unsafe extern "win64" fn(u32, u32, i32, *mut u8) -> u32);
        let format_wide = export!("RtlIntegerToUnicode", unsafe extern "win64" fn(u32, u32, i32, *mut u16) -> u32);
        let format_counted = export!("RtlIntegerToUnicodeString", unsafe extern "win64" fn(u32, u32, *mut Unicode) -> u32);
        assert_eq!(parse_ansi(b" \t-0x2A!\0".as_ptr(), 0, &mut value), 0);
        assert_eq!(value, 0u32.wrapping_sub(42));
        assert_eq!(parse_ansi(b"1\0".as_ptr(), 3, &mut value), 0xc000000d);
        assert_eq!(value, 0u32.wrapping_sub(42));
        let mut ascii = *b"xxxxxx";
        assert_eq!(format_ansi(42, 16, -5, ascii.as_mut_ptr()), 0);
        assert_eq!(&ascii, b"0002Ax");
        let mut wide = [0x5555u16; 4];
        assert_eq!(format_wide(42, 16, 2, wide.as_mut_ptr()), 0);
        assert_eq!(wide, [0x32, 0x41, 0x5555, 0x5555]);
        let mut counted = Unicode { length: 3, capacity: 5, buffer: wide.as_mut_ptr() };
        assert_eq!(format_counted(255, 16, &mut counted), 0x80000005);
        assert_eq!(counted.length, 4);
        assert_eq!(wide, [0x32, 0x41, 0x5555, 0x5555]);
        counted.capacity = 6;
        assert_eq!(format_counted(255, 16, &mut counted), 0);
        assert_eq!(wide, [0x46, 0x46, 0, 0x5555]);
        for (from, to, epoch) in [
            ("RtlSecondsSince1970ToTime", "RtlTimeToSecondsSince1970", 116_444_736_000_000_000i64),
            ("RtlSecondsSince1980ToTime", "RtlTimeToSecondsSince1980", 119_600_064_000_000_000i64),
        ] {
            let from = export!(from, unsafe extern "win64" fn(u32, *mut i64));
            let to = export!(to, unsafe extern "win64" fn(*const i64, *mut u32) -> u8);
            let mut time = 0;
            from(u32::MAX, &mut time);
            assert_eq!(time, epoch + i64::from(u32::MAX) * 10_000_000);
            assert_eq!(to(&(time + 9_999_999), &mut value), 1);
            assert_eq!(value, u32::MAX);
            assert_eq!(to(&(time + 10_000_000), &mut value), 0);
            assert_eq!(to(&(epoch - 1), &mut value), 0);
            assert_eq!(value, u32::MAX);
        }
        {
            let init = export!("RtlInitializeBitMap", unsafe extern "win64" fn(*mut Bitmap, *mut u32, u32));
            let clear = export!("RtlFindClearBits", unsafe extern "win64" fn(*const Bitmap, u32, u32) -> u32);
            let set = export!("RtlFindSetBits", unsafe extern "win64" fn(*const Bitmap, u32, u32) -> u32);
            let are_clear = export!("RtlAreBitsClear", unsafe extern "win64" fn(*const Bitmap, u32, u32) -> u8);
            let clear_all = export!("RtlClearAllBits", unsafe extern "win64" fn(*mut Bitmap));
            let clear_range = export!("RtlClearBits", unsafe extern "win64" fn(*mut Bitmap, u32, u32));
            let find_and_set = export!("RtlFindClearBitsAndSet", unsafe extern "win64" fn(*mut Bitmap, u32, u32) -> u32);
            let find_and_clear = export!("RtlFindSetBitsAndClear", unsafe extern "win64" fn(*mut Bitmap, u32, u32) -> u32);
            let set_range = export!("RtlSetBits", unsafe extern "win64" fn(*mut Bitmap, u32, u32));
            let test = export!("RtlTestBit", unsafe extern "win64" fn(*const Bitmap, u32) -> u8);
            let are_set = export!("RtlAreBitsSet", unsafe extern "win64" fn(*const Bitmap, u32, u32) -> u8);
            let clear_bit = export!("RtlClearBit", unsafe extern "win64" fn(*mut Bitmap, u32));
            let count_clear = export!("RtlNumberOfClearBits", unsafe extern "win64" fn(*const Bitmap) -> u32);
            let count_set = export!("RtlNumberOfSetBits", unsafe extern "win64" fn(*const Bitmap) -> u32);
            let set_all = export!("RtlSetAllBits", unsafe extern "win64" fn(*mut Bitmap));
            let set_bit = export!("RtlSetBit", unsafe extern "win64" fn(*mut Bitmap, u32));
            let first_run = export!("RtlFindFirstRunClear", unsafe extern "win64" fn(*const Bitmap, *mut u32) -> u32);
            let last_run = export!("RtlFindLastBackwardRunClear", unsafe extern "win64" fn(*const Bitmap, u32, *mut u32) -> u32);
            let longest_run = export!("RtlFindLongestRunClear", unsafe extern "win64" fn(*const Bitmap, *mut u32) -> u32);
            let next_run = export!("RtlFindNextForwardRunClear", unsafe extern "win64" fn(*const Bitmap, u32, *mut u32) -> u32);
            let clear_runs = export!("RtlFindClearRuns", unsafe extern "win64" fn(*const Bitmap, *mut BitmapRun, u32, u8) -> u32);
            let mut sample = 0x25;
            let mut runs_bitmap = Bitmap { size: 8, buffer: &mut sample };
            let untouched = BitmapRun { start: u32::MAX, length: u32::MAX };
            let mut runs = [untouched; 3];
            assert_eq!(clear_runs(&runs_bitmap, runs.as_mut_ptr(), 2, 0), 2);
            assert_eq!(runs, [BitmapRun { start: 3, length: 2 }, BitmapRun { start: 1, length: 1 }, untouched]);
            assert_eq!(clear_runs(&runs_bitmap, runs.as_mut_ptr(), 2, 0x80), 2);
            assert_eq!(runs, [BitmapRun { start: 3, length: 2 }, BitmapRun { start: 6, length: 2 }, untouched]);
            runs_bitmap.size = 0;
            assert_eq!(clear_runs(&runs_bitmap, runs.as_mut_ptr(), 3, 1), 0);
            assert_eq!(sample, 0x25);
            let mut bits = !0u32 ^ 0b110_000;
            let mut bitmap = Bitmap { size: 0, buffer: std::ptr::null_mut() };
            init(&mut bitmap, &mut bits, 12);
            assert_eq!(clear(&bitmap, 2, 5), 4);
            assert_eq!(clear(&bitmap, 0, 11), 8);
            assert_eq!(set(&bitmap, 4, 10), 0);
            assert_eq!(bitmap.size, 12);
            let mut start = u32::MAX;
            assert_eq!(first_run(&bitmap, &mut start), 2);
            assert_eq!(start, 4);
            assert_eq!(longest_run(&bitmap, &mut start), 2);
            assert_eq!(start, 4);
            assert_eq!(next_run(&bitmap, 5, &mut start), 1);
            assert_eq!(start, 5);
            assert_eq!(last_run(&bitmap, 4, &mut start), 1);
            assert_eq!(start, 4);
            clear_all(&mut bitmap);
            assert_eq!(bits, 0);
            set_range(&mut bitmap, 3, 4);
            assert_eq!(bits, 0x78);
            assert_eq!(test(&bitmap, 4), 1);
            clear_range(&mut bitmap, 4, 2);
            assert_eq!(are_clear(&bitmap, 4, 2), 1);
            assert_eq!(find_and_set(&mut bitmap, 2, 4), 4);
            assert_eq!(find_and_clear(&mut bitmap, 4, 0), 3);
            assert_eq!(bits, 0);
            set_all(&mut bitmap);
            assert_eq!(bits, u32::MAX);
            clear_bit(&mut bitmap, 11);
            assert_eq!(count_clear(&bitmap), 1);
            assert_eq!(count_set(&bitmap), 11);
            assert_eq!(are_set(&bitmap, 3, 9), 0);
            set_bit(&mut bitmap, 11);
            assert_eq!(are_set(&bitmap, 3, 9), 1);
        }
        assert_eq!(munmap(memory, header.image_size), 0);
        println!("x86_64: relocated final PE RTL exports executed via Microsoft x64 ABI: PASS");
    }
}
