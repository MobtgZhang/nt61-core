// Guest DLL fixtures live only in host tests; they never enter system images.
#[test]
fn preferred_image_overlapping_initial_stack_loads_at_its_linked_address() {
    for (x64, base) in [(false, 0x000f_0000u64), (true, 0x00ff_0000)] {
        let mut file = pe_fixture(x64, &[0x90]);
        let optional = 0x98;
        if x64 {
            put64(&mut file, optional + 24, base);
        } else {
            put32(&mut file, optional + 28, base as u32);
        }
        put32(&mut file, optional + 56, 0x3_0000);
        let mut image = GuestImage::load(&file).unwrap();
        assert_eq!(image.image_base, base);
        assert_eq!(image.thread.context.rip, base + 0x1000);
        let sp = image.thread.context.reg(X86Reg::Rsp);
        assert!(sp > base + 0x3_0000);
        assert!(image.memory.probe_write(sp, 8));
    }
}

fn import_fixture(x64: bool, ordinal: bool) -> Vec<u8> {
    imported_call_fixture(x64, "sample.dll", "Entry", ordinal.then_some(7), &[], &[])
}

fn imported_call_fixture(x64: bool, dll: &str, symbol: &str, ordinal: Option<u16>, prefix: &[u8], suffix: &[u8]) -> Vec<u8> {
    let base = if x64 { 0x140000000u64 } else { 0x400000 };
    let mut call = prefix.to_vec();
    call.extend_from_slice(&[0xff, 0x15]);
    let target = if x64 {
        0x180 - (prefix.len() as u32 + 6)
    } else {
        (base + 0x1180) as u32
    };
    call.extend_from_slice(&target.to_le_bytes());
    call.extend_from_slice(suffix);
    let mut b = pe_fixture(x64, &call);
    let o = 0x98;
    let dir = o + if x64 { 112 } else { 96 };
    put32(&mut b, dir + 8, 0x1100);
    put32(&mut b, dir + 12, 40);
    put32(&mut b, 0x300, 0x1160);
    put32(&mut b, 0x30c, 0x1140);
    put32(&mut b, 0x310, 0x1180);
    b[0x340..0x340 + dll.len()].copy_from_slice(dll.as_bytes());
    let thunk = if let Some(ordinal) = ordinal {
        (1u64 << if x64 { 63 } else { 31 }) | u64::from(ordinal)
    } else {
        0x11a0
    };
    if x64 {
        put64(&mut b, 0x360, thunk)
    } else {
        put32(&mut b, 0x360, thunk as u32)
    }
    b[0x3a2..0x3a2 + symbol.len()].copy_from_slice(symbol.as_bytes());
    b
}
fn library_fixture(x64: bool, forward: Option<&str>) -> Vec<u8> {
    let code = if x64 {
        vec![
            0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, 0xba, 37, 0, 0, 0, 0xb8, 0x29, 0, 0, 0, 0x0f,
            0x05,
        ]
    } else {
        vec![
            0x6a, 37, 0x6a, 0xff, 0x89, 0xe2, 0xb8, 0x72, 1, 0, 0, 0x0f, 0x34,
        ]
    };
    let mut b = pe_fixture(x64, &code);
    put16(&mut b, 0x96, 0x2002);
    let o = 0x98;
    put32(&mut b, o + 16, 0);
    if x64 {
        put64(&mut b, o + 24, 0x180000000)
    } else {
        put32(&mut b, o + 28, 0x600000)
    }
    let dir = o + if x64 { 112 } else { 96 };
    put32(&mut b, dir, 0x1100);
    put32(&mut b, dir + 4, 0xc0);
    put32(&mut b, 0x310, 7);
    put32(&mut b, 0x314, 1);
    put32(&mut b, 0x318, 1);
    put32(&mut b, 0x31c, 0x1140);
    put32(&mut b, 0x320, 0x1144);
    put32(&mut b, 0x324, 0x1148);
    put32(
        &mut b,
        0x340,
        if forward.is_some() { 0x1180 } else { 0x1000 },
    );
    put32(&mut b, 0x344, 0x1160);
    b[0x360..0x366].copy_from_slice(b"Entry\0");
    if let Some(f) = forward {
        b[0x380..0x380 + f.len()].copy_from_slice(f.as_bytes());
        b[0x380 + f.len()] = 0
    }
    b
}
struct Libraries {
    x64: bool,
    forward: Option<&'static str>,
    calls: Vec<String>,
}
impl Libraries {
    fn new(x64: bool) -> Self {
        Self {
            x64,
            forward: None,
            calls: Vec::new(),
        }
    }
}
impl ImportResolver for Libraries {
    fn read_library(&mut self, name: &str, mode: DecodeMode) -> Result<Vec<u8>, u32> {
        assert_eq!(
            mode,
            if self.x64 {
                DecodeMode::X64
            } else {
                DecodeMode::X86
            }
        );
        self.calls.push(name.into());
        let mut dll = library_fixture(
            self.x64,
            if name == "sample.dll" {
                self.forward
            } else {
                None
            },
        );
        if name == "other.dll" {
            if self.x64 {
                put64(&mut dll, 0x98 + 24, 0x190000000)
            } else {
                put32(&mut dll, 0x98 + 28, 0x700000)
            }
        }
        Ok(dll)
    }
}
use arch::common::btl::pe::{
    read_image_file, ImageReadError, ImportResolver, ImportSymbol, LinkError,
};

fn tls_fixture(x64: bool) -> Vec<u8> {
    // Read the static TLS vector through the Windows TEB, then slot zero.
    let locate = if x64 {
        vec![0x31, 0xc0, 0x65, 0x48, 0x8b, 0x40, 0x58, 0x48, 0x8b, 0x00]
    } else {
        vec![0x31, 0xc0, 0x64, 0x8b, 0x40, 0x2c, 0x8b, 0x00]
    };
    let mut entry = locate.clone();
    entry.extend_from_slice(&[0x8b, 0x00, 0xeb, 0xfe]);
    let mut file = pe_fixture(x64, &entry);
    let base = if x64 { 0x140000000u64 } else { 0x400000 };
    let mut callback = locate.clone();
    callback.extend_from_slice(&[0xc7, 0x00, 42, 0, 0, 0]);
    callback.extend_from_slice(if x64 { &[0xc3] } else { &[0xc2, 12, 0] });
    file[0x240..0x240 + callback.len()].copy_from_slice(&callback);
    let mut callback2 = locate;
    callback2.extend_from_slice(&[0x83, 0x00, 1]);
    callback2.extend_from_slice(if x64 { &[0xc3] } else { &[0xc2, 12, 0] });
    file[0x280..0x280 + callback2.len()].copy_from_slice(&callback2);
    let width = if x64 { 8 } else { 4 };
    let dir = 0x98 + if x64 { 112 } else { 96 } + 9 * 8;
    put32(&mut file, dir, 0x1100);
    put32(&mut file, dir + 4, (width * 4 + 8) as u32);
    for (i, value) in [base + 0x1180, base + 0x1184, base + 0x1190, base + 0x1140]
        .iter()
        .enumerate()
    {
        if x64 {
            put64(&mut file, 0x300 + i * width, *value);
        } else {
            put32(&mut file, 0x300 + i * width, *value as u32);
        }
    }
    put32(&mut file, 0x300 + 4 * width, 8);
    put32(&mut file, 0x300 + 4 * width + 4, 0x00e00000); // 8192-byte alignment
    for (i, value) in [base + 0x1040, base + 0x1080, 0].iter().enumerate() {
        if x64 {
            put64(&mut file, 0x340 + i * width, *value);
        } else {
            put32(&mut file, 0x340 + i * width, *value as u32);
        }
    }
    put32(&mut file, 0x380, 7);
    put32(&mut file, 0x390, 0xdeadbeef);
    file
}

#[test]
fn executable_tls_template_zero_fill_and_callbacks_precede_entry_in_both_abis() {
    for x64 in [false, true] {
        let mut image = GuestImage::load(&tls_fixture(x64)).unwrap();
        let width = if x64 { 8 } else { 4 };
        let mut pointer = [0; 8];
        image.memory.read_virt(
            image.teb + if x64 { 0x58 } else { 0x2c },
            &mut pointer[..width],
        );
        let vector = u64::from_le_bytes(pointer);
        pointer = [0; 8];
        image.memory.read_virt(vector, &mut pointer[..width]);
        let data = u64::from_le_bytes(pointer);
        assert_eq!(data % 8192, 0);
        let mut bytes = [0xa5; 12];
        assert_eq!(image.memory.read_virt(data, &mut bytes), 12);
        assert_eq!(bytes, [7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut index = [0xa5; 4];
        image
            .memory
            .read_virt(image.image_base + 0x1190, &mut index);
        assert_eq!(index, [0; 4]);
        assert!(!image.memory.write_virt(image.image_base + 0x1190, &[1; 4]));
        let sp = image.thread.context.reg(X86Reg::Rsp);
        for _ in 0..80 {
            assert_eq!(image.run(1, &mut BasicServices), ImageRunResult::Yielded);
        }
        assert_eq!(image.thread.context.reg(X86Reg::Rax), 43);
        assert_eq!(image.thread.context.reg(X86Reg::Rsp), sp);
    }
}

#[test]
fn tls_invalid_pointers_and_callback_abi_fail_closed() {
    for x64 in [false, true] {
        let width = if x64 { 8 } else { 4 };
        for offset in [
            0x300,
            0x300 + width,
            0x300 + width * 2,
            0x300 + width * 3,
            0x340,
        ] {
            let mut file = tls_fixture(x64);
            put32(&mut file, offset, u32::MAX);
            assert!(
                GuestImage::load(&file).is_err(),
                "bad TLS offset {offset:x}"
            );
        }
        let mut file = tls_fixture(x64);
        put32(&mut file, 0x300 + width * 4, u32::MAX);
        assert!(GuestImage::load(&file).is_err());
        if !x64 {
            // A cdecl RET cannot stand in for an x86 TLS stdcall callback.
            file = tls_fixture(false);
            file[0x240 + 14] = 0xc3;
            let mut image = GuestImage::load(&file).unwrap();
            assert!(matches!(
                image.run(100, &mut BasicServices),
                ImageRunResult::Fault(_)
            ));
        }
    }
}
#[test]
fn pe32_and_pe64_import_names_and_ordinals_execute_guest_dll() {
    for x64 in [false, true] {
        for ordinal in [false, true] {
            let mut resolver = Libraries::new(x64);
            let mut image =
                GuestImage::load_linked(&import_fixture(x64, ordinal), &mut resolver).unwrap();
            assert_eq!(resolver.calls, vec!["sample.dll"]);
            assert_eq!(
                image.run(100, &mut BasicServices),
                ImageRunResult::Exited(37)
            );
            // Import fixups did not make the process's RX page writable.
            assert!(!image.memory.write_virt(image.image_base + 0x1180, &[0; 4]));
        }
    }
}

#[test]
fn instruction_location_distinguishes_main_library_and_unmapped_addresses() {
    for x64 in [false, true] {
        let mut image = GuestImage::load_linked(&import_fixture(x64, false), &mut Libraries::new(x64)).unwrap();
        let library_base = if x64 { 0x180000000 } else { 0x600000 };
        image.thread.context.rip = image.image_base + 0x1000;
        assert_eq!(image.mapped_instruction_location(), Some(("<main>", 0x1000)));
        image.thread.context.rip = library_base + 0x1000;
        assert_eq!(image.mapped_instruction_location(), Some(("sample.dll", 0x1000)));
        image.thread.context.rip = 0;
        assert_eq!(image.mapped_instruction_location(), None);
    }
}

#[test]
fn forwarded_exports_load_same_isa_target_and_cycles_fail_closed() {
    for x64 in [false, true] {
        let mut resolver = Libraries::new(x64);
        resolver.forward = Some("other.#7");
        let mut image =
            GuestImage::load_linked(&import_fixture(x64, false), &mut resolver).unwrap();
        assert_eq!(resolver.calls, vec!["sample.dll", "other.dll"]);
        assert_eq!(
            image.run(100, &mut BasicServices),
            ImageRunResult::Exited(37)
        );
        resolver.forward = Some("sample.Entry");
        assert!(matches!(
            GuestImage::load_linked(&import_fixture(x64, false), &mut resolver),
            Err(LinkError::LimitExceeded)
        ));
    }
}
struct OneLibrary(Vec<u8>);
impl ImportResolver for OneLibrary {
    fn read_library(&mut self, _: &str, _: DecodeMode) -> Result<Vec<u8>, u32> {
        Ok(self.0.clone())
    }
}
#[test]
fn missing_library_export_wrong_isa_and_invalid_tls_are_distinct() {
    struct Missing;
    impl ImportResolver for Missing {
        fn read_library(&mut self, _: &str, _: DecodeMode) -> Result<Vec<u8>, u32> {
            Err(0xc0000034)
        }
    }
    let exe = import_fixture(false, false);
    let e = match GuestImage::load_linked(&exe, &mut Missing) {
        Err(e) => e,
        _ => panic!("missing DLL accepted"),
    };
    assert_eq!(e.ntstatus(), 0xc0000135);
    assert!(format!("{e}").contains("sample.dll"));
    assert!(matches!(
        GuestImage::load_linked(&exe, &mut OneLibrary(library_fixture(true, None))),
        Err(LinkError::WrongMachine { .. })
    ));
    let mut dll = library_fixture(false, None);
    dll[0x360] = b'X';
    let e = match GuestImage::load_linked(&exe, &mut OneLibrary(dll)) {
        Err(e) => e,
        _ => panic!("missing export accepted"),
    };
    assert_eq!(e.ntstatus(), 0xc0000139);
    assert!(matches!(
        e,
        LinkError::MissingExport {
            symbol: ImportSymbol::Name(_),
            ..
        }
    ));
    let mut dll = library_fixture(false, None);
    put32(&mut dll, 0x98 + 96 + 9 * 8, 0x1100);
    put32(&mut dll, 0x98 + 96 + 9 * 8 + 4, 24);
    assert!(matches!(
        GuestImage::load_linked(&exe, &mut OneLibrary(dll)),
        Err(LinkError::LibraryImage {
            error: LoadError::InvalidImage,
            ..
        })
    ));
}

#[test]
fn exhausted_image_allocation_returns_ntstatus_instead_of_panicking() {
    let error = LoadError::OutOfMemory;
    assert_eq!(LinkError::Image(error).ntstatus(), 0xc0000017);
    assert_eq!(
        LinkError::LibraryImage {
            name: "large.dll".into(),
            error
        }
        .ntstatus(),
        0xc0000017
    );
}
#[test]
fn malformed_imports_exports_forwarders_and_resource_bounds_are_checked() {
    for x64 in [false, true] {
        let valid = import_fixture(x64, false);
        for field in [0x300, 0x30c, 0x310, 0x360] {
            let mut exe = valid.clone();
            put32(&mut exe, field, 0x7fffffff);
            assert!(GuestImage::load_linked(&exe, &mut Libraries::new(x64)).is_err());
        }
        let mut exe = valid.clone();
        put32(&mut exe, 0x98 + if x64 { 112 } else { 96 } + 12, 20);
        assert!(
            GuestImage::load_linked(&exe, &mut Libraries::new(x64)).is_err(),
            "unterminated imports accepted"
        );
        for field in [0x314, 0x318, 0x31c, 0x320, 0x324, 0x340, 0x344] {
            let mut dll = library_fixture(x64, None);
            put32(&mut dll, field, u32::MAX);
            assert!(GuestImage::load_linked(&valid, &mut OneLibrary(dll)).is_err());
        }
        let mut exe = valid.clone();
        exe[0x340..0x34b].copy_from_slice(b"../bad.dll\0");
        assert!(GuestImage::load_linked(&exe, &mut Libraries::new(x64)).is_err());
        let mut dll = library_fixture(x64, None);
        if x64 {
            put64(&mut dll, 0x98 + 24, 0x140000000)
        } else {
            put32(&mut dll, 0x98 + 28, 0x400000)
        }
        assert!(matches!(
            GuestImage::load_linked(&valid, &mut OneLibrary(dll)),
            Err(LinkError::AddressConflict { .. })
        ));
    }
}
#[test]
fn pe_reader_skips_large_overlay_and_handles_short_reads() {
    let mut file = pe_fixture(false, &[0x90]);
    let mapped_length = file.len();
    file.resize(6 * 1024 * 1024, 0xab);
    let mut max_read = 0;
    let image = read_image_file(|offset, length| {
        assert!(length <= 65536);
        let start = offset as usize;
        let end = (start + length.min(17)).min(file.len());
        max_read = max_read.max(end);
        Ok(file.get(start..end).unwrap_or_default().to_vec())
    })
    .unwrap();
    assert_eq!(image, &file[..mapped_length]);
    assert_eq!(max_read, mapped_length);
    assert!(GuestImage::load(&image).is_ok());
    assert_eq!(
        read_image_file(|_, _| Err(0xc0000022)),
        Err(ImageReadError::Read(0xc0000022))
    );
    let truncated = &file[..mapped_length - 1];
    assert!(matches!(
        read_image_file(|offset, length| {
            let start = offset as usize;
            Ok(truncated
                .get(start..(start + length).min(truncated.len()))
                .unwrap_or_default()
                .to_vec())
        }),
        Err(ImageReadError::Image(LoadError::InvalidImage))
    ));
}
#[test]
fn large_image_sizes_link_and_oversized_headers_fail_before_section_reads() {
    for (x64, size) in [(false, 0x070c_f000), (true, 0x0798_3000)] {
        let exe = import_fixture(x64, false);
        let mut dll = library_fixture(x64, None);
        put32(&mut dll, 0x98 + 56, size);
        let mut image = GuestImage::load_linked(&exe, &mut OneLibrary(dll.clone())).unwrap();
        assert_eq!(image.run(100, &mut BasicServices), ImageRunResult::Exited(37));

        put32(&mut dll, 0x98 + 56, (128 << 20) + 4096);
        assert_eq!(read_image_file(|offset, length| {
            assert!((offset, length) != (0, dll.len()));
            Ok(dll[offset as usize..offset as usize + length].to_vec())
        }), Err(ImageReadError::Image(LoadError::ImageTooLarge)));
        assert!(matches!(GuestImage::load_linked(&exe, &mut OneLibrary(dll)),
            Err(LinkError::LibraryImage { error: LoadError::ImageTooLarge, .. })));
    }
}

#[test]
fn packed_pe_section_raw_data_can_use_header_alignment_padding() {
    // Firefox's UPX SFX uses 0x1000 SizeOfHeaders with raw data at 0x400.
    let original = pe_fixture(false, &[0x90]);
    let mut b = vec![0; 0x1000];
    b[..0x200].copy_from_slice(&original[..0x200]);
    b[0x400..0x600].copy_from_slice(&original[0x200..0x400]);
    put32(&mut b, 0x98 + 60, 0x1000);
    let section = 0x98 + 224;
    put32(&mut b, section + 20, 0x400);
    let mut image = GuestImage::load(&b).unwrap();
    assert_eq!(image.run(1, &mut BasicServices), ImageRunResult::Yielded);
    put32(&mut b, section + 20, 0x100);
    assert!(
        GuestImage::load(&b).is_err(),
        "raw section overlaps actual headers"
    );
}

// A real imported DLL with static TLS and an entry point. The callback adds
// one to its TLS template; DllMain adds another, then the exported function
// reads the result. No host function is substituted for guest execution.
fn initialized_library_fixture(x64: bool, slot: u8, attach_ok: bool) -> Vec<u8> {
    let mut file = library_fixture(x64, None);
    file.resize(0x1200, 0);
    let section = 0x98 + if x64 { 240 } else { 224 };
    put32(&mut file, section + 8, 0x1000);
    put32(&mut file, section + 16, 0x1000);
    let base = if x64 { 0x180000000u64 } else { 0x600000 };
    let mut locate = if x64 {
        vec![
            0x31,
            0xc0,
            0x65,
            0x48,
            0x8b,
            0x40,
            0x58,
            0x48,
            0x8b,
            0x40,
            slot * 8,
        ]
    } else {
        vec![0x31, 0xc0, 0x64, 0x8b, 0x40, 0x2c, 0x8b, 0x40, slot * 4]
    };
    let mut entry = locate.clone();
    entry.extend_from_slice(&[0x8b, 0x00, 0xc3]);
    file[0x200..0x200 + entry.len()].copy_from_slice(&entry);
    locate.extend_from_slice(&[0x83, 0x00, 1]);
    let mut attach = locate.clone();
    attach.extend_from_slice(&[0xb8, u8::from(attach_ok), 0, 0, 0]);
    attach.extend_from_slice(if x64 { &[0xc3] } else { &[0xc2, 12, 0] });
    locate.extend_from_slice(if x64 { &[0xc3] } else { &[0xc2, 12, 0] });
    file[0x240..0x240 + attach.len()].copy_from_slice(&attach);
    file[0x280..0x280 + locate.len()].copy_from_slice(&locate);
    put32(&mut file, 0x98 + 16, 0x1040);
    let width = if x64 { 8 } else { 4 };
    let dir = 0x98 + if x64 { 112 } else { 96 } + 9 * 8;
    put32(&mut file, dir, 0x1400);
    put32(&mut file, dir + 4, (4 * width + 8) as u32);
    for (i, value) in [base + 0x1480, base + 0x1484, base + 0x1490, base + 0x1440]
        .iter()
        .enumerate()
    {
        if x64 {
            put64(&mut file, 0x600 + i * width, *value);
        } else {
            put32(&mut file, 0x600 + i * width, *value as u32);
        }
    }
    put32(&mut file, 0x600 + 4 * width, 8);
    put32(&mut file, 0x600 + 4 * width + 4, 0x00e00000);
    if x64 {
        put64(&mut file, 0x640, base + 0x1080);
    } else {
        put32(&mut file, 0x640, (base + 0x1080) as u32);
    }
    put32(&mut file, 0x680, 40);
    put32(&mut file, 0x690, 0xdeadbeef);
    file
}

#[test]
fn imported_dll_tls_and_process_attach_execute_before_the_executable() {
    for x64 in [false, true] {
        let mut image = GuestImage::load_linked(
            &import_fixture(x64, false),
            &mut OneLibrary(initialized_library_fixture(x64, 0, true)),
        )
        .unwrap_or_else(|e| panic!("DLL initialization must be supported: {e}"));
        let sp = image.thread.context.reg(X86Reg::Rsp);
        for _ in 0..100 {
            assert_eq!(image.run(1, &mut BasicServices), ImageRunResult::Yielded);
            // Stop before the small fixture's uninitialised next instruction.
            if image.thread.context.rip == image.image_base + 0x1006 {
                break;
            }
        }
        assert_eq!(image.thread.context.rip, image.image_base + 0x1006);
        assert_eq!(image.thread.context.reg(X86Reg::Rax), 42);
        assert_eq!(image.thread.context.reg(X86Reg::Rsp), sp);
    }
}

#[test]
fn normal_process_exit_runs_tls_and_dll_detach_in_both_abis() {
    for x64 in [false, true] {
        let gate: &[u8] = if x64 { &[0x0f, 0x05] } else { &[0xcd, 0x2e] };
        let mut executable = import_fixture(x64, false);
        executable[0x206..0x208].copy_from_slice(gate);
        let library = initialized_library_fixture(x64, 0, true);
        let mut image = GuestImage::load_linked(&executable, &mut OneLibrary(library)).unwrap();
        for _ in 0..100 {
            assert_eq!(image.run(1, &mut BasicServices), ImageRunResult::Yielded);
            if image.thread.context.rip == image.image_base + 0x1006 {
                break;
            }
        }
        assert_eq!(image.thread.context.rip, image.image_base + 0x1006);
        let index_pointer = image.teb + if x64 { 0x58 } else { 0x2c };
        let read_pointer = |image: &mut GuestImage, address| {
            let mut bytes = [0; 8];
            let width = if x64 { 8 } else { 4 };
            assert_eq!(image.memory.read_virt(address, &mut bytes[..width]), width);
            u64::from_le_bytes(bytes)
        };
        let slots = read_pointer(&mut image, index_pointer);
        let value = read_pointer(&mut image, slots);
        assert_eq!(win32_u32(&mut image, value), 42);
        let gateway = win32_catalog::GATEWAY_BASE | win32_test_api_id("kernel32.dll", "ExitProcess");
        image.thread.context.set_reg(X86Reg::Rax, u64::from(gateway));
        if x64 {
            image.thread.context.set_reg(X86Reg::R10, 37);
        } else {
            let argument = image.thread.context.reg(X86Reg::Rsp) + 4;
            assert!(image.memory.write_virt(argument, &37u32.to_le_bytes()));
            image.thread.context.set_reg(X86Reg::Rdx, argument);
        }
        let mut result = ImageRunResult::Yielded;
        for _ in 0..100 {
            result = image.run(1, &mut BasicServices);
            if result != ImageRunResult::Yielded { break; }
        }
        assert_eq!(result, ImageRunResult::Exited(37));
        assert_eq!(win32_u32(&mut image, value), 44);
        assert_eq!(image.run(1, &mut BasicServices), ImageRunResult::Exited(37));
        assert_eq!(win32_u32(&mut image, value), 44);
    }
}

#[test]
fn failed_dll_process_attach_prevents_executable_entry() {
    for x64 in [false, true] {
        let mut image = GuestImage::load_linked(
            &import_fixture(x64, false),
            &mut OneLibrary(initialized_library_fixture(x64, 0, false)),
        )
        .unwrap_or_else(|e| panic!("DLL must load before attach executes: {e}"));
        let result = ImageRunResult::Fault(StopReason::InitializationFailed {
            module_base: if x64 { 0x180000000 } else { 0x600000 },
        });
        assert_eq!(image.run(100, &mut BasicServices), result);
        assert_eq!(image.run(100, &mut BasicServices), result);
        assert_ne!(image.thread.context.rip, image.image_base + 0x1000);
    }
}

#[test]
fn forwarded_dependency_initializes_once_before_its_importer() {
    for x64 in [false, true] {
        let mut importer = initialized_library_fixture(x64, 1, true);
        let mut dependency = initialized_library_fixture(x64, 0, true);
        let base = if x64 { 0x190000000u64 } else { 0x700000 };
        let width = if x64 { 8 } else { 4 };
        if x64 {
            put64(&mut dependency, 0x98 + 24, base);
        } else {
            put32(&mut dependency, 0x98 + 28, base as u32);
        }
        for (offset, rva) in [
            (0x600, 0x1480),
            (0x600 + width, 0x1484),
            (0x600 + width * 2, 0x1490),
            (0x600 + width * 3, 0x1440),
            (0x640, 0x1080),
        ] {
            if x64 {
                put64(&mut dependency, offset, base + rva);
            } else {
                put32(&mut dependency, offset, (base + rva) as u32);
            }
        }
        // sample.Entry forwards into other.dll. sample's callback increments
        // its own slot, then DllMain increments other's already-attached TLS.
        put32(&mut importer, 0x340, 0x1180);
        importer[0x380..0x38c].copy_from_slice(b"other.Entry\0");
        importer[0x240 + if x64 { 10 } else { 8 }] = 0;
        struct Pair(Vec<u8>, Vec<u8>);
        impl ImportResolver for Pair {
            fn read_library(&mut self, name: &str, _: DecodeMode) -> Result<Vec<u8>, u32> {
                Ok(match name {
                    "sample.dll" => self.0.clone(),
                    "other.dll" => self.1.clone(),
                    _ => panic!("unexpected {name}"),
                })
            }
        }
        let mut image =
            GuestImage::load_linked(&import_fixture(x64, false), &mut Pair(importer, dependency))
                .unwrap();
        for _ in 0..160 {
            assert_eq!(image.run(1, &mut BasicServices), ImageRunResult::Yielded);
            if image.thread.context.rip == image.image_base + 0x1006 {
                break;
            }
        }
        assert_eq!(image.thread.context.rip, image.image_base + 0x1006);
        assert_eq!(image.thread.context.reg(X86Reg::Rax), 43);
        for (module_base, expected) in [(base, 0u32), (if x64 { 0x180000000 } else { 0x600000 }, 1)]
        {
            let mut index = [0; 4];
            assert_eq!(image.memory.read_virt(module_base + 0x1490, &mut index), 4);
            assert_eq!(u32::from_le_bytes(index), expected);
        }
    }
}

#[test]
fn dll_without_tls_receives_process_attach_and_correct_arguments() {
    for x64 in [false, true] {
        let mut dll = initialized_library_fixture(x64, 0, true);
        let directory = 0x98 + if x64 { 112 } else { 96 } + 9 * 8;
        put32(&mut dll, directory, 0);
        put32(&mut dll, directory + 4, 0);
        // Break at DllMain entry and inspect the actual guest ABI frame.
        dll[0x240..0x242].copy_from_slice(&[0xeb, 0xfe]);
        let mut image =
            GuestImage::load_linked(&import_fixture(x64, false), &mut OneLibrary(dll)).unwrap();
        assert_eq!(image.run(10, &mut BasicServices), ImageRunResult::Yielded);
        let sp = image.thread.context.reg(X86Reg::Rsp);
        let base = if x64 { 0x180000000 } else { 0x600000 };
        assert_eq!(image.thread.context.rip, base + 0x1040);
        if x64 {
            assert_eq!(sp % 16, 8);
            assert_eq!(image.thread.context.reg(X86Reg::Rcx), base);
            assert_eq!(image.thread.context.reg(X86Reg::Rdx), 1);
            assert_ne!(image.thread.context.reg(X86Reg::R8), 0);
            let mut home = [0xff; 32];
            assert_eq!(image.memory.read_virt(sp + 8, &mut home), 32);
            assert_eq!(home, [0; 32]);
        } else {
            let mut args = [0; 12];
            assert_eq!(image.memory.read_virt(sp + 4, &mut args), 12);
            assert_eq!(&args[..4], &(base as u32).to_le_bytes());
            assert_eq!(&args[4..8], &1u32.to_le_bytes());
            assert_ne!(&args[8..12], &[0; 4]);
        }
    }
}

#[test]
fn executable_and_library_have_separate_aligned_tls_slots() {
    for x64 in [false, true] {
        let mut exe = import_fixture(x64, false);
        exe.resize(0x1200, 0);
        let section = 0x98 + if x64 { 240 } else { 224 };
        put32(&mut exe, section + 8, 0x1000);
        put32(&mut exe, section + 16, 0x1000);
        let tls = initialized_library_fixture(x64, 1, true);
        exe[0x600..0x694].copy_from_slice(&tls[0x600..0x694]);
        let base = if x64 { 0x140000000u64 } else { 0x400000 };
        let width = if x64 { 8 } else { 4 };
        for (offset, rva) in [
            (0x600, 0x1480),
            (0x600 + width, 0x1484),
            (0x600 + width * 2, 0x1490),
            (0x600 + width * 3, 0x1440),
            (0x640, 0x1080),
        ] {
            if x64 {
                put64(&mut exe, offset, base + rva);
            } else {
                put32(&mut exe, offset, (base + rva) as u32);
            }
        }
        let directory = 0x98 + if x64 { 112 } else { 96 } + 9 * 8;
        put32(&mut exe, directory, 0x1400);
        put32(&mut exe, directory + 4, (width * 4 + 8) as u32);
        // Executable TLS callback uses slot zero, separate from DLL slot one.
        let callback = initialized_library_fixture(x64, 0, true);
        exe[0x280..0x2a0].copy_from_slice(&callback[0x280..0x2a0]);
        let mut image = GuestImage::load_linked(&exe, &mut OneLibrary(tls)).unwrap();
        for _ in 0..160 {
            assert_eq!(image.run(1, &mut BasicServices), ImageRunResult::Yielded);
            if image.thread.context.rip == image.image_base + 0x1006 {
                break;
            }
        }
        assert_eq!(image.thread.context.reg(X86Reg::Rax), 42);
        let mut pointer = [0; 8];
        image.memory.read_virt(
            image.teb + if x64 { 0x58 } else { 0x2c },
            &mut pointer[..width],
        );
        let vector = u64::from_le_bytes(pointer);
        let mut addresses = Vec::new();
        for (slot, expected) in [(0, 41u32), (1, 42u32)] {
            pointer = [0; 8];
            image
                .memory
                .read_virt(vector + (slot * width) as u64, &mut pointer[..width]);
            let address = u64::from_le_bytes(pointer);
            assert_eq!(address % 8192, 0);
            addresses.push(address);
            let mut data = [0xff; 12];
            assert_eq!(image.memory.read_virt(address, &mut data), 12);
            assert_eq!(&data[..4], &expected.to_le_bytes());
            assert_eq!(&data[4..], &[0; 8]);
        }
        assert_ne!(addresses[0], addresses[1]);
    }
}

fn relocated_tls_library_fixture(x64:bool)->Vec<u8>{
    let mut file=initialized_library_fixture(x64,0,true);
    let base=if x64{0x140000000u64}else{0x400000};
    if x64{put64(&mut file,0x98+24,base)}else{put32(&mut file,0x98+28,base as u32)}
    let width=if x64{8}else{4};
    for (i,value) in [base+0x1480,base+0x1484,base+0x1490,base+0x1440].iter().enumerate(){
        if x64{put64(&mut file,0x600+i*width,*value)}else{put32(&mut file,0x600+i*width,*value as u32)}
    }
    if x64{put64(&mut file,0x640,base+0x1080)}else{put32(&mut file,0x640,(base+0x1080)as u32)}
    let dir=0x98+if x64{112}else{96}+5*8;
    put32(&mut file,dir,0x1500);put32(&mut file,dir+4,20);
    put32(&mut file,0x700,0x1000);put32(&mut file,0x704,20);
    for (i,offset) in [0x400,0x400+width,0x400+2*width,0x400+3*width,0x440].iter().enumerate(){
        put16(&mut file,0x708+i*2,((if x64{10}else{3})<<12)|(*offset as u16));
    }
    // Sixth record is an ABSOLUTE alignment slot.
    put16(&mut file,0x712,0);
    file
}

#[test]
fn dll_relocation_updates_absolute_tls_template_index_callback_and_init_before_import(){
    for x64 in [false,true]{
        let mut image=GuestImage::load_linked(&import_fixture(x64,false),&mut OneLibrary(relocated_tls_library_fixture(x64))).unwrap();
        let expected_base=if x64{0x2_0000_0000}else{0x4000_0000};
        assert_eq!(image.win32.modules.iter().find(|m|m.0=="sample.dll").unwrap().1,expected_base);
        for _ in 0..100 {assert_eq!(image.run(1,&mut BasicServices),ImageRunResult::Yielded);if image.thread.context.rip==image.image_base+0x1006{break}}
        assert_eq!(image.thread.context.rip,image.image_base+0x1006);
        assert_eq!(image.thread.context.reg(X86Reg::Rax),42,"rebased callbacks and static TLS must execute before exported Entry");
    }
}

#[test]
fn relocations_stripped_requires_the_preferred_base_for_static_and_dynamic_dlls() {
    for x64 in [false, true] {
        let executable = import_fixture(x64, false);
        let mut dll = relocated_tls_library_fixture(x64);
        dll[0x96] |= 1;
        assert!(matches!(
            GuestImage::load_linked(&executable, &mut OneLibrary(dll.clone())),
            Err(LinkError::AddressConflict { name }) if name == "sample.dll"
        ));
        let mut guest = GuestImage::load(&pe_fixture(x64, &[0xeb, 0xfe])).unwrap();
        let mut dynamic_dll = dll.clone();
        let tls_directory = 0x98 + if x64 { 112 } else { 96 } + 9 * 8;
        dynamic_dll[tls_directory..tls_directory + 8].fill(0);
        put32(&mut dynamic_dll, 0x98 + 16, 0);
        let modules = guest.win32.modules.clone();
        assert!(matches!(
            guest.load_library("sample.dll", &mut OneLibrary(dynamic_dll)),
            Err(LinkError::AddressConflict { name }) if name == "sample.dll"
        ));
        assert_eq!(guest.win32.modules, modules);
        let mut executable = executable;
        let preferred_base = if x64 { 0x140000000 } else { 0x400000 };
        if x64 {
            put64(&mut executable, 0x98 + 24, preferred_base + 0x10000);
        } else {
            put32(&mut executable, 0x98 + 28, preferred_base as u32 + 0x10000);
            put32(&mut executable, 0x202, preferred_base as u32 + 0x11180);
        }
        let guest = GuestImage::load_linked(&executable, &mut OneLibrary(dll)).unwrap();
        assert!(guest.win32.modules.iter().any(|module|
            module.0 == "sample.dll" && module.1 == preferred_base));
    }
}

#[test]
fn split_word_relocations_consume_highadj_addend_and_preserve_neighbors() {
    for x64 in [false, true] {
        let executable = import_fixture(x64, false);
        let mut dll = relocated_tls_library_fixture(x64);
        let dir = 0x98 + if x64 { 112 } else { 96 } + 5 * 8;
        put32(&mut dll, dir + 4, 26);
        put32(&mut dll, 0x704, 26);
        for (index, entry) in [0x14a0, 0x24a4, 0x44a8, 0x89ab].into_iter().enumerate() {
            put16(&mut dll, 0x712 + index * 2, entry);
        }
        for offset in [0x6a0, 0x6a4, 0x6a8] {
            put32(&mut dll, offset, 0xdead_fedc);
        }
        let mut guest = GuestImage::load_linked(&executable, &mut OneLibrary(dll.clone())).unwrap();
        let (base, preferred) = if x64 { (0x2_0000_0000u64, 0x1_4000_0000) }
            else { (0x4000_0000u64, 0x40_0000) };
        let high = 0xfedcu16.wrapping_add(((base - preferred) >> 16) as u16);
        for (offset, expected) in [(0x14a0, high), (0x14a4, 0xfedc), (0x14a8, high)] {
            let mut bytes = [0; 4];
            assert_eq!(guest.memory.read_virt(base + offset, &mut bytes), 4);
            assert_eq!(u32::from_le_bytes(bytes), 0xdead_0000 | u32::from(expected));
        }
        put32(&mut dll, dir + 4, 24);
        put32(&mut dll, 0x704, 24);
        assert!(matches!(
            GuestImage::load_linked(&executable, &mut OneLibrary(dll)),
            Err(LinkError::LibraryImage { error: LoadError::InvalidImage, .. })
        ));
    }
}

#[test]
fn malformed_relocation_blocks_targets_and_overlaps_are_rejected_before_publication(){
    for x64 in [false,true]{
        let executable=import_fixture(x64,false);
        for case in 0..8 {
            let mut dll=relocated_tls_library_fixture(x64);
            match case {
                0=>put32(&mut dll,0x704,7), // header shorter than relocation block minimum
                1=>put32(&mut dll,0x704,19), // odd-size record table
                2=>put32(&mut dll,0x704,22), // extends beyond directory
                3=>put32(&mut dll,0x700,0x1001), // unaligned relocation page
                4=>put16(&mut dll,0x708,0xf400), // unsupported relocation type
                5=>put32(&mut dll,0x700,0x2000), // target outside mapped image
                6=>{let entry=u16::from_le_bytes([dll[0x708],dll[0x709]]);put16(&mut dll,0x70a,entry)}, // duplicate
                7=>{let entry=u16::from_le_bytes([dll[0x708],dll[0x709]]);put16(&mut dll,0x70a,entry+1)}, // partially overlapping fixups
                _=>unreachable!()
            }
            assert!(matches!(GuestImage::load_linked(&executable,&mut OneLibrary(dll)),Err(LinkError::LibraryImage{error:LoadError::InvalidImage,..})),"relocation corruption {case} accepted (x64={x64})");
        }
        if !x64 {
            let mut dll=relocated_tls_library_fixture(false);put16(&mut dll,0x708,0xa400);
            assert!(matches!(GuestImage::load_linked(&executable,&mut OneLibrary(dll)),Err(LinkError::LibraryImage{error:LoadError::InvalidImage,..})),"PE32 accepted a 64-bit relocation");
        }
    }
}

// The executable owns the process address model; a DLL's LAA flag cannot
// enlarge it. Static and dynamic linking must agree with VirtualQuery.
#[test]
fn pe_loader_rejects_the_sp1_top_reserved_allocation_granule() {
    for (x64, laa, end) in [(false,false,0x7fff_0000u64),
        (false,true,0xffff_0000), (true,true,0x07ff_ffff_0000)] {
        let mut file = pe_fixture(x64, &[0xeb,0xfe]);
        if laa { file[0x96] |= 0x20; }
        if x64 { put64(&mut file,0x98+24,end); }
        else { put32(&mut file,0x98+28,end as u32); }
        assert!(matches!(GuestImage::load(&file),Err(LoadError::InvalidImage)),
            "image at reserved upper granule accepted: x64={x64}, laa={laa}");
        if x64 { put64(&mut file,0x98+24,end-0x10000); }
        else { put32(&mut file,0x98+28,(end-0x10000) as u32); }
        assert!(GuestImage::load(&file).is_ok(), "last usable granule rejected");
    }
}

fn boundary_library(base: u64, relocatable: bool) -> Vec<u8> {
    let mut file = library_fixture(false, None);
    put32(&mut file,0x98+28,base as u32);
    if relocatable {
        let dir = 0x98+96+5*8;
        put32(&mut file,dir,0x11c0); put32(&mut file,dir+4,8);
        put32(&mut file,0x3c0,0x1000); put32(&mut file,0x3c4,8);
    }
    file
}

#[test]
fn static_and_dynamic_dlls_obey_the_executable_address_limit() {
    for laa in [false,true] {
        for relocatable in [false,true] {
            let mut executable = import_fixture(false,false);
            if laa { executable[0x96] |= 0x20; }
            let dll = boundary_library(0x9000_0000,relocatable);
            let result = GuestImage::load_linked(&executable,&mut OneLibrary(dll.clone()));
            if laa || relocatable {
                let mut guest = result.unwrap();
                let expected = if laa {0x9000_0000} else {0x4000_0000};
                assert_eq!(guest.win32.modules.iter().find(|m|m.0=="sample.dll").unwrap().1,expected);
                assert_eq!(guest.run(100,&mut BasicServices),ImageRunResult::Exited(37));
            } else {
                assert!(matches!(result,Err(LinkError::AddressConflict{..})));
            }
            let mut guest = win32_address_model_image(false,laa);
            let before = guest.win32.modules.clone();
            let result = guest.load_library("sample.dll",&mut OneLibrary(dll));
            if laa || relocatable {
                assert_eq!(result.unwrap(),if laa {0x9000_0000} else {0x4000_0000});
            } else {
                assert!(matches!(result,Err(LinkError::AddressConflict{..})));
                assert_eq!(guest.win32.modules,before,"failed load published a module");
                let mut byte=[0];
                assert_eq!(guest.memory.read_virt(0x9000_0000,&mut byte),0);
            }
        }
    }
}
