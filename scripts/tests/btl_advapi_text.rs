// Expected flags were verified by executing supplied NT 6.1.7601 AMD64
// ntdll!RtlIsTextUnicode in Unicorn; calls here exercise both guest gateways.
#[test]
fn advapi_text_original_masks_short_inputs_and_endian_heuristics() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let base = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        for (bytes, mask, result, flags) in [
            (&b""[..], 0u32, 0, 5),
            (&b"a"[..], 0xffff_ffff, 0, 5),
            (&b"a\0"[..], 0, 0, 5),
            (&b"\0\0"[..], 0xffff_ffff, 0, 0x1101),
            (&b"\0\0"[..], 0xff, 1, 1),
            (&b"H\0e\0l\0l\0o\0"[..], 0xffff_ffff, 1, 0x1003),
            (&b"\0H\0e\0l\0l\0o"[..], 0xffff_ffff, 0, 0x1030),
            (&b"\xff\xfea\0"[..], 0xffff_ffff, 1, 8),
            (&b"\xfe\xff\0a"[..], 0xffff_ffff, 0, 0x1180),
            (&b"a\0b"[..], 0xffff_ffff, 0, 0x203),
            (&b"a\0b"[..], 0xff, 1, 3),
            (&b"\r\n\0\0"[..], 0xffff_ffff, 0, 0x100),
            (&b"\t\0 \0"[..], 0xffff_ffff, 1, 7),
            (&b"\0\t\0 "[..], 0xffff_ffff, 0, 0x1070),
        ] {
            assert!(image.memory.write_virt(base, bytes));
            assert!(image.memory.write_virt(base + 0x300, &mask.to_le_bytes()));
            assert_eq!(
                win32_value(
                    &mut image,
                    "advapi32.dll",
                    "IsTextUnicode",
                    &[base, bytes.len() as u64, base + 0x300]
                ),
                result
            );
            assert_eq!(win32_u32(&mut image, base + 0x300), flags);
            if mask == 0xffff_ffff {
                assert_eq!(
                    win32_value(
                        &mut image,
                        "advapi32.dll",
                        "IsTextUnicode",
                        &[base, bytes.len() as u64, 0]
                    ),
                    result
                );
            }
        }
    }
}

#[test]
fn advapi_text_preserves_last_error_checks_guest_pointers_and_bounds_large_sizes() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let base = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        assert_eq!(
            win32_value(&mut image, "kernel32.dll", "SetLastError", &[0xabcdef]),
            0
        );
        assert!(image
            .memory
            .write_virt(base + 0x300, &0xffff_ffffu32.to_le_bytes()));
        assert_eq!(
            win32_value(
                &mut image,
                "advapi32.dll",
                "IsTextUnicode",
                &[0xdeadbeef, 0, base + 0x300]
            ),
            0
        );
        assert_eq!(win32_u32(&mut image, base + 0x300), 5);
        assert_eq!(
            win32_value(&mut image, "kernel32.dll", "GetLastError", &[]),
            0xabcdef
        );
        assert!(image
            .memory
            .write_virt(base + 0x300, &0xffff_ffffu32.to_le_bytes()));
        assert_eq!(
            win32_value(
                &mut image,
                "advapi32.dll",
                "IsTextUnicode",
                &[0xdeadbeef, 512, base + 0x300]
            ),
            0
        );
        assert_eq!(win32_u32(&mut image, base + 0x300), 0xffff_ffff);
        assert_eq!(
            win32_value(&mut image, "kernel32.dll", "GetLastError", &[]),
            998
        );
        assert_eq!(
            win32_value(
                &mut image,
                "advapi32.dll",
                "IsTextUnicode",
                &[0, 0, 0xdeadbeef]
            ),
            0
        );
        assert_eq!(
            win32_value(&mut image, "kernel32.dll", "GetLastError", &[]),
            998
        );
        // The size bit pattern is a DWORD and sampling stops after 256 words.
        // A negative INT therefore samples 512 bytes and sets ODD_LENGTH.
        let bytes = vec![0u8; 512];
        assert!(image.memory.write_virt(base, &bytes));
        for size in [512, 514, 0xffff_ffff] {
            assert!(image
                .memory
                .write_virt(base + 0x300, &0xffff_ffffu32.to_le_bytes()));
            assert_eq!(
                win32_value(
                    &mut image,
                    "advapi32.dll",
                    "IsTextUnicode",
                    &[base, size, base + 0x300]
                ),
                0
            );
            assert_eq!(
                win32_u32(&mut image, base + 0x300),
                if size == 0xffff_ffff { 0x1301 } else { 0x1101 }
            );
        }
    }
}

#[test]
fn advapi_win64_narrows_formal_scalars_but_preserves_pointer_sized_handles() {
    let mut i = win32_image(true);
    let sp = i.thread.context.reg(X86Reg::Rsp) - 0x100;
    i.thread.context.set_reg(X86Reg::Rsp, sp);
    let p = sp - 0x1000;
    let dirty = 0xa5a5_a5a5_0000_0000;
    assert_eq!(
        win32_value(&mut i, "advapi32.dll", "OpenSCManagerW", &[0, 0, dirty | 1]),
        0x73000000
    );
    assert_eq!(
        win32_value(
            &mut i,
            "advapi32.dll",
            "CloseServiceHandle",
            &[dirty | 0x73000000]
        ),
        0
    );
    assert_eq!(win32_value(&mut i, "kernel32.dll", "GetLastError", &[]), 6);
    assert_eq!(
        win32_value(&mut i, "advapi32.dll", "CloseServiceHandle", &[0x73000000]),
        1
    );
    assert_eq!(
        win32_value(
            &mut i,
            "advapi32.dll",
            "InitializeAcl",
            &[p, dirty | 64, dirty | 2]
        ),
        1
    );
    assert_eq!(win32_value(&mut i, "advapi32.dll", "IsValidAcl", &[p]), 1);
    assert_eq!(
        win32_value(
            &mut i,
            "advapi32.dll",
            "InitializeSecurityDescriptor",
            &[p + 0x100, dirty | 1]
        ),
        1
    );
    assert_eq!(
        win32_value(
            &mut i,
            "advapi32.dll",
            "SetSecurityDescriptorControl",
            &[p + 0x100, dirty | 0xffff00001000, dirty | 0xffff00001000]
        ),
        1
    );
    assert_eq!(
        win32_value(
            &mut i,
            "advapi32.dll",
            "CryptAcquireContextW",
            &[p + 0x200, 0, 0, dirty | 24, dirty | 0xf0000000]
        ),
        1
    );
    let mut b = [0; 8];
    assert_eq!(i.memory.read_virt(p + 0x200, &mut b), 8);
    let h = u64::from_le_bytes(b);
    assert_eq!(
        win32_value(
            &mut i,
            "advapi32.dll",
            "CryptCreateHash",
            &[h, dirty | 0x800c, 0, dirty, p + 0x208]
        ),
        1
    );
    assert_eq!(
        win32_value(
            &mut i,
            "advapi32.dll",
            "CryptCreateHash",
            &[dirty | h, 0x800c, 0, 0, p + 0x210]
        ),
        0
    );
}
