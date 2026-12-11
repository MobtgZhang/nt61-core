// Exercise COMDLG32 and COMCTL32 through their shipping guest gateway in both ABIs.
#[test]
fn common_dialog_structures_errors_and_outputs_are_checked_in_both_abis() {
    for x64 in [false, true] {
        for wide in [false, true] {
            let mut image = win32_image(x64);
            let base = image.thread.context.reg(X86Reg::Rsp) - 0x1800;
            let suffix = if wide { 'W' } else { 'A' };
            for (stem, size) in [
                ("GetOpenFileName", if x64 { 152 } else { 88 }),
                ("GetSaveFileName", if x64 { 152 } else { 88 }),
                ("ChooseFont", if x64 { 104 } else { 60 }),
                ("ChooseColor", if x64 { 72 } else { 36 }),
                ("PrintDlg", if x64 { 120 } else { 66 }),
                ("PageSetupDlg", if x64 { 128 } else { 84 }),
            ] {
                let name = format!("{stem}{suffix}");
                assert_eq!(win32_value(&mut image, "comdlg32.dll", &name, &[0]), 0);
                assert_eq!(win32_value(&mut image, "comdlg32.dll", "CommDlgExtendedError", &[]), 2);
                let mut structure = vec![0u8; size];
                structure[..4].copy_from_slice(&4u32.to_le_bytes());
                assert!(image.memory.write_virt(base, &structure));
                assert_eq!(win32_value(&mut image, "comdlg32.dll", &name, &[base]), 0);
                assert_eq!(win32_value(&mut image, "comdlg32.dll", "CommDlgExtendedError", &[]), 1);
                structure[..4].copy_from_slice(&(size as u32).to_le_bytes());
                let pointer = base + 0x400;
                let pointer_offset = if stem.starts_with("Get") { if x64 { 48 } else { 28 } }
                    else if stem == "ChooseFont" { if x64 { 24 } else { 12 } }
                    else if stem == "ChooseColor" { if x64 { 32 } else { 16 } }
                    else { 0 };
                if pointer_offset != 0 {
                    let width = if x64 { 8 } else { 4 };
                    structure[pointer_offset..pointer_offset+width].copy_from_slice(&pointer.to_le_bytes()[..width]);
                }
                if stem.starts_with("Get") {
                    let count = if x64 { 56 } else { 32 };
                    structure[count..count+4].copy_from_slice(&128u32.to_le_bytes());
                }
                assert!(image.memory.write_virt(pointer, &[0x55; 256]));
                assert!(image.memory.write_virt(base, &structure));
                assert_eq!(win32_value(&mut image, "comdlg32.dll", &name, &[base]), 0);
                assert_eq!(win32_value(&mut image, "comdlg32.dll", "CommDlgExtendedError", &[]), if stem=="PrintDlg"{0x1008}else if stem.starts_with("Get"){2}else{0xffff});
                let mut output = [0; 256];
                assert_eq!(image.memory.read_virt(pointer, &mut output), output.len());
                assert_eq!(output, [0x55; 256], "failed dialog cannot overwrite caller data");
                if stem == "PrintDlg" || stem == "PageSetupDlg" {
                    let flags = if stem == "PrintDlg" { if x64 { 40 } else { 20 } }
                        else { if x64 { 32 } else { 16 } };
                    structure[flags..flags+4].copy_from_slice(&0x400u32.to_le_bytes());
                    assert!(image.memory.write_virt(base, &structure));
                    assert_eq!(win32_value(&mut image, "comdlg32.dll", &name, &[base]), 0);
                    assert_eq!(win32_value(&mut image, "comdlg32.dll", "CommDlgExtendedError", &[]), 0x1008);
                }
            }
            let mut unrelated = win32_image(x64);
            assert_eq!(win32_value(&mut unrelated, "comdlg32.dll", "CommDlgExtendedError", &[]), 0);
        }
    }
}

#[test]
fn common_dialog_file_titles_count_characters_and_preserve_short_buffers() {
    for x64 in [false, true] {
        for wide in [false, true] {
            let mut image = win32_image(x64);
            let base = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
            let path = "C:\\Documents\\notes.txt";
            let bytes = if wide { path.encode_utf16().chain(Some(0)).flat_map(u16::to_le_bytes).collect::<Vec<_>>() }
                else { path.bytes().chain(Some(0)).collect::<Vec<_>>() };
            assert!(image.memory.write_virt(base, &bytes));
            let api = if wide { "GetFileTitleW" } else { "GetFileTitleA" };
            assert!(image.memory.write_virt(base + 0x100, &[0x55; 32]));
            assert_eq!(win32_value(&mut image, "comdlg32.dll", api, &[base, base + 0x100, 2]), 10);
            assert_eq!(win32_u32(&mut image, base + 0x100), 0x55555555);
            assert_eq!(win32_value(&mut image, "comdlg32.dll", api, &[base, base + 0x100, 10]), 0);
            let expected = if wide { "notes.txt".encode_utf16().chain(Some(0)).flat_map(u16::to_le_bytes).collect::<Vec<_>>() }
                else { b"notes.txt\0".to_vec() };
            let mut actual = vec![0; expected.len()];
            assert_eq!(image.memory.read_virt(base + 0x100, &mut actual), actual.len());
            assert_eq!(actual, expected);
        }
    }
}

#[test]
fn common_controls_metadata_and_image_list_lifetime_are_process_private() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let base = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        assert!(image.memory.write_virt(base, &32u32.to_le_bytes()));
        assert_eq!(win32_value(&mut image, "comctl32.dll", "DllGetVersion", &[base]), 0);
        assert_eq!(win32_u32(&mut image, base + 4), 6);
        assert_eq!(win32_u32(&mut image, base + 8), 10);
        assert_eq!(win32_value(&mut image, "comctl32.dll", "InitMUILanguage", &[0x409]), 0);
        assert_eq!(win32_value(&mut image, "comctl32.dll", "GetMUILanguage", &[]), 0x409);
        assert_eq!(win32_value(&mut image, "comctl32.dll", "ImageList_Create", &[0, 16, 1, 4, 4]), 0);
        let list = win32_value(&mut image, "comctl32.dll", "ImageList_Create", &[16, 24, 1, 4, 4]);
        assert_ne!(list, 0);
        assert_eq!(win32_value(&mut image, "comctl32.dll", "ImageList_GetImageCount", &[list]), 0);
        assert_eq!(win32_value(&mut image, "comctl32.dll", "ImageList_SetImageCount", &[list, 3]), 1);
        assert_eq!(win32_value(&mut image, "comctl32.dll", "ImageList_GetImageCount", &[list]), 3);
        assert_eq!(win32_value(&mut image, "comctl32.dll", "ImageList_Remove", &[list, 1]), 1);
        assert_eq!(win32_value(&mut image, "comctl32.dll", "ImageList_GetImageCount", &[list]), 2);
        assert_eq!(win32_value(&mut image, "comctl32.dll", "ImageList_GetIconSize", &[list, base, base + 4]), 1);
        assert_eq!(win32_u32(&mut image, base), 16);
        assert_eq!(win32_u32(&mut image, base + 4), 24);
        assert_eq!(win32_value(&mut image, "comctl32.dll", "ImageList_Destroy", &[list]), 1);
        assert_eq!(win32_value(&mut image, "comctl32.dll", "ImageList_Destroy", &[list]), 0);
        assert_eq!(win32_value(&mut image, "comctl32.dll", "ImageList_GetImageCount", &[list]), 0);
    }
}
