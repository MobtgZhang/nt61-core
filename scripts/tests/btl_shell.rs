#[test]
fn command_line_to_argv_returns_localfree_owned_wide_arguments() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        image.set_process_parameters(r"C:\tests\app.exe", "app.exe", r"C:\tests").unwrap();
        let input = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let count = input + 512;
        let width = if x64 { 8 } else { 4 };
        for (line, expected) in [
            (r#""C:\Program Files\Chrome\setup.exe" --name="中文 value" """#, vec![r"C:\Program Files\Chrome\setup.exe", "--name=中文 value", ""]),
            (r#"  "a b" a\"b "c""#, vec!["", "a b", "a\"b", "c"]),
            (r#"app "a\\" b"#, vec!["app", "a\\", "b"]),
            ("", vec![r"C:\tests\app.exe"]),
        ] {
            let bytes: Vec<_> = line.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
            assert!(image.memory.write_virt(input, &bytes));
            win32_value(&mut image, "kernel32.dll", "SetLastError", &[1234]);
            let argv = win32_value(&mut image, "shell32.dll", "CommandLineToArgvW", &[input, count]);
            assert_ne!(argv, 0);
            assert_eq!(win32_u32(&mut image, count) as usize, expected.len());
            for (index, argument) in expected.iter().chain([&""]).enumerate() {
                let mut pointer = [0; 8];
                assert_eq!(image.memory.read_virt(argv + (index * width) as u64, &mut pointer[..width]), width);
                let pointer = u64::from_le_bytes(pointer);
                if index == expected.len() {
                    assert_eq!(pointer, 0);
                } else {
                    let expected: Vec<_> = argument.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
                    let mut actual = vec![0; expected.len()];
                    assert_eq!(image.memory.read_virt(pointer, &mut actual), actual.len());
                    assert_eq!(actual, expected);
                }
            }
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1234);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "LocalFree", &[argv]), 0);
        }
        assert_eq!(win32_value(&mut image, "shell32.dll", "CommandLineToArgvW", &[input, 0]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 87);
    }
}

#[test]
fn known_folder_paths_return_owned_utf16_and_preserve_last_error_for_both_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        image.set_process_parameters("C:\\tests\\app.exe", "app.exe", "C:\\tests").unwrap();
        let p = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let width = if x64 { 8 } else { 4 };
        // FOLDERID_RoamingAppData, stored using Windows GUID byte order.
        image.memory.write_virt(p, &[0xdb,0x85,0xb6,0x3e,0xf9,0x65,0xf6,0x4c,0xa0,0x3a,0xe3,0xef,0x65,0x72,0x9f,0x3d]);
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[1234]);
        assert_eq!(win32_value(&mut image, "shell32.dll", "SHGetKnownFolderPath", &[p,0x4000,0,p+32]), 0);
        let mut pointer = [0; 8];
        image.memory.read_virt(p+32, &mut pointer[..width]);
        let allocated = u64::from_le_bytes(pointer);
        let expected: Vec<u8> = "C:\\Users\\Administrator\\AppData\\Roaming\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut actual = vec![0; expected.len()];
        assert_eq!(image.memory.read_virt(allocated, &mut actual), actual.len());
        assert_eq!(actual, expected);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1234);
        win32_value(&mut image, "ole32.dll", "CoTaskMemFree", &[allocated]);
        assert_eq!(image.memory.read_virt(allocated, &mut [0;2]), 0);
        image.memory.write_virt(p, &[0;16]);
        image.memory.write_virt(p+32, &[0xff;8]);
        assert_eq!(win32_value(&mut image, "shell32.dll", "SHGetKnownFolderPath", &[p,0,0,p+32]), 0x80070057);
        assert_eq!(win32_u32(&mut image, p+32), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1234);
    }
}

#[test]
fn automation_variant_clear_releases_owned_bstr_but_not_byref_values() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let variant = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let width = if x64 { 8 } else { 4 };
        assert!(image.memory.write_virt(variant, &[0xa5; 24]));
        win32_value(&mut image, "oleaut32.dll", "VariantInit", &[variant]);
        assert_eq!(win32_u32(&mut image, variant) & 0xffff, 0);
        assert_eq!(win32_value(&mut image, "oleaut32.dll", "VariantClear", &[variant]), 0);
        let bstr = win32_value(&mut image, "oleaut32.dll", "SysAllocStringLen", &[0, 3]);
        assert_ne!(bstr, 0);
        assert!(image.memory.write_virt(variant + 8, &bstr.to_le_bytes()[..width]));
        for kind in [0x4008u16, 8] {
            assert!(image.memory.write_virt(variant, &kind.to_le_bytes()));
            assert_eq!(win32_value(&mut image, "oleaut32.dll", "VariantClear", &[variant]), 0);
            assert_eq!(win32_u32(&mut image, variant) & 0xffff, 0);
            assert_eq!(image.memory.read_virt(bstr, &mut [0; 2]), if kind == 8 { 0 } else { 2 });
        }
        assert!(image.memory.write_virt(variant, &0xffffu16.to_le_bytes()));
        assert_eq!(win32_value(&mut image, "oleaut32.dll", "VariantClear", &[variant]), 0x80020008);
        assert_eq!(win32_u32(&mut image, variant) & 0xffff, 0xffff);
    }
}

#[test]
fn ole_initialization_keeps_balanced_sta_and_com_references() {
    const NOT_INITIALIZED: u64 = 0x800401f0;
    const CHANGED_MODE: u64 = 0x80010106;
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let pointer = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let mut call = |name, args: &[u64]| win32_value(&mut image, "ole32.dll", name, args);
        assert_eq!(call("CoGetContextToken", &[pointer]), NOT_INITIALIZED);
        assert_eq!(call("OleInitialize", &[0]), 0);
        assert_eq!(call("OleInitialize", &[0]), 1);
        assert_eq!(call("CoInitializeEx", &[0, 0]), CHANGED_MODE);
        call("OleUninitialize", &[]);
        assert_eq!(call("CoGetContextToken", &[pointer]), 0);
        call("OleUninitialize", &[]);
        assert_eq!(call("CoGetContextToken", &[pointer]), NOT_INITIALIZED);

        assert_eq!(call("CoInitializeEx", &[0, 0]), 0);
        assert_eq!(call("OleInitialize", &[0]), CHANGED_MODE);
        call("CoUninitialize", &[]);
        assert_eq!(call("CoGetContextToken", &[pointer]), NOT_INITIALIZED);

        assert_eq!(call("CoInitializeEx", &[0, 2]), 0);
        assert_eq!(call("OleInitialize", &[0]), 0);
        call("OleUninitialize", &[]);
        assert_eq!(call("CoGetContextToken", &[pointer]), 0);
        call("CoUninitialize", &[]);
        assert_eq!(call("CoGetContextToken", &[pointer]), NOT_INITIALIZED);
    }
}

#[test]
fn iid_from_string_preserves_sp1_status_output_and_last_error() {
    const INVALID_ARG: u64 = 0x80070057;
    const INVALID_IID: u64 = 0x800401f4;
    let canonical = "{00112233-4455-6677-8899-aAbBcCdDeEfF}";
    let expected = [0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let input = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let output = input + 128;
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x12345678]);
        for (text, status, prefix) in [
            (Some(canonical), 0, 16),
            (None, 0, 16),
            (Some("00112233-4455-6677-8899-aAbBcCdDeEfF"), INVALID_ARG, 0),
            (Some("{00112233-4455-6677-8899-aAbBcCdDeEfF} "), INVALID_ARG, 0),
            (Some("[00112233-4455-6677-8899-aAbBcCdDeEfF}"), INVALID_IID, 0),
            (Some("{00112233-4455-6677-8899-aAbBcCdDeEfF]"), INVALID_IID, 16),
            (Some("{00112233-4455-6677-8899-aAbBcCdDeEgF}"), INVALID_IID, 15),
            (Some("{00112233-4455+6677-8899-aAbBcCdDeEfF}"), INVALID_IID, 4),
        ] {
            if let Some(text) = text {
                let utf16: Vec<u8> = text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
                assert!(image.memory.write_virt(input, &utf16));
            }
            assert!(image.memory.write_virt(output, &[0x5a; 17]));
            let source = if text.is_some() { input } else { 0 };
            assert_eq!(win32_value(&mut image, "ole32.dll", "IIDFromString", &[source, output]), status);
            let mut actual = [0; 17];
            assert_eq!(image.memory.read_virt(output, &mut actual), actual.len());
            let mut result = [0x5a; 17];
            let bytes = if text.is_some() { expected } else { [0; 16] };
            result[..prefix].copy_from_slice(&bytes[..prefix]);
            assert_eq!(actual, result, "{text:?}");
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x12345678);
        }
        assert_eq!(win32_value(&mut image, "ole32.dll", "IIDFromString", &[input, 0]), INVALID_ARG);
    }
}

#[test]
fn nsis_plugin_imports_support_guid_round_trip_and_global_size() {
    for x64 in [false, true] {
        let mut image = registry_image(x64);
        let input = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let guid = input + 128;
        let output = input + 256;
        let text = "{00112233-4455-6677-8899-AABBCCDDEEFF}";
        registry_text(&mut image, input, text, true);
        assert_eq!(win32_value(&mut image, "ole32.dll", "CLSIDFromString", &[input, guid]), 0);
        assert!(image.memory.write_virt(output, &[0x5a; 80]));
        assert_eq!(win32_value(&mut image, "ole32.dll", "StringFromGUID2", &[guid, output, 38]), 0);
        assert_eq!(win32_u32(&mut image, output), 0x5a5a5a5a);
        assert_eq!(win32_value(&mut image, "ole32.dll", "StringFromGUID2", &[guid, output, 39]), 39);
        let expected: Vec<u8> = text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
        let mut actual = [0; 80];
        assert_eq!(image.memory.read_virt(output, &mut actual), actual.len());
        assert_eq!(&actual[..78], expected);
        assert_eq!(&actual[78..], &[0x5a; 2]);

        registry_text(&mut image, input, "Nt61.Test\\CLSID", true);
        let key = registry_create(&mut image, 0x8000_0000, input, input + 512, 0xf003f, true);
        assert_eq!(registry_call(&mut image, "RegSetValueExW", &[key, 0, 0, 1, output, 78]), 0);
        registry_text(&mut image, input, "nt61.test", true);
        assert_eq!(win32_value(&mut image, "ole32.dll", "CLSIDFromString", &[input, guid]), 0);
        assert_eq!(win32_u32(&mut image, guid), 0x00112233);

        let block = win32_value(&mut image, "kernel32.dll", "GlobalAlloc", &[0x42, 37]);
        assert_ne!(block, 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GlobalSize", &[block]), 37);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GlobalFree", &[block]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GlobalSize", &[block]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 6);
    }
}

#[test]
fn sp1_shell_and_automation_use_checked_utf16_and_distinct_allocators() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        image.set_process_parameters("C:\\tests\\app.exe", "app.exe", "C:\\tests").unwrap();
        let pointer = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let output = pointer + 64;
        let width = if x64 { 8 } else { 4 };
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[1234]);
        assert_eq!(win32_value(&mut image, "ole32.dll", "CoInitialize", &[0]), 0);
        assert_eq!(win32_value(&mut image, "ole32.dll", "CoInitializeEx", &[0, 0]), 0x80010106);
        assert_eq!(win32_value(&mut image, "ole32.dll", "CoInitialize", &[0]), 1);
        win32_value(&mut image, "ole32.dll", "CoUninitialize", &[]);
        win32_value(&mut image, "ole32.dll", "CoUninitialize", &[]);
        for (path, file_spec) in [("文档.txt", 1), ("C:文档.txt", 0), ("dir\\文档.txt", 0)] {
            let bytes: Vec<_> = path.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
            assert!(image.memory.write_virt(pointer, &bytes));
            assert_eq!(win32_value(&mut image, "shlwapi.dll", "PathIsFileSpecW", &[pointer]), file_spec);
        }
        let units = [0x34, 0xd8, 0, 0];
        assert!(image.memory.write_virt(pointer, &units));
        let bstr = win32_value(&mut image, "oleaut32.dll", "SysAllocString", &[pointer]);
        assert_ne!(bstr, 0);
        assert_eq!(win32_u32(&mut image, bstr - 4), 2);
        assert_eq!(win32_u32(&mut image, bstr), u32::from_le_bytes(units));
        assert!(image.memory.write_virt(pointer, &[0x34, 0xd8, 0, 0, b'Z', 0]));
        let counted = win32_value(&mut image, "oleaut32.dll", "SysAllocStringLen", &[pointer, 3]);
        assert_ne!(counted, 0);
        assert_eq!(win32_u32(&mut image, counted - 4), 6);
        assert_eq!(win32_u32(&mut image, counted), u32::from_le_bytes(units));
        assert_eq!(win32_u32(&mut image, counted + 4), u32::from(b'Z'));
        assert_eq!(win32_value(&mut image, "oleaut32.dll", "SysStringLen", &[counted]), 3);
        assert_eq!(win32_value(&mut image, "oleaut32.dll", "SysStringLen", &[0]), 0);
        assert_eq!(win32_value(&mut image, "oleaut32.dll", "SysAllocStringLen", &[0, u32::MAX.into()]), 0);
        let uninitialized = win32_value(&mut image, "oleaut32.dll", "SysAllocStringLen", &[0, 4]);
        assert_ne!(uninitialized, 0);
        assert_eq!(win32_u32(&mut image, uninitialized - 4), 8);
        assert_eq!(win32_u32(&mut image, uninitialized + 8) & 0xffff, 0);
        win32_value(&mut image, "oleaut32.dll", "SysFreeString", &[uninitialized]);
        win32_value(&mut image, "oleaut32.dll", "SysFreeString", &[counted]);
        assert_eq!(win32_value(&mut image, "shlwapi.dll", "SHStrDupW", &[pointer, output]), 0);
        let mut address = [0; 8];
        assert_eq!(image.memory.read_virt(output, &mut address[..width]), width);
        let duplicate = u64::from_le_bytes(address);
        assert_ne!(duplicate, bstr);
        assert_eq!(win32_u32(&mut image, duplicate), u32::from_le_bytes(units));
        win32_value(&mut image, "oleaut32.dll", "SysFreeString", &[bstr]);
        win32_value(&mut image, "ole32.dll", "CoTaskMemFree", &[duplicate]);
        assert_eq!(image.memory.read_virt(bstr, &mut [0; 2]), 0);
        assert_eq!(image.memory.read_virt(duplicate, &mut [0; 2]), 0);
        assert_eq!(win32_value(&mut image, "shell32.dll", "SHGetFolderPathW", &[0, 0x4028, 0, 0, output]), 0);
        let expected: Vec<_> = "C:\\Users\\Administrator".encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
        let mut actual = vec![0; expected.len()];
        assert_eq!(image.memory.read_virt(output, &mut actual), expected.len());
        assert_eq!(actual, expected);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1234);
    }
}

#[test]
fn task_allocator_realloc_preserves_data_and_ownership_on_failure() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[1234]);
        let p = win32_value(&mut image, "ole32.dll", "CoTaskMemAlloc", &[16]);
        assert_ne!(p,0);
        image.memory.write_virt(p,b"test-task-memory");
        let q = win32_value(&mut image, "ole32.dll", "CoTaskMemRealloc", &[p,64]);
        assert_ne!(q,0);
        let mut data=[0;16]; image.memory.read_virt(q,&mut data);
        assert_eq!(&data,b"test-task-memory");
        assert_eq!(win32_value(&mut image, "ole32.dll", "CoTaskMemRealloc", &[q, u64::MAX]),0);
        assert_eq!(image.memory.read_virt(q,&mut data),16);
        assert_eq!(win32_value(&mut image, "ole32.dll", "CoTaskMemRealloc", &[q,0]),0);
        assert_eq!(image.memory.read_virt(q,&mut data),0);
        win32_value(&mut image, "ole32.dll", "CoTaskMemFree", &[0]);
        assert_ne!(win32_value(&mut image, "ole32.dll", "CoTaskMemAlloc", &[0]),0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]),1234);
    }
}

struct FolderServices {
    paths: Vec<(GuestAbi, String)>,
    status: Result<(), u32>,
}

impl GuestServices for FolderServices {
    fn directory_entries(&mut self, abi: GuestAbi, path: &str) -> Result<Vec<DirectoryEntry>, u32> {
        self.paths.push((abi, path.into()));
        self.status.map(|()| Vec::new())
    }
    fn call(&mut self, abi: GuestAbi, service: Service, args: &[u64], memory: &mut dyn GuestMemory) -> ServiceResult {
        BasicServices.call(abi, service, args, memory)
    }
}

#[test]
fn known_folder_default_flags_verify_guest_directories_and_propagate_backend_errors() {
    let folders = [
        ([0xdb,0x85,0xb6,0x3e,0xf9,0x65,0xf6,0x4c,0xa0,0x3a,0xe3,0xef,0x65,0x72,0x9f,0x3d], "C:\\Users\\Administrator\\AppData\\Roaming"),
        ([0x85,0x27,0xb3,0xf1,0xba,0x6f,0xcf,0x4f,0x9d,0x55,0x7b,0x8e,0x7f,0x15,0x70,0x91], "C:\\Users\\Administrator\\AppData\\Local"),
        ([0x8f,0x85,0x6c,0x5e,0x22,0x0e,0x60,0x47,0x9a,0xfe,0xea,0x33,0x17,0xb6,0x71,0x73], "C:\\Users\\Administrator"),
    ];
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        image.set_process_parameters("C:\\tests\\app.exe", "app.exe", "C:\\tests").unwrap();
        let p = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let width = if x64 { 8 } else { 4 };
        let abi = if x64 { GuestAbi::X86_64 } else { GuestAbi::X86_32 };
        let mut services = FolderServices { paths: Vec::new(), status: Ok(()) };
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);
        for (guid, expected) in folders {
            assert!(image.memory.write_virt(p, &guid));
            assert_eq!(win32_call_with_services(&mut image, "shell32.dll", "SHGetKnownFolderPath", &[p, 0, 0, p+32], &mut services), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), 0);
            assert_eq!(services.paths.last(), Some(&(abi, expected.into())));
            let mut pointer = [0;8];
            assert_eq!(image.memory.read_virt(p+32, &mut pointer[..width]), width);
            win32_value(&mut image, "ole32.dll", "CoTaskMemFree", &[u64::from_le_bytes(pointer)]);
        }
        for (status, expected) in [(0xc0000022, 0x80070005), (0xc0000034, 0x80070002), (0xc0000002, 0x80070078)] {
            services.status = Err(status);
            assert!(image.memory.write_virt(p+32, &[0xff;8]));
            assert_eq!(win32_call_with_services(&mut image, "shell32.dll", "SHGetKnownFolderPath", &[p, 0, 0, p+32], &mut services), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), expected);
            assert_eq!(win32_u32(&mut image, p+32), 0);
        }
        let verified = services.paths.len();
        for (flags, token, expected) in [(0x4000, 0, 0), (0x8000, 0, 0x80004001), (0, 1, 0x80004001)] {
            assert_eq!(win32_call_with_services(&mut image, "shell32.dll", "SHGetKnownFolderPath", &[p, flags, token, p+32], &mut services), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), expected);
        }
        assert_eq!(services.paths.len(), verified);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x1234);
    }
}

#[test]
fn special_folder_pidls_follow_observed_sp1_results_for_both_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        image.set_process_parameters("C:\\tests\\app.exe", "app.exe", "C:\\tests").unwrap();
        let scratch = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let path_output = scratch + 32;
        let width = if x64 { 8 } else { 4 };
        let abi = if x64 { GuestAbi::X86_64 } else { GuestAbi::X86_32 };
        let program_files = if x64 { "C:\\Program Files" } else { "C:\\Program Files (x86)" };
        let mut services = FolderServices { paths: Vec::new(), status: Ok(()) };
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);

        for (folder, expected_path) in [
            (0x00, Some("C:\\Users\\Administrator\\Desktop")),
            (0x11, None),
            (0x26, Some(program_files)),
            (0x8026, Some(program_files)),
        ] {
            assert!(image.memory.write_virt(scratch, &[0xff; 8]));
            assert_eq!(win32_call_with_services(&mut image, "shell32.dll", "SHGetSpecialFolderLocation",
                &[0, folder, scratch], &mut services), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), 0);
            let mut pointer = [0; 8];
            assert_eq!(image.memory.read_virt(scratch, &mut pointer[..width]), width);
            let pidl = u64::from_le_bytes(pointer);
            assert_ne!(pidl, 0);
            let mut item_size = [0; 2];
            assert_eq!(image.memory.read_virt(pidl, &mut item_size), item_size.len());
            assert_eq!(item_size == [0, 0], folder == 0x00);
            assert!(image.memory.write_virt(path_output, &[0xff; 2]));
            assert_eq!(win32_value(&mut image, "shell32.dll", "SHGetPathFromIDListW", &[pidl, path_output]),
                u64::from(expected_path.is_some()));
            let expected: Vec<u8> = expected_path.unwrap_or_default().encode_utf16().chain([0])
                .flat_map(u16::to_le_bytes).collect();
            let mut actual = vec![0; expected.len()];
            assert_eq!(image.memory.read_virt(path_output, &mut actual), actual.len());
            assert_eq!(actual, expected);
            win32_value(&mut image, "ole32.dll", "CoTaskMemFree", &[pidl]);
            assert_eq!(image.memory.read_virt(pidl, &mut item_size), 0);
        }
        assert_eq!(services.paths, vec![(abi, program_files.into()), (abi, program_files.into())]);

        for (folder, expected) in [(0xff, 0x80070057), (0x26, 0x80070003), (0x8026, 0x80004001)] {
            services.status = Err(0xc000003a);
            assert!(image.memory.write_virt(scratch, &[0xff; 8]));
            assert_eq!(win32_call_with_services(&mut image, "shell32.dll", "SHGetSpecialFolderLocation",
                &[0, folder, scratch], &mut services), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), expected);
            let mut pointer = [0xff; 8];
            assert_eq!(image.memory.read_virt(scratch, &mut pointer[..width]), width);
            assert_eq!(&pointer[..width], &vec![0; width]);
        }

        for malformed in [[0xff, 0xff, 0, 0], [8, 0, 0, 0], [3, 0, 0, 0]] {
            assert!(image.memory.write_virt(scratch, &malformed));
            assert!(image.memory.write_virt(path_output, &[0xff; 2]));
            assert_eq!(win32_value(&mut image, "shell32.dll", "SHGetPathFromIDListW", &[scratch, path_output]), 0);
            let mut first_unit = [0xff; 2];
            assert_eq!(image.memory.read_virt(path_output, &mut first_unit), first_unit.len());
            assert_eq!(first_unit, [0, 0]);
        }
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x1234);
    }
}

#[test]
fn shell_file_copy_uses_both_abis_and_checked_open_file_io() {
    use arch::common::btl::io::{IoHost, IoServices, OpenedFile};

    struct CopyHost {
        source: Vec<u8>,
        destination: Option<Vec<u8>>,
        opens: usize,
        commits: usize,
        closed: Vec<u64>,
        share_denied: bool,
        read_error: bool,
    }

    impl IoHost for CopyHost {
        fn file_attributes(&mut self, path: &str) -> Result<u32, u32> {
            match path {
                "C:\\tests\\source.txt" => Ok(0x20),
                "C:\\tests\\destination.txt" if self.destination.is_some() => Ok(0x20),
                _ => Err(0xc0000034),
            }
        }

        fn open_file_with_access(&mut self, path: &str, disposition: u32, options: u32, desired: u32, share: u32) -> Result<OpenedFile, u32> {
            assert_eq!(path, "C:\\tests\\source.txt");
            assert_eq!((disposition, options, desired, share), (1, 0x60, 1, 1));
            self.opens += 1;
            Ok(OpenedFile { information: 1, directory: false, identity: Some(10), granted: desired, share: None })
        }

        fn copy_open_file(&mut self, source: arch::common::btl::io::FileLockKey, path: &str, overwrite: bool) -> Result<(), u32> {
            assert_eq!(source.record, 10);
            assert_eq!(path, "C:\\tests\\destination.txt");
            if self.read_error { return Err(0xc0000185); }
            self.commits += 1;
            if self.share_denied { return Err(0xc0000043); }
            if !overwrite && self.destination.is_some() { return Err(0xc0000035); }
            self.destination = Some(self.source.clone());
            Ok(())
        }

        fn close_tracked_file(&mut self, record: u64) { self.closed.push(record); }
        fn open_read(&mut self, _path: &str) -> Result<(), u32> { unreachable!() }
        fn read_at(&mut self, _path: &str, _offset: u64, _length: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _bytes: &[u8]) -> Result<(), u32> { unreachable!() }
    }

    for x64 in [false, true] {
        let mut image = win32_image(x64);
        image.set_process_parameters("C:\\tests\\app.exe", "app.exe", "C:\\tests").unwrap();
        let operation = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let source = operation + 128;
        let destination = operation + 384;
        let (width, source_offset, flags_offset, aborted_offset, length) = if x64 {
            (8, 16, 32, 36, 56)
        } else {
            (4, 8, 16, 18, 30)
        };
        let mut services = IoServices::new(CopyHost {
            source: (0..70013).map(|index| (index % 251) as u8).collect(),
            destination: None,
            opens: 0,
            commits: 0,
            closed: Vec::new(),
            share_denied: false,
            read_error: false,
        });
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);
        for (function, flags, from, to, expected) in [
            (2u32, 0x0614u16, "source.txt", "destination.txt", 0),
            (2, 0x0614, "source.txt", "destination.txt", 0),
            (2, 0x0604, "source.txt", "destination.txt", 183),
            (2, 0x0614, "source.txt", "source.txt", 0x71),
            (2, 0x0614, "missing.txt", "destination.txt", 2),
            (3, 0x0614, "source.txt", "destination.txt", 120),
            (2, 0x0615, "source.txt", "destination.txt", 120),
            (2, 0x0614, "source.txt", "destination.txt", 32),
            (2, 0x0614, "source.txt", "destination.txt", 1117),
        ] {
            services.host.share_denied = expected == 32;
            services.host.read_error = expected == 1117;
            for (path, address) in [(from, source), (to, destination)] {
                let bytes: Vec<_> = path.encode_utf16().chain([0, 0]).flat_map(u16::to_le_bytes).collect();
                assert!(image.memory.write_virt(address, &bytes));
            }
            let mut record = [0u8; 56];
            record[width..width + 4].copy_from_slice(&function.to_le_bytes());
            record[source_offset..source_offset + width].copy_from_slice(&source.to_le_bytes()[..width]);
            record[source_offset + width..source_offset + width * 2].copy_from_slice(&destination.to_le_bytes()[..width]);
            record[flags_offset..flags_offset + 2].copy_from_slice(&flags.to_le_bytes());
            record[aborted_offset..aborted_offset + 4].copy_from_slice(&99u32.to_le_bytes());
            assert!(image.memory.write_virt(operation, &record[..length]));
            assert_eq!(win32_call_with_services(&mut image, "shell32.dll", "SHFileOperationW",
                &[operation], &mut services), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), expected);
            assert_eq!(win32_u32(&mut image, operation + aborted_offset as u64), 0);
            assert_eq!(services.host.destination.as_ref(), Some(&services.host.source));
        }
        assert_eq!(services.host.opens, 5);
        assert_eq!(services.host.commits, 4);
        assert_eq!(services.host.closed, [10; 5]);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x1234);

        // The argument block from the last call requests the same silent copy.
        // Use a file larger than the former 64 MiB compatibility limit.
        services.host.read_error = false;
        let size = 65 * 1024 * 1024 + 13;
        services.host.source.resize(size, 0xa5);
        services.host.source[size - 1] = 0x5a;
        assert_eq!(win32_call_with_services(&mut image, "shell32.dll", "SHFileOperationW",
            &[operation], &mut services), ImageRunResult::Yielded);
        assert_eq!(image.thread.context.reg(X86Reg::Rax), 0);
        assert_eq!(services.host.destination.as_ref(), Some(&services.host.source));
        assert_eq!(services.host.closed, [10; 6]);

        for (fail_if_exists, result, last_error) in [(1, 0, 80), (0, 1, 0x1234)] {
            win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);
            assert_eq!(win32_call_with_services(&mut image, "kernel32.dll", "CopyFileW",
                &[source, destination, fail_if_exists], &mut services), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), result);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), last_error);
            assert_eq!(services.host.destination.as_ref(), Some(&services.host.source));
        }
        assert_eq!(services.host.closed, [10; 8]);
        let cancel = operation + 64;
        let cases = [
            (0, 0, 1, 0, 0, 80),
            (0, 0, 0, 0, 1, 0x1234),
            (0, cancel, 0, 1, 0, 1235),
            (0, cancel, 0, 0, 1, 0x1234),
            (0, 1, 0, 0, 0, 998),
            (operation, 0, 0, 0, 0, 120),
            (0, 0, 2, 0, 0, 120),
        ];
        let mut copies = 8;
        for (callback, cancel_ptr, flags, cancel_value, result, last_error) in cases {
            assert!(image.memory.write_virt(cancel, &u32::to_le_bytes(cancel_value)));
            win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);
            assert_eq!(win32_call_with_services(&mut image, "kernel32.dll", "CopyFileExW",
                &[source, destination, callback, 0, cancel_ptr, flags], &mut services), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), result);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), last_error);
            // The fail-if-exists attempt also opens and releases its source.
            copies += usize::from(result == 1 || last_error == 80);
            assert_eq!(services.host.closed.len(), copies);
            assert_eq!(services.host.destination.as_ref(), Some(&services.host.source));
        }
    }
}
