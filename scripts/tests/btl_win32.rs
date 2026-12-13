// Exercise the shipping interpreter and checked Win32 gateway in both guest ABIs.
// These fixtures are source-generated, never copied from a Windows runtime.
use arch::common::btl::pe::win32::catalog as win32_catalog;


fn win32_image(x64: bool) -> GuestImage {
    win32_address_model_image(x64, false)
}
fn win32_address_model_image(x64: bool, large_address: bool) -> GuestImage {
    // The register-held service number is consumed by a real syscall/int2e.
    // A short loop lets the host observe a completed API without returning out
    // of the process. x64 moves RCX to R10 exactly as generated runtime DLLs do.
    let code: &[u8] = if x64 {
        &[0x49, 0x89, 0xca, 0x0f, 0x05, 0xeb, 0xfe]
    } else {
        &[0x8d, 0x54, 0x24, 0x04, 0xcd, 0x2e, 0xeb, 0xfe]
    };
    let mut bytes = pe_fixture(x64, code);
    if large_address { bytes[0x96] |= 0x20; }
    GuestImage::load(&bytes).unwrap()
}
fn win32_test_api_id(dll: &str, name: &str) -> u32 {
    win32_catalog::APIS.iter().find(|a| a.dll == dll && a.name == name).unwrap().id
}

#[test]
fn console_allocation_updates_process_standard_handles_in_both_abis() {
    use arch::common::btl::io::{STD_ERROR, STD_INPUT, STD_OUTPUT};
    const KERNEL: &str = "kernel32.dll";
    let selectors = [0xffff_fff6, 0xffff_fff5, 0xffff_fff4];
    let handles = [STD_INPUT, STD_OUTPUT, STD_ERROR];
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let executable = r"C:\tests\console.exe";
        image.set_process_parameters(executable, executable, r"C:\tests").unwrap();
        let invalid = if x64 { u64::MAX } else { u32::MAX.into() };
        assert_eq!(win32_value(&mut image, KERNEL, "GetStdHandle", &[0]), invalid);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 87);
        for selector in selectors {
            assert_eq!(win32_value(&mut image, KERNEL, "SetStdHandle", &[selector, 0]), 1);
            assert_eq!(win32_value(&mut image, KERNEL, "GetStdHandle", &[selector]), 0);
        }
        assert_eq!(win32_value(&mut image, KERNEL, "AllocConsole", &[]), 1);
        for (selector, handle) in selectors.into_iter().zip(handles) {
            assert_eq!(win32_value(&mut image, KERNEL, "GetStdHandle", &[selector]), handle);
        }
        assert_eq!(win32_value(&mut image, KERNEL, "SetStdHandle", &[selectors[1], 0x380]), 1);
        assert_eq!(win32_value(&mut image, KERNEL, "AllocConsole", &[]), 0);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 5);
        assert_eq!(win32_value(&mut image, KERNEL, "GetStdHandle", &[selectors[1]]), 0x380);
    }
}

#[test]
fn console_screen_buffer_query_rejects_stream_handles_in_both_abis() {
    use arch::common::btl::io::{STD_INPUT, STD_OUTPUT, STD_ERROR};
    const KERNEL: &str = "kernel32.dll";
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let buffer = win32_value(&mut image, KERNEL, "VirtualAlloc", &[0, 4096, 0x3000, 4]);
        let original = [0x5a; 22];
        assert!(image.memory.write_virt(buffer, &original));
        for handle in [0, STD_INPUT, STD_OUTPUT, STD_ERROR] {
            assert_eq!(win32_value(&mut image, KERNEL, "GetConsoleScreenBufferInfo", &[handle, buffer]), 0);
            assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 6);
            let mut observed = [0; 22];
            assert_eq!(image.memory.read_virt(buffer, &mut observed), observed.len());
            assert_eq!(observed, original);
        }
    }
}

#[test]
fn wintrust_without_a_provider_returns_failure_in_both_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let kernel = "kernel32.dll";
        let data = win32_value(&mut image, kernel, "VirtualAlloc", &[0, 4096, 0x3000, 4]);
        let trust_data = [0x5a; 96];
        assert!(image.memory.write_virt(data, &trust_data));
        win32_value(&mut image, kernel, "SetLastError", &[123]);
        assert_eq!(win32_value(&mut image, "wintrust.dll", "WinVerifyTrust", &[0, data, data + 16]), 0x800b_0001);
        assert_eq!(win32_value(&mut image, "wintrust.dll", "WTHelperProvDataFromStateData", &[data]), 0);
        let mut after = [0; 96];
        assert_eq!(image.memory.read_virt(data, &mut after), after.len());
        assert_eq!(after, trust_data);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 123);
    }
}

#[test]
fn compare_string_ordinal_uses_utf16_units_and_sp1_invariant_case() {
    let kernel = "kernel32.dll";
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let p = win32_value(&mut image, kernel, "VirtualAlloc", &[0, 4096, 0x3000, 4]);
        let q = p + 32;
        for (base, units) in [(p, [0x03b1u16, 0, 0xd801]), (q, [0x0391, 0, 0xd800])] {
            for (index, unit) in units.into_iter().enumerate() {
                assert!(image.memory.write_virt(base + index as u64 * 2, &unit.to_le_bytes()));
            }
        }
        win32_value(&mut image, kernel, "SetLastError", &[123]);
        let terminated = u32::MAX.into();
        for (args, expected) in [
            ([p, terminated, q, terminated, 1], 2),
            ([p, terminated, q, terminated, 0], 3),
            ([p, 3, q, 3, 1], 3),
            ([p, 0, q, 1, 1], 1),
        ] {
            assert_eq!(win32_value(&mut image, kernel, "CompareStringOrdinal", &args), expected);
            assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 123);
        }
        assert_eq!(win32_value(&mut image, kernel, "CompareStringOrdinal", &[0, 0, q, 1, 0]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 87);
    }
}

#[test]
fn toolhelp_module_snapshot_enumerates_and_closes_in_both_abis() {
    let kernel = "kernel32.dll";
    let path = r"C:\tests\toolhelp-probe.exe";
    for (x64, size, name_offset) in [(false, 1064u64, 32), (true, 1080, 48)] {
        let mut image = win32_image(x64);
        image.set_process_parameters(path, path, r"C:\tests").unwrap();
        let p = win32_value(&mut image, kernel, "VirtualAlloc", &[0, 4096, 0x3000, 4]);
        let handle = win32_value(&mut image, kernel, "CreateToolhelp32Snapshot", &[8, 0]);
        assert!(handle > 0 && handle < u32::MAX.into());
        assert!(image.memory.write_virt(p, &4u32.to_le_bytes()));
        assert_eq!(win32_value(&mut image, kernel, "Module32FirstW", &[handle, p]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 24);
        assert!(image.memory.write_virt(p, &(size as u32).to_le_bytes()));
        win32_value(&mut image, kernel, "SetLastError", &[123]);
        assert_eq!(win32_value(&mut image, kernel, "Module32FirstW", &[handle, p]), 1);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 123);
        let mut record = vec![0u8; size as usize];
        assert_eq!(image.memory.read_virt(p, &mut record), size as usize);
        let text = |offset: usize| String::from_utf16(&record[offset..].chunks_exact(2)
            .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
            .take_while(|unit| *unit != 0).collect::<Vec<_>>()).unwrap();
        assert_eq!(text(name_offset), "toolhelp-probe.exe");
        assert_eq!(text(name_offset + 512), path);
        assert_eq!(u32::from_le_bytes(record[8..12].try_into().unwrap()), image.process_id());
        assert_eq!(win32_value(&mut image, kernel, "Module32NextW", &[handle, p]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 18);
        assert_eq!(win32_value(&mut image, kernel, "CloseHandle", &[handle]), 1);
        assert_eq!(win32_value(&mut image, kernel, "Module32FirstW", &[handle, p]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 6);
    }
}

#[test]
fn processor_feature_query_reports_guest_sse_sse2_and_nx_in_both_abis() {
    let kernel = "kernel32.dll";
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        assert_eq!(win32_value(&mut image, kernel, "SetLastError", &[123]), 0);
        for feature in 0..=40 {
            let present = u64::from(matches!(feature, 6 | 10 | 12));
            assert_eq!(win32_value(&mut image, kernel, "IsProcessorFeaturePresent", &[feature]), present);
        }
        assert_eq!(win32_value(&mut image, kernel, "IsProcessorFeaturePresent", &[u32::MAX as u64]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 123);
    }
}

#[test]
fn is_process_in_job_reports_current_process_membership_in_both_abis() {
    let kernel = "kernel32.dll";
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let current = win32_value(&mut image, kernel, "GetCurrentProcess", &[]);
        let buffer = win32_value(&mut image, kernel, "VirtualAlloc", &[0, 4096, 0x3000, 4]);
        let output = buffer + 1;
        let sentinel = [0x5a; 6];
        assert!(image.memory.write_virt(buffer, &sentinel));
        assert_eq!(win32_value(&mut image, kernel, "SetLastError", &[123]), 0);
        assert_eq!(win32_value(&mut image, kernel, "IsProcessInJob", &[current, 0, output]), 1);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 123);
        let mut bytes = [0; 6];
        assert_eq!(image.memory.read_virt(buffer, &mut bytes), bytes.len());
        assert_eq!(bytes, [0x5a, 0, 0, 0, 0, 0x5a]);
        assert!(image.memory.write_virt(buffer, &sentinel));
        for (args, error) in [([0, 0, output], 6), ([current, 1, output], 6), ([current, 0, 0], 998)] {
            assert_eq!(win32_value(&mut image, kernel, "IsProcessInJob", &args), 0);
            assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), error);
            assert_eq!(image.memory.read_virt(buffer, &mut bytes), bytes.len());
            assert_eq!(bytes, sentinel);
        }
    }
}

#[test]
fn heap_termination_policy_accepts_only_process_wide_empty_input() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let kernel = "kernel32.dll";
        assert_eq!(win32_value(&mut image, kernel, "SetLastError", &[123]), 0);
        assert_eq!(win32_value(&mut image, kernel, "HeapSetInformation", &[0, 1, 0, 0]), 1);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 123);
        assert_eq!(win32_value(&mut image, kernel, "HeapSetInformation", &[0, 1, 0, 4]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 87);
    }
}

#[test]
fn message_beep_passes_a_uint_and_returns_the_audio_result() {
    struct Audio(Vec<u32>);
    impl GuestServices for Audio {
        fn message_beep(&mut self, kind: u32) -> bool {
            self.0.push(kind);
            kind == u32::MAX
        }
        fn call(&mut self, _: GuestAbi, _: Service, _: &[u64], _: &mut dyn GuestMemory) -> ServiceResult {
            unreachable!()
        }
    }
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let mut audio = Audio(Vec::new());
        assert_eq!(win32_value(&mut image, "kernel32.dll", "SetLastError", &[123]), 0);
        for (argument, expected) in [(0x1234_5678_ffff_ffff, 1), (0x40, 0)] {
            assert_eq!(win32_call_with_services(&mut image, "user32.dll", "MessageBeep", &[argument], &mut audio), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), expected);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 123);
        }
        assert_eq!(audio.0, [u32::MAX, 0x40]);
    }
}

#[test]
fn user_object_queries_report_default_session_handles_in_both_abis() {
    let text = |value: &str| value.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let stack = image.thread.context.reg(X86Reg::Rsp);
        let output = stack - 0x100;
        let needed = output + 0x80;
        let flags = output + 0x90;
        assert_eq!(win32_value(&mut image, "user32.dll", "GetProcessWindowStation", &[]), 0x000e_0001);
        let thread_id = u64::from(image.thread_id());
        assert_eq!(win32_value(&mut image, "user32.dll", "GetThreadDesktop", &[thread_id]), 0x000e_0002);
        assert_eq!(win32_value(&mut image, "user32.dll", "GetThreadDesktop", &[u64::MAX]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 87);
        for (handle, index, expected) in [(0xe0001, 2, "WinSta0"), (0xe0001, 3, "WindowStation"), (0xe0002, 2, "Default"), (0xe0002, 3, "Desktop")] {
            let required = ((expected.encode_utf16().count() + 1) * 2) as u32;
            assert_eq!(win32_value(&mut image, "user32.dll", "GetUserObjectInformationW", &[handle, index, output, u64::from(required - 2), needed]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 122);
            assert_eq!(win32_value(&mut image, "user32.dll", "GetUserObjectInformationW", &[handle, index, output, u64::from(required), needed]), 1);
            let mut actual = vec![0; required as usize];
            assert_eq!(image.memory.read_virt(output, &mut actual), actual.len());
            assert_eq!(actual, text(&format!("{expected}\0")));
            let mut actual_needed = [0; 4];
            assert_eq!(image.memory.read_virt(needed, &mut actual_needed), 4);
            assert_eq!(u32::from_le_bytes(actual_needed), required);
        }
        assert_eq!(win32_value(&mut image, "user32.dll", "GetUserObjectInformationW", &[0xe0002, 6, output, 4, needed]), 1);
        let mut io = [0; 4];
        assert_eq!(image.memory.read_virt(output, &mut io), 4);
        assert_eq!(u32::from_le_bytes(io), 1);
        assert_eq!(win32_value(&mut image, "user32.dll", "GetUserObjectInformationW", &[0xe0001, 1, flags, 12, needed]), 1);
        let mut object_flags = [0; 12];
        assert_eq!(image.memory.read_virt(flags, &mut object_flags), 12);
        assert_eq!(u32::from_le_bytes(object_flags[8..12].try_into().unwrap()), 1);
    }
}

fn message_box_icon_fixture(x64: bool) -> Vec<u8> {
    let mut bytes = string_resource_fixture(x64);
    bytes.resize(0x1600, 0);
    bytes[0x300..].fill(0);
    let optional = 0x98;
    let section = optional + if x64 { 240 } else { 224 };
    put32(&mut bytes, optional + 56, 0x3000);
    put32(&mut bytes, section + 8, 0x1400);
    put32(&mut bytes, section + 16, 0x1400);

    // RT_ICON / 1 and RT_GROUP_ICON / 7 or "AppIcon", all in en-US.
    put16(&mut bytes, 0x30e, 2);
    put16(&mut bytes, 0x32e, 1);
    put16(&mut bytes, 0x344, 1);
    put16(&mut bytes, 0x346, 1);
    put16(&mut bytes, 0x36e, 1);
    put16(&mut bytes, 0x386, 1);
    for (entry, name, target) in [
        (0x310, 3, 0x8000_0020),
        (0x318, 14, 0x8000_0038),
        (0x330, 1, 0x8000_0060),
        (0x348, 0x8000_00b0, 0x8000_0078),
        (0x350, 7, 0x8000_0078),
        (0x370, 0x409, 0x90),
        (0x388, 0x409, 0xa0),
    ] {
        put32(&mut bytes, entry, name);
        put32(&mut bytes, entry + 4, target);
    }
    let dib_size = 40 + 32 * 32 * 4 + 32 * 4;
    put32(&mut bytes, 0x390, 0x1200);
    put32(&mut bytes, 0x394, dib_size);
    put32(&mut bytes, 0x3a0, 0x11c0);
    put32(&mut bytes, 0x3a4, 20);
    bytes[0x3b0..0x3c0].copy_from_slice(b"\x07\0A\0p\0p\0I\0c\0o\0n\0");
    bytes[0x3c0..0x3cc].copy_from_slice(&[0, 0, 1, 0, 1, 0, 32, 32, 0, 0, 1, 0]);
    put16(&mut bytes, 0x3cc, 32);
    put32(&mut bytes, 0x3ce, dib_size);
    put16(&mut bytes, 0x3d2, 1);
    put32(&mut bytes, 0x400, 40);
    put32(&mut bytes, 0x404, 32);
    put32(&mut bytes, 0x408, 64);
    put16(&mut bytes, 0x40c, 1);
    put16(&mut bytes, 0x40e, 32);
    for pixel in bytes[0x428..0x1428].chunks_exact_mut(4) {
        pixel.copy_from_slice(&[0x56, 0x34, 0x12, 0xff]);
    }
    bytes
}

#[test]
fn indirect_message_box_waits_and_returns_the_selected_button_in_both_abis() {
    use arch::common::btl::dialog_wire as wire;

    #[derive(Default)]
    struct Desktop {
        windows: Vec<wire::Packet>,
        selection: Option<(u32, u32)>,
        destroyed: Vec<u32>,
        icon_chunks: Vec<(u32, usize, Vec<u8>)>,
    }
    impl GuestServices for Desktop {
        fn call(&mut self, _: GuestAbi, _: Service, _: &[u64], _: &mut dyn GuestMemory) -> ServiceResult {
            unreachable!()
        }
        fn desktop_dialog(&mut self, bytes: &[u8]) -> Result<Vec<u8>, u32> {
            let mut packet = wire::Packet::decode(bytes).unwrap();
            assert_eq!(packet.values[0], wire::WINDOW);
            match packet.values[4] {
                1 => self.windows.push(packet),
                2 => self.destroyed.push(packet.values[5]),
                4 => {
                    if let Some((message, selection)) = self.selection.take() {
                        packet.values[8] = message;
                        packet.values[9] = selection;
                        packet.values[20] = 1;
                    }
                }
                wire::MESSAGE_BOX_ICON_CHUNK => {
                    let length = packet.values[10] as usize;
                    self.icon_chunks.push((
                        packet.values[5],
                        packet.values[9] as usize,
                        packet.text.as_flattened()[..length].to_vec(),
                    ));
                }
                5 | wire::ACTIVATE_WINDOW => {}
                other => panic!("Unexpected dialog operation {other}"),
            }
            packet.values[1] = wire::ACCEPTED;
            let mut response = vec![0; wire::PACKET_SIZE];
            assert!(packet.encode(&mut response));
            Ok(response)
        }
    }

    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let args = image.thread.context.reg(X86Reg::Rsp) - 0x200;
        let text = args + 0x60;
        let title = args + 0xc0;
        let width = if x64 { 8 } else { 4 };
        for (pointer, string) in [(text, "Choose an option\r\nSettings will be saved.\0"), (title, "Setup\0")] {
            let bytes: Vec<_> = string.encode_utf16().flat_map(u16::to_le_bytes).collect();
            assert!(image.memory.write_virt(pointer, &bytes));
        }
        let mut desktop = Desktop::default();
        let user = "user32.dll";
        assert_eq!(win32_value(&mut image, user, "MessageBoxIndirectW", &[args]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 87);
        let fields = [(width * 10) as u64, 0, 0, text, title, 0x123, 0, 0, 0, 0];
        for (index, field) in fields.into_iter().enumerate() {
            assert!(image.memory.write_virt(args + (index * width) as u64, &field.to_le_bytes()[..width]));
        }
        assert_eq!(win32_call_with_services(&mut image, user, "MessageBoxIndirectW", &[args], &mut desktop), ImageRunResult::Yielded);
        assert_eq!(image.run(10, &mut desktop), ImageRunResult::Yielded);
        let window = &desktop.windows[0];
        let root = window.values[5];
        assert_eq!((window.values[6], window.values[23]), (0, wire::MESSAGE_BOX_WINDOW));
        assert_eq!(window.string(0), Some("Setup"));
        assert_eq!(window.string(1), Some("Choose an option\r\nSettings will be saved."));
        assert_eq!(window.values[wire::MESSAGE_BOX_ICON], 0x20);
        assert_eq!(window.values[wire::MESSAGE_BOX_BUTTONS], 3);
        assert_eq!(window.values[wire::MESSAGE_BOX_CAN_CLOSE], 1);
        assert_eq!(desktop.windows.iter().skip(1).map(|button| {
            assert_eq!(button.values[6], root);
            (button.values[17], button.string(0).unwrap(), button.values[18] & wire::BS_TYPEMASK)
        }).collect::<Vec<_>>(), [(6, "Yes", 0), (7, "No", wire::BS_DEFPUSHBUTTON), (2, "Cancel", 0)]);
        assert!(desktop.destroyed.is_empty());
        desktop.selection = Some((0x111, 7));
        assert_eq!(image.run(10, &mut desktop), ImageRunResult::Yielded);
        assert_eq!(image.thread.context.reg(X86Reg::Rax), 7);
        assert_eq!(desktop.destroyed, [root]);

        for (entry, style, icon, count, can_close, result) in [
            ("MessageBoxA", 0x00, 0x00, 1, 1, 1),
            ("MessageBoxIndirectA", 0x41, 0x40, 2, 1, 2),
            ("MessageBoxExW", 0x30, 0x30, 1, 1, 1),
            ("MessageBoxW", 0x14, 0x10, 2, 0, 6),
            ("MessageBoxExA", 0x102, 0x00, 3, 0, 4),
            ("MessageBoxExW", 0x05, 0x00, 2, 1, 2),
            ("MessageBoxExA", 0x06, 0x00, 3, 1, 2),
        ] {
            let mut desktop = Desktop::default();
            let bytes = [b'\x80'; 400];
            let mut ansi = bytes.to_vec();
            ansi.push(0);
            let ansi_text = args - 0x200;
            assert!(image.memory.write_virt(ansi_text, &ansi));
            let message = if entry.ends_with('A') { ansi_text } else { text };
            let direct = [0, message, 0, style, 0x409];
            let indirect = [args];
            let call_args = match entry {
                "MessageBoxIndirectA" => {
                    let fields = [(width * 10) as u64, 0, 0, message, 0, style, 0, 0, 0, 0x409];
                    for (index, field) in fields.into_iter().enumerate() {
                        assert!(image.memory.write_virt(args + (index * width) as u64, &field.to_le_bytes()[..width]));
                    }
                    &indirect[..]
                }
                "MessageBoxExA" | "MessageBoxExW" => &direct[..],
                _ => &direct[..4],
            };
            assert_eq!(win32_call_with_services(&mut image, user, entry, call_args, &mut desktop), ImageRunResult::Yielded);
            let window = &desktop.windows[0];
            let root = window.values[5];
            assert_eq!(window.string(0), Some("Error"));
            assert_eq!(window.values[wire::MESSAGE_BOX_ICON], icon);
            assert_eq!(window.values[wire::MESSAGE_BOX_BUTTONS], count);
            assert_eq!(window.values[wire::MESSAGE_BOX_CAN_CLOSE], can_close);
            if entry.ends_with('A') {
                assert_eq!(window.string(1).unwrap().chars().chain(window.string(2).unwrap().chars()).collect::<String>(), "€".repeat(400));
            }
            desktop.selection = Some((0x10, 0));
            assert_eq!(image.run(10, &mut desktop), ImageRunResult::Yielded);
            if can_close == 0 {
                assert!(desktop.destroyed.is_empty());
                desktop.selection = Some((0x111, result));
                assert_eq!(image.run(10, &mut desktop), ImageRunResult::Yielded);
            }
            assert_eq!(desktop.destroyed, [root]);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), u64::from(result));
        }

        let fixture = message_box_icon_fixture(x64);
        let mut image = GuestImage::load(&fixture).unwrap();
        let instance = image.image_base;
        let args = image.thread.context.reg(X86Reg::Rsp) - 0x200;
        let icon_name = args + 0x80;
        for (entry, name) in [
            ("MessageBoxIndirectA", None),
            ("MessageBoxIndirectA", Some(&b"AppIcon\0"[..])),
            ("MessageBoxIndirectW", Some(&b"A\0p\0p\0I\0c\0o\0n\0\0\0"[..])),
        ] {
            let name_or_id = if let Some(name) = name {
                assert!(image.memory.write_virt(icon_name, name));
                icon_name
            } else {
                7
            };
            let fields = [(width * 10) as u64, 0, instance, 0, 0, 0x80, name_or_id, 0, 0, 0];
            for (index, field) in fields.into_iter().enumerate() {
                assert!(image.memory.write_virt(args + (index * width) as u64, &field.to_le_bytes()[..width]));
            }
            let mut desktop = Desktop::default();
            assert_eq!(win32_call_with_services(&mut image, user, entry, &[args], &mut desktop), ImageRunResult::Yielded);
            let window = &desktop.windows[0];
            let root = window.values[5];
            let expected = &fixture[0x400..0x400 + 4264];
            assert_eq!(window.values[wire::MESSAGE_BOX_ICON], 0x80);
            assert_eq!(window.values[wire::MESSAGE_BOX_ICON_LENGTH], expected.len() as u32);
            assert_eq!(desktop.icon_chunks.len(), 2);
            for (index, (hwnd, offset, bytes)) in desktop.icon_chunks.iter().enumerate() {
                assert_eq!(*hwnd, root);
                assert_eq!(*offset, index * 4096);
                assert_eq!(&expected[*offset..*offset + bytes.len()], bytes.as_slice());
            }
            desktop.selection = Some((0x111, 1));
            assert_eq!(image.run(10, &mut desktop), ImageRunResult::Yielded);
            assert_eq!(desktop.destroyed, [root]);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), 1);
        }
    }
}

fn win32_call(image: &mut GuestImage, dll: &str, name: &str, args: &[u64]) -> ImageRunResult {
    win32_call_with_services(image,dll,name,args,&mut BasicServices)
}

#[test]
fn wsprintf_uses_registers_and_stack_only_for_requested_arguments() {
    let user = "user32.dll";
    let encode = |text: &str| text.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let stack = image.thread.context.reg(X86Reg::Rsp);
        let destination = stack - 0x200;
        let pattern = stack - 0x180;
        let text = stack - 0x100;
        assert!(image.memory.write_virt(pattern, &encode("%.2s:%04x:%d:%%\0")));
        assert!(image.memory.write_virt(text, &encode("雪人柄\0")));
        assert_eq!(win32_value(&mut image, user, "wsprintfW",
            &[destination, pattern, text, 0x38, (-12i32) as u32 as u64]), 13);
        let expected = encode("雪人:0038:-12:%\0");
        let mut actual = vec![0; expected.len()];
        assert_eq!(image.memory.read_virt(destination, &mut actual), expected.len());
        assert_eq!(actual, expected);

        let stack_top = stack + if x64 { 0x48 } else { 0x40 };
        image.thread.context.set_reg(X86Reg::Rsp, stack_top - if x64 { 0x28 } else { 12 });
        assert!(image.memory.write_virt(pattern, b"literal%%\0"));
        assert_eq!(win32_value(&mut image, user, "wsprintfA", &[destination, pattern]), 8);
        let mut actual = [0; 9];
        assert_eq!(image.memory.read_virt(destination, &mut actual), actual.len());
        assert_eq!(&actual, b"literal%\0");

        let pattern_bytes = if x64 { b"%u%u%u\0".as_slice() } else { b"%u\0" };
        assert!(image.memory.write_virt(pattern, pattern_bytes));
        assert!(matches!(win32_call(&mut image, user, "wsprintfA", &[destination, pattern]),
            ImageRunResult::Fault(_)));
        assert_eq!(image.memory.read_virt(destination, &mut actual), actual.len());
        assert_eq!(&actual, b"literal%\0");
    }
}

#[test]
fn format_message_w_formats_guest_pointer_arrays_and_matches_sp1_buffer_results() {
    let wide = |text: &str| text.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let kernel = "kernel32.dll";
        let api = "FormatMessageW";
        let source = image.thread.context.reg(X86Reg::Rsp) - 0x800;
        let name = source + 0x100;
        let second = source + 0x180;
        let array = source + 0x200;
        let output = source + 0x300;
        let width = if x64 { 8 } else { 4 };
        for (index, pointer) in [name, second].into_iter().enumerate() {
            assert!(image.memory.write_virt(array + (index * width) as u64, &pointer.to_le_bytes()[..width]));
        }
        assert!(image.memory.write_virt(name, &wide("😀雪\0")));
        assert!(image.memory.write_virt(second, &wide("next\0")));
        let cases = [
            ("%1 - 记事本\0", 0x2400, array, 64, "😀雪 - 记事本\0", 9, 1234),
            ("%2!s! %1 %% %n%r%t%b%.%!%x%0tail\0", 0x2400, array, 64,
                "next 😀雪 % \r\n\r\t .!x\0", 19, 1234),
            ("a\nb\rc\r\nd\0", 0x400, 0, 64, "a\r\nb\r\nc\r\nd\0", 10, 1234),
            ("a\nb\rc\r\nd\0", 0x4ff, 0, 64, "a b c d\0", 7, 1234),
            ("hello\0", 0x400, 0, 5, "hell\0", 0, 122),
            ("hello\0", 0x400, 0, 0, "", 0, 122),
            ("hello\0", 0x400, 0, 6, "hello\0", 5, 1234),
            ("%\0", 0x400, 0, 20, "", 0, 87),
            ("%1\0", 0x2400, 0, 20, "", 0, 87),
            ("%1!bad\0", 0x2400, array, 20, "", 0, 87),
            ("\0", 0x400, 0, 20, "\0", 0, 1234),
        ];
        for (template, flags, arguments, capacity, text, count, last_error) in cases {
            assert!(image.memory.write_virt(source, &wide(template)));
            assert!(image.memory.write_virt(output, &[0xa5; 128]));
            win32_value(&mut image, kernel, "SetLastError", &[1234]);
            assert_eq!(win32_value(&mut image, kernel, api,
                &[flags, source, 0, 0, output, capacity, arguments]), count, "{template:?}");
            assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), last_error, "{template:?}");
            let mut expected = wide(text);
            expected.push(0xa5);
            let mut observed = vec![0; expected.len()];
            assert_eq!(image.memory.read_virt(output, &mut observed), expected.len());
            assert_eq!(observed, expected, "{template:?}");
        }
    }
}

#[test]
fn format_message_w_reads_bounded_system_messages_in_both_guest_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let kernel = "kernel32.dll";
        let output = image.thread.context.reg(X86Reg::Rsp) - 0x400;
        for (flags, id, language, capacity, text, last_error) in [
            (0x1200, 1, 0, 64, "Incorrect function.\r\n\0", 1234),
            (0x1000, 5, 0x0409, 64, "Access is denied.\r\n\0", 1234),
            (0x1200, 1, 0, 5, "Inco\0", 122),
            (0x1200, 0xffff, 0, 64, "", 317),
            (0x1200, 1, 0x0804, 64, "", 1815),
        ] {
            assert!(image.memory.write_virt(output, &[0xa5; 128]));
            win32_value(&mut image, kernel, "SetLastError", &[1234]);
            let expected = if last_error == 1234 { text.encode_utf16().count() as u64 - 1 } else { 0 };
            assert_eq!(win32_value(&mut image, kernel, "FormatMessageW",
                &[flags, 1, id, language, output, capacity, 1]), expected);
            assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), last_error);
            let expected = text.encode_utf16().flat_map(u16::to_le_bytes).chain([0xa5]).collect::<Vec<_>>();
            let mut observed = vec![0; expected.len()];
            assert_eq!(image.memory.read_virt(output, &mut observed), expected.len());
            assert_eq!(observed, expected);
        }
    }
}

#[test]
fn format_message_w_allocates_local_buffers_for_win32_hresult() {
    let kernel = "kernel32.dll";
    let expected = "This function is not supported on this system.\r\n\0"
        .encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let slot = image.thread.context.reg(X86Reg::Rsp) - 0x400;
        let width = if x64 { 8 } else { 4 };
        assert_eq!(win32_value(&mut image, kernel, "FormatMessageW",
            &[0x1300, 0, 0x80070078, 0, 0xdead, 0, 0]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 998);

        for minimum in [0, 128] {
            assert!(image.memory.write_virt(slot, &[0xa5; 9]));
            win32_value(&mut image, kernel, "SetLastError", &[1234]);
            assert_eq!(win32_value(&mut image, kernel, "FormatMessageW",
                &[0x1300, 0, 0x80070078, 0, slot, minimum, 0]), (expected.len() / 2 - 1) as u64);
            assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 1234);
            let mut pointer = [0; 8];
            assert_eq!(image.memory.read_virt(slot, &mut pointer[..width]), width);
            let mut sentinel = [0];
            assert_eq!(image.memory.read_virt(slot + width as u64, &mut sentinel), 1);
            assert_eq!(sentinel, [0xa5]);
            let buffer = u64::from_le_bytes(pointer);
            let mut observed = vec![0; expected.len()];
            assert_eq!(image.memory.read_virt(buffer, &mut observed), expected.len());
            assert_eq!(observed, expected);
            assert!(win32_value(&mut image, kernel, "LocalSize", &[buffer]) >= minimum * 2);
            assert_eq!(win32_value(&mut image, kernel, "LocalFree", &[buffer]), 0);
            assert_eq!(image.memory.read_virt(buffer, &mut observed), 0);
        }
    }
}

#[test]
fn legacy_wide_format_checks_va_list_and_truncation_for_both_guest_abis() {
    let utf16 = |text: &str| text.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let output = image.thread.context.reg(X86Reg::Rsp) - 0x400;
        let format = output + 0x80;
        let string = output + 0x100;
        let va_list = output + 0x180;
        let width = if x64 { 8 } else { 4 };
        assert!(image.memory.write_virt(format, &utf16("%s%c%04x%%\0")));
        assert!(image.memory.write_virt(string, &utf16("雪\0")));
        for (index, value) in [string, u64::from(b'!'), 0xe9].into_iter().enumerate() {
            assert!(image.memory.write_virt(va_list + (index * width) as u64, &value.to_le_bytes()[..width]));
        }
        let crt = "msvcrt.dll";
        let name = "_vsnwprintf";
        assert_eq!(win32_value(&mut image, "kernel32.dll", "SetLastError", &[123]), 0);
        for (count, result, expected) in [(16, 7, "雪!00e9%\0"), (7, 7, "雪!00e9%"), (5, u64::from(u32::MAX), "雪!00e")] {
            let sentinel = utf16("................");
            assert!(image.memory.write_virt(output, &sentinel));
            assert_eq!(win32_value(&mut image, crt, name, &[output, count, format, va_list]), result);
            let mut actual = vec![0; sentinel.len()];
            assert_eq!(image.memory.read_virt(output, &mut actual), sentinel.len());
            let expected = utf16(expected);
            assert_eq!(&actual[..expected.len()], expected);
            assert_eq!(&actual[expected.len()..], &sentinel[expected.len()..]);
        }
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 123);
        assert!(matches!(win32_call(&mut image, crt, name, &[output, 16, format, 1]), ImageRunResult::Fault(_)));
    }
}

#[test]
fn delay_load_exception_reports_the_requested_dll_and_export_in_both_abis() {
    use arch::common::btl::pe::win32::delay_load_fault;

    for x64 in [false, true] {
        for by_name in [false, true] {
            let mut image = win32_image(x64);
            let width = if x64 { 8 } else { 4 };
            let stack = image.thread.context.reg(X86Reg::Rsp);
            let argument = stack - 0x300;
            let info = argument + 0x10;
            let dll = argument + 0x100;
            let name = argument + 0x180;
            let symbol = if by_name { name } else { 12 };
            assert!(image.memory.write_virt(argument, &info.to_le_bytes()[..width]));
            let fields = [if x64 { 72 } else { 36 }, 0, 0, dll, u64::from(by_name), symbol, 0, 0, 127];
            for (index, value) in fields.into_iter().enumerate() {
                assert!(image.memory.write_virt(info + (index * width) as u64, &value.to_le_bytes()[..width]));
            }
            assert!(image.memory.write_virt(dll, b"test.dll\0"));
            assert!(image.memory.write_virt(name, b"TestExport\0"));
            assert!(matches!(win32_call(&mut image, "kernel32.dll", "RaiseException", &[0xc06d007f, 0, 1, argument]), ImageRunResult::Fault(_)));
            let expected = if by_name { "TestExport" } else { "#12" };
            assert_eq!(delay_load_fault(&mut image), Some(("test.dll".into(), expected.into())));

            assert!(image.memory.write_virt(info, &0u32.to_le_bytes()));
            assert_eq!(delay_load_fault(&mut image), None);
        }
    }
}

#[test]
fn vectored_exception_handlers_receive_guest_records_in_order_and_resume() {
    let dll = "kernel32.dll";
    let add = "AddVectoredExceptionHandler";
    let remove = "RemoveVectoredExceptionHandler";
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let code = win32_value(&mut image, dll, "VirtualAlloc", &[0, 4096, 0x3000, 0x40]);
        // The first handler updates ContextRecord.Rax/Eax and continues.
        // The second handler leaves a diagnostic invalid-instruction fault
        // if dispatch reaches it before the first handler or after resuming.
        let handler: &[u8] = if x64 {
            &[0x48, 0x8b, 0x41, 8, 0x48, 0xc7, 0x40, 0x78, 37, 0, 0, 0,
              0xb8, 0xff, 0xff, 0xff, 0xff, 0xc3]
        } else {
            &[0x8b, 0x44, 0x24, 4, 0x8b, 0x40, 4, 0xc7, 0x80, 0xb0, 0, 0, 0, 37, 0, 0, 0,
              0xb8, 0xff, 0xff, 0xff, 0xff, 0xc2, 4, 0]
        };
        assert!(image.memory.write_virt(code, handler));
        assert!(image.memory.write_virt(code + 64, &[0x0f, 0x0b]));
        let second = win32_value(&mut image, dll, add, &[0, code + 64]);
        let first = win32_value(&mut image, dll, add, &[1, code]);
        assert_ne!(first, 0);
        assert_ne!(second, 0);
        assert_ne!(first, second);
        let stack = image.thread.context.reg(X86Reg::Rsp);
        assert_eq!(win32_call(&mut image, dll, "RaiseException", &[0xe123_4567, 0, 0, 0]), ImageRunResult::Yielded);
        assert_eq!(image.run(64, &mut BasicServices), ImageRunResult::Yielded);
        assert_eq!(image.thread.context.reg(X86Reg::Rax), 37);
        assert_eq!(image.thread.context.reg(X86Reg::Rsp), stack);
        assert_eq!(win32_value(&mut image, dll, remove, &[first]), 1);
        assert_eq!(win32_value(&mut image, dll, remove, &[first]), 0);
        assert_eq!(win32_value(&mut image, dll, remove, &[second]), 1);
    }
}

#[test]
fn wow64_redirection_amd64_matches_original_failure_and_preserves_output() {
    let mut image = win32_image(true);
    let output = image.thread.context.reg(X86Reg::Rsp) - 0x80;
    let last_error = image.teb + 0x68;
    let last_status = image.teb + 0x1250;
    let sentinel = 0x1122334455667788;
    assert!(image.memory.write_virt(output, &u64::to_le_bytes(sentinel)));
    for name in ["Wow64DisableWow64FsRedirection", "Wow64RevertWow64FsRedirection", "Wow64EnableWow64FsRedirection"] {
        for argument in [0, output, 0xdead0000] {
            assert_eq!(win32_call(&mut image, "kernel32.dll", name, &[argument]), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), 0);
            assert_eq!(win32_u32(&mut image, last_error), 1);
            assert_eq!(win32_u32(&mut image, last_status), 0xc0000002);
            assert_eq!(win32_u64(&mut image, output), sentinel);
        }
    }
    for name in ["RtlWow64EnableFsRedirection", "RtlWow64EnableFsRedirectionEx"] {
        assert!(image.memory.write_virt(last_error, &77u32.to_le_bytes()));
        assert!(image.memory.write_virt(last_status, &66u32.to_le_bytes()));
        assert_eq!(win32_call(&mut image, "ntdll.dll", name, &[1, output]), ImageRunResult::Yielded);
        assert_eq!(image.thread.context.reg(X86Reg::Rax), 0xc0000002);
        assert_eq!(win32_u32(&mut image, last_error), 77);
        assert_eq!(win32_u32(&mut image, last_status), 66);
        assert_eq!(win32_u64(&mut image, output), sentinel);
    }
}

#[test]
fn wow64_i386_nested_restore_controls_checked_file_operations() {
    use arch::common::btl::io::{IoHost, IoServices};
    #[derive(Default)]
    struct Paths(Vec<String>);
    impl IoHost for Paths {
        fn create_directory(&mut self, path: &str) -> Result<(), u32> {
            self.0.push(path.into());
            Ok(())
        }
        fn open_read(&mut self, _: &str) -> Result<(), u32> { unreachable!() }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
    }
    let mut image = win32_image(false);
    let mut services = IoServices::new(Paths::default());
    let pointer = image.thread.context.reg(X86Reg::Rsp) - 0x100;
    let token = pointer + 0x80;
    let path: Vec<u8> = "C:\\Windows\\System32\\test\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert!(image.memory.write_virt(pointer, &path));
    let call = |image: &mut GuestImage, services: &mut IoServices<Paths>, name, args: &[u64]| {
        assert_eq!(win32_call_with_services(image, "kernel32.dll", name, args, services), ImageRunResult::Yielded);
        image.thread.context.reg(X86Reg::Rax)
    };
    assert_eq!(call(&mut image, &mut services, "CreateDirectoryW", &[pointer, 0]), 1);
    assert_eq!(call(&mut image, &mut services, "Wow64DisableWow64FsRedirection", &[0]), 0);
    assert_eq!(call(&mut image, &mut services, "Wow64DisableWow64FsRedirection", &[token]), 1);
    assert_eq!(win32_u32(&mut image, token), 0);
    assert_eq!(call(&mut image, &mut services, "Wow64DisableWow64FsRedirection", &[token + 4]), 1);
    let nested = win32_u32(&mut image, token + 4);
    assert_eq!(nested, 1);
    assert_eq!(call(&mut image, &mut services, "Wow64RevertWow64FsRedirection", &[u64::from(nested)]), 1);
    assert_eq!(call(&mut image, &mut services, "CreateDirectoryW", &[pointer, 0]), 1);
    assert_eq!(call(&mut image, &mut services, "Wow64RevertWow64FsRedirection", &[0]), 1);
    assert_eq!(call(&mut image, &mut services, "CreateDirectoryW", &[pointer, 0]), 1);
    assert_eq!(services.host.0, [
        "C:\\Windows\\SysWOW64\\test",
        "C:\\Windows\\System32\\test",
        "C:\\Windows\\SysWOW64\\test",
    ]);
}

fn win32_call_with_services(image: &mut GuestImage, dll: &str, name: &str, args: &[u64], services:&mut dyn GuestServices) -> ImageRunResult {
    let x64 = image.thread.context.mode == DecodeMode::X64;
    image.thread.context.rip = image.image_base + 0x1000;
    image.thread.context.set_reg(X86Reg::Rax, (win32_catalog::GATEWAY_BASE | win32_test_api_id(dll, name)) as u64);
    let sp = image.thread.context.reg(X86Reg::Rsp);
    if x64 {
        for (i, r) in [X86Reg::Rcx, X86Reg::Rdx, X86Reg::R8, X86Reg::R9].iter().enumerate() {
            image.thread.context.set_reg(*r, args.get(i).copied().unwrap_or(0));
        }
        for (i, a) in args.iter().enumerate().skip(4) {
            assert!(image.memory.write_virt(sp + 0x28 + (i - 4) as u64 * 8, &a.to_le_bytes()));
        }
    } else {
        for (i, a) in args.iter().enumerate() {
            assert!(image.memory.write_virt(sp + 4 + i as u64 * 4, &(*a as u32).to_le_bytes()));
        }
    }
    image.run(3, services)
}
fn win32_value(image: &mut GuestImage, dll: &str, name: &str, args: &[u64]) -> u64 {
    assert_eq!(win32_call(image, dll, name, args), ImageRunResult::Yielded, "{dll}!{name}");
    image.thread.context.reg(X86Reg::Rax)
}

#[test]
fn move_file_ex_rejects_unimplemented_options_without_touching_the_filesystem() {
    struct Rename(usize);
    impl GuestServices for Rename {
        fn move_file(&mut self, _: GuestAbi, source: &str, destination: &str) -> Result<(), u32> {
            assert_eq!(source, "C:\\tests\\before.txt");
            assert_eq!(destination, "C:\\tests\\after.txt");
            self.0 += 1;
            Ok(())
        }
        fn call(&mut self, _: GuestAbi, _: Service, _: &[u64], _: &mut dyn GuestMemory) -> ServiceResult {
            ServiceResult::Return(0xc0000002)
        }
    }
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let mut services = Rename(0);
        let source = image.thread.context.reg(X86Reg::Rsp) - 0x200;
        let destination = source + 64;
        for (pointer, path) in [(source, "C:\\tests\\before.txt\0"), (destination, "C:\\tests\\after.txt\0")] {
            let bytes: Vec<_> = path.encode_utf16().flat_map(u16::to_le_bytes).collect();
            assert!(image.memory.write_virt(pointer, &bytes));
        }
        for (target, flags, error) in [(0, 5, 120), (0, 6, 87), (0, 0, 87), (destination, 64, 87)] {
            assert_eq!(win32_call_with_services(&mut image, "kernel32.dll", "MoveFileExW", &[source, target, flags], &mut services), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), error);
        }
        assert_eq!(services.0, 0);
        assert_eq!(win32_call_with_services(&mut image, "kernel32.dll", "MoveFileExW", &[source, destination, 0], &mut services), ImageRunResult::Yielded);
        assert_eq!(image.thread.context.reg(X86Reg::Rax), 1);
        assert_eq!(services.0, 1);
    }
}

#[test]
fn etw_provider_handles_use_64_bits_in_both_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let mut other = win32_image(x64);
        let guid = image.thread.context.reg(X86Reg::Rsp) - 0x300;
        let descriptor = guid + 0x20;
        let output = guid + 0x40;
        let call = |image: &mut GuestImage, name, args: &[u64]| {
            win32_value(image, "advapi32.dll", name, args)
        };
        let handle_args = |handle: u64| {
            if x64 {
                vec![handle]
            } else {
                vec![u64::from(handle as u32), handle >> 32]
            }
        };
        let write = |image: &mut GuestImage, handle, descriptor, count| {
            let mut args = handle_args(handle);
            args.extend_from_slice(&[descriptor, count, 0]);
            call(image, "EventWrite", &args)
        };
        assert!(image.memory.write_virt(guid, &[0x5a; 16]));
        assert!(image.memory.write_virt(descriptor, &[0; 16]));
        assert!(image.memory.write_virt(output - 1, &[0xa5; 10]));
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);
        assert_eq!(call(&mut image, "EventRegister", &[guid, 0, 0, 0]), 998);
        assert_eq!(call(&mut image, "EventRegister", &[0, 0, 0, output]), 87);
        assert_eq!(win32_u64(&mut image, output), 0);
        assert_eq!(call(&mut image, "EventRegister", &[guid, 0, 0, output]), 0);
        let handle = win32_u64(&mut image, output);
        assert_ne!(handle >> 32, 0);
        let mut bytes = [0; 10];
        assert_eq!(image.memory.read_virt(output - 1, &mut bytes), bytes.len());
        assert_eq!((bytes[0], bytes[9]), (0xa5, 0xa5));

        assert_eq!(write(&mut image, handle, descriptor, 0), 0);
        assert_eq!(write(&mut image, handle, 0, 0), 87);
        assert_eq!(write(&mut image, handle, descriptor, 129), 87);
        assert_eq!(write(&mut other, handle, descriptor, 0), 6);
        let args = handle_args(handle);
        assert_eq!(call(&mut other, "EventUnregister", &args), 6);
        assert_eq!(call(&mut image, "EventUnregister", &args), 0);
        assert_eq!(call(&mut image, "EventUnregister", &args), 6);
        assert_eq!(write(&mut image, handle, descriptor, 0), 6);
        assert_eq!(call(&mut image, "EventUnregister", &handle_args(0)), 0);
        assert_eq!(write(&mut image, 0, 0, 0), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x1234);
    }
}

#[test]
fn classic_etw_registration_uses_guest_structures_and_64_bit_provider_handles() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let mut other = win32_image(x64);
        let width = if x64 { 8 } else { 4 };
        let guid = image.thread.context.reg(X86Reg::Rsp) - 0x300;
        let entry = guid + 0x20;
        let output = guid + 0x60;
        assert!(image.memory.write_virt(guid, &[0x43; 16]));
        assert!(image.memory.write_virt(entry, &guid.to_le_bytes()[..width]));
        assert!(image.memory.write_virt(entry + width as u64, &[0xa5; 9][..width + 1]));

        let call = |image: &mut GuestImage, name, args: &[u64]| {
            win32_value(image, "advapi32.dll", name, args)
        };
        let mut register = [0, 0, guid, 1, entry, 0, 0, output];
        assert_eq!(call(&mut image, "RegisterTraceGuidsW", &register), 87);
        register[0] = 1;
        register[3] = 2;
        assert_eq!(call(&mut image, "RegisterTraceGuidsW", &register), 998);
        let mut class_output = [0; 9];
        assert_eq!(image.memory.read_virt(entry + width as u64, &mut class_output[..width + 1]), width + 1);
        assert_eq!(&class_output[..width + 1], &[0xa5; 9][..width + 1]);
        register[3] = 1;
        assert_eq!(call(&mut image, "RegisterTraceGuidsW", &register), 0);
        assert_eq!(image.memory.read_virt(entry + width as u64, &mut class_output[..width + 1]), width + 1);
        assert!(class_output[..width].iter().any(|byte| *byte != 0));
        assert_eq!(class_output[width], 0xa5);

        let provider = win32_u64(&mut image, output);
        assert_ne!(provider >> 32, 0);
        let mut provider_args = if x64 { vec![provider] } else { vec![u64::from(provider as u32), provider >> 32] };
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[1234]);
        assert_eq!(call(&mut image, "EventUnregister", &provider_args), 6);
        assert_eq!(call(&mut other, "UnregisterTraceGuids", &provider_args), 87);
        provider_args.push(entry);
        assert_eq!(call(&mut image, "TraceEvent", &provider_args), 6);
        provider_args.pop();
        assert_eq!(call(&mut image, "UnregisterTraceGuids", &provider_args), 0);
        assert_eq!(call(&mut image, "UnregisterTraceGuids", &provider_args), 87);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1234);

        assert_eq!(
            call(&mut image, "GetTraceLoggerHandle", &[0]),
            if x64 { u64::MAX } else { u64::from(u32::MAX) }
        );
        if !x64 {
            assert_eq!(image.thread.context.reg(X86Reg::Rdx), u64::from(u32::MAX));
        }
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 87);
    }
}

#[test]
fn compare_file_time_uses_both_dwords_and_preserves_last_error() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let left = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let right = left + 12;
        let earlier = u64::from(u32::MAX);
        let later = earlier + 1;
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);
        for (first, second, expected) in [(earlier, later, u32::MAX), (later, earlier, 1), (later, later, 0)] {
            assert!(image.memory.write_virt(left, &first.to_le_bytes()));
            assert!(image.memory.write_virt(right, &second.to_le_bytes()));
            assert_eq!(win32_value(&mut image, "kernel32.dll", "CompareFileTime", &[left, right]), u64::from(expected));
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x1234);
        }
    }
}

#[test]
fn allocate_locally_unique_id_checks_guest_output_before_allocation() {
    use arch::common::btl::io::{IoHost, IoServices};
    struct LuidHost { next: u64, fail: bool }
    impl IoHost for LuidHost {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { unreachable!() }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }

        fn allocate_luid(&mut self) -> Result<u64, u32> {
            if self.fail {
                return Err(0xc000_0017);
            }
            let luid = self.next;
            self.next += 1;
            Ok(luid)
        }
    }

    let mut services = IoServices::new(LuidHost { next: 0x1234_5678_ffff_ffff, fail: false });
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let address = image.thread.context.reg(X86Reg::Rsp) - 0x104;
        let sentinel = [0x5a; 16];
        assert!(image.memory.write_virt(address - 4, &sentinel));
        let allocate = |image: &mut GuestImage, services: &mut IoServices<LuidHost>, output| {
            let result = win32_call_with_services(image, "advapi32.dll", "AllocateLocallyUniqueId", &[output], services);
            assert_eq!(result, ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };
        let expected = services.host.next;
        assert_eq!(allocate(&mut image, &mut services, 0), 0);
        assert_eq!(allocate(&mut image, &mut services, address + 1), 0);
        assert_eq!(services.host.next, expected);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);
        assert_eq!(allocate(&mut image, &mut services, address), 1);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);
        services.host.fail = true;
        assert_eq!(allocate(&mut image, &mut services, address), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 8);
        services.host.fail = false;
        let mut actual = [0; 16];
        assert_eq!(image.memory.read_virt(address - 4, &mut actual), actual.len());
        assert_eq!(&actual[..4], &sentinel[..4]);
        assert_eq!(&actual[4..12], &expected.to_le_bytes());
        assert_eq!(&actual[12..], &sentinel[12..]);
    }
}

fn win32_u32(image: &mut GuestImage, p: u64) -> u32 {
    let mut b = [0; 4];
    assert_eq!(image.memory.read_virt(p, &mut b), 4);
    u32::from_le_bytes(b)
}

#[test]
fn logical_drive_strings_use_the_mounted_root_and_win32_character_counts() {
    struct Volume(bool);
    impl GuestServices for Volume {
        fn file_attributes(&mut self, _: GuestAbi, path: &str) -> Result<u32, u32> {
            assert_eq!(path, "C:\\");
            if self.0 { Ok(0x10) } else { Err(0xc000_0034) }
        }
        fn call(&mut self, _: GuestAbi, _: Service, _: &[u64], _: &mut dyn GuestMemory) -> ServiceResult {
            unreachable!()
        }
    }
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let mut volume = Volume(true);
        let output = image.thread.context.reg(X86Reg::Rsp) - 0x200;
        let kernel = "kernel32.dll";
        let call = |image: &mut GuestImage, volume: &mut Volume, name, args: &[u64]| {
            assert_eq!(win32_call_with_services(image, kernel, name, args, volume), ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };
        assert_eq!(win32_value(&mut image, kernel, "SetLastError", &[1234]), 0);
        assert_eq!(call(&mut image, &mut volume, "GetLogicalDrives", &[]), 4);
        for (name, bytes) in [
            ("GetLogicalDriveStringsA", &b"C:\\\0\0"[..]),
            ("GetLogicalDriveStringsW", &b"C\0:\0\\\0\0\0\0\0"[..]),
        ] {
            assert_eq!(call(&mut image, &mut volume, name, &[0, 0]), 5);
            let mut observed = [0; 12];
            let sentinel = [0xa5; 12];
            let cutoff = if name.ends_with('W') { 32768 } else { 65536 };
            for (capacity, result) in [(4, 5), (5, 4), (cutoff - 1, 4), (cutoff, 5),
                                       (cutoff + 4, 5), (cutoff + 5, 4), (65536, 5)] {
                assert!(image.memory.write_virt(output, &sentinel));
                assert_eq!(call(&mut image, &mut volume, name, &[capacity, output]), result);
                assert_eq!(image.memory.read_virt(output, &mut observed), observed.len());
                if result == 5 {
                    assert_eq!(observed, sentinel);
                } else {
                    assert_eq!(&observed[..bytes.len()], bytes);
                    assert_eq!(&observed[bytes.len()..], &sentinel[bytes.len()..]);
                }
            }
            assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 1234);
        }
        volume.0 = false;
        assert_eq!(call(&mut image, &mut volume, "GetLogicalDrives", &[]), 0);
        assert_eq!(call(&mut image, &mut volume, "GetLogicalDriveStringsW", &[5, output]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 2);
    }
}

#[test]
fn sp1_rpc_uuid_buffers_and_ownership_use_guest_width() {
    struct Entropy(bool);
    impl GuestServices for Entropy {
        fn random_bytes(&mut self, bytes: &mut [u8]) -> Result<(), u32> {
            bytes.fill(0x7f);
            if self.0 { Ok(()) } else { Err(0xc00000bb) }
        }
        fn call(&mut self, _: GuestAbi, _: Service, _: &[u64], _: &mut dyn GuestMemory) -> ServiceResult {
            unreachable!()
        }
    }
    let rpc = "rpcrt4.dll";
    let uuid = [0x33, 0x22, 0x11, 0, 0x55, 0x44, 0x77, 0x66,
                0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let base = image.thread.context.reg(X86Reg::Rsp) - 0x800;
        let (input, output, slot) = (base, base + 0x100, base + 0x200);
        let width = if x64 { 8 } else { 4 };
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);
        for (from, to, free, wide) in [
            ("UuidFromStringA", "UuidToStringA", "RpcStringFreeA", false),
            ("UuidFromStringW", "UuidToStringW", "RpcStringFreeW", true),
        ] {
            let encode = |text: &str| if wide {
                text.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>()
            } else { text.as_bytes().to_vec() };
            let mut bytes = [0; 18];
            for invalid in ["\0", "00112233-4455-6677-8899-aabbccddeefg\0",
                            "00112233-4455-6677-8899-aabbccddeeff0\0"] {
                assert!(image.memory.write_virt(input, &encode(invalid)));
                assert!(image.memory.write_virt(output, &[0xa5; 18]));
                assert_eq!(win32_value(&mut image, rpc, from, &[input, output]), 1705);
                assert_eq!(image.memory.read_virt(output, &mut bytes), bytes.len());
                assert_eq!(bytes, [0xa5; 18]);
            }
            assert_eq!(win32_value(&mut image, rpc, from, &[0, output]), 0);
            assert_eq!(image.memory.read_virt(output, &mut bytes), bytes.len());
            assert_eq!(&bytes[..16], &[0; 16]);
            assert!(image.memory.write_virt(input, &encode("00112233-4455-6677-8899-AABBCCDDEEFF\0")));
            assert_eq!(win32_value(&mut image, rpc, from, &[input, output]), 0);
            assert_eq!(image.memory.read_virt(output, &mut bytes), bytes.len());
            assert_eq!(&bytes[..16], &uuid);
            assert_eq!(&bytes[16..], &[0xa5; 2]);
            assert!(image.memory.write_virt(slot, &[0x5a; 9]));
            assert_eq!(win32_value(&mut image, rpc, to, &[output, slot]), 0);
            let pointer = if x64 { win32_u64(&mut image, slot) } else { u64::from(win32_u32(&mut image, slot)) };
            let formatted = encode("00112233-4455-6677-8899-aabbccddeeff\0");
            let mut observed = vec![0; formatted.len()];
            assert_eq!(image.memory.read_virt(pointer, &mut observed), formatted.len());
            assert_eq!(observed, formatted);
            assert_eq!(win32_value(&mut image, rpc, free, &[slot]), 0);
            assert_eq!(image.memory.read_virt(pointer, &mut observed), 0);
            let mut cleared = [0; 9];
            assert_eq!(image.memory.read_virt(slot, &mut cleared), cleared.len());
            assert_eq!(&cleared[..width], &vec![0; width]);
            assert_eq!(&cleared[width..], &vec![0x5a; 9 - width]);
            assert_eq!(win32_value(&mut image, rpc, free, &[slot]), 0);
            assert_eq!(win32_value(&mut image, rpc, free, &[0]), 87);
            assert!(image.memory.write_virt(slot, &input.to_le_bytes()[..width]));
            assert_eq!(win32_value(&mut image, rpc, free, &[slot]), 0);
            assert!(image.memory.probe_write(input, 1));
        }
        assert_eq!(win32_value(&mut image, rpc, "UuidCreateNil", &[output]), 0);
        assert_eq!(win32_u64(&mut image, output), 0);
        assert_eq!(win32_u64(&mut image, output + 8), 0);
        assert!(image.memory.write_virt(output, &[0x5a; 16]));
        for available in [false, true] {
            let result = if available { 0 } else { 1721 };
            assert_eq!(win32_call_with_services(&mut image, rpc, "UuidCreate", &[output], &mut Entropy(available)), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), result);
            let mut observed = [0; 16];
            assert_eq!(image.memory.read_virt(output, &mut observed), observed.len());
            let mut expected = if available { [0x7f; 16] } else { [0x5a; 16] };
            if available { expected[7] = 0x4f; expected[8] = 0xbf; }
            assert_eq!(observed, expected);
        }
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x1234);
    }
}

#[test]
fn sp1_rpc_uuid_queries_preserve_fields_status_and_null_as_nil() {
    let rpc = "rpcrt4.dll";
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let left = image.thread.context.reg(X86Reg::Rsp) - 0x101;
        let right = left - 0x32;
        let status = right - 0x12;
        for (name, args, expected) in [
            ("UuidCompare", &[0, 0, status][..], 0), ("UuidEqual", &[0, 0, status], 1),
            ("UuidIsNil", &[0, status], 1), ("UuidHash", &[0, status], 0),
        ] {
            assert!(image.memory.write_virt(status - 1, &[0xa5; 6]));
            assert_eq!(win32_value(&mut image, rpc, name, args), expected, "{name} ({x64})");
            let mut observed = [0; 6];
            assert_eq!(image.memory.read_virt(status - 1, &mut observed), observed.len());
            assert_eq!(observed, [0xa5, 0, 0, 0, 0, 0xa5]);
        }
        assert!(image.memory.write_virt(left, &[0; 16]));
        assert_eq!(win32_value(&mut image, rpc, "UuidEqual", &[left, 0, status]), 1);
        assert_eq!(win32_value(&mut image, rpc, "UuidIsNil", &[left, status]), 1);
        for (low, high) in [(0, 1), (4, 5), (6, 7), (15, 14)] {
            let mut first = [0; 16];
            let mut second = [0; 16];
            first[low] = 0xff;
            second[high] = 1;
            assert!(image.memory.write_virt(left, &first));
            assert!(image.memory.write_virt(right, &second));
            assert_eq!(win32_value(&mut image, rpc, "UuidCompare", &[left, right, status]), u64::from(u32::MAX));
            assert_eq!(win32_value(&mut image, rpc, "UuidCompare", &[right, left, status]), 1);
            assert_eq!(win32_value(&mut image, rpc, "UuidCompare", &[right, right, status]), 0);
            assert_eq!(win32_value(&mut image, rpc, "UuidEqual", &[left, right, status]), 0);
            assert_eq!(win32_value(&mut image, rpc, "UuidEqual", &[right, right, status]), 1);
        }
        assert_eq!(win32_value(&mut image, rpc, "UuidCompare", &[0, left, status]), u64::from(u32::MAX));
        assert_eq!(win32_value(&mut image, rpc, "UuidCompare", &[left, 0, status]), 1);
        assert_eq!(win32_value(&mut image, rpc, "UuidIsNil", &[right, status]), 0);
        assert!(image.memory.write_virt(left, &[0x33, 0x22, 0x11, 0, 0x55, 0x44, 0x77, 0x66,
                                                0x88, 0x99, 0xaa, 0xbb, 0x01, 0xdd, 0xee, 0xff]));
        assert_eq!(win32_value(&mut image, rpc, "UuidHash", &[left, status]), 0x00cd);

        if let Some(path) = std::env::var_os("NT61_TEST_SP1_RPC_QUERIES") {
            let directory = if x64 { "System32" } else { "SysWOW64" };
            let fixture = std::fs::read_to_string(path).unwrap();
            let decode = |value: &str| -> Vec<u8> {
                (0..value.len()).step_by(2).map(|index| u8::from_str_radix(&value[index..index+2], 16).unwrap()).collect()
            };
            let mut cases = std::collections::BTreeMap::new();
            for line in fixture.lines() {
                let fields: Vec<_> = line.split('\t').collect();
                let [arch, name, first, second, result, sentinel] = fields.as_slice() else { panic!("invalid UUID observation: {line}"); };
                if *arch != directory { continue; }
                *cases.entry(*name).or_insert(0) += 1;
                let mut store = |data: &str, pointer| {
                    if data == "-" { return 0; }
                    let bytes = decode(data);
                    assert_eq!(bytes.len(), 16);
                    assert!(image.memory.write_virt(pointer, &bytes));
                    pointer
                };
                let left = store(first, left);
                let right = store(second, right);
                let binary = [left, right, status];
                let unary = [left, status];
                let args = if matches!(*name, "UuidCompare" | "UuidEqual") { &binary[..] } else { &unary[..] };
                assert!(image.memory.write_virt(status - 1, &[0xa5; 6]));
                assert_eq!(win32_value(&mut image, rpc, name, args), u64::from_str_radix(result, 16).unwrap(), "{line}");
                let mut observed = [0; 6];
                assert_eq!(image.memory.read_virt(status - 1, &mut observed), observed.len());
                assert_eq!(observed.as_slice(), decode(sentinel), "{line}");
            }
            assert_eq!(cases, [("UuidCompare", 85), ("UuidEqual", 85), ("UuidHash", 66),
                               ("UuidIsNil", 66)].into_iter().collect(), "{directory} differential coverage");
        }
    }
}

#[test]
fn sp1_rpc_binding_composition_preserves_escaped_text_and_rpc_string_ownership() {
    const RPC: &str = "rpcrt4.dll";
    let observations = std::env::var_os("NT61_TEST_SP1_RPC_BINDINGS")
        .map(|path| std::fs::read_to_string(path).unwrap());
    let decode = |hex: &str| -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len()).step_by(2).map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap()).collect()
    };
    for (x64, directory, width) in [(true, "System32", 8), (false, "SysWOW64", 4)] {
        let mut image = win32_image(x64);
        let output = image.thread.context.reg(X86Reg::Rsp) - 0x101;
        let mut check = |name: &str, inputs: [Option<Vec<u8>>; 5], wants_output: bool, status: u64, expected: Option<Vec<u8>>| {
            let mut arguments = [0; 6];
            for (index, input) in inputs.into_iter().enumerate() {
                if let Some(input) = input {
                    arguments[index] = output - 0x100 * (1 + index as u64);
                    assert!(image.memory.write_virt(arguments[index], &input));
                }
            }
            arguments[5] = if wants_output { output } else { 0 };
            let mut observed = [0xa5; 10];
            assert!(image.memory.write_virt(output - 1, &observed));
            assert_eq!(win32_value(&mut image, RPC, name, &arguments), status, "{directory}/{name}");
            assert_eq!(image.memory.read_virt(output - 1, &mut observed), observed.len());
            assert_eq!(observed[0], 0xa5);
            assert_eq!(&observed[width + 1..], &[0xa5; 10][width + 1..]);
            if let Some(expected) = expected {
                assert!(wants_output);
                let pointer = if x64 { win32_u64(&mut image, output) } else { u64::from(win32_u32(&mut image, output)) };
                let mut text = vec![0xa5; expected.len()];
                assert_eq!(image.memory.read_virt(pointer, &mut text), expected.len());
                assert_eq!(text, expected, "{directory}/{name}");
                let free = if name.ends_with('W') { "RpcStringFreeW" } else { "RpcStringFreeA" };
                assert_eq!(win32_value(&mut image, RPC, free, &[output]), 0);
                assert_eq!(image.memory.read_virt(pointer, &mut text), 0);
                assert_eq!(image.memory.read_virt(output - 1, &mut observed), observed.len());
                assert_eq!(&observed[1..width + 1], &[0; 8][..width]);
                assert_eq!((observed[0], observed[width + 1]), (0xa5, 0xa5));
            } else {
                assert_eq!(observed, [0xa5; 10]);
            }
        };
        for (name, wide) in [("RpcStringBindingComposeA", false), ("RpcStringBindingComposeW", true)] {
            let encode = |s: &str| if wide { s.encode_utf16().flat_map(u16::to_le_bytes).collect() } else { s.as_bytes().to_vec() };
            check(name, [None, Some(encode("ncalrpc\0")), None, None, Some(encode("a=b,c=d\0"))],
                  true, 0, Some(encode("ncalrpc:[,a=b\\,c=d]\0")));
            check(name, [Some(encode("invalid\0")), None, None, None, None], true, 1705, None);
            if wide {
                check(name, [None, None, Some(encode("雪😀\0")), None, None],
                      true, 0, Some(encode(":雪😀\0")));
            }
            if let Some(observations) = &observations {
                let mut count = 0;
                for line in observations.lines() {
                    let fields: Vec<_> = line.split('\t').collect();
                    let [arch, api, object, protocol, address, endpoint, options, output, status, result] = fields.as_slice() else {
                        panic!("invalid RPC binding observation: {line}");
                    };
                    if (*arch, *api) != (directory, name) { continue; }
                    assert!(matches!(*output, "0" | "1"));
                    check(api, [object, protocol, address, endpoint, options].map(|field| (*field != "-").then(|| decode(field))),
                          *output == "1", status.parse().unwrap(), (*result != "preserved").then(|| decode(result)));
                    count += 1;
                }
                assert_eq!(count, 19, "{directory}/{name}");
            }
        }
    }
}

#[test]
fn sp1_rpc_binding_parse_preserves_optional_slots_and_returns_owned_strings() {
    let observations = std::env::var_os("NT61_TEST_SP1_RPC_PARSE")
        .map(|path| std::fs::read_to_string(path).unwrap());
    const RPC: &str = "rpcrt4.dll";
    let decode = |hex: &str| (0..hex.len()).step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap()).collect::<Vec<_>>();
    for (x64, directory) in [(true, "System32"), (false, "SysWOW64")] {
        let mut image = win32_image(x64);
        let input = image.thread.context.reg(X86Reg::Rsp) - 0x200;
        let destinations: [u64; 5] = core::array::from_fn(|index| input + 0x81 + 16 * index as u64);
        let width = if x64 { 8 } else { 4 };
        for (name, free) in [("RpcStringBindingParseA", "RpcStringFreeA"), ("RpcStringBindingParseW", "RpcStringFreeW")] {
            let mut check = |encoded: Option<Vec<u8>>, mask: u32, status, expected: [Option<Vec<u8>>; 5]| {
                let source = if let Some(encoded) = &encoded {
                    assert!(image.memory.write_virt(input, encoded)); input
                } else { 0 };
                let mut args = [source; 6];
                for (index, dest) in destinations.iter().copied().enumerate() {
                    args[index + 1] = if mask & (1 << index) == 0 { 0 } else { dest };
                    assert!(image.memory.write_virt(dest - 1, &[0xa5; 10]));
                }
                assert_eq!(win32_value(&mut image, RPC, name, &args), status,
                           "{directory}/{name} {encoded:?}, mask {mask:#x}");
                for (dest, expected) in destinations.into_iter().zip(expected) {
                    let mut slot = [0; 10];
                    assert_eq!(image.memory.read_virt(dest - 1, &mut slot), slot.len());
                    assert_eq!((slot[0], slot[width + 1]), (0xa5, 0xa5));
                    if let Some(expected) = expected {
                        let pointer = if x64 { win32_u64(&mut image, dest) } else { u64::from(win32_u32(&mut image, dest)) };
                        let mut observed = vec![0xa5; expected.len()];
                        assert_eq!(image.memory.read_virt(pointer, &mut observed), expected.len());
                        assert_eq!(observed, expected, "{directory}/{name} {encoded:?}, mask {mask:#x}, slot {dest:#x}");
                        assert_eq!(win32_value(&mut image, RPC, free, &[dest]), 0);
                        assert_eq!(image.memory.read_virt(pointer, &mut observed), 0);
                    } else {
                        assert_eq!(slot, [0xa5; 10]);
                    }
                }
            };
            let encode = |text: &str| if name.ends_with('W') {
                text.encode_utf16().flat_map(u16::to_le_bytes).collect()
            } else { text.as_bytes().to_vec() };
            check(Some(encode("ncalrpc:[ep\\,2,foo=x]\0")), 25, 0,
                [Some(encode("\0")), None, None, Some(encode("ep,2\0")), Some(encode("foo=x\0"))]);
            check(Some(encode("invalid@ncalrpc:\0")), 31, 1705, [None, None, None, None, None]);
            if let Some(observations) = &observations {
                let mut count = 0;
                for line in observations.lines() {
                    let row: Vec<_> = line.split('\t').collect();
                    let [arch, api, source, mask, status, uuid, protocol, network, endpoint, options] = row.as_slice() else {
                        panic!("invalid RPC parse observation: {line}");
                    };
                    if (*arch, *api) != (directory, name) { continue; }
                    check((*source != "-").then(|| decode(source)), mask.parse().unwrap(), status.parse().unwrap(),
                        [uuid, protocol, network, endpoint, options].map(|field| (*field != "preserved").then(|| decode(field))));
                    count += 1;
                }
                assert_eq!(count, 65, "{directory}/{name}");
            }
        }
    }
}

#[test]
fn sp1_winmm_version_reports_the_same_mmsystem_revision_in_both_machines() {
    let observations = std::env::var_os("NT61_TEST_SP1_WINMM_VERSION")
        .map(|path| std::fs::read_to_string(path).unwrap());
    for (x64, directory) in [(true, "System32"), (false, "SysWOW64")] {
        let mut image = win32_image(x64);
        let name = "mmsystemGetVersion";
        let version = win32_value(&mut image, "winmm.dll", name, &[]);
        assert_eq!(version, 0x030a);
        if let Some(observations) = &observations {
            assert!(observations.lines().any(|line| line == format!("{directory}\t{name}\t{version}")));
        }
    }
}

#[test]
fn rpc_and_ole_share_task_memory_in_both_guest_machines() {
    let rpc = "rpcrt4.dll";
    let ole = "ole32.dll";
    let kernel = "kernel32.dll";
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        win32_value(&mut image, kernel, "SetLastError", &[0x1234]);
        for (alloc_dll, alloc, free_dll, free) in [
            (rpc, "NdrOleAllocate", ole, "CoTaskMemFree"),
            (ole, "CoTaskMemAlloc", rpc, "NdrOleFree"),
        ] {
            for size in [0, 1, 17, 4097] {
                let pointer = win32_value(&mut image, alloc_dll, alloc, &[size]);
                assert_ne!(pointer, 0);
                assert!(image.memory.probe_write(pointer, size.max(1) as usize));
                assert!(image.memory.write_virt(pointer + size.saturating_sub(1), &[0xa5]));
                win32_value(&mut image, free_dll, free, &[pointer]);
                assert!(!image.memory.probe_write(pointer, 1));
            }
            let too_large = if x64 { u64::MAX } else { u64::from(u32::MAX) };
            assert_eq!(win32_value(&mut image, alloc_dll, alloc, &[too_large]), 0);
            win32_value(&mut image, free_dll, free, &[0]);
        }
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 0x1234);
    }
}

#[test]
fn packaged_rpc_and_winmm_execute_through_both_guest_iats() {
    let Some(stage) = std::env::var_os("NT61_TEST_RUNTIME_SYSTEM") else {
        return;
    };
    struct PackagedLibrary<'a> {
        directory: std::path::PathBuf,
        dll: &'a str,
        mode: DecodeMode,
    }
    impl ImportResolver for PackagedLibrary<'_> {
        fn read_library(&mut self, name: &str, mode: DecodeMode) -> Result<Vec<u8>, u32> {
            assert_eq!((name, mode), (self.dll, self.mode));
            Ok(std::fs::read(self.directory.join(name)).unwrap())
        }
    }
    struct Clock;
    impl GuestServices for Clock {
        fn unbiased_interrupt_time(&mut self) -> Result<u64, u32> { Ok(170_000) }
        fn call(&mut self, _: GuestAbi, _: Service, _: &[u64], _: &mut dyn GuestMemory) -> ServiceResult {
            unreachable!()
        }
    }
    for (mode, directory) in [(DecodeMode::X86, "SysWOW64"), (DecodeMode::X64, "System32")] {
        let x64 = mode == DecodeMode::X64;
        for (dll, name, ordinal, argument_count) in [
            ("rpcrt4.dll", "UuidCreateNil", None, 1),
            ("rpcrt4.dll", "UuidHash", Some(if x64 { 526 } else { 518 }), 2),
            ("rpcrt4.dll", "NdrOleAllocate", None, 1),
            ("rpcrt4.dll", "NdrOleAllocate", Some(if x64 { 271 } else { 262 }), 1),
            ("rpcrt4.dll", "NdrOleFree", Some(if x64 { 272 } else { 263 }), 1),
            ("rpcrt4.dll", "RpcStringBindingComposeA", None, 6),
            ("rpcrt4.dll", "RpcStringBindingComposeA", Some(if x64 { 506 } else { 498 }), 6),
            ("rpcrt4.dll", "RpcStringBindingComposeW", None, 6),
            ("rpcrt4.dll", "RpcStringBindingComposeW", Some(if x64 { 507 } else { 499 }), 6),
            ("rpcrt4.dll", "RpcStringBindingParseA", None, 6),
            ("rpcrt4.dll", "RpcStringBindingParseA", Some(if x64 { 508 } else { 500 }), 6),
            ("rpcrt4.dll", "RpcStringBindingParseW", None, 6),
            ("rpcrt4.dll", "RpcStringBindingParseW", Some(if x64 { 509 } else { 501 }), 6),
            ("rpcrt4.dll", "RpcNetworkIsProtseqValidA", None, 1),
            ("rpcrt4.dll", "RpcNetworkIsProtseqValidA", Some(if x64 { 435 } else { 427 }), 1),
            ("rpcrt4.dll", "RpcNetworkIsProtseqValidW", None, 1),
            ("rpcrt4.dll", "RpcNetworkIsProtseqValidW", Some(if x64 { 436 } else { 428 }), 1),
            ("winmm.dll", "mmsystemGetVersion", None, 0),
            ("winmm.dll", "mmsystemGetVersion", Some(if x64 { 134 } else { 141 }), 0),
            ("winmm.dll", "timeGetSystemTime", Some(if x64 { 140 } else { 150 }), 2),
            ("winmm.dll", "mmioStringToFOURCCA", None, 2),
            ("winmm.dll", "mmioStringToFOURCCW", Some(if x64 { 132 } else { 139 }), 2),
        ] {
            let prefix: &[u8] = match (x64, argument_count) {
                (true, 6) => &[0x48, 0x83, 0xec, 0x38, 0x48, 0x89, 0x44, 0x24, 0x20, 0x4c, 0x89, 0x54, 0x24, 0x28],
                (true, _) => &[0x48, 0x83, 0xec, 0x28],
                (false, 6) => &[0x56, 0x50, 0x53, 0x57, 0x52, 0x51],
                (false, 2) => &[0x52, 0x51],
                (false, 1) => &[0x51],
                (false, 0) => &[],
                _ => unreachable!(),
            };
            let suffix: &[u8] = match (x64, argument_count) {
                (true, 6) => &[0x48, 0x83, 0xc4, 0x38, 0xeb, 0xfe],
                (true, _) => &[0x48, 0x83, 0xc4, 0x28, 0xeb, 0xfe],
                (false, _) => &[0xeb, 0xfe],
            };
            let mut resolver = PackagedLibrary {
                directory: std::path::Path::new(&stage).join("Windows").join(directory),
                dll,
                mode,
            };
            let executable = imported_call_fixture(x64, dll, name, ordinal, prefix, suffix);
            let mut image = GuestImage::load_linked(&executable, &mut resolver).unwrap();
            let stack = image.thread.context.reg(X86Reg::Rsp);
            let output = stack - 0x100;
            let mut bytes = [0xa5; 16];
            assert!(image.memory.write_virt(output, &bytes));
            let hash = name == "UuidHash";
            let input = output - 32;
            let fourcc = name.starts_with("mmioStringToFOURCC");
            let compose = name.starts_with("RpcStringBindingCompose");
            let parse = name.starts_with("RpcStringBindingParse");
            let protocol = name.starts_with("RpcNetworkIsProtseqValid");
            let version = name == "mmsystemGetVersion";
            let task_allocate = name == "NdrOleAllocate";
            let task_free = name == "NdrOleFree";
            let encode = |text: &str| -> Vec<u8> {
                if name.ends_with('W') { text.encode_utf16().flat_map(u16::to_le_bytes).collect() }
                else { text.as_bytes().to_vec() }
            };
            if hash {
                let mut uuid = [0; 16];
                uuid[1] = 7;
                assert!(image.memory.write_virt(input, &uuid));
            } else if fourcc {
                let text: &[u8] = if name.ends_with('W') { b"r\0i\0f\0f\0\0\0" } else { b"riff\0" };
                assert!(image.memory.write_virt(input, text));
            } else if protocol {
                assert!(image.memory.write_virt(input, &encode("ncacn_IP_TCP\0")));
            }
            if compose {
                assert!(image.memory.write_virt(input, &encode("ncalrpc\0")));
                let options = input - 32;
                assert!(image.memory.write_virt(options, &encode("a=b,c=d\0")));
                image.thread.context.set_reg(X86Reg::Rcx, 0);
                image.thread.context.set_reg(X86Reg::Rdx, input);
                image.thread.context.set_reg(if x64 { X86Reg::R8 } else { X86Reg::Rdi }, 0);
                image.thread.context.set_reg(if x64 { X86Reg::R9 } else { X86Reg::Rbx }, 0);
                image.thread.context.set_reg(X86Reg::Rax, options);
                image.thread.context.set_reg(if x64 { X86Reg::R10 } else { X86Reg::Rsi }, output);
            } else if parse {
                let input = output - 80;
                assert!(image.memory.write_virt(input, &encode("ncalrpc:[ep\\,2,foo=x]\0")));
                image.thread.context.set_reg(X86Reg::Rcx, input);
                image.thread.context.set_reg(X86Reg::Rdx, 0);
                image.thread.context.set_reg(if x64 { X86Reg::R8 } else { X86Reg::Rdi }, 0);
                image.thread.context.set_reg(if x64 { X86Reg::R9 } else { X86Reg::Rbx }, 0);
                image.thread.context.set_reg(X86Reg::Rax, output);
                image.thread.context.set_reg(if x64 { X86Reg::R10 } else { X86Reg::Rsi }, 0);
            } else {
                let first = if hash || fourcc || protocol { input } else if task_allocate { 17 }
                    else if task_free { 0 } else { output };
                image.thread.context.set_reg(X86Reg::Rcx, first);
                image.thread.context.set_reg(X86Reg::Rdx, if fourcc { 0x10 } else if hash { output } else { 12 });
            }
            assert_eq!(image.run(100, &mut Clock), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.rip, image.image_base + 0x1000 + (prefix.len() + 6 + suffix.len() - 2) as u64);
            assert_eq!(image.thread.context.reg(X86Reg::Rsp), stack);
            let value = if fourcc { 0x46464952 } else if hash { 0x700 } else if version { 0x030a } else { 0 };
            let observed = image.thread.context.reg(X86Reg::Rax);
            if task_allocate {
                assert_ne!(observed, 0);
                assert!(image.memory.probe_write(observed, 17));
            } else {
                assert_eq!(observed, value, "{directory}/{dll}!{name}");
            }
            assert_eq!(image.memory.read_virt(output, &mut bytes), bytes.len());
            let mut expected = [0; 16];
            if name == "timeGetSystemTime" {
                expected[0] = 1;
                expected[4] = 17;
                expected[8..].fill(0xa5);
            } else if hash {
                expected[4..].fill(0xa5);
            } else if fourcc || version || protocol || task_allocate || task_free {
                expected.fill(0xa5);
            } else if compose || parse {
                let text = encode(if compose { "ncalrpc:[,a=b\\,c=d]\0" } else { "ep,2\0" });
                let mut actual = vec![0; text.len()];
                let pointer = if x64 { win32_u64(&mut image, output) } else { u64::from(win32_u32(&mut image, output)) };
                assert_eq!(image.memory.read_virt(pointer, &mut actual), text.len());
                assert_eq!(actual, text, "{directory}/{dll}!{name} {ordinal:?}");
                let width = if x64 { 8 } else { 4 };
                expected[..width].copy_from_slice(&pointer.to_le_bytes()[..width]);
                expected[width..].fill(0xa5);
            }
            assert_eq!(bytes, expected);
        }
    }
}

#[test]
fn sp1_rpc_protocol_validation_distinguishes_invalid_and_unsupported_sequences() {
    let observations = std::env::var_os("NT61_TEST_SP1_RPC_PROTOCOLS")
        .map(|path| std::fs::read_to_string(path).unwrap());
    let dll = "rpcrt4.dll";
    for (x64, directory) in [(true, "System32"), (false, "SysWOW64")] {
        let mut image = win32_image(x64);
        let input = image.thread.context.reg(X86Reg::Rsp) - 0x801;
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[1234]);
        for api in ["RpcNetworkIsProtseqValidA", "RpcNetworkIsProtseqValidW"] {
            for (name, expected) in [("ncalrpc\0", 0), ("NCALRPC\0", 1704), ("ncacn_IP_TCP\0", 0),
                                     ("ncacn_\0", 1703), ("ncadg_ipx\0", 1703), ("ncadg_cluster\0", 0)] {
                let bytes: Vec<u8> = if api.ends_with('W') {
                    name.encode_utf16().flat_map(u16::to_le_bytes).collect()
                } else {
                    name.as_bytes().to_vec()
                };
                assert!(image.memory.write_virt(input, &bytes));
                assert_eq!(win32_value(&mut image, dll, api, &[input]), expected, "{directory}/{api}: {name:?}");
            }
            if let Some(observations) = &observations {
                let mut count = 0;
                for line in observations.lines() {
                    let mut columns = line.split('\t');
                    let (arch, name, hex, status) = (columns.next().unwrap(), columns.next().unwrap(),
                                                    columns.next().unwrap(), columns.next().unwrap());
                    assert!(columns.next().is_none());
                    if (arch, name) != (directory, api) { continue; }
                    let bytes: Vec<_> = (0..hex.len()).step_by(2)
                        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap()).collect();
                    assert!(image.memory.write_virt(input, &bytes));
                    assert_eq!(win32_value(&mut image, dll, api, &[input]), status.parse::<u64>().unwrap(), "{line}");
                    count += 1;
                }
                assert_eq!(count, 35, "{directory}/{api}");
            }
            let mut fault = win32_image(x64);
            assert!(matches!(win32_call(&mut fault, dll, api, &[0]), ImageRunResult::Fault(StopReason::DataFault { .. })));
        }
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1234);
    }
}

#[test]
fn sp1_winmm_fourcc_preserves_byte_order_padding_and_flag_mask() {
    for x64 in [false, true] {
        let directory = if x64 { "System32" } else { "SysWOW64" };
        let mut image = win32_image(x64);
        let input = image.thread.context.reg(X86Reg::Rsp) - 0x401;
        for (name, bytes, flags, expected) in [
            ("mmioStringToFOURCCA", None, 0, 0),
            ("mmioStringToFOURCCA", Some(&b"\0"[..]), 0, 0x20202020),
            ("mmioStringToFOURCCA", Some(&b"rIfFa"[..]), 0x8000_0000, u64::from(u32::from_le_bytes(*b"rIfF"))),
            ("mmioStringToFOURCCA", Some(&b"avi\0"[..]), 0x8000_0010, 0x20495641),
            ("mmioStringToFOURCCA", Some(&b"\xff\xe9\x9a\0"[..]), 0x10, 0x208ac99f),
            ("mmioStringToFOURCCW", Some(&b"a\0v\0i\0\0\0"[..]), 0x10, 0x20495641),
            ("mmioStringToFOURCCW", Some(&b"\xe9\0\xac\x20\0\0"[..]), 0, 0x202080e9),
            ("mmioStringToFOURCCW", Some(&b"\x41\xff\x56\xff\x49\xff\0\0"[..]), 0x10, 0x20495641),
            ("mmioStringToFOURCCW", Some(&b"\x60\x4fZ\0\0\0"[..]), 0, 0x20205a3f),
        ] {
            let pointer = if let Some(bytes) = bytes {
                assert!(image.memory.write_virt(input, bytes));
                input
            } else {
                0
            };
            assert_eq!(win32_value(&mut image, "winmm.dll", name, &[pointer, flags]), expected, "{directory}/{name}");
        }
        for (name, pointer) in [("mmioStringToFOURCCA", 1), ("mmioStringToFOURCCW", 0)] {
            let mut invalid_image = win32_image(x64);
            assert!(matches!(win32_call(&mut invalid_image, "winmm.dll", name, &[pointer, 0]), ImageRunResult::Fault(StopReason::DataFault { .. })));
        }
        if let Some(path) = std::env::var_os("NT61_TEST_SP1_WINMM_FOURCC") {
            let fixture = std::fs::read_to_string(path).unwrap();
            let mut counts = std::collections::BTreeMap::new();
            for line in fixture.lines() {
                let fields: Vec<_> = line.split('\t').collect();
                let [arch, name, flags, encoded, result] = fields.as_slice() else { panic!("invalid FOURCC observation: {line}"); };
                if *arch != directory { continue; }
                *counts.entry(*name).or_insert(0) += 1;
                let pointer = if *encoded == "-" {
                    0
                } else {
                    let bytes: Vec<_> = encoded.as_bytes().chunks_exact(2).map(|pair| {
                        u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()
                    }).collect();
                    assert!(image.memory.write_virt(input, &bytes));
                    input
                };
                let flags = u64::from_str_radix(flags, 16).unwrap();
                let expected = u64::from_str_radix(result, 16).unwrap();
                assert_eq!(win32_call(&mut image, "winmm.dll", name, &[pointer, flags]), ImageRunResult::Yielded, "{line}");
                assert_eq!(image.thread.context.reg(X86Reg::Rax), expected, "{line}");
            }
            assert_eq!(counts, [("mmioStringToFOURCCA", 72), ("mmioStringToFOURCCW", 76)].into_iter().collect());
        }
    }
}

#[test]
fn sp1_winmm_timer_validates_sizes_and_replays_fixed_resolution() {
    use arch::common::btl::nt61::TimeAdjustment;
    struct Clock { samples: u32, interrupt_time: u64, increment: u32 }
    impl GuestServices for Clock {
        fn unbiased_interrupt_time(&mut self) -> Result<u64, u32> {
            self.samples += 1;
            Ok(self.interrupt_time)
        }
        fn time_adjustment(&mut self) -> Result<TimeAdjustment, u32> {
            Ok(TimeAdjustment { adjustment: self.increment, increment: self.increment, disabled: true })
        }
        fn call(&mut self, _: GuestAbi, _: Service, _: &[u64], _: &mut dyn GuestMemory) -> ServiceResult {
            unreachable!()
        }
    }
    let observations = std::env::var_os("NT61_TEST_SP1_WINMM_TIMERS")
        .map(|path| std::fs::read_to_string(path).unwrap());
    for (x64, directory) in [(true, "System32"), (false, "SysWOW64")] {
        let mut image = win32_image(x64);
        let output = image.thread.context.reg(X86Reg::Rsp) - 0x800;
        let mut clock = Clock { samples: 0, interrupt_time: ((1u64 << 32) + 17) * 10_000 + 9_999, increment: 10_000 };
        let call = |image: &mut GuestImage, clock: &mut Clock, name, args: &[u64]| {
            assert_eq!(win32_call_with_services(image, "winmm.dll", name, args, clock), ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);
        assert!(image.memory.write_virt(output, &[0xa5; 16]));
        assert_eq!(call(&mut image, &mut clock, "timeGetSystemTime", &[0, 12]), 129);
        assert_eq!(call(&mut image, &mut clock, "timeGetSystemTime", &[output, 11]), 129);
        assert_eq!(call(&mut image, &mut clock, "timeGetDevCaps", &[0, 8]), 97);
        assert_eq!(call(&mut image, &mut clock, "timeGetDevCaps", &[output, 7]), 97);
        assert_eq!(clock.samples, 0);
        assert_eq!(win32_u64(&mut image, output), 0xa5a5a5a5a5a5a5a5);
        assert_eq!(call(&mut image, &mut clock, "timeGetSystemTime", &[output, 12]), 0);
        assert_eq!(win32_u32(&mut image, output), 1);
        assert_eq!(win32_u32(&mut image, output + 4), 17);
        assert_eq!(win32_u64(&mut image, output + 8), 0xa5a5a5a5a5a5a5a5);
        assert_eq!(call(&mut image, &mut clock, "timeGetTime", &[]), 17);
        assert_eq!(call(&mut image, &mut clock, "timeGetDevCaps", &[output, 8]), 0);
        assert_eq!(win32_u32(&mut image, output), 1);
        assert_eq!(win32_u32(&mut image, output + 4), 1_000_000);
        assert_eq!(win32_u64(&mut image, output + 8), 0xa5a5a5a5a5a5a5a5);
        for name in ["timeBeginPeriod", "timeEndPeriod"] {
            assert_eq!(call(&mut image, &mut clock, name, &[0]), 97);
            for period in [1, 16, 1_000_001] {
                assert_eq!(call(&mut image, &mut clock, name, &[period]), 0);
            }
        }
        assert_eq!(clock.samples, 2);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x1234);
        if let Some(observations) = &observations {
            let mut count = 0;
            for line in observations.lines() {
                let row: Vec<_> = line.split('\t').collect();
                let [arch, api, resolution, value, present, size, status, bytes] = row.as_slice() else {
                    panic!("invalid WinMM timer observation: {line}");
                };
                if *arch != directory { continue; }
                let size = size.parse::<u64>().unwrap();
                let args = [if *present == "1" { output } else { 0 }, size];
                let args = match *api {
                    "timeGetTime" => &args[..0],
                    "timeGetDevCaps" | "timeGetSystemTime" => &args[..],
                    _ => &args[1..],
                };
                clock.interrupt_time = value.parse::<u64>().unwrap();
                clock.increment = resolution.parse::<u32>().unwrap() * 10_000;
                let mut result = [0xa5; 18];
                assert!(image.memory.write_virt(output - 1, &result));
                assert_eq!(call(&mut image, &mut clock, api, args), status.parse::<u64>().unwrap(), "{line}");
                assert_eq!(image.memory.read_virt(output - 1, &mut result), result.len());
                assert_eq!(result.map(|byte| format!("{byte:02x}")).concat(), *bytes, "{line}");
                count += 1;
            }
            assert_eq!(count, 108, "{directory}");
        }
    }
}

#[test]
fn edit_font_uses_a_copied_logfont_and_retains_only_guest_handles() {
    use arch::common::btl::{dialog_wire as wire, io::{IoHost, IoServices}};

    #[derive(Default)]
    struct Host {
        font_requests: Vec<wire::Packet>,
        reject_font: bool,
    }
    impl IoHost for Host {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { unreachable!() }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
        fn create_font_w(&mut self, _: &[u8; 92]) -> Option<u64> { Some(0x1234_5678_8765_4321) }
        fn desktop_dialog(&mut self, request: &[u8]) -> Result<Vec<u8>, u32> {
            let mut packet = wire::Packet::decode(request).unwrap();
            assert_eq!(packet.values[0], wire::WINDOW);
            if packet.values[8] == wire::WM_SETFONT {
                self.font_requests.push(packet);
                if self.reject_font { packet.values[19] = 6; }
            }
            packet.values[1] = wire::ACCEPTED;
            let mut response = vec![0; wire::PACKET_SIZE];
            packet.encode(&mut response);
            Ok(response)
        }
    }

    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let mut services = IoServices::new(Host::default());
        let stack = image.thread.context.reg(X86Reg::Rsp) - 0x100;
        image.thread.context.set_reg(X86Reg::Rsp, stack);
        let call = |image: &mut GuestImage, services: &mut IoServices<Host>, dll, name, args: &[u64]| {
            assert_eq!(win32_call_with_services(image, dll, name, args, services), ImageRunResult::Yielded, "{dll}!{name}");
            image.thread.context.reg(X86Reg::Rax)
        };
        let class = stack - 0x200;
        let logical = class + 0x40;
        let mut description = [0; 92];
        description[..4].copy_from_slice(&(-22i32).to_le_bytes());
        assert!(image.memory.write_virt(class, b"E\0d\0i\0t\0\0\0"));
        assert!(image.memory.write_virt(logical, &description));
        let font = call(&mut image, &mut services, "gdi32.dll", "CreateFontIndirectW", &[logical]);
        assert!((1..=u64::from(u32::MAX)).contains(&font));
        assert!(image.memory.write_virt(logical, &[0; 92]));
        let hwnd = call(&mut image, &mut services, "user32.dll", "CreateWindowExW",
            &[0, class, 0, 0, 0, 0, 200, 120, 0, 0, 0, 0]);
        assert_ne!(hwnd, 0);
        let send = |image: &mut GuestImage, services: &mut IoServices<Host>, name, message, font, redraw| {
            call(image, services, "user32.dll", name, &[hwnd, u64::from(message), font, redraw])
        };
        assert_eq!(send(&mut image, &mut services, "SendMessageW", wire::WM_GETFONT, 0, 0), 0);
        assert_eq!(send(&mut image, &mut services, "SendMessageW", wire::WM_SETFONT, font, 1), 0);
        assert_eq!(send(&mut image, &mut services, "SendMessageA", wire::WM_GETFONT, 0, 0), font);
        assert_eq!(send(&mut image, &mut services, "SendMessageA", wire::WM_SETFONT, font + 1, 0), 0);
        assert_eq!(services.host.font_requests.len(), 1);
        let packet = &services.host.font_requests[0];
        assert_eq!(packet.values[9..13], [0; 4]);
        assert_eq!(packet.values[24], 1);
        assert_eq!(packet.text[1][..92], description);

        services.host.reject_font = true;
        assert_eq!(send(&mut image, &mut services, "SendMessageW", wire::WM_SETFONT, 0, 0), 0);
        assert_eq!(send(&mut image, &mut services, "SendMessageW", wire::WM_GETFONT, 0, 0), font);
        services.host.reject_font = false;
        assert_eq!(send(&mut image, &mut services, "SendMessageW", wire::WM_SETFONT, 0, 0), 0);
        assert_eq!(send(&mut image, &mut services, "SendMessageW", wire::WM_GETFONT, 0, 0), 0);
        assert_eq!(services.host.font_requests.last().unwrap().values[24], 0);
    }
}

#[test]
fn winsock_sockets_obey_process_lifetime_and_socket_errors() {
    use arch::common::btl::{io::{IoHost, IoServices}, nt61::SocketKind};

    #[derive(Default)]
    struct SocketHost {
        opened: Vec<SocketKind>,
        closed: Vec<u32>,
    }
    impl IoHost for SocketHost {
        fn open_socket(&mut self, kind: SocketKind) -> Result<u32, u32> {
            self.opened.push(kind);
            Ok(self.opened.len() as u32 + 500)
        }

        fn close_socket(&mut self, socket: u32) -> Result<(), u32> {
            self.closed.push(socket);
            Ok(())
        }

        fn open_read(&mut self, _: &str) -> Result<(), u32> { Err(0xc000_0034) }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { Err(0xc000_0034) }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { Ok(()) }
    }

    fn call(image: &mut GuestImage, services: &mut IoServices<SocketHost>, name: &str, args: &[u64]) -> u64 {
        assert_eq!(win32_call_with_services(image, "ws2_32.dll", name, args, services), ImageRunResult::Yielded, "{name}");
        image.thread.context.reg(X86Reg::Rax)
    }

    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let mut services = IoServices::new(SocketHost::default());
        let invalid_socket = if x64 { u64::MAX } else { u64::from(u32::MAX) };
        let output = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        assert_eq!(call(&mut image, &mut services, "socket", &[2, 1, 6]), invalid_socket);
        assert_eq!(call(&mut image, &mut services, "WSAGetLastError", &[]), 10093);
        for _ in 0..2 {
            assert_eq!(call(&mut image, &mut services, "WSAStartup", &[0x0202, output]), 0);
        }
        assert_eq!(call(&mut image, &mut services, "socket", &[2, 1, 17]), invalid_socket);
        assert_eq!(call(&mut image, &mut services, "WSAGetLastError", &[]), 10041);
        let tcp = call(&mut image, &mut services, "socket", &[2, 1, 6]);
        let udp = call(&mut image, &mut services, "socket", &[2, 2, 17]);
        assert_ne!(tcp, udp);
        assert_eq!(services.host.opened, [SocketKind::TcpV4, SocketKind::UdpV4]);
        let mut other = IoServices::new(SocketHost::default());
        assert_eq!(other.close_socket(tcp), Err(10038));
        assert_eq!(call(&mut image, &mut services, "closesocket", &[tcp]), 0);
        assert_eq!(call(&mut image, &mut services, "closesocket", &[tcp]), u64::from(u32::MAX));
        assert_eq!(call(&mut image, &mut services, "WSAGetLastError", &[]), 10038);
        assert_eq!(call(&mut image, &mut services, "WSACleanup", &[]), 0);
        assert_eq!(services.host.closed, [501]);
        assert_eq!(call(&mut image, &mut services, "WSACleanup", &[]), 0);
        assert_eq!(services.host.closed, [501, 502]);
        assert_eq!(services.close_socket(udp), Err(10038));
    }
}

#[test]
fn winsock_tcp_transfers_bytes_through_the_owned_endpoint() {
    use arch::common::btl::{io::{IoHost, IoServices}, nt61::SocketKind};

    #[derive(Default)]
    struct TcpHost { sent: Vec<u8>, receives: usize }
    impl IoHost for TcpHost {
        fn open_socket(&mut self, kind: SocketKind) -> Result<u32, u32> {
            assert_eq!(kind, SocketKind::TcpV4);
            Ok(801)
        }
        fn connect_tcp(&mut self, socket: u32, ip: [u8; 4], port: u16) -> Result<(), u32> {
            assert_eq!((socket, ip, port), (801, [192, 0, 2, 12], 8080));
            Ok(())
        }
        fn send_tcp(&mut self, socket: u32, bytes: &[u8]) -> Result<usize, u32> {
            assert_eq!(socket, 801);
            self.sent.extend_from_slice(&bytes[..2]);
            Ok(2)
        }
        fn recv_tcp(&mut self, socket: u32, bytes: &mut [u8]) -> Result<usize, u32> {
            assert_eq!(socket, 801);
            self.receives += 1;
            match self.receives {
                1 => Err(10035),
                2 => { bytes[..2].copy_from_slice(b"OK"); Ok(2) }
                _ => Ok(0),
            }
        }
        fn close_socket(&mut self, _: u32) -> Result<(), u32> { Ok(()) }
        fn open_read(&mut self, _: &str) -> Result<(), u32> { Err(0xc000_0034) }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { Err(0xc000_0034) }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { Ok(()) }
    }

    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let mut services = IoServices::new(TcpHost::default());
        let scratch = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let buffer = scratch + 512;
        let address = scratch + 544;
        let call = |image: &mut GuestImage, services: &mut IoServices<TcpHost>, name, args: &[u64]| {
            assert_eq!(win32_call_with_services(image, "ws2_32.dll", name, args, services), ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax) as u32
        };
        let mut sockaddr = [0; 16];
        sockaddr[..8].copy_from_slice(&[2, 0, 0x1f, 0x90, 192, 0, 2, 12]);
        assert!(image.memory.write_virt(address, &sockaddr));
        assert!(image.memory.write_virt(buffer, b"GET!"));
        assert_eq!(call(&mut image, &mut services, "WSAStartup", &[0x0202, scratch]), 0);
        let socket = u64::from(call(&mut image, &mut services, "socket", &[2, 1, 6]));
        assert_eq!(call(&mut image, &mut services, "send", &[socket, buffer, 4, 0]), u32::MAX);
        assert_eq!(call(&mut image, &mut services, "WSAGetLastError", &[]), 10057);
        assert_eq!(call(&mut image, &mut services, "connect", &[socket, address, 15]), u32::MAX);
        assert_eq!(call(&mut image, &mut services, "WSAGetLastError", &[]), 10014);
        assert_eq!(call(&mut image, &mut services, "connect", &[socket, address, 16]), 0);
        assert_eq!(call(&mut image, &mut services, "connect", &[socket, address, 16]), u32::MAX);
        assert_eq!(call(&mut image, &mut services, "WSAGetLastError", &[]), 10056);
        assert_eq!(call(&mut image, &mut services, "send", &[socket, buffer, 4, 0]), 2);
        assert_eq!(services.host.sent, b"GE");
        assert_eq!(call(&mut image, &mut services, "recv", &[socket, 1, 4, 0]), u32::MAX);
        assert_eq!(services.host.receives, 0);
        assert_eq!(call(&mut image, &mut services, "WSAGetLastError", &[]), 10014);
        assert_eq!(win32_call_with_services(&mut image, "ws2_32.dll", "recv", &[socket, buffer, 4, 0], &mut services), ImageRunResult::Yielded);
        assert_eq!(services.host.receives, 1);
        assert_eq!(image.run(1, &mut services), ImageRunResult::Yielded);
        assert_eq!(image.thread.context.reg(X86Reg::Rax), 2);
        let mut received = [0; 4];
        assert_eq!(image.memory.read_virt(buffer, &mut received), 4);
        assert_eq!(&received, b"OKT!");
        assert_eq!(call(&mut image, &mut services, "recv", &[socket, buffer, 4, 0]), 0);
        assert_eq!(call(&mut image, &mut services, "closesocket", &[socket]), 0);
        assert_eq!(call(&mut image, &mut services, "recv", &[socket, buffer, 4, 0]), u32::MAX);
        assert_eq!(call(&mut image, &mut services, "WSAGetLastError", &[]), 10038);
    }
}

#[test]
fn winsock_addrinfo_uses_guest_layout_and_does_not_free_foreign_pointers() {
    use arch::common::btl::io::{IoHost, IoServices};

    #[derive(Default)]
    struct DnsHost { queries: Vec<String> }
    impl IoHost for DnsHost {
        fn resolve_ipv4(&mut self, name: &str) -> Result<[u8; 4], u32> {
            self.queries.push(name.into());
            Ok([192, 0, 2, 10])
        }
        fn open_read(&mut self, _: &str) -> Result<(), u32> { Err(0xc000_0034) }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { Err(0xc000_0034) }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { Ok(()) }
    }

    fn call(image: &mut GuestImage, services: &mut IoServices<DnsHost>, name: &str, args: &[u64]) -> u64 {
        let run = win32_call_with_services(image, "ws2_32.dll", name, args, services);
        assert_eq!(run, ImageRunResult::Yielded, "{name}");
        image.thread.context.reg(X86Reg::Rax)
    }

    fn pointer(image: &mut GuestImage, address: u64, width: usize) -> u64 {
        let mut bytes = [0; 8];
        assert_eq!(image.memory.read_virt(address, &mut bytes[..width]), width);
        u64::from_le_bytes(bytes)
    }

    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let mut services = IoServices::new(DnsHost::default());
        let width = if x64 { 8 } else { 4 };
        let scratch = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        assert_eq!(call(&mut image, &mut services, "WSAStartup", &[0x0202, scratch]), 0);
        let node = scratch + 512;
        let port = node + 32;
        let output = port + 32;
        let hints = output + 32;
        assert!(image.memory.write_virt(node, b"browser.test.\0"));
        assert!(image.memory.write_virt(port, b"443\0"));
        assert!(image.memory.write_virt(hints, &4u32.to_le_bytes()));
        assert_eq!(call(&mut image, &mut services, "getaddrinfo", &[node, port, hints, output]), 11001);
        assert!(services.host.queries.is_empty());
        assert_eq!(pointer(&mut image, output, width), 0);
        assert_eq!(call(&mut image, &mut services, "getaddrinfo", &[node, port, 0, output]), 0);
        assert_eq!(services.host.queries, ["browser.test"]);
        let root = pointer(&mut image, output, width);
        let tcp_address = pointer(&mut image, root + 16 + width as u64 * 2, width);
        let next = pointer(&mut image, root + 16 + width as u64 * 3, width);
        assert_eq!(win32_u32(&mut image, root + 12), 6);
        assert_eq!(win32_u32(&mut image, next + 12), 17);
        let mut sockaddr = [0; 16];
        assert_eq!(image.memory.read_virt(tcp_address, &mut sockaddr), 16);
        assert_eq!(sockaddr, [2, 0, 1, 187, 192, 0, 2, 10, 0, 0, 0, 0, 0, 0, 0, 0]);
        call(&mut image, &mut services, "freeaddrinfo", &[next]);
        assert_eq!(image.memory.read_virt(tcp_address, &mut sockaddr), 16);
        call(&mut image, &mut services, "freeaddrinfo", &[root]);
        assert_eq!(image.memory.read_virt(tcp_address, &mut sockaddr), 0);
    }
}

#[test]
fn winsock_startup_writes_the_guest_layout_and_balances_cleanup() {
    let winsock = "ws2_32.dll";
    let kernel = "kernel32.dll";
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let output = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let (size, description, status, limits, vendor) = if x64 {
            (408, 16, 273, 4, 8..16)
        } else {
            (400, 4, 261, 390, 396..400)
        };
        win32_value(&mut image, kernel, "SetLastError", &[0x1234]);
        assert_eq!(win32_value(&mut image, winsock, "WSAStartup", &[0, output]), 10092);
        assert_eq!(win32_value(&mut image, winsock, "WSAStartup", &[0x0202, 0]), 10014);
        assert_eq!(win32_value(&mut image, winsock, "WSAGetLastError", &[]), 0x1234);
        assert_eq!(win32_value(&mut image, winsock, "WSACleanup", &[]), 0xffff_ffff);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 10093);
        assert!(image.memory.write_virt(output, &vec![0xa5; size + 1]));
        assert_eq!(win32_value(&mut image, winsock, "WSAStartup", &[0x0302, output]), 0);
        let mut bytes = vec![0; size + 1];
        assert_eq!(image.memory.read_virt(output, &mut bytes), size + 1);
        assert_eq!(&bytes[..4], &[2, 2, 2, 2]);
        assert_eq!(&bytes[description..description + 12], b"WinSock 2.0\0");
        assert_eq!(&bytes[status..status + 8], b"Running\0");
        assert_eq!(&bytes[limits..limits + 4], &[0; 4]);
        assert!(bytes[vendor].iter().all(|byte| *byte == 0xa5));
        assert_eq!(bytes[size], 0xa5);
        assert_eq!(win32_value(&mut image, winsock, "WSAStartup", &[0x0101, output]), 0);
        assert_eq!(win32_value(&mut image, winsock, "WSACleanup", &[]), 0);
        assert_eq!(win32_value(&mut image, winsock, "WSACleanup", &[]), 0);
        assert_eq!(win32_value(&mut image, winsock, "WSACleanup", &[]), 0xffff_ffff);
        win32_value(&mut image, winsock, "WSASetLastError", &[10035]);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 10035);
    }
}

#[test]
fn load_library_absolute_paths_use_the_callers_filesystem_view() {
    use arch::common::btl::io::*;
    struct DllHost { x64: bool, paths: Vec<String> }
    impl IoHost for DllHost {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { Err(0xc0000034) }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { Err(0xc0000034) }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { Ok(()) }
        fn read_library(&mut self, path: &str, _: DecodeMode) -> Result<Vec<u8>, u32> {
            self.paths.push(path.into());
            Ok(library_fixture(self.x64, None))
        }
    }
    for x64 in [false, true] {
        for name in ["C:\\Windows\\System32\\sample.dll", "C:\\other\\sample", "sample"] {
            let mut image = win32_image(x64);
            let p = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
            let text: Vec<u8> = name.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
            assert!(image.memory.write_virt(p, &text));
            let mut services = IoServices::new(DllHost { x64, paths: Vec::new() });
            assert_eq!(win32_call_with_services(&mut image, "kernel32.dll", "LoadLibraryW", &[p], &mut services), ImageRunResult::Yielded);
            let expected = if x64 {0x180000000} else {0x600000};
            assert_eq!(image.thread.context.reg(X86Reg::Rax), expected, "{name}");
            let path = if name == "sample" { "sample.dll".into() }
                else if name.ends_with("sample") { format!("{name}.dll") }
                else if x64 { name.into() } else { name.replace("System32", "SysWOW64") };
            assert_eq!(services.host.paths, [path]);
            // A second request uses the existing mapping and its reference.
            assert_eq!(win32_call_with_services(&mut image, "kernel32.dll", "LoadLibraryW", &[p], &mut services), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), expected);
            assert_eq!(services.host.paths.len(), 1);
        }
    }
}

#[test]
fn altered_library_search_uses_the_dll_directory_then_the_system_view() {
    use arch::common::btl::io::{IoHost, IoServices};
    struct DllHost { x64: bool, sibling: bool, paths: Vec<String> }
    impl IoHost for DllHost {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { unreachable!() }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
        fn read_library(&mut self, path: &str, _: DecodeMode) -> Result<Vec<u8>, u32> {
            self.paths.push(path.into());
            match path {
                "C:\\plugins\\parent.dll" => {
                    let mut dll = import_fixture(self.x64, false);
                    put16(&mut dll, 0x96, 0x2002);
                    put32(&mut dll, 0x98 + 16, 0);
                    if self.x64 { put64(&mut dll, 0x98 + 24, 0x190000000); }
                    else { put32(&mut dll, 0x98 + 28, 0x700000); }
                    Ok(dll)
                }
                "C:\\plugins\\sample.dll" if self.sibling => Ok(library_fixture(self.x64, None)),
                "C:\\plugins\\sample.dll" => Err(0xc0000034),
                _ => panic!("unexpected search path {path}"),
            }
        }
        fn read_system_library(&mut self, name: &str, mode: DecodeMode) -> Result<Vec<u8>, u32> {
            assert_eq!(name, "sample.dll");
            assert_eq!(mode, if self.x64 { DecodeMode::X64 } else { DecodeMode::X86 });
            self.paths.push(name.into());
            Ok(library_fixture(self.x64, None))
        }
    }
    for x64 in [false, true] {
        for sibling in [false, true] {
            let mut image = win32_image(x64);
            let pointer = image.thread.context.reg(X86Reg::Rsp) - 0x100;
            let mut services = IoServices::new(DllHost { x64, sibling, paths: Vec::new() });
            for (path, expected) in [("plugins\\parent.dll", 0), ("C:/plugins/./parent", if x64 { 0x190000000 } else { 0x700000 })] {
                let text: Vec<u8> = path.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
                assert!(image.memory.write_virt(pointer, &text));
                assert_eq!(win32_call_with_services(&mut image, "kernel32.dll", "LoadLibraryExW", &[pointer, 0, 8], &mut services), ImageRunResult::Yielded);
                assert_eq!(image.thread.context.reg(X86Reg::Rax), expected);
            }
            let mut expected = vec!["C:\\plugins\\parent.dll", "C:\\plugins\\sample.dll"];
            if !sibling { expected.push("sample.dll"); }
            assert_eq!(services.host.paths, expected);
        }
    }
}

#[test]
fn set_file_pointer_ex_updates_the_owned_cursor_and_reports_full_width() {
    use arch::common::btl::io::{IoHost, IoServices};
    struct FileHost(Vec<u64>);
    impl IoHost for FileHost {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { Ok(()) }
        fn file_size(&mut self, path: &str) -> Result<u64, u32> {
            match path {
                "C:\\tests\\large.bin" => Ok(0x1_0000_0008),
                "C:\\tests\\sentinel.bin" => Ok(0x1_ffff_ffff),
                _ => unreachable!(),
            }
        }
        fn read_at(&mut self, _: &str, offset: u64, _: usize) -> Result<Vec<u8>, u32> {
            self.0.push(offset);
            Ok(vec![0x42])
        }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
    }
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let path = image.thread.context.reg(X86Reg::Rsp) - 0x100;
        let output = path + 0x30;
        let last_error = image.teb + if x64 { 0x68 } else { 0x34 };
        assert!(image.memory.write_virt(path, b"C:\\tests\\large.bin\0"));
        let mut services = IoServices::new(FileHost(Vec::new()));
        let mut call = |image: &mut GuestImage, name, args: &[u64]| {
            assert_eq!(win32_call_with_services(image, "kernel32.dll", name, args, &mut services), ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };
        let handle = call(&mut image, "CreateFileA", &[path, 0x80000000, 1, 0, 3, 0x08000000, 0]);
        assert_eq!(handle, 0x100);
        assert_eq!(call(&mut image, "GetFileSize", &[handle, output]), 8);
        assert_eq!(win32_u32(&mut image, output), 1);
        assert_eq!(call(&mut image, "GetFileSize", &[handle, 0]), 8);
        assert_eq!(call(&mut image, "GetFileSize", &[handle + 1, output]), 0xffff_ffff);
        assert_eq!(win32_u32(&mut image, last_error), 6);
        assert_eq!(win32_u32(&mut image, output), 1);
        assert_eq!(call(&mut image, "GetFileSize", &[handle, 1]), 0xffff_ffff);
        assert_eq!(win32_u32(&mut image, last_error), 998);
        assert!(image.memory.write_virt(path, b"C:\\tests\\sentinel.bin\0"));
        let sentinel = call(&mut image, "CreateFileA", &[path, 0x80000000, 1, 0, 3, 0, 0]);
        assert_eq!(call(&mut image, "GetFileSize", &[sentinel, output]), 0xffff_ffff);
        assert_eq!(win32_u32(&mut image, output), 1);
        assert_eq!(win32_u32(&mut image, last_error), 0);
        assert_eq!(call(&mut image, "CloseHandle", &[sentinel]), 1);
        assert_eq!(call(&mut image, "GetFileSizeEx", &[handle, output]), 1);
        assert_eq!(win32_u64(&mut image, output), 0x1_0000_0008);
        let seek_args = |distance: i64, pointer, origin| if x64 {
            vec![handle, distance as u64, pointer, origin]
        } else {
            vec![handle, distance as u32 as u64, (distance >> 32) as u32 as u64, pointer, origin]
        };
        assert_eq!(call(&mut image, "SetFilePointerEx", &seek_args(-1, output, 2)), 1);
        assert_eq!(win32_u64(&mut image, output), 0x1_0000_0007);
        assert_eq!(call(&mut image, "SetFilePointerEx", &seek_args(-1, output, 0)), 0);
        assert_eq!(win32_u32(&mut image, last_error), 131);
        assert_eq!(win32_u64(&mut image, output), 0x1_0000_0007);
        assert_eq!(call(&mut image, "SetFilePointerEx", &seek_args(0, 0xdead0000, 0)), 0);
        assert_eq!(win32_u32(&mut image, last_error), 998);
        assert_eq!(call(&mut image, "ReadFile", &[handle, output + 0x10, 1, output + 0x20, 0]), 1);
        assert_eq!(call(&mut image, "SetFilePointerEx", &seek_args(0, output, 1)), 1);
        assert_eq!(win32_u64(&mut image, output), 0x1_0000_0008);
        assert_eq!(call(&mut image, "SetFilePointer", &[handle, 0, 0, 2]), 0xffff_ffff);
        assert_eq!(win32_u32(&mut image, last_error), 87);
        assert!(image.memory.write_virt(output, &0u32.to_le_bytes()));
        assert_eq!(call(&mut image, "SetFilePointer", &[handle, 0, output, 1]), 8);
        assert_eq!(win32_u32(&mut image, output), 1);
        assert_eq!(win32_u32(&mut image, last_error), 87);
        assert!(image.memory.write_virt(output, &u32::MAX.to_le_bytes()));
        assert_eq!(call(&mut image, "SetFilePointer", &[handle, 0xffff_fff7, output, 2]), 0xffff_ffff);
        assert_eq!(win32_u32(&mut image, output), 0);
        assert_eq!(win32_u32(&mut image, last_error), 0);
        call(&mut image, "SetLastError", &[0x1234]);
        assert_eq!(call(&mut image, "SetFilePointer", &[handle, 0, 0, 1]), 0xffff_ffff);
        assert_eq!(win32_u32(&mut image, last_error), 0);
        assert_eq!(call(&mut image, "SetFilePointer", &[handle, 1, 0, 1]), 0xffff_ffff);
        assert_eq!(win32_u32(&mut image, last_error), 87);
        assert_eq!(call(&mut image, "SetFilePointer", &[handle, 0xffff_ffff, 0, 0]), 0xffff_ffff);
        assert_eq!(win32_u32(&mut image, last_error), 131);
        assert_eq!(call(&mut image, "SetFilePointerEx", &seek_args(0, output, 1)), 1);
        assert_eq!(win32_u64(&mut image, output), 0xffff_ffff);
        assert!(image.memory.write_virt(output, &0u32.to_le_bytes()));
        assert_eq!(call(&mut image, "SetFilePointer", &[0xbadcafe, 0, output, 0]), 0xffff_ffff);
        assert_eq!(win32_u32(&mut image, output), u32::MAX);
        assert_eq!(win32_u32(&mut image, last_error), 6);
        assert_eq!(services.host.0, [0x1_0000_0007]);
    }
}

#[test]
fn get_file_information_by_handle_reports_windows_layout_for_both_abis() {
    use arch::common::btl::io::{IoHost, IoServices};
    use arch::common::btl::nt61::{FileBasicInformation, FileHandleInformation};

    struct FileHost;
    impl IoHost for FileHost {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { Ok(()) }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
        fn file_handle_information(&mut self, _: Option<u64>) -> Result<FileHandleInformation, u32> {
            Ok(FileHandleInformation {
                basic: FileBasicInformation { attributes: 0x20, times: [0x1_0000_0002, 0x3_0000_0004, 0x5_0000_0006], size: 0x7_0000_0008 },
                volume_serial: 0x1234_5678,
                links: 2,
                index: 0x9_0000_000a,
            })
        }
    }

    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let path = image.thread.context.reg(X86Reg::Rsp) - 0x100;
        let output = path + 0x30;
        let last_error = image.teb + if x64 { 0x68 } else { 0x34 };
        assert!(image.memory.write_virt(path, b"C:\\tests\\large.bin\0"));
        assert!(image.memory.write_virt(output, &[0xaa; 56]));
        let mut services = IoServices::new(FileHost);
        let mut call = |image: &mut GuestImage, name, args: &[u64]| {
            assert_eq!(win32_call_with_services(image, "kernel32.dll", name, args, &mut services), ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };
        let handle = call(&mut image, "CreateFileA", &[path, 0x8000_0000, 1, 0, 3, 0, 0]);
        assert_eq!(handle, 0x100);
        assert_eq!(call(&mut image, "GetFileInformationByHandle", &[handle, output]), 1);
        let fields = [0x20, 2, 1, 4, 3, 6, 5, 0x1234_5678, 7, 8, 2, 9, 10, 0xaaaa_aaaa];
        for (index, expected) in fields.into_iter().enumerate() {
            assert_eq!(win32_u32(&mut image, output + index as u64 * 4), expected);
        }
        assert_eq!(call(&mut image, "GetFileInformationByHandle", &[0xbadcafe, output]), 0);
        assert_eq!(win32_u32(&mut image, last_error), 6);
        assert_eq!(win32_u32(&mut image, output), 0x20);
        assert_eq!(call(&mut image, "GetFileInformationByHandle", &[handle, 0xdead0000]), 0);
        assert_eq!(win32_u32(&mut image, last_error), 998);
    }
}

#[test]
fn device_io_control_queries_reparse_data_for_both_abis() {
    use arch::common::btl::io::{IoHost, IoServices};

    const GET_REPARSE_POINT: u64 = 0x0009_00a8;
    const REPARSE_DATA: [u8; 16] = [0x03, 0, 0, 0x80, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    struct FileHost;
    impl IoHost for FileHost {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { Ok(()) }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
        fn open_tracked_file(&mut self, path: &str, _: u32, _: bool, _: bool) -> Result<(u64, bool, Option<u64>), u32> {
            Ok((1, false, Some(u64::from(path.ends_with("junction")))))
        }
        fn file_reparse_data(&mut self, identity: Option<u64>) -> Result<Vec<u8>, u32> {
            match identity {
                Some(1) => Ok(REPARSE_DATA.to_vec()),
                Some(0) => Err(0xc000_0275),
                _ => unreachable!(),
            }
        }
    }

    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let path = image.thread.context.reg(X86Reg::Rsp) - 0x100;
        let output = path + 0x40;
        let count = output + 0x20;
        let last_error = image.teb + if x64 { 0x68 } else { 0x34 };
        let mut services = IoServices::new(FileHost);
        let mut call = |image: &mut GuestImage, name, args: &[u64]| {
            assert_eq!(win32_call_with_services(image, "kernel32.dll", name, args, &mut services), ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };
        assert!(image.memory.write_virt(path, b"C:\\tests\\junction\0"));
        let junction = call(&mut image, "CreateFileA", &[path, 0, 1, 0, 3, 0x0020_0000, 0]);
        assert!(image.memory.write_virt(path, b"C:\\tests\\regular\0"));
        let regular = call(&mut image, "CreateFileA", &[path, 0, 1, 0, 3, 0, 0]);
        assert_ne!(junction, regular);

        assert!(image.memory.write_virt(output, &[0xaa; 17]));
        assert!(image.memory.write_virt(count, &u32::MAX.to_le_bytes()));
        assert_eq!(call(&mut image, "DeviceIoControl", &[junction, GET_REPARSE_POINT, 0, 0, output, 15, count, 0]), 0);
        assert_eq!(win32_u32(&mut image, last_error), 122);
        assert_eq!(win32_u32(&mut image, count), 0);
        assert_eq!(win32_u32(&mut image, output), 0xaaaa_aaaa);
        assert_eq!(call(&mut image, "DeviceIoControl", &[junction, GET_REPARSE_POINT, 0, 0, output, 17, count, 0]), 1);
        assert_eq!(win32_u32(&mut image, count), REPARSE_DATA.len() as u32);
        let mut result = [0; 17];
        assert_eq!(image.memory.read_virt(output, &mut result), result.len());
        assert_eq!(result[..16], REPARSE_DATA);
        assert_eq!(result[16], 0xaa);

        for (handle, code, error) in [(regular, GET_REPARSE_POINT, 4390), (0xbadcafe, GET_REPARSE_POINT, 6), (junction, 0, 1)] {
            assert_eq!(call(&mut image, "DeviceIoControl", &[handle, code, 0, 0, output, 17, count, 0]), 0);
            assert_eq!(win32_u32(&mut image, last_error), error);
        }
    }
}

#[test]
fn synchronous_read_file_streams_large_requests_and_reports_short_eof() {
    use arch::common::btl::io::{IoHost, IoServices};

    struct FileHost(Vec<(u64, usize)>);
    impl IoHost for FileHost {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { Ok(()) }
        fn read_at(&mut self, _: &str, offset: u64, length: usize) -> Result<Vec<u8>, u32> {
            self.0.push((offset, length));
            let remaining = 65553u64.saturating_sub(offset) as usize;
            let pattern = if offset == 0 { 0x42 } else { 0x81 };
            Ok(vec![pattern; remaining.min(length)])
        }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
    }

    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let path = image.thread.context.reg(X86Reg::Rsp) - 0x100;
        let count = path + 0x30;
        let buffer = win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[0, 131072, 0x3000, 4]);
        assert_ne!(buffer, 0);
        assert!(image.memory.write_virt(path, b"C:\\tests\\large.bin\0"));
        let mut services = IoServices::new(FileHost(Vec::new()));
        let call = |image: &mut GuestImage, services: &mut IoServices<FileHost>, name, args: &[u64]| {
            assert_eq!(win32_call_with_services(image, "kernel32.dll", name, args, services), ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };
        let handle = call(&mut image, &mut services, "CreateFileA", &[path, 0x8000_0000, 1, 0, 3, 0, 0]);
        assert_eq!(call(&mut image, &mut services, "ReadFile", &[handle, buffer + 1, 131072, count, 0]), 0);
        assert!(services.host.0.is_empty());
        assert_eq!(call(&mut image, &mut services, "ReadFile", &[handle, buffer, 131072, count, 0]), 1);
        assert_eq!(win32_u32(&mut image, count), 65553);
        assert_eq!(win32_u32(&mut image, buffer + 65532), 0x4242_4242);
        assert_eq!(win32_u32(&mut image, buffer + 65536), 0x8181_8181);
        assert_eq!(win32_u32(&mut image, buffer + 65552), 0x81);
        assert_eq!(call(&mut image, &mut services, "ReadFile", &[handle, buffer, 1, count, 0]), 1);
        assert_eq!(win32_u32(&mut image, count), 0);
        assert_eq!(services.host.0, [(0, 65536), (65536, 65536), (65553, 1)]);
    }
}

#[test]
fn module_handle_ex_checks_image_ranges_flags_and_guest_pointer_width() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let width = if x64 { 8 } else { 4 };
        let output = image.thread.context.reg(X86Reg::Rsp) - 0x100;
        let base = image.image_base;
        for (flags, address) in [(2, 0), (6, base + 0x1000), (0, 0)] {
            assert!(image.memory.write_virt(output, &[0xa5; 16]));
            win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetModuleHandleExW", &[flags, address, output]), 1);
            let mut bytes = [0; 16];
            assert_eq!(image.memory.read_virt(output, &mut bytes), 16);
            assert_eq!(&bytes[..width], &base.to_le_bytes()[..width]);
            assert_eq!(&bytes[width..], &[0xa5; 16][width..]);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x1234);
        }
        // The default lookup acquired a reference, which can be released even
        // for the executable. Borrowed lookups above acquired none.
        assert_eq!(win32_value(&mut image, "kernel32.dll", "FreeLibrary", &[base]), 1);
        for (flags, address, expected) in [(8, 0, 87), (3, 0, 87), (6, output, 126), (6, base - 1, 126), (6, base + 0x3000, 126)] {
            assert!(image.memory.write_virt(output, &[0xa5; 16]));
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetModuleHandleExW", &[flags, address, output]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), expected);
            assert_eq!(win32_u32(&mut image, output), 0);
        }
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetModuleHandleExW", &[2, 0, 1]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);
    }
}

#[test]
fn unnamed_events_forward_checked_calls_and_release_owned_backend_handles_in_both_abis() {
    use arch::common::btl::io::*;
    use std::{cell::RefCell, rc::Rc};
    struct EventHost {
        created: Vec<(bool, bool)>, changed: Vec<(u64, bool)>,
        waits: Vec<(u64, Option<i64>)>, result: Result<u32, u32>,
        closed: Rc<RefCell<Vec<u64>>>,
    }
    impl IoHost for EventHost {
        fn create_event(&mut self, manual: bool, signaled: bool) -> Result<u64, u32> {
            self.created.push((manual, signaled));
            Ok(0xfeed0000 + self.created.len() as u64)
        }
        fn change_event(&mut self, event: u64, signaled: bool) -> Result<(), u32> {
            self.changed.push((event, signaled)); Ok(())
        }
        fn wait_event(&mut self, event: u64, timeout: Option<i64>) -> Result<u32, u32> {
            self.waits.push((event, timeout)); self.result
        }
        fn close_event(&mut self, event: u64) -> Result<(), u32> { self.closed.borrow_mut().push(event); Ok(()) }
        fn open_read(&mut self, _: &str) -> Result<(), u32> { Err(0xc0000034) }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { Err(0xc0000034) }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { Ok(()) }
    }
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let closed = Rc::new(RefCell::new(Vec::new()));
        let mut services = IoServices::new(EventHost {
            created: Vec::new(), changed: Vec::new(), waits: Vec::new(), result: Ok(0), closed: closed.clone(),
        });
        let call = |image: &mut GuestImage, services: &mut IoServices<EventHost>, name, args: &[u64]| {
            assert_eq!(win32_call_with_services(image, "kernel32.dll", name, args, services), ImageRunResult::Yielded, "{name}");
            image.thread.context.reg(X86Reg::Rax)
        };
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);
        let manual = call(&mut image, &mut services, "CreateEventW", &[0, 1, 0, 0]);
        let automatic = call(&mut image, &mut services, "CreateEventA", &[0, 0, 42, 0]);
        assert_ne!(manual, automatic);
        assert!(manual != 0 && manual <= u64::from(u32::MAX));
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x1234);
        assert_eq!(services.host.created, [(true, false), (false, true)]);
        assert_eq!(call(&mut image, &mut services, "SetEvent", &[manual]), 1);
        assert_eq!(call(&mut image, &mut services, "ResetEvent", &[automatic]), 1);
        assert_eq!(services.host.changed, [(0xfeed0001, true), (0xfeed0002, false)]);
        assert_eq!(call(&mut image, &mut services, "WaitForSingleObject", &[manual, 25]), 0);
        services.host.result = Ok(0x102);
        assert_eq!(call(&mut image, &mut services, "WaitForSingleObject", &[automatic, 0]), 0x102);
        services.host.result = Ok(0);
        assert_eq!(call(&mut image, &mut services, "WaitForSingleObjectEx", &[manual, 0xffffffff, 0]), 0);
        assert_eq!(services.host.waits, [(0xfeed0001, Some(-250_000)), (0xfeed0002, Some(0)), (0xfeed0001, None)]);
        let native_timeout = image.thread.context.reg(X86Reg::Rsp) - 0x300;
        assert!(image.memory.write_virt(native_timeout, &12345678i64.to_le_bytes()));
        assert_eq!(win32_call_with_services(&mut image, "ntdll.dll", "NtWaitForSingleObject", &[manual, 0, native_timeout], &mut services), ImageRunResult::Yielded);
        assert_eq!(image.thread.context.reg(X86Reg::Rax), 0);
        assert_eq!(services.host.waits.last(), Some(&(0xfeed0001, Some(12345678))), "NT absolute deadline is captured without Win32 conversion");
        assert_eq!(win32_call_with_services(&mut image, "ntdll.dll", "NtWaitForSingleObject", &[manual, 0, 1], &mut services), ImageRunResult::Yielded);
        assert_eq!(image.thread.context.reg(X86Reg::Rax), 0xc0000005);
        let wait_count = services.host.waits.len();
        assert_eq!(call(&mut image, &mut services, "WaitForSingleObjectEx", &[manual, 0, 1]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x1234);
        assert_eq!(&services.host.waits[wait_count..], &[(0xfeed0001, Some(0))]);
        services.host.result = Err(0xc0000017);
        assert_eq!(call(&mut image, &mut services, "WaitForSingleObject", &[manual, 0]), u64::from(u32::MAX));
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 8);
        for forged in [0, 0xfeed0001, 0xffffffff] {
            assert_eq!(call(&mut image, &mut services, "SetEvent", &[forged]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 6);
            assert_eq!(call(&mut image, &mut services, "WaitForSingleObject", &[forged, 0]), u64::from(u32::MAX));
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 6);
        }
        assert_eq!(services.host.changed.len(), 2);
        assert_eq!(call(&mut image, &mut services, "CreateEventW", &[1, 1, 0, 0]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 120);
        assert_eq!(call(&mut image, &mut services, "CreateEventW", &[0, 1, 0, 1]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);
        assert_eq!(services.host.created.len(), 2);
        assert_eq!(call(&mut image, &mut services, "CloseHandle", &[manual]), 1);
        assert_eq!(*closed.borrow(), [0xfeed0001]);
        assert_eq!(call(&mut image, &mut services, "CloseHandle", &[manual]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 6);
        drop(services);
        assert_eq!(*closed.borrow(), [0xfeed0001, 0xfeed0002], "fault/exit drops remaining owned event handles");
        assert_eq!(win32_value(&mut image, "kernel32.dll", "CreateEventW", &[0, 1, 0, 0]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 120, "unavailable backend never returns a phantom event");
    }
}

#[test]
fn named_wait_objects_share_state_names_and_rights_in_both_abis() {
    const DLL: &str = "kernel32.dll";
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let name = image.thread.context.reg(X86Reg::Rsp) - 0x300;
        let wide_name = name + 32;
        assert!(image.memory.write_virt(name, b"same-name\0"));
        let wide: Vec<_> = "same-name\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(image.memory.write_virt(wide_name, &wide));
        let event = win32_value(&mut image, DLL, "CreateEventA", &[0, 0, 0, name]);
        assert_ne!(event, 0);
        let same = win32_value(&mut image, DLL, "CreateEventW", &[0, 1, 1, wide_name]);
        assert_ne!(same, event);
        assert_ne!(same, 0);
        assert_eq!(win32_value(&mut image, DLL, "GetLastError", &[]), 183);
        assert_eq!(win32_value(&mut image, DLL, "CreateMutexA", &[0, 0, name]), 0);
        assert_eq!(win32_value(&mut image, DLL, "GetLastError", &[]), 6);

        let waiter = win32_value(&mut image, DLL, "OpenEventW", &[0x0010_0000, 0, wide_name]);
        let setter = win32_value(&mut image, DLL, "OpenEventA", &[2, 0, name]);
        assert_ne!(waiter, 0);
        assert_ne!(setter, 0);
        assert_eq!(win32_value(&mut image, DLL, "WaitForSingleObject", &[waiter, 0]), 258);
        assert_eq!(win32_value(&mut image, DLL, "SetEvent", &[waiter]), 0);
        assert_eq!(win32_value(&mut image, DLL, "GetLastError", &[]), 5);
        assert_eq!(win32_value(&mut image, DLL, "WaitForSingleObject", &[setter, 0]), u32::MAX as u64);
        assert_eq!(win32_value(&mut image, DLL, "GetLastError", &[]), 5);
        assert_eq!(win32_value(&mut image, DLL, "SetEvent", &[setter]), 1);
        assert_eq!(win32_value(&mut image, DLL, "WaitForSingleObject", &[same, 0]), 0);
        assert_eq!(win32_value(&mut image, DLL, "WaitForSingleObject", &[waiter, 0]), 258);
        for handle in [event, same, waiter, setter] {
            assert_eq!(win32_value(&mut image, DLL, "CloseHandle", &[handle]), 1);
        }
        assert_eq!(win32_value(&mut image, DLL, "OpenEventW", &[2, 0, wide_name]), 0);
        assert_eq!(win32_value(&mut image, DLL, "GetLastError", &[]), 2);

        let mutex = win32_value(&mut image, DLL, "CreateMutexW", &[0, 1, wide_name]);
        let mutex_waiter = win32_value(&mut image, DLL, "OpenMutexA", &[0x0010_0000, 0, name]);
        assert_ne!(mutex, 0);
        assert_ne!(mutex_waiter, 0);
        assert_eq!(win32_value(&mut image, DLL, "WaitForSingleObject", &[mutex_waiter, 0]), 0);
        assert_eq!(win32_value(&mut image, DLL, "ReleaseMutex", &[mutex]), 1);
        assert_eq!(win32_value(&mut image, DLL, "ReleaseMutex", &[mutex]), 1);
        assert_eq!(win32_value(&mut image, DLL, "ReleaseMutex", &[mutex]), 0);
        assert_eq!(win32_value(&mut image, DLL, "GetLastError", &[]), 288);
    }
}

#[test]
fn code_page_queries_and_real_conversion_agree_in_both_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let source = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let dest = source + 0x200;
        let output = source + 0x600;
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetACP", &[]), 1252);
        for page in [0, 1252, 65001] {
            assert!(image.memory.write_virt(dest, &[0xa5; 24]));
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetCPInfo", &[page, dest]), 1);
            let mut bytes = [0; 24];
            assert_eq!(image.memory.read_virt(dest, &mut bytes), 24);
            assert_eq!(&bytes[..4], &(if page == 65001 {4u32} else {1}).to_le_bytes());
            assert_eq!(&bytes[4..6], &[b'?', 0]);
            assert!(bytes[6..20].iter().all(|b| *b == 0));
            assert_eq!(&bytes[20..], &[0xa5;4]);
        }
        let bytes: Vec<u8> = (0..=255).collect();
        assert!(image.memory.write_virt(source, &bytes));
        assert_eq!(win32_value(&mut image, "kernel32.dll", "MultiByteToWideChar", &[0,0,source,256,0,0]), 256);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "MultiByteToWideChar", &[0,0,source,256,dest,256]), 256);
        assert_eq!(win32_u32(&mut image, dest + 0x100) & 0xffff, 0x20ac, "CP1252 byte 80 is Euro, not Latin-1");
        assert_eq!(win32_value(&mut image, "kernel32.dll", "WideCharToMultiByte", &[1252,0x400,dest,256,output,256,0,0]), 256);
        let mut roundtrip = vec![0;256];
        assert_eq!(image.memory.read_virt(output, &mut roundtrip),256);
        assert_eq!(roundtrip,bytes);
        let text = "é中😀\0";
        assert!(image.memory.write_virt(source,text.as_bytes()));
        assert_eq!(win32_value(&mut image,"kernel32.dll","MultiByteToWideChar", &[65001,8,source,u32::MAX as u64,dest,8]),5);
        assert_eq!(win32_value(&mut image,"kernel32.dll","WideCharToMultiByte", &[65001,0x80,dest,u32::MAX as u64,output,32,0,0]),text.len() as u64);
        let mut converted = vec![0;text.len()];
        assert_eq!(image.memory.read_virt(output,&mut converted),text.len());
        assert_eq!(converted,text.as_bytes());
    }
}

#[test]
fn code_page_conversion_validates_counts_flags_and_buffers_before_writing() {
    for x64 in [false,true] {
        let mut image=win32_image(x64);
        let source=image.thread.context.reg(X86Reg::Rsp)-0x500;
        let dest=source+0x100;
        assert!(image.memory.write_virt(source,b"abcd\0"));
        assert!(image.memory.write_virt(dest,&[0xa5;32]));
        for (args,code) in [
            ([1252,0,source,4,dest,3],122),
            ([1252,0,source,0,dest,16],87),
            ([99999,0,source,4,dest,16],87),
            ([65001,0x100,source,4,dest,16],1004),
            ([1252,0,source,4,0,16],87),
        ] {
            assert_eq!(win32_value(&mut image,"kernel32.dll","MultiByteToWideChar",&args),0);
            assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),code);
        }
        assert!(image.memory.write_virt(source,&[0xff,0]));
        assert_eq!(win32_value(&mut image,"kernel32.dll","MultiByteToWideChar",&[65001,8,source,1,dest,16]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),1113);
        let mut untouched=[0;32];
        assert_eq!(image.memory.read_virt(dest,&mut untouched),32);
        assert_eq!(untouched,[0xa5;32]);
        // Explicit no-best-fit uses the requested default character and reports it.
        assert!(image.memory.write_virt(source,&0x4e2du16.to_le_bytes()));
        assert!(image.memory.write_virt(source+8,b"!"));
        assert_eq!(win32_value(&mut image,"kernel32.dll","WideCharToMultiByte",&[1252,0x400,source,1,dest,16,source+8,source+16]),1);
        assert_eq!(win32_u32(&mut image,source+16),1);
        let mut first=[0];assert_eq!(image.memory.read_virt(dest,&mut first),1);assert_eq!(first,b"!"[..]);
        // UTF-8 forbids default-character arguments, even when the source fits.
        assert_eq!(win32_value(&mut image,"kernel32.dll","WideCharToMultiByte",&[65001,0,source,1,dest,16,source+8,0]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),87);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetCPInfo",&[1252,0]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),87);
    }
}

#[test]
fn critical_sections_reject_invalid_lifecycle_and_foreign_ownership_in_both_abis() {
    for x64 in [false,true] {
        for scenario in 0..8 {
            let mut image=win32_image(x64);
            let cs=image.thread.context.reg(X86Reg::Rsp)-0x200;
            let width=if x64 {8} else {4};
            let size=if x64 {40} else {24};
            if scenario==0 {
                assert!(matches!(win32_call(&mut image,"kernel32.dll","InitializeCriticalSection",&[0]),ImageRunResult::Fault(StopReason::DataFault{..})));
                continue;
            }
            assert_eq!(win32_value(&mut image,"kernel32.dll","InitializeCriticalSectionEx",&[cs,4,1]),0);
            assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),87);
            assert_eq!(win32_value(&mut image,"kernel32.dll","InitializeCriticalSectionAndSpinCount",&[cs,4000]),1);
            if scenario==1 {
                let mut other=win32_image(x64);
                assert!(matches!(win32_call(&mut other,"kernel32.dll","EnterCriticalSection",&[cs]),ImageRunResult::Fault(StopReason::DataFault{..})),"registration must be per image");
                continue;
            }
            if scenario>=3 {
                assert!(image.memory.write_virt(cs+width+8,&(if scenario==7 {1u64} else {2u64}).to_le_bytes()[..width as usize]));
                assert!(image.memory.write_virt(cs+width+4,&(if scenario==7 {i32::MAX} else {1i32}).to_le_bytes()));
            }
            let mut before=vec![0;size];
            assert_eq!(image.memory.read_virt(cs,&mut before),size);
            let name=match scenario {2|5=>"LeaveCriticalSection",3=>"TryEnterCriticalSection",4|7=>"EnterCriticalSection",_=>"DeleteCriticalSection"};
            let result=win32_call(&mut image,"kernel32.dll",name,&[cs]);
            if scenario==3 {
                assert_eq!(result,ImageRunResult::Yielded);
                assert_eq!(image.thread.context.reg(X86Reg::Rax),0);
            } else if scenario==4 {assert!(matches!(result,ImageRunResult::Fault(StopReason::UnsupportedApi{..})));}
            else {assert!(matches!(result,ImageRunResult::Fault(StopReason::DataFault{..})));}
            let mut after=vec![0;size];
            assert_eq!(image.memory.read_virt(cs,&mut after),size);
            assert_eq!(before,after);
        }
    }
}

#[test]
fn critical_section_spin_metadata_uses_host_topology() {
    struct Topology(u64);
    impl GuestServices for Topology {
        fn processor_mask(&mut self)->Result<u64,u32>{Ok(self.0)}
        fn call(&mut self,_:GuestAbi,_:Service,_:&[u64],_:&mut dyn GuestMemory)->ServiceResult {ServiceResult::Return(0xc0000002)}
    }
    for x64 in [false,true] {
        for mask in [1,15] {
            let mut image=win32_image(x64);
            let cs=image.thread.context.reg(X86Reg::Rsp)-0x200;
            assert_eq!(win32_call_with_services(&mut image,"kernel32.dll","InitializeCriticalSectionAndSpinCount",&[cs,4000],&mut Topology(mask)),ImageRunResult::Yielded);
            assert_eq!(win32_u32(&mut image,cs+if x64 {32} else {20}),if mask==1 {0} else {4000});
        }
    }
}

#[test]
fn startup_info_copies_guest_process_parameters_in_both_abis() {
    for x64 in [false,true] {
        for name in ["GetStartupInfoA","GetStartupInfoW"] {
            let mut image=win32_image(x64);
            image.set_process_parameters("C:\\tests\\app.exe","app.exe -test","C:\\tests").unwrap();
            let p=0x7ffc0000;
            let at=if x64 {0x88} else {0x4c};
            for (i,v) in [10u32,20,640,480,80,25,7,0x101,3].into_iter().enumerate() {
                assert!(image.memory.write_virt(p+at+i as u64*4,&v.to_le_bytes()));
            }
            let output=image.thread.context.reg(X86Reg::Rsp)-0x200;
            assert!(image.memory.write_virt(output,&[0xa5;112]));
            assert_eq!(win32_value(&mut image,"kernel32.dll",name,&[output]),0);
            let size=if x64 {104} else {68};
            let mut bytes=vec![0;112];assert_eq!(image.memory.read_virt(output,&mut bytes),112);
            assert_eq!(&bytes[..4],&(size as u32).to_le_bytes());
            assert!(bytes[4..if x64 {32} else {16}].iter().all(|v|*v==0));
            let geometry=if x64 {32} else {16};
            for (i,v) in [10u32,20,640,480,80,25,7,0x101].into_iter().enumerate() {
                assert_eq!(&bytes[geometry+i*4..geometry+i*4+4],&v.to_le_bytes());
            }
            let show=geometry+32;assert_eq!(&bytes[show..show+2],&3u16.to_le_bytes());
            let handles=if x64 {80} else {56};let width=if x64 {8} else {4};
            for (i,h) in [arch::common::btl::io::STD_INPUT,arch::common::btl::io::STD_OUTPUT,arch::common::btl::io::STD_ERROR].into_iter().enumerate() {
                assert_eq!(&bytes[handles+i*width..handles+(i+1)*width],&h.to_le_bytes()[..width]);
            }
            assert!(bytes[size..].iter().all(|v|*v==0xa5));
        }
    }
}

#[test]
fn file_type_tracks_open_disk_handles_console_and_closed_handles() {
    use arch::common::btl::io::*;
    struct Files;
    impl IoHost for Files {
        fn open_read(&mut self,_:&str)->Result<(),u32>{Ok(())}
        fn read_at(&mut self,_:&str,_:u64,_:usize)->Result<Vec<u8>,u32>{Ok(vec![])}
        fn console_write(&mut self,_:&[u8])->Result<(),u32>{Ok(())}
    }
    for x64 in [false,true] {
        let mut image=win32_image(x64);
        let mut services=IoServices::new(Files);
        for h in [STD_INPUT,STD_OUTPUT,STD_ERROR] {
            assert_eq!(win32_call_with_services(&mut image,"kernel32.dll","GetFileType",&[h],&mut services),ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax),2);
        }
        let p=image.thread.context.reg(X86Reg::Rsp)-0x200;
        assert!(image.memory.write_virt(p,b"C:\\tests\\data.txt\0"));
        assert_eq!(win32_call_with_services(&mut image,"kernel32.dll","CreateFileA",&[p,0x80000000,1,0,3,0x80,0],&mut services),ImageRunResult::Yielded);
        let h=image.thread.context.reg(X86Reg::Rax);
        assert_eq!(win32_call_with_services(&mut image,"kernel32.dll","GetFileType",&[h],&mut services),ImageRunResult::Yielded);
        assert_eq!(image.thread.context.reg(X86Reg::Rax),1);
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);
        assert_eq!(win32_io_value(&mut image, &mut services, "CancelIo", &[h]), 1);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x1234);
        for overlapped in [0, p] {
            assert_eq!(win32_io_value(&mut image, &mut services, "CancelIoEx", &[h, overlapped]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1168);
        }
        assert_eq!(win32_call_with_services(&mut image,"kernel32.dll","CloseHandle",&[h],&mut services),ImageRunResult::Yielded);
        for invalid in [h,0,u64::MAX] {
            assert_eq!(win32_call_with_services(&mut image,"kernel32.dll","GetFileType",&[invalid],&mut services),ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax),0);
            assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),6);
            assert_eq!(win32_io_value(&mut image, &mut services, "CancelIo", &[invalid]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 6);
            assert_eq!(win32_io_value(&mut image, &mut services, "CancelIoEx", &[invalid, 0]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 6);
        }
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetFileType",&[STD_OUTPUT]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),120);
    }
}

#[test]
fn win32_gateway_preserves_last_error_in_each_guest_teb_and_exits() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x12345678]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x12345678);
        let teb_error = image.teb + if x64 { 0x68 } else { 0x34 };
        assert_eq!(win32_u32(&mut image, teb_error), 0x12345678);
        assert_eq!(win32_call(&mut image, "kernel32.dll", "ExitProcess", &[37]), ImageRunResult::Exited(37));
    }
}

#[test]
fn mul_div_matches_sp1_guest_abi_and_preserves_last_error() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let kernel = "kernel32.dll";
        let last_error = 0x12345678;
        win32_value(&mut image, kernel, "SetLastError", &[last_error]);
        for (left, right, denominator, expected_x86, expected_x64) in [
            (96, 12, 72, 16, 16),
            (1, 3, 2, 2, 2),
            (-1, 3, 2, -2, -2),
            (1, -3, -2, 2, 2),
            (4, 1, -3, -1, -1),
            (1, 1, 0, -1, -1),
            (i32::MAX, 2, 1, -1, -1),
            (i32::MAX, -2, 1, -1, -1),
            (i32::MAX, 2, 2, i32::MAX, i32::MAX),
            (i32::MIN, 1, 1, -1, -1),
            (i32::MIN, 2, 3, -1431655765, -1),
            (0, i32::MIN, 2, 0, 0),
            (0, 1, i32::MIN, -1, 0),
            (1, i32::MAX, i32::MIN, -2, -1),
        ] {
            let args = [left, right, denominator].map(|value| {
                0xa5a5_a5a5_0000_0000 | u64::from(value as u32)
            });
            let actual = win32_value(&mut image, kernel, "MulDiv", &args);
            let expected = if x64 { expected_x64 } else { expected_x86 };
            assert_eq!(actual, u64::from(expected as u32), "x64={x64}, args={args:x?}");
            assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), last_error);
        }
    }
}

#[test]
fn win32_virtual_memory_changes_actual_page_permissions_and_releases_mapping() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let output = image.thread.context.reg(X86Reg::Rsp) - 0x100;
        let p = win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[0, 8192, 0x3000, 4]);
        assert_ne!(p, 0);
        assert!(image.memory.write_virt(p, b"first"));
        assert!(image.memory.write_virt(p + 4096, b"second"));
        assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualProtect", &[p, 4096, 2, output]), 1);
        assert_eq!(win32_u32(&mut image, output), 4);
        assert!(!image.memory.write_virt(p, b"denied"));
        assert!(image.memory.write_virt(p + 4096, b"allowed"));
        assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualFree", &[p, 0, 0x8000]), 1);
        assert_eq!(image.memory.read_virt(p, &mut [0; 1]), 0);
    }
}

#[test]
fn win32_decommit_recommit_discards_previous_page_contents() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let p = win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[0, 4096, 0x3000, 4]);
        assert_ne!(p, 0);
        assert!(image.memory.write_virt(p, b"old-sensitive-data"));
        assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualFree", &[p, 4096, 0x4000]), 1);
        assert_eq!(image.memory.read_virt(p, &mut [0; 1]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[p, 4096, 0x1000, 4]), p);
        let mut contents = [0x55; 18];
        assert_eq!(image.memory.read_virt(p, &mut contents), contents.len());
        assert_eq!(contents, [0; 18], "recommitted memory must be zero initialized");
    }
}

#[test]
fn win32_commit_cannot_turn_an_unreserved_pe_page_into_a_virtual_allocation() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let image_page = image.image_base + 0x1000;
        assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[image_page, 4096, 0x1000, 4]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 487);
    }
}

#[test]
fn win32_crypt32_base64_queries_capacity_encodes_decodes_and_rejects_bad_data() {
    for x64 in [false, true] {
        for wide in [false, true] {
            let mut image = win32_image(x64);
            let p = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
            let data = b"hello\0world";
            assert!(image.memory.write_virt(p, data));
            let size = p + 0x100;
            let text = p + 0x200;
            let output = p + 0x400;
            let skip = p + 0x500;
            let flags = p + 0x504;
            assert!(image.memory.write_virt(size, &0u32.to_le_bytes()));
            let encode = if wide { "CryptBinaryToStringW" } else { "CryptBinaryToStringA" };
            let decode = if wide { "CryptStringToBinaryW" } else { "CryptStringToBinaryA" };
            assert_eq!(win32_value(&mut image, "crypt32.dll", encode, &[p, data.len() as u64, 0x40000001, 0, size]), 1);
            assert_eq!(win32_u32(&mut image, size), 17);
            assert!(image.memory.write_virt(size, &2u32.to_le_bytes()));
            assert!(image.memory.write_virt(text, &[0x5a; 64]));
            assert_eq!(win32_value(&mut image, "crypt32.dll", encode, &[p, data.len() as u64, 0x40000001, text, size]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 234);
            let mut unchanged = [0; 64];
            assert_eq!(image.memory.read_virt(text, &mut unchanged), unchanged.len());
            assert_eq!(unchanged, [0x5a; 64], "undersized output must not be overwritten");
            assert_eq!(win32_u32(&mut image, size), 17);
            assert_eq!(win32_value(&mut image, "crypt32.dll", encode, &[p, data.len() as u64, 0x40000001, text, size]), 1);
            assert_eq!(win32_u32(&mut image, size), 16);
            let expected = "aGVsbG8Ad29ybGQ=";
            let expected: Vec<u8> = if wide { expected.encode_utf16().chain(core::iter::once(0)).flat_map(u16::to_le_bytes).collect() } else { let mut v = expected.as_bytes().to_vec(); v.push(0); v };
            let mut actual = vec![0; expected.len()];
            assert_eq!(image.memory.read_virt(text, &mut actual), actual.len());
            assert_eq!(actual, expected);
            assert!(image.memory.write_virt(size, &32u32.to_le_bytes()));
            assert_eq!(win32_value(&mut image, "crypt32.dll", decode, &[text, 0, 1, output, size, skip, flags]), 1);
            assert_eq!(win32_u32(&mut image, size), data.len() as u32);
            assert_eq!(win32_u32(&mut image, skip), 0);
            assert_eq!(win32_u32(&mut image, flags), 1);
            let mut actual = vec![0; data.len()];
            assert_eq!(image.memory.read_virt(output, &mut actual), actual.len());
            assert_eq!(actual, data);
            let malformed: Vec<u8> = if wide { "AA=A\0".encode_utf16().flat_map(u16::to_le_bytes).collect() } else { b"AA=A\0".to_vec() };
            assert!(image.memory.write_virt(text, &malformed));
            assert!(image.memory.write_virt(output, &[0x55; 32]));
            assert!(image.memory.write_virt(size, &32u32.to_le_bytes()));
            assert_eq!(win32_value(&mut image, "crypt32.dll", decode, &[text, 0, 1, output, size, 0, 0]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 13);
            let mut actual = [0; 32];
            assert_eq!(image.memory.read_virt(output, &mut actual), actual.len());
            assert_eq!(actual, [0x55; 32]);
        }
    }
}

#[test]
fn win32_unimplemented_api_is_explicit_terminal_failure() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let id = win32_test_api_id("kernel32.dll", "CreateRemoteThread");
        assert_eq!(win32_call(&mut image, "kernel32.dll", "CreateRemoteThread", &[0; 7]), ImageRunResult::Fault(StopReason::UnsupportedApi { id }));
        assert_eq!(image.run(100, &mut BasicServices), ImageRunResult::Fault(StopReason::UnsupportedApi { id }));
    }
}

#[test]
fn win32_heap_and_virtual_allocations_have_distinct_ownership() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let heap = win32_value(&mut image, "kernel32.dll", "GetProcessHeap", &[]);
        let p = win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[0, 4096, 0x3000, 4]);
        assert_ne!(p, 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "HeapFree", &[heap, 0, p]), 0);
        assert!(image.memory.write_virt(p, b"still owned by VirtualAlloc"));
        let h = win32_value(&mut image, "kernel32.dll", "HeapAlloc", &[heap, 8, 32]);
        assert_ne!(h, 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualFree", &[h, 0, 0x8000]), 0);
        assert!(image.memory.write_virt(h, b"still heap owned"));
        assert_eq!(win32_value(&mut image, "kernel32.dll", "HeapFree", &[heap, 0, h]), 1);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualFree", &[p, 0, 0x8000]), 1);
    }
}

#[test]
fn win32_virtual_alloc_non_aligned_commit_size_includes_final_page() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        // Reserve+commit at a fixed 64KiB-aligned address, then decommit a
        // deliberately unaligned range spanning the tail byte of a second page.
        let p = win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[0x31000000, 8192, 0x3000, 4]);
        assert_eq!(p, 0x31000000);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualFree", &[p, 8192, 0x4000]), 1);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[p + 1, 4096, 0x1000, 4]), p);
        assert!(image.memory.write_virt(p, b"start"));
        assert!(image.memory.write_virt(p + 4096, b"z"), "the unaligned request also commits its final byte's page");
    }
}

#[test]
fn win32_fixed_non_aligned_reservation_covers_all_requested_bytes() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let p = win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[0x32001001, 4096, 0x3000, 4]);
        assert_eq!(p, 0x32000000, "reservation base uses allocation granularity");
        assert!(image.memory.write_virt(0x32002000, b"z"), "last requested byte's page is committed");
    }
}

#[test]
fn win32_failed_heap_size_returns_pointer_width_failure_sentinel() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let heap = win32_value(&mut image, "kernel32.dll", "GetProcessHeap", &[]);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "HeapSize", &[heap, 0, 0xdead]), if x64 {u64::MAX} else {u32::MAX as u64});
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 87);
    }
}

#[test]
fn win32_global_realloc_preserves_data_and_keeps_original_on_failure() {
    const KERNEL: &str = "kernel32.dll";
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let block = win32_value(&mut image, KERNEL, "GlobalAlloc", &[0, 8]);
        assert_ne!(block, 0);
        assert!(image.memory.write_virt(block, b"abcdefgh"));
        assert_eq!(win32_value(&mut image, KERNEL, "GlobalReAlloc", &[block, 4, 0]), block);
        assert_eq!(win32_value(&mut image, KERNEL, "GlobalReAlloc", &[block, 8, 0x40]), block);
        assert_eq!(win32_value(&mut image, KERNEL, "GlobalReAlloc", &[block, 8192, 0]), 0);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 8);
        assert_eq!(win32_value(&mut image, KERNEL, "GlobalSize", &[block]), 8);
        let moved = win32_value(&mut image, KERNEL, "GlobalReAlloc", &[block, 8192, 0x42]);
        assert_ne!(moved, 0);
        assert_ne!(moved, block);
        let mut data = [0xff; 16];
        assert_eq!(image.memory.read_virt(moved, &mut data), data.len());
        assert_eq!(&data, b"abcd\0\0\0\0\0\0\0\0\0\0\0\0");
        assert_eq!(image.memory.read_virt(block, &mut data), 0);
        assert_eq!(win32_value(&mut image, KERNEL, "GlobalFree", &[moved]), 0);
    }
}

#[test]
fn win32_local_realloc_preserves_fixed_blocks_and_rolls_back_on_failure() {
    const KERNEL: &str = "kernel32.dll";
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let block = win32_value(&mut image, KERNEL, "LocalAlloc", &[0, 8]);
        assert_ne!(block, 0);
        assert!(image.memory.write_virt(block, b"abcdefgh"));
        win32_value(&mut image, KERNEL, "SetLastError", &[1234]);
        assert_eq!(win32_value(&mut image, KERNEL, "LocalReAlloc", &[block, 32, 0x180]), block);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 1234);
        assert_eq!(win32_value(&mut image, KERNEL, "LocalSize", &[block]), 8);
        assert_eq!(win32_value(&mut image, KERNEL, "LocalReAlloc", &[block, 16, 0x100]), 0);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 87);
        assert_eq!(win32_value(&mut image, KERNEL, "LocalReAlloc", &[block, 4, 0]), block);
        assert_eq!(win32_value(&mut image, KERNEL, "LocalReAlloc", &[block, 8, 0x40]), block);
        let mut prefix = [0xff; 8];
        assert_eq!(image.memory.read_virt(block, &mut prefix), 8);
        assert_eq!(&prefix, b"abcd\0\0\0\0");

        assert_eq!(win32_value(&mut image, KERNEL, "LocalReAlloc", &[block, 8192, 0]), 0);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 8);
        assert_eq!(win32_value(&mut image, KERNEL, "LocalReAlloc", &[block, 1 << 30, 0x42]), 0);
        assert_eq!(win32_value(&mut image, KERNEL, "LocalSize", &[block]), 8);
        let moved = win32_value(&mut image, KERNEL, "LocalReAlloc", &[block, 8192, 0x42]);
        assert_ne!(moved, 0);
        assert_ne!(moved, block);
        let mut bytes = [0xff; 8192];
        assert_eq!(image.memory.read_virt(moved, &mut bytes), bytes.len());
        assert_eq!(&bytes[..8], &prefix);
        assert!(bytes[8..].iter().all(|&byte| byte == 0));
        assert_eq!(image.memory.read_virt(block, &mut prefix), 0);
        win32_value(&mut image, KERNEL, "SetLastError", &[1234]);
        assert_eq!(win32_value(&mut image, KERNEL, "LocalLock", &[moved]), moved);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 1234);
        assert_eq!(win32_value(&mut image, KERNEL, "LocalUnlock", &[moved]), 0);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 158);
        assert_eq!(win32_value(&mut image, KERNEL, "LocalLock", &[moved + if x64 { 8 } else { 4 }]), 0);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 6);
        assert_eq!(win32_value(&mut image, KERNEL, "LocalFree", &[moved]), 0);
    }
}

#[test]
fn win32_local_movable_handles_keep_identity_through_resize_and_discard() {
    const KERNEL: &str = "kernel32.dll";
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let call = |image: &mut GuestImage, name, arguments: &[u64]| win32_value(image, KERNEL, name, arguments);
        let handle = call(&mut image, "LocalAlloc", &[0x42, 16]);
        let address = call(&mut image, "LocalLock", &[handle]);
        assert_ne!(handle, address);
        assert!(image.memory.write_virt(address, b"first"));
        assert_eq!(call(&mut image, "LocalLock", &[handle]), address);
        assert_eq!(call(&mut image, "LocalReAlloc", &[handle, 8192, 0x42]), 0);
        assert_eq!(call(&mut image, "LocalSize", &[handle]), 16);
        assert_eq!(call(&mut image, "LocalUnlock", &[handle]), 1);
        assert_eq!(call(&mut image, "LocalUnlock", &[handle]), 0);
        assert_eq!(call(&mut image, "GetLastError", &[]), 0);
        assert_eq!(call(&mut image, "LocalReAlloc", &[handle, 8192, 0x42]), handle);
        let resized = call(&mut image, "LocalLock", &[handle]);
        assert_ne!(resized, address);
        let mut bytes = [0xff; 6];
        assert_eq!(image.memory.read_virt(resized, &mut bytes), 6);
        assert_eq!(&bytes, b"first\0");
        assert_eq!(call(&mut image, "LocalUnlock", &[handle]), 0);
        assert_eq!(call(&mut image, "LocalReAlloc", &[handle, 0, 2]), handle);
        assert_eq!(call(&mut image, "LocalSize", &[handle]), 0);
        assert_eq!(call(&mut image, "LocalLock", &[handle]), 0);
        assert_eq!(call(&mut image, "GetLastError", &[]), 157);
        assert_eq!(call(&mut image, "LocalFree", &[handle]), 0);
        assert_eq!(call(&mut image, "LocalLock", &[handle]), 0);
        assert_eq!(call(&mut image, "GetLastError", &[]), 6);
    }
}

#[test]
fn edit_messages_use_copied_text_and_never_send_guest_addresses_to_desktop() {
    use arch::common::btl::{dialog_wire as wire, io::{IoHost, IoServices}};

    #[derive(Default)]
    struct Host { text: String }
    impl IoHost for Host {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { unreachable!() }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
        fn desktop_dialog(&mut self, request: &[u8]) -> Result<Vec<u8>, u32> {
            let mut packet = wire::Packet::decode(request).unwrap();
            match (packet.values[4], packet.values[8]) {
                (3, 0x000c) => {
                    assert_eq!(packet.values[9..13], [0; 4]);
                    self.text = packet.string(0).unwrap().into();
                    packet.values[20] = 1;
                }
                (3, 0x000d) => {
                    assert_eq!(packet.values[9..13], [0; 4]);
                    assert!(packet.set_string(0, &self.text));
                    packet.values[20] = self.text.encode_utf16().count() as u32;
                }
                (3, wire::EM_SCROLLCARET) => {
                    assert_eq!(packet.values[9..13], [0; 4]);
                    packet.values[20] = 0;
                }
                (1 | 2, _) => {}
                _ => panic!("unexpected request {}", packet.values[8]),
            }
            packet.values[1] = wire::ACCEPTED;
            let mut response = vec![0; wire::PACKET_SIZE];
            packet.encode(&mut response);
            Ok(response)
        }
    }

    for x64 in [false, true] {
        const KERNEL: &str = "kernel32.dll";
        const USER: &str = "user32.dll";
        let mut image = win32_image(x64);
        let mut services = IoServices::new(Host { text: "a😀".into() });
        let stack = image.thread.context.reg(X86Reg::Rsp) - 0x100;
        image.thread.context.set_reg(X86Reg::Rsp, stack);
        let class = stack - 0x200;
        assert!(image.memory.write_virt(class, b"E\0d\0i\0t\0\0\0"));
        let call = |image: &mut GuestImage, services: &mut IoServices<Host>, dll, name, arguments: &[u64]| {
            assert_eq!(win32_call_with_services(image, dll, name, arguments, services), ImageRunResult::Yielded, "{name}");
            image.thread.context.reg(X86Reg::Rax)
        };
        let hwnd = call(&mut image, &mut services, USER, "CreateWindowExW", &[0, class, 0, 4, 0, 0, 100, 50, 0, 0, 0, 0]);
        for name in ["SendMessageA", "SendMessageW"] {
            assert_eq!(call(&mut image, &mut services, USER, name,
                &[hwnd, wire::EM_SCROLLCARET.into(), 0x1234, 0x5678]), 0);
        }
        let get = |image: &mut GuestImage, services: &mut IoServices<Host>| {
            call(image, services, USER, "SendMessageA", &[hwnd, wire::EM_GETHANDLE.into(), 0, 0])
        };
        let first = get(&mut image, &mut services);
        assert_ne!(first, 0);
        assert_eq!(get(&mut image, &mut services), first);
        let address = call(&mut image, &mut services, KERNEL, "LocalLock", &[first]);
        let mut bytes = [0; 8];
        assert_eq!(image.memory.read_virt(address, &mut bytes), 8);
        assert_eq!(bytes, [b'a', 0, 0x3d, 0xd8, 0, 0xde, 0, 0]);
        call(&mut image, &mut services, KERNEL, "LocalUnlock", &[first]);
        services.host.text = "changed".into();
        assert_eq!(call(&mut image, &mut services, KERNEL, "LocalLock", &[first]), address);
        assert_eq!(image.memory.read_virt(address, &mut bytes), 8);
        assert_eq!(&bytes, b"c\0h\0a\0n\0");
        call(&mut image, &mut services, KERNEL, "LocalUnlock", &[first]);

        let second = call(&mut image, &mut services, KERNEL, "LocalAlloc", &[0x42, 32]);
        let replacement = call(&mut image, &mut services, KERNEL, "LocalLock", &[second]);
        assert!(image.memory.write_virt(replacement, b"n\0e\0w\0\0\0"));
        call(&mut image, &mut services, KERNEL, "LocalUnlock", &[second]);
        call(&mut image, &mut services, USER, "SendMessageW", &[hwnd, wire::EM_SETHANDLE.into(), second, 0]);
        assert_eq!(services.host.text, "new");
        let third = call(&mut image, &mut services, KERNEL, "LocalAlloc", &[0x42, 32]);
        let third_address = call(&mut image, &mut services, KERNEL, "LocalLock", &[third]);
        call(&mut image, &mut services, KERNEL, "LocalUnlock", &[third]);
        call(&mut image, &mut services, USER, "SendMessageW", &[hwnd, wire::EM_SETHANDLE.into(), third, 0]);
        assert_eq!(services.host.text, "");
        assert_eq!(call(&mut image, &mut services, KERNEL, "LocalLock", &[second]), 0);
        assert_eq!(get(&mut image, &mut services), third);
        assert_eq!(call(&mut image, &mut services, USER, "DestroyWindow", &[hwnd]), 1);
        assert_eq!(call(&mut image, &mut services, KERNEL, "LocalLock", &[third]), third_address);
        assert_eq!(call(&mut image, &mut services, KERNEL, "LocalFree", &[third]), 0);
        assert_eq!(call(&mut image, &mut services, KERNEL, "LocalFree", &[first]), 0);
    }
}

#[test]
fn win32_virtual_protect_failure_restores_permissions() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let p = win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[0, 4096, 0x3000, 4]);
        assert_ne!(p, 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualProtect", &[p, 4096, 2, p]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);
        assert!(image.memory.write_virt(p, b"protection failure must not leave a read-only page"));
    }
}

#[test]
fn win32_large_heap_realloc_preserves_data_and_zero_initializes_growth() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let heap = win32_value(&mut image, "kernel32.dll", "GetProcessHeap", &[]);
        let length = 1024*1024+17;
        let p = win32_value(&mut image, "kernel32.dll", "HeapAlloc", &[heap, 8, length]);
        assert_ne!(p, 0);
        let old = vec![0x5a; length as usize];
        assert!(image.memory.write_virt(p, &old));
        let q = win32_value(&mut image, "kernel32.dll", "HeapReAlloc", &[heap, 8, p, length+32]);
        assert_ne!(q, 0);
        let mut bytes = vec![0; length as usize+32];
        assert_eq!(image.memory.read_virt(q, &mut bytes), bytes.len());
        assert_eq!(&bytes[..length as usize], old);
        assert_eq!(&bytes[length as usize..], &[0; 32]);
        assert_eq!(image.memory.read_virt(p, &mut [0; 1]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "HeapSize", &[heap, 0, q]), length+32);
    }
}

fn win32_io_value(image:&mut GuestImage, services:&mut dyn GuestServices,name:&str,args:&[u64])->u64 {
    assert_eq!(win32_call_with_services(image,"kernel32.dll",name,args,services),ImageRunResult::Yielded,"{name}");
    image.thread.context.reg(X86Reg::Rax)
}

#[test]
fn private_profile_apis_read_and_update_guest_ini_files_in_both_abis() {
    use arch::common::btl::io::{FileLockKey, IoHost, IoServices};

    const PATH: &str = "C:\\tests\\options.ini";
    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    struct ProfileHost {
        bytes: Vec<u8>,
        write_denied: bool,
    }

    impl IoHost for ProfileHost {
        fn open_read(&mut self, path: &str) -> Result<(), u32> {
            if path == PATH { Ok(()) } else { Err(0xc0000034) }
        }

        fn open_file(&mut self, path: &str, _: u32, writable: bool, directory: bool) -> Result<(u64, bool), u32> {
            assert!(!directory);
            self.open_read(path)?;
            if writable && self.write_denied { return Err(0xc0000022); }
            Ok((1, false))
        }

        fn read_at(&mut self, path: &str, offset: u64, length: usize) -> Result<Vec<u8>, u32> {
            assert_eq!(path, PATH);
            let start = (offset as usize).min(self.bytes.len());
            let end = (start + length).min(self.bytes.len());
            Ok(self.bytes[start..end].to_vec())
        }

        fn write_at(&mut self, path: &str, offset: u64, bytes: &[u8]) -> Result<usize, u32> {
            assert_eq!(path, PATH);
            let start = offset as usize;
            let end = start + bytes.len();
            self.bytes.resize(self.bytes.len().max(end), 0);
            self.bytes[start..end].copy_from_slice(bytes);
            Ok(bytes.len())
        }

        fn resize_open_file(&mut self, path: &str, _: Option<FileLockKey>, size: u64) -> Result<(), u32> {
            assert_eq!(path, PATH);
            self.bytes.resize(size as usize, 0);
            Ok(())
        }

        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
    }

    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let initial = "\u{feff}; keep this\r\n[Settings]\r\nCount=0x2a\r\nName=\"Firefox\"\r\n[Other]\r\nKeep=yes\r\n";
        let mut services = IoServices::new(ProfileHost { bytes: utf16(initial), write_denied: false });
        let base = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let [section, count, name, value, fallback, path, missing, output] =
            core::array::from_fn(|index| base + 0x80 * index as u64);
        for (address, text) in [(section, "SETTINGS\0"), (count, "count\0"), (name, "Name\0"),
            (value, "火狐\0"), (fallback, "default  \0"), (path, "C:\\tests\\options.ini\0"),
            (missing, "C:\\tests\\missing.ini\0")] {
            assert!(image.memory.write_virt(address, &utf16(text)));
        }
        let get_int = "GetPrivateProfileIntW";
        let get_string = "GetPrivateProfileStringW";
        let write = "WritePrivateProfileStringW";
        assert_eq!(win32_io_value(&mut image, &mut services, get_int, &[section, count, 77, path]), 42);
        assert_eq!(win32_io_value(&mut image, &mut services, get_int, &[section, count, 77, missing]), 77);
        assert_eq!(win32_io_value(&mut image, &mut services, get_string, &[section, name, 0, output, 5, path]), 4);
        let mut buffer = [0; 10];
        assert_eq!(image.memory.read_virt(output, &mut buffer), buffer.len());
        assert_eq!(buffer.as_slice(), utf16("Fire\0"));
        assert_eq!(win32_io_value(&mut image, &mut services, get_string, &[section, 0, 0, output, 5, path]), 3);
        assert_eq!(image.memory.read_virt(output, &mut buffer), buffer.len());
        assert_eq!(buffer.as_slice(), utf16("Cou\0\0"));
        assert_eq!(win32_io_value(&mut image, &mut services, write, &[section, name, value, path]), 1);
        let updated = initial.replace("\"Firefox\"", "火狐");
        assert_eq!(services.host.bytes, utf16(&updated));
        assert_eq!(win32_io_value(&mut image, &mut services, get_string, &[section, name, fallback, output, 5, path]), 2);
        assert_eq!(image.memory.read_virt(output, &mut buffer[..6]), 6);
        assert_eq!(&buffer[..6], utf16("火狐\0"));
        assert_eq!(win32_io_value(&mut image, &mut services, write, &[section, name, 0, path]), 1);
        assert_eq!(services.host.bytes, utf16(&updated.replace("Name=火狐\r\n", "")));
        assert_eq!(win32_io_value(&mut image, &mut services, get_string, &[section, name, fallback, output, 20, path]), 7);
        let mut default = [0; 16];
        assert_eq!(image.memory.read_virt(output, &mut default), default.len());
        assert_eq!(default.as_slice(), utf16("default\0"));

        services.host.bytes = b"[Settings]\r\nCount=-2\r\n".to_vec();
        assert_eq!(win32_io_value(&mut image, &mut services, get_int, &[section, count, 77, path]), 0xffff_fffe);
        services.host.write_denied = true;
        assert_eq!(win32_io_value(&mut image, &mut services, write, &[section, count, 0, path]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 5);
        assert_eq!(services.host.bytes, b"[Settings]\r\nCount=-2\r\n");
    }
}

#[test]
fn is_wow64_process_checks_the_current_process_and_native_machine() {
    use arch::common::btl::nt61::NativeProcessorInfo;

    struct Processor(Result<u16, u32>);
    impl GuestServices for Processor {
        fn native_processor_info(&mut self) -> Result<NativeProcessorInfo, u32> {
            self.0.map(|architecture| NativeProcessorInfo { architecture, processor_type: 0, level: 0, revision: 0 })
        }

        fn call(&mut self, _: GuestAbi, _: Service, _: &[u64], _: &mut dyn GuestMemory) -> ServiceResult {
            unreachable!()
        }
    }

    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let output = image.thread.context.reg(X86Reg::Rsp) - 0x200;
        let current = if x64 { u64::MAX } else { u64::from(u32::MAX) };
        let api = "IsWow64Process";
        for (architecture, expected) in [(9, u32::from(!x64)), (0, 0)] {
            let mut services = Processor(Ok(architecture));
            assert!(image.memory.write_virt(output, &[0xa5; 8]));
            assert_eq!(win32_io_value(&mut image, &mut services, api, &[current, output]), 1);
            assert_eq!(win32_u32(&mut image, output), expected);
            assert_eq!(win32_u32(&mut image, output + 4), 0xa5a5_a5a5);
        }
        let mut unavailable = Processor(Err(0xc0000002));
        assert_eq!(win32_io_value(&mut image, &mut unavailable, api, &[5, output]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 6);
        assert_eq!(win32_io_value(&mut image, &mut unavailable, api, &[current, 0]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);
        if !x64 {
            assert!(image.memory.write_virt(output, &[0xa5; 4]));
            assert_eq!(win32_io_value(&mut image, &mut unavailable, api, &[current, output]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 120);
            assert_eq!(win32_u32(&mut image, output), 0xa5a5_a5a5);
        }
    }
}

struct Win32FileHost { opens:usize, reads:Vec<u64>, output:Vec<u8> }
impl arch::common::btl::io::IoHost for Win32FileHost {
    fn open_read(&mut self,path:&str)->Result<(),u32>{self.opens+=1;if path=="C:\\tests\\hello.txt"{Ok(())}else{Err(0xc0000034)}}
    fn read_at(&mut self,path:&str,offset:u64,length:usize)->Result<Vec<u8>,u32>{assert_eq!(path,"C:\\tests\\hello.txt");self.reads.push(offset);let data=b"hello-file";let start=(offset as usize).min(data.len());Ok(data[start..(start+length).min(data.len())].to_vec())}
    fn console_write(&mut self,b:&[u8])->Result<(),u32>{self.output.extend_from_slice(b);Ok(())}
}
#[test]
fn win32_file_io_drives_real_nt_host_and_preserves_error_contracts(){
    use arch::common::btl::io::{IoServices,STD_OUTPUT};
    for x64 in [false,true] {for wide in [false,true]{
        let mut image=win32_image(x64);let mut services=IoServices::new(Win32FileHost{opens:0,reads:Vec::new(),output:Vec::new()});
        let p=image.thread.context.reg(X86Reg::Rsp)-0x1000;let bytesread=p+0x100;let buffer=p+0x200;
        let path="C:\\tests\\hello.txt";let encoded=if wide{path.encode_utf16().chain(core::iter::once(0)).flat_map(u16::to_le_bytes).collect::<Vec<_>>()}else{let mut b=path.as_bytes().to_vec();b.push(0);b};assert!(image.memory.write_virt(p,&encoded));
        let width = if x64 { 8 } else { 4 };
        let upper = if x64 { 0xa5a5_5a5a_0000_0000 } else { 0 };
        let bad_handle = if x64 { u64::MAX } else { u32::MAX as u64 };
        let attributes = p + 0x300;
        let mut security = vec![0; width * 3];
        security[..4].copy_from_slice(&((width * 3) as u32).to_le_bytes());
        assert!(image.memory.write_virt(attributes, &security));
        let create = if wide { "CreateFileW" } else { "CreateFileA" };
        let mut args = [p, upper | 0x80000000, upper | 1, attributes, upper | 3, upper | 0x80, 0];
        for (address, error) in [(0xdead, 998), (attributes, 120)] {
            args[3] = address;
            assert!(image.memory.write_virt(attributes + width as u64, &1u32.to_le_bytes()));
            assert_eq!(win32_io_value(&mut image,&mut services,create,&args), bad_handle);
            assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]), error);
            assert_eq!(services.host.opens, 0);
        }
        assert!(image.memory.write_virt(attributes, &security));
        assert!(image.memory.write_virt(attributes + (width * 2) as u64, &1u32.to_le_bytes()));
        let h = win32_io_value(&mut image,&mut services,create,&args);
        assert_eq!(h,0x100);assert_eq!(services.host.opens,1);
        assert_eq!(win32_io_value(&mut image,&mut services,"GetHandleInformation",&[h,bytesread]),1);
        assert_eq!(win32_u32(&mut image,bytesread),1);
        assert_eq!(win32_io_value(&mut image,&mut services,"ReadFile",&[h,buffer,upper | 4,bytesread,0]),1);assert_eq!(win32_u32(&mut image,bytesread),4);let mut actual=[0;4];assert_eq!(image.memory.read_virt(buffer,&mut actual),4);assert_eq!(&actual,b"hell");
        assert_eq!(win32_io_value(&mut image,&mut services,"ReadFile",&[h,buffer,32,bytesread,0]),1);assert_eq!(win32_u32(&mut image,bytesread),6);
        assert_eq!(win32_io_value(&mut image,&mut services,"ReadFile",&[h,buffer,32,bytesread,0]),1);assert_eq!(win32_u32(&mut image,bytesread),0);assert_eq!(services.host.reads,&[0,4,10]);
        assert_eq!(win32_io_value(&mut image,&mut services,"ReadFile",&[h,0xdead,8,bytesread,0]),0);assert_eq!(win32_u32(&mut image,bytesread),0);assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),998);assert_eq!(services.host.reads.len(),3,"bad output must not consume file data");
        assert!(image.memory.write_virt(buffer,b"console"));assert_eq!(win32_io_value(&mut image,&mut services,"WriteFile",&[STD_OUTPUT,buffer,7,0xdead,0]),0);assert!(services.host.output.is_empty());
        assert_eq!(win32_io_value(&mut image,&mut services,"WriteFile",&[STD_OUTPUT,buffer,upper | 7,bytesread,0]),1);assert_eq!(win32_u32(&mut image,bytesread),7);assert_eq!(services.host.output,b"console");
        assert_eq!(win32_io_value(&mut image,&mut services,"CloseHandle",&[h]),1);
        assert_eq!(win32_io_value(&mut image,&mut services,"GetHandleInformation",&[h,bytesread]),0);
        assert_eq!(win32_io_value(&mut image,&mut services,"ReadFile",&[h,buffer,8,bytesread,0]),0);assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),6);
        assert_eq!(win32_io_value(&mut image,&mut services,create,&[p,0x80000000,1,0,2,0x80,0]),bad_handle);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),5);
        let missing=if wide{"C:\\tests\\missing.txt\0".encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>()}else{b"C:\\tests\\missing.txt\0".to_vec()};assert!(image.memory.write_virt(p,&missing));
        assert_eq!(win32_io_value(&mut image,&mut services,create,&[p,0x80000000,1,0,3,0x80,0]),if x64{u64::MAX}else{u32::MAX as u64});assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),2);
    }}
}

#[test]
fn overlapped_disk_io_reports_backend_completion_in_both_abis() {
    use arch::common::btl::io::{IoHost, IoServices};

    #[derive(Default)]
    struct Host {
        data: Vec<u8>,
        events: Vec<bool>,
        reads: Vec<u64>,
    }
    impl IoHost for Host {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { Ok(()) }
        fn open_file(&mut self, _: &str, _: u32, _: bool, _: bool) -> Result<(u64, bool), u32> { Ok((1, false)) }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
        fn read_at(&mut self, _: &str, offset: u64, length: usize) -> Result<Vec<u8>, u32> {
            self.reads.push(offset);
            if offset == 9 { return Err(0xc000_0185); }
            let start = offset.min(self.data.len() as u64) as usize;
            Ok(self.data[start..(start + length).min(self.data.len())].to_vec())
        }
        fn write_at(&mut self, _: &str, offset: u64, contents: &[u8]) -> Result<usize, u32> {
            let start = usize::try_from(offset).unwrap();
            let end = start + contents.len();
            self.data.resize(self.data.len().max(end), 0);
            self.data[start..end].copy_from_slice(contents);
            Ok(contents.len())
        }
        fn create_event(&mut self, manual: bool, signaled: bool) -> Result<u64, u32> {
            assert!(manual && !signaled);
            Ok(7)
        }
        fn change_event(&mut self, event: u64, signaled: bool) -> Result<(), u32> {
            assert_eq!(event, 7);
            self.events.push(signaled);
            Ok(())
        }
        fn close_event(&mut self, event: u64) -> Result<(), u32> {
            assert_eq!(event, 7);
            Ok(())
        }
    }

    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let mut services = IoServices::new(Host { data: b"abcdefgh".to_vec(), ..Host::default() });
        let address = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let overlapped = address + 0x100;
        let buffer = address + 0x180;
        let count = address + 0x200;
        let packet = count + 0x20;
        let width = if x64 { 8 } else { 4 };
        let offset = overlapped + 2 * width as u64;
        let mut call = |image: &mut GuestImage, name, arguments: &[u64]| win32_io_value(image, &mut services, name, arguments);
        assert!(image.memory.write_virt(address, b"C:\\tests\\hello.txt\0"));
        let handle = call(&mut image, "CreateFileA", &[address, 0xc000_0000, 3, 0, 3, 0x4000_0080, 0]);
        assert_eq!(handle, 0x100);
        let event = call(&mut image, "CreateEventW", &[0, 1, 0, 0]);
        assert_ne!(event, 0);
        let port = call(&mut image, "CreateIoCompletionPort", &[handle, 0, 0x1234, 0]);
        assert_ne!(port, 0);
        assert_eq!(call(&mut image, "CreateIoCompletionPort", &[handle, port, 7, 0]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 87);
        assert_eq!(call(&mut image, "CreateIoCompletionPort", &[event, port, 7, 0]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 6);
        assert!(image.memory.write_virt(offset + 8, &(event | 1).to_le_bytes()[..width]));
        assert!(image.memory.write_virt(offset, &3u64.to_le_bytes()));
        assert!(image.memory.write_virt(buffer, b"XY"));
        assert_eq!(call(&mut image, "WriteFile", &[handle, buffer, 2, 0, overlapped]), 1);
        assert_eq!(call(&mut image, "GetQueuedCompletionStatusEx", &[port, packet, 1, count, 0, 0]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 258);
        assert_eq!(call(&mut image, "GetOverlappedResult", &[handle, overlapped, count, 1]), 1);
        assert_eq!(win32_u32(&mut image, count), 2);
        assert_eq!(call(&mut image, "ReadFile", &[handle, buffer, 2, count, 0]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 87);
        assert!(image.memory.write_virt(offset, &1u64.to_le_bytes()));
        assert!(image.memory.write_virt(offset + 8, &event.to_le_bytes()[..width]));
        assert_eq!(call(&mut image, "ReadFile", &[handle, buffer, 4, count, overlapped]), 1);
        assert_eq!(win32_u32(&mut image, count), 4);
        assert_eq!(call(&mut image, "GetQueuedCompletionStatusEx", &[port, packet, 1, count, 0, 0]), 1);
        assert_eq!(win32_u32(&mut image, count), 1);
        let mut entry = [0; 32];
        assert_eq!(image.memory.read_virt(packet, &mut entry[..width * 4]), width * 4);
        assert_eq!(&entry[..width], &0x1234u64.to_le_bytes()[..width]);
        assert_eq!(&entry[width..2 * width], &overlapped.to_le_bytes()[..width]);
        assert_eq!(win32_u32(&mut image, packet + 3 * width as u64), 4);
        assert_eq!(call(&mut image, "GetOverlappedResult", &[handle, overlapped, count, 0]), 1);
        let mut contents = [0; 4];
        assert_eq!(image.memory.read_virt(buffer, &mut contents), 4);
        assert_eq!(&contents, b"bcXY");
        for (position, error) in [(0x1_0000_0001u64, 38), (9, 1117)] {
            assert!(image.memory.write_virt(offset, &position.to_le_bytes()));
            assert_eq!(call(&mut image, "ReadFile", &[handle, buffer, 4, 0, overlapped]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), error);
            assert_eq!(call(&mut image, "GetOverlappedResult", &[handle, overlapped, count, 0]), 0);
            assert_eq!(win32_u32(&mut image, count), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), error);
        }
        assert_eq!(call(&mut image, "GetQueuedCompletionStatusEx", &[port, packet, 1, count, 0, 0]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 258);
        assert!(image.memory.write_virt(overlapped, &0x103u32.to_le_bytes()));
        assert_eq!(call(&mut image, "GetOverlappedResult", &[handle, overlapped, count, 0]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 996);
        assert_eq!(call(&mut image, "CloseHandle", &[handle]), 1);
        assert_eq!(call(&mut image, "GetOverlappedResult", &[handle, overlapped, count, 1]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 6);
        assert_eq!(services.host.data, b"abcXYfgh");
        assert_eq!(services.host.reads, [1, 0x1_0000_0001, 9]);
        assert_eq!(services.host.events, [false, true, false, true, false, true, false, true]);
    }
}

#[test]
fn win32_file_writes_advance_the_handle_and_check_guest_buffers() {
    use arch::common::btl::io::{IoHost, IoServices};

    #[derive(Default)]
    struct Host {
        writes: Vec<(u64, Vec<u8>)>,
        attributes: Option<u32>,
        times: Vec<[Option<u64>; 3]>,
    }
    impl IoHost for Host {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { unreachable!() }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
        fn open_file(&mut self, path: &str, disposition: u32, write: bool, directory: bool) -> Result<(u64, bool), u32> {
            assert_eq!(path, "C:\\tests\\output.txt");
            assert!(!directory);
            match (disposition, write) {
                (2, true) => Err(0xc0000035),
                (3, true) => Ok((if self.writes.is_empty() { 2 } else { 1 }, false)),
                (1, false) => Ok((1, false)),
                _ => unreachable!(),
            }
        }
        fn write_at(&mut self, path: &str, offset: u64, bytes: &[u8]) -> Result<usize, u32> {
            assert_eq!(path, "C:\\tests\\output.txt");
            self.writes.push((offset, bytes.to_vec()));
            Ok(bytes.len())
        }
        fn set_file_attributes(&mut self, path: &str, attributes: u32) -> Result<(), u32> {
            assert_eq!(path, "C:\\tests\\output.txt");
            self.attributes = Some(attributes);
            Ok(())
        }
        fn set_file_times(&mut self, path: &str, times: [Option<u64>; 3]) -> Result<(), u32> {
            assert_eq!(path, "C:\\tests\\output.txt");
            self.times.push(times);
            Ok(())
        }
    }

    for x64 in [false, true] {
        let mut image = win32_image(x64);
        image.set_process_parameters("C:\\tests\\installer.exe", "installer.exe", "C:\\tests").unwrap();
        let path = image.thread.context.reg(X86Reg::Rsp) - 0x800;
        let source = path + 0x100;
        let count = path + 0x200;
        let encoded: Vec<_> = "output.txt".encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
        assert!(image.memory.write_virt(path, &encoded));
        assert!(image.memory.write_virt(source, b"test"));
        let mut services = IoServices::new(Host::default());

        let handle = win32_io_value(&mut image, &mut services, "CreateFileW", &[path, 0x40000000, 1, 0, 4, 0, 0]);
        assert_eq!(handle, 0x100);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0);
        assert_eq!(win32_io_value(&mut image, &mut services, "WriteFile", &[handle, source, 4, count, 0]), 1);
        assert_eq!(win32_u32(&mut image, count), 4);
        let length = 8 * 1024 * 1024;
        let large = win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[0, length, 0x3000, 4]);
        assert_ne!(large, 0);
        let payload: Vec<u8> = (0..length).map(|i| (i % 251) as u8).collect();
        assert!(image.memory.write_virt(large, &payload));
        assert_eq!(win32_io_value(&mut image, &mut services, "WriteFile", &[handle, large + 1, length, count, 0]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);
        assert_eq!(win32_u32(&mut image, count), 0);
        assert_eq!(services.host.writes.len(), 1);
        assert_eq!(win32_io_value(&mut image, &mut services, "WriteFile", &[handle, large, length, count, 0]), 1);
        assert_eq!(u64::from(win32_u32(&mut image, count)), length);
        assert_eq!(win32_io_value(&mut image, &mut services, "WriteFile", &[handle, source, 2, count, 0]), 1);
        assert_eq!(services.host.writes, [(0, b"test".to_vec()), (4, payload), (4 + length, b"te".to_vec())]);
        let timestamp = 132_456_789_012_345_678u64;
        assert!(image.memory.write_virt(source, &timestamp.to_le_bytes()));
        assert!(image.memory.write_virt(source + 8, &u64::MAX.to_le_bytes()));
        assert!(image.memory.write_virt(source + 16, &0u64.to_le_bytes()));
        assert_eq!(win32_io_value(&mut image, &mut services, "SetFileTime", &[handle, source + 16, source + 8, source]), 1);
        assert_eq!(services.host.times, [[None, None, Some(timestamp)]]);
        assert_eq!(win32_io_value(&mut image, &mut services, "SetFileTime", &[handle, source, 0xdead, 0]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);
        assert_eq!(services.host.times.len(), 1);
        assert_eq!(win32_io_value(&mut image, &mut services, "CloseHandle", &[handle]), 1);
        assert_eq!(win32_io_value(&mut image, &mut services, "SetFileTime", &[handle, 0, 0, source]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 6);

        let handle = win32_io_value(&mut image, &mut services, "CreateFileW", &[path, 0x40000000, 1, 0, 4, 0, 0]);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 183);
        assert_eq!(win32_io_value(&mut image, &mut services, "CloseHandle", &[handle]), 1);
        let failed = win32_io_value(&mut image, &mut services, "CreateFileW", &[path, 0x40000000, 1, 0, 1, 0, 0]);
        assert_eq!(failed, if x64 { u64::MAX } else { u32::MAX as u64 });
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 80);

        let handle = win32_io_value(&mut image, &mut services, "CreateFileW", &[path, 0x80000000, 1, 0, 3, 0, 0]);
        assert_eq!(win32_io_value(&mut image, &mut services, "WriteFile", &[handle, source, 4, count, 0]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 5);
        assert_eq!(win32_io_value(&mut image, &mut services, "SetFileTime", &[handle, 0, 0, source]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 5);
        assert_eq!(services.host.writes.len(), 3);
        assert_eq!(win32_io_value(&mut image, &mut services, "SetFileAttributesW", &[path, 0x21]), 1);
        assert_eq!(services.host.attributes, Some(0x21));
        assert!(image.memory.write_virt(path, b"output.txt\0"));
        assert_eq!(win32_io_value(&mut image, &mut services, "SetFileAttributesA", &[path, 0x20]), 1);
        assert_eq!(services.host.attributes, Some(0x20));
    }
}
#[test]
fn win32_crt_memory_functions_copy_overlap_and_return_sp1_comparison_sign(){
    for x64 in [false,true]{
        let mut image=win32_image(x64);let p=image.thread.context.reg(X86Reg::Rsp)-0x1000;
        assert!(image.memory.write_virt(p,b"abcdef\0"));
        assert_eq!(win32_value(&mut image,"ntdll.dll","memmove",&[p+1,p,6]),p+1);let mut b=[0;7];assert_eq!(image.memory.read_virt(p,&mut b),7);assert_eq!(&b,b"aabcdef");
        assert_eq!(win32_value(&mut image,"ntdll.dll","memcpy",&[p+32,p,7]),p+32);let mut copied=[0;7];assert_eq!(image.memory.read_virt(p+32,&mut copied),7);assert_eq!(copied,b);
        assert_eq!(win32_value(&mut image,"ntdll.dll","memset",&[p+32,0x1ff,7]),p+32);assert_eq!(image.memory.read_virt(p+32,&mut copied),7);assert_eq!(copied,[0xff;7]);
        assert_eq!(win32_value(&mut image,"ntdll.dll","memcmp",&[p,p+32,7])as u32 as i32,-1);
        assert_eq!(win32_value(&mut image,"ntdll.dll","memcmp",&[p+32,p,7]),1);
        assert_eq!(win32_value(&mut image,"ntdll.dll","memcpy",&[0xdead,0xbeef,0]),0xdead);
        assert_eq!(win32_value(&mut image,"ntdll.dll","memset",&[0xdead,1,0]),0xdead);
        assert_eq!(win32_value(&mut image,"ntdll.dll","memcmp",&[0xdead,0xbeef,0]),0);
    }
}

#[test]
fn win32_crt_bad_memory_raises_a_guest_fault_instead_of_returning_equality(){
    for x64 in [false,true]{for name in ["memcpy","memmove","memset","memcmp"]{
        let mut image=win32_image(x64);
        assert!(matches!(win32_call(&mut image,"ntdll.dll",name,&[0xdead,0xbeef,1]),ImageRunResult::Fault(StopReason::DataFault{..})),"{name} invalid pointer returned normal success");
    }}
}

struct Win32ClockHost { wall: u64, uptime: u64, samples: usize, failure: Option<u32> }
impl arch::common::btl::io::IoHost for Win32ClockHost {
    fn open_read(&mut self, _: &str) -> Result<(), u32> { Err(0xc0000034) }
    fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { Err(0xc0000034) }
    fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { Ok(()) }
    fn clocks(&mut self) -> Result<(u64, u64), u32> {
        self.samples += 1;
        match self.failure { Some(s) => Err(s), None => Ok((self.wall, self.uptime)) }
    }
}
fn win32_u64(image: &mut GuestImage, p: u64) -> u64 {
    let mut bytes = [0; 8];
    assert_eq!(image.memory.read_virt(p, &mut bytes), 8);
    u64::from_le_bytes(bytes)
}

#[test]
fn win32_clock_gateway_preserves_nt_epoch_counter_units_and_tick_wrap_in_both_abis() {
    use arch::common::btl::io::IoServices;
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let abi = if x64 { GuestAbi::X86_64 } else { GuestAbi::X86_32 };
        // Wall time is since 1601; uptime is unrelated and deliberately past
        // GetTickCount's 49.7 day wrap, with fractional milliseconds to discard.
        let wall = 116_444_736_000_000_000 + 17_630_565_561_234_567;
        let ticks = (1u64 << 32) + 24;
        let uptime = ticks * 10_000 + 9_999;
        let mut services = IoServices::new(Win32ClockHost { wall, uptime, samples: 0, failure: None });
        let p = image.thread.context.reg(X86Reg::Rsp) - 0x1000;

        assert_eq!(services.call(abi, Service::QuerySystemTime, &[p], &mut image.memory), ServiceResult::Return(0));
        assert_eq!(win32_u64(&mut image, p), wall);
        assert_eq!(services.call(abi, Service::QueryPerformanceCounter, &[p, p + 8], &mut image.memory), ServiceResult::Return(0));
        assert_eq!(win32_u64(&mut image, p), uptime);
        assert_eq!(win32_u64(&mut image, p + 8), 10_000_000);
        assert_eq!(services.call(abi, Service::QueryPerformanceCounter, &[p, 0], &mut image.memory), ServiceResult::Return(0));
        assert_eq!(win32_u64(&mut image, p), uptime);

        assert_eq!(win32_io_value(&mut image, &mut services, "GetSystemTimeAsFileTime", &[p]), 0);
        assert_eq!(win32_u64(&mut image, p), wall, "FILETIME must retain the NT epoch and 100-ns precision");
        assert_eq!(win32_io_value(&mut image, &mut services, "QueryPerformanceCounter", &[p]), 1);
        assert_eq!(win32_u64(&mut image, p), uptime);
        assert_eq!(win32_call_with_services(&mut image, "ntdll.dll", "RtlQueryPerformanceCounter", &[p], &mut services), ImageRunResult::Yielded);
        assert_eq!(image.thread.context.reg(X86Reg::Rax), 1);
        assert_eq!(win32_u64(&mut image, p), uptime);
        assert_eq!(win32_io_value(&mut image, &mut services, "QueryPerformanceFrequency", &[p]), 1);
        assert_eq!(win32_u64(&mut image, p), 10_000_000);
        assert_eq!(win32_io_value(&mut image, &mut services, "GetTickCount", &[]), 24);
        let low = win32_io_value(&mut image, &mut services, "GetTickCount64", &[]);
        if x64 { assert_eq!(low, ticks); }
        else {
            assert_eq!(low, 24, "x86 EAX is only the low DWORD");
            assert_eq!(image.thread.context.reg(X86Reg::Rdx), 1, "x86 ULONGLONG returns its high DWORD in EDX");
        }
        assert_eq!(services.host.samples, 9);
    }
}

#[test]
fn win32_system_and_local_time_write_the_guest_calendar_in_both_abis() {
    use arch::common::btl::io::IoServices;
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let kernel = "kernel32.dll";
        let mut services = IoServices::new(Win32ClockHost {
            wall: 133_537_247_376_543_210, // 2024-02-29 23:58:57.654321 UTC.
            uptime: 0,
            samples: 0,
            failure: None,
        });
        let output = image.thread.context.reg(X86Reg::Rsp) - 0x1001;
        let expected = [2024u16, 2, 4, 29, 23, 58, 57, 654];
        for entry in ["GetSystemTime", "GetLocalTime"] {
            assert!(image.memory.write_virt(output - 1, &[0x55; 18]));
            assert_eq!(win32_value(&mut image, kernel, "SetLastError", &[123]), 0);
            assert_eq!(win32_io_value(&mut image, &mut services, entry, &[output]), 0);
            let mut bytes = [0; 18];
            assert_eq!(image.memory.read_virt(output - 1, &mut bytes), bytes.len());
            assert_eq!(bytes[0], 0x55);
            assert_eq!(bytes[17], 0x55);
            for (field, bytes) in expected.into_iter().zip(bytes[1..17].chunks_exact(2)) {
                assert_eq!(bytes, field.to_le_bytes());
            }
            assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 123);
        }

        services.host.failure = Some(0xc0000002);
        assert!(image.memory.write_virt(output, &[0x55; 16]));
        assert_eq!(win32_io_value(&mut image, &mut services, "GetLocalTime", &[output]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 120);
        let mut bytes = [0; 16];
        assert_eq!(image.memory.read_virt(output, &mut bytes), bytes.len());
        assert_eq!(bytes, [0x55; 16]);
        assert!(matches!(
            win32_call_with_services(&mut image, kernel, "GetSystemTime", &[0xdead], &mut services),
            ImageRunResult::Fault(StopReason::DataFault { .. })
        ));
        assert_eq!(services.host.samples, 3);
    }
}

#[test]
fn win32_clock_services_reject_bad_outputs_and_propagate_host_failure() {
    use arch::common::btl::io::IoServices;
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let abi = if x64 { GuestAbi::X86_64 } else { GuestAbi::X86_32 };
        let mut services = IoServices::new(Win32ClockHost { wall: 123, uptime: 456, samples: 0, failure: None });
        let p = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        assert!(image.memory.write_virt(p, &[0x55; 16]));
        assert_eq!(services.call(abi, Service::QuerySystemTime, &[0xdead], &mut image.memory), ServiceResult::Return(0xc0000005));
        assert_eq!(services.call(abi, Service::QueryPerformanceCounter, &[p, 0xdead], &mut image.memory), ServiceResult::Return(0xc0000005));
        assert_eq!(services.host.samples, 0, "validate every output before sampling or writing");
        assert_eq!(win32_u64(&mut image, p), 0x5555555555555555);
        services.host.failure = Some(0xc0000002);
        assert_eq!(win32_io_value(&mut image, &mut services, "QueryPerformanceCounter", &[p]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 120);
        assert_eq!(win32_u64(&mut image, p), 0x5555555555555555, "failed clock query must not invent a timestamp");
    }
}

struct Win32AffinityHost { mask: Result<u64, u32>, samples: usize }

#[test]
fn verify_version_info_applies_hierarchical_comparison_and_independent_fields() {
    for x64 in [false, true] {
        let mut image=win32_image(x64);
        let p=image.thread.context.reg(X86Reg::Rsp)-0x1000;
        let condition=|types:u32, op:u64|->u64{(0..8).filter(|i|types&(1<<i)!=0).fold(0,|mask,i|mask|(op<<(i*3)))};
        // current 6.1 SP1 is newer than 6.0 even when the requested SP is 99;
        // build/platform/product/suite comparisons are independent of that.
        for (major,minor,sp,types,mask,expected) in [
            (6,1,1,0x23,condition(0x23,1),Ok(())),
            (6,0,99,0x23,condition(0x23,3),Ok(())),
            (5,99,99,0x23,condition(0x23,3),Ok(())),
            (6,1,2,0x23,condition(0x23,3),Err(1150)),
            (10,0,0,0x23,condition(0x23,3),Err(1150)),
            (6,1,1,2,condition(2,2),Err(1150)),
            (6,1,1,0x20,condition(0x20,2),Err(1150)),
            (6,1,1,0x20,condition(0x20,5),Ok(())),
            (6,1,1,0,1,Err(160)),
            (6,1,1,1,0,Err(160)),
            (6,1,1,1,6,Err(1150)),
            (6,1,1,0x80,condition(0x80,1),Ok(())),
            (6,1,1,0x40,condition(0x40,6),Ok(())),
            (6,1,1,0x40,condition(0x40,7),Ok(())),
            (6,1,1,0x40,condition(0x40,1),Err(160)),
            (6,1,1,0x0c,condition(0x0c,1),Ok(())),
        ] {
            let mut bytes=[0;284];
            for (offset,value) in [(0,284u32),(4,major),(8,minor),(12,7601),(16,2)] {bytes[offset..offset+4].copy_from_slice(&value.to_le_bytes());}
            bytes[276..278].copy_from_slice(&(sp as u16).to_le_bytes());
            bytes[280..282].copy_from_slice(&0x100u16.to_le_bytes());bytes[282]=1;
            assert!(image.memory.write_virt(p,&bytes));
            win32_value(&mut image,"kernel32.dll","SetLastError",&[1234]);
            let args=if x64 {vec![p,types as u64,mask]} else {vec![p,types as u64,mask as u32 as u64,mask>>32]};
            let result=win32_value(&mut image,"kernel32.dll","VerifyVersionInfoW",&args);
            assert_eq!(result,u64::from(expected.is_ok()),"{major}.{minor} SP{sp} types={types:#x} mask={mask:#x}");
            assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),expected.err().unwrap_or(1234));
            let mut after=[0;284];image.memory.read_virt(p,&mut after);assert_eq!(after,bytes,"comparison must not modify the requested version");
        }
        assert!(matches!(win32_call(&mut image,"kernel32.dll","VerifyVersionInfoW",&[0xdead,2,8,0]),ImageRunResult::Fault(StopReason::DataFault{..})));
    }
}

#[test]
fn verify_version_info_a_reads_the_ansi_extension_fields() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let address = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let mut version = [0; 156];
        version[..4].copy_from_slice(&156u32.to_le_bytes());
        version[148..150].copy_from_slice(&1u16.to_le_bytes());
        version[152..154].copy_from_slice(&0x100u16.to_le_bytes());
        version[154] = 1;
        assert!(image.memory.write_virt(address, &version));
        let mask = (1 << 15) | (6 << 18) | (1 << 21);
        let arguments = [address, 0xe0, mask, 0];
        let args = &arguments[..if x64 { 3 } else { 4 }];
        assert_eq!(win32_value(&mut image, "kernel32.dll", "VerifyVersionInfoA", args), 1);
        version[154] = 3;
        assert!(image.memory.write_virt(address, &version));
        assert_eq!(win32_value(&mut image, "kernel32.dll", "VerifyVersionInfoA", args), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1150);
    }
}

#[test]
fn version_condition_mask_preserves_64_bits_and_uses_windows_field_priority() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[1234]);
        for types in [0u32,1,2,4,8,16,32,64,128,3,0xff,0x100,0x80000002] {
            for condition in [0u32,1,2,3,4,5,6,7,8,0x103] {
                let mask = 0xa1234567_00000000u64;
                let low = win32_value(&mut image, "ntdll.dll", "VerSetConditionMask", &if x64 {vec![mask,types as u64,condition as u64]} else {vec![mask as u32 as u64,mask>>32,types as u64,condition as u64]});
                let result = if x64 {low} else {low as u32 as u64 | (image.thread.context.reg(X86Reg::Rdx) as u32 as u64)<<32};
                let selected = types & 0xff;
                let expected = if selected == 0 {mask} else {mask | (u64::from(condition&7)<<((31-selected.leading_zeros())*3))};
                assert_eq!(result, expected, "types={types:#x} condition={condition}");
            }
        }
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]),1234);
    }
}

#[test]
fn disable_thread_notifications_validates_loader_identity_and_static_tls_in_both_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let base = image.image_base;
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[1234]);
        for _ in 0..2 {
            assert_eq!(win32_value(&mut image, "kernel32.dll", "DisableThreadLibraryCalls", &[base]), 1);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1234);
        }
        for invalid in [0, base + 1, base + 0x1000, 0xdeadbeef] {
            assert_eq!(win32_value(&mut image, "kernel32.dll", "DisableThreadLibraryCalls", &[invalid]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 126);
        }
        let mut executable = import_fixture(x64, false);
        let code: &[u8] = if x64 { &[0x49,0x89,0xca,0x0f,0x05,0xeb,0xfe] } else { &[0x8d,0x54,0x24,0x04,0xcd,0x2e,0xeb,0xfe] };
        executable[0x200..0x200+code.len()].copy_from_slice(code);
        let mut linked = GuestImage::load_linked(&executable, &mut Libraries::new(x64)).unwrap();
        let library = if x64 {0x180000000} else {0x600000};
        assert_eq!(win32_value(&mut linked, "kernel32.dll", "DisableThreadLibraryCalls", &[library]), 1);
        let mut file = tls_fixture(x64);
        // Retain an active TLS template without callbacks so the same API
        // gateway can run directly as the executable entry point.
        if x64 { put64(&mut file, 0x318, 0); } else { put32(&mut file, 0x30c, 0); }
        file[0x200..0x200+code.len()].copy_from_slice(code);
        let mut image = GuestImage::load(&file).unwrap();
        let base = image.image_base;
        assert_eq!(win32_value(&mut image, "kernel32.dll", "DisableThreadLibraryCalls", &[base]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 126);
    }
}

#[test]
fn system_info_describes_virtual_cpu_memory_limits_and_host_processor_mask() {
    use arch::common::btl::io::IoServices;
    for x64 in [false,true] {
        let mut image=win32_image(x64);let p=image.thread.context.reg(X86Reg::Rsp)-0x1000;
        let mut services=IoServices::new(Win32AffinityHost{mask:Ok(0xb),samples:0});
        image.memory.write_virt(p,&[0xa5;64]);
        assert_eq!(win32_io_value(&mut image,&mut services,"GetSystemInfo",&[p]),0);
        let mut bytes=[0;64];image.memory.read_virt(p,&mut bytes);
        assert_eq!(u16::from_le_bytes(bytes[..2].try_into().unwrap()),if x64{9}else{0});
        assert_eq!(&bytes[2..8],&[0,0,0,0x10,0,0]);
        let width=if x64{8}else{4};
        let field=|offset:usize|{let mut b=[0u8;8];b[..width].copy_from_slice(&bytes[offset..offset+width]);u64::from_le_bytes(b)};
        assert_eq!(field(8),0x10000);assert_eq!(field(8+width),if x64{0x7ff_fffe_ffff}else{0x7ffe_ffff});
        assert_eq!(field(8+width*2),0xb);
        let tail=8+width*3;
        assert_eq!(u32::from_le_bytes(bytes[tail..tail+4].try_into().unwrap()),3);
        assert_eq!(u32::from_le_bytes(bytes[tail+4..tail+8].try_into().unwrap()),if x64{8664}else{586});
        assert_eq!(u32::from_le_bytes(bytes[tail+8..tail+12].try_into().unwrap()),65536);
        assert_eq!(&bytes[tail+12..tail+16],&[6,0,0,0]);
        assert!(bytes[tail+16..].iter().all(|&b|b==0xa5));
        services.host.mask=Err(0xc0000002);
        assert!(matches!(win32_call_with_services(&mut image,"kernel32.dll","GetSystemInfo",&[p],&mut services),ImageRunResult::Fault(StopReason::UnsupportedApi{..})));
        let mut after=[0;64];image.memory.read_virt(p,&mut after);assert_eq!(after,bytes);
    }
}

#[test]
fn logical_processor_information_reports_core_masks_in_both_abis() {
    use arch::common::btl::io::IoServices;
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let buffer = image.thread.context.reg(X86Reg::Rsp) - 0x2000;
        let returned = buffer - 0x100;
        let record_size = if x64 { 32usize } else { 24 };
        let mut services = IoServices::new(Win32AffinityHost { mask: Ok(0x5), samples: 0 });

        image.memory.write_virt(buffer, &[0xa5; 64]);
        image.memory.write_virt(returned, &[0; 4]);
        assert_eq!(win32_io_value(&mut image, &mut services, "GetLogicalProcessorInformation", &[buffer, returned]), 0);
        let mut length = [0; 4];
        image.memory.read_virt(returned, &mut length);
        assert_eq!(u32::from_le_bytes(length), (2 * record_size) as u32);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 122);
        let mut untouched = [0; 64];
        image.memory.read_virt(buffer, &mut untouched);
        assert_eq!(untouched, [0xa5; 64]);

        image.memory.write_virt(returned, &((2 * record_size) as u32).to_le_bytes());
        assert_eq!(win32_io_value(&mut image, &mut services, "GetLogicalProcessorInformation", &[buffer, returned]), 1);
        let mut records = [0; 64];
        image.memory.read_virt(buffer, &mut records);
        let width = if x64 { 8 } else { 4 };
        let mut processor_mask = [0; 8];
        processor_mask[..width].copy_from_slice(&records[..width]);
        assert_eq!(u64::from_le_bytes(processor_mask), 1);
        processor_mask = [0; 8];
        processor_mask[..width].copy_from_slice(&records[record_size..record_size + width]);
        assert_eq!(u64::from_le_bytes(processor_mask), 4);
        assert!(records[record_size * 2..].iter().all(|&byte| byte == 0xa5));
        let first_relationship = width;
        assert_eq!(u32::from_le_bytes(records[first_relationship..first_relationship + 4].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(records[record_size + first_relationship..record_size + first_relationship + 4].try_into().unwrap()), 0);
        image.memory.read_virt(returned, &mut length);
        assert_eq!(u32::from_le_bytes(length), (2 * record_size) as u32);

        image.memory.write_virt(returned, &((record_size as u32) - 1).to_le_bytes());
        image.memory.write_virt(buffer, &[0xa5; 64]);
        assert_eq!(win32_io_value(&mut image, &mut services, "GetLogicalProcessorInformation", &[buffer, returned]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 122);
        image.memory.read_virt(returned, &mut length);
        assert_eq!(u32::from_le_bytes(length), (2 * record_size) as u32);
        image.memory.read_virt(buffer, &mut untouched);
        assert_eq!(untouched, [0xa5; 64]);
    }
}

#[test]
fn locale_names_and_preferred_ui_languages_use_guest_utf16_buffers() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let input = image.thread.context.reg(X86Reg::Rsp) - 0x400;
        let buffer = input + 0x80;
        let count = input + 0x100;
        let size = count + 4;
        let invoke = |image: &mut GuestImage, name, args: &[u64]| {
            win32_value(image, "kernel32.dll", name, args)
        };
        assert!(image.win32.set_ui_language("zh-CN"));
        assert_eq!(invoke(&mut image, "GetSystemDefaultLangID", &[]), 0x0409);
        assert_eq!(invoke(&mut image, "GetThreadLocale", &[]), 0x0409);
        assert!(image.memory.write_virt(size, &0u32.to_le_bytes()));
        assert_eq!(invoke(&mut image, "GetUserPreferredUILanguages", &[8, count, 0, size]), 1);
        assert_eq!(win32_u32(&mut image, count), 1);
        assert_eq!(win32_u32(&mut image, size), 7);

        assert!(image.memory.write_virt(buffer, &[0xa5; 16]));
        assert!(image.memory.write_virt(size, &6u32.to_le_bytes()));
        assert_eq!(invoke(&mut image, "GetUserPreferredUILanguages", &[8, count, buffer, size]), 0);
        assert_eq!(invoke(&mut image, "GetLastError", &[]), 122);
        let mut bytes = [0; 16];
        assert_eq!(image.memory.read_virt(buffer, &mut bytes), bytes.len());
        assert_eq!(bytes, [0xa5; 16]);
        assert_eq!(win32_u32(&mut image, size), 7);
        assert_eq!(invoke(&mut image, "GetUserPreferredUILanguages", &[8, count, buffer, size]), 1);
        assert_eq!(image.memory.read_virt(buffer, &mut bytes), bytes.len());
        assert_eq!(&bytes[..14], b"z\0h\0-\0C\0N\0\0\0\0\0");
        assert_eq!(&bytes[14..], &[0xa5; 2]);
        assert_eq!(invoke(&mut image, "GetUserPreferredUILanguages", &[4, count, buffer, size]), 1);
        assert_eq!(win32_u32(&mut image, size), 6);
        assert_eq!(image.memory.read_virt(buffer, &mut bytes[..12]), 12);
        assert_eq!(&bytes[..12], b"0\08\00\04\0\0\0\0\0");

        assert!(image.memory.write_virt(input, b"E\0n\0\0\0"));
        assert_eq!(invoke(&mut image, "LocaleNameToLCID", &[input, 0x0800_0000]), 0x0009);
        assert_eq!(invoke(&mut image, "LocaleNameToLCID", &[0, 0]), 0x0409);
        assert_eq!(invoke(&mut image, "LCIDToLocaleName", &[0x0400, 0, 0, 0]), 6);
        assert_eq!(invoke(&mut image, "LCIDToLocaleName", &[0x0409, buffer, 5, 0]), 0);
        assert_eq!(invoke(&mut image, "GetLastError", &[]), 122);
        assert_eq!(invoke(&mut image, "ResolveLocaleName", &[input, buffer, 6]), 6);
        assert_eq!(image.memory.read_virt(buffer, &mut bytes[..12]), 12);
        assert_eq!(&bytes[..12], b"e\0n\0-\0U\0S\0\0\0");
    }
}

#[test]
fn native_system_info_uses_host_identity_with_each_guest_structure_layout() {
    use arch::common::btl::{io::{IoHost, IoServices}, nt61::NativeProcessorInfo};
    struct NativeHost { available: bool, native_calls: usize, mask_calls: usize }
    impl IoHost for NativeHost {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { Err(0xc0000002) }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { Err(0xc0000002) }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { Ok(()) }
        fn native_processor_info(&mut self) -> Result<NativeProcessorInfo, u32> {
            self.native_calls += 1;
            if !self.available { return Err(0xc0000002); }
            Ok(NativeProcessorInfo { architecture: 9, processor_type: 8664, level: 15, revision: 0x2103 })
        }
        fn processor_mask(&mut self) -> Result<u64, u32> {
            self.mask_calls += 1;
            Ok(0x8000_0000_0000_000b)
        }
    }
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let p = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let mut services = IoServices::new(NativeHost { available: true, native_calls: 0, mask_calls: 0 });
        assert!(image.memory.write_virt(p - 8, &[0xa5; 80]));
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[1234]);
        assert_eq!(win32_io_value(&mut image, &mut services, "GetNativeSystemInfo", &[p]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1234);
        let mut bytes = [0; 80];
        assert_eq!(image.memory.read_virt(p - 8, &mut bytes), bytes.len());
        let width = if x64 { 8 } else { 4 };
        let size = 8 + width * 3 + 16;
        assert_eq!(&bytes[..8], &[0xa5; 8]);
        assert!(bytes[8 + size..].iter().all(|&b| b == 0xa5));
        let output = &bytes[8..8 + size];
        assert_eq!(&output[..8], &[9, 0, 0, 0, 0, 0x10, 0, 0]);
        let field = |offset: usize| {
            let mut value = [0; 8];
            value[..width].copy_from_slice(&output[offset..offset + width]);
            u64::from_le_bytes(value)
        };
        assert_eq!(field(8), 0x10000);
        assert_eq!(field(8 + width), if x64 { 0x7ff_fffe_ffff } else { 0xfffe_ffff });
        assert_eq!(field(8 + width * 2), if x64 { 0x8000_0000_0000_000b } else { 0xb });
        let tail = 8 + width * 3;
        assert_eq!(u32::from_le_bytes(output[tail..tail + 4].try_into().unwrap()), if x64 { 4 } else { 3 });
        assert_eq!(u32::from_le_bytes(output[tail + 4..tail + 8].try_into().unwrap()), 8664);
        assert_eq!(u32::from_le_bytes(output[tail + 8..tail + 12].try_into().unwrap()), 65536);
        assert_eq!(&output[tail + 12..tail + 16], &[15, 0, 3, 0x21]);
        assert_eq!((services.host.native_calls, services.host.mask_calls), (1, 1));
        services.host.available = false;
        assert!(matches!(win32_call_with_services(&mut image, "kernel32.dll", "GetNativeSystemInfo", &[p], &mut services), ImageRunResult::Fault(StopReason::UnsupportedApi { .. })));
        let mut after = [0; 80];
        image.memory.read_virt(p - 8, &mut after);
        assert_eq!(after, bytes);
        assert_eq!((services.host.native_calls, services.host.mask_calls), (2, 1));
        let mut invalid_image = win32_image(x64);
        assert!(matches!(win32_call_with_services(&mut invalid_image, "kernel32.dll", "GetNativeSystemInfo", &[0xdead], &mut services), ImageRunResult::Fault(StopReason::DataFault { .. })));
        assert_eq!((services.host.native_calls, services.host.mask_calls), (2, 1));
    }
}

#[test]
fn unbiased_interrupt_time_requires_its_own_backend_and_preserves_failure_outputs() {
    use arch::common::btl::io::{IoHost,IoServices};
    struct UnbiasedHost { result:Result<u64,u32>, calls:usize }
    impl IoHost for UnbiasedHost {
        fn open_read(&mut self,_:&str)->Result<(),u32>{Err(0xc0000002)}
        fn read_at(&mut self,_:&str,_:u64,_:usize)->Result<Vec<u8>,u32>{Err(0xc0000002)}
        fn console_write(&mut self,_:&[u8])->Result<(),u32>{Ok(())}
        fn unbiased_interrupt_time(&mut self)->Result<u64,u32>{self.calls+=1;self.result}
        fn clocks(&mut self)->Result<(u64,u64),u32>{panic!("biased clocks must not answer an unbiased query")}
    }
    for x64 in [false,true] {
        let mut image=win32_image(x64);let p=image.thread.context.reg(X86Reg::Rsp)-0x1000;
        let mut services=IoServices::new(UnbiasedHost{result:Ok(0x123456789abc),calls:0});
        win32_value(&mut image,"kernel32.dll","SetLastError",&[1234]);
        assert_eq!(win32_io_value(&mut image,&mut services,"QueryUnbiasedInterruptTime",&[p]),1);
        assert_eq!(win32_u64(&mut image,p),0x123456789abc);assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),1234);
        services.host.result=Err(0xc0000002);
        assert_eq!(win32_io_value(&mut image,&mut services,"QueryUnbiasedInterruptTime",&[p]),0);
        assert_eq!(win32_u64(&mut image,p),0x123456789abc);assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),120);
        let calls=services.host.calls;
        assert_eq!(win32_io_value(&mut image,&mut services,"QueryUnbiasedInterruptTime",&[0]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),87);
        assert!(matches!(win32_call_with_services(&mut image,"kernel32.dll","QueryUnbiasedInterruptTime",&[0xdead],&mut services),ImageRunResult::Fault(StopReason::DataFault{..})));
        assert_eq!(services.host.calls,calls,"validate output before querying host");
    }
}
impl arch::common::btl::io::IoHost for Win32AffinityHost {
    fn open_read(&mut self, _: &str) -> Result<(), u32> { Err(0xc0000034) }
    fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { Err(0xc0000034) }
    fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { Ok(()) }
    fn processor_mask(&mut self) -> Result<u64, u32> { self.samples += 1; self.mask }
}

#[test]
fn win32_affinity_uses_real_host_mask_and_guest_pointer_width() {
    use arch::common::btl::io::IoServices;
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let raw = 0x8000_0001_0000_000f;
        let mut services = IoServices::new(Win32AffinityHost { mask: Ok(raw), samples: 0 });
        let p = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        assert!(image.memory.write_virt(p, &[0x55; 32]));
        let current = win32_value(&mut image, "kernel32.dll", "GetCurrentProcess", &[]);
        assert_eq!(win32_io_value(&mut image, &mut services, "GetProcessAffinityMask", &[current, p, p + 16]), 1);
        let expected = if x64 { raw } else { 0x55555555_0000000f };
        assert_eq!(win32_u64(&mut image, p), expected);
        assert_eq!(win32_u64(&mut image, p + 16), expected);
        assert_eq!(services.host.samples, 1);
        assert!(image.memory.write_virt(p, &[0x55; 32]));
        // Two outputs may alias: the same real mask must be published once.
        assert_eq!(win32_io_value(&mut image, &mut services, "GetProcessAffinityMask", &[current, p, p]), 1);
        assert_eq!(win32_u64(&mut image, p), expected);
    }
}

#[test]
fn win32_affinity_rejects_bad_handle_outputs_missing_host_and_empty_mask_without_writes() {
    use arch::common::btl::io::IoServices;
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let mut services = IoServices::new(Win32AffinityHost { mask: Ok(15), samples: 0 });
        let p = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let current = win32_value(&mut image, "kernel32.dll", "GetCurrentProcess", &[]);
        assert!(image.memory.write_virt(p, &[0x55; 32]));
        for (handle, process, system, expected_error) in [
            (0, p, p + 16, 6),
            (1, p, p + 16, 6),
            (current, 0xdead, p + 16, 998),
            (current, p, 0xdead, 998),
        ] {
            assert_eq!(win32_io_value(&mut image, &mut services, "GetProcessAffinityMask", &[handle, process, system]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), expected_error);
            assert_eq!(services.host.samples, 0, "invalid caller must be rejected before querying host");
            assert_eq!(win32_u64(&mut image, p), 0x5555555555555555);
            assert_eq!(win32_u64(&mut image, p + 16), 0x5555555555555555);
        }
        for mask in [Err(0xc0000002), Err(0xc0000001), Ok(0)] {
            services.host.mask = mask;
            assert_eq!(win32_io_value(&mut image, &mut services, "GetProcessAffinityMask", &[current, p, p + 16]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 120);
            assert_eq!(win32_u64(&mut image, p), 0x5555555555555555);
            assert_eq!(win32_u64(&mut image, p + 16), 0x5555555555555555);
        }
        if !x64 {
            services.host.mask = Ok(1u64 << 32);
            assert_eq!(win32_io_value(&mut image, &mut services, "GetProcessAffinityMask", &[current, p, p + 16]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 120);
            assert_eq!(win32_u64(&mut image, p), 0x5555555555555555, "high CPUs must not become a fabricated x86 mask");
        }
    }
}

#[test]
fn win32_failure_diagnostics_keep_last_sixteen_and_preserve_names_and_ordinals() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let p = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        assert!(image.memory.write_virt(p, b"GetProcessAffinityMask\0"));
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetProcAddress", &[0, p]), 0);
        assert_eq!(image.win32.failures[0].2, "GetProcessAffinityMask");
        for ordinal in 1..=20 {
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetProcAddress", &[0, ordinal]), 0);
        }
        assert_eq!(image.win32.failures.len(), 16);
        let id = win32_test_api_id("kernel32.dll", "GetProcAddress");
        for (i, (failure_id, code, detail)) in image.win32.failures.iter().enumerate() {
            assert_eq!(*failure_id, id);
            assert_eq!(*code, 127);
            assert_eq!(detail, &format!("ordinal {}", i + 5));
        }
    }
}

#[test]
fn code_page_conversion_rejects_in_place_buffers_without_modifying_input() {
    for x64 in [false,true] {
        for name in ["MultiByteToWideChar","WideCharToMultiByte"] {
            let mut image=win32_image(x64);
            let source=image.thread.context.reg(X86Reg::Rsp)-0x500;
            let original=[b'a',0,b'b',0,0,0,0x5a,0x5a];
            assert!(image.memory.write_virt(source,&original));
            assert_eq!(win32_value(&mut image,"kernel32.dll",name,&[1252,0,source,2,source,4,0,0]),0);
            assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),87);
            let mut bytes=[0;8];assert_eq!(image.memory.read_virt(source,&mut bytes),8);
            assert_eq!(bytes,original);
        }
    }
}

#[test]
fn environment_strings_are_owned_snapshots_of_guest_parameters_in_both_abis() {
    for x64 in [false,true] {
        let mut image=win32_image(x64);
        image.set_process_parameters("C:\\tests\\app.exe","app.exe","C:\\tests").unwrap();
        let width=if x64 {8} else {4};let slot=0x7ffc0000+if x64 {0x80} else {0x48};
        let mut pointer=[0u8;8];assert_eq!(image.memory.read_virt(slot,&mut pointer[..width]),width);let env=u64::from_le_bytes(pointer);
        // Preserve raw UTF-16, including a surrogate pair, in the copied block.
        let expected:Vec<u8>="K=原始😀\0X=two\0\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(image.memory.write_virt(env,&expected));
        win32_value(&mut image,"kernel32.dll","SetLastError",&[0x76543210]);
        let first=win32_value(&mut image,"kernel32.dll","GetEnvironmentStringsW",&[]);
        assert_ne!(first,0);assert_ne!(first,env);let mut actual=vec![0;expected.len()];assert_eq!(image.memory.read_virt(first,&mut actual),expected.len());assert_eq!(actual,expected);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),0x76543210);
        assert!(image.memory.write_virt(first,&[b'Z',0]));
        let second=win32_value(&mut image,"kernel32.dll","GetEnvironmentStringsW",&[]);assert_ne!(first,second);
        assert_eq!(image.memory.read_virt(second,&mut actual),expected.len());assert_eq!(actual,expected);
        assert_eq!(win32_value(&mut image,"kernel32.dll","FreeEnvironmentStringsW",&[env]),0);
        assert_eq!(image.memory.read_virt(env,&mut actual),expected.len());assert_eq!(actual,expected);
        assert_eq!(win32_value(&mut image,"kernel32.dll","FreeEnvironmentStringsW",&[first+2]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","FreeEnvironmentStringsW",&[first]),1);
        assert_eq!(win32_value(&mut image,"kernel32.dll","FreeEnvironmentStringsW",&[first]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","FreeEnvironmentStringsW",&[second]),1);
        assert_eq!(image.memory.read_virt(first,&mut actual),0);
        assert!(image.memory.write_virt(slot,&[0;8][..width]));
        let empty=win32_value(&mut image,"kernel32.dll","GetEnvironmentStringsW",&[]);assert_ne!(empty,0);let mut bytes=[0xff;4];assert_eq!(image.memory.read_virt(empty,&mut bytes),4);assert_eq!(bytes,[0;4]);
        assert_eq!(win32_value(&mut image,"kernel32.dll","FreeEnvironmentStringsW",&[empty]),1);
        assert!(image.memory.write_virt(slot,&0xdeadbeefu64.to_le_bytes()[..width]));
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetEnvironmentStringsW",&[]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),998);
    }
}

#[test]
fn narrow_environment_strings_preserve_ownership_and_encoding_in_both_abis() {
    let kernel = "kernel32.dll";
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        image.set_process_parameters("C:\\tests\\app.exe", "app.exe", "C:\\tests").unwrap();
        let width = if x64 { 8 } else { 4 };
        let slot = 0x7ffc0000 + if x64 { 0x80 } else { 0x48 };
        let mut pointer = [0u8; 8];
        assert_eq!(image.memory.read_virt(slot, &mut pointer[..width]), width);
        let environment = u64::from_le_bytes(pointer);
        let original: Vec<_> = "K=value\0\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(image.memory.write_virt(environment, &original));

        let snapshot = win32_value(&mut image, kernel, "GetEnvironmentStrings", &[]);
        assert_ne!(snapshot, 0);
        assert_ne!(snapshot, environment);
        let mut bytes = [0; 9];
        assert_eq!(image.memory.read_virt(snapshot, &mut bytes), bytes.len());
        assert_eq!(&bytes, b"K=value\0\0");
        assert_eq!(win32_value(&mut image, kernel, "FreeEnvironmentStringsW", &[snapshot]), 0);
        assert_eq!(win32_value(&mut image, kernel, "FreeEnvironmentStringsA", &[snapshot + 1]), 0);
        assert_eq!(win32_value(&mut image, kernel, "FreeEnvironmentStringsA", &[snapshot]), 1);
        assert_eq!(win32_value(&mut image, kernel, "FreeEnvironmentStringsA", &[snapshot]), 0);
        assert_eq!(image.memory.read_virt(snapshot, &mut bytes), 0);

        let non_ascii: Vec<_> = "K=é\0\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(image.memory.write_virt(environment, &non_ascii));
        assert_eq!(win32_value(&mut image, kernel, "GetEnvironmentStrings", &[]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 1113);
    }
}

#[test]
fn environment_variable_reads_guest_block_with_windows_lengths_and_case() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        image.set_process_parameters("C:\\tests\\app.exe", "app.exe", "C:\\tests").unwrap();
        let p = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let out = p + 0x400;
        let width = if x64 { 8 } else { 4 };
        let slot = 0x7ffc0000 + if x64 { 0x80 } else { 0x48 };
        let mut raw = [0; 8];
        image.memory.read_virt(slot, &mut raw[..width]);
        let env = u64::from_le_bytes(raw);
        let block: Vec<u8> = "K=原始😀\0Empty=\0=C:=C:\\tests\0\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(image.memory.write_virt(env, &block));
        let write_name = |image: &mut GuestImage, name: &str| {
            let bytes: Vec<u8> = name.encode_utf16().chain(core::iter::once(0)).flat_map(u16::to_le_bytes).collect();
            assert!(image.memory.write_virt(p, &bytes));
        };
        write_name(&mut image, "k");
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[1234]);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetEnvironmentVariableW", &[p, 0, 0]), 5);
        assert!(image.memory.write_virt(out, &[0xa5; 32]));
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetEnvironmentVariableW", &[p, out, 4]), 5);
        let mut bytes = [0; 32]; image.memory.read_virt(out, &mut bytes);
        assert_eq!(bytes, [0xa5; 32]);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1234);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetEnvironmentVariableW", &[p, out, 5]), 4);
        let expected: Vec<u8> = "原始😀\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        image.memory.read_virt(out, &mut bytes);
        assert_eq!(&bytes[..10], expected.as_slice());
        assert_eq!(&bytes[10..], &[0xa5; 22]);
        write_name(&mut image, "EMPTY");
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetEnvironmentVariableW", &[p, out, 1]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1234);
        assert_eq!(win32_u32(&mut image, out) & 0xffff, 0);
        write_name(&mut image, "=c:");
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetEnvironmentVariableW", &[p, 0, 0]), 9);
        write_name(&mut image, "missing");
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetEnvironmentVariableW", &[p, out, 16]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 203);
        write_name(&mut image, "K");
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetEnvironmentVariableW", &[p, 0xdead, 5]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);
        write_name(&mut image, "%k%/%MISSING%/%EMPTY%/%tail");
        let expanded: Vec<u8> = "原始😀/%MISSING%//%tail\0"
            .encode_utf16().flat_map(u16::to_le_bytes).collect();
        let required = (expanded.len() / 2) as u64;
        assert_eq!(win32_value(&mut image, "kernel32.dll", "ExpandEnvironmentStringsW", &[p, 0, 0]), required);
        assert!(image.memory.write_virt(out, &[0xa5; 64]));
        assert_eq!(win32_value(&mut image, "kernel32.dll", "ExpandEnvironmentStringsW", &[p, out, required - 1]), required);
        assert_eq!(win32_u32(&mut image, out), 0xa5a5_a5a5);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "ExpandEnvironmentStringsW", &[p, out, required]), required);
        let mut actual = vec![0; expanded.len()];
        assert_eq!(image.memory.read_virt(out, &mut actual), actual.len());
        assert_eq!(actual, expanded);
        // The API reads the current environment, rather than a cached snapshot.
        assert!(image.memory.write_virt(slot, &[0; 8][..width]));
        write_name(&mut image, "K");
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetEnvironmentVariableW", &[p, 0, 0]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 203);
    }
}

#[test]
fn environment_variable_mutation_updates_guest_parameters_and_preserves_snapshots() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        image.set_process_parameters("C:\\tests\\app.exe", "app.exe", "C:\\tests").unwrap();
        let name = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let value = name + 0x80;
        let output = name + 0x180;
        let snapshot = win32_value(&mut image, "kernel32.dll", "GetEnvironmentStringsW", &[]);
        let mut original = [0; 512];
        assert_eq!(image.memory.read_virt(snapshot, &mut original), original.len());
        let dll = "kernel32.dll";
        let wide = |s: &str| s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<_>>();

        assert!(image.memory.write_virt(name, &wide("Temp")));
        assert!(image.memory.write_virt(value, &wide("C:\\test")));
        win32_value(&mut image, dll, "SetLastError", &[789]);
        assert_eq!(win32_value(&mut image, dll, "SetEnvironmentVariableW", &[name, value]), 1);
        assert_eq!(win32_value(&mut image, dll, "GetLastError", &[]), 789);
        assert!(image.memory.write_virt(name, b"TEMP\0"));
        assert_eq!(win32_value(&mut image, dll, "GetEnvironmentVariableA", &[name, output, 20]), 7);
        let mut text = [0; 8];
        assert_eq!(image.memory.read_virt(output, &mut text), text.len());
        assert_eq!(&text, b"C:\\test\0");
        let mut retained = [0; 512];
        assert_eq!(image.memory.read_virt(snapshot, &mut retained), retained.len());
        assert_eq!(retained, original);

        assert!(image.memory.write_virt(value, &[0x80, 0]));
        assert_eq!(win32_value(&mut image, dll, "SetEnvironmentVariableA", &[name, value]), 1);
        assert!(image.memory.write_virt(name, &wide("temp")));
        assert_eq!(win32_value(&mut image, dll, "GetEnvironmentVariableW", &[name, output, 2]), 1);
        assert_eq!(win32_u32(&mut image, output), 0x20ac);
        assert_eq!(win32_value(&mut image, dll, "SetEnvironmentVariableW", &[name, 0xdead]), 0);
        assert_eq!(win32_value(&mut image, dll, "GetLastError", &[]), 998);
        assert_eq!(win32_value(&mut image, dll, "GetEnvironmentVariableW", &[name, output, 2]), 1);
        assert_eq!(win32_value(&mut image, dll, "SetEnvironmentVariableW", &[name, 0]), 1);
        assert_eq!(win32_value(&mut image, dll, "GetEnvironmentVariableW", &[name, output, 2]), 0);
        assert_eq!(win32_value(&mut image, dll, "GetLastError", &[]), 203);

        let large = wide(&format!("LARGE={}\0", "z".repeat(31_000)));
        let mut child = win32_image(x64);
        child.set_process_parameters_with_environment("a.exe", "a.exe", "C:\\", Some(&large)).unwrap();
        let child_name = child.thread.context.reg(X86Reg::Rsp) - 0x1000;
        assert!(child.memory.write_virt(child_name, &wide("large")));
        assert_eq!(win32_value(&mut child, dll, "GetEnvironmentVariableW", &[child_name, 0, 0]), 31_001);
    }
}

#[test]
fn installer_temp_path_uses_guest_environment_priority_and_checked_lengths() {
 for x64 in [false,true] {
  let mut image=win32_image(x64);
  image.set_process_parameters("C:\\tests\\app.exe","app.exe","C:\\tests").unwrap();
  let out=image.thread.context.reg(X86Reg::Rsp)-0x800;
  let width=if x64{8}else{4};let slot=0x7ffc0000+if x64{0x80}else{0x48};
  let mut raw=[0;8];image.memory.read_virt(slot,&mut raw[..width]);let env=u64::from_le_bytes(raw);
  for (block,expected) in [
   ("TMP=D:\\不存在😀\0TEMP=E:\\second\0USERPROFILE=F:\\profile\0\0","D:\\不存在😀\\"),
   ("TMP=\0tEmP=E:\\second\\\0USERPROFILE=F:\\profile\0\0","E:\\second\\"),
   ("USERPROFILE=F:\\profile\0\0","F:\\profile\\"),
   ("WINDIR=Z:\\ignored\0\0","C:\\Windows\\"),
  ] {
   let bytes:Vec<u8>=block.encode_utf16().flat_map(u16::to_le_bytes).collect();assert!(image.memory.write_virt(env,&bytes));
   let units:Vec<u16>=expected.encode_utf16().chain(core::iter::once(0)).collect();let required=units.len() as u64;
   win32_value(&mut image,"kernel32.dll","SetLastError",&[1234]);
   assert_eq!(win32_value(&mut image,"kernel32.dll","GetTempPathW",&[0,0]),required);
   assert!(image.memory.write_virt(out,&[0xa5;128]));
   assert_eq!(win32_value(&mut image,"kernel32.dll","GetTempPathW",&[required-1,out]),required);
   assert_eq!(win32_u32(&mut image,out),0xa5a5a5a5);
   assert_eq!(win32_value(&mut image,"kernel32.dll","GetTempPathW",&[required,out]),required-1);
   let expected:Vec<u8>=units.iter().flat_map(|u|u.to_le_bytes()).collect();let mut actual=vec![0;expected.len()+4];image.memory.read_virt(out,&mut actual);
   assert_eq!(&actual[..expected.len()],expected.as_slice());assert_eq!(&actual[expected.len()..],&[0xa5;4]);
   assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),1234);
  }
  assert_eq!(win32_value(&mut image,"kernel32.dll","GetTempPathW",&[260,0xdead]),0);
  assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),998);
 }
}

#[test]
fn ansi_environment_queries_use_the_installed_1252_code_page_and_byte_counts() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        image.set_process_parameters("C:\\tests\\app.exe", "app.exe", "C:\\tests").unwrap();
        let p = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let out = p + 0x100;
        let width = if x64 { 8 } else { 4 };
        let slot = 0x7ffc0000 + if x64 { 0x80 } else { 0x48 };
        let mut raw = [0; 8]; image.memory.read_virt(slot, &mut raw[..width]);
        let block: Vec<u8> = "É=é€\0Empty=\0\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(image.memory.write_virt(u64::from_le_bytes(raw), &block));
        assert!(image.memory.write_virt(p, &[0xe9, 0]));
        assert!(image.memory.write_virt(out, &[0xa5; 16]));
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[1234]);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetEnvironmentVariableA", &[p, 0, 0]), 3);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetEnvironmentVariableA", &[p, out, 2]), 3);
        let mut bytes = [0; 16]; image.memory.read_virt(out, &mut bytes);
        assert_eq!(bytes, [0xa5; 16]);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetEnvironmentVariableA", &[p, out, 3]), 2);
        image.memory.read_virt(out, &mut bytes);
        assert_eq!(&bytes[..3], &[0xe9, 0x80, 0]);
        assert_eq!(&bytes[3..], &[0xa5; 13]);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1234);
        assert!(image.memory.write_virt(p, b"empty\0"));
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetEnvironmentVariableA", &[p, out, 1]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1234);
        assert!(image.memory.write_virt(p, b"missing\0"));
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetEnvironmentVariableA", &[p, out, 1]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 203);
    }
}

#[test]
fn srw_uncontended_exclusive_and_shared_state_is_visible_in_guest_memory() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let p = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let width = if x64 { 8 } else { 4 };
        image.memory.write_virt(p, &[0xa5; 24]);
        win32_value(&mut image, "kernel32.dll", "InitializeSRWLock", &[p]);
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[1234]);
        let lock = |image: &mut GuestImage| {
            let mut bytes = [0; 8]; image.memory.read_virt(p, &mut bytes[..width]); u64::from_le_bytes(bytes)
        };
        assert_eq!(win32_value(&mut image, "kernel32.dll", "TryAcquireSRWLockExclusive", &[p]), 1);
        assert_eq!(lock(&mut image), 1);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "TryAcquireSRWLockExclusive", &[p]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "TryAcquireSRWLockShared", &[p]), 0);
        win32_value(&mut image, "ntdll.dll", "RtlReleaseSRWLockExclusive", &[p]);
        assert_eq!(lock(&mut image), 0);
        win32_value(&mut image, "ntdll.dll", "RtlAcquireSRWLockShared", &[p]);
        assert_eq!(lock(&mut image), 0x11);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "TryAcquireSRWLockShared", &[p]), 1);
        assert_eq!(lock(&mut image), 0x21);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "TryAcquireSRWLockExclusive", &[p]), 0);
        win32_value(&mut image, "ntdll.dll", "RtlReleaseSRWLockShared", &[p]);
        assert_eq!(lock(&mut image), 0x11);
        win32_value(&mut image, "kernel32.dll", "ReleaseSRWLockShared", &[p]);
        assert_eq!(lock(&mut image), 0);
        win32_value(&mut image, "ntdll.dll", "RtlAcquireSRWLockExclusive", &[p]);
        assert_eq!(lock(&mut image), 1);
        win32_value(&mut image, "kernel32.dll", "ReleaseSRWLockExclusive", &[p]);
        assert_eq!(lock(&mut image), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1234);
        let mut guards = [0; 16]; image.memory.read_virt(p + width as u64, &mut guards);
        assert_eq!(guards, [0xa5; 16]);
        // Blocking acquisition must stop rather than invent a waiter/scheduler.
        image.memory.write_virt(p, &1u64.to_le_bytes()[..width]);
        assert!(matches!(win32_call(&mut image, "kernel32.dll", "AcquireSRWLockShared", &[p]), ImageRunResult::Fault(StopReason::UnsupportedApi { .. })));
        assert_eq!(lock(&mut image), 1);
        let mut invalid = win32_image(x64);
        assert!(matches!(win32_call(&mut invalid, "kernel32.dll", "AcquireSRWLockExclusive", &[0xdead]), ImageRunResult::Fault(StopReason::DataFault { .. })));
    }
}

#[test]
fn slist_initialization_uses_bitness_layout_and_preserves_surrounding_bytes() {
    for x64 in [false,true] {
        let mut image=win32_image(x64);let address=(image.thread.context.reg(X86Reg::Rsp)-0x100)&!15;
        let size=if x64 {16} else {8};assert!(image.memory.write_virt(address,&[0xa5;32]));
        win32_value(&mut image,"kernel32.dll","SetLastError",&[0x12345678]);
        assert_eq!(win32_value(&mut image,"kernel32.dll","InitializeSListHead",&[address]),0);
        let mut bytes=[0;32];assert_eq!(image.memory.read_virt(address,&mut bytes),32);assert_eq!(&bytes[..size],vec![0;size]);assert_eq!(&bytes[size..],vec![0xa5;32-size]);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),0x12345678);
        let pc=image.image_base+0x1000+if x64 {5}else{6};
        assert_eq!(win32_call(&mut image,"kernel32.dll","InitializeSListHead",&[0xdead0000]),ImageRunResult::Fault(StopReason::DataFault{pc}));
    }
}

#[test]
fn slist_flush_detaches_the_chain_and_matches_sp1_header_updates() {
    for (x64, wide) in [(false, false), (true, false), (true, true)] {
        let mut image = win32_image(x64);
        let address = (image.thread.context.reg(X86Reg::Rsp) - 0x400) & !15;
        let first = address + 0x40;
        let second = address + 0x50;
        let width = if x64 { 8 } else { 4 };
        let kernel = "kernel32.dll";
        let flush = "InterlockedFlushSList";
        assert!(image.memory.write_virt(address, &[0xa5; 0x20]));
        assert!(image.memory.write_virt(first, &second.to_le_bytes()[..width]));
        assert!(image.memory.write_virt(second, &[0; 8][..width]));
        let (low, high, cleared, size): (u64, u64, u64, usize) = if !x64 {
            (0x1234_0002_0000_0000 | first, 0, 0xffff_0000_0000_0000, 8)
        } else if wide {
            (0x1234_5678_9abc_0002, first | 1, 0x1234_5678_9abc_0000, 16)
        } else {
            ((first << 21) | 0x01ab_0002, 0, 0x01ab_0000, 16)
        };
        assert!(image.memory.write_virt(address, &low.to_le_bytes()));
        if x64 { assert!(image.memory.write_virt(address + 8, &high.to_le_bytes())); }
        win32_value(&mut image, kernel, "SetLastError", &[0x1234_5678]);
        assert_eq!(win32_value(&mut image, kernel, flush, &[address]), first);
        assert_eq!(win32_value(&mut image, kernel, flush, &[address]), 0);
        let mut header = [0; 32];
        assert_eq!(image.memory.read_virt(address, &mut header), 32);
        assert_eq!(&header[..8], &cleared.to_le_bytes());
        if x64 { assert_eq!(&header[8..16], &u64::from(wide).to_le_bytes()); }
        assert_eq!(&header[size..], vec![0xa5; 32 - size]);
        let mut next = [0; 8];
        assert_eq!(image.memory.read_virt(first, &mut next[..width]), width);
        assert_eq!(u64::from_le_bytes(next), second);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 0x1234_5678);
        assert!(matches!(win32_call(&mut image, kernel, flush, &[address + 1]),
                         ImageRunResult::Fault(StopReason::DataFault { .. })));
    }
}

#[test]
fn slist_push_and_pop_preserve_lifo_order_for_both_guest_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let address = (image.thread.context.reg(X86Reg::Rsp) - 0x400) & !15;
        let first = address + 0x40;
        let second = address + 0x50;
        let width = if x64 { 8 } else { 4 };
        let kernel = "kernel32.dll";
        assert_eq!(win32_value(&mut image, kernel, "InitializeSListHead", &[address]), 0);
        assert_eq!(win32_value(&mut image, kernel, "InterlockedPushEntrySList", &[address, first]), 0);
        assert_eq!(win32_value(&mut image, kernel, "InterlockedPushEntrySList", &[address, second]), first);

        let mut next = [0; 8];
        assert_eq!(image.memory.read_virt(second, &mut next[..width]), width);
        assert_eq!(u64::from_le_bytes(next), first);
        assert_eq!(win32_value(&mut image, kernel, "InterlockedPopEntrySList", &[address]), second);
        assert_eq!(win32_value(&mut image, kernel, "InterlockedPopEntrySList", &[address]), first);
        assert_eq!(win32_value(&mut image, kernel, "InterlockedPopEntrySList", &[address]), 0);

        let size = if x64 { 16 } else { 8 };
        let mut header = [0; 16];
        assert_eq!(image.memory.read_virt(address, &mut header[..size]), size);
        if x64 {
            assert_eq!(u64::from_le_bytes(header[..8].try_into().unwrap()) as u16, 0);
            assert_eq!(u64::from_le_bytes(header[8..16].try_into().unwrap()) & !0xf, 0);
        } else {
            let metadata = u32::from_le_bytes(header[4..8].try_into().unwrap());
            assert_eq!(metadata as u16, 0);
            assert_eq!((metadata >> 16) as u16, 4);
        }
    }
}

#[test]
fn slist_push_and_pop_reject_misaligned_or_unreadable_entries() {
    let mut image = win32_image(true);
    let address = (image.thread.context.reg(X86Reg::Rsp) - 0x400) & !15;
    assert!(matches!(
        win32_call(&mut image, "kernel32.dll", "InterlockedPushEntrySList", &[address, address + 0x41]),
        ImageRunResult::Fault(StopReason::DataFault { .. })
    ));

    let entry = 0x0000_7fff_ffff_fff0u64;
    assert!(image.memory.write_virt(address, &1u64.to_le_bytes()));
    assert!(image.memory.write_virt(address + 8, &(entry | 1).to_le_bytes()));
    assert!(matches!(
        win32_call(&mut image, "kernel32.dll", "InterlockedPopEntrySList", &[address]),
        ImageRunResult::Fault(StopReason::DataFault { .. })
    ));
    let mut header = [0; 8];
    assert_eq!(image.memory.read_virt(address + 8, &mut header), header.len());
    assert_eq!(u64::from_le_bytes(header), entry | 1);
}

#[test]
fn srw_initialization_clears_only_one_guest_pointer_and_preserves_last_error() {
    for x64 in [false,true] {
        let mut image=win32_image(x64);let address=(image.thread.context.reg(X86Reg::Rsp)-0x100)&!15;
        let size=if x64 {8} else {4};
        for _ in 0..2 {
            assert!(image.memory.write_virt(address,&[0xa5;16]));
            win32_value(&mut image,"kernel32.dll","SetLastError",&[0x12345678]);
            assert_eq!(win32_value(&mut image,"kernel32.dll","InitializeSRWLock",&[address]),0);
            let mut bytes=[0;16];assert_eq!(image.memory.read_virt(address,&mut bytes),16);
            assert_eq!(&bytes[..size],vec![0;size]);assert_eq!(&bytes[size..],vec![0xa5;16-size]);
            assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),0x12345678);
        }
        let pc=image.image_base+0x1000+if x64 {5}else{6};
        assert_eq!(win32_call(&mut image,"kernel32.dll","InitializeSRWLock",&[0xdead0000]),ImageRunResult::Fault(StopReason::DataFault{pc}));
    }
}

#[test]
fn psapi_module_filename_uses_current_process_and_keeps_last_error_on_truncation() {
    const KERNEL: &str = "kernel32.dll";
    const API: &str = "K32GetModuleFileNameExW";
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let path = r"C:\tests\installer.exe";
        image.set_process_parameters(path, "installer.exe", r"C:\tests").unwrap();
        let process = win32_value(&mut image, KERNEL, "GetCurrentProcess", &[]);
        let output = win32_value(&mut image, KERNEL, "VirtualAlloc", &[0, 4096, 0x3000, 4]);
        let base = image.image_base;
        win32_value(&mut image, KERNEL, "SetLastError", &[123]);
        assert_eq!(win32_value(&mut image, KERNEL, API, &[process, base, output, 260]), path.len() as u64);
        assert_eq!(win32_value(&mut image, KERNEL, API, &[process, 0, output, 4]), 4);
        let mut truncated = [0; 8];
        assert_eq!(image.memory.read_virt(output, &mut truncated), truncated.len());
        assert_eq!(truncated, [b'C', 0, b':', 0, b'\\', 0, 0, 0]);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 123);
        assert_eq!(win32_value(&mut image, KERNEL, API, &[0, base, output, 260]), 0);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 6);
        assert_eq!(win32_value(&mut image, KERNEL, API, &[process, 0xdeadbeef, output, 260]), 0);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 6);
    }
}

#[test]
fn module_filename_reads_guest_parameters_and_reports_win7_truncation() {
    for x64 in [false,true] {
        let mut image=win32_image(x64);let base=image.image_base;
        image.set_process_parameters("C:\\tests\\installer.exe","installer.exe","C:\\tests").unwrap();
        let buffer=image.thread.context.reg(X86Reg::Rsp)-0x400;
        for wide in [false,true] {
            let name=if wide {"GetModuleFileNameW"} else {"GetModuleFileNameA"};
            let expected:Vec<u8>=if wide {"C:\\tests\\installer.exe\0".encode_utf16().flat_map(u16::to_le_bytes).collect()} else {b"C:\\tests\\installer.exe\0".to_vec()};
            let width=if wide {2} else {1};let count=expected.len()/width-1;
            for handle in [0,base] {
                win32_value(&mut image,"kernel32.dll","SetLastError",&[0x12345678]);
                assert_eq!(win32_value(&mut image,"kernel32.dll",name,&[handle,buffer,260]),count as u64);
                let mut bytes=vec![0;expected.len()];assert_eq!(image.memory.read_virt(buffer,&mut bytes),bytes.len());assert_eq!(bytes,expected);
                assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),0x12345678);
            }
            assert!(image.memory.write_virt(buffer,&[0xa5;24]));
            assert_eq!(win32_value(&mut image,"kernel32.dll",name,&[0,buffer,5]),5);
            let mut bytes=[0;24];assert_eq!(image.memory.read_virt(buffer,&mut bytes),24);
            assert_eq!(&bytes[..4*width],&expected[..4*width]);assert_eq!(&bytes[4*width..5*width],vec![0;width]);assert_eq!(&bytes[5*width..],vec![0xa5;24-5*width]);
            assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),122);
            assert_eq!(win32_value(&mut image,"kernel32.dll",name,&[0,buffer,0]),0);
            assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),122);
            assert_eq!(win32_value(&mut image,"kernel32.dll",name,&[0xdeadbeef,buffer,260]),0);
            assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),126);
        }
    }
}

#[test]
fn pc_to_file_header_uses_immutable_loaded_image_bounds() {
    for x64 in [false,true] {
        let mut image=win32_image(x64);let base=image.image_base;
        let buffer=image.thread.context.reg(X86Reg::Rsp)-0x100;let width=if x64 {8} else {4};
        for pc in [base,base+0x1000] {
            win32_value(&mut image,"kernel32.dll","SetLastError",&[0x12345678]);
            assert_eq!(win32_value(&mut image,"ntdll.dll","RtlPcToFileHeader",&[pc,buffer]),base);
            let mut bytes=[0;8];assert_eq!(image.memory.read_virt(buffer,&mut bytes[..width]),width);assert_eq!(u64::from_le_bytes(bytes),base);
            assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),0x12345678);
        }
        for pc in [base-1,buffer,0xdeadbeef] {
            assert_eq!(win32_value(&mut image,"ntdll.dll","RtlPcToFileHeader",&[pc,buffer]),0);
            let mut bytes=[1;8];assert_eq!(image.memory.read_virt(buffer,&mut bytes[..width]),width);assert_eq!(&bytes[..width],vec![0;width]);
        }
        let pc=base+0x1000+if x64 {5}else{6};
        assert_eq!(win32_call(&mut image,"ntdll.dll","RtlPcToFileHeader",&[base,0]),ImageRunResult::Fault(StopReason::DataFault{pc}));
    }
}

#[test]
fn cp1252_precomposed_maps_the_complete_installed_code_page() {
    for x64 in [false,true] {
        let mut image=win32_image(x64);let source=image.thread.context.reg(X86Reg::Rsp)-0x1000;let output=source+0x400;
        assert!(image.memory.write_virt(source,&(0u8..=255).collect::<Vec<_>>()));
        assert_eq!(win32_value(&mut image,"kernel32.dll","MultiByteToWideChar",&[1252,1,source,256,output,256]),256);
        let mut expected=[0;512];assert_eq!(image.memory.read_virt(output,&mut expected),512);
        assert_eq!(win32_value(&mut image,"kernel32.dll","MultiByteToWideChar",&[1252,9,source,256,output,256]),256);
        let mut actual=[0;512];assert_eq!(image.memory.read_virt(output,&mut actual),512);assert_eq!(actual,expected);
        assert_eq!(win32_value(&mut image,"kernel32.dll","MultiByteToWideChar",&[1252,0,source,256,output,256]),256);
        assert_eq!(image.memory.read_virt(output,&mut actual),512);assert_eq!(actual,expected);
    }
}

#[test]
fn user32_uppercases_utf16_and_returns_failure_for_unavailable_winhelp() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let buffer = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let input: Vec<_> = "éaßÿ\0z".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let expected: Vec<_> = "ÉAßŸ\0z".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(image.memory.write_virt(buffer, &input));
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[1234]);
        assert_eq!(win32_value(&mut image, "user32.dll", "CharUpperW", &[0xe9]), 0xc9);
        assert_eq!(win32_value(&mut image, "user32.dll", "CharUpperW", &[0]), 0);
        assert_eq!(win32_value(&mut image, "user32.dll", "CharUpperW", &[buffer]), buffer);
        let mut actual = vec![0; expected.len()];
        assert_eq!(image.memory.read_virt(buffer, &mut actual), expected.len());
        assert_eq!(actual, expected);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1234);
        assert_eq!(win32_value(&mut image, "user32.dll", "WinHelpW", &[0, 0, 0, 0]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 120);
    }
}

#[test]
fn user32_navigates_ansi_and_utf16_strings_in_both_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let buffer = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        assert!(image.memory.write_virt(buffer, &[0xe9, b'x', 0]));
        assert_eq!(win32_value(&mut image, "user32.dll", "CharNextA", &[buffer]), buffer + 1);
        assert_eq!(win32_value(&mut image, "user32.dll", "CharNextA", &[buffer + 2]), buffer + 2);
        assert!(image.memory.write_virt(buffer, &[0xe9, 0, b'x', 0, 0, 0]));
        assert_eq!(win32_value(&mut image, "user32.dll", "CharNextW", &[buffer]), buffer + 2);
        assert_eq!(win32_value(&mut image, "user32.dll", "CharNextW", &[buffer + 4]), buffer + 4);
        assert_eq!(win32_value(&mut image, "user32.dll", "CharPrevW", &[buffer, buffer + 4]), buffer + 2);
        assert_eq!(win32_value(&mut image, "user32.dll", "CharPrevW", &[buffer, buffer]), buffer);
    }
}

#[test]
fn string_type_classifies_crt_latin_characters_in_both_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let input = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let output = input + 0x400;
        // CTYPE1 includes DEFINED, even for NUL; digit and hex digit differ.
        let cases: [(u16, u16); 19] = [
            (0, 0x220), (9, 0x268), (10, 0x228), (32, 0x248),
            (b'0' as u16, 0x284), (b'A' as u16, 0x381),
            (b'G' as u16, 0x301), (b'f' as u16, 0x382),
            (b'z' as u16, 0x302), (b'_' as u16, 0x210),
            (0x85, 0x228), (0xa0, 0x248), (0xb2, 0x204),
            (0xb5, 0x302), (0xc9, 0x301), (0xe9, 0x302),
            (0x152, 0x301), (0x153, 0x302), (0x20ac, 0x210),
        ];
        let bytes: Vec<_> = cases.iter().flat_map(|(c, _)| c.to_le_bytes()).collect();
        assert!(image.memory.write_virt(input, &bytes));
        assert!(image.memory.write_virt(output, &[0xa5; 64]));
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x12345678]);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetStringTypeW", &[1, input, cases.len() as u64, output]), 1);
        let mut actual = [0; 64];
        assert_eq!(image.memory.read_virt(output, &mut actual), 64);
        let expected: Vec<_> = cases.iter().flat_map(|(_, ty)| ty.to_le_bytes()).collect();
        assert_eq!(&actual[..expected.len()], expected);
        assert!(actual[expected.len()..].iter().all(|c| *c == 0xa5));
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x12345678);
        // -1 includes the terminating NUL and stops there.
        assert!(image.memory.write_virt(input, &[b'A', 0, 0, 0, b'Z', 0]));
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetStringTypeW", &[1, input, u32::MAX as u64, output]), 1);
        assert_eq!(win32_u32(&mut image, output), 0x02200381);
    }
}

#[test]
fn string_type_checks_parameters_and_keeps_destination_on_failure() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let input = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let output = input + 0x400;
        assert!(image.memory.write_virt(input, &[b'A', 0, b'B', 0]));
        for (args, error) in [
            ([0, input, 1, output], 87), ([3, input, 1, output], 87),
            ([1, 0, 1, output], 87), ([1, input, 0, output], 87),
            ([1, input, u32::MAX as u64 - 1, output], 87),
            ([1, input, 1, 0], 87), ([1, input, 1, input], 87),
            ([1, 0xdead0000, 1, output], 998),
            ([1, input, 1, 0xdead0000], 998),
        ] {
            assert!(image.memory.write_virt(output, &[0xa5; 8]));
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetStringTypeW", &args), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), error);
            let mut bytes = [0; 8];
            assert_eq!(image.memory.read_virt(output, &mut bytes), 8);
            assert_eq!(bytes, [0xa5; 8]);
        }
    }
}

#[test]
fn find_nls_string_reports_indices_and_preserves_unmatched_output() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let text = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let value = text + 0x100;
        let output = text + 0x200;
        for (address, string) in [(text, "Ab ab AB\0"), (value, "ab\0")] {
            let bytes: Vec<u8> = string.encode_utf16().flat_map(u16::to_le_bytes).collect();
            assert!(image.memory.write_virt(address, &bytes));
        }
        for (flags, expected, length, last_error) in [
            (0, 3, 2, 77),
            (0x0040_0001, 0, 2, 77),
            (0x0080_0001, 6, 2, 77),
            (0x0010_0001, 0, 2, 77),
            (0x0020_0001, 6, 2, 77),
            (0x0020_0000, u32::MAX, 99, 0),
            (0x0030_0000, u32::MAX, 99, 1004),
        ] {
            assert!(image.memory.write_virt(output, &99u32.to_le_bytes()));
            win32_value(&mut image, "kernel32.dll", "SetLastError", &[77]);
            let args = [0x409, flags, text, u64::from(u32::MAX), value, 2, output];
            assert_eq!(win32_value(&mut image, "kernel32.dll", "FindNLSString", &args), u64::from(expected));
            assert_eq!(win32_u32(&mut image, output), length);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), last_error);
        }
        let args = [0x409, 1, text, 0, value, 2, output];
        assert_eq!(win32_value(&mut image, "kernel32.dll", "FindNLSString", &args), u64::from(u32::MAX));
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 87);
        assert_eq!(win32_u32(&mut image, output), 99);
    }
}

#[test]
fn default_locale_name_uses_the_formatting_locale_in_both_guest_abis() {
    const KERNEL: &str = "kernel32.dll";
    const API: &str = "GetUserDefaultLocaleName";
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let output = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        assert!(image.memory.write_virt(output, &[0xa5; 16]));
        assert_eq!(win32_value(&mut image, KERNEL, API, &[0, 0]), 6);
        for (buffer, count, error) in [(output, 5, 122), (0, 6, 87), (output, u32::MAX as u64, 87)] {
            assert_eq!(win32_value(&mut image, KERNEL, API, &[buffer, count]), 0);
            assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), error);
            assert_eq!(win32_u32(&mut image, output), 0xa5a5a5a5);
        }
        win32_value(&mut image, KERNEL, "SetLastError", &[77]);
        assert_eq!(win32_value(&mut image, KERNEL, API, &[output, 6]), 6);
        let mut bytes = [0; 16];
        assert_eq!(image.memory.read_virt(output, &mut bytes), bytes.len());
        assert_eq!(&bytes[..12], b"e\0n\0-\0U\0S\0\0\0");
        assert_eq!(&bytes[12..], &[0xa5; 4]);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 77);
    }
}

#[test]
fn decimal_formatting_uses_the_default_en_us_profile_in_both_abis() {
    const DLL: &str = "kernel32.dll";
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let input = win32_value(&mut image, DLL, "VirtualAlloc", &[0, 4096, 0x3000, 4]);
        let output = input + 128;
        let buf: Vec<_> = "-999.995\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(image.memory.write_virt(input, &buf));
        for (api, expected) in [("GetCurrencyFormatEx", "($1,000.00)\0"), ("GetNumberFormatEx", "-1,000.00\0")] {
            let bytes: Vec<_> = expected.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let length = (bytes.len() / 2) as u64;
            assert_eq!(win32_value(&mut image, DLL, api, &[0, 0, input, 0, 0, 0]), length);
            let original = vec![0x5a; bytes.len() + 2];
            assert!(image.memory.write_virt(output, &original));
            assert_eq!(win32_value(&mut image, DLL, api, &[0, 0, input, 0, output, length - 1]), 0);
            assert_eq!(win32_value(&mut image, DLL, "GetLastError", &[]), 122);
            let mut observed = vec![0; original.len()];
            assert_eq!(image.memory.read_virt(output, &mut observed), observed.len());
            assert_eq!(observed, original);
            assert_eq!(win32_value(&mut image, DLL, api, &[0, 0, input, 0, output, length]), length);
            assert_eq!(image.memory.read_virt(output, &mut observed), observed.len());
            assert_eq!(&observed[..bytes.len()], bytes.as_slice());
            assert_eq!(&observed[bytes.len()..], &[0x5a; 2]);
        }
    }
}

#[test]
fn locale_list_separator_and_ansi_file_mode_match_the_runtime_profile() {
    const KERNEL: &str = "kernel32.dll";
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let output = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        assert!(image.memory.write_virt(output, &[0xa5; 8]));
        win32_value(&mut image, KERNEL, "SetLastError", &[77]);
        assert_eq!(win32_value(&mut image, KERNEL, "AreFileApisANSI", &[]), 1);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLocaleInfoW", &[0x400, 0xd, 0, 0]), 2);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLocaleInfoW", &[0x409, 0xd, output, 0]), 2);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 77);
        for (args, error) in [
            ([0x400, 0xd, output, 1], 122),
            ([0x400, 0xd, 0, 2], 87),
            ([0x400, 0xd, output, u32::MAX as u64], 87),
            ([0x400, 0x2000_000d, output, 2], 1004),
            ([0x400, 0x2000_000e, output, 2], 1004),
        ] {
            assert_eq!(win32_value(&mut image, KERNEL, "GetLocaleInfoW", &args), 0);
            assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), error);
            assert_eq!(win32_u32(&mut image, output), 0xa5a5a5a5);
        }
        win32_value(&mut image, KERNEL, "SetLastError", &[77]);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLocaleInfoW", &[0x400, 0x8000_000d, output, 2]), 2);
        assert_eq!(win32_u32(&mut image, output), u32::from(b','));
        assert_eq!(win32_u32(&mut image, output + 4), 0xa5a5a5a5);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 77);
    }
}

#[test]
fn fold_string_digits_preserves_utf16_counts_and_validation() {
    const KERNEL: &str = "kernel32.dll";
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let input = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let output = input + 0x100;
        let source = [0x41u16, 0x00b2, 0x0665, 0xd834, 0xdfd0, 0xd801, 0xdca3, 0xd800, 0xff15, 0];
        let bytes = source.into_iter().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
        assert!(image.memory.write_virt(input, &bytes));
        assert!(image.memory.write_virt(output, &[0xa5; 20]));
        win32_value(&mut image, KERNEL, "SetLastError", &[77]);
        let null_terminated = u32::MAX as u64;
        assert_eq!(win32_value(&mut image, KERNEL, "FoldStringW", &[0x80, input, null_terminated, 0, 0]), 10);
        for (args, error) in [
            ([0x80, input, null_terminated, output, 8], 122),
            ([0x80, input, null_terminated, input, 10], 87),
            ([0x80, input, 0, output, 10], 87),
            ([0, input, 10, output, 10], 1004),
        ] {
            assert_eq!(win32_value(&mut image, KERNEL, "FoldStringW", &args), 0);
            assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), error);
            let mut unchanged = [0; 20];
            assert_eq!(image.memory.read_virt(output, &mut unchanged), 20);
            assert_eq!(unchanged, [0xa5; 20]);
        }
        win32_value(&mut image, KERNEL, "SetLastError", &[77]);
        assert_eq!(win32_value(&mut image, KERNEL, "FoldStringW", &[0x80, input, null_terminated - 1, output, 10]), 8);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 77);
        let mut actual = [0; 20];
        assert_eq!(image.memory.read_virt(output, &mut actual), 20);
        let actual: Vec<_> = actual.chunks_exact(2).map(|unit| u16::from_le_bytes([unit[0], unit[1]])).collect();
        assert_eq!(actual, [0x41, 0x32, 0x35, 0x32, 0x33, 0xd800, 0x35, 0, 0xa5a5, 0xa5a5]);
    }
}

#[test]
fn lcmap_western_case_supports_queries_exact_counts_and_in_place_buffers() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let input = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let output = input + 0x400;
        for (flags, expected) in [(0x100, "azéÿœžßµ\0"), (0x200, "AZÉŸŒŽßΜ\0")] {
            let bytes: Vec<_> = "AzÉÿŒžßµ\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
            let expected: Vec<_> = expected.encode_utf16().flat_map(u16::to_le_bytes).collect();
            for locale in [0, 0x7f, 0x409, 0x400, 0x800] {
                assert!(image.memory.write_virt(input, &bytes));
                win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x12345678]);
                assert_eq!(win32_value(&mut image, "kernel32.dll", "LCMapStringW", &[locale, flags, input, u32::MAX as u64, 0, 0]), 9);
                assert_eq!(win32_value(&mut image, "kernel32.dll", "LCMapStringW", &[locale, flags, input, u32::MAX as u64, output, 9]), 9);
                let mut actual = vec![0; expected.len()];
                assert_eq!(image.memory.read_virt(output, &mut actual), expected.len());
                assert_eq!(actual, expected);
                assert_eq!(win32_value(&mut image, "kernel32.dll", "LCMapStringW", &[locale, flags, input, u32::MAX as u64, input, 9]), 9);
                assert_eq!(image.memory.read_virt(input, &mut actual), expected.len());
                assert_eq!(actual, expected);
                assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x12345678);
            }
        }
        assert!(image.memory.write_virt(input, &[b'A', 0, 0, 0, b'Z', 0]));
        assert_eq!(win32_value(&mut image, "kernel32.dll", "LCMapStringW", &[0, 0x100, input, 3, output, 3]), 3);
        let mut actual = [0; 6];
        assert_eq!(image.memory.read_virt(output, &mut actual), 6);
        assert_eq!(actual, [b'a', 0, 0, 0, b'z', 0]);
    }
}

#[test]
fn lcmap_invalid_parameters_and_small_buffers_do_not_write() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let input = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let output = input + 0x400;
        assert!(image.memory.write_virt(input, &[b'A', 0, b'B', 0]));
        for (args, error) in [
            ([0, 0, input, 1, output, 2], 1004),
            ([0, 0x300, input, 1, output, 2], 1004),
            ([0, 0x100, 0, 1, output, 2], 87),
            ([0, 0x100, input, 0, output, 2], 87),
            ([0, 0x100, input, 1, 0, 2], 87),
            ([0, 0x100, input, 1, output, u32::MAX as u64], 87),
            ([0, 0x100, input, 2, output, 1], 122),
            ([0, 0x100, 0xdead0000, 1, output, 2], 998),
            ([0, 0x100, input, 1, 0xdead0000, 2], 998),
        ] {
            assert!(image.memory.write_virt(output, &[0xa5; 8]));
            assert_eq!(win32_value(&mut image, "kernel32.dll", "LCMapStringW", &args), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), error);
            let mut bytes = [0; 8];
            assert_eq!(image.memory.read_virt(output, &mut bytes), 8);
            assert_eq!(bytes, [0xa5; 8]);
        }
    }
}

#[test]
fn lcmap_ex_maps_western_text_by_locale_name_in_both_guest_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let stack = image.thread.context.reg(X86Reg::Rsp) - 0x100;
        image.thread.context.set_reg(X86Reg::Rsp, stack);
        let dll = "kernel32.dll";
        let input = stack - 0x1000;
        let output = input + 0x400;
        let locale = input + 0x600;
        assert!(image.memory.write_virt(input, &[b'A', 0, 0xc9, 0, 0, 0]));
        assert!(image.memory.write_virt(locale, b"e\0n\0-\0U\0S\0\0\0"));
        for language in [0, locale, locale + 10] {
            let mut args = [language, 0x100, input, u32::MAX as u64, 0, 0, 0, 0, 0];
            assert_eq!(win32_value(&mut image, dll, "LCMapStringEx", &args), 3);
            args[4] = output;
            args[5] = 3;
            assert_eq!(win32_value(&mut image, dll, "LCMapStringEx", &args), 3);
            let mut actual = [0; 6];
            assert_eq!(image.memory.read_virt(output, &mut actual), 6);
            assert_eq!(actual, [b'a', 0, 0xe9, 0, 0, 0]);
            args[7] = input;
            assert_eq!(win32_value(&mut image, dll, "LCMapStringEx", &args), 0);
            assert_eq!(win32_value(&mut image, dll, "GetLastError", &[]), 87);
        }
    }
}

#[test]
fn condition_variables_initialize_and_wake_an_empty_waiter_set_in_both_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let address = image.thread.context.reg(X86Reg::Rsp) - 0x100;
        let width = if x64 {8} else {4};
        assert!(image.memory.write_virt(address, &[0xa5; 16]));
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x12345678]);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "InitializeConditionVariable", &[address]), 0);
        for name in ["WakeConditionVariable", "WakeAllConditionVariable"] {
            assert_eq!(win32_value(&mut image, "kernel32.dll", name, &[address]), 0);
            let mut bytes = [0; 16];
            assert_eq!(image.memory.read_virt(address, &mut bytes), 16);
            assert_eq!(&bytes[..width], vec![0; width]);
            assert!(bytes[width..].iter().all(|b| *b == 0xa5));
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x12345678);
            // Terminal failures belong to a separate process image.
            let mut fault_image = win32_image(x64);
            assert!(fault_image.memory.write_virt(address, &1u64.to_le_bytes()[..width]));
            assert_eq!(win32_call(&mut fault_image, "kernel32.dll", name, &[address]), ImageRunResult::Fault(StopReason::UnsupportedApi {id: win32_test_api_id("kernel32.dll", name)}));
            assert_eq!(win32_u32(&mut fault_image, address), 1);
        }
        for name in ["InitializeConditionVariable", "WakeConditionVariable", "WakeAllConditionVariable"] {
            let mut image = win32_image(x64);
            let pc = image.image_base + 0x1000 + if x64 {5} else {6};
            assert_eq!(win32_call(&mut image, "kernel32.dll", name, &[0xdead0000]), ImageRunResult::Fault(StopReason::DataFault {pc}));
        }
    }
}

#[test]
fn legacy_string_copy_and_append_preserve_code_units_in_both_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let source = image.thread.context.reg(X86Reg::Rsp) - 0x100;
        let destination = source + 16;
        for (suffix, width, input, expected) in [
            ("A", 1, &[0xe9, 0xa0, 0][..], &[0xe9, 0][..]),
            ("W", 2, &[0x3d, 0xd8, 0x00, 0xde, 0, 0][..], &[0x3d, 0xd8, 0, 0][..]),
        ] {
            let api = &format!("lstrcpyn{suffix}");
            let length = &format!("lstrlen{suffix}");
            assert!(image.memory.write_virt(source, input));
            assert_eq!(win32_value(&mut image, "kernel32.dll", length, &[source]), 2);
            assert!(image.memory.write_virt(destination, &[0xa5; 8]));
            assert_eq!(win32_value(&mut image, "kernel32.dll", api, &[destination, source, 2]), destination);
            let mut actual = [0; 8];
            assert_eq!(image.memory.read_virt(destination, &mut actual), 8);
            assert_eq!(&actual[..2 * width], expected);
            assert_eq!(&actual[2 * width..], &[0xa5; 8][2 * width..]);
            assert_eq!(win32_value(&mut image, "kernel32.dll", length, &[destination]), 1);
            assert_eq!(win32_value(&mut image, "kernel32.dll", api, &[destination, 1, 0]), destination);
            assert_eq!(win32_value(&mut image, "kernel32.dll", api, &[destination, 1, 2]), 0);
            let mut unchanged = [0; 8];
            assert_eq!(image.memory.read_virt(destination, &mut unchanged), 8);
            assert_eq!(unchanged, actual);
            assert_eq!(win32_value(&mut image, "kernel32.dll", api, &[destination, 1, 1]), destination);
            assert_eq!(image.memory.read_virt(destination, &mut unchanged), 8);
            assert_eq!(&unchanged[..width], &[0; 2][..width]);

            let copy = &format!("lstrcpy{suffix}");
            let append = &format!("lstrcat{suffix}");
            assert_eq!(win32_value(&mut image, "kernel32.dll", copy, &[destination, source]), destination);
            assert_eq!(win32_value(&mut image, "kernel32.dll", append, &[destination, source]), destination);
            let mut combined = vec![0; input.len() * 2 - width];
            assert_eq!(image.memory.read_virt(destination, &mut combined), combined.len());
            assert_eq!(combined, [&input[..input.len() - width], input].concat());
        }
    }
}

#[test]
fn installer_temp_file_creation_is_exclusive_in_both_abis() {
    use arch::common::btl::io::{IoHost, IoServices};

    #[derive(Default)]
    struct Host {
        attempts: Vec<String>,
        closed: Vec<u64>,
    }
    impl IoHost for Host {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { unreachable!() }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
        fn clocks(&mut self) -> Result<(u64, u64), u32> { Ok((0xffff * 10_000, 0)) }
        fn open_tracked_file(&mut self, path: &str, disposition: u32, writable: bool, directory: bool)
            -> Result<(u64, bool, Option<u64>), u32> {
            assert_eq!(disposition, 2);
            assert!(writable);
            assert!(!directory);
            self.attempts.push(path.into());
            if path.ends_with("FFFF.TMP") { return Err(0xc0000035); }
            if path.starts_with("C:\\missing\\") { return Err(0xc000003a); }
            Ok((2, false, Some(23)))
        }
        fn close_tracked_file(&mut self, identity: u64) { self.closed.push(identity); }
    }
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let directory = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let prefix = directory + 0x240;
        let output = prefix + 0x80;
        let mut services = IoServices::new(Host::default());
        let wide = |value: &str| value.encode_utf16().chain([0])
            .flat_map(u16::to_le_bytes).collect::<Vec<_>>();
        let call = |image: &mut GuestImage, services: &mut IoServices<Host>, name, unique, out| {
            assert_eq!(win32_call_with_services(image, "kernel32.dll", name,
                &[directory, prefix, unique, out], services), ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };
        let verify = |image: &mut GuestImage, expected: &[u8]| {
            let mut bytes = vec![0; expected.len()];
            assert_eq!(image.memory.read_virt(output, &mut bytes), expected.len());
            assert_eq!(bytes, expected);
        };
        assert!(image.memory.write_virt(directory, &wide("C:\\temp\\")));
        assert!(image.memory.write_virt(prefix, &wide("mozIgnored")));
        assert_eq!(call(&mut image, &mut services, "GetTempFileNameW", 0, 1), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);
        assert!(services.host.attempts.is_empty());
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[1234]);
        assert_eq!(call(&mut image, &mut services, "GetTempFileNameW", 0, output), 1);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1234);
        verify(&mut image, &wide("C:\\temp\\moz1.TMP"));
        assert_eq!(services.host.attempts, ["C:\\temp\\mozFFFF.TMP", "C:\\temp\\moz1.TMP"]);
        assert_eq!(services.host.closed, [23]);
        assert!(image.memory.write_virt(directory, b"C:\\missing\0"));
        assert!(image.memory.write_virt(prefix, b"caf\xe9\0"));
        assert_eq!(call(&mut image, &mut services, "GetTempFileNameA", 0x1_003b, output), 0x1_003b);
        verify(&mut image, b"C:\\missing\\caf3B.TMP\0");
        assert_eq!(services.host.attempts.len(), 2);
        assert_eq!(call(&mut image, &mut services, "GetTempFileNameA", 0, output), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 3);
        verify(&mut image, b"C:\\missing\\caf3B.TMP\0");
        assert_eq!(services.host.closed, [23]);
        assert!(image.memory.write_virt(directory, &wide(&"x".repeat(247))));
        assert_eq!(call(&mut image, &mut services, "GetTempFileNameW", 1, output), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 111);
    }
}

#[test]
fn process_error_mode_replaces_flags_and_preserves_last_error_in_both_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetErrorMode", &[]), 0);
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[123]);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "SetErrorMode", &[0x8007]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetErrorMode", &[]), 0x8003);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 123);
        let mut other = win32_image(x64);
        assert_eq!(win32_value(&mut other, "kernel32.dll", "GetErrorMode", &[]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "SetErrorMode", &[0]), 0x8003);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetErrorMode", &[]), 0);
    }
}

#[test]
fn unhandled_exception_filter_replaces_process_local_callback_in_both_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let callback = image.image_base + 0x1000;
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x12345678]);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "SetUnhandledExceptionFilter", &[callback]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "SetUnhandledExceptionFilter", &[callback + 1]), callback);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "SetUnhandledExceptionFilter", &[0]), callback + 1);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "SetUnhandledExceptionFilter", &[0]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x12345678);
        win32_value(&mut image, "kernel32.dll", "SetUnhandledExceptionFilter", &[callback]);
        let mut other = win32_image(x64);
        assert_eq!(win32_value(&mut other, "kernel32.dll", "SetUnhandledExceptionFilter", &[callback]), 0);
    }
}

#[test]
fn process_times_copies_native_snapshot_and_preserves_outputs_on_native_failure() {
    struct Times { status: u32, calls: usize }
    impl GuestServices for Times {
        fn call(&mut self, abi: GuestAbi, service: Service, args: &[u64], memory: &mut dyn GuestMemory) -> ServiceResult {
            assert_eq!(service, Service::QueryInformationProcess);
            assert_eq!(args.len(), 5);
            assert_eq!(args[0], if abi == GuestAbi::X86_32 {u32::MAX as u64} else {u64::MAX});
            assert_eq!(args[1], 4);
            assert_eq!(args[3], 32);
            self.calls += 1;
            if self.status != 0 {return ServiceResult::Return(self.status)}
            let mut bytes = Vec::new();
            for value in [0x123456789abcdef0u64, 0, 123456, 789012] {bytes.extend_from_slice(&value.to_le_bytes());}
            assert!(memory.write_virt(args[2], &bytes));
            ServiceResult::Return(0)
        }
    }
    for x64 in [false, true] {
        for status in [0u32, 0xc0000008, 0xc0000022, 0xc0000002] {
            let mut image = win32_image(x64);
            let base = image.thread.context.reg(X86Reg::Rsp) - 0x100;
            assert!(image.memory.write_virt(base, &[0xa5; 32]));
            win32_value(&mut image,"kernel32.dll","SetLastError",&[0x12345678]);
            let mut services = Times {status, calls: 0};
            assert_eq!(win32_call_with_services(&mut image,"kernel32.dll","GetProcessTimes",&[if x64{u64::MAX}else{u32::MAX as u64},base,base+8,base+16,base+24],&mut services), ImageRunResult::Yielded);
            assert_eq!(services.calls, 1);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), if status==0{1}else{0});
            let mut output = [0;32];assert_eq!(image.memory.read_virt(base,&mut output),32);
            if status==0 {
                for (index,value) in [0x123456789abcdef0u64,0,123456,789012].iter().enumerate(){assert_eq!(&output[index*8..index*8+8],&value.to_le_bytes());}
            } else {assert_eq!(output,[0xa5;32]);}
            assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),match status{0=>0x12345678,0xc0000008=>6,0xc0000022=>5,_=>120});
        }
    }
}

#[test]
fn system_directories_report_utf16_lengths_and_leave_small_buffers_untouched() {
    for x64 in [false,true] {
        for (name,path) in [("GetSystemDirectoryW",r"C:\Windows\System32"),("GetWindowsDirectoryW",r"C:\Windows")] {
            let mut image=win32_image(x64);let base=image.thread.context.reg(X86Reg::Rsp)-0x100;
            let expected: Vec<u8>=path.encode_utf16().chain(core::iter::once(0)).flat_map(u16::to_le_bytes).collect();
            let count=(expected.len()/2)as u64;
            assert!(image.memory.write_virt(base,&[0xa5;64]));
            win32_value(&mut image,"kernel32.dll","SetLastError",&[0x12345678]);
            assert_eq!(win32_value(&mut image,"kernel32.dll",name,&[0,0]),count);
            assert_eq!(win32_value(&mut image,"kernel32.dll",name,&[base,count-1]),count);
            let mut before=[0;64];assert_eq!(image.memory.read_virt(base,&mut before),64);assert_eq!(before,[0xa5;64]);
            assert_eq!(win32_value(&mut image,"kernel32.dll",name,&[base,count]),count-1);
            let mut output=[0;64];assert_eq!(image.memory.read_virt(base,&mut output),64);assert_eq!(&output[..expected.len()],&expected);assert!(output[expected.len()..].iter().all(|b|*b==0xa5));
            assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),0x12345678);
        }
    }
}

#[test]
fn empty_dll_directory_keeps_the_loader_search_excluding_current_directory() {
    for x64 in [false,true] {
        let mut image=win32_image(x64);let base=image.thread.context.reg(X86Reg::Rsp)-0x100;
        assert!(image.memory.write_virt(base,&[0,0]));
        win32_value(&mut image,"kernel32.dll","SetLastError",&[0x12345678]);
        assert_eq!(win32_value(&mut image,"kernel32.dll","SetDllDirectoryW",&[base]),1);
        assert_eq!(win32_value(&mut image,"kernel32.dll","SetDllDirectoryW",&[base]),1);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),0x12345678);
        assert!(image.memory.write_virt(base,&[b'C',0,b':',0,b'\\',0,0,0]));
        assert!(matches!(win32_call(&mut image,"kernel32.dll","SetDllDirectoryW",&[base]),ImageRunResult::Fault(StopReason::UnsupportedApi{..})));
    }
}

#[test]
fn process_times_invalid_final_output_does_not_partially_publish_snapshot() {
    struct Snapshot;
    impl GuestServices for Snapshot {
        fn call(&mut self,_:GuestAbi,service:Service,args:&[u64],memory:&mut dyn GuestMemory)->ServiceResult {
            assert_eq!(service,Service::QueryInformationProcess);
            assert!(memory.write_virt(args[2],&[0x12;32]));
            ServiceResult::Return(0)
        }
    }
    for x64 in [false,true] {
        let mut image=win32_image(x64);let base=image.thread.context.reg(X86Reg::Rsp)-0x100;
        assert!(image.memory.write_virt(base,&[0xa5;32]));
        assert!(matches!(win32_call_with_services(&mut image,"kernel32.dll","GetProcessTimes",&[if x64{u64::MAX}else{u32::MAX as u64},base,base+8,base+16,0xdead0000],&mut Snapshot),ImageRunResult::Fault(StopReason::DataFault{..})));
        let mut output=[0;32];assert_eq!(image.memory.read_virt(base,&mut output),32);assert_eq!(output,[0xa5;32]);
    }
}

#[test]
fn sp1_rtl_get_version_preserves_unused_bytes_in_both_guest_abis() {
    let observations = std::env::var_os("NT61_TEST_SP1_NTDLL_VERSION")
        .map(|path| std::fs::read_to_string(path).unwrap());
    for (x64, directory, csd_offset, width) in [(true, "System32", 0x2f0, 8), (false, "SysWOW64", 0x1f4, 4)] {
        let mut count = 0;
        for line in observations.as_deref().unwrap_or("").lines() {
            let fields = line.split('\t').collect::<Vec<_>>();
            let [machine, label, size, status, contents] = fields.as_slice() else { panic!("bad row: {line}"); };
            if *machine != directory { continue; }
            let mut image = win32_image(x64);
            let stack = image.thread.context.reg(X86Reg::Rsp);
            let output = stack - 0x801;
            let text = stack - 0x600;
            let csd_pointer = image.peb + csd_offset;
            match *label {
                "default" => {}
                "absent" => assert!(image.memory.write_virt(csd_pointer, &[0; 8][..width])),
                "empty" | "long" => {
                    let mut data = Vec::new();
                    if *label == "long" {
                        data.extend_from_slice(&[b'X', 0].repeat(128));
                    }
                    data.extend_from_slice(&[0, 0]);
                    assert!(image.memory.write_virt(text, &data));
                    assert!(image.memory.write_virt(csd_pointer, &text.to_le_bytes()[..width]));
                }
                _ => panic!("unknown service pack fixture label: {label}"),
            }
            let mut actual = [0xa5; 288];
            actual[..4].copy_from_slice(&size.parse::<u32>().unwrap().to_le_bytes());
            assert!(image.memory.write_virt(output, &actual));
            win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x12345678]);
            assert_eq!(win32_value(&mut image, "ntdll.dll", "RtlGetVersion", &[output]), status.parse::<u64>().unwrap());
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x12345678);
            let expected = (0..contents.len()).step_by(2)
                .map(|index| u8::from_str_radix(&contents[index..index + 2], 16).unwrap()).collect::<Vec<_>>();
            assert_eq!(image.memory.read_virt(output, &mut actual), actual.len());
            assert_eq!(actual.as_slice(), expected, "{machine}/{label}/{size}");
            count += 1;
        }
        if observations.is_some() { assert_eq!(count, 24); }
        let mut image = win32_image(x64);
        let output = image.thread.context.reg(X86Reg::Rsp) - 0x800;
        assert!(image.memory.write_virt(output, &284u32.to_le_bytes()));
        assert_eq!(win32_value(&mut image, "ntdll.dll", "RtlGetVersion", &[output]), 0);
        let mut identity = [0; 16];
        assert_eq!(image.memory.read_virt(output + 4, &mut identity), identity.len());
        assert_eq!(identity, [6, 0, 0, 0, 1, 0, 0, 0, 0xb1, 0x1d, 0, 0, 2, 0, 0, 0]);
        assert!(matches!(win32_call(&mut image, "ntdll.dll", "RtlGetVersion", &[0]),
            ImageRunResult::Fault(StopReason::DataFault { .. })));
    }
}

#[test]
fn get_version_ex_populates_win7_sp1_identity_and_respects_struct_size() {
    for x64 in [false,true] {
        for wide in [false,true] {
            let name=if wide{"GetVersionExW"}else{"GetVersionExA"};
            let unit=if wide{2}else{1};let basic=20+128*unit;
            for extended in [false,true] {
                let size=basic+if extended{8}else{0};
                let mut image=win32_image(x64);let base=image.thread.context.reg(X86Reg::Rsp)-0x800;
                assert!(image.memory.write_virt(base,&vec![0xa5;size+8]));
                assert!(image.memory.write_virt(base,&(size as u32).to_le_bytes()));
                win32_value(&mut image,"kernel32.dll","SetLastError",&[0x12345678]);
                assert_eq!(win32_value(&mut image,"kernel32.dll",name,&[base]),1);
                let mut data=vec![0;size+8];assert_eq!(image.memory.read_virt(base,&mut data),data.len());
                for (offset,value) in [(0,size as u32),(4,6),(8,1),(12,7601),(16,2)] {assert_eq!(&data[offset..offset+4],&value.to_le_bytes());}
                let expected:Vec<u8>=if wide{"Service Pack 1".encode_utf16().chain(core::iter::once(0)).flat_map(u16::to_le_bytes).collect()}else{b"Service Pack 1\0".to_vec()};
                assert_eq!(&data[20..20+expected.len()],&expected);
                if extended{assert_eq!(&data[basic..size],&[1,0,0,0,0,1,1,0]);}
                assert_eq!(&data[size..],&[0xa5;8]);
                assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),0x12345678);
            }
            let mut image=win32_image(x64);let base=image.thread.context.reg(X86Reg::Rsp)-0x800;
            assert!(image.memory.write_virt(base,&[0xa5;512]));
            assert!(image.memory.write_virt(base,&((basic-1)as u32).to_le_bytes()));
            assert_eq!(win32_value(&mut image,"kernel32.dll",name,&[base]),0);
            assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),87);
            let mut tail=[0;508];assert_eq!(image.memory.read_virt(base+4,&mut tail),508);assert_eq!(tail,[0xa5;508]);
        }
    }
}

#[test]
fn system_time_adjustment_copies_host_clock_discipline_and_preserves_failed_outputs() {
    struct Clock {available:bool}
    impl arch::common::btl::io::IoHost for Clock {
        fn time_adjustment(&mut self)->Result<TimeAdjustment,u32>{
            if self.available{Ok(TimeAdjustment{adjustment:9998,increment:10000,disabled:false})}
            else{Err(STATUS_NOT_IMPLEMENTED)}
        }
        fn open_read(&mut self,_:&str)->Result<(),u32>{panic!("not a file call")}
        fn read_at(&mut self,_:&str,_:u64,_:usize)->Result<Vec<u8>,u32>{panic!("not a file call")}
        fn console_write(&mut self,_:&[u8])->Result<(),u32>{panic!("not a console call")}
    }
    for x64 in [false,true] {
        for available in [false,true] {
            let mut image=win32_image(x64);let base=image.thread.context.reg(X86Reg::Rsp)-0x100;
            assert!(image.memory.write_virt(base,&[0xa5;16]));
            win32_value(&mut image,"kernel32.dll","SetLastError",&[0x12345678]);
            assert_eq!(win32_call_with_services(&mut image,"kernel32.dll","GetSystemTimeAdjustment",&[base,base+4,base+8],&mut arch::common::btl::io::IoServices::new(Clock{available})),ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax),u64::from(available));
            let mut data=[0;16];assert_eq!(image.memory.read_virt(base,&mut data),16);
            if available {
                assert_eq!(&data[..4],&9998u32.to_le_bytes());assert_eq!(&data[4..8],&10000u32.to_le_bytes());assert_eq!(&data[8..12],&[0;4]);assert_eq!(&data[12..],&[0xa5;4]);
            } else {assert_eq!(data,[0xa5;16]);}
            assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),if available{0x12345678}else{120});
        }
        let mut image=win32_image(x64);let base=image.thread.context.reg(X86Reg::Rsp)-0x100;
        assert!(image.memory.write_virt(base,&[0xa5;8]));
        assert!(matches!(win32_call_with_services(&mut image,"kernel32.dll","GetSystemTimeAdjustment",&[base,base+4,0xdead0000],&mut arch::common::btl::io::IoServices::new(Clock{available:true})),ImageRunResult::Fault(StopReason::DataFault{..})));
        let mut data=[0;8];assert_eq!(image.memory.read_virt(base,&mut data),8);assert_eq!(data,[0xa5;8]);
    }
}

#[test]
fn event_source_exports_have_win7_ordinals_and_checked_unavailable_backend() {
    for (name, _ordinal, words) in [("RegisterEventSourceW",1644,2), ("RegisterEventSourceA",1643,2),
        ("DeregisterEventSource",1221,1),("ReportEventW",1656,9),("ReportEventA",1655,9)] {
        let api = win32_catalog::find("advapi32.dll",name).expect("Firefox delay import must resolve");
        assert_eq!(api.x86_arguments,words);
    }
    for x64 in [false,true] {
        let mut image=win32_image(x64);
        let source=image.thread.context.reg(X86Reg::Rsp)-0x800;
        let bytes:Vec<u8>="Firefox\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(image.memory.write_virt(source,&bytes));
        assert_eq!(win32_value(&mut image,"advapi32.dll","RegisterEventSourceW",&[0,source]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),120);
        assert_eq!(win32_value(&mut image,"advapi32.dll","DeregisterEventSource",&[0x1234]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),6);
    }
}

#[test]
fn report_event_captures_full_identity_sid_strings_and_data_in_both_abis() {
    use arch::common::btl::{io::{IoHost,IoServices},nt61::ApplicationEvent};
    struct LogHost { events: Vec<ApplicationEvent>, failure: Option<u32> }
    impl IoHost for LogHost {
        fn application_log_available(&mut self)->bool { true }
        fn report_application_event(&mut self,event:ApplicationEvent)->Result<(),u32> {
            if let Some(code)=self.failure {return Err(code);}
            self.events.push(event);Ok(())
        }
        fn open_read(&mut self,_:&str)->Result<(),u32>{Err(0xc0000002)}
        fn read_at(&mut self,_:&str,_:u64,_:usize)->Result<Vec<u8>,u32>{Err(0xc0000002)}
        fn console_write(&mut self,_:&[u8])->Result<(),u32>{Err(0xc0000002)}
    }
    for x64 in [false,true] {
        let mut image=win32_image(x64);
        image.thread.context.set_reg(X86Reg::Rsp, image.thread.context.reg(X86Reg::Rsp)-0x100);
        let p=image.thread.context.reg(X86Reg::Rsp)-0x2000;
        let mut services=IoServices::new(LogHost{events:Vec::new(),failure:None});
        let source:Vec<u16>="Firefox😀".encode_utf16().collect();
        assert!(image.memory.write_virt(p,&source.iter().copied().chain(core::iter::once(0)).flat_map(u16::to_le_bytes).collect::<Vec<_>>()));
        let call=|image:&mut GuestImage,services:&mut IoServices<LogHost>,name:&str,args:&[u64]| {
            assert_eq!(win32_call_with_services(image,"advapi32.dll",name,args,services),ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };
        win32_value(&mut image,"kernel32.dll","SetLastError",&[0x1234]);
        let handle=call(&mut image,&mut services,"RegisterEventSourceW",&[0,p]);
        assert_ne!(handle,0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),0x1234);
        let sid=[1,1,0,0,0,0,0,5,18,0,0,0];
        assert!(image.memory.write_virt(p+0x200,&sid));
        let strings=vec![vec![0x4e2d,0xd83d,0xde00],vec![0xd800]];
        let width=if x64 {8} else {4};
        for (i,text) in strings.iter().enumerate() {
            let address=p+0x400+i as u64*0x100;
            let bytes:Vec<u8>=text.iter().copied().chain(core::iter::once(0)).flat_map(u16::to_le_bytes).collect();
            assert!(image.memory.write_virt(address,&bytes));
            assert!(image.memory.write_virt(p+0x300+i as u64*width,&address.to_le_bytes()[..width as usize]));
        }
        assert!(image.memory.write_virt(p+0x600,&[0,0xff,0x80,0x42]));
        let mut args=[handle,0xffff_0004,0xabcd_5678,0xf1234567,p+0x200,0xffff_0002,4,p+0x300,p+0x600];
        assert_eq!(call(&mut image,&mut services,"ReportEventW",&args),1);
        assert_eq!(services.host.events,vec![ApplicationEvent {source:source.clone(),event_type:4,category:0x5678,event_id:0xf1234567,sid:sid.to_vec(),strings,data:vec![0,0xff,0x80,0x42]}]);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),0x1234);
        // Invalid nested guest pointers must not reach the log backend.
        args[7]=1;
        assert_eq!(call(&mut image,&mut services,"ReportEventW",&args),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),998);
        assert_eq!(services.host.events.len(),1);
        args[7]=p+0x300;
        services.host.failure=Some(1502);
        assert_eq!(call(&mut image,&mut services,"ReportEventW",&args),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),1502);
        assert_eq!(services.host.events.len(),1);
        services.host.failure=None;
        // CP1252 bytes in the A variant are converted before leaving guest memory.
        assert!(image.memory.write_virt(p,b"Firefox\x80\0"));
        let ansi=call(&mut image,&mut services,"RegisterEventSourceA",&[0,p]);
        assert_ne!(ansi,handle);
        assert!(image.memory.write_virt(p+0x400,b"\x80\xe9\0"));
        args=[ansi,2,0,0x80000000,0,1,0,p+0x300,0];
        assert_eq!(call(&mut image,&mut services,"ReportEventA",&args),1);
        assert_eq!(services.host.events[1].strings,vec![vec![0x20ac,0xe9]]);
        assert_eq!(services.host.events[1].source,"Firefox€".encode_utf16().collect::<Vec<_>>());
        // Server names require real RPC; rejection cannot allocate a source.
        assert_eq!(call(&mut image,&mut services,"RegisterEventSourceA",&[p,p]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),1722);
        assert_eq!(call(&mut image,&mut services,"DeregisterEventSource",&[handle]),1);
        assert_eq!(call(&mut image,&mut services,"DeregisterEventSource",&[handle]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),6);
        args[0]=handle;
        assert_eq!(call(&mut image,&mut services,"ReportEventW",&args),0);
        assert_eq!(services.host.events.len(),2);
        let mut other=win32_image(x64);
        assert_eq!(call(&mut other,&mut services,"DeregisterEventSource",&[ansi]),0);
        assert_eq!(win32_value(&mut other,"kernel32.dll","GetLastError",&[]),6);
    }
}

#[test]
fn get_file_attributes_queries_the_mounted_wow64_view_in_both_abis() {
    use arch::common::btl::io::{IoHost, IoServices};

    #[derive(Default)]
    struct Volume(Vec<String>);
    impl IoHost for Volume {
        fn file_attributes(&mut self, path: &str) -> Result<u32, u32> {
            self.0.push(path.into());
            match path.rsplit('\\').next() {
                Some("Temp") => Ok(0x10),
                Some("setup.exe") => Ok(0x21),
                Some("denied") => Err(0xc0000022),
                _ => Err(0xc0000034),
            }
        }
        fn open_read(&mut self, _: &str) -> Result<(), u32> { unreachable!() }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
    }

    for x64 in [false, true] {
        let mut image = win32_image(x64);
        image.set_process_parameters("C:\\tests\\installer.exe", "installer.exe", "C:\\tests").unwrap();
        let address = image.thread.context.reg(X86Reg::Rsp) - 0x800;
        let mut services = IoServices::new(Volume::default());
        let kernel = "kernel32.dll";
        for (path, result, error) in [
            ("C:\\Windows\\System32\\Temp", 0x10, 123),
            ("setup.exe", 0x21, 123),
            ("missing", u32::MAX, 2),
            ("denied", u32::MAX, 5),
        ] {
            let name: Vec<_> = path.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
            assert!(image.memory.write_virt(address, &name));
            win32_value(&mut image, kernel, "SetLastError", &[123]);
            assert_eq!(win32_call_with_services(&mut image, kernel, "GetFileAttributesW", &[address], &mut services), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), u64::from(result));
            assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), error);
        }
        assert_eq!(services.host.0, [
            if x64 { "C:\\Windows\\System32\\Temp" } else { "C:\\Windows\\SysWOW64\\Temp" },
            "C:\\tests\\setup.exe", "C:\\tests\\missing", "C:\\tests\\denied",
        ]);
    }
}

#[test]
fn delete_file_dispatches_cp1252_and_unicode_through_the_guest_volume_view() {
    use arch::common::btl::io::{IoHost, IoServices};

    #[derive(Default)]
    struct Volume(Vec<String>);
    impl IoHost for Volume {
        fn delete_file(&mut self, path: &str) -> Result<(), u32> {
            self.0.push(path.into());
            match path.rsplit('\\').next() {
                Some("café.txt") => Ok(()),
                Some("open.txt") => Err(0xc0000043),
                _ => Err(0xc0000034),
            }
        }
        fn open_read(&mut self, _: &str) -> Result<(), u32> { unreachable!() }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
    }

    for x64 in [false, true] {
        let kernel = "kernel32.dll";
        let mut image = win32_image(x64);
        image.set_process_parameters("C:\\tests\\setup.exe", "setup.exe", "C:\\tests").unwrap();
        let address = image.thread.context.reg(X86Reg::Rsp) - 0x800;
        let mut services = IoServices::new(Volume::default());
        let cases = [
            ("DeleteFileA", b"C:\\Windows\\System32\\caf\xe9.txt\0".to_vec(), 1, 123),
            ("DeleteFileW", "open.txt".encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect(), 0, 32),
            ("DeleteFileA", b"missing.txt\0".to_vec(), 0, 2),
            ("DeleteFileA", b"file.txt:alternate\0".to_vec(), 0, 123),
        ];
        for (api, name, result, error) in cases {
            assert!(image.memory.write_virt(address, &name));
            win32_value(&mut image, kernel, "SetLastError", &[123]);
            assert_eq!(win32_call_with_services(&mut image, kernel, api, &[address], &mut services), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), result);
            assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), error);
        }
        assert_eq!(services.host.0, [
            if x64 { "C:\\Windows\\System32\\café.txt" } else { "C:\\Windows\\SysWOW64\\café.txt" },
            "C:\\tests\\open.txt", "C:\\tests\\missing.txt",
        ]);
    }
}

#[test]
fn create_file_forwards_delete_access_and_open_reparse_point_for_directories() {
    use arch::common::btl::io::{IoHost, IoServices, OpenedFile};

    #[derive(Default)]
    struct Volume(bool);

    impl IoHost for Volume {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { unreachable!() }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }

        fn open_file_with_access(&mut self, path: &str, disposition: u32, options: u32,
            desired: u32, share: u32) -> Result<OpenedFile, u32> {
            assert_eq!(path.trim_end_matches('\\'), r"C:\tests\CR_new.tmp");
            assert_eq!((disposition, options, desired, share), (1, 0x0020_4020, 0x10000, 7));
            if self.0 {
                return Err(0xc000_0022);
            }
            Ok(OpenedFile { information: 1, directory: true, identity: None, granted: desired, share: None })
        }
    }

    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let address = image.thread.context.reg(X86Reg::Rsp) - 0x800;
        let mut services = IoServices::new(Volume::default());
        let path = "C:\\tests\\CR_new.tmp\\\0";
        let wide: Vec<_> = path.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let invalid = if x64 { u64::MAX } else { u64::from(u32::MAX) };
        for (api, name) in [("CreateFileA", path.as_bytes()), ("CreateFileW", wide.as_slice())] {
            assert!(image.memory.write_virt(address, name));
            let args = [address, 0x10000, 7, 0, 3, 0x0220_0000, 0];
            services.host.0 = false;
            let handle = win32_io_value(&mut image, &mut services, api, &args);
            assert_ne!(handle, invalid);
            assert_eq!(win32_io_value(&mut image, &mut services, "CloseHandle", &[handle]), 1);

            services.host.0 = true;
            assert_eq!(win32_io_value(&mut image, &mut services, api, &args), invalid);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 5);
        }
    }
}

#[test]
fn current_directory_changes_only_after_opening_a_directory_and_resolves_relative_paths() {
    use arch::common::btl::io::{IoHost, IoServices, OpenedFile};

    #[derive(Default)]
    struct Volume(Vec<String>);
    impl IoHost for Volume {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { unreachable!() }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
        fn open_file_with_access(&mut self, path: &str, disposition: u32, options: u32,
            desired: u32, share: u32) -> Result<OpenedFile, u32> {
            assert_eq!((disposition, options, desired, share), (1, 0x21, 0x0010_0020, 3));
            self.0.push(path.into());
            match path {
                r"C:\tests\new" | "C:\\tests\\café" | "C:\\" => Ok(OpenedFile {
                    information: 1, directory: true, identity: None, granted: desired, share: None,
                }),
                r"C:\tests\new\file" => Err(0xc000_0103),
                r"C:\tests\new\denied" => Err(0xc000_0022),
                _ => Err(0xc000_0034),
            }
        }
    }

    let utf16 = |value: &str| value.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<_>>();
    for x64 in [false, true] {
        let kernel = "kernel32.dll";
        let mut image = win32_image(x64);
        image.set_process_parameters(r"C:\tests\setup.exe", "setup.exe", r"C:\tests\old").unwrap();
        let source = image.thread.context.reg(X86Reg::Rsp) - 0x800;
        let output = source + 0x200;
        let mut services = IoServices::new(Volume::default());
        let mut call = |image: &mut GuestImage, name, args: &[u64]| {
            assert_eq!(win32_call_with_services(image, kernel, name, args, &mut services), ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };
        for (path, result, error) in [(r"..\new", 1, 123), ("file", 0, 267), ("missing", 0, 3), ("denied", 0, 5)] {
            assert!(image.memory.write_virt(source, &utf16(path)));
            win32_value(&mut image, kernel, "SetLastError", &[123]);
            assert_eq!(call(&mut image, "SetCurrentDirectoryW", &[source]), result);
            assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), error);
        }
        let directory = utf16(r"C:\tests\new");
        assert!(image.memory.write_virt(output, &[0xa5; 40]));
        assert_eq!(call(&mut image, "GetCurrentDirectoryW", &[1, output]), (directory.len() / 2) as u64);
        assert_eq!(memory_read(&mut image, output, 40), [0xa5; 40]);
        assert_eq!(call(&mut image, "GetCurrentDirectoryW", &[20, output]), (directory.len() / 2 - 1) as u64);
        assert_eq!(memory_read(&mut image, output, directory.len()), directory);
        assert!(image.memory.write_virt(source, &utf16("child")));
        assert_eq!(win32_value(&mut image, kernel, "GetFullPathNameW", &[source, 32, output, 0]), 18);
        let child = utf16(r"C:\tests\new\child");
        assert_eq!(memory_read(&mut image, output, child.len()), child);
        assert!(image.memory.write_virt(source, b"..\\caf\xe9\0"));
        assert_eq!(call(&mut image, "SetCurrentDirectoryA", &[source]), 1);
        let ansi = b"C:\\tests\\caf\xe9\0";
        assert_eq!(call(&mut image, "GetCurrentDirectoryA", &[0, 0]), ansi.len() as u64);
        assert_eq!(call(&mut image, "GetCurrentDirectoryA", &[20, output]), ansi.len() as u64 - 1);
        assert_eq!(memory_read(&mut image, output, ansi.len()), ansi);

        assert!(image.memory.write_virt(source, &utf16("\\")));
        assert_eq!(call(&mut image, "SetCurrentDirectoryW", &[source]), 1);
        let root = utf16("C:\\");
        assert_eq!(call(&mut image, "GetCurrentDirectoryW", &[4, output]), 3);
        assert_eq!(memory_read(&mut image, output, root.len()), root);
        assert_eq!(services.host.0, [
            r"C:\tests\new", r"C:\tests\new\file", r"C:\tests\new\missing", r"C:\tests\new\denied",
            "C:\\tests\\café", "C:\\",
        ]);
    }
}

#[test]
fn full_path_name_uses_guest_cwd_and_returns_abi_sized_file_part() {
    for x64 in [false, true] {
        let kernel = "kernel32.dll";
        let mut image = win32_image(x64);
        image.set_process_parameters("C:\\tests\\setup.exe", "setup.exe", "C:\\tests\\folder").unwrap();
        let source = image.thread.context.reg(X86Reg::Rsp) - 0x800;
        let output = source + 0x200;
        let file_part = source + 0x400;
        let pointer_width = if x64 { 8 } else { 4 };
        assert!(image.memory.write_virt(source, b"C:../caf\xe9.dll\0"));
        assert!(image.memory.write_virt(output, &[0x77; 32]));
        assert!(image.memory.write_virt(file_part, &[0x77; 9]));
        let ansi = b"C:\\tests\\caf\xe9.dll\0";
        assert_eq!(win32_value(&mut image, kernel, "GetFullPathNameA", &[source, 0, 0, 0]), ansi.len() as u64);
        assert_eq!(win32_value(&mut image, kernel, "GetFullPathNameA", &[source, 1, output, file_part]), ansi.len() as u64);
        assert_eq!(memory_read(&mut image, output, 32), [0x77; 32]);
        assert_eq!(memory_read(&mut image, file_part, 9), [0x77; 9]);
        assert_eq!(win32_value(&mut image, kernel, "GetFullPathNameA", &[source, 32, output, 1]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 998);
        assert_eq!(memory_read(&mut image, output, 32), [0x77; 32]);
        assert_eq!(win32_value(&mut image, kernel, "GetFullPathNameA", &[source, ansi.len() as u64, output, file_part]), ansi.len() as u64 - 1);
        assert_eq!(memory_read(&mut image, output, ansi.len()), ansi);
        assert_eq!(memory_read(&mut image, file_part, pointer_width), (output + 9).to_le_bytes()[..pointer_width]);
        assert_eq!(memory_read(&mut image, file_part + pointer_width as u64, 1), [0x77]);

        let utf16 = |value: &str| value.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<_>>();
        assert!(image.memory.write_virt(source, &utf16("\\资料\\.\\档案")));
        let wide = utf16("C:\\资料\\档案");
        assert_eq!(win32_value(&mut image, kernel, "GetFullPathNameW", &[source, (wide.len() / 2) as u64, output, file_part]), (wide.len() / 2 - 1) as u64);
        assert_eq!(memory_read(&mut image, output, wide.len()), wide);
        assert_eq!(memory_read(&mut image, file_part, pointer_width), (output + 12).to_le_bytes()[..pointer_width]);
        assert!(image.memory.write_virt(source, &utf16("D:\\folder\\")));
        assert_eq!(win32_value(&mut image, kernel, "GetFullPathNameW", &[source, 32, output, file_part]), 10);
        assert_eq!(memory_read(&mut image, file_part, pointer_width), vec![0; pointer_width]);
    }
}

#[test]
fn file_attributes_ex_uses_volume_metadata_without_clobbering_failed_outputs() {
    use arch::common::btl::{io::{IoHost, IoServices}, nt61::FileBasicInformation};

    #[derive(Default)]
    struct Volume(Vec<String>);
    impl IoHost for Volume {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { unreachable!() }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
        fn file_basic_information(&mut self, path: &str) -> Result<FileBasicInformation, u32> {
            self.0.push(path.into());
            if path.ends_with("missing") { return Err(0xc0000034); }
            Ok(FileBasicInformation {
                attributes: 0x21,
                times: [0x104030201, 0x208070605, 0x30c0b0a09],
                size: 0x89ab_cdef_7654_3210,
            })
        }
    }

    for x64 in [false, true] {
        let kernel = "kernel32.dll";
        let mut image = win32_image(x64);
        image.set_process_parameters("C:\\tests\\setup.exe", "setup.exe", "C:\\tests").unwrap();
        let name = image.thread.context.reg(X86Reg::Rsp) - 0x800;
        let output = name + 0x200;
        let mut services = IoServices::new(Volume::default());
        let wide: Vec<_> = "资料.bin\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let expected: Vec<_> = [0x21u32, 0x0403_0201, 1, 0x0807_0605, 2, 0x0c0b_0a09, 3,
            0x89ab_cdef, 0x7654_3210].into_iter().flat_map(u32::to_le_bytes).collect();
        for (api, path) in [("GetFileAttributesExA", &b"C:\\Windows\\System32\\caf\xe9.bin\0"[..]),
            ("GetFileAttributesExW", wide.as_slice())] {
            assert!(image.memory.write_virt(name, path));
            assert!(image.memory.write_virt(output, &[0xa5; 37]));
            assert_eq!(win32_call_with_services(&mut image, kernel, api, &[name, 0, output], &mut services), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), 1);
            assert_eq!(memory_read(&mut image, output, 36), expected);
            assert_eq!(memory_read(&mut image, output + 36, 1), [0xa5]);
        }
        assert!(image.memory.write_virt(name, b"missing\0"));
        assert!(image.memory.write_virt(output, &[0xa5; 37]));
        for (level, address, error) in [(1, output, 87), (0, 1, 998), (0, output, 2)] {
            assert_eq!(win32_call_with_services(&mut image, kernel, "GetFileAttributesExA", &[name, level, address], &mut services), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), 0);
            assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), error);
            assert_eq!(memory_read(&mut image, output, 37), [0xa5; 37]);
        }
        assert_eq!(services.host.0, [
            if x64 { "C:\\Windows\\System32\\café.bin" } else { "C:\\Windows\\SysWOW64\\café.bin" },
            "C:\\tests\\资料.bin", "C:\\tests\\missing",
        ]);
    }
}

#[test]
fn path_names_preserve_buffer_and_wow64_view_in_both_abis() {
    use arch::common::btl::io::{IoHost, IoServices};
    #[derive(Default)]
    struct Host(Vec<String>);
    impl IoHost for Host {
        fn path_name(&mut self, path: &str, short: bool) -> Result<String, u32> {
            self.0.push(path.into());
            if path.ends_with("Missing.exe") { return Err(0xc0000034); }
            Ok(if short {
                path.replace("Long Directory", "LONGDI~1")
            } else {
                path.replace("LONGDI~1", "Long Directory")
            })
        }
        fn open_read(&mut self, _: &str) -> Result<(), u32> { unreachable!() }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
    }
    const KERNEL: &str = "kernel32.dll";
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        image.set_process_parameters(r"C:\tests\setup.exe", "setup.exe", r"C:\tests").unwrap();
        let input = win32_value(&mut image, KERNEL, "VirtualAlloc", &[0, 4096, 0x3000, 4]);
        let output = input + 1024;
        let mut services = IoServices::new(Host::default());
        let encode = |s: &str| -> Vec<u8> { s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() };
        let mut call = |image: &mut GuestImage, name, output, capacity| {
            assert_eq!(win32_call_with_services(image, KERNEL, name,
                &[input, output, capacity], &mut services), ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };
        for (name, requested, expected) in [
            ("GetShortPathNameW", r"C:\Windows\System32\Long Directory\Readme.txt", r"C:\Windows\System32\LONGDI~1\Readme.txt"),
            ("GetShortPathNameW", r"C:\Windows\Sysnative\Long Directory\Readme.txt", r"C:\Windows\Sysnative\LONGDI~1\Readme.txt"),
            ("GetShortPathNameW", r"Long Directory\Readme.txt", r"LONGDI~1\Readme.txt"),
            ("GetLongPathNameW", r"C:\Windows\System32\LONGDI~1\Readme.txt", r"C:\Windows\System32\Long Directory\Readme.txt"),
            ("GetLongPathNameW", r"LONGDI~1\Readme.txt", r"Long Directory\Readme.txt"),
        ] {
            let expected = encode(expected);
            let required = (expected.len() / 2) as u64;
            assert!(image.memory.write_virt(input, &encode(requested)));
            assert!(image.memory.write_virt(output, &[0xa5; 128]));
            win32_value(&mut image, KERNEL, "SetLastError", &[123]);
            assert_eq!(call(&mut image, name, 0, 0), required);
            assert_eq!(call(&mut image, name, output, required - 1), required);
            let mut buffer = [0; 128];
            assert_eq!(image.memory.read_virt(output, &mut buffer), buffer.len());
            assert_eq!(buffer, [0xa5; 128]);
            assert_eq!(call(&mut image, name, output, required), required - 1);
            assert_eq!(image.memory.read_virt(output, &mut buffer), buffer.len());
            assert_eq!(&buffer[..expected.len()], expected);
            assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 123);
        }
        assert!(image.memory.write_virt(input, &encode("Missing.exe")));
        assert_eq!(call(&mut image, "GetLongPathNameW", output, 64), 0);
        assert_eq!(win32_value(&mut image, KERNEL, "GetLastError", &[]), 2);
        assert_eq!(services.host.0[0], if x64 {
            r"C:\Windows\System32\Long Directory\Readme.txt"
        } else {
            r"C:\Windows\SysWOW64\Long Directory\Readme.txt"
        });
        assert_eq!(services.host.0[3], if x64 {
            r"C:\Windows\Sysnative\Long Directory\Readme.txt"
        } else {
            r"C:\Windows\System32\Long Directory\Readme.txt"
        });
        assert_eq!(services.host.0[6], r"C:\tests\Long Directory\Readme.txt");
        assert_eq!(services.host.0[9], if x64 {
            r"C:\Windows\System32\LONGDI~1\Readme.txt"
        } else {
            r"C:\Windows\SysWOW64\LONGDI~1\Readme.txt"
        });
    }
}

#[test]
fn find_files_copies_mounted_metadata_and_owns_cursors_in_both_abis() {
    use arch::common::btl::{io::{IoHost,IoServices},nt61::DirectoryEntry};
    struct Host { paths: Vec<String>, fail: bool }
    impl IoHost for Host {
        fn directory_entries(&mut self,path:&str)->Result<Vec<DirectoryEntry>,u32> {
            self.paths.push(path.into());
            if self.fail { return Err(0xc0000022); }
            Ok([("Browser.EXE",0x20,0x123456789u64), ("README",0x20,7), ("cache",0x10,0)]
                .into_iter().map(|(name,attributes,size)|DirectoryEntry {
                    name:name.encode_utf16().collect(),attributes,size,
                    creation_time:0x1234567890,access_time:0x2234567890,write_time:0x3234567890,
                }).collect())
        }
        fn open_read(&mut self,_:&str)->Result<(),u32>{Err(0xc0000002)}
        fn read_at(&mut self,_:&str,_:u64,_:usize)->Result<Vec<u8>,u32>{Err(0xc0000002)}
        fn console_write(&mut self,_:&[u8])->Result<(),u32>{Err(0xc0000002)}
    }
    for x64 in [false,true] {
        let mut image=win32_image(x64);
        image.thread.context.set_reg(X86Reg::Rsp,image.thread.context.reg(X86Reg::Rsp)-0x100);
        image.set_process_parameters("C:\\tests\\installer.exe","installer.exe","C:\\tests").unwrap();
        let p=image.thread.context.reg(X86Reg::Rsp)-0x2000;
        let out=p+0x800;
        let invalid=if x64 {u64::MAX} else {u32::MAX as u64};
        let mut services=IoServices::new(Host{paths:Vec::new(),fail:false});
        let call=|image:&mut GuestImage,services:&mut IoServices<Host>,name:&str,args:&[u64]| {
            assert_eq!(win32_call_with_services(image,"kernel32.dll",name,args,services),ImageRunResult::Yielded,"{name}");
            image.thread.context.reg(X86Reg::Rax)
        };
        let path=|image:&mut GuestImage,name:&str| {
            let bytes:Vec<u8>=name.encode_utf16().chain(core::iter::once(0)).flat_map(u16::to_le_bytes).collect();
            assert!(image.memory.write_virt(p,&bytes));
        };
        path(&mut image,"C:\\Windows\\System32\\*.*");
        win32_value(&mut image,"kernel32.dll","SetLastError",&[0x1234]);
        let handle=call(&mut image,&mut services,"FindFirstFileW",&[p,out]);
        assert_ne!(handle,invalid);assert_ne!(handle,0);
        assert_eq!(services.host.paths,vec![if x64 {"C:\\Windows\\System32"} else {"C:\\Windows\\SysWOW64"}]);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),0x1234);
        let mut data=[0;592]; assert_eq!(image.memory.read_virt(out,&mut data),592);
        assert_eq!(&data[0..4],&0x20u32.to_le_bytes());
        assert_eq!(&data[4..12],&0x1234567890u64.to_le_bytes());
        assert_eq!(&data[12..20],&0x2234567890u64.to_le_bytes());
        assert_eq!(&data[20..28],&0x3234567890u64.to_le_bytes());
        assert_eq!(&data[28..32],&1u32.to_le_bytes());
        assert_eq!(&data[32..36],&0x23456789u32.to_le_bytes());
        assert_eq!(&data[44..68],&"Browser.EXE\0".encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>());
        assert!(data[564..].iter().all(|b|*b==0));
        // Bad output must not consume README.
        assert_eq!(call(&mut image,&mut services,"FindNextFileW",&[handle,1]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),998);
        assert_eq!(call(&mut image,&mut services,"FindNextFileW",&[handle,out]),1);
        let mut name=[0;14];assert_eq!(image.memory.read_virt(out+44,&mut name),14);
        assert_eq!(name.to_vec(),"README\0".encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>());
        assert_eq!(call(&mut image,&mut services,"FindNextFileW",&[handle,out]),1);
        assert_eq!(call(&mut image,&mut services,"FindNextFileW",&[handle,out]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),18);
        assert_eq!(call(&mut image,&mut services,"FindClose",&[handle]),1);
        assert_eq!(call(&mut image,&mut services,"FindClose",&[handle]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),6);
        path(&mut image,"*.exe");
        let exact=call(&mut image,&mut services,"FindFirstFileW",&[p,out]);
        assert_ne!(exact,invalid);
        assert_eq!(services.host.paths.last().unwrap(),"C:\\tests");
        assert_eq!(call(&mut image,&mut services,"FindNextFileW",&[exact,out]),0);
        assert_eq!(call(&mut image,&mut services,"FindClose",&[exact]),1);
        assert!(image.memory.write_virt(p, b"*\0"));
        assert!(image.memory.write_virt(out, &[0x5a; 328]));
        let ansi = call(&mut image, &mut services, "FindFirstFileA", &[p, out]);
        assert_ne!(ansi, invalid);
        assert_ne!(ansi, 0);
        let mut ansi_data = [0; 328];
        assert_eq!(image.memory.read_virt(out, &mut ansi_data), ansi_data.len());
        assert_eq!(&ansi_data[..44], &data[..44]);
        assert_eq!(&ansi_data[44..56], b"Browser.EXE\0");
        assert_eq!(&ansi_data[56..320], &[0; 264]);
        assert_eq!(&ansi_data[320..], &[0x5a; 8]);
        assert_eq!(call(&mut image, &mut services, "FindNextFileA", &[ansi, out]), 1);
        assert_eq!(image.memory.read_virt(out, &mut ansi_data), ansi_data.len());
        assert_eq!(&ansi_data[44..51], b"README\0");
        assert_eq!(&ansi_data[320..], &[0x5a; 8]);
        assert_eq!(call(&mut image, &mut services, "FindClose", &[ansi]), 1);
        path(&mut image,"C:\\tests\\missing");
        assert_eq!(call(&mut image,&mut services,"FindFirstFileW",&[p,out]),invalid);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),2);
        services.host.fail=true;
        assert_eq!(call(&mut image,&mut services,"FindFirstFileW",&[p,out]),invalid);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),5);
    }
}


#[test]
fn create_directory_reaches_volume_only_after_validation_in_both_abis() {
    use arch::common::btl::io::{IoHost, IoServices};
    #[derive(Default)]
    struct Host { paths: Vec<String>, existing: Vec<String> }
    impl IoHost for Host {
        fn create_directory(&mut self, path: &str) -> Result<(), u32> {
            self.paths.push(path.into());
            if path.ends_with("\\missing\\child") { return Err(0xc000003a); }
            if path.ends_with("\\read-only") { return Err(0xc00000a2); }
            if self.existing.iter().any(|p| p == path) { return Err(0xc0000035); }
            self.existing.push(path.into());
            Ok(())
        }
        fn open_read(&mut self, _: &str) -> Result<(), u32> { Err(0xc0000002) }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { Err(0xc0000002) }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { Err(0xc0000002) }
    }
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        image.thread.context.set_reg(X86Reg::Rsp, image.thread.context.reg(X86Reg::Rsp) - 0x100);
        image.set_process_parameters("C:\\tests\\installer.exe", "installer.exe", "C:\\tests").unwrap();
        let p = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let mut services = IoServices::new(Host::default());
        let path = |image: &mut GuestImage, name: &str| {
            assert!(image.memory.write_virt(p, &name.encode_utf16().chain(core::iter::once(0))
                .flat_map(u16::to_le_bytes).collect::<Vec<_>>()));
        };
        let call = |image: &mut GuestImage, services: &mut IoServices<Host>, pointer, security| {
            assert_eq!(win32_call_with_services(image, "kernel32.dll", "CreateDirectoryW", &[pointer, security], services), ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };
        path(&mut image, "C:\\Windows\\System32\\Firefox-temp");
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);
        assert_eq!(call(&mut image, &mut services, p, 0), 1);
        assert_eq!(services.host.paths, vec![if x64 {"C:\\Windows\\System32\\Firefox-temp"} else {"C:\\Windows\\SysWOW64\\Firefox-temp"}]);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x1234);
        path(&mut image, "C:\\Windows\\System32\\Firefox-temp\\");
        assert_eq!(call(&mut image, &mut services, p, 0), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 183);
        assert_eq!(call(&mut image, &mut services, 1, 0), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);
        assert_eq!(call(&mut image, &mut services, p, 1), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);
        assert_eq!(services.host.paths.len(), 2, "invalid calls cannot create a directory");
        path(&mut image, "cache");
        assert_eq!(call(&mut image, &mut services, p, 0), 1);
        assert_eq!(services.host.paths.last().unwrap(), "C:\\tests\\cache");
        path(&mut image, "C:\\tests\\missing\\child");
        assert_eq!(call(&mut image, &mut services, p, 0), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 3);
        path(&mut image, "C:\\tests\\read-only");
        assert_eq!(call(&mut image, &mut services, p, 0), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 19);
        for bad in ["", "C:\\tests\\*", "C:\\tests\\?", "C:\\tests\\.", "C:\\tests\\.."] {
            path(&mut image, bad);
            assert_eq!(call(&mut image, &mut services, p, 0), 0);
        }
        assert_eq!(services.host.paths.len(), 5, "malformed paths cannot reach the volume");
    }
}

#[test]
fn remove_directory_dispatches_checked_ansi_and_wide_paths_in_both_abis() {
    use arch::common::btl::io::{IoHost, IoServices};
    #[derive(Default)]
    struct Host { removals: Vec<String> }
    impl IoHost for Host {
        fn remove_directory(&mut self, path: &str) -> Result<(), u32> {
            self.removals.push(path.into());
            if path.ends_with("\\nonempty") { Err(0xc0000101) } else { Ok(()) }
        }
        fn open_read(&mut self, _: &str) -> Result<(), u32> { Err(0xc0000002) }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { Err(0xc0000002) }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { Err(0xc0000002) }
    }
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        image.thread.context.set_reg(X86Reg::Rsp, image.thread.context.reg(X86Reg::Rsp) - 0x100);
        image.set_process_parameters("C:\\tests\\fixture.exe", "fixture.exe", "C:\\tests").unwrap();
        let pointer = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let mut services = IoServices::new(Host::default());
        let call = |image: &mut GuestImage, services: &mut IoServices<Host>, name, address| {
            assert_eq!(win32_call_with_services(image, "kernel32.dll", name, &[address], services), ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };
        assert!(image.memory.write_virt(pointer, b"C:\\Windows\\System32\\empt\xe9\\\0"));
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);
        assert_eq!(call(&mut image, &mut services, "RemoveDirectoryA", pointer), 1);
        assert_eq!(services.host.removals, [if x64 { "C:\\Windows\\System32\\empté" }
            else { "C:\\Windows\\SysWOW64\\empté" }]);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x1234);
        for (path, error) in [("nonempty", 145), ("", 123), ("C:\\", 5), ("C:\\tests\\..", 123),
            ("C:\\tests\\file:stream", 123), ("C:\\tests\\*", 123), ("\\\\server\\share", 120)] {
            let utf16: Vec<_> = path.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
            assert!(image.memory.write_virt(pointer, &utf16));
            assert_eq!(call(&mut image, &mut services, "RemoveDirectoryW", pointer), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), error, "{path}");
        }
        assert_eq!(call(&mut image, &mut services, "RemoveDirectoryW", 1), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);
        assert_eq!(services.host.removals.len(), 2);
        assert_eq!(services.host.removals[1], "C:\\tests\\nonempty");
    }
}

#[test]
fn private_heap_blocks_are_owned_reallocated_and_released_by_their_heap() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let kernel = "kernel32.dll";
        let default = win32_value(&mut image, kernel, "GetProcessHeap", &[]);
        let first = win32_value(&mut image, kernel, "HeapCreate", &[0, 4096, 0]);
        let second = win32_value(&mut image, kernel, "HeapCreate", &[1, 0, 0]);
        assert_ne!(first, 0);
        assert_ne!(second, 0);
        assert_ne!(first, second);
        assert_ne!(first, default);

        let list = win32_value(&mut image, kernel, "HeapAlloc", &[default, 8, 24]);
        assert_eq!(win32_value(&mut image, kernel, "GetProcessHeaps", &[2, list]), 3);
        assert_eq!(win32_value(&mut image, kernel, "GetProcessHeaps", &[3, list]), 3);
        let width = if x64 { 8 } else { 4 };
        for (index, handle) in [default, first, second].into_iter().enumerate() {
            let mut bytes = [0; 8];
            assert_eq!(image.memory.read_virt(list + (index * width) as u64, &mut bytes[..width]), width);
            assert_eq!(u64::from_le_bytes(bytes), handle);
        }

        let address = win32_value(&mut image, kernel, "HeapAlloc", &[first, 8, 4]);
        assert!(image.memory.write_virt(address, b"heap"));
        assert_eq!(win32_value(&mut image, kernel, "HeapFree", &[second, 0, address]), 0);
        assert_eq!(win32_value(&mut image, kernel, "HeapFree", &[default, 0, address]), 0);
        assert_eq!(win32_value(&mut image, kernel, "LocalFree", &[address]), address);
        assert_eq!(win32_value(&mut image, "ntdll.dll", "RtlSizeHeap", &[first, 0, address]), 4);
        let moved = win32_value(&mut image, kernel, "HeapReAlloc", &[first, 8, address, 6]);
        let mut bytes = [0xff; 6];
        assert_eq!(image.memory.read_virt(moved, &mut bytes), bytes.len());
        assert_eq!(&bytes, b"heap\0\0");
        assert!(!image.memory.probe_write(address, 4));
        assert_eq!(win32_value(&mut image, kernel, "HeapDestroy", &[default]), 0);
        assert_eq!(win32_value(&mut image, kernel, "HeapDestroy", &[first]), 1);
        assert!(!image.memory.probe_write(moved, 6));
        assert_eq!(win32_value(&mut image, kernel, "HeapAlloc", &[first, 0, 1]), 0);
        assert_eq!(win32_value(&mut image, kernel, "HeapDestroy", &[second]), 1);
        assert_eq!(win32_value(&mut image, kernel, "GetProcessHeaps", &[0, 0]), 1);
    }
}

#[test]
fn heap_lock_and_unlock_validate_heap_handles_without_changing_last_error() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let kernel = "kernel32.dll";
        let default = win32_value(&mut image, kernel, "GetProcessHeap", &[]);
        let private = win32_value(&mut image, kernel, "HeapCreate", &[0, 0, 0]);
        win32_value(&mut image, kernel, "SetLastError", &[4321]);
        for heap in [default, private] {
            assert_eq!(win32_value(&mut image, kernel, "HeapLock", &[heap]), 1);
            assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 4321);
            assert_eq!(win32_value(&mut image, kernel, "HeapUnlock", &[heap]), 1);
            assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 4321);
        }
        assert_eq!(win32_value(&mut image, kernel, "HeapLock", &[u64::MAX]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 6);
        assert_eq!(win32_value(&mut image, kernel, "HeapUnlock", &[u64::MAX]), 0);
        assert_eq!(win32_value(&mut image, kernel, "GetLastError", &[]), 6);
    }
}

#[test]
fn rtl_size_heap_reports_owned_block_size_without_mutating_win32_last_error() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let heap = win32_value(&mut image,"kernel32.dll","GetProcessHeap",&[]);
        let p = win32_value(&mut image,"kernel32.dll","HeapAlloc",&[heap,8,37]);
        win32_value(&mut image,"kernel32.dll","SetLastError",&[1234]);
        assert_eq!(win32_value(&mut image,"ntdll.dll","RtlSizeHeap",&[heap,0,p]),37);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),1234);
        let failure = if x64 {u64::MAX} else {u32::MAX as u64};
        for args in [[heap,0,p+1],[heap+1,0,p],[heap,0,0]] {
            assert_eq!(win32_value(&mut image,"ntdll.dll","RtlSizeHeap",&args),failure);
            assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),1234);
        }
        assert_eq!(win32_value(&mut image,"kernel32.dll","HeapFree",&[heap,0,p]),1);
        assert_eq!(win32_value(&mut image,"ntdll.dll","RtlSizeHeap",&[heap,0,p]),failure);
    }
}

#[test]
fn native_heap_reallocation_preserves_bytes_ownership_and_win32_last_error() {
    for x64 in [false,true] {
        let mut image=win32_image(x64);
        let heap=win32_value(&mut image,"kernel32.dll","GetProcessHeap",&[]);
        let p=win32_value(&mut image,"kernel32.dll","HeapAlloc",&[heap,0,16]);
        assert!(image.memory.write_virt(p,b"heap-native-test"));
        win32_value(&mut image,"kernel32.dll","SetLastError",&[4321]);
        let q=win32_value(&mut image,"ntdll.dll","RtlReAllocateHeap",&[heap,8,p,512]);
        assert_ne!(q,0);
        let mut out=[0xff;512];assert_eq!(image.memory.read_virt(q,&mut out),512);
        assert_eq!(&out[..16],b"heap-native-test");assert!(out[16..].iter().all(|v|*v==0));
        assert_eq!(win32_value(&mut image,"ntdll.dll","RtlSizeHeap",&[heap,0,q]),512);
        assert_eq!(win32_value(&mut image,"ntdll.dll","RtlReAllocateHeap",&[heap,0,p,32]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),4321);
        assert_eq!(win32_value(&mut image,"ntdll.dll","RtlFreeHeap",&[heap,0,q]),1);
        assert_eq!(win32_value(&mut image,"ntdll.dll","RtlFreeHeap",&[heap,0,q]),0);
        let r=win32_value(&mut image,"ntdll.dll","RtlAllocateHeap",&[heap,0,27]);
        assert_ne!(r,0);
        assert_eq!(win32_value(&mut image,"ntdll.dll","RtlSizeHeap",&[heap,1,r]),27);
        assert_eq!(win32_value(&mut image,"ntdll.dll","RtlFreeHeap",&[heap,1,r]),1);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),4321);
    }
}
#[test]
fn unavailable_wer_reports_failure_hresult_without_terminating_or_changing_last_error() {
    use arch::common::btl::pe::win32::catalog::{self, SupportStatus};
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let p = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let path: Vec<_> = "C:\\tests\\exception-handler.dll\0".encode_utf16()
            .flat_map(u16::to_le_bytes).collect();
        assert!(image.memory.write_virt(p, &path));
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);
        for name in ["WerRegisterRuntimeExceptionModule", "WerUnregisterRuntimeExceptionModule"] {
            // WER's contract returns HRESULT, not BOOL or an interpreter fault.
            // Until an out-of-process reporting backend exists, registration
            // must fail explicitly rather than falsely report S_OK.
            assert_eq!(win32_call(&mut image, "kernel32.dll", name, &[p, 0]), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), 0x80004001);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x1234);
            assert_eq!(catalog::support("kernel32.dll", name).status, SupportStatus::Unsupported);
        }
        let mut actual = vec![0; path.len()];
        assert_eq!(image.memory.read_virt(p, &mut actual), path.len());
        assert_eq!(actual, path);
        assert!(image.win32.failures.iter().any(|(_, code, detail)| *code == 0x80004001 && detail.contains("WER")));
    }
}

fn string_resource_fixture(x64: bool) -> Vec<u8> {
    let mut b = pe_fixture(x64, if x64 {
        &[0x49, 0x89, 0xca, 0x0f, 0x05, 0xeb, 0xfe]
    } else { &[0x8d, 0x54, 0x24, 0x04, 0xcd, 0x2e, 0xeb, 0xfe] });
    let dir = 0x98 + if x64 { 112 } else { 96 };
    put32(&mut b, dir + 16, 0x1100);
    put32(&mut b, dir + 20, 0x100);
    // RT_STRING / block 2 / English. Payload is length-prefixed UTF-16,
    // including an embedded NUL and a surrogate pair, never a C string.
    for off in [0x300, 0x318, 0x330] { put16(&mut b, off + 14, 1); }
    for (off, id, target) in [(0x310, 6, 0x80000018), (0x328, 2, 0x80000030), (0x340, 1033, 0x48)] {
        put32(&mut b, off, id); put32(&mut b, off + 4, target);
    }
    put32(&mut b, 0x348, 0x1160);
    put32(&mut b, 0x34c, 42);
    put16(&mut b, 0x360, 5);
    for (i, unit) in [0x41, 0, 0x4e2d, 0xd83d, 0xde00].iter().enumerate() {
        put16(&mut b, 0x362 + i * 2, *unit);
    }
    b
}

#[test]
fn version_w_reads_fixed_file_info_without_ex_flags_in_both_abis() {
    struct VersionFile(Vec<u8>);
    impl GuestServices for VersionFile {
        fn read_library(&mut self, path: &str, _: DecodeMode) -> Result<Vec<u8>, u32> {
            assert_eq!(path, "C:\\tests\\sample.exe");
            Ok(self.0.clone())
        }
        fn call(&mut self, _: GuestAbi, _: Service, _: &[u64], _: &mut dyn GuestMemory) -> ServiceResult {
            ServiceResult::Return(0xc0000002)
        }
    }
    for x64 in [false, true] {
        let mut file = string_resource_fixture(x64);
        put32(&mut file, 0x310, 16); // RT_VERSION
        put32(&mut file, 0x328, 1);
        put32(&mut file, 0x34c, 92);
        file[0x360..0x3bc].fill(0);
        put16(&mut file, 0x360, 92);
        put16(&mut file, 0x362, 52);
        for (index, unit) in "VS_VERSION_INFO\0".encode_utf16().enumerate() {
            put16(&mut file, 0x366 + index * 2, unit);
        }
        put32(&mut file, 0x388, 0xfeef04bd);
        put32(&mut file, 0x38c, 0x00010000);
        put32(&mut file, 0x390, 0x000a0014);
        let mut services = VersionFile(file);
        let mut image = win32_image(x64);
        let path = image.thread.context.reg(X86Reg::Rsp) - 0x300;
        let handle = path + 0x80;
        let buffer = path + 0x100;
        let root = path + 0x180;
        let pointer = path + 0x188;
        let size = path + 0x190;
        let name: Vec<_> = "C:\\tests\\sample.exe\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(image.memory.write_virt(path, &name));
        assert!(image.memory.write_virt(handle, &u32::MAX.to_le_bytes()));
        assert!(image.memory.write_virt(root, &[b'\\', 0, 0, 0]));
        for (api, arguments, expected) in [
            ("GetFileVersionInfoSizeW", &[path, handle][..], 92),
            ("GetFileVersionInfoW", &[path, 0, 92, buffer][..], 1),
            ("VerQueryValueW", &[buffer, root, pointer, size][..], 1),
        ] {
            assert_eq!(win32_call_with_services(&mut image, "version.dll", api, arguments, &mut services), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), expected, "{api}");
        }
        assert_eq!(win32_u32(&mut image, handle), 0);
        assert_eq!(win32_u32(&mut image, size), 52);
        let fixed = if x64 { win32_u64(&mut image, pointer) } else { u64::from(win32_u32(&mut image, pointer)) };
        assert_eq!(fixed, buffer + 40);
        assert_eq!(win32_u32(&mut image, fixed), 0xfeef04bd);
        assert_eq!(win32_u32(&mut image, fixed + 8), 0x000a0014);
    }
}

#[test]
fn load_string_w_reads_real_resources_and_obeys_guest_pointer_and_buffer_contracts() {
    for x64 in [false, true] {
        let mut image = GuestImage::load(&string_resource_fixture(x64)).unwrap();
        let base = image.image_base;
        let out = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        for (capacity, count) in [(1,0), (3,2), (6,5), (100,5)] {
            assert!(image.memory.write_virt(out, &[0xa5; 32]));
            win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);
            assert_eq!(win32_value(&mut image, "user32.dll", "LoadStringW", &[base,16,out,capacity]), count);
            let mut actual = [0;32]; image.memory.read_virt(out, &mut actual);
            let mut expected: Vec<_> = [0x41u16,0,0x4e2d,0xd83d,0xde00][..count as usize]
                .iter().chain([&0]).flat_map(|u| u.to_le_bytes()).collect();
            expected.resize(32, 0xa5);
            assert_eq!(actual.as_slice(), expected);
            assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]), 0x1234);
        }
        // cchBufferMax is INT: consume only its low DWORD on AMD64.
        assert!(image.memory.write_virt(out, &[0xa5;16]));
        assert_eq!(win32_value(&mut image,"user32.dll","LoadStringW", &[0,0x10010,out,if x64 {1<<32} else {0}]),5);
        let width = if x64 {8} else {4};
        let mut actual=[0;16]; image.memory.read_virt(out,&mut actual);
        assert_eq!(&actual[..width], &(base+0x1162).to_le_bytes()[..width]);
        assert!(actual[width..].iter().all(|v| *v==0xa5));
        // Empty entry returns zero, terminates a copying buffer and still
        // supplies its resource pointer in the zero-capacity form.
        assert_eq!(win32_value(&mut image,"user32.dll","LoadStringW", &[base,17,out,4]),0);
        assert_eq!(win32_u32(&mut image,out)&0xffff,0);
        assert_eq!(win32_value(&mut image,"user32.dll","LoadStringW", &[base,17,out,0]),0);
        let mut p=[0;8]; image.memory.read_virt(out,&mut p[..width]);
        assert_eq!(u64::from_le_bytes(p),base+0x116e);
        assert_eq!(win32_value(&mut image,"user32.dll","LoadStringW", &[base,32,out,4]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),1814);
        assert_eq!(win32_u32(&mut image,out)&0xffff,0);
    }
}

#[test]
fn load_string_w_checks_resource_bounds_before_publishing_output() {
    for x64 in [false,true] {
        for (field,value) in [(0x314,0x8000ffff), (0x344,0xffff), (0x348,0x1fff), (0x34c,3), (0x33e,0xffff)] {
            let mut fixture=string_resource_fixture(x64);
            put32(&mut fixture,field,value);
            let mut image=GuestImage::load(&fixture).unwrap();
            let base=image.image_base;
            let out=image.thread.context.reg(X86Reg::Rsp)-0x100;
            assert_eq!(win32_value(&mut image,"user32.dll","LoadStringW",&[base,16,out,20]),0);
            assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),13,"field={field:x}");
        }
        let mut image=GuestImage::load(&string_resource_fixture(x64)).unwrap();
        let base=image.image_base;
        assert_eq!(win32_value(&mut image,"user32.dll","LoadStringW",&[base,16,1,0]),0);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),998);
    }
}

#[test]
fn raw_resource_apis_resolve_named_resources_and_check_module_ownership() {
    for x64 in [false, true] {
        let mut fixture = string_resource_fixture(x64);
        put16(&mut fixture, 0x324, 1);
        put16(&mut fixture, 0x326, 0);
        put32(&mut fixture, 0x328, 0x80000098);
        let label: Vec<u8> = "LocalData".encode_utf16().flat_map(u16::to_le_bytes).collect();
        put16(&mut fixture, 0x398, (label.len() / 2) as u16);
        fixture[0x39a..0x39a + label.len()].copy_from_slice(&label);
        let mut image = GuestImage::load(&fixture).unwrap();
        let base = image.image_base;
        let output = image.thread.context.reg(X86Reg::Rsp) - 0x200;
        let request: Vec<u8> = "localdata\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(image.memory.write_virt(output, &request));
        assert!(image.memory.write_virt(output + 32, b"#6\0"));
        assert!(image.memory.write_virt(output + 40, b"LocalData\0"));
        let info = win32_value(&mut image, "kernel32.dll", "FindResourceW", &[0, output, 6]);
        assert_eq!(info, base + 0x1148);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "FindResourceExA", &[base, output + 32, output + 40, 0x0804]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1815);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "FindResourceExA", &[base, output + 32, output + 40, 0x0409]), info);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "SizeofResource", &[base, info]), 42);
        let data = win32_value(&mut image, "kernel32.dll", "LoadResource", &[base, info]);
        assert_eq!(data, base + 0x1160);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "LockResource", &[data]), data);
        assert_eq!(win32_u32(&mut image, data), 0x0041_0005);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "LoadResource", &[base, info + 1]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 6);
    }
}

#[test]
fn raw_resource_apis_expose_large_mapped_payloads() {
    let size = 2 * 1024 * 1024;
    for x64 in [false, true] {
        let mut fixture = string_resource_fixture(x64);
        let section_size = size + 0x200;
        let section = 0x98 + if x64 { 240 } else { 224 };
        fixture.resize(0x200 + section_size as usize, 0);
        put32(&mut fixture, section + 8, section_size);
        put32(&mut fixture, section + 16, section_size);
        put32(&mut fixture, 0x98 + 56, size + 0x2000);
        put32(&mut fixture, 0x34c, size);
        fixture[0x360 + size as usize - 4..0x360 + size as usize].copy_from_slice(b"last");
        let mut image = GuestImage::load(&fixture).unwrap();
        let base = image.image_base;
        let info = win32_value(&mut image, "kernel32.dll", "FindResourceW", &[0, 2, 6]);
        assert_eq!(info, base + 0x1148);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "SizeofResource", &[base, info]), u64::from(size));
        let handle = win32_value(&mut image, "kernel32.dll", "LoadResource", &[base, info]);
        let data = win32_value(&mut image, "kernel32.dll", "LockResource", &[handle]);
        assert_eq!(data, base + 0x1160);
        assert_eq!(win32_u32(&mut image, data + u64::from(size) - 4), u32::from_le_bytes(*b"last"));
    }
}

fn mui_fixture(x64: bool, satellite: Option<(&str, u16, u16)>) -> Vec<u8> {
    let mut bytes = string_resource_fixture(x64);
    bytes.resize(0x600, 0);
    bytes[0x300..].fill(0);
    let section = 0x98 + if x64 { 240 } else { 224 };
    put32(&mut bytes, section + 8, 0x400);
    put32(&mut bytes, section + 16, 0x400);
    let directory = 0x98 + if x64 { 112 } else { 96 };
    put32(&mut bytes, directory + 20, 0x200);
    put16(&mut bytes, 0x30c, 1);
    put32(&mut bytes, 0x310, 0x800000b0);
    put32(&mut bytes, 0x314, 0x80000050);
    put16(&mut bytes, 0x35e, 1);
    put32(&mut bytes, 0x360, 1);
    put32(&mut bytes, 0x364, 0x80000068);
    put16(&mut bytes, 0x376, 1);
    put32(&mut bytes, 0x378, 0x0409);
    put32(&mut bytes, 0x37c, 0x90);
    put32(&mut bytes, 0x390, 0x11c0);
    put32(&mut bytes, 0x394, 0x90);
    bytes[0x3b0..0x3b8].copy_from_slice(b"\x03\0M\0U\0I\0");
    put32(&mut bytes, 0x3c0, 0xfecdfecd);
    put32(&mut bytes, 0x3c4, 0x90);
    put32(&mut bytes, 0x3c8, 0x10000);
    bytes[0x3dc..0x3fc].fill(0x5a);
    let (tag, location) = if let Some((tag, language, character)) = satellite {
        put16(&mut bytes, 0x96, 0x2002);
        put32(&mut bytes, 0xa8, 0);
        put32(&mut bytes, section + 36, 0x40000040);
        put32(&mut bytes, 0x3d0, 0x22);
        put16(&mut bytes, 0x30e, 1);
        put32(&mut bytes, 0x318, 6);
        put32(&mut bytes, 0x31c, 0x80000020);
        put16(&mut bytes, 0x32e, 1);
        put32(&mut bytes, 0x330, 2);
        put32(&mut bytes, 0x334, 0x80000038);
        put16(&mut bytes, 0x346, 1);
        put16(&mut bytes, 0x348, language);
        put32(&mut bytes, 0x34c, 0x80);
        put32(&mut bytes, 0x380, 0x11a0);
        put32(&mut bytes, 0x384, 4);
        put16(&mut bytes, 0x3a0, 1);
        put16(&mut bytes, 0x3a2, character);
        (tag, 0x434)
    } else {
        put32(&mut bytes, 0x3d0, 0x21);
        put32(&mut bytes, 0x3d8, 2);
        ("zh-CN", 0x43c)
    };
    put32(&mut bytes, location, 0x84);
    put32(&mut bytes, location + 4, 12);
    for (index, unit) in tag.encode_utf16().enumerate() {
        put16(&mut bytes, 0x444 + index * 2, unit);
    }
    bytes
}

#[test]
fn mui_string_lookup_checks_association_and_preserves_pointers_across_language_changes() {
    struct Satellites { files: Vec<(&'static str, Vec<u8>)>, reads: Vec<String> }
    impl GuestServices for Satellites {
        fn read_library(&mut self, path: &str, _: DecodeMode) -> Result<Vec<u8>, u32> {
            self.reads.push(path.into());
            self.files.iter().find(|(name, _)| *name == path)
                .map(|(_, bytes)| bytes.clone()).ok_or(0xc0000034)
        }
        fn call(&mut self, _: GuestAbi, _: Service, _: &[u64], _: &mut dyn GuestMemory) -> ServiceResult {
            ServiceResult::Return(0xc0000002)
        }
    }
    for x64 in [false, true] {
        for library in [false, true] {
            let mut main = mui_fixture(x64, None);
            let (mut image, base, zh_path, en_path) = if library {
                put16(&mut main, 0x96, 0x2002);
                put32(&mut main, 0xa8, 0);
                if x64 { put64(&mut main, 0xb0, 0x180000000); }
                else { put32(&mut main, 0xb4, 0x600000); }
                let mut image = win32_image(x64);
                let base = image.load_library("sample.dll", &mut OneLibrary(main)).unwrap();
                (image, base, "zh-CN\\sample.dll.mui", "en-US\\sample.dll.mui")
            } else {
                let mut image = GuestImage::load(&main).unwrap();
                image.set_process_parameters("C:\\tests\\app.exe", "app.exe", "C:\\tests").unwrap();
                let base = image.image_base;
                (image, base, "C:\\tests\\zh-CN\\app.exe.mui", "C:\\tests\\en-US\\app.exe.mui")
            };
            let mut chinese = mui_fixture(false, Some(("zh-CN", 0x0804, 0x4e2d)));
            chinese[0x3dc] ^= 1;
            let mut services = Satellites { files: vec![(zh_path, chinese)], reads: Vec::new() };
            let buffer = image.thread.context.reg(X86Reg::Rsp) - 0x200;
            let load = |image: &mut GuestImage, services: &mut Satellites, capacity| {
                assert_eq!(win32_call_with_services(image, "user32.dll", "LoadStringW",
                    &[base, 16, buffer, capacity], services), ImageRunResult::Yielded);
                image.thread.context.reg(X86Reg::Rax)
            };
            assert_eq!(load(&mut image, &mut services, 16), 0);
            assert_eq!(services.reads, [en_path, zh_path]);
            services.files[0].1[0x3dc] ^= 1;
            assert_eq!(load(&mut image, &mut services, 16), 1);
            assert_eq!(win32_u32(&mut image, buffer), 0x4e2d);
            assert_eq!(load(&mut image, &mut services, 0), 1);
            let pointer = if x64 { win32_u64(&mut image, buffer) } else { u64::from(win32_u32(&mut image, buffer)) };
            assert!(!image.memory.write_virt(pointer, &[0, 0]));

            services.files.push((en_path, mui_fixture(false, Some(("en-US", 0x0409, u16::from(b'E'))))));
            assert_eq!(load(&mut image, &mut services, 16), 1);
            assert_eq!(win32_u32(&mut image, buffer), u32::from(b'E'));
            assert!(!image.win32.set_ui_language("unknown"));
            assert!(image.win32.set_ui_language("zh-cn"));
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetUserDefaultUILanguage", &[]), 0x0804);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetThreadUILanguage", &[]), 0x0804);
            assert_eq!(load(&mut image, &mut services, 16), 1);
            assert_eq!(win32_u32(&mut image, buffer), 0x4e2d);
            assert!(image.win32.set_ui_language("en-US"));
            let names = buffer + 0x30;
            let list: Vec<u8> = "zh-cn\0en-US\0zh-CN\0\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
            assert!(image.memory.write_virt(names, &list));
            assert_eq!(win32_value(&mut image, "kernel32.dll", "SetThreadPreferredUILanguages",
                &[8, names, names + 0x60]), 1);
            assert_eq!(win32_u32(&mut image, names + 0x60), 2);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetThreadUILanguage", &[]), 0x0804);
            services.reads.clear();
            assert_eq!(load(&mut image, &mut services, 16), 1);
            assert_eq!(win32_u32(&mut image, buffer), 0x4e2d);
            assert!(services.reads.is_empty());
            let mut text = [0; 2];
            assert_eq!(image.memory.read_virt(pointer, &mut text), 2);
            assert_eq!(u16::from_le_bytes(text), 0x4e2d);
        }
    }
}

#[test]
#[ignore = "requires the Microsoft SDK fixtures generated and verified on Windows"]
fn microsoft_sdk_mui_packages_follow_the_loaded_module_path() {
    use arch::common::btl::{io::{IoHost, IoServices}, pe::ResolvedLibrary};

    const MODULE: &str = "C:\\plug ins\\Sample App.dll";
    const CHINESE: &str = "C:\\plug ins\\zh-CN\\Sample App.dll.mui";
    const ENGLISH: &str = "C:\\plug ins\\en-US\\Sample App.dll.mui";

    struct Packages {
        files: Vec<(&'static str, Vec<u8>)>,
        reads: Vec<String>,
    }
    impl IoHost for Packages {
        fn resolve_library(&mut self, name: &str, mode: DecodeMode, system: bool) -> Result<ResolvedLibrary, u32> {
            assert!(mode == DecodeMode::X64 && !system);
            self.read_library(name, mode).map(|bytes| ResolvedLibrary { bytes, path: Some(name.into()) })
        }
        fn read_library(&mut self, name: &str, _: DecodeMode) -> Result<Vec<u8>, u32> {
            self.reads.push(name.into());
            self.files.iter().find(|(path, _)| *path == name).map(|(_, bytes)| bytes.clone())
                .ok_or(0xc0000034)
        }
        fn open_read(&mut self, _: &str) -> Result<(), u32> { unreachable!() }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
    }

    let directory = std::path::PathBuf::from(std::env::var_os("NT61_MUI_SDK_FIXTURES").unwrap());
    let read = |name: &str| std::fs::read(directory.join(name)).unwrap();
    let wide = |text: &str| text.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
    for (main, chinese, english) in [
        ("batch-main.pe", "batch-zh-CN.pe", Some("batch-en-US.pe")),
        ("built-main.pe", "built-zh-CN.pe", None),
    ] {
        let mut image = win32_image(true);
        let mut services = IoServices::new(Packages { files: vec![(MODULE, read(main))], reads: Vec::new() });
        let buffer = image.thread.context.reg(X86Reg::Rsp) - 0x200;
        assert!(image.memory.write_virt(buffer, &wide(&format!("{MODULE}\0"))));
        assert_eq!(win32_call_with_services(&mut image, "kernel32.dll", "LoadLibraryW", &[buffer], &mut services), ImageRunResult::Yielded);
        let module = image.thread.context.reg(X86Reg::Rax);
        assert_ne!(module, 0, "{main}: {:?}", image.win32.last_library_error);
        let call = |image: &mut GuestImage, services: &mut IoServices<Packages>, dll, api, args: &[u64]| {
            assert_eq!(win32_call_with_services(image, dll, api, args, services), ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };
        assert_eq!(call(&mut image, &mut services, "kernel32.dll", "GetModuleFileNameW", &[module, buffer, 56]), MODULE.len() as u64);
        let mut module_path = vec![0; MODULE.len() * 2 + 2];
        assert_eq!(image.memory.read_virt(buffer, &mut module_path), module_path.len());
        assert_eq!(module_path, wide(&format!("{MODULE}\0")));
        assert!(image.memory.write_virt(buffer, &wide("zh-CN\0\0")));
        assert_eq!(win32_value(&mut image, "kernel32.dll", "SetThreadPreferredUILanguages", &[8, buffer, buffer + 0x80]), 1);
        assert_eq!(call(&mut image, &mut services, "user32.dll", "LoadStringW", &[module, 101, buffer, 56]), 0);
        assert_eq!(services.host.reads, [MODULE, CHINESE, ENGLISH]);
        services.host.files.push((CHINESE, read(chinese)));
        if let Some(english) = english {
            services.host.files.push((ENGLISH, read(english)));
        }
        let mut resource_handles = Vec::new();
        for (language, text) in [("zh-CN", "欢迎使用 MUI"), ("en-US", "Welcome to MUI")] {
            if language == "en-US" && english.is_none() { continue; }
            assert!(image.memory.write_virt(buffer, &wide(&format!("{language}\0\0"))));
            assert_eq!(win32_value(&mut image, "kernel32.dll", "SetThreadPreferredUILanguages", &[8, buffer, buffer + 0x80]), 1);
            let units = text.encode_utf16().count();
            assert_eq!(call(&mut image, &mut services, "user32.dll", "LoadStringW", &[module, 101, buffer, 56]), units as u64, "{main} {language}");
            let mut actual = vec![0; (units + 1) * 2];
            assert_eq!(image.memory.read_virt(buffer, &mut actual), actual.len());
            assert_eq!(actual, wide(&format!("{text}\0")));

            let resource = call(&mut image, &mut services, "kernel32.dll", "FindResourceW", &[module, 7, 6]);
            assert_ne!(resource, 0, "{main} {language}");
            let length = win32_value(&mut image, "kernel32.dll", "SizeofResource", &[module, resource]);
            let data = win32_value(&mut image, "kernel32.dll", "LoadResource", &[module, resource]);
            assert_ne!(data, 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "LockResource", &[data]), data);
            resource_handles.push(data);
            let mut actual = vec![0; length as usize];
            assert_eq!(image.memory.read_virt(data, &mut actual), actual.len());
            let expected: Vec<u8> = [units as u16].into_iter().chain(text.encode_utf16()).flat_map(u16::to_le_bytes).collect();
            assert!(actual.windows(expected.len()).any(|window| window == expected), "{main} {language}");
        }
        assert_eq!(win32_value(&mut image, "kernel32.dll", "FreeLibrary", &[module]), 1);
        for data in resource_handles {
            assert_eq!(win32_value(&mut image, "kernel32.dll", "LockResource", &[data]), 0);
            assert_eq!(image.memory.read_virt(data, &mut [0]), 0);
        }
    }
}


#[test]
fn named_pipe_connects_separate_guest_contexts_in_both_abis() {
    use arch::common::btl::io::{IoHost, IoServices};

    struct Host(u8);
    impl IoHost for Host {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { panic!("pipe routed to disk") }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { panic!("pipe routed to disk") }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }
        fn process_token_user(&mut self) -> Result<(Vec<u8>, u32), u32> { Ok((vec![self.0], 0)) }
    }

    for x64 in [false, true] {
        assert!(win32_catalog::find("kernel32.dll", "ConnectNamedPipe").is_some(), "Firefox xul.dll requires this import");
        let invalid = if x64 { u64::MAX } else { u32::MAX.into() };
        let mut server = win32_image(x64);
        let mut client = win32_image(!x64);
        let mut server_io = IoServices::new(Host(1));
        let mut client_io = IoServices::new(Host(1));
        let mut other_io = IoServices::new(Host(2));
        let path = r"\\.\pipe\nt61-test";
        let server_data = win32_value(&mut server, "kernel32.dll", "VirtualAlloc", &[0, 4096, 0x3000, 4]);
        let client_data = win32_value(&mut client, "kernel32.dll", "VirtualAlloc", &[0, 4096, 0x3000, 4]);
        let wide = |value: &str| value.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        assert!(server.memory.write_virt(server_data, &wide(path)));
        assert!(client.memory.write_virt(client_data, &wide(&path.to_ascii_uppercase())));
        let server_handle = win32_io_value(&mut server, &mut server_io, "CreateNamedPipeW",
            &[server_data, 3, 8 | 1, 1, 4096, 4096, 0, 0]);
        assert_ne!(server_handle, invalid);
        let client_open = [client_data, 0xc000_0000, 0, 0, 3, 0, 0];
        let client_invalid = if x64 { u32::MAX.into() } else { u64::MAX };
        assert_eq!(win32_io_value(&mut client, &mut other_io, "CreateFileW", &client_open), client_invalid);
        let client_handle = win32_io_value(&mut client, &mut client_io, "CreateFileW", &client_open);
        assert_ne!(client_handle, client_invalid);
        assert_eq!(win32_io_value(&mut server, &mut server_io, "ConnectNamedPipe", &[server_handle, 0]), 0);
        assert_eq!(win32_value(&mut server, "kernel32.dll", "GetLastError", &[]), 535);
        assert_eq!(win32_io_value(&mut client, &mut client_io, "GetFileType", &[client_handle]), 3);

        for (from, from_io, from_at, from_handle, to, to_io, to_at, to_handle) in [
            (&mut server, &mut server_io, server_data, server_handle, &mut client, &mut client_io, client_data, client_handle),
        ] {
            assert!(from.memory.write_virt(from_at + 256, b"hello"));
            assert_eq!(win32_io_value(from, from_io, "WriteFile", &[from_handle, from_at + 256, 5, from_at + 512, 0]), 1);
            assert_eq!(win32_io_value(to, to_io, "ReadFile", &[to_handle, to_at + 256, 5, to_at + 512, 0]), 1);
            let mut data = [0; 5];
            assert_eq!(to.memory.read_virt(to_at + 256, &mut data), 5);
            assert_eq!(&data, b"hello");
        }
        assert_eq!(win32_io_value(&mut server, &mut server_io, "DisconnectNamedPipe", &[server_handle]), 1);
        assert_eq!(win32_io_value(&mut client, &mut client_io, "ReadFile",
            &[client_handle, client_data + 256, 5, client_data + 512, 0]), 0);
        assert_eq!(win32_value(&mut client, "kernel32.dll", "GetLastError", &[]), 233);
        let new_client = win32_io_value(&mut client, &mut client_io, "CreateFileW", &client_open);
        assert_ne!(new_client, client_invalid);
        assert_ne!(new_client, client_handle);
        assert_eq!(win32_io_value(&mut client, &mut client_io, "CloseHandle", &[client_handle]), 1);
        assert_eq!(win32_io_value(&mut client, &mut client_io, "GetFileType", &[new_client]), 3);
        assert_eq!(win32_io_value(&mut server, &mut server_io, "CloseHandle", &[server_handle]), 1);
        assert_eq!(win32_io_value(&mut client, &mut client_io, "ReadFile",
            &[new_client, client_data + 256, 5, client_data + 512, 0]), 0);
        assert_eq!(win32_value(&mut client, "kernel32.dll", "GetLastError", &[]), 109);
    }
}
#[test]
fn application_restart_settings_are_process_local_and_use_utf16_capacity() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let mut other = win32_image(x64);
        let scratch = image.thread.context.reg(X86Reg::Rsp) - 0x300;
        let capacity = scratch + 16;
        let flags = scratch + 20;
        let output = scratch + 32;
        let command = [b'-', 0, 0xe9, 0, 0, 0];
        let call = |image: &mut GuestImage, name, args: &[u64]| {
            win32_value(image, "kernel32.dll", name, args)
        };
        let handle = call(&mut image, "GetCurrentProcess", &[]);
        call(&mut image, "SetLastError", &[237]);
        assert_eq!(call(&mut image, "GetApplicationRestartSettings", &[handle, 0, capacity, 0]), 0x8007_0490);
        assert!(image.memory.write_virt(scratch, &command));
        assert_eq!(call(&mut image, "RegisterApplicationRestart", &[scratch, 5]), 0);
        assert_eq!(call(&mut other, "GetApplicationRestartSettings", &[handle, 0, capacity, 0]), 0x8007_0490);
        assert_eq!(call(&mut image, "GetApplicationRestartSettings", &[0, 0, capacity, 0]), 0x8007_0006);
        assert_eq!(call(&mut image, "GetApplicationRestartSettings", &[handle, 0, capacity, flags]), 0);
        assert_eq!(win32_u32(&mut image, capacity), 3);
        assert_eq!(win32_u32(&mut image, flags), 5);
        assert!(image.memory.write_virt(capacity, &0u32.to_le_bytes()));
        assert_eq!(call(&mut image, "GetApplicationRestartSettings", &[handle, output, capacity, 0]), 0);
        assert_eq!(win32_u32(&mut image, capacity), 3);
        assert!(image.memory.write_virt(capacity, &2u32.to_le_bytes()));
        assert!(image.memory.write_virt(output, &[0x5a; 8]));
        assert_eq!(call(&mut image, "GetApplicationRestartSettings", &[handle, output, capacity, 0]), 0x8007_007a);
        assert_eq!(win32_u32(&mut image, capacity), 3);
        let mut result = [0; 8];
        assert_eq!(image.memory.read_virt(output, &mut result), result.len());
        assert_eq!(result, [0x5a; 8]);
        assert_eq!(call(&mut image, "GetApplicationRestartSettings", &[handle, output, capacity, 0]), 0);
        assert_eq!(image.memory.read_virt(output, &mut result), result.len());
        assert_eq!(&result[..6], &command);
        assert_eq!(&result[6..], &[0x5a; 2]);
        assert_eq!(call(&mut image, "RegisterApplicationRestart", &[scratch, 0x10]), 0x8007_0057);
        assert_eq!(call(&mut image, "RegisterApplicationRestart", &[0, 8]), 0);
        assert_eq!(call(&mut image, "GetApplicationRestartSettings", &[handle, output, capacity, flags]), 0);
        assert_eq!(win32_u32(&mut image, capacity), 1);
        assert_eq!(win32_u32(&mut image, flags), 8);
        assert_eq!(call(&mut image, "UnregisterApplicationRestart", &[]), 0);
        assert_eq!(call(&mut image, "GetApplicationRestartSettings", &[handle, 0, capacity, 0]), 0x8007_0490);
        assert_eq!(call(&mut image, "GetLastError", &[]), 237);
    }
}

#[test]
fn computer_name_queries_report_character_counts_in_both_guest_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let size = image.thread.context.reg(X86Reg::Rsp) - 0x80;
        let buffer = size + 0x10;
        let call = |image: &mut GuestImage, name, args: &[u64]| {
            win32_value(image, "kernel32.dll", name, args)
        };
        for (wide, extended) in [(false, false), (true, false), (false, true), (true, true)] {
            let name = match (wide, extended) {
                (false, false) => "GetComputerNameA",
                (true, false) => "GetComputerNameW",
                (false, true) => "GetComputerNameExA",
                (true, true) => "GetComputerNameExW",
            };
            let args = [3, buffer, size];
            let args = &args[usize::from(!extended)..];
            assert!(image.memory.write_virt(size, &4u32.to_le_bytes()));
            assert!(image.memory.write_virt(buffer, &[0x5a; 12]));
            assert_eq!(call(&mut image, name, args), 0);
            assert_eq!(call(&mut image, "GetLastError", &[]), if extended { 234 } else { 111 });
            assert_eq!(win32_u32(&mut image, size), 5);
            assert_eq!(win32_u32(&mut image, buffer), 0x5a5a_5a5a);
            assert_eq!(call(&mut image, name, args), 1);
            assert_eq!(win32_u32(&mut image, size), 4);
            let expected: &[u8] = if wide { b"N\0T\x006\x001\0\0\0" } else { b"NT61\0" };
            let mut actual = [0; 10];
            assert_eq!(image.memory.read_virt(buffer, &mut actual[..expected.len()]), expected.len());
            assert_eq!(&actual[..expected.len()], expected);
        }
        assert_eq!(call(&mut image, "GetComputerNameExW", &[6, buffer, size]), 1);
        assert_eq!(win32_u32(&mut image, size), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetComputerNameExA", &[8, buffer, size]), 0);
        assert_eq!(call(&mut image, "GetLastError", &[]), 87);
    }
}
