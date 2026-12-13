use arch::common::btl::{dialog_wire,io::IoServices};
struct DesktopBridgeHost {
    reply:u32, requests:Vec<dialog_wire::Packet>, jobs:Vec<Vec<u8>>, print_error:bool,
    foreground_window: u32, iconic_window: u32,
    window_event: Option<(u32, u32, u64)>,
    uptime_ms: u64,
}
impl DesktopBridgeHost {fn new()->Self{Self{reply:dialog_wire::ACCEPTED,requests:Vec::new(),jobs:Vec::new(),print_error:false,foreground_window:0,iconic_window:0,window_event:None,uptime_ms:0}}}
impl arch::common::btl::io::IoHost for DesktopBridgeHost {
    fn open_read(&mut self,_:&str)->Result<(),u32>{Err(0xc0000034)}
    fn read_at(&mut self,_:&str,_:u64,_:usize)->Result<Vec<u8>,u32>{Err(0xc0000034)}
    fn console_write(&mut self,_:&[u8])->Result<(),u32>{Ok(())}
    fn unbiased_interrupt_time(&mut self) -> Result<u64, u32> { Ok(self.uptime_ms * 10_000) }
    fn printer_available(&mut self)->bool{true}
    fn create_memory_dc(&mut self, source: u64) -> Option<u64> { (source == 0).then_some(71) }
    fn delete_memory_dc(&mut self, dc: u64) -> bool { dc == 71 }
    fn logical_to_device(&mut self, dc: u64, points: &mut [u8]) -> bool { dc == 71 && points.len() == 16 }
    fn create_solid_brush(&mut self, color: u32) -> Option<u64> { (color == 0x00112233).then_some(72) }
    fn delete_brush(&mut self, brush: u64) -> bool { brush == 72 }
    fn set_bk_color(&mut self, dc: u64, color: u32) -> Option<u32> { (dc == 71 && color == 0x00112233).then_some(0xffffff) }
    fn print_document(&mut self,bytes:&[u8])->Result<u32,u32>{self.jobs.push(bytes.to_vec());if self.print_error{Err(5)}else{Ok(71)}}
    fn desktop_dialog(&mut self,bytes:&[u8])->Result<Vec<u8>,u32>{
        let mut p=dialog_wire::Packet::decode(bytes).unwrap();self.requests.push(p);p.values[1]=self.reply;
        match p.values[0]{
            dialog_wire::OPEN|dialog_wire::SAVE=>{p.set_string(0,"C:\\Documents\\notes.txt");p.values[4]=2;},
            dialog_wire::FONT=>{p.set_string(2,"Arial");p.values[4]=18;p.values[5]=3;p.values[6]=1;},
            dialog_wire::COLOR=>{p.values[4]=0x112233;p.values[8]=0x998877;},
            dialog_wire::PAGE=>{p.values[4]=21000;p.values[5]=29700;p.values[8..12].copy_from_slice(&[100,200,300,400]);},
            dialog_wire::TASK_DIALOG => p.values[7] = 2,
            dialog_wire::WINDOW => {
                p.values[20] = match p.values[4] {
                    dialog_wire::SYSTEM_METRICS => match p.values[6] { 0 => 1024, 1 => 768, 68 => 4, _ => 0 },
                    dialog_wire::SYSTEM_COLOR => match p.values[6] { 2 => 0xd1b499, 13 => 0xff9933, _ => 0 },
                    dialog_wire::SYSTEM_WORK_AREA => {
                        p.values[21..24].copy_from_slice(&[0, 1024, 728]);
                        0
                    }
                    dialog_wire::EMPTY_CLIPBOARD | dialog_wire::SET_CLIPBOARD_TEXT => 1,
                    dialog_wire::FOREGROUND_WINDOW => self.foreground_window,
                    dialog_wire::ACTIVATE_WINDOW => u32::from(self.foreground_window == p.values[5]),
                    dialog_wire::CURSOR_POSITION => {
                        p.values[21] = 205;
                        310
                    }
                    dialog_wire::SCREEN_TO_CLIENT => {
                        if p.values[5] != 42 {
                            p.values[19] = 1400;
                            0
                        } else {
                            p.values[21] = p.values[10].wrapping_sub(208);
                            p.values[9].wrapping_sub(300)
                        }
                    }
                    dialog_wire::CHILD_WINDOW_FROM_POINT => 73,
                    dialog_wire::IS_ICONIC => u32::from(self.iconic_window == p.values[5]),
                    dialog_wire::IS_WINDOW_VISIBLE => u32::from(p.values[5] == 0x10000),
                    dialog_wire::GET_WINDOW_RECT => {
                        p.values[20..24].copy_from_slice(&[(-12i32) as u32, 13, 628, 493]);
                        p.values[20]
                    }
                    4 => match self.window_event.take() {
                        Some((hwnd, message, parameter)) => {
                            p.values[5] = hwnd;
                            p.values[8] = message;
                            p.values[9] = parameter as u32;
                            p.values[10] = (parameter >> 32) as u32;
                            p.values[dialog_wire::WINDOW_EVENT_HAS_POSITION] = 1;
                            p.values[dialog_wire::WINDOW_EVENT_POSITION].copy_from_slice(&[(-32i32) as u32, 127]);
                            1
                        }
                        None => 0,
                    },
                    dialog_wire::ENABLE_WINDOW => 0,
                    1 if p.values[23] == dialog_wire::RESOURCE_DIALOG_WINDOW && p.values[6] == 0 => {
                        p.values[15] += 12;
                        p.values[16] += 36;
                        p.values[5]
                    }
                    3 if p.values[8] == 0x00b0 => {
                        assert_eq!(p.values[9..13], [0; 4]);
                        p.values[22] = 5;
                        p.values[23] = 12;
                        0
                    }
                    3 if p.values[8] == dialog_wire::WM_VSCROLL => 0,
                    3 if p.values[8] == dialog_wire::BM_SETSTATE => 0,
                    3 if p.values[8] == dialog_wire::BM_GETSTATE => dialog_wire::BST_PUSHED,
                    3 if p.values[8] == dialog_wire::PBM_GETRANGE => {
                        p.values[22] = (-10i32) as u32;
                        p.values[23] = 90;
                        if p.values[9] == 1 { p.values[22] } else { p.values[23] }
                    }
                    dialog_wire::GET_WINDOW_PLACEMENT => {
                        p.values[21..30].copy_from_slice(&[1, u32::MAX, u32::MAX, u32::MAX, u32::MAX,
                            (-10i32) as u32, 20, 390, 320]);
                        0
                    }
                    dialog_wire::SET_WINDOW_PLACEMENT => {
                        p.values[30] = 400;
                        p.values[31] = 300;
                        0
                    }
                    _ => p.values[5],
                };
            },
            _ => {}
        }
        let mut bytes=vec![0;dialog_wire::PACKET_SIZE];p.encode(&mut bytes);Ok(bytes)
    }
}
fn bridge_value(image:&mut GuestImage,dll:&str,name:&str,args:&[u64],services:&mut dyn GuestServices)->u64{
    assert_eq!(win32_call_with_services(image,dll,name,args,services),ImageRunResult::Yielded,"{name}");
    assert_eq!(image.run(100,services),ImageRunResult::Yielded,"{name} callback");
    image.thread.context.reg(X86Reg::Rax)
}
fn bridge_put(image:&mut GuestImage,p:u64,value:u64,n:usize){assert!(image.memory.write_virt(p,&value.to_le_bytes()[..n]));}
fn bridge_word(image:&mut GuestImage,p:u64,n:usize)->u64{let mut b=[0;8];assert_eq!(image.memory.read_virt(p,&mut b[..n]),n);u64::from_le_bytes(b)}
fn bridge_text(image:&mut GuestImage,p:u64,s:&str,wide:bool){let b:Vec<u8>=if wide{s.encode_utf16().chain(Some(0)).flat_map(u16::to_le_bytes).collect()}else{s.bytes().chain(Some(0)).collect()};assert!(image.memory.write_virt(p,&b));}

#[test]
fn desktop_bridge_task_dialog_marshals_packed_config_and_returns_cancel() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let mut services = IoServices::new(DesktopBridgeHost::new());
        let config = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let button = config + 0x100;
        let title = config + 0x200;
        let instruction = config + 0x260;
        let label = config + 0x300;
        let result = config + 0x380;
        let (width, size, common, title_at, instruction_at, count, buttons, default) = if x64 {
            (8, 160, 24, 28, 44, 60, 64, 72)
        } else {
            (4, 96, 16, 20, 28, 36, 40, 44)
        };
        assert!(image.memory.write_virt(config, &[0; 160]));
        for (offset, value, bytes) in [
            (0, size, 4), (4, 42, width), (common, 8, 4), (title_at, title, width),
            (instruction_at, instruction, width), (count, 1, 4), (buttons, button, width),
            (default, 1, 4),
        ] {
            bridge_put(&mut image, config + offset, value, bytes);
        }
        bridge_put(&mut image, button, 1, 4);
        bridge_put(&mut image, button + 4, label, width);
        bridge_text(&mut image, title, "Disk Cleanup", true);
        bridge_text(&mut image, instruction, "Delete the selected files?", true);
        bridge_text(&mut image, label, "Delete Files", true);

        assert_eq!(bridge_value(&mut image, "comctl32.dll", "TaskDialogIndirect",
            &[config, result, 0, 0], &mut services), 0);
        assert_eq!(bridge_word(&mut image, result, 4), 2);
        let [request] = services.host.requests.as_slice() else { panic!("expected one request") };
        assert_eq!(request.values[0], dialog_wire::TASK_DIALOG);
        assert_eq!(request.values[4..7], [8, 1, 1]);
        assert_eq!(request.values[60], 42);
        assert_eq!(request.string(0), Some("Disk Cleanup"));
        assert_eq!(request.string(1), Some("Delete the selected files?"));
        assert_eq!(request.string(3), Some("Delete Files"));
    }
}

#[test]
fn user32_class_info_round_trips_legacy_fields_in_both_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let mut services = IoServices::new(DesktopBridgeHost::new());
        let input = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let output = input + 0x100;
        let class_name = input + 0x200;
        let (width, size, extra, instance) = if x64 { (8, 72, 16, 24) } else { (4, 40, 8, 16) };
        let procedure = if x64 { 0x1_2468_1357 } else { 0x2468_1357 };
        assert!(image.memory.write_virt(input, &[0; 72]));
        bridge_put(&mut image, input, 3, 4);
        bridge_put(&mut image, input + width as u64, procedure, width);
        bridge_put(&mut image, input + extra, 16, 4);
        bridge_put(&mut image, input + extra + 4, 24, 4);
        for (slot, value) in [0x1234, 0x2345, 0x3456, 7, 91, class_name].into_iter().enumerate() {
            bridge_put(&mut image, input + instance + (slot * width) as u64, value, width);
        }
        bridge_text(&mut image, class_name, "ClassInfo", true);
        let atom = bridge_value(&mut image, "user32.dll", "RegisterClassW", &[input], &mut services);
        assert_ne!(atom, 0);
        bridge_put(&mut image, output + size, 0xfeed_beef, 4);
        assert_eq!(bridge_value(&mut image, "user32.dll", "GetClassInfoW", &[0x1234, class_name, output], &mut services), 1);
        assert_eq!(bridge_word(&mut image, output, 4), 3);
        assert_eq!(bridge_word(&mut image, output + width as u64, width), procedure);
        assert_eq!(bridge_word(&mut image, output + extra, 4), 16);
        assert_eq!(bridge_word(&mut image, output + extra + 4, 4), 24);
        for (slot, expected) in [0x1234, 0x2345, 0x3456, 7, 91].into_iter().enumerate() {
            assert_eq!(bridge_word(&mut image, output + instance + (slot * width) as u64, width), expected);
        }
        let saved_name = bridge_word(&mut image, output + instance + (5 * width) as u64, width);
        assert_ne!(saved_name, class_name);
        assert_eq!(bridge_word(&mut image, saved_name, 2), u64::from(b'C'));
        assert_eq!(bridge_word(&mut image, output + size, 4), 0xfeed_beef);
        assert_eq!(bridge_value(&mut image, "user32.dll", "GetClassInfoW", &[0x2222, atom, output], &mut services), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1411);
        assert_eq!(bridge_value(&mut image, "user32.dll", "GetClassInfoW", &[0x1234, atom, 1], &mut services), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);
    }
}

#[test]
fn user32_clipboard_releases_replaced_and_cleared_handles_in_both_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let mut services = IoServices::new(DesktopBridgeHost::new());
        let initial = win32_value(&mut image, "kernel32.dll", "GlobalAlloc", &[2, 32]);
        let next = win32_value(&mut image, "kernel32.dll", "GlobalAlloc", &[2, 32]);
        bridge_text(&mut image, initial, "文本", true);
        bridge_text(&mut image, next, "New text", true);
        assert_eq!(bridge_value(&mut image, "user32.dll", "SetClipboardData", &[13, initial], &mut services), initial);
        assert_eq!(services.host.requests.last().unwrap().string(0), Some("文本"));
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GlobalFree", &[initial]), initial);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 6);
        assert_eq!(bridge_value(&mut image, "user32.dll", "SetClipboardData", &[13, next], &mut services), next);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GlobalLock", &[initial]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GlobalLock", &[next]), next);
        assert_eq!(bridge_value(&mut image, "user32.dll", "EmptyClipboard", &[], &mut services), 1);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GlobalLock", &[next]), 0);
    }
}

#[test]
fn user32_work_area_writes_a_rect_in_both_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let mut services = IoServices::new(DesktopBridgeHost::new());
        let rect = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        bridge_put(&mut image, rect + 16, 0xfeed_beef, 4);
        assert_eq!(bridge_value(&mut image, "user32.dll", "SystemParametersInfoW", &[48, 0, rect, 0], &mut services), 1);
        for (index, value) in [0, 0, 1024, 728, 0xfeed_beef].into_iter().enumerate() {
            assert_eq!(bridge_word(&mut image, rect + (index * 4) as u64, 4), value);
        }
        assert_eq!(bridge_value(&mut image, "user32.dll", "SystemParametersInfoW", &[48, 0, 1, 0], &mut services), 0);
    }
}

#[test]
fn user32_pointer_coordinates_use_signed_win32_points_on_both_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let mut services = IoServices::new(DesktopBridgeHost::new());
        let point = image.thread.context.reg(X86Reg::Rsp) - 0x800;
        bridge_put(&mut image, point + 8, 0x7654_3210, 4);
        assert_eq!(bridge_value(&mut image, "user32.dll", "GetCursorPos", &[point], &mut services), 1);
        assert_eq!((bridge_word(&mut image, point, 4), bridge_word(&mut image, point + 4, 4)), (310, 205));
        assert_eq!(bridge_value(&mut image, "user32.dll", "ScreenToClient", &[43, point], &mut services), 0);
        assert_eq!((bridge_word(&mut image, point, 4), bridge_word(&mut image, point + 4, 4)), (310, 205));
        assert_eq!(bridge_value(&mut image, "user32.dll", "ScreenToClient", &[42, point], &mut services), 1);
        assert_eq!(bridge_word(&mut image, point, 4), 10);
        assert_eq!(bridge_word(&mut image, point + 4, 4) as i32, -3);
        assert_eq!(bridge_word(&mut image, point + 8, 4), 0x7654_3210);
        let requests = services.host.requests.len();
        assert_eq!(bridge_value(&mut image, "user32.dll", "GetCursorPos", &[0], &mut services), 0);
        assert_eq!(services.host.requests.len(), requests);
    }
}

#[test]
fn child_window_from_point_passes_the_win32_point_by_value() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let mut services = IoServices::new(DesktopBridgeHost::new());
        let x = (-19i32) as u32;
        let y = 327u32;
        let arguments = if x64 {
            vec![42, (u64::from(y) << 32) | u64::from(x)]
        } else {
            vec![42, u64::from(x), u64::from(y)]
        };
        assert_eq!(bridge_value(&mut image, "user32.dll", "ChildWindowFromPoint", &arguments, &mut services), 73);
        let request = services.host.requests.last().unwrap();
        assert_eq!(request.values[4], dialog_wire::CHILD_WINDOW_FROM_POINT);
        assert_eq!(request.values[5], 42);
        assert_eq!(&request.values[9..11], &[x, y]);
    }
}

fn dialog_resource_fixture(x64: bool, extended: bool, truncated: bool, child: bool) -> Vec<u8> {
    let style = 0x1000_0040u32 | if child { 0x4000_0000 } else { 0 };
    let mut fixture = string_resource_fixture(x64);
    put32(&mut fixture, 0x310, 5);
    put16(&mut fixture, 0x328, 1);
    let mut template = Vec::new();
    if extended {
        template.extend_from_slice(&[1, 0, 0xff, 0xff, 0, 0, 0, 0]);
        template.extend_from_slice(&0u32.to_le_bytes());
        template.extend_from_slice(&style.to_le_bytes());
    } else {
        template.extend_from_slice(&style.to_le_bytes());
        template.extend_from_slice(&0u32.to_le_bytes());
    }
    for field in [if child { 3u16 } else { 1 }, 4, 8, 128, 64, 0, 0] {
        template.extend_from_slice(&field.to_le_bytes());
    }
    for unit in "选项\0".encode_utf16() { template.extend_from_slice(&unit.to_le_bytes()); }
    template.extend_from_slice(&9u16.to_le_bytes());
    if extended { template.extend_from_slice(&[0x90, 0x01, 0, 1]); }
    for unit in "Segoe UI\0".encode_utf16() { template.extend_from_slice(&unit.to_le_bytes()); }
    template.resize(template.len().next_multiple_of(4), 0);
    if extended { template.extend_from_slice(&[0; 8]); }
    template.extend_from_slice(&0x5001_0080u32.to_le_bytes());
    if !extended { template.extend_from_slice(&[0; 4]); }
    for field in [7u16, 8, 76, 14, 100] { template.extend_from_slice(&field.to_le_bytes()); }
    if extended { template.extend_from_slice(&[0; 2]); }
    for field in [0xffffu16, 0x81, 0, 0] { template.extend_from_slice(&field.to_le_bytes()); }
    if child {
        for (id, class) in [(1004u16, "msctls_progress32"), (1016, "SysListView32")] {
            template.resize(template.len().next_multiple_of(4), 0);
            if extended { template.extend_from_slice(&[0; 8]); }
            template.extend_from_slice(&0x5000_0000u32.to_le_bytes());
            if !extended { template.extend_from_slice(&[0; 4]); }
            for unit in [7u16, 24, 76, 14, id] {
                template.extend_from_slice(&unit.to_le_bytes());
            }
            if extended { template.extend_from_slice(&[0; 2]); }
            for unit in class.encode_utf16().chain([0, 0, 0]) {
                template.extend_from_slice(&unit.to_le_bytes());
            }
        }
    }
    if truncated { template.pop(); }
    if child {
        fixture.resize(0x600, 0);
        let section = 0x98 + if x64 { 240 } else { 224 };
        put32(&mut fixture, section + 8, 0x400);
        put32(&mut fixture, section + 16, 0x400);
        put32(&mut fixture, 0x98 + if x64 { 112 } else { 96 } + 20, 0x300);
    }
    put32(&mut fixture, 0x34c, template.len() as u32);
    fixture[0x360..0x360 + template.len()].copy_from_slice(&template);
    fixture
}

#[test]
fn dialog_templates_create_controls_and_end_through_guest_callbacks() {
    for x64 in [false, true] {
        for extended in [false, true] {
            let mut image = GuestImage::load(&dialog_resource_fixture(x64, extended, false, false)).unwrap();
            let mut services = IoServices::new(DesktopBridgeHost::new());
            let output = image.thread.context.reg(X86Reg::Rsp) - 0x800;
            let procedure = win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[0, 4096, 0x3000, 0x40]);
            let end = (win32_catalog::GATEWAY_BASE | win32_test_api_id("user32.dll", "EndDialog")).to_le_bytes();
            let mut code = if x64 {
                vec![0x81, 0xfa, 0x10, 1, 0, 0, 0x75, 0x0d, 0x41, 0x89, 0x09, 0x45, 0x89, 0x41, 4,
                     0xb8, 1, 0, 0, 0, 0xc3, 0x81, 0xfa, 0x11, 1, 0, 0, 0x75, 0x10,
                     0x49, 0x89, 0xca, 0xba, 37, 0, 0, 0, 0xb8]
            } else {
                vec![0x81, 0x7c, 0x24, 8, 0x10, 1, 0, 0, 0x75, 0x17, 0x8b, 0x54, 0x24, 16,
                     0x8b, 0x44, 0x24, 4, 0x89, 2, 0x8b, 0x44, 0x24, 12, 0x89, 0x42, 4,
                     0x31, 0xc0, 0x40, 0xc2, 16, 0, 0x81, 0x7c, 0x24, 8, 0x11, 1, 0, 0, 0x75, 0x16,
                     0x8b, 0x44, 0x24, 4, 0x6a, 37, 0x50, 0x89, 0xe2, 0xb8]
            };
            code.extend(end);
            code.extend_from_slice(if x64 { &[0x0f, 5, 0xc3, 0x31, 0xc0, 0xc3] }
                else { &[0xcd, 0x2e, 0x83, 0xc4, 8, 0xc2, 16, 0, 0x31, 0xc0, 0xc2, 16, 0] });
            assert!(image.memory.write_virt(procedure, &code));
            let stack = image.thread.context.reg(X86Reg::Rsp);
            let args = [0, 1, 0, procedure, output];
            let owner = bridge_value(&mut image, "user32.dll", "CreateDialogParamW", &args, &mut services);
            assert_ne!(owner, 0);
            assert_eq!(win32_u32(&mut image, output), owner as u32);
            let request = services.host.requests.iter().find(|request|
                request.values[4] == 1 && u64::from(request.values[5]) == owner).unwrap();
            assert_eq!(request.values[23], dialog_wire::RESOURCE_DIALOG_WINDOW);
            let client = [request.values[15], request.values[16]];
            assert_eq!(bridge_value(&mut image, "user32.dll", "GetClientRect", &[owner, output + 512], &mut services), 1);
            assert_eq!(win32_u32(&mut image, output + 520), client[0]);
            assert_eq!(win32_u32(&mut image, output + 524), client[1]);
            let edit = bridge_value(&mut image, "user32.dll", "GetDlgItem", &[owner, 100], &mut services);
            assert_ne!(edit, 0);
            assert_eq!(win32_u32(&mut image, output + 4), edit as u32);
            let creation = services.host.requests.iter().find(|request|
                request.values[4] == 1 && u64::from(request.values[5]) == edit).unwrap();
            assert_eq!(creation.values[dialog_wire::CONTROL_HAS_LOGFONT], 1);
            assert_eq!(&creation.text[1][..4], &(-12i32).to_le_bytes());
            assert_eq!(&creation.text[1][16..20], &400i32.to_le_bytes());
            let family = "Segoe UI\0".encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
            assert_eq!(&creation.text[1][28..28 + family.len()], family);
            bridge_text(&mut image, output + 16, "新文本", true);
            assert_eq!(bridge_value(&mut image, "user32.dll", "SetDlgItemTextW", &[owner, 100, output + 16], &mut services), 1);
            assert_eq!(services.host.requests.last().unwrap().string(0), Some("新文本"));
            assert_eq!(win32_value(&mut image, "user32.dll", "EndDialog", &[owner, 99]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1400);

            let args = [0, 1, owner, procedure, output];
            assert_eq!(win32_call_with_services(&mut image, "user32.dll", "DialogBoxParamW", &args, &mut services), ImageRunResult::Yielded);
            assert_eq!(image.run(100, &mut services), ImageRunResult::Yielded);
            let modal = win32_u32(&mut image, output);
            assert_ne!(u64::from(modal), owner);
            services.host.window_event = Some((modal, 0x111, 1));
            assert_eq!(image.run(200, &mut services), ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), 37);
            assert_eq!(image.thread.context.reg(X86Reg::Rsp), stack);
            assert_eq!(win32_value(&mut image, "user32.dll", "IsWindow", &[u64::from(modal)]), 0);
            assert_eq!(win32_value(&mut image, "user32.dll", "IsWindow", &[owner]), 1);
            let owner_updates: Vec<_> = services.host.requests.iter().filter(|request|
                request.values[4] == dialog_wire::ENABLE_WINDOW && u64::from(request.values[5]) == owner)
                .map(|request| request.values[9]).collect();
            assert_eq!(owner_updates, [0, 1]);

            let mut malformed = GuestImage::load(&dialog_resource_fixture(x64, extended, true, false)).unwrap();
            let previous = services.host.requests.len();
            let failure = if x64 { u64::MAX } else { u32::MAX as u64 };
            assert_eq!(bridge_value(&mut malformed, "user32.dll", "DialogBoxParamW", &[0, 1, 0, procedure, 0], &mut services), failure);
            assert_eq!(win32_value(&mut malformed, "kernel32.dll", "GetLastError", &[]), 13);
            assert_eq!(services.host.requests.len(), previous);
        }
    }
}
#[test]
fn unhandled_dialog_paint_validates_the_update_region() {
    for x64 in [false, true] {
        let mut image = GuestImage::load(&dialog_resource_fixture(x64, false, false, false)).unwrap();
        let mut services = IoServices::new(DesktopBridgeHost::new());
        let message = image.thread.context.reg(X86Reg::Rsp) - 0x800;
        let procedure = win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[0, 4096, 0x3000, 0x40]);
        let code: &[u8] = if x64 { &[0x31, 0xc0, 0xc3] } else { &[0x31, 0xc0, 0xc2, 16, 0] };
        assert!(image.memory.write_virt(procedure, code));
        let hwnd = bridge_value(&mut image, "user32.dll", "CreateDialogParamW", &[0, 1, 0, procedure, 0], &mut services);
        assert_ne!(hwnd, 0);
        assert_eq!(bridge_value(&mut image, "user32.dll", "InvalidateRect", &[hwnd, 0, 1], &mut services), 1);
        let paint = [message, hwnd, 0x0f, 0x0f, 1];
        assert_eq!(bridge_value(&mut image, "user32.dll", "PeekMessageW", &paint, &mut services), 1);
        bridge_value(&mut image, "user32.dll", "DispatchMessageW", &[message], &mut services);
        assert_eq!(bridge_value(&mut image, "user32.dll", "PeekMessageW", &paint, &mut services), 0);
    }
}

#[test]
fn child_dialog_resources_create_common_controls_and_receive_filtered_messages() {
    for x64 in [false, true] {
        let mut image = GuestImage::load(&dialog_resource_fixture(x64, true, false, true)).unwrap();
        let mut services = IoServices::new(DesktopBridgeHost::new());
        let stack = image.thread.context.reg(X86Reg::Rsp) - 0x200;
        image.thread.context.set_reg(X86Reg::Rsp, stack);
        let output = stack - 0x800;
        let procedure = win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[0, 4096, 0x3000, 0x40]);
        let code: &[u8] = if x64 { &[0x31, 0xc0, 0xc3] } else { &[0x31, 0xc0, 0xc2, 16, 0] };
        assert!(image.memory.write_virt(procedure, code));
        bridge_text(&mut image, output + 0x100, "Button", true);
        let owner = bridge_value(&mut image, "user32.dll", "CreateWindowExW",
            &[0, output + 0x100, 0, 0x1000_0000, 0, 0, 320, 240, 0, 0, 0, 0], &mut services);
        assert_ne!(owner, 0);
        let child = bridge_value(&mut image, "user32.dll", "CreateDialogParamW",
            &[0, 1, owner, procedure, 0], &mut services);
        assert_ne!(child, 0);
        let progress = bridge_value(&mut image, "user32.dll", "GetDlgItem", &[child, 1004], &mut services);
        let list = bridge_value(&mut image, "user32.dll", "GetDlgItem", &[child, 1016], &mut services);
        for (handle, parent, kind) in [(child, owner, 0), (progress, child, dialog_wire::PROGRESS_CONTROL), (list, child, 1)] {
            assert_ne!(handle, 0);
            let request = services.host.requests.iter().find(|request|
                request.values[4] == 1 && u64::from(request.values[5]) == handle).unwrap();
            assert_eq!(&request.values[6..8], &[parent as u32, kind]);
        }
        for (message, wparam, lparam) in [
            (dialog_wire::PBM_SETRANGE, 0, 0x7530_0000),
            (dialog_wire::PBM_SETPOS, 42, 0),
            (dialog_wire::PBM_DELTAPOS, u32::MAX, 0),
            (dialog_wire::PBM_SETSTEP, 6, 0),
            (dialog_wire::PBM_STEPIT, 0, 0),
            (dialog_wire::PBM_SETRANGE32, 0, 90_000),
            (dialog_wire::PBM_GETPOS, 0, 0),
        ] {
            bridge_value(&mut image, "user32.dll", "SendMessageW",
                &[progress, u64::from(message), u64::from(wparam), u64::from(lparam)], &mut services);
            let request = services.host.requests.last().unwrap();
            assert_eq!(request.values[4..13],
                [3, progress as u32, 0, 0, message, wparam, 0, lparam, 0]);
        }
        let range = output + 0x300;
        let lower = bridge_value(&mut image, "user32.dll", "SendMessageW",
            &[progress, u64::from(dialog_wire::PBM_GETRANGE), 1, range], &mut services);
        assert_eq!(lower as u32 as i32, -10);
        assert_eq!(bridge_word(&mut image, range, 4) as u32 as i32, -10);
        assert_eq!(bridge_word(&mut image, range + 4, 4), 90);
        let upper = bridge_value(&mut image, "user32.dll", "SendMessageW",
            &[progress, u64::from(dialog_wire::PBM_GETRANGE), 0, 0], &mut services);
        assert_eq!(upper, 90);
        assert_eq!(bridge_value(&mut image, "user32.dll", "PostMessageW", &[list, 0x405, 17, 0], &mut services), 1);
        assert_eq!(bridge_value(&mut image, "user32.dll", "PeekMessageW", &[output, child, 0, 0, 1], &mut services), 1);
        assert_eq!(win32_u32(&mut image, output), list as u32);
        services.host.window_event = Some((progress as u32, 0x409, 0));
        assert_eq!(bridge_value(&mut image, "user32.dll", "PeekMessageW", &[output, progress, 0, 0, 1], &mut services), 1);
        assert_eq!(win32_u32(&mut image, output), progress as u32);
        assert_eq!(bridge_value(&mut image, "user32.dll", "DestroyWindow", &[child], &mut services), 1);
        for handle in [child, progress, list] {
            assert_eq!(win32_value(&mut image, "user32.dll", "IsWindow", &[handle]), 0);
        }
        assert_eq!(win32_value(&mut image, "user32.dll", "IsWindow", &[owner]), 1);
    }
}
#[test]
fn cross_thread_send_message_returns_from_the_receiving_window_procedure() {
    for x64 in [false, true] {
        let mut image = GuestImage::load(&dialog_resource_fixture(x64, true, false, true)).unwrap();
        let mut services = IoServices::new(DesktopBridgeHost::new());
        let stack = image.thread.context.reg(X86Reg::Rsp) - 0x200;
        image.thread.context.set_reg(X86Reg::Rsp, stack);
        let output = stack - 0x1000;
        let code = win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[0, 4096, 0x3000, 0x40]);
        // Return the sum of the message and parameters after WM_INITDIALOG.
        let procedure: &[u8] = if x64 {
            &[0x31, 0xc0, 0x81, 0xfa, 0x10, 0x01, 0, 0, 0x74, 0x07,
                0x42, 0x8d, 0x04, 0x02, 0x44, 0x01, 0xc8, 0xc3]
        } else {
            &[0x31, 0xc0, 0x81, 0x7c, 0x24, 8, 0x10, 0x01, 0, 0, 0x74, 0x0c,
                0x8b, 0x44, 0x24, 8, 0x03, 0x44, 0x24, 12, 0x03, 0x44, 0x24, 16, 0xc2, 16, 0]
        };
        assert!(image.memory.write_virt(code, procedure));
        bridge_text(&mut image, output + 0x200, "Button", true);
        let owner = bridge_value(&mut image, "user32.dll", "CreateWindowExW",
            &[0, output + 0x200, 0, 0x1000_0000, 0, 0, 320, 240, 0, 0, 0, 0], &mut services);
        assert_ne!(owner, 0);
        let hwnd = bridge_value(&mut image, "user32.dll", "CreateDialogParamW",
            &[0, 1, owner, code, 0], &mut services);
        assert_ne!(hwnd, 0);
        let mut worker = if x64 { vec![0x48, 0x89, 0xcb] } else { vec![0x8b, 0x5c, 0x24, 4] };
        thread_inline_api(&mut worker, x64, "SendMessageW", &[hwnd, 0, 0, 0x1234]);
        worker.extend_from_slice(&[0x89, 0x03]);
        thread_inline_api(&mut worker, x64, "SendMessageW", &[hwnd, 0x0404, 0x11, 0x2222]);
        worker.extend_from_slice(&[0x89, 0x43, 4]);
        worker.extend_from_slice(if x64 { &[0xc3] } else { &[0xc2, 4, 0] });
        assert!(image.memory.write_virt(code + 0x100, &worker));
        assert_ne!(win32_value(&mut image, "kernel32.dll", "CreateThread",
            &[0, 0, code + 0x100, output, 0, 0]), 0);
        let mut pump = Vec::new();
        // Sent messages are delivered independently of posted-message filters.
        thread_inline_api(&mut pump, x64, "PeekMessageW", &[output + 0x100, hwnd, 0x100, 0x100]);
        pump.extend_from_slice(&[0xeb, 0u8.wrapping_sub(pump.len() as u8 + 2)]);
        assert!(image.memory.write_virt(code + 0x200, &pump));
        image.thread.context.rip = code + 0x200;
        for _ in 0..10 {
            assert_eq!(image.run(10_000, &mut services), ImageRunResult::Yielded);
            if win32_u32(&mut image, output + 4) != 0 { break; }
        }
        assert_eq!(win32_u32(&mut image, output), 0x1234);
        assert_eq!(win32_u32(&mut image, output + 4), 0x0404 + 0x11 + 0x2222);
    }
}

#[test]
fn foreground_window_returns_the_desktop_selection_in_both_guest_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let mut services = IoServices::new(DesktopBridgeHost::new());
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[0xbeef]);
        for hwnd in [0, 0xabcd_1234, 0] {
            services.host.foreground_window = hwnd;
            assert_eq!(bridge_value(&mut image, "user32.dll", "GetForegroundWindow", &[], &mut services), u64::from(hwnd));
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0xbeef);
        }
        assert_eq!(services.host.requests.len(), 3);
        assert!(services.host.requests.iter().all(|packet| {
            packet.values[0] == dialog_wire::WINDOW
                && packet.values[4] == dialog_wire::FOREGROUND_WINDOW
                && packet.values[5] == 0
        }));
    }
}
#[test]
fn reports_the_installed_keyboard_layout_in_both_guest_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let width = if x64 { 8 } else { 4 };
        let output = image.thread.context.reg(X86Reg::Rsp) - 0x3000;
        let thread = u64::from(image.thread_id());
        for id in [0, thread] {
            assert_eq!(win32_value(&mut image, "user32.dll", "GetKeyboardLayout", &[id]), 0x0409_0409);
        }
        assert_eq!(win32_value(&mut image, "user32.dll", "GetKeyboardLayout", &[u32::MAX.into()]), 0);
        assert_eq!(win32_value(&mut image, "user32.dll", "GetKeyboardLayoutList", &[0, 0]), 1);
        bridge_put(&mut image, output + width as u64, 0xff, 1);
        assert_eq!(win32_value(&mut image, "user32.dll", "GetKeyboardLayoutList", &[2, output]), 1);
        assert_eq!(bridge_word(&mut image, output, width), 0x0409_0409);
        assert_eq!(bridge_word(&mut image, output + width as u64, 1), 0xff);
        for (name, expected) in [
            ("GetKeyboardLayoutNameA", b"00000409\0".to_vec()),
            ("GetKeyboardLayoutNameW", "00000409\0".encode_utf16().flat_map(u16::to_le_bytes).collect()),
        ] {
            assert_eq!(win32_value(&mut image, "user32.dll", name, &[output]), 1);
            let mut actual = vec![0; expected.len()];
            assert_eq!(image.memory.read_virt(output, &mut actual), expected.len());
            assert_eq!(actual, expected);
            assert_eq!(win32_value(&mut image, "user32.dll", name, &[0]), 0);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);
        }
    }
}
#[test]
fn copied_modal_success_cancel_and_layouts_in_both_guest_abis(){
    for x64 in [false,true]{for wide in [false,true]{
        let mut image=win32_image(x64);let mut services=IoServices::new(DesktopBridgeHost::new());
        let base=image.thread.context.reg(X86Reg::Rsp)-0x3000;let width=if x64{8}else{4};let suffix=if wide{'W'}else{'A'};
        for(stem,size)in [("GetOpenFileName",if x64{152}else{88}),("GetSaveFileName",if x64{152}else{88}),("ChooseFont",if x64{104}else{60}),("ChooseColor",if x64{72}else{36}),("PageSetupDlg",if x64{128}else{84})]{
            assert!(image.memory.write_virt(base,&vec![0;size]));bridge_put(&mut image,base,size as u64,4);
            let out=base+0x400;assert!(image.memory.write_virt(out,&[0;512]));
            let pointer=if stem.starts_with("Get"){if x64{48}else{28}}else if stem=="ChooseFont"{if x64{24}else{12}}else if stem=="ChooseColor"{if x64{32}else{16}}else{0};
            if pointer!=0{bridge_put(&mut image,base+pointer,out,width);}
            if stem.starts_with("Get"){
                bridge_put(&mut image,base+if x64{56}else{32},128,4);
                bridge_text(&mut image,base+0x800,"txt",wide);
                bridge_put(&mut image,base+if x64{104}else{60},base+0x800,width);
            }
            if stem=="PageSetupDlg"{bridge_put(&mut image,base+if x64{60}else{44},123,4);}
            let api=format!("{stem}{suffix}");
            services.host.reply=dialog_wire::CANCELLED;
            let before=bridge_word(&mut image,out,8);
            assert_eq!(bridge_value(&mut image,"comdlg32.dll",&api,&[base],&mut services),0);
            assert_eq!(win32_value(&mut image,"comdlg32.dll","CommDlgExtendedError",&[]),0);
            assert_eq!(bridge_word(&mut image,out,8),before);
            services.host.reply=dialog_wire::ACCEPTED;
            assert_eq!(bridge_value(&mut image,"comdlg32.dll",&api,&[base],&mut services),1,"{api}");
            let request=services.host.requests.last().unwrap();
            match stem{
                "GetOpenFileName"|"GetSaveFileName"=>{assert_eq!(request.string(3),Some("txt"));assert_eq!(bridge_word(&mut image,base+if x64{100}else{56},2),13);assert_eq!(bridge_word(&mut image,base+if x64{102}else{58},2),19);},
                "ChooseFont"=>{assert_eq!(bridge_word(&mut image,out,4),(-24i32)as u32 as u64);assert_eq!(bridge_word(&mut image,out+16,4),700);assert_eq!(bridge_word(&mut image,out+20,1),1);},
                "ChooseColor"=>{assert_eq!(bridge_word(&mut image,base+if x64{24}else{12},4),0x112233);assert_eq!(bridge_word(&mut image,out,4),0x998877);},
                _=>{assert_eq!(request.values[8],123);assert_eq!(bridge_word(&mut image,base+if x64{60}else{44},4),100);assert_eq!(bridge_word(&mut image,base+if x64{72}else{56},4),400);}
            }
        }
    }}
}
#[test]
fn printer_default_handles_page_state_and_failed_enddoc_retry(){
 for x64 in [false,true]{for wide in [false,true]{
    let mut image=win32_image(x64);let sp=image.thread.context.reg(X86Reg::Rsp)-0x200;image.thread.context.set_reg(X86Reg::Rsp,sp);let mut services=IoServices::new(DesktopBridgeHost::new());let width=if x64{8}else{4};let base=image.thread.context.reg(X86Reg::Rsp)-0x3000;
    let size=if x64{120}else{66};assert!(image.memory.write_virt(base,&vec![0;size]));bridge_put(&mut image,base,size as u64,4);bridge_put(&mut image,base+if x64{40}else{20},0x500,4);
    let api=if wide{"PrintDlgW"}else{"PrintDlgA"};
    assert_eq!(bridge_value(&mut image,"comdlg32.dll",api,&[base],&mut services),1);
    assert!(services.host.requests.is_empty(),"RETURNDEFAULT must not open a modal");
    let dm=bridge_word(&mut image,base+if x64{16}else{8},width);let dn=bridge_word(&mut image,base+if x64{24}else{12},width);let dc=bridge_word(&mut image,base+if x64{32}else{16},width);
    assert_ne!(dc,0);assert_eq!(win32_value(&mut image,"kernel32.dll","GlobalLock",&[dm]),dm);assert_eq!(win32_value(&mut image,"kernel32.dll","GlobalLock",&[dn]),dn);
    assert_eq!(bridge_word(&mut image,dm+if wide{68}else{36},2),if wide{220}else{156});
    assert_eq!(bridge_value(&mut image,"gdi32.dll","StartPage",&[dc],&mut services),0);
    let size=if x64{40}else{20};assert!(image.memory.write_virt(base+0x400,&vec![0;size]));bridge_put(&mut image,base+0x400,size as u64,4);
    let start=if wide{"StartDocW"}else{"StartDocA"};assert_eq!(bridge_value(&mut image,"gdi32.dll",start,&[dc,base+0x400],&mut services),1);
    assert_eq!(bridge_value(&mut image,"gdi32.dll","StartPage",&[dc],&mut services),1);
    bridge_text(&mut image,base+0x800,"Hello (printer)",wide);let text=if wide{"TextOutW"}else{"TextOutA"};assert_eq!(bridge_value(&mut image,"gdi32.dll",text,&[dc,20,30,base+0x800,15],&mut services),1);
    assert_eq!(bridge_value(&mut image,"gdi32.dll","EndDoc",&[dc],&mut services),0);
    assert!(services.host.jobs.is_empty());assert_eq!(bridge_value(&mut image,"gdi32.dll","EndPage",&[dc],&mut services),1);
    services.host.print_error=true;assert_eq!(bridge_value(&mut image,"gdi32.dll","EndDoc",&[dc],&mut services),0);
    services.host.print_error=false;assert_eq!(bridge_value(&mut image,"gdi32.dll","EndDoc",&[dc],&mut services),71);
    assert_eq!(services.host.jobs[0],services.host.jobs[1]);let ps=String::from_utf8(services.host.jobs[1].clone()).unwrap();assert!(ps.contains("Hello \\(printer\\)"));assert_eq!(ps.matches("%%Trailer").count(),1);assert!(ps.ends_with("%%EOF\n"));
    assert_eq!(bridge_value(&mut image,"gdi32.dll","DeleteDC",&[dc],&mut services),1);assert_eq!(win32_value(&mut image,"kernel32.dll","GlobalFree",&[dm]),0);assert_eq!(win32_value(&mut image,"kernel32.dll","GlobalFree",&[dn]),0);
 }}
}
#[test]
fn printer_abort_callback_cancels_before_spooling_in_both_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let mut services = IoServices::new(DesktopBridgeHost::new());
        let sp = image.thread.context.reg(X86Reg::Rsp);
        let scratch = sp - 0x1000;
        bridge_text(&mut image, scratch, "NT61 PostScript Document Writer", true);
        let dc = bridge_value(&mut image, "gdi32.dll", "CreateDCW", &[0, scratch, 0, 0], &mut services);
        assert_ne!(dc, 0);
        let info = scratch + 0x100;
        let size = if x64 { 40 } else { 20 };
        assert!(image.memory.write_virt(info, &vec![0; size]));
        bridge_put(&mut image, info, size as u64, 4);
        let procedure = win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[0, 4096, 0x3000, 0x40]);
        let mut code = if x64 { vec![0x89, 0xc8, 0x09, 0xd0] } else { vec![0x8b, 0x44, 0x24, 4, 0x0b, 0x44, 0x24, 8] };
        code.push(0x3d);
        code.extend_from_slice(&(dc as u32).to_le_bytes());
        code.extend_from_slice(&[0x0f, 0x95, 0xc0, 0x0f, 0xb6, 0xc0]);
        code.extend_from_slice(if x64 { &[0xc3] } else { &[0xc2, 8, 0] });
        assert!(image.memory.write_virt(procedure, &code));
        assert_eq!(bridge_value(&mut image, "gdi32.dll", "SetAbortProc", &[0, procedure], &mut services), u32::MAX as u64);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 6);
        assert_eq!(bridge_value(&mut image, "gdi32.dll", "SetAbortProc", &[dc, procedure], &mut services), 1);
        for cancelled in [true, false] {
            if !cancelled {
                assert_eq!(bridge_value(&mut image, "gdi32.dll", "SetAbortProc", &[dc, 0], &mut services), 1);
            }
            assert_eq!(bridge_value(&mut image, "gdi32.dll", "StartDocW", &[dc, info], &mut services), 1);
            for api in ["StartPage", "EndPage"] {
                assert_eq!(bridge_value(&mut image, "gdi32.dll", api, &[dc], &mut services), 1);
            }
            assert_eq!(bridge_value(&mut image, "gdi32.dll", "EndDoc", &[dc], &mut services), if cancelled { 0 } else { 71 });
            assert_eq!(image.thread.context.reg(X86Reg::Rsp), sp);
            assert_eq!(services.host.jobs.len(), usize::from(!cancelled));
            if cancelled {
                assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 63);
            }
        }
    }
}

#[test]
fn window_position_flags_preserve_client_dimensions_in_both_abis() {
    use dialog_wire as wire;

    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let mut services = IoServices::new(DesktopBridgeHost::new());
        let stack = image.thread.context.reg(X86Reg::Rsp) - 0x200;
        image.thread.context.set_reg(X86Reg::Rsp, stack);
        let class = stack - 0x1000;
        let rect = class + 0x100;
        bridge_text(&mut image, class, "Button", true);
        let hwnd = bridge_value(&mut image, "user32.dll", "CreateWindowExW",
            &[0, class, 0, 0x10000000, 0, 0, 300, 200, 0, 0, 0, 0], &mut services);
        assert_ne!(hwnd, 0);

        for (flags, expected) in [(wire::SWP_NOSIZE, (288, 164)), (wire::SWP_NOMOVE, (308, 184))] {
            assert_eq!(bridge_value(&mut image, "user32.dll", "SetWindowPos",
                &[hwnd, 0, 90, 80, 320, 220, u64::from(flags | 0x14)], &mut services), 1);
            let request = services.host.requests.last().unwrap();
            assert_eq!((request.values[4], request.values[9]), (7, flags));
            assert_eq!(bridge_value(&mut image, "user32.dll", "GetClientRect", &[hwnd, rect], &mut services), 1);
            assert_eq!((bridge_word(&mut image, rect + 8, 4), bridge_word(&mut image, rect + 12, 4)), expected);
        }
    }
}

#[test]
fn button_style_message_updates_only_type_bits_in_both_abis() {
    use dialog_wire as wire;

    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let mut services = IoServices::new(DesktopBridgeHost::new());
        let stack = image.thread.context.reg(X86Reg::Rsp) - 0x200;
        image.thread.context.set_reg(X86Reg::Rsp, stack);
        let class = stack - 0x1000;
        bridge_text(&mut image, class, "Button", true);
        let style = 0x10002000;
        let hwnd = bridge_value(&mut image, "user32.dll", "CreateWindowExW",
            &[0, class, 0, style, 0, 0, 100, 30, 0, 0, 0, 0], &mut services);
        assert_ne!(hwnd, 0);

        let user_data = (-21i32) as u32 as u64;
        assert_eq!(bridge_value(&mut image, "user32.dll", "SetWindowLongA",
            &[hwnd, user_data, 0x87654321], &mut services), 0);
        assert_eq!(bridge_value(&mut image, "user32.dll", "GetWindowLongW",
            &[hwnd, user_data], &mut services), 0x87654321);
        assert_eq!(bridge_value(&mut image, "user32.dll", "SetWindowLongW",
            &[hwnd, user_data, 0x12345678], &mut services), 0x87654321);
        assert_eq!(bridge_value(&mut image, "user32.dll", "GetWindowLongA",
            &[hwnd, user_data], &mut services), 0x12345678);

        for (api, button_type, redraw) in [("SendMessageW", wire::BS_DEFPUSHBUTTON, 1), ("SendMessageA", 0, 0)] {
            assert_eq!(bridge_value(&mut image, "user32.dll", api,
                &[hwnd, u64::from(wire::BM_SETSTYLE), u64::from(button_type | 0x100), redraw], &mut services), 0);
            let request = services.host.requests.last().unwrap();
            assert_eq!(request.values[8..13], [wire::BM_SETSTYLE, button_type, 0, redraw as u32, 0]);
            assert_eq!(bridge_value(&mut image, "user32.dll", "GetWindowLongW",
                &[hwnd, (-16i32) as u32 as u64], &mut services), style | u64::from(button_type));
        }

        let true_value = if x64 { 1u64 << 32 } else { 1u64 << 31 };
        assert_eq!(bridge_value(&mut image, "user32.dll", "SendMessageW",
            &[hwnd, u64::from(wire::BM_SETSTATE), true_value, 0x1234], &mut services), 0);
        let request = services.host.requests.last().unwrap();
        assert_eq!(request.values[8..13], [wire::BM_SETSTATE, 1, 0, 0, 0]);
        assert_eq!(bridge_value(&mut image, "user32.dll", "SendMessageA",
            &[hwnd, u64::from(wire::BM_GETSTATE), 0, 0], &mut services), u64::from(wire::BST_PUSHED));
    }
}

#[test]
fn hwnd_callbacks_create_synchronously_and_restore_both_abi_stacks(){
 for x64 in [false,true]{
    let mut image=win32_image(x64);let sp=image.thread.context.reg(X86Reg::Rsp)-0x200;image.thread.context.set_reg(X86Reg::Rsp,sp);let mut services=IoServices::new(DesktopBridgeHost::new());let width=if x64{8}else{4};let base=image.thread.context.reg(X86Reg::Rsp)-0x3000;
    let procedure=win32_value(&mut image,"kernel32.dll","VirtualAlloc",&[0,4096,0x3000,0x40]);
    // NCCREATE returns TRUE, CREATE returns zero, other messages return 42.
    let code:Vec<u8>=if x64{vec![0x81,0xfa,0x81,0,0,0,0x74,0x0b,0x83,0xfa,1,0x74,0x0c,0xb8,42,0,0,0,0xc3,0xb8,1,0,0,0,0xc3,0x31,0xc0,0xc3]}else{vec![0x8b,0x44,0x24,8,0x3d,0x81,0,0,0,0x74,0x0d,0x83,0xf8,1,0x74,0x10,0xb8,42,0,0,0,0xc2,16,0,0xb8,1,0,0,0,0xc2,16,0,0x31,0xc0,0xc2,16,0]};
    assert!(image.memory.write_virt(procedure,&code));let size=if x64{80}else{48};assert!(image.memory.write_virt(base,&vec![0;size]));bridge_put(&mut image,base,size as u64,4);bridge_put(&mut image,base+8,procedure,width);bridge_text(&mut image,base+0x400,"GuestClass",true);bridge_put(&mut image,base+if x64{64}else{40},base+0x400,width);
    let atom=bridge_value(&mut image,"user32.dll","RegisterClassExW",&[base],&mut services);assert_ne!(atom,0);let old_sp=image.thread.context.reg(X86Reg::Rsp);
    let hwnd=bridge_value(&mut image,"user32.dll","CreateWindowExW",&[0,atom,0,0x10000000,10,20,640,480,0,0,0,0x1234],&mut services);assert_ne!(hwnd,0);assert_eq!(image.thread.context.reg(X86Reg::Rsp),old_sp);
    let title = base + 0x500;
    bridge_text(&mut image, title, "Second", true);
    let second_window = bridge_value(&mut image, "user32.dll", "CreateWindowExW",
        &[0, atom, title, 0x10000000, 20, 30, 320, 240, 0, 0, 0, 0], &mut services);
    let child_window = bridge_value(&mut image, "user32.dll", "CreateWindowExW",
        &[0, atom, title, 0x50000000, 0, 0, 20, 20, hwnd, 7, 0, 0], &mut services);
    assert_ne!(second_window, 0);
    assert_ne!(child_window, 0);
    let edit_class = base + 0x700;
    bridge_text(&mut image, edit_class, "Edit", true);
    let edit = bridge_value(&mut image, "user32.dll", "CreateWindowExW",
        &[0, edit_class, 0, 0x50000000, 0, 0, 20, 20, hwnd, 8, 0, 0], &mut services);
    assert_ne!(edit, 0);
    assert_eq!(bridge_value(&mut image, "user32.dll", "SendMessageW",
        &[edit, u64::from(dialog_wire::WM_VSCROLL), 6, 0], &mut services), 0);
    let scroll = services.host.requests.last().unwrap();
    assert_eq!(scroll.values[8..13], [dialog_wire::WM_VSCROLL, 6, 0, 0, 0]);
    let message = base + 0x900;
    assert_eq!(bridge_value(&mut image, "user32.dll", "GetMessagePos", &[], &mut services), 0);
    services.host.window_event = Some((hwnd as u32, 0x0200, 0));
    assert_eq!(bridge_value(&mut image, "user32.dll", "PeekMessageW", &[message, hwnd, 0, 0, 1], &mut services), 1);
    let point = message + if x64 { 36 } else { 20 };
    assert_eq!(bridge_word(&mut image, point, 4), (-32i32) as u32 as u64);
    assert_eq!(bridge_word(&mut image, point + 4, 4), 127);
    assert_eq!(bridge_value(&mut image, "user32.dll", "GetMessagePos", &[], &mut services), 0x007f_ffe0);
    let timer = bridge_value(&mut image, "user32.dll", "SetTimer", &[0, 0, 1, procedure], &mut services);
    assert_ne!(timer, 0);
    let timer_message = [message, 0, 0x113, 0x113];
    let peek_timer = |image: &mut GuestImage, services: &mut IoServices<DesktopBridgeHost>, remove| {
        bridge_value(image, "user32.dll", "PeekMessageW",
            &[timer_message[0], 0, 0x113, 0x113, remove], services)
    };
    services.host.uptime_ms = 9;
    assert_eq!(peek_timer(&mut image, &mut services, 1), 0);
    services.host.uptime_ms = 10;
    assert_eq!(peek_timer(&mut image, &mut services, 0), 1);
    assert_eq!(peek_timer(&mut image, &mut services, 1), 1);
    assert_eq!(bridge_word(&mut image, point - 4, 4), 10);
    assert_eq!(bridge_word(&mut image, message + if x64 { 16 } else { 8 }, width), timer);
    assert_eq!(bridge_word(&mut image, message + if x64 { 24 } else { 12 }, width), procedure);
    assert_eq!(bridge_value(&mut image, "user32.dll", "DispatchMessageW", &[message], &mut services), 0);
    assert_eq!(image.thread.context.reg(X86Reg::Rsp), old_sp);
    assert_eq!(peek_timer(&mut image, &mut services, 1), 0);
    assert_eq!(bridge_value(&mut image, "user32.dll", "KillTimer", &[0, timer], &mut services), 1);
    services.host.uptime_ms = 20;
    assert_eq!(peek_timer(&mut image, &mut services, 1), 0);
    for (enabled, style) in [(0, 0x40000000), (1, 0x50000000)] {
        assert_eq!(bridge_value(&mut image, "user32.dll", "SendMessageW", &[edit, 0xb, enabled, 0], &mut services), 0);
        assert_eq!(bridge_value(&mut image, "user32.dll", "GetWindowLongW", &[edit, (-16i32) as u32 as u64], &mut services), style);
        let request = services.host.requests.last().unwrap();
        assert_eq!(request.values[4], 5);
        assert_eq!(request.values[9], if enabled == 0 { 0 } else { 5 });
    }
    let logical = base + 0xc00;
    assert!(image.memory.write_virt(logical, &[0; 16]));
    bridge_put(&mut image, logical + 4, 0x00112233, 4);
    let brush = bridge_value(&mut image, "gdi32.dll", "CreateBrushIndirect", &[logical], &mut services);
    assert_ne!(brush, 0);
    let dc = bridge_value(&mut image, "user32.dll", "GetDC", &[hwnd], &mut services);
    assert_ne!(dc, 0);
    assert_eq!(bridge_value(&mut image, "gdi32.dll", "SetBkColor", &[dc, 0x00112233], &mut services), 0xffffff);
    for (offset, value) in [(-2i32), 3, 20, 30].into_iter().enumerate() {
        bridge_put(&mut image, logical + offset as u64 * 4, value as u32 as u64, 4);
    }
    assert_eq!(bridge_value(&mut image, "user32.dll", "FillRect", &[dc, logical, brush], &mut services), 1);
    let fill = services.host.requests.last().unwrap();
    assert_eq!(fill.values[4], dialog_wire::FILL_CLIENT_RECT);
    assert_eq!(fill.values[20..25], [(-2i32) as u32, 3, 20, 30, 0x00332211]);
    assert_eq!(bridge_value(&mut image, "gdi32.dll", "DeleteObject", &[brush], &mut services), 1);
    assert_eq!(bridge_value(&mut image, "user32.dll", "FillRect", &[dc, logical, brush], &mut services), 0);
    assert_eq!(bridge_value(&mut image, "user32.dll", "ReleaseDC", &[hwnd, dc], &mut services), 1);
    assert_eq!(bridge_value(&mut image, "user32.dll", "FillRect", &[dc, logical, 3], &mut services), 0);
    let legacy_class = base + 0x900;
    let legacy_name = base + 0xa00;
    assert!(image.memory.write_virt(legacy_class, &[0; 72]));
    bridge_text(&mut image, legacy_name, "LegacyClass", true);
    bridge_put(&mut image, legacy_class + if x64 { 8 } else { 4 }, procedure, width);
    bridge_put(&mut image, legacy_class + if x64 { 64 } else { 36 }, legacy_name, width);
    let legacy_atom = bridge_value(&mut image, "user32.dll", "RegisterClassW", &[legacy_class], &mut services);
    assert_ne!(legacy_atom, 0);
    assert_ne!(legacy_atom, atom);
    assert_eq!(bridge_value(&mut image, "user32.dll", "RegisterClassW", &[legacy_class], &mut services), 0);
    assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1410);
    assert_eq!(bridge_value(&mut image, "user32.dll", "FindWindowExW", &[hwnd, 0, 0, 0], &mut services), edit);
    assert_eq!(bridge_value(&mut image, "user32.dll", "FindWindowExW", &[hwnd, edit, atom, title], &mut services), child_window);
    assert_eq!(bridge_value(&mut image, "user32.dll", "FindWindowExW", &[hwnd, second_window, atom, title], &mut services), 0);
    assert_eq!(bridge_value(&mut image, "user32.dll", "CallWindowProcW", &[procedure, hwnd, 0x400, 11, 22], &mut services), 42);
    assert_eq!(image.thread.context.reg(X86Reg::Rsp), old_sp);
    let result_address = base + 0xd00;
    bridge_put(&mut image, result_address + width as u64, 0x1234_abcd, 4);
    assert_eq!(bridge_value(&mut image, "user32.dll", "SendMessageTimeoutW",
        &[hwnd, 0x400, 11, 22, 2, 25, result_address], &mut services), 1);
    assert_eq!(bridge_word(&mut image, result_address, width), 42);
    assert_eq!(bridge_word(&mut image, result_address + width as u64, 4), 0x1234_abcd);
    assert_eq!(image.thread.context.reg(X86Reg::Rsp), old_sp);
    assert_eq!(bridge_value(&mut image, "user32.dll", "SendMessageTimeoutW",
        &[hwnd, 0x400, 11, 22, 2, 25, 1], &mut services), 0);
    assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);
    assert_eq!(bridge_value(&mut image, "user32.dll", "SendMessageTimeoutW",
        &[edit, 0x000b, 1, 0, 0, 25, result_address], &mut services), 1);
    assert_eq!(bridge_word(&mut image, result_address, width), 0);

    let menu = bridge_value(&mut image, "user32.dll", "CreatePopupMenu", &[], &mut services);
    assert_ne!(menu, 0);
    let label = base + 0xe00;
    bridge_text(&mut image, label, "退出", true);
    assert_eq!(bridge_value(&mut image, "user32.dll", "AppendMenuW", &[menu, 3, 42, label], &mut services), 1);
    assert_eq!(bridge_value(&mut image, "user32.dll", "AppendMenuW", &[menu, 0x800, 0, 1], &mut services), 1);
    assert_eq!(bridge_value(&mut image, "user32.dll", "GetMenuState", &[menu, 1, 0x400], &mut services), 0x800);
    assert_eq!(bridge_value(&mut image, "user32.dll", "GetMenuState", &[menu, 42, 0], &mut services), 3);
    assert_eq!(bridge_value(&mut image, "user32.dll", "GetMenuStringW", &[menu, 42, label + 16, 2, 0], &mut services), 1);
    assert_eq!(bridge_word(&mut image, label + 16, 2), u64::from('退' as u32));
    assert_eq!(bridge_word(&mut image, label + 18, 2), 0);
    assert_eq!(bridge_value(&mut image, "user32.dll", "DestroyMenu", &[menu], &mut services), 1);
    assert_eq!(bridge_value(&mut image, "user32.dll", "AppendMenuW", &[menu, 0, 42, label], &mut services), 0);
    assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1401);
    let bounds = base + 0xb00;
    assert_eq!(bridge_value(&mut image, "user32.dll", "GetWindowRect", &[hwnd, bounds], &mut services), 1);
    let coordinates = [0, 4, 8, 12].map(|offset| bridge_word(&mut image, bounds + offset, 4) as i32);
    assert_eq!(coordinates, [-12, 13, 628, 493]);
    assert_eq!(bridge_value(&mut image, "user32.dll", "GetWindowRect", &[hwnd, 1], &mut services), 0);
    for (handle, visible) in [(hwnd, 1), (second_window, 0), (0, 0)] {
        assert_eq!(bridge_value(&mut image, "user32.dll", "IsWindowVisible", &[handle], &mut services), visible);
    }
    let selection = base + 0x800;
    assert_eq!(bridge_value(&mut image, "user32.dll", "SendMessageW",
        &[edit, 0x00c9, 0, 0], &mut services), 0);
    bridge_put(&mut image, selection + 8, 0x1122_3344, 4);
    assert_eq!(bridge_value(&mut image, "user32.dll", "SendMessageW",
        &[edit, 0x00b0, selection, selection + 4], &mut services), 0x000c_0005);
    assert_eq!(bridge_word(&mut image, selection, 4), 5);
    assert_eq!(bridge_word(&mut image, selection + 4, 4), 12);
    assert_eq!(bridge_word(&mut image, selection + 8, 4), 0x1122_3344);
    assert_eq!(bridge_value(&mut image, "user32.dll", "SendMessageW",
        &[edit, 0x00b0, 0, 0], &mut services), 0x000c_0005);
    bridge_text(&mut image, title, "sECOND", true);
    let class_query = base + 0x600;
    bridge_text(&mut image, class_query, "guestclass", true);
    for class in [0, atom, class_query] {
        assert_eq!(bridge_value(&mut image, "user32.dll", "FindWindowW", &[class, title], &mut services), second_window);
    }
    assert_eq!(bridge_value(&mut image, "user32.dll", "FindWindowW", &[0xffff, title], &mut services), 0);
    assert_eq!(bridge_value(&mut image, "user32.dll", "SetForegroundWindow", &[second_window], &mut services), 0);
    services.host.foreground_window = second_window as u32;
    assert_eq!(bridge_value(&mut image, "user32.dll", "SetForegroundWindow", &[second_window], &mut services), 1);
    assert_eq!(bridge_value(&mut image, "user32.dll", "SetForegroundWindow", &[child_window], &mut services), 0);
    let placement = base + 0x600;
    bridge_put(&mut image, placement, 44, 4);
    assert_eq!(bridge_value(&mut image, "user32.dll", "GetWindowPlacement", &[hwnd, placement], &mut services), 1);
    assert_eq!(win32_u32(&mut image, placement + 8), 1);
    assert_eq!(win32_u32(&mut image, placement + 28) as i32, -10);
    assert_eq!(win32_u32(&mut image, placement + 40), 320);
    assert_eq!(bridge_value(&mut image, "user32.dll", "SetWindowPlacement", &[hwnd, placement], &mut services), 1);
    assert_eq!(services.host.requests.last().unwrap().values[26..30], [(-10i32) as u32, 20, 390, 320]);
    let previous = services.host.requests.len();
    bridge_put(&mut image, placement, 48, 4);
    for name in ["GetWindowPlacement", "SetWindowPlacement"] {
        assert_eq!(bridge_value(&mut image, "user32.dll", name, &[hwnd, placement], &mut services), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 87);
    }
    assert_eq!(services.host.requests.len(), previous);
    services.host.iconic_window = second_window as u32;
    win32_value(&mut image, "kernel32.dll", "SetLastError", &[0xbeef]);
    for (handle, expected) in [(hwnd, 0), (second_window, 1), (child_window, 0), (0, 0)] {
        assert_eq!(bridge_value(&mut image, "user32.dll", "IsIconic", &[handle], &mut services), expected);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0xbeef);
    }
    assert_eq!(bridge_value(&mut image, "user32.dll", "GetActiveWindow", &[], &mut services), 0);
    assert_eq!(bridge_value(&mut image, "user32.dll", "SetActiveWindow", &[hwnd], &mut services), 0);
    assert_eq!(services.host.requests.last().unwrap().values[4], dialog_wire::ACTIVATE_WINDOW);
    assert_eq!(bridge_value(&mut image, "user32.dll", "SetActiveWindow", &[second_window], &mut services), hwnd);
    assert_eq!(bridge_value(&mut image, "user32.dll", "SetActiveWindow", &[child_window], &mut services), 0);
    assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1400);
    assert_eq!(bridge_value(&mut image, "user32.dll", "GetActiveWindow", &[], &mut services), second_window);
    assert_eq!(bridge_value(&mut image, "user32.dll", "DestroyWindow", &[second_window], &mut services), 1);
    assert_eq!(bridge_value(&mut image, "user32.dll", "GetActiveWindow", &[], &mut services), 0);
    assert_eq!(bridge_value(&mut image, "user32.dll", "DestroyWindow", &[child_window], &mut services), 1);
    assert_eq!(bridge_value(&mut image, "user32.dll", "SetActiveWindow", &[hwnd], &mut services), 0);
    assert_eq!(bridge_value(&mut image, "user32.dll", "SetActiveWindow", &[0], &mut services), hwnd);
    assert_eq!(bridge_value(&mut image, "user32.dll", "GetActiveWindow", &[], &mut services), 0);
    assert_eq!(bridge_value(&mut image,"user32.dll","SendMessageW",&[hwnd,0x400,11,22],&mut services),42);assert_eq!(image.thread.context.reg(X86Reg::Rsp),old_sp);
    assert_eq!(bridge_value(&mut image,"user32.dll","DestroyWindow",&[hwnd],&mut services),1);assert_eq!(image.thread.context.reg(X86Reg::Rsp),old_sp);
    assert_eq!(win32_value(&mut image,"user32.dll","IsWindow",&[hwnd]),0);
    assert_eq!(win32_value(&mut image,"user32.dll","PostQuitMessage",&[7]),0);
    assert_eq!(bridge_value(&mut image,"user32.dll","PeekMessageW",&[base,0,0,0,0],&mut services),1);assert_eq!(bridge_word(&mut image,base+if x64{8}else{4},4),0x12);
    assert_eq!(bridge_value(&mut image,"user32.dll","GetMessageW",&[base,0,0,0],&mut services),0);
 }
}

#[test]
fn system_metrics_copies_signed_int_index_and_preserves_both_abi_stacks() {
 for x64 in [false,true] {
    let mut image=win32_image(x64);let mut services=IoServices::new(DesktopBridgeHost::new());
    let old_sp=image.thread.context.reg(X86Reg::Rsp);
    for (index,expected) in [(0,1024),(1,768),(68,4),(u32::MAX,0)] {
        assert_eq!(bridge_value(&mut image,"user32.dll","GetSystemMetrics",&[index as u64],&mut services),expected);
        let request=services.host.requests.last().unwrap();
        assert_eq!(request.values[4],dialog_wire::SYSTEM_METRICS);assert_eq!(request.values[6],index);
        assert_eq!(image.thread.context.reg(X86Reg::Rsp),old_sp);
    }
 }
}

#[test]
fn system_colors_copy_colorrefs_signed_indices_and_preserve_last_error_in_both_abis() {
 for x64 in [false,true] {
    let mut image=win32_image(x64);let mut services=IoServices::new(DesktopBridgeHost::new());
    let old_sp=image.thread.context.reg(X86Reg::Rsp);
    win32_value(&mut image,"kernel32.dll","SetLastError",&[0xdead]);
    for (index,expected) in [(2,0xd1b499),(13,0xff9933),(31,0),(u32::MAX,0)] {
        assert_eq!(bridge_value(&mut image,"user32.dll","GetSysColor",&[index as u64],&mut services),expected);
        let request=services.host.requests.last().unwrap();
        assert_eq!(request.values[4],dialog_wire::SYSTEM_COLOR);assert_eq!(request.values[6],index);
        assert_eq!(image.thread.context.reg(X86Reg::Rsp),old_sp);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),0xdead);
    }
 }
}
