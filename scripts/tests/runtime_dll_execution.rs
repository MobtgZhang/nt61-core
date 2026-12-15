use arch::common::btl::{
    ir::DecodeMode,
    memory::GuestMemory,
    nt61::BasicServices,
    pe::{GuestImage, ImageRunResult, ImportResolver},
    runtime::StopReason,
};
use fs::{
    pe::{ImportSymbol, PeImageSpec, SectionSpec},
    win32_dlls,
};

#[derive(Clone, Copy)]
enum Arg {
    Value(u64),
    Slot(u32),
}
struct Program {
    x64: bool,
    base: u64,
    code: Vec<u8>,
    calls: Vec<(&'static str, &'static str, usize)>,
    indirect: Vec<(u32, usize)>,
    loads: Vec<(u32, usize)>,
    stores: Vec<(u32, usize)>,
    data: Vec<u8>,
}
impl Program {
    fn new(x64: bool) -> Self {
        Self {
            x64,
            base: if x64 { 0x140000000 } else { 0x400000 },
            code: if x64 {
                vec![0x48, 0x83, 0xec, 0x78]
            } else {
                Vec::new()
            },
            calls: Vec::new(),
            indirect: Vec::new(),
            loads: Vec::new(),
            stores: Vec::new(),
            data: vec![0; 4096],
        }
    }
    fn address(&self, offset: u32) -> u64 {
        self.base + 0x3000 + u64::from(offset)
    }
    fn data32(&mut self, offset: usize, value: u32) {
        self.data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn text(&mut self, offset: usize, text: &str, wide: bool) {
        let mut bytes = if wide {
            text.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>()
        } else {
            text.as_bytes().to_vec()
        };
        bytes.resize(bytes.len() + if wide { 2 } else { 1 }, 0);
        self.data[offset..offset + bytes.len()].copy_from_slice(&bytes);
    }
    fn args(&mut self, args: &[Arg]) {
        if self.x64 {
            for (i, a) in args.iter().enumerate() {
                let prefix = if i < 2 { 0x48 } else { 0x49 };
                match a {
                    Arg::Value(v) => {
                        if i < 4 {
                            self.code
                                .extend_from_slice(&[prefix, [0xb9, 0xba, 0xb8, 0xb9][i]]);
                            self.code.extend_from_slice(&v.to_le_bytes());
                        } else {
                            self.code.extend_from_slice(&[0x48, 0xb8]);
                            self.code.extend_from_slice(&v.to_le_bytes());
                            self.code
                                .extend_from_slice(&[0x48, 0x89, 0x44, 0x24, (i * 8) as u8]);
                        }
                    }
                    Arg::Slot(offset) => {
                        assert!(i < 4);
                        self.code.extend_from_slice(&[
                            if i < 2 { 0x48 } else { 0x4c },
                            0x8b,
                            [0x0d, 0x15, 0x05, 0x0d][i],
                        ]);
                        self.loads.push((*offset, self.code.len()));
                        self.code.extend_from_slice(&[0; 4]);
                    }
                }
            }
        } else {
            for a in args.iter().rev() {
                match a {
                    Arg::Value(v) => {
                        assert!(*v <= u32::MAX as u64);
                        self.code.push(0x68);
                        self.code.extend_from_slice(&(*v as u32).to_le_bytes());
                    }
                    Arg::Slot(o) => {
                        self.code.extend_from_slice(&[0x8b, 0x05]);
                        self.code
                            .extend_from_slice(&(self.address(*o) as u32).to_le_bytes());
                        self.code.push(0x50);
                    }
                }
            }
        }
    }
    fn call(&mut self, dll: &'static str, name: &'static str, args: &[Arg], store: Option<u32>) {
        self.args(args);
        self.code.extend_from_slice(&[0xff, 0x15]);
        self.calls.push((dll, name, self.code.len()));
        self.code.extend_from_slice(&[0; 4]);
        if let Some(o) = store {
            self.store(o);
        }
    }
    fn indirect_call(&mut self, slot: u32, args: &[Arg]) {
        self.args(args);
        self.code.extend_from_slice(&[0xff, 0x15]);
        self.indirect.push((slot, self.code.len()));
        self.code.extend_from_slice(&[0; 4]);
    }
    fn com_method(&mut self, method: u8, args: &[Arg], store: Option<u32>) {
        self.args(args);
        if self.x64 {
            self.code.extend_from_slice(&[0x48, 0x8b, 0x01]); // mov rax, [rcx]
        } else {
            self.code.extend_from_slice(&[0x8b, 0x04, 0x24, 0x8b, 0x00]); // mov eax, [esp]; mov eax, [eax]
        }
        self.code.extend_from_slice(&[0xff, 0x50, method * if self.x64 { 8 } else { 4 }]);
        if let Some(offset) = store {
            self.store(offset);
        }
    }
    fn cdecl_call(&mut self, dll: &'static str, name: &'static str, args: &[Arg], store: Option<u32>) {
        self.call(dll, name, args, store);
        if !self.x64 {
            self.code.extend_from_slice(&[0x83, 0xc4, (args.len() * 4) as u8]);
        }
    }
    fn store(&mut self, offset: u32) {
        if self.x64 {
            self.code.extend_from_slice(&[0x48, 0x89, 0x05]);
            self.stores.push((offset, self.code.len()));
            self.code.extend_from_slice(&[0; 4]);
        } else {
            self.code.push(0xa3);
            self.code
                .extend_from_slice(&(self.address(offset) as u32).to_le_bytes());
        }
    }
    fn require_result(&mut self, expected: u32) {
        self.code.push(0x3d); // cmp eax, expected; je +2; ud2
        self.code.extend_from_slice(&expected.to_le_bytes());
        self.code.extend_from_slice(&[0x74, 2, 0x0f, 0x0b]);
    }
    fn require_data32(&mut self, offset: u32, expected: u32) {
        self.code.extend_from_slice(&[0x8b, 0x05]);
        if self.x64 {
            self.loads.push((offset, self.code.len()));
            self.code.extend_from_slice(&[0; 4]);
        } else {
            self.code
                .extend_from_slice(&(self.address(offset) as u32).to_le_bytes());
        }
        self.require_result(expected);
    }
    fn finish(mut self) -> Vec<u8> {
        assert!(self.code.len() < 4096);
        let mut spec = PeImageSpec::new(self.base, 3, false, if self.x64 { 0x8664 } else { 0x14c });
        spec.entry_point_rva = 0x1000;
        spec.module_name = "runtime-test.exe".into();
        let mut modules = std::collections::BTreeMap::new();
        for &(d, n, _) in &self.calls {
            let names = modules.entry(d).or_insert_with(Vec::new);
            if !names.contains(&n) {
                names.push(n);
            }
        }
        for (dll, names) in &modules {
            spec.import(dll, names.iter().map(|s| ImportSymbol::ByName(s)).collect());
        }
        self.code.resize(4096, 0xcc);
        spec.sections = vec![
            SectionSpec::code(self.code),
            SectionSpec::rdata(Vec::new()),
            SectionSpec::data(self.data),
        ];
        let mut bytes = fs::pe::emit(&spec).0;
        let image = fs::pe_read::parse(&bytes).unwrap();
        let section = image.sections.iter().find(|s| s.name == ".text").unwrap();
        let raw = section.pointer_to_raw_data as usize;
        assert_eq!(
            image
                .sections
                .iter()
                .find(|s| s.name == ".data")
                .unwrap()
                .virtual_address,
            0x3000
        );
        let file_offset = |rva: u32| -> usize {
            let s = image
                .sections
                .iter()
                .find(|s| rva >= s.virtual_address && rva < s.virtual_address + s.size_of_raw_data)
                .unwrap();
            (s.pointer_to_raw_data + rva - s.virtual_address) as usize
        };
        let import = file_offset(image.data_directories[1].0);
        let mut iats = std::collections::BTreeMap::new();
        for (i, (dll, names)) in modules.iter().enumerate() {
            let iat = u32::from_le_bytes(
                bytes[import + i * 20 + 16..import + i * 20 + 20]
                    .try_into()
                    .unwrap(),
            );
            for (j, name) in names.iter().enumerate() {
                iats.insert((*dll, *name), iat + j as u32 * if self.x64 { 8 } else { 4 });
            }
        }
        for (dll, name, at) in self.calls {
            let address = self.base + u64::from(iats[&(dll, name)]);
            let target = if self.x64 {
                (address as i64 - (self.base + 0x1000 + at as u64 + 4) as i64) as i32 as u32
            } else {
                address as u32
            };
            bytes[raw + at..raw + at + 4].copy_from_slice(&target.to_le_bytes());
        }
        for (offset, at) in self
            .indirect
            .into_iter()
            .chain(self.loads)
            .chain(self.stores)
        {
            let address = self.base + 0x3000 + u64::from(offset);
            let target = if self.x64 {
                (address as i64 - (self.base + 0x1000 + at as u64 + 4) as i64) as i32 as u32
            } else {
                address as u32
            };
            bytes[raw + at..raw + at + 4].copy_from_slice(&target.to_le_bytes());
        }
        bytes
    }
}
struct RuntimeLibraries {
    x64: bool,
}
impl ImportResolver for RuntimeLibraries {
    fn read_library(&mut self, name: &str, _: DecodeMode) -> Result<Vec<u8>, u32> {
        win32_dlls::build_runtime_dll(name, self.x64).ok_or(0xc0000135)
    }
}
fn result_word(image: &mut GuestImage, offset: u64, n: usize) -> u64 {
    let mut b = [0; 8];
    assert_eq!(
        image
            .memory
            .read_virt(image.image_base + 0x3000 + offset, &mut b[..n]),
        n
    );
    u64::from_le_bytes(b)
}

#[test]
fn delay_load_failure_hook_resolves_and_calls_the_wmv_fallback() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        p.text(0x300, "kernel32.dll", true);
        p.text(0x340, "WMVCore.DLL", false);
        p.text(0x380, "WMCreateSyncReader", false);
        p.text(0x3c0, "UnrelatedExport", false);
        p.data32(16, 0xdead_beef);
        p.data32(20, 0x1234_5678);
        p.call("kernel32.dll", "GetModuleHandleW", &[V(p.address(0x300))], Some(0));
        p.call("kernel32.dll", "GetProcAddress", &[S(0), V(208)], Some(8));
        p.indirect_call(8, &[V(p.address(0x340)), V(p.address(0x3c0))]);
        p.require_result(0);
        p.indirect_call(8, &[V(p.address(0x340)), V(1)]);
        p.require_result(0);
        p.call(
            "kernel32.dll", "DelayLoadFailureHook",
            &[V(p.address(0x340)), V(p.address(0x380))], Some(24),
        );
        p.indirect_call(24, &[V(0), V(0), V(p.address(16))]);
        p.require_result(0x8000_4005);
        p.require_data32(16, 0);
        p.require_data32(20, if x64 { 0 } else { 0x1234_5678 });
        p.call("kernel32.dll", "ExitProcess", &[V(0)], None);
        let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(0));
        assert!(image.win32.failures.is_empty());
    }
}

#[test]
fn gdi_memory_dc_gateways_copy_guest_data_and_own_backend_handles() {
    use arch::common::btl::io::{IoHost, IoServices};
    use arch::common::btl::nt61::DcExtent;
    use Arg::{Slot as S, Value as V};
    use std::cell::RefCell;

    const GDI: &str = "gdi32.dll";
    const NATIVE: u64 = 0x1234_0000_0000;
    struct Host<'a> {
        deleted: &'a RefCell<Vec<u64>>,
        mode: i32,
        map_mode: i32,
        next: u64,
    }
    impl IoHost for Host<'_> {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { Err(2) }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { Err(2) }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { Ok(()) }
        fn create_memory_dc(&mut self, source: u64) -> Option<u64> {
            assert_eq!(source, if self.next == NATIVE { 0 } else { NATIVE });
            let dc = self.next;
            self.next += 1;
            Some(dc)
        }
        fn delete_memory_dc(&mut self, dc: u64) -> bool {
            self.deleted.borrow_mut().push(dc);
            true
        }
        fn text_metrics_w(&mut self, dc: u64) -> Option<[u8; 60]> {
            assert_eq!(dc, NATIVE);
            Some([0x18; 60])
        }
        fn text_face_w(&mut self, dc: u64) -> Option<Vec<u16>> {
            assert_eq!(dc, NATIVE);
            Some(vec![0x0041, 0x4e2d, 0x0042])
        }
        fn text_extent_w(&mut self, dc: u64, text: &[u16]) -> Option<[i32; 2]> {
            assert_eq!(dc, NATIVE);
            assert_eq!(text, &[0x0041, 0x0000, 0x4e2d]);
            Some([19, 16])
        }
        fn set_bk_mode(&mut self, dc: u64, mode: i32) -> Option<i32> {
            assert_eq!(dc, NATIVE);
            Some(std::mem::replace(&mut self.mode, mode))
        }
        fn set_map_mode(&mut self, dc: u64, mode: i32) -> Option<i32> {
            assert_eq!(dc, NATIVE);
            Some(std::mem::replace(&mut self.map_mode, mode))
        }
        fn set_dc_extent(&mut self, dc: u64, kind: DcExtent, extent: [i32; 2]) -> Option<(bool, [i32; 2])> {
            assert_eq!(dc, NATIVE);
            assert_eq!(self.map_mode, 8);
            match kind {
                DcExtent::Window => {
                    assert_eq!(extent, [2, -3]);
                    Some((true, [1, 1]))
                }
                DcExtent::Viewport => {
                    assert_eq!(extent, [0, -5]);
                    Some((false, [-6, 8]))
                }
            }
        }
        fn logical_to_device(&mut self, dc: u64, points: &mut [u8]) -> bool {
            assert_eq!(dc, NATIVE);
            assert_eq!(points, &[3, 0, 0, 0, 5, 0, 0, 0]);
            points[0] = 9;
            true
        }
    }

    for x64 in [false, true] {
        let deleted = RefCell::new(Vec::new());
        let mut program = Program::new(x64);
        let metrics = V(program.address(0x100));
        let point = V(program.address(0x140));
        let previous = V(program.address(0x150));
        let text = V(program.address(0x160));
        let size = V(program.address(0x170));
        program.data32(0x13c, 0x11223344);
        program.data32(0x140, 3);
        program.data32(0x144, 5);
        program.data32(0x158, 0x11223344);
        program.data32(0x160, 0x00000041);
        program.data32(0x164, 0x00424e2d);
        program.data32(0x178, 0x11223344);
        program.call(GDI, "CreateCompatibleDC", &[V(0)], Some(0));
        program.call(GDI, "CreateCompatibleDC", &[S(0)], Some(8));
        program.call(GDI, "GetTextMetricsW", &[S(0), metrics], None);
        program.require_result(1);
        program.require_data32(0x138, 0x18181818);
        program.require_data32(0x13c, 0x11223344);
        program.call(GDI, "GetTextFaceW", &[S(0), V(0), V(0)], None);
        program.require_result(4);
        program.data32(0x180, 0x11223344);
        program.data32(0x184, 0x11223344);
        program.call(GDI, "GetTextFaceW", &[S(0), V(2), V(program.address(0x180))], None);
        program.require_result(1);
        program.require_data32(0x180, 0x00000041);
        program.require_data32(0x184, 0x11223344);
        program.call(GDI, "GetTextFaceW", &[S(0), V(4), V(program.address(0x180))], None);
        program.require_result(3);
        program.require_data32(0x180, 0x4e2d0041);
        program.require_data32(0x184, 0x00000042);
        program.call(GDI, "GetTextFaceW", &[S(0), V(4), V(1)], None);
        program.require_result(0);
        program.call(GDI, "GetTextExtentPoint32W", &[S(0), text, V(3), size], None);
        program.require_result(1);
        program.require_data32(0x170, 19);
        program.require_data32(0x174, 16);
        program.call(GDI, "GetTextExtentPoint32W", &[S(0), text, V(3), V(1)], None);
        program.require_result(0);
        program.call(GDI, "GetTextExtentPoint32W", &[S(0), V(1), V(3), size], None);
        program.require_result(0);
        program.call(GDI, "GetTextExtentPoint32W", &[S(0), text, V(u32::MAX.into()), size], None);
        program.require_result(0);
        program.call("kernel32.dll", "GetLastError", &[], None);
        program.require_result(87);
        program.require_data32(0x170, 19);
        program.require_data32(0x174, 16);
        program.call(GDI, "GetTextExtentPoint32W", &[V(0), V(0), V(0), size], None);
        program.require_result(1);
        program.require_data32(0x170, 0);
        program.require_data32(0x174, 0);
        program.require_data32(0x178, 0x11223344);
        program.call(GDI, "SetBkMode", &[S(0), V(1)], None);
        program.require_result(2);
        program.call(GDI, "SetMapMode", &[S(0), V(8)], None);
        program.require_result(1);
        program.call(GDI, "SetWindowExtEx", &[S(0), V(2), V((-3i32) as u32 as u64), previous], None);
        program.require_result(1);
        program.require_data32(0x150, 1);
        program.require_data32(0x154, 1);
        program.call(GDI, "SetViewportExtEx", &[S(0), V(99), V(1), V(1)], None);
        program.require_result(0);
        program.call(GDI, "SetViewportExtEx", &[S(0), V(0), V((-5i32) as u32 as u64), previous], None);
        program.require_result(0);
        program.require_data32(0x150, (-6i32) as u32);
        program.require_data32(0x154, 8);
        program.require_data32(0x158, 0x11223344);
        program.call(GDI, "LPtoDP", &[S(0), V(0), V(1)], None);
        program.require_result(0);
        program.call(GDI, "LPtoDP", &[V(0), V(0), V(u32::MAX.into())], None);
        program.require_result(1);
        program.call(GDI, "LPtoDP", &[S(0), point, V(1)], None);
        program.require_result(1);
        program.require_data32(0x140, 9);
        program.require_data32(0x144, 5);
        program.call(GDI, "DeleteDC", &[S(0)], None);
        program.require_result(1);
        program.call(GDI, "LPtoDP", &[S(0), point, V(1)], None);
        program.require_result(0);
        program.call("kernel32.dll", "ExitProcess", &[V(0)], None);
        let mut image = GuestImage::load_linked(&program.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        let mut services = IoServices::new(Host { deleted: &deleted, mode: 2, map_mode: 1, next: NATIVE });
        assert_eq!(image.run(10_000, &mut services), ImageRunResult::Exited(0), "x64={x64}");
        assert_eq!(*deleted.borrow(), [NATIVE]);
        drop(services);
        assert_eq!(*deleted.borrow(), [NATIVE, NATIVE + 1]);
    }
}

#[test]
fn i386_interlocked_exports_update_only_the_guest_dword() {
    use Arg::Value as V;
    const KERNEL: &str = "kernel32.dll";
    let mut program = Program::new(false);
    let target = V(program.address(0x100));
    program.data32(0x100, 0x7fffffff);
    program.data32(0x104, 0x11223344);
    for (name, args, result, stored) in [
        ("InterlockedIncrement", vec![target], 0x80000000, 0x80000000),
        ("InterlockedDecrement", vec![target], 0x7fffffff, 0x7fffffff),
        ("InterlockedExchange", vec![target, V(5)], 0x7fffffff, 5),
        ("InterlockedCompareExchange", vec![target, V(6), V(4)], 5, 5),
        ("InterlockedCompareExchange", vec![target, V(6), V(5)], 5, 6),
        ("InterlockedExchangeAdd", vec![target, V(0xfffffff9)], 6, 0xffffffff),
    ] {
        program.call(KERNEL, name, &args, None);
        program.require_result(result);
        program.require_data32(0x100, stored);
    }
    program.require_data32(0x104, 0x11223344);
    program.call(KERNEL, "ExitProcess", &[V(37)], None);
    let mut image = GuestImage::load_linked(&program.finish(), &mut RuntimeLibraries { x64: false }).unwrap();
    assert_eq!(image.run(10_000, &mut BasicServices), ImageRunResult::Exited(37));
}

#[test]
fn integer_conversions_use_production_ntdll_for_both_guest_abis() {
    use Arg::Value as Value;
    for x64 in [false, true] {
        let mut program = Program::new(x64);
        program.text(0x100, "\t-0x2A!", false);
        program.data32(0x120, 0xfeedface);
        program.data32(0x140, 0x0005_9999);
        let width = if x64 { 8 } else { 4 };
        let wide_buffer = program.address(0x180).to_le_bytes();
        program.data[0x140 + width..0x140 + 2 * width].copy_from_slice(&wide_buffer[..width]);
        program.data[0x160..0x188].fill(0xa5);
        let source = Value(program.address(0x100));
        let result = Value(program.address(0x120));
        let counted = Value(program.address(0x140));
        let ascii = Value(program.address(0x160));
        program.call("kernel32.dll", "SetLastError", &[Value(0x1234)], None);
        program.call("ntdll.dll", "RtlCharToInteger", &[source, Value(0), result], None);
        program.require_result(0);
        program.require_data32(0x120, 0u32.wrapping_sub(42));
        program.call("ntdll.dll", "RtlCharToInteger", &[source, Value(3), result], None);
        program.require_result(0xc000000d);
        program.require_data32(0x120, 0u32.wrapping_sub(42));
        program.call("ntdll.dll", "RtlIntegerToChar", &[Value(42), Value(16), Value(0xffff_fffc), ascii], None);
        program.require_result(0);
        program.require_data32(0x160, u32::from_le_bytes(*b"002A"));
        program.require_data32(0x164, 0xa5a5a5a5);
        program.call("ntdll.dll", "RtlIntegerToUnicodeString", &[Value(255), Value(16), counted], None);
        program.require_result(0x80000005);
        program.require_data32(0x140, 0x00050004);
        program.require_data32(0x180, 0xa5a5a5a5);
        let mut second = [0u8; 16];
        second[..4].copy_from_slice(&0x0007_9999u32.to_le_bytes());
        second[width..2 * width].copy_from_slice(&wide_buffer[..width]);
        program.data[0x1a0..0x1b0].copy_from_slice(&second);
        let sufficient = Value(program.address(0x1a0));
        program.call("ntdll.dll", "RtlIntegerToUnicodeString", &[Value(255), Value(16), sufficient], None);
        program.require_result(0);
        program.require_data32(0x1a0, 0x00070004);
        program.require_data32(0x180, 0x00460046);
        program.require_data32(0x184, 0xa5a50000);
        program.call("ntdll.dll", "RtlUnicodeStringToInteger", &[sufficient, Value(16), result], None);
        program.require_result(0);
        program.require_data32(0x120, 255);
        program.call("kernel32.dll", "GetLastError", &[], None);
        program.require_result(0x1234);
        program.call("kernel32.dll", "ExitProcess", &[Value(37)], None);
        let bytes = program.finish();
        let mut image = GuestImage::load_linked(&bytes, &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(37));
    }
}

#[test]
fn epoch_conversions_use_production_ntdll_for_both_guest_abis() {
    use Arg::Value;
    for x64 in [false, true] {
        let mut program = Program::new(x64);
        let written = Value(program.address(0x100));
        let seconds = Value(program.address(0x110));
        program.call("kernel32.dll", "SetLastError", &[Value(0x1234)], None);
        for (from, to, epoch, offset) in [
            ("RtlSecondsSince1970ToTime", "RtlTimeToSecondsSince1970", 116_444_736_000_000_000u64, 0x120),
            ("RtlSecondsSince1980ToTime", "RtlTimeToSecondsSince1980", 119_600_064_000_000_000u64, 0x140),
        ] {
            let max_time = epoch + u64::from(u32::MAX) * 10_000_000;
            program.data[offset..offset + 8].copy_from_slice(&(max_time + 9_999_999).to_le_bytes());
            program.data[offset + 8..offset + 16].copy_from_slice(&(max_time + 10_000_000).to_le_bytes());
            program.data[offset + 16..offset + 24].copy_from_slice(&(epoch - 1).to_le_bytes());
            program.call("ntdll.dll", from, &[Value(u32::MAX.into()), written], None);
            program.require_data32(0x100, max_time as u32);
            program.require_data32(0x104, (max_time >> 32) as u32);
            program.call("ntdll.dll", to, &[Value(program.address(offset as u32)), seconds], None);
            program.require_result(1);
            program.require_data32(0x110, u32::MAX);
            for rejected in [offset + 8, offset + 16] {
                program.call("ntdll.dll", to, &[Value(program.address(rejected as u32)), seconds], None);
                program.require_result(0);
                program.require_data32(0x110, u32::MAX);
            }
        }
        program.call("kernel32.dll", "GetLastError", &[], None);
        program.require_result(0x1234);
        program.call("kernel32.dll", "ExitProcess", &[Value(37)], None);
        let mut image = GuestImage::load_linked(&program.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(37));
    }
}

fn run_to_end(image: &mut GuestImage) -> ImageRunResult {
    for _ in 0..100 {
        let result = image.run(1000, &mut BasicServices);
        if result != ImageRunResult::Yielded {
            return result;
        }
    }
    panic!("guest failed to finish");
}

#[test]
fn dwm_composition_query_matches_basic_session_in_both_abis() {
    use Arg::Value;
    for x64 in [false, true] {
        let dll = "dwmapi.dll";
        let api = "DwmIsCompositionEnabled";
        let bytes = win32_dlls::build_runtime_dll(dll, x64).unwrap();
        let pe = fs::pe_read::parse(&bytes).unwrap();
        assert_eq!(pe.exports_by_name[api], pe.exports_by_ordinal[&144]);

        let kernel = "kernel32.dll";
        let sentinel = 0x1234_abcd;
        let mut program = Program::new(x64);
        for offset in [0x100, 0x104, 0x108] {
            program.data32(offset, sentinel);
        }
        program.call(kernel, "SetLastError", &[Value(123)], None);
        program.call(dll, api, &[Value(0)], None);
        program.require_result(0x8007_0057);
        program.call(dll, api, &[Value(program.address(0x104))], None);
        program.require_result(0);
        program.require_data32(0x100, sentinel);
        program.require_data32(0x104, 0);
        program.require_data32(0x108, sentinel);
        program.call(dll, "DwmDefWindowProc", &[Value(0), Value(0x84), Value(0), Value(0), Value(program.address(0x100))], None);
        program.require_result(0);
        program.require_data32(0x100, sentinel);
        program.require_data32(0x104, 0);
        program.call(kernel, "GetLastError", &[], None);
        program.require_result(123);
        program.call(kernel, "ExitProcess", &[Value(37)], None);

        let mut image =
            GuestImage::load_linked(&program.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(37));
    }
}

#[test]
fn dxgi_factory_enumerates_the_basic_session_and_preserves_com_identity() {
    use Arg::{Slot, Value};
    let dll = "dxgi.dll";
    for x64 in [false, true] {
        let bytes = win32_dlls::build_runtime_dll(dll, x64).unwrap();
        let pe = fs::pe_read::parse(&bytes).unwrap();
        assert_eq!(pe.exports_by_name["CreateDXGIFactory"], pe.exports_by_ordinal[&if x64 { 14 } else { 15 }]);
        assert_eq!(pe.exports_by_name["CreateDXGIFactory1"], pe.exports_by_ordinal[&if x64 { 15 } else { 14 }]);
        assert!(!pe.exports_by_name.contains_key("CreateDXGIFactory2"));

        let mut program = Program::new(x64);
        // Public GUIDs stored in the Windows memory order.
        program.data[0x200..0x210].copy_from_slice(&[0x78, 0xae, 0x0a, 0x77, 0x6f, 0xf2, 0xba, 0x4d, 0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87]);
        program.data[0x218] = 0xc0; // IID_IUnknown
        program.data[0x21f] = 0x46;
        program.data32(0x120, 0x1234abcd);
        program.data32(0x124, 0x2345bcde);
        program.data32(0x128, 0x3456cdef);
        let factory = Value(program.address(0x100));
        let iid_factory1 = Value(program.address(0x200));
        let iid_iunknown = Value(program.address(0x210));
        let unknown = Value(program.address(0x110));
        let adapter = Value(program.address(0x120));
        program.call(dll, "CreateDXGIFactory", &[iid_factory1, factory], None);
        program.require_result(0x8000_4002);
        program.require_data32(0x100, 0);
        program.call(dll, "CreateDXGIFactory1", &[iid_factory1, factory], None);
        program.require_result(0);
        program.com_method(0, &[Slot(0x100), iid_iunknown, unknown], None);
        program.require_result(0);
        program.com_method(13, &[Slot(0x100)], None);
        program.require_result(1);
        for method in [7, 12] {
            program.com_method(method, &[Slot(0x100), Value(0), adapter], None);
            program.require_result(0x887a_0002);
            program.require_data32(0x120, 0);
            program.require_data32(0x124, if x64 { 0 } else { 0x2345bcde });
            program.require_data32(0x128, 0x3456cdef);
        }
        program.com_method(2, &[Slot(0x110)], None);
        program.require_result(1);
        program.com_method(2, &[Slot(0x100)], None);
        program.require_result(0);
        program.call("kernel32.dll", "ExitProcess", &[Value(37)], None);
        let mut image = GuestImage::load_linked(&program.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(37));
        let width = if x64 { 8 } else { 4 };
        let pointer = result_word(&mut image, 0x100, width);
        assert_ne!(pointer, 0);
        assert_eq!(pointer, result_word(&mut image, 0x110, width));
        assert_eq!(image.memory.read_virt(pointer, &mut [0]), 0);
    }
}

#[test]
fn d3d10_blob_exposes_writable_storage_through_its_sp1_vtable() {
    use Arg::{Slot, Value};
    let dll = "d3d10_1.dll";
    let api = "D3D10CreateBlob";
    for x64 in [false, true] {
        let bytes = win32_dlls::build_runtime_dll(dll, x64).unwrap();
        let pe = fs::pe_read::parse(&bytes).unwrap();
        assert_eq!(pe.exports_by_name[api], pe.exports_by_ordinal[&3]);

        let mut program = Program::new(x64);
        program.data[0x200..0x210].copy_from_slice(&[0x08, 0xfb, 0xa5, 0x8b, 0x95, 0x51, 0xe2, 0x40, 0xac, 0x58, 0x0d, 0x98, 0x9c, 0x3a, 0x01, 0x02]);
        let blob = Value(program.address(0x100));
        let iid_blob = Value(program.address(0x200));
        let queried = Value(program.address(0x110));
        program.call(dll, api, &[Value(1), Value(0)], None);
        program.require_result(0x8876_086c);
        program.call(dll, api, &[Value(64 * 1024 * 1024 + 1), blob], None);
        program.require_result(0x8007_000e);
        program.call(dll, api, &[Value(4097), blob], None);
        program.require_result(0);
        program.com_method(0, &[Slot(0x100), iid_blob, queried], None);
        program.require_result(0);
        program.com_method(4, &[Slot(0x110)], None);
        program.require_result(4097);
        program.com_method(3, &[Slot(0x110)], Some(0x120));
        // The final byte crosses the first page of the returned buffer.
        program.code.extend_from_slice(&[0xc6, 0x80, 0, 0x10, 0, 0, 0x5a]);
        program.code.extend_from_slice(&[0x0f, 0xb6, 0x80, 0, 0x10, 0, 0]);
        program.require_result(0x5a);
        program.com_method(2, &[Slot(0x110)], None);
        program.require_result(1);
        program.com_method(2, &[Slot(0x100)], None);
        program.require_result(0);
        program.call("kernel32.dll", "ExitProcess", &[Value(37)], None);

        let mut image = GuestImage::load_linked(&program.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(37));
        let width = if x64 { 8 } else { 4 };
        let object = result_word(&mut image, 0x100, width);
        assert_ne!(object, 0);
        assert_eq!(object, result_word(&mut image, 0x110, width));
        let buffer = result_word(&mut image, 0x120, width);
        assert_ne!(buffer, 0);
        assert_eq!(image.memory.read_virt(buffer, &mut [0]), 0);
        assert_eq!(image.memory.read_virt(object, &mut [0]), 0);
    }
}

#[test]
fn ktm_imports_link_and_report_missing_transaction_backend() {
    use Arg::{Slot, Value};
    for x64 in [false, true] {
        let dll = win32_dlls::build_runtime_dll("ktmw32.dll", x64).unwrap();
        let pe = fs::pe_read::parse(&dll).unwrap();
        for (name, ordinal) in [("CommitTransaction", 3), ("CreateTransaction", 7)] {
            assert_eq!(pe.exports_by_name[name], pe.exports_by_ordinal[&ordinal]);
        }
        let mut program = Program::new(x64);
        program.call("ktmw32.dll", "CreateTransaction", &[Value(0); 7], Some(0x100));
        program.call("kernel32.dll", "GetLastError", &[], None);
        program.require_result(50);
        program.call("ktmw32.dll", "CommitTransaction", &[Slot(0x100)], None);
        program.require_result(0);
        program.call("kernel32.dll", "GetLastError", &[], None);
        program.require_result(6);
        program.call("kernel32.dll", "ExitProcess", &[Value(37)], None);
        let mut image = GuestImage::load_linked(&program.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(37));
        let width = if x64 { 8 } else { 4 };
        let invalid_handle = if x64 { u64::MAX } else { u32::MAX as u64 };
        assert_eq!(result_word(&mut image, 0x100, width), invalid_handle);
    }
}

#[test]
fn object_ace_matches_native_sp1_acl_bytes_return_and_last_error() {
    replay_object_ace("AddAccessAllowedObjectAce", include_str!("SP1_OBJECT_ACE_FIXTURE"));
}

#[test]
fn denied_object_ace_matches_native_sp1_acl_bytes_return_and_last_error() {
    replay_object_ace("AddAccessDeniedObjectAce", include_str!("SP1_DENIED_OBJECT_ACE_FIXTURE"));
}

#[test]
fn audit_object_ace_matches_native_sp1_acl_bytes_return_and_last_error() {
    replay_object_ace("AddAuditAccessObjectAce", include_str!("SP1_AUDIT_OBJECT_ACE_FIXTURE"));
}

#[test]
fn mandatory_ace_matches_native_sp1_acl_bytes_return_and_last_error() {
    replay_object_ace("AddMandatoryAce", include_str!("SP1_MANDATORY_ACE_FIXTURE"));
}

fn replay_object_ace(api: &'static str, fixture: &str) {
    use Arg::Value as V;
    let rows: Vec<Vec<&str>> = fixture.lines()
        .filter(|l| !l.starts_with('#')).map(|l| l.split_whitespace().collect()).collect();
    let audit = api == "AddAuditAccessObjectAce";
    let mandatory = api == "AddMandatoryAce";
    let result_column = if mandatory { 13 } else if audit { 12 } else { 10 };
    for mode in ["x86", "x86laa", "x64"] {
        let selected: Vec<_> = rows.iter().filter(|r| r[0] == mode).collect();
        assert_eq!(selected.len(), if mandatory { 327 } else if audit { 412 } else { 292 });
        for dll in ["advapi32.dll", "kernelbase.dll"] {
            // Batch independent calls to amortize actual DLL generation and
            // linking, while comparing every byte including untouched tails.
            for batch in selected.chunks(10) {
                let x64 = mode == "x64";
                let mut p = Program::new(x64);
                for (i, row) in batch.iter().enumerate() {
                    let n = |column: usize| row[column].parse::<u64>().unwrap();
                    let offset = i * 384;
                    p.data[offset..offset+256].fill(0xa5);
                    p.data[offset] = n(6) as u8;
                    p.data[offset+1] = 0;
                    p.data[offset+2..offset+4].copy_from_slice(&(n(5) as u16).to_le_bytes());
                    p.data[offset+4..offset+6].copy_from_slice(&(n(9) as u16).to_le_bytes());
                    p.data[offset+6..offset+8].fill(0);
                    if row.len() > result_column + 3 {
                        for j in 0..256 {
                            p.data[offset+j] = u8::from_str_radix(&row[result_column+3][j*2..j*2+2],16).unwrap();
                        }
                    }
                    p.data[offset+256] = n(7) as u8;
                    p.data[offset+257] = n(8) as u8;
                    p.data[offset+263] = 5;
                    p.data[offset+264] = 18;
                    if mandatory {
                        p.data[offset+256..offset+336].fill(0);
                        p.data[offset+256] = n(7) as u8;
                        p.data[offset+257] = n(8) as u8;
                        p.data[offset+263] = n(9) as u8;
                        let rid = row[10].parse::<i32>().unwrap();
                        p.data[offset+264..offset+268].copy_from_slice(&rid.to_le_bytes());
                    }
                    for j in 0..32 { p.data[offset+336+j] = (j+1) as u8; }
                    let at = |n| p.address((offset+n) as u32);
                    let (acl,sid,guid,inherited) = (at(0),at(256),at(336),at(352));
                    // High halves of DWORD arguments are not part of x64 ABI.
                    let scalar = |v| if x64 { v | 0xbad0cafe00000000 } else { v };
                    p.call("kernel32.dll", "SetLastError", &[V(0x13579)], None);
                    let mut args = vec![
                        V(acl), V(scalar(n(2))), V(scalar(n(3))), V(scalar(0x12345678)),
                        V(if n(4)&1 != 0 { guid } else { 0 }),
                        V(if n(4)&2 != 0 { inherited } else { 0 }), V(sid)
                    ];
                    if audit { args.extend([V(scalar(n(10))), V(scalar(n(11)))]); }
                    if mandatory { args = vec![V(acl), V(scalar(n(2))), V(scalar(n(3))), V(scalar(n(4))), V(sid)]; }
                    p.call(dll, api, &args, Some((offset+368) as u32));
                    p.call("kernel32.dll", "GetLastError", &[], Some((offset+376) as u32));
                }
                p.call("kernel32.dll", "ExitProcess", &[V(0)], None);
                let mut bytes = p.finish();
                if mode == "x86laa" { bytes[0x96] |= 0x20; }
                let mut image = GuestImage::load_linked(&bytes, &mut RuntimeLibraries{x64})
                    .unwrap_or_else(|e| panic!("{mode} {dll}: {e:?}"));
                assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(0), "{mode} {dll}");
                for (i,row) in batch.iter().enumerate() {
                    let offset = (i*384) as u64;
                    let label = format!("{mode} {dll} {}",row[1]);
                    assert_eq!(result_word(&mut image,offset+368,4),row[result_column].parse().unwrap(),"{label} return");
                    assert_eq!(result_word(&mut image,offset+376,4),row[result_column+1].parse().unwrap(),"{label} error");
                    let expected: Vec<u8> = (0..512).step_by(2)
                        .map(|n| u8::from_str_radix(&row[result_column+2][n..n+2],16).unwrap()).collect();
                    let mut actual = [0;256];
                    assert_eq!(image.memory.read_virt(image.image_base+0x3000+offset,&mut actual),256);
                    assert_eq!(actual.as_slice(),expected,"{label} ACL");
                }
            }
        }
    }
}

#[test]
fn object_ace_bad_guest_buffers_fail_without_partial_acl_writes() {
    use Arg::Value as V;
    // Interpreter safety boundaries, not native Windows exception behavior.
    for api in ["AddAccessAllowedObjectAce", "AddAccessDeniedObjectAce", "AddAuditAccessObjectAce", "AddMandatoryAce"] {
    for x64 in [false, true] {
        for case in ["sid-null", "sid-unmapped", "guid-unmapped", "acl-null", "acl-unmapped", "readonly", "page-end"] {
            if api == "AddMandatoryAce" && case == "guid-unmapped" { continue; }
            let mut p = Program::new(x64);
            let mut initial = [0xa5; 256];
            initial[..8].copy_from_slice(&[4, 0, 128, 0, 0, 0, 0, 0]);
            let offset = if case == "page-end" { 0xff0 } else { 0x100 };
            let length = if case == "page-end" { 16 } else { 256 };
            p.data[offset..offset+length].copy_from_slice(&initial[..length]);
            p.data[0x300..0x30c].copy_from_slice(&[1,1,0,0,0,0,0,5,18,0,0,0]);
            if api == "AddMandatoryAce" { p.data[0x307] = 16; }
            let destination = if case == "readonly" { p.base+0x1800 } else { p.address(offset as u32) };
            let acl = match case { "acl-null" => 0, "acl-unmapped" => 1, _ => destination };
            let sid = match case { "sid-null" => 0, "sid-unmapped" => 1, _ => p.address(0x300) };
            let mut args = vec![
                V(acl), V(4), V(0), V(0x12345678),
                V(if case == "guid-unmapped" { 1 } else { 0 }), V(0), V(sid)
            ];
            if api == "AddAuditAccessObjectAce" { args.extend([V(1), V(1)]); }
            if api == "AddMandatoryAce" { args = vec![V(acl), V(4), V(0), V(1), V(sid)]; }
            p.call("advapi32.dll", api, &args, Some(0));
            p.call("kernel32.dll", "GetLastError", &[], Some(8));
            p.call("kernel32.dll", "ExitProcess", &[V(0)], None);
            if case == "readonly" {
                p.code.resize(0x800, 0x90);
                p.code.extend_from_slice(&initial);
            }
            let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries{x64}).unwrap();
            assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(0), "x64={x64} {case}");
            assert_eq!(result_word(&mut image,0,4),0,"x64={x64} {case}");
            assert_eq!(result_word(&mut image,8,4),if case=="sid-null"{1337}else{998},"x64={x64} {case}");
            let mut actual = vec![0; length];
            assert_eq!(image.memory.read_virt(destination,&mut actual),length);
            assert_eq!(actual,initial[..length],"x64={x64} {case}: partial ACL write");
        }
    }
    }
}

#[test]
fn load_string_w_executes_from_generated_user32_with_mapped_pe_resources() {
    use Arg::Value as V;
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        // A real RT_STRING directory inside the source-generated executable.
        // Block 2, language 1033, ID 16: A, embedded NUL, CJK, surrogate pair.
        for offset in [0x800, 0x818, 0x830] {
            p.data[offset + 14] = 1;
        }
        for (offset, id, target) in [
            (0x810, 6, 0x80000018), (0x828, 2, 0x80000030), (0x840, 1033, 0x48),
        ] {
            p.data32(offset, id);
            p.data32(offset + 4, target);
        }
        p.data32(0x848, 0x3860);
        p.data32(0x84c, 42);
        p.data[0x860..0x862].copy_from_slice(&5u16.to_le_bytes());
        for (i, unit) in [0x41u16, 0, 0x4e2d, 0xd83d, 0xde00].iter().enumerate() {
            p.data[0x862 + 2*i..0x864 + 2*i].copy_from_slice(&unit.to_le_bytes());
        }
        p.data[0x200..0x240].fill(0xa5);
        p.call("kernel32.dll", "SetLastError", &[V(642)], None);
        p.call("user32.dll", "LoadStringW", &[V(p.base), V(16), V(p.address(0x200)), V(3)], Some(0));
        p.call("kernel32.dll", "GetLastError", &[], Some(8));
        p.call("user32.dll", "LoadStringW", &[V(0), V(16), V(p.address(0x220)), V(0)], Some(16));
        p.call("user32.dll", "LoadStringW", &[V(p.base), V(32), V(p.address(0x230)), V(4)], Some(24));
        p.call("kernel32.dll", "GetLastError", &[], Some(32));
        p.call("kernel32.dll", "ExitProcess", &[V(37)], None);
        let mut bytes = p.finish();
        let pe = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
        let resource = pe + 24 + if x64 { 112 } else { 96 } + 16;
        bytes[resource..resource+4].copy_from_slice(&0x3800u32.to_le_bytes());
        bytes[resource+4..resource+8].copy_from_slice(&0x100u32.to_le_bytes());
        let mut image = GuestImage::load_linked(&bytes, &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(37), "x64={x64}");
        assert_eq!(result_word(&mut image, 0, 4), 2);
        assert_eq!(result_word(&mut image, 8, 4), 642);
        assert_eq!(result_word(&mut image, 16, 4), 5);
        assert_eq!(result_word(&mut image, 24, 4), 0);
        assert_eq!(result_word(&mut image, 32, 4), 1814);
        assert_eq!(result_word(&mut image, 0x200, 8), 0xa5a5000000000041);
        assert_eq!(result_word(&mut image, 0x220, if x64 { 8 } else { 4 }), image.image_base + 0x3862);
        assert_eq!(result_word(&mut image, 0x230, 4), 0xa5a50000);
    }
}

#[test]
fn sleep_and_native_delay_capture_intervals_for_both_guest_abis() {
    use arch::common::btl::io::{IoHost, IoServices};
    use Arg::Value as V;
    #[derive(Default)]
    struct Host {
        calls: Vec<(bool, i64)>,
        ticks: u64,
        alerted: bool,
    }
    impl IoHost for Host {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { Err(2) }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { Err(2) }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { Ok(()) }
        fn clocks(&mut self) -> Result<(u64, u64), u32> { Ok((0, self.ticks)) }
        fn delay_execution(&mut self, alertable: bool, interval: i64) -> u32 {
            self.calls.push((alertable, interval));
            if interval == -50_000 && !self.alerted {
                self.alerted = true;
                self.ticks += 20_000;
                0x101
            } else if alertable && interval == -170_000 {
                0xc0
            } else {
                0
            }
        }
    }
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        p.data[0x100..0x108].copy_from_slice(&123_456i64.to_le_bytes());
        p.data[0x108..0x110].copy_from_slice(&(-789i64).to_le_bytes());
        p.call("kernel32.dll", "SetLastError", &[V(841)], None);
        p.call("kernel32.dll", "Sleep", &[V(3)], None);
        p.call("kernel32.dll", "Sleep", &[V(0)], None);
        p.call("kernel32.dll", "Sleep", &[V(u32::MAX as u64)], None);
        p.call("kernel32.dll", "SleepEx", &[V(17), V(1)], Some(0));
        p.call("kernel32.dll", "SleepEx", &[V(5), V(0)], Some(8));
        // BOOLEAN is a byte at the native boundary, whereas BOOL is a DWORD
        // at SleepEx. Also exercise absolute and relative 64-bit captures.
        p.call("ntdll.dll", "NtDelayExecution", &[V(0x100), V(p.address(0x100))], Some(16));
        p.call("ntdll.dll", "NtDelayExecution", &[V(2), V(p.address(0x108))], Some(24));
        p.call("ntdll.dll", "NtDelayExecution", &[V(0), V(1)], Some(32));
        p.call("kernel32.dll", "GetLastError", &[], Some(40));
        p.call("kernel32.dll", "ExitProcess", &[V(37)], None);
        let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        let mut services = IoServices::new(Host::default());
        let mut result = ImageRunResult::Yielded;
        for _ in 0..100 {
            result = image.run(1000, &mut services);
            if result != ImageRunResult::Yielded { break; }
        }
        assert_eq!(result, ImageRunResult::Exited(37), "x64={x64}");
        assert_eq!(services.host.calls, [
            (false, -30_000), (false, 0), (false, i64::MIN),
            (true, -170_000), (false, -50_000), (false, -30_000),
            (false, 123_456), (true, -789),
        ]);
        assert_eq!(result_word(&mut image, 0, 4), 0xc0);
        for offset in [8, 16, 24] { assert_eq!(result_word(&mut image, offset, 4), 0); }
        assert_eq!(result_word(&mut image, 32, 4), 0xc0000005);
        assert_eq!(result_word(&mut image, 40, 4), 841);
    }
}

#[test]
fn sleep_stops_when_the_backend_cannot_perform_the_delay() {
    use Arg::Value as V;
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        p.call("kernel32.dll", "Sleep", &[V(u32::MAX as u64)], None);
        p.call("kernel32.dll", "ExitProcess", &[V(37)], None);
        let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Fault(StopReason::UnsupportedApi { id: 9 }));
    }
}

#[test]
fn processor_feature_query_reports_guest_capabilities_and_preserves_last_error() {
    use Arg::Value as V;
    for x64 in [false, true] {
        // Query the actual generated DLL through each ABI, including unknown IDs.
        let features = [0, 1, 2, 3, 6, 10, 12, 17, 23, 40, u32::MAX as u64];
        let mut p = Program::new(x64);
        p.call("kernel32.dll", "SetLastError", &[V(642)], None);
        for (i, feature) in features.iter().enumerate() {
            p.call(
                "kernel32.dll",
                "IsProcessorFeaturePresent",
                &[V(*feature)],
                Some(i as u32 * 8),
            );
        }
        if x64 {
            // The formal parameter is DWORD even under the x64 calling convention.
            p.call(
                "kernel32.dll",
                "IsProcessorFeaturePresent",
                &[V(0x1_0000_000c)],
                Some(0x100),
            );
        }
        p.call("kernel32.dll", "GetLastError", &[], Some(0x108));
        p.call("kernel32.dll", "ExitProcess", &[V(37)], None);
        let mut image =
            GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(37));
        for (i, feature) in features.iter().enumerate() {
            assert_eq!(
                result_word(&mut image, i as u64 * 8, 4),
                u64::from(matches!(*feature as u32, 6 | 10 | 12)),
                "feature={feature} x64={x64}"
            );
        }
        if x64 {
            assert_eq!(result_word(&mut image, 0x100, 4), 1);
        }
        assert_eq!(result_word(&mut image, 0x108, 4), 642);
        assert!(image.win32.failures.is_empty());
    }
}

#[test]
fn source_generated_runtime_dlls_execute_both_guest_abis() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        p.text(0x300, "kernel32.dll", true);
        p.text(0x340, "SetLastError", false);
        p.text(0x380, "abc", false);
        p.text(0x400, "unavailable-test.dll", false);
        p.data32(64, 32);
        p.data32(152, 16);
        p.call("kernel32.dll", "SetLastError", &[V(12345)], None);
        p.call("kernel32.dll", "GetLastError", &[], Some(0));
        p.call(
            "kernel32.dll",
            "VirtualAlloc",
            &[V(0), V(4096), V(0x3000), V(4)],
            Some(8),
        );
        p.call(
            "kernel32.dll",
            "VirtualProtect",
            &[S(8), V(4096), V(2), V(p.address(24))],
            Some(16),
        );
        p.call(
            "kernel32.dll",
            "VirtualFree",
            &[S(8), V(0), V(0x8000)],
            Some(32),
        );
        p.call(
            "kernel32.dll",
            "GetModuleHandleW",
            &[V(p.address(0x300))],
            Some(40),
        );
        p.call(
            "kernel32.dll",
            "GetProcAddress",
            &[S(40), V(p.address(0x340))],
            Some(48),
        );
        p.indirect_call(48, &[V(222)]);
        p.call("kernel32.dll", "GetLastError", &[], Some(256));
        p.call(
            "crypt32.dll",
            "CryptBinaryToStringW",
            &[
                V(p.address(0x380)),
                V(3),
                V(0x40000001),
                V(p.address(72)),
                V(p.address(64)),
            ],
            Some(56),
        );
        p.call(
            "crypt32.dll",
            "CryptStringToBinaryW",
            &[
                V(p.address(72)),
                V(4),
                V(1),
                V(p.address(160)),
                V(p.address(152)),
                V(0),
                V(0),
            ],
            Some(144),
        );
        p.call("kernel32.dll", "GetCurrentProcess", &[], Some(176));
        p.call("kernel32.dll", "TlsAlloc", &[], Some(184));
        p.call(
            "kernel32.dll",
            "TlsSetValue",
            &[S(184), V(0x12345678)],
            Some(192),
        );
        p.call("kernel32.dll", "TlsGetValue", &[S(184)], Some(200));
        p.call("kernel32.dll", "TlsFree", &[S(184)], Some(208));
        p.call(
            "kernel32.dll",
            "LoadLibraryA",
            &[V(p.address(0x400))],
            Some(216),
        );
        p.call("kernel32.dll", "GetLastError", &[], Some(224));
        p.call("kernel32.dll", "GetProcessHeap", &[], Some(232));
        p.call(
            "kernel32.dll",
            "HeapAlloc",
            &[S(232), V(8), V(16)],
            Some(240),
        );
        p.call(
            "kernel32.dll",
            "HeapFree",
            &[S(232), V(0), S(240)],
            Some(248),
        );
        p.call("kernel32.dll", "ExitProcess", &[V(73)], None);
        let mut image =
            GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        let width = if x64 { 8 } else { 4 };
        assert_eq!(
            run_to_end(&mut image),
            ImageRunResult::Exited(73),
            "x64={x64}, pc={:#x}",
            image.thread.context.rip
        );
        for (offset, expected) in [
            (0, 12345),
            (16, 1),
            (24, 4),
            (32, 1),
            (56, 1),
            (64, 4),
            (144, 1),
            (152, 3),
            (192, 1),
            (200, 0x12345678),
            (208, 1),
            (216, 0),
            (224, 126),
            (248, 1),
            (256, 222),
        ] {
            assert_eq!(
                result_word(&mut image, offset, 4),
                expected,
                "x64={x64} data offset={offset}"
            );
        }
        assert_ne!(result_word(&mut image, 8, width), 0);
        assert_ne!(result_word(&mut image, 40, width), 0);
        assert_ne!(result_word(&mut image, 48, width), 0);
        assert_eq!(
            result_word(&mut image, 176, width),
            if x64 { u64::MAX } else { u32::MAX as u64 }
        );
        let mut encoded = [0; 10];
        assert_eq!(
            image
                .memory
                .read_virt(image.image_base + 0x3000 + 72, &mut encoded),
            10
        );
        assert_eq!(&encoded, b"Y\0W\0J\0j\0\0\0");
        let mut decoded = [0; 3];
        assert_eq!(
            image
                .memory
                .read_virt(image.image_base + 0x3000 + 160, &mut decoded),
            3
        );
        assert_eq!(&decoded, b"abc");
    }
}

#[test]
fn runtime_dll_memory_failures_preserve_private_mapping_and_last_error_contract() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        for cow in [8, 0x80] {
            let mut p = Program::new(x64);
            p.data32(80, 0xdeadbeef);
            p.call(
                "kernel32.dll",
                "VirtualAlloc",
                &[V(0x35001001), V(0), V(0x3000), V(4)],
                Some(0),
            );
            p.call("kernel32.dll", "GetLastError", &[], Some(8));
            p.call(
                "kernel32.dll",
                "VirtualAlloc",
                &[V(0x35000000), V(4096), V(0x3000), V(cow)],
                Some(16),
            );
            p.call("kernel32.dll", "GetLastError", &[], Some(24));
            p.call(
                "kernel32.dll",
                "VirtualAlloc",
                &[V(0x35000000), V(4096), V(0x3000), V(4)],
                Some(32),
            );
            p.call(
                "kernel32.dll",
                "VirtualProtect",
                &[S(32), V(4096), V(cow), V(p.address(80))],
                Some(40),
            );
            p.call("kernel32.dll", "GetLastError", &[], Some(48));
            p.call(
                "kernel32.dll",
                "VirtualProtect",
                &[S(32), V(4096), V(2), V(p.address(88))],
                Some(56),
            );
            p.call("kernel32.dll", "SetLastError", &[V(12345)], None);
            p.call(
                "kernel32.dll",
                "VirtualFree",
                &[S(32), V(0), V(0x8000)],
                Some(64),
            );
            p.call("kernel32.dll", "GetLastError", &[], Some(72));
            p.call("kernel32.dll", "ExitProcess", &[V(74)], None);
            let mut image =
                GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
            assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(74));
            for (offset, expected) in [
                (0, 0),
                (8, 87),
                (16, 0),
                (24, 87),
                (32, 0x35000000),
                (40, 0),
                (48, 87),
                (56, 1),
                (64, 1),
                (72, 12345),
                (80, 0xdeadbeef),
                (88, 4),
            ] {
                assert_eq!(
                    result_word(&mut image, offset, 4),
                    expected,
                    "x64={x64}, protection={cow:x}, offset={offset}"
                );
            }
        }
    }
}

#[test]
fn security_imports_link_but_stop_at_unsupported_operations() {
    for x64 in [false, true] {
        for (library, name, count) in [
            ("crypt32.dll", "CertCloseStore", 2),
            ("crypt32.dll", "CertFreeCertificateChain", 1),
            ("crypt32.dll", "CertGetCertificateChain", 8),
            ("crypt32.dll", "CertOpenStore", 5),
        ] {
            let mut program = Program::new(x64);
            program.call(library, name, &vec![Arg::Value(0); count], None);
            let mut image = GuestImage::load_linked(&program.finish(), &mut RuntimeLibraries { x64 }).unwrap();
            let id = win32_dlls::catalog::find(library, name).unwrap().id;
            assert_eq!(run_to_end(&mut image), ImageRunResult::Fault(StopReason::UnsupportedApi { id }));
        }
    }
}

#[test]
fn unwind_callback_export_matches_the_original_machine_and_ordinal() {
    let library = "ntdll.dll";
    let name = "RtlInstallFunctionTableCallback";
    for x64 in [false, true] {
        let dll = win32_dlls::build_runtime_dll(library, x64).unwrap();
        let pe = fs::pe_read::parse(&dll).unwrap();
        if !x64 {
            assert!(!pe.exports_by_name.contains_key(name));
            continue;
        }
        assert_eq!(pe.exports_by_name[name], pe.exports_by_ordinal[&965]);
        let mut program = Program::new(x64);
        program.call(library, name, &[Arg::Value(0); 6], None);
        let mut image = GuestImage::load_linked(&program.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        let id = win32_dlls::catalog::find(library, name).unwrap().id;
        assert_eq!(run_to_end(&mut image), ImageRunResult::Fault(StopReason::UnsupportedApi { id }));
    }
}

#[test]
fn wrong_bitness_runtime_library_is_rejected_by_real_linker() {
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        p.call("kernel32.dll", "ExitProcess", &[Arg::Value(73)], None);
        assert!(GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64: !x64 }).is_err());
    }
}

#[test]
fn exact_api_set_facades_resolve_and_execute_real_kernel32_handler() {
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        p.call(
            "api-ms-win-core-errorhandling-l1-1-0.dll",
            "SetLastError",
            &[Arg::Value(912)],
            None,
        );
        p.call(
            "api-ms-win-core-errorhandling-l1-1-0.dll",
            "GetLastError",
            &[],
            Some(0),
        );
        p.call(
            "api-ms-win-core-processthreads-l1-1-0.dll",
            "ExitProcess",
            &[Arg::Value(91)],
            None,
        );
        let mut image =
            GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(91));
        assert_eq!(result_word(&mut image, 0, 4), 912);
        for module in win32_dlls::sp1_reference::MODULES.iter().filter(|m|
            m.x64 == x64 && m.name.starts_with("api-ms-win-")) {
            let name = module.name;
            let expected = win32_dlls::foundation_exports(name, x64);
            let Some(bytes) = win32_dlls::build_runtime_dll(name, x64) else {
                assert!(expected.is_empty(), "{name}");
                continue;
            };
            let facade = fs::pe_read::parse(&bytes).unwrap();
            assert_eq!(facade.forwarders.len(), expected.len());
            for target in facade.forwarders.values() {
                let (dll, symbol) = target.split_once('.').unwrap();
                assert!(win32_dlls::catalog::find(&format!("{dll}.dll"), symbol).is_some());
            }
        }
    }
    assert!(
        win32_dlls::build_runtime_dll("api-ms-win-core-unrecognized-l1-1-0.dll", true).is_none()
    );
    assert!(
        win32_dlls::build_runtime_dll("api-ms-win-core-errorhandling-l9-9-9.dll", true).is_none()
    );
}

struct DynamicLibraries {
    x64: bool,
    native_architecture: Option<u16>,
    reads: Vec<String>,
    files: std::collections::BTreeMap<String, Vec<u8>>,
}
impl DynamicLibraries {
    fn new(x64: bool) -> Self {
        Self {
            x64,
            native_architecture: None,
            reads: Vec::new(),
            files: std::collections::BTreeMap::new(),
        }
    }
    fn read(&mut self, name: &str) -> Result<Vec<u8>, u32> {
        self.reads.push(name.into());
        self.files
            .get(name)
            .cloned()
            .or_else(|| win32_dlls::build_runtime_dll(name, self.x64))
            .ok_or(0xc0000135)
    }
}
impl ImportResolver for DynamicLibraries {
    fn read_library(&mut self, name: &str, _: DecodeMode) -> Result<Vec<u8>, u32> {
        self.read(name)
    }
}
impl arch::common::btl::nt61::GuestServices for DynamicLibraries {
    fn native_processor_info(&mut self) -> Result<arch::common::btl::nt61::NativeProcessorInfo, u32> {
        use arch::common::btl::nt61::{NativeProcessorInfo, STATUS_NOT_IMPLEMENTED};
        let architecture = self.native_architecture.ok_or(STATUS_NOT_IMPLEMENTED)?;
        Ok(NativeProcessorInfo { architecture, processor_type: 0, level: 0, revision: 0 })
    }

    fn read_library(&mut self, name: &str, _: DecodeMode) -> Result<Vec<u8>, u32> {
        self.read(name)
    }
    fn read_system_library(&mut self, name: &str, mode: DecodeMode) -> Result<Vec<u8>, u32> {
        assert_eq!(mode == DecodeMode::X64, self.x64);
        self.read(&format!("system/{name}"))
    }
    fn call(
        &mut self,
        abi: arch::common::btl::abi::GuestAbi,
        service: arch::common::btl::nt61::Service,
        args: &[u64],
        memory: &mut dyn GuestMemory,
    ) -> arch::common::btl::nt61::ServiceResult {
        arch::common::btl::nt61::GuestServices::call(&mut BasicServices, abi, service, args, memory)
    }
}

#[test]
fn shlwapi_ordinal_437_reports_the_callers_wow64_status() {
    use Arg::{Slot as S, Value as V};
    for (x64, native_architecture, expected) in [
        (false, Some(9), 1), (true, Some(9), 0), (false, Some(0), 0), (false, None, 0),
    ] {
        let mut program = Program::new(x64);
        program.text(0x100, "shlwapi.dll", false);
        program.text(0x120, "IsOS", false);
        program.call("kernel32.dll", "LoadLibraryA", &[V(program.address(0x100))], Some(0));
        program.call("kernel32.dll", "GetProcAddress", &[S(0), V(437)], Some(8));
        program.call("kernel32.dll", "GetProcAddress", &[S(0), V(program.address(0x120))], Some(16));
        program.indirect_call(8, &[V(30)]);
        program.require_result(expected);
        program.call("kernel32.dll", "ExitProcess", &[V(37)], None);
        let mut image = GuestImage::load_linked(&program.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        let mut services = DynamicLibraries::new(x64);
        services.native_architecture = native_architecture;
        assert_eq!(image.run(10_000, &mut services), ImageRunResult::Exited(37));
        let width = if x64 { 8 } else { 4 };
        let address = result_word(&mut image, 8, width);
        assert_ne!(address, 0);
        assert_eq!(address, result_word(&mut image, 16, width));
    }
}
fn dynamic_fixture(x64: bool, base: u64, entry: bool, imports: &[(&str, &'static str)]) -> Vec<u8> {
    let mut spec = PeImageSpec::new(base, 3, true, if x64 { 0x8664 } else { 0x14c });
    spec.module_name = "dynamic-test.dll".into();
    spec.entry_point_rva = if entry { 0x1000 } else { 0 };
    spec.sections = vec![
        SectionSpec::code(vec![0xc3; 4096]),
        SectionSpec::rdata(Vec::new()),
        SectionSpec::data(vec![0; 4096]),
    ];
    spec.export_named("Entry", 1, 0x1000);
    for (dll, name) in imports {
        spec.import(dll, vec![ImportSymbol::ByName(name)]);
    }
    fs::pe::emit(&spec).0
}

fn dynamic_tls_fixture(x64: bool, reject: bool) -> Vec<u8> {
    let base = 0x5100_0000;
    let mut dll = dynamic_fixture(x64, base, true, &[]);
    let parsed = fs::pe_read::parse(&dll).unwrap();
    let text = parsed.sections.iter().find(|section| section.name == ".text").unwrap();
    let data = parsed.sections.iter().find(|section| section.name == ".data").unwrap();
    let code_raw = text.pointer_to_raw_data as usize;
    let data_raw = data.pointer_to_raw_data as usize;
    let data_rva = data.virtual_address;
    let data_va = base + u64::from(data_rva);
    let width = if x64 { 8 } else { 4 };
    let opt = 0x98;
    let directory = opt + if x64 { 112 } else { 96 } + 9 * 8;
    dll[opt + 16..opt + 20].copy_from_slice(&0x1040u32.to_le_bytes());
    dll[directory..directory + 4].copy_from_slice(&data_rva.to_le_bytes());
    dll[directory + 4..directory + 8].copy_from_slice(&((4 * width + 8) as u32).to_le_bytes());
    for (slot, value) in [data_va + 0x80, data_va + 0x84, data_va + 0x90, data_va + 0x60]
        .into_iter().enumerate()
    {
        let offset = data_raw + slot * width;
        dll[offset..offset + width].copy_from_slice(&value.to_le_bytes()[..width]);
    }
    dll[data_raw + 4 * width..data_raw + 4 * width + 4].copy_from_slice(&4u32.to_le_bytes());
    dll[data_raw + 0x60..data_raw + 0x60 + width].copy_from_slice(&(base + 0x1080).to_le_bytes()[..width]);
    dll[data_raw + 0x80..data_raw + 0x84].copy_from_slice(&40u32.to_le_bytes());
    dll[data_raw + 0x90..data_raw + 0x94].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut locate = if x64 { vec![0x65, 0x48, 0x8b, 0x04, 0x25, 0x58, 0, 0, 0] }
        else { vec![0x64, 0xa1, 0x2c, 0, 0, 0] };
    locate.extend_from_slice(&[0x8b, if x64 { 0x14 } else { 0x15 }]);
    if x64 { locate.push(0x25); }
    locate.extend_from_slice(&((data_va + 0x90) as u32).to_le_bytes());
    locate.extend_from_slice(if x64 { &[0x48, 0x8b, 0x04, 0xd0] } else { &[0x8b, 0x04, 0x90] });
    for (offset, increment) in [(0, 0), (0x40, 2), (0x80, 1)] {
        let mut code = locate.clone();
        if increment == 0 {
            code.extend_from_slice(&[0x8b, 0x10, 0x8b, 0x40, 4, 0x09, 0xd0, 0xc3]);
        } else {
            code.extend_from_slice(&[0x83, 0x00, increment, 0xb8, u8::from(!reject), 0, 0, 0]);
            code.extend_from_slice(if x64 { &[0xc3] } else { &[0xc2, 12, 0] });
        }
        dll[code_raw + offset..code_raw + offset + code.len()].copy_from_slice(&code);
    }
    dll
}

#[test]
fn loadlibrary_static_tls_initializes_existing_and_new_threads_and_rolls_back() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        let mut program = Program::new(x64);
        program.text(0x300, "rejected.dll", false);
        program.text(0x340, "tls.dll", false);
        program.text(0x380, "Entry", false);
        let worker = program.base + 0x1800;
        let create = |program: &mut Program, flags, slot| program.call("kernel32.dll", "CreateThread",
            &[V(0), V(0), V(worker), V(0), V(flags), V(0)], Some(slot));
        let join = |program: &mut Program, handle, slot| {
            program.call("kernel32.dll", "WaitForSingleObject", &[S(handle), V(u32::MAX as u64)], None);
            program.require_result(0);
            program.call("kernel32.dll", "GetExitCodeThread", &[S(handle), V(program.address(slot))], None);
            program.require_result(1);
        };
        create(&mut program, 4, 0);
        program.call("kernel32.dll", "LoadLibraryA", &[V(program.address(0x300))], Some(8));
        program.call("kernel32.dll", "GetLastError", &[], Some(16));
        program.call("kernel32.dll", "LoadLibraryA", &[V(program.address(0x340))], Some(24));
        program.call("kernel32.dll", "GetProcAddress", &[S(24), V(program.address(0x380))], Some(32));
        program.indirect_call(32, &[]);
        program.require_result(43);
        program.call("kernel32.dll", "ResumeThread", &[S(0)], None);
        program.require_result(1);
        join(&mut program, 0, 40);
        create(&mut program, 0, 48);
        join(&mut program, 48, 56);
        program.call("kernel32.dll", "FreeLibrary", &[S(24)], None);
        program.require_result(1);
        program.call("kernel32.dll", "GetModuleHandleA", &[V(program.address(0x340))], Some(64));
        program.call("kernel32.dll", "LoadLibraryA", &[V(program.address(0x340))], Some(72));
        program.indirect_call(32, &[]);
        program.require_result(43);
        program.call("kernel32.dll", "ExitProcess", &[V(19)], None);
        assert!(program.code.len() < 0x800);
        program.code.resize(0x800, 0xcc);
        if x64 { program.code.extend_from_slice(&[0x48, 0x83, 0xec, 0x28]); }
        program.indirect_call(32, &[]);
        program.code.extend_from_slice(if x64 { &[0x48, 0x83, 0xc4, 0x28, 0xc3] } else { &[0xc2, 4, 0] });
        let mut image = GuestImage::load_linked(&program.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        let mut services = DynamicLibraries::new(x64);
        services.files.insert("rejected.dll".into(), dynamic_tls_fixture(x64, true));
        services.files.insert("tls.dll".into(), dynamic_tls_fixture(x64, false));
        let mut result = ImageRunResult::Yielded;
        for _ in 0..100 {
            result = image.run(1000, &mut services);
            if result != ImageRunResult::Yielded { break; }
        }
        assert_eq!(result, ImageRunResult::Exited(19), "x64={x64}");
        let width = if x64 { 8 } else { 4 };
        for (offset, len, expected) in [(8, width, 0), (16, 4, 1114), (24, width, 0x5100_0000),
            (40, 4, 40), (56, 4, 43), (64, width, 0), (72, width, 0x5100_0000)]
        {
            assert_eq!(result_word(&mut image, offset, len), expected, "x64={x64} offset={offset}");
        }
        assert_eq!(services.reads, ["rejected.dll", "tls.dll", "tls.dll"]);
    }
}

fn dll_lifecycle_fixture(x64: bool, base: u64, record: u64, mark: u8, reject: bool,
    imports: &[(&str, &'static str)]) -> Vec<u8> {
    let mut dll = dynamic_fixture(x64, base, true, imports);
    let parsed = fs::pe_read::parse(&dll).unwrap();
    let raw = parsed.sections.iter().find(|section| section.name == ".text").unwrap().pointer_to_raw_data as usize;
    let mut code = Vec::new();
    if x64 {
        code.extend_from_slice(&[0x4d, 0x85, 0xc0, 0x74, 0x01, 0xcc]);
        code.extend_from_slice(&[0x48, 0xb8]);
        code.extend_from_slice(&record.to_le_bytes());
    } else {
        code.extend_from_slice(&[0x83, 0x7c, 0x24, 0x0c, 0, 0x74, 0x01, 0xcc]);
        code.extend_from_slice(&[0x8b, 0x54, 0x24, 0x08, 0xb8]);
        code.extend_from_slice(&(record as u32).to_le_bytes());
    }
    code.extend_from_slice(&[0xc1, 0x20, 0x04, 0x83, 0xfa, 0x01, 0x75, 0x07]);
    code.extend_from_slice(&[0x83, 0x08, mark, 0x31, 0xc0, 0xeb, 0x08]);
    code.extend_from_slice(&[0x83, 0x08, 8 | mark, 0xb8, 1, 0, 0, 0]);
    if !reject { code.extend_from_slice(&[0xb8, 1, 0, 0, 0]); }
    code.extend_from_slice(if x64 { &[0xc3][..] } else { &[0xc2, 0x0c, 0][..] });
    dll[raw..raw + code.len()].copy_from_slice(&code);
    dll
}

#[test]
fn guest_loadlibrary_runs_and_unwinds_dllmain_in_dependency_order() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        for reject in [false, true] {
            let mut program = Program::new(x64);
            let name = program.address(0x300);
            let record = program.address(0x400);
            program.text(0x300, "root.dll", false);
            program.call("kernel32.dll", "LoadLibraryA", &[V(name)], Some(0));
            program.call("kernel32.dll", "GetLastError", &[], Some(8));
            if !reject {
                program.call("kernel32.dll", "LoadLibraryA", &[V(name)], Some(16));
                program.require_data32(0x400, 0x12);
                program.call("kernel32.dll", "FreeLibrary", &[S(0)], Some(24));
                program.require_data32(0x400, 0x12);
                program.call("kernel32.dll", "FreeLibrary", &[S(16)], Some(32));
            }
            program.call("kernel32.dll", "GetModuleHandleA", &[V(name)], Some(40));
            program.call("kernel32.dll", "ExitProcess", &[V(19)], None);
            let mut image = GuestImage::load_linked(&program.finish(), &mut RuntimeLibraries { x64 }).unwrap();
            let original = image.win32.modules.clone();
            let mut services = DynamicLibraries::new(x64);
            services.files.insert("root.dll".into(), dll_lifecycle_fixture(x64, 0x51000000, record,
                2, reject, &[("dep.dll", "Entry")]));
            services.files.insert("dep.dll".into(), dll_lifecycle_fixture(x64, 0x52000000, record,
                1, false, &[]));
            let result = loop {
                let result = image.run(7, &mut services);
                if result != ImageRunResult::Yielded { break result; }
                assert!(image.retired() < 1000, "callback or caller did not return");
            };
            assert_eq!(result, ImageRunResult::Exited(19), "x64={x64} reject={reject}");
            assert_eq!(image.win32.modules, original);
            assert_eq!(result_word(&mut image, 0x400, 4), 0x12a9);
            assert_eq!(result_word(&mut image, 40, 4), 0);
            assert_eq!(result_word(&mut image, 0, 4), if reject { 0 } else { 0x51000000 });
            if reject {
                assert_eq!(result_word(&mut image, 8, 4), 1114);
            } else {
                assert_eq!(result_word(&mut image, 24, 4), 1);
                assert_eq!(result_word(&mut image, 32, 4), 1);
            }
            assert_eq!(services.reads, ["root.dll", "dep.dll"]);
        }
    }
}
fn plain_runtime_image(x64: bool) -> GuestImage {
    let mut p = Program::new(x64);
    p.call("kernel32.dll", "ExitProcess", &[Arg::Value(19)], None);
    GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap()
}

#[test]
fn system_library_search_uses_guest_system_view_for_new_imports_and_forwarders() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        let mut program = Program::new(x64);
        program.text(0x300, "facade", true);
        program.text(0x340, "Forward", false);
        program.text(0x380, "other.dll", false);
        program.call("kernel32.dll", "LoadLibraryExW", &[V(program.address(0x300)), V(0), V(0x800)], Some(0));
        program.call("kernel32.dll", "GetProcAddress", &[S(0), V(program.address(0x340))], Some(8));
        program.call("kernel32.dll", "LoadLibraryExW", &[V(program.address(0x300)), V(0), V(0x800)], Some(16));
        program.call("kernel32.dll", "LoadLibraryExA", &[V(program.address(0x380)), V(0), V(0x800)], Some(24));
        program.call("kernel32.dll", "GetLastError", &[], Some(32));
        program.call("kernel32.dll", "LoadLibraryA", &[V(program.address(0x380))], Some(40));
        program.call("kernel32.dll", "LoadLibraryExA", &[V(program.address(0x380)), V(0), V(0x800)], Some(48));
        program.call("kernel32.dll", "ExitProcess", &[V(19)], None);
        let mut image = GuestImage::load_linked(&program.finish(), &mut RuntimeLibraries { x64 }).unwrap();

        let mut facade = PeImageSpec::new(0x51000000, 3, true, if x64 { 0x8664 } else { 0x14c });
        facade.entry_point_rva = 0;
        facade.sections = vec![SectionSpec::rdata(Vec::new())];
        facade.import("dependency.dll", vec![ImportSymbol::ByName("Entry")]);
        facade.export_forwarder("Forward", 1, "target.Entry");
        let mut services = DynamicLibraries::new(x64);
        services.files.insert("system/facade.dll".into(), fs::pe::emit(&facade).0);
        for (name, base) in [("system/dependency.dll", 0x52000000), ("system/target.dll", 0x53000000), ("other.dll", 0x54000000)] {
            services.files.insert(name.into(), dynamic_fixture(x64, base, false, &[]));
        }
        assert_eq!(image.run(1000, &mut services), ImageRunResult::Exited(19));
        let width = if x64 { 8 } else { 4 };
        for (offset, expected) in [(0, 0x51000000), (8, 0x53001000), (16, 0x51000000), (24, 0), (32, 126), (40, 0x54000000), (48, 0x54000000)] {
            assert_eq!(result_word(&mut image, offset, width), expected, "x64={x64} offset={offset}");
        }
        assert_eq!(services.reads, ["system/facade.dll", "system/dependency.dll", "system/target.dll", "system/other.dll", "other.dll"]);
    }
}

#[test]
fn loadlibrary_gateway_maps_new_dll_and_executes_getprocaddress_for_both_abis() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        p.text(0x300, "crypt32.dll", false);
        p.text(0x340, "CryptBinaryToStringW", false);
        p.text(0x380, "abc", false);
        p.text(0x400, "CRYPT32", true);
        p.data32(32, 32);
        p.call(
            "kernel32.dll",
            "LoadLibraryA",
            &[V(p.address(0x300))],
            Some(0),
        );
        p.call(
            "kernel32.dll",
            "GetProcAddress",
            &[S(0), V(p.address(0x340))],
            Some(8),
        );
        p.indirect_call(
            8,
            &[
                V(p.address(0x380)),
                V(3),
                V(0x40000001),
                V(p.address(40)),
                V(p.address(32)),
            ],
        );
        p.store(16);
        p.call(
            "kernel32.dll",
            "LoadLibraryW",
            &[V(p.address(0x400))],
            Some(24),
        );
        p.call("kernel32.dll", "ExitProcess", &[V(19)], None);
        let mut image =
            GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert!(!image.win32.modules.iter().any(|(n, _)| n == "crypt32.dll"));
        let mut services = DynamicLibraries::new(x64);
        let mut result = ImageRunResult::Yielded;
        for _ in 0..100 {
            result = image.run(1000, &mut services);
            if result != ImageRunResult::Yielded {
                break;
            }
        }
        assert_eq!(result, ImageRunResult::Exited(19), "x64={x64}");
        let width = if x64 { 8 } else { 4 };
        assert_ne!(result_word(&mut image, 0, width), 0);
        assert_eq!(
            result_word(&mut image, 0, width),
            result_word(&mut image, 24, width)
        );
        assert_ne!(result_word(&mut image, 8, width), 0);
        assert_eq!(result_word(&mut image, 16, 4), 1);
        assert_eq!(result_word(&mut image, 32, 4), 4);
        let mut encoded = [0; 10];
        assert_eq!(
            image
                .memory
                .read_virt(image.image_base + 0x3000 + 40, &mut encoded),
            10
        );
        assert_eq!(&encoded, b"Y\0W\0J\0j\0\0\0");
        assert_eq!(services.reads, ["crypt32.dll"]);
    }
}

#[test]
fn freelibrary_final_dynamic_reference_unmaps_and_reload_reinitializes_image() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        p.text(0x300, "disposable.dll", false);
        p.call("kernel32.dll", "LoadLibraryA", &[V(p.address(0x300))], Some(0));
        p.call("kernel32.dll", "LoadLibraryA", &[V(p.address(0x300))], Some(8));
        p.call("kernel32.dll", "FreeLibrary", &[S(0)], Some(16));
        p.call("kernel32.dll", "GetModuleHandleA", &[V(p.address(0x300))], Some(24));
        p.call("kernel32.dll", "SetLastError", &[V(0x7654)], None);
        p.call("kernel32.dll", "FreeLibrary", &[S(0)], Some(32));
        p.call("kernel32.dll", "GetLastError", &[], Some(40));
        p.call("kernel32.dll", "GetModuleHandleA", &[V(p.address(0x300))], Some(48));
        p.call("kernel32.dll", "VirtualQuery", &[S(0), V(p.address(0x400)), V(48)], Some(56));
        p.call("kernel32.dll", "FreeLibrary", &[S(0)], Some(64));
        p.call("kernel32.dll", "GetLastError", &[], Some(72));
        p.call("kernel32.dll", "LoadLibraryA", &[V(p.address(0x300))], Some(80));
        p.call("kernel32.dll", "ExitProcess", &[V(19)], None);
        let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        let mut services = DynamicLibraries::new(x64);
        services.files.insert("disposable.dll".into(), dynamic_fixture(x64, 0x50000000, false, &[]));
        let mut result = ImageRunResult::Yielded;
        for _ in 0..100 {
            result = image.run(1000, &mut services);
            if result != ImageRunResult::Yielded { break; }
        }
        assert_eq!(result, ImageRunResult::Exited(19), "x64={x64}");
        let width = if x64 {8} else {4};
        let base = result_word(&mut image, 0, width);
        assert_ne!(base, 0);
        assert_eq!(result_word(&mut image, 8, width), base);
        assert_eq!(result_word(&mut image, 24, width), base);
        for offset in [16, 32] { assert_eq!(result_word(&mut image, offset, 4), 1); }
        assert_eq!(result_word(&mut image, 40, 4), 0x7654);
        assert_eq!(result_word(&mut image, 48, width), 0);
        assert_eq!(result_word(&mut image, 0x400 + if x64 {32} else {16}, 4), 0x10000);
        assert_eq!(result_word(&mut image, 64, 4), 0);
        assert_eq!(result_word(&mut image, 72, 4), 126);
        assert_eq!(result_word(&mut image, 80, width), base);
        assert_eq!(services.reads, ["disposable.dll", "disposable.dll"]);
    }
}

#[test]
fn freelibrary_preserves_shared_imports_and_collects_unreachable_import_cycles() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        for cycle in [false, true] {
            let mut p = Program::new(x64);
            for (at, name) in [(0x300, "roota.dll"), (0x340, "rootb.dll"), (0x380, "leaf.dll")] { p.text(at, name, false); }
            p.call("kernel32.dll", "LoadLibraryA", &[V(p.address(0x300))], Some(0));
            p.call("kernel32.dll", "LoadLibraryA", &[V(p.address(0x340))], Some(8));
            p.call("kernel32.dll", "FreeLibrary", &[S(0)], Some(16));
            p.call("kernel32.dll", "GetModuleHandleA", &[V(p.address(0x380))], Some(24));
            p.call("kernel32.dll", "FreeLibrary", &[S(8)], Some(32));
            p.call("kernel32.dll", "GetModuleHandleA", &[V(p.address(0x380))], Some(40));
            p.call("kernel32.dll", "GetModuleHandleA", &[V(p.address(0x300))], Some(48));
            p.call("kernel32.dll", "GetModuleHandleA", &[V(p.address(0x340))], Some(56));
            p.call("kernel32.dll", "ExitProcess", &[V(19)], None);
            let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
            let mut services = DynamicLibraries::new(x64);
            services.files.insert("roota.dll".into(), dynamic_fixture(x64, 0x50000000, false, &[("leaf.dll", "Entry")]));
            services.files.insert("rootb.dll".into(), dynamic_fixture(x64, 0x51000000, false, &[("leaf.dll", "Entry")]));
            services.files.insert("leaf.dll".into(), dynamic_fixture(x64, 0x52000000, false, if cycle {&[("roota.dll", "Entry")]} else {&[]}));
            let mut result = ImageRunResult::Yielded;
            for _ in 0..100 { result = image.run(1000, &mut services); if result != ImageRunResult::Yielded { break; } }
            assert_eq!(result, ImageRunResult::Exited(19), "x64={x64}, cycle={cycle}");
            let width = if x64 {8} else {4};
            for offset in [16, 32] { assert_eq!(result_word(&mut image, offset, 4), 1); }
            assert_eq!(result_word(&mut image, 24, width), 0x52000000);
            for offset in [40, 48, 56] { assert_eq!(result_word(&mut image, offset, width), 0); }
            for base in [0x50000000, 0x51000000, 0x52000000] {
                let mut bytes = [0; 2];
                assert_eq!(image.memory.read_virt(base, &mut bytes), 0);
            }
        }
    }
}

#[test]
fn freelibrary_pin_retains_transitive_imports_after_owned_references_are_released() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        p.text(0x300, "root.dll", true);
        p.text(0x340, "leaf.dll", true);
        p.call("kernel32.dll", "LoadLibraryW", &[V(p.address(0x300))], Some(0));
        p.call("kernel32.dll", "GetModuleHandleExW", &[V(1), V(p.address(0x300)), V(p.address(0x400))], Some(8));
        p.call("kernel32.dll", "FreeLibrary", &[S(0)], Some(16));
        p.call("kernel32.dll", "FreeLibrary", &[S(0)], Some(24));
        p.call("kernel32.dll", "GetModuleHandleW", &[V(p.address(0x340))], Some(32));
        p.call("kernel32.dll", "ExitProcess", &[V(19)], None);
        let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        let mut services = DynamicLibraries::new(x64);
        services.files.insert("root.dll".into(), dynamic_fixture(x64, 0x50000000, false, &[("leaf.dll", "Entry")]));
        services.files.insert("leaf.dll".into(), dynamic_fixture(x64, 0x51000000, false, &[]));
        let mut result = ImageRunResult::Yielded;
        for _ in 0..100 { result = image.run(1000, &mut services); if result != ImageRunResult::Yielded { break; } }
        assert_eq!(result, ImageRunResult::Exited(19));
        for offset in [8, 16, 24] { assert_eq!(result_word(&mut image, offset, 4), 1); }
        assert_eq!(result_word(&mut image, 32, if x64 {8} else {4}), 0x51000000);
    }
}

#[test]
fn freelibrary_reload_executes_new_file_bytes_at_the_previous_export_address() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        p.text(0x300, "replace.dll", false);
        p.text(0x340, "Entry", false);
        for slot in [0, 24] {
            p.call("kernel32.dll", "LoadLibraryA", &[V(p.address(0x300))], Some(slot));
            p.call("kernel32.dll", "GetProcAddress", &[S(slot), V(p.address(0x340))], Some(slot + 8));
            p.indirect_call(slot + 8, &[]);
            p.store(slot + 16);
            p.call("kernel32.dll", "FreeLibrary", &[S(slot)], None);
        }
        p.call("kernel32.dll", "ExitProcess", &[V(19)], None);
        let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        let mut services = DynamicLibraries::new(x64);
        let mut bytes = dynamic_fixture(x64, 0x50000000, false, &[]);
        let pe = fs::pe_read::parse(&bytes).unwrap();
        let raw = pe.sections.iter().find(|s| s.name == ".text").unwrap().pointer_to_raw_data as usize;
        bytes[raw..raw+6].copy_from_slice(&[0xb8, 41, 0, 0, 0, 0xc3]);
        services.files.insert("replace.dll".into(), bytes.clone());
        let mut replaced = false;
        let mut result = ImageRunResult::Yielded;
        for _ in 0..2000 {
            result = image.run(1, &mut services);
            if !replaced && !services.reads.is_empty() && !image.win32.modules.iter().any(|m| m.0 == "replace.dll") {
                let mut old = [0; 6];
                assert_eq!(image.memory.fetch_virt(0x50001000, &mut old), 0);
                bytes[raw+1] = 43;
                services.files.insert("replace.dll".into(), bytes.clone());
                replaced = true;
            }
            if result != ImageRunResult::Yielded { break; }
        }
        assert_eq!(result, ImageRunResult::Exited(19));
        assert!(replaced);
        let width = if x64 {8} else {4};
        assert_eq!(result_word(&mut image, 8, width), result_word(&mut image, 32, width));
        assert_eq!(result_word(&mut image, 16, 4), 41);
        assert_eq!(result_word(&mut image, 40, 4), 43);
        assert_eq!(services.reads, ["replace.dll", "replace.dll"]);
    }
}

#[test]
fn freelibrary_existing_facade_keeps_target_resolved_by_later_static_import() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        for (at, text) in [(0x300, "facade.dll"), (0x340, "root.dll"), (0x380, "leaf.dll")] { p.text(at, text, false); }
        p.call("kernel32.dll", "LoadLibraryA", &[V(p.address(0x300))], Some(0));
        p.call("kernel32.dll", "LoadLibraryA", &[V(p.address(0x340))], Some(8));
        p.call("kernel32.dll", "FreeLibrary", &[S(8)], Some(16));
        p.call("kernel32.dll", "GetModuleHandleA", &[V(p.address(0x380))], Some(24));
        p.call("kernel32.dll", "FreeLibrary", &[S(0)], Some(32));
        p.call("kernel32.dll", "GetModuleHandleA", &[V(p.address(0x380))], Some(40));
        p.call("kernel32.dll", "ExitProcess", &[V(19)], None);
        let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries{x64}).unwrap();
        let mut services = DynamicLibraries::new(x64);
        services.files.insert("facade.dll".into(), std::fs::read(if x64 {"SP1_UNLOAD_FACADE_DLL64"} else {"SP1_UNLOAD_FACADE_DLL32"}).unwrap());
        services.files.insert("leaf.dll".into(), std::fs::read(if x64 {"SP1_UNLOAD_LEAF_DLL64"} else {"SP1_UNLOAD_LEAF_DLL32"}).unwrap());
        services.files.insert("root.dll".into(), dynamic_fixture(x64, 0x54000000, false, &[("facade.dll", "Value")]));
        let mut result = ImageRunResult::Yielded;
        for _ in 0..100 { result = image.run(1000, &mut services); if result != ImageRunResult::Yielded {break;} }
        assert_eq!(result, ImageRunResult::Exited(19));
        assert_eq!(result_word(&mut image, 24, if x64 {8} else {4}), 0x50000000);
        assert_eq!(result_word(&mut image, 40, if x64 {8} else {4}), 0);
        for offset in [16, 32] { assert_eq!(result_word(&mut image, offset, 4), 1); }
    }
}

#[test]
fn failed_forwarder_preserves_preexisting_explicit_target_and_its_contents() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        p.text(0x300, "leaf.dll", false);
        p.text(0x340, "badfacade.dll", false);
        p.text(0x380, "Value", false);
        p.call("kernel32.dll", "LoadLibraryA", &[V(p.address(0x300))], Some(0));
        p.call("kernel32.dll", "LoadLibraryA", &[V(p.address(0x340))], Some(8));
        p.call("kernel32.dll", "GetProcAddress", &[S(8), V(p.address(0x380))], Some(16));
        p.call("kernel32.dll", "FreeLibrary", &[S(8)], Some(24));
        p.call("kernel32.dll", "GetModuleHandleA", &[V(p.address(0x300))], Some(32));
        p.call("kernel32.dll", "GetProcAddress", &[S(0), V(p.address(0x380))], Some(40));
        p.call("kernel32.dll", "FreeLibrary", &[S(0)], Some(48));
        p.call("kernel32.dll", "GetModuleHandleA", &[V(p.address(0x300))], Some(56));
        p.call("kernel32.dll", "ExitProcess", &[V(19)], None);
        let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries{x64}).unwrap();
        let mut services = DynamicLibraries::new(x64);
        services.files.insert("badfacade.dll".into(), std::fs::read(if x64 {"SP1_UNLOAD_BADFACADE_DLL64"} else {"SP1_UNLOAD_BADFACADE_DLL32"}).unwrap());
        services.files.insert("leaf.dll".into(), std::fs::read(if x64 {"SP1_UNLOAD_LEAF_DLL64"} else {"SP1_UNLOAD_LEAF_DLL32"}).unwrap());
        let mut result = ImageRunResult::Yielded;
        for _ in 0..100 { result = image.run(1000, &mut services); if result != ImageRunResult::Yielded {break;} }
        assert_eq!(result, ImageRunResult::Exited(19));
        let width = if x64 {8} else {4};
        assert_eq!(result_word(&mut image, 16, width), 0);
        assert_eq!(result_word(&mut image, 32, width), 0x50000000);
        assert_eq!(result_word(&mut image, 40, width), 0x50001300);
        assert_eq!(result_word(&mut image, 56, width), 0);
    }
}

#[test]
fn dynamic_dependency_failures_rollback_all_new_mappings_and_preserve_live_memory() {
    use arch::common::btl::pe::LinkError;
    for x64 in [false, true] {
        let mut image = plain_runtime_image(x64);
        let before = image.win32.modules.clone();
        let sentinel = image.image_base + 0x3000;
        assert!(image.memory.write_virt(sentinel, b"live"));
        let mut resolver = DynamicLibraries::new(x64);
        let base = 0x30000000;
        resolver.files.insert(
            "partial.dll".into(),
            dynamic_fixture(
                x64,
                base,
                false,
                &[
                    ("crypt32.dll", "CryptBinaryToStringW"),
                    ("absent.dll", "Absent"),
                ],
            ),
        );
        assert!(
            matches!(image.load_library("partial.dll",&mut resolver),Err(LinkError::Library{name,..}) if name == "absent.dll")
        );
        assert_eq!(image.win32.modules, before);
        assert_eq!(resolver.reads, ["partial.dll", "crypt32.dll", "absent.dll"]);
        let mut memory = [0; 4];
        assert_eq!(image.memory.read_virt(base, &mut memory), 0);
        assert_eq!(image.memory.read_virt(sentinel, &mut memory), 4);
        assert_eq!(&memory, b"live");
        let handle = image.load_library("crypt32.dll", &mut resolver).unwrap();
        assert_eq!(resolver.reads.last().unwrap(), "crypt32.dll");
        let count = resolver.reads.len();
        assert_eq!(
            image.load_library("CRYPT32", &mut resolver).unwrap(),
            handle
        );
        assert_eq!(resolver.reads.len(), count);
        assert_eq!(image.win32.modules.len(), before.len() + 1);
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(19));
    }
}

#[test]
fn dynamic_loader_rejects_dllmain_tls_wrong_machine_and_live_stack_overlap() {
    use arch::common::btl::pe::LinkError;
    for x64 in [false, true] {
        let mut image = plain_runtime_image(x64);
        let before = image.win32.modules.clone();
        let mut resolver = DynamicLibraries::new(x64);
        resolver.files.insert(
            "init.dll".into(),
            dynamic_fixture(x64, 0x30000000, true, &[]),
        );
        let mut tls = dynamic_fixture(x64, 0x31000000, false, &[]);
        let parsed = fs::pe_read::parse(&tls).unwrap();
        let data = parsed.sections.iter().find(|s| s.name == ".data").unwrap();
        let raw = data.pointer_to_raw_data as usize;
        let rva = data.virtual_address;
        let width = if x64 { 8 } else { 4 };
        tls[raw + width * 2..raw + width * 3]
            .copy_from_slice(&(0x31000000u64 + u64::from(rva) + 64).to_le_bytes()[..width]);
        let pe = u32::from_le_bytes(tls[0x3c..0x40].try_into().unwrap()) as usize;
        let dir = pe + 24 + if x64 { 112 } else { 96 } + 9 * 8;
        tls[dir..dir + 4].copy_from_slice(&rva.to_le_bytes());
        tls[dir + 4..dir + 8].copy_from_slice(&((width * 4 + 8) as u32).to_le_bytes());
        resolver.files.insert("tls.dll".into(), tls);
        resolver.files.insert(
            "wrong.dll".into(),
            dynamic_fixture(!x64, 0x32000000, false, &[]),
        );
        // The preferred mapping includes the existing live stack. It has no relocation
        // records, so rejection must preserve stack bytes and the DLL identity list.
        let sp = image.thread.context.reg(arch::common::btl::ir::X86Reg::Rsp);
        let stack_base = sp & !0xffff;
        resolver.files.insert(
            "stack.dll".into(),
            dynamic_fixture(x64, stack_base, false, &[]),
        );
        let mut stack_before = [0; 16];
        assert_eq!(image.memory.read_virt(sp, &mut stack_before), 16);
        assert!(matches!(
            image.load_library("init", &mut resolver),
            Err(LinkError::InitializationRequired { .. })
        ));
        assert!(matches!(
            image.load_library("tls", &mut resolver),
            Err(LinkError::InitializationRequired { .. })
        ));
        assert!(matches!(
            image.load_library("wrong", &mut resolver),
            Err(LinkError::WrongMachine { .. })
        ));
        assert!(matches!(
            image.load_library("stack", &mut resolver),
            Err(LinkError::AddressConflict { .. })
        ));
        assert_eq!(image.win32.modules, before);
        let mut stack_after = [0; 16];
        assert_eq!(image.memory.read_virt(sp, &mut stack_after), 16);
        assert_eq!(stack_after, stack_before);
    }
}

#[test]
fn freelibrary_replays_original_sp1_references_imports_forwards_and_pins() {
    use Arg::{Slot as S, Value as V};
    for mode in ["x86", "x86laa", "x64"] {
        let x64 = mode == "x64";
        let rows: Vec<_> = include_str!("SP1_UNLOAD_FIXTURE").lines()
            .filter(|line| !line.starts_with('#')).map(|line| line.split('\t').collect::<Vec<_>>())
            .filter(|row| row[0] == mode).collect();
        assert_eq!(rows.len(), 43);
        let mut p = Program::new(x64);
        for (at, text) in [(0x900, "leaf.dll"), (0x940, "root.dll"), (0x980, "facade.dll"), (0x9c0, "badfacade.dll"), (0xa00, "Value")] {
            p.text(at, text, true);
        }
        p.text(0xa40, "Value", false);
        let mut handles = std::collections::BTreeMap::new();
        for (i, row) in rows.iter().enumerate() {
            let slot = (i * 16) as u32;
            let op = row[1];
            p.call("kernel32.dll", "SetLastError", &[V(0x7654)], None);
            let loading = match op {
                "load1" | "load2" | "leaf-explicit" | "pin-load" => Some((0x900, "leaf")),
                "root-load" | "shared-root" => Some((0x940, "root")),
                "facade-load" | "shared-facade" => Some((0x980, "facade")),
                "bad-load" => Some((0x9c0, "bad")),
                _ => None,
            };
            if let Some((address, key)) = loading {
                p.call("kernel32.dll", "LoadLibraryW", &[V(p.address(address))], Some(slot));
                handles.insert(key, slot);
            } else {
                match op {
                    "acquire" | "pin" => p.call("kernel32.dll", "GetModuleHandleExW", &[V(u64::from(op == "pin")), V(p.address(0x900)), V(p.address(0xb00))], Some(slot)),
                    "unmapped-state" => p.call("kernel32.dll", "VirtualQuery", &[S(handles["leaf"]), V(p.address(0xe00)), V(if x64 {48} else {28})], Some(slot)),
                    "forward" | "shared-forward" | "bad-forward" => p.call("kernel32.dll", "GetProcAddress", &[S(handles[if op == "bad-forward" {"bad"} else {"facade"}]), V(p.address(0xa40))], Some(slot)),
                    "root-gone" => p.call("kernel32.dll", "GetModuleHandleW", &[V(p.address(0x940))], Some(slot)),
                    "after2" | "after3" | "root-leaf" | "leaf-retained" | "leaf-gone" | "before-forward" | "after-forward" | "forward-leaf-gone" | "bad-leaf" | "bad-leaf-after" | "shared-leaf" | "shared-leaf-gone" | "pin-present" =>
                        p.call("kernel32.dll", "GetModuleHandleW", &[V(p.address(0x900))], Some(slot)),
                    operation => {
                        let arg = match operation {
                            "null" => V(0), "invalid" => V(0xdead0000),
                            "root-free" | "shared-root-free" => S(handles["root"]),
                            "facade-free" | "shared-facade-free" => S(handles["facade"]),
                            "bad-free" => S(handles["bad"]),
                            "free1" | "free2" | "free3" | "stale" | "leaf-free" | "pin-free1" | "pin-free2" => S(handles["leaf"]),
                            _ => panic!("unknown native operation {operation}"),
                        };
                        p.call("kernel32.dll", "FreeLibrary", &[arg], Some(slot));
                    }
                }
            }
            p.call("kernel32.dll", "GetLastError", &[], Some(slot+8));
        }
        p.call("kernel32.dll", "ExitProcess", &[V(19)], None);
        let mut exe = p.finish();
        if mode == "x86laa" {
            let header = u32::from_le_bytes(exe[0x3c..0x40].try_into().unwrap()) as usize;
            exe[header+22] |= 0x20;
        }
        let mut image = GuestImage::load_linked(&exe, &mut RuntimeLibraries {x64}).unwrap();
        let mut resolver = DynamicLibraries::new(x64);
        for (name, path) in [
            ("leaf.dll", if x64 {"SP1_UNLOAD_LEAF_DLL64"} else {"SP1_UNLOAD_LEAF_DLL32"}),
            ("root.dll", if x64 {"SP1_UNLOAD_ROOT_DLL64"} else {"SP1_UNLOAD_ROOT_DLL32"}),
            ("facade.dll", if x64 {"SP1_UNLOAD_FACADE_DLL64"} else {"SP1_UNLOAD_FACADE_DLL32"}),
            ("badfacade.dll", if x64 {"SP1_UNLOAD_BADFACADE_DLL64"} else {"SP1_UNLOAD_BADFACADE_DLL32"}),
        ] { resolver.files.insert(name.into(), std::fs::read(path).unwrap()); }
        let mut result = ImageRunResult::Yielded;
        for _ in 0..100 { result = image.run(1000, &mut resolver); if result != ImageRunResult::Yielded { break; } }
        assert_eq!(result, ImageRunResult::Exited(19), "{mode}");
        let width = if x64 {8} else {4};
        for (i, row) in rows.iter().enumerate() {
            let (value, error) = if row[1] == "unmapped-state" {
                (result_word(&mut image, 0xe00 + if x64 {32} else {16}, 4), 0)
            } else {
                (u64::from(result_word(&mut image, (i*16) as u64, width) != 0), result_word(&mut image, (i*16+8) as u64, 4))
            };
            assert_eq!((value, error), (row[2].parse().unwrap(), row[3].parse().unwrap()), "{mode} {}", row[1]);
        }
    }
}

#[test]
fn dynamic_forwarder_lookup_replays_original_sp1_results() {
    use Arg::{Slot as S, Value as V};
    for mode in ["x86", "x86laa", "x64"] {
        let x64 = mode == "x64";
        let rows: Vec<_> = include_str!("SP1_FORWARDER_FIXTURE").lines()
            .filter(|line| !line.starts_with('#'))
            .map(|line| line.split('\t').collect::<Vec<_>>())
            .filter(|row| row[0] == mode).collect();
        assert_eq!(rows.len(), 12);
        let mut p = Program::new(x64);
        p.text(0x500, "facade.dll", false);
        p.text(0x540, "nt61missing.dll", false);
        for (i, row) in rows.iter().enumerate() {
            let offset = (i * 16) as u32;
            p.call("kernel32.dll", "SetLastError", &[V(0x7654)], None);
            match row[1] {
                "load" => p.call("kernel32.dll", "LoadLibraryA", &[V(p.address(0x500))], Some(offset)),
                "unavailable-module" => p.call("kernel32.dll", "GetModuleHandleA", &[V(p.address(0x540))], Some(offset)),
                operation => {
                    let symbol = if let Some(ordinal) = operation.strip_prefix("ordinal") {
                        ordinal.parse().unwrap()
                    } else {
                        let at = 0x600+i*64;
                        p.text(at, operation, false);
                        p.address(at as u32)
                    };
                    p.call("kernel32.dll", "GetProcAddress", &[S(0), V(symbol)], Some(offset));
                }
            }
            p.call("kernel32.dll", "GetLastError", &[], Some(offset+8));
        }
        p.call("kernel32.dll", "ExitProcess", &[V(19)], None);
        let mut exe = p.finish();
        if mode == "x86laa" {
            let header = u32::from_le_bytes(exe[0x3c..0x40].try_into().unwrap()) as usize;
            exe[header+22] |= 0x20;
        }
        let mut image = GuestImage::load_linked(&exe, &mut RuntimeLibraries { x64 }).unwrap();
        let mut resolver = DynamicLibraries::new(x64);
        resolver.files.insert("facade.dll".into(), std::fs::read(
            if x64 { "SP1_FORWARDER_DLL64" } else { "SP1_FORWARDER_DLL32" }
        ).unwrap());
        let mut result = ImageRunResult::Yielded;
        for _ in 0..100 {
            result = image.run(1000, &mut resolver);
            if result != ImageRunResult::Yielded { break; }
        }
        assert_eq!(result, ImageRunResult::Exited(19), "{mode}");
        let width = if x64 { 8 } else { 4 };
        let base = result_word(&mut image, 0, width);
        for (i, row) in rows.iter().enumerate() {
            let value = result_word(&mut image, (i*16) as u64, width);
            match row[2] {
                "present" => assert_ne!(value, 0, "{mode} {}", row[1]),
                "base" => assert_eq!(value, base, "{mode} {}", row[1]),
                "null" | "absent" => assert_eq!(value, 0, "{mode} {}", row[1]),
                other => panic!("unknown native observation {other}"),
            }
            if row[3] != "-" {
                assert_eq!(result_word(&mut image, (i*16+8) as u64, 4),
                    row[3].parse::<u64>().unwrap(), "{mode} {} LastError", row[1]);
            }
        }
    }
}

#[test]
fn dynamic_sparse_forwarder_load_does_not_resolve_unused_exports() {
    for x64 in [false, true] {
        let mut image = plain_runtime_image(x64);
        let mut resolver = DynamicLibraries::new(x64);
        resolver.files.insert("facade.dll".into(), std::fs::read(
            if x64 { "SP1_FORWARDER_DLL64" } else { "SP1_FORWARDER_DLL32" }
        ).unwrap());
        let base = image.load_library("facade", &mut resolver).unwrap();
        assert_ne!(base, 0);
        assert_eq!(resolver.reads, ["facade.dll"]);
        assert!(!image.win32.modules.iter().any(|(n, _)| n == "ntdll.dll"));
    }
}

#[test]
fn dynamic_sparse_forwarder_getprocaddress_loads_only_requested_target() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        p.text(0x300, "facade.dll", false);
        p.text(0x340, "Good", false);
        p.text(0x380, "BadModule", false);
        p.text(0x3c0, "BadSymbol", false);
        p.text(0x400, "Missing", false);
        p.text(0x440, "ntdll.dll", false);
        p.call("kernel32.dll", "LoadLibraryA", &[V(p.address(0x300))], Some(0));
        p.call("kernel32.dll", "GetModuleHandleA", &[V(p.address(0x440))], Some(8));
        p.call("kernel32.dll", "SetLastError", &[V(0x7654)], None);
        p.call("kernel32.dll", "GetProcAddress", &[S(0), V(p.address(0x340))], Some(16));
        p.indirect_call(16, &[]);
        p.store(24);
        p.call("kernel32.dll", "GetProcAddress", &[S(0), V(p.address(0x380))], Some(32));
        p.call("kernel32.dll", "GetLastError", &[], Some(40));
        p.call("kernel32.dll", "GetProcAddress", &[S(0), V(p.address(0x340))], Some(48));
        p.call("kernel32.dll", "GetProcAddress", &[S(0), V(p.address(0x3c0))], Some(56));
        p.call("kernel32.dll", "GetLastError", &[], Some(64));
        p.call("kernel32.dll", "GetProcAddress", &[S(0), V(p.address(0x400))], Some(72));
        p.call("kernel32.dll", "GetLastError", &[], Some(80));
        p.call("kernel32.dll", "ExitProcess", &[V(19)], None);
        let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        let mut resolver = DynamicLibraries::new(x64);
        resolver.files.insert("facade.dll".into(), std::fs::read(
            if x64 { "SP1_FORWARDER_DLL64" } else { "SP1_FORWARDER_DLL32" }
        ).unwrap());
        let mut result = ImageRunResult::Yielded;
        for _ in 0..100 {
            result = image.run(1000, &mut resolver);
            if result != ImageRunResult::Yielded { break; }
        }
        assert_eq!(result, ImageRunResult::Exited(19), "x64={x64}");
        let width = if x64 { 8 } else { 4 };
        assert_ne!(result_word(&mut image, 0, width), 0);
        assert_eq!(result_word(&mut image, 8, width), 0);
        let good = result_word(&mut image, 16, width);
        assert_ne!(good, 0);
        assert_eq!(result_word(&mut image, 24, 4), 0x7654);
        assert_eq!(result_word(&mut image, 32, width), 0);
        assert_eq!(result_word(&mut image, 40, 4), 127);
        assert_eq!(result_word(&mut image, 48, width), good);
        assert_eq!(result_word(&mut image, 56, width), 0);
        assert_eq!(result_word(&mut image, 64, 4), 127);
        assert_eq!(result_word(&mut image, 72, width), 0);
        assert_eq!(result_word(&mut image, 80, 4), 127);
        assert_eq!(resolver.reads, ["facade.dll", "ntdll.dll", "nt61missing.dll"]);
        assert!(!image.win32.modules.iter().any(|(n, _)| n == "nt61missing.dll"));
    }
}

#[test]
fn dynamic_facade_defers_forward_targets_and_more_than_32_modules_fit() {
    for x64 in [false, true] {
        let mut exe = PeImageSpec::new(
            if x64 { 0x140000000 } else { 0x400000 },
            3,
            false,
            if x64 { 0x8664 } else { 0x14c },
        );
        exe.entry_point_rva = 0x1000;
        exe.sections = vec![SectionSpec::code(vec![0xeb, 0xfe])];
        let mut image = GuestImage::load(&fs::pe::emit(&exe).0).unwrap();
        let mut resolver = DynamicLibraries::new(x64);
        let name = "api-ms-win-core-errorhandling-l1-1-0.dll";
        assert_ne!(image.load_library(name, &mut resolver).unwrap(), 0);
        assert!(!image.win32.modules.iter().any(|(n, _)| n == "kernel32.dll"));
        assert_eq!(resolver.reads, [name]);
        for i in 0..40 {
            let name = format!("module{i}.dll");
            resolver.files.insert(
                name.clone(),
                dynamic_fixture(x64, 0x20000000 + i * 0x10000, false, &[]),
            );
            assert_ne!(image.load_library(&name, &mut resolver).unwrap(), 0);
        }
        assert_eq!(image.win32.modules.len(), 42);
    }
}

#[test]
fn kernel32_unwind_exports_forward_to_ntdll_and_preserve_explicit_unsupported_result() {
    for x64 in [false, true] {
        let dll = win32_dlls::build_runtime_dll("kernel32.dll", x64).unwrap();
        let pe = fs::pe_read::parse(&dll).unwrap();
        for name in win32_dlls::KERNEL32_FORWARDERS {
            assert_eq!(pe.forwarders[*name], format!("ntdll.{name}"));
            if win32_dlls::catalog::support("ntdll.dll", name).status
                != win32_dlls::catalog::SupportStatus::Unsupported { continue; }
            let api = win32_dlls::catalog::find("ntdll.dll", name).unwrap();
            let mut p = Program::new(x64);
            p.call(
                "kernel32.dll",
                name,
                &vec![Arg::Value(0); api.x86_arguments as usize],
                None,
            );
            let mut image =
                GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
            assert!(image.win32.modules.iter().any(|(n, _)| n == "ntdll.dll"));
            assert_eq!(
                run_to_end(&mut image),
                ImageRunResult::Fault(StopReason::UnsupportedApi { id: api.id })
            );
        }
    }
}

#[test]
fn runtime_support_database_is_conservative_and_matches_unsupported_dispatch() {
    use arch::common::btl::{ir::X86Reg, pe::win32};
    use win32_dlls::catalog::{
        support,
        SupportStatus::{HostService as H, ImplementedLimited as L, Unsupported as U},
    };
    for name in ["CertOpenStore", "CertCloseStore", "CertGetCertificateChain"] {
        assert_eq!(support("crypt32.dll", name).status, U);
    }
    for name in [
        "RtlUnwind",
        "RtlUnwindEx",
    ] {
        assert_eq!(support("ntdll.dll", name).status, U);
    }
    assert_eq!(support("ntdll.dll", "RtlLookupFunctionEntry").status, L);
    assert_eq!(support("ntdll.dll", "RtlVirtualUnwind").status, L);
    for name in [
        "CreateThreadpoolWork",
        "CompareStringEx",
    ] {
        assert_eq!(support("kernel32.dll", name).status, U);
    }
    assert_eq!(support("kernel32.dll", "WaitForMultipleObjects").status, H);
    assert_eq!(support("kernel32.dll", "OpenSemaphoreA").status, L);
    assert_eq!(support("kernel32.dll", "OpenSemaphoreW").status, L);
    assert_eq!(support("kernel32.dll", "HeapSetInformation").status, L);
    assert_eq!(support("version.dll", "GetFileVersionInfoSizeExW").status, H);
    assert_eq!(support("version.dll", "GetFileVersionInfoExW").status, H);
    assert_eq!(support("version.dll", "VerQueryValueW").status, L);
    assert_eq!(support("kernel32.dll", "LCMapStringEx").status, L);
    assert_eq!(support("crypt32.dll", "CryptBinaryToStringW").status, L);
    assert!(support("crypt32.dll", "CryptBinaryToStringW")
        .scope
        .contains("Base64"));
    for name in ["NtCreateFile", "NtReadFile", "NtWriteFile"] {
        assert_eq!(support("ntdll.dll", name).status, H);
    }
    assert_eq!(support("kernel32.dll", "GetProcessAffinityMask").status, H);
    assert_eq!(support("kernel32.dll", "GlobalMemoryStatus").status, L);
    assert_eq!(support("kernel32.dll", "GlobalMemoryStatusEx").status, L);
    assert_eq!(support("kernel32.dll", "NotYetImplemented").status, U);
    assert_eq!(support("unknown.dll", "GetLastError").status, U);
    let mut stale = Vec::new();
    for x64 in [false, true] {
        let mut image = plain_runtime_image(x64);
        let args = image.thread.context.reg(X86Reg::Rsp) - 0x100;
        assert!(image.memory.write_virt(args, &[0; 0x80]));
        for api in win32_dlls::catalog::APIS
            .iter()
            .filter(|a| a.dll == "advapi32.dll")
        {
            image.thread.context.regs.fill(0);
            image.thread.context.set_reg(X86Reg::Rdx, if x64 { 0 } else { args });
            image.thread.context.set_reg(X86Reg::Rsp, args);
            if api.name == "SetThreadToken" {
                assert_eq!(support(api.dll, api.name).status, U);
                assert!(matches!(
                    win32::dispatch(&mut image,
                        win32_dlls::catalog::GATEWAY_BASE | api.id,
                        &mut BasicServices),
                    Err(StopReason::UnsupportedApi { id }) if id == api.id
                ));
                continue;
            }
            if matches!(api.name, "RegCreateKeyTransactedA" | "RegCreateKeyTransactedW") {
                assert_eq!(support(api.dll, api.name).status, U);
                continue;
            }
            assert_eq!(support(api.dll, api.name).status, if matches!(api.name,
                "SystemFunction036" | "RegisterEventSourceW" | "RegisterEventSourceA" | "DeregisterEventSource"
                | "ReportEventW" | "ReportEventA" | "GetFileSecurityW" | "SetFileSecurityW"
                | "GetNamedSecurityInfoW" | "GetSecurityInfo" | "SetNamedSecurityInfoW" | "SetSecurityInfo"
                | "LogonUserW" | "LookupAccountNameW"
                | "AllocateLocallyUniqueId" | "CheckTokenMembership" | "GetUserNameA" | "GetUserNameW"
                | "CredDeleteA" | "CredDeleteW" | "CredEnumerateA" | "CredEnumerateW"
                | "CredFree" | "CredReadA" | "CredReadW"
                | "CredWriteA" | "CredWriteW" | "CreateProcessAsUserA" | "CreateProcessAsUserW") { H } else { L },
                "{} x64={x64}", api.name);
            assert!(
                matches!(
                    win32::dispatch(
                        &mut image,
                        win32_dlls::catalog::GATEWAY_BASE | api.id,
                        &mut BasicServices
                    ),
                    Ok(win32::Outcome::Return(_))
                ),
                "ADVAPI metadata has no checked handler: {} x64={x64}",
                api.name
            );
        }
    }
    // Every unsupported label is checked against the shipping dispatcher in
    // both guest ABIs, so a new handler cannot silently retain a stale label.
    for x64 in [false, true] {
        let mut image = plain_runtime_image(x64);
        let args = image.image_base + 0x3000;
        image.thread.context.regs.fill(0);
        image
            .thread
            .context
            .set_reg(X86Reg::Rdx, if x64 { 0 } else { args });
        image.thread.context.set_reg(X86Reg::Rsp, args);
        for api in win32_dlls::catalog::APIS {
            if support(api.dll, api.name).status == U {
                if api.dll == "kernel32.dll" && matches!(api.name,
                    "WerRegisterRuntimeExceptionModule" | "WerUnregisterRuntimeExceptionModule") {
                    assert!(matches!(win32::dispatch(&mut image,
                        win32_dlls::catalog::GATEWAY_BASE|api.id,&mut BasicServices),
                        Ok(win32::Outcome::Return(0x80004001))));
                    continue;
                }
                if api.dll == "user32.dll" && matches!(api.name, "WinHelpW" | "SetWinEventHook" | "UnhookWinEvent" | "IsDialogMessageW") {
                    assert!(matches!(win32::dispatch(&mut image,
                        win32_dlls::catalog::GATEWAY_BASE | api.id, &mut BasicServices),
                        Ok(win32::Outcome::Return(0))));
                    if api.name != "IsDialogMessageW" {
                        let last_error = image.teb + if x64 { 0x68 } else { 0x34 };
                        let mut bytes = [0; 4];
                        assert_eq!(image.memory.read_virt(last_error, &mut bytes), bytes.len());
                        assert_eq!(u32::from_le_bytes(bytes), if api.name == "UnhookWinEvent" { 1404 } else { 120 });
                    }
                    continue;
                }
                if api.dll == "msvcrt.dll" && matches!(api.name, "__set_app_type" | "__setusermatherr" | "_cexit") {
                    assert!(matches!(win32::dispatch(&mut image,
                        win32_dlls::catalog::GATEWAY_BASE | api.id, &mut BasicServices),
                        Ok(win32::Outcome::Return(0))));
                    continue;
                }
                let fallback = match (api.dll, api.name) {
                    ("kernel32.dll", "SetProcessWorkingSetSize") => Some((0, Some(50))),
                    ("wintrust.dll", "WinVerifyTrust" | "WinVerifyTrustEx") => Some((0x800b0001, None)),
                    ("wintrust.dll", "WTHelperProvDataFromStateData") => Some((0, None)),
                    ("advapi32.dll", "RegCreateKeyTransactedA" | "RegCreateKeyTransactedW") => Some((6700, None)),
                    ("ktmw32.dll", "CreateTransaction") =>
                        Some((if x64 { u64::MAX } else { u32::MAX.into() }, Some(50))),
                    ("ktmw32.dll", "CommitTransaction") => Some((0, Some(6))),
                    ("comctl32.dll", "TaskDialogIndirect") => Some((0x80004001, None)),
                    ("winspool.drv", "OpenPrinterW") => Some((0, Some(1801))),
                    ("winspool.drv", "ClosePrinter" | "GetPrinterDriverW") => Some((0, Some(6))),
                    ("ntdll.dll", "WinSqmAddToStream" | "WinSqmIncrementDWORD") => Some((0, None)),
                    ("ws2_32.dll", "WSCEnumProtocols" | "WSCGetProviderInfo" | "WSCGetProviderPath") =>
                        Some((u64::from(u32::MAX), Some(10014))),
                    ("ws2_32.dll", "gethostbyaddr" | "gethostbyname" | "getprotobyname" | "getprotobynumber" | "inet_ntoa") =>
                        Some((0, Some(10093))),
                    ("ws2_32.dll", "getnameinfo") => Some((10093, Some(10093))),
                    ("ws2_32.dll", "accept") if x64 => Some((u64::MAX, Some(10093))),
                    ("ws2_32.dll", "accept" | "bind" | "getpeername" | "getsockname" | "getsockopt" | "ioctlsocket"
                        | "listen" | "recvfrom" | "select" | "sendto" | "setsockopt" | "shutdown" | "gethostname" | "WSAIoctl" | "inet_addr") =>
                        Some((u64::from(u32::MAX), Some(10093))),
                    _ => None,
                };
                if let Some((value, last_error)) = fallback {
                    let address = image.teb + if x64 { 0x68 } else { 0x34 };
                    assert!(image.memory.write_virt(address, &0xaabb_ccddu32.to_le_bytes()));
                    assert!(matches!(win32::dispatch(&mut image, win32_dlls::catalog::GATEWAY_BASE | api.id, &mut BasicServices),
                        Ok(win32::Outcome::Return(actual)) if actual == value), "{}!{} x64={x64}", api.dll, api.name);
                    let mut bytes = [0; 4];
                    assert_eq!(image.memory.read_virt(address, &mut bytes), bytes.len());
                    assert_eq!(u32::from_le_bytes(bytes), last_error.unwrap_or(0xaabb_ccdd));
                    continue;
                }
                if !matches!(win32::dispatch(&mut image,win32_dlls::catalog::GATEWAY_BASE|api.id,&mut BasicServices),Err(StopReason::UnsupportedApi{id}) if id==api.id) {
                    stale.push(format!("{}!{} x64={x64}", api.dll, api.name));
                }
            }
        }
    }
    assert!(stale.is_empty(), "stale unsupported labels: {stale:?}");
}

#[test]
fn runtime_manifest_records_support_for_every_export_and_forwarder() {
    for x64 in [false, true] {
        let json = win32_dlls::runtime_manifest(x64);
        let count: usize = win32_dlls::runtime_library_names_for_arch(x64).map(|name| {
            let image = fs::pe_read::parse(&win32_dlls::build_runtime_dll(name, x64).unwrap()).unwrap();
            // Native Nt/Zw aliases have a distinct native_services inventory.
            if name == "ntdll.dll" {
                image.exports_by_name.keys()
                    .filter(|symbol| win32_dlls::catalog::find(name, symbol).is_some()).count()
            } else { image.exports_by_name.len() }
        }).sum();
        assert_eq!(json.matches("\"support\":").count(), count);
        assert_eq!(json.matches("\"scope\":").count(), count);
        for api in win32_dlls::catalog::APIS {
            assert!(!win32_dlls::catalog::support(api.dll, api.name)
                .scope
                .is_empty());
        }
        if let Some(dir) = std::env::var_os("NT61_RUNTIME_MANIFEST_DIR") {
            for name in win32_dlls::runtime_library_names_for_arch(x64) {
                let dest = std::path::Path::new(&dir).join(if x64 { "AMD64" } else { "I386" });
                std::fs::create_dir_all(&dest).unwrap();
                std::fs::write(dest.join(name), win32_dlls::build_runtime_dll(name, x64).unwrap()).unwrap();
            }
            std::fs::write(
                std::path::Path::new(&dir).join(if x64 {
                    "AMD64-advapi32.dll"
                } else {
                    "I386-advapi32.dll"
                }),
                win32_dlls::build_runtime_dll("advapi32.dll", x64).unwrap(),
            )
            .unwrap();
            std::fs::write(
                std::path::Path::new(&dir).join(if x64 { "AMD64.json" } else { "I386.json" }),
                json,
            )
            .unwrap();
        }
    }
}

#[test]
fn getprocaddress_lazily_maps_kernel32_forward_target_once_and_calls_true_gateway() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        p.text(0x300, "kernel32.dll", true);
        p.text(0x340, "RtlUnwind", false);
        p.call(
            "kernel32.dll",
            "GetModuleHandleW",
            &[V(p.address(0x300))],
            Some(0),
        );
        p.call(
            "kernel32.dll",
            "GetProcAddress",
            &[S(0), V(p.address(0x340))],
            Some(8),
        );
        p.call(
            "kernel32.dll",
            "GetProcAddress",
            &[S(0), V(p.address(0x340))],
            Some(16),
        );
        p.indirect_call(8, &[V(0), V(0), V(0), V(0)]);
        let mut image =
            GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(image.win32.modules.len(), 2);
        assert!(!image.win32.modules.iter().any(|(n, _)| n == "ntdll.dll"));
        let mut services = DynamicLibraries::new(x64);
        let api = win32_dlls::catalog::find("ntdll.dll", "RtlUnwind").unwrap();
        let mut result = ImageRunResult::Yielded;
        for _ in 0..100 {
            result = image.run(1000, &mut services);
            if result != ImageRunResult::Yielded {
                break;
            }
        }
        assert_eq!(
            result,
            ImageRunResult::Fault(StopReason::UnsupportedApi { id: api.id }),
            "x64={x64}"
        );
        assert_eq!(services.reads, ["ntdll.dll"]);
        assert_eq!(image.win32.modules.len(), 3);
        let base = image
            .win32
            .modules
            .iter()
            .find(|(n, _)| n == "ntdll.dll")
            .unwrap()
            .1;
        let emitted = win32_dlls::build_runtime_dll("ntdll.dll", x64).unwrap();
        let parsed = fs::pe_read::parse(&emitted).unwrap();
        let address = base + u64::from(parsed.exports_by_name["RtlUnwind"]);
        let width = if x64 { 8 } else { 4 };
        assert_eq!(result_word(&mut image, 8, width), address);
        assert_eq!(result_word(&mut image, 16, width), address);
        let mut code = [0; 5];
        assert_eq!(image.memory.read_virt(address, &mut code), code.len());
        assert_eq!(code[0], 0xb8);
        assert_eq!(
            u32::from_le_bytes(code[1..].try_into().unwrap()),
            win32_dlls::catalog::GATEWAY_BASE | api.id
        );
    }
}

#[test]
fn missing_getprocaddress_forward_target_returns_127_without_changing_existing_mappings() {
    use Arg::{Slot as S, Value as V};
    struct MissingTarget {
        reads: Vec<String>,
    }
    impl arch::common::btl::nt61::GuestServices for MissingTarget {
        fn read_library(&mut self, name: &str, _: DecodeMode) -> Result<Vec<u8>, u32> {
            self.reads.push(name.into());
            Err(0xc0000135)
        }
        fn call(
            &mut self,
            abi: arch::common::btl::abi::GuestAbi,
            service: arch::common::btl::nt61::Service,
            args: &[u64],
            memory: &mut dyn GuestMemory,
        ) -> arch::common::btl::nt61::ServiceResult {
            arch::common::btl::nt61::GuestServices::call(
                &mut BasicServices,
                abi,
                service,
                args,
                memory,
            )
        }
    }
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        p.text(0x300, "kernel32.dll", true);
        p.text(0x340, "RtlUnwind", false);
        p.text(0x380, "existing memory", false);
        p.call(
            "kernel32.dll",
            "GetModuleHandleW",
            &[V(p.address(0x300))],
            Some(0),
        );
        p.call(
            "kernel32.dll",
            "GetProcAddress",
            &[S(0), V(p.address(0x340))],
            Some(8),
        );
        p.call("kernel32.dll", "GetLastError", &[], Some(16));
        p.call("kernel32.dll", "ExitProcess", &[V(19)], None);
        let mut image =
            GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        let before = image.win32.modules.clone();
        assert_eq!(before.len(), 2);
        let mut headers = Vec::new();
        for (_, base) in &before {
            let mut bytes = [0; 256];
            assert_eq!(image.memory.read_virt(*base, &mut bytes), bytes.len());
            headers.push((*base, bytes));
        }
        let mut services = MissingTarget { reads: Vec::new() };
        let mut result = ImageRunResult::Yielded;
        for _ in 0..100 {
            result = image.run(1000, &mut services);
            if result != ImageRunResult::Yielded {
                break;
            }
        }
        assert_eq!(result, ImageRunResult::Exited(19));
        assert_eq!(services.reads, ["ntdll.dll"]);
        assert_eq!(image.win32.modules, before);
        assert_eq!(result_word(&mut image, 8, if x64 { 8 } else { 4 }), 0);
        assert_eq!(result_word(&mut image, 16, 4), 127);
        for (base, bytes) in headers {
            let mut after = [0; 256];
            assert_eq!(image.memory.read_virt(base, &mut after), after.len());
            assert_eq!(after, bytes);
        }
        let mut sentinel = [0; 16];
        assert_eq!(
            image
                .memory
                .read_virt(image.image_base + 0x3380, &mut sentinel),
            sentinel.len()
        );
        assert_eq!(&sentinel, b"existing memory\0");
    }
}

#[test]
fn msvcrt_heap_and_thread_exports_execute_in_both_guest_abis() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        let start = p.base + 0x1800;
        p.cdecl_call("msvcrt.dll", "malloc", &[V(16)], Some(0));
        if x64 {
            p.code.extend_from_slice(&[0x48, 0x8b, 0x05]);
            p.loads.push((0, p.code.len()));
            p.code.extend_from_slice(&[0; 4]);
        } else {
            p.code.push(0xa1);
            p.code.extend_from_slice(&(p.address(0) as u32).to_le_bytes());
        }
        p.code.extend_from_slice(&[0xc6, 0x00, 0x61]); // mov byte ptr [eax/rax], 0x61
        p.cdecl_call("msvcrt.dll", "free", &[S(0)], None);
        p.cdecl_call("msvcrt.dll", "_beginthreadex", &[V(0), V(0), V(start), V(0), V(0), V(p.address(24))], Some(8));
        p.call("kernel32.dll", "WaitForSingleObject", &[S(8), V(0xffff_ffff)], None);
        p.require_result(0);
        p.call("kernel32.dll", "GetExitCodeThread", &[S(8), V(p.address(28))], None);
        p.require_result(1);
        p.require_data32(28, 53);
        p.call("kernel32.dll", "CloseHandle", &[S(8)], None);
        p.require_result(1);
        p.call("kernel32.dll", "ExitProcess", &[V(37)], None);
        p.code.resize(0x800, 0xcc);
        if x64 { p.code.extend_from_slice(&[0x48, 0x83, 0xec, 0x28]); }
        p.cdecl_call("msvcrt.dll", "_endthreadex", &[V(53)], None);
        p.code.extend_from_slice(&[0x0f, 0x0b]);
        let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(37));
        assert_ne!(result_word(&mut image, 24, 4), 0);
    }
}

#[test]
fn msvcrt_x86_eh_prologue_links_the_frame_and_retains_caller_ebp() {
    let mut p = Program::new(false);
    p.code.push(0xbd); // mov ebp, saved frame pointer
    p.code.extend_from_slice(&0x12345678u32.to_le_bytes());
    p.code.push(0xb8); // mov eax, exception handler
    p.code.extend_from_slice(&0x00401800u32.to_le_bytes());
    p.call("msvcrt.dll", "_EH_prolog", &[], None);
    p.code.extend_from_slice(&[0x64, 0xa1, 0, 0, 0, 0]); // mov eax, fs:[0]
    p.code.extend_from_slice(&[0x39, 0xe0, 0x74, 2, 0x0f, 0x0b]); // require eax == esp
    for (offset, expected) in [(0, u32::MAX), (4, 0x00401800), (8, u32::MAX), (12, 0x12345678)] {
        p.code.extend_from_slice(&[0x8b, 0x44, 0x24, offset]);
        p.require_result(expected);
    }
    p.code.extend_from_slice(&[0x8d, 0x44, 0x24, 12, 0x39, 0xe8, 0x74, 2, 0x0f, 0x0b]); // require esp + 12 == ebp
    p.call("kernel32.dll", "ExitProcess", &[Arg::Value(37)], None);
    let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64: false }).unwrap();
    assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(37));
}

#[test]
fn readable_data_exports_link_through_iat_but_remain_non_executable() {
    for x64 in [false, true] {
        let mut data_spec = PeImageSpec::new(0x30000000, 3, true, if x64 { 0x8664 } else { 0x14c });
        let mut data = vec![0; 4096];
        data[..4].copy_from_slice(&0x12345678u32.to_le_bytes());
        data_spec.sections = vec![
            SectionSpec::code(vec![0xc3; 4096]),
            SectionSpec::rdata(Vec::new()),
            SectionSpec::data(data),
        ];
        data_spec.export_named("SharedValue", 1, 0x3000);
        let dll = fs::pe::emit(&data_spec).0;
        let mut resolver = DynamicLibraries::new(x64);
        resolver.files.insert("data.dll".into(), dll);
        let mut p = Program::new(x64);
        // Load the variable address from the actual import address table,
        // then load the exported DWORD using ordinary guest instructions.
        p.code
            .extend_from_slice(if x64 { &[0x48, 0x8b, 0x05] } else { &[0xa1] });
        p.calls.push(("data.dll", "SharedValue", p.code.len()));
        p.code.extend_from_slice(&[0; 4]);
        p.code.extend_from_slice(&[0x8b, 0x00]);
        p.store(0);
        p.call("kernel32.dll", "ExitProcess", &[Arg::Value(19)], None);
        let mut image = GuestImage::load_linked(&p.finish(), &mut resolver).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(19));
        assert_eq!(result_word(&mut image, 0, 4), 0x12345678);
        let mut p = Program::new(x64);
        p.call("data.dll", "SharedValue", &[], None);
        let mut image = GuestImage::load_linked(&p.finish(), &mut resolver).unwrap();
        assert_eq!(
            run_to_end(&mut image),
            ImageRunResult::Fault(StopReason::InstructionFault { pc: 0x30003000 })
        );
        // GetProcAddress must also return data exports while preserving the
        // same non-executable page permissions used by static import binding.
        for execute in [false, true] {
            use Arg::{Slot as S, Value as V};
            let mut p = Program::new(x64);
            p.text(0x300, "data.dll", true);
            p.text(0x340, "SharedValue", false);
            p.call(
                "kernel32.dll",
                "LoadLibraryW",
                &[V(p.address(0x300))],
                Some(0),
            );
            p.call(
                "kernel32.dll",
                "GetProcAddress",
                &[S(0), V(p.address(0x340))],
                Some(8),
            );
            if execute {
                p.indirect_call(8, &[]);
            } else {
                if x64 {
                    p.code.extend_from_slice(&[0x48, 0x8b, 0x05]);
                    p.loads.push((8, p.code.len()));
                    p.code.extend_from_slice(&[0; 4]);
                } else {
                    p.code.push(0xa1);
                    p.code
                        .extend_from_slice(&(p.address(8) as u32).to_le_bytes());
                }
                p.code.extend_from_slice(&[0x8b, 0x00]);
                p.store(16);
                p.call("kernel32.dll", "ExitProcess", &[V(19)], None);
            }
            let mut image =
                GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
            let mut result = ImageRunResult::Yielded;
            for _ in 0..100 {
                result = image.run(1000, &mut resolver);
                if result != ImageRunResult::Yielded {
                    break;
                }
            }
            assert_eq!(
                result_word(&mut image, 8, if x64 { 8 } else { 4 }),
                0x30003000
            );
            if execute {
                assert_eq!(
                    result,
                    ImageRunResult::Fault(StopReason::InstructionFault { pc: 0x30003000 })
                );
            } else {
                assert_eq!(result, ImageRunResult::Exited(19));
                assert_eq!(result_word(&mut image, 16, 4), 0x12345678);
            }
        }
        // Out-of-image data RVAs remain invalid instead of becoming unchecked
        // guest pointers merely because the executable-only restriction changed.
        data_spec.exports.clear();
        data_spec.export_named("SharedValue", 1, 0x7fff0000);
        resolver
            .files
            .insert("data.dll".into(), fs::pe::emit(&data_spec).0);
        let mut p = Program::new(x64);
        p.call("data.dll", "SharedValue", &[], None);
        let error = match GuestImage::load_linked(&p.finish(), &mut resolver) {
            Err(e) => e,
            Ok(_) => panic!("out-of-image data export accepted"),
        };
        assert!(error
            .to_string()
            .contains("data.dll export Name(\"SharedValue\")"));
    }
}

#[test]
fn advapi_production_dll_registry_sid_hash_and_scm_execute_real_guest_calls() {
    use arch::common::btl::io::{IoHost, IoServices};
    use Arg::{Slot as S, Value as V};
    struct Console(Vec<u8>);
    impl IoHost for Console {
        fn open_read(&mut self, _: &str) -> Result<(), u32> {
            Err(2)
        }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> {
            Err(2)
        }
        fn console_write(&mut self, bytes: &[u8]) -> Result<(), u32> {
            self.0.extend_from_slice(bytes);
            Ok(())
        }
    }
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        p.text(0x400, "Software\\Nt61AdvapiTest", true);
        p.text(0x480, "Answer", true);
        p.text(0x500, "abc", false);
        p.text(0x580, "Nt61FixtureService", true);
        p.text(0x600, "C:\\tests\\fixture.exe", true);
        p.text(0x680, "S-1-5-32-544", true);
        p.text(0x700, "guest-file-bytes", false);
        p.text(0x780, "advapi32.dll", true);
        p.data32(0x80, 0x12345678);
        p.data32(0x90, 4);
        p.data32(0xa0, 32);
        p.call("kernel32.dll", "SetLastError", &[V(456)], None);
        p.call(
            "advapi32.dll",
            "RegCreateKeyW",
            &[V(0x80000001), V(p.address(0x400)), V(p.address(0))],
            Some(0x100),
        );
        p.require_result(0);
        p.call(
            "advapi32.dll",
            "RegSetValueExW",
            &[
                S(0),
                V(p.address(0x480)),
                V(0),
                V(4),
                V(p.address(0x80)),
                V(4),
            ],
            None,
        );
        p.require_result(0);
        p.call(
            "advapi32.dll",
            "RegQueryValueExW",
            &[
                S(0),
                V(p.address(0x480)),
                V(0),
                V(p.address(0x94)),
                V(p.address(0x98)),
                V(p.address(0x90)),
            ],
            None,
        );
        p.require_result(0);
        p.require_data32(0x94, 4);
        p.require_data32(0x98, 0x12345678);
        p.require_data32(0x90, 4);
        p.call("advapi32.dll", "RegCloseKey", &[S(0)], None);
        p.require_result(0);
        p.call("kernel32.dll", "GetLastError", &[], None);
        p.require_result(456); // Registry returns LSTATUS without overwriting LastError.
        p.call(
            "advapi32.dll",
            "ConvertStringSidToSidW",
            &[V(p.address(0x680)), V(p.address(8))],
            None,
        );
        p.require_result(1);
        p.call("advapi32.dll", "IsValidSid", &[S(8)], None);
        p.require_result(1);
        p.call("advapi32.dll", "GetLengthSid", &[S(8)], None);
        p.require_result(16);
        p.call(
            "kernel32.dll",
            "GetModuleHandleW",
            &[V(p.address(0x780))],
            Some(56),
        );
        p.call(
            "kernel32.dll",
            "GetProcAddress",
            &[S(56), V(1312)],
            Some(64),
        );
        p.indirect_call(64, &[S(8)]); // Windows 7 GetLengthSid ordinal, not a private ordinal.
        p.require_result(16);
        p.call("kernel32.dll", "LocalFree", &[S(8)], None);
        p.require_result(0);
        p.call(
            "advapi32.dll",
            "CryptAcquireContextW",
            &[V(p.address(16)), V(0), V(0), V(24), V(0xf0000000)],
            None,
        );
        p.require_result(1);
        p.call(
            "advapi32.dll",
            "CryptCreateHash",
            &[S(16), V(0x800c), V(0), V(0), V(p.address(24))],
            None,
        );
        p.require_result(1);
        p.call(
            "advapi32.dll",
            "CryptHashData",
            &[S(24), V(p.address(0x500)), V(3), V(0)],
            None,
        );
        p.require_result(1);
        p.call(
            "advapi32.dll",
            "CryptGetHashParam",
            &[S(24), V(2), V(p.address(0x200)), V(p.address(0xa0)), V(0)],
            None,
        );
        p.require_result(1);
        p.require_data32(0xa0, 32);
        for (index, value) in [
            0xbf1678ba, 0xeacf018f, 0xde404141, 0x2322ae5d, 0xa36103b0, 0x9c7a1796, 0x61ff10b4,
            0xad1500f2,
        ]
        .iter()
        .enumerate()
        {
            p.require_data32(0x200 + index as u32 * 4, *value);
        }
        p.call("advapi32.dll", "CryptDestroyHash", &[S(24)], None);
        p.require_result(1);
        p.call("advapi32.dll", "CryptReleaseContext", &[S(16), V(0)], None);
        p.require_result(1);
        p.call(
            "advapi32.dll",
            "OpenSCManagerW",
            &[V(0), V(0), V(0xf003f)],
            Some(32),
        );
        p.call(
            "advapi32.dll",
            "CreateServiceW",
            &[
                S(32),
                V(p.address(0x580)),
                V(0),
                V(0xf01ff),
                V(0x10),
                V(3),
                V(1),
                V(p.address(0x600)),
                V(0),
                V(0),
                V(0),
                V(0),
                V(0),
            ],
            Some(40),
        );
        p.call(
            "advapi32.dll",
            "QueryServiceConfigW",
            &[S(40), V(p.address(0x800)), V(512), V(p.address(0xa8))],
            None,
        );
        p.require_result(1);
        p.require_data32(0x800, 0x10);
        p.require_data32(0x804, 3);
        p.call(
            "advapi32.dll",
            "QueryServiceStatusEx",
            &[S(40), V(0), V(p.address(0xb00)), V(36), V(p.address(0xb0))],
            None,
        );
        p.require_result(1);
        p.require_data32(0xb04, 1); // Configuration exists; service is stopped.
        p.call("advapi32.dll", "DeleteService", &[S(40)], None);
        p.require_result(1);
        p.call("advapi32.dll", "CloseServiceHandle", &[S(40)], None);
        p.require_result(1);
        p.call("advapi32.dll", "CloseServiceHandle", &[S(32)], None);
        p.require_result(1);
        p.call("kernel32.dll", "GetStdHandle", &[V(0xfffffff5)], Some(48));
        p.call(
            "kernel32.dll",
            "WriteFile",
            &[S(48), V(p.address(0x700)), V(16), V(p.address(0xb8)), V(0)],
            None,
        );
        p.require_result(1);
        p.require_data32(0xb8, 16);
        p.call("kernel32.dll", "ExitProcess", &[V(37)], None);
        let bytes = p.finish();
        if let Some(dir) = std::env::var_os("NT61_ADVAPI_FIXTURE_DIR") {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                std::path::Path::new(&dir).join(if x64 { "btl64.exe" } else { "btl32.exe" }),
                &bytes,
            )
            .unwrap();
        }
        let mut image = GuestImage::load_linked(&bytes, &mut RuntimeLibraries { x64 }).unwrap();
        let mut services = IoServices::new(Console(Vec::new()));
        let result = loop {
            let r = image.run(1000, &mut services);
            if r != ImageRunResult::Yielded {
                break r;
            }
        };
        assert_eq!(
            result,
            ImageRunResult::Exited(37),
            "x64={x64}, failures={:?}",
            image.win32.failures
        );
        assert_eq!(services.host.0, b"guest-file-bytes");
        assert!(image.win32.failures.is_empty());
    }
}

#[test]
fn complete_ntdll_surface_calls_zw_alias_and_fails_closed_for_unimplemented_services() {
    for x64 in [false, true] {
        let mut program = Program::new(x64);
        // This identity exists in Win7 but is not provided by the guest backend.
        let arguments = [Arg::Value(0); 10];
        program.call("ntdll.dll", "NtCreateWorkerFactory", &arguments, None);
        program.require_result(0xc0000002);
        program.call("ntdll.dll", "ZwCreateWorkerFactory", &arguments, None);
        program.require_result(0xc0000002);
        // Alias of an implemented gateway retains its behavior and stack cleanup.
        program.call("ntdll.dll", "ZwYieldExecution", &[], None);
        program.require_result(0x40000024);
        program.call("kernel32.dll", "ExitProcess", &[Arg::Value(37)], None);
        let bytes = program.finish();
        let mut image = GuestImage::load_linked(&bytes, &mut RuntimeLibraries { x64 }).unwrap();
        let result = image.run(1000, &mut BasicServices);
        assert_eq!(result, ImageRunResult::Exited(37), "x64={x64}");
    }
}

#[test]
fn critical_sections_execute_recursive_lifecycle_through_both_runtime_dlls() {
    use Arg::Value as V;
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        let cs = p.address(512);
        let width = if x64 { 8 } else { 4 };
        let recursion = 512 + width + 4;
        let owner = recursion + 4;
        p.call("kernel32.dll", "SetLastError", &[V(0x1234)], None);
        p.call("kernel32.dll", "InitializeCriticalSectionAndSpinCount", &[V(cs), V(4000)], None);
        p.require_result(1);
        p.require_data32(recursion, 0);
        p.require_data32(owner, 0);
        p.call("kernel32.dll", "EnterCriticalSection", &[V(cs)], None);
        p.require_data32(recursion, 1);
        p.require_data32(owner, 1);
        p.call("kernel32.dll", "EnterCriticalSection", &[V(cs)], None);
        p.call("kernel32.dll", "TryEnterCriticalSection", &[V(cs)], None);
        p.require_result(1);
        p.require_data32(recursion, 3);
        for remaining in [2, 1, 0] {
            p.call("kernel32.dll", "LeaveCriticalSection", &[V(cs)], None);
            p.require_data32(recursion, remaining);
        }
        p.require_data32(owner, 0);
        p.call("kernel32.dll", "DeleteCriticalSection", &[V(cs)], None);
        p.call("kernel32.dll", "GetLastError", &[], None);
        p.require_result(0x1234);
        p.call("kernel32.dll", "InitializeCriticalSectionEx", &[V(cs), V(100), V(0x01000000)], None);
        p.require_result(1);
        p.require_data32(512, u32::MAX); // NO_DEBUG_INFO sentinel
        p.call("kernel32.dll", "DeleteCriticalSection", &[V(cs)], None);
        p.call("kernel32.dll", "ExitProcess", &[V(37)], None);
        let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(37), "x64={x64}");
    }
}

#[test]
fn bcrypt_hash_handles_produce_incremental_digests_in_both_guest_machines() {
    use Arg::{Slot, Value};
    let library = "bcrypt.dll";
    for x64 in [false, true] {
        let mut program = Program::new(x64);
        let (provider, hash, name, input, output) = (0x100, 0x108, 0x110, 0x130, 0x140);
        program.text(name as usize, "SHA256", true);
        program.data[input as usize..input as usize + 3].copy_from_slice(b"abc");
        program.data[output as usize..output as usize + 33].fill(0xa5);
        program.call("kernel32.dll", "SetLastError", &[Value(0x1234)], None);
        program.call(library, "BCryptOpenAlgorithmProvider", &[
            Value(program.address(provider)), Value(program.address(name)), Value(0), Value(0),
        ], None);
        program.require_result(0);
        program.call(library, "BCryptCreateHash", &[
            Slot(provider), Value(program.address(hash)), Value(0), Value(0), Value(0), Value(0), Value(0),
        ], None);
        program.require_result(0);
        program.call(library, "BCryptCloseAlgorithmProvider", &[Slot(provider), Value(0)], None);
        program.require_result(0);
        program.call(library, "BCryptCloseAlgorithmProvider", &[Slot(provider), Value(0)], None);
        program.require_result(0xc000_0008);
        for (offset, count) in [(input, 1), (input + 1, 2)] {
            program.call(library, "BCryptHashData", &[Slot(hash), Value(program.address(offset)), Value(count), Value(0)], None);
            program.require_result(0);
        }
        for (address, size, expected) in [
            (program.address(output), 31, 0xc000_000d),
            (1, 32, 0xc000_0005),
            (program.address(output), 32, 0),
            (program.address(output), 32, 0xc000_000d),
        ] {
            program.call(library, "BCryptFinishHash", &[Slot(hash), Value(address), Value(size), Value(0)], None);
            program.require_result(expected);
        }
        program.call(library, "BCryptDestroyHash", &[Slot(hash)], None);
        program.require_result(0);
        program.call(library, "BCryptDestroyHash", &[Slot(hash)], None);
        program.require_result(0xc000_0008);
        program.call("kernel32.dll", "GetLastError", &[], None);
        program.require_result(0x1234);
        program.call("kernel32.dll", "ExitProcess", &[Value(37)], None);
        let mut image = GuestImage::load_linked(&program.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(37));
        let known_sha256 = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
            0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad, 0xa5,
        ];
        let mut bytes = [0; 33];
        let address = image.image_base + 0x3000 + output as u64;
        assert_eq!(image.memory.read_virt(address, &mut bytes), bytes.len());
        assert_eq!(bytes, known_sha256);
    }
}

#[test]
fn bcrypt_runtime_uses_entropy_backend_and_returns_status_without_last_error() {
    use arch::common::btl::io::{IoHost,IoServices};
    use Arg::Value as V;
    struct Entropy { calls: usize, fail: bool }
    impl IoHost for Entropy {
        fn open_read(&mut self,_:&str)->Result<(),u32>{Err(2)}
        fn read_at(&mut self,_:&str,_:u64,_:usize)->Result<Vec<u8>,u32>{Err(2)}
        fn console_write(&mut self,_:&[u8])->Result<(),u32>{Ok(())}
        fn random_bytes(&mut self,bytes:&mut[u8])->Result<(),u32>{
            self.calls+=1;
            // Deterministic bytes are a fixture for the backend boundary only.
            bytes.fill(0x7b);
            if self.fail {Err(0xc00000bb)} else {Ok(())}
        }
    }
    for x64 in [false,true] {
        for fail in [false,true] {
            let mut p=Program::new(x64);p.data[0x100..0x120].fill(0xa5);
            p.call("kernel32.dll","SetLastError",&[V(0x1234)],None);
            p.call("bcrypt.dll","BCryptGenRandom",&[V(1),V(p.address(0x100)),V(17),V(2)],Some(0));
            p.call("bcrypt.dll","BCryptGenRandom",&[V(0),V(p.address(0x100)),V(17),V(0)],Some(8));
            p.call("bcrypt.dll","BCryptGenRandom",&[V(0),V(1),V(17),V(2)],Some(16));
            p.call("bcrypt.dll","BCryptGenRandom",&[V(0),V(p.address(0x100)),V(17),V(2)],Some(24));
            p.call("kernel32.dll","GetLastError",&[],Some(32));
            p.call("kernel32.dll","ExitProcess",&[V(37)],None);
            let mut image=GuestImage::load_linked(&p.finish(),&mut RuntimeLibraries{x64}).unwrap();
            let mut services=IoServices::new(Entropy{calls:0,fail});
            assert_eq!(image.run(1000,&mut services),ImageRunResult::Exited(37));
            assert_eq!(services.host.calls,1);
            assert_eq!(result_word(&mut image,0,4),0xc000000d);
            assert_eq!(result_word(&mut image,8,4),0xc00000bb);
            assert_eq!(result_word(&mut image,16,4),0xc0000005);
            assert_eq!(result_word(&mut image,24,4),if fail {0xc00000bb} else {0});
            assert_eq!(result_word(&mut image,32,4),0x1234);
            let mut bytes=[0;32];let at=image.image_base+0x3100;
            assert_eq!(image.memory.read_virt(at,&mut bytes),32);
            assert_eq!(&bytes[..17],vec![if fail {0xa5} else {0x7b};17]);
            assert_eq!(&bytes[17..],[0xa5;15]);
        }
    }
}

#[test]
fn systemfunction036_runtime_export_uses_entropy_without_partial_failure_writes() {
    use arch::common::btl::io::{IoHost, IoServices};
    use Arg::Value as V;
    struct Entropy { calls: usize, fail: bool }
    impl IoHost for Entropy {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { Err(2) }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { Err(2) }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { Ok(()) }
        fn random_bytes(&mut self, bytes: &mut [u8]) -> Result<(), u32> {
            self.calls += 1;
            bytes.fill(0x7b); // Backend fixture, never a production entropy source.
            if self.fail { Err(0xc00000bb) } else { Ok(()) }
        }
    }
    for x64 in [false, true] {
        for fail in [false, true] {
            let mut p = Program::new(x64);
            p.data[0x100..0x120].fill(0xa5);
            p.call("kernel32.dll", "SetLastError", &[V(0x1234)], None);
            p.call("advapi32.dll", "SystemFunction036", &[V(0), V(0)], Some(0));
            p.call("advapi32.dll", "SystemFunction036", &[V(1), V(17)], Some(8));
            p.call("advapi32.dll", "SystemFunction036", &[V(p.address(0x100)), V(u32::MAX as u64)], Some(16));
            p.call("advapi32.dll", "SystemFunction036", &[V(p.address(0x100)), V(17)], Some(24));
            p.call("kernel32.dll", "GetLastError", &[], Some(32));
            p.call("kernel32.dll", "ExitProcess", &[V(37)], None);
            let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
            let mut services = IoServices::new(Entropy { calls: 0, fail });
            assert_eq!(image.run(1000, &mut services), ImageRunResult::Exited(37));
            assert_eq!(services.host.calls, 1);
            for (offset, expected) in [(0, 1), (8, 0), (16, 0), (24, u64::from(!fail)), (32, 0x1234)] {
                assert_eq!(result_word(&mut image, offset, 4), expected);
            }
            let mut bytes = [0; 32];
            image.memory.read_virt(image.image_base + 0x3100, &mut bytes);
            assert_eq!(&bytes[..17], &[if fail { 0xa5 } else { 0x7b }; 17]);
            assert_eq!(&bytes[17..], &[0xa5; 15]);
        }
    }
}

#[test]
fn bcrypt_missing_entropy_and_zero_length_calls_do_not_fabricate_randomness() {
    use Arg::Value as V;
    for x64 in [false,true] {
        let mut p=Program::new(x64);
        p.data[0x100..0x120].fill(0xa5);
        p.call("bcrypt.dll","BCryptGenRandom",&[V(0),V(0),V(0),V(2)],Some(0));
        p.call("bcrypt.dll","BCryptGenRandom",&[V(0),V(p.address(0x100)),V(32),V(2)],Some(8));
        p.call("bcrypt.dll","BCryptGenRandom",&[V(0),V(p.address(0x100)),V(u32::MAX as u64),V(2)],Some(16));
        p.call("bcrypt.dll","BCryptGenRandom",&[V(0),V(p.address(0x100)),V(32),V(3)],Some(24));
        p.call("kernel32.dll","ExitProcess",&[V(37)],None);
        let mut image=GuestImage::load_linked(&p.finish(),&mut RuntimeLibraries{x64}).unwrap();
        assert_eq!(run_to_end(&mut image),ImageRunResult::Exited(37));
        assert_eq!(result_word(&mut image,0,4),0);
        assert_eq!(result_word(&mut image,8,4),0xc0000002);
        assert_eq!(result_word(&mut image,16,4),0xc000000d);
        assert_eq!(result_word(&mut image,24,4),0xc000000d);
        let mut bytes=[0;32];let at=image.image_base+0x3100;
        assert_eq!(image.memory.read_virt(at,&mut bytes),32);assert_eq!(bytes,[0xa5;32]);
    }
}

#[test]
fn freelibrary_balances_loads_of_process_dependencies_without_removing_live_code() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        p.text(0x300, "KERNEL32", false);
        p.text(0x340, "kernel32.dll", true);
        p.call("kernel32.dll", "LoadLibraryA", &[V(p.address(0x300))], Some(0));
        p.call("kernel32.dll", "LoadLibraryW", &[V(p.address(0x340))], Some(8));
        p.call("kernel32.dll", "GetModuleHandleW", &[V(p.address(0x340))], Some(16));
        p.call("kernel32.dll", "SetLastError", &[V(0x12345678)], None);
        p.call("kernel32.dll", "FreeLibrary", &[S(0)], Some(24));
        p.call("kernel32.dll", "FreeLibrary", &[S(8)], Some(32));
        p.call("kernel32.dll", "GetLastError", &[], Some(40));
        p.call("kernel32.dll", "GetModuleHandleW", &[V(p.address(0x340))], Some(48));
        p.call("kernel32.dll", "ExitProcess", &[V(19)], None);
        let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        let width = if x64 {8} else {4};
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(19), "x64={x64}");
        let base=result_word(&mut image,0,width);
        assert_ne!(base,0);
        for slot in [8,16,48] {assert_eq!(result_word(&mut image,slot,width),base);}
        for slot in [24,32] {assert_eq!(result_word(&mut image,slot,width),1);}
        assert_eq!(result_word(&mut image,40,4),0x12345678);
        let mut header=[0;2]; assert_eq!(image.memory.read_virt(base,&mut header),2); assert_eq!(&header,b"MZ");
    }
}

#[test]
fn module_handle_ex_tracks_references_and_pins_through_generated_dlls() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        let width = if x64 { 8 } else { 4 };
        for pin in [false, true] {
            let mut p = Program::new(x64);
            p.text(0x300, "KERNEL32", true);
            p.call("kernel32.dll", "GetModuleHandleW", &[V(p.address(0x300))], Some(0));
            p.call("kernel32.dll", "SetLastError", &[V(0x1234)], None);
            p.call("kernel32.dll", "GetModuleHandleExW", &[V(6), S(0), V(p.address(0x400))], Some(8));
            p.call("kernel32.dll", "GetModuleHandleExW", &[V(0), V(p.address(0x300)), V(p.address(0x410))], Some(16));
            if pin {
                p.call("kernel32.dll", "GetModuleHandleExW", &[V(5), S(0), V(p.address(0x420))], Some(24));
            }
            p.call("kernel32.dll", "FreeLibrary", &[S(0)], Some(32));
            p.call("kernel32.dll", "GetLastError", &[], Some(40));
            if pin {
                p.call("kernel32.dll", "FreeLibrary", &[S(0)], Some(48));
                p.call("kernel32.dll", "ExitProcess", &[V(19)], None);
            } else {
                // Only the default lookup acquired a reference. A second
                // release must stop rather than consume an import's lifetime.
                p.call("kernel32.dll", "FreeLibrary", &[S(0)], None);
            }
            let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
            let outcome = run_to_end(&mut image);
            if pin { assert_eq!(outcome, ImageRunResult::Exited(19)); }
            else { assert!(matches!(outcome, ImageRunResult::Fault(arch::common::btl::runtime::StopReason::UnsupportedApi { .. }))); }
            let base = result_word(&mut image, 0, width);
            assert_ne!(base, 0);
            for offset in [8, 16, 32] { assert_eq!(result_word(&mut image, offset, 4), 1); }
            assert_eq!(result_word(&mut image, 40, 4), 0x1234);
            for offset in [0x400, 0x410] {
                let mut bytes = [0u8; 8];
                assert_eq!(image.memory.read_virt(image.image_base + 0x3000 + offset, &mut bytes[..width]), width);
                assert_eq!(u64::from_le_bytes(bytes), base);
            }
            if pin { assert_eq!(result_word(&mut image, 24, 4), 1); assert_eq!(result_word(&mut image, 48, 4), 1); }
        }
    }
}

#[test]
fn freelibrary_rejects_invalid_handles_and_keeps_final_unload_explicitly_unsupported() {
    use Arg::Value as V;
    for x64 in [false,true] {
        for handle in [0,0xdead0000] {
            let mut p=Program::new(x64);
            p.call("kernel32.dll","FreeLibrary",&[V(handle)],Some(0));
            p.call("kernel32.dll","GetLastError",&[],Some(8));
            p.call("kernel32.dll","ExitProcess",&[V(19)],None);
            let mut image=GuestImage::load_linked(&p.finish(),&mut RuntimeLibraries{x64}).unwrap();
            assert_eq!(run_to_end(&mut image),ImageRunResult::Exited(19));
            assert_eq!(result_word(&mut image,0,4),0);
            assert_eq!(result_word(&mut image,8,4),126);
        }
        // GetModuleHandle does not acquire a reference for FreeLibrary.
        let mut p=Program::new(x64);
        p.text(0x300,"kernel32.dll",false);
        p.call("kernel32.dll","GetModuleHandleA",&[V(p.address(0x300))],Some(0));
        p.call("kernel32.dll","FreeLibrary",&[Arg::Slot(0)],None);
        let mut image=GuestImage::load_linked(&p.finish(),&mut RuntimeLibraries{x64}).unwrap();
        assert!(matches!(run_to_end(&mut image),ImageRunResult::Fault(arch::common::btl::runtime::StopReason::UnsupportedApi{..})));
    }
}

#[test]
fn sp1_crt_search_and_spans_match_original_results_in_both_dlls_and_abis() {
    use Arg::Value as V;
    for dll in ["msvcrt.dll", "ntdll.dll"] {
        for &(x64, name, lhs, rhs, count, character, expected, pointer) in SP1_CRT_SEARCH_CASES {
            let mut p = Program::new(x64);
            p.data[0x400..0x400 + lhs.len()].copy_from_slice(lhs);
            p.data[0x500..0x500 + rhs.len()].copy_from_slice(rhs);
            p.call("kernelbase.dll", "SetLastError", &[V(456)], None);
            let args = if name == "memchr" {
                vec![V(p.address(0x400)), V(character), V(count)]
            } else {
                vec![V(p.address(0x400)), V(p.address(0x500))]
            };
            p.cdecl_call(dll, name, &args, Some(0));
            p.call("kernelbase.dll", "GetLastError", &[], Some(8));
            p.call("kernel32.dll", "ExitProcess", &[V(0)], None);
            let original_address = p.address(0x400);
            let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
            assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(0), "{dll}/{x64}/{name}/{lhs:?}/{rhs:?}");
            assert_eq!(result_word(&mut image, 0, if x64 { 8 } else { 4 }),
                if pointer { original_address + expected } else { expected }, "{dll}/{x64}/{name}/{lhs:?}/{rhs:?}");
            assert_eq!(result_word(&mut image, 8, 4), 456);
        }
    }
}

#[test]
fn sp1_crt_search_stops_at_bounds_matches_and_string_terminators() {
    use Arg::Value as V;
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        p.cdecl_call("msvcrt.dll", "memchr", &[V(0), V(0), V(0)], None);
        p.require_result(0);
        p.data[4095] = 0xff;
        p.cdecl_call("msvcrt.dll", "memchr", &[V(p.address(4095)), V(0x1ff), V(1)], Some(0));
        for name in ["strstr", "wcsstr"] {
            p.text(0x600, "", name.starts_with("wcs"));
            p.cdecl_call("msvcrt.dll", name, &[V(0), V(p.address(0x600))], None);
            p.require_result(0);
        }
        p.text(0x500, "z", false);
        p.data[4094] = b'z';
        // The final byte is 0xff, not a terminator. A completed match must
        // not continue scanning into the next page.
        p.cdecl_call("msvcrt.dll", "strstr", &[V(p.address(4094)), V(p.address(0x500))], Some(8));
        p.call("kernel32.dll", "ExitProcess", &[V(0)], None);
        let end = p.address(4095);
        let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(0));
        assert_eq!(result_word(&mut image, 0, if x64 { 8 } else { 4 }), end);
        assert_eq!(result_word(&mut image, 8, if x64 { 8 } else { 4 }), end - 1);
        let mut p = Program::new(x64);
        p.cdecl_call("msvcrt.dll", "memchr", &[V(0), V(0), V(1)], None);
        let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert!(matches!(run_to_end(&mut image), ImageRunResult::Fault(StopReason::DataFault { .. })));
        let mut p = Program::new(x64);
        p.cdecl_call("msvcrt.dll", "memchr", &[V(0), V(0), V(1_048_577)], None);
        let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert!(matches!(run_to_end(&mut image), ImageRunResult::Fault(StopReason::UnsupportedApi { .. })));
    }
}

#[test]
fn sp1_crt_original_results_execute_through_source_generated_msvcrt_both_abis() {
    use Arg::Value as V;
    for &(x64, name, lhs, rhs, arg, expected, pointer) in SP1_CRT_CASES {
        let mut p = Program::new(x64);
        p.data[0x400..0x400 + lhs.len()].copy_from_slice(lhs);
        p.data[0x500..0x500 + rhs.len()].copy_from_slice(rhs);
        p.call("kernelbase.dll", "SetLastError", &[V(456)], None);
        let mut args = vec![V(p.address(0x400))];
        if name.ends_with("cmp") {
            args.push(V(p.address(0x500)));
            if name.ends_with("ncmp") || name == "memcmp" { args.push(V(arg)); }
        } else if name.ends_with("chr") || name.ends_with("nlen") {
            args.push(V(arg));
        }
        p.cdecl_call("msvcrt.dll", name, &args, Some(0));
        p.call("kernelbase.dll", "GetLastError", &[], Some(8));
        p.call("kernel32.dll", "ExitProcess", &[V(0)], None);
        let original_address = p.address(0x400);
        let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(0), "{x64}/{name}/{lhs:?}");
        let value = result_word(&mut image, 0, if pointer && x64 { 8 } else { 4 });
        assert_eq!(value, if pointer { original_address + expected } else { expected }, "{x64}/{name}/{lhs:?}");
        assert_eq!(result_word(&mut image, 8, 4), 456);
    }
}

#[test]
fn sp1_crt_copy_padding_concat_and_memory_writes_match_original_both_abis() {
    use Arg::Value as V;
    for &(x64, name, lhs, rhs, count, expected) in SP1_CRT_WRITE_CASES {
        let mut p = Program::new(x64);
        p.data[0x400..0x400 + lhs.len()].copy_from_slice(lhs);
        p.data[0x500..0x500 + rhs.len()].copy_from_slice(rhs);
        p.call("kernelbase.dll", "SetLastError", &[V(456)], None);
        let mut args = vec![V(p.address(0x400)),
            V(if name == "memset" { u64::from(rhs[0]) } else { p.address(0x500) })];
        if matches!(name, "strncpy" | "strncat" | "wcsncpy" | "wcsncat"
            | "memcpy" | "memmove" | "memset") {
            args.push(V(count));
        }
        p.cdecl_call("msvcrt.dll", name, &args, Some(0));
        p.call("kernelbase.dll", "GetLastError", &[], Some(8));
        p.call("kernel32.dll", "ExitProcess", &[V(0)], None);
        let destination = p.address(0x400);
        let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(0), "{x64}/{name}/{count}");
        assert_eq!(result_word(&mut image, 0, if x64 { 8 } else { 4 }), destination);
        assert_eq!(result_word(&mut image, 8, 4), 456);
        let mut actual = vec![0; expected.len()];
        assert_eq!(image.memory.read_virt(destination, &mut actual), actual.len());
        assert_eq!(actual, expected, "{x64}/{name}/{count}");
    }
}

#[test]
fn sp1_crt_zero_bounds_skip_null_reads_and_invalid_strings_fault() {
    use Arg::Value as V;
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        for name in ["strnlen", "wcsnlen", "strncmp", "wcsncmp"] {
            let mut args = vec![V(0), V(0)];
            if name.ends_with("cmp") { args.push(V(0)); }
            p.cdecl_call("msvcrt.dll", name, &args, None);
            p.require_result(0);
        }
        for name in ["strncpy", "wcsncpy"] {
            p.cdecl_call("msvcrt.dll", name, &[V(0), V(0), V(0)], None);
            p.require_result(0);
        }
        p.call("kernel32.dll", "ExitProcess", &[V(0)], None);
        let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(0));
        let mut p = Program::new(x64);
        p.cdecl_call("msvcrt.dll", "strlen", &[V(0)], None);
        let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert!(matches!(run_to_end(&mut image), ImageRunResult::Fault(StopReason::DataFault { .. })));
        // A byte NUL at the last byte of a page must not read the next page.
        let mut p = Program::new(x64);
        p.data[4095] = 0;
        p.cdecl_call("msvcrt.dll", "strlen", &[V(p.address(4095))], None);
        p.require_result(0);
        p.call("kernel32.dll", "ExitProcess", &[V(0)], None);
        let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(0));
    }
}

#[test]
fn sp1_foundation_registry_sid_and_service_facades_share_live_runtime_state() {
    use Arg::{Slot as S, Value as V};
    const REG: &str = "api-ms-win-core-localregistry-l1-1-0.dll";
    const SEC: &str = "api-ms-win-security-base-l1-1-0.dll";
    const SDDL: &str = "api-ms-win-security-sddl-l1-1-0.dll";
    for x64 in [false, true] {
        let mut p = Program::new(x64);
        p.text(0x400, "Software\\Sp1Foundation", true);
        p.text(0x480, "Value", true);
        p.text(0x500, "S-1-5-32-544", true);
        p.data32(0x80, 0xdeadbeef);
        p.data32(0x90, 4);
        p.call("kernelbase.dll", "SetLastError", &[V(456)], None);
        p.call(REG, "RegCreateKeyExW", &[V(0x80000001), V(p.address(0x400)), V(0), V(0), V(0), V(0xf003f), V(0), V(p.address(0)), V(0)], None);
        p.require_result(0);
        p.call(REG, "RegSetValueExW", &[S(0), V(p.address(0x480)), V(0), V(4), V(p.address(0x80)), V(4)], None);
        p.require_result(0);
        // A separate original Kernel32 registry entry reaches the same key.
        p.call("kernel32.dll", "RegQueryValueExW", &[S(0), V(p.address(0x480)), V(0), V(0), V(p.address(0x98)), V(p.address(0x90))], None);
        p.require_result(0);
        p.require_data32(0x98, 0xdeadbeef);
        p.call(REG, "RegCloseKey", &[S(0)], None);
        p.require_result(0);
        p.call("kernelbase.dll", "GetLastError", &[], None);
        p.require_result(456);
        p.call(SDDL, "ConvertStringSidToSidW", &[V(p.address(0x500)), V(p.address(8))], None);
        p.require_result(1);
        p.call(SEC, "IsValidSid", &[S(8)], None);
        p.require_result(1);
        p.call(SEC, "GetLengthSid", &[S(8)], None);
        p.require_result(16);
        p.call("kernelbase.dll", "LocalFree", &[S(8)], None);
        p.require_result(0);
        p.call("sechost.dll", "OpenSCManagerW", &[V(0), V(0), V(0xf003f)], Some(16));
        p.call("sechost.dll", "CloseServiceHandle", &[S(16)], None);
        p.require_result(1);
        p.call("sechost.dll", "CloseServiceHandle", &[S(16)], None);
        p.require_result(0);
        p.call("kernelbase.dll", "GetLastError", &[], None);
        p.require_result(6);
        p.call("kernel32.dll", "ExitProcess", &[V(0)], None);
        let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(0), "{x64}: {:?}", image.win32.failures);
    }
}

#[test]
fn sp1_kernel32_token_forwarders_keep_original_ordinals_and_advapi_targets() {
    for x64 in [false, true] {
        let module = win32_dlls::foundation_exports("kernel32.dll", x64);
        let expected = [
            ("OpenProcessToken", if x64 { 900 } else { 897 }),
            ("OpenThreadToken", if x64 { 905 } else { 902 }),
            ("SetThreadToken", if x64 { 1194 } else { 1180 }),
        ];
        for (name, ordinal) in expected {
            let export = module.iter().find(|export| export.name == name)
                .unwrap_or_else(|| panic!("missing Kernel32 SP1 token forwarder {name}/{x64}"));
            assert_eq!(export.ordinal, ordinal, "{name}/{x64}");
            assert_eq!(export.target.dll, "advapi32.dll", "{name}/{x64}");
            assert_eq!(export.target.name, name, "{name}/{x64}");
        }
    }
}

#[test]
fn sp1_facade_generation_uses_original_importer_specific_hosts() {
    for x64 in [false, true] {
        let module = win32_dlls::sp1_reference::MODULES.iter().find(|module|
            module.x64 == x64 && module.name == "api-ms-win-core-processthreads-l1-1-0.dll")
            .unwrap();
        assert_eq!(module.host_for_importer(None), Some("kernel32.dll"));
        assert_eq!(module.host_for_importer(Some("firefox.exe")), Some("kernel32.dll"));
        assert_eq!(module.host_for_importer(Some("KeRnEl32.DlL")), Some("kernelbase.dll"));
        for name in ["OpenProcessToken", "OpenThreadToken", "SetThreadToken"] {
            let host = win32_dlls::foundation_exports("kernelbase.dll", x64).into_iter()
                .find(|export| export.name == name).unwrap();
            for dll in ["kernel32.dll", "api-ms-win-core-processthreads-l1-1-0.dll"] {
                let forwarded = win32_dlls::foundation_exports(dll, x64).into_iter()
                    .find(|export| export.name == name).unwrap();
                assert_eq!(forwarded.target.id, host.target.id, "{dll}/{name}/{x64}");
            }
        }
    }
}

#[test]
fn sp1_thread_token_exports_through_generated_dlls() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        for dll in ["advapi32.dll", "kernel32.dll", "kernelbase.dll",
                    "api-ms-win-core-processthreads-l1-1-0.dll"] {
            let kernel = "kernel32.dll";
            let mut p = Program::new(x64);
            let output = p.address(0);
            p.call(kernel, "GetCurrentThread", &[], Some(8));
            p.call(kernel, "GetCurrentThreadId", &[], Some(16));
            p.call(kernel, "OpenThread", &[V(0x100000), V(0), S(16)], Some(24));
            p.call(kernel, "OpenThread", &[V(0x0800), V(0), S(16)], Some(32));
            for (handle, address, code) in [
                (S(8), output, 1008), (S(32), output, 1008),
                (S(24), output, 5), (V(0), output, 6), (S(8), 1, 998),
            ] {
                p.call(dll, "OpenThreadToken", &[handle, V(8), V(1), V(address)], None);
                p.require_result(0);
                p.call(kernel, "GetLastError", &[], None);
                p.require_result(code);
                p.require_data32(0, 0);
            }
            p.call(kernel, "ExitProcess", &[V(37)], None);
            let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 })
                .unwrap_or_else(|error| panic!("{dll}/OpenThreadToken/{x64}: {error:?}"));
            assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(37), "{dll}/{x64}");

            let mut p = Program::new(x64);
            p.call(dll, "SetThreadToken", &[V(0), V(0)], None);
            let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64 })
                .unwrap_or_else(|error| panic!("{dll}/SetThreadToken/{x64}: {error:?}"));
            assert_eq!(run_to_end(&mut image),
                       ImageRunResult::Fault(StopReason::UnsupportedApi { id: 3942 }));
        }
    }
}

#[test]
fn revert_to_self_preserves_the_non_impersonating_thread_state() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        let mut program = Program::new(x64);
        let advapi = "advapi32.dll";
        let kernel = "kernel32.dll";
        program.call(kernel, "GetCurrentThread", &[], Some(8));
        program.call(kernel, "SetLastError", &[V(456)], None);
        program.call(advapi, "RevertToSelf", &[], None);
        program.require_result(1);
        program.call(kernel, "GetLastError", &[], None);
        program.require_result(456);
        program.call(advapi, "OpenThreadToken", &[S(8), V(8), V(1), V(program.address(0))], None);
        program.require_result(0);
        program.call(kernel, "GetLastError", &[], None);
        program.require_result(1008);
        program.require_data32(0, 0);
        program.call(kernel, "ExitProcess", &[V(37)], None);
        let mut image = GuestImage::load_linked(&program.finish(), &mut RuntimeLibraries { x64 })
            .unwrap_or_else(|error| panic!("RevertToSelf/{x64}: {error:?}"));
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(37), "{x64}");
    }
}

#[test]
fn set_entries_in_acl_w_through_generated_dlls() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        let mut program = Program::new(x64);
        let advapi = "advapi32.dll";
        let kernel = "kernel32.dll";
        let entry = program.address(32);
        let sid = program.address(96);
        program.data32(32, 0x0002_0000);
        program.data32(36, 1); // GRANT_ACCESS
        program.data[96..108].copy_from_slice(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
        program.call(advapi, "BuildTrusteeWithSidW", &[V(entry + if x64 { 16 } else { 12 }), V(sid)], None);
        program.call(kernel, "SetLastError", &[V(456)], None);
        program.call(advapi, "SetEntriesInAclW", &[V(1), V(entry), V(0), V(program.address(0))], None);
        program.require_result(0);
        program.call(advapi, "IsValidAcl", &[S(0)], None);
        program.require_result(1);
        program.call(kernel, "LocalFree", &[S(0)], None);
        program.require_result(0);
        program.call(advapi, "SetEntriesInAclW", &[V(1), V(0), V(0), V(program.address(0))], None);
        program.require_result(87);
        program.call(kernel, "GetLastError", &[], None);
        program.require_result(456);
        program.call(kernel, "ExitProcess", &[V(37)], None);
        let mut image = GuestImage::load_linked(&program.finish(), &mut RuntimeLibraries { x64 })
            .unwrap_or_else(|error| panic!("SetEntriesInAclW/{x64}: {error:?}"));
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(37), "{x64}");
    }
}

#[test]
fn process_token_access_and_lifetime_through_generated_dlls() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        let mut program = Program::new(x64);
        let advapi = "advapi32.dll";
        let kernel = "kernel32.dll";
        let token = program.address(0);
        let limited = program.address(8);
        let size = program.address(16);
        let data = program.address(24);
        program.call(kernel, "GetCurrentProcess", &[], Some(32));
        program.call(advapi, "OpenProcessToken", &[V(0), V(8), V(token)], None);
        program.require_result(0);
        program.call(kernel, "GetLastError", &[], None);
        program.require_result(6);
        program.call(advapi, "OpenProcessToken", &[S(32), V(0x80), V(token)], None);
        program.require_result(0);
        program.call(kernel, "GetLastError", &[], None);
        program.require_result(5);
        program.require_data32(0, 0);
        program.call(advapi, "OpenProcessToken", &[S(32), V(8), V(1)], None);
        program.require_result(0);
        program.call(kernel, "GetLastError", &[], None);
        program.require_result(998);
        program.call(kernel, "OpenProcessToken", &[S(32), V(8), V(token)], None);
        program.require_result(1);
        program.call(advapi, "GetTokenInformation", &[S(0), V(8), V(0), V(0), V(size)], None);
        program.require_result(0);
        program.call(kernel, "GetLastError", &[], None);
        program.require_result(122);
        program.require_data32(16, 4);
        for (class, value) in [(8, 1), (18, 1), (20, 0)] {
            program.call(advapi, "GetTokenInformation", &[S(0), V(class), V(data), V(4), V(size)], None);
            program.require_result(1);
            program.require_data32(24, value);
        }
        program.call(advapi, "OpenProcessToken", &[S(32), V(0), V(limited)], None);
        program.require_result(1);
        program.call(advapi, "GetTokenInformation", &[S(8), V(8), V(data), V(4), V(size)], None);
        program.require_result(0);
        program.call(kernel, "GetLastError", &[], None);
        program.require_result(5);
        program.call("ntdll.dll", "NtClose", &[S(8)], None);
        program.require_result(0);
        program.call(kernel, "CloseHandle", &[S(0)], None);
        program.require_result(1);
        program.call(advapi, "GetTokenInformation", &[S(0), V(8), V(data), V(4), V(size)], None);
        program.require_result(0);
        program.call(kernel, "GetLastError", &[], None);
        program.require_result(6);
        program.call(kernel, "CloseHandle", &[S(0)], None);
        program.require_result(0);
        program.call(kernel, "ExitProcess", &[V(0)], None);
        let mut image = GuestImage::load_linked(&program.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(0), "x64={x64}");
    }
}

#[test]
fn process_token_adjustment_through_generated_dlls() {
    use Arg::{Slot as S, Value as V};
    for x64 in [false, true] {
        let mut program = Program::new(x64);
        let advapi = "advapi32.dll";
        let kernel = "kernel32.dll";
        let token = program.address(0);
        let previous = program.address(16);
        let count = program.address(32);
        let information = program.address(48);
        let changes = program.address(64);
        let missing = program.address(96);
        let remove = program.address(128);
        program.data32(64, 1);
        program.data32(68, 23);
        program.data32(96, 1);
        program.data32(100, 20);
        program.data32(108, 2);
        program.data32(128, 1);
        program.data32(132, 23);
        program.data32(140, 4);
        program.call(kernel, "GetCurrentProcess", &[], Some(8));
        program.call(advapi, "OpenProcessToken", &[S(8), V(0x28), V(token)], None);
        program.require_result(1);

        program.call(advapi, "AdjustTokenPrivileges", &[S(0), V(0), V(changes), V(4), V(previous), V(count)], None);
        program.require_result(0);
        program.call(kernel, "GetLastError", &[], None);
        program.require_result(122);
        program.require_data32(32, 16);
        program.call(advapi, "GetTokenInformation", &[S(0), V(3), V(information), V(16), V(count)], None);
        program.require_result(1);
        program.require_data32(60, 3);

        program.call(advapi, "AdjustTokenPrivileges", &[S(0), V(0), V(changes), V(16), V(previous), V(count)], None);
        program.require_result(1);
        program.call(kernel, "GetLastError", &[], None);
        program.require_result(0);
        program.require_data32(16, 1);
        program.require_data32(20, 23);
        program.require_data32(28, 3);
        program.call(advapi, "GetTokenInformation", &[S(0), V(3), V(information), V(16), V(count)], None);
        program.require_result(1);
        program.require_data32(60, 1);

        program.call(advapi, "AdjustTokenPrivileges", &[S(0), V(0), V(missing), V(0), V(0), V(0)], None);
        program.require_result(1);
        program.call(kernel, "GetLastError", &[], None);
        program.require_result(1300);
        program.call(advapi, "AdjustTokenPrivileges", &[S(0), V(0), V(remove), V(16), V(previous), V(count)], None);
        program.require_result(1);
        program.require_data32(16, 0);
        program.call(advapi, "AdjustTokenPrivileges", &[S(0), V(0), V(changes), V(0), V(0), V(0)], None);
        program.require_result(1);
        program.call(kernel, "GetLastError", &[], None);
        program.require_result(1300);
        program.call(kernel, "ExitProcess", &[V(0)], None);
        let mut image = GuestImage::load_linked(&program.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(0), "x64={x64}");
    }
}

#[test]
fn sp1_fixed_96_dpi_awareness_executes_through_both_user32_abis() {
    use arch::common::btl::io::{IoHost, IoServices};
    struct Console(Vec<u8>);
    impl IoHost for Console {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { Err(2) }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { Err(2) }
        fn console_write(&mut self, bytes: &[u8]) -> Result<(), u32> {
            self.0.extend_from_slice(bytes);
            Ok(())
        }
    }
    for mode in ["x86", "x86laa", "x64"] {
        let x64 = mode == "x64";
        let mut bytes = if x64 { include_bytes!("SP1_DPI_PE64").to_vec() }
                        else { include_bytes!("SP1_DPI_PE32").to_vec() };
        if mode == "x86laa" {
            let pe = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
            bytes[pe + 22] |= 0x20;
        }
        let expected: Vec<u8> = include_str!("SP1_DPI_FIXTURE").lines()
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                (fields[0] == mode).then(|| {
                    [fields[2], fields[3]].into_iter()
                        .flat_map(|value| value.parse::<u32>().unwrap().to_le_bytes())
                        .collect::<Vec<_>>()
                })
            }).flatten().collect();
        assert_eq!(expected.len(), 56, "{mode}");
        // A fresh process must not inherit state from the previous run.
        for _ in 0..2 {
            let mut image = GuestImage::load_linked(&bytes, &mut RuntimeLibraries { x64 }).unwrap();
            let mut services = IoServices::new(Console(Vec::new()));
            let mut result = ImageRunResult::Yielded;
            for _ in 0..100 {
                result = image.run(1000, &mut services);
                if result != ImageRunResult::Yielded { break; }
            }
            assert_eq!(result, ImageRunResult::Exited(0), "{mode}: {:?}", image.win32.failures);
            assert_eq!(services.host.0, expected, "{mode}: native SP1 observations");
        }
    }
}

#[test]
fn sp1_static_function_entries_match_original_boundaries_and_indirection() {
    use Arg::Value as V;
    struct Libraries;
    impl ImportResolver for Libraries {
        fn read_library(&mut self, name: &str, mode: DecodeMode) -> Result<Vec<u8>, u32> {
            if name.eq_ignore_ascii_case("lookup.dll") {
                assert_eq!(mode, DecodeMode::X64);
                Ok(include_bytes!("SP1_LOOKUP_DLL").to_vec())
            } else { RuntimeLibraries { x64: true }.read_library(name, mode) }
        }
    }
    for line in include_str!("SP1_LOOKUP_FIXTURE").lines().filter(|l| !l.starts_with('#')) {
        let row: Vec<_> = line.split_whitespace().collect();
        let offset = row[0].parse::<i64>().unwrap();
        let expected = if row[1] == "null" { 0 } else { 0x50000000 + u64::from_str_radix(row[1], 16).unwrap() };
        let owner = if row[2] == "image" { 0x50000000 } else { u64::from_str_radix(row[2], 16).unwrap() };
        let mut p = Program::new(true);
        p.data[..8].fill(0xa5);
        p.call("lookup.dll", "Fixture", &[], None);
        p.call("kernel32.dll", "SetLastError", &[V(0x7654)], None);
        p.call("ntdll.dll", "RtlLookupFunctionEntry", &[V((0x50000000i64 + offset) as u64), V(p.address(0)), V(0)], Some(8));
        p.call("kernel32.dll", "GetLastError", &[], Some(16));
        p.call("kernel32.dll", "ExitProcess", &[V(0)], None);
        let mut image = GuestImage::load_linked(&p.finish(), &mut Libraries).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(0), "{line}");
        assert_eq!(result_word(&mut image, 8, 8), expected, "{line}");
        assert_eq!(result_word(&mut image, 0, 8), owner, "{line}");
        assert_eq!(result_word(&mut image, 16, 4), row[3].parse::<u64>().unwrap(), "{line}");
    }
}

#[test]
fn amd64_dynamic_function_tables_are_visible_through_both_dlls_until_deleted() {
    use Arg::Value as V;
    let table = 0x210;
    let base = 0x6000_0000;
    let mut p = Program::new(true);
    for (index, field) in [0x1000u32, 0x1010, 0x2000, 0x1020, 0x1040, 0x2010]
        .into_iter().enumerate()
    {
        let offset = table as usize + index * 4;
        p.data[offset..offset + 4].copy_from_slice(&field.to_le_bytes());
    }
    p.call("kernel32.dll", "SetLastError", &[V(0x7654)], None);
    p.call("ntdll.dll", "RtlAddFunctionTable", &[V(4), V(2), V(base)], Some(0));
    p.call("kernel32.dll", "RtlAddFunctionTable", &[V(p.address(table)), V(2), V(base)], Some(8));
    p.call("ntdll.dll", "RtlAddFunctionTable", &[V(p.address(table)), V(2), V(base)], Some(16));
    p.call("ntdll.dll", "RtlLookupFunctionEntry", &[V(base + 0x1010), V(p.address(24)), V(0)], Some(32));
    p.call("ntdll.dll", "RtlLookupFunctionEntry", &[V(base + 0x1020), V(p.address(40)), V(0)], Some(48));
    p.call("kernel32.dll", "RtlDeleteFunctionTable", &[V(p.address(table))], Some(56));
    p.call("ntdll.dll", "RtlDeleteFunctionTable", &[V(p.address(table))], Some(64));
    p.call("ntdll.dll", "RtlLookupFunctionEntry", &[V(base + 0x1020), V(p.address(72)), V(0)], Some(80));
    p.call("kernel32.dll", "GetLastError", &[], Some(88));
    p.call("kernel32.dll", "ExitProcess", &[V(0)], None);
    let expected = [0, 1, 0, 0, 0, base, p.address(table + 12), 1, 0, 0, 0, 0x7654];
    let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries { x64: true }).unwrap();
    assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(0));
    for (index, value) in expected.into_iter().enumerate() {
        assert_eq!(result_word(&mut image, index as u64 * 8, 8), value, "result {index}");
    }
}

#[test]
fn static_function_lookup_rejects_history_bad_output_and_corrupt_indirection() {
    use Arg::Value as V;
    struct Libraries;
    impl ImportResolver for Libraries {
        fn read_library(&mut self, name:&str, mode:DecodeMode)->Result<Vec<u8>,u32> {
            if name.eq_ignore_ascii_case("lookup.dll") {
                Ok(include_bytes!("SP1_LOOKUP_DLL").to_vec())
            } else { RuntimeLibraries{x64:true}.read_library(name,mode) }
        }
    }
    // These are explicit implementation limits / safe failure tests, not
    // observations of Windows exception delivery on corrupt caller data.
    for case in ["history", "output", "cycle", "outside"] {
        let mut p=Program::new(true);
        p.data[..8].fill(0xa5);
        p.call("lookup.dll","Fixture",&[],None);
        p.call("kernel32.dll","SetLastError",&[V(0x7654)],None);
        p.call("ntdll.dll","RtlLookupFunctionEntry",&[
            V(0x50001400), V(if case=="output"{0}else{p.address(0)}),
            V(if case=="history"{p.address(0x100)}else{0})],Some(8));
        p.call("kernel32.dll","ExitProcess",&[V(0)],None);
        let mut image=GuestImage::load_linked(&p.finish(),&mut Libraries).unwrap();
        if matches!(case,"cycle"|"outside") {
            let indirect:u32=if case=="cycle"{0x2025}else{0x4001};
            assert!(image.memory.write_virt(0x5000202c,&indirect.to_le_bytes()));
        }
        let result=run_to_end(&mut image);
        if matches!(case,"output"|"outside") {
            assert!(matches!(result,ImageRunResult::Fault(StopReason::DataFault{..})),"{case}: {result:?}");
        } else {
            assert_eq!(result,ImageRunResult::Fault(StopReason::UnsupportedApi{id:1050}),"{case}");
        }
        let teb=image.thread.context.gs_base;
        let mut error=[0;4];
        assert_eq!(image.memory.read_virt(teb+0x68,&mut error),4);
        assert_eq!(u32::from_le_bytes(error),0x7654,"{case}");
        if case=="history" {
            assert_eq!(result_word(&mut image,0,8),0xa5a5a5a5a5a5a5a5);
        }
    }
}

#[test]
fn amd64_virtual_unwind_matches_original_sp1_leaf_observations() {
    use arch::common::btl::{ir::X86Reg,pe::win32};
    use Arg::Value as V;
    fn hex(s:&str)->Vec<u8> {
        (0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).unwrap()).collect()
    }
    for line in include_str!("SP1_UNWIND_FIXTURE").lines().filter(|l|!l.starts_with('#')) {
        let f:Vec<_>=line.split_whitespace().collect();
        let mut p=Program::new(true);
        p.call("kernel32.dll","SetLastError",&[V(0x7654)],None);
        p.call("ntdll.dll","RtlVirtualUnwind",&[V(f[2].parse().unwrap()),V(0x30000000),
            V(0x30001000+f[1].parse::<u64>().unwrap()),V(0x30002000),V(0x2000000),
            V(0x2001000),V(0x2001010),V(0x2001100)],Some(0));
        p.call("kernel32.dll","GetLastError",&[],Some(8));
        p.call("kernel32.dll","ExitProcess",&[V(0)],None);
        let mut image=GuestImage::load_linked(&p.finish(),&mut RuntimeLibraries{x64:true}).unwrap();
        let initial=image.thread.context;
        let id=win32_dlls::catalog::APIS.iter().find(|a|a.name=="VirtualAlloc").unwrap().id;
        for (base,size) in [(0x2000000,0x40000),(0x30000000,0x10000)] {
            image.thread.context.set_reg(X86Reg::R10,base);
            image.thread.context.set_reg(X86Reg::Rdx,size);
            image.thread.context.set_reg(X86Reg::R8,0x3000);
            image.thread.context.set_reg(X86Reg::R9,0x40);
            assert!(matches!(win32::dispatch(&mut image,win32_dlls::catalog::GATEWAY_BASE|id,&mut BasicServices),
                Ok(win32::Outcome::Return(v)) if v==base));
        }
        image.thread.context=initial;
        assert!(image.memory.write_virt(0x30001000,&hex(f[3])));
        let entry:[u8;12]=[0x1000u32,0x1080,0x2100].into_iter().flat_map(u32::to_le_bytes).collect::<Vec<_>>().try_into().unwrap();
        assert!(image.memory.write_virt(0x30002000,&entry));
        assert!(image.memory.write_virt(0x30002100,&hex(f[4])));
        if f[5]!="-" { assert!(image.memory.write_virt(0x30002200,&hex(f[5]))); }
        assert!(image.memory.write_virt(0x2000000,&hex(f[6])));
        assert!(image.memory.write_virt(0x2001000,&[0xa5;0x300]));
        let stack:Vec<u8>=(0..0x4000).flat_map(|i|(0x6100000000000000u64+i).to_le_bytes()).collect();
        assert!(image.memory.write_virt(0x2010000,&stack));
        assert_eq!(run_to_end(&mut image),ImageRunResult::Exited(0),"{}",f[0]);
        assert_eq!(result_word(&mut image,0,8),f[7].parse::<u64>().unwrap(),"{}",f[0]);
        assert_eq!(result_word(&mut image,8,4),0x7654,"{}",f[0]);
        for (address,expected) in [(0x2000000,hex(f[8])),(0x2001000,f[9].parse::<u64>().unwrap().to_le_bytes().to_vec()),
                                  (0x2001010,f[10].parse::<u64>().unwrap().to_le_bytes().to_vec()),(0x2001100,hex(f[11]))] {
            let mut actual=vec![0;expected.len()];
            assert_eq!(image.memory.read_virt(address,&mut actual),actual.len());
            assert_eq!(actual,expected,"{} at {address:x}",f[0]);
        }
    }
}

#[test]
fn virtual_unwind_rejects_corruption_and_bad_outputs_without_partial_writes() {
    use Arg::Value as V;
    // Explicit safe-failure boundaries, not original Windows fault dispatch.
    for case in ["version", "opcode", "truncated", "cycle", "stack", "frame-output", "handler-output", "pointers-output", "tail-jump", "null-pointers"] {
        let mut p=Program::new(true);
        let base=p.base;
        let data=p.address(0);
        let context=p.address(0x100);
        let handler=p.address(0x610);
        let frame=p.address(0x620);
        let pointers=p.address(0x700);
        p.data.fill(0xa5);
        let rva=(data-base) as u32;
        for (i,v) in [0x1000u32,0x1800,rva+0x50].into_iter().enumerate() {
            p.data[i*4..i*4+4].copy_from_slice(&v.to_le_bytes());
        }
        let mut info=vec![1,16,0,0];
        match case {
            "version"=>info[0]=2,
            "opcode"=>{info[2]=1;info.extend_from_slice(&[1,6]);},
            "truncated"=>{info[2]=1;info.extend_from_slice(&[1,1]);},
            "cycle"=>{info[0]=0x21;info.extend_from_slice(&p.data[..12]);},
            "handler-output"=>{info[0]=9;info.extend_from_slice(&0x1100u32.to_le_bytes());},
            _=>{},
        }
        p.data[0x50..0x50+info.len()].copy_from_slice(&info);
        let stack=if case=="stack"{0}else{p.address(0x900)};
        p.data[0x198..0x1a0].copy_from_slice(&stack.to_le_bytes());
        p.data[0x900..0x908].copy_from_slice(&0x1122334455667788u64.to_le_bytes());
        p.call("kernel32.dll","SetLastError",&[V(0x7654)],None);
        // PC need not equal the invocation's RIP: it is an inspected frame.
        let pc=base+0x1700;
        p.call("ntdll.dll","RtlVirtualUnwind",&[V(if case=="handler-output"{1}else{0}),V(base),V(pc),V(data),V(context),
            V(if case=="handler-output"{0}else{handler}),V(if case=="frame-output"{0}else{frame}),
            V(if case=="pointers-output"{1}else if case=="null-pointers"{0}else{pointers})],None);
        p.call("kernel32.dll","GetLastError",&[],Some(0x800));
        p.call("kernel32.dll","ExitProcess",&[V(0)],None);
        // Populate the inspected RX function before loading, without bypassing
        // guest page protections by trying to patch .text after mapping it.
        p.code.resize(0x700,0x90);
        p.code.extend_from_slice(if case=="tail-jump"{&[0xe9,0,0,0,0]}else{&[0x90,0x90,0x90,0x90,0x90]});
        let mut image=GuestImage::load_linked(&p.finish(),&mut RuntimeLibraries{x64:true}).unwrap();
        let mut before=vec![0;0x700];
        assert_eq!(image.memory.read_virt(context,&mut before),before.len());
        let result=run_to_end(&mut image);
        if case=="null-pointers" {
            assert_eq!(result,ImageRunResult::Exited(0));
            let mut bytes=[0;8];
            assert_eq!(image.memory.read_virt(context+0xf8,&mut bytes),8);
            assert_eq!(u64::from_le_bytes(bytes),0x1122334455667788);
            assert_eq!(result_word(&mut image,0x800,4),0x7654);
        } else {
            if matches!(case,"stack"|"frame-output"|"handler-output"|"pointers-output") {
                assert!(matches!(result,ImageRunResult::Fault(StopReason::DataFault{..})),"{case}: {result:?}");
            } else {
                assert_eq!(result,ImageRunResult::Fault(StopReason::UnsupportedApi{id:1051}),"{case}");
            }
            let mut after=vec![0;before.len()];
            assert_eq!(image.memory.read_virt(context,&mut after),after.len());
            assert_eq!(after,before,"{case}: partial output");
            let mut error=[0;4];
            assert_eq!(image.memory.read_virt(image.thread.context.gs_base+0x68,&mut error),4);
            assert_eq!(u32::from_le_bytes(error),0x7654);
        }
    }
}

#[test]
fn shutdown_parameters_round_trip_through_sp1_exports() {
    use Arg::Value as V;
    const CONTRACT: &str = "api-ms-win-core-processthreads-l1-1-0.dll";
    for x64 in [false, true] {
        let mut program = Program::new(x64);
        program.call("kernel32.dll", "SetLastError", &[V(0xbeef)], None);
        let cases = [
            (None, (0x280, 0u32)),
            (Some((0x37f, 1)), (0x37f, 1)),
            (Some((0x123, 2)), (0x37f, 1)),
            (Some((0x456, u32::MAX)), (0x37f, 1)),
            (Some((u32::MAX, 0)), (u32::MAX, 0)),
        ];
        for (index, (input, _)) in cases.iter().enumerate() {
            let offset = index as u32 * 32;
            if let Some((level, flags)) = *input {
                program.call(CONTRACT, "SetProcessShutdownParameters",
                             &[V(u64::from(level)), V(u64::from(flags))], Some(offset));
            }
            program.call("kernel32.dll", "GetProcessShutdownParameters",
                         &[V(program.address(offset + 16)), V(program.address(offset + 20))], Some(offset + 8));
            program.call("kernel32.dll", "GetLastError", &[], Some(offset + 24));
        }
        program.call("kernel32.dll", "ExitProcess", &[V(0)], None);
        let mut image = GuestImage::load_linked(&program.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(image.run(1000, &mut BasicServices), ImageRunResult::Exited(0));
        for (index, (input, (level, flags))) in cases.iter().enumerate() {
            let offset = index as u64 * 32;
            if input.is_some() {
                assert_eq!(result_word(&mut image, offset, 4), 1);
            }
            assert_eq!(result_word(&mut image, offset + 8, 4), 1);
            assert_eq!(result_word(&mut image, offset + 16, 4), u64::from(*level));
            assert_eq!(result_word(&mut image, offset + 20, 4), u64::from(*flags));
            assert_eq!(result_word(&mut image, offset + 24, 4), 0xbeef);
        }
    }
}

#[test]
fn process_priority_class_round_trips_through_sp1_exports() {
    use Arg::Value as V;
    const CONTRACT: &str = "api-ms-win-core-processthreads-l1-1-0.dll";
    for x64 in [false, true] {
        let current = if x64 { u64::MAX } else { u64::from(u32::MAX) };
        let cases = [
            (current, 0x40, 1, 0x40, 0xbeef),
            (current, 0x4000, 1, 0x4000, 0xbeef),
            (current, 0x20, 1, 0x20, 0xbeef),
            (current, 0x8000, 1, 0x8000, 0xbeef),
            (current, 0x80, 1, 0x80, 0xbeef),
            (current, 0x100, 1, 0x80, 0xbeef),
            (current, 0xffffffff, 1, 0x40, 0xbeef),
            (current, 0x8020, 1, 0x20, 0xbeef),
            (current, 0x200000, 0, 0x20, 403),
            (current, 0x300000, 0, 0x20, 87),
            (0, 0x20, 0, 0x20, 6),
            (0, 0, 0, 0x20, 87),
        ];
        let mut program = Program::new(x64);
        program.call(CONTRACT, "GetPriorityClass", &[V(current)], Some(0x200));
        for (index, (process, flags, _, _, _)) in cases.iter().copied().enumerate() {
            let offset = index as u32 * 24;
            program.call("kernel32.dll", "SetLastError", &[V(0xbeef)], None);
            program.call(CONTRACT, "SetPriorityClass", &[V(process), V(flags)], Some(offset));
            program.call("kernelbase.dll", "GetPriorityClass", &[V(current)], Some(offset + 8));
            program.call("kernel32.dll", "GetLastError", &[], Some(offset + 16));
        }
        program.call("kernel32.dll", "ExitProcess", &[V(0)], None);
        let mut image = GuestImage::load_linked(&program.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(0));
        assert_eq!(result_word(&mut image, 0x200, 4), 0x20);
        for (index, (_, _, success, class, error)) in cases.iter().copied().enumerate() {
            let offset = index as u64 * 24;
            assert_eq!(result_word(&mut image, offset, 4), success, "case {index}");
            assert_eq!(result_word(&mut image, offset + 8, 4), class, "case {index}");
            assert_eq!(result_word(&mut image, offset + 16, 4), error, "case {index}");
        }
    }
}

#[test]
fn user_apc_runs_fifo_on_alertable_wait_and_before_worker_entry() {
    use Arg::{Slot as S, Value as V};
    const KERNEL32: &str = "kernel32.dll";
    const CONTRACT: &str = "api-ms-win-core-processthreads-l1-1-0.dll";
    for x64 in [false, true] {
        let mut program = Program::new(x64);
        let current_process = if x64 { u64::MAX } else { u32::MAX as u64 };
        let current_thread = current_process - 1;
        let callback = program.base + 0x1900;
        let worker = program.base + 0x1700;
        let record = program.address(0x200);
        let queue = |program: &mut Program, thread, data, expected| {
            program.call(CONTRACT, "QueueUserAPC", &[V(callback), thread, V(data)], None);
            program.require_result(expected);
        };
        program.call(KERNEL32, "GetCurrentThreadId", &[], Some(0x30));
        program.call(CONTRACT, "OpenThread", &[V(0x100000), V(1), S(0x30)], Some(0));
        program.call(KERNEL32, "GetHandleInformation", &[S(0), V(program.address(0x38))], None);
        program.require_result(1);
        program.require_data32(0x38, 1);
        program.call(CONTRACT, "OpenThread", &[V(0x10), V(0), V(0xffffffff)], None);
        program.require_result(0);
        program.call(KERNEL32, "GetLastError", &[], None);
        program.require_result(87);
        queue(&mut program, V(0), 0, 0);
        program.call(KERNEL32, "GetLastError", &[], None);
        program.require_result(6);
        queue(&mut program, S(0), 0, 0);
        program.call(KERNEL32, "GetLastError", &[], None);
        program.require_result(5);
        queue(&mut program, V(current_thread), 1, 1);
        queue(&mut program, V(current_thread), 2, 1);
        program.call(KERNEL32, "WaitForSingleObject", &[S(0), V(0)], None);
        program.require_result(0x102);
        program.require_data32(0x200, 0);
        program.call(KERNEL32, "SleepEx", &[V(0), V(1)], None);
        program.require_result(0xc0);
        program.require_data32(0x200, 0x12);
        program.call(KERNEL32, "CreateThread", &[V(0), V(0), V(worker), V(0), V(4), V(program.address(0x40))], Some(8));
        program.call(CONTRACT, "OpenThread", &[V(0x10), V(0), S(0x40)], Some(16));
        queue(&mut program, S(16), 3, 1);
        program.require_data32(0x200, 0x12);
        program.call(KERNEL32, "ResumeThread", &[S(8)], None);
        program.require_result(1);
        program.call(KERNEL32, "Sleep", &[V(0)], None);
        program.require_data32(0x200, 0x123);
        queue(&mut program, S(16), 4, 1);
        program.call(KERNEL32, "WaitForSingleObject", &[S(8), V(u32::MAX.into())], None);
        program.require_result(0);
        program.require_data32(0x200, 0x1234);
        queue(&mut program, S(16), 5, 0);
        program.call(KERNEL32, "GetLastError", &[], None);
        program.require_result(5);
        program.call(KERNEL32, "CloseHandle", &[S(16)], None);
        program.require_result(1);
        program.call(KERNEL32, "GetThreadId", &[S(8)], None);
        program.require_result(2);
        program.call(KERNEL32, "ExitProcess", &[V(37)], None);

        assert!(program.code.len() < 0x700);
        program.code.resize(0x700, 0xcc);
        if x64 { program.code.extend_from_slice(&[0x48, 0x83, 0xec, 0x28]); }
        program.require_data32(0x200, 0x123);
        program.call(KERNEL32, "WaitForSingleObjectEx", &[S(0), V(u32::MAX.into()), V(1)], None);
        program.require_result(0xc0);
        program.code.extend_from_slice(if x64 { &[0x48, 0x83, 0xc4, 0x28, 0xc3] } else { &[0xc2, 4, 0] });

        assert!(program.code.len() < 0x900);
        program.code.resize(0x900, 0xcc);
        if x64 {
            program.code.extend_from_slice(&[0x48, 0xb8]);
            program.code.extend_from_slice(&record.to_le_bytes());
        } else {
            program.code.extend_from_slice(&[0x8b, 0x4c, 0x24, 4, 0xb8]);
            program.code.extend_from_slice(&(record as u32).to_le_bytes());
        }
        program.code.extend_from_slice(&[0xc1, 0x20, 4, 0x09, 0x08, 0x31, 0xc0]);
        program.code.extend_from_slice(if x64 { &[0xc3] } else { &[0xc2, 4, 0] });
        let mut image = GuestImage::load_linked(&program.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(37), "x64={x64}");
    }
}

#[test]
fn thread_priority_boost_is_shared_across_handles_and_preserves_last_error() {
    use Arg::{Slot as S, Value as V};
    const KERNEL32: &str = "kernel32.dll";
    const CONTRACT: &str = "api-ms-win-core-processthreads-l1-1-0.dll";
    for x64 in [false, true] {
        let mut program = Program::new(x64);
        let current = if x64 { u64::MAX - 1 } else { u64::from(u32::MAX - 1) };
        let output = V(program.address(0x200));
        program.call(KERNEL32, "GetCurrentThreadId", &[], Some(0));
        program.call(CONTRACT, "OpenThread", &[V(0x800), V(0), S(0)], Some(8));
        program.call(CONTRACT, "OpenThread", &[V(0x400), V(0), S(0)], Some(16));
        program.call(KERNEL32, "SetLastError", &[V(0xbeef)], None);
        program.call(CONTRACT, "GetThreadPriorityBoost", &[S(8), output], None);
        program.require_result(1);
        program.require_data32(0x200, 0);
        program.call("kernelbase.dll", "SetThreadPriorityBoost", &[S(16), V(2)], None);
        program.require_result(1);
        program.call(KERNEL32, "GetThreadPriorityBoost", &[V(current), output], None);
        program.require_result(1);
        program.require_data32(0x200, 1);
        program.call(KERNEL32, "GetLastError", &[], None);
        program.require_result(0xbeef);
        program.call(CONTRACT, "SetThreadPriorityBoost", &[S(8), V(0)], None);
        program.require_result(0);
        program.call(KERNEL32, "GetLastError", &[], None);
        program.require_result(5);
        program.call(CONTRACT, "GetThreadPriorityBoost", &[S(16), output], None);
        program.require_result(0);
        program.require_data32(0x200, 1);
        program.call(KERNEL32, "GetLastError", &[], None);
        program.require_result(5);
        program.call(CONTRACT, "GetThreadPriorityBoost", &[V(0), output], None);
        program.require_result(0);
        program.require_data32(0x200, 1);
        program.call(KERNEL32, "GetLastError", &[], None);
        program.require_result(6);
        program.call(CONTRACT, "SetThreadPriorityBoost", &[S(16), V(if x64 { 1 << 32 } else { 0 })], None);
        program.require_result(1);
        program.call(CONTRACT, "GetThreadPriorityBoost", &[S(8), output], None);
        program.require_result(1);
        program.require_data32(0x200, 0);
        program.call(KERNEL32, "ExitProcess", &[V(37)], None);
        let mut image = GuestImage::load_linked(&program.finish(), &mut RuntimeLibraries { x64 }).unwrap();
        assert_eq!(run_to_end(&mut image), ImageRunResult::Exited(37), "x64={x64}");
    }
}

#[test]
fn system_queries_execute_from_source_generated_user32_and_preserve_last_error() {
    use arch::common::btl::{dialog_wire as w, io::{IoHost, IoServices}};
    use Arg::Value as V;
    #[derive(Default)]
    struct Host { queries: Vec<(u32,u32)> }
    impl IoHost for Host {
        fn open_read(&mut self,_:&str)->Result<(),u32>{Err(2)}
        fn read_at(&mut self,_:&str,_:u64,_:usize)->Result<Vec<u8>,u32>{Err(2)}
        fn console_write(&mut self,_:&[u8])->Result<(),u32>{Ok(())}
        fn desktop_dialog(&mut self,bytes:&[u8])->Result<Vec<u8>,u32>{
            let mut p=w::Packet::decode(bytes).unwrap();
            assert_eq!(p.values[0],w::WINDOW);
            self.queries.push((p.values[4],p.values[6]));
            p.values[1]=w::ACCEPTED;
            p.values[20]=match (p.values[4],p.values[6]) {
                (w::SYSTEM_METRICS,0)=>800,(w::SYSTEM_METRICS,59)=>820,
                (w::SYSTEM_COLOR,2)=>0xd1b499,(w::SYSTEM_COLOR,13)=>0xff9933,
                (w::SYSTEM_COLOR,u32::MAX)=>0,_=>panic!("unexpected system query"),
            };
            let mut bytes=vec![0;w::PACKET_SIZE];assert!(p.encode(&mut bytes));Ok(bytes)
        }
    }
    for x64 in [false,true] {
        let mut p=Program::new(x64);
        p.call("kernel32.dll","SetLastError",&[V(0xbeef)],None);
        let cases=[("GetSystemMetrics",0,800),("GetSystemMetrics",59,820),
                   ("GetSysColor",2,0xd1b499),("GetSysColor",13,0xff9933),("GetSysColor",u32::MAX,0)];
        for (i,(name,index,_)) in cases.iter().enumerate() {
            p.call("user32.dll",name,&[V(*index as u64)],Some(i as u32*16));
            p.call("kernel32.dll","GetLastError",&[],Some(i as u32*16+8));
        }
        p.call("kernel32.dll","ExitProcess",&[V(0)],None);
        let mut image=GuestImage::load_linked(&p.finish(),&mut RuntimeLibraries{x64}).unwrap();
        let mut services=IoServices::new(Host::default());
        assert_eq!(image.run(1000,&mut services),ImageRunResult::Exited(0));
        for (i,(_,_,expected)) in cases.iter().enumerate() {
            assert_eq!(result_word(&mut image,i as u64*16,4),*expected);
            assert_eq!(result_word(&mut image,i as u64*16+8,4),0xbeef);
        }
        assert_eq!(services.host.queries.len(),cases.len());
    }
}

#[test]
fn runonce_native_and_win32_exports_execute_real_callbacks_from_generated_dlls() {
    use Arg::Value as V;
    for x64 in [false,true] {
        let mut p=Program::new(x64);
        let once=p.address(0x100);
        let output=p.address(0x110);
        let pending=p.address(0x120);
        let count=p.address(0x130);
        let callback=p.base+0x1c00;
        p.call("kernel32.dll","SetLastError",&[V(0x7654)],None);
        p.call("kernel32.dll","InitOnceInitialize",&[V(once)],None);
        p.call("kernel32.dll","InitOnceBeginInitialize",&[V(once),V(1),V(pending),V(output)],Some(0));
        p.call("kernel32.dll","GetLastError",&[],Some(8));
        p.call("kernel32.dll","SetLastError",&[V(0x7654)],None);
        p.call("ntdll.dll","RtlRunOnceInitialize",&[V(once)],None);
        p.call("ntdll.dll","RtlRunOnceExecuteOnce",&[V(once),V(callback),V(count),V(output)],Some(16));
        p.call("kernel32.dll","InitOnceExecuteOnce",&[V(once),V(1),V(count),V(output)],Some(24));
        p.call("kernel32.dll","InitOnceComplete",&[V(once),V(0),V(0)],Some(32));
        p.call("kernel32.dll","GetLastError",&[],Some(40));
        p.call("kernel32.dll","ExitProcess",&[V(37)],None);
        assert!(p.code.len()<0xc00);
        p.code.resize(0xc00,0xcc);
        p.code.extend_from_slice(if x64 {
            &[0xff,2,0x49,0xc7,0,0x34,0x12,0,0,0xb8,1,0,0,0,0xc3]
        }else{
            &[0x8b,0x44,0x24,8,0xff,0,0x8b,0x44,0x24,12,0xc7,0,0x34,0x12,0,0,0xb8,1,0,0,0,0xc2,12,0]
        });
        let mut image=GuestImage::load_linked(&p.finish(),&mut RuntimeLibraries{x64}).unwrap();
        assert_eq!(run_to_end(&mut image),ImageRunResult::Exited(37),"x64={x64}");
        for (offset,value) in [(0,0),(8,31),(16,0),(24,1),(32,0),(40,31),(0x100,0x1236),(0x110,0x1234),(0x130,1)] {
            assert_eq!(result_word(&mut image,offset,4),value,"x64={x64}, offset={offset:x}");
        }
    }
}

#[test]
fn memory_queries_execute_nt_zw_and_kernelbase_forwarders_from_generated_dlls() {
    use Arg::Value as V;
    for x64 in [false,true] {
        let mut p=Program::new(x64);
        let pseudo=if x64 {u64::MAX} else {u32::MAX as u64};
        let width=if x64 {8} else {4};
        let size=if x64 {48} else {28};
        p.call("kernel32.dll","SetLastError",&[V(0x7654)],None);
        for (i,(dll,name)) in [("ntdll.dll","NtQueryVirtualMemory"),
            ("ntdll.dll","ZwQueryVirtualMemory"),("kernel32.dll","VirtualQuery"),
            ("kernelbase.dll","VirtualQueryEx")].into_iter().enumerate() {
            let buffer=p.address(0x100+i as u32*0x80);
            let returned=p.address(0x150+i as u32*0x80);
            let args=if i<2 {vec![V(pseudo),V(p.base),V(0),V(buffer),V(64),V(returned)]}
                else if i==2 {vec![V(p.base),V(buffer),V(64)]}
                else {vec![V(pseudo),V(p.base),V(buffer),V(64)]};
            p.call(dll,name,&args,Some(i as u32*16));
        }
        p.call("kernel32.dll","GetLastError",&[],Some(64));
        p.call("kernel32.dll","ExitProcess",&[V(37)],None);
        let mut image=GuestImage::load_linked(&p.finish(),&mut RuntimeLibraries{x64}).unwrap();
        assert_eq!(run_to_end(&mut image),ImageRunResult::Exited(37),"x64={x64}");
        for i in 0..4 {
            assert_eq!(result_word(&mut image,i*16,4),if i<2 {0} else {size});
            let buffer=0x100+i*0x80;
            let base=image.image_base;
            assert_eq!(result_word(&mut image,buffer,width),base);
            assert_eq!(result_word(&mut image,buffer+width as u64,width),base);
            assert_eq!(result_word(&mut image,buffer+if x64 {40} else {24},4),0x1000000);
            if i<2 {assert_eq!(result_word(&mut image,0x150+i*0x80,width),size);}
        }
        assert_eq!(result_word(&mut image,64,4),0x7654);
    }
}

#[test]
fn generated_flush_instruction_cache_redecodes_modified_code_and_preserves_last_error() {
    use Arg::Value as V;
    for x64 in [false,true] {
        let mut p = Program::new(x64);
        let target = p.address(0x800);
        p.data[0x80..0x88].copy_from_slice(&target.to_le_bytes());
        p.data[0x800..0x806].copy_from_slice(&[0xb8,1,0,0,0,0xc3]);
        p.call("kernel32.dll","VirtualProtect",&[V(target),V(6),V(0x40),V(p.address(0x100))],None);
        p.require_result(1);
        p.indirect_call(0x80,&[]);
        p.require_result(1);
        // Patch the immediate after its block has entered the decode cache.
        if x64 {
            p.code.extend_from_slice(&[0x48,0xb8]); p.code.extend_from_slice(&(target+1).to_le_bytes());
        } else {
            p.code.push(0xb8); p.code.extend_from_slice(&((target+1) as u32).to_le_bytes());
        }
        p.code.extend_from_slice(&[0xc7,0,2,0,0,0]);
        p.call("kernel32.dll","SetLastError",&[V(0x7654)],None);
        p.call("kernel32.dll","FlushInstructionCache",&[V(if x64 {u64::MAX} else {u32::MAX as u64}),V(target),V(6)],None);
        p.require_result(1);
        p.call("kernel32.dll","GetLastError",&[],None);
        p.require_result(0x7654);
        p.indirect_call(0x80,&[]);
        p.require_result(2);
        p.call("kernel32.dll","ExitProcess",&[V(37)],None);
        let mut image=GuestImage::load_linked(&p.finish(),&mut RuntimeLibraries{x64}).unwrap();
        assert_eq!(run_to_end(&mut image),ImageRunResult::Exited(37),"x64={x64}");
    }
}

#[test]
fn generated_capture_context_preserves_entry_state_and_matches_original_sp1() {
    use arch::common::btl::{exec::Extended, ir::X86Reg};
    let hex = |s: &str| -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2],16).unwrap()).collect()
    };
    for line in include_str!("SP1_CONTEXT_FIXTURE").lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<_> = line.split('\t').collect();
        let x64 = f[0] == "x64";
        let seed: usize = f[1].parse().unwrap();
        let regs: Vec<u64> = f[2].split(',').map(|n| n.parse().unwrap()).collect();
        let number = |i: usize| -> u64 { f[i].parse().unwrap() };
        let mut p = Program::new(x64);
        p.data.fill(0xa5);
        p.call("ntdll.dll", "RtlCaptureContext", &[Arg::Value(p.address(0))], None);
        let data = p.address(0);
        let mut image = GuestImage::load_linked(&p.finish(), &mut RuntimeLibraries{x64}).unwrap();
        let raw = win32_dlls::build_runtime_dll("ntdll.dll", x64).unwrap();
        let pe = fs::pe_read::parse(&raw).unwrap();
        let base = image.win32.modules.iter().find(|m| m.0 == "ntdll.dll").unwrap().1;
        let entry = base + u64::from(pe.exports_by_name["RtlCaptureContext"]);
        let sp = (image.thread.context.reg(X86Reg::Rsp) - 0x100) & !15 | if x64 {8} else {0};
        let frame = sp + 0x80;
        let stop = image.image_base + 0x1000;
        let width = if x64 {8} else {4};
        assert!(image.memory.write_virt(sp, &stop.to_le_bytes()[..width]));
        if !x64 {
            assert!(image.memory.write_virt(sp+4, &(data as u32).to_le_bytes()));
            assert!(image.memory.write_virt(frame, &[0x44,0x33,0x22,0x11,0x88,0x77,0x66,0x55]));
        }
        let last_error = image.teb + if x64 {0x68} else {0x34};
        assert!(image.memory.write_virt(last_error, &0x7654u32.to_le_bytes()));
        let s = &mut image.thread.context;
        s.regs[..regs.len()].copy_from_slice(&regs);
        s.set_reg(X86Reg::Rsp,sp);
        if x64 {s.set_reg(X86Reg::Rcx,data);} else {s.set_reg(X86Reg::Rbp,frame);}
        s.rip=entry; s.rflags=number(3); s.mxcsr=number(4) as u32;
        s.x87_control=number(5) as u16; s.x87_status=number(6) as u16; s.x87_empty=number(7) as u8;
        s.x87_instruction_pointer=number(8);
        for i in 0..8 {s.x87_registers[i]=Extended{significand:0x8000000000000000+i as u64,sign_exponent:0x3fff+i as u16};}
        for i in 0..if x64 {16} else {8} {s.xmm[i].fill((seed*16+i+1) as u8);}
        let before = *s;
        for _ in 0..100 {
            assert_eq!(image.run(1,&mut BasicServices),ImageRunResult::Yielded,"{line}");
            if image.thread.context.rip==stop {break;}
        }
        assert_eq!(image.thread.context.rip,stop);
        let mut expected=hex(f[11]);
        let put = |bytes: &mut [u8], offset: usize, value: u64, len: usize| {
            bytes[offset..offset+len].copy_from_slice(&value.to_le_bytes()[..len]);
        };
        if x64 {
            put(&mut expected,0x80,data,8); put(&mut expected,0x98,sp+8,8); put(&mut expected,0xf8,stop,8);
            for (offset,value) in [(0x38,0x33),(0x3a,0x2b),(0x3c,0x2b),(0x3e,0x53),(0x40,0x2b),(0x42,0x2b)] {
                put(&mut expected,offset,value,2);
            }
            // Unicorn retains reserved FXSAVE bytes. Native SP1/KVM captures
            // write zero there; the virtual CPU follows that observed model.
            expected[0x105..0x108].fill(0); expected[0x108..0x118].fill(0);
            put(&mut expected,0x108,number(8),8);
            for i in 0..8 {expected[0x12a+i*16..0x130+i*16].fill(0);}
        } else {
            put(&mut expected,0xc4,frame+8,4);
            for (offset,value) in [(0x8c,0x2b),(0x90,0x53),(0x94,0x2b),(0x98,0x2b),(0xbc,0x23),(0xc8,0x2b)] {
                put(&mut expected,offset,value,2);
            }
        }
        let mut actual=vec![0;expected.len()];
        assert_eq!(image.memory.read_virt(data,&mut actual),actual.len());
        for (i,(got,want)) in actual.iter().zip(&expected).enumerate() {
            assert_eq!(got,want,"{} seed={} offset={i:#x}",f[0],seed);
        }
        let mut after=before;
        after.set_reg(X86Reg::Rsp,sp+8);
        after.set_reg(X86Reg::Rax,if x64 {before.rflags} else {frame+8});
        assert_eq!(image.thread.context.regs,after.regs,"{} seed={seed}",f[0]);
        assert_eq!(image.thread.context.rflags,before.rflags);
        let mut error=[0;4]; assert_eq!(image.memory.read_virt(last_error,&mut error),4);
        assert_eq!(u32::from_le_bytes(error),0x7654);
    }
}

#[test]
fn generated_capture_context_tracks_executed_x87_and_does_not_touch_unwritten_tail() {
    use Arg::Value as V;
    for x64 in [false,true] {
        let mut p=Program::new(x64);
        if !x64 {p.code.extend_from_slice(&[0x55,0x8b,0xec]);}
        p.data.fill(0xa5);
        p.data[0x100..0x108].copy_from_slice(&1.5f64.to_bits().to_le_bytes());
        let fld_pc=p.base+0x1000+p.code.len() as u64;
        p.code.extend_from_slice(&[0xdd,0x05]); // FLD m64real
        let operand=if x64 {(p.address(0x100) as i64-(fld_pc+6) as i64) as i32 as u32}
                    else {p.address(0x100) as u32};
        p.code.extend_from_slice(&operand.to_le_bytes());
        // Place the last byte actually written by SP1 at the end of a page.
        // A sizeof(CONTEXT) read/write would incorrectly fault in this case.
        let output=4096-if x64 {0x2a0} else {0xca};
        p.call("ntdll.dll","RtlCaptureContext",&[V(p.address(output))],None);
        p.call("kernel32.dll","ExitProcess",&[V(37)],None);
        let mut image=GuestImage::load_linked(&p.finish(),&mut RuntimeLibraries{x64}).unwrap();
        assert_eq!(run_to_end(&mut image),ImageRunResult::Exited(37),"x64={x64}");
        if x64 {
            assert_eq!(result_word(&mut image,u64::from(output)+0x108,8),fld_pc);
            assert_eq!(result_word(&mut image,u64::from(output)+0x102,2),0x3800);
            assert_eq!(result_word(&mut image,u64::from(output)+0x104,1),0x80);
            assert_eq!(result_word(&mut image,u64::from(output)+0x120,8),0xc000000000000000);
            assert_eq!(result_word(&mut image,u64::from(output)+0x128,8),0x3fff);
        } else {
            for offset in (4..0x8c).step_by(4) {
                assert_eq!(result_word(&mut image,u64::from(output)+offset,4),0xa5a5a5a5);
            }
        }
    }
}

#[test]
fn com_native_sp1_apartment_observations_replay_through_generated_ole32() {
    use arch::common::btl::io::{IoHost, IoServices};
    struct Console(Vec<u8>);
    impl IoHost for Console {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { Err(2) }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { Err(2) }
        fn console_write(&mut self, bytes: &[u8]) -> Result<(), u32> { self.0.extend_from_slice(bytes); Ok(()) }
    }
    let rows: Vec<Vec<&str>> = include_str!("SP1_COM_FIXTURE").lines()
        .filter(|line| !line.starts_with('#')).map(|line| line.split_whitespace().collect()).collect();
    for mode in ["x86", "x86laa", "x64"] {
        let x64 = mode == "x64";
        let observations: Vec<_> = rows.iter().filter(|row| row[0] == mode).collect();
        assert_eq!(observations.len(), 512);
        for group in observations.chunks_exact(16) {
            let mut bytes = if x64 { include_bytes!("SP1_COM_PE64").to_vec() }
                            else { include_bytes!("SP1_COM_PE32").to_vec() };
            if mode == "x86laa" {
                let pe = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
                bytes[pe + 22] |= 0x20;
            }
            for (column, offset) in [(1,0x29b0),(2,0x29b8),(3,0x29c0)] {
                let value = group[0][column].parse::<u64>().unwrap();
                bytes[0x200+offset..0x208+offset].copy_from_slice(&value.to_le_bytes());
            }
            let mut image = GuestImage::load_linked(&bytes, &mut RuntimeLibraries { x64 }).unwrap();
            let mut services = IoServices::new(Console(Vec::new()));
            let mut result = ImageRunResult::Yielded;
            for _ in 0..200 {
                result = image.run(1000, &mut services);
                if result != ImageRunResult::Yielded { break; }
            }
            assert_eq!(result, ImageRunResult::Exited(0), "{mode}: {:?}: {:?}", group[0], image.win32.failures);
            assert_eq!(services.host.0.len(), 256);
            for (i, row) in group.iter().enumerate() {
                let data = &services.host.0[i*16..(i+1)*16];
                assert_eq!(u32::from_le_bytes(data[..4].try_into().unwrap()), row[5].parse::<u32>().unwrap(), "{row:?}");
                let pointer = u64::from_le_bytes(data[8..16].try_into().unwrap());
                let state = if pointer == 0x12345678 { "unchanged" } else if pointer == 0 { "null" } else { "context" };
                assert_eq!(state, row[7], "{row:?}");
                // HRESULT APIs do not specify LastError. Compare preserved
                // observations only; original loader init/unload side effects
                // (0/126) are not a reason to fabricate a DLL load in Rust.
                if row[6] == "30292" {
                    assert_eq!(u32::from_le_bytes(data[4..8].try_into().unwrap()), 30292, "{row:?}");
                }
            }
        }
    }
}

#[test]
fn com_native_sp1_context_identity_shares_mta_and_keeps_sta_separate() {
    use arch::common::btl::io::{IoHost, IoServices};
    struct Console(Vec<u8>);
    impl IoHost for Console {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { Err(2) }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { Err(2) }
        fn console_write(&mut self, bytes: &[u8]) -> Result<(), u32> { self.0.extend_from_slice(bytes); Ok(()) }
    }
    for line in include_str!("SP1_COM_IDENTITY_FIXTURE").lines().filter(|l| !l.starts_with('#')) {
        let fields: Vec<_> = line.split_whitespace().collect();
        let x64 = fields[0] == "x64";
        let bytes: &[u8] = match (x64, fields[1]) {
            (false, "0") => include_bytes!("SP1_COM_MTA_PE32"),
            (true, "0") => include_bytes!("SP1_COM_MTA_PE64"),
            (false, _) => include_bytes!("SP1_COM_PE32"),
            (true, _) => include_bytes!("SP1_COM_PE64"),
        };
        let mut bytes = bytes.to_vec();
        if fields[0] == "x86laa" {
            let pe = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
            bytes[pe + 22] |= 0x20;
        }
        for offset in [0x29b8, 0x29c0] {
            bytes[0x200+offset..0x208+offset].copy_from_slice(&2u64.to_le_bytes());
        }
        let mut image = GuestImage::load_linked(&bytes, &mut RuntimeLibraries{x64}).unwrap();
        let mut services = IoServices::new(Console(Vec::new()));
        let mut result = ImageRunResult::Yielded;
        for _ in 0..200 {
            result = image.run(1000, &mut services);
            if result != ImageRunResult::Yielded { break; }
        }
        assert_eq!(result, ImageRunResult::Exited(0), "{line}: {:?}", image.win32.failures);
        assert_eq!(services.host.0.len(), 256);
        let token = |index: usize| u64::from_le_bytes(services.host.0[index*16+8..index*16+16].try_into().unwrap());
        for index in [2,4,6,12,15] { assert_ne!(token(index),0,"{line}"); }
        assert_eq!(u8::from(token(2) == token(4) && token(2) == token(6)).to_string(), fields[3], "{line}");
        assert_eq!(u8::from(token(12) == token(15)).to_string(), fields[4], "{line}");
        // Worker release must leave main's shared MTA context alive; final
        // release must free the token for either apartment kind.
        for index in [12,15] {
            assert_eq!(image.memory.read_virt(token(index), &mut [0;1]), 0, "leaked context: {line}");
        }
    }
}

#[test]
fn com_context_output_is_checked_without_mutating_last_error_or_readonly_memory() {
    use Arg::Value as V;
    for x64 in [false,true] {
        for case in ["null", "unmapped", "readonly", "page-end", "unaligned"] {
            let mut p=Program::new(x64);
            p.data.fill(0xa5);
            let output=match case {
                "null"=>0, "unmapped"=>0x10000,
                "readonly"=>p.base+0x1800,
                "page-end"=>p.address(4094), _=>p.address(3),
            };
            p.call("kernel32.dll","SetLastError",&[V(0x7654)],None);
            // Uninitialized COM must leave the output alone, including a bad
            // pointer, rather than probing or clearing it before this error.
            p.call("ole32.dll","CoGetContextToken",&[V(output)],None);
            p.require_result(0x800401f0);
            p.call("ole32.dll","CoInitializeEx",&[V(0),V(2)],None);
            p.require_result(0);
            p.call("ole32.dll","CoGetContextToken",&[V(output)],None);
            p.call("kernel32.dll","GetLastError",&[],None);
            p.require_result(0x7654);
            p.call("ole32.dll","CoUninitialize",&[],None);
            p.call("kernel32.dll","ExitProcess",&[V(0)],None);
            let mut image=GuestImage::load_linked(&p.finish(),&mut RuntimeLibraries{x64}).unwrap();
            let mut before=[0;16];
            assert_eq!(image.memory.read_virt(p_base(x64)+0x1800,&mut before),16);
            let result=run_to_end(&mut image);
            if case=="unaligned" { assert_eq!(result,ImageRunResult::Exited(0)); }
            else {
                assert!(matches!(result,ImageRunResult::Fault(StopReason::DataFault{..})),"{x64} {case}: {result:?}");
                let mut after=[0;16];
                assert_eq!(image.memory.read_virt(p_base(x64)+0x1800,&mut after),16);
                assert_eq!(before,after);
                assert_eq!(result_word(&mut image,4094,2),0xa5a5,"partial context token store");
            }
            let teb=if x64{image.thread.context.gs_base}else{image.thread.context.fs_base};
            let mut last_error=[0;4];
            assert_eq!(image.memory.read_virt(teb+if x64{0x68}else{0x34},&mut last_error),4);
            assert_eq!(u32::from_le_bytes(last_error),0x7654);
        }
    }
    fn p_base(x64:bool)->u64{if x64{0x140000000}else{0x400000}}
}

#[test]
fn com_thread_exit_releases_only_its_owned_context_for_both_abis() {
    use Arg::{Value as V,Slot as S};
    for x64 in [false,true] {
      for main_mode in [0,2] {
        for exit in ["return","ExitThread","NtTerminateThread"] {
            let mut p=Program::new(x64);
            p.call("ole32.dll","CoInitializeEx",&[V(0),V(main_mode)],None);
            p.require_result(0);
            p.call("ole32.dll","CoGetContextToken",&[V(p.address(0x48))],None);
            p.call("kernel32.dll","CreateThread",&[V(0),V(0),V(p.base+0x1800),V(0),V(0),V(0)],Some(0));
            p.call("kernel32.dll","WaitForSingleObject",&[S(0),V(0xffffffff)],None);
            p.require_result(0);
            p.call("kernel32.dll","CloseHandle",&[S(0)],None);
            p.require_result(1);
            // Worker teardown must retain the main apartment, including
            // the shared MTA allocation and its remaining participant.
            p.call("ole32.dll","CoInitializeEx",&[V(0),V(main_mode ^ 2)],None);
            p.require_result(0x80010106);
            p.call("ole32.dll","CoGetContextToken",&[V(p.address(0x50))],None);
            p.require_result(0);
            p.call("kernel32.dll","VirtualQuery",&[S(0x50),V(p.address(0x100)),V(if x64{48}else{28})],None);
            p.require_result(if x64{48}else{28});
            p.call("ole32.dll","CoUninitialize",&[],None);
            p.call("kernel32.dll","ExitProcess",&[V(0)],None);
            assert!(p.code.len()<0x800);p.code.resize(0x800,0xcc);
            if x64 {p.code.extend_from_slice(&[0x48,0x83,0xec,0x78]);}
            p.call("ole32.dll","CoInitializeEx",&[V(0),V(0)],None);
            p.require_result(0);
            p.call("ole32.dll","CoGetContextToken",&[V(p.address(0x40))],None);
            p.require_result(0);
            match exit {
                "ExitThread"=>p.call("kernel32.dll","ExitThread",&[V(0)],None),
                "NtTerminateThread"=>p.call("ntdll.dll","NtTerminateThread",&[V(if x64{u64::MAX-1}else{0xfffffffe}),V(0)],None),
                _=>{
                    p.code.extend_from_slice(&[0x31,0xc0]);
                    p.code.extend_from_slice(if x64{&[0x48,0x83,0xc4,0x78,0xc3]}else{&[0xc2,0x04,0x00]});
                }
            }
            let mut image=GuestImage::load_linked(&p.finish(),&mut RuntimeLibraries{x64}).unwrap();
            assert_eq!(run_to_end(&mut image),ImageRunResult::Exited(0),"{x64} {exit}: {:?}",image.win32.failures);
            let width=if x64{8}else{4};
            let worker=result_word(&mut image,0x40,width);
            let main=result_word(&mut image,0x48,width);
            assert_ne!(worker,0);
            assert_eq!(worker==main,main_mode==0);
            assert_eq!(main,result_word(&mut image,0x50,width));
            assert_eq!(result_word(&mut image,0x100+if x64{32}else{16},4),0x1000,"main context was freed by {exit}");
            for token in [worker,main] {
                assert_eq!(image.memory.read_virt(token,&mut [0u8;1]),0,"context leaked after {exit}");
            }
        }
      }
    }
}
