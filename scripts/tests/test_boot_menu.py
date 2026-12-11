"""Host regression tests run the shipping BCD, boot status, menu, and memory-test algorithms."""
import pathlib
import subprocess
import tempfile
import unittest
ROOT = pathlib.Path(__file__).resolve().parents[2]

class BootMenu(unittest.TestCase):
    def test_real_menu_and_destructive_memory_sweeps(self):
        source = r'''#![allow(dead_code)]
extern crate alloc;
extern crate self as uefi;
#[macro_export] macro_rules! println { ($($t:tt)*) => { std::println!($($t)*) }; }
#[macro_export] macro_rules! debug_println { ($($t:tt)*) => {}; }
pub mod proto { pub mod console { pub mod gop {
 #[derive(Clone,Copy)] pub struct BltPixel([u8;4]);
 impl BltPixel {pub fn new(r:u8,g:u8,b:u8)->Self {Self([b,g,r,0])}}
 pub enum BltRegion {Full}
 pub enum BltOp<'a> {BufferToVideo {buffer:&'a [BltPixel],src:BltRegion,dest:(usize,usize),dims:(usize,usize)}}
 pub struct GraphicsOutput;
 pub struct ModeInfo;
 impl ModeInfo {pub fn resolution(&self)->(usize,usize){(640,480)}}
 impl GraphicsOutput {pub fn current_mode_info(&self)->ModeInfo {ModeInfo} pub fn blt(&mut self,_:BltOp<'_>)->Result<(),()> {Ok(())}}
}}}
#[path="ROOT/crates/boot/src/graphics.rs"] mod graphics;
#[path="ROOT/crates/boot/src/renderer.rs"] mod renderer;
#[path="ROOT/crates/tools/src/regf.rs"] mod regf;
#[path="ROOT/crates/tools/src/hive_gen.rs"] mod hive_gen;
#[path="ROOT/crates/boot/src/bcd_registry.rs"] mod bcd_registry;
#[path="ROOT/crates/boot/src/bcd_parser.rs"] mod bcd_parser;
#[path="ROOT/crates/boot/src/bcd.rs"] mod bcd;
#[path="ROOT/crates/boot/src/menu.rs"] mod menu;
#[path="ROOT/crates/boot/src/memory_test.rs"] mod memory_test;
#[path="ROOT/crates/boot/src/windows_boot_paging.rs"] mod windows_boot_paging;
#[path="ROOT/crates/boot/src/windows_boot_return.rs"] mod windows_boot_return;
#[path="ROOT/crates/boot/src/windows_boot_status.rs"] mod windows_boot_status;
#[path="ROOT/crates/boot/src/windows_wim.rs"] mod windows_wim;
#[path="ROOT/crates/boot/src/windows_wim_lzx.rs"] mod windows_wim_lzx;
#[path="ROOT/crates/boot-types/src/memory_diagnostic.rs"] mod memory_result;
#[path="ROOT/crates/boot-types/src/boot_driver.rs"] mod boot_driver;
#[path="ROOT/crates/boot-types/src/boot_types.rs"] mod boot_types;
#[path="ROOT/crates/boot-types/src/boot_options.rs"] mod boot_options;
use memory_test::{Memory,TestMix,TestError};
#[test]
fn windows_boot_return_ranges_are_bounded_and_non_overlapping() {
    use windows_boot_return::{data_pages, table_pages, valid_record_header, PhysicalPages, PAGE_SIZE};
    let mut arguments = [0u8; 0x1c];
    arguments[0] = 1;
    assert_eq!(table_pages(&arguments), Ok(None));
    arguments[0xc] = 1;
    arguments[0x14..].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(table_pages(&arguments).is_err());
    arguments[0x14..].copy_from_slice(&0x80u64.to_le_bytes());
    let table = table_pages(&arguments).unwrap().unwrap();
    let mut bytes = [0; PAGE_SIZE];
    bytes[..4].copy_from_slice(&2u32.to_le_bytes());
    bytes[4..12].copy_from_slice(&0x7f000u64.to_le_bytes());
    bytes[12..16].copy_from_slice(&0xf4u32.to_le_bytes());
    bytes[16..24].copy_from_slice(&0x392000u64.to_le_bytes());
    bytes[24..28].copy_from_slice(&0x8002cu32.to_le_bytes());
    let ranges = data_pages(table, &bytes).unwrap();
    assert_eq!(ranges[0].length, 0xf4);
    assert_eq!(ranges[1].pages, PhysicalPages { base: 0x392000, count: 129 });
    assert!(data_pages(table, &bytes[..27]).is_err());
    bytes[16..24].copy_from_slice(&0x7f000u64.to_le_bytes());
    assert!(data_pages(table, &bytes).is_err());
    bytes[16..24].copy_from_slice(&0x80000u64.to_le_bytes());
    assert!(data_pages(table, &bytes).is_err());
    bytes[16..24].copy_from_slice(&0x392001u64.to_le_bytes());
    assert!(data_pages(table, &bytes).is_err());
    bytes[16..24].copy_from_slice(&0x392000u64.to_le_bytes());
    bytes[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(data_pages(table, &bytes).is_err());

    let mut record = [0; 0x2c];
    record[0x20..0x24].copy_from_slice(&1u32.to_le_bytes());
    record[0x24..0x28].copy_from_slice(&0xc8u32.to_le_bytes());
    record[0x28..0x2c].copy_from_slice(&0x2cu32.to_le_bytes());
    assert!(valid_record_header(&record, 0xf4));
    assert!(!valid_record_header(&record, 0xf3));
    record[0x28] = 0;
    assert!(!valid_record_header(&record, 0xf4));
}
#[test] fn glyph_pixels_and_rectangle_fills_use_identical_rgb_channels() {
 let mut pixels=[0u8;32];
 let info=graphics::FramebufferInfo{base:0,size:32,width:2,height:2,stride:16};
 let mut fb=renderer::Framebuffer::with_ptr(info,pixels.as_mut_ptr());
 let color=renderer::Color(0xff12347b);
 fb.set_pixel(0,0,color);fb.fill_rect_fast(1,0,1,1,color);
 assert_eq!(&pixels[..4],&[0x7b,0x34,0x12,0xff]);
 assert_eq!(&pixels[..4],&pixels[4..8]);
 assert_eq!(fb.get_pixel(0,0).unwrap().0,color.0);
 assert_eq!(fb.get_pixel(1,0).unwrap().0,color.0);
 fb.set_pixel(2,0,color); assert!(pixels[8..].iter().all(|&b|b==0));
}
#[test] fn generated_bcd_roundtrip_and_known_good_control_set(){
 let bytes=hive_gen::build_bcd(); let b=bcd_parser::BcdHive::parse(&bytes).unwrap().into_store();
 assert_eq!(b.timeout,5);assert_eq!(b.entry_count,4);assert_eq!(b.default,Some(bcd::wellknown::ENTRY_WINDOWS_7));
 let mut menu=menu::BootMenu::new(&b);
 for mode in 0..4 {let e=menu.select().unwrap();let options=String::from_utf16(e.load_options.as_slice()).unwrap();
  assert_eq!(boot_options::BootOptions::parse(&options).mode(&e.guid.0) as u32,mode);menu.move_down();}
 let bytes=hive_gen::build_system();let h=bcd_registry::Hive::parse(&bytes).unwrap();
 let select=h.open("Select").unwrap();assert_eq!(h.get_value(&select,"LastKnownGood").unwrap().unwrap().as_u32(),Some(2));
 assert!(h.open("ControlSet002/Services/disk").is_ok());
}

#[test]
fn windows_recovery_targets_follow_the_selected_loaders_sequence() {
    use bcd_parser::{BcdHive, OBJECT_TYPE_WINDOWS_BOOT_LOADER};
    use regf::{HiveBuilder, Node, Value};
    let loader = bcd::wellknown::ENTRY_WINDOWS_7.0;
    let loader_name = "{9dea862d-5cdd-4e70-acc1-f32b344d4795}";
    let inheritance = "{5189b25c-7dbf-44e2-b208-0f8c8c7e8a7d}";
    let target = "{a34c8ed1-7bf2-4a93-bc1d-6e5a3f8b7c20}";
    let absent = "{a34c8ed1-7bf2-4a93-bc1d-6e5a3f8b7c21}";
    let path = "\\Recovery\\Windows\\System32\\winload.efi";
    let multi_sz = |names: &[&str]| Value {
        name: "Element".into(),
        data_type: 7,
        data: (names.join("\0") + "\0\0").encode_utf16().flat_map(u16::to_le_bytes).collect(),
    };
    let mut device = [0; 88];
    device[16..20].copy_from_slice(&6u32.to_le_bytes());
    device[24..28].copy_from_slice(&72u32.to_le_bytes());
    let fixture = |sequence: Option<&[&str]>, recovery_enabled: Option<bool>| {
        let mut inherited = Node::new("Elements");
        if let Some(sequence) = sequence {
            inherited = inherited.subkey(Node::new("14000008").value(multi_sz(sequence)));
        }
        let mut loader_elements = Node::new("Elements")
            .subkey(Node::new("14000006").value(multi_sz(&[inheritance])));
        if let Some(enabled) = recovery_enabled {
            loader_elements = loader_elements.subkey(Node::new("16000009")
                .value(Value::binary("Element", &[u8::from(enabled)])));
        }
        HiveBuilder::new(Node::new("System").root().subkey(Node::new("Objects")
            .subkey(Node::new("{9dea862c-5cdd-4e70-acc1-f32b344d4795}").subkey(Node::new("Elements")
                .subkey(Node::new("11000001").value(Value::binary("Element", &device)))))
            .subkey(Node::new(loader_name)
                .subkey(Node::new("Description").value(Value::dword("Type", OBJECT_TYPE_WINDOWS_BOOT_LOADER)))
                .subkey(loader_elements))
            .subkey(Node::new(inheritance).subkey(inherited))
            .subkey(Node::new(target)
                .subkey(Node::new("Description").value(Value::dword("Type", OBJECT_TYPE_WINDOWS_BOOT_LOADER)))
                .subkey(Node::new("Elements").subkey(Node::new("12000002").value(Value::sz("Element", path)))))))
            .finish()
    };
    let bytes = fixture(None, Some(true));
    for automatic in [false, true] {
        assert_eq!(BcdHive::parse(&bytes).unwrap().windows_recovery_entries(loader, automatic), Some(vec![]));
    }
    for recovery_enabled in [None, Some(true), Some(false)] {
        let bytes = fixture(Some(&[loader_name, absent, target, target]), recovery_enabled);
        let hive = BcdHive::parse(&bytes).unwrap();
        let entries = vec![(bcd::wellknown::ENTRY_SAFE_MODE.0, path.into())];
        assert_eq!(hive.windows_recovery_entries(loader, false), Some(entries.clone()));
        assert_eq!(hive.windows_recovery_entries(loader, true), Some(if recovery_enabled == Some(true) { entries } else { vec![] }));
        assert_eq!(hive.windows_recovery_entries([0; 16], false), Some(vec![]));
        assert_eq!(hive.windows_recovery_entries([0; 16], true), Some(vec![]));
    }
    let project = hive_gen::build_bcd();
    assert_eq!(BcdHive::parse(&project).unwrap().windows_recovery_entries(loader, false), None);
    assert_eq!(BcdHive::parse(&project).unwrap().windows_recovery_entries(loader, true), None);
}

#[test]
fn hibernate_resume_requires_a_request_and_a_typed_resume_object() {
    use bcd_parser::{BcdError, BcdHive};
    use regf::{HiveBuilder, Node, Value};
    let target = "{a34c8ed1-7bf2-4a93-bc1d-6e5a3f8b7c20}";
    let other = "{a34c8ed1-7bf2-4a93-bc1d-6e5a3f8b7c21}";
    let path = "\\Windows\\System32\\winresume.efi";
    let fixture = |request: Option<&[u8]>, reference, kind| {
        let mut elements = Node::new("Elements")
            .subkey(Node::new("23000006").value(Value::sz("Element", reference)));
        if let Some(request) = request {
            elements = elements.subkey(Node::new("26000005").value(Value::binary("Element", request)));
        }
        HiveBuilder::new(Node::new("System").root().subkey(Node::new("Objects")
            .subkey(Node::new("{9dea862c-5cdd-4e70-acc1-f32b344d4795}").subkey(elements))
            .subkey(Node::new(target)
                .subkey(Node::new("Description").value(Value::dword("Type", kind)))
                .subkey(Node::new("Elements").subkey(Node::new("12000002").value(Value::sz("Element", path)))))))
            .finish()
    };
    let resume = 0x1020_0004;
    for (request, reference, kind) in [(None, target, resume), (Some(&[0][..]), target, resume),
        (Some(&[1, 0][..]), target, resume), (Some(&[1][..]), other, resume),
        (Some(&[1][..]), target, 0x1020_0003)] {
        assert_eq!(BcdHive::parse(&fixture(request, reference, kind)).unwrap().scheduled_resume(), Ok(None));
    }
    let mut bytes = fixture(Some(&[1]), target, resume);
    let (guid, application, offset) = BcdHive::parse(&bytes).unwrap().scheduled_resume().unwrap().unwrap();
    assert_eq!(guid, bcd::wellknown::ENTRY_SAFE_MODE.0);
    assert_eq!(application, path);
    assert_eq!(bytes[offset], 1);
    let mut dirty = bytes.clone();
    dirty[4] ^= 1;
    dirty[0x1fc] ^= 1;
    assert_eq!(BcdHive::parse(&dirty).unwrap().scheduled_resume(), Err(BcdError::UnsafeInPlaceUpdate));
    bytes[offset] = 0;
    assert_eq!(BcdHive::parse(&bytes).unwrap().scheduled_resume(), Ok(None));
}

#[test]
fn ramdisk_options_are_resolved_by_the_device_guid() {
    use bcd_parser::BcdHive;
    use regf::{HiveBuilder, Node, Value};
    let path = "\\Recovery\\boot.sdi";
    let mut partition = [0u8; 88];
    partition[16] = 6;
    partition[24] = 72;
    let bytes = HiveBuilder::new(Node::new("System").root().subkey(Node::new("Objects")
        .subkey(Node::new("{12345678-9abc-def0-0123-456789abcdef}").subkey(Node::new("Elements")
            .subkey(Node::new("31000003").value(Value::binary("Element", &partition)))
            .subkey(Node::new("32000004").value(Value::sz("Element", path)))))))
        .finish();
    let hive = BcdHive::parse(&bytes).unwrap();
    let mut ramdisk = [0u8; 36];
    ramdisk[..16].copy_from_slice(&[0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
    ramdisk[32] = 3;
    assert_eq!(hive.windows_ramdisk_options(&ramdisk), Some(vec![
        (0x31000003, partition.to_vec()),
        (0x32000004, path.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()),
    ]));
    assert_eq!(hive.windows_ramdisk_options(&ramdisk[..35]), None);
    ramdisk[0] ^= 1;
    assert_eq!(hive.windows_ramdisk_options(&ramdisk), None);
}

#[test]
fn scheduled_memory_test_only_writes_a_single_sector_of_a_clean_hive() {
    use bcd_parser::{BcdError, BcdHive};
    use regf::{HiveBuilder, Node, Value};
    let payload: Vec<u8> = "{b2721d73-1db4-4c62-bf78-c548a880142d}\0\0"
        .encode_utf16().flat_map(u16::to_le_bytes).collect();
    let path = "\\EFI\\Microsoft\\Boot\\memtest.efi";
    let hive_with_padding = |padding| {
        HiveBuilder::new(Node::new("System").root()
            .subkey(Node::new("Objects")
                .subkey(Node::new("Padding").value(Value::binary("Padding", &vec![0; padding])))
                .subkey(Node::new("{9dea862c-5cdd-4e70-acc1-f32b344d4795}")
                    .subkey(Node::new("Elements").subkey(Node::new("24000002")
                        .value(Value { name: "Element".into(), data_type: 7, data: payload.clone() }))))
                .subkey(Node::new("{b2721d73-1db4-4c62-bf78-c548a880142d}")
                    .subkey(Node::new("Elements").subkey(Node::new("12000002")
                        .value(Value::sz("Element", path))))))).finish()
    };
    let at_sector_residue = |residue| {
        (8..1032).step_by(8).find_map(|padding| {
            let bytes = hive_with_padding(padding);
            let offset = bytes.windows(payload.len()).position(|candidate| candidate == payload)?;
            (offset % 512 == residue).then_some((bytes, offset))
        }).expect("fixture at required sector offset")
    };
    let (mut bytes, offset) = at_sector_residue(436);
    assert_eq!(BcdHive::parse(&bytes).unwrap().scheduled_memory_diagnostic(),
        Ok(Some((path.into(), offset, payload.clone()))));
    let mut dirty = bytes.clone();
    dirty[4] ^= 1;
    dirty[0x1fc] ^= 1;
    assert_eq!(BcdHive::parse(&dirty).unwrap().scheduled_memory_diagnostic(), Err(BcdError::UnsafeInPlaceUpdate));
    bytes[offset..offset + payload.len() - 4].fill(0);
    assert_eq!(BcdHive::parse(&bytes).unwrap().scheduled_memory_diagnostic(), Ok(None));

    let (crossing, _) = at_sector_residue(444);
    assert_eq!(BcdHive::parse(&crossing).unwrap().scheduled_memory_diagnostic(), Err(BcdError::UnsafeInPlaceUpdate));
}

#[test] fn countdown_stops_on_input_and_timeout_zero_is_explicit(){
 let b=bcd::BcdStore::with_defaults();assert_eq!(b.timeout,5);let mut m=menu::BootMenu::new(&b);
 for _ in 0..4{assert!(!m.tick());}assert!(m.tick());
 let mut m=menu::BootMenu::new(&b);m.cancel_auto();for _ in 0..100{assert!(!m.tick());}
 let mut b=b;b.timeout=0;assert!(menu::BootMenu::new(&b).tick());
 b.default=Some(bcd::wellknown::ENTRY_DEBUG_CMD);assert_eq!(menu::BootMenu::new(&b).selected_index(),2);
}
#[test] fn four_entries_have_distinct_modes_and_safe_options(){
 let b=bcd::BcdStore::with_defaults();let mut m=menu::BootMenu::new(&b);
 for mode in 0..4{let e=m.select().unwrap();let text=String::from_utf16(e.load_options.as_slice()).unwrap();
  assert_eq!(boot_options::BootOptions::parse(&text).mode(&e.guid.0) as u32,mode);m.move_down();}
 assert_eq!(m.selected_index(),3);
}
#[test] fn switches_are_whole_tokens_and_debugging_preserves_desktop(){
 use boot_options::BootOptions as O;
 assert_eq!(O::parse("/debugport=COM1 /nodebug /bootlogging /safeboot:invalid").0,0);
 assert_eq!(O::parse("/debug").mode(&bcd::wellknown::ENTRY_WINDOWS_7.0) as u32,0);
 assert!(!O::parse("/SAFEBOOT:MINIMAL").network_enabled());assert!(O::parse("/safeboot:network").network_enabled());
 assert!(!O::parse("/lowres").has(O::SAFE));
 assert!(O(0).automatic_restart(true));assert!(!O(0).automatic_restart(false));
 assert!(!O::parse("/norebootoncrash").automatic_restart(true));
 assert!(O::parse("/debug").automatic_restart(true));
 assert!(O::parse("/bootlog /lastknowngood /norebootoncrash /disableintegritychecks").has(O::BOOT_LOG));
}
struct Ram{data:Vec<u64>,alias:bool,stuck:bool,touched:Vec<bool>}
impl Memory for Ram{
 fn words(&self)->usize{self.data.len()}fn address(&self,i:usize)->u64{0x100000+i as u64*8}
 fn write(&mut self,i:usize,v:u64){self.touched[i]=true;let i=if self.alias{i/2}else{i};self.data[i]=if self.stuck{v&!1}else{v};}
 fn read(&mut self,i:usize)->u64{self.data[if self.alias{i/2}else{i}]}
}
fn ram()->Ram{Ram{data:vec![0x1234;1024],alias:false,stuck:false,touched:vec![false;1024]}}
#[test]fn every_word_and_real_byte_count(){let mut r=ram();assert_eq!(memory_test::test(&mut r,TestMix::Extended,||true),Ok(8192));assert!(r.touched.iter().all(|&x|x));}
#[test]fn stuck_bits_and_address_aliases_fail(){let mut r=ram();r.stuck=true;assert!(matches!(memory_test::test(&mut r,TestMix::Basic,||true),Err(TestError::Fault(_))));let mut r=ram();r.alias=true;assert!(matches!(memory_test::test(&mut r,TestMix::Standard,||true),Err(TestError::Fault(_))));}
#[test]fn cancellation_precedes_writes(){let mut r=ram();assert_eq!(memory_test::test(&mut r,TestMix::Basic,||false),Err(TestError::Cancelled));assert!(r.data.iter().all(|&x|x==0x1234));}
'''.replace('ROOT', str(ROOT))
        with tempfile.TemporaryDirectory(prefix='nt61-boot-tests-') as temporary:
            path = pathlib.Path(temporary) / 'tests.rs'
            path.write_text(source)
            binary = path.with_suffix('')
            build = subprocess.run(['rustc', '--edition=2021', '--test', str(path), '-o', str(binary)], capture_output=True, text=True)
            self.assertEqual(build.returncode, 0, build.stderr)
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

if __name__ == '__main__': unittest.main()
