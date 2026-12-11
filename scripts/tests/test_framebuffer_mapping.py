"""Exercise firmware framebuffer adoption with a non-page-aligned GOP base."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class FramebufferMapping(unittest.TestCase):
    def test_real_adoption_preserves_first_and_last_pixel(self):
        source = r'''#![allow(dead_code)]
extern crate self as kernel;
#[macro_export] macro_rules! boot_debug_println { ($($t:tt)*) => {}; }
mod boot_types {
 pub struct BootInfo { pub framebuffer_base:u64,pub framebuffer_width:u32,pub framebuffer_height:u32,
 pub framebuffer_stride:u32,pub framebuffer_format:u32,pub framebuffer_size:u64 }
}
mod mm { pub mod syspte {
 use std::sync::Mutex;
 pub static MAP:Mutex<(u64,u64)>=Mutex::new((0,0));
 pub fn map_io_space(pa:u64,count:u64)->Option<u64>{*MAP.lock().unwrap()=(pa & !4095,count);Some(0xfffff90000000000)}
}}
mod hal {
 pub mod common { pub mod framebuffer {
 use std::sync::Mutex;
 pub static BASE:Mutex<u64>=Mutex::new(0);
 pub fn init_from_bootinfo(base:u64,_:u32,_:u32,_:u32,_:u32)->Option<()> {*BASE.lock().unwrap()=base;Some(())}
 pub fn set_attr(_:u8){}
 }}
 pub mod x86_64 { pub mod framebuffer { pub fn init_from_bootinfo(_:u64,_:u32,_:u32,_:u32,_:u32){} }}
}
mod drivers {pub mod bootvid {
 pub fn init_from_framebuffer(_:u64,_:u32,_:u32,_:u32){} pub fn init(){}
}}
#[path="ROOT/crates/arch/src/arch/boot/framebuffer.rs"] mod framebuffer;
#[test] fn gop_offsets_and_padded_rows() {
 for offset in [0,24,4092] { for pitch in [4096,4160] {
  let bytes=pitch*768;
  let boot=boot_types::BootInfo{framebuffer_base:0x7d7f8000+offset,framebuffer_width:1024,
   framebuffer_height:768,framebuffer_stride:pitch as u32,framebuffer_size:bytes,framebuffer_format:1};
  assert!(framebuffer::adopt_bootinfo_framebuffer(&boot));
  let base=*hal::common::framebuffer::BASE.lock().unwrap();
  let (physical,pages)=*mm::syspte::MAP.lock().unwrap();
  let translated=physical+(base-0xfffff90000000000);
  assert_eq!(translated,boot.framebuffer_base,"first pixel offset lost");
  assert!(base-0xfffff90000000000+bytes<=pages*4096,"last scanline not mapped");
 }}
}
'''.replace('ROOT', str(ROOT))
        with tempfile.TemporaryDirectory(prefix='nt61-fb-map-') as directory:
            src = pathlib.Path(directory) / 'test.rs'
            src.write_text(source)
            binary = src.with_suffix('')
            build = subprocess.run(['rustc', '--edition=2021', '--test', str(src), '-o', str(binary)], capture_output=True, text=True)
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run([str(binary)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

if __name__ == '__main__': unittest.main()
