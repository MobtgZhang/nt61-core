"""Run the desktop PE fixtures through the interpreter and production DLLs."""
import importlib.util
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class GuestDialogFixture(unittest.TestCase):
    def test_both_guest_abis(self):
        spec = importlib.util.spec_from_file_location('dialog_fixture', ROOT / 'scripts/fixtures/guest-common-dialogs.py')
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        modules = ROOT / 'crates/arch/src/arch/common/btl'
        source = 'extern crate alloc; mod arch {pub fn leaf_entry(_:u64)->Option<u64>{None} pub fn page_user_accessible(_:u64,_:bool)->bool{false} pub fn translate_virt(_:u64)->Option<u64>{None} pub mod common {pub mod btl {\n'
        source += '\n'.join(f'#[path="{modules / (name + ".rs")}"] pub mod {name};' for name in ('abi', 'ir', 'memory', 'x86_decoder', 'exec', 'runtime', 'pe', 'nt61', 'io', 'dialog_wire'))
        source += r'''
}}}
use arch::common::btl::{pe::*,ir::*,io::*,nt61::*,dialog_wire as wire};
struct Libraries { directory:std::path::PathBuf }
impl ImportResolver for Libraries {
 fn read_library(&mut self,name:&str,_:DecodeMode)->Result<Vec<u8>,u32>{std::fs::read(self.directory.join(name)).map_err(|_|0xc0000135)}
}
struct Host { job:Vec<u8>, output:Vec<u8>, modals:Vec<u32>, count:[u32;4] }
impl IoHost for Host {
 fn open_read(&mut self,_:&str)->Result<(),u32>{Ok(())}
 fn read_at(&mut self,_:&str,offset:u64,len:usize)->Result<Vec<u8>,u32>{Ok(self.job.iter().skip(offset as usize).take(len).copied().collect())}
 fn console_write(&mut self,bytes:&[u8])->Result<(),u32>{self.output.extend(bytes);Ok(())}
 fn delay_execution(&mut self,_:bool,_:i64)->u32{0}
 fn clocks(&mut self)->Result<(u64,u64),u32>{Ok((0,0))}
 fn printer_available(&mut self)->bool{true}
 fn print_document(&mut self,data:&[u8])->Result<u32,u32>{self.job=data.to_vec();Ok(1)}
 fn desktop_dialog(&mut self,data:&[u8])->Result<Vec<u8>,u32>{
  let mut p=wire::Packet::decode(data).unwrap();
  if p.values[0]==wire::WINDOW {
   p.values[1]=wire::ACCEPTED;
   let index=(p.values[5].saturating_sub(0x10001) as usize).min(3);
   p.values[20]=match p.values[8]{
    0x104d|0x143=>{let old=self.count[index];self.count[index]+=1;old},
    0x1132|0x444=>{self.count[index]+=1;1},
    0x1004|0x1105|0x41e|0x146=>self.count[index],
    _=>p.values[5],
   };
  }
  else {self.modals.push(p.values[0]);p.values[1]=wire::CANCELLED;}
  let mut bytes=vec![0;wire::PACKET_SIZE];p.encode(&mut bytes);Ok(bytes)
 }
}
fn exercise(exe:&[u8],directory:&str){
 let mut image=GuestImage::load_linked(exe,&mut Libraries{directory:directory.into()}).unwrap();
 let mut services=IoServices::new(Host{job:vec![],output:vec![],modals:vec![],count:[0;4]});
 let mut result=ImageRunResult::Yielded;
 for _ in 0..2048{result=image.run(4096,&mut services);if result!=ImageRunResult::Yielded{break;}}
 assert_eq!(result,ImageRunResult::Exited(37),"rip={:#x}, modals={:?}",image.thread.context.rip,services.host.modals);
 assert_eq!(services.host.modals,[wire::OPEN,wire::SAVE,wire::FONT,wire::COLOR,wire::PRINT,wire::PAGE]);
 assert_eq!(services.host.output,b"guest-dialogs-verified");
 assert!(services.host.job.starts_with(b"%!PS-Adobe-3.0\n"));
}
'''
        with tempfile.TemporaryDirectory(prefix='nt61-dialog-fixture-') as temporary:
            directory = pathlib.Path(temporary)
            for x64 in (False, True):
                executable = directory / ('guest64.exe' if x64 else 'guest32.exe')
                executable.write_bytes(fixture.fixture(x64))
                libraries = ROOT / 'build/x86_64/ntfs/system/Windows' / ('System32' if x64 else 'SysWOW64')
                self.assertTrue((libraries / 'comdlg32.dll').exists(), 'Build the x86_64 NTFS image first')
                source += f'#[test] fn guest_{int(x64)}() {{exercise(include_bytes!("{executable}"),"{libraries}");}}\n'
            path = directory / 'fixture.rs'; path.write_text(source)
            binary = directory / 'fixture'
            build = subprocess.run(['rustc', '--edition=2021', '--test', str(path), '-o', str(binary)], capture_output=True, text=True)
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run([str(binary), '--test-threads=1'], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            print(run.stdout, end='')


if __name__ == '__main__':
    unittest.main()
