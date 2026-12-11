"""Exercise the shipping blocking line editor with bounded buffers and console seams."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class LineEditor(unittest.TestCase):
    def test_echo_history_bounds_and_idle_presentation(self):
        source = r'''#![allow(dead_code)]
extern crate alloc;
use std::collections::VecDeque;
use std::sync::Mutex;
static INPUT:Mutex<VecDeque<u8>>=Mutex::new(VecDeque::new());
static OUTPUT:Mutex<Vec<u8>>=Mutex::new(Vec::new());
static PRESENTS:std::sync::atomic::AtomicUsize=std::sync::atomic::AtomicUsize::new(0);
mod ke {pub mod sync {pub struct Spinlock<T>(std::sync::Mutex<T>);impl<T> Spinlock<T>{pub const fn new(t:T)->Self{Self(std::sync::Mutex::new(t))}pub fn lock(&self)->std::sync::MutexGuard<'_,T>{self.0.lock().unwrap()}}}}
mod cmd_host {pub fn putchar(b:u8)->u64{crate::OUTPUT.lock().unwrap().push(b);0}}
mod hal {
 pub mod common {pub mod pit {pub fn get_system_time_ms()->u64{static TIME:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);TIME.fetch_add(16,std::sync::atomic::Ordering::Relaxed)}}}
 pub mod keyboard_input {pub fn poll(){}pub fn try_read_byte()->Option<u8>{crate::INPUT.lock().unwrap().pop_front()}}
}
mod drivers {pub mod bootvid {pub fn present_desktop_frame()->bool{crate::PRESENTS.fetch_add(1,std::sync::atomic::Ordering::Relaxed);true}}}
mod servers {pub mod cmd {pub fn find_completion(_: &str)->Option<String>{None}}}
#[path="ROOT/crates/arch/src/arch/common/line_edit.rs"] mod line_edit;
fn line(input:&[u8], length:usize)->(Vec<u8>,usize,Vec<u8>){
 INPUT.lock().unwrap().extend(input);OUTPUT.lock().unwrap().clear();
 let mut buffer=vec![0xcc;32];let n=line_edit::read_line(&mut buffer,length);
 let output=OUTPUT.lock().unwrap().clone();(buffer,n,output)
}
fn main(){
 let (b,n,o)=line(b"echo menucheck\r",32);
 assert_eq!(n,14);assert_eq!(&b[..n],b"echo menucheck");assert_eq!(b[n],0);
 assert_eq!(o,b"echo menucheck\r\n");
 assert!(PRESENTS.load(std::sync::atomic::Ordering::Relaxed)>0);
 // Recall a long history entry into a shorter caller buffer; keep its canary.
 let (b,n,o)=line(b"\x1b[A\r",5);
 assert_eq!(n,4);assert_eq!(&b[..5],b"echo\0");assert!(b[5..].iter().all(|&x|x==0xcc));assert_eq!(o,b"echo\r\n");
 let (b,n,o)=line(b"ab\x08c\r",8);assert_eq!(&b[..n],b"ac");assert_eq!(o,b"ab\x08 \x08c\r\n");
 let (b,n,o)=line(b"ab\x03",8);assert_eq!(n,0);assert_eq!(b[0],0);assert_eq!(o,b"ab^C\r\n");
}
'''.replace('ROOT', str(ROOT))
        with tempfile.TemporaryDirectory(prefix='nt61-line-editor-') as directory:
            path = pathlib.Path(directory) / 'main.rs'
            path.write_text(source)
            binary = path.with_suffix('')
            build = subprocess.run(['rustc', '--edition=2021', str(path), '-o', str(binary)], capture_output=True, text=True)
            self.assertEqual(build.returncode, 0, build.stderr)
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
