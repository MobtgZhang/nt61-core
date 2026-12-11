"""Execute the production NtQueryDirectoryFile with faultable user-copy/FS peers.

The request, production serializer and per-open matcher run unchanged. Mocks
model close pins and inject faults between probing and copyout; separate native
handle tests execute the actual pin/access implementation.
"""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class NativeDirectoryRequest(unittest.TestCase):
    def test_real_request_cursor_and_user_copy(self):
        source = (ROOT / 'crates/libs/ntdll/src/ntdll/file.rs').read_text()
        request = re.search(r'(?ms)^pub unsafe extern "C" fn nt_query_directory_file\(.*?^}', source)[0]
        harness = r'''
#![allow(dead_code,non_camel_case_types,unused_imports)]
extern crate alloc;
use std::sync::{Mutex,atomic::{AtomicBool,AtomicUsize,AtomicI32,Ordering}};
use alloc::vec::Vec;
mod types {
    pub type NTSTATUS=i32;pub type HANDLE=*mut core::ffi::c_void;pub type PVOID=HANDLE;
    #[repr(C)] #[derive(Clone,Copy)] pub struct UnicodeString{pub length:u16,pub maximum_length:u16,pub buffer:*mut u16}
    #[repr(C)] #[derive(Clone,Copy,Debug)] pub struct IoStatusBlock{pub status:i32,pub information:usize}
}
use types::*;
#[path="ROOT/crates/libs/ntdll/src/ntdll/status.rs"] pub mod status;
use status::*;
mod libs {pub mod ntdll {pub use crate::status;}}
#[path="ROOT/crates/fs/src/fs/ntfs/raw_directory_entry.rs"] mod raw;
use raw::RawDirEntry;
mod io {
    #[path="ROOT/crates/ntoskrnl/src/io/directory_search.rs"] pub mod directory_search;
    pub struct FileObject{pub fcb:*mut (),pub request_lock:super::RequestLock,pub directory_search:directory_search::SearchState}
}
struct RequestLock(Mutex<()>);
impl RequestLock{fn lock(&self)->std::sync::MutexGuard<'_,()>{self.0.lock().unwrap()}}
static TARGET:AtomicUsize=AtomicUsize::new(0);
static PINS:AtomicUsize=AtomicUsize::new(0);
static MOUNTED:AtomicBool=AtomicBool::new(true);
static FS_STATUS:AtomicI32=AtomicI32::new(0);
static OUTPUT_FAIL:AtomicBool=AtomicBool::new(false);
static IOSB_FAIL:AtomicBool=AtomicBool::new(false);
static PROBE_FAIL:AtomicBool=AtomicBool::new(false);
static ROWS:Mutex<Vec<RawDirEntry>>=Mutex::new(Vec::new());
mod fs {pub mod ntfs {
    use super::super::*;pub use crate::raw::RawDirEntry;
    pub struct NtfsHandle{pub is_directory:bool,pub mft_record:u64}
    pub fn get_mounted_fs()->Option<&'static ()>{MOUNTED.load(Ordering::SeqCst).then_some(&())}
    pub fn list_raw_directory_checked(_: &(),_:u64)->Result<Vec<RawDirEntry>,i32>{let s=FS_STATUS.load(Ordering::SeqCst);if s!=0{Err(s)}else{Ok(ROWS.lock().unwrap().clone())}}
    pub mod upcase {
        pub fn read_table(_: &())->Result<Vec<u8>,i32>{let mut t=vec![0;131072];for c in 0..65536{let u=if c>=97&&c<=122{c-32}else if c==0xe9{0xc9}else{c};t[c*2..c*2+2].copy_from_slice(&(u as u16).to_le_bytes());}Ok(t)}
        pub fn lookup(t:&[u8],c:u16)->u16{let i=c as usize*2;u16::from_le_bytes([t[i],t[i+1]])}
    }
}}
mod mm {pub mod constants {pub const USER_LIMIT:u64=0x7fffffffffff;} pub mod user_copy {
    use super::super::*;
    pub fn is_user_range(p:u64,n:usize)->bool{p>=4096 && p.checked_add(n as u64).is_some_and(|e|e<0x800000000000)}
    pub fn probe_user_write(p:u64,_:usize)->Result<(),i32>{if p<4096||PROBE_FAIL.load(Ordering::SeqCst){Err(STATUS_ACCESS_VIOLATION)}else{Ok(())}}
    pub fn copy_to_user(p:u64,b:&[u8])->Result<(),i32>{assert!(PINS.load(Ordering::SeqCst)>0);if p<4096||OUTPUT_FAIL.load(Ordering::SeqCst){return Err(STATUS_ACCESS_VIOLATION)}unsafe{core::ptr::copy_nonoverlapping(b.as_ptr(),p as *mut u8,b.len())};Ok(())}
    pub fn copy_from_user(b:&mut[u8],p:u64)->Result<(),i32>{if p<4096{return Err(STATUS_ACCESS_VIOLATION)}unsafe{core::ptr::copy_nonoverlapping(p as *const u8,b.as_mut_ptr(),b.len())};Ok(())}
    pub fn read_user_object<T:Copy>(p:u64)->Result<T,i32>{if p<4096{return Err(STATUS_ACCESS_VIOLATION)}Ok(unsafe{(p as *const T).read_unaligned()})}
    pub fn write_user_object<T:Copy>(p:u64,v:&T)->Result<(),i32>{assert!(PINS.load(Ordering::SeqCst)>0);if IOSB_FAIL.load(Ordering::SeqCst){return Err(STATUS_ACCESS_VIOLATION)}unsafe{(p as *mut T).write_unaligned(*v)};Ok(())}
}}
mod file_api {
    use super::*;
    #[path="ROOT/crates/libs/ntdll/src/ntdll/file/directory_query.rs"] mod directory_query;
    struct Entry{target:u64} struct Ref{entry:Entry}
    impl Ref{fn entry(&self)->&Entry{&self.entry}}
    impl Drop for Ref{fn drop(&mut self){PINS.fetch_sub(1,Ordering::SeqCst);}}
    mod handles{use super::*;pub unsafe fn reference_file_handle_with_access(h:HANDLE,access:u32,_:unsafe fn(u64))->Result<Ref,i32>{assert_eq!(access,1);if h as usize==101{return Err(STATUS_ACCESS_DENIED)}if h as usize!=100{return Err(STATUS_INVALID_HANDLE)}PINS.fetch_add(1,Ordering::SeqCst);Ok(Ref{entry:Entry{target:TARGET.load(Ordering::SeqCst) as u64}})}}
    unsafe fn retire_file(_:u64){} fn file_object_of(p:u64)->*mut io::FileObject{p as *mut _}
    fn size_of_iosb()->usize{core::mem::size_of::<IoStatusBlock>()}
    __PRODUCTION_REQUEST__
}
fn entry(s:&str)->RawDirEntry{let mut e=RawDirEntry::empty();let s:Vec<u16>=s.encode_utf16().collect();e.name[..s.len()].copy_from_slice(&s);e.name_len=s.len() as u16;e.file_attributes=0x20;e}
fn new_file()->Box<io::FileObject>{let h=Box::into_raw(Box::new(fs::ntfs::NtfsHandle{is_directory:true,mft_record:42}));let f=Box::new(io::FileObject{fcb:h.cast(),request_lock:RequestLock(Mutex::new(())),directory_search:io::directory_search::SearchState::new()});TARGET.store((&*f)as *const _ as usize,Ordering::SeqCst);f}
unsafe fn query(h:usize,out:&mut[u8],iosb:&mut IoStatusBlock,pattern:*mut UnicodeString,single:bool,restart:bool)->i32{let s=file_api::nt_query_directory_file(h as HANDLE,core::ptr::null_mut(),core::ptr::null_mut(),core::ptr::null_mut(),iosb,out.as_mut_ptr().cast(),out.len()as u32,12,single as u8,pattern,restart as u8);assert_eq!(PINS.load(Ordering::SeqCst),0);s}
fn text(b:&[u8])->String{let len=u32::from_le_bytes(b[8..12].try_into().unwrap())as usize;String::from_utf16(&b[12..12+len].chunks_exact(2).map(|b|u16::from_le_bytes([b[0],b[1]])).collect::<Vec<_>>()).unwrap()}
fn iosb()->IoStatusBlock{IoStatusBlock{status:123,information:456}}
#[test] fn requests(){unsafe{
    let mut f=new_file();let mut sb=iosb();let mut backing=[0xa5a5a5a5a5a5a5a5u64;16];let mut b=core::slice::from_raw_parts_mut(backing.as_mut_ptr().cast::<u8>(),128);
    *ROWS.lock().unwrap()=vec![entry("a"),entry("longer"),entry("xy")];
    assert_eq!(query(100,&mut b,&mut sb,core::ptr::null_mut(),true,false),0);assert_eq!(text(&b),"a");assert_eq!(sb.information,14);assert_eq!(b[14],0xa5);
    assert_eq!(query(100,&mut b,&mut sb,1 as *mut _,true,false),STATUS_ACCESS_VIOLATION);
    assert_eq!(query(100,&mut b,&mut sb,core::ptr::null_mut(),true,false),0);assert_eq!(text(&b),"longer");
    assert_eq!(query(100,&mut b,&mut sb,core::ptr::null_mut(),true,false),0);assert_eq!(text(&b),"xy");
    assert_eq!(query(100,&mut b,&mut sb,core::ptr::null_mut(),true,false),STATUS_NO_MORE_FILES);assert_eq!(sb.information,0);
    assert_eq!(query(100,&mut b,&mut sb,core::ptr::null_mut(),false,true),0);assert_eq!(sb.information,56);assert_eq!(u32::from_le_bytes(b[..4].try_into().unwrap()),16);assert_eq!(u32::from_le_bytes(b[16..20].try_into().unwrap()),24);assert_eq!(u32::from_le_bytes(b[40..44].try_into().unwrap()),0);
    // An independent open has its own captured filter. Restarts never replace it.
    let mut f2=new_file();let mut filter:Vec<u16>="L*".encode_utf16().collect();let mut pat=UnicodeString{length:4,maximum_length:0,buffer:filter.as_mut_ptr()};
    assert_eq!(query(100,&mut b,&mut sb,&mut pat,true,false),0);assert_eq!(text(&b),"longer");
    filter[0]='a' as u16;
    assert_eq!(query(100,&mut b,&mut sb,&mut pat,true,true),0);assert_eq!(text(&b),"longer");
    assert_eq!(query(100,&mut b,&mut sb,&mut pat,true,false),STATUS_NO_MORE_FILES);
    // First unmatched query differs from exhaustion, using exact NTSTATUS bits.
    let mut f3=new_file();filter[0]='z' as u16;
    assert_eq!(query(100,&mut b,&mut sb,&mut pat,false,false)as u32,0xc000000f);
    assert_eq!(query(100,&mut b,&mut sb,&mut pat,false,false)as u32,0x80000006);
    // First overflow emits fixed header/name prefix without advancing cursor.
    let mut f4=new_file();*ROWS.lock().unwrap()=vec![entry("longer")];b.fill(0xa5);
    assert_eq!(query(100,&mut b[..17],&mut sb,core::ptr::null_mut(),false,false),STATUS_BUFFER_OVERFLOW);assert_eq!(sb.information,17);assert_eq!(b[17],0xa5);assert_eq!(f4.directory_search.position(),0);
    b.fill(0xa5);assert_eq!(query(100,&mut b[..17],&mut sb,core::ptr::null_mut(),false,false),0);assert_eq!(sb.information,0);assert!(b.iter().all(|&x|x==0xa5));
    assert_eq!(query(100,&mut b,&mut sb,core::ptr::null_mut(),false,false),0);assert_eq!(text(&b),"longer");
    // Failed copyout (including IOSB after data) retains pending source entry.
    let mut f5=new_file();OUTPUT_FAIL.store(true,Ordering::SeqCst);
    assert_eq!(query(100,&mut b,&mut sb,core::ptr::null_mut(),false,false),STATUS_ACCESS_VIOLATION);assert_eq!(f5.directory_search.position(),0);
    OUTPUT_FAIL.store(false,Ordering::SeqCst);IOSB_FAIL.store(true,Ordering::SeqCst);
    assert_eq!(query(100,&mut b,&mut sb,core::ptr::null_mut(),false,false),STATUS_ACCESS_VIOLATION);assert_eq!(f5.directory_search.position(),0);
    IOSB_FAIL.store(false,Ordering::SeqCst);
    assert_eq!(query(100,&mut b,&mut sb,core::ptr::null_mut(),false,false),0);assert_eq!(text(&b),"longer");
    // Production adapter has no 64-record limit; query emits every supplied row.
    let mut f6=new_file();*ROWS.lock().unwrap()=(0..91).map(|i|entry(&format!("item{i:03}"))).collect();let mut big=vec![0xa5;4096];
    assert_eq!(query(100,&mut big,&mut sb,core::ptr::null_mut(),false,false),0);assert_eq!(f6.directory_search.position(),91);let mut count=1;let mut at=0;loop{let next=u32::from_le_bytes(big[at..at+4].try_into().unwrap())as usize;if next==0{break}at+=next;count+=1;}assert_eq!(count,91);
    // Non-ASCII literals use a volume-supplied table on both expression/name.
    let mut f7=new_file();*ROWS.lock().unwrap()=vec![entry("é.txt")];let mut unicode:Vec<u16>="É.TXT".encode_utf16().collect();pat=UnicodeString{length:10,maximum_length:0,buffer:unicode.as_mut_ptr()};
    assert_eq!(query(100,&mut b,&mut sb,&mut pat,true,false),0);assert_eq!(text(&b),"é.txt");
    // Original x64 front-end order: IOSB, class/minimum, output alignment,
    // capture on every request, then file handle lookup. Failed capture cannot
    // consume another entry. Empty names mean no filter; MaximumLength is ignored.
    assert_eq!(query(100,&mut b[..15],&mut sb,1 as *mut _,false,false),STATUS_INFO_LENGTH_MISMATCH);
    assert_eq!(query(0,&mut b[1..],&mut sb,core::ptr::null_mut(),false,false),STATUS_DATATYPE_MISALIGNMENT);
    let mut bad=UnicodeString{length:3,maximum_length:0,buffer:1 as *mut _};
    assert_eq!(query(0,&mut b,&mut sb,&mut bad,false,false),STATUS_INVALID_PARAMETER);
    bad.length=514;bad.buffer=unicode.as_mut_ptr();
    assert_eq!(query(0,&mut b,&mut sb,&mut bad,false,false),STATUS_INVALID_PARAMETER);
    bad.buffer=1 as *mut _;assert_eq!(query(0,&mut b,&mut sb,&mut bad,false,false),STATUS_INVALID_PARAMETER);
    bad.buffer=u64::MAX as *mut _;
    assert_eq!(query(0,&mut b,&mut sb,&mut bad,false,false),STATUS_ACCESS_VIOLATION);
    bad.length=2;bad.buffer=1 as *mut _;
    assert_eq!(query(0,&mut b,&mut sb,&mut bad,false,false),STATUS_ACCESS_VIOLATION);
    let mut empty_file=new_file();bad.length=0;
    assert_eq!(query(100,&mut b,&mut sb,&mut bad,false,false),0);assert_eq!(text(&b),"é.txt");
    for (class,minimum,alignment) in [(1,72,8),(2,72,8),(3,96,8),(12,16,4),(37,112,8),(38,88,8)]{
        assert_eq!(file_api::nt_query_directory_file(0 as HANDLE,core::ptr::null_mut(),core::ptr::null_mut(),core::ptr::null_mut(),&mut sb,1 as PVOID,minimum-1,class,0,1 as *mut _,0),STATUS_INFO_LENGTH_MISMATCH);
        assert_eq!(file_api::nt_query_directory_file(0 as HANDLE,core::ptr::null_mut(),core::ptr::null_mut(),core::ptr::null_mut(),&mut sb,(b.as_mut_ptr()as usize+1)as PVOID,minimum,class,0,core::ptr::null_mut(),0),STATUS_DATATYPE_MISALIGNMENT);
        assert_eq!(file_api::nt_query_directory_file(0 as HANDLE,core::ptr::null_mut(),core::ptr::null_mut(),core::ptr::null_mut(),&mut sb,b.as_mut_ptr().cast(),minimum,class,0,core::ptr::null_mut(),0),STATUS_INVALID_HANDLE);
        assert_eq!(b.as_ptr()as usize % alignment,0);
    }
    TARGET.store((&*f7)as *const _ as usize,Ordering::SeqCst);
    // Access, handle type, probes, mount and filesystem failures preserve output.
    for (handle,mounted,fs_status,probe,wanted) in [(101,true,0,false,STATUS_ACCESS_DENIED),(0,true,0,false,STATUS_INVALID_HANDLE),(100,false,0,false,STATUS_DEVICE_NOT_READY),(100,true,STATUS_UNSUCCESSFUL,false,STATUS_UNSUCCESSFUL),(100,true,0,true,STATUS_ACCESS_VIOLATION)]{
        MOUNTED.store(mounted,Ordering::SeqCst);FS_STATUS.store(fs_status,Ordering::SeqCst);PROBE_FAIL.store(probe,Ordering::SeqCst);b.fill(0xa5);sb=iosb();assert_eq!(query(handle,&mut b,&mut sb,core::ptr::null_mut(),false,false),wanted);assert!(b.iter().all(|&x|x==0xa5));assert_eq!(sb.information,456);
    }
    PROBE_FAIL.store(false,Ordering::SeqCst);FS_STATUS.store(0,Ordering::SeqCst);MOUNTED.store(true,Ordering::SeqCst);
    (*(f7.fcb as *mut fs::ntfs::NtfsHandle)).is_directory=false;
    assert_eq!(query(100,&mut b,&mut sb,core::ptr::null_mut(),false,false),STATUS_NOT_A_DIRECTORY);
    f7.fcb=core::ptr::null_mut();assert_eq!(query(100,&mut b,&mut sb,core::ptr::null_mut(),false,false),STATUS_INVALID_DEVICE_REQUEST);
}}
'''.replace('ROOT', str(ROOT)).replace('__PRODUCTION_REQUEST__', request)
        with tempfile.TemporaryDirectory(prefix='nt61-directory-request-') as d:
            src=Path(d)/'request.rs'; binary=Path(d)/'request'
            src.write_text(harness)
            built=subprocess.run(['rustc','--edition=2021','--test',str(src),'-o',str(binary)],capture_output=True,text=True)
            self.assertEqual(built.returncode,0,built.stderr)
            ran=subprocess.run([str(binary),'--test-threads=1'],capture_output=True,text=True,timeout=10)
            self.assertEqual(ran.returncode,0,ran.stdout+ran.stderr)


if __name__ == '__main__':
    unittest.main()
