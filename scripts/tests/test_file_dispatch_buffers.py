"""Execute the production filesystem dispatchers with kernel/user buffer modes.

Only the filesystem, page probes and completion are replaced. Host allocations
are numerically inside the user range, like the low kernel heap on ARM64.
"""
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class FileDispatchBuffers(unittest.TestCase):
    def test_request_mode_controls_capture(self):
        source = (ROOT / 'crates/ntoskrnl/src/io/mod.rs').read_text()
        functions = '\n'.join(re.search(
            r'(?ms)^unsafe extern "C" fn ' + name + r'\(.*?^}', source)[0]
            for name in ('fs_read_dispatch', 'fs_write_dispatch'))
        harness = r'''
#![allow(dead_code,unused_unsafe)]
extern crate alloc;
use core::ptr::null_mut;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool,AtomicI32,AtomicUsize,Ordering};
const STATUS_SUCCESS:i32=0;
const STATUS_INVALID_PARAMETER:i32=0xc000000du32 as i32;
const STATUS_ACCESS_VIOLATION:i32=0xc0000005u32 as i32;
const STATUS_NO_MEMORY:i32=0xc0000017u32 as i32;
const STATUS_END_OF_FILE:i32=0xc0000011u32 as i32;
const STATUS_DEVICE_NOT_READY:i32=0xc00000a3u32 as i32;
struct Lock<T>(Mutex<T>);
unsafe impl<T> Sync for Lock<T>{}
impl<T> Lock<T>{const fn new(v:T)->Self{Self(Mutex::new(v))} fn lock(&self)->std::sync::MutexGuard<'_,T>{self.0.lock().unwrap()}}
struct DeviceObject;
struct FileObject{fcb:*mut (),current_byte_offset:u64}
#[derive(Clone,Copy)] struct ReadWriteParameters{byte_offset:u64,byte_count:u32}
struct Parameters{read_write:ReadWriteParameters}
struct Stack{file_object:*mut FileObject,parameters:Parameters}
struct Iosb{status:u32,information:usize}
struct Irp{current_stack:*mut Stack,user_buffer:*mut (),requestor_mode:u8,io_status:Iosb,completed:bool}
static OPEN_FILE_OBJECTS:Lock<Vec<*mut FileObject>>=Lock::new(Vec::new());
#[derive(Default)] struct Stats{bytes_read:u64,reads:u64,bytes_written:u64,writes:u64}
static IO_STATS:Lock<Stats>=Lock::new(Stats{bytes_read:0,reads:0,bytes_written:0,writes:0});
unsafe fn io_complete_request(irp:*mut Irp,_:u8){(*irp).completed=true;}
static ALLOW_USER:AtomicBool=AtomicBool::new(false);
static PROBES:AtomicUsize=AtomicUsize::new(0);
static TRANSFERS:AtomicUsize=AtomicUsize::new(0);
static FS_STATUS:AtomicI32=AtomicI32::new(0);
static COPY_FAIL:AtomicBool=AtomicBool::new(false);
static MOUNTED:AtomicBool=AtomicBool::new(true);
static ALLOCATIONS:AtomicUsize=AtomicUsize::new(0);
mod mm{pub mod user_copy{
    use super::super::*;
    pub fn is_user_range(_:u64,_:usize)->bool{true}
    fn probe()->Result<(),i32>{PROBES.fetch_add(1,Ordering::SeqCst);if ALLOW_USER.load(Ordering::SeqCst){Ok(())}else{Err(STATUS_ACCESS_VIOLATION)}}
    pub fn probe_user_write(_:u64,_:usize)->Result<(),i32>{probe()}
    pub fn probe_user_read(_:u64,_:usize)->Result<(),i32>{probe()}
    pub fn copy_to_user(dst:u64,src:&[u8])->Result<(),i32>{if COPY_FAIL.load(Ordering::SeqCst){return Err(STATUS_ACCESS_VIOLATION)}unsafe{core::ptr::copy_nonoverlapping(src.as_ptr(),dst as *mut u8,src.len())};Ok(())}
    pub fn copy_from_user(dst:&mut[u8],src:u64)->Result<(),i32>{if COPY_FAIL.load(Ordering::SeqCst){return Err(STATUS_ACCESS_VIOLATION)}unsafe{core::ptr::copy_nonoverlapping(src as *const u8,dst.as_mut_ptr(),dst.len())};Ok(())}
}}
mod pool{
    pub enum PoolType{NonPaged}
    pub fn allocate(_:PoolType,len:usize)->*mut u8{assert_eq!(len,8);super::ALLOCATIONS.fetch_add(1,super::Ordering::SeqCst);Box::into_raw(Box::new([0u8;8])) as *mut u8}
    pub fn free(ptr: *mut u8){super::ALLOCATIONS.fetch_sub(1,super::Ordering::SeqCst);unsafe{drop(Box::from_raw(ptr as *mut [u8;8]))}}
}
mod fs{
    pub mod ntfs{
        use super::super::*;
        pub struct NtfsHandle{pub current_position:u64}
        pub fn get_mounted_fs()->Option<&'static mut ()>{MOUNTED.load(Ordering::SeqCst).then(||Box::leak(Box::new(())))}
        pub fn read_file(_: &mut (),h:&mut NtfsHandle,b:&mut[u8])->Result<usize,i32>{TRANSFERS.fetch_add(1,Ordering::SeqCst);let status=FS_STATUS.load(Ordering::SeqCst);if status!=0{return Err(status)}b.fill(0x5a);h.current_position+=b.len() as u64;Ok(b.len())}
        pub fn write_file(_: &mut (),h:&mut NtfsHandle,b:&[u8])->Result<usize,i32>{TRANSFERS.fetch_add(1,Ordering::SeqCst);let status=FS_STATUS.load(Ordering::SeqCst);if status!=0{return Err(status)}assert!(b.iter().all(|&x|x==0x5a));h.current_position+=b.len() as u64;Ok(b.len())}
    }
    pub mod vfs{
        use super::super::*;
        pub struct ReadResult{pub status:u32,pub bytes_read:usize}
        pub struct WriteResult{pub status:u32,pub bytes_written:usize}
        pub fn read_file_sectors_into(_:usize,b:&mut[u8],_:u64)->ReadResult{TRANSFERS.fetch_add(1,Ordering::SeqCst);let status=FS_STATUS.load(Ordering::SeqCst) as u32;if status==0{b.fill(0x5a)}ReadResult{status,bytes_read:if status==0{b.len()}else{0}}}
        pub fn write_file_sectors_from(_:usize,b:&[u8],_:u64)->WriteResult{TRANSFERS.fetch_add(1,Ordering::SeqCst);let status=FS_STATUS.load(Ordering::SeqCst) as u32;assert!(b.iter().all(|&x|x==0x5a));WriteResult{status,bytes_written:if status==0{b.len()}else{0}}}
    }
}
FUNCTIONS
#[test] fn captured_kernel_buffers_and_uncaptured_user_buffers(){unsafe{
    for fcb_backed in [true,false]{for write in [false,true]{for mode in [0,1]{for accessible in [false,true]{
        ALLOW_USER.store(accessible,Ordering::SeqCst);PROBES.store(0,Ordering::SeqCst);TRANSFERS.store(0,Ordering::SeqCst);
        let mut fcb=fs::ntfs::NtfsHandle{current_position:0};
        let mut file=FileObject{fcb:if fcb_backed{&mut fcb as *mut _ as *mut ()}else{null_mut()},current_byte_offset:0};
        let mut stack=Stack{file_object:&mut file,parameters:Parameters{read_write:ReadWriteParameters{byte_offset:0,byte_count:8}}};
        let mut buffer=[0x5au8;8];
        let mut irp=Irp{current_stack:&mut stack,user_buffer:buffer.as_mut_ptr() as *mut (),requestor_mode:mode,io_status:Iosb{status:0xdead,information:0xdead},completed:false};
        let result=if write{fs_write_dispatch(null_mut(),&mut irp)}else{fs_read_dispatch(null_mut(),&mut irp)};
        let succeeds=mode==0||accessible;
        assert_eq!(result,if succeeds{0}else{STATUS_ACCESS_VIOLATION},"FCB={fcb_backed} write={write} mode={mode} accessible={accessible}");
        assert!(irp.completed);assert_eq!(irp.io_status.status,result as u32);
        assert_eq!(irp.io_status.information,if succeeds{8}else{0});
        assert_eq!(TRANSFERS.load(Ordering::SeqCst),usize::from(succeeds));
        assert_eq!(PROBES.load(Ordering::SeqCst),usize::from(mode==1));
        assert_eq!(ALLOCATIONS.load(Ordering::SeqCst),0);
    }}}}
    // A probe may succeed and a later capture/copyout still fault. Exercise
    // both actual dispatchers and both backends, including low kernel VAs.
    for fcb_backed in [true,false]{for write in [false,true]{for mode in [0,1]{
      for (fs_status,copy_fail,mounted) in [(0,true,true),(0xc0000185u32 as i32,false,true),(0,false,false)]{
        ALLOW_USER.store(true,Ordering::SeqCst);FS_STATUS.store(fs_status,Ordering::SeqCst);
        COPY_FAIL.store(copy_fail,Ordering::SeqCst);MOUNTED.store(mounted,Ordering::SeqCst);TRANSFERS.store(0,Ordering::SeqCst);
        let mut fcb=fs::ntfs::NtfsHandle{current_position:13};
        let mut file=FileObject{fcb:if fcb_backed{&mut fcb as *mut _ as *mut ()}else{null_mut()},current_byte_offset:13};
        let mut stack=Stack{file_object:&mut file,parameters:Parameters{read_write:ReadWriteParameters{byte_offset:0,byte_count:8}}};
        let mut buffer=[if write{0x5au8}else{0xa5u8};8];
        let mut irp=Irp{current_stack:&mut stack,user_buffer:buffer.as_mut_ptr() as *mut (),requestor_mode:mode,io_status:Iosb{status:0xdead,information:0xdead},completed:false};
        let result=if write{fs_write_dispatch(null_mut(),&mut irp)}else{fs_read_dispatch(null_mut(),&mut irp)};
        let expected=if mode==1&&copy_fail{STATUS_ACCESS_VIOLATION}else if fcb_backed&&!mounted{STATUS_DEVICE_NOT_READY}else{fs_status};
        assert_eq!(result,expected,"FCB={fcb_backed} write={write} mode={mode} fs={fs_status:x} copy_fail={copy_fail} mounted={mounted}");
        assert!(irp.completed);assert_eq!(irp.io_status.status,result as u32);
        assert_eq!(irp.io_status.information,if expected==0{8}else{0});
        assert_eq!(file.current_byte_offset,if expected==0{21}else{13});
        if mode==1&&copy_fail&&write{assert_eq!(TRANSFERS.load(Ordering::SeqCst),0)}
        if !write&&expected!=0{assert_eq!(buffer,[0xa5;8])}
        assert_eq!(ALLOCATIONS.load(Ordering::SeqCst),0);
      }
    }}}
}}
'''.replace('FUNCTIONS', functions)
        with tempfile.TemporaryDirectory(prefix='nt61-file-dispatch-') as directory:
            src = pathlib.Path(directory) / 'dispatch.rs'
            binary = pathlib.Path(directory) / 'dispatch'
            src.write_text(harness)
            built = subprocess.run(['rustc', '--edition=2021', '--test', str(src), '-o', str(binary)], capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stderr)
            ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=5)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)


if __name__ == '__main__':
    unittest.main()
