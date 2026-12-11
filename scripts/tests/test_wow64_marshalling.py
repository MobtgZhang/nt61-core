"""Exercise the shipping WOW64 converters with checked user-copy test memory."""
import pathlib
import subprocess
import tempfile
import unittest
ROOT = pathlib.Path(__file__).resolve().parents[2]

class Wow64Marshalling(unittest.TestCase):
    def test_user_structures_are_copied_and_narrowing_is_checked(self):
        source = (ROOT / 'crates/subsystems/wow64/src/wow64/syscall.rs').read_text()
        converters = source[source.index('/// Convert a 32-bit handle'):source.index('// Context Conversion')]
        harness = r'''
#![allow(dead_code, non_camel_case_types)]
type HANDLE32=u32; type ULONG32=u32;
const WOW64_USER_SPACE_START:u32=0x10000;
const WOW64_MAX_USER_ADDRESS:u32=0x7ffeffff;
struct ClientId32 {unique_process:u32,unique_thread:u32}
struct UnicodeString32 {length:u16,maximum_length:u16,buffer:u32}
mod mm { pub mod user_copy {
 use std::sync::Mutex;
 pub static MEMORY:Mutex<[u8;4096]>=Mutex::new([0xa5;4096]);
 pub fn read_user_object<T:Copy>(va:u64)->Result<T,i32>{
  let start=va.checked_sub(0x10000).ok_or(-1i32)? as usize;
  let memory=MEMORY.lock().unwrap();
  let bytes=memory.get(start..start.checked_add(std::mem::size_of::<T>()).ok_or(-1i32)?).ok_or(-1i32)?;
  let mut result=std::mem::MaybeUninit::<T>::uninit();
  unsafe{std::ptr::copy_nonoverlapping(bytes.as_ptr(),result.as_mut_ptr() as *mut u8,bytes.len());Ok(result.assume_init())}
 }
 pub fn write_user_object<T:Copy>(va:u64,value:&T)->Result<(),i32>{
  let start=va.checked_sub(0x10000).ok_or(-1i32)? as usize;
  let mut memory=MEMORY.lock().unwrap();
  let bytes=memory.get_mut(start..start.checked_add(std::mem::size_of::<T>()).ok_or(-1i32)?).ok_or(-1i32)?;
  unsafe{std::ptr::copy_nonoverlapping(value as *const T as *const u8,bytes.as_mut_ptr(),bytes.len())};Ok(())
 }
}}
CONVERTERS
#[test] fn captures_actual_object_attributes_and_writes_actual_mbi(){
 use mm::user_copy::*;
 assert!(convert_object_attributes_32_to_64(0x12ff00).is_none());
 write_user_object(0x10000,&[24u32,0xffffffff,0x12345678,0x40,0x12340000,0x23450000]).unwrap();
 let oa=convert_object_attributes_32_to_64(0x10000).unwrap();
 assert_eq!(oa.length,48);assert_eq!(oa.root_directory,u64::MAX);
 assert_eq!(oa.object_name,0x12345678);assert_eq!(oa.attributes,0x40);
 assert_eq!(oa.security_descriptor,0x12340000);assert_eq!(oa.security_quality_of_service,0x23450000);
 write_user_object(0x10000,&[48u32;6]).unwrap();assert!(convert_object_attributes_32_to_64(0x10000).is_none());
 let mut mbi=MemoryBasicInformation64{base_address:0x400000,allocation_base:0x400000,
  allocation_protect:4,_padding1:0,region_size:0x10000,state:0x1000,protect:2,type_:0x1000000,_padding2:0};
 assert!(!convert_memory_basic_info_64_to_32(&mbi,0x12ff00));
 assert!(convert_memory_basic_info_64_to_32(&mbi,0x10100));
 assert_eq!(read_user_object::<[u32;8]>(0x10100).unwrap(),[0x400000,0x400000,4,0x10000,0x1000,2,0x1000000,0xa5a5a5a5]);
 mbi.region_size=0x100000000;assert!(!convert_memory_basic_info_64_to_32(&mbi,0x10100));
 assert_eq!(read_user_object::<[u32;8]>(0x10100).unwrap()[3],0x10000);
}
'''.replace('CONVERTERS', converters)
        with tempfile.TemporaryDirectory(prefix='nt61-wow64-') as directory:
            path = pathlib.Path(directory) / 'test.rs'
            path.write_text(harness)
            binary = path.with_suffix('')
            build = subprocess.run(['rustc','--edition=2021','--test',str(path),'-o',str(binary)],capture_output=True,text=True)
            self.assertEqual(build.returncode,0,build.stderr)
            result = subprocess.run([str(binary)],capture_output=True,text=True,timeout=10)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)

if __name__ == '__main__': unittest.main()
