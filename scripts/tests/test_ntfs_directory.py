"""Exercise the kernel directory enumerator, including non-resident INDX pages."""
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]

class NtfsDirectoryChecks(unittest.TestCase):
    def test_large_directory_and_index_validation(self):
        source = (ROOT / 'crates/fs/src/fs/ntfs/mod.rs').read_text()
        names = ['list_directory', 'parse_index_root', 'parse_index_entry',
                 'index_vcn_to_lcn', 'read_index_bytes', 'parse_index_allocation_runs',
                 'indx_entry_region', 'read_index_bitmap', 'parse_run_list', 'apply_fixup',
                 'parse_attribute', 'find_attribute_in_record', 'build_file_name_value',
                 'build_index_entry', 'build_index_root', 'named_index_attribute', 'append_resident_attribute']
        # New helpers are extracted too so this harness executes production code.
        names += [n for n in ['collect_directory_entries', 'list_directory_checked', 'list_raw_directory_checked']
                  if re.search(r'(?m)^(?:pub )?fn '+n+r'\(', source)]
        functions = '\n'.join(re.search(r'(?ms)^(?:pub )?fn '+n+r'\(.*?^}',source)[0] for n in names)
        entry = re.search(r'(?ms)^pub struct DirectoryEntry \{.*?^}',source)[0]
        impl = re.search(r'(?ms)^impl DirectoryEntry \{.*?^}',source)[0]
        harness = r'''
#![allow(dead_code)]
extern crate alloc;
use alloc::vec::Vec;
use std::sync::Mutex;
#[path="RAW_ENTRY_PATH"] mod raw_directory_entry;
use raw_directory_entry::RawDirEntry;
#[macro_export] macro_rules! boot_println { ($($arg:tt)*)=>{}; }
type NTSTATUS=u32;
const STATUS_UNSUCCESSFUL:u32=0xc0000001;
static DISK:Mutex<Vec<u8>>=Mutex::new(Vec::new());
static MFT:Mutex<Vec<u8>>=Mutex::new(Vec::new());
struct NtfsData {cluster_size:u32,hidden_sectors:u64,index_record_size:u32}
struct NtfsFileSystem {ntfs_data:NtfsData}
struct MftRecordHeader;
impl MftRecordHeader {const IS_DIRECTORY:u16=2;}
struct AttributeHeader;
impl AttributeHeader {const TYPE_INDEX_ROOT:u32=0x90;const TYPE_INDEX_ALLOCATION:u32=0xa0;const TYPE_BITMAP:u32=0xb0;}
#[derive(Clone,Debug)] ENTRY
IMPL
fn fs()->NtfsFileSystem {NtfsFileSystem{ntfs_data:NtfsData{cluster_size:4096,hidden_sectors:0,index_record_size:4096}}}
fn read_mft_record(_: &NtfsData,_:u64)->Option<Vec<u8>> {Some(MFT.lock().unwrap().clone())}
fn read_mounted_sector(_: &NtfsData,lba:u64,out:&mut[u8])->bool {
    let d=DISK.lock().unwrap();let at=lba as usize*512;
    if at+512>d.len(){return false;}out.copy_from_slice(&d[at..at+512]);true
}
FUNCTIONS
fn entry(i:u64,name:String)->DirectoryEntry {
    DirectoryEntry{record_number:i,parent_record:42,name:name.encode_utf16().collect(),is_directory:false,file_size:i*100,creation_time:0,modification_time:0,change_time:0,access_time:0,allocated_size:i*128,file_attributes:0x20}
}
fn page(entries:&[DirectoryEntry])->Vec<u8> {
    let root=build_index_root(entries);let values=&root[32+32..];
    let mut p=vec![0;4096];p[..4].copy_from_slice(b"INDX");
    p[4..6].copy_from_slice(&40u16.to_le_bytes());p[6..8].copy_from_slice(&9u16.to_le_bytes());
    p[24..28].copy_from_slice(&40u32.to_le_bytes());p[28..32].copy_from_slice(&((40+values.len())as u32).to_le_bytes());
    p[64..64+values.len()].copy_from_slice(values);
    p[40..42].copy_from_slice(&0xabcdu16.to_le_bytes());
    for i in 0..8 {let end=(i+1)*512-2;let tail=[p[end],p[end+1]];p[42+i*2..44+i*2].copy_from_slice(&tail);p[end..end+2].copy_from_slice(&0xabcdu16.to_le_bytes());}p
}
fn setup() {
    let mut m=vec![0;64];m[20..22].copy_from_slice(&64u16.to_le_bytes());m[22]=3;
    let root=build_index_root(&[entry(32,"root.dll".into())]);m.extend_from_slice(&root);
    let mut a=vec![0;72];a[..4].copy_from_slice(&0xa0u32.to_le_bytes());a[4..8].copy_from_slice(&72u32.to_le_bytes());a[8]=1;a[32]=64;
    a[40..48].copy_from_slice(&(4*4096u64).to_le_bytes());
    // Four records split across two runs (LCN 2..4 and LCN 8).
    a[64..71].copy_from_slice(&[0x11,3,2,0x11,1,6,0]);m.extend_from_slice(&a);
    append_resident_attribute(&mut m,0xb0,&[0b1011],3);m.extend_from_slice(&[255;8]);m.resize(4096,0);
    *MFT.lock().unwrap()=m;
    let mut d=vec![0;9*4096];
    for (page_no,lcn) in [(0,2),(1,3),(2,4),(3,8)] {
        let mut entries:Vec<_>=(0..30).map(|j|{let i=page_no*30+j;entry(100+i,format!("file{i:03}.dll"))}).collect();
        if page_no==3 {entries[29]=entry(219,"长".repeat(150));}
        let p=page(&entries);d[lcn*4096..(lcn+1)*4096].copy_from_slice(&p);
    }
    *DISK.lock().unwrap()=d;
}
#[test] fn system32_large_directory_is_not_empty_or_truncated() {
    setup();let items=list_directory(&fs(),42);
    assert_eq!(items.len(),91,"root plus 3 live INDX pages, including fragmented run");
    assert!(items.iter().any(|e|String::from_utf16_lossy(&e.name)=="file000.dll"));
    assert!(!items.iter().any(|e|String::from_utf16_lossy(&e.name)=="file060.dll"),"skip bitmap-free stale page");
    assert_eq!(items.iter().find(|e|e.record_number==219).unwrap().name.len(),150);
    assert_eq!(items.iter().find(|e|e.record_number==101).unwrap().file_size,10100);
    let raw=list_raw_directory_checked(&fs(),42).unwrap();
    assert_eq!(raw.len(),91,"checked native adapter must not truncate at 64");
    let raw_file=raw.iter().find(|e|e.mft_ref==101).unwrap();
    assert_eq!(raw_file.size,10100);assert_eq!(raw_file.alloc_size,101*128);
    assert_eq!(raw_file.file_attributes,0x20);
    let mut bad=build_index_entry(100,42,&[65],false,false);bad[8..10].copy_from_slice(&16u16.to_le_bytes());
    assert!(parse_index_entry(&bad,0).is_none(),"key must not extend beyond its own entry");
}
#[test] fn index_rebuild_and_native_adapter_preserve_all_cached_metadata() {
    let mut original=entry(32,"data.bin".into());
    original.creation_time=0x1122334455667788;original.modification_time=0x8877665544332211;
    original.access_time=0xfedcba9876543210;original.change_time=0x1020304050607080;
    original.allocated_size=0x8000;original.file_size=12345;original.file_attributes=0x2823;
    let attribute=build_index_root(&[original.clone()]);
    let (parsed,_)=parse_index_entry(&attribute,32+32).unwrap();
    assert_eq!(parsed.creation_time,original.creation_time);assert_eq!(parsed.modification_time,original.modification_time);
    assert_eq!(parsed.access_time,original.access_time);assert_eq!(parsed.change_time,original.change_time);
    assert_eq!(parsed.allocated_size,0x8000);assert_eq!(parsed.file_size,12345);assert_eq!(parsed.file_attributes,0x2823);
    let mut m=vec![0;64];m[20..22].copy_from_slice(&64u16.to_le_bytes());m[22]=3;
    m.extend_from_slice(&attribute);m.extend_from_slice(&[255;8]);m.resize(4096,0);*MFT.lock().unwrap()=m;
    let raw=list_raw_directory_checked(&fs(),42).unwrap();assert_eq!(raw.len(),1);
    assert_eq!(raw[0].creation_time,original.creation_time as i64);assert_eq!(raw[0].last_write_time,original.modification_time as i64);
    assert_eq!(raw[0].last_access_time,original.access_time as i64);assert_eq!(raw[0].change_time,original.change_time as i64);
    assert_eq!(raw[0].alloc_size,0x8000);assert_eq!(raw[0].file_attributes,0x2823);
    *MFT.lock().unwrap()=Vec::new();
    assert!(matches!(list_raw_directory_checked(&fs(),42),Err(STATUS_UNSUCCESSFUL)));
}
'''.replace('RAW_ENTRY_PATH',str(ROOT / 'crates/fs/src/fs/ntfs/raw_directory_entry.rs')).replace('ENTRY',entry).replace('IMPL',impl).replace('FUNCTIONS',functions)
        with tempfile.TemporaryDirectory(prefix='nt61-directory-') as directory:
            src=pathlib.Path(directory)/'directory.rs';binary=pathlib.Path(directory)/'directory'
            src.write_text(harness)
            built=subprocess.run(['rustc','--edition=2021','--test',str(src),'-o',str(binary)],capture_output=True,text=True)
            self.assertEqual(built.returncode,0,built.stderr)
            ran=subprocess.run([str(binary),'--test-threads=1'],capture_output=True,text=True,timeout=5)
            self.assertEqual(ran.returncode,0,ran.stdout+ran.stderr)
