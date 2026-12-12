"""Run production NTFS directory mutations against a private image snapshot.

Only mounted sector I/O, MFT buffer allocation, and security provisioning are
host adapters. Source functions perform actual index construction and updates.
The original image is never written.
"""
import pathlib
import os
import re
import subprocess
import tempfile
import unittest
ROOT=pathlib.Path(__file__).resolve().parents[2]

class NtfsMutationChecks(unittest.TestCase):
    def test_real_image_directory_mutations(self):
        stage = pathlib.Path(os.environ.get('NT61_NTFS_STAGE', ROOT/'build/x86_64/ntfs'))
        image=stage/'images/disk.img'
        if not image.exists():self.skipTest('build the x86_64 NTFS image first')
        source=(ROOT/'crates/fs/src/fs/ntfs/mod.rs').read_text()
        names=['list_directory','list_directory_checked','directory_name','directory_entries_checked','collect_directory_entries','parse_index_entry',
               'index_vcn_to_lcn','read_index_bytes','parse_index_allocation_runs','indx_entry_region','read_index_bitmap',
               'parse_run_list','encode_run_list','apply_fixup','prepare_fixup_for_write','parse_attribute','find_attribute_in_record',
               'build_file_name_value','build_index_entry','build_index_root','append_resident_attribute','utf16_ascii_upper',
               'allocate_cluster_ntfs','cluster_to_sector','parse_mft_layout','mft_record_sectors',
               'mft_bitmap_byte','set_mft_record_bit','write_mft_metadata','extend_mft','allocate_mft_record',
               'read_mft_slot','next_mft_sequence','delete_entry','release_ntfs_runs','named_index_attribute',
               'index_node_entry','index_end','persist_directory_entries','replace_directory_index',
               'rename','renamed_file_record','delete_file','delete_directory',
               'ntfs_path_components','parent_and_leaf','directory_record_for_components','create_directory_in_parent',
               'create_directory','create_file_in_parent','create_file','insert_directory_entry',
               'set_file_times','set_file_basic_information','file_basic_information','basic_information_from_record','file_attribute_offset',
               'replace_file_contents','replace_file_contents_with','replace_data_stream','publish_data_stream','resize_file',
               'read_file','read_cluster','read_file_via_runlist',
               'build_nonresident_data_attribute','rebuild_record_replacing_data','find_file_in_directory','search_index_entries','find_in_index_allocation','write_mft_record','verify_record',
               'write_file','write_file_resident','write_file_with_runs','persist_nonresident_file_size','extend_file','vcn_to_lcn',
               'query_space_bytes','count_free_clusters_checked','validate_creation_name',
               'default_creation_security','publish_file_record']
        functions='\n'.join(re.search(r'(?ms)^(?:pub(?:\(super\))? )?fn '+n+r'\(.*?^}',source)[0]
                            .replace('pub(super) fn ', 'fn ', 1) for n in names)
        structs='\n'.join(re.search(r'(?ms)^pub struct '+n+r' \{.*?^}',source)[0]+'\n'+re.search(r'(?ms)^impl '+n+r' \{.*?^}',source)[0]
                          for n in ['DirectoryEntry','MftRecordHeader','AttributeHeader','NtfsHandle'])
        structs += '\n' + re.search(r'(?ms)^enum MftBitmapByte \{.*?^}', source)[0]
        harness=r'''
#![allow(dead_code,unused_variables)]
extern crate alloc;
extern crate self as nt61_boot_types;
#[path = "MFT_LAYOUT"] mod ntfs;
#[path = "STANDARD_SECURITY"] mod standard_security;
use alloc::{vec,vec::Vec};
use std::sync::Mutex;
use ntfs::MftStream;
struct Lock<T>(Mutex<T>);
impl<T> Lock<T> { fn lock(&self) -> std::sync::MutexGuard<'_, T> { self.0.lock().unwrap() } }
#[macro_export]macro_rules! boot_println{($($a:tt)*)=>{};}
#[macro_export]macro_rules! boot_debug_println{($($a:tt)*)=>{};}
type NTSTATUS=u32;const STATUS_UNSUCCESSFUL:u32=0xc0000001;
const STATUS_MEDIA_WRITE_PROTECTED:u32=0xc00000a2;
const STANDARD_INFORMATION_VALUE_SIZE:usize=72;const SECTOR_SIZE:usize=512;const FIXUP_ENTRY_SIZE:usize=2;const NEXT_ATTRIBUTE_ID_AFTER_CREATE:u16=4;
static DISK:Mutex<Vec<u8>>=Mutex::new(Vec::new());
static FAIL_WRITE: Mutex<Option<u64>> = Mutex::new(None);
mod hal{pub mod serial{pub fn write_string(_: &str){}}}
// The boot system volume is a mounted RAM snapshot; legacy sector I/O must
// fail so bypasses of the mounted writer cannot hide behind the host adapter.
fn write_sector(_: *mut (),_:u64,_:&[u8])->Result<(),u32>{Err(STATUS_UNSUCCESSFUL)}
mod drivers{pub mod storage{pub mod block{
    pub fn write_block(_:usize,_:u64,_:&[u8])->bool{panic!("unexpected block device")}
}}}
mod fs{pub mod ntfs{pub use crate::security;}}
pub mod security{
    pub type SecurityId = u32;
    pub const DEFAULT_SECURITY_ID:u32=256;
    pub struct NtfsSecurityDescriptor;
    impl NtfsSecurityDescriptor{pub fn new_default()->Self{Self}}
    pub fn serialize_sds_descriptor(_: &NtfsSecurityDescriptor)->Vec<u8>{vec![]}
    pub fn default_sds_entry(_: SecurityId)->Vec<u8>{vec![]}
    pub fn update_secure_sds(_: &crate::NtfsFileSystem,_:u32,_:&[u8])->Result<(),u32>{Ok(())}
}
mod system_records{pub const BITMAP:u64=6; pub const FIRST_USER_RECORD:u64=32;}
mod security_target { #[derive(Clone, Copy, Debug)] pub struct FileSecurityTarget; }
#[derive(Clone)]STRUCTS
pub struct NtfsData{cluster_size:u32,hidden_sectors:u64,index_record_size:u32,mft_record_size:u32,mft_start:u64,
    mft_mirror_start:u64,total_sectors:u64,total_clusters:u64,device_id:Option<usize>,writable:bool,
    mft:Lock<Option<MftStream>>,record_mutations:Lock<()>,cluster_bitmap_mutations:Lock<u64>}
struct Base{total_clusters:u64}
pub struct NtfsFileSystem{ntfs_data:NtfsData,base:Base}
fn read_mounted_sector(_: &NtfsData,lba:u64,out:&mut[u8])->bool{
    let d=DISK.lock().unwrap();let at=lba as usize*512;if at+out.len()>d.len(){return false;}out.copy_from_slice(&d[at..at+out.len()]);true
}
fn write_mounted_sector(_: &NtfsData,lba:u64,input:&[u8])->bool{
    let mut fault = FAIL_WRITE.lock().unwrap();
    if *fault == Some(lba) { *fault = None; return false; }
    let mut d=DISK.lock().unwrap();let at=lba as usize*512;if at+input.len()>d.len(){return false;}d[at..at+input.len()].copy_from_slice(input);true
}
fn read_mft_record(fs:&NtfsData,number:u64)->Option<Vec<u8>>{
    let mut out=read_mft_slot(fs,number)?;
    if !apply_fixup(&mut out)||!verify_record(&out){return None;}Some(out)
}
fn find_file(fs:&NtfsFileSystem,parent:u64,name:&[u16])->Option<u64>{find_file_in_directory(fs,parent,name)}
fn get_file_by_record(fs:&NtfsFileSystem,number:u64)->Option<NtfsHandle>{
    let r=read_mft_record(&fs.ntfs_data,number)?;let name=parse_attribute(&r,0x30)?;
    let mut h=NtfsHandle::new(number,r[22]&2!=0,0,&[]);
    if let Some(data)=parse_attribute(&r,0x80){let at=find_attribute_in_record(&r,0x80)?;
        h.file_size=if r[at+8]==0{data.len()as u64}else{u64::from_le_bytes(data[48..56].try_into().ok()?)};}
    Some(h)
}
FUNCTIONS
fn path(p:&str)->Vec<u16>{p.encode_utf16().chain(Some(0)).collect()}
fn setup()->NtfsFileSystem{
    let mut disk=std::fs::read(std::env::var("NT61_TEST_IMAGE").unwrap()).unwrap();
    let table=u64::from_le_bytes(disk[512+72..512+80].try_into().unwrap())as usize*512;
    let count=u32::from_le_bytes(disk[512+80..512+84].try_into().unwrap())as usize;
    let stride=u32::from_le_bytes(disk[512+84..512+88].try_into().unwrap())as usize;
    let base=(0..count).find_map(|i|{let e=&disk[table+i*stride..table+(i+1)*stride];let base=u64::from_le_bytes(e[32..40].try_into().unwrap())as usize*512;
        (disk.get(base+3..base+11)==Some(b"NTFS    ")).then_some(base)}).unwrap();
    disk.drain(..base);
    let total_sectors=u64::from_le_bytes(disk[40..48].try_into().unwrap());
    disk.truncate(total_sectors as usize*512);
    let cluster_size=disk[13]as u32*u16::from_le_bytes(disk[11..13].try_into().unwrap())as u32;
    let size=|at:usize|{let n=disk[at]as i8;if n<0{1u32<<(-n as u32)}else{n as u32*cluster_size}};
    let total_clusters=disk.len() as u64 / u64::from(cluster_size);
    let fs=NtfsFileSystem{ntfs_data:NtfsData{cluster_size,hidden_sectors:0,index_record_size:size(68),mft_record_size:size(64),
        mft_start:u64::from_le_bytes(disk[48..56].try_into().unwrap())*u64::from(cluster_size/512),
        mft_mirror_start:u64::from_le_bytes(disk[56..64].try_into().unwrap())*u64::from(cluster_size/512),
        total_sectors:total_clusters*u64::from(cluster_size/512),total_clusters,device_id:None,writable:true,mft:Lock(Mutex::new(None)),
        record_mutations:Lock(Mutex::new(())),cluster_bitmap_mutations:Lock(Mutex::new(0))},base:Base{total_clusters}};
    *DISK.lock().unwrap()=disk;
    *fs.ntfs_data.mft.lock()=parse_mft_layout(&fs,&read_mft_record(&fs.ntfs_data,0).unwrap());
    fs
}
#[test]fn staged_system32_and_real_crud(){
    let mut fs=setup();
    let (total,free)=query_space_bytes(&fs).expect("mounted bitmap must cover the volume");
    assert_eq!(total,fs.ntfs_data.total_sectors*512);
    assert!(free>0&&free<total);
    println!("Volume: {total} bytes, {free} bytes free");
    let initial = read_mft_slot(&fs.ntfs_data, 0).unwrap();
    fs.ntfs_data.writable = false;
    assert_eq!(write_mft_record(&fs.ntfs_data, 0, &initial), Err(STATUS_MEDIA_WRITE_PROTECTED));
    assert_eq!(read_mft_slot(&fs.ntfs_data, 0).unwrap(), initial);
    fs.ntfs_data.writable = true;
    let layout = parse_mft_layout(&fs, &read_mft_record(&fs.ntfs_data, 0).unwrap())
        .expect("$MFT must declare writable capacity");
    let capacity=layout.initialized/u64::from(fs.ntfs_data.mft_record_size);
    assert!(capacity>1024,"resource-heavy installation must retain room for new files");
    let first=allocate_mft_record(&fs).expect("installation must have free records");
    println!("MFT: {capacity} slots, first free {first}");
    let start=fs.ntfs_data.mft_start as usize*512;
    let size=fs.ntfs_data.mft_record_size as usize;
    // Missing or damaged stream metadata is never an implicit 1024-slot reserve.
    {let mut d=DISK.lock().unwrap();d[start..start+4].fill(0);}
    assert_eq!(allocate_mft_record(&fs),None);
    DISK.lock().unwrap()[start..start+size].copy_from_slice(&initial);
    for tag in [0xf1,0x1f,0x10,0x01] {
        let mut r=read_mft_record(&fs.ntfs_data,0).unwrap();
        let at=find_attribute_in_record(&r,0x80).unwrap();
        let mapping=u16::from_le_bytes(r[at+32..at+34].try_into().unwrap())as usize;
        r[at+mapping]=tag;
        assert!(prepare_fixup_for_write(&mut r));
        DISK.lock().unwrap()[start..start+size].copy_from_slice(&r);
        assert_eq!(allocate_mft_record(&fs),None,"invalid mapping tag {tag:#x}");
        DISK.lock().unwrap()[start..start+size].copy_from_slice(&initial);
    }
    let template = read_mft_slot(&fs.ntfs_data, 5).unwrap();
    let mut filled = Vec::new();
    for number in first..capacity {
        let slot = read_mft_slot(&fs.ntfs_data, number).unwrap();
        if slot.iter().all(|&byte| byte == 0) {
            let (sectors, count) = mft_record_sectors(&fs.ntfs_data, number).unwrap();
            for (&sector, bytes) in sectors[..count].iter().zip(template.chunks_exact(512)) {
                assert!(write_mounted_sector(&fs.ntfs_data, sector, bytes));
            }
            filled.push((sectors, count));
        }
    }
    *FAIL_WRITE.lock().unwrap() = Some(fs.ntfs_data.mft_start + 1);
    assert_eq!(allocate_mft_record(&fs), None);
    assert!(FAIL_WRITE.lock().unwrap().is_none());
    assert_eq!(read_mft_slot(&fs.ntfs_data, 0).unwrap(), initial);
    assert_eq!(query_space_bytes(&fs), Some((total, free)));
    let grown = create_file(&fs, &path("C:\\grown-mft.txt"), b"fragmented MFT data").unwrap();
    assert_eq!(grown.mft_record, capacity);
    let updated = parse_mft_layout(&fs, &read_mft_record(&fs.ntfs_data, 0).unwrap()).unwrap();
    assert!(updated.initialized > layout.initialized);
    assert!(updated.runs.len() > layout.runs.len());
    *fs.ntfs_data.mft.lock() = Some(updated);
    let reopened = read_mft_record(&fs.ntfs_data, grown.mft_record).unwrap();
    assert_eq!(parse_attribute(&reopened, 0x80).unwrap(), b"fragmented MFT data");
    let data = &fs.ntfs_data;
    let mut mirror = vec![0; size];
    assert!(read_mounted_sector(data, data.mft_mirror_start, &mut mirror));
    if mirror == initial {
        panic!("MFT mirror stayed on the old mapping");
    }
    if mirror.starts_with(b"FILE") {
        assert_eq!(mirror, read_mft_slot(data, 0).unwrap());
    }
    let record = read_mft_record(data, 0).unwrap();
    if let MftBitmapByte::Sector(sector, offset) = mft_bitmap_byte(data, &record, capacity).unwrap() {
        let mut page = [0; 512];
        assert!(read_mounted_sector(data, sector, &mut page));
        assert_ne!(page[offset] & (1 << (capacity % 8)), 0);
    }
    for (sectors, count) in filled {
        for &sector in &sectors[..count] {
            assert!(write_mounted_sector(data, sector, &[0; 512]));
        }
    }
    delete_file(&fs, &path("C:\\grown-mft.txt")).unwrap();
    let attribute=build_nonresident_data_attribute(3,&[(100,2)],2,4096,5000,5000);
    assert_eq!(attribute.len()%8,0,"NTFS attributes must be 8-byte aligned");
    for lcn in [1,100,1000,100000]{
        let a=build_nonresident_data_attribute(3,&[(lcn,2)],2,4096,5000,5000);
        assert_eq!(a.len()%8,0,"NTFS attribute alignment at LCN {lcn}");
    }
    let windows=find_file(&fs,5,&path("Windows")[..7]).unwrap();let system32=find_file(&fs,windows,&path("System32")[..8]).unwrap();
    let before=list_directory_checked(&fs,system32).unwrap();
    let grow_path=path("C:\\Windows\\System32\\native-write-regression.bin");
    let mut grow=create_file(&fs,&grow_path,b"").unwrap();
    let original = read_mft_record(&fs.ntfs_data, grow.mft_record).unwrap();
    let space = query_space_bytes(&fs);
    let (sectors, count) = mft_record_sectors(&fs.ntfs_data, grow.mft_record).unwrap();
    assert!(count > 1);
    *FAIL_WRITE.lock().unwrap() = Some(sectors[1]);
    assert!(extend_file(&mut fs, &mut grow, 9000).is_err());
    assert!(FAIL_WRITE.lock().unwrap().is_none());
    let restored = read_mft_record(&fs.ntfs_data, grow.mft_record).unwrap();
    let attributes = usize::from(u16::from_le_bytes(original[20..22].try_into().unwrap()));
    assert_eq!(&restored[attributes..], &original[attributes..]);
    assert_eq!(query_space_bytes(&fs), space, "failed extension must free its new clusters");
    assert_eq!((grow.file_size, grow.current_position), (0, 0));
    let payload=b"0123456789abcdef";
    for part in [&payload[..8],&payload[8..12],&payload[12..]]{
        assert_eq!(write_file(&mut fs,&mut grow,part),Ok(part.len()),"first write/append on mounted empty file");
    }
    assert_eq!(grow.current_position,16);
    assert_eq!(grow.file_size,16);
    *FAIL_WRITE.lock().unwrap() = Some(sectors[1]);
    assert!(write_file(&mut fs, &mut grow, b"append").is_err());
    assert!(FAIL_WRITE.lock().unwrap().is_none());
    assert_eq!((grow.file_size, grow.current_position), (16, 16));
    assert_eq!(get_file_by_record(&fs, grow.mft_record).unwrap().file_size, 16);
    assert_eq!(write_file(&mut fs, &mut grow, b"append"), Ok(6));
    assert_eq!(get_file_by_record(&fs, grow.mft_record).unwrap().file_size, 22);
    grow.current_position = 16;
    let grown=read_mft_record(&fs.ntfs_data,grow.mft_record).unwrap();
    let at=find_attribute_in_record(&grown,0x80).unwrap();
    let mapping=u16::from_le_bytes(grown[at+32..at+34].try_into().unwrap())as usize;
    let mut runs=[(0,0);256];let n=parse_run_list(&grown[at+mapping..],&mut runs);
    assert!(n>0);
    let base=runs[0].0 as usize*fs.ntfs_data.cluster_size as usize;
    assert_eq!(&DISK.lock().unwrap()[base..base+16],payload,"mounted readback");
    assert_eq!(u64::from_le_bytes(grown[at+48..at+56].try_into().unwrap()),22,"persisted stream length");
    resize_file(&fs, &mut grow, 5).unwrap();
    assert_eq!(grow.current_position, 16);
    assert_eq!(grow.file_size, 5);
    assert_eq!(parse_attribute(&read_mft_record(&fs.ntfs_data, grow.mft_record).unwrap(), 0x80).unwrap(), b"01234");
    resize_file(&fs, &mut grow, 9000).unwrap();
    assert_eq!(grow.current_position, 16);
    assert_eq!(get_file_by_record(&fs, grow.mft_record).unwrap().file_size, 9000);
    let mut saved = vec![0xff; 9000];
    grow.current_position = 0;
    assert_eq!(read_file(&fs, &mut grow, &mut saved), Ok(9000));
    assert_eq!(&saved[..5], b"01234");
    assert!(saved[5..].iter().all(|byte| *byte == 0));
    assert!(resize_file(&fs, &mut grow, u64::MAX).is_err());
    assert_eq!((grow.file_size, grow.current_position), (9000, 9000));
    assert_eq!(get_file_by_record(&fs, grow.mft_record).unwrap().file_size, 9000);
    resize_file(&fs, &mut grow, 0).unwrap();
    assert_eq!(get_file_by_record(&fs, grow.mft_record).unwrap().file_size, 0);
    grow.current_position = 0;
    let large: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();
    assert_eq!(write_file(&mut fs, &mut grow, &large), Ok(large.len()));
    let mut reopened = get_file_by_record(&fs, grow.mft_record).unwrap();
    assert_eq!(reopened.file_size, large.len() as u64);
    let mut saved = vec![0; large.len()];
    assert_eq!(read_file(&fs, &mut reopened, &mut saved), Ok(large.len()));
    assert_eq!(saved, large);
    delete_file(&fs,&grow_path).unwrap();
    for entry in &before {
        if !entry.is_directory {
            let staged=std::path::Path::new(&std::env::var("NT61_SYSTEM32_PATH").unwrap()).join(String::from_utf16_lossy(&entry.name));
            assert_eq!(entry.file_size,std::fs::metadata(staged).unwrap().len(),"initial directory size for {}",String::from_utf16_lossy(&entry.name));
        }
    }
    for name in ["ntdll.dll","shell32.dll","imageres.dll"]{assert!(before.iter().any(|e|String::from_utf16_lossy(&e.name).eq_ignore_ascii_case(name)),"System32 lacks {name}");}
    println!("System32: {} real entries",before.len());assert_eq!(before.len(),std::env::var("NT61_SYSTEM32_COUNT").unwrap().parse::<usize>().unwrap());
    let mut stress_records=Vec::new();
    for i in 0..120{stress_records.push(create_file(&fs,&path(&format!("C:\\Windows\\System32\\vfs-stress-{i:03}.txt")),b"data").unwrap().mft_record);}
    if first>=904 { assert!(stress_records.iter().any(|r|*r>=1024),"must exercise allocation past the old 1024-record boundary"); }
    assert_eq!(list_directory_checked(&fs,system32).unwrap().len(),before.len()+120);
    for i in 0..120{delete_file(&fs,&path(&format!("C:\\Windows\\System32\\vfs-stress-{i:03}.txt"))).unwrap();}
    let file=create_file(&fs,&path("C:\\Windows\\System32\\vfs-regression.txt"),b"real disk data").unwrap();
    assert_eq!(list_directory_checked(&fs,system32).unwrap().len(),before.len()+1);
    assert_eq!(parse_attribute(&read_mft_record(&fs.ntfs_data,file.mft_record).unwrap(),0x80).unwrap(),b"real disk data");
    let creation_time = 132_456_789_012_345_678u64;
    let access_time = 132_456_789_022_345_678u64;
    let write_time = 132_456_789_032_345_678u64;
    set_file_times(&fs, file.mft_record, [Some(creation_time), Some(access_time), None]).unwrap();
    set_file_times(&fs, file.mft_record, [None, None, Some(write_time)]).unwrap();
    let record = read_mft_record(&fs.ntfs_data, file.mft_record).unwrap();
    let standard = parse_attribute(&record, 0x10).unwrap();
    assert_eq!(u64::from_le_bytes(standard[0..8].try_into().unwrap()), creation_time);
    assert_eq!(u64::from_le_bytes(standard[8..16].try_into().unwrap()), write_time);
    assert_eq!(u64::from_le_bytes(standard[16..24].try_into().unwrap()), 0);
    assert_eq!(u64::from_le_bytes(standard[24..32].try_into().unwrap()), access_time);
    let (attributes, times) = file_basic_information(&fs, file.mft_record).unwrap();
    assert_eq!(attributes, u32::from_le_bytes(standard[32..36].try_into().unwrap()));
    assert_eq!(times, [creation_time, access_time, write_time]);
    for length in [5000usize,20000,1,0,8000] {
        let bytes:Vec<u8>=(0..length).map(|i|(i%251)as u8).collect();
        replace_file_contents(&mut fs,&path("C:\\Windows\\System32\\vfs-regression.txt"),&bytes).unwrap();
        let record=read_mft_record(&fs.ntfs_data,file.mft_record).unwrap();
        let at=find_attribute_in_record(&record,0x80).unwrap();
        let mut readback=Vec::new();
        if record[at+8]==0{readback.extend_from_slice(&parse_attribute(&record,0x80).unwrap());}
        else{
            let mapping=u16::from_le_bytes(record[at+32..at+34].try_into().unwrap())as usize;
            let mut runs=[(0,0);256];let n=parse_run_list(&record[at+mapping..],&mut runs);
            for (lcn,count)in &runs[..n]{let disk=DISK.lock().unwrap();let base=*lcn as usize*fs.ntfs_data.cluster_size as usize;readback.extend_from_slice(&disk[base..base+*count as usize*fs.ntfs_data.cluster_size as usize]);}
            readback.truncate(length);
        }
        assert_eq!(readback,bytes,"save/readback length {length}");
        assert_eq!(list_directory_checked(&fs,system32).unwrap().iter().find(|e|e.record_number==file.mft_record).unwrap().file_size,length as u64);
    }
    rename(&fs,&path("C:\\Windows\\System32\\vfs-regression.txt"),&path("C:\\Windows\\System32\\长文件名-renamed.txt")).unwrap();
    assert!(find_file(&fs,system32,&path("vfs-regression.txt")[..18]).is_none());
    let renamed:Vec<_>="长文件名-renamed.txt".encode_utf16().collect();assert_eq!(find_file(&fs,system32,&renamed),Some(file.mft_record));
    assert!(rename(&fs,&path("C:\\Windows\\System32\\长文件名-renamed.txt"),&path("C:\\Windows\\System32\\ntdll.dll")).is_err());
    delete_file(&fs,&path("C:\\Windows\\System32\\长文件名-renamed.txt")).unwrap();
    let directory_path = path("C:\\Windows\\System32\\vfs-test-folder");
    let mft_before = read_mft_record(&fs.ntfs_data, 0).unwrap();
    fs.ntfs_data.writable = false;
    assert!(matches!(create_directory(&fs, &directory_path), Err(STATUS_MEDIA_WRITE_PROTECTED)));
    assert_eq!(read_mft_record(&fs.ntfs_data, 0).unwrap(), mft_before);
    assert_eq!(find_file_in_directory(&fs, system32, &path("vfs-test-folder")), None);
    fs.ntfs_data.writable = true;
    let directory = create_directory(&fs, &directory_path).unwrap();
    let record = read_mft_record(&fs.ntfs_data, directory.mft_record).unwrap();
    let index = find_attribute_in_record(&record, 0x90).unwrap();
    let attr = &record[index..];
    assert_eq!(attr[9], 4, "new directories must publish a named $I30 index");
    let name_at = u16::from_le_bytes([attr[10], attr[11]]) as usize;
    assert_eq!(&attr[name_at..name_at + 8], b"$\x00I\x003\x000\x00");
    assert!(list_directory_checked(&fs, directory.mft_record).unwrap().is_empty());
    // Supply an existing long name and its separate DOS index key, as found
    // on NTFS volumes with 8.3 name generation enabled.
    let long = path("C:\\Windows\\System32\\vfs-test-folder\\Long filename.dat");
    let alias: Vec<_> = "LONGFI~1.DAT".encode_utf16().collect();
    let aliased = create_file(&fs, &long, b"original").unwrap();
    let mut entries = directory_entries_checked(&fs, directory.mft_record, true).unwrap();
    entries[0].name_namespace = 1;
    let mut dos = entries[0].clone();
    dos.name_namespace = 2;
    dos.name = alias.clone();
    entries.push(dos);
    persist_directory_entries(&fs, directory.mft_record, &entries).unwrap();
    let long_name: Vec<_> = "Long filename.dat".encode_utf16().collect();
    let verify_alias = || {
        assert_eq!(directory_name(&fs, directory.mft_record, &long_name, true), Ok((aliased.mft_record, alias.clone())));
        assert_eq!(directory_name(&fs, directory.mft_record, &alias, false), Ok((aliased.mft_record, long_name.clone())));
        assert_eq!(find_file_in_directory(&fs, directory.mft_record, &alias), Some(aliased.mft_record));
        assert!(list_directory_checked(&fs, directory.mft_record).unwrap().iter().all(|entry| entry.name != alias));
    };
    verify_alias();
    let sibling = path("C:\\Windows\\System32\\vfs-test-folder\\another.dat");
    create_file(&fs, &sibling, b"neighbour").unwrap();
    verify_alias();
    let mut same_file = get_file_by_record(&fs, aliased.mft_record).unwrap();
    resize_file(&fs, &mut same_file, 1200).unwrap();
    verify_alias();
    delete_file(&fs, &sibling).unwrap();
    verify_alias();
    delete_file(&fs, &long).unwrap();
    assert!(list_directory_checked(&fs, directory.mft_record).unwrap().is_empty());
    let source = path("C:\\Windows\\System32\\cross-parent.txt");
    let destination = path("C:\\Windows\\System32\\vfs-test-folder\\nested.txt");
    let payload = b"preserve the moved stream";
    let file = create_file(&fs, &source, payload).unwrap();
    let old_file = read_mft_record(&fs.ntfs_data, file.mft_record).unwrap();
    let space = query_space_bytes(&fs);
    for number in [system32, directory.mft_record, file.mft_record] {
        let (sectors, count) = mft_record_sectors(&fs.ntfs_data, number).unwrap();
        assert!(count > 1);
        *FAIL_WRITE.lock().unwrap() = Some(sectors[1]);
        assert!(rename(&fs, &source, &destination).is_err());
        assert!(FAIL_WRITE.lock().unwrap().is_none(), "must exercise the selected write");
        assert_eq!(find_file_in_directory(&fs, system32, &path("cross-parent.txt")), Some(file.mft_record));
        assert!(list_directory_checked(&fs, directory.mft_record).unwrap().is_empty());
        let restored = read_mft_record(&fs.ntfs_data, file.mft_record).unwrap();
        assert_eq!(parse_attribute(&restored, 0x30), parse_attribute(&old_file, 0x30));
        assert_eq!(query_space_bytes(&fs), space);
    }
    rename(&fs, &source, &destination).unwrap();
    assert!(!list_directory_checked(&fs, system32).unwrap().iter().any(|entry| entry.record_number == file.mft_record));
    let nested = list_directory_checked(&fs, directory.mft_record).unwrap();
    assert_eq!(nested[0].record_number, file.mft_record);
    let moved = read_mft_record(&fs.ntfs_data, file.mft_record).unwrap();
    let name = parse_attribute(&moved, 0x30).unwrap();
    assert_eq!(u64::from_le_bytes(name[..8].try_into().unwrap()) & 0x0000_ffff_ffff_ffff, directory.mft_record);
    assert_eq!(parse_attribute(&old_file, 0x10), parse_attribute(&moved, 0x10));
    assert_eq!(parse_attribute(&moved, 0x80).unwrap(), payload);
    assert!(delete_directory(&fs,&path("C:\\Windows\\System32\\vfs-test-folder")).is_err(),"must reject nonempty folder");
    rename(&fs,&path("C:\\Windows\\System32\\vfs-test-folder"),&path("C:\\Windows\\System32\\vfs-renamed-folder")).unwrap();
    assert_eq!(list_directory_checked(&fs,directory.mft_record).unwrap().len(),1);
    delete_file(&fs,&path("C:\\Windows\\System32\\vfs-renamed-folder\\nested.txt")).unwrap();
    delete_directory(&fs,&path("C:\\Windows\\System32\\vfs-renamed-folder")).unwrap();
    let after=list_directory_checked(&fs,system32).unwrap();assert_eq!(after.len(),before.len());
    for old in before{assert!(after.iter().any(|e|e.name==old.name&&e.record_number==old.record_number&&e.file_size==old.file_size));}
}
'''.replace('STRUCTS',structs).replace('FUNCTIONS',functions).replace(
            'MFT_LAYOUT', str(ROOT / 'crates/boot-types/src/ntfs.rs')).replace(
            'STANDARD_SECURITY', str(ROOT / 'crates/fs/src/fs/ntfs/standard_security.rs'))
        with tempfile.TemporaryDirectory(prefix='nt61-mutations-')as directory:
            src=pathlib.Path(directory)/'mutations.rs';binary=pathlib.Path(directory)/'mutations';src.write_text(harness)
            built=subprocess.run(['rustc','--edition=2021','--test',str(src),'-o',str(binary)],capture_output=True,text=True)
            self.assertEqual(built.returncode,0,built.stderr)
            staged=stage/'system/Windows/System32'
            ran=subprocess.run([str(binary),'--nocapture'],capture_output=True,text=True,env={**os.environ,'NT61_TEST_IMAGE':str(image),'NT61_SYSTEM32_PATH':str(staged),'NT61_SYSTEM32_COUNT':str(len(list(staged.iterdir())))},timeout=45)
            self.assertEqual(ran.returncode,0,ran.stdout+ran.stderr)
            print(ran.stdout)
