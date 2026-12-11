"""Exercise production FAT32 RAMFS mutations with only sector I/O adapted."""
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class Fat32MutationChecks(unittest.TestCase):
    def test_long_names_cluster_growth_and_contents(self):
        source = (ROOT / 'crates/fs/src/fs/fat32/mod.rs').read_text()
        names = ['update_fat_entry', 'allocate_cluster', 'free_cluster_chain', 'write_file',
                 'create_entry_long_impl', 'write_cluster', 'read_fat_entry_checked', 'decode_fat_entry', 'read_fat_entry', 'read_cluster_sector', 'write_cluster_sector',
                 'read_cluster_data', 'convert_83_name', 'calc_long_name_checksum', 'read_file_at',
                 'find_dir_entry_location', 'update_dir_entry', 'short_name_for_long', 'lfn_entry',
                 'find_contiguous_free_dir_slots', 'unlink_named_entry', 'create_entry_long',
                 'create_file_in_dir_long', 'create_dir_in_dir_long', 'delete_file_in_dir_long',
                 'rename_file_in_dir_long', 'delete_file_entry_without_freeing_chain', 'directory_entries']
        functions = '\n'.join(re.search(r'(?ms)^(?:pub )?fn '+n+r'\(.*?^}', source)[0] for n in names)
        structs = '\n'.join(re.search(r'(?ms)^pub struct '+n+r' \{.*?^}', source)[0] for n in ['FatDirectoryEntry', 'NamedDirectoryEntry'])
        methods = re.search(r'(?ms)^impl FatDirectoryEntry \{.*?^}', source)[0]
        harness = r'''
#![allow(dead_code,unused_unsafe)]
extern crate alloc;
use alloc::vec::Vec;
use std::sync::Mutex;
type NTSTATUS=u32;
const STATUS_UNSUCCESSFUL:u32=0xc0000001;
const STATUS_IO_DEVICE_ERROR:u32=0xc0000185;
const FAT32_FREE:u32=0;const FAT32_EOC:u32=0x0fffffff;const ATTR_LONG_NAME:u8=15;
static DISK:Mutex<Vec<u8>>=Mutex::new(Vec::new());
struct Base{cluster_size:u32,sector_size:u32,total_clusters:u64,device:*mut ()}
struct Boot{num_fats:u8,sectors_per_fat_32:u32}
struct Data{fat_start_sector:u64,data_start_sector:u64,root_cluster:u32,boot_sector:Boot}
struct Fat32FileSystem{base:Base,fat_data:Data}
#[repr(C,packed)]#[derive(Clone,Copy)]STRUCTS
METHODS
type DirEntryLocation=(u32,usize,FatDirectoryEntry);
fn read_sector(_: *mut (),sector:u64,out:&mut[u8])->Result<(),u32>{let disk=DISK.lock().unwrap();let at=sector as usize*512;let data=disk.get(at..at+out.len()).ok_or(STATUS_UNSUCCESSFUL)?;out.copy_from_slice(data);Ok(())}
fn write_sector(_: *mut (),sector:u64,data:&[u8])->Result<(),u32>{let mut disk=DISK.lock().unwrap();let at=sector as usize*512;disk.get_mut(at..at+data.len()).ok_or(STATUS_UNSUCCESSFUL)?.copy_from_slice(data);Ok(())}
FUNCTIONS
#[test]fn real_lfn_mutations(){
    *DISK.lock().unwrap()=vec![0;4096*512];
    // 512-byte clusters force a 255-character name to span clusters.
    let fs=Fat32FileSystem{base:Base{cluster_size:512,sector_size:512,total_clusters:2048,device:std::ptr::null_mut()},fat_data:Data{fat_start_sector:1,data_start_sector:33,root_cluster:2,boot_sector:Boot{num_fats:2,sectors_per_fat_32:16}}};
    update_fat_entry(&fs,2,FAT32_EOC).unwrap();
    let text="真实长文件名-file.txt";
    create_file_in_dir_long(&fs,2,text.as_bytes(),0,0).unwrap();
    assert_eq!(directory_entries(&fs,2).unwrap()[0].name,text,"LFN round trip");
    assert!(create_file_in_dir_long(&fs,2,text.as_bytes(),0,0).is_err());
    let bytes:Vec<_>=(0..5000).map(|i|(i%251)as u8).collect();
    let data=allocate_cluster(&fs,0).unwrap();
    assert_eq!(write_file(&fs,data,0,&bytes).unwrap(),bytes.len());
    let mut readback=vec![0;5000];assert_eq!(read_file_at(&fs,data,5000,0,&mut readback).unwrap(),5000);assert_eq!(readback,bytes,"multi-cluster data");
    let patch=vec![0xa5;1100];
    write_file(&fs,data,499,&patch).unwrap();
    let mut patched=bytes.clone();patched[499..1599].copy_from_slice(&patch);
    read_file_at(&fs,data,5000,0,&mut readback).unwrap();assert_eq!(readback,patched,"unaligned overwrite across clusters");
    create_file_in_dir_long(&fs,2,b"large-file.bin",data,5000).unwrap();
    rename_file_in_dir_long(&fs,2,b"large-file.bin",b"renamed-file.bin").unwrap();
    assert!(rename_file_in_dir_long(&fs,2,b"renamed-file.bin",text.as_bytes()).is_err());
    rename_file_in_dir_long(&fs,2,b"renamed-file.bin",b"RENAMED-FILE.bin").unwrap();
    assert!(directory_entries(&fs,2).unwrap().iter().any(|e|e.name=="RENAMED-FILE.bin"&&e.raw.first_cluster()==data&&e.raw.file_size()==5000));
    let long="x".repeat(251)+".txt";
    create_file_in_dir_long(&fs,2,long.as_bytes(),0,0).unwrap();
    for i in 0..70{create_file_in_dir_long(&fs,2,format!("many-files-{i:03}.txt").as_bytes(),0,0).unwrap();}
    assert_eq!(directory_entries(&fs,2).unwrap().len(),73);
    assert!(directory_entries(&fs,2).unwrap().iter().any(|e|e.name==long));
    let folder=allocate_cluster(&fs,0).unwrap();
    create_dir_in_dir_long(&fs,2,b"folder",folder).unwrap();
    create_file_in_dir_long(&fs,folder,b"child.txt",0,0).unwrap();
    assert!(delete_file_in_dir_long(&fs,2,b"folder").is_err());
    rename_file_in_dir_long(&fs,2,b"folder",b"renamed folder").unwrap();
    assert_eq!(directory_entries(&fs,folder).unwrap()[0].name,"child.txt");
    delete_file_in_dir_long(&fs,folder,b"child.txt").unwrap();
    delete_file_in_dir_long(&fs,2,b"renamed folder").unwrap();
    let mut clusters=vec![];let mut current=data;while current<0x0ffffff8{clusters.push(current);current=read_fat_entry(&fs,current);}
    delete_file_in_dir_long(&fs,2,b"RENAMED-FILE.bin").unwrap();
    for c in clusters{assert_eq!(read_fat_entry(&fs,c),0,"free entire data chain");}
    delete_file_in_dir_long(&fs,2,text.as_bytes()).unwrap();delete_file_in_dir_long(&fs,2,long.as_bytes()).unwrap();
    for i in 0..70{delete_file_in_dir_long(&fs,2,format!("many-files-{i:03}.txt").as_bytes()).unwrap();}
    assert!(directory_entries(&fs,2).unwrap().is_empty());
    // A directory with no zero record must accept every legal EOF variant.
    let last=allocate_cluster(&fs,0).unwrap();
    let mut deleted=vec![0;512];for record in deleted.chunks_exact_mut(32){record[0]=0xe5;}
    write_cluster(&fs,last,&deleted).unwrap();
    for eof in 0x0ffffff8..=0x0fffffff{update_fat_entry(&fs,last,eof).unwrap();assert!(directory_entries(&fs,last).unwrap().is_empty());}
    update_fat_entry(&fs,last,0x0ffffff7).unwrap();assert!(directory_entries(&fs,last).is_err(),"bad cluster is not EOF");
    update_fat_entry(&fs,last,0).unwrap();assert!(directory_entries(&fs,last).is_err(),"free cluster is not EOF");
}
'''.replace('STRUCTS', structs).replace('METHODS', methods).replace('FUNCTIONS', functions)
        with tempfile.TemporaryDirectory(prefix='nt61-fat32-') as directory:
            src=pathlib.Path(directory)/'fat32.rs';binary=pathlib.Path(directory)/'fat32';src.write_text(harness)
            built=subprocess.run(['rustc','--edition=2021','--test',str(src),'-o',str(binary)],capture_output=True,text=True)
            self.assertEqual(built.returncode,0,built.stderr)
            ran=subprocess.run([str(binary),'--nocapture'],capture_output=True,text=True,timeout=30)
            self.assertEqual(ran.returncode,0,ran.stdout+ran.stderr)
