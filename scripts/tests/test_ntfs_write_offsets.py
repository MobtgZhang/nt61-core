"""Exercise the mounted NTFS writer with unaligned and fragmented writes."""
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class NtfsWriteChecks(unittest.TestCase):
    def test_unaligned_write_crosses_fragmented_runs_without_touching_neighbors(self):
        source = (ROOT / 'crates/fs/src/fs/ntfs/mod.rs').read_text()
        functions = '\n'.join(re.search(r'(?ms)^(?:pub )?fn ' + name + r'\(.*?^}', source)[0]
                              for name in ('write_file_with_runs', 'parse_run_list', 'cluster_to_sector'))
        harness = r'''
#![allow(dead_code,unused_unsafe)]
use std::sync::Mutex;
static DISK: Mutex<Vec<u8>> = Mutex::new(Vec::new());
type NTSTATUS = u32;
const STATUS_UNSUCCESSFUL: NTSTATUS = 0xc0000001;
struct NtfsData { cluster_size:u32, hidden_sectors:u64, device_id:Option<usize> }
struct NtfsFileSystem {ntfs_data:NtfsData}
struct NtfsHandle {mft_record:u64,current_position:u64,file_size:u64}
struct AttributeHeader;
impl AttributeHeader {const TYPE_DATA:u32=128;}
mod drivers {pub mod storage {pub mod block {
    pub fn write_block(_:usize,lba:u64,buf:&[u8])->bool { super::super::super::write_mounted_sector(&super::super::super::fs().ntfs_data,lba,buf) }
}}}
fn fs()->NtfsFileSystem {NtfsFileSystem{ntfs_data:NtfsData{cluster_size:4096,hidden_sectors:2,device_id:None}}}
fn read_mft_record(_: &NtfsData,_:u64)->Option<Vec<u8>> {
    let mut r=vec![0;128];r[8]=1;r[32]=64;r[64..71].copy_from_slice(&[0x11,1,10,0x11,1,10,0]);Some(r)
}
fn find_attribute_in_record(_: &[u8],_:u32)->Option<usize>{Some(0)}
fn read_mounted_sector(_: &NtfsData,lba:u64,b:&mut[u8])->bool {
    let d=DISK.lock().unwrap();let at=lba as usize*512;b.copy_from_slice(&d[at..at+512]);true
}
fn write_mounted_sector(_: &NtfsData,lba:u64,b:&[u8])->bool {
    let mut d=DISK.lock().unwrap();let at=lba as usize*512;d[at..at+512].copy_from_slice(b);true
}
fn write_sector(_: *mut (),lba:u64,b:&[u8])->Result<(),()> {
    write_mounted_sector(&fs().ntfs_data,lba,b).then_some(()).ok_or(())
}
fn persist_nonresident_file_size(_: &NtfsFileSystem,_:u64,_:&[u8],_:usize,_:u64) -> Result<(),NTSTATUS> {panic!("unexpected size growth")}
FUNCTIONS
#[test] fn offsets_and_fragments() {
    for (position,length) in [(1000,17),(3900,500),(4000,4096),(0,8192)] {
        *DISK.lock().unwrap()=vec![0x55;21*4096+1024];
        let payload:Vec<u8>=(0..length).map(|i|i as u8).collect();
        let mut h=NtfsHandle{mft_record:32,current_position:position as u64,file_size:8192};
        assert_eq!(write_file_with_runs(&mut fs(),&mut h,&payload),Ok(Some(length)));
        assert_eq!(h.current_position,(position+length) as u64);
        let disk=DISK.lock().unwrap();
        for offset in 0..8192 {
            let physical=1024+if offset<4096 {10*4096+offset} else {20*4096+offset-4096};
            let expected=if offset>=position && offset<position+length {payload[offset-position]}else{0x55};
            assert_eq!(disk[physical],expected,"offset {offset}, write at {position}");
        }
        assert_eq!(&disk[..1024],&[0x55;1024],"sectors before the partition");
    }
}
'''.replace('FUNCTIONS', functions)
        with tempfile.TemporaryDirectory(prefix='nt61-write-') as directory:
            src = pathlib.Path(directory) / 'write.rs'
            binary = pathlib.Path(directory) / 'write'
            src.write_text(harness)
            built = subprocess.run(['rustc', '--edition=2021', '--test', str(src), '-o', str(binary)], capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stderr)
            ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=3)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
