"""Run the actual NTFS bitmap allocator against fragmented mounted sectors."""
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class NtfsAllocationChecks(unittest.TestCase):
    def test_all_bitmap_sectors_and_fragmented_runs(self):
        source = (ROOT / 'crates/fs/src/fs/ntfs/mod.rs').read_text()
        functions = '\n'.join(re.search(r'(?ms)^(?:pub )?fn ' + name + r'\(.*?^}', source)[0]
                              for name in ('allocate_cluster_ntfs', 'parse_run_list', 'cluster_to_sector',
                                           'count_free_clusters', 'count_free_clusters_checked', 'release_ntfs_runs',
                                           'parse_attribute', 'index_vcn_to_lcn'))
        harness = r'''
#![allow(dead_code, unused_unsafe)]
extern crate alloc;
use std::sync::Mutex;
static DISK: Mutex<Vec<u8>> = Mutex::new(Vec::new());
static READS: Mutex<Vec<u64>> = Mutex::new(Vec::new());
type NTSTATUS = u32;
const STATUS_UNSUCCESSFUL: NTSTATUS = 0xc0000001;
struct NtfsData { cluster_size: u32, hidden_sectors:u64, device_id: Option<usize>, total_sectors: u64, cluster_bitmap_mutations: Lock<u64> }
struct Lock<T>(Mutex<T>);
impl<T> Lock<T> { fn lock(&self) -> std::sync::MutexGuard<'_, T> { self.0.lock().unwrap() } }
struct Base { total_clusters: u64 }
struct NtfsFileSystem { ntfs_data: NtfsData, base: Base }
struct AttributeHeader;
impl AttributeHeader { const TYPE_DATA: u32 = 128; }
mod system_records { pub const BITMAP: u64 = 6; }
mod drivers { pub mod storage { pub mod block {
    pub fn read_block(_:usize,_:u64,_:&mut[u8])->bool { false }
    pub fn write_block(_:usize,_:u64,_:&[u8])->bool { false }
}}}
fn read_mft_record(_: &NtfsData, _: u64) -> Option<Vec<u8>> {
    let mut record=vec![0;128]; record[8]=1; record[4..8].copy_from_slice(&72u32.to_le_bytes()); record[32]=64;
    // Two discontiguous bitmap clusters at LCN 10 and 20.
    record[64..71].copy_from_slice(&[0x11,1,10,0x11,1,10,0]);
    Some(record)
}
fn find_attribute_in_record(_: &[u8],_:u32)->Option<usize>{Some(0)}
fn read_mounted_sector(_: &NtfsData,lba:u64,buf:&mut[u8])->bool {
    READS.lock().unwrap().push(lba);
    let disk=DISK.lock().unwrap();let at=lba as usize*512;
    if at+512>disk.len(){return false;}buf.copy_from_slice(&disk[at..at+512]);true
}
fn write_mounted_sector(_: &NtfsData,lba:u64,buf:&[u8])->bool {
    let mut disk=DISK.lock().unwrap();let at=lba as usize*512;
    if at+512>disk.len(){return false;}disk[at..at+512].copy_from_slice(buf);true
}
fn read_sector(_: *mut (),lba:u64,buf:&mut[u8])->Result<(),()> {
    read_mounted_sector(&fs().ntfs_data,lba,buf).then_some(()).ok_or(())
}
fn write_sector(_: *mut (),lba:u64,buf:&[u8])->Result<(),()> {
    write_mounted_sector(&fs().ntfs_data,lba,buf).then_some(()).ok_or(())
}
fn fs()->NtfsFileSystem {NtfsFileSystem {ntfs_data: NtfsData{cluster_size:4096,hidden_sectors:0,device_id:None,total_sectors:40000*8,cluster_bitmap_mutations:Lock(Mutex::new(0))},base:Base{total_clusters:40000}}}
FUNCTIONS
#[test] fn free_count_uses_zero_bits_and_ignores_padding() {
    let mut volume = fs();
    volume.ntfs_data.hidden_sectors = 2;
    // Only two zero bits lie within the volume; all other zero bits are padding.
    volume.base.total_clusters = 32771;
    *DISK.lock().unwrap()=vec![255;170*512];
    DISK.lock().unwrap()[83*512+2]=0xfe;
    DISK.lock().unwrap()[162*512]=0b1111_0110;
    assert_eq!(count_free_clusters(&volume, 32771),2);
    assert_eq!(count_free_clusters(&volume, 32769),2);
    assert_eq!(count_free_clusters(&volume, 32768),1);
}
#[test] fn scans_all_sectors_and_keeps_stream_offsets_across_runs() {
    *DISK.lock().unwrap()=vec![255;168*512];
    // The first bitmap sector is full. Free bit in its second sector.
    DISK.lock().unwrap()[81*512+2]=0xfe;
    assert_eq!(allocate_cluster_ntfs(&fs()),Some(4112));
    assert_eq!(allocate_cluster_ntfs(&fs()),None);
    // First bit of the second fragmented bitmap cluster represents LCN 32768.
    DISK.lock().unwrap()[160*512]=0xfe;
    assert_eq!(allocate_cluster_ntfs(&fs()),Some(32768));
    // A free padding bit beyond the end of the volume must never be allocated.
    DISK.lock().unwrap()[167*512+511]=0xfe;
    assert_eq!(allocate_cluster_ntfs(&fs()),None);
}
#[test] fn consecutive_allocations_do_not_reread_full_bitmap_sectors() {
    *DISK.lock().unwrap() = vec![255; 168 * 512];
    DISK.lock().unwrap()[160 * 512] = 0xfc;
    let volume = fs();
    assert_eq!(allocate_cluster_ntfs(&volume), Some(32768));
    READS.lock().unwrap().clear();
    assert_eq!(allocate_cluster_ntfs(&volume), Some(32769));
    assert_eq!(std::mem::take(&mut *READS.lock().unwrap()), [160]);

    release_ntfs_runs(&volume, &[(4112, 1)]).unwrap();
    assert_eq!(allocate_cluster_ntfs(&volume), Some(4112));
}
'''.replace('FUNCTIONS', functions)
        with tempfile.TemporaryDirectory(prefix='nt61-bitmap-') as directory:
            src=pathlib.Path(directory)/'bitmap.rs'
            binary=pathlib.Path(directory)/'bitmap'
            src.write_text(harness)
            built=subprocess.run(['rustc','--edition=2021','--test',str(src),'-o',str(binary)],capture_output=True,text=True)
            self.assertEqual(built.returncode,0,built.stderr)
            ran=subprocess.run([str(binary), '--test-threads=1'],capture_output=True,text=True)
            self.assertEqual(ran.returncode,0,ran.stdout+ran.stderr)
