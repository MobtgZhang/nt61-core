"""Exercise shipping DiskPart, partition and volume managers on an in-memory disk."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class DiskPartBackend(unittest.TestCase):
    def test_real_mbr_changes_and_rescan(self):
        source = r'''#![allow(dead_code,unused_variables)]
extern crate alloc;
extern crate self as spin;
pub struct Mutex<T>(std::sync::Mutex<T>);
impl<T> Mutex<T>{pub const fn new(v:T)->Self{Self(std::sync::Mutex::new(v))}pub fn lock(&self)->std::sync::MutexGuard<'_,T>{self.0.lock().unwrap()}}
mod ke{pub mod sync{pub type Spinlock<T>=crate::Mutex<T>;}}
mod io{pub struct DeviceObject;pub struct DriverObject;}
mod hal{pub mod serial{pub fn write_char(_:u8){}}}
mod drivers{
 pub mod storage{#[path="ROOT/crates/drivers/src/drivers/storage/disk.rs"]pub mod disk;}
 #[path="ROOT/crates/drivers/src/drivers/partmgr/mod.rs"]pub mod partmgr;
 #[path="ROOT/crates/drivers/src/drivers/volmgr/mod.rs"]pub mod volmgr;
}
mod fs{
 pub fn sys_ramdisk_read(_:u64,b:&mut[u8])->usize{if crate::MIRROR.load(std::sync::atomic::Ordering::Relaxed){b[..512].fill(0);b[3..7].copy_from_slice(b"NTFS");512}else{0}}
 pub fn esp_ramdisk_read(_:u64,_:&mut[u8])->usize{0}
 pub mod mount{
  pub struct FilesystemType;
  impl FilesystemType{pub fn as_str(&self)->&str{"NTFS"}}
  pub struct MountPoint{pub mounted:bool,pub disk_index:usize,pub partition_index:u32,pub volume_name:String,pub drive_letter:char,pub volume_label:String,pub filesystem_type:FilesystemType,pub bootable:bool}
  pub fn list_all_mount_points()->Vec<MountPoint>{vec![
   MountPoint{mounted:true,disk_index:0,partition_index:1,volume_name:"boot".into(),drive_letter:'C',volume_label:"System".into(),filesystem_type:FilesystemType,bootable:true},
   MountPoint{mounted:crate::MOUNT.load(std::sync::atomic::Ordering::Relaxed),disk_index:1,partition_index:1,volume_name:"different partition name".into(),drive_letter:'D',volume_label:"資料disk".into(),filesystem_type:FilesystemType,bootable:false}]}
 }
 #[path="ROOT/crates/fs/src/fs/diskpart.rs"]pub mod diskpart;
}
use drivers::{storage::disk,partmgr,volmgr};
struct Backend;
static MIRROR:std::sync::atomic::AtomicBool=std::sync::atomic::AtomicBool::new(false);
static MOUNT:std::sync::atomic::AtomicBool=std::sync::atomic::AtomicBool::new(false);
static MBR:Mutex<[[u8;512];2]>=Mutex::new([[0;512];2]);
static BACKEND:Backend=Backend;
impl disk::DiskBackend for Backend{
 unsafe fn init(&self){}
 fn disk_count(&self)->usize{2}
 fn get_disk(&self,i:usize)->Option<disk::DiskInfo>{(i<2).then_some(disk::DiskInfo{sector_count:131072})}
 fn disk_read(&self,i:usize,o:u64,n:usize,b:&mut[u8])->usize{if i>=2||n>b.len(){return 0}b[..n].fill(0);if o==0&&n==512{b[..n].copy_from_slice(&MBR.lock()[i]);}else if i==1&&o==2048*512&&n==512&&MIRROR.load(std::sync::atomic::Ordering::Relaxed){b[3..7].copy_from_slice(b"NTFS");}n}
 fn disk_write(&self,i:usize,o:u64,n:usize,b:&[u8])->usize{assert_eq!((o,n),(0,512));MBR.lock()[i].copy_from_slice(b);n}
 fn smoke_test(&self)->bool{true}fn read_count(&self)->u32{0}fn write_count(&self)->u32{0}
}
fn run(s:&mut fs::diskpart::DiskPartState,c:&str)->String{fs::diskpart::execute_command(c,s).unwrap()}
#[test]fn partition_lifecycle_uses_disk_bytes_and_stable_snapshots(){
 unsafe{disk::register_backend(&BACKEND)};
 let mut s=fs::diskpart::DiskPartState::new();
 run(&mut s,"select disk 0");let original=MBR.lock()[0];
 assert!(fs::diskpart::execute_command("clean",&mut s).is_err());assert_eq!(MBR.lock()[0],original);
 run(&mut s,"select disk 1");run(&mut s,"clean");assert_eq!(MBR.lock()[1][510..512],[0x55,0xaa]);
 for c in ["select disk 0 ignored","list disk ignored","delete partition override","active ignored","create partition primary size=999999"]{
  let before=MBR.lock()[1];assert!(fs::diskpart::execute_command(c,&mut s).is_err(),"{c}");assert_eq!(MBR.lock()[1],before);
 }
 run(&mut s,"create partition primary size=4");assert_eq!(s.focus(),[1,1,u32::MAX]);
 let bytes=MBR.lock()[1];assert_eq!(u32::from_le_bytes(bytes[454..458].try_into().unwrap()),2048);assert_eq!(u32::from_le_bytes(bytes[458..462].try_into().unwrap()),8192);
 partmgr::init();partmgr::init();assert_eq!(partmgr::list_for_disk(1).len(),1,"rescans must not duplicate entries");
 MOUNT.store(true,std::sync::atomic::Ordering::Relaxed);
 let report=run(&mut s,"list volume");assert!(report.contains("D    資料disk"),"{report}");
 let report=run(&mut s,"detail disk");assert!(report.contains("資料disk"),"{report}");
 MOUNT.store(false,std::sync::atomic::Ordering::Relaxed);
 MIRROR.store(true,std::sync::atomic::Ordering::Relaxed);
 let original=MBR.lock()[1];assert!(fs::diskpart::execute_command("clean",&mut s).is_err(),"RAM mirror boot disk must be protected even without mount records");assert_eq!(MBR.lock()[1],original);
 MIRROR.store(false,std::sync::atomic::Ordering::Relaxed);
 run(&mut s,"rescan");assert_eq!(partmgr::list_for_disk(1).len(),1);
 run(&mut s,"active");assert_eq!(partmgr::list_for_disk(1)[0].boot_indicator,0x80);
 run(&mut s,"create partition primary size=2");assert_eq!(partmgr::list_for_disk(1).len(),2);assert_eq!(volmgr::list_all().iter().filter(|v|v.valid).count(),2);
 run(&mut s,"delete partition");assert_eq!(s.focus(),[1,u32::MAX,u32::MAX]);assert_eq!(partmgr::list_for_disk(1).len(),1);assert_eq!(volmgr::list_all().iter().filter(|v|v.valid).count(),1);
 run(&mut s,"create partition primary size=1");assert_eq!(s.focus()[1],2,"reuse the empty slot");
 assert_eq!(partmgr::list_for_disk(1)[1].starting_offset,10240);
 run(&mut s,"select volume 0");run(&mut s,"delete volume");assert_eq!(partmgr::list_for_disk(1).len(),1,"volume resolves by disk and LBA, not its unrelated name");
 run(&mut s,"select partition 2");run(&mut s,"clean");assert_eq!(s.focus(),[1,u32::MAX,u32::MAX]);assert!(partmgr::list_for_disk(1).is_empty());assert!(volmgr::list_all().is_empty());
 for c in ["format fs=ntfs quick","assign letter=d","convert gpt","attributes disk set readonly"]{assert!(fs::diskpart::execute_command(c,&mut s).is_err(),"{c}");}
 MBR.lock()[1][450]=0xee;
 let before=MBR.lock()[1];assert!(fs::diskpart::execute_command("clean",&mut s).is_err());assert_eq!(MBR.lock()[1],before);
}
'''.replace("ROOT", str(ROOT))
        with tempfile.TemporaryDirectory(prefix="nt61-diskpart-") as directory:
            path = pathlib.Path(directory) / "diskpart.rs"
            path.write_text(source)
            binary = path.with_suffix("")
            built = subprocess.run(["rustc", "--edition=2021", "--test", str(path), "-o", str(binary)], capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stderr)
            ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)


if __name__ == "__main__":
    unittest.main()
