"""Exercise shipping VirtIO block requests and DMA rings with a device emulator."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class VirtioBlockChecks(unittest.TestCase):
    def test_real_descriptor_io_and_feature_negotiation(self):
        source = r'''#![allow(dead_code)]
extern crate alloc;
mod hal {
 pub mod pit {
    use std::cell::{Cell, RefCell};
    type Deferred = Option<(u64, Box<dyn FnOnce()>)>;
    thread_local! {
        static CLOCK: Cell<u64> = const { Cell::new(0) };
        static COMPLETION: RefCell<Deferred> = const { RefCell::new(None) };
    }
    pub fn defer(delay: u64, callback: impl FnOnce() + 'static) {
        COMPLETION.with(|slot| slot.replace(Some((CLOCK.get() + delay, Box::new(callback)))));
    }
    pub fn cancel() { COMPLETION.with(|slot| slot.replace(None)); }
    pub fn get_system_time_ms() -> u64 {
        let now = CLOCK.get();
        CLOCK.set(now + 1);
        COMPLETION.with(|slot| {
            let ready = slot.borrow().as_ref().is_some_and(|(due, _)| now >= *due);
            if ready { slot.take().unwrap().1(); }
        });
        now
    }
 }
 pub mod common { pub mod pci {
    pub struct PciDevice {pub vendor_id:u16,pub device_id:u16,pub bus:u8,pub device:u8,pub function:u8}
    pub fn enumerate()->Vec<PciDevice> {(0..2).map(|i|PciDevice{vendor_id:0x1af4,device_id:0x1042,bus:0,device:i,function:0}).collect()}
 }}
 pub mod serial {
    pub fn write_string_always(_: &str) {}
    pub fn write_hex_u64_always(_: u64) {}
}}
mod mm {
    pub fn allocate_pages(n:u64)->Option<u64> {
        let layout=std::alloc::Layout::from_size_align(n as usize*4096,4096).ok()?;
        let p=unsafe{std::alloc::alloc_zeroed(layout)};
        (!p.is_null()).then_some(p as u64)
    }
    pub fn free_pages(p:u64,n:u64) { unsafe {
        std::alloc::dealloc(p as *mut u8,std::alloc::Layout::from_size_align(n as usize*4096,4096).unwrap());
    }}
    pub fn virt_to_phys(p:u64)->Option<u64> { Some(p) }
    pub mod syspte {
        pub fn map_io_space(p:u64,_:u64)->Option<u64> { Some(p) }
        pub fn release_system_ptes(_:u64,_:u64) {}
    }
    pub mod vas { pub fn refresh_kernel_mappings(_:u64) {} }
}
mod arch {
    pub fn identity_map_region(_:u64,_:u64)->bool { true }
    pub fn read_current_page_root()->u64 { 0 }
}
mod virtio {
    pub const FEATURE_VERSION_1:u64=1<<32;
    pub mod status { pub const ACKNOWLEDGE:u8=1; pub const DRIVER:u8=2;
        pub const DRIVER_OK:u8=4; pub const FEATURES_OK:u8=8; pub const FAILED:u8=128; }
    #[path="ROOT/crates/drivers/src/drivers/virtio/queue.rs"] pub mod queue;
    #[path="ROOT/crates/drivers/src/drivers/virtio/blk.rs"] pub mod blk;
    pub trait Transport {
        unsafe fn reset(&mut self);
        unsafe fn read_device_features(&mut self)->u64;
        unsafe fn write_driver_features(&mut self,f:u64);
        unsafe fn read_status(&mut self)->u8;
        unsafe fn write_status(&mut self,s:u8);
        unsafe fn max_queue_size(&mut self,i:u16)->u32;
        unsafe fn setup_queue(&mut self,i:u16,q:&queue::QueueLayout)->bool;
        unsafe fn notify(&mut self,i:u16);
        unsafe fn config_read_u64(&self,o:u64)->u64;
    }
}
mod ke {pub mod sync {
    pub struct Spinlock<T>(std::sync::Mutex<T>);
    // Match the kernel lock contract for the queue's owned raw DMA pointers.
    unsafe impl<T> Sync for Spinlock<T> {}
    impl<T> Spinlock<T> {
        pub const fn new(value:T)->Self {Self(std::sync::Mutex::new(value))}
        pub fn lock(&self)->std::sync::MutexGuard<'_,T>{self.0.lock().unwrap()}
    }
}}
mod drivers {
    pub mod virtio {
        pub use crate::virtio::*;
        pub mod pci {pub type PciTransport=crate::Device;}
    }
    pub mod storage {
        pub mod disk {pub struct DiskInfo {pub sector_count:u64}}
        #[path="ROOT/crates/drivers/src/drivers/storage/virtio_disk.rs"] pub mod virtio_disk;
    }
}
use virtio::{blk::*,queue::*,Transport};
struct Device { offered:u64, accepted:u64, status:u8, desc:u64, avail:u64,
    used:u64, seen:u16, num:u16, disk:Vec<u8>, calls:usize, error:bool, short:bool, stuck_reset:bool, flush_delay:u64 }
impl Device { fn new(ro:bool)->Self { Self {
    offered:(1<<32)|(1<<9)|(1<<6)|if ro{1<<5}else{0},accepted:0,status:0,
    desc:0,avail:0,used:0,seen:0,num:0,disk:vec![0;8*512],calls:0,error:false,short:false,stuck_reset:false,flush_delay:0,
}}}
impl Device {
    pub unsafe fn probe(_:u64,_:u8,_:u8,_:u8)->Option<Self>{Some(Self::new(false))}
}
impl Transport for Device {
    unsafe fn reset(&mut self){if !self.stuck_reset {self.status=0;hal::pit::cancel();}}
    unsafe fn read_device_features(&mut self)->u64{self.offered}
    unsafe fn write_driver_features(&mut self,f:u64){assert_eq!(f&!self.offered,0);self.accepted=f;}
    unsafe fn read_status(&mut self)->u8{self.status}
    unsafe fn write_status(&mut self,s:u8){self.status=s;}
    unsafe fn max_queue_size(&mut self,_:u16)->u32{256}
    unsafe fn setup_queue(&mut self,i:u16,q:&QueueLayout)->bool{
        assert_eq!(i,0); self.num=q.num(); self.desc=q.desc_physical().unwrap();
        self.avail=q.avail_physical().unwrap();self.used=q.used_physical().unwrap();true
    }
    unsafe fn config_read_u64(&self,o:u64)->u64{assert_eq!(o,0);8}
    unsafe fn notify(&mut self,i:u16){
        assert_eq!(i,0);self.calls+=1;
        let avail=self.avail as *const u16;
        let next=std::ptr::read_volatile(avail.add(1));assert_eq!(next,self.seen.wrapping_add(1));
        let head=std::ptr::read_volatile(avail.add(2+self.seen as usize%self.num as usize));
        let descriptors=self.desc as *const Descriptor;
        let h=*descriptors.add(head as usize); assert_eq!(h.len,16); assert_eq!(h.flags,VRING_DESC_F_NEXT);
        let header=std::ptr::read(h.addr as *const RequestHeader);
        let data=*descriptors.add(h.next as usize);
        let status=if header.req_type==TYPE_FLUSH{assert_eq!(self.accepted&(1<<9),1<<9);data}else{
            assert_eq!(data.len,512);assert!(header.sector<8);
            let from=header.sector as usize*512;
            if header.req_type==TYPE_IN{
                assert_eq!(data.flags,VRING_DESC_F_NEXT|VRING_DESC_F_WRITE);
                std::ptr::copy_nonoverlapping(self.disk[from..].as_ptr(),data.addr as *mut u8,512);
            }else{
                assert_eq!(header.req_type,TYPE_OUT);assert_eq!(self.accepted&(1<<5),0);
                assert_eq!(data.flags,VRING_DESC_F_NEXT);
                std::ptr::copy_nonoverlapping(data.addr as *const u8,self.disk[from..].as_mut_ptr(),512);
            }
            *descriptors.add(data.next as usize)
        };
        assert_eq!((status.len,status.flags),(1,VRING_DESC_F_WRITE));
        std::ptr::write_volatile(status.addr as *mut u8,if self.error{1}else{0});
        let len=if self.short{0}else if header.req_type==TYPE_IN{513}else{1};
        let used=(self.used+4)as *mut UsedElement;
        let element=used.add(self.seen as usize%self.num as usize);
        let index=(self.used+2)as *mut u16;
        self.seen=self.seen.wrapping_add(1);
        let seen=self.seen;
        let complete=move || {
            std::ptr::write_volatile(element,UsedElement{id:head as u32,len});
            std::ptr::write_volatile(index,seen);
        };
        if header.req_type == TYPE_FLUSH && self.flush_delay != 0 {
            hal::pit::defer(self.flush_delay, complete);
        } else { complete(); }
    }
}
#[test]fn read_write_flush_bounds_and_queue_reuse(){
    let mut dev=Device::new(false);let mut blk=unsafe{VirtioBlk::probe(0,&mut dev)}.unwrap();
    assert_eq!(dev.accepted,(1<<32)|(1<<9)|(1<<6));assert!(blk.has_flush());assert!(blk.has_blk_size());
    for n in 0..300u16 {
        let bytes=vec![(n%255)as u8;1024];
        assert!(unsafe{blk.write_sectors(&mut dev,3,&bytes)});
        let mut read=vec![0;1024];assert!(unsafe{blk.read_sectors(&mut dev,3,&mut read)});assert_eq!(bytes,read);
    }
    assert!(unsafe{blk.flush(&mut dev)});
    let calls=dev.calls;
    for (lba,len) in [(8,512),(7,1024),(u64::MAX,512),(0,513)] {
        assert!(!unsafe{blk.read_sectors(&mut dev,lba,&mut vec![0;len])});
        assert!(!unsafe{blk.write_sectors(&mut dev,lba,&vec![0;len])});
    }
    assert_eq!(dev.calls,calls,"invalid ranges must never reach the device");
}
#[test]fn readonly_and_device_errors_do_not_claim_success(){
    let mut dev=Device::new(true);let mut blk=unsafe{VirtioBlk::probe(0,&mut dev)}.unwrap();
    assert_eq!(dev.accepted&(1<<5),1<<5);
    assert!(!unsafe{blk.write_sectors(&mut dev,0,&[42;512])});assert_eq!(dev.calls,0);
    assert!(unsafe{blk.read_sectors(&mut dev,0,&mut [0;512])});
    dev.error=true;assert!(!unsafe{blk.read_sectors(&mut dev,0,&mut [0;512])});
    dev.error=false;dev.short=true;assert!(!unsafe{blk.read_sectors(&mut dev,0,&mut [0;512])});
    let calls=dev.calls;dev.short=false;
    assert!(!unsafe{blk.read_sectors(&mut dev,0,&mut [0;512])});assert_eq!(dev.calls,calls);
}
#[test]fn failed_reset_cannot_negotiate_or_submit_requests(){
    let mut dev=Device::new(false);dev.status=4;dev.stuck_reset=true;
    assert!(unsafe{VirtioBlk::probe(0,&mut dev)}.is_none());
    assert_eq!(dev.accepted,0);assert_eq!(dev.calls,0);assert_eq!(dev.desc,0);
}
#[test]fn asynchronous_flush_uses_a_monotonic_deadline_and_fails_closed(){
    let mut dev=Device::new(false);
    let mut blk=unsafe{VirtioBlk::probe(0,&mut dev)}.unwrap();
    dev.flush_delay=250;
    assert!(unsafe{blk.flush(&mut dev)});
    dev.flush_delay=60_000;
    assert!(!unsafe{blk.flush(&mut dev)});
    let calls=dev.calls;
    assert!(!unsafe{blk.read_sectors(&mut dev,0,&mut [0;512])});
    assert_eq!(dev.calls,calls,"a timed-out DMA queue must not be reused");
}
#[test]fn disk_adapter_preserves_partial_sectors_and_disk_identity(){
    use drivers::storage::virtio_disk as disks;
    disks::init();disks::init();assert_eq!(disks::count(),2);
    assert_eq!(disks::info(0).unwrap().sector_count,8);
    assert_eq!(disks::write(0,0,&[0x11;1024]),1024);
    assert_eq!(disks::write(0,510,&[0xaa,0xbb,0xcc,0xdd]),4);
    let mut bytes=[0;1024];assert_eq!(disks::read(0,0,&mut bytes),1024);
    assert!(bytes[..510].iter().all(|b|*b==0x11));
    assert_eq!(&bytes[510..514],&[0xaa,0xbb,0xcc,0xdd]);
    assert!(bytes[514..].iter().all(|b|*b==0x11));
    let mut other=[1;512];assert_eq!(disks::read(1,0,&mut other),512);assert_eq!(other,[0;512]);
    let mut crossing=[0;7];assert_eq!(disks::read(0,508,&mut crossing),7);
    assert_eq!(crossing,[0x11,0x11,0xaa,0xbb,0xcc,0xdd,0x11]);
    assert_eq!(disks::write(0,4095,&[1,2]),0);
    assert_eq!(disks::read(0,u64::MAX,&mut [0]),0);
    assert_eq!(disks::write(2,0,&[1]),0);assert!(disks::info(2).is_none());
    assert_eq!(disks::read(0,0,&mut bytes),1024);
    assert_eq!(&bytes[510..514],&[0xaa,0xbb,0xcc,0xdd]);
}
'''.replace("ROOT", str(ROOT))
        with tempfile.TemporaryDirectory(prefix="nt61-vblk-") as directory:
            path = pathlib.Path(directory) / "block.rs"
            path.write_text(source)
            binary = path.with_suffix("")
            built = subprocess.run(["rustc", "--edition=2021", "--test", str(path), "-o", str(binary)], capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stderr)
            ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)


if __name__ == "__main__":
    unittest.main()
