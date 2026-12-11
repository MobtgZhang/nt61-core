//! Protocol regression harness for the actual VirtIO GPU implementation.
//! rustc --edition=2021 --test scripts/tests/virtio_gpu.rs -o /tmp/nt61-gpu-tests
#![allow(dead_code, unused_unsafe)]
use std::sync::Mutex;
mod ke { pub mod sync {
    pub struct Spinlock<T>(std::sync::Mutex<T>);
    impl<T> Spinlock<T> {
        pub const fn new(v: T) -> Self { Self(std::sync::Mutex::new(v)) }
        pub fn lock(&self) -> std::sync::MutexGuard<'_, T> { self.0.lock().unwrap() }
    }
}}
mod hal { pub mod serial {
    pub fn write_string_always(_: &str) {}
    pub fn write_hex_u64_always(_: u64) {}
}}
mod mm { pub fn virt_to_phys(p: u64) -> Option<u64> { Some(p) } }
const FEATURE_VERSION_1: u64 = 1 << 32;
mod status { pub const ACKNOWLEDGE: u8=1; pub const DRIVER:u8=2; pub const DRIVER_OK:u8=4;
    pub const FEATURES_OK:u8=8; pub const FAILED:u8=128; }
trait Transport {
    unsafe fn reset(&mut self);
    unsafe fn write_status(&mut self, s:u8);
    unsafe fn read_status(&self) -> u8;
    unsafe fn read_device_features(&self) -> u64;
    unsafe fn write_driver_features(&mut self, f:u64);
    unsafe fn max_queue_size(&self, _:u16) -> u32;
    unsafe fn setup_queue(&mut self, _:u16, _: &queue::QueueLayout) -> bool;
    unsafe fn config_read_u32(&self, _:u64) -> u32;
    unsafe fn notify(&mut self, _:u16);
}
#[derive(Default)]
struct Wire { current: Vec<u8>, response:usize, used:Option<(u16,usize)>, commands:Vec<Vec<u8>> }
static WIRE: Mutex<Wire> = Mutex::new(Wire { current:Vec::new(), response:0, used:None, commands:Vec::new() });
static TEST_LOCK: Mutex<()> = Mutex::new(());
mod queue {
    pub struct QueueBuffer { pub data:*mut u8, pub len:usize, pub device_writable:bool }
    impl QueueBuffer { pub fn new(data:*mut u8,len:usize,device_writable:bool)->Self {Self{data,len,device_writable}} }
    pub struct QueueLayout;
    impl QueueLayout {
        pub fn allocate(n:u16)->Option<Self> { (n>=3).then_some(Self) }
        pub fn add_chain(&mut self, b:&[QueueBuffer])->Option<u16> {
            let mut wire=super::WIRE.lock().unwrap();
            wire.current=unsafe {std::slice::from_raw_parts(b[0].data,b[0].len)}.to_vec();
            let last=b.last().unwrap(); assert!(last.device_writable);
            wire.response=last.data as usize;
            Some(0)
        }
        pub fn pop_used(&mut self)->Option<(u16,usize)> {super::WIRE.lock().unwrap().used.take()}
        pub fn debug_descriptor(&self,_:u16)->(u64,u32,u16,u16) {(0,0,0,0)}
    }
}
mod pci {
    pub struct PciTransport {pub features:u64,pub status:u8,pub resets:usize,
        pub reject_features:bool,pub reject_scanout_blob:bool,pub response_len:usize,pub withhold:bool}
    impl Default for PciTransport {fn default()->Self {Self{features:super::FEATURE_VERSION_1,
        status:0,resets:0,reject_features:false,reject_scanout_blob:false,response_len:24,withhold:false}}}
    impl super::Transport for PciTransport {
        unsafe fn reset(&mut self) { self.status=0;self.resets+=1; super::WIRE.lock().unwrap().used=None; }
        unsafe fn write_status(&mut self,s:u8) {self.status=if self.reject_features {s & !8} else{s};}
        unsafe fn read_status(&self)->u8 {self.status}
        unsafe fn read_device_features(&self)->u64 {self.features}
        unsafe fn write_driver_features(&mut self,_:u64) {}
        unsafe fn max_queue_size(&self,_:u16)->u32 {64}
        unsafe fn setup_queue(&mut self,_:u16,_:&super::queue::QueueLayout)->bool {true}
        unsafe fn config_read_u32(&self,_:u64)->u32 {1}
        unsafe fn notify(&mut self,_:u16) {
            let mut w=super::WIRE.lock().unwrap();let request=w.current.clone();
            let command=u32::from_le_bytes(request[..4].try_into().unwrap());
            w.commands.push(request);
            // Deliberately do not write bytes for malformed/absent responses.
            if self.withhold {return;}
            if self.response_len>=24 {
                let response=if self.reject_scanout_blob && command==super::driver::CMD_SET_SCANOUT_BLOB {0x1200u32} else {0x1100u32};
                (w.response as *mut u32).write_volatile(response);
            }
            w.used=Some((0,self.response_len));
        }
    }
}
#[path="../../crates/drivers/src/drivers/virtio/gpu.rs"]
mod driver;
fn start(t:&mut pci::PciTransport)->driver::VirtioGpu {
    *WIRE.lock().unwrap()=Wire::default();
    unsafe {driver::VirtioGpu::probe(0,t).unwrap()}
}
fn word(b:&[u8],p:usize)->u32 {u32::from_le_bytes(b[p..p+4].try_into().unwrap())}
#[test]
fn real_driver_clips_damage_and_uses_full_stride_offsets() {
    let _guard=TEST_LOCK.lock().unwrap();let mut t=pci::PciTransport::default();let mut g=start(&mut t);
    let pixels=vec![0u8;100*80*4];assert!(unsafe {g.initialize_display(&mut t,0,pixels.as_ptr(),100,80)});
    WIRE.lock().unwrap().commands.clear();assert!(g.present_region(&mut t,95,78,20,20));
    let w=WIRE.lock().unwrap();assert_eq!(w.commands.len(),2);let b=&w.commands[0];
    assert_eq!(word(b,0),driver::CMD_TRANSFER_TO_HOST_2D);assert_eq!((word(b,24),word(b,28),word(b,32),word(b,36)),(95,78,5,2));
    assert_eq!(u64::from_le_bytes(b[40..48].try_into().unwrap()),(78*100+95)*4);
    assert_eq!(word(&w.commands[1],0),driver::CMD_RESOURCE_FLUSH);drop(w);
    WIRE.lock().unwrap().commands.clear();assert!(g.present_region(&mut t,100,0,1,1));assert!(WIRE.lock().unwrap().commands.is_empty());
}
#[test]
fn rejects_unnegotiated_features() {
    let _guard=TEST_LOCK.lock().unwrap();
    let mut t=pci::PciTransport{features:0,..Default::default()};assert!(unsafe {driver::VirtioGpu::probe(0,&mut t)}.is_none());
    t.features=FEATURE_VERSION_1;t.reject_features=true;assert!(unsafe {driver::VirtioGpu::probe(0,&mut t)}.is_none());
}
#[test]
fn rejected_optional_blob_is_released_before_2d_fallback() {
    let _guard=TEST_LOCK.lock().unwrap();let mut t=pci::PciTransport{features:FEATURE_VERSION_1|driver::F_RESOURCE_BLOB,reject_scanout_blob:true,..Default::default()};let mut g=start(&mut t);
    let pixels=vec![0u8;64*64*4];assert!(unsafe {g.initialize_display(&mut t,0,pixels.as_ptr(),64,64)});
    let w=WIRE.lock().unwrap();let commands:Vec<_>=w.commands.iter().map(|b|word(b,0)).collect();
    assert_eq!(commands,vec![driver::CMD_RESOURCE_CREATE_BLOB,driver::CMD_SET_SCANOUT_BLOB,driver::CMD_RESOURCE_UNREF,driver::CMD_RESOURCE_CREATE_2D,driver::CMD_RESOURCE_ATTACH_BACKING,driver::CMD_SET_SCANOUT,driver::CMD_TRANSFER_TO_HOST_2D,driver::CMD_RESOURCE_FLUSH]);
}
#[test]
fn short_response_resets_device_and_cannot_reuse_stale_success() {
    let _guard=TEST_LOCK.lock().unwrap();let mut t=pci::PciTransport::default();let mut g=start(&mut t);
    let pixels=vec![0u8;64*64*4];assert!(unsafe {g.initialize_display(&mut t,0,pixels.as_ptr(),64,64)});
    let resets=t.resets;t.response_len=0;assert!(!g.present_region(&mut t,0,0,1,1));assert_eq!(t.resets,resets+1);
    let count=WIRE.lock().unwrap().commands.len();assert!(!g.present_display(&mut t));assert_eq!(WIRE.lock().unwrap().commands.len(),count);
}
#[test]
fn timeout_resets_before_dma_storage_can_be_reused() {
    let _guard=TEST_LOCK.lock().unwrap();let mut t=pci::PciTransport::default();let mut g=start(&mut t);
    let pixels=vec![0u8;64*64*4];assert!(unsafe {g.initialize_display(&mut t,0,pixels.as_ptr(),64,64)});
    t.withhold=true;let resets=t.resets;assert!(!g.present_display(&mut t));assert_eq!(t.resets,resets+1);
    assert!(!g.present_display(&mut t));
}
