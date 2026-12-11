//! Real image fault walker/atomic install against host-backed physical pages.
#![allow(dead_code)]
use std::collections::BTreeMap;
use std::sync::{Mutex,Arc,Barrier};
use std::sync::atomic::{AtomicU64,Ordering};
#[repr(align(4096))] struct Page([u8;4096]);
struct State {pages:BTreeMap<u64,Box<Page>>,budget:usize,fail_alias:bool,invalidations:Vec<u64>,barrier:Option<Arc<Barrier>>}
static STATE:Mutex<State>=Mutex::new(State{pages:BTreeMap::new(),budget:10,fail_alias:false,invalidations:Vec::new(),barrier:None});
#[derive(Clone,Copy)] pub struct AccessFlags {read:bool,write:bool,execute:bool,user:bool,reserved_bit:bool,instruction_fetch:bool}
#[derive(Debug,PartialEq,Eq)] pub enum FaultStatus {Handled,CheckVad,AccessViolation,OutOfMemory}
#[path="../../crates/ntoskrnl/src/mm/access_fault/image_zero.rs"] mod image_zero;
mod mm {
    pub mod vad {
        #[derive(PartialEq)] pub enum VadType {VadImage,VadRoot}
        #[derive(PartialEq)] pub struct VadProtection(u8);
        impl VadProtection {pub const READWRITE:Self=Self(4);pub const READONLY:Self=Self(1);}
        pub struct VadFlags(pub u32);
        impl VadFlags {
            pub const SEC_COMMIT:Self=Self(0x40);
            pub fn contains(&self,f:Self)->bool {self.0&f.0!=0}
            pub fn is_guard(&self)->bool {self.0&0x20000000!=0}
        }
        pub struct VadEntry {pub start:u64,pub end:u64,pub flags:VadFlags,pub vad_type:VadType,pub protection:VadProtection}
        impl VadEntry {pub fn contains(&self,va:u64)->bool {va>=self.start&&va<self.end}}
    }
    pub mod pfn {
        pub fn allocate_pfn()->Option<u64> {
            let mut s=crate::STATE.lock().unwrap(); if s.pages.len()>=s.budget {return None;}
            let page=Box::new(crate::Page([0xa5;4096])); let pa=page.0.as_ptr() as u64;
            s.pages.insert(pa,page);Some(pa>>12)
        }
        pub fn free_pfn(pfn:u64) {assert!(crate::STATE.lock().unwrap().pages.remove(&(pfn<<12)).is_some());}
    }
    pub mod vas {
        pub fn invalidate_tlb(va:u64) {crate::STATE.lock().unwrap().invalidations.push(va);}
        pub fn user_mapping_available(va:u64,size:u64)->bool {va>=4096 && va+size<1<<47}
        pub fn current_root()->u64 {crate::MIRROR_ROOT.load(crate::Ordering::SeqCst)}
    }
    pub mod vm {
        pub struct Guard(pub u64);
        impl Guard {pub fn va(&self)->u64 {self.0}}
        impl Drop for Guard {
            fn drop(&mut self) {
                let barrier={let s=crate::STATE.lock().unwrap();if s.pages.contains_key(&self.0) {s.barrier.clone()}else{None}};
                if let Some(barrier)=barrier {barrier.wait();}
            }
        }
        pub fn direct_map_guard(pa:u64,size:u64)->Result<Guard,()> {
            assert_eq!(size,4096);assert_eq!(pa&4095,0);
            let s=crate::STATE.lock().unwrap();
            if s.fail_alias&&s.pages.contains_key(&pa) {Err(())}else{Ok(Guard(pa))}
        }
    }
}
const READ:AccessFlags=AccessFlags{read:true,write:false,execute:false,user:true,reserved_bit:false,instruction_fetch:false};
const WRITE:AccessFlags=AccessFlags{read:false,write:true,..READ};
fn reset() {*STATE.lock().unwrap()=State{pages:BTreeMap::new(),budget:10,fail_alias:false,invalidations:Vec::new(),barrier:None};}
#[repr(align(4096))] struct Table([AtomicU64;512]);
struct Space {tables:Vec<Box<Table>>}
impl Space {
    fn new()->Self {
        let tables:Vec<_>=(0..4).map(|_|Box::new(Table(std::array::from_fn(|_|AtomicU64::new(0))))).collect();
        for i in 0..3 {tables[i].0[0].store(tables[i+1].0.as_ptr() as u64|7,Ordering::SeqCst);}
        tables[3].0[1].store(0x80,Ordering::SeqCst); Self{tables}
    }
    fn root(&self)->u64 {self.tables[0].0.as_ptr() as u64}
    fn leaf(&self)->u64 {self.tables[3].0[1].load(Ordering::SeqCst)}
    fn resolve(&self,access:AccessFlags,vad:&mm::vad::VadEntry)->Option<FaultStatus> {image_zero::resolve(self.root(),4097,access,vad)}
}
fn vad()->mm::vad::VadEntry {use mm::vad::*;VadEntry{start:4096,end:8192,flags:VadFlags::SEC_COMMIT,vad_type:VadType::VadImage,protection:VadProtection::READWRITE}}
#[test] fn first_read_is_zero_writable_user_nx_and_not_dirty() {
    reset();let space=Space::new();assert_eq!(space.resolve(READ,&vad()),Some(FaultStatus::Handled));
    let value=space.leaf(); assert_eq!(value&((1<<63)|0xfff),(1<<63)|0x27);
    let s=STATE.lock().unwrap();assert_eq!(s.pages.len(),1);assert!(s.pages[&(value&0x000fffffffffF000)].0.iter().all(|&b|b==0));
    assert_eq!(s.invalidations,[4096]);
}
#[test] fn first_write_sets_dirty_and_present_leaf_returns_to_protection_handler() {
    reset();let space=Space::new();assert_eq!(space.resolve(WRITE,&vad()),Some(FaultStatus::Handled));
    assert_eq!(space.leaf()&0xfff,0x67); assert_eq!(space.resolve(READ,&vad()),None);
}
#[test] fn execute_kernel_reserved_and_missing_access_never_allocate() {
    reset();let space=Space::new();
    for access in [AccessFlags{execute:true,..READ},AccessFlags{instruction_fetch:true,..READ},
        AccessFlags{user:false,..READ},AccessFlags{reserved_bit:true,..READ},AccessFlags{read:false,..READ}] {
        assert_eq!(space.resolve(access,&vad()),Some(FaultStatus::AccessViolation));
    }
    assert_eq!(space.leaf(),0x80); assert!(STATE.lock().unwrap().pages.is_empty());
}
#[test] fn commitment_type_guard_and_protection_are_checked() {
    reset();let space=Space::new();
    let mut v=vad();v.flags=mm::vad::VadFlags(0);assert_eq!(space.resolve(READ,&v),Some(FaultStatus::AccessViolation));
    let mut v=vad();v.vad_type=mm::vad::VadType::VadRoot;assert_eq!(space.resolve(READ,&v),Some(FaultStatus::AccessViolation));
    let mut v=vad();v.protection=mm::vad::VadProtection::READONLY;assert_eq!(space.resolve(WRITE,&v),Some(FaultStatus::AccessViolation));
    let mut v=vad();v.flags=mm::vad::VadFlags(0x20000040);assert_eq!(space.resolve(READ,&v),Some(FaultStatus::CheckVad));
    let mut v=vad();v.start=8192;assert_eq!(space.resolve(READ,&v),Some(FaultStatus::AccessViolation));
    assert!(STATE.lock().unwrap().pages.is_empty());
}
#[test] fn holes_pagefile_transition_and_supervisor_parents_are_preserved() {
    reset();let space=Space::new();
    for raw in [0,0x20,0x200,0x400,0x800,0x1000_0000_0080] {
        space.tables[3].0[1].store(raw,Ordering::SeqCst);
        assert_eq!(space.resolve(READ,&vad()),Some(FaultStatus::AccessViolation));assert_eq!(space.leaf(),raw);
    }
    space.tables[3].0[1].store(0x80,Ordering::SeqCst);
    space.tables[1].0[0].fetch_and(!4,Ordering::SeqCst);
    assert_eq!(space.resolve(READ,&vad()),Some(FaultStatus::AccessViolation));
    space.tables[1].0[0].store(0,Ordering::SeqCst);
    assert_eq!(space.resolve(READ,&vad()),Some(FaultStatus::AccessViolation));
    assert!(STATE.lock().unwrap().pages.is_empty());
}
#[test] fn oom_and_alias_failure_leave_software_owner_and_no_frame_leak() {
    reset();let space=Space::new();STATE.lock().unwrap().budget=0;
    assert_eq!(space.resolve(READ,&vad()),Some(FaultStatus::OutOfMemory));assert_eq!(space.leaf(),0x80);
    STATE.lock().unwrap().budget=10;STATE.lock().unwrap().fail_alias=true;
    assert_eq!(space.resolve(READ,&vad()),Some(FaultStatus::OutOfMemory));assert_eq!(space.leaf(),0x80);
    assert!(STATE.lock().unwrap().pages.is_empty());
}
#[test] fn simultaneous_faults_retain_one_frame_and_release_the_loser() {
    reset();let space=Space::new();STATE.lock().unwrap().barrier=Some(Arc::new(Barrier::new(2)));
    std::thread::scope(|scope| {
        let a=scope.spawn(||space.resolve(READ,&vad()));let b=scope.spawn(||space.resolve(WRITE,&vad()));
        assert_eq!(a.join().unwrap(),Some(FaultStatus::Handled));assert_eq!(b.join().unwrap(),Some(FaultStatus::Handled));
    });
    assert_eq!(STATE.lock().unwrap().pages.len(),1);assert_eq!(space.leaf()&7,7);assert_ne!(space.leaf()>>63,0);
}

static HARDWARE_ROOT:AtomicU64=AtomicU64::new(0);
static MIRROR_ROOT:AtomicU64=AtomicU64::new(0);
static PROCESS:std::sync::atomic::AtomicPtr<TestProcess>=std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());
struct TestProcess {pml4_phys:u64,vad_root:TestVadRoot}
struct TestVadRoot(Option<mm::vad::VadEntry>);
impl TestVadRoot {
    fn with_entry<R>(&self,va:u64,f:impl FnOnce(&mm::vad::VadEntry)->R)->Option<R> {
        self.0.as_ref().filter(|v|v.contains(va)).map(f)
    }
}
mod arch {
    pub fn read_current_page_root()->u64 {crate::HARDWARE_ROOT.load(crate::Ordering::SeqCst)}
    pub mod common {pub mod percpu {
        pub fn get_current_process()->*mut crate::TestProcess {crate::PROCESS.load(crate::Ordering::SeqCst)}
    }}
}
// PRODUCTION_FAULT_ENTRY
#[test] fn fault_entry_uses_hardware_root_after_direct_ring3_entry_not_stale_global_mirror() {
    reset();let space=Space::new();
    let mut process=TestProcess {pml4_phys:space.root(),vad_root:TestVadRoot(Some(vad()))};
    PROCESS.store(&mut process,Ordering::SeqCst);
    HARDWARE_ROOT.store(space.root(),Ordering::SeqCst);
    // First Ring-3 entry and assembly context switch write CR3 directly;
    // the bootstrap attach/detach mirror can still name the system root.
    MIRROR_ROOT.store(0x1000,Ordering::SeqCst);
    assert_eq!(try_image_zero(4097,WRITE),Some(FaultStatus::Handled));
    assert_eq!(space.leaf()&7,7);
    PROCESS.store(std::ptr::null_mut(),Ordering::SeqCst);
}
#[test] fn fault_entry_rejects_foreign_actual_root_and_requires_current_image_vad() {
    reset();let space=Space::new();
    let mut process=TestProcess {pml4_phys:space.root(),vad_root:TestVadRoot(Some(vad()))};
    PROCESS.store(&mut process,Ordering::SeqCst);
    MIRROR_ROOT.store(space.root(),Ordering::SeqCst);
    HARDWARE_ROOT.store(0x1000,Ordering::SeqCst);
    assert_eq!(try_image_zero(4097,WRITE),Some(FaultStatus::AccessViolation));
    HARDWARE_ROOT.store(space.root(),Ordering::SeqCst);
    process.vad_root.0=None;
    assert_eq!(try_image_zero(4097,WRITE),None);
    assert_eq!(space.leaf(),0x80);assert!(STATE.lock().unwrap().pages.is_empty());
    PROCESS.store(std::ptr::null_mut(),Ordering::SeqCst);
    assert_eq!(try_image_zero(4097,WRITE),None);
}
