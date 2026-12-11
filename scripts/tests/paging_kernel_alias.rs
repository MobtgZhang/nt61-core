//! Exercise actual physical-entry access and leaf walk after identity replacement.
#![allow(dead_code)]
use std::sync::{Mutex, atomic::{AtomicU64, Ordering}};
static MEMORY: Mutex<(u64,u64)> = Mutex::new((0,0));
mod arch {
    pub static ROOT:super::AtomicU64=super::AtomicU64::new(0);
    pub fn read_current_page_root()->u64 { ROOT.load(super::Ordering::Relaxed) }
}
mod ke { pub mod sync {
    pub struct Spinlock<T>(std::sync::Mutex<T>);
    impl<T> Spinlock<T> {
        pub const fn new(v:T)->Self {Self(std::sync::Mutex::new(v))}
        pub fn lock(&self)->std::sync::MutexGuard<'_,T> {self.0.lock().unwrap()}
    }
}}
mod mm {
    pub fn kernel_physical_alias(p:u64, n:u64)->Option<u64> {
        let &(physical,alias)=&*super::MEMORY.lock().unwrap();
        let offset=p.checked_sub(physical)?;
        (offset.checked_add(n)?<=16384).then_some(alias+offset)
    }
    pub mod constants {
        pub const MI_HYPERSPACE_INDEX:usize=494;
        pub const HYPERSPACE_BASE:u64=0xfffff70000000000;
        pub const HYPERSPACE_ENTRIES:u64=512;
        pub const HYPERSPACE_END:u64=HYPERSPACE_BASE+512*4096;
    }
    pub mod pte {
        #[repr(C)] pub struct MMPTE(pub u64);
        impl MMPTE {
            pub fn set_hardware(&mut self,pa:u64,flags:u64) {self.0=pa|flags;}
            pub fn clear(&mut self) {self.0=0;}
        }
    }
    pub mod vas { pub fn invalidate_tlb(_:u64) {} }
    #[path="HYPERSPACE_PATH"] pub mod hyperspace;
}
use std::ptr;
// PRODUCTION_ENTRY_ACCESS
// PRODUCTION_LEAF_WALK
#[test]
fn physical_tables_survive_replaced_low_virtual_view() {
    unsafe extern "C" {
        fn memfd_create(name:*const i8,flags:u32)->i32;
        fn ftruncate(fd:i32,length:i64)->i32;
        fn mmap(addr:*mut u8,len:usize,prot:i32,flags:i32,fd:i32,offset:i64)->*mut u8;
        fn munmap(addr:*mut u8,len:usize)->i32;
        fn close(fd:i32)->i32;
    }
    unsafe {
        let fd=memfd_create(c"page-table-alias".as_ptr(),0);assert!(fd>=0);
        assert_eq!(ftruncate(fd,16384),0);
        let low=mmap(ptr::null_mut(),16384,3,1,fd,0);
        let alias=mmap(ptr::null_mut(),16384,3,1,fd,0);
        assert_ne!(low as isize,-1);assert_ne!(alias as isize,-1);
        *MEMORY.lock().unwrap()=(low as u64,alias as u64);
        arch::ROOT.store(low as u64,Ordering::Relaxed);
        // One chain for low user pages, also used as the hyperspace test chain.
        for level in 0..3 {
            (alias.add(level*4096) as *mut u64).write(low as u64+(level as u64+1)*4096|7);
        }
        (alias as *mut u64).add(494).write(low as u64+4096|3);
        (alias.add(12288) as *mut u64).add(1).write(0x12345007);
        assert_eq!(leaf_entry(4096),Some(0x12345007));
        // The old VA now contains unrelated user image bytes.
        assert_eq!(mmap(low,16384,3,0x32,-1,0),low);
        ptr::write_bytes(low,0,16384);
        assert_eq!(leaf_entry(4096),Some(0x12345007),"probe must inspect original physical tables");
        assert!(write_table_entry(low as u64+12288,1,0x12345005));
        assert_eq!(leaf_entry(4096),Some(0x12345005));
        assert_eq!((alias.add(12288) as *const u64).add(1).read(),0x12345005);
        let temporary=mm::hyperspace::map_hyperspace(0x800);
        assert_ne!(temporary,0,"temporary mapper must not depend on low root aliases");
        let slot=((temporary-mm::constants::HYPERSPACE_BASE)/4096)as usize;
        assert_eq!((alias.add(12288) as *const u64).add(slot).read(),0x800063);
        mm::hyperspace::unmap_hyperspace(temporary);
        assert_eq!((alias.add(12288) as *const u64).add(slot).read(),0);
        assert!(std::slice::from_raw_parts(low,16384).iter().all(|&b|b==0));
        *MEMORY.lock().unwrap()=(0,0);
        assert_eq!(read_table_entry(alias as u64+12288,1),Some(0x12345005),"firmware/bootstrap tables outside the bank still work");
        assert_eq!(munmap(low,16384),0);assert_eq!(munmap(alias,16384),0);assert_eq!(close(fd),0);
    }
}
