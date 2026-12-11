//! Exercise both production physical allocators, including their shared bank.
#![allow(dead_code)]
extern crate alloc;
#[macro_export] macro_rules! boot_debug_println { ($($t:tt)*) => {}; }
#[macro_export] macro_rules! boot_println { ($($t:tt)*) => {}; }
mod ke {
    pub mod sync {
        pub struct Spinlock<T>(std::sync::Mutex<T>);
        unsafe impl<T> Sync for Spinlock<T> {}
        impl<T> Spinlock<T> {
            pub const fn new(v:T)->Self { Self(std::sync::Mutex::new(v)) }
            pub fn lock(&self)->std::sync::MutexGuard<'_,T> { self.0.lock().unwrap() }
        }
    }
    pub mod bugcheck {
        #[derive(Debug)] pub enum BugCheckCode { PfnListCorrupt }
        pub fn bugcheck_with(c:BugCheckCode,a:u64,b:u64,d:u64,e:u64)->! {
            panic!("{c:?}: {a:x} {b:x} {d:x} {e:x}")
        }
    }
}
mod hal { pub mod serial {
    pub fn write_string(_: &str) {}
    pub fn write_string_always(_: &str) {}
    pub fn write_hex_u64(_: u64) {}
    pub fn write_hex_u64_always(_: u64) {}
}}
mod arch {
    pub fn identity_map_region(_:u64,_:u64)->bool { true }
    pub fn read_current_page_root()->u64 { 0 }
}
mod mm {
    pub mod constants { pub const PAGE_SIZE:u64=4096; }
    pub mod heap {
        pub struct Heap;
        impl Heap { pub fn configured_region(&self)->Option<(usize,usize)> { None } }
        pub static KERNEL_HEAP:Heap=Heap;
    }
    pub mod kernel_heap_map {
        use std::sync::Mutex;
        pub static EXTENT: Mutex<(u64,u64,u64)> = Mutex::new((0,0,0));
        pub fn address(physical:u64,bytes:u64)->Option<u64> {
            let &(base,alias,mapped) = &*EXTENT.lock().unwrap();
            let offset = physical.checked_sub(base)?;
            (bytes != 0 && offset.checked_add(bytes)? <= mapped)
                .then(|| alias + offset)
        }
    }
    pub mod vas { pub unsafe fn reserve_system_page_tables(_:u64) {} }
    pub fn write_decimal_u64(_:u64) {}
    pub use crate::{frame_impl as frame,pfn_impl as pfn,pte_impl as pte};
}
#[path="../../crates/ntoskrnl/src/mm/frame.rs"] pub mod frame_impl;
#[path="../../crates/ntoskrnl/src/mm/pfn.rs"] pub mod pfn_impl;
#[path="../../crates/ntoskrnl/src/mm/pte.rs"] pub mod pte_impl;

// Two views of the same storage model the bootstrap identity address and
// the immutable supervisor alias. Replacing the first view models Explorer's
// image mapping without changing the underlying physical PFN records.
#[test]
fn pfn_lists_survive_replacement_of_bootstrap_identity_mapping() {
    use mm::{frame,pfn,kernel_heap_map};
    unsafe extern "C" {
        fn memfd_create(name:*const i8, flags:u32)->i32;
        fn ftruncate(fd:i32, length:i64)->i32;
        fn mmap(addr:*mut u8,len:usize,prot:i32,flags:i32,fd:i32,offset:i64)->*mut u8;
        fn munmap(addr:*mut u8,len:usize)->i32;
        fn close(fd:i32)->i32;
    }
    const BYTES:usize=2*1024*1024;
    unsafe {
        let fd=memfd_create(c"nt61-pfn-alias".as_ptr(),0);
        assert!(fd>=0);
        assert_eq!(ftruncate(fd,BYTES as i64),0);
        let low=mmap(core::ptr::null_mut(),BYTES,3,1,fd,0);
        let alias=mmap(core::ptr::null_mut(),BYTES,3,1,fd,0);
        assert_ne!(low as isize,-1);
        assert_ne!(alias as isize,-1);
        let base=low as u64;
        frame::init_with_range(base,BYTES as u64);
        assert!(!pfn::protect_database(),"uninitialized database must not publish");
        pfn::init(base/4096,(BYTES/4096) as u64);
        frame::for_each_allocated_frame(|pa| { assert!(pfn::reserve_pfn(pa/4096)); });
        let physical=pfn::get_database_phys();
        let used=pfn::get_database_bytes();
        let original=pfn::PFN_DB.lock().pfn_array;
        let held=pfn::allocate_pfn().unwrap();
        let stats=pfn::get_free_list_stats();
        assert!(!pfn::protect_database(),"unmapped alias must not publish");
        assert_eq!(pfn::PFN_DB.lock().pfn_array,original);
        *kernel_heap_map::EXTENT.lock().unwrap()=(physical,alias as u64+physical-base,used as u64-1);
        assert!(!pfn::protect_database(),"partial alias must not publish");
        assert_eq!(pfn::PFN_DB.lock().pfn_array,original);
        *kernel_heap_map::EXTENT.lock().unwrap()=(base,alias as u64,BYTES as u64);
        assert!(pfn::protect_database());
        assert_eq!(pfn::get_free_list_stats(),stats);
        assert_eq!(pfn::get_database_phys(),physical);
        assert_eq!(pfn::get_database_bytes(),used);
        // MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS replaces the old virtual
        // mapping. Its bytes must never be read or modified by the allocator.
        assert_eq!(mmap(low,BYTES,3,0x32,-1,0),low);
        core::ptr::write_bytes(low,0xa5,BYTES);
        let mut pages=Vec::new();
        while let Some(page)=pfn::allocate_pfn() {
            assert_ne!(page,held);
            assert!(!pages.contains(&page));
            pages.push(page);
        }
        assert_eq!(pages.len() as u64,stats.1);
        for page in pages { pfn::free_pfn(page); }
        pfn::free_pfn(held);
        assert_eq!(pfn::get_free_pfns(),stats.1+1);
        let buddy=frame::allocate_pages(4).unwrap();
        assert_eq!(pfn::get_free_pfns(),stats.1-3);
        frame::free_pages(buddy,4);
        assert_eq!(pfn::get_free_pfns(),stats.1+1);
        assert!(core::slice::from_raw_parts(low,BYTES).iter().all(|&b| b==0xa5));
        *pfn::PFN_DB.lock()=pfn::PfnDatabase::new();
        assert_eq!(munmap(low,BYTES),0);
        assert_eq!(munmap(alias,BYTES),0);
        assert_eq!(close(fd),0);
    }
}
