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
        pub fn address(_:u64,_:u64)->Option<u64> { None }
    }
    pub mod vas { pub unsafe fn reserve_system_page_tables(_:u64) {} }
    pub fn write_decimal_u64(_:u64) {}
    pub use crate::{frame_impl as frame,pfn_impl as pfn,pte_impl as pte};
}
#[path="../../crates/ntoskrnl/src/mm/frame.rs"] pub mod frame_impl;
#[path="../../crates/ntoskrnl/src/mm/pfn.rs"] pub mod pfn_impl;
#[path="../../crates/ntoskrnl/src/mm/pte.rs"] pub mod pte_impl;

#[test]
fn pfn_page_tables_and_buddy_buffers_never_share_physical_pages() {
    use mm::{frame,pfn};
    const BASE:u64=0x100000;
    const PAGES:u64=64;
    frame::init_with_range(BASE,PAGES*4096);
    let mut records=vec![0u64; PAGES as usize*core::mem::size_of::<pfn::MMPFN>()/8];
    {
        let mut db=pfn::PFN_DB.lock();
        unsafe { db.init(records.as_mut_ptr().cast(),records.len()*8,BASE/4096,PAGES); }
        db.seed_free(BASE/4096,PAGES);
    }
    // The bootstrap takes the highest free PFNs for the hyperspace chain.
    let tables:Vec<_>=(0..3).map(|_|pfn::allocate_pfn().unwrap()*4096).collect();
    let mut buffers=Vec::new();
    while let Some(page)=frame::allocate_pages(1) {
        assert!(!tables.contains(&page),"buddy returned live PFN page table {page:x}");
        assert!(!buffers.contains(&page));
        buffers.push(page);
    }
    assert_eq!(buffers.len(),61,"other pages in the same buddy block remain usable");
    assert_eq!(pfn::get_free_pfns(),0);
    for page in buffers { frame::free_pages(page,1); }
    // Freeing PFN-owned pages makes them eligible for buddy allocation again.
    for page in tables { pfn::free_pfn(page/4096); }
    assert_eq!(frame::allocate_pages(PAGES),Some(BASE));
    assert_eq!(pfn::get_free_pfns(),0);
    frame::free_pages(BASE,PAGES);
    assert_eq!(pfn::get_free_pfns(),PAGES);
    // Rounded buddy extents must claim AND release every page.
    let rounded=frame::allocate_pages(3).unwrap();
    assert_eq!(pfn::get_free_pfns(),PAGES-4);
    frame::free_pages(rounded,3);
    assert_eq!(pfn::get_free_pfns(),PAGES);

    // A PFN-owned lower half must still leave the upper buddy half usable.
    assert!(pfn::frame_sync_claim(BASE/4096,PAGES/2));
    let upper=BASE+PAGES/2*4096;
    assert_eq!(frame::allocate_pages(PAGES/2),Some(upper));
    assert_eq!(pfn::get_free_pfns(),0);
    frame::free_pages(upper,PAGES/2);
    for page in BASE/4096..BASE/4096+PAGES/2 { pfn::free_pfn(page); }
    assert_eq!(pfn::get_free_pfns(),PAGES);

    // A conflict in the middle must not consume the preceding free PFNs.
    let middle=BASE/4096+PAGES/2;
    assert!(pfn::frame_sync_claim(middle,1));
    assert!(!pfn::frame_sync_claim(BASE/4096,PAGES));
    assert_eq!(pfn::get_free_pfns(),PAGES-1);
    assert!(pfn::frame_sync_claim(BASE/4096,PAGES/2));
    assert_eq!(pfn::get_free_pfns(),PAGES/2-1);
    for page in BASE/4096..=middle { pfn::free_pfn(page); }
    assert_eq!(pfn::get_free_pfns(),PAGES);
    assert!(!pfn::frame_sync_claim(u64::MAX,2));
    assert!(!pfn::frame_sync_claim(BASE/4096,0));
    assert_eq!(pfn::get_free_pfns(),PAGES);

    // Checking availability and claiming the extent must be one transaction.
    let barrier=std::sync::Arc::new(std::sync::Barrier::new(2));
    let contenders:Vec<_>=(0..2).map(|_| {
        let barrier=barrier.clone();
        std::thread::spawn(move || {
            barrier.wait();
            pfn::frame_sync_claim(BASE/4096,PAGES)
        })
    }).collect();
    let winners=contenders.into_iter()
        .map(|t| usize::from(t.join().unwrap())).sum::<usize>();
    assert_eq!(winners,1);
    assert_eq!(pfn::get_free_pfns(),0);
    assert_eq!(pfn::allocate_pfn(),None,"ordinary exhaustion is not PFN list corruption");
    for page in BASE/4096..BASE/4096+PAGES { pfn::free_pfn(page); }
    assert_eq!(pfn::get_free_pfns(),PAGES);
}
