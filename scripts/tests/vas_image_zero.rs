#![allow(dead_code)]
use std::sync::Mutex;
use std::collections::BTreeMap;
#[repr(align(4096))]struct Page([u64;512]);
struct State {pages:BTreeMap<u64,Box<Page>>,budget:usize,invalidated:Vec<u64>,root:u64}
static STATE:Mutex<State>=Mutex::new(State{pages:BTreeMap::new(),budget:10,invalidated:Vec::new(),root:0});
const PTE_P:u64=1;const PTE_RW:u64=2;const PTE_US:u64=4;const PTE_A:u64=32;const PTE_D:u64=64;const PTE_NX:u64=1<<63;
type PfnNumber=u64;
const PT_ENTRIES:usize=512;
#[repr(transparent)]struct MMPTE(u64);
impl MMPTE {fn raw(&self)->u64{self.0}}
#[macro_export]macro_rules! boot_println {($($a:tt)*)=>{{}}}
const INT_PTE_BITS:u64=3; const PAGE_SIZE:usize=4096;
#[derive(Debug,PartialEq)]pub enum MmStatus {Ok,InvalidAddress,OutOfMemory}
mod arch {
    pub mod common {pub mod self_map {pub fn current_recursive_self_map_is_supported()->bool{true}}}
    pub unsafe fn map_page_in_root(_:u64,_:u64,_:u64,_:u64)->bool{panic!("unexpected native path")}
}
mod mm {pub mod pfn {pub fn phys_to_pfn(pa:u64)->u64{pa>>12}}}
mod pfn {
    pub fn free_pfn(pfn:u64) {
        let mut s=crate::STATE.lock().unwrap();
        // Every user leaf must be cleared and invalidated before frame reuse.
        for va in [0x140000000,0x140001000] {
            assert_ne!(crate::leaf(s.root,va)&0x000fffffffffF000,pfn<<12,"freed a still-mapped frame");
        }
        assert!(s.pages.remove(&(pfn<<12)).is_some());
    }
}
fn user_mapping_available(base:u64,size:u64)->bool{base>=4096&&base.checked_add(size).is_some_and(|e|e<=1<<47)}
fn alloc_zeroed_page()->Option<u64>{let mut s=STATE.lock().unwrap();if s.pages.len()>=s.budget{return None;}
    let page=Box::new(Page([0;512]));let pa=page.0.as_ptr()as u64;s.pages.insert(pa,page);Some(pa)}
unsafe fn pte_read(table:u64,index:usize)->u64{assert!(index<512);*((table as *const u64).add(index))}
unsafe fn pte_write(table:u64,index:usize,value:u64){assert!(index<512);*((table as *mut u64).add(index))=value;}
unsafe fn pml4e(root:u64,index:usize)->u64{pte_read(root,index)}
unsafe fn set_pml4e(root:u64,index:usize,value:u64){pte_write(root,index,value)}
fn invalidate_tlb(va:u64){STATE.lock().unwrap().invalidated.push(va)}
// PRODUCTION_VAS
fn reset()->u64{*STATE.lock().unwrap()=State{pages:BTreeMap::new(),budget:10,invalidated:Vec::new(),root:0};
    let root=alloc_zeroed_page().unwrap();STATE.lock().unwrap().root=root;root}
fn leaf(root:u64,va:u64)->u64 {let mut table=root;unsafe{
    for shift in [39,30,21]{let raw=pte_read(table,((va>>shift)&511)as usize);if raw&1==0{return 0;}table=raw&0x000fffffffffF000;}
    pte_read(table,((va>>12)&511)as usize)}}
#[test]fn reservation_allocates_only_three_tables_and_unmap_clears_software_pte(){
    let root=reset();assert_eq!(reserve_image_zero_page(root,0x140000000),MmStatus::Ok);
    assert_eq!(leaf(root,0x140000000),0x80);assert_eq!(STATE.lock().unwrap().pages.len(),4);
    assert_eq!(reserve_image_zero_page(root,0x140001000),MmStatus::Ok);assert_eq!(STATE.lock().unwrap().pages.len(),4);
    assert_eq!(unmap_user_pages(root,0x140000000,8192),MmStatus::Ok);
    assert_eq!(leaf(root,0x140000000),0);assert_eq!(leaf(root,0x140001000),0);
}
#[test]fn reserve_does_not_replace_existing_user_frame(){
    let root=reset();let page=alloc_zeroed_page().unwrap();
    assert_eq!(map_page_in_pml4(root,0x140000000,page,6|PTE_NX),MmStatus::Ok);
    let original=leaf(root,0x140000000);assert_eq!(reserve_image_zero_page(root,0x140000000),MmStatus::InvalidAddress);
    assert_eq!(leaf(root,0x140000000),original);
    assert_eq!(unmap_user_pages(root,0x140000000,4096),MmStatus::Ok);
    assert_eq!(leaf(root,0x140000000),0);assert!(!STATE.lock().unwrap().pages.contains_key(&page));
}
#[test]fn table_oom_never_installs_a_zero_physical_hardware_leaf(){
    let root=reset();STATE.lock().unwrap().budget=3;
    assert_eq!(reserve_image_zero_page(root,0x140000000),MmStatus::OutOfMemory);
    assert_eq!(leaf(root,0x140000000),0);assert_eq!(STATE.lock().unwrap().pages.len(),3);
}

#[test]fn inherited_supervisor_large_page_stays_private_during_process_initialization(){
    let root=reset();let pdpt=alloc_zeroed_page().unwrap();let pd=alloc_zeroed_page().unwrap();
    let va=0x140000000u64;
    unsafe {
        set_pml4e(root,0,pdpt|3);
        pte_write(pdpt,5,pd|3);
        pte_write(pd,0,va|0x81); // inherited read-only, supervisor 2 MiB identity leaf
        force_writable_identity_map(root>>12);

    }
    assert_eq!(reserve_image_zero_page(root,va),MmStatus::Ok);
    assert_eq!(leaf(root,va),0x80);
    assert_eq!(leaf(root,va+4096)&0x000fffffffffF000,va+4096);
    assert_eq!(leaf(root,va+4096)&7,3,"splitting must keep adjacent kernel leaves supervisor-only");
}
