extern crate alloc;
use std::collections::BTreeMap;
use std::sync::Mutex;
#[repr(align(4096))] struct Page([u8;4096]);
struct State { pages:BTreeMap<u64,Box<Page>>, leaves:BTreeMap<u64,(u64,u64)>, budget:usize, fail_map:Option<u64> }
static STATE:Mutex<State>=Mutex::new(State{pages:BTreeMap::new(),leaves:BTreeMap::new(),budget:8,fail_map:None});
mod ntoskrnl {
    pub mod hal { pub mod serial { pub fn write_string_always(_: &str) {} } }
    pub mod arch {
        pub fn switch_to_system_address_space()->u64 { 1 }
        pub fn restore_system_address_space(_:u64) {}
        pub fn flush_tlb() {}
    }
    pub mod mm {
        pub mod pfn { pub fn free_pfn(pfn:u64) { assert!(crate::STATE.lock().unwrap().pages.remove(&(pfn<<12)).is_some()); } }
        pub mod vas {
            pub const PTE_RW:u64=2; pub const PTE_US:u64=4; pub const PTE_NX:u64=1<<63;
            #[derive(PartialEq)] pub enum MmStatus { Ok, InvalidAddress }
            pub fn user_mapping_available(base:u64,size:u64)->bool { base>=4096 && base.checked_add(size).is_some_and(|e|e<=1<<47) }
            pub fn alloc_zeroed_page_for_vas()->Option<u64> {
                let mut s=crate::STATE.lock().unwrap(); if s.pages.len()>=s.budget {return None;}
                let page=Box::new(crate::Page([0;4096])); let pa=page.0.as_ptr() as u64; s.pages.insert(pa,page);Some(pa)
            }
            pub fn map_page_in_pml4(_:u64,va:u64,pa:u64,flags:u64)->MmStatus {
                let mut s=crate::STATE.lock().unwrap(); if s.fail_map==Some(va) {return MmStatus::InvalidAddress;}
                s.leaves.insert(va,(pa,flags)); MmStatus::Ok
            }
            pub fn reserve_image_zero_page(_:u64,va:u64)->MmStatus {
                let mut s=crate::STATE.lock().unwrap(); if s.fail_map==Some(va) {return MmStatus::InvalidAddress;}
                assert!(!s.leaves.contains_key(&va)); s.leaves.insert(va,(0,0x80)); MmStatus::Ok
            }
            pub fn unmap_user_pages(_:u64,base:u64,size:u64)->MmStatus {
                let mut s=crate::STATE.lock().unwrap(); for va in (base..base+size).step_by(4096) {
                    if let Some((pa,_))=s.leaves.remove(&va) { if pa!=0 {s.pages.remove(&pa);} }
                } MmStatus::Ok
            }
            pub fn invalidate_tlb(_:u64) {}
        }
    }
}
#[derive(Clone,Copy)] struct FileHeader { number_of_sections:u16,size_of_optional_header:u16 }
#[repr(C)] #[derive(Clone,Copy)] struct SectionHeader {
    name:[u8;8],virtual_size:u32,virtual_address:u32,size_of_raw_data:u32,pointer_to_raw_data:u32,
    pointer_to_relocs:u32,pointer_to_line_nums:u32,number_of_relocs:u16,number_of_line_nums:u16,characteristics:u32,
}
mod section { pub const MEM_EXECUTE:u32=0x20000000;pub const MEM_WRITE:u32=0x80000000; }
struct LoadedImage { bytes:Vec<u8>,image_base:u64,image_size:u32 }
struct UserImageMapping {image_base:u64,image_size:u64,entry_point:u64}
fn parse_headers(_: &[u8])->Option<(FileHeader,usize,u16,usize)> {
    Some((FileHeader{number_of_sections:2,size_of_optional_header:0},0,0x20b,128))
}
fn read_opt64(_: &[u8],_:usize)->Option<(u64,u32,u32,u16)> { Some((0x140000000,64*4096,4096,2)) }
fn read_opt32(b:&[u8],o:usize)->Option<(u64,u32,u32,u16)> {read_opt64(b,o)}
// PRODUCTION_MAPPER
fn image()->LoadedImage {
    let mut bytes=vec![0;64*4096]; bytes[0]=b'M';
    let sections=[SectionHeader{name:*b".text\0\0\0",virtual_address:4096,virtual_size:4096,size_of_raw_data:4096,
        pointer_to_raw_data:0,pointer_to_relocs:0,pointer_to_line_nums:0,number_of_relocs:0,number_of_line_nums:0,characteristics:0x60000020},
        SectionHeader{name:*b".data\0\0\0",virtual_address:8192,virtual_size:62*4096,size_of_raw_data:4096,
        pointer_to_raw_data:0,pointer_to_relocs:0,pointer_to_line_nums:0,number_of_relocs:0,number_of_line_nums:0,characteristics:0xc0000040}];
    unsafe {std::ptr::copy_nonoverlapping(sections.as_ptr() as *const u8,bytes.as_mut_ptr().add(128),80);}
    bytes[4096]=0xc3; bytes[8192]=0x7a;
    LoadedImage{bytes,image_base:0x140000000,image_size:64*4096}
}
fn reset(budget:usize) { *STATE.lock().unwrap()=State{pages:BTreeMap::new(),leaves:BTreeMap::new(),budget,fail_map:None}; }
fn section_field(image: &mut LoadedImage, section: usize, offset: usize, value: u32) {
    let start = 128 + section * 40 + offset;
    image.bytes[start..start + 4].copy_from_slice(&value.to_le_bytes());
}
#[test] fn large_zero_heap_does_not_commit_all_physical_pages() {
    reset(8); let i=image();
    let mapping=map_prebuilt_image_into_user_address_space(1,&i,true);
    assert!(mapping.is_some(),"zero-initialized image heap exhausted physical-page budget");
    let s=STATE.lock().unwrap(); assert_eq!(s.pages.len(),3); assert_eq!(s.leaves.len(),64);
    let (pa,flags)=s.leaves[&(i.image_base+8192)]; assert_ne!(pa,0);assert_eq!(flags,6|1<<63);
    assert_eq!(s.pages[&pa].0[0],0x7a); assert_eq!(s.leaves[&(i.image_base+4096)].1,4);
    assert!(s.leaves.range(i.image_base+12288..).all(|(_,p)|*p==(0,0x80)));
}
#[test] fn transformed_bytes_in_bss_are_preserved() {
    reset(8); let mut i=image(); i.bytes[5*4096+4095]=0x55;
    assert!(map_prebuilt_image_into_user_address_space(1,&i,true).is_some());
    let s=STATE.lock().unwrap(); let pa=s.leaves[&(i.image_base+5*4096)].0;
    assert_ne!(pa,0); assert_eq!(s.pages[&pa].0[4095],0x55); assert_eq!(s.pages.len(),4);
}
#[test] fn legacy_callers_without_an_image_vad_keep_eager_pages() {
    reset(70); let i=image();
    assert!(map_prebuilt_image_into_user_address_space(1,&i,false).is_some());
    let s=STATE.lock().unwrap(); assert_eq!(s.pages.len(),64); assert!(s.leaves.values().all(|p|p.0!=0));
}
#[test] fn allocation_failure_after_mapping_releases_every_previous_leaf() {
    reset(2);let i=image();assert!(map_prebuilt_image_into_user_address_space(1,&i,true).is_none());
    let s=STATE.lock().unwrap();assert!(s.pages.is_empty());assert!(s.leaves.is_empty());
}
#[test] fn partial_failure_clears_leaves_before_releasing_frames() {
    reset(8); let i=image(); STATE.lock().unwrap().fail_map=Some(i.image_base+6*4096);
    assert!(map_prebuilt_image_into_user_address_space(1,&i,true).is_none());
    let s=STATE.lock().unwrap(); assert!(s.pages.is_empty()); assert!(s.leaves.is_empty());
}
#[test] fn initialized_zero_data_still_has_physical_backing() {
    reset(8); let mut i=image(); i.bytes[8192..12288].fill(0);
    assert!(map_prebuilt_image_into_user_address_space(1,&i,true).is_some());
    let s=STATE.lock().unwrap(); assert_ne!(s.leaves[&(i.image_base+8192)].0,0);
}
#[test] fn executable_zero_data_is_never_demand_committed() {
    reset(70); let mut i=image(); section_field(&mut i,1,36,0xe0000040);
    assert!(map_prebuilt_image_into_user_address_space(1,&i,true).is_some());
    let s=STATE.lock().unwrap(); assert_eq!(s.pages.len(),64);
    assert_eq!(s.leaves[&(i.image_base+12288)].1,6);
}
#[test] fn shared_section_page_retains_combined_permissions_and_bytes() {
    reset(8); let mut i=image(); section_field(&mut i,0,8,5000);
    assert!(map_prebuilt_image_into_user_address_space(1,&i,true).is_some());
    let s=STATE.lock().unwrap(); let (pa,flags)=s.leaves[&(i.image_base+8192)];
    assert_ne!(pa,0); assert_eq!(flags,6); assert_eq!(s.pages[&pa].0[0],0x7a);
}
#[test] fn raw_data_tail_and_final_partial_page_are_backed() {
    reset(8); let mut i=image(); section_field(&mut i,1,16,5000);
    i.image_size-=1; i.bytes.truncate(i.image_size as usize);
    section_field(&mut i,1,8,62*4096-1);
    assert!(map_prebuilt_image_into_user_address_space(1,&i,true).is_some());
    let s=STATE.lock().unwrap(); assert_eq!(s.pages.len(),5);
    assert_ne!(s.leaves[&(i.image_base+12288)].0,0);
    assert_ne!(s.leaves[&(i.image_base+63*4096)].0,0);
    assert_eq!(s.leaves[&(i.image_base+16384)],(0,0x80));
}
