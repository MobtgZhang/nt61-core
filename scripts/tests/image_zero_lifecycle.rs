use std::collections::BTreeMap;
use std::sync::Mutex;

#[derive(PartialEq)] enum VadType { VadImage, VadRoot }
struct VadEntry { starting_vpn: u64, ending_vpn: u64, vad_type: VadType }
struct VadTree { nodes: BTreeMap<u64, Box<VadEntry>>, reject_remove: bool }
impl VadTree {
    fn find_by_start(&self, start: u64) -> Option<*mut VadEntry> {
        self.nodes.get(&start).map(|n| &**n as *const VadEntry as *mut VadEntry)
    }
    fn remove(&mut self, node: &mut VadEntry) -> Result<(), ()> {
        if self.reject_remove { return Err(()); }
        let owned = self.nodes.remove(&node.starting_vpn).ok_or(())?;
        assert_eq!(Box::into_raw(owned), node as *mut VadEntry);
        EVENTS.lock().unwrap().push("remove");
        Ok(())
    }
}
struct Eprocess { user_image_base: u64, user_image_size: u64, pml4_phys: u64, vad_root: VadTree }
static EVENTS: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
mod mm {
    pub mod vas {
        pub fn unmap_user_pages(root: u64, base: u64, size: u64) {
            assert_eq!((root,base,size),(0x1000,0x140000000,8192));
            crate::EVENTS.lock().unwrap().push("unmap");
        }
    }
    pub mod pool {
        pub unsafe fn free(node: *mut u8) {
            crate::EVENTS.lock().unwrap().push("free");
            drop(Box::from_raw(node as *mut crate::VadEntry));
        }
    }
}
// PRODUCTION_LIFECYCLE
fn process() -> Eprocess {
    EVENTS.lock().unwrap().clear();
    let mut nodes=BTreeMap::new();
    nodes.insert(0x140000,Box::new(VadEntry{starting_vpn:0x140000,ending_vpn:0x140001,vad_type:VadType::VadImage}));
    Eprocess{user_image_base:0x140000000,user_image_size:8192,pml4_phys:0x1000,
        vad_root:VadTree{nodes,reject_remove:false}}
}
#[test] fn stopped_image_removes_vad_then_unmaps_then_frees_once() {
    let mut p=process(); release_bootstrap_image(&mut p); release_bootstrap_image(&mut p);
    assert_eq!(*EVENTS.lock().unwrap(),["remove","unmap","free"]);
    assert_eq!((p.user_image_base,p.user_image_size),(0,0)); assert!(p.vad_root.nodes.is_empty());
}
#[test] fn unrelated_vad_or_mismatched_extent_is_never_released() {
    let mut p=process(); p.vad_root.nodes.get_mut(&0x140000).unwrap().vad_type=VadType::VadRoot;
    release_bootstrap_image(&mut p); assert!(EVENTS.lock().unwrap().is_empty());
    p.vad_root.nodes.get_mut(&0x140000).unwrap().vad_type=VadType::VadImage;
    p.user_image_size=12288; release_bootstrap_image(&mut p);
    assert!(EVENTS.lock().unwrap().is_empty()); assert_eq!(p.vad_root.nodes.len(),1);
}
#[test] fn removal_failure_keeps_frames_and_vad_owned() {
    let mut p=process(); p.vad_root.reject_remove=true; release_bootstrap_image(&mut p);
    assert!(EVENTS.lock().unwrap().is_empty()); assert_eq!(p.vad_root.nodes.len(),1);
    assert_eq!(p.user_image_size,8192);
}
