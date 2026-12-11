"""Exercise production hyperspace PTE ownership with host-backed page tables."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class Hyperspace(unittest.TestCase):
    def test_nested_temporary_mappings(self):
        source = r'''
mod arch {
    pub static ROOT:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
    pub fn read_current_page_root()->u64 { ROOT.load(std::sync::atomic::Ordering::SeqCst) }
}
mod ke {
    pub mod scheduler { pub fn get_current_cpu() -> usize { 0 } }
    pub mod sync {
        pub struct Spinlock<T>(std::sync::Mutex<T>);
        impl<T> Spinlock<T> {
            pub const fn new(value:T)->Self { Self(std::sync::Mutex::new(value)) }
            pub fn lock(&self)->std::sync::MutexGuard<'_,T> { self.0.lock().unwrap() }
        }
    }
}
mod mm {
    pub fn kernel_physical_alias(_:u64,_:u64)->Option<u64> { None }
    pub mod constants {
        pub const MI_HYPERSPACE_INDEX:usize=494;
        pub const HYPERSPACE_BASE:u64=0xfffff70000000000;
        pub const HYPERSPACE_ENTRIES:u64=512;
        pub const HYPERSPACE_END:u64=HYPERSPACE_BASE+512*4096;
    }
    pub mod pte {
        #[repr(C)] pub struct MMPTE(pub u64);
        impl MMPTE {
            pub fn set_hardware(&mut self,pa:u64,flags:u64) { self.0=pa|flags; }
            pub fn clear(&mut self) { self.0=0; }
        }
    }
    pub mod vas {
        pub static ROOT:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
        pub fn current_root()->u64 { ROOT.load(std::sync::atomic::Ordering::SeqCst) }
        pub fn invalidate_tlb(_:u64) {}
    }
    #[path="HYPERSPACE"] pub mod hyperspace;
}
#[repr(align(4096))] struct Table([u64;512]);
#[test] fn nested_maps_keep_both_pages_until_their_own_release() {
    use mm::{constants::*,hyperspace::*};
    let mut root=Box::new(Table([0;512]));
    let mut pdpt=Box::new(Table([0;512]));
    let mut pd=Box::new(Table([0;512]));
    let mut pt=Box::new(Table([0;512]));
    root.0[MI_HYPERSPACE_INDEX]=pdpt.0.as_ptr() as u64|3;
    pdpt.0[0]=pd.0.as_ptr() as u64|3;
    pd.0[0]=pt.0.as_ptr() as u64|3;
    mm::vas::ROOT.store(root.0.as_ptr() as u64,std::sync::atomic::Ordering::SeqCst);
    arch::ROOT.store(root.0.as_ptr() as u64,std::sync::atomic::Ordering::SeqCst);
    let first=map_hyperspace(0x123);
    let second=map_hyperspace(0x456);
    assert_ne!(first,0);
    assert_ne!(first,second,"nested guards must not alias the same PTE");
    let slot=|va| ((va-HYPERSPACE_BASE)/4096) as usize;
    assert_eq!(pt.0[slot(first)]&!0xfff,0x123000);
    assert_eq!(pt.0[slot(second)]&!0xfff,0x456000);
    unmap_hyperspace(second);
    assert_eq!(pt.0[slot(first)]&!0xfff,0x123000);
    unmap_hyperspace(first);
    assert!(pt.0.iter().all(|&e|e==0));
    // Direct-map guards request contiguous multi-page spans.
    let span=map_hyperspace_pages(0x800,3);
    assert_ne!(span,0);
    for i in 0..3 { assert_eq!(pt.0[slot(span)+i]&!0xfff,0x800000+i as u64*4096); }
    let mut remaining=Vec::new();
    for i in 3..512 { remaining.push(map_hyperspace(0x1000+i)); }
    assert!(remaining.iter().all(|&va|va!=0));
    let before=pt.0;
    assert_eq!(map_hyperspace(0x9999),0,"exhaustion must preserve live mappings");
    assert_eq!(pt.0,before);
    assert_eq!(map_hyperspace_pages(0x800,513),0);
    for va in remaining { unmap_hyperspace(va); }
    for i in 0..3 { unmap_hyperspace(span+i*4096); }
    assert!(pt.0.iter().all(|&e|e==0));
    let entire=map_hyperspace_pages(0x1000,512);
    assert_ne!(entire,0,"all slots must be reusable after release");
    for i in 0..512 { unmap_hyperspace(entire+i*4096); }
    // Temporary physical mappings never grant user-mode access.
    let supervisor=map_hyperspace(0x123);
    assert_eq!(pt.0[slot(supervisor)]&4,0);
    unmap_hyperspace(supervisor);
 }
#[test] fn actual_cpu_root_owns_window_when_bootstrap_mirror_names_another_process() {
    use mm::{constants::*,hyperspace::*};
    let mut roots:Vec<_>=(0..2).map(|_|Box::new(Table([0;512]))).collect();
    let mut pdpts:Vec<_>=(0..2).map(|_|Box::new(Table([0;512]))).collect();
    let mut pds:Vec<_>=(0..2).map(|_|Box::new(Table([0;512]))).collect();
    let pts:Vec<_>=(0..2).map(|_|Box::new(Table([0;512]))).collect();
    for i in 0..2 {
        roots[i].0[MI_HYPERSPACE_INDEX]=pdpts[i].0.as_ptr() as u64|3;
        pdpts[i].0[0]=pds[i].0.as_ptr() as u64|3;
        pds[i].0[0]=pts[i].0.as_ptr() as u64|3;
    }
    mm::vas::ROOT.store(roots[0].0.as_ptr() as u64,std::sync::atomic::Ordering::SeqCst);
    arch::ROOT.store(roots[1].0.as_ptr() as u64,std::sync::atomic::Ordering::SeqCst);
    let va=map_hyperspace(0xabc);
    assert_ne!(va,0);
    let slot=((va-HYPERSPACE_BASE)/4096) as usize;
    let actual=pts[1].0[slot]&!0xfff;
    let foreign_unchanged=pts[0].0.iter().all(|&e|e==0);
    unmap_hyperspace(va);
    assert_eq!(actual,0xabc000,"mapping must affect executing CPU's root");
    assert!(foreign_unchanged,"cached foreign root must be untouched");
    assert!(pts[1].0.iter().all(|&e|e==0));
}
'''
        # Replace only the path marker, keeping constant identifiers intact.
        source = source.replace('path="HYPERSPACE"', 'path="'+str(ROOT/'crates/ntoskrnl/src/mm/hyperspace.rs')+'"')
        with tempfile.TemporaryDirectory(prefix='nt61-hyperspace-') as directory:
            path = pathlib.Path(directory)/'test.rs'
            path.write_text(source)
            binary = path.with_suffix('')
            build = subprocess.run(['rustc','--edition=2021','--test','-Awarnings',str(path),'-o',str(binary)],capture_output=True,text=True)
            self.assertEqual(build.returncode,0,build.stderr)
            run = subprocess.run([str(binary),'--test-threads=1'],capture_output=True,text=True,timeout=10)
            self.assertEqual(run.returncode,0,run.stdout+run.stderr)


if __name__ == '__main__':
    unittest.main()
