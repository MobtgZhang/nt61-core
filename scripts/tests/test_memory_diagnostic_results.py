"""Exercise production kernel result publication at the storage failure boundary."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class MemoryDiagnosticResults(unittest.TestCase):
    def test_kernel_publication_acknowledges_only_durable_outputs(self):
        source = r'''#![allow(dead_code)]
extern crate alloc;
extern crate self as nt61_boot_types;
#[path="ROOT/crates/boot-types/src/memory_diagnostic.rs"] pub mod memory_diagnostic;
#[path="ROOT/crates/boot-types/src/boot_driver.rs"] mod boot_driver;
#[path="ROOT/crates/boot-types/src/boot_types.rs"] mod boot_types;
#[path="ROOT/crates/ntoskrnl/src/ke/memdiag.rs"] mod kernel_memdiag;
use std::{cell::RefCell, collections::BTreeMap};
#[derive(Default)] struct Store {
    files: BTreeMap<String, Vec<u8>>,
    operations: Vec<String>,
    fail_path: Option<&'static str>,
    fail_flush: bool,
    events: Vec<u32>,
}
thread_local! { static STORE: RefCell<Store> = RefCell::new(Store::default()); }
mod mm {
    pub mod pfn { pub fn get_free_pfns()->usize{0} pub fn get_database_count()->usize{0} }
    pub mod memtest { pub fn quick_test(_:u64,_:u64)->bool{true} }
}
mod hal { pub mod serial { pub fn write_string_always(_: &str) {} } }
mod fs { pub mod system_volume {
    pub fn write(path:&str, data:&[u8])->Result<(),u32> {
        crate::STORE.with(|s| {
            let mut s=s.borrow_mut();
            if s.fail_path.is_some_and(|p|path.ends_with(p)){return Err(1)}
            s.operations.push(path.to_owned());s.files.insert(path.to_owned(),data.to_vec());Ok(())
        })
    }
    pub fn create(path:&str, data:&[u8])->Result<(),u32>{write(path,data)}
    pub fn flush()->Result<(),u32> {
        crate::STORE.with(|s|{let mut s=s.borrow_mut();s.operations.push("flush".into());if s.fail_flush{Err(1)}else{Ok(())}})
    }
} }
mod rtl { pub mod eventlog {
    pub enum EventLevel {Information,Error}
    pub fn ensure_initialized(){}
    pub fn write_system_event(id:u32,_:EventLevel,provider:&[u8],_:&str){
        assert_eq!(provider,b"Microsoft-Windows-MemoryDiagnostics-Results");
        crate::STORE.with(|s|s.borrow_mut().events.push(id));
    }
} }
fn record()->memory_diagnostic::ResultRecord {
    memory_diagnostic::ResultRecord {run_id:7,status:memory_diagnostic::PASSED,passes:2,tested:32*1048576,available:48*1048576,excluded:16*1048576,..Default::default()}
}
fn publish(bytes:&[u8],status:u32) {
    let mut info=boot_types::BootInfo::defaults();
    info.memtest_base=bytes.as_ptr() as u64;info.memtest_size=bytes.len() as u64;
    info.memtest_signature=memory_diagnostic::SIGNATURE;info.memtest_status=status;
    kernel_memdiag::publish_boot_result(&info);
}
#[test] fn acknowledgement_is_after_report_notification_and_first_flush() {
    let r=record();publish(&r.encode(),r.status);
    STORE.with(|s|{let s=s.borrow();
        assert_eq!(s.events,[1201]);
        assert_eq!(s.operations,["C:\\Windows\\MemoryDiagnosticResults.txt","C:\\Windows\\MemoryDiagnosticResults.bin","flush","C:\\Windows\\MemoryDiagnosticResults.ack","flush"]);
        assert!(r.acknowledged_by(s.files.get("C:\\Windows\\MemoryDiagnosticResults.ack").unwrap()));
    });
}
#[test] fn flush_failure_does_not_acknowledge_the_firmware_record() {
    STORE.with(|s|s.borrow_mut().fail_flush=true);
    let r=record();publish(&r.encode(),r.status);
    STORE.with(|s|{let s=s.borrow();assert!(!s.files.keys().any(|p|p.ends_with(".ack")));assert_eq!(s.operations.last().unwrap(),"flush");});
}
#[test] fn missing_notification_or_report_cannot_be_acknowledged() {
    for missing in [".bin",".txt"] {
        STORE.with(|s|*s.borrow_mut()=Store{fail_path:Some(missing),..Default::default()});
        let r=record();publish(&r.encode(),r.status);
        STORE.with(|s|{let s=s.borrow();assert!(!s.files.keys().any(|p|p.ends_with(".ack")));assert!(!s.operations.iter().any(|p|p=="flush"));});
    }
}
#[test] fn corrupt_or_mismatched_handoff_is_ignored() {
    let r=record();let mut bytes=r.encode();bytes[40]^=1;
    publish(&bytes,r.status);publish(&r.encode(),memory_diagnostic::FAILED);
    STORE.with(|s|{let s=s.borrow();assert!(s.files.is_empty()&&s.events.is_empty());});
}
#[test] fn failure_emits_error_event_and_cancellation_is_not_success() {
    let mut r=record();r.status=memory_diagnostic::FAILED;r.errors=3;
    publish(&r.encode(),r.status);
    STORE.with(|s|assert_eq!(s.borrow().events,[1202]));
    STORE.with(|s|*s.borrow_mut()=Store::default());
    r.status=memory_diagnostic::CANCELLED;r.passes=0;r.tested=0;
    publish(&r.encode(),r.status);
    STORE.with(|s|{let s=s.borrow();assert!(s.events.is_empty());let report=String::from_utf8_lossy(s.files.get("C:\\Windows\\MemoryDiagnosticResults.txt").unwrap());assert!(report.contains("cancelled"));assert!(!report.contains("No memory errors"));});
}
'''.replace('ROOT', str(ROOT))
        with tempfile.TemporaryDirectory(prefix='nt61-memory-result-tests-') as temporary:
            path = pathlib.Path(temporary) / 'tests.rs'
            path.write_text(source)
            binary = path.with_suffix('')
            build = subprocess.run(['rustc', '--edition=2021', '--test', str(path), '-o', str(binary)], capture_output=True, text=True)
            self.assertEqual(build.returncode, 0, build.stderr)
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
