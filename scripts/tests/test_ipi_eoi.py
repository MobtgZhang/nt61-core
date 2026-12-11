"""Replay LAPIC delivery against the production IPI dispatcher."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class IpiEoi(unittest.TestCase):
    def test_repeated_ipis_release_the_in_service_slot(self):
        source = (ROOT/'crates/arch/src/arch/x86_64/dispatch.rs').read_text()
        start = source.index('fn dispatch_ipi(')
        end = source.index('\n}\n', start) + 2
        rust = '''
use std::sync::atomic::{AtomicBool,AtomicUsize,Ordering};
static IN_SERVICE:AtomicBool=AtomicBool::new(false);
static ACKS:AtomicUsize=AtomicUsize::new(0);
static CALLS:AtomicUsize=AtomicUsize::new(0);
mod hal {pub mod x86_64 {pub mod apic {
 pub fn eoi(){assert!(crate::IN_SERVICE.swap(false,crate::Ordering::SeqCst));
 crate::ACKS.fetch_add(1,crate::Ordering::SeqCst);}
}}}
fn handler(){assert!(!IN_SERVICE.load(Ordering::SeqCst));CALLS.fetch_add(1,Ordering::SeqCst);}
mod ke {pub mod dispatch {
 pub fn handle_ipi_reschedule(){crate::handler();}
 pub fn handle_ipi_intr_enter(){crate::handler();}
 pub fn handle_ipi_intr_exit(){crate::handler();}
 pub fn handle_ipi_panic_stop(){crate::handler();}
 pub fn handle_ipi_dynamic(vector:u8){assert!((0xe4..=0xef).contains(&vector));crate::handler();}
}}
PRODUCTION
#[test]fn repeated_delivery(){
 for _ in 0..4 {for vector in 0xe0..=0xef {
 assert!(!IN_SERVICE.swap(true,Ordering::SeqCst));dispatch_ipi(vector);
 }}
 assert_eq!(ACKS.load(Ordering::SeqCst),64);
 assert_eq!(CALLS.load(Ordering::SeqCst),64);
}
'''.replace('PRODUCTION', source[start:end])
        with tempfile.TemporaryDirectory(prefix='nt61-ipi-eoi-') as directory:
            path = pathlib.Path(directory)/'test.rs'
            path.write_text(rust)
            subprocess.run(['rustc','--edition=2021','--test',str(path),'-o',str(path.with_suffix(''))],
                           check=True,capture_output=True)
            result = subprocess.run([str(path.with_suffix(''))],capture_output=True,timeout=10)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)


if __name__ == '__main__': unittest.main()
