"""Run the production crash path with firmware/timer/display host seams."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class CrashPolicy(unittest.TestCase):
    def test_f8_overrides_registry_and_crash_reaches_halt_or_reset(self):
        source = r'''#![allow(dead_code)]
extern crate alloc;
extern crate self as nt61_boot_types;
#[path="ROOT/crates/boot-types/src/boot_driver.rs"] mod boot_driver;
#[path="ROOT/crates/boot-types/src/boot_types.rs"] mod boot_types;
#[path="ROOT/crates/boot-types/src/boot_options.rs"] mod boot_options;
#[path="ROOT/crates/ntoskrnl/src/ke/bugcheck.rs"] mod bugcheck;
use std::sync::atomic::{AtomicBool,AtomicU64,Ordering};
static CONFIG:AtomicBool=AtomicBool::new(true);
static PAINTED:AtomicBool=AtomicBool::new(false);
static STOPPED:AtomicBool=AtomicBool::new(false);
static INTERRUPTS_DISABLED:AtomicBool=AtomicBool::new(false);
static TIME:AtomicU64=AtomicU64::new(0);
mod registry { pub mod cm {
 pub fn query_dword(path:&str,name:&str)->Option<u32>{
  assert_eq!(path,"System\\CurrentControlSet\\Control\\CrashControl");
  assert_eq!(name,"AutoReboot");Some(crate::CONFIG.load(crate::Ordering::Relaxed) as u32)
 }
}}
mod drivers { pub mod bootvid {
 pub fn bugcheck_screen(_:u32,_:&str){crate::PAINTED.store(true,crate::Ordering::Relaxed);}
}}
mod arch {
 pub fn disable_interrupts(){crate::INTERRUPTS_DISABLED.store(true,crate::Ordering::Relaxed);}
 pub fn halt()->! {panic!("HALT")}
}
mod ke { pub mod dispatch {
 pub fn set_panic_stop(){crate::STOPPED.store(true,crate::Ordering::Relaxed);}
}}
mod hal {
 pub mod serial {pub fn write_string(_:&str){} pub fn write_string_always(_:&str){}}
 pub mod common {
  pub mod pit {pub fn get_system_time_ms()->u64 {crate::TIME.fetch_add(1000,crate::Ordering::Relaxed)}}
  pub mod power {
   pub enum FirmwareAction {Reboot}
   pub fn return_to_firmware(_:FirmwareAction)->! {panic!("RESET")}
  }
 }
}
fn main(){
 std::panic::set_hook(Box::new(|_|{}));
 for (configured,flags,expected) in [(true,0,"RESET"),(true,128,"HALT"),(false,0,"HALT"),(false,128,"HALT")]{
  CONFIG.store(configured,Ordering::Relaxed);
  PAINTED.store(false,Ordering::Relaxed); STOPPED.store(false,Ordering::Relaxed);
  INTERRUPTS_DISABLED.store(false,Ordering::Relaxed);TIME.store(0,Ordering::Relaxed);
  boot_options::install(boot_options::BootOptions(flags));bugcheck::configure_restart_policy();
  let error=std::panic::catch_unwind(||bugcheck::bugcheck(bugcheck::BugCheckCode::ManuallyInitiatedCrash)).unwrap_err();
  assert_eq!(error.downcast_ref::<&str>(),Some(&expected));
  assert!(PAINTED.load(Ordering::Relaxed)&&STOPPED.load(Ordering::Relaxed)&&INTERRUPTS_DISABLED.load(Ordering::Relaxed));
  if expected=="RESET" {assert!(TIME.load(Ordering::Relaxed)>=6000);}else{assert_eq!(TIME.load(Ordering::Relaxed),0);}
 }
}
'''.replace('ROOT', str(ROOT))
        with tempfile.TemporaryDirectory(prefix='nt61-crash-policy-') as temporary:
            path = pathlib.Path(temporary) / 'main.rs'
            path.write_text(source)
            binary = path.with_suffix('')
            build = subprocess.run(['rustc', '--edition=2021', str(path), '-o', str(binary)], capture_output=True, text=True)
            self.assertEqual(build.returncode, 0, build.stderr)
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
