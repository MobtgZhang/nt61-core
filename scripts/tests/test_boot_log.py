"""Exercise the shipping boot-log formatter and writer with host HAL seams."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class BootLog(unittest.TestCase):
    def test_failed_driver_and_real_rtc_without_record_padding(self):
        source = r'''#![allow(dead_code,static_mut_refs)]
mod hal { pub mod common {
 pub mod relock {
  pub struct ReentrantLock(std::sync::Mutex<()>);
  impl ReentrantLock {
   pub const fn new()->Self {Self(std::sync::Mutex::new(()))}
   pub fn lock(&self)->std::sync::MutexGuard<'_,()> {self.0.lock().unwrap()}
  }
 }
 pub mod cmos {
  #[derive(Default)] pub struct Clock {pub year:u16,pub month:u8,pub day:u8,pub hour:u8,pub minute:u8}
  impl Clock {pub fn second(&self)->u8{56}}
  pub fn query_real_time_clock()->Option<Clock>{Some(Clock{year:2026,month:11,day:14,hour:12,minute:34})}
 }
}}
#[path="ROOT/crates/ntoskrnl/src/rtl/ntbtlog/mod.rs"] mod ntbtlog;
#[test] fn failed_driver_and_rtc_no_padding() {
 ntbtlog::enable_boot_log();
 ntbtlog::log_driver_load(b"\\SystemRoot\\System32\\drivers\\disk.sys");
 ntbtlog::log_driver_not_load(b"\\SystemRoot\\System32\\drivers\\missing.sys");
 let log=ntbtlog::get_log_contents().unwrap();
 let text=std::str::from_utf8(log).unwrap();
 assert!(text.starts_with("2026 11 14 12:34:56.000 BOOTLOG_LOADED"));
 assert!(text.contains("BOOTLOG_NOT_LOADED \\SystemRoot\\System32\\drivers\\missing.sys\r\n"));
 assert_eq!(text.lines().count(),2);
 assert!(log.ends_with(b"missing.sys\r\n"));
 assert!(!log.contains(&0));
 ntbtlog::disable_boot_log();let len=log.len();
 ntbtlog::log_driver_load(b"ignored.sys");assert_eq!(ntbtlog::get_log_contents().unwrap().len(),len);
}
'''.replace('ROOT', str(ROOT))
        with tempfile.TemporaryDirectory(prefix='nt61-boot-log-') as temporary:
            path = pathlib.Path(temporary) / 'test.rs'
            path.write_text(source)
            binary = path.with_suffix('')
            build = subprocess.run(['rustc', '--edition=2021', '--test', str(path), '-o', str(binary)], capture_output=True, text=True)
            self.assertEqual(build.returncode, 0, build.stderr)
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
