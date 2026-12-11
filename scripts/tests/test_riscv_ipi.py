"""Run the production remote shootdown with firmware and CLINT adapters."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class RiscvIpi(unittest.TestCase):
    def test_supervisor_ipi_uses_firmware_and_hardware_hart_ids(self):
        source = (ROOT / 'crates/arch/src/arch/riscv64/tlb.rs').read_text()
        start = source.index('pub fn flush_remote(')
        production = source[start:source.index('\n}', start) + 2]
        rust = '''
use std::sync::Mutex;
static SENT: Mutex<Vec<(u64,u64)>> = Mutex::new(Vec::new());
mod arch {pub mod riscv64 {
 pub const MAX_CPUS: usize = 256;
 pub mod smp {
  pub fn current_hart_id()->u32 {67}
  pub fn __smp_get_current_cpu_id()->u32 {1}
  pub fn cpu_count()->u32 {4}
  pub fn hardware_cpu_id(cpu:u32)->Option<u64>{[2,67,130,259].get(cpu as usize).copied()}
 }
 pub mod clint {
  pub fn base()->u64 {0x2000000}
  pub fn raise_msip(_:u32) {panic!("supervisor wrote firmware-owned CLINT");}
 }
 pub mod sbi {
  pub struct SbiRet {pub error:i64}
  pub unsafe fn ipi_send(mask:u64)->SbiRet {ipi_send_range(mask,0)}
  pub unsafe fn ipi_send_range(mask:u64,base:u64)->SbiRet {
   crate::SENT.lock().unwrap().push((mask,base)); SbiRet{error:0}
  }
 }
}}
PRODUCTION
fn main(){
 flush_remote(0b1111);
 assert_eq!(*SENT.lock().unwrap(),vec![(1,2),(1,130),(1,259)]);
}
'''.replace('PRODUCTION', production)
        with tempfile.TemporaryDirectory(prefix='nt61-riscv-ipi-') as directory:
            path = pathlib.Path(directory) / 'test.rs'
            path.write_text(rust)
            subprocess.run(['rustc', '--edition=2021', str(path), '-o', str(path.with_suffix(''))],
                           check=True, capture_output=True)
            result = subprocess.run([str(path.with_suffix(''))], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
