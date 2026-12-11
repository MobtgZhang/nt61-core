"""Exercise production IOCSR IPI operations with register adapters."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class LoongarchIpi(unittest.TestCase):
    def test_send_word_and_private_cpu_registers(self):
        rust = '''
use std::sync::Mutex;
static WRITES: Mutex<Vec<(u64,u32)>>=Mutex::new(Vec::new());
mod interrupt {
 pub unsafe fn read_u32(at:u64)->u32 {assert_eq!(at,0x1000);1}
 pub unsafe fn write_u32(at:u64,value:u32){crate::WRITES.lock().unwrap().push((at,value));}
}
#[path="SOURCE"] mod ipi;
fn main(){
 assert_eq!(ipi::INTERRUPT_BIT,1<<12);
 ipi::init_cpu();
 for hardware in [0,2,63,259,1023] {ipi::send(hardware);}
 assert!(ipi::pending());ipi::clear();
 assert_eq!(*WRITES.lock().unwrap(),vec![
  (0x100c,u32::MAX),(0x1004,1),
  (0x1040,0x80000000),(0x1040,0x80020000),
  (0x1040,0x803f0000),(0x1040,0x81030000),
  (0x1040,0x83ff0000),(0x100c,1)]);
}
'''.replace('SOURCE', str(ROOT / 'crates/arch/src/arch/loongarch64/ipi.rs'))
        with tempfile.TemporaryDirectory(prefix='nt61-la-ipi-') as directory:
            path = pathlib.Path(directory) / 'test.rs'
            path.write_text(rust)
            subprocess.run(['rustc', '--edition=2021', str(path), '-o', str(path.with_suffix(''))],
                           check=True, capture_output=True)
            result = subprocess.run([str(path.with_suffix(''))], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
