"""Exercise shipping GICv2 MMIO operations against mapped register pages."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class GicV2Ipi(unittest.TestCase):
    def test_private_interface_and_broadcast_registers(self):
        source = '''#[path="SOURCE"] mod gicv2;
unsafe extern "C" {fn mmap(p:*mut u8,n:usize,prot:i32,flags:i32,fd:i32,off:isize)->*mut u8;}
fn main(){unsafe{
 let base=0x08000000usize;
 assert_eq!(mmap(base as *mut u8,0x20000,3,0x32,-1,0) as usize,base);
 let read=|at:usize|core::ptr::read_volatile(at as *const u32);
 core::ptr::write_volatile((base+0xf00)as *mut u32,0xdeadbeef);
 gicv2::init_cpu_interface();
 assert_eq!(read(base+0x80),0);assert_eq!(read(base+0x100),1<<15);
 assert_eq!(core::ptr::read_volatile((base+0x40f)as *const u8),0xa0);
 assert_eq!(read(base+0x10000),1);assert_eq!(read(base+0x10004),0xf0);
 assert_eq!(read(base),0,"AP must not touch shared distributor control");
 assert_eq!(read(base+0xf00),0xdeadbeef);
 gicv2::broadcast_shootdown();assert_eq!(read(base+0xf00),(1<<24)|15);
}}
'''.replace('SOURCE', str(ROOT / 'crates/hal/src/hal/aarch64/gicv2.rs'))
        with tempfile.TemporaryDirectory(prefix='nt61-gicv2-') as directory:
            path = pathlib.Path(directory) / 'test.rs'
            path.write_text(source)
            subprocess.run(['rustc', '--edition=2021', str(path), '-o', str(path.with_suffix(''))],
                           check=True, capture_output=True)
            result = subprocess.run([str(path.with_suffix(''))], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main()
