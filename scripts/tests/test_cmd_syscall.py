"""Execute the real CMD thunk, replacing only SYSCALL with a register probe."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class CmdSyscall(unittest.TestCase):
    def test_sysv_to_kernel_register_and_stack_arguments(self):
        source = (ROOT / 'crates/userland/cmd/src/arch/x86_64.rs').read_text()
        source = source.replace('"syscall",', '''"mov [rip + CAPTURE], rax",
        "mov [rip + CAPTURE + 8], r10",
        "mov [rip + CAPTURE + 16], rdx",
        "mov [rip + CAPTURE + 24], r8",
        "mov [rip + CAPTURE + 32], r9",
        "mov rax, [rsp + 8]",
        "mov [rip + CAPTURE + 40], rax",
        "mov eax, 0x1234",''')
        source += '''
#[no_mangle] static mut CAPTURE:[u64;6]=[0;6];
#[test] fn actual_thunk() {
 assert_eq!(syscall5(0x202,0x4d,0x22,0x33,0x44,0x55),0x1234);
 let actual=unsafe{core::ptr::read(core::ptr::addr_of!(CAPTURE))};
 assert_eq!(actual,[0x202,0x4d,0x22,0x33,0x44,0x55]);
}
'''
        with tempfile.TemporaryDirectory(prefix='nt61-cmd-abi-') as temporary:
            path = pathlib.Path(temporary) / 'test.rs'
            path.write_text(source)
            binary = path.with_suffix('')
            build = subprocess.run(['rustc', '--edition=2021', '--test', str(path), '-o', str(binary)], capture_output=True, text=True)
            self.assertEqual(build.returncode, 0, build.stderr)
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
