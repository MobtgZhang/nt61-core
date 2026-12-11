"""Execute the shipping x64 interrupt stubs against synthetic CPU frames.

Only privileged IRET is replaced by a host return shim; the vector/error
normalization, Win64 callback, saved registers and epilogue run unchanged.
"""
import ast
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class InterruptFrame(unittest.TestCase):
    def test_irq_and_cpu_error_frames(self):
        source = (ROOT / 'crates/arch/src/arch/x86_64/idt_stubs.rs').read_text()
        body = source.split('global_asm!(', 1)[1].split('// ---- SYSCALL entry', 1)[0]
        instructions = [ast.literal_eval(token) for token in re.findall(r'"(?:[^"\\]|\\.)*"', re.sub(r'//[^\n]*', '', body))]
        instructions = ['jmp test_iret' if line.strip() == 'iretq' else line for line in instructions]
        # SysV entry has RSP%16=8. A real 64-bit CPU aligns the interrupt
        # stack to 16 before pushing its five-slot frame.
        instructions += ['test_iret:', 'add rsp, 40', 'ret', '.global invoke_irq', 'invoke_irq:',
                         'push 0x38', 'push 0x7654', 'push 0x202', 'push 0x30', 'push 0x1234',
                         'mov rdi, 10', 'jmp int_stub_32',
                         '.global invoke_gp', 'invoke_gp:',
                         'push 0x38', 'push 0x7654', 'push 0x202', 'push 0x30', 'push 0x1234',
                         'push 0xbeef', 'mov rdi, 0x55', 'jmp int_stub_13']
        # A call enters with RSP%16=8. Shift each synthetic stack by eight
        # bytes and undo that shift in the return shim.
        instructions = [line for line in instructions]
        for label in ('invoke_irq:', 'invoke_gp:'):
            instructions.insert(instructions.index(label) + 1, 'sub rsp, 8')
        instructions[instructions.index('add rsp, 40')] = 'add rsp, 48'
        encoded = ',\n'.join('r##"' + line + '"##' for line in instructions)
        rust = '''use std::sync::atomic::{AtomicUsize,Ordering};
core::arch::global_asm!(ASM);
static CALLS:AtomicUsize=AtomicUsize::new(0);
#[no_mangle] unsafe extern "win64" fn dispatch_trap_frame(vector:u64, frame:*mut u64) {
 let f=std::slice::from_raw_parts(frame,22);
 let n=CALLS.fetch_add(1,Ordering::Relaxed);
 assert_eq!(vector,if n==0{32}else{13});
 assert_eq!(f[6],if n==0{10}else{0x55});
 assert_eq!(f[15],vector);assert_eq!(f[16],if n==0{0}else{0xbeef});
 assert_eq!(&f[17..22],&[0x1234,0x30,0x202,0x7654,0x38]);
}
unsafe extern "C" {fn invoke_irq();fn invoke_gp();}
#[test] fn actual_assembly_frames(){unsafe{invoke_irq();invoke_gp();}assert_eq!(CALLS.load(Ordering::Relaxed),2);}
'''.replace('ASM', encoded)
        with tempfile.TemporaryDirectory(prefix='nt61-irq-frame-') as temporary:
            path = pathlib.Path(temporary) / 'test.rs'
            path.write_text(rust)
            binary = path.with_suffix('')
            build = subprocess.run(['rustc', '--edition=2021', '--test', str(path), '-o', str(binary)], capture_output=True, text=True)
            self.assertEqual(build.returncode, 0, build.stderr)
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__': unittest.main()
