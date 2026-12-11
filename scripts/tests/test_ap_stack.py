"""Execute the AP stack handoff with two distinct host stacks."""
import ast
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class ApStack(unittest.TestCase):
    def test_handoff_precedes_startup_acknowledgement(self):
        source = (ROOT / 'crates/arch/src/arch/x86_64/smp.rs').read_text()
        start = source.index('pub unsafe extern "C" fn ap_entry_long(')
        handoff = source.index('entry = sym ap_entry_on_stack', start)
        continuation = source.index('unsafe extern "C" fn ap_entry_on_stack', handoff)
        acknowledgement = source.index('core::ptr::write_volatile(', continuation)
        self.assertLess(handoff, continuation)
        self.assertLess(continuation, acknowledgement)
        body = source[source.rindex('asm!(', start, handoff):handoff]
        lines = [ast.literal_eval(token) for token in re.findall(r'"(?:[^"\\]|\\.)*"', body)]
        lines = [line.replace('{stack}', 'rax').replace('{entry}', 'on_stack') for line in lines]
        assembly = '\n'.join([
            '.intel_syntax noprefix', '.text', '.global probe', 'probe:',
            'mov rsi, rsp', 'mov rax, rdi', *lines,
            'on_stack:', 'mov rax, rsp', 'mov rsp, rsi', 'ret',
            '.section .note.GNU-stack,"",@progbits',
        ])
        c = '''
#include <stdint.h>
extern uintptr_t probe(uintptr_t);
_Alignas(16) static char stacks[2][65536];
int main(void) {
    for (int cpu=0; cpu<2; ++cpu) {
        uintptr_t top=(uintptr_t)(stacks[cpu]+65536-16);
        uintptr_t actual=probe(top);
        if(actual!=top-8 || actual%16!=8) return 1;
    }
    return 0;
}
'''
        with tempfile.TemporaryDirectory(prefix='nt61-ap-stack-') as directory:
            path = pathlib.Path(directory)
            (path / 'main.c').write_text(c)
            (path / 'probe.S').write_text(assembly)
            subprocess.run(['cc', str(path/'main.c'), str(path/'probe.S'),
                            '-o', str(path/'probe')], check=True, capture_output=True)
            result = subprocess.run([str(path/'probe')], timeout=10)
            self.assertEqual(result.returncode, 0)


if __name__ == '__main__':
    unittest.main()
