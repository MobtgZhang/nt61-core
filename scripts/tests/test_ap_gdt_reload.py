"""Execute the AP's shipping far-return sequence with the host user CS.

Privileged descriptor/segment loads are omitted. The stack and far return
remain real, so a skipped return or a 16-bit selector push cannot pass.
"""
import ast
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class ApGdtReload(unittest.TestCase):
    def test_far_return_balances_stack(self):
        source = (ROOT / 'crates/arch/src/arch/x86_64/gdt.rs').read_text()
        body = source.split('pub fn ap_install(', 1)[1].split('ptr = in(reg)', 1)[0]
        body = re.sub(r'//[^\n]*', '', body)
        lines = [ast.literal_eval(token) for token in re.findall(r'"(?:[^"\\]|\\.)*"', body)]
        lines = [line for line in lines if not line.startswith(
            ('lgdt ', 'mov ds,', 'mov es,', 'mov ss,', 'mov fs,', 'mov gs,', 'ltr '))]
        lines = [line.replace('{cs:x}', 'dx').replace('{cs}', 'rdx') for line in lines]
        assembly = '\n'.join([
            '.intel_syntax noprefix', '.text', '.global probe', 'probe:',
            'mov r11, rsp', 'xor edx, edx', 'mov dx, cs', *lines,
            'xor eax, eax', 'cmp rsp, r11', 'setne al', 'mov rsp, r11', 'ret',
            '.section .note.GNU-stack,"",@progbits',
        ])
        with tempfile.TemporaryDirectory(prefix='nt61-ap-gdt-') as directory:
            directory = pathlib.Path(directory)
            (directory / 'probe.S').write_text(assembly)
            (directory / 'main.c').write_text('extern int probe(void); int main(void) {return probe();}\n')
            binary = directory / 'probe'
            subprocess.run(['cc', str(directory / 'main.c'), str(directory / 'probe.S'),
                            '-o', str(binary)], check=True, capture_output=True)
            result = subprocess.run([str(binary)], timeout=10, capture_output=True)
            self.assertEqual(result.returncode, 0, 'AP CS reload must perform a balanced 64-bit far return')


if __name__ == '__main__':
    unittest.main()
