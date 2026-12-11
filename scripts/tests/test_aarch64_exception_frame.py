"""Execute shipping ARM64 save/restore assembly with a clobbering dispatcher.

Unicorn supplies privileged ARM64 register semantics. Only the Rust dispatcher
is substituted; production frame capture, SIMD state and epilogue execute.
"""
import ast
import pathlib
import re
import shutil
import struct
import subprocess
import tempfile
import unittest

try:
    import unicorn
    from unicorn import arm64_const as regs
except ImportError:
    unicorn = None

ROOT = pathlib.Path(__file__).resolve().parents[2]
PREFIX = 'aarch64-linux-gnu-'


@unittest.skipUnless(unicorn and all(shutil.which(PREFIX + tool) for tool in ('as', 'ld', 'objcopy', 'nm')),
                     'Requires Unicorn and ARM64 binutils')
class Aarch64ExceptionFrame(unittest.TestCase):
    def test_registers_and_stack_survive_dispatch(self):
        source = (ROOT / 'crates/arch/src/arch/aarch64/exception.rs').read_text()
        assembly = source.split('global_asm!(', 1)[1].split('\n);', 1)[0]
        assembly = re.sub(r'//[^\n]*', '', assembly)
        lines = [ast.literal_eval(token) for token in re.findall(r'"(?:[^"\\]|\\.)*"', assembly)]
        lines += ['arch_aarch64_trap_dispatch:', 'ret', 'arch_aarch64_trap_aarch32_sync_hang:', 'b .']
        with tempfile.TemporaryDirectory(prefix='nt61-arm64-frame-') as directory:
            directory = pathlib.Path(directory)
            (directory / 'frame.S').write_text('\n'.join(lines) + '\n')
            subprocess.run([PREFIX+'as', str(directory / 'frame.S'), '-o', str(directory / 'frame.o')], check=True)
            subprocess.run([PREFIX+'ld', '-Ttext=0x100000', '-e', 'exception_vector',
                            str(directory / 'frame.o'), '-o', str(directory / 'frame.elf')], check=True)
            subprocess.run([PREFIX+'objcopy', '-O', 'binary', '--only-section=.text',
                            str(directory / 'frame.elf'), str(directory / 'frame.bin')], check=True)
            symbols = {}
            for line in subprocess.check_output([PREFIX+'nm', str(directory / 'frame.elf')], text=True).splitlines():
                fields = line.split()
                if len(fields) == 3:
                    symbols[fields[2]] = int(fields[0], 16)
            code = (directory / 'frame.bin').read_bytes()

        for kind, name in enumerate((
                'current_el_sp0_sync', 'current_el_sp0_irq', 'current_el_sp0_fiq', 'current_el_sp0_serror',
                'current_el_spx_sync', 'current_el_spx_irq', 'current_el_spx_fiq', 'current_el_spx_serror',
                'lower_el_aarch64_sync', 'lower_el_aarch64_irq', 'lower_el_aarch64_fiq', 'lower_el_aarch64_serror')):
            with self.subTest(vector=name):
                machine = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
                machine.mem_map(0x100000, 0x10000)
                machine.mem_write(0x100000, code)
                machine.mem_map(0x200000, 0x10000)
                machine.reg_write(regs.UC_ARM64_REG_PSTATE, 5)  # EL1h, kernel SP
                machine.reg_write(regs.UC_ARM64_REG_SP, 0x210000)
                machine.reg_write(regs.UC_ARM64_REG_SP_EL0, 0x300000)
                machine.reg_write(regs.UC_ARM64_REG_ELR_EL1, 0x401234)
                original = [0x12340000 + i for i in range(31)]
                vectors = [int.from_bytes(bytes([i+1])*16, 'little') for i in range(32)]
                for i, value in enumerate(original):
                    machine.reg_write(getattr(regs, f'UC_ARM64_REG_X{i}'), value)
                for i, value in enumerate(vectors):
                    machine.reg_write(getattr(regs, f'UC_ARM64_REG_Q{i}'), value)
                machine.reg_write(regs.UC_ARM64_REG_FPCR, 0x400000)
                machine.reg_write(regs.UC_ARM64_REG_FPSR, 0x8000000)
                calls = []

                def hook(emu, address, size, _):
                    if address == symbols['arch_aarch64_trap_dispatch']:
                        frame = emu.reg_read(regs.UC_ARM64_REG_X1)
                        values = struct.unpack('<38Q', emu.mem_read(frame, 0x130))
                        self.assertEqual(list(values[:31]), original)
                        self.assertEqual(values[31], 0x300000 if kind >= 8 else 0x210000)
                        self.assertEqual(values[32], 0x401234)
                        self.assertEqual(values[36], kind)
                        calls.append(kind)
                        # Model a syscall result in the captured frame, then an
                        # arbitrary Rust dispatcher using every integer/SIMD reg.
                        emu.mem_write(frame, struct.pack('<Q', 0xfeed))
                        destination = emu.reg_read(regs.UC_ARM64_REG_X30)
                        for i in range(31):
                            emu.reg_write(getattr(regs, f'UC_ARM64_REG_X{i}'), 0xbeef)
                        for i in range(32):
                            emu.reg_write(getattr(regs, f'UC_ARM64_REG_Q{i}'), 0xdead)
                        emu.reg_write(regs.UC_ARM64_REG_FPCR, 0)
                        emu.reg_write(regs.UC_ARM64_REG_FPSR, 0)
                        emu.reg_write(regs.UC_ARM64_REG_SP_EL0, 0x310000)
                        emu.reg_write(regs.UC_ARM64_REG_PC, destination)
                    elif bytes(emu.mem_read(address, size)) == b'\xe0\x03\x9f\xd6':  # ERET
                        emu.emu_stop()

                machine.hook_add(unicorn.UC_HOOK_CODE, hook)
                machine.emu_start(symbols[name + '_stub'], 0x110000, count=1000)
                self.assertEqual(calls, [kind])
                self.assertEqual(machine.reg_read(regs.UC_ARM64_REG_SP), 0x210000)
                self.assertEqual(machine.reg_read(regs.UC_ARM64_REG_ELR_EL1), 0x401234)
                if kind >= 8:
                    self.assertEqual(machine.reg_read(regs.UC_ARM64_REG_SP_EL0), 0x300000)
                for i, value in enumerate(original):
                    self.assertEqual(machine.reg_read(getattr(regs, f'UC_ARM64_REG_X{i}')), 0xfeed if i == 0 else value)
                for i, value in enumerate(vectors):
                    self.assertEqual(machine.reg_read(getattr(regs, f'UC_ARM64_REG_Q{i}')), value)
                self.assertEqual(machine.reg_read(regs.UC_ARM64_REG_FPCR), 0x400000)
                self.assertEqual(machine.reg_read(regs.UC_ARM64_REG_FPSR), 0x8000000)


if __name__ == '__main__':
    unittest.main()
