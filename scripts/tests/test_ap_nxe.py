"""Execute the shipping AP MSR setup before it enables paging.

Requires Unicorn (the reference-collection Python environment provides it).
This checks CPU startup, not a Windows API or the completeness of SMP.
"""
import pathlib
import re
import unittest

from unicorn import Uc, UC_ARCH_X86, UC_MODE_32
from unicorn.x86_const import UC_X86_REG_CR0

ROOT = pathlib.Path(__file__).resolve().parents[2]


class ApExecuteDisable(unittest.TestCase):
    def test_nxe_enabled_before_using_kernel_page_tables(self):
        source = (ROOT / 'crates/arch/src/arch/x86_64/smp.rs').read_text()
        array = source.split('const BLOB_STAGE2:', 1)[1].split('];', 1)[0].split('= [', 1)[1]
        blob = bytes(int(value, 16) for value in re.findall(r'0x([0-9a-fA-F]{2})', array))
        # Start at the real EFER selection. CR3 has already been loaded, but
        # CR0.PG must still be clear until these actual instructions finish.
        start = blob.index(bytes.fromhex('b9 80 00 00 c0'))
        paging = blob.index(bytes.fromhex('0f 22 c0'))
        for initial in (0, 1, 1 << 11, (1 << 11) | 1):
            with self.subTest(initial_efer=initial):
                cpu = Uc(UC_ARCH_X86, UC_MODE_32)
                cpu.mem_map(0x70000, 4096)
                cpu.mem_write(0x70100, blob)
                cpu.reg_write(UC_X86_REG_CR0, 0x11)
                cpu.msr_write(0xc0000080, initial)
                cpu.emu_start(0x70100 + start, 0x70100 + paging, count=30)
                self.assertEqual(cpu.msr_read(0xc0000080), initial | (1 << 8) | (1 << 11))
                self.assertFalse(cpu.reg_read(UC_X86_REG_CR0) & (1 << 31))


if __name__ == '__main__':
    unittest.main()
