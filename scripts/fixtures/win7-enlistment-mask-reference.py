"""Replay the original Win7 x64 enlistment notification-mask validator.

No Windows runtime or kernel services run here. The isolated original helper
has no imports or hooks; its cold branch is included in the mapped PE image.
"""
import argparse
import hashlib
import json
from pathlib import Path

import pefile
import unicorn
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--oracle', type=Path, required=True)
    args = parser.parse_args()
    for path in (args.output, args.oracle):
        if path.exists():
            parser.error(f'output already exists: {path}')
    source = Path('build/win7-sp1-x64-audit/original/4/Windows/System32/ntoskrnl.exe')
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    if digest != '7fba129db114e8808a2ee5ae597f66176b7eb3c4077e0b5e9a3be3f74aa2e6a6':
        parser.error('unexpected original kernel digest')
    pe = pefile.PE(str(source))
    base = pe.OPTIONAL_HEADER.ImageBase
    machine = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    machine.mem_map(base, (pe.OPTIONAL_HEADER.SizeOfImage + 4095) & ~4095)
    machine.mem_write(base, pe.get_memory_mapped_image())
    machine.mem_map(0x100000, 0x10000)
    machine.mem_map(0x200000, 0x1000)
    stack = 0x108008
    machine.mem_write(stack, (0x200000).to_bytes(8, 'little'))

    def replay(mask, superior):
        machine.reg_write(UC_X86_REG_RAX, 0)
        machine.reg_write(UC_X86_REG_RCX, mask)
        machine.reg_write(UC_X86_REG_RDX, superior)
        machine.reg_write(UC_X86_REG_RSP, stack)
        machine.emu_start(base + 0x30e2a8, 0x200000, count=100)
        if machine.reg_read(UC_X86_REG_RSP) != stack + 8:
            raise RuntimeError('original validator did not return')
        return machine.reg_read(UC_X86_REG_RAX) & 0xff

    bits = [0, 1, 2, 3, 4, 5, 6, 7, 9, 25, 26]
    oracle = bytearray()
    ignored_bits = (1 << 8) | (1 << 10) | (1 << 12) | (1 << 31)
    for superior in (0, 1):
        for index in range(1 << len(bits)):
            mask = sum(1 << bit for offset, bit in enumerate(bits) if index & (1 << offset))
            actual = replay(mask, superior)
            if actual not in (0, 1):
                raise RuntimeError(f'non-BOOLEAN return: {actual}')
            if replay(mask | ignored_bits, superior) != actual:
                raise RuntimeError('unexpected dependency on unrelated mask bits')
            oracle.append(actual)
    args.oracle.parent.mkdir(parents=True, exist_ok=True)
    args.oracle.write_bytes(oracle)
    args.output.write_text(json.dumps({
        'source': str(source), 'source_sha256': digest,
        'entry_rva': '0x30e2a8', 'cold_branch_rva': '0x3aa8eb',
        'engine': f'Unicorn {unicorn.__version__}',
        'scope': 'isolated original validator, no hooks, no Windows runtime',
        'variable_mask_bits': bits, 'superior_values': [0, 1],
        'extra_ignored_bits': hex(ignored_bits),
        'instruction_replays': 2 * len(oracle),
        'oracle': str(args.oracle), 'oracle_bytes': len(oracle),
        'oracle_sha256': hashlib.sha256(oracle).hexdigest(),
        'valid_ordinary': sum(oracle[:2048]), 'valid_superior': sum(oracle[2048:]),
    }, indent=2) + '\n')


if __name__ == '__main__':
    main()
