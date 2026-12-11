#!/usr/bin/env python3
"""Execute SP1's x86 and AMD64 priority class clients with simulated NT process calls."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
import unicorn
from unicorn import x86_const as x86

STOP, QUERYP, SETP, ACQUIRE = 0x100000, 0x100100, 0x100200, 0x100300
TEB, STACK = 0x101000, 0x103e00
REFERENCES = {
    32: ('00f4aeb2c0fbedfbafac5e7da17a5b7328e96216597153d3e7fac219a284282b',
         'ea1e16247c848c8c171c4cd1fa17bc5a018a1fcb0c0dac25009066b6667b8eef'),
    64: ('21aa4779fc21e762178517268c95467238c92851ad9160bffc36b2379c58337f',
         '91e3d98ad3119e8addf8d2aa1dd6795162842fff7101e4c70c5137e847b4ff50'),
}


def observe(directory, bits):
    wide = bits == 64
    width = bits // 8
    ptr = '<Q' if wide else '<I'
    stack_register = x86.UC_X86_REG_RSP if wide else x86.UC_X86_REG_ESP
    pc_register = x86.UC_X86_REG_RIP if wide else x86.UC_X86_REG_EIP
    pseudo_handle = (1 << bits) - 1
    last_error = TEB + (0x68 if wide else 0x34)
    machine = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64 if wide else unicorn.UC_MODE_32)
    machine.mem_map(STOP, 0x4000)
    machine.mem_write(TEB + (0x30 if wide else 0x18), struct.pack(ptr, TEB))
    if wide:
        machine.reg_write(x86.UC_X86_REG_GS_BASE, TEB)
    else:
        gdt = TEB + 0x800
        descriptor = lambda base: (0x00cf93000000ffff | (base & 0xffffff) << 16 | (base >> 24) << 56)
        machine.mem_write(gdt, struct.pack('<QQQ', 0, descriptor(0), descriptor(TEB)))
        machine.reg_write(x86.UC_X86_REG_GDTR, (0, gdt, 23, 0))
        machine.reg_write(x86.UC_X86_REG_SS, 8)
        machine.reg_write(x86.UC_X86_REG_FS, 16)

    def load(name, expected):
        data = (directory / name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == expected, name
        image = pefile.PE(data=data)
        base = image.OPTIONAL_HEADER.ImageBase
        machine.mem_map(base, image.OPTIONAL_HEADER.SizeOfImage)
        machine.mem_write(base, image.get_memory_mapped_image())
        return image, {symbol.name: base + symbol.address for symbol in image.DIRECTORY_ENTRY_EXPORT.symbols}

    client, exports = load('KernelBase.dll', REFERENCES[bits][0])
    _, ntdll = load('ntdll.dll', REFERENCES[bits][1])
    gates = {b'NtQueryInformationProcess': QUERYP, b'NtSetInformationProcess': SETP,
             b'RtlAcquirePrivilege': ACQUIRE}
    linked = set()
    for library in client.DIRECTORY_ENTRY_IMPORT:
        if library.dll.lower() != b'ntdll.dll':
            continue
        for imported in library.imports:
            target = gates.get(imported.name, ntdll.get(imported.name))
            if target:
                machine.mem_write(imported.address, struct.pack(ptr, target))
                linked.add(imported.name)
    assert gates.keys() <= linked
    priority = 2

    def stub(cpu, address, _, __):
        nonlocal priority
        if address == ACQUIRE:
            status = 0xc0000061
        else:
            sp = cpu.reg_read(stack_register)
            if wide:
                handle, info, output, length = [cpu.reg_read(reg) for reg in (
                    x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8, x86.UC_X86_REG_R9)]
            else:
                handle, info, output, length = struct.unpack('<4I', cpu.mem_read(sp + width, 4 * width))
            assert (info, length) == (18, 2)
            status = 0 if handle == pseudo_handle else 0xc0000008
            if status == 0 and address == QUERYP:
                cpu.mem_write(output, bytes([0, priority]))
            if status == 0 and address == SETP:
                foreground, priority = cpu.mem_read(output, 2)
                assert foreground == 0
        cpu.reg_write(x86.UC_X86_REG_EAX, status)

    for address, arguments in ((QUERYP, 5), (SETP, 4), (ACQUIRE, 4)):
        machine.mem_write(address, b'\xc3' if wide else b'\xc2' + struct.pack('<H', arguments * width))
        machine.hook_add(unicorn.UC_HOOK_CODE, stub, begin=address, end=address)

    def call(name, *args):
        sp = STACK - (8 if wide else 0)
        machine.mem_write(sp, struct.pack(ptr, STOP))
        machine.reg_write(stack_register, sp)
        if wide:
            for reg, arg in zip((x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX), args, strict=False):
                machine.reg_write(reg, arg)
        else:
            machine.mem_write(sp + width, struct.pack('<' + 'I' * len(args), *args))
        machine.emu_start(exports[name], STOP, count=4096)
        assert machine.reg_read(pc_register) == STOP, name
        return machine.reg_read(x86.UC_X86_REG_EAX)

    cases = [(flag, success, expected, 0xbeef) for flag, success, expected in [
        (0x40, 1, 0x40), (0x4000, 1, 0x4000), (0x20, 1, 0x20),
        (0x8000, 1, 0x8000), (0x80, 1, 0x80), (0x100, 1, 0x80),
        (0xffffffff, 1, 0x40), (0x8020, 1, 0x20),
    ]] + [(0x200000, 0, 0x20, 403), (0x300000, 0, 0x20, 87), (0, 0, 0x20, 87)]
    observations = []
    assert call(b'GetPriorityClass', pseudo_handle) == 0x20
    for flags, success, expected, error in cases:
        machine.mem_write(last_error, struct.pack('<I', 0xbeef))
        result = call(b'SetPriorityClass', pseudo_handle, flags)
        current = call(b'GetPriorityClass', pseudo_handle)
        observed_error, = struct.unpack('<I', machine.mem_read(last_error, 4))
        assert (result, current, observed_error) == (success, expected, error), (
            bits, hex(flags), result, current, observed_error)
        observations.append({'flags': flags, 'result': result, 'class': current, 'last_error': observed_error})
    return observations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('windows', type=Path, help='directory containing the extracted System32 and SysWOW64')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = {bits: observe(args.windows / folder, bits)
              for bits, folder in [(32, 'SysWOW64'), (64, 'System32')]}
    args.output.write_text(json.dumps({'reference_sha256': REFERENCES, 'observations': result}, indent=2) + '\n')


if __name__ == '__main__':
    main()
