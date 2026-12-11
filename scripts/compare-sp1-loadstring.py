#!/usr/bin/env python3
"""Capture original SP1 LoadStringW buffer behavior in offline Unicorn.

Execute original KernelBase LoadStringBaseExW, the buffer implementation used
by USER32 LoadStringW with language zero. This omits USER32 initialization and
its dispatch table. RtlLoadString is an explicit substituted boundary supplying
synthetic UTF-16 strings; this checks buffer ABI/length/truncation only, NOT
Windows resource/MUI lookup or GUI. Original NTDLL supplies memcpy.
Original DLL bytes remain outside the repository and production images.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

import pefile
import unicorn as u
from unicorn import x86_const as x
from sp1_reference import FOUNDATION, ROOT

DATA, OUTPUT, STACK, STOP, HOOK = 0x2000000, 0x2001000, 0x3008000, 0x300f000, 0x3100000


def capture(arch, baseline):
    x64 = arch == 'x64'
    width, fmt = (8, '<Q') if x64 else (4, '<I')
    emu = u.Uc(u.UC_ARCH_X86, u.UC_MODE_64 if x64 else u.UC_MODE_32)
    originals, modules, hooks = {}, {}, {}
    for dll in ['kernelbase.dll', 'ntdll.dll']:
        record = baseline['images'][arch][dll]
        path = FOUNDATION / record['path']
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if digest != record['sha256']:
            raise ValueError(f'{arch}/{dll}: reference hash mismatch')
        pe = pefile.PE(data=raw)
        base = pe.OPTIONAL_HEADER.ImageBase
        image = pe.get_memory_mapped_image()
        emu.mem_map(base, (len(image) + 4095) & ~4095)
        emu.mem_write(base, image)
        modules[dll] = pe
        originals[dll] = {'path': str(path), 'sha256': digest}
    emu.mem_map(DATA, 0x2000)
    emu.mem_map(0x3000000, 0x20000)
    emu.mem_map(HOOK, 0x10000)
    # The x86 feedback check reads the PEB via FS:[0x30]. No other OS state
    # is synthesized; any unexpected dependency aborts the capture.
    if not x64:
        emu.mem_map(0, 0x1000)
        emu.mem_write(0x30, struct.pack('<I', DATA + 0x800))
    for dll, pe in modules.items():
        for imported in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []):
            for symbol in imported.imports:
                name = symbol.name.decode() if symbol.name else f'#{symbol.ordinal}'
                target_dll = imported.dll.decode().lower()
                other = modules.get(target_dll)
                export = next((e for e in other.DIRECTORY_ENTRY_EXPORT.symbols
                               if e.name == symbol.name), None) if other else None
                if export and not export.forwarder and name != 'RtlLoadString':
                    address = other.OPTIONAL_HEADER.ImageBase + export.address
                else:
                    address = HOOK + len(hooks) * 16
                    hooks[address] = name
                    # Only the RtlLoadString boundary is intentionally used.
                    emu.mem_write(address, b'\xc3' if x64 else b'\xc2\x20\x00')
                emu.mem_write(symbol.address, struct.pack(fmt, address))
    current = {}

    def on_code(uc, address, size, _):
        name = hooks.get(address)
        if name is None:
            return
        if name != 'RtlLoadString':
            raise RuntimeError(f'unexpected substituted dependency {name}')
        sp = uc.reg_read(x.UC_X86_REG_RSP if x64 else x.UC_X86_REG_ESP)
        if x64:
            output = struct.unpack('<Q', uc.mem_read(sp + 40, 8))[0]
            length = struct.unpack('<Q', uc.mem_read(sp + 48, 8))[0]
        else:
            output = struct.unpack('<I', uc.mem_read(sp + 20, 4))[0]
            length = struct.unpack('<I', uc.mem_read(sp + 24, 4))[0]
        uc.mem_write(output, struct.pack(fmt, DATA))
        uc.mem_write(length, struct.pack('<I', len(current['units'])))
        uc.reg_write(x.UC_X86_REG_EAX, 0)
        current['backend_calls'] += 1

    emu.hook_add(u.UC_HOOK_CODE, on_code)
    base_module = modules['kernelbase.dll']
    export = next(e for e in base_module.DIRECTORY_ENTRY_EXPORT.symbols if e.name == b'LoadStringBaseExW')
    cases = []
    for units in [[0x41, 0, 0x4e2d, 0xd83d, 0xde00], []]:
        for capacity in [0, 1, 3, 6, 100]:
            current.update(units=units, backend_calls=0)
            emu.mem_write(DATA, b''.join(struct.pack('<H', v) for v in units) + bytes(2))
            emu.mem_write(OUTPUT, b'\xa5' * 32)
            args = [base_module.OPTIONAL_HEADER.ImageBase, 16, OUTPUT, capacity, 0]
            if x64:
                sp = STACK + 8
                emu.mem_write(sp, struct.pack(fmt, STOP) + bytes(80))
                emu.mem_write(sp + 40, struct.pack(fmt, args[4]))
                for reg, value in zip([x.UC_X86_REG_RCX, x.UC_X86_REG_RDX, x.UC_X86_REG_R8, x.UC_X86_REG_R9], args):
                    emu.reg_write(reg, value)
                emu.reg_write(x.UC_X86_REG_RSP, sp)
            else:
                emu.mem_write(STACK, struct.pack('<6I', STOP, *args))
                emu.reg_write(x.UC_X86_REG_ESP, STACK)
            try:
                emu.emu_start(base_module.OPTIONAL_HEADER.ImageBase + export.address, STOP, count=10000)
            except u.UcError as error:
                ip = emu.reg_read(x.UC_X86_REG_RIP if x64 else x.UC_X86_REG_EIP)
                raise RuntimeError(f'{arch}: {error}, ip={ip:#x}, units={units}, capacity={capacity}') from error
            if emu.reg_read(x.UC_X86_REG_RIP if x64 else x.UC_X86_REG_EIP) != STOP:
                raise RuntimeError('original LoadStringW did not return')
            result = emu.reg_read(x.UC_X86_REG_EAX)
            output = bytes(emu.mem_read(OUTPUT, 32))
            count = len(units) if capacity == 0 else min(len(units), capacity - 1)
            expected = struct.pack(fmt, DATA) if capacity == 0 else b''.join(
                struct.pack('<H', v) for v in units[:count] + [0])
            expected += b'\xa5' * (32 - len(expected))
            if result != count or output != expected or current['backend_calls'] != 1:
                raise AssertionError((arch, units, capacity, result, output.hex()))
            cases.append({'units': units, 'capacity': capacity, 'result': result,
                          'output_hex': output.hex(), 'resource_pointer': DATA if capacity == 0 else None})
    return {'arch': arch, 'originals': originals, 'cases': cases}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    baseline = json.loads((ROOT / 'reports/sp1-foundation-reference.json').read_text())
    result = {'scope': __doc__, 'iso_sha256': baseline['iso']['sha256'],
              'captures': [capture(arch, baseline) for arch in ['x86', 'x64']]}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print('20 SP1 LoadStringW buffer/ABI cases passed (substituted RtlLoadString boundary)')


if __name__ == '__main__':
    main()
