#!/usr/bin/env python3
"""Capture original SP1 USER32 rectangle arithmetic in offline Unicorn.

Only call inputs, outputs, metadata and hashes are saved. Original DLL bytes stay
in the external audit directory. This is leaf-code execution, not an OS GUI test.
"""
import hashlib
import json
from pathlib import Path
import random
import struct
import sys

import pefile
import unicorn
from unicorn.x86_const import (
    UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8,
    UC_X86_REG_R9, UC_X86_REG_RSP, UC_X86_REG_RIP, UC_X86_REG_ESP,
    UC_X86_REG_EIP, UC_X86_REG_EAX,
)
from sp1_reference import FOUNDATION

ROOT = Path(__file__).resolve().parents[1]
NAMES = ['SetRect', 'SetRectEmpty', 'CopyRect', 'EqualRect', 'IsRectEmpty',
         'InflateRect', 'OffsetRect', 'IntersectRect', 'UnionRect', 'SubtractRect', 'PtInRect']
DATA, STACK, STOP = 0x2000000, 0x3008000, 0x300f000


def main():
    baseline = json.loads((ROOT / 'reports/sp1-foundation-reference.json').read_text())
    captures, originals = [], {}
    rng = random.Random(0x7601)
    pairs = [([0, 0, 100, 100], b) for b in [
        [20, 20, 80, 80], [-20, -20, 120, 120], [0, 0, 100, 100],
        [-10, 0, 50, 100], [50, 0, 120, 100], [0, -10, 100, 50],
        [0, 50, 100, 120], [100, 0, 200, 100], [40, -10, 60, 120],
        [0, 0, 0, 0], [80, 80, 20, 20]]]
    pairs += [([0, 0, 0, 10], [2, 3, 7, 8]), ([10, 20, -10, -20], [0, 0, 50, 60]),
              ([-2147483648, -2147483648, 2147483647, 2147483647], [-1, -1, 1, 1])]
    values = [-2147483648, -100, -1, 0, 1, 10, 100, 2147483647]
    pairs += [(rng.choices(values, k=4), rng.choices(values, k=4)) for _ in range(64)]
    for arch in ['x86', 'x64']:
        x64 = arch == 'x64'
        record = baseline['images'][arch]['user32.dll']
        path = FOUNDATION / record['path']
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != record['sha256']:
            raise ValueError('original USER32 does not match fixed SP1 reference')
        pe = pefile.PE(str(path))
        image, base = pe.get_memory_mapped_image(), pe.OPTIONAL_HEADER.ImageBase
        emu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64 if x64 else unicorn.UC_MODE_32)
        emu.mem_map(base, (len(image) + 4095) & ~4095)
        emu.mem_write(base, image)
        emu.mem_map(DATA, 4096)
        emu.mem_map(0x3000000, 0x10000)
        dependencies = {}
        for imported in pe.DIRECTORY_ENTRY_IMPORT:
            symbols = [symbol for symbol in imported.imports if symbol.name == b'memset']
            if not symbols:
                continue
            dll = imported.dll.decode().lower()
            dependency = baseline['images'][arch][dll]
            dependency_path = FOUNDATION / dependency['path']
            dependency_bytes = dependency_path.read_bytes()
            if hashlib.sha256(dependency_bytes).hexdigest() != dependency['sha256']:
                raise ValueError('original dependency mismatch')
            with pefile.PE(data=dependency_bytes) as target:
                target_base = target.OPTIONAL_HEADER.ImageBase
                target_image = target.get_memory_mapped_image()
                emu.mem_map(target_base, (len(target_image) + 4095) & ~4095)
                emu.mem_write(target_base, target_image)
                export = next(e for e in target.DIRECTORY_ENTRY_EXPORT.symbols if e.name == b'memset')
                for symbol in symbols:
                    emu.mem_write(symbol.address, struct.pack('<Q' if x64 else '<I', target_base + export.address))
            dependencies[dll] = dict(path=str(dependency_path), sha256=dependency['sha256'], symbols=['memset'])
        exports = {e.name.decode(): (e.address, e.ordinal) for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
        originals[arch] = dict(path=str(path), sha256=digest, dependencies=dependencies,
                              exports={n: {'rva': exports[n][0], 'ordinal': exports[n][1]} for n in NAMES})

        def capture(name, rects, args):
            initial = b''.join(struct.pack('<4i', *r) for r in rects)
            emu.mem_write(DATA, initial)
            # Pointer slots are dictionaries so replayers can relocate guest data.
            actual = [DATA + a['offset'] if isinstance(a, dict) else a & 0xffffffffffffffff for a in args]
            if name == 'PtInRect' and not x64:
                point = actual.pop()
                actual += [point & 0xffffffff, point >> 32]
            if x64:
                sp = STACK + 8
                emu.mem_write(sp, struct.pack('<Q', STOP) + bytes(96))
                for register, argument in zip([UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9], actual):
                    emu.reg_write(register, argument)
                for i, argument in enumerate(actual[4:]):
                    emu.mem_write(sp + 40 + i * 8, struct.pack('<Q', argument))
                emu.reg_write(UC_X86_REG_RSP, sp)
                emu.reg_write(UC_X86_REG_RAX, 0)
            else:
                sp = STACK
                emu.mem_write(sp, struct.pack('<' + 'I' * (len(actual) + 1), STOP, *[a & 0xffffffff for a in actual]))
                emu.reg_write(UC_X86_REG_ESP, sp)
                emu.reg_write(UC_X86_REG_EAX, 0)
            try:
                emu.emu_start(base + exports[name][0], STOP, count=10000)
            except unicorn.UcError as error:
                pc = emu.reg_read(UC_X86_REG_RIP if x64 else UC_X86_REG_EIP)
                raise RuntimeError(f'{arch}/{name} args={args} pc={pc:x}') from error
            if emu.reg_read(UC_X86_REG_RIP if x64 else UC_X86_REG_EIP) != STOP:
                raise ValueError(f'{arch}/{name} did not return')
            result = emu.reg_read(UC_X86_REG_EAX)
            # All selected APIs have BOOL returns: preserve exact low DWORD.
            final = emu.mem_read(DATA, len(initial))
            captures.append(dict(arch=arch, name=name, args=args, before=rects,
                                 result=result, after=[list(r) for r in struct.iter_unpack('<4i', final)]))

        for a, b in pairs:
            rects = [[0x11111111] * 4, a, b]
            for name in ['CopyRect', 'EqualRect']:
                capture(name, rects, [{'offset': 0}, {'offset': 16}])
            for name in ['SetRectEmpty', 'IsRectEmpty']:
                capture(name, rects, [{'offset': 16}])
            capture('SetRect', rects, [{'offset': 0}] + a)
            for name in ['InflateRect', 'OffsetRect']:
                for dx, dy in [(1, -2), (2147483647, -2147483648), (-100, 100)]:
                    capture(name, rects, [{'offset': 16}, dx, dy])
            for name in ['IntersectRect', 'UnionRect', 'SubtractRect']:
                for dest in [0, 16, 32]:
                    capture(name, rects, [{'offset': dest}, {'offset': 16}, {'offset': 32}])
            for x, y in [(a[0], a[1]), (a[2], a[3]), (0, 0), (99, 99)]:
                capture('PtInRect', rects, [{'offset': 16}, (x & 0xffffffff) | ((y & 0xffffffff) << 32)])
        rects = [[17, 23, 91, 107], [1, 2, 3, 4], [5, 6, 7, 8]]
        for name in NAMES:
            arguments = {
                'SetRect': [{'offset': 0}, 1, 2, 3, 4], 'SetRectEmpty': [{'offset': 0}],
                'IsRectEmpty': [{'offset': 0}], 'CopyRect': [{'offset': 0}, {'offset': 16}],
                'EqualRect': [{'offset': 0}, {'offset': 16}],
                'InflateRect': [{'offset': 0}, 1, 2], 'OffsetRect': [{'offset': 0}, 1, 2],
                'PtInRect': [{'offset': 0}, 0],
            }.get(name, [{'offset': 0}, {'offset': 16}, {'offset': 32}])
            pointer_indices = [i for i, arg in enumerate(arguments) if isinstance(arg, dict)]
            for mask in range(1, 1 << len(pointer_indices)):
                args = list(arguments)
                for bit, index in enumerate(pointer_indices):
                    if mask & (1 << bit):
                        args[index] = 0
                capture(name, rects, args)
        pe.close()
    output = ROOT / 'docs/desktop/baselines/win7-sp1-window-placement/user-rect.json'
    report = dict(schema=1, method='Offline original USER32 leaf-code execution in Unicorn; no OS or GUI services',
                  iso_sha256=baseline['iso']['sha256'], originals=originals, cases=captures,
                  limitations=['Whole-RECT aliases only; partial overlaps and invalid nonnull addresses not measured.',
                               'No TEB/LastError observation in this leaf-code harness.'],
                  script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    output.write_text(json.dumps(report, separators=(',', ':')) + '\n')
    print(json.dumps({'output': str(output), 'cases': len(captures), 'originals': originals}, indent=2))


if __name__ == '__main__':
    main()
