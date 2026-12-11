#!/usr/bin/env python3
"""Differential the production non-DBCS text heuristic against Windows 7 ntdll.

Original AMD64 instructions execute only in Unicorn; no original machine code
is included in production artifacts. DBCS globals remain disabled explicitly.
"""
import argparse
import ctypes as c
import hashlib
import json
from pathlib import Path
import random
import struct
import subprocess
import pefile
import unicorn
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RSP, UC_X86_REG_RIP, UC_X86_REG_EFLAGS


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', type=Path, default=root / 'build/advapi32-audit/reference/4/Windows/System32/ntdll.dll')
    parser.add_argument('--output', type=Path, default=root / 'build/advapi32-audit/text-differential.json')
    args = parser.parse_args()
    if sha(args.reference) != '91e3d98ad3119e8addf8d2aa1dd6795162842fff7101e4c70c5137e847b4ff50':
        parser.error('reference differs from the audited Windows 7 SP1 AMD64 ntdll sample')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    api = root / 'crates/arch/src/arch/common/btl/win32/advapi/text_algorithm.rs'
    bridge = args.output.parent / 'text-bridge.rs'
    library = args.output.parent / 'libadvapi_text_bridge.so'
    bridge.write_text(f'''#![allow(dead_code)]
#[path={json.dumps(str(api))}] mod api;
#[no_mangle] pub unsafe extern "C" fn classify(p:*const u8,n:u32,m:u32,has_mask:bool,out:*mut u32)->bool {{
let len=((n as usize)&!1).min(512);
let bytes=if len==0 {{&[]}} else {{core::slice::from_raw_parts(p,len)}};
let (r,f)=api::classify(bytes,n,if has_mask{{Some(m)}}else{{None}});*out=f;r
}}
''')
    subprocess.run(['rustc', '--edition=2021', '--crate-type=cdylib', '-O', str(bridge), '-o', str(library)], check=True)
    production = c.CDLL(str(library.resolve())).classify
    production.argtypes = [c.c_void_p, c.c_uint32, c.c_uint32, c.c_bool, c.POINTER(c.c_uint32)]
    production.restype = c.c_bool
    pe = pefile.PE(str(args.reference))
    export = next(e for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name == b'RtlIsTextUnicode')
    if pe.FILE_HEADER.Machine != 0x8664 or export.address != 0x20370:
        parser.error('reference is not the audited Windows 7 SP1 AMD64 ntdll layout')
    base, data, stack, stop = pe.OPTIONAL_HEADER.ImageBase, 0x2000000, 0x3008008, 0x300f000
    image = pe.get_memory_mapped_image()
    emu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    emu.mem_map(base, (len(image) + 4095) & ~4095)
    emu.mem_write(base, image)
    emu.mem_map(data, 0x4000)
    emu.mem_map(0x3000000, 0x10000)
    # RtlIsTextUnicode reads NlsMbCodePageTag here. Lead-byte mode is out of
    # production scope; recording zero distinguishes this from a DBCS claim.
    emu.mem_write(base + 0x13228b, b'\0')
    rng = random.Random(0x617601)
    masks = [None, 0, 0xffffffff, 0xff, 0xf, 0xf0, 0xf00, 0xf000, 1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80, 0x100, 0x200, 0x400, 0x1000]
    cases = []
    for value in range(65536):
        cases.append((struct.pack('<H', value) + bytes(510), 2, 0xffffffff))
    for value in [0, 1, 9, 10, 13, 0x20, 0x7e, 0x7f, 0x80, 0x900, 0xa00, 0xa0d, 0xd00, 0x2000, 0x3000, 0xfeff, 0xfffe, 0xffff]:
        for n in [0, 1, 2, 3, 4, 5, 6, 39, 40, 79, 80, 511, 512, 513, 514, 1024, 0xffffffff]:
            backing = (struct.pack('<H', value) * 256)
            for mask in masks:
                cases.append((backing, n, mask))
    for n in [0, 1, 2, 3, 4, 7, 31, 40, 127, 128, 255, 256, 511, 512, 513, 514, 4096]:
        for _ in range(32):
            raw = bytes(rng.randrange(256) for _ in range(512))
            cases.append((raw, n, rng.choice(masks)))
    for _ in range(1000):
        n = rng.randrange(2, 1025)
        raw = b''.join(struct.pack('<H', rng.choice([0, 9, 10, 13, 0x20, 0x7f, 0x800, 0xa0d, 0xfeff, 0xfffe, 0x4e2d, rng.randrange(65536)])) for _ in range(256))
        cases.append((raw, n, rng.choice(masks)))
    rows, mismatches = [], []
    for raw, n, mask in cases:
        emu.mem_write(data, raw)
        emu.mem_write(data + 0x1000, struct.pack('<I', mask or 0))
        emu.mem_write(stack, struct.pack('<Q', stop))
        for reg, value in [(UC_X86_REG_RCX, data), (UC_X86_REG_RDX, n), (UC_X86_REG_R8, 0 if mask is None else data+0x1000), (UC_X86_REG_RSP, stack), (UC_X86_REG_EFLAGS, 2)]:
            emu.reg_write(reg, value)
        emu.emu_start(base + export.address, stop, count=50000)
        if emu.reg_read(UC_X86_REG_RIP) != stop:
            raise RuntimeError('reference exceeded instruction bound')
        original_result = bool(emu.reg_read(UC_X86_REG_RAX) & 255)
        original_flags = None if mask is None else struct.unpack('<I', emu.mem_read(data+0x1000,4))[0]
        if bytes(emu.mem_read(data, len(raw))) != raw:
            raise RuntimeError('reference unexpectedly modified its input buffer')
        backing = c.create_string_buffer(raw)
        out = c.c_uint32()
        actual_result = production(backing, n, mask or 0, mask is not None, c.byref(out))
        actual_flags = None if mask is None else out.value
        if backing.raw[:len(raw)] != raw:
            raise RuntimeError('production unexpectedly modified its input buffer')
        row = dict(size=n, mask=mask, input_sha256=hashlib.sha256(raw).hexdigest(), original=[original_result, original_flags], production=[actual_result, actual_flags])
        rows.append(row)
        if row['original'] != row['production']:
            mismatches.append(dict(row, first_bytes=raw[:32].hex()))
    report = dict(schema_version=1, reference=dict(path=str(args.reference), sha256=sha(args.reference), export='RtlIsTextUnicode', ordinal=export.ordinal, rva=export.address),
        production=dict(path=str(api.relative_to(root)),sha256=sha(api)), emulator=dict(name='Unicorn', version=unicorn.__version__, isa='AMD64', instruction_budget_per_call=50000),
        scope='Non-DBCS code-page mode (NlsMbCodePageTag=0); DWORD size, 256-word bound, all documented masks, no external function hooks.',
        total_cases=len(rows), mismatches=mismatches, examples=rows[:20], result_sha256=hashlib.sha256(json.dumps(rows,sort_keys=True).encode()).hexdigest())
    args.output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(cases=len(rows), mismatches=len(mismatches), output=str(args.output))))
    if mismatches: raise SystemExit(1)

if __name__ == '__main__': main()
