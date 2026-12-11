#!/usr/bin/env python3
"""Bounded native bitmap differential probe: original AMD64 instructions vs Rust.

Requires pefile, capstone and unicorn. This executes isolated exported bitmap
functions in a userspace CPU emulator, with caller-owned bitmap storage.
No Microsoft bytes are copied into tracked source or project disk images.
"""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import random
import struct
import subprocess

import capstone
import pefile
import unicorn
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RSP, UC_X86_REG_RIP, UC_X86_REG_EFLAGS


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', type=Path, default=Path('build/win7-sp1-x64-audit/original/4/Windows/System32/ntoskrnl.exe'))
    parser.add_argument('--output', type=Path, default=Path('build/win7-sp1-x64-audit/rtl-bitmap-differential.json'))
    parser.add_argument('--random-cases', type=int, default=8192)
    args = parser.parse_args()
    expected_reference = '7fba129db114e8808a2ee5ae597f66176b7eb3c4077e0b5e9a3be3f74aa2e6a6'
    if sha(args.reference) != expected_reference:
        parser.error('Reference hash differs from the NT 6.1.7601 sample used for the retained branch RVAs')
    root = Path(__file__).resolve().parents[1]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    api = root / 'crates/ntoskrnl/src/native_exports.rs'
    bridge = args.output.parent / 'rtl-bitmap-bridge.rs'
    library = args.output.parent / 'librtl_bitmap_bridge.so'
    bridge.write_text(f'''#![allow(dead_code)]
#[path = {json.dumps(str(api))}] mod api;
#[no_mangle]
pub unsafe extern "C" fn probe(size:u32,buffer:*mut u32,count:u32,hint:u32,set:bool)->u32 {{
    let mut header=api::RtlBitmap {{size_of_bit_map:size,buffer}};
    if set {{ api::nt61_export_RtlFindSetBits(&mut header,count,hint) }}
    else {{ api::nt61_export_RtlFindClearBits(&mut header,count,hint) }}
}}
#[no_mangle]
pub unsafe extern "C" fn probe_extended(size:u32,buffer:*mut u32,first:u32,second:u32,operation:u8)->u32 {{
    use api::*;
    let mut header=RtlBitmap {{size_of_bit_map:size,buffer}};
    match operation {{
        0 => u32::from(nt61_export_RtlAreBitsClear(&header,first,second)),
        1 => {{nt61_export_RtlClearAllBits(&mut header); 0}},
        2 => {{nt61_export_RtlClearBits(&mut header,first,second); 0}},
        3 => nt61_export_RtlFindClearBitsAndSet(&mut header,first,second),
        4 => nt61_export_RtlFindSetBitsAndClear(&mut header,first,second),
        5 => {{nt61_export_RtlSetBits(&mut header,first,second); 0}},
        6 => u32::from(nt61_export_RtlTestBit(&mut header,first)),
        7 => u32::from(nt61_export_RtlAreBitsSet(&header,first,second)),
        8 => {{nt61_export_RtlClearBit(&mut header,first); 0}},
        9 => nt61_export_RtlNumberOfClearBits(&mut header),
        10 => nt61_export_RtlNumberOfSetBits(&mut header),
        11 => {{nt61_export_RtlSetAllBits(&mut header); 0}},
        12 => {{nt61_export_RtlSetBit(&mut header,first); 0}},
        _ => unreachable!(),
    }}
}}
#[no_mangle]
pub unsafe extern "C" fn probe_run(size:u32,buffer:*mut u32,hint:u32,start:*mut u32,operation:u8)->u32 {{
    use api::*;
    let header=RtlBitmap {{size_of_bit_map:size,buffer}};
    match operation {{
        0 => nt61_export_RtlFindFirstRunClear(&header,start),
        1 => nt61_export_RtlFindLastBackwardRunClear(&header,hint,start),
        2 => nt61_export_RtlFindLongestRunClear(&header,start),
        3 => nt61_export_RtlFindNextForwardRunClear(&header,hint,start),
        _ => unreachable!(),
    }}
}}
#[no_mangle]
pub unsafe extern "C" fn probe_runs(size:u32,buffer:*mut u32,runs:*mut api::RtlBitmapRun,capacity:u32,longest:u8)->u32 {{
    let header=api::RtlBitmap {{size_of_bit_map:size,buffer}};
    api::nt61_export_RtlFindClearRuns(&header,runs,capacity,longest)
}}
''')
    subprocess.run(['rustc', '--edition=2021', '--crate-type=cdylib', '-O', str(bridge), '-o', str(library)], check=True)
    bridge_library = ctypes.CDLL(str(library.resolve()))
    production = bridge_library.probe
    production.argtypes = [ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32, ctypes.c_uint32, ctypes.c_bool]
    production.restype = ctypes.c_uint32
    extended = bridge_library.probe_extended
    extended.argtypes = [ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint8]
    extended.restype = ctypes.c_uint32
    run = bridge_library.probe_run
    run.argtypes = [ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32,
                    ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint8]
    run.restype = ctypes.c_uint32
    runs = bridge_library.probe_runs
    runs.argtypes = [ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32),
                     ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32, ctypes.c_uint8]
    runs.restype = ctypes.c_uint32
    pe = pefile.PE(str(args.reference))
    exports = {e.name.decode(): e for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    names = ['RtlFindClearBits', 'RtlFindSetBits']
    extended_names = ['RtlAreBitsClear', 'RtlClearAllBits', 'RtlClearBits', 'RtlFindClearBitsAndSet',
                      'RtlFindSetBitsAndClear', 'RtlSetBits', 'RtlTestBit', 'RtlAreBitsSet', 'RtlClearBit',
                      'RtlNumberOfClearBits', 'RtlNumberOfSetBits', 'RtlSetAllBits', 'RtlSetBit']
    run_names = ['RtlFindFirstRunClear', 'RtlFindLastBackwardRunClear',
                 'RtlFindLongestRunClear', 'RtlFindNextForwardRunClear']
    array_name = 'RtlFindClearRuns'
    tested_names = names + extended_names + run_names + [array_name]
    image = pe.get_memory_mapped_image()
    # A Win64 callee begins with RSP == 8 mod 16, including return address and
    # at least 32 caller-owned shadow-space bytes above it.
    base, header, stack, stop = 0x1000000, 0x2000000, 0x3008008, 0x300f000
    emulator = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    emulator.mem_map(base, (len(image) + 4095) & ~4095)
    emulator.mem_write(base, image)
    emulator.mem_map(header, 0x10000)
    emulator.mem_map(0x3000000, 0x10000)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    fragments = {}
    for rva, size in [(0x394de0, 11), (0xa86ea, 32), (0xa8a6a, 8), (0xd7f95, 12),
                      (0xa88d1, 35), (0x252b0, 24), (0xd7e0b, 10), (0x253ce, 27)]:
        offset = pe.get_offset_from_rva(rva)
        fragments[hex(rva)] = [{'rva': i.address, 'bytes': i.bytes.hex(),
            'instruction': i.mnemonic + ' ' + i.op_str} for i in md.disasm(pe.__data__[offset:offset + size], rva)]
    rng = random.Random(0x617601)
    cases = []
    # Exhaustive one-byte maps with representative boundary hints/counts.
    for mask in range(256):
        for count in range(10):
            for hint in (0, 1, 4, 7, 8, 0xffffffff):
                cases.append((8, mask, count, hint, 0))
    for size in (0, 1, 7, 9, 16, 31, 32, 33, 63, 64, 65, 127, 128):
        for hint in (0, 7, size, 0xffffffff):
            for count in (0, 1, size, size + 1, 0xffffffff):
                cases.append((size, rng.getrandbits(128), count, hint, 4))
    for _ in range(args.random_cases):
        size = rng.randrange(129)
        cases.append((size, rng.getrandbits(128), rng.randrange(size + 2),
            rng.choice([rng.randrange(size + 2), 0xffffffff]), rng.choice([0, 4])))
    results = hashlib.sha256()
    mismatches, examples = [], []
    def call_original(name, first, second, third=0):
        emulator.mem_write(stack, struct.pack('<Q', stop))
        for register, value in [(UC_X86_REG_RCX, header), (UC_X86_REG_RDX, first),
                (UC_X86_REG_R8, second), (UC_X86_REG_R9, third),
                (UC_X86_REG_RSP, stack), (UC_X86_REG_EFLAGS, 2)]:
            emulator.reg_write(register, value)
        emulator.emu_start(base + exports[name].address, stop, count=100000)
        if emulator.reg_read(UC_X86_REG_RIP) != stop:
            raise RuntimeError(f'{name} did not return within the instruction budget')
        return emulator.reg_read(UC_X86_REG_RAX) & 0xffffffff

    for size, mask, count, hint, alignment in cases:
        backing = mask.to_bytes(16, 'little') + bytes(16)
        buffer = header + 0x100 + alignment
        emulator.mem_write(header, struct.pack('<I4xQ', size, buffer))
        emulator.mem_write(buffer, backing)
        words = (ctypes.c_uint32 * 8).from_buffer_copy(backing)
        for set_bits, name in enumerate(names):
            original = call_original(name, count, hint)
            actual = production(size, words, count, hint, bool(set_bits))
            row = {'function': name, 'size': size, 'mask_hex': hex(mask), 'count': count,
                'hint': hint, 'buffer_mod_8': alignment, 'original': original, 'production': actual}
            results.update(json.dumps(row, sort_keys=True).encode())
            if original != actual:
                mismatches.append(row)
            if len(examples) < 12 or count == 0 and size == 16:
                examples.append(row)
            assert bytes(words) == backing
            assert bytes(emulator.mem_read(buffer, len(backing))) == backing
    extended_calls = 0
    for size in (0, 1, 7, 8, 31, 32, 33, 63, 64, 65, 127, 128):
        for start in sorted({0, size // 2, max(0, size - 1), size}):
            for count in sorted({0, 1, min(33, size - start), size - start, size + 1}):
                for mask in (0, (1 << 128) - 1, rng.getrandbits(128)):
                    backing = mask.to_bytes(16, 'little') + b'\xa5' * 16
                    buffer = header + 0x100 + 4 * (start & 1)
                    emulator.mem_write(header, struct.pack('<I4xQ', size, buffer))
                    for operation, name in enumerate(extended_names):
                        if (operation in (2, 5) and count > size - start) or (operation in (6, 8, 12) and start == size):
                            continue
                        first, second = (count, start) if operation in (3, 4) else (start, count)
                        emulator.mem_write(buffer, backing)
                        words = (ctypes.c_uint32 * 8).from_buffer_copy(backing)
                        original = call_original(name, first, second)
                        if operation in (0, 6, 7):
                            original &= 0xff
                        elif operation in (1, 2, 5, 8, 11, 12):
                            original = 0
                        actual = extended(size, words, first, second, operation)
                        expected_bytes = bytes(emulator.mem_read(buffer, len(backing)))
                        actual_bytes = bytes(words)
                        row = {'function': name, 'size': size, 'first': first, 'second': second,
                               'before': backing.hex(), 'original': original, 'production': actual,
                               'original_bytes': expected_bytes.hex(), 'production_bytes': actual_bytes.hex()}
                        extended_calls += 1
                        results.update(json.dumps(row, sort_keys=True).encode())
                        if (original, expected_bytes) != (actual, actual_bytes):
                            mismatches.append(row)
    run_calls = 0
    run_cases = [(size, mask, hint, alignment) for size, mask, _, hint, alignment in cases]
    for size in (0, 1, 2, 8, 31, 32, 33, 63, 64, 65, 127, 128):
        for mask in (0, (1 << 128) - 1, int('aa' * 16, 16), int('e7' * 16, 16)):
            for hint in sorted({0, 1, 31, 32, 33, max(0, size - 1), size, size + 1, 0xffffffff}):
                run_cases.append((size, mask, hint, 4))
    for size, mask, hint, alignment in run_cases:
        backing = mask.to_bytes(16, 'little') + b'\xa5' * 16
        buffer = header + 0x100 + alignment
        output = header + 0x800
        emulator.mem_write(header, struct.pack('<I4xQ', size, buffer))
        for operation, name in enumerate(run_names):
            marker = 0x56789abc
            emulator.mem_write(buffer, backing)
            emulator.mem_write(output, struct.pack('<I', marker))
            original = call_original(name, output if operation in (0, 2) else hint, output)
            original_start = struct.unpack('<I', emulator.mem_read(output, 4))[0]
            words = (ctypes.c_uint32 * 8).from_buffer_copy(backing)
            actual_start = ctypes.c_uint32(marker)
            actual = run(size, words, hint, ctypes.byref(actual_start), operation)
            row = {'function': name, 'size': size, 'hint': hint, 'before': backing.hex(),
                   'original': [original, original_start], 'production': [actual, actual_start.value]}
            run_calls += 1
            results.update(json.dumps(row, sort_keys=True).encode())
            if row['original'] != row['production'] or bytes(words) != backing or emulator.mem_read(buffer, len(backing)) != backing:
                mismatches.append(row)
    array_calls = 0
    initial_output = b'\xa5' * (9 * 8)
    array_cases = run_cases.copy()
    for size in (129, 255, 256, 257, 511, 512, 513, 4095, 4096, 4097):
        for hint in range(8):
            masks = (0, (1 << size) - 1, 1 << (size // 2), rng.getrandbits(size),
                     int.from_bytes(b'\x25' * ((size + 7) // 8), 'little'))
            array_cases.extend((size, mask, hint, 4 * (hint & 1)) for mask in masks)
    for size, mask, hint, alignment in array_cases:
        backing = mask.to_bytes(max(16, (size + 31) // 32 * 4), 'little') + b'\xa5' * 16
        buffer = header + 0x100 + alignment
        output = header + 0x800
        capacity = 1 + hint % 8
        emulator.mem_write(header, struct.pack('<I4xQ', size, buffer))
        for longest in (0, 1, 0x80):
            emulator.mem_write(buffer, backing)
            emulator.mem_write(output, initial_output)
            original = call_original(array_name, output, capacity, longest)
            original_runs = bytes(emulator.mem_read(output, len(initial_output)))
            words = (ctypes.c_uint32 * (len(backing) // 4)).from_buffer_copy(backing)
            actual_runs = (ctypes.c_uint32 * 18).from_buffer_copy(initial_output)
            actual = runs(size, words, actual_runs, capacity, longest)
            row = {'function': array_name, 'size': size, 'capacity': capacity,
                   'longest': longest, 'before': backing.hex(),
                   'original': [original, original_runs.hex()],
                   'production': [actual, bytes(actual_runs).hex()]}
            array_calls += 1
            results.update(json.dumps(row, sort_keys=True).encode())
            if row['original'] != row['production'] or bytes(words) != backing or emulator.mem_read(buffer, len(backing)) != backing:
                mismatches.append(row)
    report = {'schema_version': 1, 'reference': {'path': str(args.reference), 'sha256': sha(args.reference)},
        'production_sources': [{'path': str(p.relative_to(root)), 'sha256': sha(p)} for p in
            [api, root / 'crates/libs/ntdll/src/ntdll/rtl_bitmap.rs']],
        'emulator': {'name': 'Unicorn', 'version': unicorn.__version__, 'isa': 'AMD64',
            'instruction_budget_per_call': 100000, 'target_scope': tested_names},
        'export_evidence': {n: {'ordinal': exports[n].ordinal, 'rva': exports[n].address}
            for n in tested_names + ['RtlInitializeBitMap']},
        'documentation': [{'url': 'https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-' + name,
            'retained_html_sha256': sha(args.output.parent / (name + '.html'))
                if (args.output.parent / (name + '.html')).exists() else None}
            for name in ['rtlfindclearbits', 'rtlfindsetbits', 'rtlinitializebitmap']],
        'focused_disassembly': fragments,
        'cases': len(cases), 'extended_function_calls': extended_calls,
        'run_function_calls': run_calls, 'array_function_calls': array_calls,
        'function_calls': len(cases) * 2 + extended_calls + run_calls + array_calls, 'results_sha256': results.hexdigest(),
        'mismatch_count': len(mismatches), 'mismatches': mismatches[:100], 'examples': examples,
        'limits': ['Only isolated functions were emulated; no kernel/driver initialization or IRQL scheduling was executed.',
            'The run-array corpus covers up to 4,097 bits; the other probes cover up to 128 bits.',
            'The production host bridge calls typed efiapi wrappers; final per-architecture PE retention/export and runtime checks are separate.']}
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: report[k] for k in ['cases', 'extended_function_calls', 'run_function_calls', 'array_function_calls', 'function_calls', 'mismatch_count', 'results_sha256']}))
    if mismatches:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
