#!/usr/bin/env python3
"""Compare the four RTL epoch conversions with the Windows 7 SP1 AMD64 kernel."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import random
import struct
import subprocess

import pefile
import unicorn
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    raw = args.reference.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != '7fba129db114e8808a2ee5ae597f66176b7eb3c4077e0b5e9a3be3f74aa2e6a6':
        parser.error('Reference must be the audited Windows 7 SP1 AMD64 kernel')
    image = pefile.PE(data=raw)
    exports = {symbol.name.decode(): symbol for symbol in image.DIRECTORY_ENTRY_EXPORT.symbols if symbol.name}
    base = image.OPTIONAL_HEADER.ImageBase
    emulator = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    emulator.mem_map(base, image.OPTIONAL_HEADER.SizeOfImage)
    emulator.mem_write(base, image.get_memory_mapped_image())
    stack, scratch, stop = 0x100000, 0x200000, 0x300000
    for address in (stack, scratch, stop):
        emulator.mem_map(address, 0x1000)

    native = Path(__file__).resolve().parents[1] / 'crates/ntoskrnl/src/native_exports.rs'
    args.output.parent.mkdir(parents=True, exist_ok=True)
    bridge = args.output.parent / 'bridge.rs'
    library = args.output.parent / 'librtl_epoch_bridge.so'
    entries = [(1970, 116_444_736_000_000_000, 1573, 1599), (1980, 119_600_064_000_000_000, 1574, 1600)]
    source = f'#![allow(dead_code)]\n#[path = {json.dumps(str(native))}] mod native;\n'
    for year, _, _, _ in entries:
        source += f'''
#[no_mangle]
pub unsafe extern "C" fn from_{year}(seconds: u32, ticks: *mut i64) {{
    native::nt61_export_RtlSecondsSince{year}ToTime(seconds, ticks)
}}
#[no_mangle]
pub unsafe extern "C" fn to_{year}(ticks: *const i64, seconds: *mut u32) -> u8 {{
    native::nt61_export_RtlTimeToSecondsSince{year}(ticks, seconds)
}}
'''
    bridge.write_text(source)
    subprocess.run(['rustc', '--edition=2021', '--crate-type=cdylib', '-O', str(bridge), '-o', str(library)], check=True)
    project = ctypes.CDLL(str(library.resolve()))

    def invoke(symbol, first, second):
        sp = stack + 0x808
        emulator.mem_write(sp, struct.pack('<Q', stop))
        emulator.reg_write(UC_X86_REG_RSP, sp)
        emulator.reg_write(UC_X86_REG_RCX, first)
        emulator.reg_write(UC_X86_REG_RDX, second)
        emulator.emu_start(base + symbol.address, stop, count=1000)
        assert emulator.reg_read(UC_X86_REG_RSP) == sp + 8
        return emulator.reg_read(UC_X86_REG_RAX) & 0xff

    rng = random.Random(7601)
    tick_rate = 10_000_000
    max_seconds = (1 << 32) - 1
    counts = {}
    for year, epoch, from_ordinal, to_ordinal in entries:
        from_name, to_name = f'RtlSecondsSince{year}ToTime', f'RtlTimeToSecondsSince{year}'
        from_export, to_export = exports[from_name], exports[to_name]
        assert (from_export.ordinal, to_export.ordinal) == (from_ordinal, to_ordinal)
        assert from_export.forwarder is None and to_export.forwarder is None
        from_project, to_project = getattr(project, f'from_{year}'), getattr(project, f'to_{year}')
        from_project.argtypes = ctypes.c_uint32, ctypes.POINTER(ctypes.c_int64)
        from_project.restype = None
        to_project.argtypes = ctypes.POINTER(ctypes.c_int64), ctypes.POINTER(ctypes.c_uint32)
        to_project.restype = ctypes.c_uint8

        inputs = [0, 1, 59, 60, 86400, 1 << 31, max_seconds - 1, max_seconds]
        inputs.extend(rng.getrandbits(32) for _ in range(2048))
        for seconds in inputs:
            invoke(from_export, (0xFADE0123 << 32) | seconds, scratch)
            reference, = struct.unpack('<q', emulator.mem_read(scratch, 8))
            actual = ctypes.c_int64(-1)
            from_project(seconds, ctypes.byref(actual))
            assert actual.value == reference, (from_name, seconds, actual.value, reference)

        boundaries = [-(1 << 63), -tick_rate, -1, 0, (1 << 63) - 1]
        for center in [epoch, epoch + tick_rate, epoch + max_seconds * tick_rate, epoch + (max_seconds + 1) * tick_rate]:
            boundaries.extend(center + offset for offset in [-tick_rate, -1, 0, 1, tick_rate - 1])
        boundaries.extend(epoch + value * tick_rate + rng.randrange(tick_rate) for value in inputs)
        boundaries.extend(rng.randint(-(1 << 63), (1 << 63) - 1) for _ in range(2048))
        for ticks in boundaries:
            initial = 0xfeedface
            emulator.mem_write(scratch, struct.pack('<qI', ticks, initial))
            success = invoke(to_export, scratch, scratch + 8)
            reference, = struct.unpack('<I', emulator.mem_read(scratch + 8, 4))
            actual = ctypes.c_uint32(initial)
            result = to_project(ctypes.byref(ctypes.c_int64(ticks)), ctypes.byref(actual))
            assert (result, actual.value) == (success, reference), (to_name, ticks, result, actual.value, success, reference)

        for name, symbol, cases in [(from_name, from_export, inputs), (to_name, to_export, boundaries)]:
            counts[name] = {'ordinal': symbol.ordinal, 'rva': symbol.address, 'cases': len(cases)}

    result = {'reference_sha256': digest, 'exports': counts, 'cases': sum(item['cases'] for item in counts.values()), 'mismatches': 0}
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
