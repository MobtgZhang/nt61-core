#!/usr/bin/env python3
"""Compare NT61 CRC32 with the original SP1 AMD64 kernel export and zlib."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import random
import struct
import subprocess
import zlib

import pefile
import unicorn
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_RSP


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    reference = args.reference.read_bytes()
    digest = hashlib.sha256(reference).hexdigest()
    if digest != '7fba129db114e8808a2ee5ae597f66176b7eb3c4077e0b5e9a3be3f74aa2e6a6':
        parser.error('Reference must be the audited Windows 7 SP1 AMD64 kernel')

    image = pefile.PE(data=reference)
    export = next(symbol for symbol in image.DIRECTORY_ENTRY_EXPORT.symbols if symbol.name == b'RtlComputeCrc32')
    assert export.ordinal == 1351 and export.forwarder is None
    base = image.OPTIONAL_HEADER.ImageBase
    emulator = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    emulator.mem_map(base, image.OPTIONAL_HEADER.SizeOfImage)
    emulator.mem_write(base, image.get_memory_mapped_image())
    stack, buffer, stop = 0x100000, 0x200000, 0x300000
    emulator.mem_map(stack, 0x2000)
    emulator.mem_map(buffer, 0x3000)
    emulator.mem_map(stop, 0x1000)

    root = Path(__file__).resolve().parents[1]
    native = root / 'crates/ntoskrnl/src/native_exports.rs'
    args.output.parent.mkdir(parents=True, exist_ok=True)
    bridge = args.output.parent / 'rtl-crc32-bridge.rs'
    library = args.output.parent / 'librtl_crc32_bridge.so'
    bridge.write_text(f'''#![allow(dead_code)]
#[path = {json.dumps(str(native))}] mod native;
#[no_mangle]
pub unsafe extern "C" fn probe(seed: u32, buffer: *const u8, length: u32) -> u32 {{
    native::nt61_export_RtlComputeCrc32(seed, buffer, length)
}}
''')
    subprocess.run(['rustc', '--edition=2021', '--crate-type=cdylib', '-O', str(bridge), '-o', str(library)], check=True)
    project = ctypes.CDLL(str(library.resolve())).probe
    project.argtypes = (ctypes.c_uint32, ctypes.c_char_p, ctypes.c_uint32)
    project.restype = ctypes.c_uint32

    generator = random.Random(7601)
    cases = 0

    def compare(seed, data):
        nonlocal cases
        pointer = buffer + generator.randrange(64) if data else 0
        if data:
            emulator.mem_write(pointer, data)
        sp = stack + 0x1008
        emulator.mem_write(sp, struct.pack('<Q', stop))
        emulator.reg_write(UC_X86_REG_RSP, sp)
        emulator.reg_write(UC_X86_REG_RCX, seed | (0x89abcdef << 32))
        emulator.reg_write(UC_X86_REG_RDX, pointer)
        emulator.reg_write(UC_X86_REG_R8, len(data) | (0xdeadbeef << 32))
        emulator.emu_start(base + export.address, stop, count=150000)
        assert emulator.reg_read(UC_X86_REG_RSP) == sp + 8, 'Original did not return'
        original = emulator.reg_read(UC_X86_REG_RAX) & 0xffffffff
        actual = project(seed, data or None, len(data))
        assert original == actual == zlib.crc32(data, seed), (seed, len(data), original, actual)
        cases += 1
        return actual

    for byte in range(256):
        compare(0, bytes([byte]))
    for length in [0, 1, 3, 4, 255, 256, 257, 4095, 4096, 8192]:
        compare(generator.getrandbits(32), generator.randbytes(length))
    for _ in range(1024):
        data = generator.randbytes(generator.randrange(513))
        seed = generator.getrandbits(32)
        split = generator.randrange(len(data) + 1)
        assert compare(seed, data) == compare(compare(seed, data[:split]), data[split:])

    result = {'reference_sha256': digest, 'ordinal': export.ordinal, 'rva': export.address,
              'cases': cases, 'mismatches': 0}
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
