#!/usr/bin/env python3
"""Compare split-word PE relocations with the SP1 AMD64 and WOW64 NTDLL code."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import random
import struct
import subprocess
import tempfile

import pefile
import unicorn
from unicorn import x86_const as x86


REFERENCES = {
    'System32': (0x8664, 0xab110, '91e3d98ad3119e8addf8d2aa1dd6795162842fff7101e4c70c5137e847b4ff50'),
    'SysWOW64': (0x14c, 0xae9cf, 'ea1e16247c848c8c171c4cd1fa17bc5a018a1fcb0c0dac25009066b6667b8eef'),
}
NAMES = {1: 'HIGH', 2: 'LOW', 4: 'HIGHADJ'}
STOP, STACK, RECORDS, TARGET = 0x100000, 0x101808, 0x102000, 0x103000


def load_project(directory):
    root = Path(__file__).resolve().parents[1]
    module = root / 'crates/arch/src/arch/common/btl/pe/reloc.rs'
    source = directory / 'bridge.rs'
    library = directory / 'librelocation_bridge.so'
    source.write_text(f'''#![allow(dead_code)]
#[path = {json.dumps(str(module))}]
mod reloc;
#[no_mangle]
pub extern "C" fn relocate(kind: u8, original: u16, addend: i16, delta: u64) -> u16 {{
    let reloc = match kind {{
        1 => reloc::Relocation::High,
        2 => reloc::Relocation::Low,
        4 => reloc::Relocation::HighAdj(addend),
        _ => unreachable!(),
    }};
    reloc.value(u64::from(original), delta) as u16
}}
''')
    subprocess.run(['rustc', '--edition=2021', '--crate-type=cdylib', '-O', str(source), '-o', str(library)], check=True)
    project = ctypes.CDLL(str(library)).relocate
    project.argtypes = ctypes.c_uint8, ctypes.c_uint16, ctypes.c_int16, ctypes.c_uint64
    project.restype = ctypes.c_uint16
    return project


def compare(path, reference, project):
    machine, rva, expected_digest = reference
    binary = path.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    if digest != expected_digest:
        raise ValueError(f'SP1 reference digest mismatch for {path}')
    with pefile.PE(data=binary) as image:
        export = next(symbol for symbol in image.DIRECTORY_ENTRY_EXPORT.symbols
                      if symbol.name == b'LdrProcessRelocationBlock')
        assert (image.FILE_HEADER.Machine, export.address, export.forwarder) == (machine, rva, None)
        base = image.OPTIONAL_HEADER.ImageBase
        is_x64 = machine == 0x8664
        emulator = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64 if is_x64 else unicorn.UC_MODE_32)
        emulator.mem_map(base, image.OPTIONAL_HEADER.SizeOfImage)
        emulator.mem_write(base, image.get_memory_mapped_image())
        ordinal = export.ordinal
    emulator.mem_map(STOP, 0x4000)

    rng = random.Random(7601)
    counts = {}
    for kind, name in NAMES.items():
        cases = [(value, addend, delta)
                 for value in (0, 1, 0x7fff, 0x8000, 0xfffe, 0xffff)
                 for addend in (-32768, -1, 0, 1, 32767)
                 for delta in (-0x1_0000_0001, -0x18001, -0x10000, -1, 0, 1, 0xffff, 0x10000, 0x1_0000_8001)]
        cases.extend((rng.getrandbits(16), rng.randrange(-32768, 32768), rng.getrandbits(64))
                     for _ in range(2048))
        for original, addend, delta in cases:
            offset = 0x123
            record = struct.pack('<H', (kind << 12) | offset)
            if kind == 4:
                record += struct.pack('<h', addend)
            emulator.mem_write(RECORDS, record)
            emulator.mem_write(TARGET + offset, struct.pack('<HH', original, 0xcafe))
            arguments = (TARGET, len(record) // 2, RECORDS, delta)
            if is_x64:
                for register, value in zip((x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX,
                                            x86.UC_X86_REG_R8, x86.UC_X86_REG_R9), arguments):
                    emulator.reg_write(register, value & 0xffff_ffff_ffff_ffff)
                emulator.mem_write(STACK, struct.pack('<Q', STOP))
                emulator.reg_write(x86.UC_X86_REG_RSP, STACK)
            else:
                emulator.mem_write(STACK, struct.pack('<5I', STOP, *(value & 0xffff_ffff for value in arguments)))
                emulator.reg_write(x86.UC_X86_REG_ESP, STACK)
            emulator.emu_start(base + rva, STOP, count=500)
            sp, result = ((x86.UC_X86_REG_RSP, x86.UC_X86_REG_RAX) if is_x64
                          else (x86.UC_X86_REG_ESP, x86.UC_X86_REG_EAX))
            assert emulator.reg_read(sp) == STACK + (8 if is_x64 else 20)
            assert emulator.reg_read(result) == RECORDS + len(record)
            expected, neighbor = struct.unpack('<HH', emulator.mem_read(TARGET + offset, 4))
            assert neighbor == 0xcafe
            actual = project(kind, original, addend, delta)
            assert actual == expected, (path, name, original, addend, delta, actual, expected)
        counts[name] = len(cases)
    return {'sha256': digest, 'ordinal': ordinal, 'rva': rva, 'cases': counts}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--windows-dir', type=Path, required=True,
                        help='extracted reference directory containing System32 and SysWOW64')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='nt61-pe-reloc-') as directory:
        project = load_project(Path(directory))
        results = {name: compare(args.windows_dir / name / 'ntdll.dll', identity, project)
                   for name, identity in REFERENCES.items()}
    report = {'references': results, 'cases': sum(sum(entry['cases'].values()) for entry in results.values()),
              'mismatches': 0}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))


if __name__ == '__main__':
    main()
