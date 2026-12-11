#!/usr/bin/env python3
"""Compare production string and bit-scan exports with NT 6.1 AMD64.

Only pure routines execute in Unicorn. A hook models the original string copy
routines' memcpy call. The original code controls the count and termination.
Requires pefile and unicorn; no original code enters project output images.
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
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RSP, UC_X86_REG_RIP, UC_X86_REG_EFLAGS


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', type=Path, default=Path('build/win7-sp1-x64-audit/original/4/Windows/System32/ntoskrnl.exe'))
    parser.add_argument('--output', type=Path, default=Path('build/win7-sp1-x64-audit/rtl-strings-differential.json'))
    args = parser.parse_args()
    if digest(args.reference) != '7fba129db114e8808a2ee5ae597f66176b7eb3c4077e0b5e9a3be3f74aa2e6a6':
        parser.error('reference differs from the audited NT 6.1.7601 sample')
    root = Path(__file__).resolve().parents[1]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    api = root / 'crates/ntoskrnl/src/native_exports.rs'
    bridge = args.output.parent / 'rtl-strings-bridge.rs'
    library = args.output.parent / 'librtl_strings_bridge.so'
    bridge.write_text(f'''#![allow(dead_code)]
#[path = {json.dumps(str(api))}] mod api;
#[no_mangle] pub unsafe extern "C" fn init(dst:*mut api::AnsiString,src:*const u8) {{api::nt61_export_RtlInitAnsiString(dst,src)}}
#[no_mangle] pub unsafe extern "C" fn copy(dst:*mut api::UnicodeString,src:*const api::UnicodeString) {{api::nt61_export_RtlCopyUnicodeString(dst,src)}}
#[no_mangle] pub unsafe extern "C" fn init_string(dst:*mut api::AnsiString,src:*const u8) {{api::nt61_export_RtlInitString(dst,src)}}
#[no_mangle] pub unsafe extern "C" fn copy_string(dst:*mut api::AnsiString,src:*const api::AnsiString) {{api::nt61_export_RtlCopyString(dst,src)}}
#[no_mangle] pub unsafe extern "C" fn append_ansi(dst:*mut api::AnsiString,src:*const api::AnsiString)->i32 {{api::nt61_export_RtlAppendStringToString(dst,src)}}
#[no_mangle] pub unsafe extern "C" fn append_counted(dst:*mut api::UnicodeString,src:*const api::UnicodeString)->i32 {{api::nt61_export_RtlAppendUnicodeStringToString(dst,src)}}
#[no_mangle] pub unsafe extern "C" fn append_z(dst:*mut api::UnicodeString,src:*const u16)->i32 {{api::nt61_export_RtlAppendUnicodeToString(dst,src)}}
#[no_mangle] pub extern "C" fn least(value:u64)->i8 {{api::nt61_export_RtlFindLeastSignificantBit(value)}}
#[no_mangle] pub extern "C" fn most(value:u64)->i8 {{api::nt61_export_RtlFindMostSignificantBit(value)}}
#[no_mangle] pub extern "C" fn count_bits(value:usize)->u32 {{api::nt61_export_RtlNumberOfSetBitsUlongPtr(value)}}
#[no_mangle] pub unsafe extern "C" fn validate(flags:u32,src:*const api::UnicodeString)->u32 {{api::nt61_export_RtlValidateUnicodeString(flags,src)}}
#[no_mangle] pub unsafe extern "C" fn to_integer(src:*const api::UnicodeString,base:u32,out:*mut u32)->u32 {{api::nt61_export_RtlUnicodeStringToInteger(src,base,out)}}
#[no_mangle] pub unsafe extern "C" fn ansi_to_integer(src:*const u8,base:u32,out:*mut u32)->u32 {{api::nt61_export_RtlCharToInteger(src,base,out)}}
#[no_mangle] pub unsafe extern "C" fn from_integer_ansi(value:u32,base:u32,len:i32,out:*mut u8)->u32 {{api::nt61_export_RtlIntegerToChar(value,base,len,out)}}
#[no_mangle] pub unsafe extern "C" fn from_integer_wide(value:u32,base:u32,len:i32,out:*mut u16)->u32 {{api::nt61_export_RtlIntegerToUnicode(value,base,len,out)}}
#[no_mangle] pub unsafe extern "C" fn from_integer_counted(value:u32,base:u32,out:*mut api::UnicodeString)->u32 {{api::nt61_export_RtlIntegerToUnicodeString(value,base,out)}}
#[no_mangle] pub unsafe extern "C" fn compare_ansi(a:*const api::AnsiString,b:*const api::AnsiString,fold:u8)->i32 {{api::nt61_export_RtlCompareString(a,b,fold)}}
#[no_mangle] pub unsafe extern "C" fn equal_ansi(a:*const api::AnsiString,b:*const api::AnsiString,fold:u8)->u8 {{api::nt61_export_RtlEqualString(a,b,fold)}}
#[no_mangle] pub unsafe extern "C" fn prefix_ansi(a:*const api::AnsiString,b:*const api::AnsiString,fold:u8)->u8 {{api::nt61_export_RtlPrefixString(a,b,fold)}}
''')
    subprocess.run(['rustc', '--edition=2021', '--crate-type=cdylib', '-O', str(bridge), '-o', str(library)], check=True)
    production = c.CDLL(str(library.resolve()))
    class String(c.Structure):
        _fields_ = [('length', c.c_uint16), ('maximum_length', c.c_uint16), ('buffer', c.c_void_p)]
    for function in [production.init, production.init_string]:
        function.argtypes = [c.POINTER(String), c.c_void_p]
        function.restype = None
    for function in [production.copy, production.copy_string]:
        function.argtypes = [c.POINTER(String), c.POINTER(String)]
        function.restype = None
    append_variants = [('RtlAppendStringToString', production.append_ansi),
                       ('RtlAppendUnicodeStringToString', production.append_counted),
                       ('RtlAppendUnicodeToString', production.append_z)]
    for name, function in append_variants:
        function.argtypes = [c.POINTER(String), c.c_void_p if name == 'RtlAppendUnicodeToString' else c.POINTER(String)]
        function.restype = c.c_uint32
    for function in [production.least, production.most]:
        function.argtypes = [c.c_uint64]
        function.restype = c.c_int8
    production.count_bits.argtypes = [c.c_size_t]
    production.count_bits.restype = c.c_uint32
    production.validate.argtypes = [c.c_uint32, c.POINTER(String)]
    production.validate.restype = c.c_uint32
    production.to_integer.argtypes = [c.POINTER(String), c.c_uint32, c.POINTER(c.c_uint32)]
    production.to_integer.restype = c.c_uint32
    production.ansi_to_integer.argtypes = [c.c_void_p, c.c_uint32, c.POINTER(c.c_uint32)]
    production.ansi_to_integer.restype = c.c_uint32
    for function in (production.from_integer_ansi, production.from_integer_wide):
        function.argtypes = [c.c_uint32, c.c_uint32, c.c_int32, c.c_void_p]
        function.restype = c.c_uint32
    production.from_integer_counted.argtypes = [c.c_uint32, c.c_uint32, c.POINTER(String)]
    production.from_integer_counted.restype = c.c_uint32
    ansi_comparisons = [('RtlCompareString', production.compare_ansi, c.c_int32),
                        ('RtlEqualString', production.equal_ansi, c.c_uint8),
                        ('RtlPrefixString', production.prefix_ansi, c.c_uint8)]
    for _, function, result_type in ansi_comparisons:
        function.argtypes = [c.POINTER(String), c.POINTER(String), c.c_uint8]
        function.restype = result_type
    pe = pefile.PE(str(args.reference))
    exports = {e.name.decode(): e for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    base, data, stack, stop = 0x1000000, 0x2000000, 0x3008008, 0x300f000
    image = pe.get_memory_mapped_image()
    emu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    emu.mem_map(base, (len(image) + 4095) & ~4095)
    emu.mem_write(base, image)
    emu.mem_map(data, 0x40000)
    emu.mem_map(0x3000000, 0x10000)
    # RtlIntegerToUnicodeString calls the original SBCS conversion, which
    # reads an initialized ANSI-to-Unicode table. Only ASCII digits are used.
    ansi_table = data + 0x20000
    emu.mem_write(ansi_table, struct.pack('<128H', *range(128)))
    emu.mem_write(base + 0x546042, b'\0')
    emu.mem_write(base + 0x546100, struct.pack('<Q', ansi_table))
    # The original CHAR upcase helper sends ASCII punctuation 0x7b..0x7f
    # through the NLS maps. Seed identity mappings for that exact range.
    case_table, reverse_table = ansi_table + 0x1000, ansi_table + 0x2000
    emu.mem_write(case_table, bytes(512))
    emu.mem_write(reverse_table, bytes(range(128)))
    for rva, address in ((0x546048, case_table), (0x5464e8, reverse_table)):
        emu.mem_write(base + rva, struct.pack('<Q', address))
    emu.mem_write(base + 0x546043, b'\0')
    def memcpy(machine, address, size, _):
        if address != base + 0x76ff0:
            return
        dst, src, count = (machine.reg_read(r) for r in [UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8])
        if count:
            machine.mem_write(dst, bytes(machine.mem_read(src, count)))
        rsp = machine.reg_read(UC_X86_REG_RSP)
        ret, = struct.unpack('<Q', machine.mem_read(rsp, 8))
        machine.reg_write(UC_X86_REG_RSP, rsp + 8)
        machine.reg_write(UC_X86_REG_RIP, ret)
    emu.hook_add(unicorn.UC_HOOK_CODE, memcpy, begin=base+0x76ff0, end=base+0x76ff0)
    def run(name, arg2=0, arg1=data, arg3=0, arg4=0):
        emu.mem_write(stack, struct.pack('<Q', stop))
        for register, value in [(UC_X86_REG_RCX, arg1), (UC_X86_REG_RDX, arg2), (UC_X86_REG_R8, arg3), (UC_X86_REG_R9, arg4), (UC_X86_REG_RSP, stack), (UC_X86_REG_EFLAGS, 2)]:
            emu.reg_write(register, value)
        emu.emu_start(base + exports[name].address, stop, count=3000000)
        if emu.reg_read(UC_X86_REG_RIP) != stop:
            raise RuntimeError('original did not return within instruction budget')
        return emu.reg_read(unicorn.x86_const.UC_X86_REG_RAX)
    rows, mismatches, examples = [], [], []
    for length in [None, 0, 1, 2, 127, 255, 0xfffd, 0xfffe, 0xffff, 0x10000, 0x10101]:
        source = b'\x81' * (length or 0) + b'\0'
        emu.mem_write(data, struct.pack('<HH4xQ', 99, 99, 0))
        emu.mem_write(data + 0x1000, source)
        backing = c.create_string_buffer(source)
        for name, function in [('RtlInitAnsiString', production.init), ('RtlInitString', production.init_string)]:
            run(name, 0 if length is None else data + 0x1000)
            original = struct.unpack('<HH4xQ', emu.mem_read(data, 16))
            output = String(99, 99, 0)
            function(c.byref(output), None if length is None else c.addressof(backing))
            actual = (output.length, output.maximum_length, 0 if output.buffer is None else data + 0x1000)
            row = dict(function=name, length=length, original=original, production=actual)
            rows.append(row)
            if original != actual: mismatches.append(row)
        assert bytes(emu.mem_read(data+0x1000,len(source))) == source
        assert backing.raw[:len(source)] == source
    boundaries = (0, 1, 2, 3, 8, 0xfffc, 0xfffd, 0xfffe, 0xffff)
    for flags in (0, 1, 0xffffffff):
        for length in boundaries:
            for maximum in boundaries:
                for address in (None, 0, data + 0x1000):
                    emu.mem_write(data, struct.pack('<HH4xQ', length, maximum, address or 0))
                    original = run('RtlValidateUnicodeString', data if address is not None else 0, flags) & 0xffffffff
                    header = String(length, maximum, address)
                    actual = production.validate(flags, None if address is None else c.byref(header))
                    row = dict(function='RtlValidateUnicodeString', flags=flags, length=length,
                               maximum=maximum, address=address, original=original, production=actual)
                    rows.append(row)
                    if original != actual: mismatches.append(row)
    texts = ['', ' ', '+', '-', '0', '0x', '0X2a', '0x2a', '0o77', '0O77', '0b101', '0B101',
             '\x00\t -0x2A!', '42\x0099', '4294967296', '-4294967297', 'Ａ１', '\u0664', '  10 ',
             'fFfFfFfFf', '+ 1', '\x00' * 8, '01234567']
    alphabet = '0123456789aAbBcCdDeEfFoOxX+- \x00\x1f\u0664'
    integer_rng = random.Random(0x617602)
    texts += [''.join(integer_rng.choices(alphabet, k=integer_rng.randrange(1, 40))) for _ in range(512)]
    for text in texts:
        encoded = text.encode('utf-16le')
        backing = c.create_string_buffer(encoded)
        emu.mem_write(data + 0x1000, encoded)
        for length in (len(encoded), len(encoded) + 1):
            emu.mem_write(data, struct.pack('<HH4xQ', length, length, data + 0x1000))
            header = String(length, length, c.addressof(backing))
            for radix in (0, 2, 3, 8, 10, 16, 0xffffffff):
                result = c.c_uint32(0xfeedface)
                emu.mem_write(data + 0x800, bytes(result))
                status = run('RtlUnicodeStringToInteger', radix, arg3=data + 0x800) & 0xffffffff
                original = (status, struct.unpack('<I', emu.mem_read(data + 0x800, 4))[0])
                status = production.to_integer(c.byref(header), radix, c.byref(result))
                actual = (status, result.value)
                row = dict(function='RtlUnicodeStringToInteger', text=text, length=length,
                           radix=radix, original=original, production=actual)
                rows.append(row)
                if original != actual: mismatches.append(row)
    radices = (0, 2, 3, 8, 10, 16, 0xffffffff)
    for text in texts + ['\x80\xff-42', '\x7f12', '\x80', '12\xff34']:
        encoded = text.encode('latin1', errors='replace').split(b'\0', 1)[0] + b'\0\0'
        backing = c.create_string_buffer(encoded)
        emu.mem_write(data + 0x1000, encoded)
        for radix in radices:
            result = c.c_uint32(0xfeedface)
            emu.mem_write(data + 0x800, bytes(result))
            status = run('RtlCharToInteger', radix, data + 0x1000, data + 0x800) & 0xffffffff
            original = (status, struct.unpack('<I', emu.mem_read(data + 0x800, 4))[0])
            status = production.ansi_to_integer(backing, radix, c.byref(result))
            actual = (status, result.value)
            row = dict(function='RtlCharToInteger', source=encoded.hex(), radix=radix,
                       original=original, production=actual)
            rows.append(row)
            if original != actual: mismatches.append(row)
        assert backing.raw[:len(encoded)] == bytes(emu.mem_read(data + 0x1000, len(encoded))) == encoded
    empty = c.create_string_buffer(b'\x0042\0')
    output = c.c_uint32(0xfeedface)
    emu.mem_write(data + 0x1000, empty.raw)
    status = run('RtlCharToInteger', 10, data + 0x1000, data + 0x800) & 0xffffffff
    original = (status, struct.unpack('<I', emu.mem_read(data + 0x800, 4))[0])
    status = production.ansi_to_integer(empty, 10, c.byref(output))
    assert original == (0, 42) and (status, output.value) == (0, 0)
    known_difference = dict(function='RtlCharToInteger', source=empty.raw.hex(), radix=10,
                            original=original, production=(status, output.value),
                            reason='An initial NUL ends the production read; original probes subsequent bytes.')
    format_cases = [(value, radix, capacity)
                    for value in (0, 1, 9, 10, 16, 42, 255, 0x80000000, 0xffffffff)
                    for radix in radices
                    for capacity in (-2**31, -64, -33, -32, -16, -3, -1, 0, 1, 2, 3, 15, 31, 32, 33, 64)]
    format_cases += [(integer_rng.getrandbits(32), integer_rng.choice(radices), integer_rng.randrange(-64, 65))
                     for _ in range(512)]
    initial = b'\xa5' * 132
    address = data + 0x1000
    for value, radix, capacity in format_cases:
        for name, function in [('RtlIntegerToChar', production.from_integer_ansi),
                               ('RtlIntegerToUnicode', production.from_integer_wide)]:
            backing = c.create_string_buffer(initial, len(initial))
            emu.mem_write(address, initial)
            status = run(name, radix, value, capacity & 0xffffffff, address + 2) & 0xffffffff
            original = (status, bytes(emu.mem_read(address, len(initial))).hex())
            status = function(value, radix, capacity, c.addressof(backing) + 2)
            actual = (status, backing.raw.hex())
            row = dict(function=name, value=value, radix=radix, capacity=capacity,
                       original=original, production=actual)
            rows.append(row)
            if original != actual: mismatches.append(row)
    for value, radix, capacity in format_cases:
        capacity = abs(capacity) % 128
        emu.mem_write(data, struct.pack('<HH4xQ', 0x9999, capacity, address + 2))
        emu.mem_write(address, initial)
        backing = c.create_string_buffer(initial, len(initial))
        header = String(0x9999, capacity, c.addressof(backing) + 2)
        status = run('RtlIntegerToUnicodeString', radix, value, data) & 0xffffffff
        original = (status, struct.unpack('<HH4xQ', emu.mem_read(data, 16)),
                    bytes(emu.mem_read(address, len(initial))).hex())
        status = production.from_integer_counted(value, radix, c.byref(header))
        actual = (status, (header.length, header.maximum_length,
                           address + 2 + header.buffer - (c.addressof(backing) + 2)), backing.raw.hex())
        row = dict(function='RtlIntegerToUnicodeString', value=value, radix=radix, capacity=capacity,
                   original=original, production=actual)
        rows.append(row)
        if original != actual: mismatches.append(row)
    rng = random.Random(0x617601)
    cases = [(length, maximum, False) for length in range(17) for maximum in range(19)]
    cases += [(0, maximum, True) for maximum in range(19)]
    cases += [(rng.randrange(65), rng.randrange(65), False) for _ in range(512)]
    for length, maximum, null_source in cases:
        source = bytes(range(1, 66)) + b'\0'
        initial = b'\xaa'*80
        emu.mem_write(data+0x100,struct.pack('<HH4xQ',length,66,data+0x1000))
        emu.mem_write(data+0x1000,source)
        src = c.create_string_buffer(source)
        src_header = String(length,66,c.addressof(src))
        for name, function in [('RtlCopyUnicodeString', production.copy), ('RtlCopyString', production.copy_string)]:
            emu.mem_write(data, struct.pack('<HH4xQ',77,maximum,data+0x2000))
            emu.mem_write(data+0x2000,initial)
            run(name,0 if null_source else data+0x100)
            original_header = struct.unpack('<HH4xQ',emu.mem_read(data,16))
            original_buffer = bytes(emu.mem_read(data+0x2000,80))
            dst = c.create_string_buffer(initial)
            dst_header = String(77,maximum,c.addressof(dst))
            function(c.byref(dst_header),None if null_source else c.byref(src_header))
            actual_header = (dst_header.length,dst_header.maximum_length,data+0x2000)
            row = dict(function=name,length=length,maximum=maximum,null_source=null_source,
                       original_header=original_header,production_header=actual_header,
                       original_buffer=original_buffer.hex(),production_buffer=dst.raw[:80].hex())
            rows.append(row)
            if original_header != actual_header or original_buffer != dst.raw[:80]: mismatches.append(row)
            if len(examples)<12 and (length%2 or null_source): examples.append(row)
        assert bytes(emu.mem_read(data+0x1000,len(source))) == source
        assert src.raw[:len(source)] == source
    source_address, destination_address = 0x4000000, 0x4030000
    emu.mem_map(source_address, 0x21000)
    emu.mem_map(destination_address, 0x11000)
    for name, function in append_variants:
        terminated = name == 'RtlAppendUnicodeToString'
        cases = [(length, maximum, count) for length in range(5)
                 for maximum in range(12) for count in range(8)]
        cases.extend((length, maximum, count) for length in (0, 1, 0xfffe, 0xffff)
                     for maximum in (0xfffe, 0xffff) for count in (0x7ffe, 0x7fff, 0xfffe, 0xffff))
        if terminated:
            cases.extend((length, maximum, None) for length, maximum in ((0, 0), (0, 4), (2, 4)))
        for length, maximum, count in cases:
            source = (b'\x46\x12' * (count or 0) + b'\0\0') if terminated else b'\x46' * (count or 0)
            if source:
                emu.mem_write(source_address, source)
            original_source = source_address if terminated else data + 0x100
            if not terminated:
                emu.mem_write(original_source, struct.pack('<HH4xQ', count, count, source_address))
            emu.mem_write(data, struct.pack('<HH4xQ', length, maximum, destination_address))
            initial = b'\xaa' * (max(length, maximum) + 4)
            emu.mem_write(destination_address, initial)
            status = run(name, 0 if count is None else original_source) & 0xffffffff
            original_header = struct.unpack('<HH4xQ', emu.mem_read(data, 16))
            original_buffer = bytes(emu.mem_read(destination_address, len(initial)))
            src = c.create_string_buffer(source)
            src_header = String(count or 0, count or 0, c.addressof(src))
            dst = c.create_string_buffer(initial)
            dst_header = String(length, maximum, c.addressof(dst))
            argument = (None if count is None else c.addressof(src)) if terminated else c.byref(src_header)
            actual_status = function(c.byref(dst_header), argument)
            actual_header = (dst_header.length, dst_header.maximum_length, destination_address)
            actual_buffer = dst.raw[:len(initial)]
            original = (status, original_header, hashlib.sha256(original_buffer).hexdigest())
            actual = (actual_status, actual_header, hashlib.sha256(actual_buffer).hexdigest())
            row = dict(function=name, length=length, maximum=maximum, count=count,
                       original=original, production=actual)
            rows.append(row)
            if original != actual:
                mismatches.append(row)

    values = [0, (1 << 64) - 1] + [1 << bit for bit in range(64)]
    values += [rng.getrandbits(64) for _ in range(4096)]
    for name, function in [('RtlFindLeastSignificantBit', production.least), ('RtlFindMostSignificantBit', production.most)]:
        for value in values:
            original = c.c_int8(run(name, arg1=value) & 0xff).value
            actual = function(value)
            row = dict(function=name, value=value, original=original, production=actual)
            rows.append(row)
            if original != actual: mismatches.append(row)
    name = 'RtlNumberOfSetBitsUlongPtr'
    for value in values:
        original = run(name, arg1=value)
        actual = production.count_bits(value)
        row = dict(function=name, value=value, original=original, production=actual)
        rows.append(row)
        if original != actual or actual != value.bit_count(): mismatches.append(row)

    def compare_counted(left, right, fold, operations):
        descriptors = []
        buffers = []
        for index, value in enumerate((left, right)):
            address = data + 0x1000 + index * 0x10000 if value else 0
            backing = c.create_string_buffer(value) if value else None
            descriptors.append(String(len(value), len(value), c.addressof(backing) if value else None))
            buffers.append(backing)
            if value:
                emu.mem_write(address, value)
            emu.mem_write(data + index * 16, struct.pack('<HH4xQ', len(value), len(value), address))
        for name, function, result_type in operations:
            original = result_type(run(name, data + 16, data, fold)).value
            actual = function(*(c.byref(header) for header in descriptors), fold)
            row = dict(function=name, left=left.hex(), right=right.hex(), ignore_case=fold,
                       original=original, production=actual)
            rows.append(row)
            if original != actual:
                mismatches.append(row)

    for first in range(256):
        for second in range(256):
            for fold in (0, 1):
                compare_counted(bytes([first]), bytes([second]), fold, ansi_comparisons[:1])
    samples = [(b'', b''), (b'A', b''), (b'', b'B'), (b'Ab\0X', b'aB\0Y'), (b'Ab\0', b'aB\0Y'),
               (b'A' * 0xffff, b'a' * 0xfffe + b'B'), (b'a' * 0xffff, b'a' * 0xfffe)]
    for _ in range(512):
        prefix = rng.randbytes(rng.randrange(65))
        samples.append((prefix, prefix.swapcase() + rng.randbytes(rng.randrange(5))))
    for left, right in samples:
        for fold in (0, 1, 0xff):
            compare_counted(left, right, fold, ansi_comparisons)
    result = dict(schema_version=1, reference=dict(path=str(args.reference),sha256=digest(args.reference)),
        production_sources=[dict(path=str(path.relative_to(root)),sha256=digest(path)) for path in
            (api, root / 'crates/libs/ntdll/src/ntdll/rtl_integer.rs')],
        emulator=dict(name='Unicorn',version=unicorn.__version__,isa='AMD64',instruction_budget_per_call=3000000,
            limitation='Original memcpy call is modeled by a hook; original SBCS conversion uses initialized ASCII tables.'),
        export_evidence={name:dict(ordinal=exports[name].ordinal,rva=exports[name].address) for name in sorted({row['function'] for row in rows})},
        total_cases=len(rows),mismatches=mismatches,known_difference=known_difference,examples=examples,
        result_sha256=hashlib.sha256(json.dumps(rows,sort_keys=True).encode()).hexdigest())
    args.output.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(cases=len(rows),mismatches=len(mismatches),output=str(args.output))))
    if mismatches: raise SystemExit(1)

if __name__ == '__main__':
    main()
