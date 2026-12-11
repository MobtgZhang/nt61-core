"""Replay original Win7 SP1 x64 MirrorWindowOrg and SetLayout instructions.

Only DC handle lock/unlock are hooked. This is original-image instruction
evidence, not Windows runtime, font shaping, or full RTL drawing evidence.
The binary fixture stores original input/output words for Rust comparison.
"""
import argparse
import hashlib
import itertools
import json
import pathlib
import random
import struct

import pefile
import unicorn
from unicorn.x86_const import *

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--output', required=True, type=pathlib.Path)
parser.add_argument('--fixture', required=True, type=pathlib.Path)
args = parser.parse_args()
for path in (args.output, args.fixture):
    if path.exists():
        parser.error(f'output already exists: {path}; select a new path')
source = pathlib.Path('build/win7-sp1-x64-audit/original/4/Windows/System32/win32k.sys')
source_hash = hashlib.sha256(source.read_bytes()).hexdigest()
if source_hash != '20ada396709e694b47976a269fe0c1c640192eed9e39ec288157aeffa8e9ad4b':
    parser.error('unexpected original image SHA256')
pe = pefile.PE(str(source))
base, dc, attr = 0x400000, 0x200000, 0x202000
u = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
u.mem_map(base, (pe.OPTIONAL_HEADER.SizeOfImage + 4095) & ~4095)
u.mem_write(base, pe.get_memory_mapped_image())
for address, size in ((0x1000, 4096), (0x100000, 65536), (dc, 0x4000)):
    u.mem_map(address, size)
state = {}


def put(address, fmt, *values):
    u.mem_write(address, struct.pack('<' + fmt, *values))


def get(address, fmt):
    return struct.unpack('<' + fmt, u.mem_read(address, struct.calcsize('<' + fmt)))


def ret():
    sp = u.reg_read(UC_X86_REG_RSP)
    destination, = get(sp, 'Q')
    u.reg_write(UC_X86_REG_RSP, sp + 8)
    u.reg_write(UC_X86_REG_RIP, destination)


def hook(_u, address, _size, _data):
    if address == base + 0xc5d20:
        state['locks'] += 1
        assert u.reg_read(UC_X86_REG_RDX) == 0x80000000
        put(u.reg_read(UC_X86_REG_RCX), 'Q', dc if state['valid'] else 0)
        ret()
    elif address == base + 0xc5e50:
        state['restores'] += 1
        ret()


u.hook_add(unicorn.UC_HOOK_CODE, hook)


def i32(value):
    return (value + 0x80000000) % 0x100000000 - 0x80000000


def effective(layout, left, right, logical, old, wx, vx):
    if layout & 1 == 0:
        return logical
    if vx == 0:
        return old
    product = i32(i32(right - left - 1) * wx)
    if product == -0x80000000 and vx == -1:
        raise OverflowError('original IDIV raises #DE')
    quotient = abs(product) // abs(vx)
    if (product < 0) != (vx < 0):
        quotient = -quotient
    return i32(logical - quotient)


records, fixture, faults = [], bytearray(), 0
# Words: service,valid,old_layout,new_layout,origin,left,right,logical,
# old_effective,window_x,viewport_x,viewport_origin,map_mode,text_align;
# followed by return,layout,effective,window_x,viewport_origin,map_mode,text_align.
samples = []
for service, valid, layout, new_layout, origin, wx, vx, boundary in itertools.product(
        (0, 1, 2), (False, True), (0, 1, 2, 3, 7, 8, 0x80000001),
        (0, 1, 2, 8, 0xffffffff), (-1, 13), (1, -3), (0, 1, -2),
        ((0, 8), (11, -5))):
    if service == 0 and (new_layout != 0 or origin != -1):
        continue
    if service == 2 and not valid:
        continue
    samples.append((service, valid, layout, new_layout, origin, *boundary,
                    -7, 29, wx, vx, -9, 1, 0))
rng = random.Random(0x61_7601)
for _ in range(1200):
    samples.append((rng.randrange(3), True, rng.getrandbits(32), rng.getrandbits(32),
                    rng.choice((-1, i32(rng.getrandbits(32)))),
                    *(i32(rng.getrandbits(32)) for _ in range(7)),
                    rng.choice((1, 8)), rng.choice((0, 2, 6, 0x10006))))
# Deliberately cover IDIV overflow separately; it must not be called equivalent
# to the kernel-safe Rust failure return.
samples.extend([(0, True, 1, 0, -1, 0, 2, 0, 17, -0x80000000, -1, 0, 8, 0),
                (1, True, 0, 1, -1, 0, 2, 0, 17, -0x80000000, -1, 0, 8, 0)])
for sample in samples:
    service, valid, layout, new_layout, origin, left, right, logical, old_effective, wx, vx, vpx, mode, align = sample
    u.mem_write(dc, bytes(0x4000))
    u.mem_write(0x100000, bytes(65536))
    put(dc + 0x50, 'Q', attr)
    put(dc + 0xc, 'I', 1)
    put(dc + 0xb0, 'I', 0x34)
    put(dc + 0x580, 'i', left)
    put(dc + 0x588, 'i', right)
    put(attr + 0x98, 'I', align)
    put(attr + 0x134, 'IIiii', mode, layout, logical, old_effective, 19)
    put(attr + 0x148, 'iiiiii', wx, 3, vpx, 5, vx, 7)
    put(attr + 0x160, 'I', 0x280)
    state.update(valid=valid, locks=0, restores=0)
    sp = 0x10fe08
    put(sp, 'Q', 0x1000)
    u.reg_write(UC_X86_REG_RSP, sp)
    u.reg_write(UC_X86_REG_RCX, dc if service == 2 else 0x80000000)
    # High argument words prove LONG/DWORD truncation in the native entry.
    u.reg_write(UC_X86_REG_RDX, (origin & 0xffffffff) | 0x1234567800000000)
    u.reg_write(UC_X86_REG_R8, new_layout | 0xabcdef0100000000)
    changed = service != 0 and valid and (layout ^ new_layout) & 7 != 0
    expected_layout, expected_wx, expected_vpx = layout, wx, vpx
    expected_mode, expected_align, expected_effective = mode, align, old_effective
    fault = False
    try:
        if valid:
            if service == 0:
                expected_effective = effective(layout, left, right, logical, old_effective, wx, vx)
            else:
                expected_layout = new_layout
                if changed:
                    expected_wx, expected_vpx = i32(-wx), i32(-vpx)
                    if new_layout & 1:
                        expected_mode = 8
                    expected_effective = (effective(new_layout, left, right, logical,
                        old_effective, expected_wx, vx) if origin == -1 else i32(origin - old_effective))
                    if align & 6 != 6:
                        expected_align ^= 2
    except OverflowError:
        fault = True
    try:
        u.emu_start(base + (0x1fa708 if service == 0 else 0x1fa6fc if service == 1 else 0x1db720),
                    0x1000, count=10000)
    except unicorn.UcError as error:
        assert fault and error.errno == unicorn.UC_ERR_EXCEPTION, (sample, error)
        faults += 1
        continue
    assert not fault, sample
    result = u.reg_read(UC_X86_REG_RAX) & 0xffffffff
    expected_result = int(valid) if service == 0 else layout if valid else 0xffffffff
    actual = (result, get(attr + 0x138, 'I')[0], get(attr + 0x140, 'i')[0],
              get(attr + 0x148, 'i')[0], get(attr + 0x150, 'i')[0],
              get(attr + 0x134, 'I')[0], get(attr + 0x98, 'I')[0])
    expected = (expected_result, expected_layout, expected_effective, expected_wx,
                expected_vpx, expected_mode, expected_align)
    assert actual == expected, (sample, actual, expected)
    assert get(attr + 0x160, 'I') == (0x280 | (0x4090 if changed else 0),)
    assert get(dc + 0xb0, 'I') == (0x34 ^ (4 if changed else 0),)
    assert get(attr + 0x144, 'i') == (19,)
    assert state['locks'] == int(service != 2)
    assert state['restores'] == int(service != 2 and valid)
    assert get(dc + 0xc, 'I') == (0 if service != 2 and valid else 1,)
    words = [int(v) & 0xffffffff for v in (*sample, *actual)]
    fixture += struct.pack('<21I', *words)
    records.append(dict(input=sample, output=actual))
with args.fixture.open('xb') as output:
    output.write(fixture)
with args.output.open('x') as output:
    json.dump(dict(source_sha256=source_hash, engine='Unicorn ' + unicorn.__version__,
                   scope=__doc__, mirror_entry_rva='0x1fa708', layout_entry_rva='0x1fa6fc',
                   layout_helper_rva='0x1db720', original_divide_faults=faults,
                   fixture_sha256=hashlib.sha256(fixture).hexdigest(), cases=records), output, indent=2)
    output.write('\n')
print(len(records), 'original entry/helper cases PASS;', faults, 'original IDIV faults confirmed')
