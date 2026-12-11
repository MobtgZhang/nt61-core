"""Replay Win7 x64 NtGdiMakeInfoDC and DC::bMakeInfoDC instructions.

DC handle locking, attribute restoration and default-region rebuild are hooked.
This is original-image instruction evidence, not a Windows runtime test or a
claim that other device backends or SaveDC/RestoreDC are equivalent.
"""
import argparse
import hashlib
import itertools
import json
import pathlib
import struct

import pefile
import unicorn
from unicorn.x86_const import *

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--output', required=True, type=pathlib.Path)
args = parser.parse_args()
if args.output.exists():
    parser.error(f'output already exists: {args.output}; select a new path')
source = pathlib.Path('build/win7-sp1-x64-audit/original/4/Windows/System32/win32k.sys')
source_hash = hashlib.sha256(source.read_bytes()).hexdigest()
if source_hash != '20ada396709e694b47976a269fe0c1c640192eed9e39ec288157aeffa8e9ad4b':
    parser.error('unexpected win32k.sys SHA256; offsets are image-specific')
pe = pefile.PE(str(source))
base = 0x400000
u = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
u.mem_map(base, (pe.OPTIONAL_HEADER.SizeOfImage + 4095) & ~4095)
u.mem_write(base, pe.get_memory_mapped_image())
for address, length in [(0x1000, 4096), (0x100000, 65536), (0x200000, 0x10000)]:
    u.mem_map(address, length)
DC = 0x200000
PDEV = 0x202000
SURFACE = 0x204000
SAVED = 0x206000
state = {}


def put(address, fmt, *values):
    u.mem_write(address, struct.pack('<' + fmt, *values))


def get(address, fmt):
    return struct.unpack('<' + fmt, u.mem_read(address, struct.calcsize('<' + fmt)))


def ret(value=0):
    sp = u.reg_read(UC_X86_REG_RSP)
    destination, = get(sp, 'Q')
    u.reg_write(UC_X86_REG_RAX, value)
    u.reg_write(UC_X86_REG_RSP, sp + 8)
    u.reg_write(UC_X86_REG_RIP, destination)


def hook(_u, address, _size, _data):
    rva = address - base
    if rva == 0xc5d20:
        state['locks'] += 1
        assert u.reg_read(UC_X86_REG_RDX) == 0x80000000
        put(u.reg_read(UC_X86_REG_RCX), 'Q', DC if state['valid'] else 0)
        ret()
    elif rva == 0xc5e50:
        state['restores'] += 1
        ret()
    elif rva == 0xc6d90:
        assert u.reg_read(UC_X86_REG_RCX) == DC
        state['regions'] += 1
        ret(state['region_result'])


u.hook_add(unicorn.UC_HOOK_CODE, hook)
records = []
for entry, valid, kind, flags, direction, attached, saved, old_size, alternate, region_result in itertools.product(
        (False, True), (False, True), (0, 1, 2, 3),
        (0, 1, 0x800, 0x801, 0x40000, 0x40800),
        (0, 1, 0xffffffff, 0x100000000, 0x100000001),
        (False, True), (False, True), ((800, 600), (1024, 768), (31, 37)),
        (False, True), (0, 1)):
    # Invalid locking exists only at the entry boundary.
    if not entry and not valid:
        continue
    u.mem_write(0x100000, bytes(65536))
    u.mem_write(0x200000, bytes(0x10000))
    put(DC + 0xc, 'I', 1)
    put(DC + 0x20, 'II', kind, flags)
    put(DC + 0x30, 'Q', PDEV)
    put(DC + 0x1f8, 'Q', SURFACE if attached else 0)
    put(DC + 0x200, 'ii', *old_size)
    put(DC + 0x9a8, 'Q', SAVED if saved else 0)
    put(PDEV + 0x38, 'I', 0x20000 if alternate else 0)
    put(PDEV + 0x6d0, 'ii', 800, 600)
    put(PDEV + 0x880, 'ii', 1024, 768)
    put(SURFACE + 0x38, 'ii', 17, 19)
    put(SAVED + 0x38, 'ii', 23, 29)
    state.update(valid=valid, locks=0, restores=0, regions=0, region_result=region_result)
    sp = 0x10fe08
    put(sp, 'Q', 0x1000)
    u.reg_write(UC_X86_REG_RSP, sp)
    u.reg_write(UC_X86_REG_RCX, 0x80000000 if entry else DC)
    u.reg_write(UC_X86_REG_RDX, direction)
    u.emu_start(base + (0x205630 if entry else 0x23a98c), 0x1000, count=10000)
    result = u.reg_read(UC_X86_REG_RAX) & 0xffffffff
    enabled = direction & 0xffffffff != 0
    success = (valid or not entry) and flags & 1 == 0 and (
        (enabled and flags & 0x800 == 0 and kind == 0)
        or (not enabled and flags & 0x800 != 0 and kind == 2))
    new_kind, new_flags = kind, flags
    new_surface = SURFACE if attached else 0
    new_saved = SAVED if saved else 0
    size = old_size
    if success:
        new_kind = 2 if enabled else 0
        new_flags = flags | 0x800 if enabled else flags & ~0x800
        if enabled:
            new_saved, new_surface = new_surface, 0
            size = (800, 600) if alternate else (1024, 768)
        else:
            new_surface, new_saved = new_saved, 0
            if new_surface:
                size = (23, 29)
    assert result == int(success)
    assert get(DC + 0x20, 'II') == (new_kind, new_flags)
    assert get(DC + 0x1f8, 'Q') == (new_surface,)
    assert get(DC + 0x9a8, 'Q') == (new_saved,)
    assert get(DC + 0x200, 'ii') == size
    assert state['regions'] == int(success and size != old_size)
    assert state['locks'] == int(entry)
    assert state['restores'] == int(entry and valid)
    assert get(DC + 0xc, 'I') == (0 if entry and valid else 1,)
    records.append(dict(entry=entry, valid=valid, kind=kind, flags=flags,
                        direction=direction, attached=attached, saved=saved,
                        old_size=old_size, alternate=alternate, region_result=region_result,
                        result=result, size=size, default_region_calls=state['regions']))

with args.output.open('x') as output:
    json.dump(dict(source_sha256=source_hash, engine='Unicorn ' + unicorn.__version__,
                   scope=__doc__, helper_rva='0x23a98c', entry_rva='0x205630',
                   cases=records), output, indent=2)
    output.write('\n')
print(len(records), 'original entry/helper instruction cases PASS')
