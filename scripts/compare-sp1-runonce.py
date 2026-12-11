#!/usr/bin/env python3
"""Execute fixed SP1 NTDLL run-once routines and Kernel32 wrappers.

No original machine code is saved or installed. The uncontended state machine,
flags, context alignment and callback ABI run as original x86/x64 instructions.
Blocking keyed-event waits, exceptions (including a successful callback with
misaligned context) and process initialization are outside this offline test. Callback code is generated here and checks all three args.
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

DATA, STACK, STOP, CALLBACK = 0x2000000, 0x3008000, 0x300f000, 0x3100000


def capture(arch, baseline):
    x64 = arch == 'x64'
    width, fmt = (8, '<Q') if x64 else (4, '<I')
    record = baseline['images'][arch]['ntdll.dll']
    path = FOUNDATION / record['path']
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != record['sha256']:
        raise ValueError('original NTDLL hash mismatch')
    pe = pefile.PE(data=raw)
    base, mapped = pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image()
    emu = u.Uc(u.UC_ARCH_X86, u.UC_MODE_64 if x64 else u.UC_MODE_32)
    emu.mem_map(base, (len(mapped) + 4095) & ~4095)
    emu.mem_write(base, mapped)
    for address, size in [(DATA, 0x4000), (0x3000000, 0x10000), (CALLBACK, 0x1000)]:
        emu.mem_map(address, size)
    exports = {e.name.decode(): base + e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    # Map the original Win32 wrappers too, binding their used NTDLL imports
    # directly to original instructions. Unexpected dependencies fail capture.
    kernel_record = baseline['images'][arch]['kernel32.dll']
    kernel_path = FOUNDATION / kernel_record['path']
    kernel_raw = kernel_path.read_bytes()
    if hashlib.sha256(kernel_raw).hexdigest() != kernel_record['sha256']:
        raise ValueError('original Kernel32 hash mismatch')
    kernel = pefile.PE(data=kernel_raw)
    kernel_base = kernel.OPTIONAL_HEADER.ImageBase
    kernel_image = kernel.get_memory_mapped_image()
    emu.mem_map(kernel_base, (len(kernel_image) + 4095) & ~4095)
    emu.mem_write(kernel_base, kernel_image)
    for imported in kernel.DIRECTORY_ENTRY_IMPORT:
        if imported.dll.lower() == b'ntdll.dll':
            for symbol in imported.imports:
                if symbol.name and symbol.name.decode() in exports:
                    emu.mem_write(symbol.address, struct.pack(fmt, exports[symbol.name.decode()]))
    exports.update({e.name.decode(): kernel_base + e.address
                    for e in kernel.DIRECTORY_ENTRY_EXPORT.symbols if e.name and not e.forwarder})
    if x64:
        teb = DATA + 0x1000
        emu.reg_write(x.UC_X86_REG_GS_BASE, teb)
        emu.mem_write(teb + 0x30, struct.pack(fmt, teb))
    else:
        emu.mem_map(0, 0x1000)
        teb = 0  # flat FS segment in the isolated offline emulator
    last_error = teb + (0x68 if x64 else 0x34)
    callback = {}

    def on_code(uc, address, size, _):
        if address != CALLBACK:
            return
        if x64:
            args = [uc.reg_read(r) for r in [x.UC_X86_REG_RCX, x.UC_X86_REG_RDX, x.UC_X86_REG_R8]]
        else:
            sp = uc.reg_read(x.UC_X86_REG_ESP)
            args = list(struct.unpack('<3I', uc.mem_read(sp + 4, 12)))
        if args != [DATA, DATA + 0x100, callback['output']]:
            raise AssertionError(('callback arguments', arch, args))
        callback['calls'] += 1
        if args[2]:
            uc.mem_write(args[2], struct.pack(fmt, callback['context']))

    emu.hook_add(u.UC_HOOK_CODE, on_code)

    def call(name, state, flags=0, context=0, output=True, callback_result=1):
        emu.mem_write(DATA, struct.pack(fmt, state))
        emu.mem_write(DATA + 0x200, b'\xa5' * 16)
        emu.mem_write(DATA + 0x300, b'\xa5' * 4)
        emu.mem_write(last_error, struct.pack('<I', 0x7654))
        pointer = DATA + 0x200 if output else 0
        callback.update(calls=0, output=pointer, context=context)
        if name.endswith('ExecuteOnce'):
            args = [DATA, CALLBACK, DATA + 0x100, pointer]
            code = b'\xb8' + struct.pack('<I', callback_result)
            code += b'\xc3' if x64 else b'\xc2\x0c\x00'
            emu.mem_write(CALLBACK, code)
            # Unicorn caches translated blocks across calls; each generated
            # callback must execute its current return value.
            emu.ctl_remove_cache(CALLBACK, CALLBACK + 0x1000)
        elif name == 'InitOnceBeginInitialize':
            args = [DATA, flags, DATA + 0x300, pointer]
        else:
            args = [DATA, flags, context if name.endswith('Complete') else pointer]
        if x64:
            emu.mem_write(STACK + 8, struct.pack(fmt, STOP) + bytes(64))
            for reg, value in zip([x.UC_X86_REG_RCX, x.UC_X86_REG_RDX, x.UC_X86_REG_R8, x.UC_X86_REG_R9], args):
                emu.reg_write(reg, value)
            emu.reg_write(x.UC_X86_REG_RSP, STACK + 8)
        else:
            emu.mem_write(STACK, struct.pack('<' + 'I' * (len(args) + 1), STOP, *args))
            emu.reg_write(x.UC_X86_REG_ESP, STACK)
        emu.reg_write(x.UC_X86_REG_EAX, 0)
        try:
            emu.emu_start(exports[name], STOP, count=10000)
        except u.UcError as error:
            pc = emu.reg_read(x.UC_X86_REG_RIP if x64 else x.UC_X86_REG_EIP)
            raise RuntimeError(f'{arch}/{name} state={state:#x} flags={flags:#x} context={context:#x} pc={pc:#x}: {error}') from error
        if emu.reg_read(x.UC_X86_REG_RIP if x64 else x.UC_X86_REG_EIP) != STOP:
            raise RuntimeError(f'{arch}/{name}: unexpected blocking/dependency')
        return dict(name=name, state=state, flags=flags, context=context, output=output,
                    callback_result=callback_result, callback_calls=callback['calls'],
                    result=emu.reg_read(x.UC_X86_REG_EAX),
                    final_state=struct.unpack(fmt, emu.mem_read(DATA, width))[0],
                    last_error=struct.unpack('<I', emu.mem_read(last_error, 4))[0],
                    pending=struct.unpack('<I', emu.mem_read(DATA + 0x300, 4))[0],
                    output_hex=bytes(emu.mem_read(DATA + 0x200, 16)).hex())

    cases = []
    for state in [0, 1, 2, 3, 0x1236]:
        for flags in [0, 1, 2, 3, 4, 8, 0xffffffff]:
            if state == 1 and flags == 0:  # real keyed-event blocking
                continue
            for output in [False, True]:
                cases.append(call('RtlRunOnceBeginInitialize', state, flags, output=output))
    for state in [0, 1, 2, 3, 0x1236]:
        for flags in [0, 1, 2, 3, 4, 6, 8, 0xffffffff]:
            for context in [0, 0x1234, 1, 2, 3]:
                cases.append(call('RtlRunOnceComplete', state, flags, context))
    for state in [0, 2, 0x1236]:
        for result in [0, 1, 0x100, 0xffffffff]:
            for output in [False, True]:
                # Misaligned successful callback contexts raise an exception;
                # capture normal returns only (Complete covers alignment).
                for context in [0, 0x1234]:
                    cases.append(call('RtlRunOnceExecuteOnce', state, context=context,
                                      output=output, callback_result=result))
    for case in list(cases):
        cases.append(call(case['name'].replace('RtlRunOnce', 'InitOnce'),
                          case['state'], case['flags'], case['context'],
                          case['output'], case['callback_result']))
    return dict(arch=arch, originals={
        'ntdll.dll': dict(path=str(path), sha256=record['sha256']),
        'kernel32.dll': dict(path=str(kernel_path), sha256=kernel_record['sha256'])}, cases=cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--fixture', type=Path, help='Optional pure-data TSV for production replay')
    args = parser.parse_args()
    baseline = json.loads((ROOT / 'reports/sp1-foundation-reference.json').read_text())
    captures = [capture(arch, baseline) for arch in ['x86', 'x64']]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(dict(scope=__doc__, script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), iso_sha256=baseline['iso']['sha256'], captures=captures), indent=2) + '\n')
    if args.fixture:
        lines = ['# Original SP1 results; metadata and scope: ' + str(args.output)]
        keys = ['name', 'state', 'flags', 'context', 'output', 'callback_result', 'callback_calls',
                'result', 'final_state', 'last_error', 'pending', 'output_hex']
        for cap in captures:
            for case in cap['cases']:
                lines.append('\t'.join([cap['arch']] + [str(int(case[k])) if isinstance(case[k], bool)
                                                    else str(case[k]) for k in keys]))
        args.fixture.parent.mkdir(parents=True, exist_ok=True)
        args.fixture.write_text('\n'.join(lines) + '\n')
    print(f"{sum(len(c['cases']) for c in captures)} original SP1 run-once cases captured")


if __name__ == '__main__':
    main()
