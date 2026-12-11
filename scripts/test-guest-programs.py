#!/usr/bin/env python3
"""Run real NT 6.1 x86/x64 PE files from a disposable NTFS disk.

Fixtures are generated only into the test disk. No test EXE/DLL enters the
production image. --win32-runtime imports the production runtime DLLs and
checks their file/console ABI; the default fixtures call NT services directly.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import tempfile
import time
from types import SimpleNamespace
ROOT = pathlib.Path(__file__).resolve().parents[1]
BUILD_TOOL = ROOT / (os.environ.get('CARGO_TARGET_DIR') or os.environ.get('CARGO_BUILD_TARGET_DIR')
                     or 'target') / 'debug/build-tool'
MESSAGE = b'guest-file-bytes'
WIN32_APIS = ('CreateFileW', 'ReadFile', 'GetStdHandle', 'WriteFile', 'CloseHandle', 'ExitProcess',
              'GetFileSizeEx', 'SetFilePointerEx', 'LoadLibraryA', 'FreeLibrary')
UI_LANGUAGE_API = 'GetUserDefaultUILanguage'
PRIORITY_APIS = ('SetPriorityClass', 'GetPriorityClass', 'SetThreadPriorityBoost', 'GetThreadPriorityBoost')
APC_APIS = ('GetCurrentThreadId', 'OpenThread', 'QueueUserAPC', 'SleepEx',
            'GetCurrentProcessId', 'GetProcessIdOfThread')
GDI_APIS = ('CreateCompatibleDC', 'GetTextMetricsW', 'SetBkMode', 'DeleteDC', 'LPtoDP',
            'SetMapMode', 'SetWindowExtEx', 'SetViewportExtEx', 'GetTextExtentPoint32W')
I386_ATOMIC_APIS = ('InterlockedExchange', 'InterlockedCompareExchange', 'InterlockedExchangeAdd',
                   'InterlockedIncrement', 'InterlockedDecrement')
RTL_INTEGER_APIS = ('RtlCharToInteger', 'RtlIntegerToChar')
RTL_EPOCH_APIS = ('RtlSecondsSince1970ToTime', 'RtlTimeToSecondsSince1970',
                  'RtlSecondsSince1980ToTime', 'RtlTimeToSecondsSince1980')
DLL_REASON_OFFSET = 0x720
DLL_TLS_VALUE_OFFSET = 0x750
CHILD_CASES = (('CreateProcessA', 'ansi', 53, 0x500, 'cp1252'),
               ('CreateProcessW', 'wide', 61, 0x540, 'utf-16le'))
FILE_FIXTURE_ERROR = 0xe1000000

SCHED_SWITCH_TRACE = re.compile(
    rb'\[SCHED-SWITCH\] n=0x[0-9A-F]{16} cur=0x[0-9A-F]{16} '
    rb'next=0x[0-9A-F]{16} nrsp=0x[0-9A-F]{16}\r?\n', re.IGNORECASE
)


def guest_exited(serial, name, code):
    prefix = f'[PE] Guest exited C:\\tests\\{name}.exe:'.encode()
    status = f' {code}'.encode()
    records = SCHED_SWITCH_TRACE.sub(b'', serial)
    return re.search(rb'(?m)^' + re.escape(prefix + status) + rb'(?: \[run=[0-9]+\])?\r?\n', records) is not None


def guest_run_context(serial, name, code):
    path = re.escape(f'C:\\tests\\{name}.exe'.encode())
    records = SCHED_SWITCH_TRACE.sub(b'', serial)
    exits = re.findall(rb'(?m)^\[PE\] Guest exited ' + path + f': {code}'.encode() +
                       rb' \[run=([0-9]+)\]\r?\n', records)
    if len(exits) != 1:
        return None
    contexts = re.findall(rb'(?m)^\[PE\] Context ' + path +
                          rb': pe_machine=([0-9A-Fa-f]{4}) guest_abi=(\w+) host_arch=(\w+)'
                          rb' backend=(\w+) pid=([0-9]+) tid=([0-9]+) \[run=' +
                          exits[0] + rb'\]\r?\n', records)
    if len(contexts) != 1:
        return None
    machine, abi, host, backend, pid, tid = contexts[0]
    return {'pe_machine': machine.decode().upper(), 'guest_abi': abi.decode(),
            'host_arch': host.decode(), 'backend': backend.decode(), 'pid': int(pid),
            'tid': int(tid), 'run_id': int(exits[0])}


def file_fixture_error(serial, name):
    prefix = f'[PE] Guest exited C:\\tests\\{name}.exe: '.encode()
    records = SCHED_SWITCH_TRACE.sub(b'', serial)
    match = re.search(rb'(?m)^' + re.escape(prefix) + rb'([0-9]+)(?: \[run=[0-9]+\])?\r?\n', records)
    if match is None:
        return None
    code = int(match[1])
    if code & 0xff000000 != FILE_FIXTURE_ERROR:
        return None
    return {'exit_code': code, 'win32_step': (code >> 16) & 0xff, 'last_error': code & 0xffff}


def guest_translation(serial, name):
    prefix = f'[PE] Translation C:\\tests\\{name}.exe:'.encode()
    records = SCHED_SWITCH_TRACE.sub(b'', serial)
    matches = re.findall(rb'^' + re.escape(prefix) +
                         rb' native=([1-9][0-9]*) interpreted=([1-9][0-9]*)(?: \[run=[0-9]+\])?\r?\n',
                         records, re.MULTILINE | re.IGNORECASE)
    if len(matches) != 1:
        return None
    native, interpreted = map(int, matches[0])
    return {'native': native, 'interpreted': interpreted}


def confirm_standard_user_login(accounts, serial_path, previous_logons, qmp, out, records):
    accounts.wait_for_marker(serial_path, accounts.AUTHENTICATED, previous_logons)
    accounts.wait_for_desktop(qmp, out, records)
    accounts.record_check(out, records, 'alice-authenticated-before-pe-probes', True)


def fixture(x64, dll_init=False, *, child_exit=None):
    base = 0x140000000 if x64 else 0x400000
    va = lambda offset: base + 0x1000 + offset
    width = 8 if x64 else 4
    data = bytearray(0x1000)
    oa, us, name, handle, ios, buffer = map(va, (0x400, 0x440, 0x480, 0x500, 0x520, 0x600))
    def put(offset, value, size=4): data[offset:offset+size] = value.to_bytes(size, 'little')
    path = '\\??\\C:\\tests\\btl-data.txt'.encode('utf-16le')
    put(0x400, 48 if x64 else 24)
    put(0x400 + (16 if x64 else 8), us, width)
    put(0x440, len(path), 2); put(0x442, len(path), 2)
    put(0x440 + width, name, width); data[0x480:0x480+len(path)] = path
    code = bytearray(b'\x48\x83\xec\x78' if x64 else b'')
    def imm(reg, value):
        if x64:
            prefix, opcode = {0:(0x48,0xb8), 2:(0x48,0xba), 8:(0x49,0xb8), 9:(0x49,0xb9), 10:(0x49,0xba)}[reg]
            code.extend(bytes([prefix,opcode]) + struct.pack('<Q', value & 0xffffffffffffffff))
        else: code.extend(bytes([0xb8+reg]) + struct.pack('<I',value & 0xffffffff))
    def syscall(number,args,load_handle=False):
        if x64:
            for i,arg in enumerate(args):
                if i<4: imm([10,2,8,9][i],arg)
                else:
                    imm(0,arg); code.extend(b'\x48\x89\x44\x24' + bytes([0x28+(i-4)*8]))
            if load_handle: imm(0,handle); code.extend(b'\x4c\x8b\x10') # mov r10,[rax]
            imm(0,number); code.extend(b'\x0f\x05')
        else:
            for i in reversed(range(len(args))):
                if i==0 and load_handle:
                    imm(0,handle); code.extend(b'\x8b\x00\x50')
                else: code.extend(b'\x68'+struct.pack('<I',args[i]&0xffffffff))
            code.extend(b'\x89\xe2');imm(0,number);code.extend(b'\x0f\x34')
            code.extend(b'\x83\xc4'+bytes([len(args)*4]))
    if child_exit is None:
        syscall(0x52 if x64 else 0x42,[handle,0x80100000,oa,ios,0,0,7,1,0x20,0,0])
        syscall(3 if x64 else 0x111,[0,0,0,0,ios,buffer,len(MESSAGE),0,0],True)
        syscall(5 if x64 else 0x18c,[0x14,0,0,0,ios,buffer,len(MESSAGE),0,0])
        syscall(0xc if x64 else 0x32,[0],True)
    syscall(0x29 if x64 else 0x172,[-1,37 if child_exit is None else child_exit])
    assert len(code)<0x400
    if dll_init:
        call = (b'\xff\x15' + struct.pack('<i', 0x1880 - 0x1006)) if x64 else (b'\xff\x15' + struct.pack('<I', base + 0x1880))
        # File output is reached only when callback + DllMain made TLS == 42.
        code = call + b'\x83\xf8\x2a\x74\x02\x0f\x0b' + code
        for offset, value in [(0x800, 0x1860), (0x80c, 0x1840), (0x810, 0x1880)]: put(offset, value)
        library = ('btl64.dll' if x64 else 'btl32.dll').encode() + b'\0'
        data[0x840:0x840+len(library)] = library
        put(0x860, 0x18a0, width)
        data[0x8a2:0x8a8] = b'Entry\0'
    data[:len(code)] = code
    headers=bytearray(0x200);headers[:2]=b'MZ';struct.pack_into('<I',headers,0x3c,0x80);headers[0x80:0x84]=b'PE\0\0'
    def h(offset,value,size=4):headers[offset:offset+size]=value.to_bytes(size,'little')
    h(0x84,0x8664 if x64 else 0x14c,2);h(0x86,1,2);h(0x94,240 if x64 else 224,2);h(0x96,2,2)
    o=0x98;h(o,0x20b if x64 else 0x10b,2);h(o+16,0x1000);h(o+(24 if x64 else 28),base,width)
    h(o+32,0x1000);h(o+36,0x200);h(o+56,0x2000);h(o+60,0x200);h(o+68,3,2);h(o+(108 if x64 else 92),16)
    if dll_init: h(o+(112 if x64 else 96)+8,0x1800);h(o+(112 if x64 else 96)+12,40)
    s=o+(240 if x64 else 224);headers[s:s+5]=b'.text';h(s+8,len(data));h(s+12,0x1000);h(s+16,len(data));h(s+20,0x200);h(s+36,0xe0000020)
    return bytes(headers+data)

def dll_fixture(x64, dynamic=False, check_pe_relocations=False, check_dynamic_tls=False):
    """Guest code only: TLS starts at 40, callback and DllMain increment it."""
    image = bytearray(fixture(x64))
    executable_base = 0x140000000 if x64 else 0x400000
    base = executable_base if check_pe_relocations else (0x180000000 if x64 else 0x600000)
    width = 8 if x64 else 4
    def put(offset, value, size=4): image[offset:offset+size] = value.to_bytes(size, 'little')
    put(0x96, 0x2002, 2)
    put(0x98+(24 if x64 else 28), base, width)
    put(0x98+16, 0x1040)
    image[0x200:] = bytes(len(image)-0x200)
    locate = bytes.fromhex('31c0 65 488b4058 488b00' if x64 else '31c0 64 8b402c 8b00')
    ret = b'\xc3' if x64 else b'\xc2\x0c\x00'
    for offset, code in [(0x200, locate+b'\x8b\x00\xc3'),
                         (0x240, locate+b'\x83\x00\x01\xb8\x01\x00\x00\x00'+ret),
                         (0x280, locate+b'\x83\x00\x01'+ret)]:
        image[offset:offset+len(code)] = code
    directory = 0x98+(112 if x64 else 96)
    put(directory, 0x1100); put(directory+4, 0xc0)
    for offset,value in [(0x310,1),(0x314,1),(0x318,1),(0x31c,0x1140),
                         (0x320,0x1144),(0x324,0x1148),(0x340,0x1000),(0x344,0x1160)]: put(offset,value)
    image[0x360:0x366] = b'Entry\0'
    if dynamic:
        caller = executable_base + 0x1000 + DLL_REASON_OFFSET
        code = (b'\x48\xb8' + struct.pack('<Q', caller) if x64 else
                b'\x8b\x54\x24\x08\xb8' + struct.pack('<I', caller))
        code += b'\x89\x10\xb8\x01\x00\x00\x00' + ret
        if check_dynamic_tls:
            destination = executable_base + 0x1000 + DLL_TLS_VALUE_OFFSET
            code = locate + b'\x8b\x00\xa3' + destination.to_bytes(width, 'little') + code
            callback = locate + b'\x83\x00\x01' + ret
            image[0x2c0:0x2c0 + len(callback)] = callback
        if check_pe_relocations:
            failure = b'\x31\xc0' + ret
            check = b'\x89\xc8' if x64 else b'\x8b\x4c\x24\x04\x89\xc8'
            check += b'\xc1\xe8\x10'
            for rva in (0x1480, 0x1484):
                check += b'\x66\x39\x81' + struct.pack('<I', rva)
                check += b'\x74' + bytes([len(failure)]) + failure
            check += b'\x66\x81\xb9' + struct.pack('<IH', 0x1482, 0x4321)
            check += b'\x74' + bytes([len(failure)]) + failure
            code = check + code
            struct.pack_into('<HHH', image, 0x680, (base >> 16) & 0xffff, 0x4321, (base >> 16) & 0xffff)
            entries = [0x1480, 0x2482, 0x4484, 0x89ab]
            if check_dynamic_tls:
                kind = (10 if x64 else 3) << 12
                entries += [kind | (0x400 + i * width) for i in range(4)] + [kind | 0x440, 0]
            block_size = 8 + 2 * len(entries)
            struct.pack_into('<II', image, directory + 5 * 8, 0x1500, block_size)
            struct.pack_into(f'<II{len(entries)}H', image, 0x700, 0x1000, block_size, *entries)
        assert 0x240 + len(code) <= 0x2c0
        image[0x240:0x240+len(code)] = code
        if not check_dynamic_tls:
            return bytes(image)
    put(directory+9*8, 0x1400); put(directory+9*8+4, width*4+8)
    template = 0x14a0 if check_dynamic_tls else 0x1480
    callback = 0x10c0 if check_dynamic_tls else 0x1080
    for i,rva in enumerate([template, template + 4, 0x1490, 0x1440]): put(0x600+i*width,base+rva,width)
    put(0x600+4*width,8);put(0x600+4*width+4,0x00e00000)
    put(0x640,base+callback,width);put(template - 0xe00,40);put(0x690,0xdeadbeef)
    return bytes(image)

def win32_fixture(x64, check_ui_language=False, check_rtl_epoch=False,
                  check_dynamic_tls=False, check_process_priority=False, check_user_apc=False,
                  check_gdi_metrics=False):
    """Import production runtime gateways, validate results, then exit with 37."""
    image = bytearray(fixture(x64))
    image[0x200:] = bytes(len(image) - 0x200)
    base = 0x140000000 if x64 else 0x400000
    width = 8 if x64 else 4
    va = lambda offset: base + 0x1000 + offset
    data = bytearray(0x1000)
    def put(offset, value, size=4):
        data[offset:offset+size] = value.to_bytes(size, 'little')
    path = 'C:\\tests\\btl-data.txt'.encode('utf-16le') + b'\0\0'
    data[0x780:0x780+len(path)] = path
    dll_path = b'C:\\tests\\' + (b'btl64.dll\0' if x64 else b'btl32.dll\0')
    data[0x7c0:0x7c0+len(dll_path)] = dll_path
    put(DLL_REASON_OFFSET, 0xffffffff)
    handle, count, buffer, stdout = map(va, (0xd00, 0xd10, 0xd80, 0xd20))
    names = WIN32_APIS + ((UI_LANGUAGE_API,) if check_ui_language else ())
    if check_process_priority:
        names += PRIORITY_APIS
    if check_user_apc:
        names += APC_APIS
    native_names = RTL_INTEGER_APIS + (RTL_EPOCH_APIS if check_rtl_epoch else ())
    kernel_imports = names if x64 else names + I386_ATOMIC_APIS
    slots = {name: 0x1c00 + index * width for index, name in enumerate(kernel_imports)}
    slots.update({name: 0x1ac0 + index * width for index, name in enumerate(native_names)})
    if check_gdi_metrics:
        slots.update({name: 0x1cc0 + index * width for index, name in enumerate(GDI_APIS)})
    code_rva = 0x2000 if check_gdi_metrics else 0x1000
    code = bytearray(b'\x48\x83\xec\x58' if x64 else b'')
    def imm(reg, value):
        if x64:
            prefix, opcode = {0:(0x48,0xb8), 1:(0x48,0xb9), 2:(0x48,0xba), 8:(0x49,0xb8), 9:(0x49,0xb9)}[reg]
            code.extend(bytes([prefix, opcode]) + struct.pack('<Q', value & 0xffffffffffffffff))
        else:
            code.extend(bytes([0xb8+reg]) + struct.pack('<I', value & 0xffffffff))
    def call(name, args, indirect_first=None, indirect_arguments=None):
        indirect_arguments = indirect_arguments or {}
        for index in (range(len(args)) if x64 else reversed(range(len(args)))):
            arg = args[index]
            indirect = indirect_first if index == 0 and indirect_first else indirect_arguments.get(index)
            if x64:
                reg = [1, 2, 8, 9][index] if index < 4 else 0
                imm(reg, indirect if indirect else arg)
                if indirect:
                    code.extend({0: b'\x48\x8b\x09', 1: b'\x48\x8b\x12', 2: b'\x4d\x8b\x00'}[index])
                if index >= 4:
                    code.extend(b'\x48\x89\x44\x24' + bytes([0x20+(index-4)*8]))
            elif indirect:
                imm(0, indirect); code.extend(b'\x8b\x00\x50')
            else:
                code.extend(b'\x68' + struct.pack('<I', arg & 0xffffffff))
        slot = slots[name]
        operand = slot - (code_rva+len(code)+6) if x64 else base+slot
        code.extend(b'\xff\x15' + struct.pack('<i' if x64 else '<I', operand))
    def require_true(pointer=False):
        code.extend((b'\x48' if pointer and x64 else b'') + b'\x85\xc0\x75\x02\x0f\x0b')
    def require_equal():
        code.extend(b'\x74\x02\x0f\x0b')
    def save(address):
        imm(2, address); code.extend(b'\x48\x89\x02' if x64 else b'\x89\x02')
    def require_count():
        imm(0, count); code.extend(b'\x8b\x00\x83\xf8' + bytes([len(MESSAGE)]) + b'\x74\x02\x0f\x0b')
    imm(0, 0x01000000)
    code.extend(bytes.fromhex('0f c8 83 f8 01'))  # bswap eax; cmp eax,1
    require_equal()
    imm(2, 1)
    imm(1, 4)
    code.extend(bytes.fromhex('0f b1 ca'))  # cmpxchg edx,ecx
    require_equal()
    code.extend(bytes.fromhex('0f c1 d0 83 f8 05'))  # xadd eax,edx; cmp eax,5
    require_equal()
    code.extend(bytes.fromhex('83 fa 01'))  # cmp edx,1
    require_equal()
    put(0x700, 0x88997788667755664455334422331122, 16)
    imm(0, va(0x700))
    code.extend(bytes.fromhex('66 0f 6f 00 f2 0f 70 c8 1b f3 0f 70 c9 1b 66 0f 7f 08'))
    code.extend(bytes.fromhex('81 38 55 44 44 33'))
    require_equal()
    code.extend(bytes.fromhex('81 78 08 99 88 88 77'))
    require_equal()
    code.extend(bytes.fromhex('f0 83 48 0c 80 83 78 0c f7'))
    require_equal()
    code.extend(bytes.fromhex('f0 81 60 0c bf fe ff ff 81 78 0c b7 fe ff ff'))
    require_equal()
    code.extend(bytes.fromhex('f0 80 70 0c b7 80 78 0c 00'))
    require_equal()
    code.extend(bytes.fromhex('66 0f 73 d9 08 66 0f 73 f9 04 66 0f 7f 08'))
    code.extend(bytes.fromhex('81 78 04 99 88 88 77'))
    require_equal()
    if check_ui_language:
        call(UI_LANGUAGE_API, [])
        code.extend(b'\x3d' + struct.pack('<I', 0x0409))
        require_equal()
    if check_process_priority:
        call('SetPriorityClass', [-1, 0x4000]); require_true()
        call('GetPriorityClass', [-1])
        code.extend(b'\x3d' + struct.pack('<I', 0x4000))
        require_equal()
        boost = va(0x7e0)
        for disabled in (1, 0):
            call('SetThreadPriorityBoost', [-2, disabled]); require_true()
            call('GetThreadPriorityBoost', [-2, boost]); require_true()
            imm(0, boost)
            code.extend(bytes.fromhex('83 38') + bytes([disabled]))
            require_equal()
    number_source, number_output = va(0x720), va(0x740)
    data[0x720:0x729] = b' -0x2a!\0\0'
    call('RtlCharToInteger', [number_source, 0, number_output])
    code.extend(bytes.fromhex('85 c0'))
    require_equal()
    imm(0, number_output); code.extend(bytes.fromhex('83 38 d6'))
    require_equal()
    call('RtlIntegerToChar', [42, 16, -4, number_output])
    code.extend(bytes.fromhex('85 c0'))
    require_equal()
    imm(0, number_output); code.extend(bytes.fromhex('81 38 30 30 32 41'))
    require_equal()
    if check_rtl_epoch:
        ticks, seconds = va(0x760), va(0x768)
        for year, epoch in [(1970, 116_444_736_000_000_000), (1980, 119_600_064_000_000_000)]:
            call(f'RtlSecondsSince{year}ToTime', [42, ticks])
            imm(0, ticks)
            expected = epoch + 420_000_000
            code.extend(b'\x81\x38' + struct.pack('<I', expected & 0xffffffff))
            require_equal()
            code.extend(b'\x81\x78\x04' + struct.pack('<I', expected >> 32))
            require_equal()
            call(f'RtlTimeToSecondsSince{year}', [ticks, seconds])
            require_true()
            imm(0, seconds); code.extend(bytes.fromhex('83 38 2a'))
            require_equal()
    call('LoadLibraryA', [va(0x7c0)])
    require_true(pointer=True); save(handle)
    imm(0, va(DLL_REASON_OFFSET)); code.extend(bytes.fromhex('83 38 01'))
    require_equal()
    if check_dynamic_tls:
        imm(0, va(DLL_TLS_VALUE_OFFSET)); code.extend(bytes.fromhex('83 38 29'))
        require_equal()
    call('FreeLibrary', [0], handle)
    require_true()
    imm(0, va(DLL_REASON_OFFSET)); code.extend(bytes.fromhex('83 38 00'))
    require_equal()
    if check_dynamic_tls:
        imm(0, va(DLL_TLS_VALUE_OFFSET)); code.extend(bytes.fromhex('c7 00 ff ff ff ff'))
        call('LoadLibraryA', [va(0x7c0)])
        require_true(pointer=True); save(handle)
        imm(0, va(DLL_TLS_VALUE_OFFSET)); code.extend(bytes.fromhex('83 38 29'))
        require_equal()
        call('FreeLibrary', [0], handle)
        require_true()
    if check_user_apc:
        callback, marker = va(0xe00), va(0xd30)
        thread_id, thread_handle = va(0xd40), va(0xd50)
        routine = (b'\x48\xb8' + struct.pack('<Q', marker) + b'\x89\x08\xc3' if x64 else
                   b'\x8b\x4c\x24\x04\xb8' + struct.pack('<I', marker) + b'\x89\x08\xc2\x04\x00')
        data[0xe00:0xe00 + len(routine)] = routine
        call('GetCurrentThreadId', []); save(thread_id)
        call('OpenThread', [0x810, 0, 0], indirect_arguments={2: thread_id}); require_true(pointer=True)
        save(thread_handle)
        call('GetCurrentProcessId', []); save(thread_id)
        call('GetProcessIdOfThread', [0], thread_handle)
        imm(2, thread_id); code.extend(b'\x3b\x02'); require_equal()
        call('QueueUserAPC', [callback, 0, 42], indirect_arguments={1: thread_handle}); require_true()
        call('SleepEx', [0, 1])
        code.extend(b'\x3d\xc0\x00\x00\x00'); require_equal()
        imm(0, marker); code.extend(bytes.fromhex('83 38 2a')); require_equal()
        call('CloseHandle', [0], thread_handle); require_true()
    if not x64:
        target = va(0xdb8)
        put(0xdb8, 0x7fffffff)
        for name, args, previous, current in (
            ('InterlockedIncrement', (), 0x80000000, 0x80000000),
            ('InterlockedDecrement', (), 0x7fffffff, 0x7fffffff),
            ('InterlockedExchange', (5,), 0x7fffffff, 5),
            ('InterlockedCompareExchange', (6, 4), 5, 5),
            ('InterlockedCompareExchange', (6, 5), 5, 6),
            ('InterlockedExchangeAdd', (-7,), 6, 0xffffffff),
        ):
            call(name, [target, *args]); code.extend(b'\x3d' + struct.pack('<I', previous)); require_equal()
            imm(0, target); code.extend(b'\x81\x38' + struct.pack('<I', current)); require_equal()
    if check_gdi_metrics:
        dc, metrics = va(0xd30), va(0xd40)
        put(0xd40 + 60, 0x11223344)
        call('CreateCompatibleDC', [0]); require_true(pointer=True); save(dc)
        call('GetTextMetricsW', [0, metrics], dc); require_true()
        imm(0, metrics); code.extend(bytes.fromhex('83 38 00 7f 02 0f 0b'))
        code.extend(bytes.fromhex('81 78 3c 44 33 22 11')); require_equal()
        text, size = va(0xdb0), va(0xde0)
        struct.pack_into('<HHH', data, 0xdb0, ord('i'), ord('W'), ord('x'))
        put(0xde8, 0x11223344)
        call('GetTextExtentPoint32W', [0, text, 2, size], dc); require_true()
        imm(0, size); code.extend(bytes.fromhex('83 38 00 7f 02 0f 0b'))
        imm(2, metrics); code.extend(bytes.fromhex('8b 12 39 50 04')); require_equal()
        code.extend(bytes.fromhex('81 78 08 44 33 22 11')); require_equal()
        call('GetTextExtentPoint32W', [0, text, -1, size], dc)
        code.extend(bytes.fromhex('85 c0')); require_equal()
        call('GetTextExtentPoint32W', [0, 0, 0, size]); require_true()
        imm(0, size); code.extend(bytes.fromhex('83 38 00')); require_equal()
        code.extend(bytes.fromhex('83 78 04 00')); require_equal()
        for mode, previous in ((1, 2), (2, 1)):
            call('SetBkMode', [0, mode], dc)
            code.extend(bytes([0x83, 0xf8, previous])); require_equal()
        points = va(0xdc0)
        struct.pack_into('<iiI', data, 0xdc0, -12, 34, 0x11223344)
        call('LPtoDP', [0, points, 1], dc); require_true()
        imm(0, points)
        code.extend(bytes.fromhex('83 38 f4')); require_equal()
        code.extend(bytes.fromhex('83 78 04 22')); require_equal()
        code.extend(bytes.fromhex('81 78 08 44 33 22 11')); require_equal()
        previous = va(0xdd0)
        put(0xdd8, 0x11223344)
        call('SetWindowExtEx', [0, 0, 0, previous], dc); require_true()
        imm(0, previous)
        code.extend(bytes.fromhex('83 38 01')); require_equal()
        code.extend(bytes.fromhex('83 78 04 01')); require_equal()
        call('SetMapMode', [0, 8], dc)
        code.extend(bytes.fromhex('83 f8 01')); require_equal()
        call('SetWindowExtEx', [0, 2, 4, 0], dc); require_true()
        call('SetViewportExtEx', [0, -6, 8, previous], dc); require_true()
        imm(0, previous)
        code.extend(bytes.fromhex('83 38 01')); require_equal()
        code.extend(bytes.fromhex('83 78 04 01')); require_equal()
        call('SetWindowExtEx', [0, 0, 5, previous], dc)
        code.extend(bytes.fromhex('85 c0')); require_equal()
        imm(0, previous)
        code.extend(bytes.fromhex('83 38 02')); require_equal()
        code.extend(bytes.fromhex('83 78 04 04')); require_equal()
        code.extend(bytes.fromhex('81 78 08 44 33 22 11')); require_equal()
        call('LPtoDP', [0, points, 1], dc); require_true()
        imm(0, points)
        code.extend(bytes.fromhex('83 38 24')); require_equal()
        code.extend(bytes.fromhex('83 78 04 44')); require_equal()
        code.extend(bytes.fromhex('81 78 08 44 33 22 11')); require_equal()
        call('LPtoDP', [0, 0, -1]); require_true()
        call('DeleteDC', [0], dc); require_true()
        call('LPtoDP', [0, points, 1], dc)
        code.extend(bytes.fromhex('85 c0')); require_equal()
        call('GetTextMetricsW', [0, metrics], dc)
        code.extend(bytes.fromhex('85 c0')); require_equal()
    call('CreateFileW', [va(0x780), 0x80000000, 7, 0, 3, 0x08000000, 0])
    code.extend(b'\x83\xf8\xff\x75\x02\x0f\x0b')
    save(handle)
    call('GetFileSizeEx', [0, count], handle)
    require_true(); require_count()
    call('SetFilePointerEx', [0, -len(MESSAGE), count, 2] if x64 else [0, -len(MESSAGE), -1, count, 2], handle)
    require_true()
    imm(0, count); code.extend(bytes.fromhex('83 38 00'))
    require_equal()
    call('ReadFile', [0, buffer, len(MESSAGE), count, 0], handle)
    require_true(); require_count()
    call('GetStdHandle', [-11]); save(stdout)
    call('WriteFile', [0, buffer, len(MESSAGE), count, 0], stdout)
    require_true(); require_count()
    call('CloseHandle', [0], handle); require_true()
    call('ExitProcess', [37]); code.extend(b'\x0f\x0b')
    if check_gdi_metrics:
        assert len(code) <= 0x1000
        data.extend(code.ljust(0x1000, b'\0'))
        section = 0x98 + (240 if x64 else 224)
        for offset, value in [(0x98+16, code_rva), (0x98+56, 0x3000),
                              (section+8, len(data)), (section+16, len(data))]:
            struct.pack_into('<I', image, offset, value)
    else:
        assert len(code) <= 0x700
        data[:len(code)] = code
    for offset, value in [(0x800, 0x1860), (0x80c, 0x1e60), (0x810, 0x1c00),
                          (0x814, 0x1e10), (0x820, 0x1aa0), (0x824, 0x1ac0)]:
        put(offset, value)
    data[0xe60:0xe6d] = b'kernel32.dll\0'
    data[0xaa0:0xaaa] = b'ntdll.dll\0'
    tables = [(names, 0x860, 0x920), (native_names, 0xe10, 0xb00)]
    if check_gdi_metrics:
        for offset, value in [(0x828, 0x1e80), (0x834, 0x1e70), (0x838, 0x1cc0)]:
            put(offset, value)
        data[0xe70:0xe7a] = b'gdi32.dll\0'
        tables.append((GDI_APIS, 0xe80, 0xef0))
    if not x64:
        tables.append((I386_ATOMIC_APIS, 0x860 + len(names) * width, 0xf80))
    for imports, lookup, cursor in tables:
        for index, name in enumerate(imports):
            put(lookup + index * width, 0x1000 + cursor, width)
            encoded = name.encode() + b'\0'
            data[cursor + 2:cursor + 2 + len(encoded)] = encoded
            cursor += 2 + len(encoded)
    directory = 0x98+(112 if x64 else 96)
    struct.pack_into('<II', image, directory+8, 0x1800, 80 if check_gdi_metrics else 60)
    image[0x200:] = data
    return bytes(image)

def process_fixture(x64, check_file_delete=False, check_file_mapping=False, check_file_move=False,
                    check_overlapped=False, check_directory_removal=False, file_security=None,
                    *, check_shell_copy=False, check_reparse_parent=False):
    image = bytearray(fixture(x64))
    data = bytearray(len(image) - 0x200)
    base = 0x140000000 if x64 else 0x400000
    width = 8 if x64 else 4
    va = lambda offset: base + 0x1000 + offset
    names = (('CreateFileW', 'DeleteFileA', 'DeleteFileW', 'GetLastError', 'CloseHandle', 'GetStdHandle',
              'WriteFile', 'ExitProcess') if check_file_delete else
             ('CreateFileW', 'CreateFileMappingW', 'MapViewOfFile', 'FlushViewOfFile', 'UnmapViewOfFile',
              'FlushFileBuffers', 'ReadFile', 'CloseHandle', 'GetStdHandle', 'WriteFile', 'ExitProcess') if check_file_mapping else
             ('CreateFileW', 'MoveFileA', 'MoveFileW', 'GetLastError', 'GetFileAttributesW', 'CloseHandle',
              'ReadFile', 'FlushFileBuffers', 'GetStdHandle', 'WriteFile', 'ExitProcess') if check_file_move else
             ('CreateFileW', 'CreateEventW', 'WriteFile', 'ReadFile', 'GetOverlappedResult',
              'WaitForSingleObject', 'FlushFileBuffers', 'CloseHandle', 'ExitProcess') if check_overlapped else
             ('CreateFileW', 'RemoveDirectoryA', 'RemoveDirectoryW', 'GetLastError', 'GetFileAttributesW',
              'FlushFileBuffers', 'CloseHandle', 'ExitProcess') if check_directory_removal else
             ('CreateProcessA', 'CreateProcessW', 'WaitForSingleObject', 'GetExitCodeProcess',
              'GetExitCodeThread', 'CloseHandle', 'ExitProcess'))
    libraries = {'kernel32.dll': names}
    if check_shell_copy:
        libraries = {'kernel32.dll': ('CreateFileW', 'ReadFile', 'FlushFileBuffers', 'CloseHandle',
                                      'GetLastError', 'ExitProcess'),
                     'shell32.dll': ('SHFileOperationW',)}
    if file_security:
        libraries = {
            'kernel32.dll': ('CreateFileW', 'FlushFileBuffers', 'CloseHandle', 'GetLastError', 'ExitProcess'),
            'advapi32.dll': ('GetFileSecurityW', 'SetFileSecurityW'),
            'ntdll.dll': ('NtQuerySecurityObject', 'NtSetSecurityObject', 'memcmp'),
        }
    slots = {}
    data_start = 0x580 if file_security else 0x500
    slot_address = 0x1850
    for exports in libraries.values():
        for name in exports:
            slots[name] = slot_address
            slot_address += width
        slot_address += width
    code = bytearray(b'\x48\x83\xec\x58' if x64 else b'')
    file_error_branches = []

    def call(name, args):
        for index in (range(len(args)) if x64 else reversed(range(len(args)))):
            arg = args[index]
            if x64:
                opcode = (b'\x48\xb9', b'\x48\xba', b'\x49\xb8', b'\x49\xb9')[index] if index < 4 else b'\x48\xb8'
                code.extend(opcode + (arg if isinstance(arg, int) else arg[0]).to_bytes(8, 'little'))
                if not isinstance(arg, int):
                    assert index == 0
                    code.extend(b'\x48\x8b\x09')
                if index >= 4:
                    code.extend(b'\x48\x89\x44\x24' + bytes([0x20 + (index - 4) * 8]))
            elif isinstance(arg, int):
                code.extend(b'\x68' + arg.to_bytes(4, 'little'))
            else:
                code.extend(b'\xff\x35' + arg[0].to_bytes(4, 'little'))
        slot = slots[name] - (0x1000 + len(code) + 6) if x64 else base + slots[name]
        code.extend(b'\xff\x15' + slot.to_bytes(4, 'little', signed=x64))

    def equal_eax(value):
        code.extend(b'\x3d' + value.to_bytes(4, 'little') + b'\x74\x02\x0f\x0b')

    def save(address):
        code.extend((b'\x48\xa3' if x64 else b'\xa3') + address.to_bytes(width, 'little'))

    def equal_dword(address, value):
        code.extend(b'\xa1' + address.to_bytes(width, 'little'))
        equal_eax(value)

    def require_file_result(value, *, expect_equal=True):
        code.extend(b'\x3d' + value.to_bytes(4, 'little'))
        code.extend(b'\x0f\x85' if expect_equal else b'\x0f\x84')
        file_error_branches.append(len(code))
        code.extend(bytes(4))

    if check_shell_copy:
        bits = 64 if x64 else 32
        operation, handle, received, count = (va(offset) for offset in (0x680, 0x6c0, 0x6c8, 0x6d0))
        for offset, leaf in ((0x520, f'shell-src-{bits}.dat'), (0x580, f'shell-copy-{bits}.dat'),
                             (0x5e0, f'shell-out-{bits}'), (0x630, f'shell-out-{bits}\\shell-src-{bits}.dat')):
            encoded = f'C:\\tests\\{leaf}\0\0'.encode('utf-16le')
            data[offset:offset + len(encoded)] = encoded
        source_offset = 16 if x64 else 8
        destination_pointer = operation + source_offset + width
        aborted_offset = 36 if x64 else 18
        struct.pack_into('<I', data, 0x680 + width, 2)
        data[0x680 + source_offset:0x680 + source_offset + width] = va(0x520).to_bytes(width, 'little')
        struct.pack_into('<H', data, 0x680 + source_offset + 2 * width, 0x0614)
        for destination, output in ((va(0x580), va(0x580)), (va(0x5e0), va(0x630))):
            code.extend((b'\x48\xb8' if x64 else b'\xb8') + destination.to_bytes(width, 'little'))
            save(destination_pointer)
            code.extend(b'\xb8\x63\0\0\0\xa3' + (operation + aborted_offset).to_bytes(width, 'little'))
            call('SHFileOperationW', [operation])
            require_file_result(0)
            code.extend(b'\xa1' + (operation + aborted_offset).to_bytes(width, 'little'))
            require_file_result(0)
            call('CreateFileW', [output, 0xc0000000, 1, 0, 3, 0x80, 0])
            require_file_result(0xffffffff, expect_equal=False)
            save(handle)
            call('ReadFile', [(handle,), received, 8, count, 0])
            require_file_result(1)
            for address, expected in ((count, 4), (received, int.from_bytes(b'copy', 'little'))):
                code.extend(b'\xa1' + address.to_bytes(width, 'little'))
                require_file_result(expected)
            call('FlushFileBuffers', [(handle,)])
            require_file_result(1)
            call('CloseHandle', [(handle,)])
            require_file_result(1)
    elif file_security:
        bits = 64 if x64 else 32
        target, neighbor, null_sd, empty_sd, original, current, output, needed, strong, weak = (
            va(offset) for offset in (0x580, 0x5b0, 0x5f0, 0x610, 0x660, 0x6c0, 0x720, 0x780, 0x788, 0x790))
        nested = va(0x7a0)
        rejected = va(0xc00)
        for address, content in (
            (target, f'C:\\tests\\acl-{bits}.dat\0'.encode('utf-16le')),
            (neighbor, f'C:\\tests\\peer-{bits}.dat\0'.encode('utf-16le')),
            (nested, 'C:\\tests\\nested\\leaf\\probe.dat\0'.encode('utf-16le')),
            (null_sd, struct.pack('<BBHIIII', 1, 0, 0x8004, 0, 0, 0, 0)),
            (empty_sd, struct.pack('<BBHIIIIBBHHH', 1, 0, 0x8004, 0, 0, 0, 20, 2, 0, 8, 0, 0)),
        ):
            offset = address - va(0)
            data[offset:offset + len(content)] = content

        def open_handle(access, storage, share=7):
            call('CreateFileW', [target, access, share, 0, 3, 0x80, 0])
            require_file_result(0xffffffff, expect_equal=False)
            save(storage)

        def query_path(path, selection, buffer):
            call('GetFileSecurityW', [path, selection, buffer, 0x60, needed])
            require_file_result(1)

        if file_security in ('readback', 'standard'):
            query_path(target, 4, output)
            equal_dword(needed, 20)
            equal_dword(output + 16, 0)
            open_handle(0x20001, weak)
            call('NtQuerySecurityObject', [(weak,), 4, output, 0x60, needed])
            equal_eax(0)
            equal_dword(needed, 20)
            equal_dword(output + 16, 0)
            call('CloseHandle', [(weak,)])
            equal_eax(1)
            if file_security == 'standard':
                query_path(neighbor, 4, output)
                call('SetFileSecurityW', [neighbor, 4, null_sd])
                require_file_result(0)
                call('GetLastError', [])
                require_file_result(5)
                call('CreateFileW', [neighbor, 0x40000, 7, 0, 3, 0x80, 0])
                require_file_result(0xffffffff)
                call('GetLastError', [])
                require_file_result(5)
                query_path(neighbor, 4, output)
        elif check_reparse_parent:
            query_path(nested, 4, output)
            address = rejected - va(0)
            encoded = 'C:\\tests\\acl-reparse\\probe.dat\0'.encode('utf-16le')
            data[address:address + len(encoded)] = encoded
            for name, args in (('GetFileSecurityW', [rejected, 4, output, 0x60, needed]),
                               ('SetFileSecurityW', [rejected, 4, null_sd])):
                call(name, args)
                require_file_result(0)
                call('GetLastError', [])
                require_file_result(120)
        else:
            query_path(nested, 4, output)
            query_path(target, 3, original)
            open_handle(0x60002, strong, 2)
            for access, share in ((1, 7), (2, 0)):
                call('CreateFileW', [target, access, share, 0, 3, 0x80, 0])
                equal_eax(0xffffffff)
                call('GetLastError', [])
                equal_eax(32)
            open_handle(0x20000, weak)
            call('NtSetSecurityObject', [(weak,), 4, empty_sd])
            equal_eax(0xc0000022)
            call('SetFileSecurityW', [target, 4, empty_sd])
            require_file_result(1)
            call('NtQuerySecurityObject', [(weak,), 4, output, 19, needed])
            equal_eax(0xc0000023)
            equal_dword(needed, 28)
            call('NtQuerySecurityObject', [(weak,), 4, output, 0x60, needed])
            equal_eax(0)
            equal_dword(output + 16, 20)
            equal_dword(output + 24, 0)
            call('NtSetSecurityObject', [(strong,), 4, null_sd])
            equal_eax(0)
            query_path(target, 3, current)
            call('memcmp', [original, current, 0x60])
            equal_eax(0)
            query_path(target, 4, output)
            equal_dword(needed, 20)
            equal_dword(output + 16, 0)
            call('FlushFileBuffers', [(strong,)])
            equal_eax(1)
            for storage in (weak, strong):
                call('CloseHandle', [(storage,)])
                equal_eax(1)
        query_path(neighbor, 4, output)
        code.extend(b'\xa1' + (output + 16).to_bytes(width, 'little') + b'\x85\xc0\x75\x02\x0f\x0b')
    elif check_file_delete:
        leaf = f'C:\\tests\\deleté-{64 if x64 else 32}.tmp'
        for offset, value in ((0x500, (leaf + '\0').encode('utf-16le')),
                              (0x580, (leaf + '\0').encode('cp1252')),
                              (0x600, 'C:\\tests\0'.encode('utf-16le')), (0x650, MESSAGE)):
            data[offset:offset + len(value)] = value
        handle = va(0x700)
        call('CreateFileW', [va(0x500), 0x40000000, 0, 0, 2, 0x80, 0])
        code.extend(b'\x83\xf8\xff\x75\x02\x0f\x0b')
        save(handle)
        call('DeleteFileA', [va(0x580)])
        equal_eax(0)
        call('GetLastError', [])
        equal_eax(32)
        call('CloseHandle', [(handle,)])
        equal_eax(1)
        call('DeleteFileW', [va(0x600)])
        equal_eax(0)
        call('GetLastError', [])
        equal_eax(5)
        call('DeleteFileA', [va(0x580)])
        equal_eax(1)
        call('DeleteFileW', [va(0x500)])
        equal_eax(0)
        call('GetLastError', [])
        equal_eax(2)
        call('GetStdHandle', [0xfffffff5])
        save(handle)
        call('WriteFile', [(handle,), va(0x650), len(MESSAGE), va(0x740), 0])
        equal_eax(1)
    elif check_file_mapping:
        leaf = f'C:\\tests\\mapped-{64 if x64 else 32}.dat\0'.encode('utf-16le')
        data[0x500:0x500 + len(leaf)] = leaf
        data[0x650:0x650 + len(MESSAGE)] = MESSAGE
        file, mapping, view, returned, output = (va(offset) for offset in (0x700, 0x708, 0x710, 0x718, 0x720))
        call('CreateFileW', [va(0x500), 0xc0000000, 3, 0, 3, 0x80, 0])
        code.extend(b'\x83\xf8\xff\x75\x02\x0f\x0b')
        save(file)
        call('CreateFileMappingW', [(file,), 0, 4, 0, 0, 0])
        code.extend(b'\x85\xc0\x75\x02\x0f\x0b')
        save(mapping)
        call('MapViewOfFile', [(mapping,), 2, 0, 0, 0])
        code.extend(b'\x85\xc0\x75\x02\x0f\x0b')
        save(view)
        code.extend(b'\x80\x38x\x74\x07\x80\x38Q\x74\x02\x0f\x0b\xc6\x00Q')
        call('CloseHandle', [(mapping,)])
        equal_eax(1)
        call('FlushViewOfFile', [(view,), 1])
        equal_eax(1)
        call('ReadFile', [(file,), returned, 1, output, 0])
        equal_eax(1)
        code.extend(b'\xa0' + returned.to_bytes(width, 'little') + b'\x3cQ\x74\x02\x0f\x0b')
        call('UnmapViewOfFile', [(view,)])
        equal_eax(1)
        call('FlushFileBuffers', [(file,)])
        equal_eax(1)
        call('CloseHandle', [(file,)])
        equal_eax(1)
        call('GetStdHandle', [0xfffffff5])
        save(file)
        call('WriteFile', [(file,), va(0x650), len(MESSAGE), output, 0])
        equal_eax(1)
    elif check_file_move:
        bits = 64 if x64 else 32
        for offset, leaf, encoding in (
            (0x500, f'mové-{bits}.dat', 'utf-16le'), (0x550, f'mové-{bits}.dat', 'cp1252'),
            (0x580, f'moving-{bits}.dat', 'cp1252'), (0x5c0, f'moving-{bits}.dat', 'utf-16le'),
            (0x600, f'moved-{bits}.dat', 'utf-16le'), (0x650, 'btl-data.txt', 'utf-16le'),
        ):
            encoded = f'C:\\tests\\{leaf}\0'.encode(encoding)
            data[offset:offset + len(encoded)] = encoded
        data[0x690:0x690 + len(MESSAGE)] = MESSAGE
        handle, count, output = (va(offset) for offset in (0x700, 0x708, 0x720))
        call('CreateFileW', [va(0x500), 0x80000000, 0, 0, 3, 0x80, 0])
        code.extend(b'\x83\xf8\xff\x75\x02\x0f\x0b')
        save(handle)
        call('MoveFileA', [va(0x550), va(0x580)])
        equal_eax(0)
        call('GetLastError', [])
        equal_eax(32)
        call('CloseHandle', [(handle,)])
        equal_eax(1)
        call('MoveFileW', [va(0x500), va(0x650)])
        equal_eax(0)
        call('GetLastError', [])
        equal_eax(183)
        call('MoveFileA', [va(0x550), va(0x580)])
        equal_eax(1)
        call('MoveFileW', [va(0x5c0), va(0x600)])
        equal_eax(1)
        call('GetFileAttributesW', [va(0x500)])
        equal_eax(0xffffffff)
        call('GetLastError', [])
        equal_eax(2)
        call('CreateFileW', [va(0x600), 0xc0000000, 0, 0, 3, 0x80, 0])
        code.extend(b'\x83\xf8\xff\x75\x02\x0f\x0b')
        save(handle)
        call('ReadFile', [(handle,), output, 1, count, 0])
        equal_eax(1)
        code.extend(b'\xa0' + output.to_bytes(width, 'little') + b'\x3cR\x74\x02\x0f\x0b')
        call('FlushFileBuffers', [(handle,)])
        equal_eax(1)
        call('CloseHandle', [(handle,)])
        equal_eax(1)
        call('GetStdHandle', [0xfffffff5])
        save(handle)
        call('WriteFile', [(handle,), va(0x690), len(MESSAGE), count, 0])
        equal_eax(1)
    elif check_overlapped:
        bits = 64 if x64 else 32
        path = f'C:\\tests\\overlapped-{bits}.dat\0'.encode('utf-16le')
        data[0x500:0x500 + len(path)] = path
        data[0x560:0x562] = b'XY'
        struct.pack_into('<I', data, 0x620 + 2 * width, 3)
        struct.pack_into('<I', data, 0x640 + 2 * width, 1)
        handle, count, buffer = (va(offset) for offset in (0x600, 0x608, 0x610))
        write_request, read_request = va(0x620), va(0x640)
        event = write_request + 2 * width + 8
        call('CreateFileW', [va(0x500), 0xc0000000, 0, 0, 3, 0x40000080, 0])
        code.extend(b'\x83\xf8\xff\x75\x02\x0f\x0b')
        save(handle)
        call('CreateEventW', [0, 1, 0, 0])
        code.extend(b'\x85\xc0\x75\x02\x0f\x0b')
        save(event)
        call('WriteFile', [(handle,), va(0x560), 2, 0, write_request])
        equal_eax(1)
        call('WaitForSingleObject', [(event,), 0])
        equal_eax(0)
        call('GetOverlappedResult', [(handle,), write_request, count, 1])
        equal_eax(1)
        code.extend(b'\xa1' + count.to_bytes(width, 'little'))
        equal_eax(2)
        call('ReadFile', [(handle,), buffer, 4, 0, read_request])
        equal_eax(1)
        call('GetOverlappedResult', [(handle,), read_request, count, 0])
        equal_eax(1)
        code.extend(b'\xa1' + count.to_bytes(width, 'little'))
        equal_eax(4)
        code.extend(b'\xa1' + buffer.to_bytes(width, 'little'))
        equal_eax(int.from_bytes(b'bcXY', 'little'))
        call('FlushFileBuffers', [(handle,)])
        equal_eax(1)
        for opened in (event, handle):
            call('CloseHandle', [(opened,)])
            equal_eax(1)
    elif check_directory_removal:
        bits = 64 if x64 else 32
        for offset, leaf, encoding in (
            (0x500, f'empté-{bits}', 'cp1252'), (0x540, f'empté-{bits}', 'utf-16le'),
            (0x580, f'empty-{bits}', 'utf-16le'), (0x5c0, f'nonempty-{bits}', 'utf-16le'),
            (0x600, 'btl-data.txt', 'utf-16le'), (0x640, '*', 'utf-16le'),
        ):
            encoded = f'C:\\tests\\{leaf}\0'.encode(encoding)
            data[offset:offset + len(encoded)] = encoded
        handle = va(0x700)
        call('CreateFileW', [va(0x540), 0x80000000, 0, 0, 3, 0x02000000, 0])
        code.extend(b'\x83\xf8\xff\x75\x02\x0f\x0b')
        save(handle)
        for api, offset, error in (
            ('RemoveDirectoryA', 0x500, 32), ('RemoveDirectoryW', 0x5c0, 145),
            ('RemoveDirectoryW', 0x600, 267), ('RemoveDirectoryW', 0x640, 123),
        ):
            call(api, [va(offset)])
            equal_eax(0)
            call('GetLastError', [])
            equal_eax(error)
        call('CloseHandle', [(handle,)])
        equal_eax(1)
        for api, offset, wide_offset in (('RemoveDirectoryA', 0x500, 0x540),
                                         ('RemoveDirectoryW', 0x580, 0x580)):
            call(api, [va(offset)])
            equal_eax(1)
            call('GetFileAttributesW', [va(wide_offset)])
            equal_eax(0xffffffff)
            call('GetLastError', [])
            equal_eax(2)
        call('CreateFileW', [va(0x600), 0xc0000000, 0, 0, 3, 0x80, 0])
        code.extend(b'\x83\xf8\xff\x75\x02\x0f\x0b')
        save(handle)
        call('FlushFileBuffers', [(handle,)])
        equal_eax(1)
        call('CloseHandle', [(handle,)])
        equal_eax(1)
    else:
        bits = 64 if x64 else 32
        struct.pack_into('<I', data, 0x600, 104 if x64 else 68)
        information = va(0x700)
        child_status = va(0x740)
        for launch, variant, expected_exit, offset, encoding in CHILD_CASES:
            command = f'C:\\tests\\child {bits} {variant}.exe\0'
            encoded = command.encode(encoding)
            data[offset:offset + len(encoded)] = encoded
            call(launch, [0, va(offset), 0, 0, 0, 0, 0, 0, va(0x600), information])
            equal_eax(1)
            for api, handle in (('GetExitCodeProcess', information), ('GetExitCodeThread', information + width)):
                call('WaitForSingleObject', [(handle,), 0xffffffff])
                equal_eax(0)
                call(api, [(handle,), child_status])
                equal_eax(1)
                code.extend((b'\x48\xa1' if x64 else b'\xa1') + child_status.to_bytes(width, 'little'))
                equal_eax(expected_exit)
                call('CloseHandle', [(handle,)])
                equal_eax(1)
    call('ExitProcess', [37])
    assert len(code) <= data_start
    data[:len(code)] = code
    if file_error_branches:
        error_code_offset = 0xd00
        code = bytearray(error_code_offset)
        for step, branch in enumerate(file_error_branches, 1):
            struct.pack_into('<i', data, branch, len(code) - branch - 4)
            call('GetLastError', [])
            code.extend(b'\x25\xff\xff\x00\x00\x0d' + (FILE_FIXTURE_ERROR | step << 16).to_bytes(4, 'little'))
            code.extend(b'\x89\xc1' if x64 else b'\x50')
            slot = slots['ExitProcess'] - (0x1000 + len(code) + 6) if x64 else base + slots['ExitProcess']
            code.extend(b'\xff\x15' + slot.to_bytes(4, 'little', signed=x64))
            code.extend(b'\x0f\x0b')
        assert len(code) <= len(data)
        data[error_code_offset:len(code)] = code[error_code_offset:]
    library_cursor = 0x900
    lookup = 0xa00
    cursor = 0xb00
    for index, (library, exports) in enumerate(libraries.items()):
        struct.pack_into('<IIIII', data, 0x800 + index * 20, 0x1000 + lookup, 0, 0,
                         0x1000 + library_cursor, slots[exports[0]])
        encoded = library.encode() + b'\0'
        data[library_cursor:library_cursor + len(encoded)] = encoded
        library_cursor += len(encoded)
        for name in exports:
            struct.pack_into('<Q' if x64 else '<I', data, lookup, 0x1000 + cursor)
            lookup += width
            encoded = name.encode() + b'\0'
            data[cursor + 2:cursor + 2 + len(encoded)] = encoded
            cursor += 2 + len(encoded)
        lookup += width
    if file_error_branches:
        assert cursor <= error_code_offset
    directory = 0x98 + (112 if x64 else 96)
    struct.pack_into('<II', image, directory + 8, 0x1800, 20 * (len(libraries) + 1))
    image[0x200:] = data
    return bytes(image)


def reparse_fixture_records(disk, *, mark=False):
    """Inspect the staged fixture's contiguous MFT and optionally mark its parent."""
    with disk.open('r+b' if mark else 'rb') as image:
        image.seek(512)
        gpt = image.read(512)
        if gpt[:8] != b'EFI PART' or struct.unpack_from('<I', gpt, 80)[0] < 2:
            raise ValueError('expected a staged GPT disk with a system partition')
        table, _, entry_size = struct.unpack_from('<QII', gpt, 72)
        image.seek(table * 512 + entry_size + 32)
        partition = struct.unpack('<Q', image.read(8))[0] * 512
        image.seek(partition)
        boot = image.read(512)
        if boot[3:11] != b'NTFS    ' or struct.unpack_from('<H', boot, 11)[0] != 512:
            raise ValueError('expected a staged NTFS system partition with 512-byte sectors')
        cluster_size = boot[13] * 512
        mft = partition + struct.unpack_from('<Q', boot, 0x30)[0] * cluster_size
        record_units = struct.unpack_from('<b', boot, 0x40)[0]
        record_size = 1 << -record_units if record_units < 0 else record_units * cluster_size
        records = {}
        for number in range(2048):
            offset = mft + number * record_size
            image.seek(offset)
            raw = image.read(record_size)
            if raw[:4] != b'FILE' or not raw[22] & 1:
                continue
            update_offset, update_count = struct.unpack_from('<HH', raw, 4)
            fixed = bytearray(raw)
            if update_count != record_size // 512 + 1:
                raise ValueError('unexpected MFT update array size in staged image')
            for index in range(1, update_count):
                tail = index * 512 - 2
                if raw[tail:tail + 2] != raw[update_offset:update_offset + 2]:
                    raise ValueError('invalid MFT update sequence in staged image')
                replacement = update_offset + 2 * index
                fixed[tail:tail + 2] = raw[replacement:replacement + 2]
            attr = struct.unpack_from('<H', fixed, 20)[0]
            standard = None
            names = []
            while attr + 24 <= record_size:
                kind, length = struct.unpack_from('<II', fixed, attr)
                if kind == 0xffffffff:
                    break
                if length < 24 or attr + length > record_size:
                    raise ValueError('invalid attribute length in staged image')
                if kind in (0x10, 0x30) and fixed[attr + 8] == 0:
                    size, relative = struct.unpack_from('<IH', fixed, attr + 16)
                    value = attr + relative
                    if kind == 0x10 and size >= 56:
                        standard = value
                    if kind == 0x30 and size >= 66:
                        parent = struct.unpack_from('<Q', fixed, value)[0] & ((1 << 48) - 1)
                        end = value + 66 + fixed[value + 64] * 2
                        names.append((parent, fixed[value + 66:end].decode('utf-16le')))
                attr += length
            if standard is not None:
                flags = struct.unpack_from('<I', fixed, standard + 32)[0]
                security_id = struct.unpack_from('<I', fixed, standard + 52)[0]
                for key in names:
                    records[key] = (number, offset + standard + 32, bool(fixed[22] & 2), flags, security_id)

        tests, *_ = records[(5, 'tests')]
        parent, flags_offset, directory, flags, parent_id = records[(tests, 'acl-reparse')]
        leaf, _, leaf_is_dir, leaf_flags, leaf_id = records[(parent, 'probe.dat')]
        if not directory or leaf_is_dir or flags_offset % 512 > 506 or leaf_flags & 0x400:
            raise ValueError('unexpected reparse fixture record layout')
        if mark:
            if flags & 0x400:
                raise ValueError('reparse fixture parent was already marked')
            flags |= 0x400
            image.seek(flags_offset)
            image.write(struct.pack('<I', flags))
            image.flush()
            os.fsync(image.fileno())
        return {'parent_mft': parent, 'parent_flags': flags, 'parent_security_id': parent_id,
                'leaf_mft': leaf, 'leaf_flags': leaf_flags, 'leaf_security_id': leaf_id}


def prepare(disk, out, arch, dll_init=False, win32_runtime=False, advapi_runtime=None,
            check_ui_language=False, check_rtl_epoch=False, check_pe_relocations=False,
            check_dynamic_tls=False, check_process_priority=False, check_user_apc=False,
            check_gdi_metrics=False, kernel_stage=None, images_dir=None, check_child_process=False,
            check_file_delete=False, check_file_mapping=False, check_file_move=False, check_overlapped=False,
            check_directory_removal=False, check_file_security=False, check_shell_copy=False,
            check_reparse_parent=False, check_standard_user=False):
    # Rebuild only a temporary staged tree: external ntfs-3g tools impose
    # metadata requirements beyond this kernel's current image builder.
    source = images_dir.resolve().parent if images_dir is not None else ROOT / 'build' / arch / 'ntfs'
    subprocess.run(['cargo', 'build', '-q', '-p', 'nt61-tools', '--bin', 'build-tool'], cwd=ROOT, check=True)
    with tempfile.TemporaryDirectory(prefix='nt61-guest-fixtures-') as directory:
        staging = pathlib.Path(directory)
        injection = staging / 'guest-fixtures'
        tests = injection / 'tests'
        tests.mkdir(parents=True)
        for tree in ('esp', 'system'):
            subprocess.run(['cp', '-a', '--reflink=auto', str(source / tree), str(staging / tree)], check=True)
        if kernel_stage is not None:
            artifacts = {}
            for name in ('ntoskrnl.exe', 'winload.efi'):
                path = pathlib.Path('system/Windows/System32') / name
                shutil.copyfile(kernel_stage / path, staging / path)
                with (staging / path).open('rb') as artifact:
                    artifacts[name] = hashlib.file_digest(artifact, 'sha256').hexdigest()
            (out / 'staged-kernel.json').write_text(json.dumps(artifacts, indent=2) + '\n')
        make_fixture = (lambda x64: win32_fixture(x64, check_ui_language, check_rtl_epoch,
            check_dynamic_tls, check_process_priority, check_user_apc, check_gdi_metrics)) if win32_runtime else lambda x64: fixture(x64, dll_init)
        fixtures = [(name, (advapi_runtime / name).read_bytes()) for name in ('btl32.exe', 'btl64.exe')] if advapi_runtime else [('btl32.exe', make_fixture(False)), ('btl64.exe', make_fixture(True))]
        process_test = any((check_child_process, check_file_delete, check_file_mapping, check_file_move,
                            check_overlapped, check_directory_removal, check_file_security, check_shell_copy))
        if process_test:
            fixtures = [(f'btl{bits}.exe', process_fixture(bits == 64, check_file_delete, check_file_mapping,
                                                            check_file_move, check_overlapped, check_directory_removal,
                                                            'write' if check_file_security else None,
                                                            check_shell_copy=check_shell_copy,
                                                            check_reparse_parent=check_reparse_parent))
                        for bits in (32, 64)]
        if check_shell_copy:
            for bits in (32, 64):
                fixtures.extend(((f'shell-src-{bits}.dat', b'copy'), (f'shell-copy-{bits}.dat', b'previous')))
                (tests / f'shell-out-{bits}').mkdir()
            hashes = {name: hashlib.sha256(content).hexdigest() for name, content in fixtures}
            (out / 'shell-copy-fixtures.json').write_text(json.dumps(hashes, indent=2) + '\n')
        if check_file_security:
            nested = tests / 'nested/leaf/probe.dat'
            nested.parent.mkdir(parents=True)
            nested.write_bytes(b'nested')
            for bits in (32, 64):
                fixtures.extend(((f'acl-{bits}.dat', b'target'), (f'peer-{bits}.dat', b'neighbor'),
                                 (f'aclread{bits}.exe', process_fixture(bits == 64, file_security='readback'))))
                if check_standard_user:
                    fixtures.append((f'aclstd{bits}.exe', process_fixture(bits == 64, file_security='standard')))
            hashes = {name: hashlib.sha256(content).hexdigest() for name, content in fixtures}
            hashes['nested/leaf/probe.dat'] = hashlib.sha256(b'nested').hexdigest()
            if check_reparse_parent:
                rejected = tests / 'acl-reparse/probe.dat'
                rejected.parent.mkdir()
                rejected.write_bytes(b'reparse parent control')
                hashes['acl-reparse/probe.dat'] = hashlib.sha256(rejected.read_bytes()).hexdigest()
            (out / 'file-security-fixtures.json').write_text(json.dumps(hashes, indent=2) + '\n')
        if check_child_process:
            fixtures += [(f'child {bits} {variant}.exe', fixture(bits == 64, child_exit=code))
                         for bits in (32, 64) for _, variant, code, _, _ in CHILD_CASES]
            hashes = {name: hashlib.sha256(content).hexdigest() for name, content in fixtures}
            (out / 'child-fixture-sha256.json').write_text(json.dumps(hashes, indent=2) + '\n')
        if check_file_mapping:
            fixtures += [(f'mapped-{bits}.dat', b'x' * 4096) for bits in (32, 64)]
        if check_file_move:
            fixtures += [(f'mové-{bits}.dat', b'Renamed NTFS payload\n') for bits in (32, 64)]
        if check_overlapped:
            fixtures += [(f'overlapped-{bits}.dat', b'abcdefgh') for bits in (32, 64)]
        if check_directory_removal:
            for bits in (32, 64):
                for leaf in (f'empté-{bits}', f'empty-{bits}', f'nonempty-{bits}'):
                    (tests / leaf).mkdir(exist_ok=True)
                (tests / f'nonempty-{bits}' / 'child.dat').write_bytes(b'keep')
        for name, content in fixtures + [('btl-data.txt', MESSAGE)]:
            (tests / name).write_bytes(content)
        if win32_runtime or advapi_runtime or process_test:
            # Evidence identifies the production DLLs copied with the system tree.
            libraries = []
            folders = ('System32' if arch == 'x86_64' else 'SysX64', 'SysWOW64')
            for folder in folders:
                dlls = ('kernel32.dll', 'advapi32.dll') if advapi_runtime else ('kernel32.dll', 'ntdll.dll')
                if check_file_security:
                    dlls += ('advapi32.dll',)
                if check_shell_copy:
                    dlls += ('shell32.dll',)
                if check_gdi_metrics:
                    dlls += ('gdi32.dll',)
                for name in dlls:
                    path = staging / 'system/Windows' / folder / name
                    if not path.is_file():
                        raise FileNotFoundError(f'production runtime DLL missing: {path}')
                    data = path.read_bytes()
                    libraries.append({'guest_path': f'C:\\Windows\\{folder}\\{name}',
                                      'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
            (out / 'runtime-dlls.json').write_text(json.dumps(libraries, indent=2)+'\n')
        if dll_init or win32_runtime:
            for x64 in (False, True):
                (tests / ('btl64.dll' if x64 else 'btl32.dll')).write_bytes(
                    dll_fixture(x64, dynamic=win32_runtime, check_pe_relocations=check_pe_relocations,
                                check_dynamic_tls=check_dynamic_tls))
        staged_bytes = sum(path.stat().st_size for root in (staging / 'system', injection)
                           for path in root.rglob('*') if path.is_file())
        staged_mb = (staged_bytes + (1 << 20) - 1) // (1 << 20)
        size_mb = max(512, (staged_mb * 5 // 4 + 127) // 64 * 64)
        btl_options = ['--with-btl-runtime'] if arch != 'x86_64' else []
        with (out / 'fixture-build.log').open('w') as log:
            subprocess.run([str(BUILD_TOOL), '--build', 'image', '--arch', arch,
                            '--source-dir', str(staging), '--build-dir', str(staging),
                            '--format-flag', 'ntfs', '--size-mb', str(size_mb), *btl_options], cwd=ROOT,
                           check=True, stdout=log, stderr=subprocess.STDOUT)
            subprocess.run([str(BUILD_TOOL), '--cp', '--recursive', '--partition', '2',
                            '--src', str(injection), '--dst', f'{staging}/images/disk.img:/'], cwd=ROOT,
                           check=True, stdout=log, stderr=subprocess.STDOUT)
        shutil.move(staging / 'images/disk.img', disk)
        if check_reparse_parent:
            marked = reparse_fixture_records(disk, mark=True)
            (out / 'reparse-parent-before.json').write_text(json.dumps(marked, indent=2) + '\n')

def check(qmp,out,screen,verify_exit_code=False,require_jit=False,semantic_check=None,
          semantic_programs=('btl32', 'btl64'), file_security=False, host_arch=None,
          switch_standard_user=False):
    width,height=screen['width'],screen['height']
    def key(k):
        hold, interval = (60, .18) if file_security else (30, .12)
        qmp.call('human-monitor-command', **{'command-line': f'sendkey {k} {hold}'})
        time.sleep(interval)
    def text(s):
        for c in s:key({' ': 'spc', '\\':'backslash', ':':'shift-semicolon','.':'dot','|':'shift-backslash','-':'minus'}.get(c,c))
    def click(x,y):
        qmp.call('input-send-event',events=[{'type':'abs','data':{'axis':'x','value':x*32767//(width-1)}},{'type':'abs','data':{'axis':'y','value':y*32767//(height-1)}}])
        for down in (True,False):
            qmp.call('input-send-event',events=[{'type':'btn','data':{'button':'left','down':down}}]);time.sleep(.2)
    def capture_until(name, condition):
        path = out / (name + '.ppm')
        deadline = time.monotonic() + 15
        while True:
            qmp.call('screendump', filename=str(path))
            frame = path.read_bytes()[-width * height * 3:]
            if condition(frame):
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(.25)
    def region(b,x,y,w,h,stride):return b''.join(b[((y+r)*stride+x)*3:((y+r)*stride+x+w)*3] for r in range(h))
    account_stage = None
    if switch_standard_user:
        spec = importlib.util.spec_from_file_location('desktop_accounts', ROOT / 'scripts/test-desktop-accounts.py')
        accounts = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(accounts)

        account_key, account_text, account_click = accounts.account_input(qmp)
        account_records = []
        verify = accounts.label_verifier(qmp, out, account_records)
        account_stage = {'passed': False, 'checks': account_records, 'user': 'alice'}
        try:
            key('alt-f4')
            accounts.create_standard_account(account_key, account_text, account_click, verify)
            serial_path = out / 'serial.log'
            previous_logons = serial_path.read_text(errors='replace').count(accounts.AUTHENTICATED)
            account_key('ctrl-alt-delete')
            account_key('s')
            verify('switch-user-gallery', 'alice', 517, 415, True, 140)
            account_click(580, 350)
            time.sleep(.5)
            account_text('fixture7')
            account_key('ret')
            confirm_standard_user_login(accounts, serial_path, previous_logons, qmp, out, account_records)
            account_key('meta_l-l')
            verify('switched-token-and-identity', 'alice', 372, 302, True, 280)
            account_key('ret')
            accounts.wait_for_desktop(qmp, out, account_records)
        except accounts.AccountCheckError as error:
            account_stage['error'] = str(error)
            return {'passed': False, 'checks': [], 'account_stage': account_stage}
        account_stage['passed'] = True
    key('esc');click(26,height-20);time.sleep(.6);text('cmd');time.sleep(.6);key('ret');time.sleep(1)
    if semantic_check:
        records = []
        serial_path = out / 'serial.log'
        for name in semantic_programs:
            start = serial_path.stat().st_size
            command = ('\\tests\\' if file_security else 'c:\\tests\\') + name + '.exe'
            text(command)
            key('ret')
            deadline = time.monotonic() + 15
            passed = False
            failure = None
            translation = None
            context = None
            logs = b''
            while time.monotonic() < deadline:
                with serial_path.open('rb') as serial:
                    serial.seek(start)
                    logs = serial.read()
                passed = guest_exited(logs, name, 37)
                context = guest_run_context(logs, name, 37) if passed else None
                translation = guest_translation(logs, name) if require_jit else None
                failure = file_fixture_error(logs, name) if file_security else None
                if failure or passed and (not require_jit or translation is not None):
                    break
                time.sleep(.25)
            expected_machine, expected_abi = ('014C', 'pe32') if name.endswith('32') else ('8664', 'pe32plus')
            context_matches = context is not None and (
                context['pe_machine'], context['guest_abi'], context['host_arch'], context['backend']
            ) == (expected_machine, expected_abi, host_arch, 'btl')
            record = {'name': name + ' ' + semantic_check, 'command': command,
                      'passed': passed and context_matches and (not require_jit or translation is not None)}
            if passed:
                record['exit_code'] = 37
                if not context_matches:
                    record['context_error'] = 'Missing or unexpected execution context for terminal run'
            if context is not None:
                record['execution_context'] = context
            if failure:
                record.update(failure)
            if translation is not None:
                record['translation'] = translation
            if file_security:
                if not passed and not failure:
                    record['terminal_evidence_timeout'] = True
                    (out / f'{name}-timeout.log').write_bytes(logs)
                    try:
                        qmp.call('screendump', filename=str(out / f'{name}-timeout.ppm'))
                    except (OSError, RuntimeError) as error:
                        record['screenshot_error'] = str(error)
            records.append(record)
        result = {'passed': all(record['passed'] for record in records), 'checks': records}
        if account_stage is not None:
            result['account_stage'] = account_stage
        return result
    oracle=out/'guest-output-oracle.ppm'
    subprocess.run(['cargo','run','-q','-p','nt61-desktop','--features','resource-gen','--bin','application-preview','--','--text',MESSAGE.decode(),str(oracle)],cwd=ROOT,check=True,stdout=subprocess.DEVNULL)
    expected=oracle.read_bytes()[-640*460*3:];reference=region(expected,10,10,180,20,640)
    subprocess.run(['cargo','run','-q','-p','nt61-desktop','--features','resource-gen','--bin','application-preview','--','--text',MESSAGE.decode()+'exit-status-observed',str(oracle)],cwd=ROOT,check=True,stdout=subprocess.DEVNULL)
    exit_reference=region(oracle.read_bytes()[-640*460*3:],10,10,400,20,640)
    def visible(frame, expected, row_width):
        return any(region(frame, 76, y, row_width, 20, width) == expected for y in range(121, 374, 21))

    serial_path = out / 'serial.log'
    records=[]
    for name in ['btl32','btl64']:
        exit_description = (' exits 37 and reaches CMD conditional execution' if verify_exit_code
                            else ' nonzero exit status reaches CMD conditional execution')
        for check_name, suffix, expected, row_width, description in (
            ('vfs-output', '', reference, 180, ' loads from NTFS and reads real file bytes into console'),
            ('exit-status', ' || echo exit-status-observed', exit_reference, 400, exit_description),
        ):
            text('cls'); key('ret')
            cleared = capture_until(name + '-' + check_name + '-clear', lambda frame:
                not (visible(frame, reference, 180) or visible(frame, exit_reference, 400)))
            serial_start = serial_path.stat().st_size
            evidence = {'name': name + description}

            def completed(frame):
                if not visible(frame, expected, row_width):
                    return False
                if not (verify_exit_code or require_jit):
                    return True
                with serial_path.open('rb') as serial:
                    serial.seek(serial_start)
                    logs = serial.read()
                if verify_exit_code and not guest_exited(logs, name, 37):
                    return False
                if verify_exit_code:
                    evidence['exit_code'] = 37
                if not require_jit:
                    return True
                translation = guest_translation(logs, name)
                if translation is None:
                    return False
                evidence['translation'] = translation
                return True

            text('c:\\tests\\' + name + '.exe' + suffix); key('ret')
            evidence['passed'] = capture_until(name + '-' + check_name, completed) and cleared
            records.append(evidence)
    return {'passed':all(r['passed'] for r in records),'checks':records}

def verify_disk_payload(out, boot_passed, name, expected, *, timeout, paths=None):
    report = json.loads((out / 'result.json').read_text())
    retained = report.get('retained_disk')
    disk = pathlib.Path(retained) if retained else None
    files = []
    with tempfile.TemporaryDirectory(prefix='nt61-disk-readback-') as directory:
        for guest_path in paths or (f'/tests/{name}-{bits}.dat' for bits in (32, 64)):
            record = {'path': guest_path, 'passed': False}
            if disk is not None and disk.is_file():
                extracted = pathlib.Path(directory) / 'payload.dat'
                extracted.unlink(missing_ok=True)
                try:
                    subprocess.run([str(BUILD_TOOL), '--cp', '--partition', '2',
                                    '--src', f'{disk}:{guest_path}', '--dst', str(extracted)],
                                   cwd=ROOT, check=True, timeout=timeout, capture_output=True)
                    actual = extracted.read_bytes()
                    record.update(passed=actual == expected, bytes=len(actual),
                                  sha256=hashlib.sha256(actual).hexdigest())
                except (OSError, subprocess.SubprocessError) as error:
                    record['error'] = str(error)
            else:
                record['error'] = 'No writable disk retained after QEMU shutdown'
            files.append(record)
    readback = {'passed': all(record['passed'] for record in files), 'files': files}
    report['disk_readback'] = readback
    report['passed'] = boot_passed and readback['passed']
    if boot_passed and not readback['passed']:
        report['error'] = 'Guest exits passed but offline disk verification failed'
    (out / 'result.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'passed': report['passed'], 'disk_readback': readback}), flush=True)
    return report['passed']


def verify_directory_removal(out, boot_passed):
    report = json.loads((out / 'result.json').read_text())
    readback = {'passed': False}
    retained = report.get('retained_disk')
    if retained and pathlib.Path(retained).is_file():
        try:
            listing = subprocess.run([str(BUILD_TOOL), '--directory', '--partition', '2',
                                      '--dir', f'{retained}:/tests', '--level', '2'], cwd=ROOT, check=True,
                                     timeout=60, capture_output=True, text=True).stdout
            top_level = {line.strip() for line in listing.splitlines() if line.startswith('  ') and not line.startswith('   ')}
            removed = {f'{leaf}-{bits}/' for leaf in ('empté', 'empty') for bits in (32, 64)}
            preserved = {'btl-data.txt', 'nonempty-32/', 'nonempty-64/'}
            readback.update(passed=not (removed & top_level) and preserved <= top_level
                            and listing.splitlines().count('    child.dat') == 2, listing=listing)
        except (OSError, subprocess.SubprocessError) as error:
            readback['error'] = str(error)
    else:
        readback['error'] = 'No writable disk retained after QEMU shutdown'
    report['disk_readback'] = readback
    report['passed'] = boot_passed and readback['passed']
    (out / 'result.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'passed': report['passed'], 'disk_readback': readback}), flush=True)
    return report['passed']


def main():
    parser=argparse.ArgumentParser();mode=parser.add_mutually_exclusive_group();mode.add_argument('--dll-init',action='store_true',help='require guest DLL TLS callback and DllMain before VFS output');mode.add_argument('--win32-runtime',action='store_true',help='import production System32/SysWOW64 kernel32 and check Win32 file I/O');mode.add_argument('--advapi-runtime',type=pathlib.Path,help='directory containing the generated ADVAPI integration btl32.exe/btl64.exe fixtures');parser.add_argument('--arch',default='x86_64',choices=['x86_64','aarch64','loongarch64','riscv64']);parser.add_argument('--output',type=pathlib.Path,required=True);parser.add_argument('--timeout',type=int,default=180)
    parser.add_argument('--check-ui-language', action='store_true', help='require the Win32 fixture to validate the en-US UI LANGID')
    parser.add_argument('--require-jit', action='store_true', help='verify native and interpreted retirement for each guest ABI')
    parser.add_argument('--images-dir', type=pathlib.Path, help='directory containing the project disk.img for --arch')
    parser.add_argument('--keep-disk', action='store_true', help='retain a writable disposable disk for post-shutdown verification')
    parser.add_argument('--accel', choices=('tcg', 'kvm'), default='tcg')
    parser.add_argument('--memory-mb', type=int, default=8192)
    parser.add_argument('--disk-readback-timeout', type=int, default=180,
                        help='seconds allowed per offline disk payload extraction')
    mode.add_argument('--check-child-process', action='store_true', help='launch and wait for real x86 and x64 child PEs via kernel32')
    mode.add_argument('--check-file-delete', action='store_true', help='check DeleteFileA/W NTFS mutation and errors for both guest ABIs')
    mode.add_argument('--check-file-mapping', action='store_true', help='check guest mapping flush, NTFS readback and disk synchronization in both ABIs')
    mode.add_argument('--check-file-move', action='store_true', help='check MoveFileA/W collision, sharing and persistent NTFS rename in both ABIs')
    mode.add_argument('--check-overlapped', action='store_true', help='check positional disk I/O, completion/event state and NTFS readback in both ABIs')
    mode.add_argument('--check-directory-removal', action='store_true', help='check RemoveDirectoryA/W and NTFS readback in both ABIs')
    mode.add_argument('--check-file-security', action='store_true', help='check path and handle ACL changes in both ABIs and preserve the disk')
    parser.add_argument('--power-cut-after-acl', action='store_true',
                        help='SIGKILL QEMU after the ACL probe passes, retaining only the disposable disk')
    parser.add_argument('--check-reparse-parent', action='store_true',
                        help='with --check-file-security, exercise denial through a parent marked as a reparse point')
    parser.add_argument('--check-standard-user', action='store_true',
                        help='exercise standard account access during an ACL write or retained-disk readback')
    mode.add_argument('--check-shell-copy', action='store_true', help='verify Shell32 copy to an existing file and directory in both ABIs')
    mode.add_argument('--file-security-readback', type=pathlib.Path, help='boot a retained --check-file-security disk and verify its ACLs')
    parser.add_argument('--file-security-readback-abi', choices=('32', '64', 'both'), default='both',
                        help='select the PE32 or PE32+ readback fixture on the retained disk')
    parser.add_argument('--kernel-stage', type=pathlib.Path, help='replace the kernel and loader in the temporary image with staged build-tool --build kernel outputs')
    parser.add_argument('--check-rtl-epoch', action='store_true', help='require the Win32 fixture to validate the four ntdll epoch exports')
    parser.add_argument('--check-pe-relocations', action='store_true',
                        help='require the fixture DLL to validate split-word relocations after a preferred-base conflict')
    parser.add_argument('--check-dynamic-tls', action='store_true',
                        help='require TLS callbacks and fresh TLS storage after unloading and reloading the DLL')
    parser.add_argument('--check-process-priority', action='store_true',
                        help='require setting and reading the process priority class and thread boost state')
    parser.add_argument('--check-user-apc', action='store_true',
                        help='require an alertable sleep to dispatch a queued guest APC')
    parser.add_argument('--check-gdi-metrics', action='store_true',
                        help='require metrics, background mode and point mapping on a native-backed guest memory DC')
    args=parser.parse_args()
    if args.check_reparse_parent and not args.check_file_security:
        parser.error('--check-reparse-parent requires --check-file-security')
    if args.power_cut_after_acl and (not args.check_file_security or args.check_reparse_parent):
        parser.error('--power-cut-after-acl requires an ACL write probe without --check-reparse-parent')
    if args.check_standard_user and (not (args.check_file_security or args.file_security_readback)
                                     or args.check_reparse_parent):
        parser.error('--check-standard-user requires an ACL write or readback without --check-reparse-parent')
    if args.accel == 'kvm' and args.arch != 'x86_64':
        parser.error('--accel kvm requires --arch x86_64')
    if args.memory_mb <= 0:
        parser.error('--memory-mb must be positive')
    if args.disk_readback_timeout <= 0:
        parser.error('--disk-readback-timeout must be positive')
    if args.file_security_readback_abi != 'both' and not args.file_security_readback:
        parser.error('--file-security-readback-abi requires --file-security-readback')
    if args.check_ui_language and not args.win32_runtime:
        parser.error('--check-ui-language requires --win32-runtime')
    if args.check_rtl_epoch and not args.win32_runtime:
        parser.error('--check-rtl-epoch requires --win32-runtime')
    if args.check_pe_relocations and not args.win32_runtime:
        parser.error('--check-pe-relocations requires --win32-runtime')
    if args.check_dynamic_tls and not args.win32_runtime:
        parser.error('--check-dynamic-tls requires --win32-runtime')
    if args.check_process_priority and not args.win32_runtime:
        parser.error('--check-process-priority requires --win32-runtime')
    if args.check_user_apc and not args.win32_runtime:
        parser.error('--check-user-apc requires --win32-runtime')
    if args.check_gdi_metrics and not args.win32_runtime:
        parser.error('--check-gdi-metrics requires --win32-runtime')
    spec=importlib.util.spec_from_file_location('desktop_boot',ROOT/'scripts/test-desktop-boot.py');boot=importlib.util.module_from_spec(spec);spec.loader.exec_module(boot)
    original_command=boot.command_for
    def prepare_disk(disk, out, arch):
        if args.file_security_readback:
            if disk.resolve() == args.file_security_readback.resolve():
                raise ValueError('readback must use an output directory distinct from the write run')
            subprocess.run(['cp', '--reflink=auto', '--sparse=always', str(args.file_security_readback), str(disk)], check=True)
        else:
            prepare(disk, out, arch, args.dll_init, args.win32_runtime,
                    args.advapi_runtime, args.check_ui_language, args.check_rtl_epoch, args.check_pe_relocations,
                    args.check_dynamic_tls, args.check_process_priority, args.check_user_apc, args.check_gdi_metrics,
                    args.kernel_stage, args.images_dir, args.check_child_process, args.check_file_delete, args.check_file_mapping,
                    args.check_file_move, args.check_overlapped, args.check_directory_removal, args.check_file_security,
                    args.check_shell_copy, args.check_reparse_parent, args.check_standard_user)

    def command(arch, out, *positional, **keywords):
        result = original_command(arch, out, *positional, **keywords,
                                  prepare_disk=lambda disk: prepare_disk(disk, out, arch))
        result[result.index('-m') + 1] = str(args.memory_mb)
        if args.accel == 'kvm':
            result += ['-accel', 'kvm']
            result[result.index('-cpu') + 1] = 'host'
        return result
    boot.command_for=command
    original_check=boot.check_start_menu
    standard_reboot = bool(args.check_standard_user and args.file_security_readback)
    standard_description = 'reads administrator updates and is denied WRITE_DAC on the untouched peer'

    def login_standard_user(qmp, out):
        time.sleep(2)
        qmp.call('screendump', filename=str(out / 'acl-reboot-login.ppm'))
        qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': 580 * 32767 // 1023}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': 350 * 32767 // 767}}])
        for down in (True, False):
            qmp.call('input-send-event', events=[{'type': 'btn', 'data': {'button': 'left', 'down': down}}])
            time.sleep(.2)
        qmp.call('human-monitor-command', **{'command-line': 'sendkey ret 60'})

    def interaction(qmp,out,screen,*a):
        initial=original_check(qmp,out,screen,*a)
        if not initial['passed']:return initial
        semantic_check = ('checks CreateProcessA/W, both waits and distinct child exit codes'
                          if args.check_child_process else
                          'checks inline overlapped reads, writes, counts and event' if args.check_overlapped else
                          'checks RemoveDirectoryA/W with empty, nonempty, file and locked targets'
                          if args.check_directory_removal else
                          'checks Shell32 copy status, abort output and copied file contents' if args.check_shell_copy else
                          'rejects ACL reads and writes through a parent marked as a reparse point'
                          if args.check_reparse_parent else
                          'checks file security access, partial queries and preserved descriptor fields'
                          if args.check_file_security else 'checks persisted target and adjacent ACLs'
                          if args.file_security_readback else None)
        prefix = 'aclstd' if standard_reboot else 'aclread' if args.file_security_readback else 'btl'
        programs = (f'{prefix}32', f'{prefix}64')
        if args.file_security_readback_abi != 'both':
            programs = (f'{prefix}{args.file_security_readback_abi}',)
        if standard_reboot:
            semantic_check = standard_description
        result=check(qmp,out,screen,verify_exit_code=args.win32_runtime or args.check_child_process or args.check_file_delete or args.check_file_mapping or args.check_file_move,require_jit=args.require_jit,
                     semantic_check=semantic_check, semantic_programs=programs,
                     file_security=bool(args.check_file_security or args.file_security_readback or args.check_shell_copy),
                     host_arch=args.arch)
        if args.check_standard_user and not standard_reboot and result['passed']:
            standard = check(qmp, out, screen, require_jit=args.require_jit,
                             semantic_check=standard_description,
                             semantic_programs=('aclstd32', 'aclstd64'), file_security=True,
                             host_arch=args.arch, switch_standard_user=True)
            result['passed'] = standard['passed']
            result['checks'].extend(standard['checks'])
            result['account_stage'] = standard['account_stage']
        result['fixture_runner_sha256']=hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest()
        result['mode']='advapi-runtime' if args.advapi_runtime else 'win32-runtime' if args.win32_runtime else 'dll-init' if args.dll_init else 'nt-services'
        if args.check_file_security or args.file_security_readback:
            result['mode'] = 'file-security-readback' if args.file_security_readback else 'file-security-write'
            if args.check_reparse_parent:
                result['mode'] = 'file-security-reparse-parent'
                result['reparse_parent_expected_win32_error'] = 120
            if args.check_standard_user:
                result['mode'] = ('file-security-standard-user-readback' if standard_reboot
                                  else 'file-security-standard-user')
            if args.file_security_readback:
                result['readback_disk'] = str(args.file_security_readback.resolve())
        if args.check_child_process:
            result['mode'] = 'child-process'
            result['expected_child_exit_codes'] = {api: code for api, _, code, _, _ in CHILD_CASES}
        if args.check_file_delete:
            result['mode'] = 'file-delete'
            for record in result['checks']:
                record['name'] = record['name'].replace('loads from NTFS and reads real file bytes into console', 'unlinks an NTFS file and verifies error responses')
        if args.check_file_mapping:
            result['mode'] = 'file-mapping'
            for record in result['checks']:
                record['name'] = record['name'].replace('loads from NTFS and reads real file bytes into console', 'flushes a mapped view, reads the changed byte and synchronizes NTFS')
        if args.check_file_move:
            result['mode'] = 'file-move'
            for record in result['checks']:
                record['name'] = record['name'].replace('loads from NTFS and reads real file bytes into console', 'checks MoveFileA/W, sharing, collision and renamed contents')
        if args.check_overlapped:
            result['mode'] = 'overlapped'
        if args.check_directory_removal:
            result['mode'] = 'directory-removal'
        if args.check_shell_copy:
            result['mode'] = 'shell-copy'
        if args.advapi_runtime:
            result['apis']=['RegCreateKeyW','RegSetValueExW','RegQueryValueExW','RegCloseKey','ConvertStringSidToSidW','IsValidSid','GetLengthSid','CryptAcquireContextW','CryptCreateHash','CryptHashData','CryptGetHashParam','CryptDestroyHash','CryptReleaseContext','OpenSCManagerW','CreateServiceW','QueryServiceConfigW','QueryServiceStatusEx','DeleteService','CloseServiceHandle']
            result['fixture_sha256']={n:hashlib.sha256((args.advapi_runtime/n).read_bytes()).hexdigest() for n in ('btl32.exe','btl64.exe')}
            result['dll_source']='production system tree: System32/SysX64 and SysWOW64'
            for record in result['checks']:
                record['name']=record['name'].replace('loads from NTFS and reads real file bytes into console','passes ADVAPI assertions before writing its completion marker')
        if args.win32_runtime:
            result['apis']=list(WIN32_APIS + RTL_INTEGER_APIS)
            result['i386_apis'] = list(I386_ATOMIC_APIS)
            if args.check_rtl_epoch:
                result['apis'].extend(RTL_EPOCH_APIS)
            if args.check_ui_language:
                result['apis'].append(UI_LANGUAGE_API)
            if args.check_pe_relocations:
                result['dll_relocations'] = ['HIGH', 'LOW', 'HIGHADJ']
            if args.check_dynamic_tls:
                result['dynamic_tls'] = ['process attach callback', 'DLL unload', 'fresh template after reload']
            if args.check_process_priority:
                result['apis'].extend(PRIORITY_APIS)
            if args.check_user_apc:
                result['apis'].extend(APC_APIS)
            if args.check_gdi_metrics:
                result['apis'].extend(GDI_APIS)
            result['instructions']=['BSWAP', 'CMPXCHG (without LOCK)', 'XADD (without LOCK)',
                                    'PSHUFLW', 'PSHUFHW', 'PSRLDQ', 'PSLLDQ',
                                    'LOCK OR', 'LOCK AND', 'LOCK XOR']
            x64_folder = 'System32' if args.arch == 'x86_64' else 'SysX64'
            result['dll_source']=f'production image Windows/{x64_folder} and Windows/SysWOW64'
        (out/'guest-programs.json').write_text(json.dumps(result,indent=2)+'\n');return result
    boot.check_start_menu=interaction
    options=SimpleNamespace(output=args.output,timeout=args.timeout,cpus=4,gpu='virtio',format='ntfs',launcher='qemu',input_rounds=1,images_dir=args.images_dir,keep_disk=args.keep_disk or args.check_file_mapping or args.check_file_move or args.check_overlapped or args.check_directory_removal or args.check_file_security or args.check_shell_copy)
    options.memory_gib = 4 if args.memory_mb == 4096 else 8
    options.power_cut_after_interaction = args.power_cut_after_acl
    if standard_reboot:
        options.login_action = login_standard_user
    passed = boot.run(args.arch,options)
    if args.check_reparse_parent and passed:
        out = args.output.resolve() / args.arch
        before = json.loads((out / 'reparse-parent-before.json').read_text())
        after = reparse_fixture_records(out / 'disk.img')
        result = {'passed': before == after and bool(after['parent_flags'] & 0x400),
                  'before': before, 'after': after}
        (out / 'reparse-parent-readback.json').write_text(json.dumps(result, indent=2) + '\n')
        passed = result['passed']
    disk_readback_timeout = args.disk_readback_timeout
    if args.check_file_mapping:
        passed = verify_disk_payload(args.output.resolve() / args.arch, passed, 'mapped', b'Q' + b'x' * 4095,
                                     timeout=disk_readback_timeout)
    if args.check_file_move:
        passed = verify_disk_payload(args.output.resolve() / args.arch, passed, 'moved', b'Renamed NTFS payload\n',
                                     timeout=disk_readback_timeout)
    if args.check_overlapped:
        passed = verify_disk_payload(args.output.resolve() / args.arch, passed, 'overlapped', b'abcXYfgh',
                                     timeout=disk_readback_timeout)
    if args.check_directory_removal:
        passed = verify_directory_removal(args.output.resolve() / args.arch, passed)
    if args.check_shell_copy:
        paths = [path for bits in (32, 64) for path in
                 (f'/tests/shell-copy-{bits}.dat', f'/tests/shell-out-{bits}/shell-src-{bits}.dat')]
        passed = verify_disk_payload(args.output.resolve() / args.arch, passed, 'shell-copy', b'copy',
                                     timeout=disk_readback_timeout, paths=paths)
    return 0 if passed else 1
if __name__=='__main__':raise SystemExit(main())
