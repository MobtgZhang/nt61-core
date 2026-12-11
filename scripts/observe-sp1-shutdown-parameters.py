#!/usr/bin/env python3
"""Observe SP1 AMD64 shutdown parameter APIs across the client and BaseSrv."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
import unicorn
from unicorn import x86_const as x86


STOP, CSR_CALL, STACK, DATA = 0x100000, 0x100100, 0x102e08, 0x103000
TEB, THREAD, PROCESS = DATA, DATA + 0x400, DATA + 0x800
MESSAGE = DATA + 0xa00
SET, GET = 0x1000c, 0x1000d
REFERENCES = {
    'KernelBase.dll': '21aa4779fc21e762178517268c95467238c92851ad9160bffc36b2379c58337f',
    'kernel32.dll': '182351570856cd6eedd9df7e2fb8ab76bd4d8fc70be11ad5de6484cfd70c21c6',
    'basesrv.dll': '18d8a4780a2baa6cef7fbbbda0ef6bf2dadf146e1e578a618dd5859e8adbf1a8',
    'csrsrv.dll': '0ec86d578c0b1703b89c24ae0fee2cd91dd869bd4a97949a4b29ae57d490f890',
}


def emulator():
    machine = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    machine.mem_map(STOP, 0x4000)
    return machine


def load(machine, path):
    binary = path.read_bytes()
    assert hashlib.sha256(binary).hexdigest() == REFERENCES[path.name], path
    image = pefile.PE(data=binary)
    assert image.FILE_HEADER.Machine == 0x8664
    base = image.OPTIONAL_HEADER.ImageBase
    machine.mem_map(base, image.OPTIONAL_HEADER.SizeOfImage)
    machine.mem_write(base, image.get_memory_mapped_image())
    return image


def call(machine, address, first, second=0):
    machine.mem_write(STACK, struct.pack('<Q', STOP))
    machine.reg_write(x86.UC_X86_REG_RSP, STACK)
    machine.reg_write(x86.UC_X86_REG_RCX, first)
    machine.reg_write(x86.UC_X86_REG_RDX, second)
    machine.emu_start(address, STOP, count=256)
    assert machine.reg_read(x86.UC_X86_REG_RIP) == STOP
    assert machine.reg_read(x86.UC_X86_REG_RSP) == STACK + 8
    return machine.reg_read(x86.UC_X86_REG_EAX)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('client_system32', type=Path)
    parser.add_argument('csr_system32', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()

    server = emulator()
    with load(server, args.csr_system32 / 'basesrv.dll') as basesrv, \
            load(server, args.csr_system32 / 'csrsrv.dll') as csrsrv:
        handlers = {SET: basesrv.OPTIONAL_HEADER.ImageBase + 0x51c0,
                    GET: basesrv.OPTIONAL_HEADER.ImageBase + 0x51f8}
        initialize_level = csrsrv.OPTIONAL_HEADER.ImageBase + 0x62ca
        assert server.mem_read(initialize_level, 7) == bytes.fromhex('c7 43 78 80 02 00 00')
    server.reg_write(x86.UC_X86_REG_GS_BASE, TEB)
    for address, pointer in ((TEB + 0x30, TEB), (TEB + 0x70, THREAD), (THREAD + 0x38, PROCESS)):
        server.mem_write(address, struct.pack('<Q', pointer))
    server.reg_write(x86.UC_X86_REG_RBX, PROCESS)
    server.emu_start(initialize_level, initialize_level + 7, count=1)

    client = emulator()
    exports = {}
    for dll, name in (('KernelBase.dll', 'SetProcessShutdownParameters'),
                      ('kernel32.dll', 'GetProcessShutdownParameters')):
        with load(client, args.client_system32 / dll) as image:
            export = next(symbol for symbol in image.DIRECTORY_ENTRY_EXPORT.symbols if symbol.name == name.encode())
            assert export.forwarder is None
            imports = [symbol for library in image.DIRECTORY_ENTRY_IMPORT for symbol in library.imports
                       if symbol.name == b'CsrClientCallServer']
            assert len(imports) == 1
            client.mem_write(imports[0].address, struct.pack('<Q', CSR_CALL))
            exports[name] = {'address': image.OPTIONAL_HEADER.ImageBase + export.address,
                             'rva': export.address, 'ordinal': export.ordinal}

    server_statuses = []

    def exchange(machine, address, size, _):
        assert size == 1 and address == CSR_CALL
        message = machine.reg_read(x86.UC_X86_REG_RCX)
        api = machine.reg_read(x86.UC_X86_REG_R8)
        assert machine.reg_read(x86.UC_X86_REG_RDX) == 0
        assert machine.reg_read(x86.UC_X86_REG_R9) == 8
        server.mem_write(MESSAGE + 0x40, bytes(machine.mem_read(message + 0x40, 8)))
        status = call(server, handlers[api], MESSAGE)
        machine.mem_write(message + 0x34, struct.pack('<I', status))
        machine.mem_write(message + 0x40, bytes(server.mem_read(MESSAGE + 0x40, 8)))
        server_statuses.append(status)
        machine.reg_write(x86.UC_X86_REG_EAX, status)

    client.mem_write(CSR_CALL, b'\xc3')
    client.hook_add(unicorn.UC_HOOK_CODE, exchange, begin=CSR_CALL, end=CSR_CALL)
    client.reg_write(x86.UC_X86_REG_GS_BASE, TEB)
    client.mem_write(TEB + 0x68, struct.pack('<I', 0xbeef))
    observations = []
    level, flags = 0x280, 0
    cases = [None] + [(new_level, new_flags)
                      for new_level in (0, 0xff, 0x280, 0x37f, 0x400, 0xffffffff)
                      for new_flags in (1, 2, 3, 0x80000000, 0xffffffff, 0)]
    for case in cases:
        server_statuses.clear()
        setter_result = None
        if case is not None:
            setter_result = call(client, exports['SetProcessShutdownParameters']['address'], *case)
            assert setter_result == 1
            if not (case[1] & ~1):
                level, flags = case
            assert server_statuses == [int(bool(case[1] & ~1))]
        getter_result = call(client, exports['GetProcessShutdownParameters']['address'], PROCESS, PROCESS + 4)
        actual = struct.unpack('<II', client.mem_read(PROCESS, 8))
        last_error, = struct.unpack('<I', client.mem_read(TEB + 0x68, 4))
        assert (getter_result, actual, last_error, server_statuses[-1]) == (1, (level, flags), 0xbeef, 0)
        observations.append({'input': case, 'setter_result': setter_result, 'getter_result': getter_result,
                             'output': actual, 'last_error': last_error, 'csr_statuses': server_statuses.copy()})
    report = {'reference_sha256': REFERENCES, 'client_exports': exports,
              'basesrv_dispatch_rvas': {'set': 0x51c0, 'get': 0x51f8}, 'cases': len(observations),
              'scope': 'Original AMD64 client and server instructions with an emulated CSR message exchange',
              'observations': observations}
    args.output.write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
