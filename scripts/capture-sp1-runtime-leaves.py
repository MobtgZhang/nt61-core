#!/usr/bin/env python3
"""Capture original SP1 UUID, RPC binding string and WinMM results for guest tests."""

import argparse
from collections import deque
import hashlib
from pathlib import Path
import random
import struct

import pefile
import unicorn
from unicorn.x86_const import (UC_X86_REG_EAX, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX,
                               UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_EFLAGS,
                               UC_X86_REG_RIP, UC_X86_REG_RSP, UC_X86_REG_EIP, UC_X86_REG_ESP,
                               UC_X86_REG_GS_BASE)


RPC_HASHES = {
    "System32": "90afcc2a60350ece27e75e76459132ef0fa28ef283ce88fced4b82735a93ecda",
    "SysWOW64": "9f9a23dc2587e88c1bf671e9e147f134242002288e22e1c57881f3ed721f4296",
}
WINMM_HASHES = {
    "System32": "81fc06f306f620845d7dd8d06e706309e70bc89b589c81f3478302a3f5f73431",
    "SysWOW64": "c36a45bc2448df30cd17bd2f8a17fc196fafb685612cacceb22dc7b58515c201",
}
CP1252_HASH = "e2634ee32da7977d762d2d45be2053309ee718572a7d8bb0034180dc1b0b6b76"
NTDLL_HASH = "91e3d98ad3119e8addf8d2aa1dd6795162842fff7101e4c70c5137e847b4ff50"
NTDLL_I386_HASH = "ea1e16247c848c8c171c4cd1fa17bc5a018a1fcb0c0dac25009066b6667b8eef"
BINARY = ("UuidCompare", "UuidEqual")
UNARY = ("UuidHash", "UuidIsNil")


def map_image(emulator, path, digest, machine):
    blob = path.read_bytes()
    if hashlib.sha256(blob).hexdigest() != digest:
        raise ValueError(f"unexpected SP1 file hash: {path}")
    with pefile.PE(data=blob) as image:
        if (image.FILE_HEADER.Machine, image.OPTIONAL_HEADER.Magic) != machine:
            raise ValueError(f"unexpected SP1 PE architecture: {path}")
        base = image.OPTIONAL_HEADER.ImageBase
        emulator.mem_map(base, (image.OPTIONAL_HEADER.SizeOfImage + 0xfff) & ~0xfff)
        emulator.mem_write(base, image.get_memory_mapped_image())
        exports = {item.name.decode("ascii"): base + item.address
                   for item in image.DIRECTORY_ENTRY_EXPORT.symbols if item.name and not item.forwarder}
        imports = {(module.dll.lower(), item.name): item.address for module in getattr(image, "DIRECTORY_ENTRY_IMPORT", [])
                   for item in module.imports if item.name}
    return exports, imports


def cases(name):
    nil = bytes(16)
    if name in UNARY:
        yield None, None
        yield nil, None
        for position in range(16):
            for value in (1, 0x7f, 0x80, 0xff):
                yield (nil[:position] + bytes([value]) + nil[position + 1:]), None
    else:
        sample = bytes(range(16))
        yield from ((None, None), (nil, None), (None, nil), (None, sample), (sample, None))
        yield sample, sample
        for first, second in ((0, 1), (4, 5), (6, 7)):
            left, right = bytearray(nil), bytearray(nil)
            left[first], right[second] = 0xff, 1
            yield bytes(left), bytes(right)
        rng = random.Random(0x7601)
        for index in range(76):
            left = rng.randbytes(16)
            right = bytearray(left)
            right[index % 16] ^= rng.randrange(1, 256)
            yield (left, bytes(right)) if index % 2 else (bytes(right), left)


def capture_rpc(windows, directory):
    x64 = directory == "System32"
    machine = (0x8664, 0x20b) if x64 else (0x014c, 0x10b)
    emulator = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64 if x64 else unicorn.UC_MODE_32)
    rpc, imports = map_image(emulator, windows / directory / "rpcrt4.dll", RPC_HASHES[directory], machine)
    if x64:
        ntdll, _ = map_image(emulator, windows / directory / "ntdll.dll", NTDLL_HASH, machine)
        emulator.mem_write(imports[b"ntdll.dll", b"memcmp"], struct.pack("<Q", ntdll["memcmp"]))
    scratch = 0x10000000
    emulator.mem_map(scratch, 0x4000)
    stack, stop = scratch + 0x1f08, scratch + 0x3000
    pc, sp = (UC_X86_REG_RIP, UC_X86_REG_RSP) if x64 else (UC_X86_REG_EIP, UC_X86_REG_ESP)
    first_buffer, second_buffer, status = scratch + 1, scratch + 0x21, scratch + 0x43
    for name in (*BINARY, *UNARY):
        for left, right in cases(name):
            if left is not None:
                emulator.mem_write(first_buffer, left)
            if right is not None:
                emulator.mem_write(second_buffer, right)
            left_pointer = first_buffer if left is not None else 0
            right_pointer = second_buffer if right is not None else 0
            arguments = (left_pointer, right_pointer, status) if name in BINARY else (left_pointer, status)
            emulator.mem_write(status - 1, b"\xa5" * 6)
            emulator.reg_write(UC_X86_REG_EFLAGS, 2)
            emulator.reg_write(sp, stack)
            if x64:
                emulator.mem_write(stack, struct.pack("<Q", stop))
                for register, argument in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8), arguments):
                    emulator.reg_write(register, argument)
            else:
                emulator.mem_write(stack, struct.pack(f"<{1 + len(arguments)}I", stop, *arguments))
            emulator.emu_start(rpc[name], stop, count=5000)
            expected_sp = stack + (8 if x64 else 4 * (1 + len(arguments)))
            if emulator.reg_read(pc) != stop or emulator.reg_read(sp) != expected_sp:
                raise ValueError(f"{directory}/{name} did not return normally")
            mask = 0xffff if name == "UuidHash" else 0xffffffff
            value = emulator.reg_read(UC_X86_REG_RAX if x64 else UC_X86_REG_EAX) & mask
            sentinel = emulator.mem_read(status - 1, 6).hex()
            yield (directory, name, "-" if left is None else left.hex(),
                   "-" if right is None else right.hex(), f"{value:08x}", sentinel)


def fourcc_cases():
    common = ("", "x", "aB", "Avi", "rIfF", "waveextra", "\t\x7f\x01z", "a\0bcd",
              "abcd\0ef", "0000", " \r\n", "abcdefghijklmnop" * 16)
    flags = (0, 0x10, 0x80000002, 0xffffffff)
    for name, values, codec in (
        ("mmioStringToFOURCCA", (*common, None, "AZaz", "\x01\x1f\x7f!", "RIFF "), "ascii"),
        ("mmioStringToFOURCCW", (*common, "é€", "ａｖｉ", "Ａ！ｚ", "你好Z", "😀ab", "\ud800x", "ABCD你好"), "utf-16le"),
    ):
        for value in values:
            for flag in flags:
                yield name, flag, None if value is None else (value + "\0").encode(codec, "surrogatepass")
    for value in (b"\xff\0", b"\x80\x81\x9f\0", b"a\xe9Z\xfe", b"\xa0 \x99\x96long\0"):
        for flag in (0, 0x80000002):
            yield "mmioStringToFOURCCA", flag, value


def capture_fourcc(windows, directory):
    x64 = directory == "System32"
    machine = (0x8664, 0x20b) if x64 else (0x014c, 0x10b)
    emulator = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64 if x64 else unicorn.UC_MODE_32)
    winmm, imports = map_image(emulator, windows / directory / "winmm.dll", WINMM_HASHES[directory], machine)
    codepage = (windows / "System32" / "C_1252.NLS").read_bytes()
    if hashlib.sha256(codepage).hexdigest() != CP1252_HASH:
        raise ValueError("unexpected SP1 CP1252 mapping")
    header = struct.unpack_from("<H", codepage)[0]
    width, = struct.unpack_from("<H", codepage, header * 2)
    wide_to_ansi = codepage[(header + 1 + width) * 2:]
    ansi_to_wide = struct.unpack_from("<256H", codepage, (header + 1) * 2)
    if len(wide_to_ansi) != 65536:
        raise ValueError("invalid SP1 single-byte case fixture")
    scratch = 0x10000000
    emulator.mem_map(scratch, 0x6000)
    stack, stop, input_buffer, heap_buffer = scratch + 0x1f08, scratch + 0x2000, scratch + 0x3001, scratch + 0x4000
    pc, sp, result = (UC_X86_REG_RIP, UC_X86_REG_RSP, UC_X86_REG_RAX) if x64 else (UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_EAX)
    ptr = "<Q" if x64 else "<I"
    dependencies = {}
    for index, (module, name, argc) in enumerate((
        (b"user32.dll", b"CharUpperA", 1), (b"kernel32.dll", b"HeapAlloc", 3),
        (b"kernel32.dll", b"HeapFree", 3), (b"ntdll.dll", b"RtlUnicodeToMultiByteN", 5),
    )):
        address = stop + 16 * (index + 1)
        emulator.mem_write(address, b"\xc3" if x64 else struct.pack("<BH", 0xc2, argc * 4))
        emulator.mem_write(imports[module, name], struct.pack(ptr, address))
        dependencies[address] = name, argc

    def run_dependency(uc, address, _size, _data):
        name, argc = dependencies[address]
        call_stack = uc.reg_read(sp)
        if x64:
            args = [uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)]
            if argc == 5:
                args.append(struct.unpack(ptr, uc.mem_read(call_stack + 0x28, 8))[0])
        else:
            args = struct.unpack(f"<{argc}I", uc.mem_read(call_stack + 4, argc * 4))
        if name == b"CharUpperA":
            value = args[0]
            if not 0 < value < 256:
                raise ValueError("unexpected CharUpperA input")
            upper = chr(ansi_to_wide[value]).upper()
            if len(upper) == 1 and ord(upper) in ansi_to_wide:
                value = ansi_to_wide.index(ord(upper))
        elif name == b"HeapAlloc":
            if not 0 < args[2] <= 0x1000:
                raise ValueError("reference heap allocation exceeds scratch space")
            value = heap_buffer
        elif name == b"HeapFree":
            if args[2] != heap_buffer:
                raise ValueError("reference freed an unexpected pointer")
            value = 1
        else:
            destination, capacity, written, source, size = args[:5]
            text = bytes(wide_to_ansi[unit] for (unit,) in struct.iter_unpack("<H", uc.mem_read(source, size)))
            if destination != heap_buffer or len(text) > capacity:
                raise ValueError("unexpected reference conversion buffer")
            uc.mem_write(destination, text)
            uc.mem_write(written, struct.pack("<I", len(text)))
            value = 0
        uc.reg_write(result, value)

    emulator.hook_add(unicorn.UC_HOOK_CODE, run_dependency, begin=min(dependencies), end=max(dependencies))
    for name, flags, encoded in fourcc_cases():
        pointer = 0
        if encoded is not None:
            emulator.mem_write(input_buffer, b"\xa5" * 1024)
            emulator.mem_write(input_buffer, encoded)
            pointer = input_buffer
        emulator.reg_write(UC_X86_REG_EFLAGS, 2)
        emulator.reg_write(sp, stack)
        if x64:
            emulator.mem_write(stack, struct.pack("<Q", stop))
            emulator.reg_write(UC_X86_REG_RCX, pointer)
            emulator.reg_write(UC_X86_REG_RDX, flags)
        else:
            emulator.mem_write(stack, struct.pack("<3I", stop, pointer, flags))
        emulator.emu_start(winmm[name], stop, count=8000)
        if emulator.reg_read(pc) != stop or emulator.reg_read(sp) != stack + (8 if x64 else 12):
            raise ValueError(f"{directory}/{name} did not return normally")
        value = emulator.reg_read(result) & 0xffffffff
        yield directory, name, f"{flags:08x}", "-" if encoded is None else encoded.hex(), f"{value:08x}"


def capture_binding(windows, directory, parsing=False, protocols=False):
    x64 = directory == "System32"
    machine = (0x8664, 0x20b) if x64 else (0x014c, 0x10b)
    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64 if x64 else unicorn.UC_MODE_32)
    exports, imports = map_image(uc, windows / directory / "rpcrt4.dll", RPC_HASHES[directory], machine)
    if x64 and protocols:
        ntdll, _ = map_image(uc, windows / directory / "ntdll.dll", NTDLL_HASH, machine)
        uc.mem_write(imports[b"ntdll.dll", b"memcmp"], struct.pack("<Q", ntdll["memcmp"]))
    # The pinned images use these globals for the RPC initialization flag and temporary heap callbacks.
    uc.mem_write(0x7ff7feef2b0 if x64 else 0x7dc100f8, struct.pack("<I", 1))
    scratch = 0x10000000
    uc.mem_map(scratch, 0x30000)
    stack, stop, heap = scratch + 0x3f08, scratch + 0x4000, scratch + 0x10000
    pc, sp, result = (UC_X86_REG_RIP, UC_X86_REG_RSP, UC_X86_REG_RAX) if x64 else (UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_EAX)
    registers = (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)
    fmt, width = ("<Q", 8) if x64 else ("<I", 4)
    dependencies, live = {}, set()
    next_address = heap

    def pointer(address):
        return struct.unpack(fmt, uc.mem_read(address, width))[0]

    def text(address, unit):
        if not address:
            return b""
        buffer = bytearray()
        for offset in range(0, 1024, unit):
            char = uc.mem_read(address + offset, unit)
            if not any(char):
                return bytes(buffer)
            buffer.extend(char)
        raise ValueError("unterminated reference string")

    def allocate(length):
        nonlocal next_address
        if not 0 <= length <= 0x2000 or next_address + max(1, length) > scratch + 0x30000:
            raise ValueError(f"reference binding exceeded bounded heap: {length}")
        address = next_address
        next_address += (max(1, length) + 15) & ~15
        live.add(address)
        return address

    hooks = {
        b"HeapAlloc": 3, b"HeapFree": 3, b"lstrlenA": 1, b"lstrlenW": 1,
        b"RtlUnicodeToMultiByteSize": 3, b"RtlUnicodeToMultiByteN": 5,
        b"RtlMultiByteToUnicodeN": 5, b"memcpy": 3, b"memmove": 3,
        b"RtlInitAnsiString": 2, b"RtlAnsiStringToUnicodeString": 3, b"RtlFreeUnicodeString": 1,
        b"RpcTempAlloc": 1, b"RpcTempFree": 1,
        b"_wcsicmp": 2, b"_wcsnicmp": 3,
    }
    imports[b"rpcrt4.dll", b"RpcTempAlloc"] = 0x7ff7feef438 if x64 else 0x7dc101e8
    imports[b"rpcrt4.dll", b"RpcTempFree"] = 0x7ff7feef440 if x64 else 0x7dc101ec
    for (_, name), iat in imports.items():
        if name in hooks:
            argc = hooks[name]
            address = stop + 16 * (len(dependencies) + 1)
            pop = 0 if name in (b"memcpy", b"memmove", b"_wcsicmp", b"_wcsnicmp") else argc * 4
            uc.mem_write(address, b"\xc3" if x64 or not pop else struct.pack("<BH", 0xc2, pop))
            uc.mem_write(iat, struct.pack(fmt, address))
            dependencies[address] = name, argc

    def call_dependency(_uc, address, _size, _data):
        name, argc = dependencies[address]
        call_stack = uc.reg_read(sp)
        if x64:
            args = [uc.reg_read(reg) for reg in registers[:argc]]
            args.extend(pointer(call_stack + 0x28 + index * 8) for index in range(max(0, argc - 4)))
        else:
            args = [pointer(call_stack + 4 + index * 4) for index in range(argc)]
        value = 0
        if name == b"HeapAlloc":
            value = allocate(args[2])
        elif name == b"RpcTempAlloc":
            value = allocate(args[0])
        elif name == b"RpcTempFree":
            live.remove(args[0])
        elif name == b"HeapFree":
            if args[2]:
                live.remove(args[2])
                value = 1
        elif name in (b"lstrlenA", b"lstrlenW"):
            unit = 2 if name.endswith(b"W") else 1
            value = len(text(args[0], unit)) // unit
        elif name in (b"_wcsicmp", b"_wcsnicmp"):
            left, right = (text(address, 2).decode("utf-16le").lower() for address in args[:2])
            if name == b"_wcsnicmp":
                left, right = left[:args[2]], right[:args[2]]
            value = ((left > right) - (left < right)) & 0xffffffff
        elif name in (b"memcpy", b"memmove"):
            dest, source, length = args
            if length > 0x2000:
                raise ValueError("reference copy exceeds scratch space")
            uc.mem_write(dest, bytes(uc.mem_read(source, length)))
            value = dest
        elif name == b"RtlUnicodeToMultiByteSize":
            dest, source, length = args
            size = len(bytes(uc.mem_read(source, length)).decode("utf-16le").encode("cp1252"))
            uc.mem_write(dest, struct.pack("<I", size))
        elif name == b"RtlInitAnsiString":
            dest, source = args
            length = len(text(source, 1))
            uc.mem_write(dest, struct.pack("<HH", length, length + bool(source)) + b"\0" * (width - 4)
                         + struct.pack(fmt, source))
        elif name == b"RtlAnsiStringToUnicodeString":
            dest, source, alloc = args
            length = struct.unpack("<H", uc.mem_read(source, 2))[0]
            converted = bytes(uc.mem_read(pointer(source + width), length)).decode("cp1252").encode("utf-16le")
            if not alloc:
                raise ValueError("unexpected caller-allocated conversion")
            buffer = allocate(len(converted) + 2)
            uc.mem_write(buffer, converted + b"\0\0")
            uc.mem_write(dest, struct.pack("<HH", len(converted), len(converted) + 2) + b"\0" * (width - 4)
                         + struct.pack(fmt, buffer))
        elif name == b"RtlFreeUnicodeString":
            live.remove(pointer(args[0] + width))
        else:
            dest, capacity, written, source, length = args
            source_codec, dest_codec = ("cp1252", "utf-16le") if name == b"RtlMultiByteToUnicodeN" else ("utf-16le", "cp1252")
            converted = bytes(uc.mem_read(source, length)).decode(source_codec).encode(dest_codec)
            if len(converted) > capacity:
                raise ValueError("reference conversion exceeds output space")
            uc.mem_write(dest, converted)
            if written:
                uc.mem_write(written, struct.pack("<I", len(converted)))
        uc.reg_write(result, value)

    uc.hook_add(unicorn.UC_HOOK_CODE, call_dependency, begin=min(dependencies), end=max(dependencies))
    recent = deque(maxlen=12)
    uc.hook_add(unicorn.UC_HOOK_CODE, lambda _uc, address, _size, _data: recent.append(hex(address)))

    def run(name, args, description):
        uc.reg_write(UC_X86_REG_EFLAGS, 2)
        uc.reg_write(sp, stack)
        if x64:
            uc.mem_write(stack, struct.pack(f"<{5 + len(args[4:])}Q", stop, 0, 0, 0, 0, *args[4:]))
            for reg, value in zip(registers, args):
                uc.reg_write(reg, value)
        else:
            uc.mem_write(stack, struct.pack(f"<{1 + len(args)}I", stop, *args))
        try:
            uc.emu_start(exports[name], stop, count=30000)
        except (unicorn.UcError, ValueError) as error:
            raise ValueError(f"{directory}/{name} {description}: {error} after {list(recent)}") from error
        if uc.reg_read(pc) != stop or uc.reg_read(sp) != stack + (8 if x64 else 4 * (1 + len(args))):
            raise ValueError(f"{directory}/{name} did not return normally")
        return uc.reg_read(result) & 0xffffffff

    def answer(dest, unit):
        address = pointer(dest)
        if uc.mem_read(dest - 1, 1) != b"\xa5" or uc.mem_read(dest + width, 1) != b"\xa5":
            raise ValueError("reference RPC overwrote output guards")
        if address in live:
            return (text(address, unit) + b"\0" * unit).hex()
        if address == int.from_bytes(b"\xa5" * width, "little"):
            return "preserved"
        if address == 0:
            return "null"
        raise ValueError(f"reference RPC returned unexpected pointer: {address:#x}")

    def reset():
        nonlocal next_address
        live.clear()
        uc.mem_write(heap, b"\0" * (next_address - heap))
        next_address = heap

    if protocols:
        names = ("", "ncalrpc", "NCALRPC", "ncacn_ip_tcp", "ncacn_np", "ncacn_http", "ncadg_ip_udp",
                 "ncadg_cluster", "ncacn_nb_tcp", "ncacn_nb_ipx", "ncacn_nb_nb", "ncacn_spx", "ncadg_ipx",
                 "ncacn_at_dsp", "ncacn_vns_spp", "ncacn_dnet_nsp", "ncacn_mq", "ncacn_hvsocket",
                 "ncadg_mq", "ncacn_ip_udp", "ncalrpc ", " ncalrpc", "ncalrp", "ncacn_ip_tcp:host",
                 "ncacn_ip_tcp\0ignored", "ncacn_httP", "ncalrpcé", "ncalrpc" + "a" * 256,
                 "ncacn_", "ncadg_", "ncacn", "ncACn_ip_tcp", "ncacn_IP_TCP", "ncacn_é", "ncadg_CLUSTER")
        for name, codec in (("RpcNetworkIsProtseqValidA", "cp1252"), ("RpcNetworkIsProtseqValidW", "utf-16le")):
            for protocol in names:
                source = scratch + 0x5001
                encoded = (protocol + "\0").encode(codec)
                uc.mem_write(source, encoded)
                status = run(name, [source], protocol)
                reset()
                yield directory, name, encoded.hex(), str(status)
        return

    if parsing:
        inputs = (None, "", ":", "ncalrpc:", "host", "ncalrpc:host[]", "ncalrpc:host[local]",
                  "ncacn_ip_tcp:127.0.0.1[135,Security=anonymous]", "ncalrpc:[,foo=x,bar=y]",
                  "ncalrpc:[endpoint=local,foo=x]", "ncalrpc:[foo=x,endpoint=local]", "ncalrpc:[foo=x]",
                  "ncalrpc:[local,]", "ncalrpc:[a,b,c]", "ncalrpc:[a,endpoint=b]", "ncalrpc:[endpoint=a,endpoint=b]",
                  "a:b:c", "a:b]", "a:b[c", "a:b[c]tail", "a:b[c][d]", "a:b[,[c]]", "a:b[,,]",
                  "bogus@ncalrpc:", "@ncalrpc:", "00000000-0000-0000-0000-000000000000@ncalrpc:",
                  "ABCDEF01-2345-6789-ABCD-EF0123456789@ncalrpc:café[local,opt=x]",
                  r"ncalrpc:foo\[bar\]\@\:\,[ep\,2,opt=x\,y]", r"proto\::network[ep\\,opt=x\]]",
                  r"a\z:b\q[c\n,key=\v]", "u@no-protocol", "a:b@c[d]", "a[b:c]", "x[a]", "a:b[c[d]",
                  "a:b[c,", "a:b[=x]", "a:b[Endpoint=A]", "a:b[ endpoint =A ]", "a:b[endpoint=]",
                  r"a:b[ep\=value,key=x]", r"a:b[end\point=A]", "a:b[ep, raw ,flag]", "a:b[]:x")
        for name, codec, unit in (("RpcStringBindingParseA", "cp1252", 1), ("RpcStringBindingParseW", "utf-16le", 2)):
            for binding, mask in [(value, 31) for value in inputs] + [(value, mask) for value in (inputs[7], inputs[23], inputs[18]) for mask in (0, 1, 2, 4, 8, 16, 21)]:
                source = scratch + 0x5001 if binding is not None else 0
                encoded = None if binding is None else (binding + "\0").encode(codec)
                if encoded is not None:
                    uc.mem_write(source, encoded)
                destinations = [scratch + 0x6501 + index * 32 for index in range(5)]
                for dest in destinations:
                    uc.mem_write(dest - 1, b"\xa5" * (width + 2))
                args = [source] + [dest if mask & (1 << index) else 0 for index, dest in enumerate(destinations)]
                status = run(name, args, (binding, mask))
                answers = [answer(dest, unit) for dest in destinations]
                reset()
                yield directory, name, "-" if encoded is None else encoded.hex(), str(mask), str(status), *answers
        return

    values = [((None,) * 5, True), (("",) * 5, True), ((None,) * 5, False),
              (("bogus", "ncalrpc", None, None, None), False)]
    values.extend((fields, True) for fields in (
        (None, "ncalrpc", None, None, "foo=x"),
        (None, "foo", None, "ep", None),
        ("bogus", "ncacn_ip_tcp", "abc", "100", "u=v"),
        (None, "ncacn_np", "hello\\[]@:,", "x\\yz", "ab=c\\d"),
        ("00112233-4455-6677-8899-AABBCCDDEEFF", "NCACN_IP_TCP", "localhost", "5", ""),
        ("00000000-0000-0000-0000-000000000000", None, None, None, None),
        (None, None, "net", None, None),
        (None, None, None, "foo", "bar"),
        (None, None, None, None, "foo"),
        (None, " ncacn_ip_tcp ", None, "x,y=[]", "a=b,c=d"),
        (None, "ncacn_ip_tcp", "[::1]", "135", "a[]=b@c:d"),
        (None, "ncacn_np", "hôte", r"\pipe\test", "option=é"),
        (None, r"x\[]@:,,= y", "a=def", "endpoint=", "endpoint=opt"),
        (None, "", "", "", "a=1"),
        ("{00112233-4455-6677-8899-aabbccddeeff}", None, None, None, None),
    ))
    for name, codec, unit in (("RpcStringBindingComposeW", "utf-16le", 2), ("RpcStringBindingComposeA", "cp1252", 1)):
        for fields, output in values:
            encoded = [None if field is None else (field + "\0").encode(codec) for field in fields]
            args = []
            for index, field in enumerate(encoded):
                address = scratch + 0x5001 + index * 0x400 if field is not None else 0
                if address:
                    uc.mem_write(address, field)
                args.append(address)
            dest = scratch + 0x6501
            args.append(dest if output else 0)
            uc.mem_write(dest - 1, b"\xa5" * (width + 2))
            status = run(name, args, fields)
            observed = answer(dest, unit)
            if observed not in ("preserved", "null") and (status != 0 or not output):
                raise ValueError(f"{directory}/{name} returned an unexpected string")
            reset()
            yield (directory, name, *("-" if field is None else field.hex() for field in encoded),
                   str(int(output)), str(status), observed)


def capture_winmm_version(windows, directory):
    x64 = directory == "System32"
    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64 if x64 else unicorn.UC_MODE_32)
    exports, _ = map_image(uc, windows / directory / "winmm.dll", WINMM_HASHES[directory],
                           (0x8664, 0x20b) if x64 else (0x014c, 0x10b))
    # Suppress the one-time diagnostic; the return path is executable without a Windows loader.
    uc.mem_write(0x7ff71cf0ad0 if x64 else 0x41b29e58, b"\0")
    scratch = 0x10000000
    uc.mem_map(scratch, 0x3000)
    stack, stop = scratch + 0x1f08, scratch + 0x2000
    pc, sp, result = (UC_X86_REG_RIP, UC_X86_REG_RSP, UC_X86_REG_RAX) if x64 else (UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_EAX)
    uc.mem_write(stack, struct.pack("<Q" if x64 else "<I", stop))
    uc.reg_write(sp, stack)
    name = "mmsystemGetVersion"
    uc.emu_start(exports[name], stop, count=1000)
    if uc.reg_read(pc) != stop or uc.reg_read(sp) != stack + (8 if x64 else 4):
        raise ValueError(f"{directory}/{name} did not return normally")
    return directory, name, str(uc.reg_read(result) & 0xffffffff)


def capture_winmm_timers(windows, directory):
    x64 = directory == "System32"
    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64 if x64 else unicorn.UC_MODE_32)
    machine = (0x8664, 0x20b) if x64 else (0x014c, 0x10b)
    exports, imports = map_image(uc, windows / directory / "winmm.dll", WINMM_HASHES[directory], machine)
    if not x64:
        ntdll, _ = map_image(uc, windows / directory / "ntdll.dll", NTDLL_I386_HASH, machine)
        uc.mem_write(imports[b"ntdll.dll", b"_alldiv"], struct.pack("<I", ntdll["_alldiv"]))
    minimum, threshold = (0x7ff71cee2a0, 0x7ff71cee3f4) if x64 else (0x41b28b34, 0x41b28fe4)
    scratch = 0x10000000
    uc.mem_map(scratch, 0x3000)
    shared_page = 0x7ffe0000
    uc.mem_map(shared_page, 0x1000)
    output, stack, stop = scratch + 1, scratch + 0x1f08, scratch + 0x2000
    pc, sp, result = (UC_X86_REG_RIP, UC_X86_REG_RSP, UC_X86_REG_RAX) if x64 else (UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_EAX)

    def run_timer(name, params):
        uc.reg_write(UC_X86_REG_EFLAGS, 2)
        uc.reg_write(sp, stack)
        if x64:
            uc.mem_write(stack, struct.pack("<5Q", stop, 0, 0, 0, 0))
            for register, value in zip((UC_X86_REG_RCX, UC_X86_REG_RDX), params):
                uc.reg_write(register, value)
        else:
            uc.mem_write(stack, struct.pack(f"<{len(params) + 1}I", stop, *params))
        uc.emu_start(exports[name], stop, count=1000)
        if uc.reg_read(pc) != stop or uc.reg_read(sp) != stack + (8 if x64 else 4 * (1 + len(params))):
            raise ValueError(f"{directory}/{name} did not return normally")
        return uc.reg_read(result) & 0xffffffff

    def set_interrupt_time(clock):
        uc.mem_write(shared_page + 8, struct.pack("<QI", clock, clock >> 32))

    for clock in (0, 1, 9_999, 10_000, 10_001, (2**32 - 1) * 10_000, 2**32 * 10_000 - 1,
                  2**32 * 10_000, 2**32 * 10_000 + 10_001, (1 << 63) - 1):
        set_interrupt_time(clock)
        for name, params in (("timeGetTime", []), ("timeGetSystemTime", [output, 16])):
            uc.mem_write(output - 1, b"\xa5" * 18)
            status = run_timer(name, params)
            yield (directory, name, "0", str(clock), str(int(bool(params))), str(16 if params else 0),
                   str(status), bytes(uc.mem_read(output - 1, 18)).hex())

    clock = 0xfedcba98 * 10_000
    set_interrupt_time(clock)
    for resolution in (1, 3, 15):
        for address in (minimum, threshold):
            uc.mem_write(address, struct.pack("<I", resolution))
        for name, sizes in (("timeGetDevCaps", (0, 7, 8, 12, 0xffffffff)),
                            ("timeGetSystemTime", (0, 11, 12, 16, 0xffffffff)),
                            ("timeBeginPeriod", (0, resolution - 1, resolution, resolution + 1, 0xffffffff)),
                            ("timeEndPeriod", (0, resolution - 1, resolution, resolution + 1, 0xffffffff))):
            query = name.startswith("timeGet")
            for size in dict.fromkeys(sizes):
                for present in ((0, 1) if query else (0,)):
                    params = [output if present else 0, size] if query else [size]
                    uc.mem_write(output - 1, b"\xa5" * 18)
                    status = run_timer(name, params)
                    yield (directory, name, str(resolution), str(clock), str(present), str(size),
                           str(status), bytes(uc.mem_read(output - 1, 18)).hex())


def capture_ntdll_version(windows, directory):
    x64 = directory == "System32"
    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64 if x64 else unicorn.UC_MODE_32)
    exports, _ = map_image(uc, windows / directory / "ntdll.dll", NTDLL_HASH if x64 else NTDLL_I386_HASH,
                           (0x8664, 0x20b) if x64 else (0x014c, 0x10b))
    scratch, shared = 0x10000000, 0x7ffe0000
    uc.mem_map(scratch, 0x6000)
    uc.mem_map(shared, 0x1000)
    uc.mem_write(shared + 0x264, struct.pack("<IB", 1, 1))
    uc.mem_write(shared + 0x2d0, struct.pack("<I", 0x0110))
    peb, text, stack, stop = (scratch + offset for offset in (0x1000, 0x2000, 0x3e08, 0x4000))
    pointer_format = "<Q" if x64 else "<I"
    if x64:
        uc.reg_write(UC_X86_REG_GS_BASE, scratch)
        uc.mem_write(scratch + 0x30, struct.pack("<Q", scratch))
        uc.mem_write(scratch + 0x60, struct.pack("<Q", peb))
    else:
        uc.mem_map(0, 0x1000, unicorn.UC_PROT_READ)
        uc.mem_write(0x30, struct.pack("<I", peb))
    uc.mem_write(peb + (0x118 if x64 else 0xa4), struct.pack("<IIHHI", 6, 1, 7601, 0x100, 2))
    pc, sp, result = (UC_X86_REG_RIP, UC_X86_REG_RSP, UC_X86_REG_RAX) if x64 else (UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_EAX)
    for label, value in (("default", "Service Pack 1"), ("absent", None), ("empty", ""), ("long", "X" * 128)):
        if value is not None:
            uc.mem_write(text, (value + "\0").encode("utf-16-le"))
        uc.mem_write(peb + (0x2f0 if x64 else 0x1f4), struct.pack(pointer_format, text if value is not None else 0))
        for size in (0, 276, 283, 284, 285, 0xffffffff):
            output = scratch + 0x6000 - 288
            uc.mem_write(output, struct.pack("<I", size) + b"\xa5" * 284)
            uc.reg_write(sp, stack)
            if x64:
                uc.mem_write(stack, struct.pack("<Q", stop) + bytes(32))
                uc.reg_write(UC_X86_REG_RCX, output)
            else:
                uc.mem_write(stack, struct.pack("<II", stop, output))
            uc.emu_start(exports["RtlGetVersion"], stop, count=10_000)
            if uc.reg_read(pc) != stop or uc.reg_read(sp) != stack + 8:
                raise ValueError(f"{directory}/RtlGetVersion did not return normally")
            yield directory, label, str(size), str(uc.reg_read(result) & 0xffffffff), uc.mem_read(output, 288).hex()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--windows", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--fourcc-output", type=Path, required=True)
    parser.add_argument("--binding-output", type=Path)
    parser.add_argument("--binding-parse-output", type=Path)
    parser.add_argument("--protocol-output", type=Path)
    parser.add_argument("--version-output", type=Path)
    parser.add_argument("--timer-output", type=Path)
    parser.add_argument("--ntdll-version-output", type=Path)
    args = parser.parse_args()
    try:
        rows = [case for directory in RPC_HASHES for case in capture_rpc(args.windows, directory)]
        fourcc_rows = [case for directory in WINMM_HASHES for case in capture_fourcc(args.windows, directory)]
        if args.binding_output:
            binding_rows = [case for directory in RPC_HASHES for case in capture_binding(args.windows, directory)]
            args.binding_output.write_text("".join("\t".join(row) + "\n" for row in binding_rows), encoding="ascii")
        if args.binding_parse_output:
            parse_rows = [case for directory in RPC_HASHES for case in capture_binding(args.windows, directory, parsing=True)]
            args.binding_parse_output.write_text("".join("\t".join(row) + "\n" for row in parse_rows), encoding="ascii")
        if args.protocol_output:
            protocol_rows = [case for directory in RPC_HASHES for case in capture_binding(args.windows, directory, protocols=True)]
            args.protocol_output.write_text("".join("\t".join(row) + "\n" for row in protocol_rows), encoding="ascii")
        if args.version_output:
            version_rows = [capture_winmm_version(args.windows, directory) for directory in WINMM_HASHES]
            args.version_output.write_text("".join("\t".join(row) + "\n" for row in version_rows), encoding="ascii")
        if args.timer_output:
            timer_rows = [case for directory in WINMM_HASHES for case in capture_winmm_timers(args.windows, directory)]
            args.timer_output.write_text("".join("\t".join(row) + "\n" for row in timer_rows), encoding="ascii")
        if args.ntdll_version_output:
            ntdll_rows = [case for directory in RPC_HASHES for case in capture_ntdll_version(args.windows, directory)]
            args.ntdll_version_output.write_text("".join("\t".join(row) + "\n" for row in ntdll_rows), encoding="ascii")
        args.output.write_text("".join("\t".join(row) + "\n" for row in rows), encoding="ascii")
        args.fourcc_output.write_text("".join("\t".join(row) + "\n" for row in fourcc_rows), encoding="ascii")
    except (OSError, ValueError, KeyError, pefile.PEFormatError, unicorn.UcError) as error:
        parser.error(str(error))
    print(f"Captured {len(rows)} SP1 UUID cases across AMD64 and I386")
    print(f"Captured {len(fourcc_rows)} SP1 FOURCC cases across AMD64 and I386 (pinned CP1252 table and single-character case hook)")
    if args.binding_output:
        print(f"Captured {len(binding_rows)} SP1 binding composition cases (initialized RPC, bounded heap and CP1252 hooks)")
    if args.binding_parse_output:
        print(f"Captured {len(parse_rows)} SP1 binding parsing cases (initialized RPC, bounded heap and CP1252 hooks)")
    if args.protocol_output:
        print(f"Captured {len(protocol_rows)} SP1 RPC protocol validation cases (initialized RPC and CP1252 hooks)")
    if args.version_output:
        print(f"Captured {len(version_rows)} SP1 WinMM version results (one-time diagnostic disabled)")
    if args.timer_output:
        print(f"Captured {len(timer_rows)} SP1 WinMM timer cases (original clock code with synthetic shared clock and fixed resolution)")
    if args.ntdll_version_output:
        print(f"Captured {len(ntdll_rows)} SP1 ntdll version cases (synthetic workstation TEB, PEB and shared page)")


if __name__ == "__main__":
    main()
