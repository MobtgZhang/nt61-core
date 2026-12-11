#!/usr/bin/env python3
"""Execute original SP1 CRT leaf functions in Unicorn to record ABI fixtures.

Original code stays outside the repository. The runtime test executes NT61 DLLs
against these results, for both x86 and x64. Requires pefile and Unicorn.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
import unicorn
from unicorn.x86_const import (
    UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8,
    UC_X86_REG_RSP, UC_X86_REG_RIP, UC_X86_REG_EAX, UC_X86_REG_ESP,
    UC_X86_REG_EIP,
)

# The audit scripts are also loaded through importlib by regression fixtures.
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sp1_reference import FOUNDATION, WIM, PACKAGES as PACKAGE_REFERENCE, REGISTRY

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--module", choices=("msvcrt.dll", "ntdll.dll"), default="msvcrt.dll")
    args = parser.parse_args()
    baseline = json.loads((ROOT / "reports/sp1-foundation-reference.json").read_text())
    cases = []
    write_cases = []
    search_cases = []
    for x64 in (False, True):
        arch = "x64" if x64 else "x86"
        record = baseline["images"][arch][args.module]
        path = FOUNDATION / record["path"]
        if hashlib.sha256(path.read_bytes()).hexdigest() != record["sha256"]:
            raise ValueError(f"original {args.module} differs from the verified ISO extraction")
        pe = pefile.PE(str(path))
        image = pe.get_memory_mapped_image()
        base = pe.OPTIONAL_HEADER.ImageBase
        emu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64 if x64 else unicorn.UC_MODE_32)
        emu.mem_map(base, (len(image) + 4095) & ~4095)
        emu.mem_write(base, image)
        data, right, stack, stop = 0x2000000, 0x2010000, 0x3008000, 0x300f000
        emu.mem_map(data, 0x20000)
        emu.mem_map(0x3000000, 0x10000)
        exports = {e.name.decode(): e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name}

        def call(name, arguments):
            if x64:
                sp = stack + 8
                emu.mem_write(sp, struct.pack("<Q", stop) + bytes(64))
                for register, argument in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8), arguments):
                    emu.reg_write(register, argument)
                emu.reg_write(UC_X86_REG_RSP, sp)
            else:
                emu.mem_write(stack, struct.pack("<" + "I" * (len(arguments) + 1), stop, *arguments))
                emu.reg_write(UC_X86_REG_ESP, stack)
            emu.emu_start(base + exports[name], stop, count=100000)
            if emu.reg_read(UC_X86_REG_RIP if x64 else UC_X86_REG_EIP) != stop:
                raise RuntimeError("original CRT did not return within the instruction bound")
            return emu.reg_read(UC_X86_REG_RAX if x64 else UC_X86_REG_EAX)

        for wide in (False, True):
            prefix = "wcs" if wide else "str"
            encode = lambda s: s.encode("utf-16-le" if wide else "latin1") + bytes(2 if wide else 1)
            samples = [("", "", 0), ("a", "z", 1), ("aéa", "aa", 5), ("é", "ÿ", 2)]
            for suffix in ("len", "nlen", "cmp", "ncmp", "chr", "rchr"):
                name = prefix + suffix
                for left, other, n in samples:
                    lhs, rhs = encode(left), encode(other)
                    search = suffix in ("chr", "rchr")
                    value = 0 if not left else ord(left[0])
                    arguments = [data]
                    if suffix == "nlen":
                        arguments.append(n)
                    elif suffix in ("cmp", "ncmp"):
                        arguments.append(right)
                        if suffix == "ncmp":
                            arguments.append(n)
                    elif search:
                        arguments.append(value)
                    emu.mem_write(data, lhs + bytes(64))
                    emu.mem_write(right, rhs + bytes(64))
                    result = call(name, arguments)
                    if suffix in ("cmp", "ncmp"):
                        result &= 0xffffffff
                    pointer = search and result != 0
                    if pointer:
                        result -= data
                    cases.append({"x64": x64, "name": name, "left": list(lhs), "right": list(rhs),
                                  "argument": value if search else n, "expected": result, "pointer": pointer})
            for suffix in ("cpy", "ncpy", "cat", "ncat"):
                name = prefix + suffix
                for initial, source, count in [("", "", 0), ("pre", "é", 1),
                                               ("", "aéa", 2), ("hi", "", 3)]:
                    lhs = encode(initial)
                    lhs += bytes([0xcc]) * (64 - len(lhs))
                    rhs = encode(source)
                    emu.mem_write(data, lhs)
                    emu.mem_write(right, rhs + bytes(64))
                    arguments = [data, right]
                    if suffix.startswith("n"):
                        arguments.append(count)
                    result = call(name, arguments)
                    if result != data:
                        raise ValueError(f"unexpected {name} return pointer")
                    write_cases.append({"x64": x64, "name": name, "left": list(lhs),
                                        "right": list(rhs), "count": count,
                                        "expected": list(emu.mem_read(data, 64))})
        for lhs, rhs, count in [(b"\0abc", b"\0abc", 4), (b"a\0c", b"z\0c", 3),
                                (b"\xff", b"\x80", 1), (b"x", b"y", 0)]:
            emu.mem_write(data, lhs + bytes(64))
            emu.mem_write(right, rhs + bytes(64))
            cases.append({"x64": x64, "name": "memcmp", "left": list(lhs), "right": list(rhs),
                          "argument": count, "expected": call("memcmp", [data, right, count]) & 0xffffffff,
                          "pointer": False})
        for name in ("memcpy", "memmove", "memset"):
            for count in (0, 1, 7, 32):
                lhs, rhs = bytes(range(64)), bytes([0xe9, 0, 255, 4]) * 16
                emu.mem_write(data, lhs)
                emu.mem_write(right, rhs)
                if call(name, [data, rhs[0] if name == "memset" else right, count]) != data:
                    raise ValueError(f"unexpected {name} return pointer")
                write_cases.append({"x64": x64, "name": name, "left": list(lhs), "right": list(rhs),
                                    "count": count, "expected": list(emu.mem_read(data, 64))})
        for wide in (False, True):
            encode = lambda s: s.encode("utf-16-le" if wide else "latin1") + bytes(2 if wide else 1)
            pairs = [("", ""), ("", "é"), ("abc", ""), ("ababa", "aba"),
                     ("aaaaab", "aab"), ("éÿé", "ÿ"), ("xyz", "ab"), ("abc", "c")]
            if wide:
                pairs += [("中\uffff中", "\uffff"), ("\ud800\udc00z", "\udc00")]
                encode = lambda s: s.encode("utf-16-le", errors="surrogatepass") + b"\0\0"
            for suffix in ("str", "pbrk", "spn", "cspn"):
                name = ("wcs" if wide else "str") + suffix
                for left, other in pairs:
                    lhs, rhs = encode(left), encode(other)
                    emu.mem_write(data, lhs + bytes(64))
                    emu.mem_write(right, rhs + bytes(64))
                    result = call(name, [data, right])
                    pointer = suffix in ("str", "pbrk") and result != 0
                    if pointer:
                        result -= data
                    search_cases.append({"x64": x64, "name": name, "left": list(lhs), "right": list(rhs),
                                         "count": 0, "character": 0, "expected": result, "pointer": pointer})
        lhs = b"a\0\xff\x80"
        for character, count in [(0, 4), (255, 4), (128, 4), (511, 4),
                                 (ord('z'), 4), (ord('a'), 0), (0, 1), (ord('a'), 1)]:
            emu.mem_write(data, lhs + bytes(64))
            result = call("memchr", [data, character, count])
            pointer = result != 0
            if pointer:
                result -= data
            search_cases.append({"x64": x64, "name": "memchr", "left": list(lhs), "right": [],
                                 "count": count, "character": character, "expected": result, "pointer": pointer})
    report = {"basis": f"Original verified SP1 {args.module} executed in Unicorn; leaf function scope only",
              "original_sha256": {a: baseline["images"][a][args.module]["sha256"] for a in ("x64", "x86")},
              "cases": cases, "write_cases": write_cases, "search_cases": search_cases}
    tag = "sp1-crt" if args.module == "msvcrt.dll" else "sp1-crt-ntdll"
    (ROOT / f"reports/{tag}-reference.json").write_text(json.dumps(report, indent=2) + "\n")
    lines = ["// Generated by scripts/compare-sp1-crt.py; original SP1 MSVCRT results.",
             "// (x64, name, left bytes, right bytes, count/character, result/offset, nonnull pointer)",
             "const SP1_CRT_CASES: &[(bool, &str, &[u8], &[u8], u64, u64, bool)] = &["]
    for c in cases:
        lines.append(f'({str(c["x64"]).lower()}, "{c["name"]}", &{c["left"]}, &{c["right"]}, {c["argument"]}, {c["expected"]}, {str(c["pointer"]).lower()}),')
    lines.append("];\n")
    lines.extend(["// (x64, name, destination, source, count, resulting destination)",
                  "const SP1_CRT_WRITE_CASES: &[(bool, &str, &[u8], &[u8], u64, &[u8])] = &["])
    for c in write_cases:
        lines.append(f'({str(c["x64"]).lower()}, "{c["name"]}", &{c["left"]}, &{c["right"]}, {c["count"]}, &{c["expected"]}),')
    lines.append("];\n")
    lines.extend(["// (x64, name, left, right, count, character, result/offset, nonnull pointer)",
                  "const SP1_CRT_SEARCH_CASES: &[(bool, &str, &[u8], &[u8], u64, u64, u64, bool)] = &["])
    for c in search_cases:
        lines.append(f'({str(c["x64"]).lower()}, "{c["name"]}", &{c["left"]}, &{c["right"]}, {c["count"]}, {c["character"]}, {c["expected"]}, {str(c["pointer"]).lower()}),')
    lines.append("];\n")
    if args.module == "msvcrt.dll":
        (ROOT / "scripts/fixtures/sp1-crt.rs").write_text("\n".join(lines))
    print(f"Recorded {len(cases) + len(write_cases) + len(search_cases)} original CRT executions")


if __name__ == "__main__":
    main()
