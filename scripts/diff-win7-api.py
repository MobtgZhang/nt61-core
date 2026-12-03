#!/usr/bin/env python3
"""Compare staged AMD64 API exports and selected leaf behavior with Windows 7 SP1."""

import argparse
import hashlib
import json
from pathlib import Path
import random
import struct

import pefile


REFERENCE = json.loads(Path(__file__).with_name("win7-api-reference.json").read_text(encoding="utf-8"))
REFERENCE_IMAGES = REFERENCE["sha256"]
REFERENCE_KERNEL = REFERENCE["sha256"]["ntoskrnl.exe"]


def exports(blob):
    with pefile.PE(data=blob, fast_load=True) as image:
        if (image.FILE_HEADER.Machine, image.OPTIONAL_HEADER.Magic) != (0x8664, 0x20B):
            raise ValueError("expected AMD64 PE32+")
        image.parse_data_directories(directories=[0])
        entries = getattr(image, "DIRECTORY_ENTRY_EXPORT", None)
        if not entries:
            raise ValueError("missing export directory")
        named, unnamed = {}, set()
        for entry in entries.symbols:
            if entry.name is None:
                unnamed.add(entry.ordinal)
                continue
            name = entry.name.decode("ascii")
            if name in named:
                raise ValueError(f"duplicate API export {name}")
            named[name] = {"ordinal": entry.ordinal,
                           "forwarder": entry.forwarder.decode("ascii") if entry.forwarder else None}
        return named, unnamed


def compare_exports(expected, actual):
    reference, reference_unnamed = expected
    candidate, candidate_unnamed = actual
    shared = sorted(reference.keys() & candidate.keys())
    return {
        "reference_named": len(reference), "candidate_named": len(candidate),
        "missing": sorted(reference.keys() - candidate.keys()),
        "extra": sorted(candidate.keys() - reference.keys()),
        "ordinal_changes": {name: [reference[name]["ordinal"], candidate[name]["ordinal"]]
                            for name in shared if reference[name]["ordinal"] != candidate[name]["ordinal"]},
        "forwarder_changes": {name: [reference[name]["forwarder"], candidate[name]["forwarder"]]
                              for name in shared if reference[name]["forwarder"] != candidate[name]["forwarder"]},
        "missing_ordinal_only": sorted(reference_unnamed - candidate_unnamed),
        "extra_ordinal_only": sorted(candidate_unnamed - reference_unnamed),
    }


def run_leaf_probes(blob, name, cases):
    import unicorn
    from unicorn.x86_const import (UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX,
                                   UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RIP, UC_X86_REG_RSP)

    with pefile.PE(data=blob) as image:
        if (image.FILE_HEADER.Machine, image.OPTIONAL_HEADER.Magic) != (0x8664, 0x20B):
            raise ValueError("leaf API probes require an AMD64 PE32+ kernel")
        exports = getattr(image, "DIRECTORY_ENTRY_EXPORT", None)
        function = next((item for item in exports.symbols
                         if item.name == name.encode("ascii") and not item.forwarder), None) if exports else None
        if function is None:
            raise ValueError(f"kernel is missing a local {name} export")
        base = image.OPTIONAL_HEADER.ImageBase
        emulator = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
        image_extent = (image.OPTIONAL_HEADER.SizeOfImage + 0xfff) & ~0xfff
        emulator.mem_map(base, image_extent)
        emulator.mem_write(base, image.get_memory_mapped_image())
        entry = base + function.address

    stack = base + image_extent + 0x10000
    buffer, other_buffer, stop = stack + 0x3000, stack + 0x7000, stack + 0xb000
    emulator.mem_map(stack, 0x2000)
    emulator.mem_map(buffer, 0x3000)
    emulator.mem_map(other_buffer, 0x3000)
    emulator.mem_map(stop, 0x1000)
    stack_pointer = stack + 0x1008
    if name == "RtlGetVersion" and hashlib.sha256(blob).hexdigest() == REFERENCE_KERNEL:
        shared = 0xfffff78000000000 & ((1 << 52) - 1)
        emulator.mem_map(shared, 0x1000)
        emulator.mem_write(base + 0x27f43c, struct.pack("<H", 0x0100))
        emulator.mem_write(base + 0x27f510, struct.pack("<I", 1))
        emulator.mem_write(shared + 0x264, struct.pack("<IB", 1, 1))
        emulator.mem_write(shared + 0x2d0, struct.pack("<I", 0x0100))
    results = []
    for case in cases:
        if name == "RtlComputeCrc32":
            seed, data, alignment = case
            pointer = buffer + alignment if data else 0
            if data:
                emulator.mem_write(pointer, data)
            arguments = (seed | (0x89abcdef << 32), pointer, len(data) | (0xdeadbeef << 32))
            result_mask = 0xffffffff
        elif name == "RtlCompareMemoryUlong":
            pattern, data, alignment = case
            pointer = buffer + alignment
            if data:
                emulator.mem_write(pointer, data)
            arguments = (pointer, len(data), pattern | (0x89abcdef << 32))
            result_mask = 0xffffffffffffffff
        elif name == "RtlCompareMemory":
            left, right, left_offset, right_offset = case
            left_pointer, right_pointer = buffer + left_offset, other_buffer + right_offset
            if left:
                emulator.mem_write(left_pointer, left)
                emulator.mem_write(right_pointer, right)
            arguments = (left_pointer, right_pointer, len(left))
            result_mask = 0xffffffffffffffff
        elif name == "strncmp":
            left, right, count = case
            if left is not None:
                left_pointer = buffer + 0x3000 - len(left)
                right_pointer = other_buffer + 0x3000 - len(right)
                emulator.mem_write(left_pointer, left)
                emulator.mem_write(right_pointer, right)
            else:
                left_pointer = right_pointer = 0
            arguments = (left_pointer, right_pointer, count)
            result_mask = 0xffffffff
        elif name == "RtlCharToInteger":
            radix, text = case
            emulator.mem_write(buffer, text + b"\0")
            emulator.mem_write(other_buffer, struct.pack("<II", 0x13579bdf, 0x2468ace0))
            arguments = (buffer, radix | (0x89abcdef << 32), other_buffer)
            result_mask = 0xffffffff
        elif name in ("RtlLengthSid", "RtlSubAuthoritySid"):
            index, sid = case
            emulator.mem_write(buffer, sid)
            arguments = (buffer, index | (0x89abcdef << 32))
            result_mask = 0xffffffff if name == "RtlLengthSid" else 0xffffffffffffffff
        elif name == "RtlInitializeSid":
            count, authority = case
            emulator.mem_write(buffer, b"\xa5" * 80)
            emulator.mem_write(other_buffer, authority)
            arguments = (buffer + 1, other_buffer + 1, count | 0x89abcdef12340000)
            result_mask = 0xffffffff
        elif name == "RtlCreateAcl":
            length, revision = case
            emulator.mem_write(buffer, b"\xa5" * 32)
            arguments = (buffer + 1, length | 0x9e3779b900000000, revision | 0xccddeeff00000000)
            result_mask = 0xffffffff
        elif name == "RtlAddAccessAllowedAce":
            acl, revision, mask, sid, offset = case
            emulator.mem_write(buffer, b"\xa5" * 164)
            emulator.mem_write(buffer + offset, acl)
            if sid is not None:
                emulator.mem_write(other_buffer + 1, sid)
            arguments = (buffer + offset, revision | 0x9e3779b900000000,
                         mask | 0xccddeeff00000000, other_buffer + 1 if sid is not None else 0)
            result_mask = 0xffffffff
        elif name == "RtlCreateSecurityDescriptor":
            revision, offset = case
            emulator.mem_write(buffer, b"\xa5" * 64)
            arguments = (buffer + offset, revision | 0x9e3779b900000000)
            result_mask = 0xffffffff
        elif name == "RtlGetDaclSecurityDescriptor":
            revision, control, dacl, offset = case
            if control & 0x8000:
                descriptor = struct.pack("<BBH4I", revision, 0x7e, control, 0x1357, 0x2468, 0, dacl)
            else:
                descriptor = struct.pack("<BBH4x4Q", revision, 0x7e, control, 0x1357, 0x2468, 0, dacl)
            emulator.mem_write(buffer, b"\xa5" * 64)
            emulator.mem_write(buffer + offset, descriptor)
            emulator.mem_write(other_buffer, b"\x5a" * 24)
            arguments = (buffer + offset, other_buffer + 1, other_buffer + 5, other_buffer + 17)
            result_mask = 0xffffffff
        elif name == "RtlSetDaclSecurityDescriptor":
            revision, control, present, has_acl, defaulted = case
            descriptor = struct.pack("<BBH4xQQQQ", revision, 0x7e, control,
                                     0x1357, 0x2468, 0xabcdef, 0x9988)
            emulator.mem_write(buffer, b"\xa5" + descriptor + b"\x5a")
            arguments = (buffer + 1, 0xabcdef0000000000 | present,
                         0x1234567887654320 if has_acl else 0,
                         0x9e3779b900000000 | defaulted)
            result_mask = 0xffffffff
        elif name == "RtlTimeToTimeFields":
            ticks, offset = case
            emulator.mem_write(buffer + offset, struct.pack("<q", ticks))
            emulator.mem_write(other_buffer, b"\xa5" * 24)
            arguments = (buffer + offset, other_buffer + offset)
            result_mask = 0
        elif name == "RtlGUIDFromString":
            text, length, maximum = case
            encoded = text.encode("utf-16-le")
            pointer = buffer + 0x3000 - len(encoded)
            if encoded:
                emulator.mem_write(pointer, encoded)
            emulator.mem_write(buffer + 1, struct.pack("<HH4xQ", length, maximum, pointer))
            emulator.mem_write(other_buffer, b"\xa5" * 18)
            arguments = (buffer + 1, other_buffer + 1)
            result_mask = 0xffffffff
        elif name == "RtlGetVersion":
            size, allocation, sentinel = case
            pointer = buffer + 0x3000 - allocation
            emulator.mem_write(pointer - 3, bytes([sentinel]) * (allocation + 3))
            emulator.mem_write(pointer, struct.pack("<I", size))
            arguments = (pointer,)
            result_mask = 0xffffffff
        else:
            raise ValueError(f"unknown behavior probe: {name}")
        emulator.mem_write(stack_pointer, struct.pack("<Q", stop) + bytes(32))
        emulator.reg_write(UC_X86_REG_RSP, stack_pointer)
        for register, argument in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9), arguments):
            emulator.reg_write(register, argument)
        emulator.emu_start(entry, stop, count=250_000)
        if (emulator.reg_read(UC_X86_REG_RIP), emulator.reg_read(UC_X86_REG_RSP)) != (stop, stack_pointer + 8):
            raise ValueError(f"{name} did not return to the caller")
        result = emulator.reg_read(UC_X86_REG_RAX) & result_mask
        if name == "RtlCharToInteger":
            result = (result, *struct.unpack("<II", emulator.mem_read(other_buffer, 8)))
        elif name == "RtlSubAuthoritySid":
            result -= buffer
        elif name == "RtlInitializeSid":
            result = (result, bytes(emulator.mem_read(buffer, 80)).hex(),
                      bytes(emulator.mem_read(other_buffer, len(case[1]))).hex())
        elif name == "RtlCreateAcl":
            result = (result, bytes(emulator.mem_read(buffer, 32)).hex())
        elif name == "RtlAddAccessAllowedAce":
            result = (result, bytes(emulator.mem_read(buffer, 164)).hex())
        elif name == "RtlCreateSecurityDescriptor":
            result = (result, bytes(emulator.mem_read(buffer, 64)).hex())
        elif name == "RtlGetDaclSecurityDescriptor":
            data = emulator.mem_read(other_buffer, 24)
            address, = struct.unpack_from("<Q", data, 5)
            if control & 0x8000 and address == buffer + offset + dacl:
                struct.pack_into("<Q", data, 5, dacl)
            result = (result, data.hex(), bytes(emulator.mem_read(buffer, 64)).hex())
        elif name == "RtlSetDaclSecurityDescriptor":
            result = (result, bytes(emulator.mem_read(buffer, 42)).hex())
        elif name == "RtlTimeToTimeFields":
            result = bytes(emulator.mem_read(other_buffer, 24)).hex()
        elif name == "RtlGUIDFromString":
            result = (result, bytes(emulator.mem_read(other_buffer, 18)).hex())
        elif name == "RtlGetVersion":
            result = (result, emulator.mem_read(pointer - 3, allocation + 3).hex())
        results.append(result)
    return results


def compare_kernel_behavior(reference, candidate):
    from unicorn import UcError

    original = (reference / "ntoskrnl.exe").read_bytes()
    actual = (candidate / "ntoskrnl.exe").read_bytes()
    if hashlib.sha256(original).hexdigest() != REFERENCE_KERNEL:
        raise ValueError("unexpected Windows 7 SP1 kernel reference hash")
    expected_exports, _ = exports(original)
    actual_exports, _ = exports(actual)
    generator = random.Random(7601)
    lengths = [0, 1, 3, 4, 255, 256, 257, 4095, 4096, 8192]
    lengths.extend(generator.randrange(513) for _ in range(128))
    crc_cases = [(generator.getrandbits(32), generator.randbytes(length), generator.randrange(64))
                 for length in lengths]
    crc_cases.extend((0, bytes([byte]), byte % 64) for byte in range(256))
    memory_cases = []
    for length in lengths:
        data = generator.randbytes(length)
        memory_cases.append((data, data, generator.randrange(64), generator.randrange(64)))
        if length:
            for offset in sorted({0, length - 1, generator.randrange(length)}):
                changed = data[:offset] + bytes([data[offset] ^ 0x80]) + data[offset + 1:]
                memory_cases.append((data, changed, generator.randrange(64), generator.randrange(64)))
    ulong_cases = []
    for pattern in [0, 0xffffffff, 0x81726354, generator.getrandbits(32)]:
        word = struct.pack("<I", pattern)
        for length in [*range(13), 255, 256, 257, 4095, 4096, 8192]:
            data = (word * ((length + 3) // 4))[:length]
            ulong_cases.append((pattern, data, 0))
            if length:
                for offset in sorted({0, length - 1, generator.randrange(length)}):
                    changed = data[:offset] + bytes([data[offset] ^ 0x80]) + data[offset + 1:]
                    ulong_cases.append((pattern, changed, 0))
    integer_cases = [(radix, text) for radix in (0, 2, 8, 10, 16, 3, 0xffffffff) for text in (
        b"", b"  \t-42suffix", b"+17", b"-0xFf", b"0Xff", b"0b1012", b"0o77", b"012",
        b"4294967295", b"4294967296", b"-4294967297", b"abcdef", b"1\0ignored", b"-",
        b" \x80+7", b"1_2",
    )]
    sid_length_cases = [(0, bytes([1, count, 0, 0, 0, 0, 0, 5]) + bytes(4 * count))
                        for count in range(16)]
    sid_authority_cases = [(index, bytes([1, 15, 0, 0, 0, 0, 0, 5]) + bytes(60))
                           for index in range(15)]
    sid_init_cases = [(count, authority) for count in (*range(18), 32, 128, 255, 256, 271, 272)
                      for authority in (b"\xa5\0\0\0\0\0\x05\x5a", b"\xa5\x80\x0a\x06\x08\x10\xfe\x5a")]
    acl_cases = [(length, revision) for revision in (0, 1, 2, 3, 4, 5, 0x102, 0xffffffff)
                 for length in (0, 7, 8, 9, 10, 11, 12, 0x101, 0xfffc, 0xfffd, 0x10000, 0xffffffff)]
    sid = b"\x01\x01\0\0\0\0\0\x05" + struct.pack("<I", 32)
    grant = struct.pack("<BBHI", 0, 0, 8 + len(sid), 1) + sid
    acl_image = lambda revision, size, count, data=b"": struct.pack("<BBHHH", revision, 0x7e, size, count, 0x2468) + data
    allow_ace_cases = [(acl_image(current, size, len(data) // len(grant), data), desired,
                        0x87654321, sid, offset)
                       for current in (0, 1, 2, 3, 4, 5) for desired in (0, 2, 3, 4, 5, 0x102)
                       for data in (b"", grant, grant * 2) for size in (7, 8, 27, 28, 47, 48, 96)
                       for offset in (1, 2)]
    allow_ace_cases.extend((acl_image(2, 96, 0), 2, 0, identifier, 2) for identifier in (
        None, b"\x02" + sid[1:], b"\xf1" + sid[1:], b"\x01\x10" + sid[2:],
        sid[:1] + b"\0" + sid[2:8], sid[:1] + b"\x0f" + sid[2:8] + bytes(range(60)),
    ))
    allow_ace_cases.extend((acl_image(4, 80, 1, data), 4, 0xfe00, sid, 2) for data in (
        grant[:2] + b"\x04\0" + grant[4:], grant[:2] + b"\xff\xff" + grant[4:],
        grant[:8] + b"\x02" + grant[9:], grant[:8] + b"\x01\x10" + grant[10:],
        b"\x05\0\x18\0" + bytes(8) + sid, b"\x05\0\x18\0" + bytes(4) + b"\x01\0\0\0" + sid,
    ))
    descriptor_cases = [(revision, offset) for revision in (0, 1, 2, 0xff, 0x100, 0x101, 0x10001, 0xffffffff)
                        for offset in (1, 2, 4, 8)]
    get_dacl_cases = [(revision, control, dacl, offset)
                      for revision in (0, 1, 2) for control in (0, 4, 8, 12, 0x8000, 0x8004, 0x8008, 0x800c)
                      for dacl in (0, 20, 32, 0xffffffff) for offset in (1, 8)]
    dacl_cases = [(revision, control, present, has_acl, defaulted)
                  for revision in (0, 1, 2) for control in (0, 4, 8, 0x1f3f, 0x8000, 0xffff)
                  for present in (0, 1, 255) for has_acl in (False, True) for defaulted in (0, 1, 255)]
    strncmp_cases = [(None, None, 0), (b"\0a", b"\0b", 2), (b"a\0", b"a\0", 1 << 32)]
    octets = (0, 1, 0x7f, 0x80, 0xfe, 0xff)
    strncmp_cases.extend((b"abc" + bytes([left]), b"abc" + bytes([right]), limit)
                         for left in octets for right in octets for limit in range(5))
    time_fields_cases = [(ticks, offset) for ticks in (
        0, 9_999, 10_000, 863_999_999_999, 864_000_000_000, 94_403_520_000_000_000,
        116_444_736_000_000_000, 125_962_560_001_234_567, 2_650_467_744_000_000_000,
        (1 << 63) - 1, -1, -10_000, -864_000_000_000, -(1 << 63),
    ) for offset in (1, 4)]
    time_fields_cases.extend((generator.randrange(-(1 << 63), 1 << 63), 1) for _ in range(128))
    guid = "{12345678-9ABC-DeF0-a123-456789abcdef}"
    guid_cases = [(guid, length, 0) for length in range(78)]
    guid_cases.extend((guid[:index] + char + guid[index + 1:], 76, 120)
                      for index in range(len(guid)) for char in "09af-+\0ａ")
    guid_cases.extend((text, len(text.encode("utf-16-le")), 0) for text in (
        "", guid[:-1], guid + "\0", guid + "\0more", guid + " ", guid + "suffix", " " + guid,
        "{0x123456-9ABC-DeF0-a123-456789abcdef}",
    ))
    for _ in range(128):
        value = [generator.choice("0123456789ABCDEFabcdef") if char not in "{}-" else char for char in guid]
        guid_cases.append(("".join(value), 76, 76))
    version_cases = [(size, allocation, sentinel)
                     for size, allocation in ((0, 20), (20, 21), (276, 276), (276, 285),
                                              (284, 284), (284, 285), (285, 285), (0xffffffff, 20))
                     for sentinel in (0x00, 0xa5)]
    report = {}
    for name, cases in (("RtlComputeCrc32", crc_cases), ("RtlCompareMemory", memory_cases),
                        ("RtlCompareMemoryUlong", ulong_cases), ("RtlCharToInteger", integer_cases),
                        ("RtlLengthSid", sid_length_cases), ("RtlSubAuthoritySid", sid_authority_cases),
                        ("RtlInitializeSid", sid_init_cases), ("RtlCreateAcl", acl_cases),
                        ("RtlAddAccessAllowedAce", allow_ace_cases),
                        ("RtlCreateSecurityDescriptor", descriptor_cases),
                        ("RtlGetDaclSecurityDescriptor", get_dacl_cases),
                        ("RtlSetDaclSecurityDescriptor", dacl_cases), ("strncmp", strncmp_cases),
                        ("RtlTimeToTimeFields", time_fields_cases), ("RtlGUIDFromString", guid_cases),
                        ("RtlGetVersion", version_cases)):
        expected_export = expected_exports.get(name)
        actual_export = actual_exports.get(name)
        if expected_export is None or expected_export["forwarder"] or actual_export != expected_export:
            raise ValueError(f"ntoskrnl.exe!{name}: expected local SP1 export {expected_export}, got {actual_export}")
        try:
            expected = run_leaf_probes(original, name, cases)
            observed = run_leaf_probes(actual, name, cases)
        except UcError as error:
            raise ValueError(f"{name} emulation failed: {error}") from error
        mismatches = [{"case": index, "reference": left, "candidate": right}
                      for index, (left, right) in enumerate(zip(expected, observed)) if left != right]
        report[f"ntoskrnl.exe!{name}"] = {
            "cases": len(cases), "mismatches": mismatches, "reference_sha256": REFERENCE_KERNEL,
            "candidate_sha256": hashlib.sha256(actual).hexdigest(),
        }
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True, help="audited Windows 7 SP1 AMD64 System32")
    parser.add_argument("--candidate", type=Path, required=True, help="built NT61 AMD64 System32")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--contracts", type=Path, required=True)
    parser.add_argument("--behavior", action="store_true", help="execute deterministic AMD64 leaf API probes")
    args = parser.parse_args()
    try:
        contracts = json.loads(args.contracts.read_text(encoding="utf-8"))
        if not contracts or set(contracts) - REFERENCE_IMAGES.keys() or not all(contracts.values()):
            raise ValueError("invalid or empty API contract set")
        report = {"reference": REFERENCE["reference"], "modules": {}, "regressions": []}
        for module, names in contracts.items():
            digest = REFERENCE_IMAGES[module]
            original = (args.reference / module).read_bytes()
            if hashlib.sha256(original).hexdigest() != digest:
                raise ValueError(f"{module}: unexpected Windows 7 SP1 reference hash")
            candidate = (args.candidate / module).read_bytes()
            expected, actual = exports(original), exports(candidate)
            report["modules"][module] = {
                **compare_exports(expected, actual),
                "reference_sha256": digest,
                "candidate_sha256": hashlib.sha256(candidate).hexdigest(),
                "checked_exports": sorted(names),
            }
            for name in names:
                ref = expected[0].get(name)
                output = actual[0].get(name)
                if ref is None:
                    raise ValueError(f"{module}!{name}: contract absent from reference")
                if output != ref:
                    report["regressions"].append({"module": module, "name": name,
                                                  "reference": ref, "candidate": output})
        if args.behavior:
            report["behavior"] = compare_kernel_behavior(args.reference, args.candidate)
            for probe, result in report["behavior"].items():
                if result["mismatches"]:
                    report["regressions"].append({"probe": probe, "mismatches": len(result["mismatches"])})
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except (OSError, ValueError, pefile.PEFormatError) as failure:
        parser.exit(1, f"{failure}\n")
    print(f"{sum(map(len, contracts.values()))} checked API contracts, {len(report['regressions'])} regressions")
    return bool(report["regressions"])


if __name__ == "__main__":
    raise SystemExit(main())
