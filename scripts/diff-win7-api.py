#!/usr/bin/env python3
"""Compare staged AMD64 API exports and selected leaf behavior with Windows 7 SP1."""

import argparse
import hashlib
import json
from pathlib import Path
import random
import struct

import pefile


REFERENCE = {
    "advapi32.dll": "2dc945f6f2c4a82189bc7da2fcbb7d9a0e2588a909539249e55ba82468e0c677",
    "gdi32.dll": "6e972cf624f7c0de8190434b3b30279a01c551713109f97b9ebb77fac9364754",
    "kernel32.dll": "182351570856cd6eedd9df7e2fb8ab76bd4d8fc70be11ad5de6484cfd70c21c6",
    "ntdll.dll": "91e3d98ad3119e8addf8d2aa1dd6795162842fff7101e4c70c5137e847b4ff50",
    "user32.dll": "f7d219d75037bc98f6c69143b00ab6000a31f8b5e211e0af514f4f4b681522a0",
}
REFERENCE_KERNEL = "7fba129db114e8808a2ee5ae597f66176b7eb3c4077e0b5e9a3be3f74aa2e6a6"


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
                                   UC_X86_REG_R8, UC_X86_REG_RIP, UC_X86_REG_RSP)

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
    results = []
    for case in cases:
        if name == "RtlComputeCrc32":
            seed, data, alignment = case
            pointer = buffer + alignment if data else 0
            if data:
                emulator.mem_write(pointer, data)
            arguments = (seed | (0x89abcdef << 32), pointer, len(data) | (0xdeadbeef << 32))
            result_mask = 0xffffffff
        else:
            left, right, left_offset, right_offset = case
            left_pointer, right_pointer = buffer + left_offset, other_buffer + right_offset
            if left:
                emulator.mem_write(left_pointer, left)
                emulator.mem_write(right_pointer, right)
            arguments = (left_pointer, right_pointer, len(left))
            result_mask = 0xffffffffffffffff
        emulator.mem_write(stack_pointer, struct.pack("<Q", stop) + bytes(32))
        emulator.reg_write(UC_X86_REG_RSP, stack_pointer)
        for register, argument in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8), arguments):
            emulator.reg_write(register, argument)
        emulator.emu_start(entry, stop, count=250_000)
        if (emulator.reg_read(UC_X86_REG_RIP), emulator.reg_read(UC_X86_REG_RSP)) != (stop, stack_pointer + 8):
            raise ValueError(f"{name} did not return to the caller")
        results.append(emulator.reg_read(UC_X86_REG_RAX) & result_mask)
    return results


def compare_kernel_behavior(reference, candidate):
    from unicorn import UcError

    original = (reference / "ntoskrnl.exe").read_bytes()
    actual = (candidate / "ntoskrnl.exe").read_bytes()
    if hashlib.sha256(original).hexdigest() != REFERENCE_KERNEL:
        raise ValueError("unexpected Windows 7 SP1 kernel reference hash")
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
    report = {}
    for name, cases in (("RtlComputeCrc32", crc_cases), ("RtlCompareMemory", memory_cases)):
        try:
            expected = run_leaf_probes(original, name, cases)
            observed = run_leaf_probes(actual, name, cases)
        except UcError as error:
            raise ValueError(f"{name} emulation failed: {error}") from error
        mismatches = [{"case": index, "length": len(cases[index][1]), "reference": left, "candidate": right}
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
        if not contracts or set(contracts) - REFERENCE.keys() or not all(contracts.values()):
            raise ValueError("invalid or empty API contract set")
        report = {"reference": "Windows 7 SP1 AMD64 6.1.7601.17514", "modules": {}, "regressions": []}
        for module, digest in REFERENCE.items():
            original = (args.reference / module).read_bytes()
            if hashlib.sha256(original).hexdigest() != digest:
                raise ValueError(f"{module}: unexpected Windows 7 SP1 reference hash")
            candidate = (args.candidate / module).read_bytes()
            expected, actual = exports(original), exports(candidate)
            report["modules"][module] = {
                **compare_exports(expected, actual),
                "reference_sha256": digest,
                "candidate_sha256": hashlib.sha256(candidate).hexdigest(),
            }
            for name in contracts.get(module, []):
                ref = expected[0].get(name)
                output = actual[0].get(name)
                if ref is None:
                    raise ValueError(f"{module}!{name}: contract absent from reference")
                if output is None or output["ordinal"] != ref["ordinal"]:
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
