"""Differential probes for Win7 SP1's actual AMD64 TLS get/set code."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct


TLS_CASES = [("get", 0), ("get", 64), ("set", 0), ("get", 0), ("set", 64), ("get", 64),
             ("set", 1087), ("get", 1087), ("set", 1088), ("get", 1088),
             ("set", 0xffffffff), ("get", 0xffffffff)]
REFERENCE_METHOD = "win7-amd64-kernelbase-ntdll-synthetic-teb"


def thread_fixture_exited(serial):
    if "[NATIVE-THREAD] FAIL" in serial:
        return False
    completed = re.search(r"^\[NATIVE-THREAD\] PASS\r?$", serial, re.MULTILINE)
    if not completed:
        return False
    exit_code = re.search(r"^K:exit-code=(?:0x)?0*61e117\r?$", serial[completed.end():],
                          re.MULTILINE | re.IGNORECASE)
    if not exit_code:
        return False
    return bool(re.search(r"^PS: process exit pid=(?:0x)?[0-9a-f]+\r?$",
                          serial[completed.end() + exit_code.end():], re.MULTILINE | re.IGNORECASE))


def guest_observations(path):
    observations = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.startswith("[NATIVE-TLS]"):
            continue
        match = re.fullmatch(r"\[NATIVE-TLS\] ([0-9a-f]{2}) ([0-9a-f]{16}) ([0-9a-f]{8})", line)
        if not match:
            raise ValueError("malformed Ring 3 TLS observation")
        index, value, last_error = (int(field, 16) for field in match.groups())
        if index != len(observations):
            raise ValueError("missing, repeated, or unordered Ring 3 TLS observation")
        observations.append([value, last_error])
    if len(observations) != len(TLS_CASES):
        raise ValueError("incomplete Ring 3 TLS observations")
    return observations


def reference_hashes(reference):
    return {**reference["tls_reference"], "ntdll.dll": reference["sha256"]["ntdll.dll"]}


def reference_observations(directory, expected_hashes):
    import pefile
    import unicorn
    from unicorn.x86_const import (UC_X86_REG_GS_BASE, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX,
                                   UC_X86_REG_RIP, UC_X86_REG_RSP)

    emulator = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    images = {}
    exports = {}
    for name, digest in expected_hashes.items():
        blob = (directory / name).read_bytes()
        if hashlib.sha256(blob).hexdigest() != digest:
            raise ValueError(f"{name}: unexpected Windows 7 SP1 TLS reference hash")
        with pefile.PE(data=blob, fast_load=True) as image:
            if (image.FILE_HEADER.Machine, image.OPTIONAL_HEADER.Magic) != (0x8664, 0x20b):
                raise ValueError(f"{name}: expected AMD64 PE32+")
            image.parse_data_directories(directories=[0, 1])
            base = image.OPTIONAL_HEADER.ImageBase
            size = (image.OPTIONAL_HEADER.SizeOfImage + 0xfff) & ~0xfff
            emulator.mem_map(base, size)
            emulator.mem_write(base, image.get_memory_mapped_image())
            exports[name] = {entry.name: base + entry.address for entry in image.DIRECTORY_ENTRY_EXPORT.symbols
                             if entry.name and not entry.forwarder}
            images[name] = {entry.name: entry.address for module in getattr(image, "DIRECTORY_ENTRY_IMPORT", ())
                            if module.dll.lower() == b"ntdll.dll" for entry in module.imports}

    for name in (b"RtlNtStatusToDosError", b"RtlSetLastWin32Error"):
        address = images["KernelBase.dll"][name]
        emulator.mem_write(address, struct.pack("<Q", exports["ntdll.dll"][name]))

    teb, expansion, stack, stop = 0x10000, 0x12000, 0x14000, 0x16000
    emulator.mem_map(teb, stop + 0x1000 - teb)
    emulator.reg_write(UC_X86_REG_GS_BASE, teb)
    emulator.mem_write(teb + 0x30, struct.pack("<Q", teb))
    stack_pointer = stack + 0x1008
    observations = []
    for operation, slot in TLS_CASES:
        # Expansion storage is supplied by the harness; heap allocation is not exercised.
        if operation == "set" and slot == 64:
            emulator.mem_write(teb + 0x1780, struct.pack("<Q", expansion))
        emulator.mem_write(teb + 0x68, struct.pack("<I", 0xff823456))
        emulator.mem_write(stack_pointer, struct.pack("<Q", stop))
        emulator.reg_write(UC_X86_REG_RSP, stack_pointer)
        emulator.reg_write(UC_X86_REG_RCX, slot)
        emulator.reg_write(UC_X86_REG_RDX, 0xabcdef0187654321)
        function = b"TlsSetValue" if operation == "set" else b"TlsGetValue"
        try:
            emulator.emu_start(exports["KernelBase.dll"][function], stop, count=4096)
        except unicorn.UcError as error:
            raise ValueError(f"Win7 TLS reference {function.decode()}({slot}): {error}") from error
        if emulator.reg_read(UC_X86_REG_RIP) != stop:
            raise ValueError("Win7 TLS reference did not return within the instruction budget")
        value = emulator.reg_read(UC_X86_REG_RAX)
        last_error = struct.unpack("<I", emulator.mem_read(teb + 0x68, 4))[0]
        observations.append([value & 0xffffffff if operation == "set" else value, last_error])
    return observations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--guest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        baseline = json.loads(Path(__file__).with_name("win7-api-reference.json").read_text(encoding="utf-8"))
        hashes = reference_hashes(baseline)
        expected = reference_observations(args.reference, hashes)
        observed = guest_observations(args.guest / "serial.log")
        guest = json.loads((args.guest / "result.json").read_text(encoding="utf-8"))
        report = {"method": REFERENCE_METHOD, "reference": baseline["reference"], "sha256": hashes,
                  "candidate_fixture_sha256": guest["fixture_sha256"],
                  "cases": [{"operation": operation, "slot": slot, "reference": left, "candidate": right}
                            for (operation, slot), left, right in zip(TLS_CASES, expected, observed)]}
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"{error}\n")
    differences = sum(left != right for left, right in zip(expected, observed))
    print(f"{len(TLS_CASES)} Win7 TLS get/set cases, {differences} differences")
    return bool(differences)


if __name__ == "__main__":
    raise SystemExit(main())
