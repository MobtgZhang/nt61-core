#!/usr/bin/env python3
"""Audit a staged Windows tree before packing it into a boot image."""
import argparse
import hashlib
import json
import pathlib
import struct

ROOT = pathlib.Path(__file__).resolve().parents[1]
MACHINES = {"x86_64": 0x8664, "aarch64": 0xaa64, "riscv64": 0x5064, "loongarch64": 0x6264}
FORBIDDEN = {"nt61apps.dll", "nt61run.exe", "nt61games.exe", "gettingstarted.exe",
             "storahci.sys", "stornvme.sys", "iastor.sys", "hpet.sys", "autoexec.bat", "bootedit.exe"}
REQUIRED = ("Windows/explorer.exe", "Windows/HelpPane.exe", "Windows/System32/taskmgr.exe",
            "Windows/System32/notepad.exe", "Windows/System32/diskpart.exe", "Windows/System32/bcdedit.exe",
            "Windows/System32/calc.exe", "Windows/System32/mspaint.exe", "Windows/System32/resmon.exe", "Windows/System32/drivers/msahci.sys",
            "Program Files/Windows NT/Accessories/wordpad.exe",
            "Program Files/Microsoft Games/Minesweeper/Minesweeper.exe")


def inspect(root, arch):
    records, errors = [], []
    if not root.is_dir():
        return {"architecture": arch, "passed": False, "errors": [f"Missing system tree: {root}"], "files": []}
    for relative in REQUIRED:
        if not (root / relative).is_file():
            errors.append(f"Missing original installation path: {relative}")
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        if path.name.lower() in FORBIDDEN:
            errors.append(f"Obsolete/non-default file: {relative}")
        data = path.read_bytes()
        record = {"path": relative, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        if path.suffix.lower() in (".exe", ".dll", ".sys", ".efi"):
            header = struct.unpack_from("<I", data, 0x3c)[0] if len(data) >= 64 else len(data)
            if data[:2] != b"MZ" or header + 24 > len(data) or data[header:header + 4] != b"PE\0\0":
                errors.append(f"Invalid PE: {relative}")
            else:
                machine, = struct.unpack_from("<H", data, header + 4)
                record["machine"] = hex(machine)
                if relative.lower() in ("windows/explorer.exe", "windows/system32/logonui.exe"):
                    if header + 24 + 60 > len(data):
                        errors.append(f"Truncated desktop PE header: {relative}")
                    else:
                        image_size, = struct.unpack_from("<I", data, header + 24 + 56)
                        record["image_size"] = image_size
                        # Match load_image_full, including zero-filled heap/BSS.
                        # Small disk files can still exceed the mapped-image cap.
                        if image_size == 0 or image_size > 128 * 1024 * 1024:
                            errors.append(f"Desktop PE exceeds loader image-size policy: {relative}: {image_size}")
                if path.name.lower() in ("notepad.exe", "mspaint.exe", "diskpart.exe", "bcdedit.exe"):
                    if header + 24 + 70 > len(data):
                        errors.append(f"Truncated application PE header: {relative}")
                    else:
                        subsystem, = struct.unpack_from("<H", data, header + 24 + 68)
                        record["subsystem"] = subsystem
                        expected_subsystem = 3 if path.name.lower() in ("diskpart.exe", "bcdedit.exe") else 2
                        if subsystem != expected_subsystem:
                            errors.append(f"Wrong Windows PE subsystem: {relative}: {subsystem}, expected {expected_subsystem}")
                # Guest compatibility DLLs have their own directories; the
                # native System32 tree must still match the selected ISA.
                parts = relative.lower().split("/")
                compatibility = {"syswow64": 0x14c, "sysx64": 0x8664}
                expected_machine = (compatibility.get(parts[1], MACHINES[arch])
                                    if len(parts) > 2 and parts[0] == "windows" else MACHINES[arch])
                if machine != expected_machine:
                    errors.append(f"Wrong PE architecture: {relative}: {machine:#x}, expected {expected_machine:#x}")
        records.append(record)
    return {"architecture": arch, "passed": not errors, "errors": errors, "files": records}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("architecture", choices=MACHINES)
    parser.add_argument("--system", type=pathlib.Path)
    parser.add_argument("--output", type=pathlib.Path)
    args = parser.parse_args()
    result = inspect(args.system or ROOT / "build" / args.architecture / "ntfs/system", args.architecture)
    if args.output:
        args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(f"{args.architecture}: {len(result['files'])} files: {'PASS' if result['passed'] else 'FAIL'}")
    for error in result["errors"]:
        print(error)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
