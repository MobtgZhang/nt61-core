#!/usr/bin/env python3
"""Compare the five foundation PE surfaces and attach matching guest observations."""

import argparse
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FOUNDATION = ("winload.efi", "ntoskrnl.exe", "hal.dll", "ntdll.dll", "kernel32.dll")
USER_MODULES = FOUNDATION[3:]
ARCHITECTURES = {"x86_64": 0x8664, "aarch64": 0xAA64, "riscv64": 0x5064, "loongarch64": 0x6264}
FOCUS = {
    "winload.efi": ("boot_handoff", "bcd", "kernel_and_driver_load", "memory_map", "boot_errors"),
    "ntoskrnl.exe": ("driver_imports", "object_and_process", "system_service_abi"),
    "hal.dll": ("interrupts", "clock", "ipi", "dma_and_cache", "platform_init"),
    "ntdll.dll": ("loader", "system_calls", "rtl", "exception_dispatch", "thread_local_state"),
    "kernel32.dll": ("win32_api", "forwarding", "error_mapping", "process_and_thread", "file_io"),
}
CHILD_APIS = {
    "CreateProcessA": ("STARTUPINFOA (cb={startup_size}), PROCESS_INFORMATION, ANSI command line", "TRUE"),
    "CreateProcessW": ("STARTUPINFOW (cb={startup_size}), PROCESS_INFORMATION, UTF-16 command line", "TRUE"),
    "WaitForSingleObject": ("process or thread HANDLE, DWORD timeout (INFINITE)", "WAIT_OBJECT_0"),
    "GetExitCodeProcess": ("process HANDLE, output DWORD", "TRUE; output 53 or 61"),
    "GetExitCodeThread": ("thread HANDLE, output DWORD", "TRUE; output 53 or 61"),
    "CloseHandle": ("process or thread HANDLE", "TRUE"),
    "ExitProcess": ("UINT exit code", "parent exits 37"),
}


def check_pe_identity(record, machine):
    magic = 0x10B if machine == 0x014C else 0x20B
    actual = record["machine"], record["optional_header_magic"]
    if actual != (machine, magic):
        raise ValueError(f"Unexpected PE identity in {record['path']}: "
                         f"Machine {actual[0]:#06x}, Magic {actual[1]:#05x}; "
                         f"expected {machine:#06x}/{magic:#05x}")


def audit_module(reference, product):
    def exports(record):
        return {(entry["name"], entry["ordinal"] if entry["name"] is None else None): entry
                for entry in record["exports"]} if record else {}

    def identity(record):
        return {key: value for key, value in record.items() if key != "exports"} if record else None

    expected, delivered = exports(reference), exports(product)
    interfaces = []
    for key in sorted(expected.keys() | delivered.keys(), key=lambda entry: (entry[0] is None, entry[0] or "", entry[1] or 0)):
        original = expected.get(key)
        candidate = delivered.get(key)
        interfaces.append({
            "name": key[0], "reference": original, "product": candidate,
            "status": "declared" if candidate else "missing",
            "input_layout_version": None, "success_status": None, "failure_status": None,
            "permissions": None, "dependencies": None, "differential_samples": [],
        })
    return {"reference": identity(reference), "product": identity(product), "interfaces": interfaces}


def attach_child_evidence(foundation, hosts, evidence_dir):
    fixture_path = evidence_dir / "guest-programs.json"
    runtime_path = evidence_dir / "runtime-dlls.json"
    fixture = json.loads(fixture_path.read_text())
    expected = {"CreateProcessA": 53, "CreateProcessW": 61}
    if (fixture.get("mode") != "child-process" or fixture.get("passed") is not True
            or fixture.get("expected_child_exit_codes") != expected):
        raise ValueError("Expected a passing child-process probe with the standard exit codes")
    observed = json.loads(runtime_path.read_text())
    dll_hashes = {entry["guest_path"].lower(): entry["sha256"] for entry in observed}
    source = {
        "kind": "child-process", "host_arch": "x86_64", "backend": "btl",
        "directory": str(evidence_dir.resolve()),
        "artifacts": {path.name: foundation.digest(path) for path in (fixture_path, runtime_path)},
    }
    for abi, folder, bits, startup_size in (("amd64", "system32", 64, 104), ("wow64-pe32", "syswow64", 32, 68)):
        view = hosts.get("x86_64", {}).get(abi, {})
        if not view:
            raise ValueError(f"Child-process evidence requires an x86_64 build for {abi}")
        check_name = f"btl{bits} checks CreateProcessA/W, both waits and distinct child exit codes"
        if not any(check.get("name") == check_name and check.get("passed") is True
                   and check.get("exit_code") == 37 for check in fixture["checks"]):
            raise ValueError(f"Missing passing BTL {bits}-bit parent probe")
        for name in USER_MODULES:
            product = view[name]["product"]
            if not product or dll_hashes.get(f"c:\\windows\\{folder}\\{name}") != product["sha256"]:
                raise ValueError(f"Child-process evidence DLL hash mismatch for {abi}/{name}")
        kernel = view["kernel32.dll"]
        interfaces = {entry["name"]: entry for entry in kernel["interfaces"] if entry["product"]}
        if CHILD_APIS.keys() - interfaces.keys():
            raise ValueError(f"Child-process probe imports are missing from {abi}/kernel32.dll")
        guest_abi = "pe32" if bits == 32 else "pe32plus"
        image_format = "PE32" if bits == 32 else "PE32+"
        for name, (layout, success) in CHILD_APIS.items():
            interfaces[name].update({
                "status": "guest-verified",
                "input_layout_version": f"{image_format} {layout.format(startup_size=startup_size)}",
                "success_status": success,
                "guest_samples": [{**source, "guest_abi": guest_abi}],
            })
        kernel["behavioral_coverage"]["process_and_thread"] = "selected guest-verified BTL child-process cases"


def audit_native_x86(foundation, wim, index, expected_hash, sku, language):
    digest = foundation.digest(wim)
    if digest != expected_hash.lower():
        raise ValueError(f"Unexpected native x86 WIM SHA-256: {digest}")
    components = {}
    modules = (*FOUNDATION, "winload.exe")
    members = {name: f"{index}/Windows/System32/{name}" for name in modules}
    with tempfile.TemporaryDirectory(prefix="nt61-contract-x86-") as extracted:
        directory = Path(extracted)
        foundation.extract_members(wim, members.values(), directory)
        for name, member in members.items():
            path = directory / member
            if name == "winload.efi" and not path.is_file():
                components[name] = None
                continue
            record = foundation.inspect(path, member)
            check_pe_identity(record, 0x014C)
            if record.get("file_version", [])[:3] != [6, 1, 7601]:
                raise ValueError(f"Expected a native Windows 7 SP1 x86 component: {member}")
            components[name] = record
    return {"wim_sha256": digest, "index": index, "sku": sku, "language": language,
            "components": components}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wim", type=Path, required=True)
    parser.add_argument("--build-dir", type=Path, default=ROOT / "build")
    parser.add_argument("--arch", choices=ARCHITECTURES, action="append")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--child-evidence", type=Path, help="AMD64 BTL child-process evidence directory")
    parser.add_argument("--x86-wim", type=Path, help="Independently sourced native x86 SP1 install.wim")
    parser.add_argument("--x86-index", type=int)
    parser.add_argument("--x86-sha256")
    parser.add_argument("--x86-sku")
    parser.add_argument("--x86-language")
    args = parser.parse_args()
    x86_options = (args.x86_wim, args.x86_index, args.x86_sha256, args.x86_sku, args.x86_language)
    if any(value is not None for value in x86_options) and (
        not all(x86_options) or args.x86_index < 1 or not re.fullmatch(r"[a-fA-F0-9]{64}", args.x86_sha256)
    ):
        parser.error("Native x86 reference requires --x86-wim, a positive --x86-index, "
                     "a 64-digit --x86-sha256, --x86-sku and --x86-language")
    for wim in (args.wim, args.x86_wim):
        if wim is not None and (not wim.is_file() or wim.resolve().is_relative_to(ROOT)):
            parser.error(f"Supply a readable SP1 WIM outside the repository: {wim}")

    spec = importlib.util.spec_from_file_location("foundation", ROOT / "scripts/audit-sp1-foundation.py")
    foundation = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(foundation)
    wim_hash = foundation.digest(args.wim)
    if wim_hash != foundation.WIM_HASH:
        parser.error(f"Expected SP1 WIM SHA-256 {foundation.WIM_HASH}")
    native_x86 = None
    if args.x86_wim:
        try:
            native_x86 = audit_native_x86(foundation, *x86_options)
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            parser.error(str(error))
    rows = {}
    references = {"amd64": ("System32", FOUNDATION), "wow64-pe32": ("SysWOW64", USER_MODULES)}
    with tempfile.TemporaryDirectory(prefix="nt61-contract-") as extracted:
        directory = Path(extracted)
        members = [f"4/Windows/{folder}/{name}" for folder, modules in references.values() for name in modules]
        foundation.extract_members(args.wim, members, directory)
        originals = {(abi, name): foundation.inspect(directory / member, member)
                     for abi, (folder, modules) in references.items() for name in modules
                     for member in (f"4/Windows/{folder}/{name}",)}

    build_dir = args.build_dir.resolve()
    for arch in args.arch or ARCHITECTURES:
        views = [("amd64" if arch == "x86_64" else arch, "System32", FOUNDATION, ARCHITECTURES[arch])]
        if arch == "x86_64":
            views.append(("wow64-pe32", "SysWOW64", USER_MODULES, 0x014C))
        rows[arch] = {}
        for abi, folder, modules, machine in views:
            result = rows[arch][abi] = {}
            for name in modules:
                path = build_dir / arch / "ntfs" / "system" / "Windows" / folder / name
                candidate = foundation.inspect(path, str(path.relative_to(build_dir))) if path.is_file() else None
                reference = originals.get((abi, name))
                try:
                    if candidate:
                        check_pe_identity(candidate, machine)
                    if reference:
                        check_pe_identity(reference, machine)
                except ValueError as error:
                    parser.error(str(error))
                result[name] = {"behavioral_coverage": {area: "unverified" for area in FOCUS[name]},
                                **audit_module(reference, candidate)}

    if args.child_evidence:
        try:
            attach_child_evidence(foundation, rows, args.child_evidence)
        except (OSError, KeyError, ValueError, TypeError) as error:
            parser.error(str(error))

    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    foundation.write_generated(args.output, json.dumps({
        "schema": 4, "audit_source_head": head, "build_dir": str(build_dir),
        "reference": {"wim_sha256": wim_hash, "index": 4, "sku": "Ultimate", "language": "zh-CN"},
        "reference_scope": "AMD64 SP1 and its WOW64 user DLLs are compared to matching project views.",
        "native_x86_reference": native_x86,
        "field_scope": "Null fields require behavioral evidence. PE declarations do not establish implementation.",
        "hosts": rows,
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
