#!/usr/bin/env python3
"""Report static Windows 7 SP1 AMD64 storage-driver imports against staged providers."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

import pefile


AMD64_PE = (0x8664, 0x20b)
DRIVERS = {
    "Classpnp.sys": "f0f1c47cc164b8bf4b99cc4e9c0d34d603051cd01ed369acb9a781ec9cca56aa",
    "disk.sys": "571bc886e87c888da96282e381a746d273b58b9074e84d4ca91275e26056d427",
    "partmgr.sys": "f9fd9dba55274bb72b897550988dcdfd0f2d9367be641dfde07d240052ddc180",
    "volmgr.sys": "31ef342a60af04f4108759a71f8fb7b8c8819216cf3d16a95b2ba0e33a8a9161",
}
KERNEL_IMPORT_BASELINE = {
    "Classpnp.sys": ("KeQueryTimeIncrement", "RtlAppendUnicodeStringToString", "RtlCompareMemory", "RtlCopyUnicodeString",
                     "RtlInitAnsiString", "RtlInitString", "RtlInitUnicodeString", "RtlTimeToTimeFields", "strncmp"),
    "disk.sys": ("RtlCompareMemory", "RtlInitUnicodeString", "RtlUnicodeStringToInteger", "strncmp"),
    "partmgr.sys": ("RtlCompareMemory", "RtlComputeCrc32", "RtlCopyUnicodeString", "RtlGUIDFromString",
                    "RtlInitUnicodeString", "RtlUnicodeStringToInteger"),
    "volmgr.sys": ("RtlAddAccessAllowedAce", "RtlCompareMemory", "RtlCopyUnicodeString", "RtlCreateAcl", "RtlCreateSecurityDescriptor",
                   "RtlGetVersion", "RtlInitUnicodeString", "RtlInitializeSid", "RtlLengthSid", "RtlSetDaclSecurityDescriptor",
                   "RtlSubAuthoritySid"),
}


def read_image(path, directories):
    blob = path.read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    with pefile.PE(data=blob, fast_load=True) as pe:
        machine = (pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic)
        if machine == AMD64_PE:
            pe.parse_data_directories(directories=directories)
        imports = []
        for kind, attribute in (("normal", "DIRECTORY_ENTRY_IMPORT"),
                                ("delay", "DIRECTORY_ENTRY_DELAY_IMPORT")):
            for module in getattr(pe, attribute, []):
                for entry in module.imports:
                    symbol = entry.name.decode("ascii") if entry.name is not None else entry.ordinal
                    imports.append((kind, module.dll.decode("ascii").lower(), symbol))
        exports = {}
        for entry in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []):
            if not entry.address:
                continue
            forwarder = entry.forwarder.decode("ascii") if entry.forwarder else None
            exports[entry.ordinal] = forwarder
            if entry.name is not None:
                exports[entry.name.decode("ascii")] = forwarder
    return {"sha256": digest, "machine": machine, "imports": imports, "exports": exports}


def resolve(providers, module, symbol):
    chain = []
    while (module, symbol) not in chain and len(chain) < 32:
        chain.append((module, symbol))
        provider = providers(module)
        if provider is None:
            return "module_missing", chain
        if provider["machine"] != AMD64_PE:
            return "wrong_machine", chain
        exports = provider["exports"]
        if symbol not in exports:
            return "export_missing", chain
        forwarder = exports[symbol]
        if forwarder is None:
            return "matched", chain
        module, separator, symbol = forwarder.rpartition(".")
        if not separator or not module or not symbol:
            return "invalid_forwarder", chain
        module = module.lower()
        if not module.endswith((".dll", ".exe", ".sys")):
            module += ".dll"
        if symbol.startswith("#"):
            if not symbol[1:].isascii() or not symbol[1:].isdecimal() or len(symbol) > 6:
                return "invalid_forwarder", chain
            symbol = int(symbol[1:])
            if symbol > 65535:
                return "invalid_forwarder", chain
    return "forwarder_cycle_or_depth", chain


def index(directory):
    paths = {}
    for path in directory.iterdir():
        if path.suffix.lower() not in (".exe", ".sys", ".dll") or not path.is_file():
            continue
        name = path.name.lower()
        if path.is_symlink() or name in paths:
            raise ValueError(f"ambiguous binary path: {path}")
        paths[name] = path
    return paths


def check_baseline(reports):
    regressions = []
    for driver, required in KERNEL_IMPORT_BASELINE.items():
        imports = {(row["module"], row["symbol"]): row["status"] for row in reports[driver]["imports"]}
        for symbol in required:
            status = imports.get(("ntoskrnl.exe", symbol), "import_missing")
            if status != "matched":
                regressions.append({"driver": driver, "module": "ntoskrnl.exe", "symbol": symbol, "status": status})
    return regressions


def bind_to_disk(report, manifest):
    files = manifest.get("files", [])
    disk = manifest.get("disk", {})
    digest = disk.get("sha256", "")
    if (manifest.get("architecture") != "x86_64" or disk.get("pe_count") != len(files)
            or len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest)):
        raise ValueError("expected an AMD64 disk PE readback manifest")
    packed = {entry["path"].casefold(): entry for entry in files}
    if len(packed) != len(files):
        raise ValueError("duplicate PE path in disk manifest")
    for module, provider in report["providers"].items():
        relative = f"drivers/{module}" if module.endswith(".sys") else module
        entry = packed.get(f"system/windows/system32/{relative}")
        if entry is None and provider is None:
            continue
        if (entry is None or provider is None or entry["namespace"] != "native"
                or entry["machine"] != "0x8664" or provider["machine"] != AMD64_PE
                or entry["sha256"] != provider["sha256"]):
            raise ValueError(f"{module}: driver import provider differs from the audited disk")
    report["disk_image_sha256"] = digest


def audit(reference, candidate):
    originals = index(reference)
    staged = index(candidate)
    drivers = next((path for path in candidate.iterdir() if path.name.lower() == "drivers"), None)
    if drivers is None or not drivers.is_dir() or drivers.is_symlink():
        raise ValueError("missing staged System32 drivers directory")
    staged_drivers = index(drivers)
    inspected = {}

    def provider(module):
        if module not in inspected:
            path = staged_drivers.get(module) if module.endswith(".sys") else staged.get(module)
            inspected[module] = read_image(path, [0]) if path is not None else None
        return inspected[module]

    reports = {}
    for name, expected_digest in DRIVERS.items():
        if name.lower() not in originals:
            raise ValueError(f"missing SP1 driver: {name}")
        driver = read_image(originals[name.lower()], [1, 13])
        if driver["sha256"] != expected_digest or driver["machine"] != AMD64_PE or not driver["imports"]:
            raise ValueError(f"unexpected SP1 driver image: {name}")
        rows = []
        for kind, module, symbol in driver["imports"]:
            status, chain = resolve(provider, module, symbol)
            rows.append({"kind": kind, "module": module, "symbol": symbol, "status": status, "chain": chain})
        reports[name] = {"sha256": expected_digest, "counts": dict(Counter(row["status"] for row in rows)),
                         "imports": rows}
    return {
        "scope": "Static AMD64 import resolution only; no DriverEntry, dispatch, PnP, or unloading was executed.",
        "baseline_regressions": check_baseline(reports),
        "drivers": reports,
        "providers": {name: {"machine": image["machine"], "sha256": image["sha256"]} if image else None
                      for name, image in inspected.items()},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True, help="Original SP1 System32/drivers")
    parser.add_argument("--candidate", type=Path, required=True, help="Audited AMD64 System32 staging directory")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--native-pe-manifest", type=Path, help="Bind providers to an AMD64 disk PE readback")
    parser.add_argument("--require-baseline", action="store_true", help="Fail if a known static match regresses")
    args = parser.parse_args()
    try:
        result = audit(args.reference, args.candidate)
        if args.native_pe_manifest is not None:
            bind_to_disk(result, json.loads(args.native_pe_manifest.read_text(encoding="utf-8")))
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except (OSError, ValueError, pefile.PEFormatError) as error:
        parser.error(str(error))
    for driver, report in result["drivers"].items():
        print(f"{driver}: {report['counts']} (static only)")
    if args.require_baseline and result["baseline_regressions"]:
        regressions = ", ".join(f"{row['driver']}:{row['module']}!{row['symbol']}={row['status']}"
                                for row in result["baseline_regressions"])
        parser.exit(1, f"SP1 storage-driver static imports regressed: {regressions}\n")


if __name__ == "__main__":
    main()
