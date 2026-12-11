#!/usr/bin/env python3
"""Audit production-packaged guest DLLs against verified SP1 PE identities.

This is a structural/support inventory, not proof of complete Windows behavior.
Run build-tool --build runtime for each host into ROOT/HOST before invoking it.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

import pefile

ROOT = Path(__file__).resolve().parents[1]
HOSTS = ("x86_64", "aarch64", "riscv64", "loongarch64")
SUPPORT = {"implemented_limited", "host_service", "unsupported"}


def audit_directory(directory, x64, baseline):
    manifest_path = directory / "nt61-runtime-exports.json"
    manifest = json.loads(manifest_path.read_text())
    machine, magic = (0x8664, 0x20b) if x64 else (0x14c, 0x10b)
    if manifest["machine"] != ("AMD64" if x64 else "I386"):
        raise ValueError(f"{directory}: wrong manifest machine")
    originals = baseline["images"]["x64" if x64 else "x86"]
    metadata = {(e["dll"], e["name"]): e for e in manifest["exports"]}
    for export in manifest["forwarders"]:
        key = export["dll"], export["name"]
        if key in metadata:
            raise ValueError(f"duplicate manifest export: {key}")
        metadata[key] = export
    expected_files = {dll for dll, _ in metadata}
    for contract in manifest["contracts"]:
        name = contract["dll"]
        if contract.get("baseline") == "Windows 7 SP1 reference":
            original = {e["name"]: e["ordinal"] for e in originals[name]["exports"] if e["name"]}
            delivered = {e["name"]: e["ordinal"] for e in contract["forwarders"]}
            unavailable = {e["name"]: e["ordinal"] for e in contract["unavailable_exports"]}
            if delivered.keys() & unavailable.keys() or delivered | unavailable != original:
                raise ValueError(f"{name}: incomplete or overlapping original export inventory")
            if contract["delivered"] != bool(delivered):
                raise ValueError(f"{name}: inconsistent delivery flag")
        for export in contract["forwarders"]:
            key = name, export["name"]
            if key in metadata:
                raise ValueError(f"duplicate facade export: {key}")
            metadata[key] = export
        if contract["forwarders"]:
            expected_files.add(name)
    if {p.name for p in directory.glob("*.dll")} != expected_files:
        raise ValueError(f"{directory}: unexpected/missing DLL or stale undelivered facade")
    native = {name for e in manifest["native_services"] for name in (e["name"], e["zw_alias"])}
    modules = {}
    for name in sorted(expected_files):
        path = directory / name
        raw = path.read_bytes()
        with pefile.PE(data=raw) as pe:
            if (pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic) != (machine, magic):
                raise ValueError(f"{path}: wrong PE machine/bitness")
            if not pe.FILE_HEADER.Characteristics & 0x2000:
                raise ValueError(f"{path}: DLL characteristic missing")
            reference = originals.get(name)
            if reference is None:
                raise ValueError(f"{path}: no original SP1 identity for this bitness")
            header = pe.OPTIONAL_HEADER
            for field, actual in (
                ("subsystem", header.Subsystem),
                ("os_version", [header.MajorOperatingSystemVersion, header.MinorOperatingSystemVersion]),
                ("subsystem_version", [header.MajorSubsystemVersion, header.MinorSubsystemVersion]),
            ):
                if actual != reference[field]:
                    raise ValueError(f"{path}: {field} differs from original SP1: {actual} != {reference[field]}")
            if not pe.verify_checksum():
                raise ValueError(f"{path}: stale PE checksum")
            if getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []):
                raise ValueError(f"{path}: unexpected machine-code import dependency")
            exports = {}
            for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                if not symbol.name:
                    raise ValueError(f"{path}: unrecorded ordinal-only export")
                symbol_name = symbol.name.decode("ascii")
                if symbol_name in exports:
                    raise ValueError(f"{path}: duplicate export name")
                exports[symbol_name] = {
                    "ordinal": symbol.ordinal,
                    "target": symbol.forwarder.decode("ascii") if symbol.forwarder else None,
                }
        reference = originals.get(name)
        original = {e["name"]: e["ordinal"] for e in reference["exports"] if e["name"]} if reference else {}
        states = Counter()
        private = []
        native_unverified = []
        for symbol, emitted in exports.items():
            entry = metadata.get((name, symbol))
            if symbol in original:
                if emitted["ordinal"] != original[symbol]:
                    raise ValueError(f"{path}!{symbol}: ordinal differs from original SP1")
            elif reference:
                if emitted["ordinal"] < 0x1000:
                    raise ValueError(f"{path}!{symbol}: extension collides with original ordinal space")
                private.append(symbol)
                if entry and entry.get("ordinal_provenance") != "NT61 private":
                    raise ValueError(f"{path}!{symbol}: extension missing provenance")
            if entry:
                if entry.get("ordinal", emitted["ordinal"]) != emitted["ordinal"]:
                    raise ValueError(f"{path}!{symbol}: manifest ordinal mismatch")
                if entry.get("target") != emitted["target"]:
                    raise ValueError(f"{path}!{symbol}: manifest forwarder mismatch")
                if entry["support"] not in SUPPORT or not entry["scope"]:
                    raise ValueError(f"{path}!{symbol}: missing support scope")
                states[entry["support"]] += 1
            elif name == "ntdll.dll" and symbol in native:
                native_unverified.append(symbol)
            else:
                raise ValueError(f"{path}!{symbol}: export has no support inventory")
        recorded = {symbol for dll, symbol in metadata if dll == name}
        if not recorded <= exports.keys():
            raise ValueError(f"{path}: manifest advertises missing exports")
        modules[name] = {
            "path": str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path),
            "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw),
            "machine": machine, "checksum_verified": True,
            "original_path": reference["path"] if reference else None,
            "original_sha256": reference["sha256"] if reference else None,
            "original_named_exports": len(original), "delivered_named_exports": len(exports),
            "support_counts": dict(sorted(states.items())),
            "private_extensions": sorted(private),
            "native_exports_not_behaviorally_verified": sorted(native_unverified),
            "missing_original_exports": [{"name": n, "ordinal": original[n]}
                                         for n in sorted(original.keys() - exports.keys())],
            "exports": exports,
        }
    # Every forwarder must close over a real export of the same guest bitness.
    def resolve(dll, symbol, seen):
        key = dll, symbol
        if key in seen or len(seen) > 32:
            raise ValueError(f"{directory}: cyclic/unbounded forwarder {key}")
        export = modules[dll]["exports"][symbol]
        if export["target"]:
            host, target = export["target"].rsplit(".", 1)
            host = host.lower().removesuffix(".dll") + ".dll"
            resolve(host, target, seen | {key})
            entry = metadata[key]
            if entry["support"] != metadata[host, target]["support"]:
                raise ValueError(f"{directory}: forwarder inflates target support: {key}")
    for dll, module in modules.items():
        for symbol in module["exports"]:
            resolve(dll, symbol, set())
    return {
        "manifest_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
        "module_count": len(modules), "modules": modules,
        "undelivered_contracts": [c["dll"] for c in manifest["contracts"] if not c["forwarders"]],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT / "build/sp1-foundation-implementation")
    parser.add_argument("--output", type=Path, default=ROOT / "reports/sp1-runtime-artifacts.json")
    args = parser.parse_args()
    baseline = json.loads((ROOT / "reports/sp1-foundation-reference.json").read_text())
    result = {"schema": 1, "original_iso_sha256": baseline["iso"]["sha256"], "hosts": {},
              "limitations": "PE structure, original named ordinals, checksums, support inventory and forwarder closure only. No full-system boot, hardware, driver, signature/trust or complete Windows ABI verdict. Non-x86 host packaging is not execution validation. Additional NT61 API-set contracts are outside the original SP1 baseline."}
    for host in HOSTS:
        windows = args.root.resolve() / host / "system/Windows"
        result["hosts"][host] = {
            "x64": audit_directory(windows / ("System32" if host == "x86_64" else "SysX64"), True, baseline),
            "x86": audit_directory(windows / "SysWOW64", False, baseline),
        }
        if host != "x86_64" and list((windows / "System32").glob("*.dll")):
            raise ValueError(f"{host}: guest x64 DLL must not occupy native System32")
        for arch in ("x64", "x86"):
            current = {n: m["sha256"] for n, m in result["hosts"][host][arch]["modules"].items()}
            reference = {n: m["sha256"] for n, m in result["hosts"]["x86_64"][arch]["modules"].items()}
            if current != reference:
                raise ValueError(f"{host}: architecture-independent guest payload differs")
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    print("Verified production guest packages on all four host layouts: " +
          ", ".join(f"{a}={result['hosts']['x86_64'][a]['module_count']} DLLs" for a in ("x64", "x86")))


if __name__ == "__main__":
    main()
