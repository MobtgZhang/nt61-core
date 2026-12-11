#!/usr/bin/env python3
"""Classify ordinary and delay PE imports against an audited BTL image."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

import pefile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_pe(data, machine, directories):
    pe = pefile.PE(data=data, fast_load=True)
    if (pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic) != machine:
        raise ValueError(f"PE machine/magic mismatch: {pe.FILE_HEADER.Machine:#06x}/{pe.OPTIONAL_HEADER.Magic:#05x}")
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY[name] for name in directories])
    return pe


def audit(sample, stage, manifest, abi):
    view, machine = {"amd64": ("System32", (0x8664, 0x20b)), "i386": ("SysWOW64", (0x14c, 0x10b))}[abi]
    runtime = stage / "system/Windows" / view
    support_data = (runtime / "nt61-runtime-exports.json").read_bytes()
    support = json.loads(support_data)
    if support["schema"] != 2 or support["machine"].casefold() != abi:
        raise ValueError("Runtime support catalog has the wrong schema or machine")
    status = {(entry["dll"], entry["name"]): entry["support"]
              for group in ("exports", "data_exports") for entry in support[group]}
    prefix = f"system/windows/{view.casefold()}/"
    audited = {record["path"].casefold(): record["sha256"] for record in manifest["files"]}
    candidates = {path.name.casefold(): path for path in runtime.iterdir() if path.suffix.casefold() in (".dll", ".drv")}
    exports = {}

    def resolve(dll, symbol, visited=()):
        key = (dll, symbol)
        if key in visited or len(visited) >= 32:
            return "invalid_forwarder", visited + (key,)
        path = candidates.get(dll)
        if path is None:
            return "missing_module", visited + (key,)
        if dll not in exports:
            data = path.read_bytes()
            if audited.get(prefix + dll) != digest(data):
                raise ValueError(f"Runtime module differs from the audited image: {path}")
            with read_pe(data, machine, ["IMAGE_DIRECTORY_ENTRY_EXPORT"]) as pe:
                entries = getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", ())
                exports[dll] = {symbol: entry for entry in entries for symbol in
                                ([entry.ordinal] + ([entry.name.decode("ascii")] if entry.name else []))}
        entry = exports[dll].get(symbol)
        chain = visited + (key,)
        if entry is None or entry.address == 0:
            return "missing_export", chain
        if entry.forwarder:
            target, _, name = entry.forwarder.decode("ascii").rpartition(".")
            if not target or not name:
                return "invalid_forwarder", chain
            if not target.casefold().endswith((".dll", ".drv")):
                target += ".dll"
            return resolve(target.casefold(), int(name[1:]) if name.startswith("#") else name, chain)
        label = status.get((dll, entry.name.decode("ascii") if entry.name else ""))
        return {"implemented_limited": "connected", "host_service": "connected",
                "unsupported": "placeholder"}.get(label, "unclassified"), chain

    data = sample.read_bytes()
    records = []
    with read_pe(data, machine, ["IMAGE_DIRECTORY_ENTRY_IMPORT", "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"]) as pe:
        for kind, directory in (("ordinary", "DIRECTORY_ENTRY_IMPORT"), ("delay", "DIRECTORY_ENTRY_DELAY_IMPORT")):
            for module in getattr(pe, directory, ()):
                dll = module.dll.decode("ascii").casefold()
                for entry in module.imports:
                    symbol = entry.name.decode("ascii") if entry.name else entry.ordinal
                    state, chain = resolve(dll, symbol)
                    records.append(dict(kind=kind, dll=dll, symbol=symbol, status=state, chain=chain))
    return dict(abi=abi, sample=sample.name, sha256=digest(data), runtime_catalog_sha256=digest(support_data),
                counts=dict(Counter(entry["status"] for entry in records)), imports=records,
                dynamic_imports="not_measured", differential="not_measured")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("stage", "manifest", "x64", "x86", "output"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    args = parser.parse_args()
    try:
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        if manifest["architecture"] != "x86_64":
            raise ValueError("Expected an audited AMD64 image")
        report = dict(schema_version=1, disk_sha256=manifest["disk"]["sha256"],
                      samples=[audit(args.x64, args.stage, manifest, "amd64"),
                               audit(args.x86, args.stage, manifest, "i386")])
        for sample, view in zip(report["samples"], ("system32", "syswow64"), strict=True):
            if sample["runtime_catalog_sha256"] != manifest["disk"]["runtime_catalogs"][f"system/windows/{view}"]:
                raise ValueError(f"Runtime catalog differs from the audited image: {view}")
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, KeyError, pefile.PEFormatError) as failure:
        parser.exit(1, f"{failure}\n")


if __name__ == "__main__":
    main()
