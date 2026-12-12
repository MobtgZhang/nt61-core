#!/usr/bin/env python3
"""Compare WinTrust PE identities and resolve its SP1 static loader links."""
import argparse
import importlib.util
import json
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    "foundation", Path(__file__).with_name("audit-sp1-foundation.py")
)
foundation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(foundation)


def identity(export):
    return export["ordinal"], export["name"], export["forwarder"]


def audit(reference, candidate):
    modules = {}
    files = {path.name.lower(): path for path in reference.iterdir() if path.is_file()}

    def inspect(dll):
        if dll not in modules:
            path = files.get(dll)
            modules[dll] = foundation.inspect(path, dll) if path else None
        return modules[dll]

    schema = inspect("apisetschema.dll")["contracts"]
    original = inspect("wintrust.dll")

    def trace(dll, symbol, importer):
        chain = []
        seen = set()
        while (dll, symbol, importer) not in seen:
            seen.add((dll, symbol, importer))
            chain.append([dll, symbol])
            if dll in schema:
                hosts = schema[dll]
                host = next((entry for entry in hosts if entry["importer"] == importer), None)
                dll = (host or next(entry for entry in hosts if not entry["importer"]))["host"]
                continue
            record = inspect(dll)
            if record is None:
                return dict(chain=chain, result="module_missing_from_reference", importer=importer)
            key = "ordinal" if isinstance(symbol, int) else "name"
            export = next((entry for entry in record["exports"] if entry[key] == symbol), None)
            if export is None:
                return dict(chain=chain, result="export_missing_from_reference", importer=importer)
            if not export["forwarder"]:
                return dict(chain=chain, result="resolved", ordinal=export["ordinal"])
            forward_module, symbol = export["forwarder"].rsplit(".", 1)
            importer, dll = dll, forward_module.lower()
            if not dll.endswith((".dll", ".drv", ".exe")):
                dll += ".dll"
            if symbol.startswith("#"):
                symbol = int(symbol[1:])
        return dict(chain=chain, result="cycle")

    imports = {}
    for kind in ("imports", "delay_imports"):
        imports[kind] = [
            dict(dll=entry["dll"], symbols=[
                dict(symbol=symbol, **trace(entry["dll"].lower(), symbol, "wintrust.dll"))
                for symbol in entry["symbols"]
            ])
            for entry in original[kind]
        ]
    result = dict(original=original, links=imports,
                  reference_hashes={dll: record["sha256"] for dll, record in modules.items() if record})
    if candidate:
        current = foundation.inspect(candidate / "wintrust.dll", "wintrust.dll")
        if current["machine"] != original["machine"]:
            raise ValueError(f"Candidate machine differs: {candidate}")
        expected = {identity(entry): entry for entry in original["exports"]}
        actual = {identity(entry): entry for entry in current["exports"]}
        result["candidate"] = current
        result["comparison"] = {
            "matching": len(expected.keys() & actual.keys()),
            "missing": [entry for key, entry in expected.items() if key not in actual],
            "extra": [entry for key, entry in actual.items() if key not in expected],
        }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path, help="extracted install.wim image 4 Windows directory")
    parser.add_argument("--candidate", type=Path, help="candidate Windows directory")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    reports = {
        arch: audit(args.reference / directory, args.candidate / directory if args.candidate else None)
        for arch, directory in (("amd64", "System32"), ("x86", "SysWOW64"))
    }
    args.output.write_text(json.dumps(reports, indent=2) + "\n")


if __name__ == "__main__":
    main()
