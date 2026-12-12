#!/usr/bin/env python3
"""Record original SP1 evidence and generate data-only guest facade metadata.

Requires pefile, pycdlib and 7z. Original binaries remain outside the repository;
only hashes, PE metadata and export identities enter the source tree. An export
identity is not an implementation claim. Never installs Microsoft binaries.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

import pefile
import pycdlib

# The audit scripts are also loaded through importlib by regression fixtures.
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sp1_reference import FOUNDATION, WIM, WIM_HASH, PACKAGES as PACKAGE_REFERENCE, REGISTRY

ROOT = Path(__file__).resolve().parents[1]
ISO_HASH = "70cdfb0cdcbeb2659163e9417d5c242b37ae564da810e7da21dac5c8492ab72f"
FINGERPRINTS = ROOT / "docs/desktop/baselines/win7-sp1-window-placement/original-fingerprints.json"
CORE = {"kernelbase.dll", "kernel32.dll", "sechost.dll", "msvcrt.dll",
        "ntdll.dll", "advapi32.dll", "apisetschema.dll", "user32.dll",
        "gdi32.dll", "imageres.dll", "comdlg32.dll", "comctl32.dll", "crypt32.dll", "bcrypt.dll", "ktmw32.dll",
        "shell32.dll", "ole32.dll", "propsys.dll", "rpcrt4.dll", "winmm.dll", "wintrust.dll", "ws2_32.dll", "wsock32.dll"}
WORKLOADS = {"notepad.exe", "sc.exe", "diskpart.exe", "ping.exe", "pnputil.exe"}


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def schema_v2(data):
    """Windows 7 API_SET_NAMESPACE v2, including importer-specific hosts."""
    def words(offset, count):
        if offset < 0 or offset + count * 4 > len(data):
            raise ValueError("truncated API-set table")
        return struct.unpack_from("<" + "I" * count, data, offset)

    def string(offset, size):
        if size % 2 or offset + size > len(data):
            raise ValueError("invalid API-set string")
        return data[offset:offset + size].decode("utf-16-le").lower()

    version, count = words(0, 2)
    if version != 2 or count > (len(data) - 8) // 12:
        raise ValueError("expected bounded Windows 7 API-set schema v2")
    result = {}
    for i in range(count):
        offset, length, values = words(8 + i * 12, 3)
        name = "api-" + string(offset, length) + ".dll"
        if name in result:
            raise ValueError("duplicate API-set contract")
        hosts = []
        value_count, = words(values, 1)
        if value_count > len(data) // 16:
            raise ValueError("unbounded API-set value count")
        for j in range(value_count):
            no, nl, vo, vl = words(values + 4 + j * 16, 4)
            hosts.append({"importer": string(no, nl), "host": string(vo, vl)})
        if sum(not h["importer"] for h in hosts) != 1:
            raise ValueError("contract needs one default host")
        result[name] = hosts
    return result


def inspect(path, member):
    record = {"path": member, "size": path.stat().st_size, "sha256": digest(path)}
    if path.suffix.lower() == ".cat":
        record["kind"] = "catalog_data_unverified"
        return record
    with pefile.PE(str(path)) as pe:
        record.update(machine=pe.FILE_HEADER.Machine, optional_header_magic=pe.OPTIONAL_HEADER.Magic,
                      timestamp=pe.FILE_HEADER.TimeDateStamp,
                      entry_point=pe.OPTIONAL_HEADER.AddressOfEntryPoint,
                      subsystem=pe.OPTIONAL_HEADER.Subsystem,
                      os_version=[pe.OPTIONAL_HEADER.MajorOperatingSystemVersion,
                                  pe.OPTIONAL_HEADER.MinorOperatingSystemVersion],
                      subsystem_version=[pe.OPTIONAL_HEADER.MajorSubsystemVersion,
                                         pe.OPTIONAL_HEADER.MinorSubsystemVersion])
        if getattr(pe, "VS_FIXEDFILEINFO", None):
            info = pe.VS_FIXEDFILEINFO[0]
            record["file_version"] = [info.FileVersionMS >> 16, info.FileVersionMS & 65535,
                                      info.FileVersionLS >> 16, info.FileVersionLS & 65535]
        record["exports"] = [{"name": x.name.decode("ascii") if x.name else None,
                               "ordinal": x.ordinal,
                               "forwarder": x.forwarder.decode("ascii") if x.forwarder else None}
                              for x in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", [])]
        for directory, key in [("DIRECTORY_ENTRY_IMPORT", "imports"),
                               ("DIRECTORY_ENTRY_DELAY_IMPORT", "delay_imports")]:
            record[key] = [{"dll": x.dll.decode("ascii"),
                            "symbols": [s.name.decode("ascii") if s.name else s.ordinal for s in x.imports]}
                           for x in getattr(pe, directory, [])]
        if path.name.lower() == "apisetschema.dll":
            section = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".apiset")
            record["contracts"] = schema_v2(section.get_data())
    return record


def rust_metadata(records):
    """No code bytes or private ordinals: retain separate x86/x64 identities."""
    lines = ["//! Generated by scripts/audit-sp1-foundation.py from the verified SP1 ISO.",
             "//! Names/ordinals/schema hosts are evidence, not implemented API claims.",
             "#[derive(Clone, Copy, Debug)]",
             "pub struct Export { pub name: &'static str, pub ordinal: u16, pub forwarder: Option<&'static str> }",
             "#[derive(Clone, Copy, Debug)]",
             "pub struct Module { pub name: &'static str, pub x64: bool, pub host: Option<&'static str>, pub importer_hosts: &'static [(&'static str, &'static str)], pub exports: &'static [Export] }",
             "impl Module {",
             "    pub fn host_for_importer(&self, importer: Option<&str>) -> Option<&'static str> {",
             "        importer.and_then(|name| self.importer_hosts.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, host)| *host)).or(self.host)",
             "    }",
             "}",
             "pub const MODULES: &[Module] = &["]
    schemas = {arch: r["contracts"] for arch, modules in records.items()
               for name, r in modules.items() if name == "apisetschema.dll"}
    for arch, modules in sorted(records.items()):
        schema = schemas.get(arch, schemas["x64"])
        for name, record in sorted(modules.items()):
            if name not in CORE and name not in schema:
                continue
            if name in {"advapi32.dll", "apisetschema.dll"}:
                continue  # These have existing authoritative metadata.
            host = next((x["host"] for x in schema.get(name, []) if not x["importer"]), None)
            option = lambda value: "Some(" + json.dumps(value) + ")" if value else "None"
            overrides = ", ".join(f'({json.dumps(x["importer"])}, {json.dumps(x["host"])})'
                                  for x in schema.get(name, []) if x["importer"])
            lines.append(f'Module {{ name: {json.dumps(name)}, x64: {str(arch == "x64").lower()}, host: {option(host)}, importer_hosts: &[{overrides}], exports: &[')
            for export in record["exports"]:
                if export["name"]:
                    lines.append(f'Export {{ name: {json.dumps(export["name"])}, ordinal: {export["ordinal"]}, forwarder: {option(export["forwarder"])} }},')
            lines.append("] },")
    lines.extend(["];",
                  "/// Original per-bitness PE header facts; not a behavior claim.",
                  "#[derive(Clone, Copy, Debug)]",
                  "pub struct Header { pub name: &'static str, pub x64: bool, pub subsystem: u16, pub os_version: [u16; 2], pub subsystem_version: [u16; 2] }",
                  "pub const HEADERS: &[Header] = &["])
    for arch, modules in sorted(records.items()):
        for name, record in sorted(modules.items()):
            if not name.endswith((".dll", ".drv")):
                continue
            lines.append(f'Header {{ name: {json.dumps(name)}, x64: {str(arch == "x64").lower()}, subsystem: {record["subsystem"]}, os_version: {record["os_version"]}, subsystem_version: {record["subsystem_version"]} }},')
    lines.extend(["];", ""])
    return "\n".join(lines)


def extract_members(wim, members, destination):
    seven = shutil.which("7z") or shutil.which("7zz")
    if not seven:
        raise RuntimeError("Install 7-Zip (7z or 7zz) to read the SP1 WIM")
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=destination) as include:
        include.write("\n".join(sorted(set(members))) + "\n")
        include.flush()
        subprocess.run([seven, "x", "-y", str(wim), "-i@" + include.name,
                        "-o" + str(destination)], check=True, stdout=subprocess.DEVNULL)


def generate_metadata(wim, rust_output, fingerprints_output):
    records = {"x64": {}, "x86": {}}
    fingerprints = set()
    manifest = ROOT / "scripts/sp1-runtime-members.txt"
    entries = [line.split() for line in manifest.read_text(encoding="ascii").splitlines()]
    with tempfile.TemporaryDirectory(prefix="nt61-sp1-") as extracted:
        destination = Path(extracted)
        extract_members(wim, (member for _, member in entries), destination)
        for arch, member in entries:
            path = destination / member
            record = inspect(path, member)
            fingerprints.add((record["size"], record["sha256"]))
            if arch == "package" or record.get("kind") == "catalog_data_unverified":
                continue
            expected = {"x64": (0x8664, 0x20B), "x86": (0x014C, 0x10B)}[arch]
            if (record["machine"], record["optional_header_magic"]) != expected:
                raise ValueError(f"Unexpected PE machine or optional-header magic: {member}")
            name = path.name.lower()
            if name in records[arch]:
                raise ValueError(f"Duplicate PE identity in {arch} manifest: {name}")
            records[arch][name] = record
    write_generated(rust_output, rust_metadata(records))
    write_generated(fingerprints_output, json.dumps(sorted(fingerprints), indent=2) + "\n")


def write_generated(output, source):
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=output.parent, delete=False) as stream:
        staged = Path(stream.name)
        try:
            stream.write(source)
            stream.flush()
            staged.replace(output)
        finally:
            staged.unlink(missing_ok=True)
    print(f"Generated {output} (SHA-256 {digest(output)})")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", type=Path, default=ROOT.parent / "cn_windows_7_ultimate_with_sp1_x64_dvd_u_677408.iso")
    parser.add_argument("--wim", type=Path, default=WIM)
    parser.add_argument("--output", type=Path, default=ROOT / "reports/sp1-foundation-reference.json")
    parser.add_argument("--rust-output", type=Path, default=ROOT / "crates/tools/src/fs/sp1_reference.rs")
    parser.add_argument("--fingerprints-output", type=Path, default=FINGERPRINTS)
    parser.add_argument("--headers-output", type=Path, default=ROOT / "docs/desktop/baselines/win7-sp1-window-placement/pe-headers.json")
    parser.add_argument("--refresh-product-snapshot", action="store_true",
                        help="Explicitly replace the historical product hashes from build/x86_64/ntfs/system")
    parser.add_argument("--reference-cache", type=Path, default=FOUNDATION)
    parser.add_argument("--metadata-only", action="store_true",
                        help="Generate production metadata from the pinned WIM without a staged product or audit report")
    args = parser.parse_args()
    if args.metadata_only:
        if args.wim.resolve().is_relative_to(ROOT):
            parser.error("Original SP1 files must remain outside the repository")
        try:
            if not args.wim.is_file() or digest(args.wim) != WIM_HASH:
                raise ValueError(f"Supply the pinned SP1 install.wim at {args.wim} (SHA-256 {WIM_HASH})")
            generate_metadata(args.wim, args.rust_output, args.fingerprints_output)
        except (ValueError, RuntimeError, OSError, subprocess.CalledProcessError) as error:
            parser.error(str(error))
        return
    for original in (args.wim, args.reference_cache):
        if original.resolve() == ROOT or ROOT in original.resolve().parents:
            raise ValueError("original SP1 files must remain outside the repository")
    if digest(args.iso) != ISO_HASH:
        raise ValueError("ISO differs from the selected original SP1 reference")
    wim_hash = digest(args.wim)
    if wim_hash != WIM_HASH:
        raise ValueError("WIM differs from the selected original SP1 reference")
    # Bind the existing WIM cache to the verified ISO without another 3 GB copy.
    iso = pycdlib.PyCdlib()
    iso.open(str(args.iso))
    try:
        with iso.open_file_from_iso(udf_path="/sources/install.wim") as stream:
            h = hashlib.sha256()
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                h.update(chunk)
            if h.hexdigest() != wim_hash:
                raise ValueError("WIM cache differs from the original ISO member")
    finally:
        iso.close()
    spec = importlib.util.spec_from_file_location("win7_compare", ROOT / "scripts/compare-win7-boot.py")
    compare = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(compare)
    metadata = compare.wim_metadata(args.wim)
    selection = compare.select_ultimate(metadata)
    if selection["index"] != 4:
        raise ValueError("expected original AMD64 Ultimate image 4")
    seven = shutil.which("7z") or shutil.which("7zz")
    if not seven:
        raise RuntimeError("7z required")
    listing = subprocess.run([seven, "l", "-slt", str(args.wim)], capture_output=True, text=True, check=True).stdout
    paths = [line[7:] for line in listing.splitlines() if line.startswith("Path = 4/Windows/")]
    wanted = set(re.findall(r"`([^`/\s]+\.(?:dll|sys|cat))`", (ROOT / "reports/issues-files.md").read_text(), re.I))
    wanted = {name.lower() for name in wanted} | CORE | WORKLOADS
    members = []
    locations = {}
    for path in paths:
        low = path.lower()
        name = low.rsplit("/", 1)[-1]
        if name not in wanted and not (name.startswith("api-ms-win-") and name.endswith(".dll")):
            continue
        locations.setdefault(name, []).append(path)
        parent = low.rsplit("/", 1)[0]
        if parent in {"4/windows/system32", "4/windows/syswow64", "4/windows/system32/drivers"}:
            members.append(path)
    # Capture a representative original for side-by-side/DriverStore/CAT-only files.
    selected_names = {p.rsplit("/", 1)[-1].lower() for p in members}
    for name in sorted(wanted - selected_names):
        candidates = locations.get(name, [])
        if candidates:
            members.append(sorted(candidates, key=lambda p: ("/amd64_" not in p.lower(), len(p), p))[0])
    cache = args.reference_cache
    cache.mkdir(parents=True, exist_ok=True)
    extract_members(args.wim, members, cache)
    records = {"x64": {}, "x86": {}, "package": {}}
    for member in sorted(set(members)):
        low = member.lower()
        arch = "x86" if low.startswith("4/windows/syswow64/") else "x64" if low.startswith("4/windows/system32/") else "package"
        records[arch][low.rsplit("/", 1)[-1]] = inspect(cache / member, member)
    artifacts = []
    product = ROOT / "build/x86_64/ntfs/system/Windows"
    # Keep the original comparison snapshot stable when ignored build files
    # disappear or a newer product is staged. Refreshing it is an explicit act.
    previous = json.loads(args.output.read_text()) if args.output.exists() else None
    if previous and not args.refresh_product_snapshot:
        if previous["iso"]["sha256"] != ISO_HASH:
            raise ValueError("cannot reuse product snapshot associated with another ISO")
        artifacts = previous["current_artifacts"]
    else:
        for directory in ("System32", "SysWOW64"):
            for path in sorted((product / directory).rglob("*")):
                if path.is_file() and path.suffix.lower() in {".dll", ".sys", ".cat", ".exe"}:
                    artifacts.append({"path": str(path.relative_to(ROOT)), "size": path.stat().st_size,
                                      "sha256": digest(path)})
        if not artifacts:
            raise ValueError("product snapshot requires a populated build/x86_64/ntfs/system tree")
    result = {"schema": 1, "iso": {"path": str(args.iso), "sha256": ISO_HASH, "size": args.iso.stat().st_size},
              "wim": {"path": str(args.wim), "sha256": wim_hash, "size": args.wim.stat().st_size,
                      "iso_member_verified": True, "xml_sha256": hashlib.sha256(metadata).hexdigest()},
              "selection": selection, "images": records, "locations": dict(sorted(locations.items())),
              "candidate_workloads": sorted(WORKLOADS),
              "not_in_selected_image": sorted(wanted - locations.keys()), "current_artifacts": artifacts,
              "limitations": "PE identities and a fixed historical product artifact hash snapshot only; artifact paths may no longer exist and are not a live filesystem verdict. No behavioral or signature/trust verdict. Package-only file selection is representative, not assembly activation or full driver dependency closure."}
    header_fields = ["sha256", "machine", "subsystem", "os_version", "subsystem_version"]
    headers = {arch: {name: {key: record[key] for key in header_fields}
                      for name, record in sorted(modules.items()) if name.endswith(".dll")}
               for arch, modules in records.items() if arch != "package"}
    args.headers_output.write_text(json.dumps({
        "target": "Original ISO SHA256 " + ISO_HASH + ", WIM index 4; extracted PE header facts only",
        "modules": headers}, indent=2) + "\n")
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    generate_metadata(args.wim, args.rust_output, args.fingerprints_output)
    print(f"Recorded {len(members)} original files, {len(artifacts)} historical product hashes; absent: {result['not_in_selected_image']}")


if __name__ == "__main__":
    main()
