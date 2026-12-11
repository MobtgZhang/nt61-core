#!/usr/bin/env python3
"""Audit the actual staged PE files and package only their native architecture."""

import argparse
import collections
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import zipfile


MACHINES = {"x86_64": 0x8664, "aarch64": 0xAA64, "riscv64": 0x5064, "loongarch64": 0x6264,
            "mips64el": 0x0166}
EXTENSIONS = {".dll", ".drv", ".exe", ".sys", ".efi", ".cpl", ".scr", ".ocx", ".mui"}
REQUIRED = {"ntoskrnl.exe", "hal.dll", "ntdll.dll", "kernel32.dll", "winspool.drv", "winload.efi"}
REQUIRED_X86_RUNTIME = {"rpcrt4.dll", "winmm.dll"}
WIN32_SUBSYSTEMS = {2, 3}


def read_header(stream):
    dos = stream.read(64)
    if len(dos) != 64 or dos[:2] != b"MZ":
        raise ValueError("missing DOS header")
    offset = struct.unpack_from("<I", dos, 60)[0]
    stream.seek(offset)
    header = stream.read(26)
    if offset < 64 or len(header) != 26 or header[:4] != b"PE\0\0":
        raise ValueError("invalid PE signature")
    machine, sections, _, _, _, optional_size, flags, magic = struct.unpack_from("<HHIIIHHH", header, 4)
    minimum = {0x10B: 96, 0x20B: 112}.get(magic)
    if minimum is None or optional_size < minimum or not sections or not flags & 2:
        raise ValueError("invalid COFF or optional header")
    stream.seek(0, 2)
    if offset + 24 + optional_size + sections * 40 > stream.tell():
        raise ValueError("truncated optional header or section table")
    stream.seek(offset + 24 + 68)
    subsystem, = struct.unpack("<H", stream.read(2))
    return machine, magic, flags, subsystem


def audit(root, architecture, with_btl=False):
    native = (MACHINES[architecture], 0x20B)
    if with_btl and architecture == "mips64el":
        raise ValueError("MIPS64EL does not package a BTL guest runtime")
    allowed_namespaces = {"native", "wow64"} if architecture == "x86_64" else (
        {"native", "wow64", "btl-x64"} if with_btl else {"native"})
    records = []
    paths_seen = set()
    for tree in ("esp", "system"):
        base = root / tree
        if not base.is_dir() or base.is_symlink():
            raise ValueError(f"missing stage tree {base}")
        for path in sorted(base.rglob("*")):
            relative = path.relative_to(root)
            if path.is_symlink():
                raise ValueError(f"unexpected symlink {relative}")
            folded = relative.as_posix().casefold()
            if folded in paths_seen:
                raise ValueError(f"{relative}: case-insensitive staging path collision")
            paths_seen.add(folded)
            kind = path.suffix.lower()
            if kind not in EXTENSIONS or not path.is_file():
                continue
            parts = tuple(part.lower() for part in relative.parts)
            namespace, expected = "native", native
            if parts[:3] == ("system", "windows", "syswow64"):
                namespace, expected = "wow64", (0x014C, 0x10B)
            elif parts[:3] == ("system", "windows", "sysx64"):
                namespace, expected = "btl-x64", (0x8664, 0x20B)
            if namespace not in allowed_namespaces:
                raise ValueError(f"{relative}: guest executable is excluded from this image")
            with path.open("rb") as stream:
                try:
                    machine, magic, flags, subsystem = read_header(stream)
                except ValueError as failure:
                    raise ValueError(f"{relative}: {failure}") from failure
                if (machine, magic) != expected:
                    raise ValueError(f"{relative}: machine/magic {machine:#06x}/{magic:#05x}, "
                                     f"expected {expected[0]:#06x}/{expected[1]:#05x} ({namespace})")
                if namespace != "native" and kind in {".sys", ".efi"}:
                    raise ValueError(f"{relative}: guest directory contains a driver or boot image")
                if namespace != "native" and subsystem not in WIN32_SUBSYSTEMS:
                    raise ValueError(f"{relative}: guest directory contains a non-Win32 subsystem ({subsystem})")
                if kind in {".dll", ".drv", ".exe"} and bool(flags & 0x2000) != (kind != ".exe"):
                    raise ValueError(f"{relative}: IMAGE_FILE_DLL conflicts with file extension")
                stream.seek(0)
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            records.append({"path": relative.as_posix(), "namespace": namespace, "kind": kind[1:],
                            "machine": f"{machine:#06x}", "sha256": digest})
    native_files = [record for record in records if record["namespace"] == "native"]
    paths = {record["path"].lower() for record in records}
    system32 = "system/windows/system32/"
    if missing := sorted(name for name in REQUIRED if system32 + name not in paths):
        raise ValueError(f"missing native System32 deliverables: {', '.join(missing)}")
    runtime_directories = ("System32", "SysWOW64") if architecture == "x86_64" else (
        ("SysX64", "SysWOW64") if with_btl else ())
    for directory in runtime_directories:
        prefix = f"system/windows/{directory.lower()}/"
        if missing := sorted(name for name in REQUIRED_X86_RUNTIME if prefix + name not in paths):
            raise ValueError(f"missing {directory} runtime deliverables: {', '.join(missing)}")
    if not any(path.startswith(system32 + "drivers/") and path.endswith(".sys") for path in paths):
        raise ValueError("missing native System32 driver")
    if not any(path.startswith("esp/") and path.endswith(".efi") for path in paths):
        raise ValueError("missing native EFI boot manager")
    counts = dict(sorted(collections.Counter(record["kind"] for record in native_files).items()))
    return {"architecture": architecture, "native_counts": counts, "files": records}


def extract_ntfs_partition(seven_zip, disk, ntfs_extractor, destination, *, all_files=False):
    extensions = [""] if all_files else sorted(EXTENSIONS | {".json"})
    with tempfile.TemporaryFile() as errors, subprocess.Popen(
        [seven_zip, "x", "-so", "-y", str(disk), "System.img"],
        stdout=subprocess.PIPE, stderr=errors,
    ) as partition:
        try:
            result = subprocess.run(
                [str(ntfs_extractor.resolve()), "-", str(destination), *extensions],
                stdin=partition.stdout, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
        finally:
            partition.stdout.close()
        if result.returncode:
            raise ValueError(f"NTFS inspection failed: {result.stdout.strip()}")
        if partition.wait():
            errors.seek(0)
            raise ValueError(f"GPT System extraction failed: {errors.read().decode(errors='replace').strip()}")


def audit_assets(destination):
    root = Path(__file__).resolve().parents[1]
    sources = (
        ("crates/desktop/assets/windows7", "docs/desktop/theme-license.md"),
        ("crates/desktop/src/applications/explorer/resources/shell",
         "crates/desktop/src/applications/explorer/resources/shell/sources.json"),
    )
    inventory = []
    by_digest = collections.defaultdict(list)
    for path in sorted(destination.rglob("*")):
        relative = path.relative_to(destination).as_posix()
        if not path.is_file() or relative.split("/", 1)[0] not in ("esp", "system"):
            continue
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        inventory.append({"path": relative, "bytes": path.stat().st_size, "sha256": digest})
        by_digest[digest].append(relative)
    binaries = {entry["path"]: (destination / entry["path"]).read_bytes() for entry in inventory
                if Path(entry["path"]).name.lower() in ("explorer.exe", "logonui.exe")}
    matches = []
    for directory, provenance in sources:
        for path in sorted((root / directory).rglob("*")):
            if not path.is_file() or path.suffix.lower() in (".md", ".json", ".txt"):
                continue
            data = path.read_bytes()
            if not data:
                continue
            digest = hashlib.sha256(data).hexdigest()
            direct = by_digest.get(digest, [])
            embedded = [name for name, binary in binaries.items() if data in binary]
            if direct or embedded:
                matches.append({"source": path.relative_to(root).as_posix(), "sha256": digest,
                                "provenance": provenance, "files": direct, "embedded_in": embedded,
                                "redistribution_basis": None})
    return {"schema_version": 1, "distribution_approved": False,
            "reason": "Redistribution basis and complete embedded resource coverage are pending review",
            "files": inventory, "known_resource_matches": matches,
            "embedded_exact_match_scope": sorted(binaries)}


def audit_disk(disk, architecture, expected, with_btl, ntfs_extractor, system_fs="ntfs", *,
               stage=None, asset_report=None):
    seven_zip = shutil.which("7z") or shutil.which("7zz")
    if seven_zip is None:
        raise ValueError("7-Zip is required to extract the GPT partitions")

    with tempfile.TemporaryDirectory(prefix="nt61-native-disk-") as temporary:
        destination = Path(temporary)
        esp_image = destination / "EFI System Partition.img"

        def extract(*arguments):
            result = subprocess.run(arguments, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            if result.returncode:
                raise ValueError(f"disk inspection failed: {result.stdout.strip()}")

        extract(seven_zip, "x", "-y", f"-o{destination}", str(disk), esp_image.name)
        esp = destination / "esp"
        esp.mkdir()
        extract("mcopy", "-s", "-i", str(esp_image), "::/*", str(esp))
        system = destination / "system"
        if system_fs == "fat32":
            system_image = destination / "System.img"
            extract(seven_zip, "x", "-y", f"-o{destination}", str(disk), system_image.name)
            system.mkdir()
            extract("mcopy", "-s", "-i", str(system_image), "::/*", str(system))
        else:
            extract_ntfs_partition(seven_zip, disk, ntfs_extractor, system, all_files=asset_report is not None)
        actual = audit(destination, architecture, with_btl)["files"]
        runtime_catalogs = {}
        if architecture == "x86_64" and stage is not None:
            for view in ("System32", "SysWOW64"):
                directory = Path("system", "Windows", view)
                relative = directory / "nt61-runtime-exports.json"
                packed = (destination / relative).read_bytes()
                if packed != (stage / relative).read_bytes():
                    raise ValueError(f"packed runtime catalog differs from staging: {relative}")
                runtime_catalogs[directory.as_posix().lower()] = hashlib.sha256(packed).hexdigest()
        assets = audit_assets(destination) if asset_report is not None else None

    def by_path(records):
        indexed = {record["path"].casefold(): {key: value for key, value in record.items() if key != "path"}
                   for record in records}
        if len(indexed) != len(records):
            raise ValueError("case-insensitive PE path collision")
        return indexed

    staged = by_path(expected)
    packed = by_path(actual)
    differences = sorted(path for path in staged.keys() | packed.keys() if staged.get(path) != packed.get(path))
    if differences:
        raise ValueError(f"packed PE files differ from staging: {', '.join(differences)}")
    with disk.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if assets is not None:
        assets["disk_sha256"] = digest
        asset_report.write_text(json.dumps(assets, indent=2) + "\n", encoding="utf-8")
    return {"sha256": digest, "pe_count": len(actual), "runtime_catalogs": runtime_catalogs}


def audit_archive(path, manifest):
    report = json.loads(manifest)
    native = {record["path"]: record for record in report["files"] if record["namespace"] == "native"}
    machine = MACHINES[report["architecture"]]
    if any(tuple(part.casefold() for part in Path(name).parts[:3]) in {
        ("system", "windows", "syswow64"), ("system", "windows", "sysx64"),
    } for name in native):
        raise ValueError("native ZIP manifest puts a native member in a guest namespace")
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        if set(names) != native.keys() | {"pe-manifest.json"} or len(names) != len(native) + 1:
            raise ValueError("native ZIP contains missing, duplicate or unexpected members")
        if archive.read("pe-manifest.json") != manifest.encode("utf-8"):
            raise ValueError("native ZIP manifest differs from the audited manifest")
        for name, record in native.items():
            with archive.open(name) as stream:
                if read_header(stream)[:2] != (machine, 0x20B):
                    raise ValueError(f"{name}: native ZIP PE does not match the target architecture")
                stream.seek(0)
                if hashlib.file_digest(stream, "sha256").hexdigest() != record["sha256"]:
                    raise ValueError(f"{name}: native ZIP PE differs from the audited bytes")


def write_archive(path, stage, manifest, records):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".nt61-native-", dir=path.parent) as directory:
        pending = Path(directory) / path.name
        with zipfile.ZipFile(pending, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("pe-manifest.json", manifest)
            for record in records:
                if record["namespace"] == "native":
                    archive.write(stage / record["path"], record["path"])
        audit_archive(pending, manifest)
        pending.replace(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=MACHINES, required=True)
    parser.add_argument("--stage", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--disk", type=Path, help="Audit packed GPT FAT/NTFS PE contents against staging")
    parser.add_argument("--asset-report", type=Path, help="Inventory the packed disk and known resource matches")
    parser.add_argument("--system-fs", choices=("ntfs", "fat32"), default="ntfs")
    parser.add_argument("--ntfs-extractor", type=Path, default=Path("target/debug/extract-native-pe"))
    parser.add_argument("--with-btl-runtime", action="store_true")
    args = parser.parse_args()
    try:
        if args.asset_report and not args.disk:
            raise ValueError("Asset inventory requires the packed disk")
        report = audit(args.stage, args.arch, args.with_btl_runtime)
        if args.disk:
            report["disk"] = audit_disk(args.disk, args.arch, report["files"], args.with_btl_runtime,
                                        args.ntfs_extractor, args.system_fs, stage=args.stage,
                                        asset_report=args.asset_report)
        manifest = json.dumps(report, indent=2) + "\n"
        if args.archive:
            write_archive(args.archive, args.stage, manifest, report["files"])
        args.manifest.parent.mkdir(parents=True, exist_ok=True)
        args.manifest.write_text(manifest, encoding="utf-8")
    except (OSError, ValueError, zipfile.BadZipFile) as failure:
        parser.exit(1, f"{failure}\n")
    print(f"{args.arch}: {report['native_counts']}")


if __name__ == "__main__":
    main()
