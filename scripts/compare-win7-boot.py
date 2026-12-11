#!/usr/bin/env python3
"""Offline, reproducible Windows 7 SP1 PE surface comparison.

Requires Python pefile and pycdlib, 7z and libwim. Microsoft files stay under the
ignored output directory; none are installed into a project image. Certificate
presence and symbol intersection are observations, never trust or ABI verdicts.
"""
from __future__ import annotations

import argparse
import array
import collections
import ctypes
import ctypes.util
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

ARCHES = {"x86_64": 0x8664, "aarch64": 0xAA64, "riscv64": 0x5064, "loongarch64": 0x6264}
TARGETS = {"x86_64": "x86_64-unknown-uefi", "aarch64": "aarch64-unknown-uefi",
           "riscv64": "riscv64gc-unknown-none-elf", "loongarch64": "loongarch64-unknown-none"}
RUNTIME = ["ntdll.dll", "kernel32.dll"]
CORE = ["winload.efi", "hal.dll", "ntoskrnl.exe", *RUNTIME, "bootvid.dll", "ci.dll", "pshed.dll", "clfs.sys", "kdcom.dll"]
DRIVERS = ["disk.sys", "classpnp.sys", "partmgr.sys", "volmgr.sys", "msahci.sys", "pci.sys", "acpi.sys",
           "intelppm.sys", "mssmbios.sys", "vga.sys", "vgapnp.sys", "videoprt.sys"]
SELECTED = CORE + ["drivers/" + name for name in DRIVERS]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def text(value) -> str | None:
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else value


def wim_metadata(path: Path) -> bytes:
    """Read actual WIM XML through the installed library, without opening RW."""
    lib = ctypes.CDLL(ctypes.util.find_library("wim") or "libwim.so")
    lib.wimlib_open_wim.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)]
    lib.wimlib_get_xml_data.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t)]
    lib.wimlib_free.argtypes = [ctypes.c_void_p]
    handle, buffer, size = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_size_t()
    status = lib.wimlib_open_wim(str(path).encode(), 0, ctypes.byref(handle))
    if status:
        raise RuntimeError(f"wimlib_open_wim failed: {status}")
    try:
        status = lib.wimlib_get_xml_data(handle, ctypes.byref(buffer), ctypes.byref(size))
        if status:
            raise RuntimeError(f"wimlib_get_xml_data failed: {status}")
        return ctypes.string_at(buffer, size.value)
    finally:
        if buffer.value:
            libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6")
            libc.free.argtypes = [ctypes.c_void_p]
            libc.free(buffer)
        lib.wimlib_free(handle)


def select_ultimate(xml: bytes) -> dict:
    images = ET.fromstring(xml).findall("IMAGE")
    matches = [image for image in images if image.findtext("WINDOWS/EDITIONID") == "Ultimate"
               and image.findtext("WINDOWS/ARCH") == "9"]
    if len(matches) != 1:
        raise ValueError("Expected exactly one AMD64 Ultimate image")
    image = matches[0]
    return {"index": int(image.attrib["INDEX"]), "name": image.findtext("NAME"),
            "edition": image.findtext("WINDOWS/EDITIONID"), "architecture_code": image.findtext("WINDOWS/ARCH"),
            "version": {child.tag.lower(): child.text for child in image.find("WINDOWS/VERSION")}}


def extract_reference(iso_path: Path, output: Path) -> dict:
    import pycdlib
    output.mkdir(parents=True, exist_ok=True)
    iso_stat = iso_path.stat()
    iso_hash = sha256(iso_path)
    cache_file = output / "reference-manifest.json"
    if cache_file.exists():
        cached = json.loads(cache_file.read_text())
        files = cached.get("extracted_files", [])
        index = cached.get("wim_image", {}).get("index")
        required = {f"install.wim:{index}/windows/system32/{name}" for name in SELECTED}
        required.update(f"install.wim:{index}/windows/syswow64/{name}" for name in RUNTIME)
        if (cached.get("iso", {}).get("sha256") == iso_hash
                and (output / "install-wim-metadata.xml").is_file()
                and sha256(output / "install-wim-metadata.xml") == cached.get("metadata_sha256")
                and required <= {item["source"].lower() for item in files} and all(
                Path(item["path"]).is_file() and sha256(Path(item["path"])) == item["sha256"] for item in files)):
            return cached
    media = output / "media"
    media.mkdir(exist_ok=True)
    iso = pycdlib.PyCdlib()
    iso.open(str(iso_path))
    records = []
    try:
        for member in ["/sources/install.wim", "/bootmgr.efi", "/efi/microsoft/boot/cdboot.efi"]:
            dest = media / member.lstrip("/")
            dest.parent.mkdir(parents=True, exist_ok=True)
            temporary = dest.with_suffix(dest.suffix + ".partial")
            iso.get_file_from_iso(str(temporary), udf_path=member)
            temporary.replace(dest)
            records.append({"path": str(dest.resolve()), "source": "iso:" + member, "sha256": sha256(dest), "size": dest.stat().st_size})
    finally:
        iso.close()
    if iso_path.stat().st_mtime_ns != iso_stat.st_mtime_ns or iso_path.stat().st_size != iso_stat.st_size:
        raise RuntimeError("ISO changed during extraction")
    wim = media / "sources/install.wim"
    xml = wim_metadata(wim)
    (output / "install-wim-metadata.xml").write_bytes(xml)
    selection = select_ultimate(xml)
    executable = shutil.which("7z") or shutil.which("7zz")
    if not executable:
        raise RuntimeError("7z/7zz is required")
    listing = subprocess.run([executable, "l", "-slt", str(wim)], check=True, capture_output=True, text=True).stdout
    (output / "wim-inventory.txt").write_text(listing)
    lookup = {line[7:].lower(): line[7:] for line in listing.splitlines() if line.startswith("Path = ")}
    prefix = f'{selection["index"]}/Windows/'
    members = []
    for relative in [*(f"System32/{name}" for name in SELECTED), *(f"SysWOW64/{name}" for name in RUNTIME)]:
        wanted = prefix + relative
        if wanted.lower() not in lookup:
            raise RuntimeError(f"Reference member absent: {wanted}")
        members.append(lookup[wanted.lower()])
    original = output / "original"
    original.mkdir(exist_ok=True)
    result = subprocess.run([executable, "x", "-y", "-o" + str(original), str(wim), *members],
                            check=True, capture_output=True, text=True)
    (output / "extract-selected.log").write_text(result.stdout + result.stderr)
    for member in members:
        dest = original / member
        records.append({"path": str(dest.resolve()), "source": "install.wim:" + member,
                        "sha256": sha256(dest), "size": dest.stat().st_size})
    manifest = {"iso": {"path": str(iso_path.resolve()), "sha256": iso_hash, "size": iso_stat.st_size},
                "wim_image": selection, "metadata_sha256": sha256(output / "install-wim-metadata.xml"),
                "extracted_files": records}
    cache_file.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
    return manifest


def pe_checksum(data: bytes, checksum_offset: int) -> int:
    """CheckSumMappedFile's folded word sum; fast for large kernel images."""
    words = array.array("H")
    words.frombytes(data + (b"\0" if len(data) % 2 else b""))
    if sys.byteorder != "little":
        words.byteswap()
    total = sum(words)
    for offset in range(checksum_offset, checksum_offset + 4):
        total -= data[offset] << (8 * (offset % 2))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (total + len(data)) & 0xffffffff


def inspect_pe(path: Path) -> dict:
    import pefile
    data = path.read_bytes()
    pe = pefile.PE(data=data, fast_load=True)
    pe.parse_data_directories(directories=[0, 1, 2, 5, 6, 13])
    opt = pe.OPTIONAL_HEADER
    imports = []
    for kind, attr in [("normal", "DIRECTORY_ENTRY_IMPORT"), ("delay", "DIRECTORY_ENTRY_DELAY_IMPORT")]:
        for module in getattr(pe, attr, []):
            imports.append({"kind": kind, "module": text(module.dll), "symbols": [
                {"name": text(symbol.name), "ordinal": symbol.ordinal, "iat_rva": symbol.address - opt.ImageBase}
                for symbol in module.imports]})
    exports = [{"name": text(symbol.name), "ordinal": symbol.ordinal, "rva": symbol.address,
                "forwarder": text(symbol.forwarder)}
               for symbol in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", [])]
    relocation_types = collections.Counter(str(entry.type) for block in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []) for entry in block.entries)
    sections = [{"name": text(section.Name.rstrip(b"\0")), "rva": section.VirtualAddress,
                 "virtual_size": section.Misc_VirtualSize, "raw_offset": section.PointerToRawData,
                 "raw_size": section.SizeOfRawData, "characteristics": section.Characteristics} for section in pe.sections]
    errors = []
    for symbol in exports:
        if symbol["forwarder"] is not None:
            module, separator, target = symbol["forwarder"].rpartition(".")
            if not separator or not module or not target or any(ord(char) < 32 for char in symbol["forwarder"]):
                errors.append(f"Invalid export forwarder for {symbol['name'] or '#' + str(symbol['ordinal'])}")
    if opt.SizeOfHeaders > min(opt.SizeOfImage, len(data)):
        errors.append("SizeOfHeaders exceeds file or mapped image")
    section_table_end = pe.DOS_HEADER.e_lfanew + 24 + pe.FILE_HEADER.SizeOfOptionalHeader + len(sections) * 40
    if section_table_end > opt.SizeOfHeaders:
        errors.append("Section table exceeds SizeOfHeaders")
    section_alignment, file_alignment = opt.SectionAlignment, opt.FileAlignment
    power_of_two = lambda value: value > 0 and value & (value - 1) == 0
    if not power_of_two(section_alignment):
        errors.append("SectionAlignment is not a nonzero power of two")
    low_alignment = 0 < section_alignment < 0x1000 and section_alignment == file_alignment
    if not power_of_two(file_alignment) or not (low_alignment or 0x200 <= file_alignment <= 0x10000):
        errors.append("FileAlignment is not a power of two within 512..65536 (or matching low SectionAlignment)")
    if section_alignment < file_alignment or (section_alignment < 0x1000 and section_alignment != file_alignment):
        errors.append("SectionAlignment/FileAlignment relationship invalid")
    if file_alignment and opt.SizeOfHeaders % file_alignment:
        errors.append("SizeOfHeaders is not FileAlignment aligned")
    if section_alignment and opt.SizeOfImage % section_alignment:
        errors.append("SizeOfImage is not SectionAlignment aligned")
    virtual_spans, raw_spans = [], []
    if opt.AddressOfEntryPoint >= opt.SizeOfImage:
        errors.append("Entry point outside image")
    for section in sections:
        if section["raw_size"] and section["raw_offset"] + section["raw_size"] > len(data):
            errors.append(f"Section {section['name']} raw bytes outside file")
        if section["rva"] + max(section["virtual_size"], section["raw_size"]) > opt.SizeOfImage:
            errors.append(f"Section {section['name']} outside image")
        # Actual virtual extents catch overlapping executable/data mappings
        # without mistaking file-alignment padding for live virtual contents.
        virtual_size = section["virtual_size"] or section["raw_size"]
        if virtual_size:
            if section["rva"] < opt.SizeOfHeaders:
                errors.append(f"Section {section['name']} virtual extent overlaps headers")
            virtual_spans.append((section["rva"], section["rva"] + virtual_size, section["name"]))
        if section["raw_size"]:
            if section["raw_offset"] < opt.SizeOfHeaders:
                errors.append(f"Section {section['name']} raw bytes overlap headers")
            raw_spans.append((section["raw_offset"], section["raw_offset"] + section["raw_size"], section["name"]))
            if file_alignment and (section["raw_offset"] % file_alignment or section["raw_size"] % file_alignment):
                errors.append(f"Section {section['name']} raw layout is not FileAlignment aligned")
        if section_alignment and section["rva"] % section_alignment:
            errors.append(f"Section {section['name']} RVA is not SectionAlignment aligned")
    for label, spans in [("virtual", virtual_spans), ("raw", raw_spans)]:
        spans.sort()
        previous_end, previous_name = 0, ""
        for begin, end, name in spans:
            if begin < previous_end:
                errors.append(f"Section {name} {label} extent overlaps section {previous_name}")
            if end > previous_end:
                previous_end, previous_name = end, name
    cert = opt.DATA_DIRECTORY[4] if len(opt.DATA_DIRECTORY) > 4 else None
    if cert and cert.Size and cert.VirtualAddress + cert.Size > len(data):
        errors.append("Certificate table outside file")
    computed_checksum = pe_checksum(data, opt.get_field_absolute_offset("CheckSum"))
    fixed = getattr(pe, "VS_FIXEDFILEINFO", [])
    version = None
    if fixed:
        version = ".".join(str(part) for value in [fixed[0].FileVersionMS, fixed[0].FileVersionLS] for part in [value >> 16, value & 65535])
    pdb = []
    for debug in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
        if hasattr(debug, "entry") and hasattr(debug.entry, "PdbFileName"):
            pdb.append(text(debug.entry.PdbFileName.rstrip(b"\0")))
    result = {"path": str(path.resolve()), "sha256": hashlib.sha256(data).hexdigest(), "file_size": len(data),
              "machine": pe.FILE_HEADER.Machine, "pe_magic": opt.Magic, "subsystem": opt.Subsystem,
              "image_base": opt.ImageBase, "entry_rva": opt.AddressOfEntryPoint, "image_size": opt.SizeOfImage,
              "section_alignment": opt.SectionAlignment, "file_alignment": opt.FileAlignment,
              "version": version, "pdb_paths": pdb, "stored_checksum": opt.CheckSum,
              "computed_checksum": computed_checksum, "checksum_present": opt.CheckSum != 0,
              "checksum_matches": opt.CheckSum == computed_checksum,
              "certificate_table": {"file_offset": cert.VirtualAddress if cert else 0, "size": cert.Size if cert else 0,
                                    "presence_only": True, "signature_verified": False},
              "imports": imports, "exports": exports, "relocation_types": dict(relocation_types), "sections": sections,
              "structural_errors": errors, "parser_warnings": pe.get_warnings()}
    pe.close()
    return result


def import_coverage(reference: dict, providers: dict[str, dict]) -> dict:
    """Same-machine names/ordinals only; forwarders are not chased."""
    rows = []
    for module in reference["imports"]:
        provider = providers.get(module["module"].lower())
        machine_matches = provider is not None and provider["machine"] == reference["machine"]
        exports = provider["exports"] if machine_matches else []
        names = {symbol["name"]: symbol for symbol in exports if symbol["name"] is not None}
        ordinals = {symbol["ordinal"]: symbol for symbol in exports}
        found, missing, forwarded = [], [], []
        for symbol in module["symbols"]:
            name = symbol["name"]
            matched = names.get(name) if name is not None else ordinals.get(symbol["ordinal"])
            label = name if name is not None else "#" + str(symbol["ordinal"])
            (found if matched is not None else missing).append(label)
            if matched is not None and matched.get("forwarder"):
                forwarded.append({"import": label, "target": matched["forwarder"]})
        rows.append({"module": module["module"], "kind": module["kind"], "provider_present": provider is not None,
                     "provider_machine": provider["machine"] if provider is not None else None,
                     "provider_machine_matches": machine_matches, "matched_count": len(found),
                     "missing_count": len(missing), "matched": found, "missing": missing, "forwarded": forwarded})
    return {"scope": "static same-machine import/export surface only; forwarders not resolved; no ABI or behavioral compatibility inferred", "modules": rows,
            "matched_count": sum(row["matched_count"] for row in rows), "missing_count": sum(row["missing_count"] for row in rows)}


def export_coverage(reference: dict, project: dict | None) -> dict:
    project_exports = project["exports"] if project else []
    by_name = {symbol["name"]: symbol["ordinal"] for symbol in project_exports if symbol["name"] is not None}
    ordinals = {symbol["ordinal"] for symbol in project_exports}
    missing = []
    ordinal_mismatches = []
    forwarder_mismatches = []
    by_identity = {(symbol["name"], symbol["ordinal"] if symbol["name"] is None else None): symbol
                   for symbol in project_exports}
    for symbol in reference["exports"]:
        name, ordinal = symbol["name"], symbol["ordinal"]
        if (name is None and ordinal not in ordinals) or (name is not None and name not in by_name):
            missing.append({"name": name, "ordinal": ordinal})
        elif name is not None and by_name[name] != ordinal:
            ordinal_mismatches.append({"name": name, "reference_ordinal": ordinal, "project_ordinal": by_name[name]})
        current = by_identity.get((name, ordinal if name is None else None))
        if current is not None and symbol.get("forwarder") != current.get("forwarder"):
            forwarder_mismatches.append({"name": name, "ordinal": ordinal,
                                         "reference": symbol.get("forwarder"), "project": current.get("forwarder")})
    return {"matched_count": len(reference["exports"]) - len(missing) - len(ordinal_mismatches),
            "missing_count": len(missing), "missing": missing, "ordinal_mismatches": ordinal_mismatches,
            "forwarder_mismatches": forwarder_mismatches}


def audit(repo: Path, reference: dict, build_root: Path | None = None) -> dict:
    original = {}
    for item in reference["extracted_files"]:
        path = Path(item["path"])
        if path.suffix.lower() in {".exe", ".efi", ".dll", ".sys"}:
            source = item["source"].lower()
            directory = "drivers/" if "/drivers/" in source else "syswow64/" if "/syswow64/" in source else ""
            key = directory + path.name.lower()
            original[key] = inspect_pe(path)
    project = {}
    for arch, machine in ARCHES.items():
        stage = (build_root or repo / "build") / arch / "ntfs"
        system32 = stage / "system/Windows/System32"
        files = {}
        available = {str(path.relative_to(system32)).lower(): path for path in system32.rglob("*") if path.is_file()} if system32.exists() else {}
        missing = []
        for relative in SELECTED:
            path = available.get(relative.lower())
            origin = "staged_system"
            if path is None and relative == "winload.efi":
                path = repo / "target" / TARGETS[arch] / "release/nt61-winload.efi"
                origin = "target_build_fallback_not_staged"
            if path is None or not path.exists():
                missing.append(relative)
                continue
            record = inspect_pe(path)
            record["origin"] = origin
            record["machine_matches_architecture"] = record["machine"] == machine
            files[relative] = record
        boot_candidates = sorted((stage / "esp/EFI/BOOT").glob("*.EFI"))
        if boot_candidates:
            record = inspect_pe(boot_candidates[0])
            record["origin"] = "staged_esp"
            record["machine_matches_architecture"] = record["machine"] == machine
            files["bootmgr.efi"] = record
        providers = {Path(relative).name.lower(): record for relative, record in files.items()}
        comparisons = {}
        if arch == "x86_64":
            for relative, source in original.items():
                if relative.startswith("syswow64/"):
                    continue
                current = files.get(relative)
                comparisons[relative] = {"project_present": current is not None,
                    "reference_file_size": source["file_size"], "reference_export_count": len(source["exports"]),
                    "project_export_count": len(current["exports"]) if current else None,
                    "reference_subsystem": source["subsystem"], "project_subsystem": current["subsystem"] if current else None,
                    "reference_exports_against_project_exports": export_coverage(source, current),
                    "reference_imports_against_project_exports": import_coverage(source, providers)}
        runtime = {}
        folders = [("x86", "SysWOW64", 0x014C), ("x64", "System32" if arch == "x86_64" else "SysX64", 0x8664)]
        if arch != "x86_64":
            folders.append(("native", "System32", machine))
        for lane, folder, expected_machine in folders:
            runtime[lane] = {}
            for name in RUNTIME:
                path = stage / "system/Windows" / folder / name
                current = inspect_pe(path) if path.is_file() else None
                source = original.get(f"syswow64/{name}" if lane == "x86" else name)
                runtime[lane][name] = {
                    "path": str(path), "file": current, "expected_machine": expected_machine,
                    "machine_matches": current is not None and current["machine"] == expected_machine,
                    "reference_abi": "x86" if lane == "x86" else "x64" if lane == "x64" else None,
                    "export_coverage": export_coverage(source, current) if lane != "native" and source else None,
                }
        project[arch] = {"expected_machine": machine, "files": files, "missing_selected_files": missing,
                         "comparisons": comparisons, "win32_runtime": runtime}
    return {"schema_version": 1, "reference": reference, "original_pe": original, "project": project,
            "limits": ["Offline PE observations; original files were not executed.",
                       "Export names and counts do not prove ABI, implementation or driver compatibility.",
                       "Original x86-64 files cannot be an executable reference for other architectures.",
                       "Certificate table presence does not establish valid Authenticode or Code Integrity.",
                       "Target-build fallbacks are explicitly labeled and do not prove disk staging."]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("iso", type=Path)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--build-root", type=Path, help="Staged <arch>/ntfs trees to inspect")
    parser.add_argument("--output", type=Path, default=Path("build/win7-sp1-x64-audit"))
    parser.add_argument("--result", default="comparison.json", help="JSON filename within --output")
    args = parser.parse_args()
    output = args.output.resolve()
    reference = extract_reference(args.iso.resolve(), output)
    report = audit(args.repo.resolve(), reference, args.build_root.resolve() if args.build_root else None)
    path = output / args.result
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    print(path)
    for arch, result in report["project"].items():
        print(f"{arch}: {len(result['files'])} project PEs, {len(result['missing_selected_files'])} absent selected files")


if __name__ == "__main__":
    main()
