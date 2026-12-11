#!/usr/bin/env python3
"""Emit source-bound x64 boot-code instruction evidence with pefile+Capstone.

This deliberately performs bounded static decoding only. Windows entrypoints and
exports are exact PE observations. Function boundaries, original C prototypes,
control-flow reachability and runtime behavior are not inferred from these bytes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import capstone
import pefile

NAMED_EXPORTS = {
    "ntoskrnl.exe": ["KiSystemStartup", "KeInitializeCrashDumpHeader", "IoCreateDriver", "IoCreateDevice", "IofCallDriver", "KeQueryPerformanceCounter"],
    "hal.dll": ["HalInitSystem", "HalInitializeProcessor", "HalStartNextProcessor", "HalQueryRealTimeClock", "HalRequestIpi"],
    "winload.efi": [],
}


def source_region(pe, data, rva, limit):
    """Map through actual section raw extent, never decode virtual zero fill."""
    if rva < pe.OPTIONAL_HEADER.SizeOfHeaders:
        if rva >= len(data):
            return None
        return rva, min(limit, pe.OPTIONAL_HEADER.SizeOfHeaders - rva, len(data) - rva)
    for section in pe.sections:
        virtual_size = section.Misc_VirtualSize or section.SizeOfRawData
        if section.VirtualAddress <= rva < section.VirtualAddress + virtual_size:
            relative = rva - section.VirtualAddress
            available = min(virtual_size, section.SizeOfRawData) - relative
            offset = section.PointerToRawData + relative
            if available <= 0 or offset >= len(data):
                return None
            return offset, min(limit, available, len(data) - offset)
    return None


def decode_region(pe, data, rva, label, instruction_limit=32, byte_limit=512):
    mapped = source_region(pe, data, rva, byte_limit)
    result = {"label": label, "rva": rva, "va": pe.OPTIONAL_HEADER.ImageBase + rva,
              "requested_instruction_limit": instruction_limit, "requested_byte_limit": byte_limit}
    if mapped is None:
        return {**result, "status": "no_file_backed_bytes", "instructions": []}
    offset, count = mapped
    instructions = []
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for instruction in decoder.disasm(data[offset:offset + count], pe.OPTIONAL_HEADER.ImageBase + rva,
                                      count=instruction_limit):
        delta = instruction.address - (pe.OPTIONAL_HEADER.ImageBase + rva)
        instructions.append({"rva": rva + delta, "va": instruction.address, "file_offset": offset + delta,
                             "bytes": instruction.bytes.hex(), "size": instruction.size,
                             "mnemonic": instruction.mnemonic, "operands": instruction.op_str})
    consumed = sum(item["size"] for item in instructions)
    return {**result, "status": "decoded" if instructions else "no_decodable_instruction",
            "file_offset": offset, "source_bytes": data[offset:offset + count].hex(),
            "source_byte_count": count, "decoded_byte_count": consumed, "instructions": instructions,
            "stopped_by_instruction_limit": len(instructions) == instruction_limit,
            "unclaimed_remainder_bytes": count - consumed}


def inspect(path: Path, name: str, instruction_limit=32, byte_limit=512):
    data = path.read_bytes()
    pe = pefile.PE(data=data, fast_load=True)
    if pe.FILE_HEADER.Machine != 0x8664:
        raise ValueError(f"Not an AMD64 image: {path}")
    pe.parse_data_directories(directories=[0])
    exports = {symbol.name.decode("ascii", "replace"): symbol for symbol in
               getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []) if symbol.name}
    regions = []
    if pe.OPTIONAL_HEADER.AddressOfEntryPoint:
        regions.append(decode_region(pe, data, pe.OPTIONAL_HEADER.AddressOfEntryPoint, "PE.AddressOfEntryPoint", instruction_limit, byte_limit))
    selected_exports = []
    for export_name in NAMED_EXPORTS.get(name, []):
        symbol = exports.get(export_name)
        selected_exports.append({"name": export_name, "present": symbol is not None,
                                 "rva": symbol.address if symbol else None,
                                 "forwarder": symbol.forwarder.decode("ascii", "replace") if symbol and symbol.forwarder is not None else None})
        if symbol is not None and symbol.forwarder is None:
            regions.append(decode_region(pe, data, symbol.address, "export:" + export_name, instruction_limit, byte_limit))
    result = {"path": str(path.resolve()), "sha256": hashlib.sha256(data).hexdigest(), "file_size": len(data),
              "machine": pe.FILE_HEADER.Machine, "subsystem": pe.OPTIONAL_HEADER.Subsystem,
              "image_base": pe.OPTIONAL_HEADER.ImageBase, "entry_rva": pe.OPTIONAL_HEADER.AddressOfEntryPoint,
              "entry_present": pe.OPTIONAL_HEADER.AddressOfEntryPoint != 0,
              "selected_exports": selected_exports, "regions": regions}
    pe.close()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--comparison", type=Path, default=Path("build/win7-sp1-x64-audit/comparison-current.json"))
    parser.add_argument("--output", type=Path, default=Path("build/win7-sp1-x64-audit/x64-static-disassembly.json"))
    parser.add_argument("--instructions", type=int, default=32)
    parser.add_argument("--bytes", type=int, default=512)
    args = parser.parse_args()
    if not 1 <= args.instructions <= 256 or not 1 <= args.bytes <= 4096:
        parser.error("Instruction limit must be 1..256 and byte limit 1..4096")
    comparison = json.loads(args.comparison.read_text())
    records = {}
    for side, entries in [("original", comparison["original_pe"]), ("project", comparison["project"]["x86_64"]["files"])]:
        records[side] = {}
        for name in NAMED_EXPORTS:
            baseline = entries[name]
            path = Path(baseline["path"])
            record = inspect(path, name, args.instructions, args.bytes)
            if record["sha256"] != baseline["sha256"]:
                raise RuntimeError(f"{side} {name} changed since supplied comparison; refresh comparison first")
            records[side][name] = record
    result = {"schema_version": 1, "comparison_path": str(args.comparison.resolve()),
              "comparison_sha256": hashlib.sha256(args.comparison.read_bytes()).hexdigest(),
              "decoder": {"name": "Capstone", "version": capstone.__version__, "architecture": "x86-64", "mode": 64},
              "records": records,
              "limits": ["Static instruction decoding, no execution or runtime observation.",
                         "Addresses and bytes are bound to exact SHA256 and original file offsets.",
                         "PE entrypoint and named exports select starts, not recovered function boundaries.",
                         "No reachable-call-graph or full function semantics inferred from bounded linear disassembly.",
                         "Missing KiSystemStartup export means no such exported name observed; private symbol existence unknown."]}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(args.output.resolve())
    for side, files in records.items():
        for name, record in files.items():
            print(f"{side}/{name}: {len(record['regions'])} regions, {sum(len(region['instructions']) for region in record['regions'])} decoded instructions")


if __name__ == "__main__":
    main()
