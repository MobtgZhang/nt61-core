#!/usr/bin/env python3
"""Pack the NT61 MIPS64EL EFI linker ELF as a relocatable PE32+ application."""

import argparse
from pathlib import Path
import struct


PAGE = 0x1000
FILE_ALIGN = 0x200
R_MIPS_PC32 = 248
PIC_RELOCS = {(7, 24, 5), (7, 24, 6), (12, 18, 0)} | {
    (kind, 0, 0) for kind in (0, 9, 11, 19, 20, 21, 22, 23, 30, 31, 37, R_MIPS_PC32)
}


def align(value, boundary):
    return (value + boundary - 1) & -boundary


def pack(elf):
    if elf[:7] != b"\x7fELF\x02\x01\x01" or struct.unpack_from("<HHI", elf, 16) != (2, 8, 1):
        raise ValueError("expected a linked little-endian MIPS ELF64 executable")
    entry, _, section_table = struct.unpack_from("<QQQ", elf, 24)
    section_size, count, names_index = struct.unpack_from("<HHH", elf, 58)
    if section_size != 64 or names_index >= count:
        raise ValueError("invalid ELF section table")
    sections = [struct.unpack_from("<IIQQQQIIQQ", elf, section_table + index * 64)
                for index in range(count)]

    def data(section):
        offset, length = section[4:6]
        if offset + length > len(elf):
            raise ValueError("section exceeds ELF file size")
        return elf[offset:offset + length]

    names = data(sections[names_index])
    named = {names[section[0]:names.index(0, section[0])].decode("ascii"): (index, section)
             for index, section in enumerate(sections)}
    payload_index, payload = named[".payload"]
    _, got = named[".got"]
    if payload[3] != PAGE or not PAGE <= entry < PAGE + payload[5]:
        raise ValueError("unexpected payload layout or entry RVA")
    if got[3] < PAGE + payload[5] or got[3] % 8 or got[5] < 16 or got[5] % 8:
        raise ValueError("unexpected MIPS GOT layout")
    end = got[3] + got[5]
    for name, (_, section) in named.items():
        if not section[2] & 2 or name in {".payload", ".got"}:
            continue
        if name != ".bss" or section[1] != 8 or section[3] < end:
            raise ValueError(f"unsupported allocated section {name}")
        end = section[3] + section[5]
    if end >= 2**31:
        raise ValueError("payload is too large")

    got_data = data(got)
    if struct.unpack_from("<QQ", got_data) != (0, 1 << 63):
        raise ValueError("unexpected reserved MIPS GOT entries")
    fixups = set()
    for offset in range(16, len(got_data), 8):
        value, = struct.unpack_from("<Q", got_data, offset)
        if not 0 <= value <= end + 0x8000:
            raise ValueError("GOT entry is not relative to this image")
        fixups.add(got[3] + offset)
    for section in sections:
        if section[1] not in {4, 9} or not sections[section[7]][2] & 2:
            continue
        if section[1] != 4 or section[7] != payload_index or section[9] != 24:
            raise ValueError("unexpected relocation table for allocated section")
        records = data(section)
        for offset in range(0, len(records), 24):
            rva, _, special, third, second, first, _ = struct.unpack_from("<QIBBBBq", records, offset)
            kinds = (first, second, third)
            if not special and kinds in PIC_RELOCS:
                continue
            if kinds != (18, 0, 0) or special or rva % 8 or not PAGE <= rva <= PAGE + payload[5] - 8:
                raise ValueError(f"cannot translate MIPS relocation {kinds} at {rva:#x}")
            value, = struct.unpack_from("<Q", elf, payload[4] + rva - PAGE)
            if not PAGE <= value <= end:
                raise ValueError("absolute MIPS relocation points outside the image")
            fixups.add(rva)

    table_rva = align(end, 8)
    table = struct.pack(f"<{len(fixups)}I", *sorted(fixups))
    program = bytearray(table_rva - PAGE)
    program[:payload[5]] = data(payload)
    program[got[3] - PAGE:got[3] + got[5] - PAGE] = got_data
    return pe_image(entry, program + table, table_rva, len(fixups))


def pe_image(rust_entry, program, table_rva, table_count):
    header = bytearray(FILE_ALIGN)
    header[:2] = b"MZ"
    coff_offset = 0x84
    struct.pack_into("<I", header, 0x3C, coff_offset - 4)
    struct.pack_into("<III", header, 0x40, rust_entry, table_rva, table_count)
    header[coff_offset - 4:coff_offset] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", header, coff_offset, 0x166, 2, 0, 0, 0, 0xF0, 0x22)
    opt = coff_offset + 20
    program_raw = align(len(program), FILE_ALIGN)
    reloc_rva = align(PAGE + len(program), PAGE)
    reloc = struct.pack("<IIHH", PAGE, 12, 0, 0)
    reloc_raw = align(len(reloc), FILE_ALIGN)
    struct.pack_into("<HBBIIIIIQII", header, opt, 0x20B, 0, 0, program_raw,
                     reloc_raw, 0, PAGE, PAGE, 0, PAGE, FILE_ALIGN)
    struct.pack_into("<IIHH", header, opt + 56, align(reloc_rva + len(reloc), PAGE), FILE_ALIGN, 0, 0)
    struct.pack_into("<H", header, opt + 68, 10)
    struct.pack_into("<I", header, opt + 108, 16)
    struct.pack_into("<II", header, opt + 112 + 5 * 8, reloc_rva, len(reloc))
    section = opt + 0xF0
    struct.pack_into("<8sIIIIIIHHI", header, section, b".text", len(program), PAGE,
                     program_raw, FILE_ALIGN, 0, 0, 0, 0, 0xE0000060)
    struct.pack_into("<8sIIIIIIHHI", header, section + 40, b".reloc", len(reloc), reloc_rva,
                     reloc_raw, FILE_ALIGN + program_raw, 0, 0, 0, 0, 0x42000040)
    return header + program.ljust(program_raw, b"\0") + reloc.ljust(reloc_raw, b"\0")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("efi", type=Path)
    args = parser.parse_args()
    try:
        image = pack(args.elf.read_bytes())
        args.efi.write_bytes(image)
    except (IndexError, KeyError, OSError, struct.error, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
