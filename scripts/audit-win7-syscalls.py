#!/usr/bin/env python3
"""Verify NT6.1 service identities against local ISO-extracted PE files and CSVs.

No Windows code is generated: only service/ordinal/argument metadata is retained.
SysWOW64 ntdll uses the x64 service numbers on AMD64 Windows; x86 native service
numbers come separately from j00ru's x86 CSV. Argument counts are decoded from
actual WOW64 ret instructions, not guessed from function names.
"""
from __future__ import annotations
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import struct


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def services(path):
    with path.open(newline='') as stream:
        return {row['System call']: int(row['Windows 7 (SP1)'], 16)
                for row in csv.DictReader(stream) if row['Windows 7 (SP1)']}


def exports(path):
    import pefile
    pe = pefile.PE(str(path))
    return pe, {s.name.decode('ascii'): s for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if s.name}


def wow64_arguments(pe, symbol):
    import capstone
    instructions = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32).disasm(
        pe.get_data(symbol.address, 32), pe.OPTIONAL_HEADER.ImageBase + symbol.address))
    for instruction in instructions:
        if instruction.mnemonic == 'ret':
            value = int(instruction.op_str, 0) if instruction.op_str else 0
            if value % 4:
                raise ValueError('Unaligned stdcall cleanup')
            return value // 4
    raise ValueError(f'No bounded WOW64 ret for {symbol.name!r}')


def wow64_gui_arguments(root, numbers):
    """Recover private GUI stub signatures, including non-exported stubs.

    WOW64 uses the AMD64 service index. Require both the transition through
    fs:[0xc0] and a bounded stdcall return, rather than treating arbitrary mov
    immediates in executable sections as service declarations.
    """
    import capstone
    import pefile
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    result = {}
    for dll in ('user32.dll', 'gdi32.dll', 'imm32.dll'):
        path = root / 'SysWOW64' / dll
        pe = pefile.PE(str(path))
        for section in pe.sections:
            if not section.Characteristics & 0x20000000:
                continue
            data = section.get_data()
            for offset in range(len(data) - 5):
                if data[offset] != 0xb8:
                    continue
                number = struct.unpack_from('<I', data, offset + 1)[0]
                if number not in numbers:
                    continue
                rva = section.VirtualAddress + offset
                instructions = list(decoder.disasm(data[offset:offset+48], rva))
                transition = next((i for i, ins in enumerate(instructions[:8])
                    if ins.mnemonic == 'call' and 'fs:[0xc0]' in ins.op_str), None)
                if transition is None:
                    continue
                returned = next((ins for ins in instructions[transition+1:12]
                                 if ins.mnemonic == 'ret'), None)
                if returned is None:
                    continue
                cleanup = int(returned.op_str, 0) if returned.op_str else 0
                if cleanup % 4:
                    raise ValueError(f'Unaligned GUI cleanup: {dll}/{rva:#x}')
                count = cleanup // 4
                previous = result.get(number)
                if previous and previous['arguments'] != count:
                    raise ValueError(f'Conflicting GUI stub signatures: {number:#x}')
                result[number] = dict(arguments=count, dll=f'SysWOW64/{dll}', rva=rva)
    return result


def audit(root, reference, repo):
    native = services(reference / 'x64-nt.csv')
    x86 = services(reference / 'x86-nt.csv')
    gui = services(reference / 'x64-win32k.csv')
    x86_gui = services(reference / 'x86-win32k.csv')
    for label, table, base, count in [('native x64', native, 0, 401),
                                      ('native x86', x86, 0, 401),
                                      ('win32k x64', gui, 0x1000, 827),
                                      ('win32k x86', x86_gui, 0x1000, 825)]:
        if sorted(table.values()) != list(range(base, base + count)):
            raise ValueError(f'Unexpected Windows 7 SP1 table shape: {label}')
    provenance_path = reference / 'provenance.json'
    provenance = json.loads(provenance_path.read_text()) if provenance_path.exists() else None
    if provenance is not None:
        for item in provenance['files']:
            if digest(reference / item['file']) != item['sha256']:
                raise ValueError(f'Pinned reference digest differs: {item["file"]}')
    x64_path, wow_path = root / 'System32/ntdll.dll', root / 'SysWOW64/ntdll.dll'
    x64_pe, x64_e = exports(x64_path)
    wow_pe, wow_e = exports(wow_path)
    rows = []
    for name, number in sorted(native.items(), key=lambda pair: pair[1]):
        nt, zw = name, 'Zw' + name[2:]
        observed = x64_pe.get_data(x64_e[nt].address, 11)
        expected = b'\x4c\x8b\xd1\xb8' + struct.pack('<I', number) + b'\x0f\x05\xc3'
        optimized_time = name == 'NtQuerySystemTime' and observed[:1] == b'\xe9'
        if (observed != expected and not optimized_time) or x64_e[nt].address != x64_e[zw].address:
            raise ValueError(f'Unexpected x64 stub or alias: {name}')
        wow_stub = wow_pe.get_data(wow_e[nt].address, 5)
        if wow_stub != b'\xb8' + struct.pack('<I', number):
            raise ValueError(f'Unexpected WOW64 service number: {name}')
        args = wow64_arguments(wow_pe, wow_e[nt])
        if args != wow64_arguments(wow_pe, wow_e[zw]):
            raise ValueError(f'WOW64 alias argument mismatch: {name}')
        rows.append(dict(name=name, number=number, x86_number=x86[name], arguments=args,
                         x64_nt_ordinal=x64_e[nt].ordinal, x64_zw_ordinal=x64_e[zw].ordinal,
                         x86_nt_ordinal=wow_e[nt].ordinal, x86_zw_ordinal=wow_e[zw].ordinal,
                         x64_rva=x64_e[nt].address, wow64_rva=wow_e[nt].address,
                         x64_entry_kind='relative_jump' if optimized_time else 'syscall_stub'))
    gui_path = root / 'System32/win32k.sys'
    gui_pe, gui_e = exports(gui_path)
    count = struct.unpack('<I', gui_pe.get_data(gui_e['W32pServiceLimit'].address, 4))[0]
    if count != len(gui):
        raise ValueError('Win32k service limit mismatch')
    table, arg_table = gui_e['W32pServiceTable'].address, gui_e['W32pArgumentTable'].address
    gui_arguments = wow64_gui_arguments(root, set(gui.values()))
    gui_rows = []
    for name, number in sorted(gui.items(), key=lambda pair: pair[1]):
        index = number - 0x1000
        va = struct.unpack('<Q', gui_pe.get_data(table + index * 8, 8))[0]
        stack_bytes = gui_pe.get_data(arg_table + index, 1)[0]
        section = gui_pe.get_section_by_rva(va - gui_pe.OPTIONAL_HEADER.ImageBase)
        if stack_bytes % 4 or section is None or not section.Characteristics & 0x20000000:
            raise ValueError(f'Invalid win32k table entry: {name}')
        stub = gui_arguments.get(number)
        arguments = stub['arguments'] if stub else (4+stack_bytes//4 if stack_bytes else None)
        if arguments is not None and max(arguments-4, 0) != stack_bytes//4:
            raise ValueError(f'GUI stub and W32pArgumentTable disagree: {name}')
        gui_rows.append(dict(name=name, number=number, x86_number=x86_gui.get(name),
                             rva=va-gui_pe.OPTIONAL_HEADER.ImageBase,
                             stack_arguments=stack_bytes//4,
                             arguments=arguments, wow64_stub=stub))
    source = (repo / 'crates/abi/src/syscalls.rs').read_text()
    indexed = {name: int(number, 16) for number, name in re.findall(
        r'number:\s*(0x[0-9A-Fa-f]+),\s*name:\s*"([^"]+)"', source)}
    for name, number in {**native, **gui}.items():
        if indexed.get(name) != number:
            raise ValueError(f'Shared ABI table differs: {name}')
    files = [x64_path, wow_path, gui_path, *sorted(reference.glob('*.csv'))]
    catalog = (repo / 'crates/arch/src/arch/common/btl/win32/catalog.rs').read_text()
    catalog_names = re.findall(r'dll:\s*"ntdll.dll",\s*name:\s*"([^"]+)"', catalog)
    catalog_ordinals = [dict(name=name, x64=x64_e[name].ordinal, x86=wow_e[name].ordinal)
                        for name in catalog_names if name in x64_e and name in wow_e]
    extra = {}
    for folder in ('System32', 'SysWOW64'):
        for name in ('kernel32.dll','user32.dll','gdi32.dll','imm32.dll'):
            path = root / folder / name
            if path.is_file():
                pe, symbols = exports(path)
                extra[f'{folder}/{name}'] = dict(exports=len(symbols),
                    nt_exports=sum(n.startswith('Nt') for n in symbols),
                    forwarders=sum(s.forwarder is not None for s in symbols.values()))
                files.append(path)
    return dict(schema_version=1, reference_provenance=provenance,
                sources=[dict(path=str(p.resolve()),sha256=digest(p)) for p in files],
                native=rows, win32k=gui_rows, ntdll_catalog_ordinals=catalog_ordinals, additional_exports=extra,
                x86_only_win32k=sorted(set(x86_gui)-set(gui)),
                x64_only_win32k=sorted(set(gui)-set(x86_gui)),
                limitations=['Static identity and argument metadata only; this does not establish behavior compatibility.',
                             'Win32k private service names come from the pinned CSV; PE evidence verifies executable targets and stack metadata by index, not private symbol recovery.',
                             'Exact GUI arities use WOW64 user32/gdi32/imm32 transition stubs; services without such evidence retain only stack metadata.',
                             'SysWOW64 stubs use AMD64 service numbering; x86 native indices come from the separate CSV.',
                             'Kernel32 is a user-mode API layer, not a separate system-call table.',
                             'NtQuerySystemTime x64 export is an optimized relative jump, not a syscall stub; its ID is corroborated by WOW64 and CSV.'])


def rust_metadata(result):
    fields = ['number','x86_number','arguments','x64_nt_ordinal','x64_zw_ordinal','x86_nt_ordinal','x86_zw_ordinal']
    lines = ['//! Generated by scripts/audit-win7-syscalls.py from the supplied Windows 7 SP1 image.',
             '//! Metadata records identity and ABI shape; it makes no implementation claim.', '',
             '#[derive(Clone, Copy, Debug, Eq, PartialEq)]', 'pub struct NativeServiceMetadata {',
             "    pub name: &'static str,"]
    lines += [f'    pub {f}: {"u8" if f == "arguments" else "u16"},' for f in fields]
    lines += ['}', '', 'pub const NATIVE_SERVICE_METADATA: [NativeServiceMetadata; 401] = [']
    for row in result['native']:
        lines += ['    NativeServiceMetadata {',f'        name: "{row["name"]}",']
        lines += [f'        {f}: {row[f]},' for f in fields]
        lines += ['    },']
    lines += ['];', '', '/// Stack argument counts read from the exported W32pArgumentTable.',
              '/// A zero value means zero stack arguments, not necessarily zero register arguments.',
              'pub const WIN32K_STACK_ARGUMENTS: [u8; 827] = [']
    values = [r['stack_arguments'] for r in result['win32k']]
    for i in range(0,len(values),24):
        lines.append('    '+', '.join(map(str,values[i:i+24]))+',')
    lines += ['];', '', '/// Exact arities from WOW64 GUI stubs, or 255 when not recoverable.',
              'pub const WIN32K_ARGUMENTS: [u8; 827] = [']
    values = [r['arguments'] if r['arguments'] is not None else 255 for r in result['win32k']]
    for i in range(0, len(values), 24):
        lines.append('    '+', '.join(map(str, values[i:i+24]))+',')
    lines += ['];','', '/// Audited original named ordinals for implemented/runtime-catalog exports.',
              "pub const NTDLL_CATALOG_ORDINALS: &[(&str, u16, u16)] = &["]
    for row in result['ntdll_catalog_ordinals']:
        lines.append(f'    ("{row["name"]}", {row["x64"]}, {row["x86"]}),')
    lines += ['];','']
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,default=Path('build/win7-sp1-x64-audit/original/4/Windows'))
    parser.add_argument('--reference',type=Path,default=Path('build/win7-sp1-x64-audit/syscalls/reference'))
    parser.add_argument('--output',type=Path,default=Path('build/win7-sp1-x64-audit/syscalls/identity.json'))
    parser.add_argument('--write-rust',action='store_true')
    parser.add_argument('--check-rust',action='store_true',
                        help='fail if checked-in Rust metadata differs from the binary audit')
    args = parser.parse_args()
    repo = Path(__file__).resolve().parent.parent
    result = audit(args.root,args.reference,repo)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(result,indent=2)+'\n')
    if args.write_rust:
        (repo/'crates/abi/src/syscall_metadata.rs').write_text(rust_metadata(result))
    if args.check_rust and (repo/'crates/abi/src/syscall_metadata.rs').read_text() != rust_metadata(result):
        raise ValueError('Rust syscall metadata is stale; run with --write-rust')
    print(f'Validated {len(result["native"])} native + {len(result["win32k"])} win32k service identities; maximum native arguments: {max(r["arguments"] for r in result["native"])}')

if __name__ == '__main__':
    main()
