#!/usr/bin/env python3
"""Extract immutable Win7 ADVAPI32 ordinal evidence; never install original DLLs.

Reuses the existing, hash-verified install.wim cache from compare-win7-boot.py;
does not duplicate the 3 GB WIM. Requires pefile/pycdlib, libwim and 7z/7zz.
Microsoft documentation is retained separately from original binary evidence.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import html
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import urllib.request


DEFAULT_ISO = '/home/mobtgzhang/cn_windows_7_ultimate_with_sp1_x64_dvd_u_677408.iso'
DOCS = {
    'RegSetValueExW': ('winreg', 'regsetvalueexw'),
    'RegQueryValueExW': ('winreg', 'regqueryvalueexw'),
    'RegCreateKeyW': ('winreg', 'regcreatekeyw'),
    'RegCloseKey': ('winreg', 'regclosekey'),
    'RegOpenKeyExW': ('winreg', 'regopenkeyexw'),
    'IsTextUnicode': ('winbase', 'istextunicode'),
    'CloseServiceHandle': ('winsvc', 'closeservicehandle'),
    'OpenSCManagerW': ('winsvc', 'openscmanagerw'),
    'OpenServiceW': ('winsvc', 'openservicew'),
    'QueryServiceConfigW': ('winsvc', 'queryserviceconfigw'),
}


def sha256(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def load_compare(root):
    path = root / 'scripts/compare-win7-boot.py'
    spec = importlib.util.spec_from_file_location('compare_win7', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def relative(path, root):
    try:
        return str(Path(path).resolve().relative_to(root))
    except ValueError:
        return str(Path(path).resolve())


def reference(args, root, compare):
    """Verify the selected ISO/cache relationship before extracting small DLLs."""
    import pycdlib

    source_manifest_path = args.boot_audit / 'reference-manifest.json'
    source = json.loads(source_manifest_path.read_text())
    iso_hash = sha256(args.iso)
    if (iso_hash != source['iso']['sha256']
            or args.iso.stat().st_size != source['iso']['size']):
        raise ValueError('ISO does not match the established original reference')
    if not args.wim_cache.is_file():
        raise FileNotFoundError('Existing install.wim cache required; pass --wim-cache. '
                                'This audit never duplicates the WIM.')
    expected_wim = next(x for x in source['extracted_files']
                        if x['source'].lower() == 'iso:/sources/install.wim')
    wim_hash = sha256(args.wim_cache)
    if (wim_hash != expected_wim['sha256']
            or args.wim_cache.stat().st_size != expected_wim['size']):
        raise ValueError('Existing WIM cache does not match reference manifest')
    iso = pycdlib.PyCdlib()
    iso.open(str(args.iso))
    try:
        member = iso.get_record(udf_path='/sources/install.wim')
        if member.get_data_length() != expected_wim['size']:
            raise ValueError('ISO install.wim member length mismatch')
    finally:
        iso.close()
    xml = compare.wim_metadata(args.wim_cache)
    if hashlib.sha256(xml).hexdigest() != source['metadata_sha256']:
        raise ValueError('WIM XML differs from original reference')
    selection = compare.select_ultimate(xml)
    if selection['index'] != 4:
        raise ValueError('Supplied reference must select AMD64 Ultimate image 4')
    args.audit_dir.mkdir(parents=True, exist_ok=True)
    (args.audit_dir / 'install-wim-metadata.xml').write_bytes(xml)
    executable = shutil.which('7z') or shutil.which('7zz')
    if not executable:
        raise RuntimeError('7z/7zz required for small member extraction')
    members = {
        'x64': '4/Windows/System32/advapi32.dll',
        'x86': '4/Windows/SysWOW64/advapi32.dll',
        'ntdll_x64': '4/Windows/System32/ntdll.dll',
    }
    destination = args.audit_dir / 'reference'
    destination.mkdir(exist_ok=True)
    # Ask 7z for only these three small files. No install.wim copy or full image
    # apply is performed, including on a cold audit-specific reference cache.
    result = subprocess.run([executable, 'x', '-y', '-o' + str(destination),
                             str(args.wim_cache), *members.values()],
                            check=True, capture_output=True, text=True)
    (args.audit_dir / 'extract-reference.log').write_text(result.stdout + result.stderr)
    paths = {arch: destination / member for arch, member in members.items()}
    for arch, path in paths.items():
        if not path.is_file():
            raise ValueError('Reference member not extracted: ' + members[arch])
    # Bind the existing notepad evidence to the same WIM without storing another
    # file or trusting its path alone. The extracted stream is only about 190 KB.
    notepad_member = '4/Windows/System32/notepad.exe'
    notepad = subprocess.run([executable, 'x', '-so', str(args.wim_cache), notepad_member],
                             check=True, capture_output=True).stdout
    if hashlib.sha256(notepad).hexdigest() != sha256(args.notepad):
        raise ValueError('Existing notepad reference does not match WIM image 4')
    return paths, {
        'iso': {'path': str(args.iso), 'sha256': iso_hash, 'size': args.iso.stat().st_size},
        'wim': {'path': relative(args.wim_cache, root), 'sha256': wim_hash,
                'size': args.wim_cache.stat().st_size, 'member': '/sources/install.wim',
                'reused_existing_cache': True, 'copied_by_this_audit': False},
        'wim_image': selection,
        'metadata_sha256': hashlib.sha256(xml).hexdigest(),
        'source_manifest': {'path': relative(source_manifest_path, root),
                            'sha256': sha256(source_manifest_path)},
        'members': members,
    }


def inspect(path, compare, root):
    import pefile

    pe = compare.inspect_pe(path)
    if pe['structural_errors'] or not pe['checksum_matches']:
        raise ValueError('Invalid original PE: ' + str(path))
    raw = pefile.PE(str(path), fast_load=True)
    raw.parse_data_directories(directories=[0])
    directory = raw.DIRECTORY_ENTRY_EXPORT.struct
    exports = sorted(pe['exports'], key=lambda x: (x['ordinal'], x['name'] or ''))
    if any(not 1 <= x['ordinal'] <= 65535 for x in exports):
        raise ValueError('Ordinal cannot be represented in PE import ordinal field')
    names = [x['name'] for x in exports if x['name'] is not None]
    if len(names) != len(set(names)):
        raise ValueError('Duplicate named export')
    return {
        'path': relative(path, root), 'sha256': pe['sha256'], 'size': pe['file_size'],
        'version': pe['version'], 'machine': pe['machine'], 'pe_magic': pe['pe_magic'],
        'subsystem': pe['subsystem'], 'checksum_matches': pe['checksum_matches'],
        'export_counts': {'entries': len(exports), 'named': len(names),
                          'ordinal_only': sum(x['name'] is None for x in exports),
                          'forwarded': sum(x['forwarder'] is not None for x in exports),
                          'unique_ordinals': len({x['ordinal'] for x in exports}),
                          'eat_base': directory.Base,
                          'eat_slots': directory.NumberOfFunctions,
                          'name_table_entries': directory.NumberOfNames},
        'exports': exports,
    }


def documentation(name, directory, root):
    header, suffix = DOCS[name]
    url = f'https://learn.microsoft.com/en-us/windows/win32/api/{header}/nf-{header}-{suffix}'
    path = directory / (name + '.html')
    if not path.exists():
        with urllib.request.urlopen(url, timeout=45) as response:
            data = response.read()
        temporary = path.with_suffix('.partial')
        temporary.write_bytes(data)
        temporary.replace(path)
    source = path.read_text()
    signatures = [html.unescape(re.sub(r'<[^>]*>', '', block)).strip()
                  for block in re.findall(r'<pre[^>]*>(.*?)</pre>', source, re.S)]
    signature = next((x for x in signatures if name + '(' in x), None)
    if signature is None:
        raise ValueError('Document signature not found: ' + name)
    return {'url': url, 'retained_html': relative(path, root), 'sha256': sha256(path),
            'signature': signature, 'source': 'Microsoft Learn API documentation',
            'limit': 'Current documented signature, not recovered from the original machine code.'}


def rust_metadata(images, output):
    lookups = {arch: {x['name']: x['ordinal'] for x in images[arch]['exports']
                      if x['name'] is not None} for arch in ('x64', 'x86')}
    names = sorted(lookups['x64'].keys() | lookups['x86'].keys())
    lines = [
        '//! Generated by scripts/audit-advapi32.py; original Win7 SP1 named-export ordinals.',
        '//! This is metadata only: names do not establish implementation or ABI support.',
        '//! x64 means the AMD64 guest DLL; false means the I386 (SysWOW64) guest DLL.',
        '//! Host architecture does not select this table. No original RVA/code is embedded.',
    ]
    for arch in ('x64', 'x86'):
        lines.append(f'//! {arch} reference SHA-256: {images[arch]["sha256"]}')
    lines += ['', '/// Return the case-sensitive original ordinal for a named guest export.',
              '/// Unknown names return None; this does not publish unsupported functions.',
              'pub fn ordinal(name: &str, x64: bool) -> Option<u16> {']
    if lookups['x64'] == lookups['x86']:
        lines += ['    // This reference has identical named ordinals for both guest bitnesses.',
                  '    let _ = x64;']
    lines.append('    match name {')
    for name in names:
        a, b = lookups['x64'].get(name), lookups['x86'].get(name)
        if a == b:
            result = f'Some({a})'
        else:
            val = lambda x: 'None' if x is None else f'Some({x})'
            result = f'if x64 {{ {val(a)} }} else {{ {val(b)} }}'
        lines.append(f'        {json.dumps(name)} => {result},')
    lines += ['        _ => None,', '    }', '}', '']
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text('\n'.join(lines))


def main():
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--iso', type=Path, default=Path(DEFAULT_ISO))
    parser.add_argument('--audit-dir', type=Path, default=root / 'build/advapi32-audit')
    parser.add_argument('--boot-audit', type=Path, default=root / 'build/win7-sp1-x64-audit')
    parser.add_argument('--wim-cache', type=Path)
    parser.add_argument('--notepad', type=Path)
    parser.add_argument('--output', type=Path, default=root / 'reports/advapi32-win7-reference.json')
    parser.add_argument('--rust-output', type=Path,
                        default=root / 'crates/arch/src/arch/common/btl/win32/advapi/ordinals.rs')
    args = parser.parse_args()
    args.iso = args.iso.resolve()
    args.wim_cache = (args.wim_cache or args.boot_audit / 'media/sources/install.wim').resolve()
    args.notepad = (args.notepad or args.boot_audit / 'app-reference/4/Windows/System32/notepad.exe').resolve()
    compare = load_compare(root)
    paths, evidence = reference(args, root, compare)
    images = {arch: inspect(path, compare, root) for arch, path in paths.items()}
    for arch, machine in [('x64', 0x8664), ('x86', 0x14c), ('ntdll_x64', 0x8664)]:
        if images[arch]['machine'] != machine:
            raise ValueError('Unexpected reference Machine: ' + arch)
    notepad = compare.inspect_pe(args.notepad)
    imports = [s for module in notepad['imports'] if module['module'].lower() == 'advapi32.dll'
               for s in module['symbols']]
    if len(imports) != 10 or {s['name'] for s in imports} != set(DOCS):
        raise ValueError('Original notepad ADVAPI32 import set differs from expected ten APIs')
    docdir = args.audit_dir / 'docs'
    docdir.mkdir(exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as workers:
        docs = dict(zip(DOCS, workers.map(lambda n: documentation(n, docdir, root), DOCS)))
    required = []
    for imp in imports:
        name = imp['name']
        record = {'name': name, 'notepad_import': imp, 'documentation': docs[name], 'providers': {}}
        for arch in ('x64', 'x86'):
            export = next(x for x in images[arch]['exports'] if x['name'] == name)
            record['providers'][arch] = dict(export, provider_sha256=images[arch]['sha256'])
        required.append(record)
    rust_metadata(images, args.rust_output)
    report = {
        'schema_version': 1,
        'scope': 'Original Win7 SP1 ADVAPI32 named/ordinal/forwarder inventory and notepad direct ABI documentation; metadata only.',
        'reference': evidence, 'images': images,
        'notepad': {'path': relative(args.notepad, root), 'sha256': notepad['sha256'],
                    'size': notepad['file_size'], 'machine': notepad['machine'],
                    'source': 'install.wim:4/Windows/System32/notepad.exe',
                    'matches_same_wim_member_stream': True,
                    'advapi32_import_count': len(imports), 'advapi32_imports': required},
        'generated_rust_metadata': {'path': relative(args.rust_output, root),
                                    'sha256': sha256(args.rust_output),
                                    'function': 'pub fn ordinal(name: &str, x64: bool) -> Option<u16>',
                                    'contains_original_machine_code_or_rva': False},
        'tools': {'extractor': '7z/7zz selected members only',
                  'pe_parser': 'compare-win7-boot.py inspect_pe (pefile)',
                  'compare_script_sha256': sha256(root / 'scripts/compare-win7-boot.py'),
                  'audit_script_sha256': sha256(Path(__file__))},
        'limits': [
            'Only original metadata and current Microsoft API signatures are recorded; no original OS or DLL code was executed.',
            'Forwarders describe original provider routing; this audit neither implements nor validates those target services.',
            'All named exports are included only to select original guest ordinals. Their presence in this table does not publish a project export or establish behavior.',
            'x64/x86 refer to AMD64 and I386 guest PE images. Non-x86 hosts need the appropriate guest ABI/translation; the ISO supplies no native ARM64/RISC-V/LoongArch ADVAPI32.',
            'Notepad evidence covers ten direct ADVAPI32 imports only; complete application compatibility and dependency closure remain unproven.',
            'The original System32 ntdll.dll is retained only as reference for a separate bounded RtlIsTextUnicode differential; this audit does not claim that differential has run.',
            'The existing install.wim cache is reused and hash-verified; this audit does not make another WIM copy or place Microsoft binaries in product images.',
        ],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({arch: image['export_counts'] for arch, image in images.items()}))


if __name__ == '__main__':
    main()
