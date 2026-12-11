#!/usr/bin/env python3
"""Audit selected desktop PE contracts against the fixed original SP1 binaries.

Requires pefile. Names/ordinals are evidence of ABI availability, not behavior.
"""
import argparse
import hashlib
import json
from pathlib import Path

import pefile

# The audit scripts are also loaded through importlib by regression fixtures.
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sp1_reference import FOUNDATION, WIM, PACKAGES as PACKAGE_REFERENCE, REGISTRY

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {
    'ntdll.dll': '91e3d98ad3119e8addf8d2aa1dd6795162842fff7101e4c70c5137e847b4ff50',
    'user32.dll': 'f7d219d75037bc98f6c69143b00ab6000a31f8b5e211e0af514f4f4b681522a0',
    'gdi32.dll': '6e972cf624f7c0de8190434b3b30279a01c551713109f97b9ebb77fac9364754',
    'dxgi.dll': '47f30401d86006821475f911a3d5e9b23571f6a8b4a9942891298e33d070d5d5',
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def surface(path):
    with pefile.PE(str(path)) as pe:
        exports = {entry.name.decode('ascii'): entry.ordinal
                   for entry in getattr(getattr(pe, 'DIRECTORY_ENTRY_EXPORT', None), 'symbols', [])
                   if entry.name}
        imports = {entry.dll.decode('ascii').lower(): [
            symbol.name.decode('ascii') if symbol.name else '#' + str(symbol.ordinal)
            for symbol in entry.imports]
            for entry in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', [])}
        return {'sha256': sha(path), 'machine': pe.FILE_HEADER.Machine,
                'subsystem': pe.OPTIONAL_HEADER.Subsystem,
                'os_version': [pe.OPTIONAL_HEADER.MajorOperatingSystemVersion,
                               pe.OPTIONAL_HEADER.MinorOperatingSystemVersion],
                'subsystem_version': [pe.OPTIONAL_HEADER.MajorSubsystemVersion,
                                      pe.OPTIONAL_HEADER.MinorSubsystemVersion],
                'export_directory': [pe.OPTIONAL_HEADER.DATA_DIRECTORY[0].VirtualAddress,
                                     pe.OPTIONAL_HEADER.DATA_DIRECTORY[0].Size],
                'named_exports': exports, 'imports': imports}


def win32k_names(names):
    return sorted(name for name in names if name.startswith(('NtUser', 'NtGdi')))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference-system32', type=Path, default=FOUNDATION / '4/Windows/System32')
    parser.add_argument('--system32', type=Path, required=True,
                        help='System32 directory from the build being verified')
    parser.add_argument('--output', type=Path, default=ROOT / 'reports/sp1-desktop-contract-verification.json')
    args = parser.parse_args()
    if args.reference_system32.resolve() == ROOT or ROOT in args.reference_system32.resolve().parents:
        raise ValueError("original SP1 files must remain outside the repository")
    checks, originals, generated, missing = [], {}, {}, {}
    absent_modules, invalid_modules = set(), {}
    header_errors = {}

    def check(name, passed):
        checks.append({'name': name, 'passed': bool(passed)})

    def delivered(name):
        if name in generated:
            return generated[name]
        if name in absent_modules or name in invalid_modules:
            return None
        path = args.system32 / name
        if not path.is_file():
            absent_modules.add(name)
            check(name + ': selected module delivered', False)
            return None
        try:
            generated[name] = surface(path)
        except (OSError, pefile.PEFormatError, ValueError) as error:
            invalid_modules[name] = str(error)
            check(name + ': selected module is a readable PE', False)
            return None
        return generated[name]

    for name, expected in EXPECTED.items():
        original = surface(args.reference_system32 / name)
        originals[name] = original
        check(name + ': fixed original SHA256', original['sha256'] == expected)
        check(name + ': AMD64 reference', original['machine'] == 0x8664)
    for name in ['ntdll.dll', 'user32.dll', 'gdi32.dll']:
        original = originals[name]
        check(name + ': no original named win32k exports', not win32k_names(original['named_exports']))
        check(name + ': no original ntdll win32k imports',
              not win32k_names(original['imports'].get('ntdll.dll', [])))
        actual = delivered(name)
        if actual is None:
            continue
        check(name + ': no generated named win32k exports', not win32k_names(actual['named_exports']))
        check(name + ': no generated ntdll win32k imports',
              not win32k_names(actual['imports'].get('ntdll.dll', [])))
    for name in ['user32.dll', 'gdi32.dll']:
        native = originals[name]['imports']['ntdll.dll']
        for symbol in ['RtlAllocateHeap', 'RtlFreeHeap', 'RtlInitUnicodeString', 'NtClose']:
            check(name + ': scaffold native import observed: ' + symbol, symbol in native)
    metadata_path = ROOT / 'docs/desktop/baselines/win7-sp1-window-placement/pe-scaffold-exports.json'
    metadata = json.loads(metadata_path.read_text())
    for name, captured in metadata['modules'].items():
        if name not in originals:
            originals[name] = surface(args.reference_system32 / name)
        original, actual = originals[name], delivered(name)
        check(name + ': captured original SHA256', original['sha256'] == captured['sha256'])
        if actual is None:
            missing[name] = sorted(captured['selected_exports'])
            continue
        check(name + ': generated AMD64', actual['machine'] == 0x8664)
        for field in ['subsystem', 'os_version', 'subsystem_version']:
            check(name + ': original header: ' + field, actual[field] == original[field])
        for symbol, ordinal in captured['selected_exports'].items():
            check(name + ': original ordinal: ' + symbol,
                  original['named_exports'].get(symbol) == ordinal)
            if symbol in actual['named_exports']:
                check(name + ': generated ordinal: ' + symbol,
                      actual['named_exports'][symbol] == ordinal)
            else:
                missing.setdefault(name, []).append(symbol)
        check(name + ': generated names observed in SP1',
              set(actual['named_exports']).issubset(original['named_exports']))
        for symbol, ordinal in actual['named_exports'].items():
            check(name + ': delivered name/ordinal: ' + symbol,
                  original['named_exports'].get(symbol) == ordinal)
    # Independently parse emitted headers for both delivered guest bitnesses.
    # Compare to hash-pinned original DLLs, not the Rust generator's own table.
    header_path = ROOT / 'docs/desktop/baselines/win7-sp1-window-placement/pe-headers.json'
    header_reference = json.loads(header_path.read_text())['modules']
    header_images = {'x64': {}, 'x86': {}}
    for arch, directory, reference_directory in [
            ('x64', args.system32, args.reference_system32),
            ('x86', args.system32.parent / 'SysWOW64', args.reference_system32.parent / 'SysWOW64')]:
        check(arch + ': delivered directory exists', directory.is_dir())
        original_paths = {path.name.lower(): path for path in reference_directory.iterdir() if path.is_file()}
        extra_contracts = sorted(path.name for path in directory.glob('*')
                                 if path.name.lower().startswith('api-ms-')
                                 and path.name.lower().endswith('.dll')
                                 and path.name.lower() not in header_reference[arch])
        check(arch + ': no API-set DLL outside selected SP1 image', not extra_contracts)
        for name, captured in header_reference[arch].items():
            path = directory / name
            if not path.is_file():
                continue  # Full component absence is tracked separately.
            check(arch + '/' + name + ': captured header original SHA256',
                  sha(original_paths[name]) == captured['sha256'])
            def header(image_path):
                with pefile.PE(str(image_path), fast_load=True) as pe:
                    h = pe.OPTIONAL_HEADER
                    return {'machine': pe.FILE_HEADER.Machine, 'subsystem': h.Subsystem,
                            'os_version': [h.MajorOperatingSystemVersion, h.MinorOperatingSystemVersion],
                            'subsystem_version': [h.MajorSubsystemVersion, h.MinorSubsystemVersion],
                            'sha256': sha(image_path)}
            try:
                actual = header(path)
            except (OSError, pefile.PEFormatError, ValueError) as error:
                header_errors[arch + '/' + name] = str(error)
                check(arch + '/' + name + ': delivered header is readable', False)
                continue
            original = header(original_paths[name])
            header_images[arch][name] = actual
            for field in ['machine', 'subsystem', 'os_version', 'subsystem_version']:
                check(arch + '/' + name + ': captured original header: ' + field,
                      captured[field] == original[field])
                check(arch + '/' + name + ': generated original header: ' + field,
                      actual[field] == original[field])
    dxgi = originals['dxgi.dll']['named_exports']
    check('SP1 DXGI factory exports', all(name in dxgi for name in ['CreateDXGIFactory', 'CreateDXGIFactory1']))
    check('SP1 has no CreateDXGIFactory2 export', 'CreateDXGIFactory2' not in dxgi)
    for name in ['shell32.dll', 'imageres.dll']:
        resource = delivered(name)
        if resource is None:
            continue
        if name not in originals:
            originals[name] = surface(args.reference_system32 / name)
        check(name + ': resource-only original subsystem', resource['subsystem'] == originals[name]['subsystem'])
        check(name + ': resource-only OS version 6.1', resource['os_version'] == [6, 1])
        check(name + ': resource-only subsystem version 6.1', resource['subsystem_version'] == [6, 1])
        check(name + ': no fabricated export directory', resource['export_directory'] == [0, 0])
    sources = ['scripts/audit-sp1-desktop-contract.py', 'crates/tools/src/fs/win32_dlls.rs',
               'crates/tools/tests/win32_dll_tests.rs', 'crates/tools/src/fs/pe.rs',
               'crates/tools/src/fs/sp1_reference.rs', 'crates/tools/src/fs/build.rs',
               'scripts/audit-sp1-foundation.py',
               'docs/desktop/baselines/win7-sp1-window-placement/pe-headers.json',
               str(metadata_path.relative_to(ROOT)), 'crates/desktop/src/resource_generator.rs']
    report = {'schema': 4, 'target': 'Original Windows 7 Ultimate SP1 AMD64 6.1.7601.17514',
              'iso_sha256': '70cdfb0cdcbeb2659163e9417d5c242b37ae564da810e7da21dac5c8492ab72f',
              'reference_system32': str(args.reference_system32.resolve()),
              'generated_system32': str(args.system32.resolve()),
              'original': originals, 'generated': generated, 'header_images': header_images, 'checks': checks,
              'delivered_contract_checks_passed': all(item['passed'] for item in checks),
              'missing_selected_exports': missing,
              'missing_selected_modules': sorted(absent_modules),
              'invalid_selected_modules': invalid_modules,
              'invalid_delivered_headers': header_errors,
              'all_selected_exports_present': not missing and not absent_modules and not invalid_modules,
              'passed': all(item['passed'] for item in checks) and not missing and not absent_modules and not invalid_modules,
              'source_sha256': {path: sha(ROOT / path) for path in sources},
              'limitations': ['Selected PE name/import facts only; no Win32 behavior or DWM conformance claim.',
                             'Absent selected exports are reported as incomplete, never filled with fake success stubs.',
                             'shell32.dll is currently delivered as a resource-only library.',
                             'COM interface versions cannot be inferred from a PE export table.',
                             'Generated DLLs may use private NT61 gateways; names do not prove SP1 syscall execution.']}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'passed': report['passed'], 'checks': len(checks), 'output': str(args.output)}))
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
