#!/usr/bin/env python3
"""Capture Firefox PE dependencies against the audited SP1 and Rust runtimes.

This is a static dependency inventory, never an installation/compatibility test.
Original Windows bytes are neither executed nor copied to the system tree.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

import pefile

ROOT = Path(__file__).resolve().parents[1]


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def pe_record(path):
    with pefile.PE(str(path), fast_load=True) as pe:
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
            pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT'],
            pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
        imports = []
        for kind, attribute in [('normal', 'DIRECTORY_ENTRY_IMPORT'),
                                ('delay', 'DIRECTORY_ENTRY_DELAY_IMPORT')]:
            for module in getattr(pe, attribute, []):
                for symbol in module.imports:
                    imports.append({'kind': kind, 'dll': module.dll.decode('ascii').lower(),
                                    'symbol': symbol.name.decode('ascii') if symbol.name else symbol.ordinal})
        exports = getattr(pe, 'DIRECTORY_ENTRY_EXPORT', None)
        return {'path': str(path), 'sha256': digest(path), 'machine': pe.FILE_HEADER.Machine,
                'imports': imports, 'exports': [
                    {'name': e.name.decode('ascii') if e.name else None,
                     'ordinal': e.ordinal,
                     'forwarder': e.forwarder.decode('ascii') if e.forwarder else None}
                    for e in exports.symbols] if exports else []}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package', action='append', type=Path, required=True,
                        help='complete extracted core directory, repeat for both bitnesses')
    parser.add_argument('--system-root', type=Path, default=ROOT / 'build/x86_64/ntfs/system')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    baseline_path = ROOT / 'reports/sp1-foundation-reference.json'
    baseline = json.loads(baseline_path.read_text())
    records = []
    for package in args.package:
        package = package.resolve(strict=True)
        application = [pe_record(p) for p in sorted(package.rglob('*'))
                       if p.is_file() and p.suffix.lower() in ('.exe', '.dll')]
        main_image = next(p for p in application if Path(p['path']) == package / 'firefox.exe')
        machine = main_image['machine']
        bitness = {0x8664: 'x64', 0x14c: 'x86'}[machine]
        system = args.system_root / 'Windows' / ('System32' if bitness == 'x64' else 'SysWOW64')
        manifest_path = system / 'nt61-runtime-exports.json'
        manifest = json.loads(manifest_path.read_text())
        support = {(e['dll'], e['name']): e for e in manifest['exports'] + manifest['forwarders']}
        for contract in manifest['contracts']:
            support.update({(contract['dll'], e['name']): e for e in contract['forwarders']})
        # Only top-level package modules are ordinary app-directory search
        # candidates. Nested modules still appear in the inventory, without
        # pretending that static tables describe LoadLibrary search flags.
        app_modules = {Path(p['path']).name.lower(): p for p in application
                       if Path(p['path']).parent == package and p['machine'] == machine}
        runtime_modules = {}
        for path in sorted(system.glob('*.dll')):
            record = pe_record(path)
            if record['machine'] == machine:
                runtime_modules[path.name.lower()] = record

        def target(dll, symbol, seen=()):
            key = dll, symbol
            if key in seen or len(seen) >= 32:
                return {'runtime': 'forwarder_cycle_or_depth_limit'}
            source = app_modules.get(dll) or runtime_modules.get(dll)
            if source is None:
                return {'runtime': 'module_missing'}
            export = next((e for e in source['exports']
                           if (e['name'] if isinstance(symbol, str) else e['ordinal']) == symbol), None)
            if export is None:
                return {'runtime': 'export_missing'}
            if export['forwarder']:
                host, name = export['forwarder'].rsplit('.', 1)
                host = host.lower().removesuffix('.dll') + '.dll'
                name = int(name[1:]) if name.startswith('#') else name
                return target(host, name, (*seen, key))
            if dll in app_modules:
                return {'runtime': 'package_module_not_execution_verified', 'target': str(source['path'])}
            metadata = support.get((dll, export['name']))
            return {'runtime': metadata['support'] if metadata else 'export_without_runtime_behavior_evidence',
                    'target': f"{dll}!{export['name'] or symbol}",
                    'scope': metadata['scope'] if metadata else None}

        for image in application:
            for item in image['imports']:
                original = baseline['images'][bitness].get(item['dll'])
                if original is not None:
                    present = any((e['name'] if isinstance(item['symbol'], str) else e['ordinal']) == item['symbol']
                                  for e in original['exports'])
                    item['sp1_reference'] = 'present' if present else 'absent_from_audited_module'
                else:
                    item['sp1_reference'] = 'module_outside_captured_reference'
                item.update(target(item['dll'], item['symbol']))
        records.append({'package': str(package), 'bitness': bitness,
                        'manifest': {'path': str(manifest_path), 'sha256': digest(manifest_path)},
                        'counts': dict(Counter(i['runtime'] for p in application for i in p['imports'])),
                        'images': application,
                        'runtime_modules': [{'path': p['path'], 'sha256': p['sha256']}
                                            for p in runtime_modules.values()]})
    result = {'schema': 1, 'iso_sha256': baseline['iso']['sha256'],
              'reference_inventory_sha256': digest(baseline_path), 'packages': records,
              'installation_verified': False, 'complete_dependency_closure_verified': False,
              'limitations': 'Static normal/delay imports and explicit export forwarders only. '
              'Package candidates are not proof of runtime DLL selection. API-set importer routing, '
              'dynamic imports, SxS, registry, services, INF/CAT and execution remain separate checks.'}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    for record in records:
        print(record['bitness'], len(record['images']), 'PEs', record['counts'])


if __name__ == '__main__':
    main()
