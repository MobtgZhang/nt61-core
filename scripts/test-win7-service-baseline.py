#!/usr/bin/env python3
"""Verify that the service inventory and generated SCM data match the source hive."""
import argparse
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('hive', type=Path, help='Unmodified SP1 install.wim SYSTEM hive')
    parser.add_argument('--mui-directory', type=Path, required=True)
    parser.add_argument('--source-iso', type=Path, help='Also verify the recorded original ISO SHA-256')
    parser.add_argument('--installed-capture', type=Path, help='Verify the first-logon capture provenance')
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location('service_import', ROOT / 'scripts/import-win7-services.py')
    importer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(importer)
    baseline = json.loads((ROOT / 'docs/desktop/baselines/win7-sp1-services.json').read_text())
    if args.source_iso:
        if (args.source_iso.name != baseline['source']
                or importer.digest(args.source_iso) != baseline.get('source_sha256')):
            raise SystemExit('FAIL: installation ISO differs from the recorded original source')
    if importer.digest(args.hive) != baseline['hive_sha256']:
        raise SystemExit('FAIL: SYSTEM hive differs from the recorded original source')
    records = importer.extract(args.hive)
    importer.resolve_names(records, args.mui_directory)
    if records != baseline['services']:
        raise SystemExit('FAIL: checked-in service configuration differs from original hive/MUI data')
    if 'installed_capture' in baseline:
        if not args.installed_capture:
            raise SystemExit('FAIL: installed baseline requires --installed-capture source files')
        capture = importer.installed_capture(args.installed_capture, args.hive, records)
        if capture != baseline['installed_capture'] or capture['stage'] != baseline['stage']:
            raise SystemExit('FAIL: installed runtime evidence differs from the recorded source')
    generated = importer.generate(records, installed='installed_capture' in baseline)
    if generated != (ROOT / 'crates/system/services/src/win7_baseline.rs').read_text():
        raise SystemExit('FAIL: production SCM configuration differs from verified inventory')
    names = {r['name'].casefold() for r in records}
    if len(names) != len(records):
        raise SystemExit('FAIL: duplicate service identity')
    for record in records:
        missing = {d.casefold() for d in record['dependencies']} - names
        if missing:
            raise SystemExit(f'FAIL: missing source dependencies for {record["name"]}: {sorted(missing)}')
        for group in record['dependency_groups']:
            if not any(r['group'].casefold() == group.casefold() for r in records):
                raise SystemExit(f'FAIL: missing group {group} required by {record["name"]}')
    win32 = sum(bool(r['type'] & 0x30) for r in records)
    print(f'PASS: original SYSTEM SHA-256, {win32} Win32 services, '
          f'{len(records)-win32} driver dependencies, MUI resources and generated SCM data')
    if 'installed_capture' in baseline:
        services = baseline['installed_capture']['services']
        running = sum(record['State'] == 'Running' for record in services)
        print(f'PASS: first-logon WMI capture: {len(services)} services, {running} running in reference VM')
        print('Measured reference states are evidence only; production readiness comes from real backends.')
    else:
        print('Configuration verified; installed-system runtime states are not inferred.')
    if args.source_iso:
        print(f'PASS: original ISO SHA-256 {baseline["source_sha256"]}')


if __name__ == '__main__':
    main()
