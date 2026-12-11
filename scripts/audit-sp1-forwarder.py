#!/usr/bin/env python3
"""Verify isolated original-SP1 export-forwarding captures and record replay data."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-results', required=True, type=Path)
    args = parser.parse_args()
    directory = args.native_results.resolve(strict=True)
    provenance_path = directory/'provenance.json'
    provenance = json.loads(provenance_path.read_text())
    baseline = json.loads((ROOT/'reports/sp1-foundation-reference.json').read_text())
    if (provenance['snapshot_only'] is not True or provenance['network'] is not False
            or provenance['iso_sha256'] != baseline['iso']['sha256']):
        raise ValueError('not an isolated original SP1 capture')
    if provenance.get('controller') != 'scripts/capture-sp1-ready.py':
        raise ValueError('unexpected capture controller')
    for key, path in [('fixture_sha256', ROOT/'scripts/fixtures/sp1-forwarder.cs'),
                      ('script_sha256', ROOT/'scripts/capture-sp1-memory.py'),
                      ('controller_sha256', ROOT/provenance['controller'])]:
        if digest(path) != provenance.get(key):
            raise ValueError('capture source changed: '+str(path))
    generator_path = ROOT/'scripts/generate-sp1-forwarder-fixture.py'
    spec = importlib.util.spec_from_file_location('forwarder_generator', generator_path)
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    if (ROOT/'scripts/fixtures/sp1-forwarder.cs').read_text() != generator.render():
        raise ValueError('generator no longer reproduces captured fixture')
    operations = ['load', 'Good', 'BadModule', 'Good', 'BadSymbol', 'Missing',
                  'ordinal7', 'ordinal8', 'ordinal9', 'ordinal10', 'ordinal11',
                  'unavailable-module']
    rows = ['# mode operation result last_error; original SP1, warmed CLR P/Invoke']
    for mode, filename in [('x86', 'memory32.tsv'), ('x86laa', 'memory32laa.tsv'),
                           ('x64', 'memory64.tsv')]:
        path = directory/filename
        if digest(path) != provenance['results'][filename]:
            raise ValueError('capture output changed: '+filename)
        lines = path.read_text().splitlines()
        if len(lines) != len(operations)+1 or lines[-1] != 'complete':
            raise ValueError('incomplete native capture: '+filename)
        for operation, line in zip(operations, lines[:-1]):
            fields = line.split('\t')
            if fields[0] != operation or len(fields) != (2 if operation == 'unavailable-module' else 3):
                raise ValueError('malformed/reordered observation: '+line)
            if fields[1] not in ('present', 'null', 'base', 'absent'):
                raise ValueError('unknown native pointer observation: '+line)
            error = '-' if len(fields) == 2 else str(int(fields[2]))
            rows.append('\t'.join([mode, operation, fields[1], error]))
    fixture = ROOT/'scripts/fixtures/sp1-forwarder.tsv'
    fixture.write_text('\n'.join(rows)+'\n')
    report = dict(iso_sha256=provenance['iso_sha256'], native_provenance=provenance,
        native_results_directory=str(directory), provenance_sha256=digest(provenance_path),
        generator_sha256=digest(generator_path), audit_sha256=digest(Path(__file__)),
        replay_fixture_sha256=digest(fixture), cases=len(rows)-1,
        generated_dll_sha256={str(bits): hashlib.sha256(generator.native(bits == 64)).hexdigest()
                              for bits in (32, 64)},
        limitations='Sparse source-generated facade, valid NTDLL forward and absent module/symbol; '
                    'LoadLibrary and named/ordinal GetProcAddress only. Does not validate general '
                    'DLL initialization, TLS, reference-counted unload or API-set host selection.')
    (ROOT/'reports/sp1-forwarder-reference.json').write_text(json.dumps(report, indent=2)+'\n')
    print(len(rows)-1, 'original native SP1 export-forwarding observations verified')


if __name__ == '__main__':
    main()
