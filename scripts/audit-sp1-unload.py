#!/usr/bin/env python3
"""Validate original isolated SP1 DLL lifetime observations for runtime replay."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OPERATIONS = ('load1 load2 acquire free1 free2 after2 free3 after3 unmapped-state stale '
              'root-load root-leaf leaf-explicit root-free root-gone leaf-retained leaf-free leaf-gone '
              'facade-load before-forward forward after-forward facade-free forward-leaf-gone '
              'bad-load bad-forward bad-leaf bad-free bad-leaf-after '
              'shared-root shared-facade shared-forward shared-root-free shared-leaf shared-facade-free shared-leaf-gone '
              'pin-load pin pin-free1 pin-free2 pin-present null invalid').split()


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
            or provenance['iso_sha256'] != baseline['iso']['sha256']
            or provenance.get('controller') != 'scripts/capture-sp1-ready.py'):
        raise ValueError('not an isolated original SP1 capture')
    for key, path in [('fixture_sha256', ROOT/'scripts/fixtures/sp1-unload.cs'),
                      ('script_sha256', ROOT/'scripts/capture-sp1-memory.py'),
                      ('controller_sha256', ROOT/provenance['controller'])]:
        if digest(path) != provenance.get(key):
            raise ValueError('capture source changed: '+str(path))
    generator_path = ROOT/'scripts/generate-sp1-unload-fixture.py'
    spec = importlib.util.spec_from_file_location('unload_generator', generator_path)
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    if (ROOT/'scripts/fixtures/sp1-unload.cs').read_text() != generator.render():
        raise ValueError('generator does not reproduce captured source')
    rows = ['# mode operation normalized_value last_error; original SP1 warmed CLR P/Invoke']
    for mode, filename in [('x86', 'memory32.tsv'), ('x86laa', 'memory32laa.tsv'), ('x64', 'memory64.tsv')]:
        path = directory/filename
        if digest(path) != provenance['results'][filename]:
            raise ValueError('native output changed: '+filename)
        lines = path.read_text().splitlines()
        if len(lines) != len(OPERATIONS)+1 or lines[-1] != 'complete':
            raise ValueError('incomplete native output')
        for op, line in zip(OPERATIONS, lines[:-1]):
            fields = line.split('\t')
            if len(fields) != 3 or fields[0] != op:
                raise ValueError('unexpected operation: '+line)
            value, error = (int(v) for v in fields[1:])
            if value not in (0, 1, 65536) or not 0 <= error <= 0xffffffff:
                raise ValueError('invalid native value: '+line)
            rows.append('\t'.join([mode, op, str(value), str(error)]))
    fixture = ROOT/'scripts/fixtures/sp1-unload.tsv'
    fixture.write_text('\n'.join(rows)+'\n')
    report = dict(iso_sha256=provenance['iso_sha256'], native_provenance=provenance,
        native_results_directory=str(directory), provenance_sha256=digest(provenance_path),
        generator_sha256=digest(generator_path), audit_sha256=digest(Path(__file__)),
        replay_fixture_sha256=digest(fixture), cases=len(rows)-1,
        generated_dll_sha256={str(bits): {kind: hashlib.sha256(generator.native(bits == 64, kind)).hexdigest()
                                        for kind in generator.KINDS} for bits in (32, 64)},
        limitations='Callback-free data-export DLLs only; explicit references, imports, lazy forwards, '
                    'failed forward rollback, pinning and invalid handles. No DllMain/TLS detach or '
                    'releasing borrowed handles. Pointer presence is normalized.')
    (ROOT/'reports/sp1-unload-reference.json').write_text(json.dumps(report, indent=2)+'\n')
    print(len(rows)-1, 'original native SP1 unload observations verified')


if __name__ == '__main__':
    main()
