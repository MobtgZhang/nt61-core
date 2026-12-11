#!/usr/bin/env python3
"""Verify original SP1 COM context identity without publishing native binaries."""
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
    provenance_path = args.native_results/'provenance.json'
    provenance = json.loads(provenance_path.read_text())
    baseline = json.loads((ROOT/'reports/sp1-foundation-reference.json').read_text())
    if not provenance['snapshot_only'] or provenance['network'] or provenance['iso_sha256'] != baseline['iso']['sha256']:
        raise ValueError('not an isolated original SP1 capture')
    controller = provenance.get('controller')
    if controller != 'scripts/capture-sp1-ready.py':
        raise ValueError('unknown native capture controller')
    for key, path in [('fixture_sha256', ROOT/'scripts/fixtures/sp1-com-identity.cs'),
                      ('script_sha256', ROOT/'scripts/capture-sp1-memory.py'),
                      ('controller_sha256', ROOT/controller)]:
        if digest(path) != provenance.get(key):
            raise ValueError('native capture source changed: '+str(path))
    generator_path = ROOT/'scripts/generate-sp1-com-identity-fixture.py'
    spec = importlib.util.spec_from_file_location('identity_generator', generator_path)
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    if (ROOT/'scripts/fixtures/sp1-com-identity.cs').read_text() != generator.render():
        raise ValueError('generator no longer reproduces native capture launcher')
    rows = ['# mode apartment repeat repeated_token_equal worker_main_equal']
    for mode, filename in [('x86', 'memory32.tsv'), ('x86laa', 'memory32laa.tsv'), ('x64', 'memory64.tsv')]:
        path = args.native_results/filename
        if digest(path) != provenance['results'][filename]:
            raise ValueError('native capture output changed: '+filename)
        lines = path.read_text().splitlines()
        if len(lines) != 9 or lines[-1] != 'complete':
            raise ValueError('incomplete context identity capture')
        for (apartment, repeat), line in zip(((a, r) for a in (0, 2) for r in range(4)), lines[:-1]):
            fields = line.split('\t')
            if len(fields) != 8 or list(map(int, fields[:2])) != [apartment, repeat]:
                raise ValueError('reordered or malformed native output')
            first, second, one, worker, main = map(int, fields[2:7])
            if not all((first, second, one, worker, main)) or fields[7] != str(worker == main):
                raise ValueError('invalid native context identity')
            rows.append(f'{mode}\t{apartment}\t{repeat}\t{int(first == second == one)}\t{int(worker == main)}')
    fixture = ROOT/'scripts/fixtures/sp1-com-identity.tsv'
    fixture.write_text('\n'.join(rows)+'\n')
    report = dict(iso_sha256=provenance['iso_sha256'], native_provenance=provenance,
        native_results_directory=str(args.native_results), provenance_sha256=digest(provenance_path),
        generator_sha256=digest(generator_path), audit_sha256=digest(Path(__file__)),
        replay_fixture_sha256=digest(fixture), cases=len(rows)-1,
        limitations='Context identity only: MTA/MTA and STA/MTA threads, repeated initialization '
                    'and balanced release. Does not validate context interfaces, activation, marshalling, '
                    'RPC, callbacks, apartment message pumping or general COM compatibility.')
    (ROOT/'reports/sp1-com-identity-reference.json').write_text(json.dumps(report, indent=2)+'\n')
    print(len(rows)-1, 'original native SP1 COM identity observations verified')


if __name__ == '__main__':
    main()
