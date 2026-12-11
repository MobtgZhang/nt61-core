#!/usr/bin/env python3
"""Verify the fresh native COM capture and publish only inputs/results."""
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
    parser.add_argument('--output', type=Path, default=ROOT/'reports/sp1-com-reference.json')
    parser.add_argument('--fixture', type=Path, default=ROOT/'scripts/fixtures/sp1-com.tsv')
    args = parser.parse_args()
    provenance_path = args.native_results/'provenance.json'
    provenance = json.loads(provenance_path.read_text())
    baseline = json.loads((ROOT/'reports/sp1-foundation-reference.json').read_text())
    if not provenance['snapshot_only'] or provenance['network'] or provenance['iso_sha256'] != baseline['iso']['sha256']:
        raise ValueError('not an isolated original SP1 capture')
    controllers = {'scripts/capture-sp1-stable.py', 'scripts/capture-sp1-ready.py'}
    controller = provenance.get('controller')
    if controller not in controllers:
        raise ValueError('unknown native capture controller')
    for key, path in [('fixture_sha256', ROOT/'scripts/fixtures/sp1-com.cs'),
                      ('script_sha256', ROOT/'scripts/capture-sp1-memory.py'),
                      ('controller_sha256', ROOT/controller)]:
        if digest(path) != provenance.get(key):
            raise ValueError('native capture source changed: '+str(path))
    generator_path = ROOT/'scripts/generate-sp1-com-fixture.py'
    spec = importlib.util.spec_from_file_location('com_generator', generator_path)
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    if (ROOT/'scripts/fixtures/sp1-com.cs').read_text() != generator.render():
        raise ValueError('native generator no longer reproduces the captured launcher')
    expected = [(reserved, first, second, label)
                for reserved in (0, 1)
                for first in (0,1,2,3,4,5,6,8,10,12,14,16,0xffffffff,0xdeadbeef00000002)
                for second in (0, 2)
                if reserved == 0 or first in (0, 2)
                for label in generator.LABELS]
    rows = ['# mode reserved first_flags second_flags action result last_error token_state']
    results = {}
    for mode, filename in [('x86', 'memory32.tsv'), ('x86laa', 'memory32laa.tsv'), ('x64', 'memory64.tsv')]:
        path = args.native_results/filename
        if digest(path) != provenance['results'][filename]:
            raise ValueError('native capture output changed: '+filename)
        lines = path.read_text().splitlines()
        if len(lines) != len(expected)+1 or lines[-1] != 'complete':
            raise ValueError('incomplete native COM output: '+filename)
        values = []
        for wanted, line in zip(expected, lines[:-1]):
            fields = line.split('\t')
            if len(fields) != 7 or (*map(int, fields[:3]), fields[3]) != wanted:
                raise ValueError('missing or reordered native observation: '+line)
            if any(not 0 <= int(x) <= 0xffffffff for x in fields[4:6]) or fields[6] not in ('context', 'null', 'unchanged'):
                raise ValueError('invalid native observation: '+line)
            values.append(fields[4:])
            rows.append('\t'.join([mode]+fields))
        results[mode] = values
    args.fixture.write_text('\n'.join(rows)+'\n')
    report = dict(iso_sha256=provenance['iso_sha256'], native_provenance=provenance,
        native_results_directory=str(args.native_results), provenance_sha256=digest(provenance_path),
        generator_sha256=digest(generator_path), audit_sha256=digest(Path(__file__)),
        replay_fixture_sha256=digest(args.fixture), cases=len(rows)-1, cases_per_mode=len(expected),
        modes_identical=results['x86'] == results['x86laa'] == results['x64'],
        native_probe_sha256={mode: hashlib.sha256(generator.native(mode == 'x64')).hexdigest() for mode in ('x86', 'x64')},
        limitations='Fresh unmanifested native processes in original SP1. Three APIs only: initialization/refcount, '
                    'mode conflict, selected flags/reserved values, context presence and fresh worker isolation. '
                    'Pointer values are normalized; identity and object vtables are not tested. '
                    'LastError is retained as an observation, not an HRESULT API guarantee: original '
                    'first/last initialization may change it through loader side effects. '
                    'No activation, RPC, marshalling, OLE, GUI message pump or COM shutdown callback acceptance.')
    args.output.write_text(json.dumps(report, indent=2)+'\n')
    print(len(rows)-1, 'original native SP1 COM observations verified')


if __name__ == '__main__':
    main()
