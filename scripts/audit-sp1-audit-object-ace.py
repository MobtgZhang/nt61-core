#!/usr/bin/env python3
"""Validate isolated SP1 AddAuditAccessObjectAce captures and emit replay data."""
import argparse
import hashlib
import itertools
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inputs():
    cases = {}
    def add(name, revision=4, flags=0, guids=0, capacity=128, acl_revision=4,
            sid_revision=1, sid_count=1, ace_count=0):
        cases[name] = [revision, flags, guids, capacity, acl_revision & 255,
                       sid_revision, sid_count, ace_count]
    for ar, rev, g in itertools.product([2,3,4], [0,1,2,3,4,5,0x104], range(4)):
        add(f'rev-{ar}-{rev}-{g}', revision=rev, guids=g, acl_revision=ar)
    for flags, g in itertools.product([1,2,4,8,0x10,0x1f,0x20,0x40,0x80,0xff,0x100,0xffffffff], range(4)):
        add(f'flags-{flags}-{g}', flags=flags, guids=g)
    for capacity, g in itertools.product([8,27,28,31,32,43,44,47,48,59,60,63,64,76], range(4)):
        add(f'size-{capacity}-{g}', capacity=capacity, guids=g)
    for sr, sc, g in itertools.product([0,1,2], [0,1,15,16], [0,3]):
        add(f'sid-{sr}-{sc}-{g}', sid_revision=sr, sid_count=sc, guids=g)
    for ar, g in itertools.product([0,1,5,0x104], [0,3]):
        add(f'acl-{ar}-{g}', acl_revision=ar, guids=g)
    add('corrupt-count', guids=3, ace_count=1)
    for kind, size in itertools.product([0,5,254], [0,3,4,5,20,24,120]):
        add(f'existing-{kind}-{size}-1', guids=3, ace_count=1)
    for kind in [0,5]:
        add(f'existing-{kind}-24-2', guids=3, ace_count=2)
    for bits, g in itertools.product(range(16), [0,3]):
        add(f'precedence-{bits}-{g}', revision=5 if bits&1 else 4, flags=32 if bits&2 else 0,
            guids=g, acl_revision=5 if bits&4 else 4, sid_revision=0 if bits&8 else 1)
    for capacity,g in itertools.product(range(8),[0,3]):
        add(f'short-{capacity}-{g}',capacity=capacity,guids=g)
    for success, failure, g in itertools.product([0,1,2,256], [0,1,2,256], range(4)):
        add(f'audit-{success}-{failure}-{g}', guids=g)
    for flags, success, failure, g in itertools.product([0x40,0x80,0xc0,0xdf,0x20,0xe0,0x100], [0,1], [0,1], [0,3]):
        add(f'aflags-{flags}-{success}-{failure}-{g}', flags=flags, guids=g)
    for label, values in cases.items():
        values.extend(list(map(int,label.split('-')[1:3])) if label.startswith('audit-') else list(map(int,label.split('-')[2:4])) if label.startswith('aflags-') else [1,1])
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-results', required=True, type=Path)
    parser.add_argument('--output', type=Path, default=ROOT/'reports/sp1-audit-object-ace-reference.json')
    parser.add_argument('--fixture', type=Path, default=ROOT/'scripts/fixtures/sp1-audit-object-ace.tsv')
    args = parser.parse_args()
    provenance_path = args.native_results/'provenance.json'
    provenance = json.loads(provenance_path.read_text())
    baseline = json.loads((ROOT/'reports/sp1-foundation-reference.json').read_text())
    if (not provenance['snapshot_only'] or provenance['network'] or
            provenance['iso_sha256'] != baseline['iso']['sha256']):
        raise ValueError('not an isolated original SP1 capture')
    for key, path in [('fixture_sha256',ROOT/'scripts/fixtures/sp1-audit-object-ace.cs'),
                      ('script_sha256',ROOT/'scripts/capture-sp1-memory.py')]:
        if digest(path) != provenance[key]:
            raise ValueError('capture source changed: '+str(path))
    if provenance.get('controller') != 'scripts/capture-sp1-stable.py' or digest(ROOT/provenance['controller']) != provenance.get('controller_sha256'):
        raise ValueError('missing or changed stable capture controller')
    cases = inputs()
    rows = ['# mode name revision flags guids capacity acl_revision sid_revision sid_count ace_count audit_success audit_failure return last_error acl_bytes initial_acl_bytes']
    observations = []
    for mode, name in [('x86','memory32.tsv'), ('x86laa','memory32laa.tsv'), ('x64','memory64.tsv')]:
        path = args.native_results/name
        if digest(path) != provenance['results'][name]:
            raise ValueError('capture output changed: '+name)
        lines = path.read_text().splitlines()
        if not lines or lines[-1] != 'complete':
            raise ValueError('incomplete capture: '+name)
        seen = {}
        for line in lines[:-1]:
            label, result, error, data, initial = line.split('\t')
            if label in seen or label not in cases or result not in ('0','1') or len(bytes.fromhex(data)) != 256 or len(bytes.fromhex(initial)) != 256:
                raise ValueError('unexpected observation: '+label)
            int(error)
            seen[label] = [result, error, data, initial]
            rows.append('\t'.join([mode, label]+list(map(str,cases[label]))+[result,error,data,initial]))
        if set(seen) != set(cases):
            raise ValueError('missing observations: '+name)
        observations.append(seen)
    if observations[0] != observations[1] or observations[0] != observations[2]:
        raise ValueError('architecture differences require explicit replay handling')
    args.fixture.write_text('\n'.join(rows)+'\n')
    report = dict(iso_sha256=provenance['iso_sha256'], native_provenance=provenance,
                  native_results_directory=str(args.native_results), provenance_sha256=digest(provenance_path),
                  audit_sha256=digest(Path(__file__)), replay_fixture_sha256=digest(args.fixture),
                  cases=len(rows)-1, cases_per_mode=len(cases),
                  limitations='AddAuditAccessObjectAce binary ACL mutation only; no authorization or access checks. '
                              'Valid allocated buffers with selected invalid contents, no native invalid-pointer exception tests.')
    args.output.write_text(json.dumps(report,indent=2)+'\n')
    print(len(rows)-1,'native SP1 object-ACE observations verified')


if __name__ == '__main__':
    main()
