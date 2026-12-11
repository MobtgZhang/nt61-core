#!/usr/bin/env python3
"""Validate isolated SP1 AddMandatoryAce captures and emit replay data."""
import argparse
import hashlib
import itertools
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-results', required=True, type=Path)
    parser.add_argument('--output', type=Path, default=ROOT/'reports/sp1-mandatory-ace-reference.json')
    parser.add_argument('--fixture', type=Path, default=ROOT/'scripts/fixtures/sp1-mandatory-ace.tsv')
    args = parser.parse_args()
    provenance_path = args.native_results/'provenance.json'
    provenance = json.loads(provenance_path.read_text())
    baseline = json.loads((ROOT/'reports/sp1-foundation-reference.json').read_text())
    if (not provenance['snapshot_only'] or provenance['network'] or
            provenance['iso_sha256'] != baseline['iso']['sha256']):
        raise ValueError('not an isolated original SP1 capture')
    for key, path in [('fixture_sha256',ROOT/'scripts/fixtures/sp1-mandatory-ace.cs'),
                      ('script_sha256',ROOT/'scripts/capture-sp1-memory.py')]:
        if digest(path) != provenance[key]:
            raise ValueError('capture source changed: '+str(path))
    if provenance.get('controller') != 'scripts/capture-sp1-stable.py' or digest(ROOT/provenance['controller']) != provenance.get('controller_sha256'):
        raise ValueError('missing or changed stable capture controller')
    rows = ['# mode name revision flags policy capacity acl_revision sid_revision sid_count authority rid existing_kind existing_size return last_error acl_bytes initial_acl_bytes']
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
            fields = line.split('\t')
            if len(fields) != 16:
                raise ValueError('unexpected column count')
            label, result, error, data, initial = fields[0], *fields[12:]
            if label in seen or result not in ('0','1') or len(bytes.fromhex(data)) != 256 or len(bytes.fromhex(initial)) != 256:
                raise ValueError('unexpected observation: '+label)
            for value in fields[1:14]:
                int(value)
            seen[label] = fields[1:]
            rows.append('\t'.join([mode]+fields))
        if len(seen) != 327:
            raise ValueError('missing observations: '+name)
        observations.append(seen)
    if observations[0] != observations[1] or observations[0] != observations[2]:
        raise ValueError('architecture differences require explicit replay handling')
    args.fixture.write_text('\n'.join(rows)+'\n')
    report = dict(iso_sha256=provenance['iso_sha256'], native_provenance=provenance,
                  native_results_directory=str(args.native_results), provenance_sha256=digest(provenance_path),
                  audit_sha256=digest(Path(__file__)), replay_fixture_sha256=digest(args.fixture),
                  cases=len(rows)-1, cases_per_mode=len(observations[0]),
                  limitations='AddMandatoryAce binary ACL mutation only; no authorization or access checks. '
                              'Valid allocated buffers with selected invalid contents, no native invalid-pointer exception tests.')
    args.output.write_text(json.dumps(report,indent=2)+'\n')
    print(len(rows)-1,'native SP1 mandatory-ACE observations verified')


if __name__ == '__main__':
    main()
