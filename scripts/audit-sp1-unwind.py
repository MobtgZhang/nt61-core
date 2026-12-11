#!/usr/bin/env python3
"""Cross-check native SP1 frame-register unwind observations with leaf fixtures."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]
SP = 0x2011000
SENTINEL = 0x6100000000000000


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-results', required=True, type=Path)
    parser.add_argument('--output', type=Path, default=ROOT/'reports/sp1-unwind-native-reference.json')
    args = parser.parse_args()
    provenance_path = args.native_results/'provenance.json'
    provenance = json.loads(provenance_path.read_text())
    baseline = json.loads((ROOT/'reports/sp1-foundation-reference.json').read_text())
    if (not provenance['snapshot_only'] or provenance['network'] or
            provenance['iso_sha256'] != baseline['iso']['sha256']):
        raise ValueError('not an isolated original SP1 capture')
    for key, path in [('fixture_sha256', ROOT/'scripts/fixtures/sp1-unwind.cs'),
                      ('script_sha256', ROOT/'scripts/capture-sp1-memory.py')]:
        if digest(path) != provenance[key]:
            raise ValueError('capture source changed: '+str(path))
    fixture = ROOT/'scripts/fixtures/sp1-unwind.json'
    leaf_report_path = ROOT/'reports/sp1-unwind-reference.json'
    leaf_report = json.loads(leaf_report_path.read_text())
    for key, path in [('fixture_sha256', fixture),
                      ('replay_sha256', fixture.with_suffix('.tsv')),
                      ('script_sha256', ROOT/'scripts/compare-sp1-unwind.py')]:
        if digest(path) != leaf_report[key]:
            raise ValueError('leaf source changed: '+str(path))
    if leaf_report['iso_sha256'] != provenance['iso_sha256']:
        raise ValueError('different reference ISO')
    cases = json.loads(fixture.read_text())
    leaf = {case['name']: case for case in cases if case['name'].startswith('epilog-fpreg-')}
    if len(cases) != leaf_report['cases'] or len(leaf) != 48:
        raise ValueError('expected 48 unique frame-register leaf observations')
    seen = set()
    for name in ['memory32.tsv', 'memory32laa.tsv', 'memory64.tsv']:
        path = args.native_results/name
        if digest(path) != provenance['results'][name]:
            raise ValueError('capture output changed: '+name)
        lines = path.read_text().splitlines()
        if not lines or lines[-1] != 'complete':
            raise ValueError('incomplete capture: '+name)
        if name != 'memory64.tsv':
            if lines != ['complete']:
                raise ValueError('AMD64 unwind must not be called from x86')
            continue
        for line in lines[:-1]:
            label, *values = line.split('\t')
            if label in seen or label not in leaf or len(values) != 5:
                raise ValueError('unexpected or duplicate observation: '+label)
            seen.add(label)
            case = leaf[label]
            ctx = bytes.fromhex(case['context'])
            reg = int(label.split('-')[2])
            actual = [int(value, 16) for value in values]
            # Native and leaf fixtures start stack sentinels at SP and SP-0x1000
            # respectively. Preserve raw captures; normalize only the comparison.
            expected = [struct.unpack_from('<Q', ctx, 0x98)[0]-SP,
                        struct.unpack_from('<Q', ctx, 0xf8)[0]-0x200,
                        0, case['frame']-SP, case['result']]
            frame_reg = struct.unpack_from('<Q', ctx, 0x78+reg*8)[0]
            if frame_reg >= SENTINEL:
                expected[2] = frame_reg-0x200
                if actual != expected:
                    raise ValueError(f'{label}: {actual!r} != {expected!r}')
            else:
                # At RET the frame register has already been popped in the
                # simulated context; the source fixtures deliberately use an
                # allocation-relative initial frame value, not an ASLR address.
                if frame_reg != SP+0x100 or actual[2] & 0xfff != 0x100:
                    raise ValueError('unexpected unmodified frame register: '+label)
                if actual[:2]+actual[3:] != expected[:2]+expected[3:]:
                    raise ValueError('unwind mismatch: '+label)
    if seen != set(leaf):
        raise ValueError('missing native observations')
    report = dict(iso_sha256=provenance['iso_sha256'], native_provenance=provenance,
                  native_results_directory=str(args.native_results), provenance_sha256=digest(provenance_path),
                  audit_sha256=digest(Path(__file__)), leaf_report_sha256=digest(leaf_report_path),
                  cases=len(seen), matched=True, native_windows_dispatch_verified=False,
                  limitations='AMD64 frame-register epilogs at LEA/POP/RET only. Stack sentinel indices '
                              'and untouched allocation-relative frame values normalized; raw captures retained. '
                              'Does not verify exception dispatch, language handlers or application execution.')
    args.output.write_text(json.dumps(report, indent=2)+'\n')
    print('48 native SP1 frame-register unwind observations match leaf fixtures')


if __name__ == '__main__':
    main()
