#!/usr/bin/env python3
"""Verify native fixed-96-DPI SP1 evidence and publish replay observations."""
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
    parser.add_argument('--native-results', type=Path, required=True)
    parser.add_argument('--output', type=Path, default=ROOT/'reports/sp1-dpi-reference.json')
    parser.add_argument('--fixture', type=Path, default=ROOT/'scripts/fixtures/sp1-dpi.tsv')
    args = parser.parse_args()
    provenance_path = args.native_results/'provenance.json'
    provenance = json.loads(provenance_path.read_text())
    baseline = json.loads((ROOT/'reports/sp1-foundation-reference.json').read_text())
    if not provenance['snapshot_only'] or provenance['network'] or provenance['iso_sha256'] != baseline['iso']['sha256']:
        raise ValueError('native results are not from the isolated original SP1 baseline')
    for key, path in [('fixture_sha256', ROOT/'scripts/fixtures/sp1-dpi.cs'),
                      ('script_sha256', ROOT/'scripts/capture-sp1-memory.py')]:
        if digest(path) != provenance[key]:
            raise ValueError('native capture source changed: '+str(path))
    generator_path = ROOT/'scripts/generate-sp1-dpi-fixture.py'
    spec = importlib.util.spec_from_file_location('dpi_generator', generator_path)
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    # Regeneration must reproduce exactly the C# launcher that was captured.
    previous = (ROOT/'scripts/fixtures/sp1-dpi.cs').read_bytes()
    if previous != generator.render().encode():
        raise ValueError('native PE generator no longer reproduces the captured launcher')
    labels = ['main-before', 'worker-before', 'worker-set', 'worker-after',
              'main-after-worker', 'main-repeat-set', 'main-after-repeat']
    observations = []
    rows = ['# arch label result last_error']
    for arch, filename in [('x86','memory32.tsv'), ('x86laa','memory32laa.tsv'), ('x64','memory64.tsv')]:
        path = args.native_results/filename
        if digest(path) != provenance['results'][filename]:
            raise ValueError('native output changed: '+filename)
        lines = path.read_text().splitlines()
        if len(lines) != 8 or lines[-1] != 'complete':
            raise ValueError('incomplete native DPI output: '+filename)
        for label, line in zip(labels, lines[:-1]):
            name, result, last_error = line.split('\t')
            if name != label or int(result) != 1 or int(last_error) != 0x7654:
                raise ValueError('fixed 96-DPI reference model changed: '+line)
            observations.append(dict(arch=arch, label=label, result=int(result), last_error=int(last_error)))
            rows.append('\t'.join(map(str, (arch, label, result, last_error))))
    args.fixture.write_text('\n'.join(rows)+'\n')
    report = dict(iso_sha256=baseline['iso']['sha256'], native_provenance=provenance,
        native_results_directory=str(args.native_results), provenance_sha256=digest(provenance_path),
        audit_sha256=digest(Path(__file__)), generator_sha256=digest(generator_path),
        replay_fixture_sha256=digest(args.fixture),
        native_probe_sha256={arch:hashlib.sha256(generator.native(arch=='x64')).hexdigest() for arch in ('x86','x64')},
        observations=observations,
        limitations='Native unmanifested, fixed 96-DPI session only; all processes already aware at first call. '
                    'There is no observed false-to-true transition. Manifest policy, other DPI settings, '
                    'window creation races and coordinate virtualization are not verified. CLR is launcher only.')
    args.output.write_text(json.dumps(report, indent=2)+'\n')
    print('21 original native SP1 DPI observations verified (7 per ABI/address mode)')


if __name__ == '__main__':
    main()
