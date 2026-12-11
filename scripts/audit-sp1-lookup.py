#!/usr/bin/env python3
"""Verify isolated original-SP1 static function-table observations."""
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
    parser.add_argument('--output', type=Path, default=ROOT/'reports/sp1-lookup-reference.json')
    parser.add_argument('--fixture', type=Path, default=ROOT/'scripts/fixtures/sp1-lookup.tsv')
    args = parser.parse_args()
    provenance_path = args.native_results/'provenance.json'
    provenance = json.loads(provenance_path.read_text())
    baseline = json.loads((ROOT/'reports/sp1-foundation-reference.json').read_text())
    if not provenance['snapshot_only'] or provenance['network'] or provenance['iso_sha256'] != baseline['iso']['sha256']:
        raise ValueError('not an isolated original SP1 capture')
    for key, path in [('fixture_sha256',ROOT/'scripts/fixtures/sp1-lookup.cs'),
                      ('script_sha256',ROOT/'scripts/capture-sp1-memory.py')]:
        if digest(path) != provenance[key]:
            raise ValueError('capture source changed: '+str(path))
    generator_path = ROOT/'scripts/generate-sp1-lookup-fixture.py'
    spec = importlib.util.spec_from_file_location('lookup_generator',generator_path)
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    if generator.render().encode() != (ROOT/'scripts/fixtures/sp1-lookup.cs').read_bytes():
        raise ValueError('PE generator no longer reproduces captured source')
    rows = ['# offset entry_rva image_base last_error']
    for name in ['memory32.tsv','memory32laa.tsv','memory64.tsv']:
        path = args.native_results/name
        if digest(path) != provenance['results'][name]:
            raise ValueError('capture output changed: '+name)
        lines = path.read_text().splitlines()
        if not lines or lines[-1] != 'complete':
            raise ValueError('incomplete capture: '+name)
        if name == 'memory64.tsv':
            for line in lines[:-1]:
                offset, entry, owner, error = line.split('\t')
                int(offset); int(error)
                if entry != 'null': int(entry,16)
                if owner != 'image': int(owner,16)
                rows.append(line)
        elif lines != ['complete']:
            raise ValueError('this fixture must not invoke AMD64 unwinding in x86')
    if len(rows) != 24:
        raise ValueError('expected 23 static lookup observations')
    args.fixture.write_text('\n'.join(rows)+'\n')
    report = dict(iso_sha256=baseline['iso']['sha256'], native_provenance=provenance,
                  native_results_directory=str(args.native_results), provenance_sha256=digest(provenance_path),
                  audit_sha256=digest(Path(__file__)), generator_sha256=digest(generator_path),
                  native_dll_sha256=hashlib.sha256(generator.native()).hexdigest(),
                  replay_fixture_sha256=digest(args.fixture), cases=len(rows)-1,
                  limitations='AMD64 static source-generated PE table only, null history; no dynamic function '
                              'tables, callbacks, history cache, unwind execution or exception dispatch. '
                              'Returned addresses normalized to image-relative offsets; x86 is deliberately not called.')
    args.output.write_text(json.dumps(report,indent=2)+'\n')
    print('23 original SP1 static function-table observations verified')


if __name__ == '__main__':
    main()
