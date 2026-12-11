#!/usr/bin/env python3
"""Bind ADVAPI export coverage and QEMU evidence to current sources/artifacts.

Reads emitted PE tables independently of the emitter. Missing original exports
remain an explicit backlog; an export match does not prove behavior equivalence.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ARCHES = ('x86_64', 'aarch64', 'riscv64', 'loongarch64')


def fingerprint(path):
    data = path.read_bytes()
    return {'path': str(path.relative_to(ROOT)), 'bytes': len(data),
            'sha256': hashlib.sha256(data).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--qemu-root', type=Path)
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location(
        'runtime_pe_audit', ROOT / 'scripts/tests/test_runtime_dlls.py')
    pe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pe)
    reference_path = ROOT / 'reports/advapi32-win7-reference.json'
    reference = json.loads(reference_path.read_text())
    report = {'schema': 1, 'scope': 'Current source/product binding and original named-export coverage; not complete Windows compatibility',
              'reference': fingerprint(reference_path), 'sources': [], 'architectures': {}}
    sources = set((ROOT / 'crates/arch/src/arch/common/btl').rglob('*.rs'))
    sources.update((ROOT / 'scripts/tests').glob('btl_advapi_*.rs'))
    for name in ('crates/tools/src/fs/pe.rs', 'crates/tools/src/fs/win32_dlls.rs',
                 'crates/tools/src/fs/build.rs', 'scripts/test-guest-programs.py',
                 'scripts/tests/runtime_dll_execution.rs', 'scripts/tests/test_btl.py',
                 'scripts/tests/test_runtime_dlls.py', 'scripts/audit-advapi-runtime.py'):
        sources.add(ROOT / name)
    report['sources'] = [fingerprint(path) for path in sorted(sources)]
    aggregate = hashlib.sha256(json.dumps(report['sources'], sort_keys=True).encode()).hexdigest()
    report['source_manifest_sha256'] = aggregate
    expected_binaries = {}
    for arch in ARCHES:
        record = {'libraries': []}
        tree = ROOT / 'build' / arch / 'ntfs'
        for abi, folder in (('x64', 'System32' if arch == 'x86_64' else 'SysX64'),
                            ('x86', 'SysWOW64')):
            library = tree / 'system/Windows' / folder / 'advapi32.dll'
            names = pe.named_ordinals(library.read_bytes())
            original = {e['name']: e['ordinal'] for e in reference['images'][abi]['exports'] if e['name']}
            mismatch = {name: ordinal for name, ordinal in names.items() if original.get(name) != ordinal}
            if mismatch:
                raise ValueError(f'{arch}/{abi}: export/ordinal mismatch: {mismatch}')
            entry = dict(fingerprint(library), guest_abi=abi,
                         original_named_exports=len(original), published_named_exports=len(names),
                         missing_named_exports=sorted(set(original) - set(names)))
            previous = expected_binaries.setdefault(abi, entry['sha256'])
            if previous != entry['sha256']:
                raise ValueError(f'{arch}/{abi}: shared guest DLL differs across host architectures')
            record['libraries'].append(entry)
        record['kernel'] = fingerprint(tree / 'system/Windows/System32/ntoskrnl.exe')
        if args.qemu_root:
            directory = args.qemu_root.resolve() / arch
            result_path = directory / 'guest-programs.json'
            result = json.loads(result_path.read_text())
            if not result['passed'] or result['mode'] != 'advapi-runtime':
                raise ValueError(f'{arch}: ADVAPI guest execution did not pass')
            tested = json.loads((directory / 'runtime-dlls.json').read_text())
            for library in record['libraries']:
                if not any(e['sha256'] == library['sha256'] and e['guest_path'].endswith('\\advapi32.dll') for e in tested):
                    raise ValueError(f'{arch}: QEMU DLL evidence is stale')
            for name, digest in result['fixture_sha256'].items():
                if fingerprint(ROOT / 'build/advapi32-audit/fixtures' / name)['sha256'] != digest:
                    raise ValueError(f'{arch}: QEMU fixture evidence is stale')
            record['qemu'] = dict(fingerprint(result_path), passed=True,
                                  mode=result['mode'], checks=result['checks'])
        report['architectures'][arch] = record
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    counts = {e['guest_abi']: e['published_named_exports'] for e in report['architectures']['x86_64']['libraries']}
    print(json.dumps({'output': str(args.output), 'named_export_counts': counts,
                      'source_manifest_sha256': aggregate, 'qemu_verified': bool(args.qemu_root)}))


if __name__ == '__main__':
    main()
