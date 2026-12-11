#!/usr/bin/env python3
"""Attempt real Windows PEs with the shipping isolated guest loader/interpreter.

This is a host loader/CPU probe, NOT a QEMU installation or subsystem validation.
Unverified installation always produces a nonzero exit status. No source EXE is
executed natively. User installers and extracted payloads stay outside OS images.
"""
import argparse
import hashlib
import json
import pathlib
import struct
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULES = ('abi', 'ir', 'memory', 'x86_decoder', 'exec', 'runtime', 'pe', 'nt61', 'io', 'dialog_wire')


def metadata(path):
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(chunk)
        source.seek(0)
        dos = source.read(64)
        if dos[:2] != b'MZ':
            raise ValueError('Missing DOS signature')
        pe = struct.unpack_from('<I', dos, 0x3c)[0]
        source.seek(pe)
        nt = source.read(24)
        if nt[:4] != b'PE\0\0':
            raise ValueError('Missing PE signature')
        machine, count = struct.unpack_from('<HH', nt, 4)
        length = struct.unpack_from('<H', nt, 20)[0]
        optional = source.read(length)
        magic = struct.unpack_from('<H', optional)[0]
        sections = [source.read(40) for _ in range(count)]
        return {'path': str(path), 'file_bytes': path.stat().st_size,
                'sha256': digest.hexdigest(), 'machine': f'0x{machine:04X}',
                'format': {0x10b: 'PE32', 0x20b: 'PE32+'}.get(magic, 'unknown'),
                'image_bytes': struct.unpack_from('<I', optional, 56)[0],
                'sections': [s[:8].rstrip(b'\0').decode('ascii', 'replace') for s in sections]}


def build_probe(out):
    modules = ROOT / 'crates/arch/src/arch/common/btl'
    source = '''extern crate alloc;
mod arch {
 pub fn leaf_entry(_:u64)->Option<u64>{None}
 pub fn page_user_accessible(_:u64,_:bool)->bool{false}
 pub fn translate_virt(_:u64)->Option<u64>{None}
 pub mod common {pub mod btl { MODULES }}
}
'''.replace('MODULES', '\n'.join(f'#[path={json.dumps(str(modules / (n + ".rs")))}] pub mod {n};' for n in MODULES))
    source += (ROOT / 'scripts/tests/pe_probe.rs').read_text()
    path = out / 'probe.rs'
    path.write_text(source)
    externs = []
    for crate in ('abi', 'boot-types'):
        crate_name = f'nt61_{crate.replace("-", "_")}'
        library = out / f'lib{crate_name}.rlib'
        subprocess.run(['rustc', '--edition=2021', '--crate-type=rlib',
                        '--crate-name', crate_name, str(ROOT / 'crates' / crate / 'src/lib.rs'),
                        '-o', str(library)], cwd=ROOT, check=True)
        externs.extend(['--extern', f'{crate_name}={library}'])
    # cfg(test) excludes active-kernel page-table adapters. ImageMemory and the
    # PE linker/interpreter are the unchanged shipping implementation.
    subprocess.run(['rustc', '--edition=2021', '--cfg', 'test', '-O', '-Awarnings', *externs,
                    str(path), '-o', str(out / 'probe')], cwd=ROOT, check=True)
    return out / 'probe'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('images', type=pathlib.Path, nargs='+')
    parser.add_argument('--system-root', type=pathlib.Path, default=ROOT / 'build/x86_64/ntfs/system')
    parser.add_argument('--output', type=pathlib.Path, required=True)
    parser.add_argument('--instruction-budget', type=int, default=8_000_000)
    parser.add_argument('--probe-timeout', type=int, default=60)
    args = parser.parse_args()
    if args.instruction_budget <= 0 or args.probe_timeout <= 0:
        parser.error('instruction budget and probe timeout must be positive')
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    probe = build_probe(out)
    records = []
    for supplied in args.images:
        path = supplied.resolve()
        result = metadata(path)
        try:
            run = subprocess.run([str(probe), str(path), str(args.system_root.resolve()),
                                  str(args.instruction_budget)],
                                 text=True, capture_output=True, timeout=args.probe_timeout)
        except subprocess.TimeoutExpired:
            result['loader_probe'] = {'phase': 'probe_timeout', 'timeout_seconds': args.probe_timeout,
                                      'installation_verified': False}
            records.append(result)
            print(json.dumps(result, ensure_ascii=False))
            continue
        result['probe_exit_code'] = run.returncode
        try:
            result['loader_probe'] = json.loads(run.stdout)
        except json.JSONDecodeError:
            result['loader_probe'] = {'phase': 'probe_failure', 'stdout': run.stdout, 'stderr': run.stderr}
        records.append(result)
        print(json.dumps(result, ensure_ascii=False))
    report = {'scope': 'host PE loader/interpreter probe; no installation verified',
              'installation_verified': False, 'images': records}
    (out / 'results.json').write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
