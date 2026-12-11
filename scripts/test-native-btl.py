#!/usr/bin/env python3
"""Run the shared native lowering under the selected Linux host ABI."""
import argparse
import json
import pathlib
import shlex
import subprocess


ROOT = pathlib.Path(__file__).resolve().parents[1]
TARGETS = {
    'x86_64': 'x86_64-unknown-linux-gnu',
    'aarch64': 'aarch64-unknown-linux-gnu',
    'riscv64': 'riscv64gc-unknown-linux-gnu',
    'loongarch64': 'loongarch64-unknown-linux-gnu',
    'mips64el': 'mips64el-unknown-linux-muslabi64',
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--arch', choices=TARGETS, default='x86_64')
    parser.add_argument('--qemu', type=pathlib.Path)
    parser.add_argument('--qemu-cpu')
    parser.add_argument('--zig', default='zig', help='Zig executable (MIPS64EL cross linker)')
    parser.add_argument('--output', type=pathlib.Path, required=True)
    args = parser.parse_args()
    if args.qemu is not None and not args.qemu.is_file():
        parser.error(f'--qemu requires an emulator executable, got {args.qemu}')
    if args.qemu_cpu and args.qemu is None:
        parser.error('--qemu-cpu requires --qemu')
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    source = output / 'btl_jit.rs'
    binary = output / 'btl-jit'
    module_dir = ROOT / 'crates/arch/src/arch/common/btl'
    modules = ('abi', 'ir', 'memory', 'exec', 'x86_decoder', 'runtime')
    declarations = '\n'.join(
        f'#[path={json.dumps(str(module_dir / (module + ".rs")))}] pub mod {module};'
        for module in modules
    )
    source.write_text('''extern crate alloc;
mod arch {
    pub fn leaf_entry(_: u64) -> Option<u64> { None }
    pub fn page_user_accessible(_: u64, _: bool) -> bool { false }
    pub fn translate_virt(_: u64) -> Option<u64> { None }
    pub mod common { pub mod btl {
''' + declarations + '\n}}}\n' + (ROOT / 'scripts/tests/btl_jit.rs').read_text())
    target = TARGETS[args.arch]
    if args.arch == 'mips64el':
        linker = output / 'mips64el-linker'
        linker.write_text(f'#!/bin/sh\nexec {shlex.quote(args.zig)} cc -target mips64el-linux-muslabi64 "$@"\n')
        linker.chmod(0o755)
        manifest = output / 'Cargo.toml'
        manifest.write_text('''[workspace]
[package]
name = "btl-jit"
version = "0.0.0"
edition = "2021"
[[bin]]
name = "btl-jit"
path = "btl_jit.rs"
test = false
''')
        subprocess.run([
            'cargo', '+nightly', 'rustc', '--manifest-path', str(manifest),
            '--target', target, '--target-dir', str(output / 'cargo'), '--release',
            '-Zbuild-std=std,panic_abort', '--', '--cfg', 'test', '-Awarnings',
            '-C', f'linker={linker}', '-C', 'target-feature=+crt-static',
            '-C', 'link-self-contained=no',
        ], check=True)
        binary = output / 'cargo' / target / 'release' / 'btl-jit'
    else:
        subprocess.run([
            'rustc', '--edition=2021', '--cfg', 'test', '-Awarnings', '-O',
            '--target', target, '-C', f'linker={args.arch}-linux-gnu-gcc',
            '-C', 'target-feature=+crt-static', str(source), '-o', str(binary),
        ], check=True)
    emulate = [str(args.qemu.resolve())] if args.qemu else []
    if args.qemu_cpu:
        emulate.extend(['-cpu', args.qemu_cpu])
    subprocess.run([*emulate, str(binary)], check=True)


if __name__ == '__main__':
    main()
