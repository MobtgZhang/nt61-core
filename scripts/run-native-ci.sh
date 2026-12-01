#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 ]]; then
    echo "Usage: SP1_WIM=/path/to/install.wim bash scripts/run-native-ci.sh ARCH NEW_OUTPUT_DIR" >&2
    exit 2
fi

case "$1" in
    x86_64|aarch64|riscv64|loongarch64) arch=$1 ;;
    *) echo "Unsupported CI architecture: $1" >&2; exit 2 ;;
esac
output=$(realpath -m -- "$2")
mkdir -- "$output"
mkdir -- "$output/reports"
exec > >(tee "$output/reports/build.log") 2>&1

wim=$(realpath -- "${SP1_WIM:?Set SP1_WIM to the audited Windows 7 SP1 install.wim}")
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export RUSTUP_TOOLCHAIN=nightly

python3 -m venv "$output/venv"
source "$output/venv/bin/activate"
python -m pip install pefile==2024.8.26 pycdlib==1.22.0 Pillow==12.3.0 unicorn==2.1.4
python scripts/prepare-build-inputs.py --wim "$wim" --output "$output/reports/build-inputs.json"

cargo build -p nt61-tools --bin build-tool --bin extract-native-pe
cargo run -p nt61-tools --bin build-tool -- \
    --build all --arch "$arch" --format-flag ntfs --size-mb 1024 --build-dir "$output/stage"
python scripts/verify-native-pe.py --arch "$arch" --stage "$output/stage" \
    --disk "$output/stage/images/disk.img" --ntfs-extractor "${CARGO_TARGET_DIR:-target}/debug/extract-native-pe" \
    --manifest "$output/reports/native-pe.json" \
    --archive "$output/reports/nt61-native-$arch.zip"
if [[ $arch == x86_64 ]]; then
    seven_zip=$(command -v 7z || command -v 7zz)
    reference=$(mktemp -d "$output/sp1-reference.XXXXXXXX")
    trap 'rm -rf -- "$reference"' EXIT
    "$seven_zip" x -y "-o$reference" "$wim" \
        4/Windows/System32/ntoskrnl.exe 4/Windows/System32/ntdll.dll \
        4/Windows/System32/kernel32.dll 4/Windows/System32/advapi32.dll \
        4/Windows/System32/user32.dll 4/Windows/System32/gdi32.dll
    python scripts/diff-win7-api.py --reference "$reference/4/Windows/System32" \
        --candidate "$output/stage/system/Windows/System32" \
        --contracts scripts/win7-api-contracts.json --output "$output/reports/win7-api.json" --behavior
    cargo test -p nt61-loader
    cargo test -p nt61-loader --lib
    cargo test -p ntoskrnl --test virtual_memory --test user_mapping_range \
        --test user_page_protection --test native_user_protection \
        --test native_access_fault --test native_tlb_revocation
    cargo test -p nt61-tools --test native_pe_exports --test win32_dll_tests
    cargo test -p nt61-tools --bin build-tool native_staging
    python scripts/tests/test_smp_boot.py
    python scripts/tests/test_btl_lifecycle.py
fi

make prepare-firmware ARCH="$arch" IMAGES_DIR="$output/stage/images"
if [[ $arch != x86_64 ]]; then
    for mode in valid machine machine-i386 missing; do
        fixture_args=()
        if [[ $mode != valid ]]; then
            fixture_args+=(--reject-import "$mode")
        fi
        python scripts/test-native-sync.py --fixture native-imports --arch "$arch" \
            --staging-root "$output/stage" --output "$output/reports/native-imports/$mode" \
            --cpus 4 --memory-mb 4096 --timeout 240 "${fixture_args[@]}"
    done
fi
mkdir -- "$output/reports/smp"
python scripts/test-smp-boot.py "$arch" --images-dir "$output/stage/images" \
    --output "$output/reports/smp" --memory-gib 4 --timeout 240
python - "$output/reports" "$arch" <<'PY'
import json
from pathlib import Path
import sys

reports = Path(sys.argv[1])
arch = sys.argv[2]
manifest = json.loads((reports / 'native-pe.json').read_text())
boot = json.loads((reports / 'smp' / arch / 'result.json').read_text())
if manifest["disk"]["sha256"] != boot["disk_image_sha256"]:
    raise SystemExit("QEMU boot report does not match the PE-audited disk")
system32 = 'system/windows/system32/'
packed = {record['path'].lower(): record['sha256'] for record in manifest['files']}
kernel = packed[system32 + 'ntoskrnl.exe']
if arch == 'x86_64':
    difference = json.loads((reports / 'win7-api.json').read_text())
    for module, result in difference['modules'].items():
        if result['candidate_sha256'] != packed[system32 + module]:
            raise SystemExit(f'Win7 export comparison for {module} does not match the PE-audited build')
    if any(result['candidate_sha256'] != kernel for result in difference['behavior'].values()):
        raise SystemExit('Win7 behavior comparison does not match the PE-audited kernel')
else:
    for mode in ('valid', 'machine', 'machine-i386', 'missing'):
        fixture = json.loads((reports / 'native-imports' / mode / 'result.json').read_text())
        if not fixture['passed'] or fixture['staged_kernel_sha256'] != kernel:
            raise SystemExit(f'{arch} {mode} fixture does not match the PE-audited build')
PY
