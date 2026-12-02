#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 ]]; then
    echo "Usage: SP1_WIM=/path/to/install.wim bash scripts/run-native-ci.sh ARCH NEW_OUTPUT_DIR" >&2
    exit 2
fi

case "$1" in
    x86_64|aarch64|riscv64|loongarch64|mips64el) arch=$1 ;;
    *) echo "Unsupported CI architecture: $1" >&2; exit 2 ;;
esac
output=$(realpath -m -- "$2")
mkdir -- "$output"
mkdir -- "$output/reports"
mkdir -- "$output/tmp"
export TMPDIR="$output/tmp"
exec > >(tee "$output/reports/build.log") 2>&1

wim=$(realpath -- "${SP1_WIM:?Set SP1_WIM to the audited Windows 7 SP1 install.wim}")
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export RUSTUP_TOOLCHAIN=nightly

python3 -m venv "$output/venv"
source "$output/venv/bin/activate"
python -m pip install pefile==2024.8.26 pycdlib==1.22.0 Pillow==12.3.0 unicorn==2.1.4
python scripts/prepare-build-inputs.py --wim "$wim" --output "$output/reports/build-inputs.json"

cargo build -p nt61-tools --bin build-tool --bin extract-native-pe
size_mb=1024
if [[ $arch == mips64el ]]; then
    size_mb=96
fi
cargo run -p nt61-tools --bin build-tool -- \
    --build all --arch "$arch" --format-flag ntfs --size-mb "$size_mb" --build-dir "$output/stage"
python scripts/verify-native-pe.py --arch "$arch" --stage "$output/stage" \
    --disk "$output/stage/images/disk.img" --ntfs-extractor "${CARGO_TARGET_DIR:-target}/debug/extract-native-pe" \
    --manifest "$output/reports/native-pe.json" \
    --archive "$output/reports/nt61-native-$arch.zip"
if [[ $arch == mips64el ]]; then
    python scripts/test-mips64el-desktop.py --staging-root "$output/stage" --format ntfs \
        --manifest "$output/reports/native-pe.json" --output "$output/reports/mips64el-desktop"
    python scripts/test-mips64el-imports.py --disk "$output/stage/images/disk.img" \
        --manifest "$output/reports/native-pe.json" --output "$output/reports/mips64el-imports"
    python scripts/check-native-ci-reports.py "$output/reports" "$arch"
    exit
fi
if [[ $arch == x86_64 ]]; then
    seven_zip=$(command -v 7z || command -v 7zz)
    reference=$(mktemp -d "$output/sp1-reference.XXXXXXXX")
    trap 'rm -rf -- "$reference"' EXIT
    "$seven_zip" x -y "-o$reference" "$wim" \
        4/Windows/System32/ntoskrnl.exe 4/Windows/System32/ntdll.dll \
        4/Windows/System32/kernel32.dll 4/Windows/System32/advapi32.dll \
        4/Windows/System32/user32.dll 4/Windows/System32/gdi32.dll 4/Windows/System32/KernelBase.dll
    python scripts/diff-win7-api.py --reference "$reference/4/Windows/System32" \
        --candidate "$output/stage/system/Windows/System32" \
        --contracts scripts/win7-api-contracts.json --output "$output/reports/win7-api.json" --behavior
    cargo test -p nt61-loader
    cargo test -p nt61-loader --lib
    cargo test -p nt61-boot-types boot_image::tests::static_tls
    cargo test -p ntoskrnl --test virtual_memory --test user_mapping_range \
        --test user_page_protection --test native_user_protection \
        --test native_access_fault --test native_tlb_revocation --test native_process --test native_sync \
        --test private_driver_lifecycle
    cargo test -p nt61-driver-package
    rustc --edition=2021 --test scripts/tests/system_volume_flush.rs -o "$output/system-volume-flush"
    "$output/system-volume-flush"
    cargo test -p nt61-tools --test native_pe_exports --test win32_dll_tests
    cargo test -p nt61-tools --bin build-tool native_staging
    cargo test -p nt61-tools --bin build-tool subsystem_images_have_
    python scripts/tests/test_native_pe_archive.py
    python scripts/tests/test_native_ci_reports.py
    python scripts/tests/test_native_fixture.py
    python scripts/tests/test_smp_boot.py
    python scripts/tests/test_btl_lifecycle.py
fi

make prepare-firmware ARCH="$arch" IMAGES_DIR="$output/stage/images"
guest_failed=0
run_guest_check() {
    local check=$1
    shift
    if ! "$@"; then
        printf 'Guest check failed: %s (%s)\n' "$check" "$arch" >&2
        guest_failed=1
    fi
}
run_guest_check native-thread python scripts/test-native-sync.py --fixture native-thread --arch "$arch" \
    --staging-root "$output/stage" --output "$output/reports/native-thread" \
    --cpus 4 --memory-mb 4096 --timeout 240
if [[ $arch == x86_64 ]]; then
    run_guest_check native-vm python scripts/test-native-sync.py --fixture native-services --vm-only --arch "$arch" \
        --staging-root "$output/stage" --output "$output/reports/native-vm" \
        --cpus 4 --memory-mb 4096 --timeout 240
    run_guest_check win7-tls python scripts/win7_tls.py --reference "$reference/4/Windows/System32" \
        --guest "$output/reports/native-thread" --output "$output/reports/win7-tls.json"
else
    for mode in valid machine machine-i386 missing overlap tls; do
        fixture_args=()
        if [[ $mode != valid ]]; then
            fixture_args+=(--reject-import "$mode")
        fi
        run_guest_check "native-imports/$mode" python scripts/test-native-sync.py --fixture native-imports --arch "$arch" \
            --staging-root "$output/stage" --output "$output/reports/native-imports/$mode" \
            --cpus 4 --memory-mb 4096 --timeout 240 "${fixture_args[@]}"
    done
fi
mkdir -- "$output/reports/smp"
run_guest_check smp python scripts/test-smp-boot.py "$arch" --images-dir "$output/stage/images" \
    --output "$output/reports/smp" --memory-gib 4 --timeout 240
if (( guest_failed )); then
    exit 1
fi
python scripts/check-native-ci-reports.py "$output/reports" "$arch"
