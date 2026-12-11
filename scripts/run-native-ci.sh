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

declare -A guest_status
if [[ $arch == mips64el ]]; then
    guest_checks=(mips64el-desktop mips64el-imports)
elif [[ $arch == x86_64 ]]; then
    guest_checks=(native-thread native-vm win7-tls original-notepad smp)
else
    guest_checks=(native-thread native-imports/{valid,machine,machine-i386,missing,overlap,tls} smp)
fi
for check in "${guest_checks[@]}"; do
    guest_status[$check]=not_run
done
reference=
write_guest_status() {
    local check separator=
    printf '{\n'
    for check in "${guest_checks[@]}"; do
        printf '%s  "%s": "%s"' "$separator" "$check" "${guest_status[$check]}"
        separator=$',\n'
    done
    printf '\n}\n'
}
finish() {
    if [[ ! -f $output/reports/validated.json ]]; then
        write_guest_status > "$output/reports/guest-checks.json"
    fi
    if [[ -n $reference ]]; then
        rm -rf -- "$reference"
    fi
}
trap finish EXIT

provenance_args=()
if [[ ${NT61_CI_ALLOW_DIRTY:-0} == 1 ]]; then
    provenance_args+=(--allow-dirty)
elif [[ -n $(git status --porcelain --untracked-files=normal) ]]; then
    echo 'Native CI requires a clean checkout. Use NT61_CI_ALLOW_DIRTY=1 only for local testing.' >&2
    exit 1
fi

guest_failed=0
run_guest_check() {
    local check=$1
    shift
    if "$@"; then
        guest_status[$check]=passed
    else
        guest_status[$check]=failed
        printf 'Guest check failed: %s (%s)\n' "$check" "$arch" >&2
        guest_failed=1
    fi
}

python3 -m venv "$output/venv"
source "$output/venv/bin/activate"
python -m pip install pefile==2024.8.26 pycdlib==1.22.0 Pillow==12.3.0 unicorn==2.1.4
python scripts/prepare-build-inputs.py --wim "$wim" --output "$output/reports/build-inputs.json"
python scripts/check-native-ci-reports.py "$output/reports" "$arch" --inputs-only "${provenance_args[@]}"
if [[ $arch == x86_64 ]]; then
    make check-host
    cargo build --locked -p nt61-desktop --features resource-gen --bin application-preview
fi
make check-targets CHECK_ARCH="$arch"

validate_reports() {
    write_guest_status > "$output/reports/guest-checks.json"
    python scripts/check-native-ci-reports.py "$output/reports" "$arch" \
        --disk "$output/stage/images/disk.img" --run-id "${GITHUB_RUN_ID:-local}" \
        --run-attempt "${GITHUB_RUN_ATTEMPT:-local}" "${provenance_args[@]}"
}

cargo build --locked -p nt61-tools --bin build-tool --bin extract-native-pe
size_mb=1024
if [[ $arch == mips64el ]]; then
    size_mb=96
fi
cargo run --locked -p nt61-tools --bin build-tool -- \
    --build all --arch "$arch" --format-flag ntfs --size-mb "$size_mb" --build-dir "$output/stage"
asset_args=()
if [[ $arch == x86_64 ]]; then
    asset_args=(--asset-report "$output/reports/packed-assets.json")
fi
python scripts/verify-native-pe.py --arch "$arch" --stage "$output/stage" \
    --disk "$output/stage/images/disk.img" --ntfs-extractor "${CARGO_TARGET_DIR:-target}/debug/extract-native-pe" \
    --manifest "$output/reports/native-pe.json" \
    --archive "$output/reports/nt61-native-$arch.zip" "${asset_args[@]}"
if [[ $arch == mips64el ]]; then
    run_guest_check mips64el-desktop python scripts/test-mips64el-desktop.py --staging-root "$output/stage" --format ntfs \
        --manifest "$output/reports/native-pe.json" --output "$output/reports/mips64el-desktop"
    run_guest_check mips64el-imports python scripts/test-mips64el-imports.py --disk "$output/stage/images/disk.img" \
        --manifest "$output/reports/native-pe.json" --output "$output/reports/mips64el-imports"
    if (( guest_failed )); then
        exit 1
    fi
    validate_reports
    exit
fi
if [[ $arch == x86_64 ]]; then
    seven_zip=$(command -v 7z || command -v 7zz)
    reference=$(mktemp -d "$output/sp1-reference.XXXXXXXX")
    "$seven_zip" x -y "-o$reference" "$wim" \
        4/Windows/System32/ntoskrnl.exe 4/Windows/System32/ntdll.dll \
        4/Windows/System32/kernel32.dll 4/Windows/System32/advapi32.dll \
        4/Windows/System32/user32.dll 4/Windows/System32/gdi32.dll 4/Windows/System32/KernelBase.dll \
        4/Windows/System32/rpcrt4.dll 4/Windows/System32/winmm.dll \
        4/Windows/System32/C_1252.NLS \
        4/Windows/SysWOW64/ntdll.dll 4/Windows/SysWOW64/rpcrt4.dll 4/Windows/SysWOW64/winmm.dll \
        4/Windows/System32/drivers/Classpnp.sys 4/Windows/System32/drivers/disk.sys \
        4/Windows/System32/drivers/partmgr.sys 4/Windows/System32/drivers/volmgr.sys \
        4/Windows/System32/notepad.exe 4/Windows/SysWOW64/notepad.exe \
        4/Windows/System32/zh-CN/notepad.exe.mui 4/Windows/SysWOW64/zh-CN/notepad.exe.mui
    python scripts/audit-btl-imports.py --stage "$output/stage" --manifest "$output/reports/native-pe.json" \
        --x64 "$reference/4/Windows/System32/notepad.exe" --x86 "$reference/4/Windows/SysWOW64/notepad.exe" \
        --output "$output/reports/btl-notepad-imports.json"
    python scripts/tests/test_sp1_driver_imports.py
    python scripts/audit-sp1-driver-imports.py --reference "$reference/4/Windows/System32/drivers" \
        --candidate "$output/stage/system/Windows/System32" --output "$output/reports/sp1-driver-imports.json" \
        --native-pe-manifest "$output/reports/native-pe.json" --require-baseline
    python scripts/capture-sp1-runtime-leaves.py --windows "$reference/4/Windows" \
        --output "$reference/rpc-uuid.tsv" --fourcc-output "$reference/winmm-fourcc.tsv" \
        --binding-output "$reference/rpc-bindings.tsv" --version-output "$reference/winmm-version.tsv" \
        --protocol-output "$reference/rpc-protocols.tsv" \
        --binding-parse-output "$reference/rpc-parse.tsv" --timer-output "$reference/winmm-timers.tsv" \
        --ntdll-version-output "$reference/ntdll-version.tsv"
    python scripts/diff-win7-api.py --reference "$reference/4/Windows/System32" \
        --candidate "$output/stage/system/Windows/System32" \
        --contracts scripts/win7-api-contracts.json --output "$output/reports/win7-api.json" --behavior
    cargo test --locked -p nt61-loader
    cargo test --locked -p nt61-loader --lib
    cargo test --locked -p nt61-boot-types boot_image::tests::static_tls
    cargo test --locked -p ntoskrnl --test virtual_memory --test user_mapping_range \
        --test user_page_protection --test native_user_protection \
        --test native_access_fault --test native_tlb_revocation --test native_process --test native_sync \
        --test native_strings --test private_driver_lifecycle
    cargo test --locked -p nt61-driver-package
    rustc --edition=2021 --test scripts/tests/system_volume_flush.rs -o "$output/system-volume-flush"
    "$output/system-volume-flush"
    NT61_SP1_RUNTIME_WINDOWS="$reference/4/Windows" \
        NT61_STAGED_RUNTIME_WINDOWS="$output/stage/system/Windows" \
        cargo test --locked -p nt61-tools --test native_pe_exports --test win32_dll_tests
    cargo test --locked -p nt61-tools --bin build-tool native_staging
    cargo test --locked -p nt61-tools --bin build-tool subsystem_images_have_
    python scripts/tests/test_native_pe_archive.py
    python -m unittest discover -s scripts/tests -p 'test_native_ci_matrix.py'
    python scripts/tests/test_native_ci_reports.py
    python scripts/tests/test_native_fixture.py
    python scripts/tests/test_smp_boot.py
    NT61_TEST_RUNTIME_SYSTEM="$output/stage/system" NT61_TEST_SP1_RPC_QUERIES="$reference/rpc-uuid.tsv" \
        NT61_TEST_SP1_WINMM_FOURCC="$reference/winmm-fourcc.tsv" \
        NT61_TEST_SP1_RPC_BINDINGS="$reference/rpc-bindings.tsv" \
        NT61_TEST_SP1_RPC_PARSE="$reference/rpc-parse.tsv" \
        NT61_TEST_SP1_RPC_PROTOCOLS="$reference/rpc-protocols.tsv" \
        NT61_TEST_SP1_WINMM_TIMERS="$reference/winmm-timers.tsv" \
        NT61_TEST_SP1_WINMM_VERSION="$reference/winmm-version.tsv" \
        NT61_TEST_SP1_NTDLL_VERSION="$reference/ntdll-version.tsv" \
        python scripts/tests/test_btl_lifecycle.py
fi

make prepare-firmware ARCH="$arch" IMAGES_DIR="$output/stage/images"
run_guest_check native-thread python scripts/test-native-sync.py --fixture native-thread --arch "$arch" \
    --staging-root "$output/stage" --output "$output/reports/native-thread" \
    --cpus 4 --memory-mb 4096 --timeout 240
if [[ $arch == x86_64 ]]; then
    run_guest_check native-vm python scripts/test-native-sync.py --fixture native-services --vm-only --arch "$arch" \
        --staging-root "$output/stage" --output "$output/reports/native-vm" \
        --cpus 4 --memory-mb 4096 --timeout 240
    run_guest_check win7-tls python scripts/win7_tls.py --reference "$reference/4/Windows/System32" \
        --guest "$output/reports/native-thread" --output "$output/reports/win7-tls.json"
    disk_digest=$(sha256sum "$output/stage/images/disk.img")
    run_guest_check original-notepad python scripts/test-original-notepad.py \
        --x64 "$reference/4/Windows/System32/notepad.exe" --x86 "$reference/4/Windows/SysWOW64/notepad.exe" \
        --x64-mui "$reference/4/Windows/System32/zh-CN/notepad.exe.mui" \
        --x86-mui "$reference/4/Windows/SysWOW64/zh-CN/notepad.exe.mui" \
        --images-dir "$output/stage/images" --expected-image-sha256 "${disk_digest%% *}" \
        --output "$output/reports/original-notepad" --timeout 360 --check-persistence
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
validate_reports
