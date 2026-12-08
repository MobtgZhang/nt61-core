#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

architecture=${1:-all}
if (( $# )); then shift; fi

check_architecture() {
    local arch=$1 kernel_target firmware_target
    shift
    local -a kernel_options=() firmware_options=()
    local kernel_features=binary_panic,alloc,crypto_libs,desktop,log_level_warn
    case "$arch" in
        x86_64)
            kernel_target=x86_64-unknown-none
            firmware_target=x86_64-unknown-uefi ;;
        aarch64)
            kernel_target=aarch64-unknown-none
            firmware_target=aarch64-unknown-uefi ;;
        riscv64)
            kernel_target=riscv64gc-unknown-none-elf
            firmware_target=$kernel_target ;;
        loongarch64)
            kernel_target=loongarch64-unknown-none
            firmware_target=$kernel_target ;;
        mips64el)
            kernel_target=crates/arch/src/arch/mips64el/mips64el-unknown-none.json
            firmware_target=mips64el-unknown-linux-gnuabi64
            firmware_options=(-Zbuild-std=core,alloc -Zbuild-std-features=compiler-builtins-mem)
            kernel_options=(-Zjson-target-spec "${firmware_options[@]}")
            kernel_features=binary_panic,alloc,desktop,btl,log_level_debug ;;
        *) printf 'Unsupported architecture: %s\n' "$arch" >&2; return 2 ;;
    esac

    printf '\n=== %s kernel and desktop (%s) ===\n' "$arch" "$kernel_target"
    cargo check --locked "$@" --target "$kernel_target" "${kernel_options[@]}" \
        -p nt61-init --no-default-features --features "$kernel_features" --bins
    local -a desktop_bins=(--bin explorer --bin logonui --bin application-host)
    if [[ $arch != mips64el ]]; then desktop_bins+=(--bin notepad); fi
    cargo check --locked "$@" --target "$kernel_target" "${kernel_options[@]}" \
        -p nt61-desktop "${desktop_bins[@]}"

    printf '\n=== %s Boot Manager and Winload (%s) ===\n' "$arch" "$firmware_target"
    local package
    for package in boot winload; do
        (
            cd "crates/$package"
            if [[ $arch == mips64el ]]; then
                if [[ -v CARGO_ENCODED_RUSTFLAGS ]]; then
                    export CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS:+$CARGO_ENCODED_RUSTFLAGS$'\x1f'}-Ctarget-feature=+soft-float"
                else
                    export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-Ctarget-feature=+soft-float"
                fi
            fi
            cargo check --locked "$@" --target "$firmware_target" "${firmware_options[@]}" \
                -p "nt61-$package" --bin "nt61-$package" --features "$arch,log_level_warn"
        )
    done
}

if [[ $architecture == all ]]; then
    for architecture in x86_64 aarch64 riscv64 loongarch64 mips64el; do
        check_architecture "$architecture" "$@"
    done
else
    check_architecture "$architecture" "$@"
fi
