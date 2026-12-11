#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
action=${1:-test}
kernel=""
usage() {
    printf 'Usage: %s [test | menu-test | build [ELF] | run [ELF] | run-system]\n' "$0" >&2
    exit 2
}
if (( $# == 2 )) && [[ "$action" == build || "$action" == run ]]; then
    kernel=$(realpath -e -- "$2")
elif (( $# > 1 )); then
    usage
fi
[[ -z "$kernel" || -f "$kernel" ]] || { printf 'Kernel ELF is not a regular file: %s\n' "$kernel" >&2; exit 2; }
cd "$root"
platform="$root/crates/arch/src/arch/mips64el/boot"
build=$(realpath -m -- "${MIPS64EL_BUILD_DIR:-$root/build/mips64el/uefi}")
cargo_dir=$(realpath -m -- "${MIPS64EL_CARGO_DIR:-${CARGO_TARGET_DIR:-$root/target}/nt61-mips64el}")
images="$build/images"
disk="$images/disk.img"
esp_dir="$build/esp"
system_dir="$build/system"
target=mips64el-unknown-linux-gnuabi64
linker=${MIPS64EL_LD:-mips64el-linux-gnuabi64-ld}
qemu=${MIPS64EL_QEMU:-qemu-system-mips64el}
serial_log="$images/serial_mips64el_${MIPS64EL_FORMAT:-fat32}.log"
firmware_ref=10b1d147c08812843b2053fa214a7b73b44a8c3a
firmware_sha=cda2abb0ea3a2467e27a31c95bbfc2fcbd684a49d843e69769b131b4d1bc4500
firmware="$cargo_dir/firmware/$firmware_ref/bios_loongson3.bin"
system_first_lba=133120
system_sectors=131072
system_guid=8b1c6a9e-4f2d-11ef-be7c-806e6f6e6963

build_binary() {
    local kind=$1 package=$2 binary=$3
    shift 3
    CARGO_TARGET_DIR="$cargo_dir/$kind" CARGO_ENCODED_RUSTFLAGS="-Ctarget-feature=+soft-float" \
        CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_OPT_LEVEL=s \
        cargo +nightly rustc -p "$package" --features mips64el \
        --release --target "$target" --bin "$binary" \
        -Zbuild-std=core,alloc -Zbuild-std-features=compiler-builtins-mem -- \
        -C "linker=$linker" -C linker-flavor=ld \
        -C link-arg=-static -C link-arg=-no-pie -C link-arg=--build-id=none \
        -C link-arg=-zmax-page-size=4096 "$@"
}

build_disk() (
    mkdir -p -- "$build"
    local temp esp system system_stage
    temp=$(mktemp -d "$build/.pack.XXXXXX")
    trap 'rm -rf -- "$temp"' EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    esp="$temp/esp.fat"
    system="$temp/system.fat"
    system_stage="$temp/system"
    local esp_stage="$temp/esp"
    mkdir -p -- "$esp_stage/EFI/BOOT" "$esp_stage/EFI/Microsoft/Boot" "$system_stage"
    if [[ -z "$kernel" ]]; then
        build_binary probe nt61-boot boot-probe-mips64el -C relocation-model=static -C "link-arg=-T$platform/probe.ld"
        kernel="$cargo_dir/probe/$target/release/boot-probe-mips64el"
    fi
    build_binary efi nt61-boot nt61-boot -C relocation-model=pic -C "link-arg=-T$platform/efi.ld" \
        -C link-arg=--emit-relocs
    build_binary efi nt61-winload nt61-winload -C relocation-model=pic -C "link-arg=-T$platform/efi.ld" \
        -C link-arg=--emit-relocs
    cargo +nightly run -q -p nt61-tools --bin mips64el-kernel-pe -- "$kernel" "$temp/ntoskrnl.exe"
    python3 "$root/scripts/pack-mips64el-efi.py" \
        "$cargo_dir/efi/$target/release/nt61-boot" "$esp_stage/EFI/BOOT/BOOTMIPS.EFI"
    python3 "$root/scripts/pack-mips64el-efi.py" \
        "$cargo_dir/efi/$target/release/nt61-winload" "$temp/winload.efi"

    cargo +nightly run -q -p nt61-tools --features with-nt61 --bin hive-gen -- \
        --bcd-partition "$esp_stage/EFI/Microsoft/Boot/BCD" "$system_guid" 2 "$system_first_lba" "$system_sectors"
    cp -- "$esp_stage/EFI/BOOT/BOOTMIPS.EFI" "$esp_stage/EFI/Microsoft/Boot/bootmgfw.efi"
    truncate -s 64M -- "$esp"
    mkfs.vfat -F 32 "$esp"
    mcopy -s -i "$esp" "$esp_stage/EFI" ::/
    mkdir -p -- "$system_stage/Windows/System32"
    cp -- "$temp/winload.efi" "$temp/ntoskrnl.exe" "$system_stage/Windows/System32/"
    truncate -s "$((system_sectors * 512))" -- "$system"
    mkfs.vfat -F 32 -S 512 -n NT61 "$system"
    mcopy -s -i "$system" "$system_stage"/* ::/
    local staged_disk="$temp/disk.img"
    truncate -s "$(((system_first_lba + system_sectors + 2048) * 512))" -- "$staged_disk"
    sgdisk -n 1:2048:+64M -t 1:ef00 \
        -n "2:$system_first_lba:$((system_first_lba + system_sectors - 1))" \
        -t 2:0700 -u "2:$system_guid" "$staged_disk"
    dd if="$esp" of="$staged_disk" bs=1M seek=1 conv=sparse,notrunc status=none
    dd if="$system" of="$staged_disk" bs=512 seek="$system_first_lba" conv=sparse,notrunc status=none
    mkdir -p -- "$images"
    rm -rf -- "$esp_dir" "$system_dir"
    mv -- "$esp_stage" "$esp_dir"
    mv -- "$system_stage" "$system_dir"
    mv -- "$staged_disk" "$disk"
    printf 'EFI disk: %s\n' "$disk"
)

prepare_firmware() (
    if [[ ! -f "$firmware" ]]; then
        local download
        mkdir -p -- "${firmware%/*}"
        download=$(mktemp "$firmware.XXXXXX")
        trap 'rm -f -- "$download"' EXIT
        trap 'exit 129' HUP
        trap 'exit 130' INT
        trap 'exit 143' TERM
        curl --fail --silent --show-error --location \
            "https://raw.githubusercontent.com/loongson-community/firmware-nonfree/$firmware_ref/uefi/loongson3-virt/bios_loongson3.bin" \
            --output "$download"
        printf '%s  %s\n' "$firmware_sha" "$download" | sha256sum --check --status
        mv -- "$download" "$firmware"
    fi
    printf '%s  %s\n' "$firmware_sha" "$firmware" | sha256sum --check
)

prepare_run() {
    local memory=${MIPS64EL_MEMORY_GIB:-8}
    local cpus=1
    if [[ "$action" == run-system ]]; then
        cpus=4
    fi
    if [[ ! "$memory" =~ ^[1-9][0-9]{0,2}$ ]] || (( memory < 2 || memory > 192 )); then
        printf 'MIPS64EL_MEMORY_GIB must be an integer from 2 to 192.\n' >&2
        return 2
    fi
    prepare_firmware
    qemu_args=(
        -machine loongson3-virt -accel tcg,thread=multi -cpu Loongson-3A4000 -m "${memory}G" -smp "$cpus"
        -bios "$firmware" -monitor none -no-reboot -nic none -snapshot -vga none
        -device bochs-display,addr=0x8 -device virtio-keyboard-pci,disable-legacy=on,addr=0x9
        -drive "if=none,format=raw,file=$disk,id=hd0"
        -device virtio-blk-pci,disable-modern=on,drive=hd0,bootindex=1
    )
    if [[ "$action" == run-system ]]; then
        local audio=${QEMU_AUDIO_BACKEND:-sdl}
        qemu_args+=(
            -device virtio-tablet-pci,disable-legacy=on,addr=0xa
            -audiodev "$audio,id=audio0${QEMU_AUDIO_OPTIONS:-}"
            -device intel-hda,addr=0xb -device hda-output,audiodev=audio0
        )
        if [[ -n ${MIPS64EL_RTC_BASE:-} ]]; then
            qemu_args+=(-rtc "base=$MIPS64EL_RTC_BASE,clock=vm")
        fi
    fi
}

case "$action" in
    build) build_disk ;;
    run|run-system)
        if [[ "$action" == run ]]; then
            build_disk
        elif [[ ! -f "$disk" ]]; then
            printf 'Build the system image first: %s\n' "$disk" >&2
            exit 2
        fi
        prepare_run
        if [[ -n ${MIPS64EL_QMP_SOCKET:-} ]]; then
            qemu_args+=(-qmp "unix:$MIPS64EL_QMP_SOCKET,server=on,wait=off")
        fi
        qemu_args+=(-display "${MIPS64EL_DISPLAY:-default}"
            -chardev "stdio,id=nt61serial,logfile=$serial_log,logappend=off" -serial chardev:nt61serial)
        if [[ -n ${MIPS64EL_COMMAND_REPORT:-} ]]; then
            python3 -c 'import json, sys; print(json.dumps(sys.argv[1:], indent=2))' \
                "$qemu" "${qemu_args[@]}" > "$MIPS64EL_COMMAND_REPORT"
        fi
        exec "$qemu" "${qemu_args[@]}"
        ;;
    test)
        build_disk
        prepare_run
        result=0
        timeout "${MIPS64EL_TIMEOUT:-45s}" "$qemu" "${qemu_args[@]}" -display none -serial stdio >"$serial_log" 2>&1 || result=$?
        cat "$serial_log"
        if [[ "$result" != 0 && "$result" != 124 ]]; then
            exit "$result"
        fi
        for marker in 'BCD \EFI\Microsoft\Boot\BCD: 4 entries, timeout=5s' \
            'MIPS64EL graphical menu: 1024x768' '[BOOT-MENU] ready' \
            'BCD selected: Windows 7 -> \Windows\System32\winload.efi' \
            'NT6.1 MIPS64EL winload' '[WINLOAD] Loaded \Windows\System32\ntoskrnl.exe (MIPS64EL PE32+)' \
            'NT61 MIPS64EL HANDOFF OK (probe, not NT kernel)'; do
            rg -qF -- "$marker" "$serial_log"
        done
        ;;
    menu-test)
        build_disk
        prepare_run
        cargo +nightly build --release --target-dir "$root/target" -p nt61-boot \
            --target x86_64-unknown-uefi --features x86_64 --bin nt61-boot
        python3 "$root/scripts/test-mips64el-boot-menu.py" "$disk" \
            "$root/target/x86_64-unknown-uefi/release/nt61-boot.efi" \
            "${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}" \
            "${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}" "$qemu" "${qemu_args[@]}"
        ;;
    *) usage ;;
esac
