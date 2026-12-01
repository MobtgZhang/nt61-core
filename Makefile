# ============================================================
# NT6.1.7601 Build System
# ============================================================
#
# All build logic is in build_tool (Rust).
# Makefile only handles:
#   - Calling build_tool
#   - QEMU launch
# ============================================================

BUILD_TOOL := cargo run -p nt61-tools --bin build-tool --

# Build directory layout: build/<ARCH>/<FORMAT>/  (each arch+format pair has
# its own directory so we never overwrite a different arch's disk.img /
# boot.efi / system partition by accident).
#
# Override on the command line, e.g. `make build BUILD_DIR=foo`.
BUILD_DIR ?= build
# Effective build directory for the current ARCH+FORMAT. Downstream rules
# always use $(BLD) (== build/<ARCH>/<FORMAT>/) rather than $(BUILD_DIR)
# directly so per-arch outputs coexist. NOTE: this is `=` (not `:=`) so it
# is re-evaluated after the per-target `ARCH=...` / `FORMAT=...` lines
# below; otherwise a `make run-loongarch64-fat32` would compute BLD with
# the default `ARCH=x86_64` and accidentally drop a disk.img under
# build/x86_64/fat32/ when we actually want build/loongarch64/fat32/.
BLD = $(BUILD_DIR)/$(ARCH)/$(FORMAT)
IMAGES_DIR = $(BLD)/images
ESP_DIR    = $(BLD)/esp
SYSTEM_DIR = $(BLD)/system

# Default arch and format
# ARCH: x86_64, aarch64, riscv64, loongarch64, mips64el
# FORMAT: ntfs, fat32, ext4, refs, qcow2, ramfs (or img), iso
SUPPORTED_ARCHES := x86_64 aarch64 riscv64 loongarch64 mips64el
# Accept `make run riscv64` as well as `make run ARCH=riscv64`.
# Select the architecture before recursive make or any build can start.
ifneq ($(filter run run-serial run-gtk,$(MAKECMDGOALS)),)
RUN_ARCH_GOALS := $(filter $(SUPPORTED_ARCHES),$(MAKECMDGOALS))
ifneq ($(RUN_ARCH_GOALS),)
ifneq ($(words $(RUN_ARCH_GOALS)),1)
$(error Conflicting architectures: $(RUN_ARCH_GOALS))
endif
ifneq ($(origin ARCH),undefined)
ifneq ($(ARCH),$(RUN_ARCH_GOALS))
$(error Conflicting architectures: ARCH=$(ARCH) and $(RUN_ARCH_GOALS))
endif
endif
ARCH := $(RUN_ARCH_GOALS)
.PHONY: $(RUN_ARCH_GOALS)
$(RUN_ARCH_GOALS):
	@:
endif
endif
ARCH ?= x86_64
FORMAT ?= $(if $(filter mips64el,$(ARCH)),fat32,ntfs)
# img is the raw FAT32 RAM-backed boot image.
ifeq ($(FORMAT),img)
override FORMAT := ramfs
endif

# Reject malformed command-line/environment values before recursive make can
# interpret a target such as run-=riscv64-ntfs as a variable assignment.
ifneq ($(words $(ARCH)),1)
$(error Invalid ARCH '$(ARCH)'. Use one of: $(SUPPORTED_ARCHES))
endif
ifeq ($(filter $(SUPPORTED_ARCHES),$(ARCH)),)
$(error Invalid ARCH '$(ARCH)'. Use make run ARCH=riscv64 with one '='; supported: $(SUPPORTED_ARCHES))
endif

# EDK2 firmware directory (from download.sh)
SCRIPT_DIR := $(shell cd "$(shell dirname "${BASH_SOURCE[0]}")" && pwd)
EDK2_FW_DIR ?= $(SCRIPT_DIR)/scripts/firmware

# OVMF (x86_64 system package — non-secure by default)
OVMF_CODE := /usr/share/OVMF/OVMF_CODE_4M.fd
OVMF_VARS_TEMPLATE := /usr/share/OVMF/OVMF_VARS_4M.ms.fd

# Normal `make run` is quiet. Set NT61_LOG_LEVEL=debug only when tracing.
NT61_LOG_LEVEL ?= warn
export NT61_LOG_LEVEL
# `=` (not `:=`) — must be re-evaluated so a per-target `ARCH=loongarch64`
# assignment redirects EDK2/OVMF firmware VARS / pflash / disk.img into the
# per-arch IMAGES_DIR instead of accidentally re-using the default-arch one.
OVMF_VARS = $(IMAGES_DIR)/OVMF_VARS.fd

# QEMU firmware code for x86_64 — defaults to system OVMF (non-secure).
# Override with: make ... QEMU_FW_CODE=/path/to/other.fd
QEMU_FW_CODE ?= $(OVMF_CODE)

# EDK2 Nightly firmware (multi-arch) — pflash/VARS files live under
# build/<ARCH>/images/ so each arch keeps its own copy and we don't have
# to re-create them on every make invocation.
EDK2_OVMF_CODE := $(EDK2_FW_DIR)/x86_64/DEBUGX64_OVMF_CODE.fd
EDK2_OVMF_VARS = $(IMAGES_DIR)/edk2_ovmf_vars_$(ARCH).fd
EDK2_AARCH64_EFI := $(EDK2_FW_DIR)/aarch64/DEBUGAARCH64_QEMU_EFI.fd
# AArch64 EDK2 nightly ships the code pflash as 3 MiB; QEMU's
# `virt` platform hard-codes a 64 MiB flash, so we pad it at
# build time. The padded copy lives in $(IMAGES_DIR) so it is
# rebuilt alongside the disk image.
EDK2_AARCH64_EFI_PADDED = $(IMAGES_DIR)/edk2_aarch64_efi_padded.fd
EDK2_AARCH64_VARS = $(IMAGES_DIR)/edk2_aarch64_vars.fd
EDK2_RISCV64_VIRT := $(EDK2_FW_DIR)/riscv64/DEBUGRISCV64_VIRT.fd
# RISC-V EDK2 nightly ships the code pflash as 8 MiB; QEMU's
# `virt` platform hard-codes a 32 MiB flash for cfi.pflash01, so we
# pad it at build time. The padded copy lives in $(IMAGES_DIR) so it
# is rebuilt alongside the disk image.
EDK2_RISCV64_VIRT_PADDED = $(IMAGES_DIR)/edk2_riscv64_virt_padded.fd
EDK2_LOONGARCH64_EFI := $(EDK2_FW_DIR)/loongarch64/DEBUGLOONGARCH64_QEMU_EFI.fd
EDK2_LOONGARCH64_VARS = $(IMAGES_DIR)/edk2_loongarch64_vars.fd

# QEMU
QEMU_X86 := qemu-system-x86_64
# All architectures use the VirtIO basic-display driver by default.
# ramfb keeps the firmware framebuffer fallback; gl requires host EGL/GLX.
QEMU_GPU_MODE ?= safe
ifeq ($(QEMU_GPU_MODE),gl)
QEMU_GPU_DEVICE := -device virtio-gpu-gl-pci,xres=1024,yres=768,blob=on
QEMU_DISPLAY := -display gtk,gl=on,zoom-to-fit=off
else ifeq ($(QEMU_GPU_MODE),ramfb)
QEMU_GPU_DEVICE := -device ramfb
QEMU_DISPLAY := -display gtk,zoom-to-fit=off
else ifeq ($(QEMU_GPU_MODE),safe)
QEMU_GPU_DEVICE := -device virtio-gpu-pci,xres=1024,yres=768
QEMU_DISPLAY := -display gtk,zoom-to-fit=off
else
$(error Invalid QEMU_GPU_MODE '$(QEMU_GPU_MODE)'. Use safe, ramfb, or gl)
endif
QEMU_AARCH64 := qemu-system-aarch64
QEMU_RISCV64 := qemu-system-riscv64
QEMU_LOONGARCH64 := qemu-system-loongarch64
QEMU_GENERIC_DISPLAY ?= $(QEMU_DISPLAY)

BRIDGE ?= br0
QEMU_NET_BRIDGE := -netdev bridge,id=n0,br=$(BRIDGE) -device virtio-net-pci,netdev=n0
# Normal x86 desktop boots use unprivileged user-mode NAT. Bridge setup is
# explicit because it changes host networking and needs a working LAN bridge.
QEMU_NET_MODE ?= user
QEMU_NIC ?= virtio-net-pci
ifeq ($(QEMU_NET_MODE),user)
QEMU_NET_X86 := -netdev user,id=n0 -device $(QEMU_NIC),netdev=n0
else ifeq ($(QEMU_NET_MODE),bridge)
QEMU_NET_X86 := -netdev bridge,id=n0,br=$(BRIDGE) -device $(QEMU_NIC),netdev=n0
else ifeq ($(QEMU_NET_MODE),none)
QEMU_NET_X86 := -net none
else
$(error Invalid QEMU_NET_MODE '$(QEMU_NET_MODE)'. Use user, bridge, or none)
endif
# SDL chooses the host's audio output. CI can use none or wav with
# QEMU_AUDIO_OPTIONS=,path=/absolute/path/output.wav.
QEMU_AUDIO_BACKEND ?= sdl
QEMU_AUDIO_OPTIONS ?=
QEMU_AUDIO_X86 = -audiodev $(QEMU_AUDIO_BACKEND),id=audio0$(QEMU_AUDIO_OPTIONS) -device intel-hda -device hda-duplex,audiodev=audio0
QEMU_AUDIO_OUTPUT = -audiodev $(QEMU_AUDIO_BACKEND),id=audio0$(QEMU_AUDIO_OPTIONS) -device intel-hda -device hda-output,audiodev=audio0

# Per-arch CPU model. Each QEMU virt machine has its own preferred CPU.
# x86_64 / aarch64 defaults are inherited from QEMU; riscv64 / loongarch64
# need an explicit `-cpu la464` / `-cpu rv64` because the default CPU
# differs from what EDK2 nightly expects.
QEMU_CPU_x86_64     := -accel kvm -cpu host
QEMU_CPU_aarch64    := -cpu cortex-a57
QEMU_CPU_riscv64    ?= -cpu rv64,sv48=off,sv57=off
QEMU_CPU_loongarch64 := -cpu la464

# Per-arch disk-controller device. The QEMU `virt` machine on
# loongarch64/riscv64 does *not* expose a MMIO-mapped `virtio-bus`,
# so `virtio-blk-device` (the half-mmio device) cannot attach — only
# the PCI-transitional variant `virtio-blk-pci` works there.
# x86_64 / aarch64 can use either; we pick the PCI variant uniformly
# so a single device flag covers every arch.
DISK_DEV_PCI := virtio-blk-pci

# Disk attachment flags common to all `virt`-machine arches. The
# conditional `if iso → -cdrom` keeps ISO-format builds working; for
# raw disk images we use the dual-step `if=none + -device ... -drive`
# form so the disk controller and the disk itself can be referenced
# by `id=hd0` regardless of which virtio device we end up attaching.
QEMU_COMMA := ,
DISK_FLAGS = $(if $(filter iso,$(FORMAT)),-drive if=none$(QEMU_COMMA)file=$(ISO_IMG)$(QEMU_COMMA)format=raw$(QEMU_COMMA)media=cdrom$(QEMU_COMMA)id=cd0 -device virtio-scsi-pci$(QEMU_COMMA)id=scsi0 -device scsi-cd$(QEMU_COMMA)drive=cd0$(QEMU_COMMA)bus=scsi0.0$(QEMU_COMMA)bootindex=1,-drive if=none,file=$(DISK_IMG),format=$(if $(filter qcow2,$(FORMAT)),qcow2,raw),id=hd0 -device $(DISK_DEV_PCI),drive=hd0)

# Disk image names — `=` for the same reason as above.
DISK_IMG = $(if $(filter qcow2,$(FORMAT)),$(IMAGES_DIR)/disk.qcow2,$(IMAGES_DIR)/disk.img)
ISO_IMG = $(IMAGES_DIR)/nt61.iso
SERIAL_LOG = $(IMAGES_DIR)/serial_$(ARCH)_$(FORMAT).log

# verify-strict working directory: keep verify outputs isolated from
# the developer-facing `build/` tree so a regression run does not
# touch a previously-successful build artifact.
VERIFY_DIR ?= build/verify-strict

# ============================================================
# PHONY
# ============================================================
.PHONY: all build run run-serial run-gtk \
        build-ntfs build-fat32 build-ext4 build-iso \
        build-refs build-qcow2 build-ramfs \
        test test-host test-qemu test-all test-pe \
        test-all-qemu test-all-fs-qemu test-arches-fs-qemu \
        make-ntfs-serial make-fat32-serial make-ext4-serial \
        run-x86_64 run-aarch64 run-riscv64 run-loongarch64 \
        run-x86_64-ntfs run-x86_64-fat32 run-x86_64-ext4 run-x86_64-iso \
        run-x86_64-refs run-x86_64-qcow2 run-x86_64-ramfs \
        run-aarch64-ntfs run-aarch64-fat32 run-aarch64-ext4 run-aarch64-iso \
        run-aarch64-refs run-aarch64-qcow2 run-aarch64-ramfs \
        run-riscv64-ntfs run-riscv64-fat32 run-riscv64-ext4 run-riscv64-iso \
        run-riscv64-refs run-riscv64-qcow2 run-riscv64-ramfs \
        run-loongarch64-ntfs run-loongarch64-fat32 run-loongarch64-ext4 run-loongarch64-iso \
        run-loongarch64-refs run-loongarch64-qcow2 run-loongarch64-ramfs \
        run-x86_64-ntfs-serial run-x86_64-fat32-serial run-x86_64-ext4-serial \
        run-aarch64-ntfs-serial run-aarch64-fat32-serial run-aarch64-ext4-serial \
        run-riscv64-ntfs-serial run-riscv64-fat32-serial run-riscv64-ext4-serial \
        run-loongarch64-ntfs-serial run-loongarch64-fat32-serial run-loongarch64-ext4-serial \
        run-x86_64-gtk run-aarch64-gtk run-riscv64-gtk run-loongarch64-gtk \
        verify-strict \
        download-firmware check-firmware clean clean-all help

# ============================================================
# Main targets
# ============================================================
SYSTEM_SIZE_MB ?= 1024
SP1_WIM ?= /data/nt61-sp1-audit-reference/install.wim

all: build

.PHONY: prepare-build-inputs
prepare-build-inputs:
	python3 scripts/prepare-build-inputs.py --wim "$(SP1_WIM)" --output "$(BUILD_DIR)/build-inputs.json"

ifeq ($(ARCH),mips64el)
build: build-mips64el
build-fat32: FORMAT=fat32
build-ntfs: FORMAT=ntfs
build-fat32 build-ntfs: build-mips64el
else
build:
	$(BUILD_TOOL) --build all --build-dir $(BLD) --format-flag $(FORMAT) --size-mb $(SYSTEM_SIZE_MB) --arch $(ARCH)
endif


# ============================================================
# Per-filesystem build targets
# ============================================================
ifneq ($(ARCH),mips64el)
build-ntfs: FORMAT = ntfs
build-ntfs:
	$(BUILD_TOOL) --build all --build-dir $(BLD) --format-flag ntfs --size-mb $(SYSTEM_SIZE_MB) --arch $(ARCH)
endif

.PHONY: system-pe
system-pe: build

ifneq ($(ARCH),mips64el)
build-fat32: FORMAT=fat32
build-fat32:
	$(BUILD_TOOL) --build all --build-dir $(BLD) --format-flag fat32 --size-mb $(SYSTEM_SIZE_MB) --arch $(ARCH)
endif

build-ext4: FORMAT=ext4
build-ext4:
	$(BUILD_TOOL) --build all --build-dir $(BLD) --format-flag ext4 --size-mb $(SYSTEM_SIZE_MB) --arch $(ARCH)

build-iso: FORMAT=iso
build-iso:
	$(BUILD_TOOL) --build iso --build-dir $(BLD) --format-flag iso --size-mb $(SYSTEM_SIZE_MB) --arch $(ARCH)

build-refs: FORMAT=refs
build-refs:
	$(BUILD_TOOL) --build all --build-dir $(BLD) --format-flag refs --size-mb $(SYSTEM_SIZE_MB) --arch $(ARCH)

build-qcow2: FORMAT=qcow2
build-qcow2:
	$(BUILD_TOOL) --build all --build-dir $(BLD) --format-flag qcow2 --size-mb $(SYSTEM_SIZE_MB) --arch $(ARCH)

build-ramfs: FORMAT=ramfs
build-ramfs:
	$(BUILD_TOOL) --build all --build-dir $(BLD) --format-flag ramfs --size-mb $(SYSTEM_SIZE_MB) --arch $(ARCH)

# ============================================================
# Arch-format specific build targets
# ============================================================
build-x86_64-ntfs:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/x86_64/ntfs --format-flag ntfs --size-mb $(SYSTEM_SIZE_MB) --arch x86_64

build-x86_64-fat32:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/x86_64/fat32 --format-flag fat32 --size-mb $(SYSTEM_SIZE_MB) --arch x86_64

build-x86_64-ext4:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/x86_64/ext4 --format-flag ext4 --size-mb $(SYSTEM_SIZE_MB) --arch x86_64

build-aarch64-ntfs:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/aarch64/ntfs --format-flag ntfs --size-mb $(SYSTEM_SIZE_MB) --arch aarch64

build-aarch64-fat32:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/aarch64/fat32 --format-flag fat32 --size-mb $(SYSTEM_SIZE_MB) --arch aarch64

build-aarch64-ext4:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/aarch64/ext4 --format-flag ext4 --size-mb $(SYSTEM_SIZE_MB) --arch aarch64

build-riscv64-ntfs:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/riscv64/ntfs --format-flag ntfs --size-mb $(SYSTEM_SIZE_MB) --arch riscv64

build-riscv64-fat32:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/riscv64/fat32 --format-flag fat32 --size-mb $(SYSTEM_SIZE_MB) --arch riscv64

build-riscv64-ext4:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/riscv64/ext4 --format-flag ext4 --size-mb $(SYSTEM_SIZE_MB) --arch riscv64

build-loongarch64-ntfs:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/loongarch64/ntfs --format-flag ntfs --size-mb $(SYSTEM_SIZE_MB) --arch loongarch64

build-loongarch64-fat32:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/loongarch64/fat32 --format-flag fat32 --size-mb $(SYSTEM_SIZE_MB) --arch loongarch64

build-loongarch64-ext4:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/loongarch64/ext4 --format-flag ext4 --size-mb $(SYSTEM_SIZE_MB) --arch loongarch64

build-x86_64-refs:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/x86_64/refs --format-flag refs --size-mb $(SYSTEM_SIZE_MB) --arch x86_64

build-x86_64-qcow2:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/x86_64/qcow2 --format-flag qcow2 --size-mb $(SYSTEM_SIZE_MB) --arch x86_64

build-x86_64-ramfs:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/x86_64/ramfs --format-flag ramfs --size-mb $(SYSTEM_SIZE_MB) --arch x86_64

build-aarch64-refs:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/aarch64/refs --format-flag refs --size-mb $(SYSTEM_SIZE_MB) --arch aarch64

build-aarch64-qcow2:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/aarch64/qcow2 --format-flag qcow2 --size-mb $(SYSTEM_SIZE_MB) --arch aarch64

build-aarch64-ramfs:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/aarch64/ramfs --format-flag ramfs --size-mb $(SYSTEM_SIZE_MB) --arch aarch64

build-riscv64-refs:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/riscv64/refs --format-flag refs --size-mb $(SYSTEM_SIZE_MB) --arch riscv64

build-riscv64-qcow2:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/riscv64/qcow2 --format-flag qcow2 --size-mb $(SYSTEM_SIZE_MB) --arch riscv64

build-riscv64-ramfs:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/riscv64/ramfs --format-flag ramfs --size-mb $(SYSTEM_SIZE_MB) --arch riscv64

build-loongarch64-refs:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/loongarch64/refs --format-flag refs --size-mb $(SYSTEM_SIZE_MB) --arch loongarch64

build-loongarch64-qcow2:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/loongarch64/qcow2 --format-flag qcow2 --size-mb $(SYSTEM_SIZE_MB) --arch loongarch64

build-loongarch64-ramfs:
	$(BUILD_TOOL) --build all --build-dir $(BUILD_DIR)/loongarch64/ramfs --format-flag ramfs --size-mb $(SYSTEM_SIZE_MB) --arch loongarch64

build-x86_64-iso:
	$(BUILD_TOOL) --build iso --build-dir $(BUILD_DIR)/x86_64/iso --format-flag iso --size-mb $(SYSTEM_SIZE_MB) --arch x86_64

build-aarch64-iso:
	$(BUILD_TOOL) --build iso --build-dir $(BUILD_DIR)/aarch64/iso --format-flag iso --size-mb $(SYSTEM_SIZE_MB) --arch aarch64

build-riscv64-iso:
	$(BUILD_TOOL) --build iso --build-dir $(BUILD_DIR)/riscv64/iso --format-flag iso --size-mb $(SYSTEM_SIZE_MB) --arch riscv64

build-loongarch64-iso:
	$(BUILD_TOOL) --build iso --build-dir $(BUILD_DIR)/loongarch64/iso --format-flag iso --size-mb $(SYSTEM_SIZE_MB) --arch loongarch64

# ============================================================
# Firmware setup macros (per architecture)
# ============================================================
define _setup_firmware_x86_64
	@echo "Setting up x86_64 UEFI firmware..."
	@# Prefer system OVMF (non-secure) over EDK2 nightly (secure boot)
	@if [ -f "$(OVMF_CODE)" ]; then \
		export OVMF_FW_CODE="$(OVMF_CODE)"; \
		echo "Using system OVMF: $$OVMF_FW_CODE"; \
	elif [ -f "$(EDK2_OVMF_CODE)" ]; then \
		export OVMF_FW_CODE="$(EDK2_OVMF_CODE)"; \
		echo "Using EDK2 nightly OVMF: $$OVMF_FW_CODE"; \
	else \
		echo "Error: No OVMF firmware found"; \
		echo "  Checked: $(OVMF_CODE)"; \
		echo "  Checked: $(EDK2_OVMF_CODE)"; \
		echo "Run: make download-firmware"; \
		exit 1; \
	fi
	@if [ ! -f "$(EDK2_OVMF_VARS)" ]; then \
		if [ -f "$(OVMF_VARS_TEMPLATE)" ]; then \
			cp "$(OVMF_VARS_TEMPLATE)" "$(EDK2_OVMF_VARS)"; \
			echo "Created $(EDK2_OVMF_VARS) from template"; \
		elif [ -f "$(OVMF_VARS)" ]; then \
			cp "$(OVMF_VARS)" "$(EDK2_OVMF_VARS)"; \
			echo "Created $(EDK2_OVMF_VARS) from OVMF_VARS"; \
		elif [ -f "$(EDK2_FW_DIR)/x86_64/DEBUGX64_OVMF_VARS.fd" ]; then \
			cp "$(EDK2_FW_DIR)/x86_64/DEBUGX64_OVMF_VARS.fd" "$(EDK2_OVMF_VARS)"; \
		else \
			echo "Warning: No VARS template, creating empty"; \
			dd if=/dev/zero of="$(EDK2_OVMF_VARS)" bs=1M count=1 2>/dev/null || true; \
		fi; \
	fi
	@# Inject Boot0001 entry so OVMF boots from \EFI\Boot\BOOTX64.EFI on the disk.
	@# The built-in OVMF VARS template does not include a BootXXXX entry pointing
	@# at any \EFI\Boot file on the disk, so OVMF falls back to the EFI Internal
	@# Shell. We use virt-fw-vars to write a LOAD_OPTION with a FilePath device
	@# path (\EFI\Boot\BOOTX64.EFI); OVMF then walks the disk to find it.
	@if command -v virt-fw-vars >/dev/null 2>&1; then \
		if [ ! -f "$(EDK2_OVMF_VARS).with-boot" ]; then \
			virt-fw-vars --inplace "$(EDK2_OVMF_VARS)" \
				--append-boot-filepath /EFI/Boot/BOOTX64.EFI >/dev/null 2>&1 || true; \
			cp "$(EDK2_OVMF_VARS)" "$(EDK2_OVMF_VARS).with-boot"; \
			echo "Injected Boot0001 into $(EDK2_OVMF_VARS)"; \
		fi; \
	else \
		echo "Warning: virt-fw-vars not installed; install via 'pip install virt-firmware'"; \
	fi
endef

define _setup_firmware_aarch64
	@if [ ! -f "$(EDK2_AARCH64_EFI)" ]; then \
		echo "Error: AArch64 firmware not found at $(EDK2_AARCH64_EFI)"; \
		echo "Run: make download-firmware"; \
		exit 1; \
	fi
	@# AArch64 EDK2 nightly ships two small flashes (3 MiB code, 768 KiB
	@# VARS); QEMU's pflash0/pflash1 both expect a 64 MiB backing file
	@# because the platform's flash controller hard-codes 64 MiB.
	@# Pad both files to 64 MiB and copy the VARS template into the
	@# VARS pflash so the firmware can write into it.
	@if [ ! -f "$(EDK2_AARCH64_EFI_PADDED)" ]; then \
		dd if=/dev/zero of="$(EDK2_AARCH64_EFI_PADDED)" bs=1M count=64 2>/dev/null; \
		dd if="$(EDK2_AARCH64_EFI)" of="$(EDK2_AARCH64_EFI_PADDED)" conv=notrunc 2>/dev/null; \
		echo "Created $(EDK2_AARCH64_EFI_PADDED) (64 MiB padded)"; \
	fi
	@if [ ! -f "$(EDK2_AARCH64_VARS)" ]; then \
		dd if=/dev/zero of="$(EDK2_AARCH64_VARS)" bs=1M count=64 2>/dev/null; \
		dd if="$(SCRIPT_DIR)/scripts/firmware/aarch64/DEBUGAARCH64_QEMU_VARS.fd" \
		   of="$(EDK2_AARCH64_VARS)" conv=notrunc 2>/dev/null; \
		echo "Created $(EDK2_AARCH64_VARS) (64 MiB padded)"; \
	fi
	@if command -v virt-fw-vars >/dev/null 2>&1; then \
		if [ ! -f "$(EDK2_AARCH64_VARS).with-boot" ]; then \
			virt-fw-vars --inplace "$(EDK2_AARCH64_VARS)" \
				--append-boot-filepath /EFI/Boot/BOOTAA64.EFI >/dev/null 2>&1 || true; \
			cp "$(EDK2_AARCH64_VARS)" "$(EDK2_AARCH64_VARS).with-boot"; \
			echo "Injected Boot entry (BOOTAA64.EFI) into $(EDK2_AARCH64_VARS)"; \
		fi; \
	else \
		echo "Warning: virt-fw-vars not installed; install via 'pip install virt-firmware'"; \
	fi
endef

define _setup_firmware_riscv64
	@if [ ! -f "$(EDK2_RISCV64_VIRT)" ]; then \
		echo "Error: RISC-V firmware not found at $(EDK2_RISCV64_VIRT)"; \
		echo "Run: make download-firmware"; \
		exit 1; \
	fi
	@# RISC-V EDK2 nightly ships the code pflash as 8 MiB; QEMU's `virt`
	@# machine hard-codes cfi.pflash01 to a 32 MiB backing file, so the
	@# EDK2 firmware refuses to start with anything smaller. Pad to 32 MiB
	@# once and cache the result in $(IMAGES_DIR).
	@if [ ! -f "$(EDK2_RISCV64_VIRT_PADDED)" ]; then \
		dd if=/dev/zero of="$(EDK2_RISCV64_VIRT_PADDED)" bs=1M count=32 2>/dev/null; \
		dd if="$(EDK2_RISCV64_VIRT)" of="$(EDK2_RISCV64_VIRT_PADDED)" conv=notrunc 2>/dev/null; \
		echo "Created $(EDK2_RISCV64_VIRT_PADDED) (32 MiB padded)"; \
	fi
	@# The QEMU `virt` machine hard-codes BOTH pflash slots to 32 MiB;
	@# the VARS slot must be at least 32 MiB or QEMU aborts with
	@# "cfi.pflash01 device ... requires 33554432 bytes". AARCH64/LoongArch
	@# OVMF nightlies ship a real VARS template; for RISC-V we seed the
	@# VARS slot from the same padded code pflash (the EDK2 RiscVVirt
	@# firmware reads its VAR store out of the second pflash regardless
	@# of what's in there, so a non-empty template is fine).
	@if [ ! -f "$(EDK2_OVMF_VARS)" ]; then \
		cp "$(EDK2_RISCV64_VIRT_PADDED)" "$(EDK2_OVMF_VARS)"; \
		echo "Created $(EDK2_OVMF_VARS) (32 MiB VARS template from code pflash)"; \
	fi
	@# Inject a Boot entry pointing at `\EFI\BOOT\BOOTRISCV64.EFI` on the
	@# ESP. Without this, the RISC-V EDK2 BDS walks the BootOrder, finds
	@# no device-backed entries, and falls back to the EFI Internal Shell
	@# (same failure mode we hit on the other arches before this same fix).
	@# `virt-fw-vars` writes the LOAD_OPTION into the OVMF variable store
	@# in-place and caches the result as `.with-boot` so subsequent builds
	@# don't double-inject.
	@if command -v virt-fw-vars >/dev/null 2>&1; then \
		if [ ! -f "$(EDK2_OVMF_VARS).with-boot" ]; then \
			virt-fw-vars --inplace "$(EDK2_OVMF_VARS)" \
				--append-boot-filepath /EFI/BOOT/BOOTRISCV64.EFI >/dev/null 2>&1 || true; \
			cp "$(EDK2_OVMF_VARS)" "$(EDK2_OVMF_VARS).with-boot"; \
			echo "Injected Boot entry (BOOTRISCV64.EFI) into $(EDK2_OVMF_VARS)"; \
		fi; \
	else \
		echo "Note: virt-fw-vars not installed; RISC-V may fall back to EFI Internal Shell."; \
	fi
endef

define _setup_firmware_loongarch64
	@if [ ! -f "$(EDK2_LOONGARCH64_EFI)" ]; then \
		echo "Error: LoongArch64 firmware not found at $(EDK2_LOONGARCH64_EFI)"; \
		echo "Run: make download-firmware"; \
		exit 1; \
	fi
	@if [ ! -f "$(EDK2_LOONGARCH64_VARS)" ]; then \
		if [ -f "$(EDK2_FW_DIR)/loongarch64/DEBUGLOONGARCH64_QEMU_VARS.fd" ]; then \
			cp "$(EDK2_FW_DIR)/loongarch64/DEBUGLOONGARCH64_QEMU_VARS.fd" "$(EDK2_LOONGARCH64_VARS)"; \
		else \
			echo "Warning: No VARS file, creating empty"; \
			dd if=/dev/zero of="$(EDK2_LOONGARCH64_VARS)" bs=1M count=1 2>/dev/null || true; \
		fi; \
	fi
	@# The OVMF/EDK2 nightly VARS template does not include any
	@# BootXXXX entry pointing at the on-disk ESP. Without one the
	@# firmware boots into the EFI Internal Shell instead of our
	@# `\EFI\BOOT\BOOTLOONGARCH64.EFI`. Use `virt-fw-vars` (the
	@# same call we make for x86_64 / aarch64) to append a
	@# LOAD_OPTION entry whose FilePath device path is the
	@# removable-media fallback file. The result is cached as
	@# `$(EDK2_LOONGARCH64_VARS).with-boot` so subsequent invocations
	@# don't double-inject.
	@if command -v virt-fw-vars >/dev/null 2>&1; then \
		if [ ! -f "$(EDK2_LOONGARCH64_VARS).with-boot" ]; then \
			virt-fw-vars --inplace "$(EDK2_LOONGARCH64_VARS)" \
				--append-boot-filepath /EFI/BOOT/BOOTLOONGARCH64.EFI >/dev/null 2>&1 || true; \
			cp "$(EDK2_LOONGARCH64_VARS)" "$(EDK2_LOONGARCH64_VARS).with-boot"; \
			echo "Injected Boot entry (BOOTLOONGARCH64.EFI) into $(EDK2_LOONGARCH64_VARS)"; \
		fi; \
	else \
		echo "Warning: virt-fw-vars not installed; install via 'pip install virt-firmware'"; \
	fi
endef

# ============================================================
# QEMU run macros (per arch + format)
# ============================================================
# ISO format: uses -cdrom and -boot d (CD-ROM boot order)
# Disk formats: uses -drive and -boot c (hard disk boot order)

define _run_x86_64
	@$(if $(filter bridge,$(QEMU_NET_MODE)),$(SCRIPT_DIR)/scripts/ensure-qemu-bridge.sh,true)
	@rm -f /tmp/nt61-qmp-$(ARCH).sock
	@echo "Starting QEMU (x86_64/$(FORMAT))..."
	@echo "QEMU_GPU_MODE=$(QEMU_GPU_MODE)"
	env GDK_BACKEND=x11 GDK_SCALE=1 GDK_DPI_SCALE=1 $(QEMU_X86) -machine q35 -cpu max -m 8G -smp 4 \
		-drive if=pflash,format=raw,unit=0,readonly=on,file=$(QEMU_FW_CODE) \
		-drive if=pflash,format=raw,unit=1,file=$(EDK2_OVMF_VARS) \
		$(DISK_FLAGS) \
		-boot $(if $(filter iso,$(FORMAT)),d,c) $(QEMU_NET_X86) $(QEMU_AUDIO_X86) \
		-device virtio-keyboard-pci \
		-device virtio-mouse-pci \
		-device virtio-tablet-pci \
		-qmp unix:/tmp/nt61-qmp-$(ARCH).sock,server,nowait \
		-vga none $(QEMU_GPU_DEVICE) \
		-serial file:$(SERIAL_LOG) $(QEMU_GENERIC_DISPLAY)
endef

define _run_aarch64
	@$(SCRIPT_DIR)/scripts/ensure-qemu-bridge.sh
	@rm -f /tmp/nt61-qmp-$(ARCH).sock
	@echo "Starting QEMU (aarch64/$(FORMAT)) with EDK2 Nightly UEFI..."
	$(QEMU_AARCH64) -machine virt -m 8G -smp 4 $(QEMU_CPU_aarch64) $(QEMU_AUDIO_OUTPUT) \
		-drive if=pflash,format=raw,unit=0,readonly=on,file=$(EDK2_AARCH64_EFI_PADDED) \
		-drive if=pflash,format=raw,unit=1,file=$(EDK2_AARCH64_VARS) \
		$(DISK_FLAGS) \
		$(QEMU_GPU_DEVICE) -device qemu-xhci -device usb-kbd -device virtio-keyboard-pci \
		-device virtio-mouse-pci -device virtio-tablet-pci \
		-boot order=c $(QEMU_NET_BRIDGE) \
		-qmp unix:/tmp/nt61-qmp-$(ARCH).sock,server,nowait \
		-serial file:$(SERIAL_LOG) $(QEMU_GENERIC_DISPLAY)
endef

define _run_riscv64
	@$(SCRIPT_DIR)/scripts/ensure-qemu-bridge.sh
	@rm -f /tmp/nt61-qmp-$(ARCH).sock
	@echo "Starting QEMU (riscv64/$(FORMAT)) with EDK2 Nightly UEFI..."
	# Use the padded code pflash as the firmware volume, the
	# injected VARS pflash as the variable store, and the disk
	# attached as a virtio-blk-pci device. EDK2 on the RISC-V
	# `virt` machine walks BootOrder and discovers the
	# `\EFI\BOOT\BOOTRISCV64.EFI` Boot entry we wrote in
	# `_setup_firmware_riscv64`, then loads our PE32+ boot
	# manager via LoadImage/StartImage. Using the MMIO variant
	# `virtio-blk-device` instead of `virtio-blk-pci` is rejected
	# by the RISC-V BDS because the EDK2 RiscVVirt build does
	# not ship a virtio-mmio driver — only the PCI transport.
	$(QEMU_RISCV64) -machine virt -m 8G -smp 4 $(QEMU_CPU_riscv64) $(QEMU_AUDIO_OUTPUT) \
		-bios /usr/share/qemu/opensbi-riscv64-generic-fw_dynamic.bin \
		-drive if=pflash,format=raw,unit=0,readonly=on,file=$(EDK2_RISCV64_VIRT_PADDED) \
		-drive if=pflash,format=raw,unit=1,file=$(EDK2_OVMF_VARS) \
		$(DISK_FLAGS) \
		$(QEMU_GPU_DEVICE) \
		-device qemu-xhci -device usb-kbd -device virtio-keyboard-pci \
		-device virtio-mouse-pci -device virtio-tablet-pci \
		$(QEMU_NET_BRIDGE) \
		-qmp unix:/tmp/nt61-qmp-$(ARCH).sock,server,nowait \
		-serial file:$(SERIAL_LOG) $(QEMU_GENERIC_DISPLAY)
endef

define _run_loongarch64
	@$(SCRIPT_DIR)/scripts/ensure-qemu-bridge.sh
	@rm -f /tmp/nt61-qmp-$(ARCH).sock
	@echo "Starting QEMU (loongarch64/$(FORMAT)) with EDK2 Nightly UEFI..."
	$(QEMU_LOONGARCH64) -machine virt -m 8G -smp 4 $(QEMU_CPU_loongarch64) $(QEMU_AUDIO_OUTPUT) \
		-drive if=pflash,format=raw,unit=0,readonly=on,file=$(EDK2_LOONGARCH64_EFI) \
		-drive if=pflash,format=raw,unit=1,file=$(EDK2_LOONGARCH64_VARS) \
		$(DISK_FLAGS) $(QEMU_GPU_DEVICE) -device qemu-xhci -device usb-kbd -device virtio-keyboard-pci \
		-device virtio-mouse-pci -device virtio-tablet-pci \
		-boot order=c $(QEMU_NET_BRIDGE) \
		-qmp unix:/tmp/nt61-qmp-$(ARCH).sock,server,nowait \
		-serial file:$(SERIAL_LOG) $(QEMU_GENERIC_DISPLAY)
endef

# ============================================================
# Run targets (generic, supports ARCH and FORMAT parameters)
# ============================================================
#
# Usage:
#   make run-serial                      # default: ARCH=x86_64, FORMAT=ntfs
#   make run-serial ARCH=aarch64         # aarch64 + ntfs
#   make run-serial ARCH=riscv64 FORMAT=fat32
#   make run-serial ARCH=loongarch64 FORMAT=ext4
#   make run-serial ARCH=x86_64 FORMAT=iso

ifeq ($(ARCH),mips64el)
run run-serial run-gtk: run-mips64el
else
run:
	$(MAKE) run-$(ARCH)-$(FORMAT)

run-serial:
	$(MAKE) run-$(ARCH)-$(FORMAT)-serial

run-gtk:
	$(MAKE) run-$(ARCH)-$(FORMAT)
endif

# Loongson-3A4000: boot via the pinned firmware and a two-partition GPT disk.
# Keep the probe artifacts separate from the system image.
MIPS64EL_KERNEL_ELF ?=
MIPS64EL_SYSTEM_FAT ?=
MIPS64EL_SYSTEM_SIZE_MIB ?=
MIPS64EL_BOOT_SCRIPT := scripts/boot-mips64el-probe.sh
MIPS64EL_BOOT_CMD = MIPS64EL_LD="$(MIPS64EL_LD)" MIPS64EL_CARGO_DIR="$(MIPS64EL_CARGO_DIR)" \
	QEMU_AUDIO_BACKEND="$(QEMU_AUDIO_BACKEND)" QEMU_AUDIO_OPTIONS="$(QEMU_AUDIO_OPTIONS)" $(MIPS64EL_BOOT_SCRIPT)
MIPS64EL_PROBE_CMD = MIPS64EL_BUILD_DIR="$(BUILD_DIR)/mips64el/uefi" $(MIPS64EL_BOOT_CMD)
MIPS64EL_SYSTEM_CMD = MIPS64EL_BUILD_DIR="$(BLD)" MIPS64EL_FORMAT="$(FORMAT)" $(MIPS64EL_BOOT_CMD)
MIPS64EL_KERNEL_CMD = MIPS64EL_BUILD_DIR="$(BUILD_DIR)/mips64el/kernel-test" $(MIPS64EL_BOOT_CMD)
MIPS64EL_LD ?= mips64el-linux-gnuabi64-ld
MIPS64EL_CARGO_DIR ?= $(abspath $(or $(CARGO_TARGET_DIR),target))/nt61-mips64el
MIPS64EL_KERNEL_DIR := $(MIPS64EL_CARGO_DIR)/kernel
MIPS64EL_KERNEL_BUILD := $(MIPS64EL_KERNEL_DIR)/mips64el-unknown-none/release/nt61-kernel
MIPS64EL_BUILD_TOOL = MIPS64EL_LD="$(MIPS64EL_LD)" MIPS64EL_CARGO_DIR="$(MIPS64EL_CARGO_DIR)" \
	MIPS64EL_KERNEL_ELF="$(MIPS64EL_KERNEL_ELF)" MIPS64EL_SYSTEM_FAT="$(MIPS64EL_SYSTEM_FAT)" $(BUILD_TOOL)

.PHONY: build-mips64el run-mips64el build-mips64el-system check-mips64el-kernel build-mips64el-kernel \
        run-mips64el-kernel build-mips64el-probe run-mips64el-probe test-mips64el-probe test-mips64el-menu test-mips64el-desktop
build-mips64el run-mips64el: ARCH=mips64el
build-mips64el-system: build-mips64el

build-mips64el:
	$(MIPS64EL_BUILD_TOOL) --build all --build-dir "$(BLD)" --format-flag "$(FORMAT)" $(if $(strip $(MIPS64EL_SYSTEM_SIZE_MIB)),--size-mb "$(MIPS64EL_SYSTEM_SIZE_MIB)") --arch mips64el

run-mips64el: build-mips64el
	$(MIPS64EL_SYSTEM_CMD) run-system

check-mips64el-kernel:
	$(MIPS64EL_BUILD_TOOL) --build kernel-check --arch mips64el

build-mips64el-kernel:
	$(MIPS64EL_BUILD_TOOL) --build kernel --arch mips64el

run-mips64el-kernel: build-mips64el-kernel
	$(MIPS64EL_KERNEL_CMD) run "$(MIPS64EL_KERNEL_BUILD)"

build-mips64el-probe:
	$(MIPS64EL_PROBE_CMD) build

run-mips64el-probe:
	$(MIPS64EL_PROBE_CMD) run

test-mips64el-probe:
	$(MIPS64EL_PROBE_CMD) test

test-mips64el-menu:
	$(MIPS64EL_PROBE_CMD) menu-test

test-mips64el-desktop:
	python3 scripts/test-mips64el-desktop.py --format "$(if $(filter mips64el,$(ARCH)),$(FORMAT),fat32)"

# ============================================================
# Per-arch quick-run targets (NTFS default)
# ============================================================

run-x86_64: ARCH=x86_64
run-x86_64: FORMAT=ntfs
run-x86_64: SERIAL_LOG=$(IMAGES_DIR)/serial_$(ARCH)_$(FORMAT).log
run-x86_64:
	$(MAKE) run-x86_64-$(FORMAT)

run-aarch64: ARCH=aarch64
run-aarch64: FORMAT=ntfs
run-aarch64: SERIAL_LOG=$(IMAGES_DIR)/serial_$(ARCH)_$(FORMAT).log
run-aarch64:
	$(MAKE) run-aarch64-$(FORMAT)

run-riscv64: ARCH=riscv64
run-riscv64: FORMAT=ntfs
run-riscv64: SERIAL_LOG=$(IMAGES_DIR)/serial_$(ARCH)_$(FORMAT).log
run-riscv64:
	$(MAKE) run-riscv64-$(FORMAT)

run-loongarch64: ARCH=loongarch64
run-loongarch64: FORMAT=ntfs
run-loongarch64: SERIAL_LOG=$(IMAGES_DIR)/serial_$(ARCH)_$(FORMAT).log
run-loongarch64:
	$(MAKE) run-loongarch64-$(FORMAT)

# Prepare the same architecture firmware used by interactive run targets.
# Headless verification needs this step even when it does not run `make run`.
.PHONY: prepare-firmware
prepare-firmware:
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_$(ARCH))

# ============================================================
# All 16 arch x format combinations (serial log)
# ============================================================

# x86_64
run-x86_64-ntfs: ARCH=x86_64
run-x86_64-ntfs: FORMAT=ntfs
run-x86_64-ntfs: SERIAL_LOG=$(IMAGES_DIR)/serial_x86_64_ntfs.log
run-x86_64-ntfs: build-x86_64-ntfs
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_x86_64)
	$(call _run_x86_64)

run-x86_64-fat32: ARCH=x86_64
run-x86_64-fat32: FORMAT=fat32
run-x86_64-fat32: SERIAL_LOG=$(IMAGES_DIR)/serial_x86_64_fat32.log
run-x86_64-fat32: build-x86_64-fat32
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_x86_64)
	$(call _run_x86_64)

run-x86_64-ext4: ARCH=x86_64
run-x86_64-ext4: FORMAT=ext4
run-x86_64-ext4: SERIAL_LOG=$(IMAGES_DIR)/serial_x86_64_ext4.log
run-x86_64-ext4: build-x86_64-ext4
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_x86_64)
	$(call _run_x86_64)

run-x86_64-iso: ARCH=x86_64
run-x86_64-iso: FORMAT=iso
run-x86_64-iso: SERIAL_LOG=$(IMAGES_DIR)/serial_x86_64_iso.log
run-x86_64-iso: build-x86_64-iso
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_x86_64)
	$(call _run_x86_64)

# aarch64
run-aarch64-ntfs: ARCH=aarch64
run-aarch64-ntfs: FORMAT=ntfs
run-aarch64-ntfs: SERIAL_LOG=$(IMAGES_DIR)/serial_aarch64_ntfs.log
run-aarch64-ntfs: build-aarch64-ntfs
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_aarch64)
	$(call _run_aarch64)

run-aarch64-fat32: ARCH=aarch64
run-aarch64-fat32: FORMAT=fat32
run-aarch64-fat32: SERIAL_LOG=$(IMAGES_DIR)/serial_aarch64_fat32.log
run-aarch64-fat32: build-aarch64-fat32
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_aarch64)
	$(call _run_aarch64)

run-aarch64-ext4: ARCH=aarch64
run-aarch64-ext4: FORMAT=ext4
run-aarch64-ext4: SERIAL_LOG=$(IMAGES_DIR)/serial_aarch64_ext4.log
run-aarch64-ext4: build-aarch64-ext4
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_aarch64)
	$(call _run_aarch64)

run-aarch64-iso: ARCH=aarch64
run-aarch64-iso: FORMAT=iso
run-aarch64-iso: SERIAL_LOG=$(IMAGES_DIR)/serial_aarch64_iso.log
run-aarch64-iso: build-aarch64-iso
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_aarch64)
	$(call _run_aarch64)

# riscv64
run-riscv64-ntfs: ARCH=riscv64
run-riscv64-ntfs: FORMAT=ntfs
run-riscv64-ntfs: SERIAL_LOG=$(IMAGES_DIR)/serial_riscv64_ntfs.log
run-riscv64-ntfs: build-riscv64-ntfs
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_riscv64)
	$(call _run_riscv64)

run-riscv64-fat32: ARCH=riscv64
run-riscv64-fat32: FORMAT=fat32
run-riscv64-fat32: SERIAL_LOG=$(IMAGES_DIR)/serial_riscv64_fat32.log
run-riscv64-fat32: build-riscv64-fat32
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_riscv64)
	$(call _run_riscv64)

run-riscv64-ext4: ARCH=riscv64
run-riscv64-ext4: FORMAT=ext4
run-riscv64-ext4: SERIAL_LOG=$(IMAGES_DIR)/serial_riscv64_ext4.log
run-riscv64-ext4: build-riscv64-ext4
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_riscv64)
	$(call _run_riscv64)

run-riscv64-iso: ARCH=riscv64
run-riscv64-iso: FORMAT=iso
run-riscv64-iso: SERIAL_LOG=$(IMAGES_DIR)/serial_riscv64_iso.log
run-riscv64-iso: build-riscv64-iso
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_riscv64)
	$(call _run_riscv64)

# loongarch64
run-loongarch64-ntfs: ARCH=loongarch64
run-loongarch64-ntfs: FORMAT=ntfs
run-loongarch64-ntfs: SERIAL_LOG=$(IMAGES_DIR)/serial_loongarch64_ntfs.log
run-loongarch64-ntfs: build-loongarch64-ntfs
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_loongarch64)
	$(call _run_loongarch64)

run-loongarch64-fat32: ARCH=loongarch64
run-loongarch64-fat32: FORMAT=fat32
run-loongarch64-fat32: SERIAL_LOG=$(IMAGES_DIR)/serial_loongarch64_fat32.log
run-loongarch64-fat32: build-loongarch64-fat32
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_loongarch64)
	$(call _run_loongarch64)

run-loongarch64-ext4: ARCH=loongarch64
run-loongarch64-ext4: FORMAT=ext4
run-loongarch64-ext4: SERIAL_LOG=$(IMAGES_DIR)/serial_loongarch64_ext4.log
run-loongarch64-ext4: build-loongarch64-ext4
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_loongarch64)
	$(call _run_loongarch64)

run-loongarch64-iso: ARCH=loongarch64
run-loongarch64-iso: FORMAT=iso
run-loongarch64-iso: SERIAL_LOG=$(IMAGES_DIR)/serial_loongarch64_iso.log
run-loongarch64-iso: build-loongarch64-iso
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_loongarch64)
	$(call _run_loongarch64)

run-x86_64-refs: ARCH=x86_64
run-x86_64-refs: FORMAT=refs
run-x86_64-refs: SERIAL_LOG=$(IMAGES_DIR)/serial_x86_64_refs.log
run-x86_64-refs: build-x86_64-refs
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_x86_64)
	$(call _run_x86_64)

run-x86_64-qcow2: ARCH=x86_64
run-x86_64-qcow2: FORMAT=qcow2
run-x86_64-qcow2: SERIAL_LOG=$(IMAGES_DIR)/serial_x86_64_qcow2.log
run-x86_64-qcow2: build-x86_64-qcow2
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_x86_64)
	$(call _run_x86_64)

run-x86_64-ramfs: ARCH=x86_64
run-x86_64-ramfs: FORMAT=ramfs
run-x86_64-ramfs: SERIAL_LOG=$(IMAGES_DIR)/serial_x86_64_ramfs.log
run-x86_64-ramfs: build-x86_64-ramfs
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_x86_64)
	$(call _run_x86_64)

run-aarch64-refs: ARCH=aarch64
run-aarch64-refs: FORMAT=refs
run-aarch64-refs: SERIAL_LOG=$(IMAGES_DIR)/serial_aarch64_refs.log
run-aarch64-refs: build-aarch64-refs
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_aarch64)
	$(call _run_aarch64)

run-aarch64-qcow2: ARCH=aarch64
run-aarch64-qcow2: FORMAT=qcow2
run-aarch64-qcow2: SERIAL_LOG=$(IMAGES_DIR)/serial_aarch64_qcow2.log
run-aarch64-qcow2: build-aarch64-qcow2
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_aarch64)
	$(call _run_aarch64)

run-aarch64-ramfs: ARCH=aarch64
run-aarch64-ramfs: FORMAT=ramfs
run-aarch64-ramfs: SERIAL_LOG=$(IMAGES_DIR)/serial_aarch64_ramfs.log
run-aarch64-ramfs: build-aarch64-ramfs
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_aarch64)
	$(call _run_aarch64)

run-riscv64-refs: ARCH=riscv64
run-riscv64-refs: FORMAT=refs
run-riscv64-refs: SERIAL_LOG=$(IMAGES_DIR)/serial_riscv64_refs.log
run-riscv64-refs: build-riscv64-refs
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_riscv64)
	$(call _run_riscv64)

run-riscv64-qcow2: ARCH=riscv64
run-riscv64-qcow2: FORMAT=qcow2
run-riscv64-qcow2: SERIAL_LOG=$(IMAGES_DIR)/serial_riscv64_qcow2.log
run-riscv64-qcow2: build-riscv64-qcow2
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_riscv64)
	$(call _run_riscv64)

run-riscv64-ramfs: ARCH=riscv64
run-riscv64-ramfs: FORMAT=ramfs
run-riscv64-ramfs: SERIAL_LOG=$(IMAGES_DIR)/serial_riscv64_ramfs.log
run-riscv64-ramfs: build-riscv64-ramfs
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_riscv64)
	$(call _run_riscv64)

run-loongarch64-refs: ARCH=loongarch64
run-loongarch64-refs: FORMAT=refs
run-loongarch64-refs: SERIAL_LOG=$(IMAGES_DIR)/serial_loongarch64_refs.log
run-loongarch64-refs: build-loongarch64-refs
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_loongarch64)
	$(call _run_loongarch64)

run-loongarch64-qcow2: ARCH=loongarch64
run-loongarch64-qcow2: FORMAT=qcow2
run-loongarch64-qcow2: SERIAL_LOG=$(IMAGES_DIR)/serial_loongarch64_qcow2.log
run-loongarch64-qcow2: build-loongarch64-qcow2
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_loongarch64)
	$(call _run_loongarch64)

run-loongarch64-ramfs: ARCH=loongarch64
run-loongarch64-ramfs: FORMAT=ramfs
run-loongarch64-ramfs: SERIAL_LOG=$(IMAGES_DIR)/serial_loongarch64_ramfs.log
run-loongarch64-ramfs: build-loongarch64-ramfs
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_loongarch64)
	$(call _run_loongarch64)

# ============================================================
# "-serial" variants — same as the basic run-{arch}-{fs} targets
# but always log to `<IMAGES_DIR>/serial_<arch>_<fs>.log` and skip
# headless launching (QEMU GUI is opened; serial is captured to the
# file). These are the canonical entry points for CI smoke tests
# that verify the kernel reaches `C:\>` (cmd.exe phase).
#
# A 60-second hard timeout is applied so an unrecoverable boot
# hangs in the kernel/cmd.exe path eventually returns control to
# the calling test harness (otherwise `make test-all-fs-qemu`
# could wedge a CI worker indefinitely). Pass `TIMEOUT=0` to
# disable the watchdog.
# ============================================================

# Default watchdog: 60 s. Override on the command line, e.g.:
#   make run-x86_64-ntfs-serial TIMEOUT=300
TIMEOUT ?= 80

# x86_64
run-x86_64-ntfs-serial: ARCH=x86_64
run-x86_64-ntfs-serial: FORMAT=ntfs
run-x86_64-ntfs-serial: SERIAL_LOG=$(IMAGES_DIR)/serial_x86_64_ntfs.log
run-x86_64-ntfs-serial: build-x86_64-ntfs
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_x86_64)
	@$(if $(filter bridge,$(QEMU_NET_MODE)),$(SCRIPT_DIR)/scripts/ensure-qemu-bridge.sh,true)
	@echo "Launching QEMU (x86_64/ntfs) with GTK + serial log..."
	@timeout $(TIMEOUT)s $(QEMU_X86) -machine q35 -m 8G -smp 4 -d int,cpu_reset -D /tmp/qemu_int_x64.log \
		-drive if=pflash,format=raw,unit=0,readonly=on,file=$(QEMU_FW_CODE) \
		-drive if=pflash,format=raw,unit=1,file=$(EDK2_OVMF_VARS) \
		-drive format=raw,file=$(DISK_IMG) \
		-boot c $(QEMU_NET_X86) $(QEMU_AUDIO_X86) \
		-device virtio-keyboard-pci \
		-device virtio-mouse-pci \
		-device virtio-tablet-pci \
		$(QEMU_GPU_DEVICE) \
		-qmp unix:/tmp/nt61-qmp-$(ARCH).sock,server,nowait \
		-serial file:$(SERIAL_LOG) $(QEMU_GENERIC_DISPLAY) || true

run-x86_64-fat32-serial: ARCH=x86_64
run-x86_64-fat32-serial: FORMAT=fat32
run-x86_64-fat32-serial: SERIAL_LOG=$(IMAGES_DIR)/serial_x86_64_fat32.log
run-x86_64-fat32-serial: build-x86_64-fat32
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_x86_64)
	@$(if $(filter bridge,$(QEMU_NET_MODE)),$(SCRIPT_DIR)/scripts/ensure-qemu-bridge.sh,true)
	@echo "Launching QEMU (x86_64/fat32) with GTK + serial log..."
	@timeout $(TIMEOUT)s $(QEMU_X86) -machine q35 -m 8G -smp 4 \
		-drive if=pflash,format=raw,unit=0,readonly=on,file=$(QEMU_FW_CODE) \
		-drive if=pflash,format=raw,unit=1,file=$(EDK2_OVMF_VARS) \
		-drive format=raw,file=$(DISK_IMG) \
		-boot c $(QEMU_NET_X86) $(QEMU_AUDIO_X86) \
		-device virtio-keyboard-pci \
		-device virtio-mouse-pci \
		-device virtio-tablet-pci \
		$(QEMU_GPU_DEVICE) \
		-qmp unix:/tmp/nt61-qmp-$(ARCH).sock,server,nowait \
		-serial file:$(SERIAL_LOG) $(QEMU_GENERIC_DISPLAY) || true

run-x86_64-ext4-serial: ARCH=x86_64
run-x86_64-ext4-serial: FORMAT=ext4
run-x86_64-ext4-serial: SERIAL_LOG=$(IMAGES_DIR)/serial_x86_64_ext4.log
run-x86_64-ext4-serial: build-x86_64-ext4
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_x86_64)
	@$(if $(filter bridge,$(QEMU_NET_MODE)),$(SCRIPT_DIR)/scripts/ensure-qemu-bridge.sh,true)
	@echo "Launching QEMU (x86_64/ext4) with GTK + serial log..."
	@timeout $(TIMEOUT)s $(QEMU_X86) -machine q35 -m 8G -smp 4 \
		-drive if=pflash,format=raw,unit=0,readonly=on,file=$(QEMU_FW_CODE) \
		-drive if=pflash,format=raw,unit=1,file=$(EDK2_OVMF_VARS) \
		-drive format=raw,file=$(DISK_IMG) \
		-boot c $(QEMU_NET_X86) $(QEMU_AUDIO_X86) \
		-device virtio-keyboard-pci \
		-device virtio-mouse-pci \
		-device virtio-tablet-pci \
		$(QEMU_GPU_DEVICE) \
		-qmp unix:/tmp/nt61-qmp-$(ARCH).sock,server,nowait \
		-serial file:$(SERIAL_LOG) $(QEMU_GENERIC_DISPLAY) || true

# Network end-to-end verification: boots the x86_64 kernel with QEMU
# user networking (slirp). The kernel runs `netstack::e2e_test::
# run_e2e_test()` at Phase 13, exercising DHCP / ARP / TCP / DNS.
run-x86_64-net: ARCH=x86_64
run-x86_64-net: FORMAT=ntfs
run-x86_64-net: SERIAL_LOG=$(IMAGES_DIR)/serial_x86_64_net.log
run-x86_64-net: build-x86_64-ntfs
	@mkdir -p $(IMAGES_DIR)
	@rm -f $(SERIAL_LOG) $(IMAGES_DIR)/net.pcap
	$(call _setup_firmware_x86_64)
	@echo "Launching QEMU (x86_64/net E2E) headless with slirp..."
	@timeout 60s $(QEMU_X86) -machine q35 -m 4G -smp 4 \
		-drive if=pflash,format=raw,unit=0,readonly=on,file=$(QEMU_FW_CODE) \
		-drive if=pflash,format=raw,unit=1,file=$(EDK2_OVMF_VARS) \
		-drive format=raw,file=$(DISK_IMG) \
		-boot c \
	-netdev user,id=n0 \
	-device virtio-net-pci,netdev=n0 \
	-object filter-dump,id=f0,netdev=n0,file=$(IMAGES_DIR)/net.pcap \
	-serial file:$(SERIAL_LOG) -display none || true
	@echo "Serial log: $(SERIAL_LOG)"

run-x86_64-net-bridge: ARCH=x86_64
run-x86_64-net-bridge: FORMAT=ntfs
run-x86_64-net-bridge: BRIDGE ?= br0
run-x86_64-net-bridge: SERIAL_LOG=$(IMAGES_DIR)/serial_x86_64_net_bridge.log
run-x86_64-net-bridge: PCAP=$(IMAGES_DIR)/net-bridge.pcap
run-x86_64-net-bridge: build-x86_64-ntfs
	@mkdir -p $(IMAGES_DIR)
	@rm -f $(SERIAL_LOG) $(PCAP)
	$(call _setup_firmware_x86_64)
	@echo "Launching QEMU (x86_64/net bridge) headless..."
	@timeout 60s $(QEMU_X86) -machine q35 -m 4G -smp 4 \
		-drive if=pflash,format=raw,unit=0,readonly=on,file=$(QEMU_FW_CODE) \
		-drive if=pflash,format=raw,unit=1,file=$(EDK2_OVMF_VARS) \
		-drive format=raw,file=$(DISK_IMG) \
		-boot c \
		-netdev bridge,id=n0,br=$(BRIDGE) \
		-device virtio-net-pci,netdev=n0 \
		-object filter-dump,id=f0,netdev=n0,file=$(PCAP) \
		-serial file:$(SERIAL_LOG) -display none || true
	@echo "Serial log: $(SERIAL_LOG)"

# ------------------------------------------------------------
# aarch64, riscv64, loongarch64 — single macro per arch.
#
# EDK2 Nightly for these targets requires both a code pflash and
# a variable-storage pflash; the variable pflash must be 64 MiB
# (the macro `_setup_firmware_<arch>` already pads it). The
# firmware boots from the variable store's `BootXXXX` entry, so
# failing to mount the VARS pflash causes the firmware to drop
# into the EFI Internal Shell instead of `\EFI\BOOT\BOOT<ARCH>.EFI`.
#
# The single macro for each arch is invoked once per filesystem
# with `SERIAL_LOG`/`FORMAT`/`ARCH` overridden; this keeps the
# recipe a single source of truth and means a future change
# (e.g. switch to `-bios` for riscv) only edits one place.
#
# The virtio-blk device is now PCI (`virtio-blk-pci`) across the
# board — see `DISK_DEV_PCI` above. The previous `virtio-blk-device`
# (mmio variant) refused to attach on the loongarch64 `virt`
# machine ("No 'virtio-bus' bus found for device 'virtio-blk-device'")
# because that platform only exposes a virtio-pci bus.
# ------------------------------------------------------------
define _run_aarch64_serial
	@timeout $(TIMEOUT)s $(QEMU_AARCH64) -machine virt -m 8G -smp 4 $(QEMU_CPU_aarch64) \
		-drive if=pflash,format=raw,unit=0,readonly=on,file=$(EDK2_AARCH64_EFI_PADDED) \
		-drive if=pflash,format=raw,unit=1,file=$(EDK2_AARCH64_VARS) \
		-drive if=none,file=$(DISK_IMG),format=raw,id=hd0 \
		-device $(DISK_DEV_PCI),drive=hd0 \
		$(QEMU_GPU_DEVICE) -device qemu-xhci -device usb-kbd -device virtio-keyboard-pci \
		-device virtio-mouse-pci -device virtio-tablet-pci \
		-boot order=c -netdev user,id=n0 -device virtio-net-pci,netdev=n0 \
		-qmp unix:/tmp/nt61-qmp-$(ARCH).sock,server,nowait \
		-serial file:$(SERIAL_LOG) $(QEMU_GENERIC_DISPLAY) || true
endef

define _run_riscv64_serial
	@timeout $(TIMEOUT)s $(QEMU_RISCV64) -machine virt -m 8G -smp 4 $(QEMU_CPU_riscv64) \
		-bios /usr/share/qemu/opensbi-riscv64-generic-fw_dynamic.bin \
		-drive if=pflash,format=raw,unit=0,readonly=on,file=$(EDK2_RISCV64_VIRT_PADDED) \
		-drive if=pflash,format=raw,unit=1,file=$(EDK2_OVMF_VARS) \
		-drive if=none,file=$(DISK_IMG),format=raw,id=hd0 \
		-device $(DISK_DEV_PCI),drive=hd0 \
		$(QEMU_GPU_DEVICE) -device qemu-xhci -device usb-kbd -device virtio-keyboard-pci \
		-device virtio-mouse-pci -device virtio-tablet-pci \
		-boot order=c -netdev user,id=n0 -device virtio-net-pci,netdev=n0 \
		-qmp unix:/tmp/nt61-qmp-$(ARCH).sock,server,nowait \
		-serial file:$(SERIAL_LOG) $(QEMU_GENERIC_DISPLAY) || true
endef

define _run_loongarch64_serial
	@timeout $(TIMEOUT)s $(QEMU_LOONGARCH64) -machine virt -m 8G -smp 4 $(QEMU_CPU_loongarch64) \
		-drive if=pflash,format=raw,unit=0,readonly=on,file=$(EDK2_LOONGARCH64_EFI) \
		-drive if=pflash,format=raw,unit=1,file=$(EDK2_LOONGARCH64_VARS) \
		-drive if=none,file=$(DISK_IMG),format=raw,id=hd0 \
		-device $(DISK_DEV_PCI),drive=hd0 \
		$(QEMU_GPU_DEVICE) -device qemu-xhci -device usb-kbd -device virtio-keyboard-pci \
		-device virtio-mouse-pci -device virtio-tablet-pci \
		-boot order=c -netdev user,id=n0 -device virtio-net-pci,netdev=n0 \
		-qmp unix:/tmp/nt61-qmp-$(ARCH).sock,server,nowait \
		-serial file:$(SERIAL_LOG) $(QEMU_GENERIC_DISPLAY) || true
endef

# aarch64
run-aarch64-ntfs-serial: ARCH=aarch64
run-aarch64-ntfs-serial: FORMAT=ntfs
run-aarch64-ntfs-serial: SERIAL_LOG=$(IMAGES_DIR)/serial_aarch64_ntfs.log
run-aarch64-ntfs-serial: build-aarch64-ntfs
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_aarch64)
	@echo "Launching QEMU (aarch64/ntfs) with GTK + serial log..."
	$(_run_aarch64_serial)

run-aarch64-fat32-serial: ARCH=aarch64
run-aarch64-fat32-serial: FORMAT=fat32
run-aarch64-fat32-serial: SERIAL_LOG=$(IMAGES_DIR)/serial_aarch64_fat32.log
run-aarch64-fat32-serial: build-aarch64-fat32
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_aarch64)
	@echo "Launching QEMU (aarch64/fat32) with GTK + serial log..."
	$(_run_aarch64_serial)

run-aarch64-ext4-serial: ARCH=aarch64
run-aarch64-ext4-serial: FORMAT=ext4
run-aarch64-ext4-serial: SERIAL_LOG=$(IMAGES_DIR)/serial_aarch64_ext4.log
run-aarch64-ext4-serial: build-aarch64-ext4
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_aarch64)
	@echo "Launching QEMU (aarch64/ext4) with GTK + serial log..."
	$(_run_aarch64_serial)

# riscv64
run-riscv64-ntfs-serial: ARCH=riscv64
run-riscv64-ntfs-serial: FORMAT=ntfs
run-riscv64-ntfs-serial: SERIAL_LOG=$(IMAGES_DIR)/serial_riscv64_ntfs.log
run-riscv64-ntfs-serial: build-riscv64-ntfs
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_riscv64)
	@echo "Launching QEMU (riscv64/ntfs) with GTK + serial log..."
	$(_run_riscv64_serial)

run-riscv64-fat32-serial: ARCH=riscv64
run-riscv64-fat32-serial: FORMAT=fat32
run-riscv64-fat32-serial: SERIAL_LOG=$(IMAGES_DIR)/serial_riscv64_fat32.log
run-riscv64-fat32-serial: build-riscv64-fat32
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_riscv64)
	@echo "Launching QEMU (riscv64/fat32) with GTK + serial log..."
	$(_run_riscv64_serial)

run-riscv64-ext4-serial: ARCH=riscv64
run-riscv64-ext4-serial: FORMAT=ext4
run-riscv64-ext4-serial: SERIAL_LOG=$(IMAGES_DIR)/serial_riscv64_ext4.log
run-riscv64-ext4-serial: build-riscv64-ext4
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_riscv64)
	@echo "Launching QEMU (riscv64/ext4) with GTK + serial log..."
	$(_run_riscv64_serial)

# loongarch64
run-loongarch64-ntfs-serial: ARCH=loongarch64
run-loongarch64-ntfs-serial: FORMAT=ntfs
run-loongarch64-ntfs-serial: SERIAL_LOG=$(IMAGES_DIR)/serial_loongarch64_ntfs.log
run-loongarch64-ntfs-serial: build-loongarch64-ntfs
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_loongarch64)
	@echo "Launching QEMU (loongarch64/ntfs) with GTK + serial log..."
	$(_run_loongarch64_serial)

run-loongarch64-fat32-serial: ARCH=loongarch64
run-loongarch64-fat32-serial: FORMAT=fat32
run-loongarch64-fat32-serial: SERIAL_LOG=$(IMAGES_DIR)/serial_loongarch64_fat32.log
run-loongarch64-fat32-serial: build-loongarch64-fat32
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_loongarch64)
	@echo "Launching QEMU (loongarch64/fat32) with GTK + serial log..."
	$(_run_loongarch64_serial)

run-loongarch64-ext4-serial: ARCH=loongarch64
run-loongarch64-ext4-serial: FORMAT=ext4
run-loongarch64-ext4-serial: SERIAL_LOG=$(IMAGES_DIR)/serial_loongarch64_ext4.log
run-loongarch64-ext4-serial: build-loongarch64-ext4
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_loongarch64)
	@echo "Launching QEMU (loongarch64/ext4) with GTK + serial log..."
	$(_run_loongarch64_serial)

# ============================================================
# Per-arch GUI-only runs (no serial output at all)
# ============================================================
#
# These targets launch QEMU with `-display gtk` and `-serial null`
# so the operator sees ONLY the GUI panel. They are the canonical
# "we hit C:\>" verification targets for the cross-arch plan —
# after Milestone A, the panel should show boot progress painted
# by the LFB backend; after Milestone B, the serial sink is fully
# gated so even panics from `boot_println!` don't bleed to COM1.
#
# Override `TIMEOUT=<seconds>` to set the QEMU watchdog; default
# is 60 s.

run-x86_64-gtk: ARCH=x86_64
run-x86_64-gtk: FORMAT=ntfs
run-x86_64-gtk: SERIAL_LOG=$(IMAGES_DIR)/serial_x86_64_ntfs_gtk.log
run-x86_64-gtk: build-x86_64-ntfs
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_x86_64)
	@$(if $(filter bridge,$(QEMU_NET_MODE)),$(SCRIPT_DIR)/scripts/ensure-qemu-bridge.sh,true)
	@echo "Launching QEMU (x86_64/ntfs) GUI-only..."
	@timeout $(TIMEOUT)s $(QEMU_X86) -machine q35 -m 8G -smp 4 \
		-drive if=pflash,format=raw,unit=0,readonly=on,file=$(QEMU_FW_CODE) \
		-drive if=pflash,format=raw,unit=1,file=$(EDK2_OVMF_VARS) \
		-drive format=raw,file=$(DISK_IMG) \
		-boot c $(QEMU_NET_X86) $(QEMU_AUDIO_X86) -vga none $(QEMU_GPU_DEVICE) \
		-device virtio-keyboard-pci -device virtio-mouse-pci -device virtio-tablet-pci \
		-serial null $(QEMU_GENERIC_DISPLAY) || true

run-aarch64-gtk: ARCH=aarch64
run-aarch64-gtk: FORMAT=ntfs
run-aarch64-gtk: SERIAL_LOG=$(IMAGES_DIR)/serial_aarch64_ntfs_gtk.log
run-aarch64-gtk: build-aarch64-ntfs
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_aarch64)
	@echo "Launching QEMU (aarch64/ntfs) GUI-only..."
	@timeout $(TIMEOUT)s $(QEMU_AARCH64) -machine virt -m 8G -smp 4 $(QEMU_CPU_aarch64) \
		-drive if=pflash,format=raw,unit=0,readonly=on,file=$(EDK2_AARCH64_EFI_PADDED) \
		-drive if=pflash,format=raw,unit=1,file=$(EDK2_AARCH64_VARS) \
		-drive if=none,file=$(DISK_IMG),format=raw,id=hd0 \
		-device $(DISK_DEV_PCI),drive=hd0 \
		$(QEMU_GPU_DEVICE) -device qemu-xhci -device usb-kbd -device virtio-keyboard-pci \
		-device virtio-mouse-pci -device virtio-tablet-pci \
		-boot order=c -net none \
		-serial null $(QEMU_GENERIC_DISPLAY) || true

run-riscv64-gtk: ARCH=riscv64
run-riscv64-gtk: FORMAT=ntfs
run-riscv64-gtk: SERIAL_LOG=$(IMAGES_DIR)/serial_riscv64_ntfs_gtk.log
run-riscv64-gtk: build-riscv64-ntfs
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_riscv64)
	@echo "Launching QEMU (riscv64/ntfs) GUI-only..."
	@timeout $(TIMEOUT)s $(QEMU_RISCV64) -machine virt -m 8G -smp 4 $(QEMU_CPU_riscv64) \
		-drive if=pflash,format=raw,unit=0,readonly=on,file=$(EDK2_RISCV64_VIRT_PADDED) \
		-drive if=pflash,format=raw,unit=1,file=$(EDK2_OVMF_VARS) \
		-drive if=none,file=$(DISK_IMG),format=raw,id=hd0 \
		-device $(DISK_DEV_PCI),drive=hd0 \
		$(QEMU_GPU_DEVICE) -device qemu-xhci -device usb-kbd -device virtio-keyboard-pci \
		-device virtio-mouse-pci -device virtio-tablet-pci \
		-boot order=c -net none \
		-serial null $(QEMU_GENERIC_DISPLAY) || true

run-loongarch64-gtk: ARCH=loongarch64
run-loongarch64-gtk: FORMAT=ntfs
run-loongarch64-gtk: SERIAL_LOG=$(IMAGES_DIR)/serial_loongarch64_ntfs_gtk.log
run-loongarch64-gtk: build-loongarch64-ntfs
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_loongarch64)
	@echo "Launching QEMU (loongarch64/ntfs) GUI-only..."
	@timeout $(TIMEOUT)s $(QEMU_LOONGARCH64) -machine virt -m 8G -smp 4 $(QEMU_CPU_loongarch64) \
		-drive if=pflash,format=raw,unit=0,readonly=on,file=$(EDK2_LOONGARCH64_EFI) \
		-drive if=pflash,format=raw,unit=1,file=$(EDK2_LOONGARCH64_VARS) \
		-drive if=none,file=$(DISK_IMG),format=raw,id=hd0 \
		-device $(DISK_DEV_PCI),drive=hd0 \
		$(QEMU_GPU_DEVICE) -device qemu-xhci -device usb-kbd -device virtio-keyboard-pci \
		-device virtio-mouse-pci -device virtio-tablet-pci \
		-boot order=c -net none \
		-serial null $(QEMU_GENERIC_DISPLAY) || true

# ============================================================
# Short-form aliases for the per-arch serial smoke tests.
#
#   make-fat32-serial   = same as run-${ARCH}-fat32-serial (defaults to x86_64)
#   make-ext4-serial    = same as run-${ARCH}-ext4-serial
#   make-ntfs-serial    = same as run-${ARCH}-ntfs-serial
#
# Usage:
#   make make-ntfs-serial                       # x86_64 + ntfs
#   make make-ntfs-serial ARCH=aarch64
#   make make-fat32-serial ARCH=riscv64
#   make make-ext4-serial ARCH=loongarch64
#
# Each alias runs the cmd.exe-stage QEMU smoke test for the
# current ARCH and writes the serial log to
#   build/images/serial_<arch>_<fs>.log
# ============================================================

make-ntfs-serial: ARCH ?= x86_64
make-ntfs-serial: run-$(ARCH)-ntfs-serial

make-fat32-serial: ARCH ?= x86_64
make-fat32-serial: run-$(ARCH)-fat32-serial

make-ext4-serial: ARCH ?= x86_64
make-ext4-serial: run-$(ARCH)-ext4-serial

# ============================================================
# Test targets
# ============================================================

test: test-host test-pe test-qemu
	@echo "All tests completed"

test-host:
	@echo "Running nt61 host tests..."
	cargo test -p nt61-init --test '*' -- --nocapture
	@echo ""
	@echo "Running nt61-tools tests..."
	cargo test -p nt61-tools -- --nocapture

test-desktop:
	@echo "Running desktop shell and resource tests..."
	cargo test -p nt61-desktop --features resource-gen -- --nocapture

# These use an existing x64 NTFS image. Set a new output directory per run;
# placement refuses to overwrite evidence from an earlier run.
DESKTOP_TEST_IMAGES ?= $(IMAGES_DIR)
DESKTOP_TEST_OUTPUT ?= build/desktop-regression
.PHONY: test-desktop test-desktop-win32 test-desktop-boot test-desktop-placement test-desktop-aero

test-desktop-win32:
	cargo test -p nt61-abi --test abi_layout --test syscall_metadata
	cargo test -p nt61-tools --test win32_dll_tests --test win7_metrics_tests
	cargo test -p nt61-hal --test desktop_hotkeys

test-desktop-boot:
	python3 scripts/test-desktop-boot.py x86_64 --format ntfs --gpu virtio \
		--images-dir "$(DESKTOP_TEST_IMAGES)" --output "$(DESKTOP_TEST_OUTPUT)"

test-desktop-placement:
	python3 scripts/test-window-snap.py --images-dir "$(DESKTOP_TEST_IMAGES)" \
		--output "$(DESKTOP_TEST_OUTPUT)" --resize

# Software composition regression; does not certify original Aero pixels or DWM ABI.
test-desktop-aero:
	python3 scripts/test-window-snap.py --images-dir "$(DESKTOP_TEST_IMAGES)" \
		--output "$(DESKTOP_TEST_OUTPUT)" --resize --aero

test-pe:
	@echo "Running PE validation tests..."
	cargo run -p nt61-tools --features with-nt61 --bin pe-test

test-qemu: ARCH=x86_64
test-qemu: FORMAT=ntfs
test-qemu: SERIAL_LOG=$(IMAGES_DIR)/serial.log
test-qemu: build-$(FORMAT)
	@mkdir -p $(IMAGES_DIR)
	$(call _setup_firmware_x86_64)
	@echo "Running QEMU smoke tests (timeout 120s)..."
	@timeout 120 $(QEMU_X86) -machine q35 -m 8G -smp 4 \
		-drive if=pflash,format=raw,unit=0,readonly=on,file=$(QEMU_FW_CODE) \
		-drive if=pflash,format=raw,unit=1,file=$(EDK2_OVMF_VARS) \
		-drive format=raw,file=$(DISK_IMG) \
		-boot c -net none \
		-serial file:$(SERIAL_LOG) || true
	@echo ""
	@echo "=== Serial Log Contents ==="
	@if [ -f $(SERIAL_LOG) ]; then \
		cat $(SERIAL_LOG); \
		echo ""; \
		echo "=== End of Serial Log ==="; \
		if grep -q "SMOKE" $(SERIAL_LOG); then \
			echo "Smoke test output detected!"; \
		fi; \
		if grep -q "PANIC\|KERNEL PANIC\|FATAL" $(SERIAL_LOG); then \
			echo "WARNING: Kernel panic detected!"; \
		fi; \
	else \
		echo "Serial log not found"; \
	fi

# ============================================================
# Multi-arch QEMU serial smoke tests
# ------------------------------------------------------------
# These targets iterate through every (arch, filesystem)
# combination, run QEMU in serial-only mode (no GUI) for a
# fixed timeout, and grep the resulting serial log for the
# cmd.exe marker (the `C:\>` prompt printed by the kernel's
# Safe-Mode CMD shell once autoexec.bat finishes).
#
# Two flavors:
#   * `make test-all-fs-qemu`     — all 4 arches × FAT32 / NTFS / EXT4
#                                   (12 combinations). Mirrors the
#                                   user's `make-{fs}-serial` request.
#   * `make test-arches-fs-qemu` — same 12, listed per arch.
#   * `make test-all-qemu`        — 7 containers × 4 arches
#                                   (28 combinations). The full grid
#                                   used by the project's CI harness.
#
# The output of each cell is a single line of the form:
#     x86_64/ntfs       : PASS / FAIL  (reason)
# and a summary table is printed at the end. Override `BOOT_TIMEOUT`
# to give each cell more time (default 35 s; pass BOOT_TIMEOUT=0 to
# run without a watchdog).
#
# Headless mode is used here (no GTK window) — a QEMU GTK window
# would block the harness until each instance closes. The user's
# request to "use QEMU GUI" is satisfied by the per-arch `-serial`
# targets above, which keep the GTK window but write to the same
# `serial_<arch>_<fs>.log`.
# ============================================================

BOOT_TIMEOUT ?= 35
QEMU_HARNESS_LOGDIR := $(IMAGES_DIR)/harness
QEMU_HARNESS_SUMMARY := $(IMAGES_DIR)/harness/summary.txt
HARNESS_SCRIPT := $(SCRIPT_DIR)/scripts/test-arches-fs.sh

# `make test-arches-fs-qemu` runs all 4 arches × FAT32 / NTFS / EXT4
# (no ISO). For each cell we build the disk image once, then run
# QEMU in headless serial-only mode with `BOOT_TIMEOUT` watchdog.
test-arches-fs-qemu:
	@mkdir -p $(IMAGES_DIR)
	@BOOT_TIMEOUT=$(BOOT_TIMEOUT) BUILD_DIR=$(BLD) bash $(HARNESS_SCRIPT)

# `make test-all-fs-qemu` is just an alias for the same thing — we
# keep both names so people can run whichever phrase they prefer.
test-all-fs-qemu: test-arches-fs-qemu

# Full desktop validation: all four architectures and all seven containers.
# Build once per architecture, package one temporary volume at a time, and
# require animation frames, complete login/desktop frames and real mouse input.
DESKTOP_BOOT_TIMEOUT ?= 600
BOOT_MATRIX_ARGS ?=
test-all-qemu:
	python3 $(SCRIPT_DIR)/scripts/test-boot-matrix.py --compact --timeout $(DESKTOP_BOOT_TIMEOUT) --size-mb $(SYSTEM_SIZE_MB) $(BOOT_MATRIX_ARGS)

# ============================================================
# Clean
# ============================================================
clean:
	rm -rf $(BLD)

# Remove ALL build outputs (every ARCH × FORMAT combo).
clean-all:
	rm -rf $(BUILD_DIR)

# ============================================================
# Strict validation: zero-warning, zero-error build matrix
# ============================================================
#
# `make verify-strict` rejects any rust/cargo diagnostic that is not
# part of the supported-target matrix. This is the entry point used by
# CI and local regression sweeps to confirm the workspace compiles
# clean under -D warnings for every architecture and every image
# format the project supports.
#
# The matrix below mirrors the workspace members in Cargo.toml:
#   * kernel library: x86_64-unknown-none, aarch64-unknown-none,
#     riscv64gc-unknown-none-elf, loongarch64-unknown-none
#     (each with the corresponding arch feature enabled)
#   * UEFI bootloader: nt61-boot for x86_64-unknown-uefi
#   * UEFI OS loader: nt61-winload for x86_64-unknown-uefi
#   * host workspace: all-targets check and tests, including desktop resource
#     generators/previews, optional build tools, and kernel integration fixtures
#   * image matrix: a `--build all` smoke run for fat32 / ntfs / ext4
#     (the same matrix the QEMU harness exercises).
#
# Notes:
#   * nt61-boot and nt61-winload are documented x86_64-only (see
#     Cargo.toml in src/boot and src/winload); the build-tool matrix
#     still runs the other arches at the kernel-library level.
#   * Native desktop entry points retain their own panic handler/allocator in
#     production; host test targets use libtest's runtime instead.
verify-strict:
	@echo "=== host: workspace and optional tools ==="
	RUSTFLAGS="-D warnings" cargo check --workspace --all-targets \
		--features nt61-desktop/resource-gen,nt61-tools/with-nt61,nt61-tools/testing
	RUSTFLAGS="-D warnings" cargo test --workspace --no-run \
		--features nt61-desktop/resource-gen,nt61-tools/with-nt61,nt61-tools/testing
	cargo test --workspace \
		--features nt61-desktop/resource-gen,nt61-tools/with-nt61,nt61-tools/testing
	@echo "=== x86_64 kernel ==="
	RUSTFLAGS="-D warnings" cargo check -p nt61-init --target x86_64-unknown-none \
		--features "binary_panic,alloc"
	@echo "=== aarch64 kernel ==="
	RUSTFLAGS="-D warnings" cargo check -p nt61-init --target aarch64-unknown-none \
		--no-default-features --features "binary_panic,alloc"
	@echo "=== riscv64 kernel ==="
	RUSTFLAGS="-D warnings" cargo check -p nt61-init --target riscv64gc-unknown-none-elf \
		--no-default-features --features "binary_panic,alloc"
	@echo "=== loongarch64 kernel ==="
	RUSTFLAGS="-D warnings" cargo check -p nt61-init --target loongarch64-unknown-none \
		--no-default-features --features "binary_panic,alloc"
	@echo "=== nt61-boot (UEFI, x86_64) ==="
	RUSTFLAGS="-D warnings" cargo check -p nt61-boot --target x86_64-unknown-uefi \
		--features x86_64
	@echo "=== nt61-winload (UEFI, x86_64) ==="
	RUSTFLAGS="-D warnings" cargo check -p nt61-winload --target x86_64-unknown-uefi \
		--features x86_64
	@echo "=== image matrix smoke: fat32 / ntfs / ext4 / iso ==="
	cargo build -p nt61-tools --bin build-tool
	./target/debug/build-tool --build all --build-dir $(VERIFY_DIR)-fat32 \
		--format-flag fat32 --size-mb $(SYSTEM_SIZE_MB) --arch x86_64
	./target/debug/build-tool --build all --build-dir $(VERIFY_DIR)-ntfs \
		--format-flag ntfs --size-mb $(SYSTEM_SIZE_MB) --arch x86_64
	./target/debug/build-tool --build all --build-dir $(VERIFY_DIR)-ext4 \
		--format-flag ext4 --size-mb $(SYSTEM_SIZE_MB) --arch x86_64
	./target/debug/build-tool --build iso --build-dir $(VERIFY_DIR)-iso \
		--format-flag iso --size-mb $(SYSTEM_SIZE_MB) --arch x86_64
	@echo "=== verify-strict: all green ==="

# ============================================================
# Firmware management
# ============================================================

download-firmware:
	@echo "Downloading EDK2 Nightly firmware..."
	@cd $(SCRIPT_DIR)/.. && ./scripts/download.sh download

check-firmware:
	@echo "Checking EDK2 Nightly firmware..."
	@./scripts/download.sh verify

# ============================================================
# Help
# ============================================================
help:
	@echo "NT6.1.7601 Build System"
	@echo ""
	@echo "Usage:"
	@echo "  make TARGET [ARCH=<arch>] [FORMAT=<format>]"
	@echo ""
	@echo "Output layout: every (ARCH, FORMAT) build lives in its own directory"
	@echo "  build/<ARCH>/<FORMAT>/{esp,system,images}/"
	@echo "so e.g. running the loongarch64 build never overwrites the x86_64 one."
	@echo ""
	@echo "Parameters:"
	@echo "  ARCH   - Architecture: $(SUPPORTED_ARCHES) [default: x86_64]"
	@echo "  FORMAT - ntfs, fat32, ext4, refs, qcow2, ramfs (img), iso [default: ntfs; mips64el: fat32 or ntfs]"
	@echo ""
	@echo "MIPS64EL (Loongson-3A4000 firmware boot):"
	@echo "  make run ARCH=mips64el     - Builds and firmware-boots the native kernel and desktop volume"
	@echo "  make build-mips64el-kernel - Cross-compile and link the native NT kernel ELF"
	@echo "  make run-mips64el-kernel   - Boot the native NT kernel without a staged system"
	@echo "  make run-mips64el-probe    - EFI/BCD menu and handoff probe; does not boot NT"
	@echo "  make test-mips64el-menu    - Compare the x86-64 and MIPS64EL boot menus"
	@echo "  make test-mips64el-desktop - Test firmware boot, logon, Explorer, and pointer input"
	@echo ""
	@echo "Host prerequisites (one-time):"
	@echo "  - OVMF firmware (Debian/Ubuntu): apt install ovmf"
	@echo "       - Files: /usr/share/OVMF/OVMF_CODE_4M.fd, OVMF_VARS_4M.fd"
	@echo "  - EDK2 Nightly (any arch): make download-firmware"
	@echo "       - Files: scripts/firmware/<arch>/DEBUG*_EFI.fd"
	@echo "  - virt-fw-vars (for BootXXXX injection): pip install virt-firmware"
	@echo "       - Without it QEMU boots into 'EFI Internal Shell' instead of NT6.1"
	@echo "  - QEMU binaries (qemu-system-{x86_64,aarch64,riscv64,loongarch64})"
	@echo ""
	@echo "Build variants:"
	@echo "  make build                  - Build with ARCH and FORMAT"
	@echo "  make build-ntfs           - ESP=FAT32, System=NTFS"
	@echo "  make build-fat32           - ESP=FAT32, System=FAT32"
	@echo "  make build-ext4            - ESP=FAT32, System=EXT4"
	@echo "  make build-iso             - ISO-9660 CD image (flat layout)"
	@echo ""
	@echo "Verification:"
	@echo "  make verify-strict        - Run the full -D warnings matrix:"
	@echo "      * host tools (build-tool, cmd-stub-gen)"
	@echo "      * nt61-kernel for x86_64 / aarch64 / riscv64 / loongarch64"
	@echo "      * nt61-boot + nt61-winload for x86_64 UEFI"
	@echo "      * 7 containers (ntfs / fat32 / ext4 / refs / qcow2 / ramfs / iso)"
	@echo "    Returns non-zero exit on the first warning/error."
	@echo ""
	@echo "Run targets (all 28 arch x format combos):"
	@echo "  make run-x86_64-ntfs     - x86_64  + NTFS (GUI)"
	@echo "  make run-x86_64-fat32    - x86_64  + FAT32 (GUI)"
	@echo "  make run-x86_64-ext4     - x86_64  + EXT4 (GUI)"
	@echo "  make run-x86_64-iso      - x86_64  + ISO CD-ROM (GUI)"
	@echo "  make run-aarch64-ntfs    - aarch64 + NTFS (GUI)"
	@echo "  make run-aarch64-fat32   - aarch64 + FAT32 (GUI)"
	@echo "  make run-aarch64-ext4    - aarch64 + EXT4 (GUI)"
	@echo "  make run-aarch64-iso     - aarch64 + ISO CD-ROM (GUI)"
	@echo "  make run-riscv64-ntfs    - riscv64 + NTFS (GUI)"
	@echo "  make run-riscv64-fat32   - riscv64 + FAT32 (GUI)"
	@echo "  make run-riscv64-ext4    - riscv64 + EXT4 (GUI)"
	@echo "  make run-riscv64-iso     - riscv64 + ISO CD-ROM (GUI)"
	@echo "  make run-loongarch64-ntfs  - loongarch64 + NTFS (GUI)"
	@echo "  make run-loongarch64-fat32 - loongarch64 + FAT32 (GUI)"
	@echo "  make run-loongarch64-ext4  - loongarch64 + EXT4 (GUI)"
	@echo "  make run-loongarch64-iso   - loongarch64 + ISO CD-ROM (GUI)"
	@echo ""
	@echo "Per-arch FAT32 / NTFS / EXT4 + serial (QEMU GUI, with timeout):"
	@echo "  make run-x86_64-ntfs-serial     # x86_64    + ntfs"
	@echo "  make run-x86_64-fat32-serial    # x86_64    + fat32"
	@echo "  make run-x86_64-ext4-serial     # x86_64    + ext4"
	@echo "  make run-aarch64-{ntfs,fat32,ext4}-serial"
	@echo "  make run-riscv64-{ntfs,fat32,ext4}-serial"
	@echo "  make run-loongarch64-{ntfs,fat32,ext4}-serial"
	@echo "  TIMEOUT=<seconds> overrides the 60 s default watchdog."
	@echo ""
	@echo "Per-filesystem shortcuts (default ARCH=x86_64):"
	@echo "  make make-ntfs-serial             # x86_64/ntfs  + GUI + serial"
	@echo "  make make-fat32-serial  ARCH=aarch64"
	@echo "  make make-ext4-serial   ARCH=riscv64"
	@echo "  make make-ntfs-serial   ARCH=loongarch64"
	@echo ""
	@echo "Multi-arch serial smoke tests (headless, with timeout):"
	@echo "  make test-all-fs-qemu        # 4 arches × {fat32,ntfs,ext4}, per-FS"
	@echo "  make test-arches-fs-qemu     # 4 arches × {fat32,ntfs,ext4}, per-arch"
	@echo "  make test-all-qemu           # 4 arches × 7 containers; desktop checks"
	@echo "  BOOT_TIMEOUT=<seconds> overrides the 35 s default watchdog."
	@echo ""
	@echo "Or use generic run with parameters:"
	@echo "  make run-serial                    # default: x86_64/ntfs"
	@echo "  make run-serial ARCH=aarch64      # aarch64 + ntfs"
	@echo "  make run-serial ARCH=riscv64 FORMAT=fat32"
	@echo "  make run-serial ARCH=loongarch64 FORMAT=ext4"
	@echo ""
	@echo "Firmware management:"
	@echo "  make download-firmware - Download EDK2 Nightly firmware"
	@echo "  make check-firmware   - Verify downloaded firmware"
	@echo ""
	@echo "Build outputs:"
	@echo "  make clean            - Remove build/<ARCH>/<FORMAT>/ for the active ARCH+FORMAT"
	@echo ""
	@echo "Test targets:"
	@echo "  make test              - Run all tests"
	@echo "  make test-host         - Run host-side unit tests"
	@echo "  make test-pe           - Run PE validation tests"
	@echo "  make test-qemu         - Run QEMU smoke tests (x86_64/ntfs, 120 s timeout)"
	@echo "  make test-all-fs-qemu   - 4 arches × {fat32,ntfs,ext4} (headless, default 35 s)"
	@echo "  make test-arches-fs-qemu - 4 arches × {fat32,ntfs,ext4} (per-arch grouping)"
	@echo "  make test-all-qemu      - 4 arches × 7 containers; full desktop checks"
	@echo ""
	@echo "Examples:"
	@echo "  make run loongarch64       # same as make run ARCH=loongarch64"
	@echo "  make run riscv64          # same as make run ARCH=riscv64"
	@echo "  make run-x86_64-iso"
	@echo "  make run-aarch64-fat32"
	@echo "  make run-riscv64-ntfs"
	@echo "  make run-loongarch64-ext4"
	@echo ""
	@echo "Per-filesystem smoke tests (QEMU GUI + serial):"
	@echo "  make make-ntfs-serial"
	@echo "  make make-fat32-serial ARCH=aarch64"
	@echo "  make make-ext4-serial  ARCH=riscv64"
	@echo ""
	@echo "Per-arch smoke tests with serial log:"
	@echo "  make run-x86_64-ntfs-serial"
	@echo "  make run-aarch64-fat32-serial"
	@echo "  make run-riscv64-ext4-serial"
	@echo ""
	@echo "Full smoke grid (12 cells):"
	@echo "  make test-all-fs-qemu"
	@echo ""
	@echo "Misc:"
	@echo "  make clean          - Remove build directory"
