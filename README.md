# NT6.1 — A Windows 7–Inspired Operating System in Rust

NT6.1 is an experimental operating system targeting the architecture and interfaces of Windows 7 SP1 (NT 6.1.7601). It contains a UEFI boot manager, an NT-style kernel, filesystem and device drivers, a registry, a desktop shell, and built-in applications implemented in Rust.

The project boots to an interactive desktop on **x86-64, ARM64, RISC-V 64, and LoongArch64** in QEMU. Windows application compatibility remains incomplete: a working desktop does not establish compatibility with arbitrary Windows executables or drivers. This is an independent research project, not a Microsoft Windows distribution.

## Desktop screenshots

These four 1024 × 768 screenshots were captured directly from separate QEMU guests on November 14, 2026, using the existing NTFS images, four virtual CPUs, and VirtIO GPU. In every guest, **right-click Computer → Properties** opens the System page, whose **System type** identifies the architecture. Each screenshot also shows a different built-in application. The guests used isolated disk/firmware snapshots and no network adapter, so the System page reports zero network adapters.



<table>
  <tr>
    <td align="center">
      <img src="assets/desktop-x86_64.png" width="400"><br>
      <b>x86-64 desktop with Computer Properties and Notepad</b>
    </td>
    <td align="center">
      <img src="assets/desktop-aarch64.png" width="400"><br>
      <b>ARM64 desktop with Computer Properties and Paint</b>
    </td>
  </tr>
  <tr>
    <td align="center">
      <img src="assets/desktop-riscv64.png" width="400"><br>
      <b>RISC-V 64 desktop with Computer Properties and Calculator</b>
    </td>
    <td align="center">
      <img src="assets/desktop-loongarch64.png" width="400"><br>
      <b>LoongArch64 desktop with Computer Properties and Windows Task Manager</b>
    </td>
  </tr>
</table>

## Current implementation

- **Boot:** UEFI boot manager, a five-second default selection timeout, boot-policy handoff, advanced boot options, memory diagnostics, and startup animation. Availability of individual recovery actions depends on the underlying implementation.
- **Kernel:** process and thread management, scheduling, virtual memory, object handles, interrupt and exception handling, security tokens, and NT-style system-call dispatch. Architecture-specific paging and trap code lives under `crates/arch/`.
- **Storage and filesystems:** mounted-volume services connect the desktop and command environment to filesystem drivers. Explorer supports directory enumeration and implemented create, rename, delete, and file operations. NTFS, FAT32, and ext-family support have different feature limits; filesystem support is not equivalent to full Windows filesystem semantics.
- **Registry:** generated REGF SYSTEM, SOFTWARE, SAM, SECURITY, and DEFAULT hives; ASCII case-insensitive key/value lookup and machine-root aliases. Full Unicode registry comparison and complete Windows Configuration Manager behavior remain work in progress.
- **Desktop:** Aero-style composition, taskbar and Start menu, notification flyouts, window controls, eight-direction resizing, pointer handling, and a shared filesystem-backed Explorer. Shell icon resources are packaged into the system image.
- **Logon:** an enabled Administrator account with an empty password for the default interactive session, kernel authentication, and LogonUI-to-Explorer handoff.
- **Applications:** shared application code under `crates/desktop/src/applications/`, including Explorer, Notepad, Paint, Calculator, Task Manager, Command Prompt, and additional accessories. Editors and Paint have shared open/save dialogs. Some catalog entries are partial or explicitly deferred.
- **Command environment:** implemented filesystem, text, registry, and system commands, plus supported DiskPart and BCDEdit operations. This is a subset of Windows 7 commands; unsupported operations should return an error.
- **Display and devices:** framebuffer/boot-video presentation, VirtIO GPU basic display, VirtIO block/input devices, and experimental network, audio, USB, and other driver components. Aero rendering does not imply a complete WDDM or Direct3D driver.
- **Win32 and WOW64:** Rust libraries model NT/Win32 interfaces. The portable x86/x64 interpreter has checked guest memory, bounded execution, PE loading, ordinary DLL import linking, and executable TLS initialization for the initial thread. Native translation backends, DLL initialization/TLS lifecycle, broad Win32 coverage, and full WOW64 compatibility remain incomplete. Firefox installation and browsing are not verified.

## Build and run

Run commands from the repository root. The build tools create architecture-specific outputs under `build/<ARCH>/<FORMAT>/`.

### Host prerequisites

A Linux development host needs:

- Rustup, which selects the Rust and Cargo versions pinned in `rust-toolchain.toml`.
- GNU Make, Python 3 for validation scripts, and QEMU system emulators for the architectures being tested.
- OVMF for x86-64 and EDK2 firmware under `scripts/firmware/` for the other architectures. RISC-V also uses OpenSBI.
- Cross-binutils used by the firmware/PE build paths, particularly `riscv64-linux-gnu-*` and `loongarch64-linux-gnu-*`. The cross-linker configuration under `crates/boot/.cargo/` and `crates/winload/.cargo/` must match the host installation.
- `virt-fw-vars` from `virt-firmware` for preparing firmware boot entries. GTK is needed for the default graphical QEMU display.
- Host image utilities required by the selected build/validation path, such as `mtools`, `dosfstools`, `e2fsprogs`, `ntfs-3g`, and `qemu-img`.

Install the Rust targets used by the four build paths:

```sh
rustup target add \
  x86_64-unknown-none x86_64-unknown-uefi \
  aarch64-unknown-none aarch64-unknown-uefi \
  riscv64gc-unknown-none-elf loongarch64-unknown-none
```

### Check host and target code

Generate the desktop icon rasters once with `python3 scripts/generate-application-icons.py --missing-only` using Pillow. The PR workflow runs the same checks from a fresh checkout.

```sh
make check-host
make check-targets
make check-targets CHECK_ARCH=aarch64
```

`check-host` checks workspace libraries and the host resource tools that can run without the SP1 WIM. `check-targets` checks the kernel, desktop, Boot Manager and Winload binaries for all five architectures using their target ABIs. The MIPS64EL check builds `core` and `alloc` from the pinned `rust-src` component. Set `CARGO_CHECK_FLAGS=--offline` to use a populated Cargo cache. After preparing the SP1 inputs below, `cargo check --locked -p nt61-tools --all-targets --features with-nt61,testing` also checks the image tools on the host.

### Prepare build inputs

From a fresh checkout, provide the Windows 7 SP1 Ultimate zh-CN AMD64 `sources/install.wim` from a Windows ISO you are licensed to use. Keep the ISO and WIM outside the repository. The generator selects index `4` (build `6.1.7601.17514`) and verifies the WIM SHA-256 `1066ac545963f0f931a6ffd8fc1502ed3086e9dd1c60290e445035e443874d9b`. The reference ISO SHA-256 is `70cdfb0cdcbeb2659163e9417d5c242b37ae564da810e7da21dac5c8492ab72f`.

Use Python 3.11 or later and 7-Zip (`7z` or `7zz`). The baseline uses Python `3.14.6`, p7zip `16.02`, and Rust toolchain `nightly-2026-11-11`.

```sh
python3 -m venv .venv-nt61
. .venv-nt61/bin/activate
python -m pip install pefile==2024.8.26 pycdlib==1.22.0 Pillow==12.3.0
make prepare-build-inputs SP1_WIM=/absolute/path/to/install.wim
```

- `scripts/sp1-runtime-members.txt` selects WIM members. Preparation extracts them into a temporary directory and writes data-only metadata to `crates/tools/src/fs/sp1_reference.rs` and file fingerprints to `docs/desktop/baselines/win7-sp1-window-placement/original-fingerprints.json`. The generator prints both output hashes. Keep these outputs local.
- The same target restores missing `icon-*.rgba` and `icon.rgba` files beside their retained `icon.ico` sources under `crates/desktop/src/applications/`. See [desktop artwork provenance](docs/desktop/theme-license.md). The System panel logo is optional. When supplied locally, it must be a 157 × 151 RGBA image at `crates/desktop/src/applications/explorer/resources/shell/system-logo.rgba`.
- `build/build-inputs.json` records the reference identity, tool versions, generator commands, and SHA-256 digests of consumed and generated files. For Git checkouts it also records `HEAD` and a digest of tracked and non-ignored untracked files. Native CI checks the worktree digest before publishing its validation report. Archive the manifest with build and boot evidence. `BUILD_DIR` changes its output directory.

Prepare firmware:

```sh
make download-firmware
make check-firmware
```

The x86-64 `make run` path uses QEMU user networking (host NAT), a VirtIO network adapter and Intel HDA audio. Set `QEMU_NET_MODE=bridge` to explicitly use the host bridge, or `QEMU_NET_MODE=none` to disable networking. The snapshot-based desktop validation command below disables guest networking and does not require bridge setup. For a headless audio backend use `QEMU_AUDIO_BACKEND=none`.

### Start a desktop

```sh
# Default: x86-64, NTFS, VirtIO GPU, 8 GiB RAM, four virtual CPUs.
make run

# Other architectures use the same entry point.
make run ARCH=aarch64
make run ARCH=riscv64
make run ARCH=loongarch64
```

The default development image lets **Administrator** sign in with an empty password. Submit the empty password field on the login screen to enter the desktop. Right-click **Computer** and choose **Properties** to inspect the guest architecture. If an older development image predates the explicit blank-password policy, rebuild it before signing in with an empty password.

### Build a release account image

Set `NT61_ACCOUNT_PROFILE=release` and point `NT61_ADMIN_PASSWORD_FILE` to a private file outside the source and staging trees. The file must contain 12 to 32 printable, non-space ASCII characters, with an optional final newline.

```sh
NT61_ACCOUNT_PROFILE=release NT61_ADMIN_PASSWORD_FILE=/path/to/private/password \
    make build-ntfs ARCH=x86_64
```

The image stores a randomly salted SHA-256 credential in the project SAM hive and disables empty interactive passwords. Release packaging checks the staged SAM for this policy and an enabled Administrator credential before writing the disk image.

`make run` configures 8 GiB of QEMU RAM on every supported architecture, including MIPS64EL. The System page reports installed RAM; Task Manager reports the memory managed by the kernel, which excludes firmware reservations and memory-manager bookkeeping.

The normal display mode is `QEMU_GPU_MODE=safe` (VirtIO basic display). Use `QEMU_GPU_MODE=ramfb` for the firmware framebuffer path. The optional `gl` mode requires a suitable host graphics setup and does not establish Direct3D compatibility.

### Build without starting QEMU

```sh
make build ARCH=x86_64 FORMAT=ntfs
make build ARCH=aarch64 FORMAT=ntfs
make build ARCH=riscv64 FORMAT=ntfs
make build ARCH=loongarch64 FORMAT=ntfs
make build ARCH=mips64el FORMAT=ntfs

# Example: increase the system partition size in MiB.
make build ARCH=x86_64 FORMAT=ntfs SYSTEM_SIZE_MB=2048
```

The default system partition is 1,536 MiB (1.5 GiB) on x86-64, AArch64, RISC-V 64, and LoongArch64. The experimental MIPS64EL build uses its own boot image sizes.

`make system-pe` is an alias for the same architecture-aware build, not a separate x86-64 build.

### Native PE CI and Windows 7 API comparison

The **Native PE matrix** workflow builds x86-64, AArch64, RISC-V 64, LoongArch64 and experimental MIPS64EL on Linux x64 runners labeled `nt61-sp1`. Install the build prerequisites above, Python 3.11 or newer with `venv`, and the Rust nightly targets for the matrix. Keep the audited, locally licensed Windows 7 SP1 WIM outside the checkout and set the repository variable `NT61_SP1_WIM` to its absolute path on each runner.

Run the same job locally with an unused output directory whose parent already exists.

```sh
SP1_WIM=/absolute/path/to/install.wim bash scripts/run-native-ci.sh aarch64 build/ci-aarch64
```

The job checks PE headers under `esp/` and `system/`, then reads back the GPT disk and compares PE paths, machine types and SHA-256 hashes with staging. It puts the target architecture's `.dll`, `.sys`, `.exe`, `.drv` and `.efi` files in `reports/nt61-native-<arch>.zip` and verifies the archive against the audited manifest. Each job boots its disk in QEMU with four CPUs and verifies secondary CPU scheduling and desktop input. AArch64, RISC-V 64 and LoongArch64 also run native Ring 3 fixtures for named and ordinal imports, test the private virtual memory lifecycle, and verify that staging rejects both I386 and AMD64 DLLs. Startup must reject unresolved symbols, dependencies that cannot be relocated out of a collision, and DLLs that advertise TLS while native TLS is unsupported. Install the matching QEMU emulator, firmware, cross GCC and binutils on the runner.

`reports/validated.json` is written only after the runtime reports match the audited build and the final native ZIP is rechecked against the manifest. It records the disk, ZIP and build-input manifest SHA-256 digests. From a Git checkout it also identifies the source revision and whether the checkout contained changes. The non-MIPS desktop reports identify VirtIO GPU on x86-64 or firmware RAMFB on the other architectures. A RAMFB run does not verify VirtIO GPU or WDDM. The MIPS64EL desktop test boots the audited disk and verifies native `volmgr.sys` initialization and boot-sector I/O. A separate Ring 3 fixture on a disposable copy imports `NtClose` by ordinal, plus last-error and dynamic TLS functions by name. A native ZIP alone establishes PE architecture and integrity, not successful boot or API validation.

The workflow's `release-gate` downloads the five architecture artifacts and accepts them only when every report is clean, belongs to the same commit and workflow attempt, matches its build-input and disk manifests, includes every required guest check, and reproduces the report-file hashes. Re-run the complete workflow after a failed attempt; reports from different attempts are intentionally not combined. This gate validates the submitted source revision, not whether every generated image is byte-for-byte reproducible across toolchains or runners.

The four non-MIPS jobs run a native Ring 3 thread boundary fixture. It checks the PE32+ `ThreadBasicInformation` layout, thread handle access and lifetime, and fail-closed behavior for unavailable resume. It checks that process token opens require process query access, token handles keep their requested access, invalid token output pointers are rejected, and a thread without an impersonation token returns `STATUS_NO_TOKEN`. Process information queries and termination currently accept only the calling process; real handles must have the corresponding access rights. This is not yet a full process-rundown or SMP lifetime audit.

The AMD64 job also gates on a separate Ring 3 virtual memory fixture: private RW allocation, repeated RW/RX transitions with instruction-cache synchronization, release, and safe rejection of invalid user pointers. These checks do not depend on file, registry, or GUI API fixtures.

Arm64, RISC-V 64 and LoongArch64 disk and ISO builds include only native PE files by default. Use a fresh staging directory when changing an existing BTL build to native-only. To build a disk for explicit user-mode binary translation, pass `--with-btl-runtime` to `build-tool --build all`. The I386 and AMD64 guest libraries are staged under `Windows/SysWOW64` and `Windows/SysX64` respectively on those hosts, never in native `System32`. Guest namespaces accept only Win32 GUI and console PE subsystems and exclude drivers (`.sys`) and boot images (`.efi`). The native ZIP excludes both guest directories. The x86-64 disk keeps AMD64 runtime libraries in `System32` and I386 runtime libraries in `SysWOW64`, including separate `rpcrt4.dll` and `winmm.dll` in each directory. MIPS64EL does not package a BTL runtime.

The packaged `rpcrt4.dll` supports UUIDs, RPC string bindings and OLE task-memory allocation, but does not provide NDR marshalling or RPC transports. The packaged `winmm.dll` supports clock queries, version queries and FOURCC conversion for the installed Western ANSI profile. Timer-resolution requests do not change the kernel tick; multimedia timer callbacks and audio/MIDI streaming are not implemented.

The x86-64 job compares export names, ordinals and forwarding metadata against the Windows 7 SP1 DLLs and kernel. `scripts/win7-api-contracts.json` defines the export subset enforced by CI, and `scripts/win7-api-reference.json` pins the original image hashes. Separate leaf probes exercise selected kernel, RPC, multimedia and process version routines in an emulator. The probes compare return values, pointer offsets and writes to caller-owned storage where applicable. The storage-driver import check verifies resolution against providers read back from the disk; it does not load the original drivers or exercise the WDM ABI. A separate comparison runs 12 `TlsGetValue`/`TlsSetValue` cases against original AMD64 `KernelBase.dll` and `ntdll.dll` code under Unicorn and compares the results and last-error values with the NT61 Ring 3 fixture. The reference uses a synthetic TEB with preallocated expansion slots. Windows heap allocation, `TlsAlloc`/`TlsFree` and a full Windows 7 boot are outside this fixture's scope.

The native bootstrap loader maps same-architecture System32 DLL dependencies into each process. It prepares the static import graph, resolves named, ordinal and forwarded exports, and can apply PE32+ DIR64 fixups when preferred ranges collide. The thread fixture imports `TlsAlloc`, `TlsFree`, `TlsGetValue`, `TlsSetValue`, `GetLastError` and `SetLastError` from the audited native `kernel32.dll`; it checks index exhaustion and reuse, full-width thread-local values, and last-error handling. Native dynamic TLS is separate from PE static TLS. The native loader checks static TLS template bounds, zero fill, index storage and callback targets before it maps an image. Malformed directories and valid directories requiring an unsupported lifecycle are rejected separately. Native dynamic DLL loading, delay imports, per-thread static TLS installation and module callbacks remain unsupported. The BTL loader manages guest DLL and TLS lifecycle separately.

The boot session is currently supervised in the kernel. `smss.exe`, `csrss.exe`, `wininit.exe`, `services.exe` and `lsass.exe` have native failure-exit entry points, not independent implementations of the Windows services. `bootvid.dll` is metadata-only.

Native `NtAllocateVirtualMemory`, `NtFreeVirtualMemory`, `NtProtectVirtualMemory`, and private `NtQueryVirtualMemory` use the current process's anonymous allocation table and hardware page tables. This implementation uses a dedicated private address range and supports reserve, commit, decommit, release, and ordinary page permissions. Cross-process handles, guard pages, copy-on-write, top-down allocation, and full image or section query semantics remain unsupported.

Native `NtOpenThread` can open the calling thread by its client ID, and `NtQueryInformationThread` reports its basic information using the PE32+ ABI. Handles are scoped to the process and granted access. Native secondary thread creation, termination, suspension, and context editing fail explicitly pending user-stack, per-thread TEB, dispatch, and teardown support.

Native process handles are scoped to their owning process. `NtOpenProcess` and `NtTerminateProcess` currently operate only on the caller's process. The kernel rejects unsupported inheritance and parent selection, and rolls back process creation if it cannot return the handle to the caller. Waiting on process handles and retaining exited process objects are not implemented.

Native `NtFlushBuffersFile` submits `IRP_MJ_FLUSH_BUFFERS` to the file's bound device, and the NTFS system volume writes dirty sectors back to a uniquely identified backing device. Write or final device-flush failures leave all dirty sectors pending for retry. The AMD64 guest test can flush ACL changes, kill QEMU without a guest shutdown (`--check-file-security --power-cut-after-acl`), and reboot a copy of the retained NTFS disk (`--file-security-readback`) to verify the changed and neighboring descriptors. This checks durability **after** a successful flush, not recovery from a cut during metadata writes. NTFS `$LogFile` replay and metadata transaction atomicity are not implemented. Do not use these images for sole copies of data.

### Image formats

`FORMAT` accepts `ntfs`, `fat32`, `ext4`, `refs`, `qcow2`, `ramfs` (also `img`), and `iso`. For example:

```sh
make run ARCH=x86_64 FORMAT=fat32
make build ARCH=aarch64 FORMAT=ext4
make build ARCH=riscv64 FORMAT=qcow2
make build ARCH=loongarch64 FORMAT=iso
```

QCOW2 is a container format. RAMFS/IMG and ISO use RAM-backed boot paths. The current `refs` implementation is a **project-specific experimental format**, not interoperable Microsoft ReFS. The screenshots above validate NTFS desktop boots only; they do not certify every architecture/format combination.

Build outputs include the image under `build/<ARCH>/<FORMAT>/images/`, the staged system files under `build/<ARCH>/<FORMAT>/system/`, and the EFI system partition tree under `build/<ARCH>/<FORMAT>/esp/`. Normal run logs are written to `build/<ARCH>/<FORMAT>/images/serial_<ARCH>_<FORMAT>.log`.

### Experimental MIPS64EL UEFI boot

For QEMU `loongson3-virt` with `Loongson-3A4000`, MIPS64EL uses the existing `nt61-boot` and `nt61-winload` binaries and the shared `nt61-init` kernel entry. Target selection uses the existing `arch::current` modules. The firmware ABI, entry assembly, and linker scripts live in `crates/arch/src/arch/mips64el/boot/`.

With Rust nightly and `rust-src`, MIPS64EL GNU binutils, `qemu-system-mips64el`, Python 3, `curl`, `dosfstools`, `mtools`, and `sgdisk` installed, run:

```sh
make build-mips64el-probe  # Write EFI applications, BCD, and the probe disk
make run-mips64el-probe    # Open the QEMU boot menu
make test-mips64el-probe   # Check default BCD selection and handoff
```

The probe writes to `build/mips64el/uefi/`. Its `images/disk.img` is a two-partition GPT/FAT32 disk. The staged `esp/` contains `EFI/BOOT/BOOTMIPS.EFI`, `EFI/Microsoft/Boot/bootmgfw.efi`, and `EFI/Microsoft/Boot/BCD`; the staged `system/` contains `Windows/System32/winload.efi` and a separate `ntoskrnl.exe` containing the probe. The BCD contains four entries, has a five-second timeout, and points to the system partition in this image.

QEMU uses the pinned `loongson-community/firmware-nonfree` BIOS to load the EFI application from disk without `-kernel`. The boot manager shares the BCD search order, hive parser, and graphical menu renderer across MIPS64EL and the other UEFI targets. Winload uses the same system paths for `ntoskrnl.exe` and the registry hives on each architecture. To compare 1024×768 screenshots with the current x86-64 build, run `make test-mips64el-menu` with `qemu-system-x86_64`, OVMF, and Rust nightly's `x86_64-unknown-uefi` target installed. Screenshots and input logs are saved in `build/mips64el/uefi/images/menu-test/`.

Only the probe targets package the handoff probe; they pass `BootInfo` to the probe, not to the NT kernel. Windows Memory Diagnostic and most F8 actions are shown but do not run on MIPS64EL. The menu and probe tests do not validate the desktop, user-mode binary translation in NT, or physical Loongson machines.

`make run ARCH=mips64el FORMAT=fat32` and `FORMAT=ntfs` both use a FAT32 ESP and put Windows on a separate system partition of the selected format. The firmware starts the boot manager, which reads the BCD and checks that the selected `winload.efi` is a native MIPS64EL EFI application before starting it through firmware. Winload maps the native `ntoskrnl.exe` and `hal.dll` from that system partition before handing off to the kernel. The desktop images (Explorer, LogonUI, and application host) are also built for MIPS64EL, not copied from x86-64. `build/mips64el/<format>/` uses the same `esp/`, `system/`, and `images/` layout as x86-64. Cargo intermediates and the pinned firmware cache live in `target/nt61-mips64el/` by default. For kernel-port development, you can package separately supplied inputs:

```sh
make run ARCH=mips64el MIPS64EL_KERNEL_ELF=/path/to/kernel.elf \
  MIPS64EL_SYSTEM_FAT=/path/to/system.fat
```

The ELF must use the loader's MIPS64EL KSEG0 load layout and `BootInfo` entry ABI. The system input is a 64–128 MiB FAT32 partition image (not a GPT disk) with a staged NT system and room for the loader, kernel and HAL. Without a supplied system volume, the default sizes are 80 MiB for FAT32 and 96 MiB for NTFS. `make build ARCH=mips64el` packages the same inputs through `nt61-tools`' `build-tool` without launching QEMU. Keep the source volume outside the generated trees.

Boot parity means equivalent stages and hardware-appropriate components, not identical driver inventories. Each system partition uses native images for its own ISA; `intelppm.sys` is built, packaged, and selected by winload only on x86-64. x86/x64 guest libraries, when staged for translation on a non-x86-64 target, live separately under `Windows/SysWOW64` and `Windows/SysX64`. On `loongson3-virt`, the Goldfish RTC and PCI Intel HDA PCM playback run through code linked into the kernel. Mapping the native `hal.dll` does not mean its exports are called.

MIPS64EL, AArch64, RISC-V64, and LoongArch64 each build an independent native `volmgr.sys`. Winload rejects the wrong PE machine type and maps the file without running it. The kernel checks its `BOOT_START` service configuration, registers the driver, calls `DriverEntry` inside the image, and submits system-volume reads through its `IRP_MJ_READ` dispatch. This first native driver reads the boot volume snapshot captured by Winload; it does not replace a physical storage controller or migrate the rest of the driver inventory. Its versioned kernel service table is a project ABI, not the Windows WDM ABI.

The normal MIPS64EL VM starts four cores and defaults to 8 GiB of RAM. To change the guest RAM, pass an integer `MIPS64EL_MEMORY_GIB` from 2 to 192, for example `make run ARCH=mips64el MIPS64EL_MEMORY_GIB=8`. The QEMU MMIO hole does not count toward installed RAM. The four-core firmware path uses multi-threaded TCG; QEMU may warn that this MIPS accelerator is not fully supported. This is a QEMU configuration, not a hardware certification for a physical Loongson board.

On the default image, press Enter at LogonUI to sign in as `Administrator` (empty password). `make test-mips64el-desktop` boots a fresh image through the firmware with four cores and 4 GiB of RAM, verifies native PE images, checks the RTC and advancing system time, and captures non-silent HDA playback. It checks four-core dispatch, spinlock contention, remote TLB invalidation, bootstrap heap mapping and PFN reservation, and at least 2 GiB of free RAM with a read/write above the 4 GiB physical address. It also signs in with the emulated keyboard and opens Start and System Properties with the emulated tablet. Logs, screenshots, and the captured WAV are saved in `build/desktop-validation/mips64el-*/`. To rebuild and verify the image and serial log in the normal output tree instead of a temporary directory, run `python3 scripts/test-mips64el-desktop.py --build-dir build`.

## Validation

After building the relevant images and preparing their firmware, run the desktop smoke test against isolated QEMU snapshots:

```sh
for arch in x86_64 aarch64 riscv64 loongarch64; do
  make prepare-firmware ARCH="$arch" FORMAT=ntfs || exit
done

python3 scripts/test-desktop-boot.py \
  x86_64 aarch64 riscv64 loongarch64 \
  --gpu virtio --cpus 4 --jobs 1 --timeout 600
```

The test records serial output and framebuffer captures under `build/desktop-validation/`. The optical loading bar follows bytes read, and the startup animation advances while Winload and the kernel load the system. Playback ends when LogonUI can present its first frame or when the normal CMD target is ready. The English Windows 7 Ultimate SP1 x64 installation media and installed guest provide the visual references for startup, session screens, Control Panel and the Start menu. [Boot animation report](reports/boot-desktop-multiarch.md#四架构开机动画) · [Desktop architecture](docs/desktop/architecture.md) · [Control Panel](docs/desktop/control-panel.md)

For non-x86-64 FAT32 and NTFS images the test also requires native `volmgr.sys` mapping, successful kernel registration, and a completed boot-sector read, in that order before the desktop. Use `--memory-gib 4` with the isolated QEMU launcher to verify the 4 GiB configuration. MIPS64EL uses `make test-mips64el-desktop ARCH=mips64el FORMAT=fat32` or `FORMAT=ntfs`. Use `--shell-ui`, `--window-resize`, `--explorer-vfs`, `--document-applications`, or `--display-integrity` for additional focused checks. Resource requirements increase with `--jobs`.

A focused registry packaging regression uses the kernel hive parser to validate generated system hives:

```sh
cargo test -p nt61-tools --test system_registry
```

## Repository layout

```text
.
├── Cargo.toml                  Rust workspace
├── Makefile                    Build and QEMU entry points
├── assets/                     README screenshots
├── crates/
│   ├── init/                   Kernel entry binaries and integration crate
│   ├── arch/                   Architecture code and portable guest interpreter
│   ├── abi/                    Shared ABI and desktop service definitions
│   ├── boot-types/             Boot handoff structures and policies
│   ├── boot/                   UEFI boot manager
│   ├── bootfs/                 Shared boot filesystem readers
│   ├── winload/                NT-style OS loader
│   ├── boot-driver/            Boot-time driver payload
│   ├── ntoskrnl/               Executive, memory, processes, objects, security
│   ├── hal/                    Hardware abstraction
│   ├── drivers/                Storage, input, video, network, other devices
│   ├── fs/                     Mounted volumes and filesystem implementations
│   ├── registry/               Configuration Manager and hive parsing
│   ├── netstack/               Network protocols
│   ├── crypto/                 Cryptographic primitives
│   ├── loader/                 Image loading
│   ├── desktop/                Shell, composition, controls, and UI resources
│   │   └── src/applications/   Shared built-in application implementations
│   ├── libs/                   NT/Win32 compatibility libraries
│   ├── subsystems/             Win32k and WOW64 components
│   ├── system/                 Session/services processes and command backend
│   ├── userland/               User runtime and command entry points
│   └── tools/                  Image builder, PE/resource packaging, tests
├── resources/                  Fonts and other shared inputs
├── scripts/                    Firmware preparation and validation tools
└── docs/                       Technical documentation
```

## Compatibility goals and limitations

The reference version is Windows 7 SP1 / NT 6.1.7601. Matching executable names, registry values, window layouts, and API signatures is only part of that goal. Many APIs and drivers remain partial, and some packaged DLL exports are placeholders. Cross-architecture native application execution, x86/x64 translation, SMP stability, network protocols, graphics acceleration, and persistent filesystem semantics need continued validation with real workloads.

Applications whose dependencies are unavailable are listed in `crates/desktop/src/applications/catalog.rs` as deferred.

## Contributing and licensing

Keep changes focused, run the checks relevant to the subsystem, and test affected architecture builds. Include reproduction steps and serial logs for boot or driver failures; keep generated images, logs, and temporary tools outside source commits.

See [LICENSE](LICENSE) for the repository license. Application artwork attribution and source information are retained under `crates/desktop/assets/applications/`. Other bundled resources and firmware may have their own licensing terms; review them before redistribution.
