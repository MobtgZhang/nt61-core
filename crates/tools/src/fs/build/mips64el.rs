use super::{
    build_boot, build_kernel, build_winload, get_build_dir, get_workspace_root, locked_cargo,
};
use crate::error::{BuildError, Result};
use crate::fs::{
    elf_to_pe::{elf_to_native_dll, elf_to_native_pe, elf_to_pe, machine_ids_for},
    image,
    pe_exports::append_exports_from_elf,
    system::SystemBuilder,
    Fat32Image,
};
use crate::{hive_gen, logger as log};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

pub const KERNEL_TARGET: &str = "crates/arch/src/arch/mips64el/mips64el-unknown-none.json";
const KERNEL_TRIPLE: &str = "mips64el-unknown-none";
pub(super) const FIRMWARE_TARGET: &str = "mips64el-unknown-linux-gnuabi64";
const ESP_SIZE_MIB: u32 = 64;
const MAX_SYSTEM_SIZE_MIB: u32 = 128;
const MIB: u64 = 1024 * 1024;
const LINK_ARGS: &[&str] = &[
    "-C",
    "linker-flavor=ld",
    "-C",
    "link-arg=-static",
    "-C",
    "link-arg=-no-pie",
    "-C",
    "link-arg=--build-id=none",
    "-C",
    "link-arg=-zmax-page-size=4096",
];
const BUILD_STD: &[&str] = &[
    "-Zbuild-std=core,alloc",
    "-Zbuild-std-features=compiler-builtins-mem",
];

fn cargo_dir() -> PathBuf {
    absolute_env_path("MIPS64EL_CARGO_DIR").unwrap_or_else(|| {
        absolute_env_path("CARGO_TARGET_DIR")
            .unwrap_or_else(|| get_workspace_root().join("target"))
            .join("nt61-mips64el")
    })
}

fn absolute_env_path(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(|value| {
            env::current_dir()
                .unwrap_or_else(|_| get_workspace_root())
                .join(value)
        })
}

pub(super) fn linker() -> String {
    env::var("MIPS64EL_LD").unwrap_or_else(|_| "mips64el-linux-gnuabi64-ld".into())
}

fn linker_script(name: &str) -> PathBuf {
    get_workspace_root()
        .join("crates/arch/src/arch/mips64el/boot")
        .join(name)
}

fn run(command: &mut Command, step: &str) -> Result<()> {
    let status = command.status()?;
    if !status.success() {
        return Err(BuildError::ImageCreateFailed(format!("{step}: {status}")));
    }
    Ok(())
}

pub(super) fn configure_kernel(
    command: &mut Command,
    check: bool,
    binary: &str,
) -> Result<PathBuf> {
    let directory = cargo_dir().join("kernel");
    command
        .env("CARGO_TARGET_DIR", &directory)
        .env("CARGO_PROFILE_RELEASE_LTO", "false")
        .args(["--bin", binary, "-Zjson-target-spec"])
        .args(BUILD_STD);
    if !check {
        let script = linker_script("kernel.ld");
        command
            .args(["--", "-C", &format!("linker={}", linker())])
            .args(LINK_ARGS);
        if binary == "hal_dll" {
            command.args(["-C", "link-arg=--defsym=NT61_LINK_HAL=1"]);
        }
        command.args(["-C", &format!("link-arg=-T{}", script.display())]);
    }
    Ok(directory.join(KERNEL_TRIPLE).join("release").join(binary))
}

pub(super) fn build_firmware(binary: &str) -> Result<PathBuf> {
    let workspace = get_workspace_root();
    let directory = cargo_dir().join("efi");
    log::section(&format!("Building {binary}"));
    run(
        locked_cargo("rustc")
            .current_dir(&workspace)
            .env("CARGO_TARGET_DIR", &directory)
            .env("CARGO_ENCODED_RUSTFLAGS", "-Ctarget-feature=+soft-float")
            .env("CARGO_PROFILE_RELEASE_LTO", "false")
            .env("CARGO_PROFILE_RELEASE_OPT_LEVEL", "s")
            .args([
                "-p",
                binary,
                "--features",
                "mips64el",
                "--release",
                "--target",
                FIRMWARE_TARGET,
                "--bin",
                binary,
            ])
            .args(BUILD_STD)
            .args(["--", "-C", &format!("linker={}", linker())])
            .args(LINK_ARGS)
            .args([
                "-C",
                "relocation-model=pic",
                "-C",
                "link-arg=--emit-relocs",
                "-C",
                &format!("link-arg=-T{}", linker_script("efi.ld").display()),
            ]),
        binary,
    )?;
    let elf = directory.join(FIRMWARE_TARGET).join("release").join(binary);
    let efi = elf.with_extension("efi");
    run(
        Command::new("python3")
            .arg(workspace.join("scripts/pack-mips64el-efi.py"))
            .arg(elf)
            .arg(&efi),
        "convert firmware application to PE32+",
    )?;
    super::super::esp::read_native_efi_application(&efi, machine_ids_for("mips64el").pe_machine)?;
    Ok(efi)
}

fn stage_desktop(destination: &Path) -> Result<()> {
    let workspace = get_workspace_root();
    let directory = cargo_dir().join("user");
    log::section("Building native desktop applications");
    run(
        locked_cargo("build")
            .current_dir(&workspace)
            .env("CARGO_TARGET_DIR", &directory)
            .env("CARGO_PROFILE_RELEASE_LTO", "false")
            .env("CARGO_TARGET_MIPS64EL_UNKNOWN_NONE_LINKER", linker())
            .args([
                "--release",
                "-p",
                "nt61-desktop",
                "--bin",
                "explorer",
                "--bin",
                "logonui",
                "--bin",
                "application-host",
                "--target",
                KERNEL_TARGET,
                "-Zjson-target-spec",
            ])
            .args(BUILD_STD),
        "build native desktop applications",
    )?;
    for (binary, path) in [
        ("explorer", "Windows/explorer.exe"),
        ("logonui", "Windows/System32/logonui.exe"),
        ("application-host", "Windows/System32/application-host.exe"),
    ] {
        let elf = directory.join(KERNEL_TRIPLE).join("release").join(binary);
        write_pe(&elf, &destination.join(path), false)?;
    }
    super::super::copy::copy_dir_recursive(
        &workspace.join("crates/desktop/assets/windows7/sounds"),
        &destination.join("Windows/Media"),
    )?;
    Ok(())
}

fn write_pe(input: &Path, output: &Path, kernel: bool) -> Result<()> {
    let elf = fs::read(input)?;
    let pe = if kernel {
        elf_to_native_pe(&elf, "mips64el")
    } else {
        elf_to_pe(&elf, "mips64el")
    }
    .ok_or_else(|| BuildError::PeError(format!("invalid MIPS64EL ELF: {}", input.display())))?;
    fs::write(output, pe)?;
    Ok(())
}

fn stage_hal(system32: &Path) -> Result<()> {
    let elf = fs::read(super::compile_kernel_binary(
        KERNEL_TARGET,
        false,
        "hal_dll",
    )?)?;
    let mut pe = elf_to_native_dll(&elf, "mips64el")
        .ok_or_else(|| BuildError::PeError("invalid MIPS64EL HAL ELF".into()))?;
    append_exports_from_elf(
        &mut pe,
        &elf,
        "hal.dll",
        nt61_boot_types::native_exports::HAL_EXPORTS,
    )
    .map_err(|error| BuildError::PeError(format!("hal.dll: {error}")))?;
    fs::write(system32.join("hal.dll"), super::refresh_pe_checksum(pe))?;
    Ok(())
}

fn extract_system(image: &Fat32Image, directory: &Path, prefix: &str) -> Result<()> {
    fs::create_dir_all(directory)?;
    for (name, is_dir) in image.list_dir(prefix)? {
        if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\']) {
            return Err(BuildError::InvalidFormat(format!(
                "invalid FAT32 name: {name:?}"
            )));
        }
        if name.eq_ignore_ascii_case("nt61rtc.sys") || name.eq_ignore_ascii_case("nt61pcm.dll") {
            continue;
        }
        let output = directory.join(&name);
        let path = format!("{prefix}/{name}");
        if is_dir {
            extract_system(image, &output, &path)?;
        } else {
            fs::write(output, image.read_file(&path)?)?;
        }
    }
    Ok(())
}

pub(super) fn full_build(build_dir: &Path, format: &str, mut size_mb: u32) -> Result<PathBuf> {
    let filesystem = match format {
        "fat32" => image::DualPartitionFs::Fat32All,
        "ntfs" => image::DualPartitionFs::Fat32EspNtfsSystem,
        _ => {
            return Err(BuildError::InvalidParam(
                "MIPS64EL supports FAT32 or NTFS system volumes".into(),
            ))
        }
    };
    if !(64..=MAX_SYSTEM_SIZE_MIB).contains(&size_mb) {
        return Err(BuildError::InvalidParam(
            "MIPS64EL requires a 64–128 MiB system volume".into(),
        ));
    }
    fs::create_dir_all(build_dir)?;
    let output = get_build_dir(&build_dir.canonicalize()?);
    let source = absolute_env_path("MIPS64EL_SYSTEM_FAT")
        .map(|path| path.canonicalize())
        .transpose()?;
    if let Some(source) = &source {
        if source.starts_with(&output.esp)
            || source.starts_with(&output.system)
            || *source == output.images.join("disk.img")
        {
            return Err(BuildError::InvalidParam(
                "MIPS64EL_SYSTEM_FAT must be separate from generated output".into(),
            ));
        }
        let metadata = fs::metadata(source)?;
        let bytes = metadata.len();
        if !metadata.is_file()
            || bytes % 512 != 0
            || bytes < 64 * MIB
            || bytes > u64::from(MAX_SYSTEM_SIZE_MIB) * MIB
        {
            return Err(BuildError::InvalidParam(
                "MIPS64EL_SYSTEM_FAT must be a 64–128 MiB FAT32 partition image".into(),
            ));
        }
        size_mb = bytes.div_ceil(MIB) as u32;
    }
    let kernel = match absolute_env_path("MIPS64EL_KERNEL_ELF") {
        Some(input) => input,
        None => build_kernel(KERNEL_TARGET)?,
    };
    let boot = build_boot(FIRMWARE_TARGET)?;
    let winload = build_winload(FIRMWARE_TARGET)?;
    let staging = tempfile::tempdir_in(build_dir)?;
    let staged = get_build_dir(staging.path());
    let system32 = staged.system.join("Windows/System32");
    if let Some(source) = source {
        extract_system(
            &Fat32Image::from_bytes(&fs::read(source)?)?,
            &staged.system,
            "",
        )?;
        for required in [
            "Windows/explorer.exe",
            "Windows/System32/logonui.exe",
            "Windows/System32/config/SYSTEM",
        ] {
            if !staged.system.join(required).is_file() {
                return Err(BuildError::MissingFile(required.into()));
            }
        }
    } else {
        let system = SystemBuilder::new(&staged.system)?;
        system.create_structure()?;
        system.prepare_system_media()?;
        system.write_registry_hives()?;
        stage_desktop(&staged.system)?;
    }
    write_pe(&kernel, &system32.join("ntoskrnl.exe"), true)?;
    stage_hal(&system32)?;
    super::generate_win32_dlls(&system32, "mips64el", false)?;
    super::stage_native_boot_drivers("mips64el", &system32)?;
    fs::copy(winload, system32.join("winload.efi"))?;

    let esp =
        super::super::esp::EspBuilder::new(&staged.esp, "mips64el")?.with_boot_efi(Some(&boot))?;
    esp.create_structure()?;
    esp.copy_boot_manager()?;
    let guid = crate::fs::new_guid_v4();
    let system_lba = image::DUAL_ESP_START_LBA + u64::from(ESP_SIZE_MIB) * (MIB / 512);
    let device = hive_gen::bcd_partition_device(
        *guid.as_bytes(),
        2,
        system_lba,
        u64::from(size_mb) * (MIB / 512),
    );
    super::super::esp::EspBuilder::write_bcd_file(
        &staged.esp,
        &hive_gen::build_bcd_for_partition(5, &device),
    )?;

    let sam = hive_gen::staged_release_sam(&staged.system)?;
    super::super::original_gate::validate_trees(&staged.esp, &staged.system)?;
    super::validate_native_images(&staged.esp, &staged.system, "mips64el", false)?;
    let staged_disk = staging.path().join("disk.img");
    image::create_dual_partition_image_with_system_guid(
        &staged_disk,
        ESP_SIZE_MIB,
        size_mb,
        &staged.esp,
        &staged.system,
        filesystem,
        guid.to_bytes_le(),
    )?;
    if let Some(expected) = sam {
        super::verify_disk_release_sam(&staged_disk, &expected)?;
    }
    fs::create_dir_all(&output.images)?;
    for (source, destination) in [(staged.esp, output.esp), (staged.system, output.system)] {
        if destination.exists() {
            fs::remove_dir_all(&destination)?;
        }
        fs::rename(source, destination)?;
    }
    let disk = output.images.join("disk.img");
    fs::rename(staged_disk, &disk)?;
    Ok(disk)
}
