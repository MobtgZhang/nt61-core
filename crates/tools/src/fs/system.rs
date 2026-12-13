//! System-partition Builder Module
//!
//! Builds the Windows 7 system partition (`C:`), the NTFS volume that
//! holds the operating-system image. The real NT6.1.7601 layout is:
//!
//! ```text
//! C:\Windows\
//!     System32\
//!         ntoskrnl.exe                <- kernel image
//!         hal.dll                     <- hardware abstraction layer
//!         winload.efi                 <- OS loader (EFI)
//!         config\                     <- registry hives
//!             SYSTEM, SOFTWARE, SAM,
//!             SECURITY, DEFAULT, BCD-Template
//!         drivers\                    <- boot-time driver store
//!             *.sys
//!     SysWOW64\                       <- 32-bit subsystem (WoW64)
//!         ...
//!     Boot\                           <- additional boot files
//!         Fonts\
//!         PCAT\
//!     Fonts\
//!     Help\
//!     ...
//! C:\Program Files\
//! C:\Users\
//! ```
//!
//! The builder only populates the boot-critical subset (the kernel,
//! the HAL, the OS loader, the registry hives, and the driver store).
//! Everything else is left for the runtime to materialise.

use crate::error::Result;
use crate::logger as log;
use std::path::{Path, PathBuf};

// =====================================================================
// Windows 7 system partition layout (relative to volume root)
// =====================================================================

const SYSTEM_STRUCTURE: &[(&str, bool)] = &[
    // Top-level Windows directories that exist on a real NT6.1 install.
    ("Windows", true),
    ("Windows/System32", true),
    ("Windows/System32/config", true),
    ("Windows/System32/drivers", true),
    ("Windows/SysWOW64", true),
    ("Windows/Boot", true),
    ("Windows/Boot/Fonts", true),
    ("Windows/Boot/PCAT", true),
    ("Windows/Boot/Diagnostics", true),
    ("Windows/Fonts", true),
    ("Windows/Media", true),
    ("Windows/Help", true),
    ("Windows/inf", true),
    ("Windows/Logs", true),
    ("Windows/Prefetch", true),
    ("Windows/Repair", true),
    ("Windows/Resources", true),
    ("Windows/security", true),
    ("Windows/servicing", true),
    ("Windows/System", true),
    ("Windows/Temp", true),
    ("Windows/tracing", true),
    ("Windows/Web", true),
    ("Windows/winhlp32", true),
    ("Program Files", true),
    ("Program Files (x86)", true),
    ("ProgramData", true),
    ("ProgramData/Microsoft/Windows/Start Menu/Programs", true),
    ("Users", true),
    ("Users/Public/Desktop", true),
    ("Users/Administrator", true),
    ("Users/Administrator/Desktop", true),
    ("Users/Administrator/Documents", true),
    ("Users/Administrator/Downloads", true),
    ("Users/Administrator/Pictures", true),
    ("Users/Administrator/Music", true),
    ("Users/Administrator/Videos", true),
    ("Users/Administrator/AppData", true),
    ("Users/Administrator/AppData/Local", true),
    ("Users/Administrator/AppData/Local/Temp", true),
    ("Users/Administrator/AppData/Roaming", true),
    (
        "Users/Administrator/AppData/Roaming/Microsoft/Windows/Start Menu/Programs",
        true,
    ),
];

// =====================================================================
// System Builder
// =====================================================================

/// Builder for an NT6.1.7601 system partition tree.
pub struct SystemBuilder {
    output_dir: PathBuf,
    kernel: Option<PathBuf>,
    hal: Option<PathBuf>,
    winload: Option<PathBuf>,
    drivers: Vec<PathBuf>,
    extra_files: Vec<(String, PathBuf)>,
}

impl SystemBuilder {
    /// Create a new system builder rooted at `output_dir` (the volume
    /// root, e.g. `build/system/`).
    pub fn new(output_dir: &Path) -> Result<Self> {
        Ok(Self {
            output_dir: output_dir.to_path_buf(),
            kernel: None,
            hal: None,
            winload: None,
            drivers: Vec::new(),
            extra_files: Vec::new(),
        })
    }

    /// Path to `ntoskrnl.exe` (the kernel image).
    pub fn with_kernel(mut self, path: Option<&Path>) -> Self {
        self.kernel = path.map(|p| p.to_path_buf());
        self
    }

    /// Path to `hal.dll`.
    pub fn with_hal(mut self, path: Option<&Path>) -> Self {
        self.hal = path.map(|p| p.to_path_buf());
        self
    }

    /// Path to `winload.efi` (the OS loader).
    pub fn with_winload(mut self, path: Option<&Path>) -> Self {
        self.winload = path.map(|p| p.to_path_buf());
        self
    }

    /// Register one or more driver files (will be copied to
    /// `Windows\System32\drivers\<basename>`).
    pub fn with_driver<P: AsRef<Path>>(mut self, path: P) -> Self {
        self.drivers.push(path.as_ref().to_path_buf());
        self
    }

    /// Register an arbitrary file at an explicit volume-relative path.
    pub fn add_file<P: AsRef<Path>>(mut self, relative_path: &str, source: P) -> Self {
        self.extra_files
            .push((relative_path.to_string(), source.as_ref().to_path_buf()));
        self
    }

    /// Register `autoexec.bat` to be copied to multiple locations:
    ///
    ///  * `/autoexec.bat` (the legacy NT 6.1 root location — the
    ///    kernel-side `cmd.exe` shim falls back to this if the
    ///    `system/tests/` location is missing)
    ///  * `/tests/autoexec.bat` (used by the kernel-side interactive
    ///    CMD shell when the user types `tests\autoexec.bat` at the
    ///    prompt)
    ///  * `/system/tests/autoexec.bat` — the canonical Win7 system
    ///    layout location. This is what `cmd.exe`'s hand-coded
    ///    `SYS_RUN_AUTOEXEC` syscall passes to the kernel, so the
    ///    user-mode `C:\Windows\System32\cmd.exe` actually finds the
    ///    file at runtime.
    pub fn add_autoexec_bat<P: AsRef<Path>>(mut self, source: P) -> Self {
        let path = source.as_ref().to_path_buf();
        self.extra_files
            .push(("autoexec.bat".to_string(), path.clone()));
        self.extra_files
            .push(("tests/autoexec.bat".to_string(), path.clone()));
        self.extra_files
            .push(("system/tests/autoexec.bat".to_string(), path));
        self
    }

    /// Create the directory skeleton for the system partition.
    pub fn create_structure(&self) -> Result<()> {
        log::info("Creating system partition directory structure...");
        for (path, _) in SYSTEM_STRUCTURE {
            let full_path = self.output_dir.join(path);
            crate::fs::dir::create_dir_all(&full_path)?;
            log::debug(&format!("Created: {}", path));
        }
        Ok(())
    }

    /// Install the OS loader, kernel, and HAL at their canonical paths.
    ///
    /// IMPORTANT: this function deliberately does **not** copy
    /// `ntoskrnl.exe` or `hal.dll`. Both files are produced by
    /// `nt61_tools::build_esp::generate_pe_files`, which calls
    /// `fs::build::build_system_images` and writes the on-disk PE
    /// images *before* this function runs. Copying the kernel
    /// ELF or the winload EFI binary over those PE files here
    /// would clobber them, which is exactly the failure mode the
    /// original `serial.log` showed (`ntoskrnl.exe: PE header
    /// parse failed`).
    ///
    /// We still copy `winload.efi` here because the OS loader is
    /// not produced by `system_image`; it is the host-built
    /// EFI application that needs to land at
    /// `C:\Windows\System32\winload.efi`.
    pub fn copy_kernel_artifacts(&self) -> Result<()> {
        let sys32 = self.output_dir.join("Windows/System32");
        for required in ["ntoskrnl.exe", "hal.dll"] {
            let dest = sys32.join(required);
            if !dest.exists() {
                return Err(crate::error::BuildError::MissingFile(format!(
                    "required kernel artifact was not generated before system copy: {}",
                    dest.display()
                )));
            }
        }
        // Skip ntoskrnl.exe — generated by generate_pe_files().
        // Skip hal.dll     — generated by generate_pe_files().
        if let Some(src) = &self.winload {
            if src.exists() {
                let dest = sys32.join("winload.efi");
                log::info(&format!(
                    "Copying winload: {} -> {}",
                    src.display(),
                    dest.display()
                ));
                crate::fs::copy::copy_file(src, &dest)?;
            } else {
                log::warn(&format!("Winload not found: {}", src.display()));
            }
        }
        Ok(())
    }

    /// Copy each registered driver to `Windows\System32\drivers\`.
    pub fn copy_drivers(&self) -> Result<()> {
        let drv_dir = self.output_dir.join("Windows/System32/drivers");
        for src in &self.drivers {
            if !src.exists() {
                log::warn(&format!("Driver not found: {}", src.display()));
                continue;
            }
            let Some(name) = src.file_name() else {
                continue;
            };
            let dest = drv_dir.join(name);
            log::info(&format!(
                "Copying driver: {} -> {}",
                src.display(),
                dest.display()
            ));
            crate::fs::copy::copy_file(src, &dest)?;
        }
        Ok(())
    }

    /// Copy any extra files the caller registered.
    pub fn copy_extra_files(&self) -> Result<()> {
        for (rel, src) in &self.extra_files {
            if !src.exists() {
                log::warn(&format!("Extra file not found: {}", src.display()));
                continue;
            }
            let dest = self.output_dir.join(rel);
            if let Some(parent) = dest.parent() {
                crate::fs::dir::create_dir_all(parent)?;
            }
            log::info(&format!("Copying: {} -> {}", src.display(), dest.display()));
            crate::fs::copy::copy_file(src, &dest)?;
        }
        Ok(())
    }

    /// Install the repository's existing desktop media at their Windows paths.
    /// PE icon libraries and application resources are built separately in Rust.
    pub fn prepare_system_media(&self) -> Result<()> {
        let assets = Path::new(env!("CARGO_MANIFEST_DIR")).join("../desktop/assets/windows7");
        for (source, destination) in [
            ("sounds", "Windows/Media"),
            ("cursors", "Windows/Cursors"),
            ("wallpapers/Desktop", "Windows/Web/Wallpaper"),
            (
                "User Account Pictures",
                "ProgramData/Microsoft/User Account Pictures",
            ),
        ] {
            crate::fs::copy::copy_dir_recursive(
                &assets.join(source),
                &self.output_dir.join(destination),
            )?;
        }
        crate::fs::copy::copy_file(
            &assets.join("wallpapers/login-1024.png"),
            &self.output_dir.join("Windows/Web/Wallpaper/login-1024.png"),
        )?;
        // Regional theme wallpapers retain the SP1 MCT-<country>/Wallpaper layout.
        for entry in std::fs::read_dir(assets.join("wallpapers/Desktop Regional"))? {
            let entry = entry?;
            let first = std::fs::read_dir(entry.path())?.next().ok_or_else(|| {
                crate::error::BuildError::InvalidFormat("empty regional wallpaper set".into())
            })??;
            let name = first.file_name();
            let code = name
                .to_str()
                .and_then(|s| s.split('-').next())
                .ok_or_else(|| {
                    crate::error::BuildError::InvalidFormat(
                        "invalid regional wallpaper name".into(),
                    )
                })?;
            crate::fs::copy::copy_dir_recursive(
                &entry.path(),
                &self
                    .output_dir
                    .join(format!("Windows/Globalization/MCT/MCT-{code}/Wallpaper")),
            )?;
        }
        self.install_fonts()?;
        Ok(())
    }

    fn install_fonts(&self) -> Result<()> {
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../resources/fonts");
        let destination = self.output_dir.join("Windows/Fonts");
        let licenses = destination.join("Licenses");
        crate::fs::dir::create_dir_all(&destination)?;
        let mut fonts = Vec::new();
        let mut notices = Vec::new();
        collect_font_assets(&source, &mut fonts, &mut notices)?;
        fonts.sort();
        notices.sort();
        if fonts.is_empty() {
            return Err(crate::error::BuildError::MissingFile(format!(
                "no TrueType fonts found under {}",
                source.display()
            )));
        }
        let mut names = std::collections::BTreeSet::new();
        for font in &fonts {
            let name = font.file_name().ok_or_else(|| {
                crate::error::BuildError::InvalidFormat("font asset has no filename".into())
            })?;
            let target = destination.join(name);
            if !names.insert(name.to_string_lossy().to_ascii_lowercase()) {
                return Err(crate::error::BuildError::InvalidFormat(format!(
                    "duplicate font filename in resources/fonts: {}",
                    name.to_string_lossy()
                )));
            }
            crate::fs::copy::copy_file(font, &target)?;
        }
        for notice in &notices {
            let relative = notice.strip_prefix(&source).map_err(|_| {
                crate::error::BuildError::InvalidFormat("font license escaped asset root".into())
            })?;
            let target = licenses.join(relative);
            if let Some(parent) = target.parent() {
                crate::fs::dir::create_dir_all(parent)?;
            }
            crate::fs::copy::copy_file(notice, &target)?;
        }
        log::info(&format!(
            "Installed {} TrueType fonts and {} license files",
            fonts.len(),
            notices.len()
        ));
        Ok(())
    }

    /// Generate REGF registry hives for the configuration manager, together
    /// with the network configuration files maintained by the hive generator.
    pub fn write_registry_hives(&self) -> Result<()> {
        crate::hive_gen::generate_all(&self.output_dir)?;
        let cfg = self.output_dir.join("Windows/System32/config");
        for hive in &["SYSTEM", "SOFTWARE", "SAM", "SECURITY", "DEFAULT"] {
            let p = cfg.join(hive);
            log::info(&format!("Registry hive written: {}", p.display()));
        }
        Ok(())
    }

    /// Build the full system-partition tree on disk.
    pub fn build(&self) -> Result<()> {
        log::section("System Partition Build");
        self.create_structure()?;
        self.copy_kernel_artifacts()?;
        self.copy_drivers()?;
        self.copy_extra_files()?;
        self.prepare_system_media()?;
        self.write_registry_hives()?;
        log::success(&format!(
            "System partition built: {}",
            self.output_dir.display()
        ));
        Ok(())
    }
}

fn collect_font_assets(
    directory: &Path,
    fonts: &mut Vec<PathBuf>,
    notices: &mut Vec<PathBuf>,
) -> Result<()> {
    for entry in std::fs::read_dir(directory)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_font_assets(&path, fonts, notices)?;
        } else if path
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| extension.eq_ignore_ascii_case("ttf"))
        {
            fonts.push(path);
        } else if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("license.txt"))
        {
            notices.push(path);
        }
    }
    Ok(())
}
