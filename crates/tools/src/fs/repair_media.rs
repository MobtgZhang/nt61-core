use super::{esp::EspBuilder, iso9660::IsoImage};
use crate::error::{BuildError, Result};
use fatfs::{format_volume, FatType, FileSystem, FormatVolumeOptions, FsOptions};
use nt61_boot_types::repair_media::{IMAGE_PATH, MARKER};
use std::{
    io::{Cursor, Write},
    path::{Path, PathBuf},
};

// FAT16 needs at least 4085 clusters. With 512-byte clusters, 3 MiB
// leaves room for ISO metadata within the desktop file transfer limit.
const BOOT_VOLUME_BYTES: usize = 3 * 1024 * 1024;

pub fn stage(esp: &Path, system: &Path, arch: &str) -> Result<PathBuf> {
    let builder = EspBuilder::new(esp, arch)?;
    let fallback = builder.fallback_name();
    let boot = super::esp::read_native_efi_application(
        &esp.join("EFI/BOOT").join(fallback),
        builder.machine(),
    )?;
    let mut volume = Cursor::new(vec![0; BOOT_VOLUME_BYTES]);
    format_volume(
        &mut volume,
        FormatVolumeOptions::new()
            .fat_type(FatType::Fat16)
            .bytes_per_cluster(512),
    )?;
    volume.set_position(0);
    let filesystem = FileSystem::new(&mut volume, FsOptions::new())?;
    {
        let efi = filesystem.root_dir().create_dir("EFI")?;
        efi.create_file("NT61REPAIR")?.write_all(MARKER)?;
        efi.create_dir("BOOT")?
            .create_file(fallback)?
            .write_all(&boot)?;
    }
    filesystem.unmount()?;

    let mut iso = IsoImage::new().with_volume_id("SYSTEM_REPAIR_DISC");
    iso.add_file("/boot/efisys.bin", &volume.into_inner())?;
    iso.add_boot_catalog(&[])?;
    let bytes = iso.finalize()?;
    let available = nt61_abi::desktop_bridge::MAX_TRANSFER;
    if bytes.len() > available {
        return Err(BuildError::TooLarge {
            requested: bytes.len(),
            available,
        });
    }

    let path = system.join(IMAGE_PATH);
    let directory = path.parent().expect("repair image directory");
    std::fs::create_dir_all(directory)?;
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    temporary.write_all(&bytes)?;
    temporary.persist(&path).map_err(|error| error.error)?;
    Ok(path)
}
