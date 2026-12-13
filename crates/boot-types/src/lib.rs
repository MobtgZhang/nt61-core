//! Boot handoff ABI shared by the bootloader, OS loader, and kernel.

#![no_std]
#![allow(dead_code)]

pub mod boot_image;
pub mod boot_types;
pub mod image_cache;

pub mod boot_options;
pub mod boot_policy;

/// Native kernel driver and legacy firmware payload contracts.
pub mod boot_driver;

/// ABI-reviewed native PE exports shared with the image builder.
pub mod native_exports;

pub mod memory_diagnostic;
pub mod ntfs;
pub mod unicode;

pub mod repair_media {
    pub const MARKER: &[u8] = b"NT61 Repair Media 1\n";
    pub const IMAGE_PATH: &str = "Windows/System32/Recovery/RepairDisc.iso";
    pub const DESKTOP_IMAGE_PATH: &str = r"C:\Windows\System32\Recovery\RepairDisc.iso";
}
