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

/// Config table entry for the boot manager's open GOP protocol.
/// The interface is valid only while boot services are active.
pub const BOOT_GOP_TABLE_GUID: [u8; 16] = [
    0xe1, 0x23, 0x8e, 0x95, 0x44, 0x8e, 0x47, 0x3e, 0x92, 0xf7, 0x25, 0xa3, 0x95, 0x27, 0x22, 0x2d,
];

pub mod repair_media {
    pub const MARKER: &[u8] = b"NT61 Repair Media 1\n";
    pub const IMAGE_PATH: &str = "Windows/System32/Recovery/RepairDisc.iso";
    pub const DESKTOP_IMAGE_PATH: &str = r"C:\Windows\System32\Recovery\RepairDisc.iso";
}
