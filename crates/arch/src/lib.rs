//! Architecture-specific kernel and firmware support.

#![no_std]
#![allow(dead_code)]
#![cfg_attr(
    all(
        feature = "mips64el-boot",
        target_arch = "mips64",
        target_endian = "little"
    ),
    feature(asm_experimental_arch)
)]

#[cfg(any(feature = "kernel", feature = "mips64el-boot"))]
extern crate alloc;
#[cfg(feature = "kernel")]
extern crate ntoskrnl;

pub use nt61_boot_types::boot_types;
#[cfg(feature = "kernel")]
pub use ntoskrnl::{
    boot_debug_println, boot_ok, boot_print, boot_println, drivers, fs, hal, io, ke, kernel_main,
    libs, loader, lpc, mm, netstack, ob, ps, registry, rtl, se, servers, userspace,
};

#[cfg(feature = "kernel")]
pub mod arch;

#[cfg(feature = "mips64el-boot")]
#[path = "arch/mips64el/mod.rs"]
pub mod mips64el;
