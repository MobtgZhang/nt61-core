//! NT6.1.7601 UEFI Boot Manager.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]

extern crate alloc;

#[macro_export]
macro_rules! debug_println {
    ($fmt:expr $(, $arg:expr)*) => {{
        if cfg!(feature = "log_level_debug") {
            $crate::arch::current::write_com1_marker(
                ::alloc::format!("{}\r\n", core::format_args!($fmt, $($arg),*)).as_bytes(),
            );
        }
    }};
}

mod arch;
mod bcd;
mod bcd_parser;
mod bcd_registry;
mod font;
mod graphics;
mod menu;
mod menu_screen;
mod renderer;

#[cfg(not(target_arch = "mips64"))]
include!("uefi.rs");

#[cfg(not(target_arch = "mips64"))]
#[uefi::entry]
fn efi_main() -> uefi::Status {
    boot_manager_run(internal_image_handle, internal_system_table)
}

#[cfg(target_arch = "mips64")]
nt61_arch::mips64el_efi_entry!(arch::current::boot_manager_run);
