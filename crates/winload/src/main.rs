//! NT6.1.7601 UEFI OS Loader (`winload.efi`).

#![no_std]
#![no_main]

extern crate alloc;

#[cfg(not(target_arch = "mips64"))]
#[macro_export]
macro_rules! debug_println {
    ($fmt:expr $(, $arg:expr)* $(,)?) => {{
        #[cfg(feature = "log_level_debug")]
        {
            use core::fmt::Write as _;
            let mut writer = $crate::UartWriter;
            let _ = core::write!(writer, "{}\r\n", format_args!($fmt, $($arg),*));
        }
        #[cfg(not(feature = "log_level_debug"))]
        {
            let _ = (&$fmt, $(&$arg),*);
        }
    }};
}

#[cfg(not(target_arch = "mips64"))]
#[macro_export]
macro_rules! debug_print {
    ($fmt:expr $(, $arg:expr)* $(,)?) => {{
        #[cfg(not(feature = "log_level_debug"))]
        if false {
            uefi::print!($fmt, $($arg),*);
        }
        #[cfg(feature = "log_level_debug")]
        uefi::print!($fmt, $($arg),*);
    }};
}

mod arch;

const KERNEL_IMAGE_PATH: &str = r"\Windows\System32\ntoskrnl.exe";
const HAL_IMAGE_PATH: &str = r"\Windows\System32\hal.dll";
const SYSTEM_HIVE_PATHS: [(&str, &str); 5] = [
    ("System", r"\Windows\System32\config\SYSTEM"),
    ("Software", r"\Windows\System32\config\SOFTWARE"),
    ("Security", r"\Windows\System32\config\SECURITY"),
    ("SAM", r"\Windows\System32\config\SAM"),
    ("Default", r"\Windows\System32\config\DEFAULT"),
];

#[cfg(not(target_arch = "mips64"))]
include!("uefi.rs");

#[cfg(not(target_arch = "mips64"))]
#[link_section = ".text.efi_main"]
#[no_mangle]
extern "efiapi" fn efi_main(image: uefi::Handle, system: *const core::ffi::c_void) -> uefi::Status {
    start_os_loader(image, system)
}

#[cfg(target_arch = "mips64")]
nt61_arch::mips64el_efi_entry!(arch::current::os_loader_run);
