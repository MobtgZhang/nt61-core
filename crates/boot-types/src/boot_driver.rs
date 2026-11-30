//! Native kernel boot drivers and legacy EFI-only initialization payloads.

pub const BOOT_VOLUME_DRIVER_PATH: &str = r"\Windows\System32\drivers\volmgr.sys";
pub const NATIVE_DRIVER_MARKER: [u8; 16] = *b"NT61KDRIVER1\0\0\0\0";
pub const NATIVE_DRIVER_ABI_VERSION: u32 = 1;
pub const NATIVE_DRIVER_MAX_PAGES: usize = 64;
pub const NATIVE_DRIVER_PAGE: usize = 4096;

pub const fn boot_machine() -> u16 {
    if cfg!(target_arch = "aarch64") {
        0xaa64
    } else if cfg!(target_arch = "riscv64") {
        0x5064
    } else if cfg!(target_arch = "loongarch64") {
        0x6264
    } else if cfg!(all(target_arch = "mips64", target_endian = "little")) {
        0x0166
    } else if cfg!(target_arch = "x86_64") {
        0x8664
    } else {
        0
    }
}

pub const fn native_driver_base(machine: u16) -> Option<u64> {
    match machine {
        0xaa64 | 0x6264 => Some(0xffff_b900_0020_0000),
        0x5064 => Some(0xffff_ffd4_0020_0000),
        0x0166 => Some(0xc000_0010_0020_0000),
        _ => None,
    }
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct NativeBootImage {
    pub virtual_base: u64,
    pub executable: u64,
    pub writable: u64,
    pub entry_rva: u64,
}

impl NativeBootImage {
    pub const EMPTY: Self = Self {
        virtual_base: 0,
        executable: 0,
        writable: 0,
        entry_rva: 0,
    };

    pub fn is_valid(self, size: usize) -> bool {
        let pages = size / NATIVE_DRIVER_PAGE;
        self.virtual_base != 0
            && size % NATIVE_DRIVER_PAGE == 0
            && (2..=NATIVE_DRIVER_MAX_PAGES).contains(&pages)
            && self.executable & self.writable == 0
            && (self.executable | self.writable) & 1 == 0
            && (pages == 64 || (self.executable | self.writable) >> pages == 0)
            && self.is_executable(self.virtual_base.saturating_add(self.entry_rva), size)
    }

    pub fn is_executable(self, address: u64, size: usize) -> bool {
        address.checked_sub(self.virtual_base).is_some_and(|rva| {
            rva < size as u64 && rva / 4096 < 64 && self.executable & (1 << (rva / 4096)) != 0
        })
    }
}

pub type NativeDispatch =
    unsafe extern "C" fn(*mut core::ffi::c_void, *mut core::ffi::c_void) -> i32;
pub type NativeDriverEntry =
    unsafe extern "C" fn(*mut core::ffi::c_void, *const u16, *const NativeKernelServices) -> i32;

#[repr(C)]
pub struct VolumeReadRequest {
    pub offset: u64,
    pub length: usize,
    pub buffer: *mut u8,
}

#[repr(C)]
pub struct NativeKernelServices {
    pub version: u32,
    pub size: u32,
    pub install_boot_volume: unsafe extern "C" fn(*mut core::ffi::c_void, NativeDispatch) -> i32,
    pub volume_size: extern "C" fn() -> u64,
    pub read_volume: unsafe extern "C" fn(u64, *mut u8, usize) -> usize,
    pub get_read_request: unsafe extern "C" fn(*mut core::ffi::c_void, *mut VolumeReadRequest),
    pub complete_request: unsafe extern "C" fn(*mut core::ffi::c_void, i32, usize) -> i32,
}

#[cfg(not(target_arch = "mips64"))]
pub use firmware::*;

#[cfg(not(target_arch = "mips64"))]
mod firmware {
    /// Identifies a legacy EFI payload, not a driver or authenticity signature.
    pub const BOOT_DRIVER_MARKER: [u8; 16] = *b"NT61BOOTDRV1\0\0\0\0";
    pub const BOOT_DRIVER_ABI_VERSION: u32 = 1;
    pub type BootDriverDispatch = unsafe extern "efiapi" fn(*mut u8, *mut u8) -> i32;
    pub type BootDriverUnload = unsafe extern "efiapi" fn(*mut BootDriverObject);
    pub type BootDriverEntry =
        unsafe extern "efiapi" fn(*mut BootDriverObject, *const BootDriverRegistryPath) -> i32;

    /// Borrowed counted UTF-16 path; lengths are bytes, as for an NT UNICODE_STRING.
    #[repr(C)]
    pub struct BootDriverRegistryPath {
        pub length: u16,
        pub maximum_length: u16,
        pub buffer: *const u16,
    }

    /// Scratch initialization result. The loader retains no live references to it.
    #[repr(C)]
    pub struct BootDriverObject {
        pub magic: [u8; 16],
        pub version: u32,
        pub size: u32,
        pub dispatch: Option<BootDriverDispatch>,
        pub unload: Option<BootDriverUnload>,
    }

    impl BootDriverObject {
        pub const fn new() -> Self {
            Self {
                magic: BOOT_DRIVER_MARKER,
                version: BOOT_DRIVER_ABI_VERSION,
                size: core::mem::size_of::<Self>() as u32,
                dispatch: None,
                unload: None,
            }
        }

        pub fn has_supported_abi(&self) -> bool {
            self.magic == BOOT_DRIVER_MARKER
                && self.version == BOOT_DRIVER_ABI_VERSION
                && self.size as usize == core::mem::size_of::<Self>()
        }
    }

    impl Default for BootDriverObject {
        fn default() -> Self {
            Self::new()
        }
    }

    // All supported architectures use 64-bit pointers. Guard cross-build ABI drift.
    const _: () = {
        assert!(core::mem::size_of::<BootDriverObject>() == 40);
        assert!(core::mem::offset_of!(BootDriverObject, dispatch) == 24);
        assert!(core::mem::offset_of!(BootDriverObject, unload) == 32);
        assert!(core::mem::size_of::<BootDriverRegistryPath>() == 16);
        assert!(core::mem::offset_of!(BootDriverRegistryPath, buffer) == 8);
    };
}
