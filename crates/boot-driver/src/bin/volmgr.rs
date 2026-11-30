#![no_std]
#![no_main]

#[cfg(not(feature = "native-boot-driver"))]
use nt61_driver::{
    dispatch_unsupported, register_driver, unload_driver, BootDriverObject, BootDriverRegistryPath,
};

#[cfg(not(feature = "native-boot-driver"))]
#[unsafe(no_mangle)]
pub unsafe extern "efiapi" fn DriverEntry(
    driver_object: *mut BootDriverObject,
    _registry_path: *const BootDriverRegistryPath,
) -> i32 {
    // SAFETY: the loader lends its initialized private ABI object for this call.
    unsafe {
        register_driver(
            driver_object,
            nt61_driver::drivers::volmgr::init,
            dispatch_unsupported,
            unload_driver,
        )
    }
}

#[cfg(feature = "native-boot-driver")]
mod native {
    use core::{ffi::c_void, ptr};
    use nt61_boot_types::boot_driver::{
        NativeKernelServices, VolumeReadRequest, NATIVE_DRIVER_ABI_VERSION, NATIVE_DRIVER_MARKER,
    };

    const INVALID_PARAMETER: i32 = 0xc000_000d_u32 as i32;
    const END_OF_FILE: i32 = 0xc000_0011_u32 as i32;
    const IO_DEVICE_ERROR: i32 = 0xc000_0185_u32 as i32;

    #[used]
    #[unsafe(link_section = ".nt61_driver_abi")]
    static ABI_MARKER: [u8; 16] = NATIVE_DRIVER_MARKER;

    static mut SERVICES: *const NativeKernelServices = ptr::null();

    #[panic_handler]
    fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
        loop {
            core::hint::spin_loop();
        }
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn DriverEntry(
        driver: *mut c_void,
        registry_path: *const u16,
        services: *const NativeKernelServices,
    ) -> i32 {
        let Some(api) = (unsafe { services.as_ref() }) else {
            return INVALID_PARAMETER;
        };
        if driver.is_null()
            || registry_path.is_null()
            || api.version != NATIVE_DRIVER_ABI_VERSION
            || api.size as usize != core::mem::size_of::<NativeKernelServices>()
        {
            return INVALID_PARAMETER;
        }
        unsafe {
            SERVICES = services;
            (api.install_boot_volume)(driver, read)
        }
    }

    unsafe extern "C" fn read(_device: *mut c_void, irp: *mut c_void) -> i32 {
        let api = unsafe { &*SERVICES };
        let mut request = VolumeReadRequest {
            offset: 0,
            length: 0,
            buffer: ptr::null_mut(),
        };
        unsafe {
            (api.get_read_request)(irp, &mut request);
        }
        let (status, bytes) = if request.length == 0 {
            (0, 0)
        } else if request.buffer.is_null() {
            (INVALID_PARAMETER, 0)
        } else {
            let available = (api.volume_size)().saturating_sub(request.offset);
            let length = request.length.min(available as usize);
            if length == 0 {
                (END_OF_FILE, 0)
            } else {
                let actual = unsafe { (api.read_volume)(request.offset, request.buffer, length) };
                if actual == length {
                    (0, actual)
                } else {
                    (IO_DEVICE_ERROR, 0)
                }
            }
        };
        unsafe { (api.complete_request)(irp, status, bytes) }
    }
}
