use crate::libs::ntdll::status::*;
use core::{
    ffi::c_void,
    mem, ptr,
    sync::atomic::{AtomicBool, Ordering},
};
use nt61_boot_types::boot_driver::{
    boot_machine, native_driver_base, NativeDispatch, NativeDriverEntry, NativeKernelServices,
    VolumeReadRequest, BOOT_VOLUME_DRIVER_PATH, NATIVE_DRIVER_ABI_VERSION, NATIVE_DRIVER_PAGE,
};
use nt61_boot_types::boot_types::{BootDriverLoadRecord, BootInfo};

use super::{driver_loader, DeviceObject, DriverObject, Irp};

const NAME: &[u8] = b"\\Driver\\volmgr";
const DEVICE: &[u8] = b"\\Device\\BootSystemVolume";
const SERVICE: &str = r"\Registry\Machine\System\CurrentControlSet\Services\volmgr";
const IMAGE_PATH: &str = r"\SystemRoot\System32\drivers\volmgr.sys";
static MAPPED: AtomicBool = AtomicBool::new(false);
static FIRST_READ: AtomicBool = AtomicBool::new(false);

fn image(info: &BootInfo) -> Option<&BootDriverLoadRecord> {
    let expected = native_driver_base(boot_machine())?;
    let path = BOOT_VOLUME_DRIVER_PATH.as_bytes();
    let mut candidates = unsafe { info.driver_records() }.iter().filter(|record| {
        record.loaded
            && record.name.starts_with(path)
            && record.name.get(path.len()) == Some(&0)
            && record.native.virtual_base == expected
            && record.base != 0
            && record.base % NATIVE_DRIVER_PAGE as u64 == 0
            && record.base.checked_add(record.size).is_some()
            && record.native.is_valid(record.size as usize)
    });
    let record = candidates.next()?;
    candidates.next().is_none().then_some(record)
}

pub(crate) fn map_before_smp(info: &BootInfo) {
    let Some(record) = image(info) else {
        return;
    };
    let base = record.native.virtual_base;
    let size = record.size as usize;
    for offset in (0..size).step_by(NATIVE_DRIVER_PAGE) {
        let page = 1 << (offset / NATIVE_DRIVER_PAGE);
        let mut flags = crate::mm::pte::PTE_P;
        if record.native.writable & page != 0 {
            flags |= crate::mm::pte::PTE_RW;
        }
        if record.native.executable & page == 0 {
            flags |= crate::mm::pte::PTE_NX;
        }
        let va = base + offset as u64;
        if crate::arch::translate_virt(va).is_some()
            || !crate::arch::map_page(va, record.base + offset as u64, flags)
        {
            for installed in (0..offset).step_by(NATIVE_DRIVER_PAGE) {
                let _ = crate::arch::unmap_page(base + installed as u64);
            }
            crate::hal::serial::write_string_always(
                "[BOOT_DRIVER] volmgr.sys supervisor mapping failed\r\n",
            );
            return;
        }
    }
    crate::arch::common::instruction_cache::synchronize_code_fetch();
    MAPPED.store(true, Ordering::Release);
}

pub(crate) fn initialize(info: &BootInfo) {
    let Some(record) = image(info).filter(|_| MAPPED.load(Ordering::Acquire)) else {
        return;
    };
    let cm = crate::registry::cm::query_dword;
    if cm(SERVICE, "Start") != Some(0)
        || cm(SERVICE, "Type") != Some(1)
        || !crate::registry::cm::query_string(SERVICE, "ImagePath")
            .is_some_and(|path| path.eq_ignore_ascii_case(IMAGE_PATH))
        || volume_size() == 0
    {
        crate::hal::serial::write_string_always(
            "[BOOT_DRIVER] volmgr.sys not selected or no system volume\r\n",
        );
        return;
    }
    let path: alloc::vec::Vec<u16> = SERVICE.encode_utf16().chain([0]).collect();
    unsafe {
        let driver = super::allocate_driver(NAME);
        if driver.is_null() {
            return;
        }
        (*driver).driver_start = record.native.virtual_base;
        (*driver).driver_size = record.size;
        (*driver).driver_section = (&record.native as *const _ as *mut c_void).cast();
        (*driver).driver_init = Some(driver_entry);
        if !super::register_driver(driver) {
            let _ = crate::mm::pool::free(driver.cast());
            return;
        }
        if (*driver).namespace_handle == 0
            || !driver_loader::register_start_type_driver(
                driver,
                driver_loader::ServiceStartType::BootStart,
            )
        {
            if super::unregister_driver(driver) {
                let _ = crate::mm::pool::free(driver.cast());
            }
            return;
        }
        let result = driver_loader::initialize_registered_driver(driver, &path);
        (*driver).driver_section = ptr::null_mut();
        (*driver).driver_init = None;
        if result < 0 {
            if driver_loader::unload_driver(driver) {
                let _ = crate::mm::pool::free(driver.cast());
            }
            crate::hal::serial::write_string_always(
                "[BOOT_DRIVER] volmgr.sys DriverEntry failed\r\n",
            );
            return;
        }
        crate::hal::serial::write_string_always(
            "[BOOT_DRIVER] volmgr.sys DriverEntry succeeded; BOOT_START registered\r\n",
        );
        crate::rtl::ntbtlog::log_driver_load(BOOT_VOLUME_DRIVER_PATH.as_bytes());
        crate::fs::install_sys_volume_reader(read);
    }
}

unsafe extern "C" fn driver_entry(driver: *mut DriverObject, registry_path: *mut u16) -> u32 {
    let image = unsafe {
        &*(*driver)
            .driver_section
            .cast::<nt61_boot_types::boot_driver::NativeBootImage>()
    };
    let entry = image.virtual_base + image.entry_rva;
    let entry: NativeDriverEntry = unsafe { mem::transmute(entry as usize) };
    unsafe { entry(driver.cast(), registry_path, &SERVICES) as u32 }
}

static SERVICES: NativeKernelServices = NativeKernelServices {
    version: NATIVE_DRIVER_ABI_VERSION,
    size: mem::size_of::<NativeKernelServices>() as u32,
    install_boot_volume,
    volume_size,
    read_volume,
    get_read_request,
    complete_request,
};

unsafe extern "C" fn install_boot_volume(driver: *mut c_void, dispatch: NativeDispatch) -> i32 {
    let driver = driver.cast::<DriverObject>();
    let image = unsafe {
        &*(*driver)
            .driver_section
            .cast::<nt61_boot_types::boot_driver::NativeBootImage>()
    };
    if !image.is_executable(dispatch as u64, unsafe { (*driver).driver_size } as usize)
        || unsafe { !(*driver).device_object.is_null() }
    {
        return STATUS_INVALID_PARAMETER;
    }
    let callback = unsafe {
        mem::transmute::<NativeDispatch, unsafe extern "C" fn(*mut DeviceObject, *mut Irp) -> i32>(
            dispatch,
        )
    };
    unsafe {
        (*driver).major_functions[super::major::IRP_MJ_READ as usize] = Some(callback);
    }
    let device = unsafe { super::create_device(driver, super::DeviceType::Disk, DEVICE) };
    if device.is_null() || unsafe { (*device).namespace_handle == 0 } {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    STATUS_SUCCESS
}

extern "C" fn volume_size() -> u64 {
    crate::fs::sys_mirror_size().unwrap_or(0) as u64
}

unsafe extern "C" fn read_volume(offset: u64, buffer: *mut u8, length: usize) -> usize {
    crate::fs::read_sys_mirror_backing(offset, unsafe {
        core::slice::from_raw_parts_mut(buffer, length)
    })
}

unsafe extern "C" fn get_read_request(irp: *mut c_void, out: *mut VolumeReadRequest) {
    let irp = irp.cast::<Irp>();
    let (offset, length, buffer) = unsafe { super::dispatch::storage_request_parameters(irp) };
    let buffer = if unsafe { (*irp).requestor_mode } == 0 {
        buffer
    } else {
        ptr::null_mut()
    };
    unsafe {
        out.write(VolumeReadRequest {
            offset,
            length: length as usize,
            buffer,
        });
    }
}

unsafe extern "C" fn complete_request(irp: *mut c_void, status: i32, bytes: usize) -> i32 {
    let irp = irp.cast::<Irp>();
    unsafe {
        (*irp).io_status.status = status as u32;
        (*irp).io_status.information = bytes;
        super::io_complete_request(irp, 0);
    }
    status
}

fn read(offset: u64, buffer: &mut [u8]) -> usize {
    let Ok(length) = u32::try_from(buffer.len()) else {
        return 0;
    };
    if length == 0 {
        return 0;
    }
    let Ok(driver) = driver_loader::DriverReference::find(NAME) else {
        return 0;
    };
    let Ok(device) = super::device_reference::DeviceReference::for_driver(&driver) else {
        return 0;
    };
    let irp = super::allocate_irp(1);
    if irp.is_null() {
        return 0;
    }
    let (status, bytes) = unsafe {
        (*irp).user_buffer = buffer.as_mut_ptr().cast();
        let stack = (*irp).current_stack;
        (*stack).major_function = super::major::IRP_MJ_READ;
        (*stack).parameters.read_write = super::ReadWriteParameters {
            byte_offset: offset,
            byte_count: length,
            key: 0,
        };
        super::synchronous_request::submit_and_wait(device.as_ptr(), irp)
    };
    if status < 0 || bytes > buffer.len() {
        return 0;
    }
    if offset == 0
        && bytes >= 512
        && buffer[510..512] == [0x55, 0xaa]
        && !FIRST_READ.swap(true, Ordering::AcqRel)
    {
        crate::hal::serial::write_string_always(
            "[BOOT_DRIVER] volmgr.sys completed IRP_MJ_READ of system volume boot sector\r\n",
        );
    }
    bytes
}
