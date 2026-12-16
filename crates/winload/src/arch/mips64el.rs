#[path = "mips64el_volume.rs"]
mod system_volume;

use crate::{HAL_IMAGE_PATH, KERNEL_IMAGE_PATH, SYSTEM_HIVE_PATHS};
use core::ptr;
use nt61_arch::mips64el::boot::{
    bochs::{self, Display},
    efi::{
        self, jump_to_kernel, output, sync_instructions, BootServices, Handle, LoadedImage, Pool,
        Status, SystemTable,
    },
    memory_map,
    pe::Kernel,
    qemu, FIRMWARE_RAM_ALIAS, KSEG0, LOW_RAM_END, PAGE,
};
use nt61_boot_types::boot_policy;
use nt61_boot_types::{
    boot_driver::{
        boot_machine, BOOT_VOLUME_DRIVER_PATH, NATIVE_DRIVER_MAX_PAGES, NATIVE_DRIVER_PAGE,
    },
    boot_image::Header,
    boot_options::BootOptions,
    boot_types::{BootDriverLoadRecord, BootInfo, BootMode, LoadedHive},
};
use system_volume::SystemPartition;

#[global_allocator]
static ALLOCATOR: Pool = Pool;

const STACK_PAGES: usize = 32;
const HANDOFF_PAGES: usize = 1;
#[repr(C)]
struct Handoff {
    info: BootInfo,
    hives: [LoadedHive; SYSTEM_HIVE_PATHS.len()],
    driver: BootDriverLoadRecord,
}

const _: () = assert!(core::mem::size_of::<Handoff>() <= PAGE as usize);

pub(crate) unsafe fn os_loader_run(image: Handle, system: *const SystemTable) -> Status {
    if system.is_null() || (*system).boot.is_null() {
        return efi::INVALID_PARAMETER;
    }
    let boot = &*(*system).boot;
    Pool::initialize(boot);
    let console = (*system).console;
    let (mode, options) = load_policy(boot, image).unwrap_or((BootMode::Desktop, BootOptions(0)));
    let framebuffer_active = Display::is_active();
    let qemu_ram = if framebuffer_active {
        qemu::installed_ram_bytes()
    } else {
        None
    };
    let cpu_count = if qemu_ram.is_some() {
        u32::from(qemu::cpu_count().unwrap_or(1))
    } else {
        1
    };
    output(console, b"NT6.1 MIPS64EL winload\r\n");
    let partition = match SystemPartition::open(boot, image) {
        Ok(partition) => partition,
        Err(status) => {
            output(console, b"Cannot open the selected system partition\r\n");
            return status;
        }
    };
    output(console, partition.filesystem_marker());
    let file = match partition.read_file(KERNEL_IMAGE_PATH, 128 << 20) {
        Ok(file) => file,
        Err(status) => {
            output(
                console,
                b"Cannot read \\Windows\\System32\\ntoskrnl.exe\r\n",
            );
            return status;
        }
    };
    let Some(kernel) = Kernel::parse(file.bytes()) else {
        output(console, b"Invalid MIPS64EL ntoskrnl.exe PE32+ image\r\n");
        return efi::LOAD_ERROR;
    };
    let physical = kernel.physical_base;
    let mapped = match MappedImage::load(boot, &kernel, HANDOFF_PAGES + STACK_PAGES) {
        Ok(mapped) => mapped,
        Err(status) => {
            output(console, b"Kernel physical range unavailable\r\n");
            return status;
        }
    };
    let kernel_base = mapped.base();
    let reserved_pages = mapped.pages;
    let kernel_size = kernel.page_count as u64 * PAGE;
    let entry = kernel.entry;
    drop(file);
    output(
        console,
        b"[WINLOAD] Loaded \\Windows\\System32\\ntoskrnl.exe (MIPS64EL PE32+)\r\n",
    );
    let hal = match partition.read_file(HAL_IMAGE_PATH, 16 << 20) {
        Ok(file) => {
            let Some(image) = Kernel::parse_kind(file.bytes(), true) else {
                output(console, b"Invalid MIPS64EL hal.dll PE32+ image\r\n");
                return efi::LOAD_ERROR;
            };
            match MappedImage::load(boot, &image, 0) {
                Ok(hal) => Some(hal),
                Err(status) => {
                    output(console, b"HAL physical range unavailable\r\n");
                    return status;
                }
            }
        }
        Err(efi::NOT_FOUND) => None,
        Err(status) => {
            output(console, b"Cannot read \\Windows\\System32\\hal.dll\r\n");
            return status;
        }
    };
    if hal.is_some() {
        output(
            console,
            b"[WINLOAD] Loaded \\Windows\\System32\\hal.dll (MIPS64EL PE32+)\r\n",
        );
    }
    let driver = match map_volume_driver(boot, &partition) {
        Ok(driver) => {
            output(
                console,
                b"[WINLOAD] Native BOOT_START mapped: volmgr.sys\r\n",
            );
            Some(driver)
        }
        Err(_) => {
            output(
                console,
                b"[WINLOAD] Native BOOT_START unavailable: volmgr.sys\r\n",
            );
            None
        }
    };
    let volume = match partition.capture() {
        Ok(volume) => volume,
        Err(status) => {
            output(
                console,
                b"Cannot capture MIPS64EL system volume or registry hives\r\n",
            );
            return status;
        }
    };
    if volume.is_some() {
        if hal.is_none() {
            output(
                console,
                b"Cannot find \\Windows\\System32\\hal.dll on the installed system\r\n",
            );
            return efi::NOT_FOUND;
        }
        output(
            console,
            b"MIPS64EL system volume and registry hives captured\r\n",
        );
    }
    drop(partition);
    output(console, b"MIPS64EL exiting EFI Boot Services\r\n");
    match exit_boot_services(boot, image, qemu_ram) {
        Ok((map, entries)) => {
            let handoff_address = kernel_base.add(kernel_size as usize).cast::<Handoff>();
            let mut info = BootInfo::defaults();
            info.boot_mode = mode as u32;
            info.boot_flags = options.0;
            if framebuffer_active {
                info.framebuffer_base = bochs::VIDEO_RAM as u64;
                info.framebuffer_width = bochs::WIDTH;
                info.framebuffer_height = bochs::HEIGHT;
                info.framebuffer_stride = bochs::WIDTH * 4;
                info.framebuffer_size =
                    u64::from(info.framebuffer_stride) * u64::from(bochs::HEIGHT);
            }
            info.kernel_physical_base = physical;
            info.kernel_virtual_base = KSEG0 + physical;
            info.kernel_size = kernel_size;
            if let Some(hal) = &hal {
                info.hal_image_base = hal.allocation - FIRMWARE_RAM_ALIAS;
                info.hal_image_size = hal.pages as u64 * PAGE;
            }
            info.memory_map = map as u64;
            info.memory_map_entries = entries as u64;
            info.memory_map_size_bytes = (entries * memory_map::RANGE_SIZE) as u64;
            info.memory_descriptor_size = memory_map::RANGE_SIZE as u32;
            info.installed_ram_bytes = qemu_ram.unwrap_or(0);
            info.firmware_cpu_count = cpu_count;
            info.kernel_stack_base = physical + kernel_size + HANDOFF_PAGES as u64 * PAGE;
            info.kernel_stack_size = STACK_PAGES as u64 * PAGE;
            let mut hives = [LoadedHive::empty(); SYSTEM_HIVE_PATHS.len()];
            if let Some(volume) = volume {
                let hives_pa =
                    physical + kernel_size + core::mem::offset_of!(Handoff, hives) as u64;
                volume.publish(&mut info, &mut hives, hives_pa);
            }
            let driver_record = if let Some((mapped_driver, record)) = driver {
                info.boot_driver_count = 1;
                info.boot_driver_records_count = 1;
                info.boot_driver_records = ptr::addr_of!((*handoff_address).driver) as u64;
                core::mem::forget(mapped_driver);
                record
            } else {
                BootDriverLoadRecord::EMPTY
            };
            handoff_address.write(Handoff {
                info,
                hives,
                driver: driver_record,
            });
            core::mem::forget(mapped);
            core::mem::forget(hal);
            jump_to_kernel(
                entry,
                handoff_address.cast(),
                kernel_base.add(reserved_pages * PAGE as usize),
            );
        }
        Err(ExitError::BeforeAttempt(status)) => {
            output(console, b"Cannot obtain EFI memory map\r\n");
            status
        }
        Err(ExitError::AfterAttempt) => stop(),
    }
}

unsafe fn map_volume_driver<'boot>(
    boot: &'boot BootServices,
    partition: &SystemPartition<'boot>,
) -> Result<(MappedImage<'boot>, BootDriverLoadRecord), Status> {
    let file = partition.read_file(
        BOOT_VOLUME_DRIVER_PATH,
        (NATIVE_DRIVER_MAX_PAGES * NATIVE_DRIVER_PAGE) as u64,
    )?;
    let raw = file.bytes();
    let header = Header::parse(raw, boot_machine()).map_err(|_| efi::LOAD_ERROR)?;
    let native = header
        .native_boot_driver(raw, boot_machine())
        .map_err(|_| efi::LOAD_ERROR)?;
    let pages = header.image_size / NATIVE_DRIVER_PAGE;
    let mut allocation = FIRMWARE_RAM_ALIAS + LOW_RAM_END - 1;
    let status = (boot.allocate_pages)(
        efi::ALLOCATE_MAX_ADDRESS,
        efi::LOADER_DATA,
        pages,
        &mut allocation,
    );
    if status != 0 {
        return Err(status);
    }
    let mapped = MappedImage {
        boot,
        allocation,
        pages,
    };
    let physical = allocation
        .checked_sub(FIRMWARE_RAM_ALIAS)
        .ok_or(efi::LOAD_ERROR)?;
    if physical > LOW_RAM_END - header.image_size as u64 {
        return Err(efi::LOAD_ERROR);
    }
    header
        .map(
            raw,
            core::slice::from_raw_parts_mut(mapped.base(), header.image_size),
        )
        .map_err(|_| efi::LOAD_ERROR)?;
    sync_instructions(mapped.base(), header.image_size);
    Ok((
        mapped,
        BootDriverLoadRecord::native_volume_driver(physical, header.image_size, native),
    ))
}

struct MappedImage<'boot> {
    boot: &'boot BootServices,
    allocation: u64,
    pages: usize,
}

impl<'boot> MappedImage<'boot> {
    unsafe fn load(
        boot: &'boot BootServices,
        image: &Kernel<'_>,
        extra: usize,
    ) -> Result<Self, Status> {
        let pages = image.page_count + extra;
        if image.physical_base + pages as u64 * PAGE > LOW_RAM_END {
            return Err(efi::LOAD_ERROR);
        }
        let requested = FIRMWARE_RAM_ALIAS + image.physical_base;
        let mut allocation = requested;
        let status = (boot.allocate_pages)(
            efi::ALLOCATE_ADDRESS,
            efi::LOADER_DATA,
            pages,
            &mut allocation,
        );
        if status & efi::ERROR != 0 {
            return Err(status);
        }
        let mapped = Self {
            boot,
            allocation,
            pages,
        };
        if allocation != requested {
            return Err(efi::LOAD_ERROR);
        }
        let base = mapped.base();
        ptr::write_bytes(base, 0, pages * PAGE as usize);
        ptr::copy_nonoverlapping(image.header_data.as_ptr(), base, image.header_data.len());
        for section in image.sections() {
            let destination = base.add(section.rva);
            ptr::copy_nonoverlapping(
                section.contents.as_ptr(),
                destination,
                section.contents.len(),
            );
            if section.executable {
                sync_instructions(destination, section.contents.len());
            }
        }
        Ok(mapped)
    }

    fn base(&self) -> *mut u8 {
        (KSEG0 + (self.allocation - FIRMWARE_RAM_ALIAS)) as *mut u8
    }
}

impl Drop for MappedImage<'_> {
    fn drop(&mut self) {
        unsafe { (self.boot.free_pages)(self.allocation, self.pages) };
    }
}

unsafe fn load_policy(boot: &BootServices, image: Handle) -> Option<(BootMode, BootOptions)> {
    let loaded = &*boot
        .protocol::<LoadedImage>(image, &efi::LOADED_IMAGE)
        .ok()?;
    if loaded.load_options_size as usize != boot_policy::SIZE || loaded.load_options.is_null() {
        return None;
    }
    boot_policy::decode(loaded.load_options.cast::<[u8; boot_policy::SIZE]>().read())
}

enum ExitError {
    BeforeAttempt(Status),
    AfterAttempt,
}

unsafe fn exit_boot_services(
    boot: &BootServices,
    image: Handle,
    qemu_ram: Option<u64>,
) -> Result<(*const u8, usize), ExitError> {
    let mut map = ptr::null_mut();
    let mut capacity = 0;
    let mut attempted = false;
    for _ in 0..8 {
        let mut size = capacity;
        let mut key = 0;
        let mut descriptor_size = 0;
        let mut descriptor_version = 0;
        let status = (boot.get_memory_map)(
            &mut size,
            map,
            &mut key,
            &mut descriptor_size,
            &mut descriptor_version,
        );
        if status == efi::BUFFER_TOO_SMALL && !attempted {
            if !map.is_null() {
                (boot.free_pool)(map);
            }
            capacity = size
                .checked_add(PAGE as usize)
                .ok_or(ExitError::BeforeAttempt(efi::LOAD_ERROR))?;
            let status = (boot.allocate_pool)(efi::LOADER_DATA, capacity, &mut map);
            if status & efi::ERROR != 0 {
                return Err(ExitError::BeforeAttempt(status));
            }
            continue;
        }
        if status == 0 && size <= capacity {
            if let Some(mut entries) =
                memory_map::compact(map, size, descriptor_size, descriptor_version)
            {
                if let Some(bytes) = qemu_ram {
                    entries = memory_map::append_unreported_ram(
                        map,
                        entries,
                        capacity,
                        qemu::HIGH_RAM_BASE,
                        bytes - LOW_RAM_END,
                    );
                }
                attempted = true;
                match (boot.exit_boot_services)(image, key) {
                    0 => return Ok((map, entries)),
                    efi::INVALID_PARAMETER => continue,
                    _ => return Err(ExitError::AfterAttempt),
                }
            }
        }
        if attempted {
            return Err(ExitError::AfterAttempt);
        }
        if !map.is_null() {
            (boot.free_pool)(map);
        }
        return Err(ExitError::BeforeAttempt(if status == 0 {
            efi::LOAD_ERROR
        } else {
            status
        }));
    }
    if attempted {
        return Err(ExitError::AfterAttempt);
    }
    if !map.is_null() {
        (boot.free_pool)(map);
    }
    Err(ExitError::BeforeAttempt(efi::LOAD_ERROR))
}

fn stop() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    stop()
}
