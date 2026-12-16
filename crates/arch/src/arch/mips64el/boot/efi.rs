use alloc::vec::Vec;
use core::{
    alloc::{GlobalAlloc, Layout},
    arch::{asm, global_asm},
    ffi::c_void,
    mem, ptr,
};

global_asm!(include_str!("efi_start.S"));

#[doc(hidden)]
#[macro_export]
macro_rules! mips64el_efi_entry {
    ($run:path) => {
        #[unsafe(no_mangle)]
        unsafe extern "C" fn efi_main(
            image: $crate::mips64el::boot::efi::Handle,
            system: *const $crate::mips64el::boot::efi::SystemTable,
        ) -> $crate::mips64el::boot::efi::Status {
            unsafe { $run(image, system) }
        }
    };
}

pub type Handle = *mut c_void;
pub type Status = usize;
pub type Event = *mut c_void;
pub const ERROR: usize = 1 << (usize::BITS - 1);
pub const INVALID_PARAMETER: Status = ERROR | 2;
pub const BUFFER_TOO_SMALL: Status = ERROR | 5;
pub const LOAD_ERROR: Status = ERROR | 1;
pub const NOT_FOUND: Status = ERROR | 14;
pub const LOADER_DATA: u32 = 2;
pub const ALLOCATE_ANY_PAGES: u32 = 0;
pub const ALLOCATE_MAX_ADDRESS: u32 = 1;
pub const ALLOCATE_ADDRESS: u32 = 2;
pub const NOT_READY: Status = ERROR | 6;
pub const DEVICE_PATH: Guid = Guid(
    0x09576e91,
    0x6d3f,
    0x11d2,
    [0x8e, 0x39, 0, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);
pub const LOADED_IMAGE: Guid = Guid(
    0x5b1b31a1,
    0x9562,
    0x11d2,
    [0x8e, 0x3f, 0, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);
pub const SIMPLE_FILE_SYSTEM: Guid = Guid(
    0x964e5b22,
    0x6459,
    0x11d2,
    [0x8e, 0x39, 0, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);
pub const BLOCK_IO: Guid = Guid(
    0x964e5b21,
    0x6459,
    0x11d2,
    [0x8e, 0x39, 0, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);
pub const FILE_INFO: Guid = Guid(
    0x09576e92,
    0x6d3f,
    0x11d2,
    [0x8e, 0x39, 0, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);

#[repr(C)]
pub struct Console {
    _reset: usize,
    pub output_string: unsafe extern "C" fn(*mut Self, *const u16) -> Status,
}

#[repr(C)]
pub struct SystemTable {
    _before_input: [usize; 6],
    pub input: *mut SimpleInput,
    _console_handle: Handle,
    pub console: *mut Console,
    _before_boot: [usize; 3],
    pub boot: *const BootServices,
}

#[repr(C)]
#[derive(Default)]
pub struct InputKey {
    pub scan: u16,
    pub unicode: u16,
}

#[repr(C)]
pub struct SimpleInput {
    _reset: usize,
    pub read_key: unsafe extern "C" fn(*mut Self, *mut InputKey) -> Status,
}

#[repr(C)]
pub struct Guid(pub u32, pub u16, pub u16, pub [u8; 8]);

#[repr(C)]
pub struct LoadedImage {
    pub revision: u32,
    pub parent: Handle,
    pub system: *const SystemTable,
    pub device: Handle,
    _file_path_and_reserved: [usize; 2],
    pub load_options_size: u32,
    pub load_options: *const u8,
}

#[repr(C)]
pub struct SimpleFileSystem {
    _revision: u64,
    pub open_volume: unsafe extern "C" fn(*mut Self, *mut *mut File) -> Status,
}

#[repr(C)]
pub struct File {
    _revision: u64,
    pub open: unsafe extern "C" fn(*mut Self, *mut *mut Self, *const u16, u64, u64) -> Status,
    pub close: unsafe extern "C" fn(*mut Self) -> Status,
    _delete: usize,
    pub read: unsafe extern "C" fn(*mut Self, *mut usize, *mut u8) -> Status,
    _write_and_position: [usize; 3],
    pub get_info: unsafe extern "C" fn(*mut Self, *const Guid, *mut usize, *mut u8) -> Status,
}

#[repr(C)]
pub struct BlockMedia {
    pub id: u32,
    _removable: u8,
    pub present: u8,
    pub logical_partition: u8,
    _read_only: u8,
    _write_caching: u8,
    pub block_size: u32,
    pub io_align: u32,
    pub last_block: u64,
}

#[repr(C)]
pub struct BlockIo {
    _revision: u64,
    pub media: *const BlockMedia,
    _reset: usize,
    pub read_blocks: unsafe extern "C" fn(*mut Self, u32, u64, usize, *mut u8) -> Status,
}

pub struct PartitionIo<'boot> {
    block_io: *mut BlockIo,
    media: &'boot BlockMedia,
}

impl<'boot> PartitionIo<'boot> {
    pub const SECTOR_SIZE: usize = 512;

    pub unsafe fn open(boot: &'boot BootServices, device: Handle) -> Result<Self, Status> {
        let block_io = boot.protocol::<BlockIo>(device, &BLOCK_IO)?;
        let media = (*block_io).media.as_ref().ok_or(LOAD_ERROR)?;
        if media.present == 0
            || media.logical_partition == 0
            || media.block_size as usize != Self::SECTOR_SIZE
            || (media.io_align > 1
                && (!media.io_align.is_power_of_two()
                    || media.io_align as usize > Self::SECTOR_SIZE))
        {
            return Err(LOAD_ERROR);
        }
        Ok(Self { block_io, media })
    }

    pub fn blocks(&self) -> Option<u64> {
        self.media.last_block.checked_add(1)
    }

    pub unsafe fn read_into(&self, lba: u64, bytes: usize, buffer: *mut u8) -> Result<(), Status> {
        let status =
            ((*self.block_io).read_blocks)(self.block_io, self.media.id, lba, bytes, buffer);
        if status & ERROR == 0 {
            Ok(())
        } else {
            Err(status)
        }
    }

    pub fn is_ntfs(&self) -> Result<bool, Status> {
        use nt61_bootfs::SectorReader as _;
        let sector = self.read_sectors(0, 1).ok_or(LOAD_ERROR)?;
        Ok(sector.get(3..11) == Some(b"NTFS    "))
    }
}

impl nt61_bootfs::SectorReader for PartitionIo<'_> {
    fn read_sectors(&self, lba: u64, count: u32) -> Option<Vec<u8>> {
        if count == 0 || lba.checked_add(u64::from(count))? > self.blocks()? {
            return None;
        }
        let bytes = (count as usize).checked_mul(Self::SECTOR_SIZE)?;
        let align = (self.media.io_align as usize).max(1);
        let capacity = bytes.checked_add(align - 1)?;
        let mut buffer = Vec::new();
        buffer.try_reserve_exact(capacity).ok()?;
        buffer.resize(capacity, 0);
        let offset = buffer.as_ptr().align_offset(align);
        unsafe {
            self.read_into(lba, bytes, buffer.as_mut_ptr().add(offset))
                .ok()?
        };
        buffer.copy_within(offset..offset + bytes, 0);
        buffer.truncate(bytes);
        Some(buffer)
    }
}

pub struct Pool;
static mut POOL_SERVICES: *const BootServices = ptr::null();

impl Pool {
    pub unsafe fn initialize(boot: *const BootServices) {
        POOL_SERVICES = boot;
    }
}

unsafe impl GlobalAlloc for Pool {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let header = mem::size_of::<*mut u8>();
        let align = layout.align().max(header);
        let Some(size) = layout.size().checked_add(header + align - 1) else {
            return ptr::null_mut();
        };
        let mut pool = ptr::null_mut();
        if POOL_SERVICES.is_null()
            || ((*POOL_SERVICES).allocate_pool)(LOADER_DATA, size, &mut pool) != 0
        {
            return ptr::null_mut();
        }
        let aligned = pool.add(header + pool.add(header).align_offset(align));
        aligned.cast::<*mut u8>().sub(1).write(pool);
        aligned
    }

    unsafe fn dealloc(&self, pointer: *mut u8, _: Layout) {
        ((*POOL_SERVICES).free_pool)(pointer.cast::<*mut u8>().sub(1).read());
    }
}

#[repr(C)]
pub struct BootServices {
    _header_and_tpl: [usize; 5],
    pub allocate_pages: unsafe extern "C" fn(u32, u32, usize, *mut u64) -> Status,
    pub free_pages: unsafe extern "C" fn(u64, usize) -> Status,
    pub get_memory_map:
        unsafe extern "C" fn(*mut usize, *mut u8, *mut usize, *mut usize, *mut u32) -> Status,
    pub allocate_pool: unsafe extern "C" fn(u32, usize, *mut *mut u8) -> Status,
    pub free_pool: unsafe extern "C" fn(*mut u8) -> Status,
    pub create_event: unsafe extern "C" fn(u32, usize, usize, usize, *mut Event) -> Status,
    pub set_timer: unsafe extern "C" fn(Event, u32, u64) -> Status,
    _wait_signal: [usize; 2],
    pub close_event: unsafe extern "C" fn(Event) -> Status,
    pub check_event: unsafe extern "C" fn(Event) -> Status,
    _install_protocols: [usize; 3],
    pub handle_protocol: unsafe extern "C" fn(Handle, *const Guid, *mut *mut c_void) -> Status,
    _before_load_image: [usize; 5],
    pub load_image:
        unsafe extern "C" fn(u8, Handle, *const u8, *const u8, usize, *mut Handle) -> Status,
    pub start_image: unsafe extern "C" fn(Handle, *mut usize, *mut *mut u16) -> Status,
    _before_exit: [usize; 2],
    pub exit_boot_services: unsafe extern "C" fn(Handle, usize) -> Status,
    _get_next_monotonic_count: usize,
    pub stall: unsafe extern "C" fn(usize) -> Status,
    _before_locate_handle_buffer: [usize; 7],
    pub locate_handle_buffer: unsafe extern "C" fn(
        u32,
        *const Guid,
        *const c_void,
        *mut usize,
        *mut *mut Handle,
    ) -> Status,
    pub locate_protocol:
        unsafe extern "C" fn(*const Guid, *const c_void, *mut *mut c_void) -> Status,
}

impl BootServices {
    pub unsafe fn protocol<Interface>(
        &self,
        handle: Handle,
        guid: &Guid,
    ) -> Result<*mut Interface, Status> {
        let mut value = core::ptr::null_mut();
        let status = (self.handle_protocol)(handle, guid, &mut value);
        if status & ERROR != 0 {
            return Err(status);
        }
        (!value.is_null()).then_some(value.cast()).ok_or(LOAD_ERROR)
    }
}

const _: () = {
    assert!(core::mem::offset_of!(SystemTable, console) == 64);
    assert!(core::mem::offset_of!(SystemTable, input) == 48);
    assert!(core::mem::offset_of!(SystemTable, boot) == 96);
    assert!(core::mem::offset_of!(BootServices, get_memory_map) == 56);
    assert!(core::mem::offset_of!(BootServices, handle_protocol) == 152);
    assert!(core::mem::offset_of!(BootServices, load_image) == 200);
    assert!(core::mem::offset_of!(BootServices, start_image) == 208);
    assert!(core::mem::offset_of!(BootServices, exit_boot_services) == 232);
    assert!(core::mem::offset_of!(BootServices, stall) == 248);
    assert!(core::mem::offset_of!(BootServices, locate_handle_buffer) == 312);
    assert!(core::mem::offset_of!(BootServices, locate_protocol) == 320);
    assert!(core::mem::offset_of!(LoadedImage, device) == 24);
    assert!(core::mem::offset_of!(LoadedImage, load_options) == 56);
    assert!(core::mem::offset_of!(File, get_info) == 64);
    assert!(core::mem::offset_of!(BlockMedia, last_block) == 24);
    assert!(core::mem::offset_of!(BlockIo, read_blocks) == 24);
};

pub unsafe fn output(console: *mut Console, text: &[u8]) {
    if !console.is_null() && text.len() < 96 {
        let mut wide = [0u16; 96];
        for (index, byte) in text.iter().enumerate() {
            wide[index] = u16::from(*byte);
        }
        ((*console).output_string)(console, wide.as_ptr());
    }
}

pub unsafe fn sync_instructions(base: *mut u8, length: usize) {
    let step: usize;
    asm!("rdhwr {step}, $1", step = out(reg) step, options(nostack));
    if step.is_power_of_two() && length != 0 {
        let mut address = (base as usize) & !(step - 1);
        let end = base as usize + length;
        while address < end {
            asm!("synci 0({address})", address = in(reg) address, options(nostack));
            address += step;
        }
    }
    asm!("sync", options(nostack));
}

pub unsafe fn jump_to_kernel(entry: u64, boot_info: *const u8, stack_top: *mut u8) -> ! {
    asm!(
        ".set push",
        ".set noreorder",
        "di",
        "ehb",
        "move $sp, $5",
        "jr.hb $25",
        "nop",
        ".set pop",
        in("$4") boot_info,
        in("$5") stack_top,
        in("$25") entry,
        options(noreturn),
    )
}
