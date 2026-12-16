use alloc::vec::Vec;
use core::{array, ptr};
use nt61_arch::mips64el::boot::{
    efi::{self, BootServices, File, Handle, LoadedImage, PartitionIo, SimpleFileSystem, Status},
    FIRMWARE_RAM_ALIAS, LOW_RAM_END, PAGE,
};
use nt61_boot_types::boot_types::{BootInfo, LoadedHive};

use crate::SYSTEM_HIVE_PATHS;

const MAX_DISK_BYTES: u64 = 128 * 1024 * 1024;
const MAX_HIVE_BYTES: u64 = 16 * 1024 * 1024;
const SECTOR: usize = PartitionIo::SECTOR_SIZE;
const READ_SECTORS: u64 = 128;

pub(super) struct Pages<'boot> {
    boot: &'boot BootServices,
    address: u64,
    count: usize,
}

impl<'boot> Pages<'boot> {
    unsafe fn new(boot: &'boot BootServices, bytes: u64) -> Result<Self, Status> {
        let mut address = 0;
        let count = bytes.div_ceil(PAGE) as usize;
        check((boot.allocate_pages)(
            efi::ALLOCATE_ANY_PAGES,
            efi::LOADER_DATA,
            count,
            &mut address,
        ))?;
        let allocation = Self {
            boot,
            address,
            count,
        };
        let physical = allocation.physical().ok_or(efi::LOAD_ERROR)?;
        if physical == 0 || physical + count as u64 * PAGE > LOW_RAM_END {
            return Err(efi::LOAD_ERROR);
        }
        Ok(allocation)
    }

    fn physical(&self) -> Option<u64> {
        self.address.checked_sub(FIRMWARE_RAM_ALIAS)
    }
}

impl Drop for Pages<'_> {
    fn drop(&mut self) {
        unsafe { (self.boot.free_pages)(self.address, self.count) };
    }
}

struct OpenFile(*mut File);

pub enum ImageFile<'boot> {
    Firmware { pages: Pages<'boot>, bytes: usize },
    Ntfs(Vec<u8>),
}

impl<'boot> ImageFile<'boot> {
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Firmware { pages, bytes } => unsafe {
                core::slice::from_raw_parts(pages.address as *const u8, *bytes)
            },
            Self::Ntfs(bytes) => bytes,
        }
    }

    unsafe fn into_pages(self, boot: &'boot BootServices) -> Result<(Pages<'boot>, usize), Status> {
        match self {
            Self::Firmware { pages, bytes } => Ok((pages, bytes)),
            Self::Ntfs(bytes) => {
                let pages = Pages::new(boot, bytes.len() as u64)?;
                ptr::copy_nonoverlapping(bytes.as_ptr(), pages.address as *mut u8, bytes.len());
                Ok((pages, bytes.len()))
            }
        }
    }
}

impl OpenFile {
    unsafe fn root(boot: &BootServices, device: Handle) -> Result<Self, Status> {
        let filesystem = boot.protocol::<SimpleFileSystem>(device, &efi::SIMPLE_FILE_SYSTEM)?;
        let mut root = ptr::null_mut();
        check(((*filesystem).open_volume)(filesystem, &mut root))?;
        Self::from_raw(root)
    }

    unsafe fn open_path(&self, name: &str) -> Result<Self, Status> {
        let mut path = [0u16; 64];
        if name.len() >= path.len() || !name.is_ascii() {
            return Err(efi::INVALID_PARAMETER);
        }
        for (unit, byte) in path.iter_mut().zip(name.bytes()) {
            *unit = u16::from(byte.to_ascii_uppercase());
        }
        let mut file = ptr::null_mut();
        check(((*self.0).open)(self.0, &mut file, path.as_ptr(), 1, 0))?;
        Self::from_raw(file)
    }

    fn from_raw(file: *mut File) -> Result<Self, Status> {
        (!file.is_null())
            .then_some(Self(file))
            .ok_or(efi::LOAD_ERROR)
    }

    unsafe fn read<'boot>(
        &self,
        boot: &'boot BootServices,
        limit: u64,
    ) -> Result<(Pages<'boot>, usize), Status> {
        let mut data = [0u64; 32];
        let mut info_size = core::mem::size_of_val(&data);
        check(((*self.0).get_info)(
            self.0,
            &efi::FILE_INFO,
            &mut info_size,
            data.as_mut_ptr().cast(),
        ))?;
        let bytes = data[1];
        if info_size < 16 || bytes == 0 || bytes > limit {
            return Err(efi::LOAD_ERROR);
        }
        let pages = Pages::new(boot, bytes)?;
        let mut read = bytes as usize;
        check(((*self.0).read)(
            self.0,
            &mut read,
            pages.address as *mut u8,
        ))?;
        if read != bytes as usize {
            return Err(efi::LOAD_ERROR);
        }
        Ok((pages, read))
    }
}

impl Drop for OpenFile {
    fn drop(&mut self) {
        unsafe { ((*self.0).close)(self.0) };
    }
}

pub struct SystemVolume<'boot> {
    disk: Pages<'boot>,
    disk_bytes: u64,
    records: [LoadedHive; SYSTEM_HIVE_PATHS.len()],
    _hives: [Option<Pages<'boot>>; SYSTEM_HIVE_PATHS.len()],
    count: usize,
}

pub struct SystemPartition<'boot> {
    boot: &'boot BootServices,
    io: PartitionIo<'boot>,
    fat_root: Option<OpenFile>,
}

impl<'boot> SystemPartition<'boot> {
    pub unsafe fn open(boot: &'boot BootServices, image: Handle) -> Result<Self, Status> {
        let loaded = boot.protocol::<LoadedImage>(image, &efi::LOADED_IMAGE)?;
        let device = (*loaded).device;
        let io = PartitionIo::open(boot, device)?;
        let fat_root = if io.is_ntfs()? {
            None
        } else {
            Some(OpenFile::root(boot, device)?)
        };
        Ok(Self { boot, io, fat_root })
    }

    pub fn filesystem_marker(&self) -> &'static [u8] {
        if self.fat_root.is_some() {
            b"[WINLOAD] System volume: FAT32\r\n"
        } else {
            b"[WINLOAD] System volume: NTFS\r\n"
        }
    }

    pub unsafe fn read_file(&self, path: &str, limit: u64) -> Result<ImageFile<'boot>, Status> {
        if let Some(root) = &self.fat_root {
            let (pages, bytes) = root.open_path(path)?.read(self.boot, limit)?;
            Ok(ImageFile::Firmware { pages, bytes })
        } else {
            nt61_bootfs::ntfs::read_file_with_limit(&self.io, path, limit)
                .filter(|bytes| !bytes.is_empty())
                .map(ImageFile::Ntfs)
                .ok_or(efi::NOT_FOUND)
        }
    }

    pub unsafe fn capture(&self) -> Result<Option<SystemVolume<'boot>>, Status> {
        let (system_name, system_path) = SYSTEM_HIVE_PATHS[0];
        let (system_record, system_pages) = match self.read_hive(system_name, system_path) {
            Ok(hive) => hive,
            Err(efi::NOT_FOUND) if self.fat_root.is_some() => return Ok(None),
            Err(status) => return Err(status),
        };

        let blocks = self.io.blocks().ok_or(efi::LOAD_ERROR)?;
        let disk_bytes = blocks
            .checked_mul(SECTOR as u64)
            .filter(|&bytes| bytes <= MAX_DISK_BYTES)
            .ok_or(efi::LOAD_ERROR)?;
        let disk = Pages::new(self.boot, disk_bytes)?;
        for lba in (0..blocks).step_by(READ_SECTORS as usize) {
            let bytes = (blocks - lba).min(READ_SECTORS) as usize * SECTOR;
            let address = (disk.address + lba * SECTOR as u64) as *mut u8;
            self.io.read_into(lba, bytes, address)?;
        }

        let mut records = [LoadedHive::empty(); SYSTEM_HIVE_PATHS.len()];
        let mut hives = array::from_fn(|_| None);
        records[0] = system_record;
        hives[0] = Some(system_pages);
        let mut count = 1;
        for &(name, path) in &SYSTEM_HIVE_PATHS[1..] {
            let (record, pages) = match self.read_hive(name, path) {
                Ok(hive) => hive,
                Err(efi::NOT_FOUND) => continue,
                Err(status) => return Err(status),
            };
            records[count] = record;
            hives[count] = Some(pages);
            count += 1;
        }
        Ok(Some(SystemVolume {
            disk,
            disk_bytes,
            records,
            _hives: hives,
            count,
        }))
    }

    unsafe fn read_hive(
        &self,
        name: &str,
        path: &str,
    ) -> Result<(LoadedHive, Pages<'boot>), Status> {
        let (pages, bytes) = self
            .read_file(path, MAX_HIVE_BYTES)?
            .into_pages(self.boot)?;
        if bytes < 4096 {
            return Err(efi::LOAD_ERROR);
        }
        let mut record = LoadedHive::empty();
        record.name[..name.len()].copy_from_slice(name.as_bytes());
        record.name_len = name.len() as u32;
        record.ptr = pages.physical().ok_or(efi::LOAD_ERROR)?;
        record.len = bytes as u32;
        Ok((record, pages))
    }
}

impl SystemVolume<'_> {
    pub fn publish(
        self,
        info: &mut BootInfo,
        records: &mut [LoadedHive; SYSTEM_HIVE_PATHS.len()],
        records_pa: u64,
    ) {
        info.sys_image_base = self.disk.address - FIRMWARE_RAM_ALIAS;
        info.sys_image_size = self.disk_bytes;
        info.sys_block_size = SECTOR as u32;
        *records = self.records;
        info.hives = records_pa;
        info.hive_count = self.count as u32;
        core::mem::forget(self);
    }
}

fn check(status: Status) -> Result<(), Status> {
    if status & efi::ERROR == 0 {
        Ok(())
    } else {
        Err(status)
    }
}
