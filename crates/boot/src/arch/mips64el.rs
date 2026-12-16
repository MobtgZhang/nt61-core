#![allow(dead_code)]

#[path = "mips64el_menu.rs"]
mod boot_menu;

use alloc::{string::String, vec::Vec};
use core::{fmt::Write, ptr};
use nt61_arch::mips64el::boot::{
    efi::{
        self, BootServices, Handle, LoadedImage, PartitionIo, Pool, SimpleFileSystem, Status,
        SystemTable,
    },
    write_virt_uart,
};
use nt61_boot_types::{boot_image::Header, boot_options::BootOptions, boot_policy};

use crate::{
    bcd::BootEntry,
    bcd_parser::{read_boot_store, BcdHive},
};

const END: [u8; 4] = [0x7f, 0xff, 4, 0];
const BCD_FILE_LIMIT: usize = 8 << 20;
const LOADER_FILE_LIMIT: usize = 16 << 20;
const MIPS64EL_PE_MACHINE: u16 = 0x0166;
type Partition = ([u8; 16], u32, u64, u64);

#[global_allocator]
static ALLOCATOR: Pool = Pool;

pub(crate) unsafe fn boot_manager_run(image: Handle, system: *const SystemTable) -> Status {
    if system.is_null() || (*system).boot.is_null() {
        return efi::INVALID_PARAMETER;
    }
    Pool::initialize((*system).boot);
    log(format_args!("NT6.1 MIPS64EL bootmgr"));
    match run(image, &*system) {
        Ok(status) => status,
        Err(status) => {
            log(format_args!("MIPS64EL boot manager failed: {status:#x}"));
            efi::output((*system).console, b"Unable to boot from BCD.\r\n");
            status
        }
    }
}

unsafe fn run(image: Handle, system: &SystemTable) -> Result<Status, Status> {
    let boot = &*system.boot;
    let loaded = boot.protocol::<LoadedImage>(image, &efi::LOADED_IMAGE)?;
    let fs = boot.protocol::<SimpleFileSystem>((*loaded).device, &efi::SIMPLE_FILE_SYSTEM)?;
    let (path, bytes, store) =
        read_boot_store(|path| read_fat_file(fs, path, BCD_FILE_LIMIT)).ok_or(efi::LOAD_ERROR)?;
    let path = path.replace('/', "\\");
    log(format_args!(
        "BCD \\{path}: {} entries, timeout={}s",
        store.entry_count, store.timeout
    ));
    let hive = BcdHive::parse(&bytes).map_err(|_| efi::LOAD_ERROR)?;
    let entry = boot_menu::choose(system, &store, &hive).ok_or(efi::LOAD_ERROR)?;
    let description = String::from_utf16_lossy(entry.description.as_slice());
    let application = String::from_utf16_lossy(entry.application.as_slice());
    log(format_args!("BCD selected: {description} -> {application}"));
    let partition = hive
        .application_partition(entry.guid.0)
        .ok_or(efi::LOAD_ERROR)?;
    let (device, device_path) = find_partition(boot, partition).ok_or(efi::LOAD_ERROR)?;
    let partition_io = PartitionIo::open(boot, device)?;
    let source = if partition_io.is_ntfs()? {
        nt61_bootfs::ntfs::read_file_with_limit(
            &partition_io,
            &application,
            LOADER_FILE_LIMIT as u64,
        )
    } else {
        let fs = boot.protocol::<SimpleFileSystem>(device, &efi::SIMPLE_FILE_SYSTEM)?;
        read_fat_file(fs, &application, LOADER_FILE_LIMIT)
    }
    .ok_or(efi::NOT_FOUND)?;
    match Header::parse(&source, MIPS64EL_PE_MACHINE) {
        Ok(header) if header.subsystem == 10 && header.entry_rva != 0 && !header.is_dll => {}
        Ok(_) => {
            log(format_args!(
                "Rejected {application}: not an EFI application"
            ));
            return Err(efi::LOAD_ERROR);
        }
        Err(reason) => {
            log(format_args!("Rejected {application}: {reason}"));
            return Err(efi::LOAD_ERROR);
        }
    }
    start_loader(boot, image, device_path, entry, &source)
}

unsafe fn read_fat_file(fs: *mut SimpleFileSystem, path: &str, limit: usize) -> Option<Vec<u8>> {
    let mut directory = ptr::null_mut();
    if ((*fs).open_volume)(fs, &mut directory) != 0 || directory.is_null() {
        return None;
    }
    let slash = u16::from(b'/');
    let separator = u16::from(b'\\');
    let path = path.trim_start_matches(['/', '\\']);
    let path: Vec<_> = core::iter::once(separator)
        .chain(
            path.encode_utf16()
                .map(|unit| if unit == slash { separator } else { unit }),
        )
        .chain([0])
        .collect();
    let mut file = ptr::null_mut();
    let status = ((*directory).open)(directory, &mut file, path.as_ptr(), 1, 0);
    ((*directory).close)(directory);
    if status != 0 || file.is_null() {
        return None;
    }
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    let result = loop {
        let mut count = chunk.len();
        if ((*file).read)(file, &mut count, chunk.as_mut_ptr()) != 0
            || count > chunk.len()
            || count > limit - bytes.len()
        {
            break None;
        }
        if count == 0 {
            break Some(bytes);
        }
        bytes.extend_from_slice(&chunk[..count]);
    };
    ((*file).close)(file);
    result
}

unsafe fn find_partition(boot: &BootServices, partition: Partition) -> Option<(Handle, *mut u8)> {
    let mut handles = ptr::null_mut();
    let mut count = 0;
    if (boot.locate_handle_buffer)(2, &efi::BLOCK_IO, ptr::null(), &mut count, &mut handles) != 0
        || handles.is_null()
    {
        return None;
    }
    let result = core::slice::from_raw_parts(handles, count)
        .iter()
        .find_map(|&handle| {
            let path = boot.protocol::<u8>(handle, &efi::DEVICE_PATH).ok()?;
            path_nodes(path, 512, |kind, node| {
                kind == [4, 1]
                    && node.len() == 42
                    && node[40..] == [2, 2]
                    && node[4..8] == partition.1.to_le_bytes()
                    && node[8..16] == partition.2.to_le_bytes()
                    && node[16..24] == partition.3.to_le_bytes()
                    && node[24..40] == partition.0
            })
            .filter(|(_, found)| *found)
            .map(|_| (handle, path))
        });
    (boot.free_pool)(handles.cast());
    result
}

unsafe fn start_loader(
    boot: &BootServices,
    image: Handle,
    device: *const u8,
    entry: &BootEntry,
    source: &[u8],
) -> Result<Status, Status> {
    let path = entry.application.as_slice();
    if path.first() != Some(&u16::from(b'\\')) {
        return Err(efi::LOAD_ERROR);
    }
    let mut file_path = [0u8; 512];
    let file_len = 4 + (path.len() + 1) * 2;
    let limit = file_path
        .len()
        .checked_sub(file_len + END.len())
        .ok_or(efi::LOAD_ERROR)?;
    let (offset, _) = path_nodes(device, limit, |_, _| false).ok_or(efi::LOAD_ERROR)?;
    ptr::copy_nonoverlapping(device, file_path.as_mut_ptr(), offset);
    file_path[offset..offset + 2].copy_from_slice(&[4, 4]);
    file_path[offset + 2..offset + 4].copy_from_slice(&(file_len as u16).to_le_bytes());
    for (&character, bytes) in path.iter().zip(file_path[offset + 4..].chunks_exact_mut(2)) {
        bytes.copy_from_slice(&character.to_le_bytes());
    }
    file_path[offset + file_len..][..END.len()].copy_from_slice(&END);
    let mut child = ptr::null_mut();
    let status = (boot.load_image)(
        0,
        image,
        file_path.as_ptr(),
        source.as_ptr(),
        source.len(),
        &mut child,
    );
    if status & efi::ERROR != 0 {
        return Err(status);
    }
    let options = boot_policy::encode(
        &entry.guid.0,
        BootOptions::parse(&String::from_utf16_lossy(entry.load_options.as_slice())),
    );
    let loaded = boot.protocol::<LoadedImage>(child, &efi::LOADED_IMAGE)?;
    (*loaded).load_options = options.as_ptr();
    (*loaded).load_options_size = options.len() as u32;
    let status = (boot.start_image)(child, ptr::null_mut(), ptr::null_mut());
    if status & efi::ERROR != 0 {
        Err(status)
    } else {
        Ok(status)
    }
}

unsafe fn path_nodes(
    path: *const u8,
    limit: usize,
    mut visit: impl FnMut([u8; 2], &[u8]) -> bool,
) -> Option<(usize, bool)> {
    let mut offset = 0;
    let mut found = false;
    while offset <= limit {
        let header = path.add(offset).cast::<[u8; 4]>().read_unaligned();
        if header == END {
            return Some((offset, found));
        }
        let size = usize::from(u16::from_le_bytes([header[2], header[3]]));
        if header[0] == 0x7f || size < 4 || size > limit - offset {
            return None;
        }
        found |= visit(
            [header[0], header[1]],
            core::slice::from_raw_parts(path.add(offset), size),
        );
        offset += size;
    }
    None
}

pub fn write_com1_marker(bytes: &[u8]) {
    unsafe { write_virt_uart(bytes) };
}

fn log(args: core::fmt::Arguments<'_>) {
    struct Serial;
    impl Write for Serial {
        fn write_str(&mut self, message: &str) -> core::fmt::Result {
            unsafe { write_virt_uart(message.as_bytes()) };
            Ok(())
        }
    }
    let _ = write!(Serial, "{args}\r\n");
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    log(format_args!("{info}"));
    loop {
        core::hint::spin_loop();
    }
}
