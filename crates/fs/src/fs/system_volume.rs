//! System-volume operations for the desktop and other VFS clients.
//!
//! Reads dispatch through the mounted filesystem, never through a synthetic
//! directory tree. Writes affect the kernel's system-volume mirror. Flushing
//! that mirror to the host block device is a separate storage-layer operation.
use super::{fat32, ntfs, FsType};
use crate::arch::common::btl::io::{FileLockKey, FileRangeLocks, FileShareLease, OpenedFile};
use crate::arch::common::btl::nt61::{
    FileBasicInformation, FileHandleInformation, VolumeInformation,
};
use crate::se::token::Token;
use alloc::{string::String, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const INVALID: u32 = 0xC000_000D;
const NOT_FOUND: u32 = 0xC000_0034;
const UNSUPPORTED: u32 = 0xC000_00BB;
const IO_ERROR: u32 = 0xC000_0001;
const PATH_NOT_FOUND: u32 = 0xC000_003A;
const ACCESS_DENIED: u32 = 0xC000_0022;
const SHARING_VIOLATION: u32 = 0xC000_0043;
const DELETE_PENDING: u32 = 0xC000_0056;
const MUTABLE_FILE_ATTRIBUTES: u32 = 0x3127;
static BUSY: AtomicBool = AtomicBool::new(false);
static GUEST_OPENS: spin::Mutex<Vec<GuestFileOpen>> = spin::Mutex::new(Vec::new());
static GUEST_FILE_LOCKS: spin::Mutex<FileRangeLocks> = spin::Mutex::new(FileRangeLocks::new());
static SHARE_OPENS: spin::Mutex<Vec<ShareOpen>> = spin::Mutex::new(Vec::new());
static NEXT_SHARE_OPEN: AtomicU64 = AtomicU64::new(1);
#[path = "volume_lock.rs"]
mod volume_lock;

struct GuestFileOpen {
    record: u64,
    target: Option<ntfs::security_target::FileSecurityTarget>,
    references: usize,
    mappings: usize,
    delete_path: Option<String>,
}

struct ShareOpen {
    id: u64,
    target: ntfs::security_target::FileSecurityTarget,
    access: u32,
    share: u32,
}

fn share_access_classes(granted: u32) -> u32 {
    u32::from(granted & 0x21 != 0)
        | (u32::from(granted & 6 != 0) << 1)
        | (u32::from(granted & 0x1_0000 != 0) << 2)
}

fn release_share_open(id: u64) {
    let mut opens = SHARE_OPENS.lock();
    if let Some(index) = opens.iter().position(|open| open.id == id) {
        opens.swap_remove(index);
    }
}

fn reserve_share_open(
    target: ntfs::security_target::FileSecurityTarget,
    granted: u32,
    share: u32,
) -> Result<FileShareLease, u32> {
    let access = share_access_classes(granted);
    let mut opens = SHARE_OPENS.lock();
    if access != 0
        && opens.iter().any(|open| {
            open.target == target
                && open.access != 0
                && (access & !open.share != 0 || open.access & !share != 0)
        })
    {
        return Err(SHARING_VIOLATION);
    }
    opens.try_reserve(1).map_err(|_| 0xc000_0017u32)?;
    let id = NEXT_SHARE_OPEN
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
        .map_err(|_| 0xc000_011fu32)?;
    opens.push(ShareOpen {
        id,
        target,
        access,
        share,
    });
    Ok(FileShareLease::new(id, release_share_open))
}

/// Persist pending NTFS system-volume mutations to its identified boot disk.
/// Returns an error for unsupported/ambiguous media or a short write.
pub fn flush() -> Result<(), u32> {
    let _guard = VolumeGuard::acquire()?;
    super::system_mirror::flush()
}

pub fn flush_pending() -> Result<(), u32> {
    let _guard = VolumeGuard::acquire()?;
    super::system_mirror::flush_pending()
}

struct VolumeGuard(Option<*const u8>);
impl VolumeGuard {
    fn acquire() -> Result<Self, u32> {
        // A command worker can be flushing while Explorer polls a directory.
        // Contention is not an I/O failure: wait without disabling interrupts
        // so the owner can finish even on a single processor.
        volume_lock::acquire(&BUSY, crate::ke::scheduler::yield_);
        let previous = super::active_partition_ramdisk();
        if let Some(base) = super::sys_mirror_address() {
            super::set_active_partition_ramdisk(Some(base));
        }
        Ok(Self(previous))
    }
}
impl Drop for VolumeGuard {
    fn drop(&mut self) {
        super::set_active_partition_ramdisk(self.0);
        BUSY.store(false, Ordering::Release);
    }
}

#[derive(Debug)]
pub struct Entry {
    pub name: String,
    pub directory: bool,
    pub size: u64,
}

/// Full mounted NTFS directory metadata for Win32 enumeration. Other volume
/// formats must supply their own timestamp/attribute conversion before use.
pub fn directory_metadata(path: &str, token: &Token) -> Result<Vec<ntfs::DirectoryEntry>, u32> {
    const FILE_LIST_DIRECTORY: u32 = 1;
    let path = normalize(path)?;
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    let record = authorize_ntfs_directory(fs, &path, FILE_LIST_DIRECTORY, |descriptor, access| {
        check_file_access(descriptor, token, access)
    })?;
    ntfs::list_directory_checked(fs, record).map_err(|status| status as u32)
}

/// Resolve each component's spelling or DOS alias against the mounted NTFS index.
pub fn guest_path_name(path: &str, short: bool, token: &Token) -> Result<String, u32> {
    resolve_guest_path_name(path, short, token, None)
}

pub fn guest_open_path_name(path: &str, record: Option<u64>, token: &Token) -> Result<String, u32> {
    resolve_guest_path_name(path, false, token, record)
}

fn resolve_guest_path_name(
    path: &str,
    short: bool,
    token: &Token,
    expected: Option<u64>,
) -> Result<String, u32> {
    const FILE_LIST_DIRECTORY: u32 = 1;
    let path = normalize(path)?;
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    let mut directory = ntfs::system_records::ROOT_DIRECTORY;
    let mut output = String::from("C:\\");
    let mut parts = path[3..].split_terminator('\\').peekable();
    while let Some(part) = parts.next() {
        parent_leaf(alloc::format!("C:\\{part}").as_str())?;
        check_file_access(
            &ntfs_record_descriptor(fs, directory)?,
            token,
            FILE_LIST_DIRECTORY,
        )?;
        let name: Vec<_> = part.encode_utf16().collect();
        let (record, spelling) =
            ntfs::directory_name(fs, directory, &name, short).map_err(|status| {
                if parts.peek().is_some() && status as u32 == NOT_FOUND {
                    PATH_NOT_FOUND
                } else {
                    status as u32
                }
            })?;
        output.push_str(&String::from_utf16(&spelling).map_err(|_| IO_ERROR)?);
        if parts.peek().is_some() {
            ntfs::check_directory_component(fs, record).map_err(|status| status as u32)?;
            output.push('\\');
            directory = record;
        } else if expected.is_some_and(|expected| expected != record) {
            return Err(NOT_FOUND);
        }
    }
    Ok(output)
}

fn authorize_ntfs_directory(
    fs: &ntfs::NtfsFileSystem,
    path: &str,
    access: u32,
    authorize: impl FnOnce(&[u8], u32) -> Result<u32, u32>,
) -> Result<u64, u32> {
    let record = ntfs_directory_record(fs, path)?;
    authorize(&ntfs_record_descriptor(fs, record)?, access)?;
    Ok(record)
}

fn ntfs_record_descriptor(fs: &ntfs::NtfsFileSystem, record: u64) -> Result<Vec<u8>, u32> {
    let file = ntfs::get_file_by_record(fs, record).ok_or(IO_ERROR)?;
    let target = file.security_target.ok_or(UNSUPPORTED)?;
    ntfs::security::read_security_target_descriptor(&fs.ntfs_data, target)
        .map_err(|status| status as u32)
}

fn check_file_access(descriptor: &[u8], token: &Token, access: u32) -> Result<u32, u32> {
    crate::libs::ntdll::security::check_file_descriptor(descriptor, token, access)
        .map_err(|status| status as u32)
}

fn creation_descriptor(
    fs: &ntfs::NtfsFileSystem,
    parent: u64,
    directory: bool,
    token: &Token,
) -> Result<Vec<u8>, u32> {
    let descriptor = ntfs_record_descriptor(fs, parent)?;
    check_file_access(&descriptor, token, if directory { 4 } else { 2 })?;
    ntfs::creation_security::child_descriptor(&descriptor, token, directory)
}

fn intern_creation_descriptor(fs: &ntfs::NtfsFileSystem, bytes: &[u8]) -> Result<u32, u32> {
    ntfs::security::intern_security_descriptor(fs, bytes, || {
        super::system_mirror::flush().map_err(|status| status as i32)
    })
    .map_err(|status| status as u32)
}

/// Canonical absolute system-volume path. Reject other drives and traversal
/// above the root before a filesystem-specific resolver sees the input.
pub fn normalize(path: &str) -> Result<String, u32> {
    if path.contains('\0') || path.len() > 1024 {
        return Err(INVALID);
    }
    let path = path.replace('\\', "/");
    let path = if let Some((drive, rest)) = path.split_once(':') {
        if !drive.eq_ignore_ascii_case("C") {
            return Err(NOT_FOUND);
        }
        rest
    } else {
        path.as_str()
    };
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(INVALID);
                }
            }
            _ => parts.push(part),
        }
    }
    Ok(alloc::format!("C:\\{}", parts.join("\\")))
}
fn utf16(path: &str) -> Vec<u16> {
    path.encode_utf16().chain(core::iter::once(0)).collect()
}
fn fat_directory(fs: &fat32::Fat32FileSystem, path: &str) -> Result<u32, u32> {
    if path == "C:\\" {
        return Ok(fs.fat_data.root_cluster);
    }
    let entry = fat32::find_file_at_path(fs, path)
        .filter(|entry| entry.is_directory())
        .ok_or(NOT_FOUND)?;
    Ok(entry.first_cluster())
}
fn parent_leaf(path: &str) -> Result<(&str, &str), u32> {
    let (parent, leaf) = path.rsplit_once('\\').ok_or(INVALID)?;
    if leaf.is_empty()
        || leaf.encode_utf16().count() > 255
        || leaf
            .chars()
            .any(|c| c < ' ' || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        || leaf.ends_with(['.', ' '])
    {
        return Err(INVALID);
    }
    // The shared Win32 path boundary must enforce these rules for CMD too,
    // rather than relying on Explorer's rename textbox to reject them.
    let stem = leaf.split('.').next().unwrap_or("").trim_end_matches(' ');
    let reserved = ["CON", "PRN", "AUX", "NUL"]
        .iter()
        .any(|v| stem.eq_ignore_ascii_case(v));
    let numbered_device = stem.get(..3).is_some_and(|prefix| {
        prefix.eq_ignore_ascii_case("COM") || prefix.eq_ignore_ascii_case("LPT")
    }) && matches!(
        stem.get(3..),
        Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
    );
    if reserved || numbered_device {
        return Err(INVALID);
    }
    Ok((if parent == "C:" { "C:\\" } else { parent }, leaf))
}

/// Current allocation totals from the mounted system volume, in bytes.
/// Never derive free space from directory lengths or the RAM mirror size.
pub fn space(path: &str) -> Result<(u64, u64), u32> {
    normalize(path)?;
    let _guard = VolumeGuard::acquire()?;
    match super::detect_system_partition_type() {
        FsType::Ntfs => {
            let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
            ntfs::query_space_bytes(fs).ok_or(IO_ERROR)
        }
        FsType::Fat32 => {
            let fs = fat32::get_mounted_fs().ok_or(NOT_FOUND)?;
            fat32::extended_api::query_space_bytes(fs).map_err(|status| status as u32)
        }
        _ => Err(UNSUPPORTED),
    }
}

pub fn fragmentation(path: &str) -> Result<[u64; 7], u32> {
    if normalize(path)? != "C:\\" {
        return Err(INVALID);
    }
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    ntfs::analyze_fragmentation(fs).ok_or(IO_ERROR)
}

pub fn allocation_units(directory: &str) -> Result<(u32, u32, u64, u64), u32> {
    let directory = normalize(directory)?;
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    if directory != "C:\\"
        && !ntfs::open_file(fs, &utf16(&directory), None).is_some_and(|file| file.is_directory)
    {
        return Err(PATH_NOT_FOUND);
    }
    ntfs::query_allocation_units(fs).ok_or(IO_ERROR)
}

pub fn list(path: &str) -> Result<Vec<Entry>, u32> {
    let path = normalize(path)?;
    let _guard = VolumeGuard::acquire()?;
    let entries = match super::detect_system_partition_type() {
        FsType::Ntfs => {
            let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
            let record = if path == "C:\\" {
                5
            } else {
                let handle = ntfs::open_file(fs, &utf16(&path), None)
                    .filter(|h| h.is_directory)
                    .ok_or(NOT_FOUND)?;
                handle.mft_record
            };
            ntfs::list_directory_checked(fs, record)
                .map_err(|e| e as u32)?
                .into_iter()
                .map(|entry| Entry {
                    name: String::from_utf16_lossy(&entry.name),
                    directory: entry.is_directory,
                    size: entry.file_size,
                })
                .collect()
        }
        FsType::Fat32 => {
            let fs = fat32::get_mounted_fs().ok_or(NOT_FOUND)?;
            fat32::directory_entries(fs, fat_directory(fs, &path)?)
                .map_err(|e| e as u32)?
                .into_iter()
                .map(|entry| Entry {
                    name: entry.name,
                    directory: entry.raw.is_directory(),
                    size: entry.raw.file_size() as u64,
                })
                .collect()
        }
        FsType::Ext2 | FsType::Ext3 | FsType::Ext4 => {
            super::ext2::extended_api::list_directory(&path)
                .map_err(|e| e as u32)?
                .into_iter()
                .map(|entry| Entry {
                    name: entry.name,
                    directory: entry.is_directory,
                    size: entry.size,
                })
                .collect()
        }
        FsType::Refs => list_refs(&path)?,
        _ => return Err(UNSUPPORTED),
    };
    Ok(entries
        .into_iter()
        .filter(|entry| !matches!(entry.name.as_str(), "." | "..") && !entry.name.starts_with('$'))
        .collect())
}

fn list_refs(path: &str) -> Result<Vec<Entry>, u32> {
    let mut header = [0u8; 512];
    if super::sys_ramdisk_read(0x1000, &mut header) != 512 {
        return Err(IO_ERROR);
    }
    let size = u64::from_le_bytes(header[88..96].try_into().map_err(|_| IO_ERROR)?) as usize;
    if !(272..=16 * 1024 * 1024).contains(&size) {
        return Err(IO_ERROR);
    }
    let mut table = alloc::vec![0;size];
    if super::sys_ramdisk_read(0x2000, &mut table) != size {
        return Err(IO_ERROR);
    }
    let normalized = path[3..].replace('\\', "/");
    let prefix = if normalized.is_empty() {
        String::new()
    } else {
        alloc::format!("{normalized}/")
    };
    let mut result: Vec<Entry> = Vec::new();
    for record in table.chunks_exact(272) {
        if record[0] == 0 {
            break;
        }
        let n = record[..256].iter().position(|b| *b == 0).unwrap_or(256);
        let name = core::str::from_utf8(&record[..n]).map_err(|_| IO_ERROR)?;
        if name.len() < prefix.len()
            || !name.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
        {
            continue;
        }
        let suffix = &name[prefix.len()..];
        if suffix.is_empty() {
            continue;
        }
        let (leaf, directory) = suffix
            .split_once('/')
            .map(|(leaf, _)| (leaf, true))
            .unwrap_or((suffix, false));
        if result
            .iter()
            .any(|entry| entry.name.eq_ignore_ascii_case(leaf))
        {
            continue;
        }
        result.push(Entry {
            name: leaf.into(),
            directory,
            size: if directory {
                0
            } else {
                u64::from_le_bytes(record[264..272].try_into().map_err(|_| IO_ERROR)?)
            },
        });
    }
    if result.is_empty() && path != "C:\\" {
        return Err(NOT_FOUND);
    }
    Ok(result)
}

pub fn read(path: &str) -> Result<Vec<u8>, u32> {
    let path = normalize(path)?;
    let _guard = VolumeGuard::acquire()?;
    super::read_file_from_disk_limited(&path, 4 * 1024 * 1024).ok_or(NOT_FOUND)
}

fn refs_file_extent(path: &str) -> Result<(u64, u64), u32> {
    let mut header = [0; 512];
    if super::sys_ramdisk_read(0x1000, &mut header) != 512 {
        return Err(IO_ERROR);
    }
    let table_size = u64::from_le_bytes(header[88..96].try_into().unwrap());
    if !(272..=16 * 1024 * 1024).contains(&table_size) {
        return Err(IO_ERROR);
    }
    let mut table = alloc::vec![0; table_size as usize];
    if super::sys_ramdisk_read(0x2000, &mut table) != table.len() {
        return Err(IO_ERROR);
    }
    let name = path[3..].replace('\\', "/");
    let entry = table
        .chunks_exact(272)
        .find(|entry| {
            let length = entry[..256]
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(256);
            entry[..length].eq_ignore_ascii_case(name.as_bytes())
        })
        .ok_or(NOT_FOUND)?;
    Ok((
        u64::from_le_bytes(entry[256..264].try_into().unwrap()),
        u64::from_le_bytes(entry[264..272].try_into().unwrap()),
    ))
}

fn normalized_file_attributes(flags: u32, is_directory: bool) -> u32 {
    const DIRECTORY: u32 = 0x10;
    const NORMAL: u32 = 0x80;
    let flags =
        (flags & 0x0003_ffff & !(DIRECTORY | NORMAL)) | if is_directory { DIRECTORY } else { 0 };
    if flags == 0 {
        NORMAL
    } else {
        flags
    }
}

pub fn file_attributes(path: &str) -> Result<u32, u32> {
    let path = normalize(path)?;
    let _guard = VolumeGuard::acquire()?;
    match super::detect_system_partition_type() {
        FsType::Ntfs => {
            let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
            let handle = ntfs_file(fs, &path)?;
            let flags =
                ntfs::file_attributes(fs, handle.mft_record).map_err(|status| status as u32)?;
            Ok(normalized_file_attributes(flags, handle.is_directory))
        }
        FsType::Fat32 => {
            let fs = fat32::get_mounted_fs().ok_or(NOT_FOUND)?;
            if path == "C:\\" {
                Ok(normalized_file_attributes(0, true))
            } else {
                let (parent, _) = parent_leaf(&path)?;
                fat_directory(fs, parent).map_err(|_| PATH_NOT_FOUND)?;
                let entry = fat32::find_file_at_path(fs, &path).ok_or(NOT_FOUND)?;
                Ok(normalized_file_attributes(
                    u32::from(entry.attributes & 0x27),
                    entry.attributes & 0x10 != 0,
                ))
            }
        }
        _ => Err(UNSUPPORTED),
    }
}

fn ntfs_file(fs: &ntfs::NtfsFileSystem, path: &str) -> Result<ntfs::NtfsHandle, u32> {
    let record = if path == "C:\\" {
        5
    } else {
        let (parent, leaf) = parent_leaf(path)?;
        let parent_record = ntfs_directory_record(fs, parent)?;
        ntfs::find_file_in_directory(fs, parent_record, &utf16(leaf)).ok_or(NOT_FOUND)?
    };
    ntfs::get_file_by_record(fs, record).ok_or(IO_ERROR)
}

pub(crate) fn open_native_file(
    path: &str,
    disposition: u32,
    options: u32,
    token: &Token,
    desired: u32,
    share: u32,
) -> Result<(ntfs::NtfsHandle, usize, u32, FileShareLease), u32> {
    let path = normalize(path)?;
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    open_ntfs_file(
        fs,
        &path,
        disposition,
        options,
        token,
        desired,
        share,
        false,
        None,
    )
}

enum InitialFileData<'a> {
    Bytes(&'a [u8]),
    Copy(ntfs::NtfsHandle),
}

impl InitialFileData<'_> {
    fn is_empty(&self) -> bool {
        match self {
            Self::Bytes(bytes) => bytes.is_empty(),
            Self::Copy(source) => source.file_size == 0,
        }
    }

    fn replace(self, fs: &mut ntfs::NtfsFileSystem, path: &[u16]) -> Result<(), u32> {
        match self {
            Self::Bytes(bytes) => ntfs::replace_file_contents(fs, path, bytes),
            Self::Copy(source) => ntfs::replace_file_contents_from_file(fs, path, source),
        }
        .map_err(|status| status as u32)
    }
}

fn open_ntfs_file(
    fs: &mut ntfs::NtfsFileSystem,
    path: &str,
    disposition: u32,
    options: u32,
    token: &Token,
    desired: u32,
    share: u32,
    guest_overwrite: bool,
    contents: Option<InitialFileData<'_>>,
) -> Result<(ntfs::NtfsHandle, usize, u32, FileShareLease), u32> {
    if share & !7 != 0 {
        return Err(INVALID);
    }
    if options & 0x1000 != 0 || disposition == 0 {
        return Err(UNSUPPORTED);
    }
    let wants_directory = options & 1 != 0;
    let non_directory = options & 0x40 != 0;
    if wants_directory && non_directory {
        return Err(INVALID);
    }
    let descriptor = |file: &ntfs::NtfsHandle| -> Result<Vec<u8>, u32> {
        let target = file.security_target.ok_or(UNSUPPORTED)?;
        // Ordinary objects open with or without FILE_OPEN_REPARSE_POINT.
        // The descriptor lookup rejects actual reparse records and never
        // follows them while authorizing the requested access.
        ntfs::security::read_security_target_descriptor(&fs.ntfs_data, target)
            .map_err(|status| status as u32)
    };
    match ntfs_file(fs, path) {
        Ok(file) => {
            check_not_delete_pending(file.mft_record)?;
            if disposition == 2 {
                return Err(0xc000_0035);
            }
            if wants_directory && !file.is_directory {
                return Err(0xc000_0103);
            }
            if file.is_directory && (non_directory || matches!(disposition, 4 | 5)) {
                return Err(0xc000_00ba);
            }
            let granted = check_file_access(&descriptor(&file)?, token, desired)?;
            if !file.is_directory && (granted & 6 != 0 || contents.is_some()) {
                let attributes =
                    ntfs::file_attributes(fs, file.mft_record).map_err(|status| status as u32)?;
                if contents.is_some() && attributes & 0x400 != 0 {
                    return Err(UNSUPPORTED);
                }
                if granted & 6 != 0 && attributes & 1 != 0 {
                    return Err(ACCESS_DENIED);
                }
            }
            if matches!(disposition, 4 | 5) {
                if !guest_overwrite {
                    return Err(UNSUPPORTED);
                }
                if granted & 2 == 0 {
                    return Err(ACCESS_DENIED);
                }
                reject_open_file(file.mft_record)?;
                GUEST_FILE_LOCKS.lock().check(
                    FileLockKey {
                        record: file.mft_record,
                        owner: 0,
                    },
                    0,
                    u64::MAX,
                )?;
                let lease =
                    reserve_share_open(file.security_target.ok_or(UNSUPPORTED)?, granted, share)?;
                contents
                    .unwrap_or(InitialFileData::Bytes(&[]))
                    .replace(fs, &utf16(path))?;
                return Ok((file, 3, granted, lease));
            }
            let lease =
                reserve_share_open(file.security_target.ok_or(UNSUPPORTED)?, granted, share)?;
            Ok((file, 1, granted, lease))
        }
        Err(NOT_FOUND) if matches!(disposition, 2 | 3 | 5) => {
            let (parent, leaf) = parent_leaf(path)?;
            let parent = ntfs_directory_record(fs, parent)?;
            let descriptor = creation_descriptor(fs, parent, wants_directory, token)?;
            let granted = check_file_access(&descriptor, token, desired)?;
            SHARE_OPENS
                .lock()
                .try_reserve(1)
                .map_err(|_| 0xc000_0017u32)?;
            let id = intern_creation_descriptor(fs, &descriptor)?;
            let leaf: Vec<u16> = leaf.encode_utf16().collect();
            let created = if wants_directory {
                ntfs::create_directory_in_parent(fs, parent, &leaf, id)
            } else {
                ntfs::create_file_in_parent(fs, parent, &leaf, &[], id)
            }
            .map_err(|status| status as u32)?;
            let file = ntfs::get_file_by_record(fs, created.mft_record).ok_or(IO_ERROR)?;
            let lease =
                reserve_share_open(file.security_target.ok_or(UNSUPPORTED)?, granted, share)?;
            if let Some(contents) = contents.filter(|contents| !contents.is_empty()) {
                let units = utf16(path);
                if let Err(status) = contents.replace(fs, &units) {
                    if ntfs::delete_file(fs, &units).is_err() {
                        return Err(IO_ERROR);
                    }
                    return Err(status);
                }
            }
            Ok((file, 2, granted, lease))
        }
        Err(status) => Err(status),
    }
}

pub(crate) fn read_file_security(
    target: ntfs::security_target::FileSecurityTarget,
) -> Result<Vec<u8>, u32> {
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    ntfs::security::read_security_target_descriptor(&fs.ntfs_data, target)
        .map_err(|status| status as u32)
}

/// Kernel-only storage boundary. `prepare` must authorize the effective
/// caller and merge the selected fields; it must not reenter the volume.
pub(crate) fn update_file_security(
    target: ntfs::security_target::FileSecurityTarget,
    prepare: impl FnOnce(&[u8]) -> Result<Vec<u8>, u32>,
) -> Result<(), u32> {
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs || !super::sys_ramdisk_is_mounted() {
        return Err(UNSUPPORTED);
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    if fs.ntfs_data.device_id.is_some() {
        return Err(UNSUPPORTED);
    }
    ntfs::security::update_file_security_descriptor(
        fs,
        target,
        |current| prepare(current).map_err(|status| status as _),
        || super::system_mirror::flush().map_err(|status| status as _),
    )
    .map_err(|status| status as u32)
}

fn ntfs_directory_record(fs: &ntfs::NtfsFileSystem, path: &str) -> Result<u64, u32> {
    let relative = path.strip_prefix("C:\\").ok_or(INVALID)?;
    let mut record = ntfs::system_records::ROOT_DIRECTORY;
    for component in relative.split_terminator('\\') {
        let name: Vec<u16> = component.encode_utf16().collect();
        if name.len() > 255 || component.contains(':') {
            return Err(INVALID);
        }
        record = ntfs::find_file_in_directory(fs, record, &name).ok_or(PATH_NOT_FOUND)?;
        ntfs::check_directory_component(fs, record).map_err(|status| status as u32)?;
        check_not_delete_pending(record)?;
    }
    Ok(record)
}

pub fn file_basic_information(path: &str) -> Result<(u32, [u64; 3], u64), u32> {
    let path = normalize(path)?;
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    let file = ntfs_file(fs, &path)?;
    let (flags, times) =
        ntfs::file_basic_information(fs, file.mft_record).map_err(|status| status as u32)?;
    let attributes = normalized_file_attributes(flags, file.is_directory);
    if attributes & 0x400 != 0 {
        return Err(UNSUPPORTED);
    }
    Ok((
        attributes,
        times,
        if file.is_directory { 0 } else { file.file_size },
    ))
}

pub fn set_file_attributes(path: &str, attributes: u32) -> Result<(), u32> {
    let path = normalize(path)?;
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    let handle = ntfs_file(fs, &path)?;
    ntfs::set_file_attributes(fs, handle.mft_record, MUTABLE_FILE_ATTRIBUTES, attributes)
        .map_err(|status| status as u32)
}

pub fn set_file_times(path: &str, times: [Option<u64>; 3]) -> Result<(), u32> {
    let path = normalize(path)?;
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    let handle = ntfs_file(fs, &path)?;
    ntfs::set_file_times(fs, handle.mft_record, times).map_err(|status| status as u32)
}

pub fn copy_guest_open_file(
    source: FileLockKey,
    destination: &str,
    overwrite: bool,
    token: &Token,
) -> Result<(), u32> {
    let path = normalize(destination)?;
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    let file = FileAccess::Open(source).file(fs, "")?;
    if file.is_directory {
        return Err(ACCESS_DENIED);
    }
    if ntfs_file(fs, &path).is_ok_and(|target| target.mft_record == source.record) {
        return Err(0xc000_00d4);
    }
    GUEST_FILE_LOCKS.lock().check(source, 0, file.file_size)?;
    let disposition = if overwrite { 5 } else { 2 };
    open_ntfs_file(
        fs,
        &path,
        disposition,
        0x60,
        token,
        2,
        0,
        true,
        Some(InitialFileData::Copy(file)),
    )?;
    Ok(())
}

/// Create or replace a file as the effective caller, with its existing ACL and
/// the sharing checks used by guest file opens.
pub fn replace_guest_file(path: &str, data: &[u8], token: &Token) -> Result<(), u32> {
    let path = normalize(path)?;
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    open_ntfs_file(
        fs,
        &path,
        5,
        0x60,
        token,
        2,
        0,
        true,
        Some(InitialFileData::Bytes(data)),
    )?;
    super::system_mirror::flush()
}

pub fn open_guest_file(
    path: &str,
    disposition: u32,
    options: u32,
    token: &Token,
    desired: u32,
    share: u32,
) -> Result<OpenedFile, u32> {
    let path = normalize(path)?;
    let _guard = VolumeGuard::acquire()?;
    let filesystem = super::detect_system_partition_type();
    if filesystem != FsType::Ntfs {
        let granted = crate::libs::ntdll::security::map_file_access(desired);
        if disposition != 1
            || options & 0x41 != 0x40
            || share & !7 != 0
            || granted & !0x0012_0089 != 0
        {
            return Err(UNSUPPORTED);
        }
        file_size_locked(&path, filesystem)?;
        return Ok(OpenedFile {
            information: 1,
            directory: false,
            identity: None,
            granted,
            share: None,
        });
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    GUEST_OPENS
        .lock()
        .try_reserve(1)
        .map_err(|_| 0xC000_0017u32)?;
    let (handle, information, granted, lease) = open_ntfs_file(
        fs,
        &path,
        disposition,
        options,
        token,
        desired,
        share,
        true,
        None,
    )?;
    let record = handle.mft_record;
    let mut opens = GUEST_OPENS.lock();
    if let Some(open) = opens.iter_mut().find(|open| open.record == record) {
        if open.target != handle.security_target {
            return Err(SHARING_VIOLATION);
        }
        open.references += 1;
    } else {
        opens.push(GuestFileOpen {
            record,
            target: handle.security_target,
            references: 1,
            mappings: 0,
            delete_path: None,
        });
    }
    Ok(OpenedFile {
        information: information as u64,
        directory: handle.is_directory,
        identity: Some(record),
        granted,
        share: Some(lease),
    })
}

pub(crate) fn guest_file_security_target(
    record: u64,
) -> Result<ntfs::security_target::FileSecurityTarget, u32> {
    GUEST_OPENS
        .lock()
        .iter()
        .find(|open| open.record == record)
        .and_then(|open| open.target)
        .ok_or(0xc000_0008)
}

pub fn retain_guest_file_mapping(record: u64) -> Result<u64, u32> {
    let _guard = VolumeGuard::acquire()?;
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    let file = FileAccess::Mapped(record).file(fs, "")?;
    if file.is_directory {
        return Err(ACCESS_DENIED);
    }
    let mut opens = GUEST_OPENS.lock();
    let open = opens
        .iter_mut()
        .find(|open| open.record == record)
        .ok_or(0xc000_0008u32)?;
    if open.delete_path.is_some() {
        return Err(DELETE_PENDING);
    }
    open.references += 1;
    open.mappings += 1;
    Ok(file.file_size)
}

pub fn release_guest_file_mapping(record: u64) {
    let mut opens = GUEST_OPENS.lock();
    if let Some(index) = opens
        .iter()
        .position(|open| open.record == record && open.mappings != 0)
    {
        opens[index].mappings -= 1;
        opens[index].references -= 1;
        if opens[index].references == 0 {
            opens.swap_remove(index);
        }
    }
}

pub fn close_guest_file(record: u64) {
    let Ok(_guard) = VolumeGuard::acquire() else {
        return;
    };
    let mut opens = GUEST_OPENS.lock();
    let Some(index) = opens.iter().position(|open| open.record == record) else {
        return;
    };
    opens[index].references -= 1;
    if opens[index].references != 0 {
        return;
    }
    let closed = opens.swap_remove(index);
    drop(opens);
    if let Some(path) = closed.delete_path {
        if finish_guest_file_delete(record, &path).is_err() {
            crate::hal::serial::write_string("[NTFS] Deferred guest file deletion failed\r\n");
        }
    }
}

fn check_not_delete_pending(record: u64) -> Result<(), u32> {
    if GUEST_OPENS
        .lock()
        .iter()
        .any(|open| open.record == record && open.delete_path.is_some())
    {
        return Err(DELETE_PENDING);
    }
    Ok(())
}

pub fn set_guest_open_file_disposition(path: &str, record: u64, delete: bool) -> Result<(), u32> {
    let path = normalize(path)?;
    let _guard = VolumeGuard::acquire()?;
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    if record < 32 {
        return Err(ACCESS_DENIED);
    }
    let file = ntfs_file(fs, &path)?;
    if file.mft_record != record {
        return Err(0xc000_0008);
    }
    let mut opens = GUEST_OPENS.lock();
    let open = opens
        .iter_mut()
        .find(|open| open.record == record)
        .ok_or(0xc000_0008u32)?;
    if !delete {
        open.delete_path = None;
        return Ok(());
    }
    if open.mappings != 0
        || SHARE_OPENS
            .lock()
            .iter()
            .filter(|share| share.target.record() == record)
            .count()
            > open.references
    {
        return Err(SHARING_VIOLATION);
    }
    let original = ntfs::read_mft_record(&fs.ntfs_data, record).ok_or(IO_ERROR)?;
    let (attributes, _) =
        ntfs::basic_information_from_record(&original).map_err(|status| status as u32)?;
    let links = u16::from_le_bytes([original[0x12], original[0x13]]);
    if attributes & 0x400 != 0 || links != 1 {
        return Err(UNSUPPORTED);
    }
    if !file.is_directory && attributes & 1 != 0 {
        return Err(0xc000_0121);
    }
    if file.is_directory
        && !ntfs::list_directory_checked(fs, record)
            .map_err(|status| status as u32)?
            .is_empty()
    {
        return Err(0xc000_0101);
    }
    open.delete_path = Some(path);
    Ok(())
}

fn finish_guest_file_delete(record: u64, path: &str) -> Result<(), u32> {
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    let file = ntfs_file(fs, path)?;
    if file.mft_record != record {
        return Err(0xc000_0008);
    }
    if file.is_directory {
        ntfs::delete_directory(fs, &utf16(path))
    } else {
        ntfs::delete_file(fs, &utf16(path))
    }
    .map_err(|status| status as u32)
}

pub fn set_guest_open_file_basic_information(
    record: u64,
    times: [Option<u64>; 4],
    attributes: Option<u32>,
) -> Result<(), u32> {
    let _guard = VolumeGuard::acquire()?;
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    let file = FileAccess::Mapped(record).file(fs, "")?;
    if attributes.is_some_and(|value| {
        value & !(MUTABLE_FILE_ATTRIBUTES | 0x90) != 0 || (!file.is_directory && value & 0x10 != 0)
    }) {
        return Err(INVALID);
    }
    ntfs::set_file_basic_information(
        fs,
        record,
        times,
        attributes.map(|value| (MUTABLE_FILE_ATTRIBUTES, value)),
    )
    .map_err(|status| status as u32)
}

pub fn set_guest_file_range_lock(
    key: FileLockKey,
    offset: u64,
    length: u64,
    lock: bool,
) -> Result<(), u32> {
    let _guard = VolumeGuard::acquire()?;
    GUEST_FILE_LOCKS.lock().set(key, offset, length, lock)
}

pub fn release_guest_file_range_locks(key: FileLockKey) {
    GUEST_FILE_LOCKS.lock().release(key);
}

fn reject_open_file(record: u64) -> Result<(), u32> {
    if GUEST_OPENS.lock().iter().any(|open| open.record == record)
        || SHARE_OPENS
            .lock()
            .iter()
            .any(|open| open.target.record() == record)
    {
        return Err(SHARING_VIOLATION);
    }
    Ok(())
}

fn authorize_guest_delete(
    fs: &ntfs::NtfsFileSystem,
    path: &str,
    record: u64,
    token: &Token,
) -> Result<(), u32> {
    const DELETE: u32 = 0x0001_0000;
    const FILE_DELETE_CHILD: u32 = 0x0040;
    let descriptor = ntfs_record_descriptor(fs, record)?;
    match check_file_access(&descriptor, token, DELETE) {
        Ok(_) => Ok(()),
        Err(ACCESS_DENIED) => {
            let target = ntfs::relative_security_descriptor::RelativeDescriptor::parse(&descriptor)
                .ok_or(INVALID)?;
            if target.components[2].is_some()
                || token.integrity_level_rid < crate::se::token::SECURITY_MANDATORY_MEDIUM
            {
                return Err(ACCESS_DENIED);
            }
            let (parent, _) = parent_leaf(path)?;
            let parent = ntfs_directory_record(fs, parent)?;
            check_file_access(
                &ntfs_record_descriptor(fs, parent)?,
                token,
                FILE_DELETE_CHILD,
            )
            .map(|_| ())
        }
        Err(error) => Err(error),
    }
}

pub fn delete_guest_file(path: &str, token: &Token) -> Result<(), u32> {
    let path = normalize(path)?;
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    let handle = ntfs_file(fs, &path)?;
    let attributes =
        ntfs::file_attributes(fs, handle.mft_record).map_err(|status| status as u32)?;
    if handle.is_directory || attributes & 1 != 0 {
        return Err(ACCESS_DENIED);
    }
    if attributes & 0x400 != 0 {
        return Err(UNSUPPORTED);
    }
    authorize_guest_delete(fs, &path, handle.mft_record, token)?;
    reject_open_file(handle.mft_record)?;
    ntfs::delete_file(fs, &utf16(&path)).map_err(|status| status as u32)
}

pub fn remove_guest_directory(path: &str, token: &Token) -> Result<(), u32> {
    let path = normalize(path)?;
    if path == "C:\\" {
        return Err(ACCESS_DENIED);
    }
    parent_leaf(&path)?;
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    let handle = ntfs_file(fs, &path)?;
    if !handle.is_directory {
        return Err(0xc0000103);
    }
    let attributes =
        ntfs::file_attributes(fs, handle.mft_record).map_err(|status| status as u32)?;
    if attributes & 0x400 != 0 {
        return Err(UNSUPPORTED);
    }
    authorize_guest_delete(fs, &path, handle.mft_record, token)?;
    reject_open_file(handle.mft_record)?;
    ntfs::delete_directory(fs, &utf16(&path)).map_err(|status| status as u32)
}

pub fn move_guest_file(source: &str, destination: &str, token: &Token) -> Result<(), u32> {
    let source = normalize(source)?;
    let destination = normalize(destination)?;
    let (destination_parent, _) = parent_leaf(&destination)?;
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    let handle = ntfs_file(fs, &source)?;
    let attributes =
        ntfs::file_attributes(fs, handle.mft_record).map_err(|status| status as u32)?;
    if handle.is_directory || attributes & 0x400 != 0 {
        return Err(UNSUPPORTED);
    }
    reject_open_file(handle.mft_record)?;
    authorize_guest_delete(fs, &source, handle.mft_record, token)?;
    const FILE_ADD_FILE: u32 = 2;
    authorize_ntfs_directory(
        fs,
        destination_parent,
        FILE_ADD_FILE,
        |descriptor, access| check_file_access(descriptor, token, access),
    )?;
    ntfs::rename(fs, &utf16(&source), &utf16(&destination)).map_err(|status| status as u32)
}

pub fn write_at(path: &str, offset: u64, bytes: &[u8]) -> Result<usize, u32> {
    write_file_range(path, FileAccess::ByPath, offset, bytes)
}

pub fn write_mapped_file(path: &str, record: u64, offset: u64, bytes: &[u8]) -> Result<usize, u32> {
    write_file_range(path, FileAccess::Mapped(record), offset, bytes)
}

pub fn write_open_file(
    path: &str,
    key: Option<FileLockKey>,
    offset: u64,
    bytes: &[u8],
) -> Result<usize, u32> {
    write_file_range(
        path,
        key.map_or(FileAccess::ByPath, FileAccess::Open),
        offset,
        bytes,
    )
}

pub fn resize_open_file(path: &str, key: FileLockKey, size: u64) -> Result<(), u32> {
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    let mut file = FileAccess::Open(key).file(fs, path)?;
    if file.is_directory {
        return Err(ACCESS_DENIED);
    }
    if GUEST_OPENS
        .lock()
        .iter()
        .any(|open| open.record == key.record && open.mappings != 0)
    {
        return Err(0xc000_0243);
    }
    let start = size.min(file.file_size);
    GUEST_FILE_LOCKS
        .lock()
        .check(key, start, size.abs_diff(file.file_size))?;
    ntfs::resize_file(fs, &mut file, size).map_err(|status| status as u32)
}

#[derive(Clone, Copy)]
enum FileAccess {
    ByPath,
    Mapped(u64),
    Open(FileLockKey),
}

impl FileAccess {
    fn file(self, fs: &ntfs::NtfsFileSystem, path: &str) -> Result<ntfs::NtfsHandle, u32> {
        let record = match self {
            Self::ByPath => return ntfs_file(fs, &normalize(path)?),
            Self::Mapped(record) | Self::Open(FileLockKey { record, .. }) => record,
        };
        let target = guest_file_security_target(record)?;
        ntfs::get_file_by_record(fs, record)
            .filter(|file| file.security_target == Some(target))
            .ok_or(0xc000_0008)
    }

    fn check_range(self, offset: u64, length: usize) -> Result<(), u32> {
        match self {
            Self::Open(key) => GUEST_FILE_LOCKS.lock().check(key, offset, length as u64),
            _ => Ok(()),
        }
    }
}

fn write_file_range(
    path: &str,
    access: FileAccess,
    offset: u64,
    bytes: &[u8],
) -> Result<usize, u32> {
    let end = offset.checked_add(bytes.len() as u64).ok_or(INVALID)?;
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    let mut handle = access.file(fs, path)?;
    access.check_range(offset, bytes.len())?;
    if matches!(access, FileAccess::Mapped(_)) && end > handle.file_size {
        return Err(0xc000_0011);
    }
    if handle.is_directory {
        return Err(ACCESS_DENIED);
    }
    if bytes.is_empty() {
        return Ok(0);
    }
    if offset > handle.file_size {
        return Err(UNSUPPORTED);
    }
    handle.current_position = offset;
    ntfs::write_file(fs, &mut handle, bytes).map_err(|status| status as u32)
}

pub fn file_size(path: &str) -> Result<u64, u32> {
    let path = normalize(path)?;
    let _guard = VolumeGuard::acquire()?;
    file_size_locked(&path, super::detect_system_partition_type())
}

pub fn open_file_size(path: &str, identity: Option<u64>) -> Result<u64, u32> {
    let Some(record) = identity else {
        return file_size(path);
    };
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    let file = FileAccess::Mapped(record).file(fs, path)?;
    if file.is_directory {
        return Err(ACCESS_DENIED);
    }
    Ok(file.file_size)
}

pub fn open_file_information(identity: Option<u64>) -> Result<FileHandleInformation, u32> {
    let number = identity.ok_or(UNSUPPORTED)?;
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    let file = FileAccess::Mapped(number).file(fs, "")?;
    let record = ntfs::read_mft_record(&fs.ntfs_data, number).ok_or(IO_ERROR)?;
    let (flags, times) =
        ntfs::basic_information_from_record(&record).map_err(|status| status as u32)?;
    let attributes = normalized_file_attributes(flags, file.is_directory);
    let sequence = u16::from_le_bytes([record[0x10], record[0x11]]);
    let links = u16::from_le_bytes([record[0x12], record[0x13]]);
    Ok(FileHandleInformation {
        basic: FileBasicInformation {
            attributes,
            times,
            size: file.file_size,
        },
        volume_serial: fs.ntfs_data.volume_serial as u32,
        links: u32::from(links),
        index: (u64::from(sequence) << 48) | number,
    })
}

pub fn open_file_reparse_data(identity: Option<u64>) -> Result<Vec<u8>, u32> {
    let number = identity.ok_or(UNSUPPORTED)?;
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    ntfs::file_reparse_data(fs, number).map_err(|status| status as u32)
}

pub fn open_file_volume_information(identity: Option<u64>) -> Result<VolumeInformation, u32> {
    let record = identity.ok_or(UNSUPPORTED)?;
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    FileAccess::Mapped(record).file(fs, "")?;
    Ok(ntfs_volume_information(fs))
}

pub fn volume_information(root: &str) -> Result<VolumeInformation, u32> {
    if !root.eq_ignore_ascii_case("C:\\") {
        return Err(NOT_FOUND);
    }
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    Ok(ntfs_volume_information(
        ntfs::get_mounted_fs().ok_or(NOT_FOUND)?,
    ))
}

fn ntfs_volume_information(fs: &ntfs::NtfsFileSystem) -> VolumeInformation {
    const FILE_CASE_PRESERVED_NAMES: u32 = 0x0002;
    const FILE_UNICODE_ON_DISK: u32 = 0x0004;
    const FILE_PERSISTENT_ACLS: u32 = 0x0008;
    VolumeInformation {
        label: fs
            .base
            .volume_name
            .iter()
            .copied()
            .take_while(|&unit| unit != 0)
            .collect(),
        serial: fs.ntfs_data.volume_serial as u32,
        max_component_length: 255,
        filesystem_flags: FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK | FILE_PERSISTENT_ACLS,
        filesystem_name: "NTFS",
    }
}

fn file_size_locked(path: &str, filesystem: FsType) -> Result<u64, u32> {
    match filesystem {
        FsType::Ntfs => {
            let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
            ntfs::open_file(fs, &utf16(path), None)
                .filter(|handle| !handle.is_directory)
                .map(|handle| handle.file_size)
                .ok_or(NOT_FOUND)
        }
        FsType::Fat32 => {
            let fs = fat32::get_mounted_fs().ok_or(NOT_FOUND)?;
            fat32::find_file_at_path(fs, path)
                .filter(|entry| !entry.is_directory())
                .map(|entry| u64::from(entry.file_size()))
                .ok_or(NOT_FOUND)
        }
        FsType::Ext2 | FsType::Ext3 | FsType::Ext4 => {
            let fs = super::ext2::get_mounted_fs().ok_or(NOT_FOUND)?;
            unsafe { super::ext2::open_file(fs, path.as_bytes()) }
                .filter(|handle| !handle.is_directory)
                .map(|handle| handle.file_size)
                .ok_or(NOT_FOUND)
        }
        FsType::Refs => refs_file_extent(path).map(|(_, size)| size),
        _ => Err(UNSUPPORTED),
    }
}

/// Read a bounded range from the mounted volume, including RAM-backed images.
pub fn read_at(path: &str, offset: u64, length: usize) -> Result<Vec<u8>, u32> {
    read_file_range(path, FileAccess::ByPath, offset, length)
}

pub fn read_mapped_file(
    path: &str,
    record: u64,
    offset: u64,
    length: usize,
) -> Result<Vec<u8>, u32> {
    read_file_range(path, FileAccess::Mapped(record), offset, length)
}

pub fn read_open_file(
    path: &str,
    key: Option<FileLockKey>,
    offset: u64,
    length: usize,
) -> Result<Vec<u8>, u32> {
    read_file_range(
        path,
        key.map_or(FileAccess::ByPath, FileAccess::Open),
        offset,
        length,
    )
}

fn read_file_range(
    path: &str,
    access: FileAccess,
    offset: u64,
    length: usize,
) -> Result<Vec<u8>, u32> {
    if length > 65536 {
        return Err(INVALID);
    }
    let tracked = !matches!(access, FileAccess::ByPath);
    let normalized = if tracked {
        None
    } else {
        Some(normalize(path)?)
    };
    let path = normalized.as_deref().unwrap_or(path);
    let _guard = VolumeGuard::acquire()?;
    let mut bytes = alloc::vec![0;length];
    if length == 0 {
        return Ok(bytes);
    }
    let fs_type = super::detect_system_partition_type();
    if tracked && fs_type != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    let count = match fs_type {
        FsType::Ntfs if tracked => {
            let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
            let mut handle = access.file(fs, path)?;
            if handle.is_directory {
                return Err(ACCESS_DENIED);
            }
            access.check_range(offset, length)?;
            handle.current_position = offset;
            ntfs::read_file(fs, &mut handle, &mut bytes).map_err(|status| status as u32)?
        }
        FsType::Ntfs => super::read_ntfs_file_at(&path, offset, &mut bytes).ok_or(NOT_FOUND)?,
        FsType::Fat32 => {
            let fs = fat32::get_mounted_fs().ok_or(NOT_FOUND)?;
            let entry = fat32::find_file_at_path(fs, &path)
                .filter(|e| !e.is_directory())
                .ok_or(NOT_FOUND)?;
            fat32::read_file_at(
                fs,
                entry.first_cluster(),
                entry.file_size() as u64,
                offset,
                &mut bytes,
            )
            .map_err(|e| e as u32)?
        }
        FsType::Ext2 | FsType::Ext3 | FsType::Ext4 => {
            let fs = super::ext2::get_mounted_fs().ok_or(NOT_FOUND)?;
            // SAFETY: mounted fs and the output slice are live for this call.
            let mut handle =
                unsafe { super::ext2::open_file(fs, path.as_bytes()) }.ok_or(NOT_FOUND)?;
            handle.current_position = offset;
            unsafe { super::ext2::read_file(fs, &mut handle, &mut bytes) }
        }
        FsType::Refs => {
            let (sector, size) = refs_file_extent(&path)?;
            let count = (length as u64).min(size.saturating_sub(offset)) as usize;
            if count == 0 {
                return Ok(Vec::new());
            }
            let start = sector
                .checked_mul(512)
                .and_then(|s| s.checked_add(offset))
                .ok_or(INVALID)?;
            if count != 0 && super::sys_ramdisk_read(start, &mut bytes[..count]) != count {
                return Err(IO_ERROR);
            }
            count
        }
        _ => return Err(UNSUPPORTED),
    };
    bytes.truncate(count);
    Ok(bytes)
}

pub fn rename(source: &str, destination: &str) -> Result<(), u32> {
    let source = normalize(source)?;
    let destination = normalize(destination)?;
    parent_leaf(&source)?;
    parent_leaf(&destination)?;
    let _guard = VolumeGuard::acquire()?;
    match super::detect_system_partition_type() {
        FsType::Ntfs => ntfs::rename(
            ntfs::get_mounted_fs().ok_or(NOT_FOUND)?,
            &utf16(&source),
            &utf16(&destination),
        )
        .map_err(|e| e as u32),
        FsType::Fat32 => {
            let fs = fat32::get_mounted_fs().ok_or(NOT_FOUND)?;
            let (old_parent, old) = parent_leaf(&source)?;
            let (new_parent, new) = parent_leaf(&destination)?;
            if !old_parent.eq_ignore_ascii_case(new_parent) {
                return Err(UNSUPPORTED);
            }
            fat32::rename_file_in_dir_long(
                fs,
                fat_directory(fs, old_parent)?,
                old.as_bytes(),
                new.as_bytes(),
            )
            .map_err(|e| e as u32)
        }
        _ => Err(UNSUPPORTED),
    }
}

/// Create-new is checked and performed while holding the same volume guard.
pub fn create(path: &str, data: &[u8]) -> Result<(), u32> {
    let path = normalize(path)?;
    parent_leaf(&path)?;
    let _guard = VolumeGuard::acquire()?;
    match super::detect_system_partition_type() {
        FsType::Ntfs => {
            let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
            ntfs::create_file(fs, &utf16(&path), &[]).map_err(|e| e as u32)?;
            if data.is_empty() {
                return Ok(());
            }
            if let Err(error) = ntfs::replace_file_contents(fs, &utf16(&path), data) {
                let _ = ntfs::delete_file(fs, &utf16(&path));
                return Err(error as u32);
            }
            Ok(())
        }
        FsType::Fat32 => {
            let fs = fat32::get_mounted_fs().ok_or(NOT_FOUND)?;
            let (parent, leaf) = parent_leaf(&path)?;
            let parent = fat_directory(fs, parent)?;
            if fat32::directory_entries(fs, parent)
                .map_err(|e| e as u32)?
                .iter()
                .any(|e| e.name.eq_ignore_ascii_case(leaf))
            {
                return Err(0xc0000035);
            }
            let cluster = if data.is_empty() {
                0
            } else {
                fat32::allocate_cluster(fs, 0).map_err(|e| e as u32)?
            };
            if !data.is_empty() {
                match fat32::write_file(fs, cluster, 0, data) {
                    Ok(n) if n == data.len() => {}
                    result => {
                        let _ = fat32::free_cluster_chain(fs, cluster);
                        return Err(result.err().map(|e| e as u32).unwrap_or(IO_ERROR));
                    }
                }
            }
            match fat32::create_file_in_dir_long(
                fs,
                parent,
                leaf.as_bytes(),
                cluster,
                data.len() as u32,
            ) {
                Ok(()) => Ok(()),
                Err(e) => {
                    let _ = fat32::free_cluster_chain(fs, cluster);
                    Err(e as u32)
                }
            }
        }
        _ => Err(UNSUPPORTED),
    }
}

pub fn write(path: &str, data: &[u8]) -> Result<(), u32> {
    let path = normalize(path)?;
    parent_leaf(&path)?;

    let _guard = VolumeGuard::acquire()?;
    match super::detect_system_partition_type() {
        FsType::Ntfs => ntfs::replace_file_contents(
            ntfs::get_mounted_fs().ok_or(NOT_FOUND)?,
            &utf16(&path),
            data,
        )
        .map_err(|e| e as u32),
        FsType::Fat32 => {
            let fs = fat32::get_mounted_fs().ok_or(NOT_FOUND)?;
            let (parent, leaf) = parent_leaf(&path)?;
            let parent = fat_directory(fs, parent)?;
            let existing = fat32::directory_entries(fs, parent)
                .map_err(|e| e as u32)?
                .into_iter()
                .find(|entry| entry.name.eq_ignore_ascii_case(leaf));
            if existing
                .as_ref()
                .is_some_and(|entry| entry.raw.is_directory())
            {
                return Err(INVALID);
            }
            if data.len() > u32::MAX as usize {
                return Err(INVALID);
            }
            // Publish the new size and chain only after all bytes are written.
            // This also releases the tail when a save shrinks or empties a file.
            let cluster = if data.is_empty() {
                0
            } else {
                fat32::allocate_cluster(fs, 0).map_err(|e| e as u32)?
            };
            if !data.is_empty() {
                match fat32::write_file(fs, cluster, 0, data) {
                    Ok(n) if n == data.len() => {}
                    result => {
                        let _ = fat32::free_cluster_chain(fs, cluster);
                        return Err(result.err().map(|e| e as u32).unwrap_or(IO_ERROR));
                    }
                }
            }
            if let Some(mut entry) = existing {
                let old = entry.raw.first_cluster();
                entry.raw.first_cluster_high = (cluster >> 16) as u16;
                entry.raw.first_cluster_low = cluster as u16;
                entry.raw.file_size = data.len() as u32;
                fat32::update_dir_entry(fs, entry.directory_cluster, entry.byte_offset, &entry.raw)
                    .map_err(|e| e as u32)?;
                fat32::free_cluster_chain(fs, old).map_err(|e| e as u32)
            } else {
                let result = fat32::create_file_in_dir_long(
                    fs,
                    parent,
                    leaf.as_bytes(),
                    cluster,
                    data.len() as u32,
                )
                .map_err(|e| e as u32);
                if result.is_err() {
                    let _ = fat32::free_cluster_chain(fs, cluster);
                }
                result
            }
        }
        _ => Err(UNSUPPORTED),
    }
}

pub fn mkdir(path: &str) -> Result<(), u32> {
    mkdir_inner(path, None, None)
}

pub fn mkdir_authorized(path: &str, token: &Token) -> Result<(), u32> {
    mkdir_inner(path, Some(token), None)
}

pub fn mkdir_with_security(path: &str, token: &Token, descriptor: &[u8]) -> Result<(), u32> {
    mkdir_inner(path, Some(token), Some(descriptor))
}

const PROFILE_FOLDERS: [&str; 7] = [
    "Desktop",
    "Documents",
    "Downloads",
    "Music",
    "Pictures",
    "Videos",
    "Recent",
];

fn interactive_profile_path(name: &str) -> Result<String, u32> {
    if !crate::se::users::valid_account_name(name)
        || ["Public", "Default", "Default User", "All Users"]
            .iter()
            .any(|reserved| name.eq_ignore_ascii_case(reserved))
    {
        return Err(INVALID);
    }
    let path = normalize(&alloc::format!("C:\\Users\\{name}"))?;
    parent_leaf(&path)?;
    Ok(path)
}

const MAX_PROFILE_HIVE: usize = 4 * 1024 * 1024;

fn profile_hive_path(token: &Token) -> Result<String, u32> {
    let name = crate::se::users::account_name(&token.user).ok_or(ACCESS_DENIED)?;
    let profile = interactive_profile_path(&name)?;
    Ok(alloc::format!("{profile}\\NTUSER.DAT"))
}

fn read_profile_hive_locked(
    fs: &mut ntfs::NtfsFileSystem,
    path: &str,
    token: &Token,
) -> Result<Option<Vec<u8>>, u32> {
    let mut file = match open_ntfs_file(fs, path, 1, 0x60, token, 1, 1, false, None) {
        Ok(opened) => opened,
        Err(NOT_FOUND) => return Ok(None),
        Err(status) => return Err(status),
    };
    let length = usize::try_from(file.0.file_size).map_err(|_| INVALID)?;
    if length > MAX_PROFILE_HIVE {
        return Err(INVALID);
    }
    let mut bytes = alloc::vec![0; length];
    GUEST_FILE_LOCKS.lock().check(
        FileLockKey {
            record: file.0.mft_record,
            owner: 0,
        },
        0,
        length as u64,
    )?;
    let read = ntfs::read_file(fs, &mut file.0, &mut bytes).map_err(|status| status as u32)?;
    if read != length {
        return Err(IO_ERROR);
    }
    Ok(Some(bytes))
}

pub fn read_profile_hive(token: &Token) -> Result<Option<Vec<u8>>, u32> {
    let path = profile_hive_path(token)?;
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Ok(super::read_file_from_disk_limited(&path, MAX_PROFILE_HIVE));
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    read_profile_hive_locked(fs, &path, token)
}

pub fn update_profile_hive(
    token: &Token,
    transform: impl FnOnce(Option<&[u8]>) -> Result<Vec<u8>, u32>,
) -> Result<(), u32> {
    let path = profile_hive_path(token)?;
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Err(UNSUPPORTED);
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    let previous = read_profile_hive_locked(fs, &path, token)?;
    let contents = transform(previous.as_deref())?;
    if contents.len() > MAX_PROFILE_HIVE {
        return Err(INVALID);
    }
    let disposition = if previous.is_some() { 4 } else { 2 };
    open_ntfs_file(
        fs,
        &path,
        disposition,
        0x60,
        token,
        2,
        0,
        true,
        Some(InitialFileData::Bytes(&contents)),
    )?;
    super::system_mirror::flush()
}

pub fn create_interactive_profile_directories(name: &str) -> Result<(), u32> {
    let profile = interactive_profile_path(name)?;
    if list(&profile).is_err() {
        mkdir(&profile)?;
    }
    for folder in PROFILE_FOLDERS {
        let path = alloc::format!("{profile}\\{folder}");
        if list(&path).is_err() {
            mkdir(&path)?;
        }
    }
    flush()
}

pub(crate) fn prepare_interactive_profile(
    name: &str,
    owner: &crate::se::sid::sid,
) -> Result<(), u32> {
    let path = interactive_profile_path(name)?;
    let (parent, leaf) = parent_leaf(&path)?;
    let _guard = VolumeGuard::acquire()?;
    if super::detect_system_partition_type() != FsType::Ntfs {
        return Ok(());
    }
    let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
    let parent = ntfs_directory_record(fs, parent)?;
    let profile = ntfs::creation_security::profile_descriptor(owner)?;
    let bootstrap = ntfs::security::default_sds_entry(ntfs::security::DEFAULT_SECURITY_ID);
    let leaf: Vec<u16> = leaf.encode_utf16().collect();
    let root = if let Some(record) = ntfs::find_file_in_directory(fs, parent, &leaf) {
        ntfs::check_directory_component(fs, record).map_err(|status| status as u32)?;
        let current = ntfs_record_descriptor(fs, record)?;
        if current != profile && current != bootstrap {
            return Ok(());
        }
        record
    } else {
        let id = intern_creation_descriptor(fs, &profile)?;
        ntfs::create_directory_in_parent(fs, parent, &leaf, id)
            .map_err(|status| status as u32)?
            .mft_record
    };
    let child =
        ntfs::creation_security::child_descriptor(&profile, &Token::new_primary(*owner), true)?;
    let mut child_id = None;
    for folder in PROFILE_FOLDERS {
        let folder: Vec<u16> = folder.encode_utf16().collect();
        if let Some(record) = ntfs::find_file_in_directory(fs, root, &folder) {
            if ntfs::check_directory_component(fs, record).is_ok() {
                migrate_bootstrap_profile_acl(fs, record, &bootstrap, &child)?;
            }
        } else {
            let id = match child_id {
                Some(id) => id,
                None => *child_id.insert(intern_creation_descriptor(fs, &child)?),
            };
            ntfs::create_directory_in_parent(fs, root, &folder, id)
                .map_err(|status| status as u32)?;
        }
    }
    migrate_bootstrap_profile_acl(fs, root, &bootstrap, &profile)?;
    super::system_mirror::flush()
}

fn migrate_bootstrap_profile_acl(
    fs: &ntfs::NtfsFileSystem,
    record: u64,
    bootstrap: &[u8],
    replacement: &[u8],
) -> Result<(), u32> {
    let file = ntfs::get_file_by_record(fs, record).ok_or(IO_ERROR)?;
    let target = file.security_target.ok_or(UNSUPPORTED)?;
    let current = ntfs::security::read_security_target_descriptor(&fs.ntfs_data, target)
        .map_err(|status| status as u32)?;
    if current != bootstrap {
        return Ok(());
    }
    ntfs::security::update_file_security_descriptor(
        fs,
        target,
        |_| Ok(replacement.to_vec()),
        || super::system_mirror::flush().map_err(|status| status as i32),
    )
    .map_err(|status| status as u32)
}

fn mkdir_inner(
    path: &str,
    token: Option<&Token>,
    explicit_security: Option<&[u8]>,
) -> Result<(), u32> {
    let path = normalize(path)?;
    let (parent, leaf) = parent_leaf(&path)?;
    let _guard = VolumeGuard::acquire()?;
    match super::detect_system_partition_type() {
        FsType::Ntfs => {
            let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
            let created = if let Some(token) = token {
                let parent = ntfs_directory_record(fs, parent)?;
                let descriptor = if let Some(security) = explicit_security {
                    check_file_access(&ntfs_record_descriptor(fs, parent)?, token, 4)?;
                    ntfs::creation_security::protected_directory_descriptor(security, token)?
                } else {
                    creation_descriptor(fs, parent, true, token)?
                };
                let id = intern_creation_descriptor(fs, &descriptor)?;
                let leaf: Vec<u16> = leaf.encode_utf16().collect();
                ntfs::create_directory_in_parent(fs, parent, &leaf, id)
            } else {
                ntfs::create_directory(fs, &utf16(&path))
            };
            created.map(|_| ()).map_err(|status| status as u32)
        }
        FsType::Fat32 => {
            if explicit_security.is_some() {
                return Err(UNSUPPORTED);
            }
            let fs = fat32::get_mounted_fs().ok_or(NOT_FOUND)?;
            let parent = fat_directory(fs, parent)?;
            if fat32::directory_entries(fs, parent)
                .map_err(|e| e as u32)?
                .iter()
                .any(|e| e.name.eq_ignore_ascii_case(leaf))
            {
                return Err(0xc0000035);
            }
            let cluster = fat32::allocate_cluster(fs, 0).map_err(|e| e as u32)?;
            let mut bytes = alloc::vec![0;fs.base.cluster_size as usize];
            for (offset, name, first) in [(0, ".", cluster), (32, "..", parent)] {
                bytes[offset..offset + 11].fill(b' ');
                bytes[offset..offset + name.len()].copy_from_slice(name.as_bytes());
                bytes[offset + 11] = 0x10;
                bytes[offset + 20..offset + 22]
                    .copy_from_slice(&((first >> 16) as u16).to_le_bytes());
                bytes[offset + 26..offset + 28].copy_from_slice(&(first as u16).to_le_bytes());
            }
            let result = fat32::write_cluster(fs, cluster, &bytes)
                .and_then(|_| fat32::create_dir_in_dir_long(fs, parent, leaf.as_bytes(), cluster))
                .map_err(|e| e as u32);
            if result.is_err() {
                let _ = fat32::free_cluster_chain(fs, cluster);
            }
            result
        }
        _ => Err(UNSUPPORTED),
    }
}

pub fn remove(path: &str) -> Result<(), u32> {
    let path = normalize(path)?;
    parent_leaf(&path)?;
    let _guard = VolumeGuard::acquire()?;
    match super::detect_system_partition_type() {
        FsType::Ntfs => {
            let fs = ntfs::get_mounted_fs().ok_or(NOT_FOUND)?;
            let path = utf16(&path);
            let handle = ntfs::open_file(fs, &path, None).ok_or(NOT_FOUND)?;
            reject_open_file(handle.mft_record)?;
            if handle.is_directory {
                ntfs::delete_directory(fs, &path)
            } else {
                ntfs::delete_file(fs, &path)
            }
            .map_err(|e| e as u32)
        }
        FsType::Fat32 => {
            let fs = fat32::get_mounted_fs().ok_or(NOT_FOUND)?;
            let (parent, leaf) = parent_leaf(&path)?;
            let parent = fat_directory(fs, parent)?;
            fat32::delete_file_in_dir_long(fs, parent, leaf.as_bytes()).map_err(|e| e as u32)
        }
        _ => Err(UNSUPPORTED),
    }
}
