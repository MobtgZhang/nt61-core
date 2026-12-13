//! NTFS Filesystem Image Module
//!
//! This module provides a pure Rust implementation for creating NTFS filesystem images,
//! which can be used to create native Windows installation images.
//!
//! ## Features
//! - Boot Sector generation
//! - Master File Table (MFT) structure
//! - File records
//! - Directory entries (IdxRoot)
//! - Standard Information attribute
//! - File Name attribute
//! - Data attribute (resident/non-resident)
//!
//! ## Usage
//! ```rust,no_run
//! use nt61_tools::NtfsImage;
//!
//! let mut image = NtfsImage::new(2048, 4096).unwrap(); // 2GB, 4KB clusters
//! image.create_dir("Windows").unwrap();
//! image.create_dir("Windows/System32").unwrap();
//! let kernel_data = [0u8; 512];
//! image.write_file("Windows/System32/ntoskrnl.exe", &kernel_data).unwrap();
//! let img_data = image.finalize().unwrap();
//! ```

use crate::error::{BuildError, Result};
use crate::fs::backend::{DirEntry, FsBackend};
use nt61_boot_types::ntfs::{restore_file_record, MftStream};

#[path = "../../../fs/src/fs/ntfs/bootstrap_security.rs"]
mod bootstrap_security;
use bootstrap_security::{default_dacl, sds_hash, ADMINISTRATORS, DEFAULT_SECURITY_ID};

/// NTFS file or directory entry
#[derive(Debug, Clone)]
pub struct NtfsEntry {
    pub path: String,
    pub is_dir: bool,
    pub data: Vec<u8>,
}

impl NtfsEntry {
    pub fn new_file(path: &str, data: Vec<u8>) -> Self {
        Self {
            path: path.to_string(),
            is_dir: false,
            data,
        }
    }
    pub fn new_dir(path: &str) -> Self {
        Self {
            path: path.to_string(),
            is_dir: true,
            data: Vec::new(),
        }
    }
}

// =====================================================================
// Constants
// =====================================================================

/// NTFS boot sector signature
pub const NTFS_BOOT_SECTOR_SIGNATURE: &[u8; 8] = b"NTFS    ";

/// NTFS OEM name
pub const NTFS_OEM_NAME: &[u8; 8] = b"NTFS    ";

/// NTFS file record signature
pub const NTFS_FILE_RECORD_SIGNATURE: &[u8; 4] = b"FILE";

/// Attribute type IDs
pub const ATTR_TYPE_STANDARD_INFORMATION: u32 = 0x10;
pub const ATTR_TYPE_ATTRIBUTE_LIST: u32 = 0x20;
pub const ATTR_TYPE_FILE_NAME: u32 = 0x30;
pub const ATTR_TYPE_VOLUME_NAME: u32 = 0x60;
pub const ATTR_TYPE_VOLUME_INFORMATION: u32 = 0x70;
pub const ATTR_TYPE_DATA: u32 = 0x80;
pub const ATTR_TYPE_INDEX_ROOT: u32 = 0x90;
pub const ATTR_TYPE_INDEX_ALLOCATION: u32 = 0xA0;
pub const ATTR_TYPE_BITMAP: u32 = 0xB0;

/// Resident attribute flag
pub const ATTR_FLAG_RESIDENT: u8 = 0x00;
pub const ATTR_FLAG_NON_RESIDENT: u8 = 0x01;

/// File record flags
pub const FILE_RECORD_IN_USE: u16 = 0x0001;
pub const FILE_RECORD_IS_DIRECTORY: u16 = 0x0002;

/// Filename namespace flags
pub const FILENAME_NAMESPACE_POSIX: u8 = 0x00;
pub const FILENAME_NAMESPACE_WIN32: u8 = 0x01;
pub const FILENAME_NAMESPACE_DOS: u8 = 0x02;
pub const FILENAME_NAMESPACE_WIN32_AND_DOS: u8 = 0x03;
pub const INDEX_ENTRY_HEADER_SIZE: u16 = 16;
pub const INDEX_ENTRY_FLAG_END: u16 = 0x0002;
pub const RESIDENT_ATTRIBUTE_HEADER_SIZE: usize = 24;
pub const FILE_NAME_MINIMUM_LENGTH: usize = 66;
const STANDARD_INFORMATION_VALUE_LENGTH: usize = 72;
const MFT_MIRROR_RECORD: usize = 1;
const VOLUME_RECORD: usize = 3;
const VOLUME_NAME: &str = "$Volume";
const MFT_MIRROR_NAME: &str = "$MFTMirr";
const BITMAP_RECORD: usize = 6;
const BITMAP_NAME: &str = "$Bitmap";
const SECURE_RECORD: usize = 9;
const FIRST_USER_RECORD: usize = 32;
const SDS_MIRROR_OFFSET: usize = 256 * 1024;
const SDS_CAPACITY: usize = 2 * SDS_MIRROR_OFFSET;

// =====================================================================
// NTFS Structures
// =====================================================================

/// NTFS Boot Sector (512 bytes).
///
/// Field offsets match the NTFS v3.0+ BPB layout per `[MS-FSCC]` §2.3 and
/// the Linux `NTFS_BPB` definition in `<linux/fs.h>`. The kernel's
/// `read_mft_record` reads `total_sectors` at 0x28, `mft_lcn` at 0x30,
/// `mftmirr_lcn` at 0x38, `clusters_per_*record` at 0x40/0x44, and
/// `volume_serial_number` at 0x48. After `hidden_sectors` at 0x1C there
/// are eight bytes of reserved space (0x20..0x27) before `total_sectors`,
/// which is what the previous revision of this struct was trying to model
/// with its 1-byte `not_used3` — but `not_used3` was sized wrong, which
/// is what produced the boot-time `read_mft_record: failed to read LBA
/// 67108904` regression: the build-tool wrote `total_sectors` at offset
/// 0x21 and the kernel read it from offset 0x28, so the kernel always
/// saw a shifted-and-wrong value.
#[repr(C, packed)]
#[derive(Debug, Clone)]
pub struct NtfsBootSector {
    pub jump: [u8; 3],                    // Jump instruction at 0x00
    pub oem_id: [u8; 8],                  // OEM ID "NTFS    " at 0x03
    pub bytes_per_sector: u16,            // Bytes per sector at 0x0B
    pub sectors_per_cluster: u8,          // Sectors per cluster at 0x0D
    pub reserved_sectors: u16,            // Reserved sectors at 0x0E
    pub zeros1: [u8; 3],                  // Always 0 at 0x10
    pub not_used1: u16,                   // Not used at 0x13
    pub media_descriptor: u8,             // Media descriptor at 0x15
    pub not_used2: u16,                   // Not used at 0x16
    pub sectors_per_track: u16,           // Sectors per track at 0x18
    pub number_of_heads: u16,             // Number of heads at 0x1A
    pub hidden_sectors: u32,              // Hidden sectors at 0x1C
    pub not_used3: [u8; 8],               // Reserved at 0x20..0x27
    pub total_sectors: u64,               // Total sectors (64-bit) at 0x28
    pub mft_cluster_location: u64,        // MFT cluster location at 0x30
    pub mft_mirror_cluster_location: u64, // MFT mirror cluster location at 0x38
    pub clusters_per_mft_record: i8,      // Clusters per MFT record at 0x40 (negative = 2^n bytes)
    pub reserved_mft: [u8; 3],            // 0x41..0x43
    pub clusters_per_index_record: i8,    // 0x44
    pub not_used4: [u8; 3],               // 0x45..0x47
    pub volume_serial_number: u64,        // Volume serial number at 0x48
    pub checksum: u32,                    // Checksum at 0x50
    pub bootstrap_code: [u8; 426],        // Bootstrap code at 0x54
    pub end_of_sector_marker: u16,        // End of sector marker (0xAA55) at 0x1FE
}

/// NTFS MFT File Record Header
#[repr(C, packed)]
#[derive(Debug, Clone)]
pub struct NtfsFileRecordHeader {
    pub record_signature: [u8; 4], // "FILE"
    pub record_offset: u16,        // Offset to fixup values
    pub size_in_bytes: u16,        // Size of record in bytes
    pub lsn: u64,                  // Logfile sequence number
    pub sequence_value: u16,       // Sequence number
    pub link_count: u16,           // Hard link count
    pub first_attr_offset: u16,    // Offset to first attribute
    pub flags: u16,                // Flags
    pub bytes_in_use: u32,         // Bytes in use
    pub bytes_allocated: u32,      // Bytes allocated
    pub base_mft_record: u64,      // Base MFT record (0 for base)
    pub next_attr_id: u16,         // Next attribute ID
    pub fixup_value: u16,          // Fixup value
}

/// Attribute Record Header (variable length)
#[derive(Debug, Clone)]
pub struct NtfsAttributeHeader {
    pub attribute_type: u32,      // Attribute type ID
    pub length: u32,              // Length of attribute
    pub resident: u8,             // Resident flag
    pub name_length: u8,          // Length of name (in characters)
    pub name_offset: u16,         // Offset to name
    pub name: Vec<u16>,           // Attribute name (optional)
    pub specific: SpecificHeader, // Type-specific header
}

/// Type-specific attribute header
#[derive(Debug, Clone)]
pub enum SpecificHeader {
    Resident(ResidentHeader),
    NonResident(NonResidentHeader),
}

/// Resident attribute header
#[derive(Debug, Clone)]
pub struct ResidentHeader {
    pub value_length: u32, // Length of attribute value
    pub value_offset: u16, // Offset to attribute value
    pub flags: u8,         // Flags
    pub reserved: u8,      // Reserved
}

/// Non-resident attribute header
#[derive(Debug, Clone)]
pub struct NonResidentHeader {
    pub lowest_vcn: u64,           // Lowest virtual cluster number
    pub highest_vcn: u64,          // Highest virtual cluster number
    pub mapping_pairs_offset: u16, // Offset to mapping pairs
    pub compression_unit_size: u8, // Compression unit size
    pub reserved: u8,              // Reserved
    pub allocated_size: u64,       // Allocated size of attribute
    pub data_size: u64,            // Data size
    pub initialized_size: u64,     // Initialized data size
    pub compressed_size: u64,      // Compressed size
}

// =====================================================================
// High-Level NTFS Image Builder
// =====================================================================

/// NTFS image builder
pub struct NtfsImage {
    size_mb: u32,
    sector_size: u32,
    sectors_per_cluster: u8,
    total_sectors: u64,
    mft_record_size: i32,
    mft_cluster: u64,
    entries: Vec<NtfsEntry>,
    volume_serial: u64,
    /// Partition offset in bytes. For a standalone NTFS image this is 0.
    /// When the image is embedded inside a GPT partition the value is the
    /// partition's starting LBA × sector size, which we must publish in
    /// the boot sector's `hidden_sectors` field so a real Windows NTFS
    /// driver can recognise the volume as a partition rather than a
    /// whole-disk NTFS install.
    hidden_sectors: u32,
    /// Cluster allocator cursor for non-resident file data.
    /// Files larger than `MAX_RESIDENT_DATA_SIZE` are placed in
    /// contiguous clusters starting at `data_cluster_cursor` and
    /// each cluster allocation advances the cursor. We allocate
    /// data after the MFT region so that the MFT record layout
    /// remains unchanged.
    data_cluster_cursor: u64,
    /// Per-entry cluster assignments for non-resident files. Maps
    /// the entry's path to (start_lcn, cluster_count). The boot
    /// manager's NTFS reader walks the on-disk run list directly,
    /// so we only keep this around so the finaliser can copy the
    /// file's bytes into the correct cluster window.
    data_cluster_assignments: std::collections::HashMap<String, (u64, u64)>,
    /// Case-insensitive path to the original MFT record number. Existing
    /// entries are updated in place; only entries absent from this map are
    /// appended when a parsed image is written back.
    original_record_numbers: std::collections::HashMap<String, u64>,
    original_security_ids: std::collections::HashMap<u64, u32>,
    original_sds_extent: Option<(u64, u64)>,
    original_secure_record: Option<Vec<u8>>,
    original_volume_record: Option<Vec<u8>>,
    unsupported_original_security: bool,
    /// Original bytes from which this image was parsed. Used to preserve
    /// existing file data when finalizing (rebuilding) a modified image.
    original_bytes: Option<Vec<u8>>,
    directory_indexes: std::collections::HashMap<String, DirectoryIndex>,
}

struct DirectoryIndex {
    root: Vec<u8>,
    allocation: Vec<u8>,
    clusters: (u64, u64),
}

struct IndexNode {
    vcn: u64,
    first_key: Vec<u8>,
}

/// Emit a standard 24-byte resident NTFS attribute header.
///
/// Layout (NTFS attribute-record spec, "Resident" form):
///   0x00: u32 type
///   0x04: u32 length (total attribute length including header)
///   0x08: u8  non-resident (0)
///   0x09: u8  name_length (0 for no-name attributes)
///   0x0A: u16 name_offset (0 when name_length is 0)
///   0x0C: u16 attribute flags
///   0x0E: u16 instance id
///   0x10: u32 value_length
///   0x14: u16 value_offset (24 for resident, no-name attributes)
///   0x16: u8  resident flags
///   0x17: u8  padding
///   0x18..: value data
///
/// The previous builders all emitted a 20-byte header that put
/// `value_length` at attr+0x0C and `value_offset` at attr+0x10, which
/// the kernel's `parse_attribute` decodes as garbage. This helper
/// consolidates the correct layout so the standard_info / file_name /
/// index_root / data builders all match what `parse_attribute` reads.
fn build_attr_header(attr_type: u32, value_length: u32) -> Vec<u8> {
    let mut h = Vec::with_capacity(24);
    h.extend_from_slice(&attr_type.to_le_bytes()); // 0x00
    h.extend_from_slice(&0u32.to_le_bytes()); // 0x04 length (filled later)
    h.push(0); // 0x08 non-resident
    h.push(0); // 0x09 name_length
    h.extend_from_slice(&0u16.to_le_bytes()); // 0x0A name_offset
    h.extend_from_slice(&0u16.to_le_bytes()); // 0x0C attribute flags
    h.extend_from_slice(&0u16.to_le_bytes()); // 0x0E instance id
    h.extend_from_slice(&value_length.to_le_bytes()); // 0x10 value_length
    h.extend_from_slice(&24u16.to_le_bytes()); // 0x14 value_offset = 24
    h.push(0); // 0x16 resident flags
    h.push(0); // 0x17 padding
    h
}

/// Fill the 32-bit length field at offset 4 of `attr` with the
/// total attribute length (header + value).
fn fill_attr_length(attr: &mut Vec<u8>) {
    attr.resize(attr.len().next_multiple_of(8), 0);
    let total = attr.len() as u32;
    attr[4..8].copy_from_slice(&total.to_le_bytes());
}

/// Encode a single NTFS data run (cluster_count, lcn_delta) as a
/// run-list entry. The header byte packs `len_len` (low nibble) and
/// `off_len` (high nibble), followed by the cluster count bytes
/// (little-endian) and the LCN delta bytes (little-endian, signed).
///
/// Round the byte widths up to whatever is needed to fit the values.
/// LCN deltas are signed on disk; if the minimal encoding has its sign
/// bit set, reserve another byte so a positive LCN remains positive.
fn encode_single_run(cluster_count: u64, lcn_delta: u64) -> Vec<u8> {
    let cc_bytes = cluster_count.to_le_bytes();
    let cc_len = signed_bytes_needed_u64(cluster_count);
    let lcn_bytes = lcn_delta.to_le_bytes();
    let lcn_len = signed_bytes_needed_u64(lcn_delta);
    let header = ((lcn_len as u8) << 4) | (cc_len as u8);
    let mut run = vec![header];
    run.extend_from_slice(&cc_bytes[..cc_len]);
    run.extend_from_slice(&lcn_bytes[..lcn_len]);
    // The next byte belongs to this attribute's mapping pairs, not the next
    // MFT attribute. Readers must encounter an explicit end of the run list.
    run.push(0);
    run
}

/// Smallest number of little-endian bytes that fits `v` (1..=8).
fn bytes_needed_u64(v: u64) -> usize {
    if v == 0 {
        return 1;
    } // NTFS convention: zero-length run is encoded with 1 byte of 0
    let mut n = 0;
    let mut tmp = v;
    while tmp != 0 {
        n += 1;
        tmp >>= 8;
    }
    n.max(1)
}

fn signed_bytes_needed_u64(v: u64) -> usize {
    (1..=8)
        .find(|&size| v < 1u64 << (size * 8 - 1))
        .unwrap_or(8)
}

impl NtfsImage {
    /// Parse an existing NTFS image into an in-memory entry list.
    ///
    /// The implementation reads the boot sector, locates the MFT, walks each
    /// MFT record, and extracts `$FILE_NAME` (for the path) and `$DATA`
    /// (resident only) attributes. Non-resident `$DATA` runs are not
    /// followed — affected files appear as empty in the tree.
    ///
    /// System entries (MFT #0..#11) are skipped. The returned `entries` list
    /// contains only user-visible files and directories, with forward-slash
    /// paths rooted at `""` (so the root of the image is the empty string).
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        Self::from_image_bytes(std::borrow::Cow::Borrowed(data))
    }

    pub fn from_owned_bytes(data: Vec<u8>) -> Result<Self> {
        Self::from_image_bytes(std::borrow::Cow::Owned(data))
    }

    fn from_image_bytes(input: std::borrow::Cow<'_, [u8]>) -> Result<Self> {
        let data = input.as_ref();
        crate::debug!("[DEBUG NtfsImage::from_bytes] data.len()={}", data.len());
        if data.len() < 512 {
            return Err(BuildError::NtfsError(
                "image smaller than one sector".into(),
            ));
        }
        let bs = &data[..512];
        crate::debug!(
            "[DEBUG NtfsImage::from_bytes] bs[3..11]={:?} vs b\"NTFS    \"={:?} match={}",
            &bs[3..11],
            b"NTFS    ",
            &bs[3..11] == b"NTFS    "
        );
        if &bs[3..11] != b"NTFS    " {
            crate::debug!("[DEBUG NtfsImage::from_bytes] OEM check FAILED - returning error");
            return Err(BuildError::NtfsError("missing NTFS OEM id".into()));
        }
        crate::debug!("[DEBUG NtfsImage::from_bytes] OEM check PASSED");
        // NTFS boot sector signature: 0xAA55 stored as little-endian bytes [0x55, 0xAA]
        // at offset 510-511 (the standard 0x1FE/0x1FF boot sector signature
        // location, per the NTFS BPB layout). The previous code checked
        // offset 503-504 which was off-by-7 and rejected every correctly
        // formatted image.
        if bs[510] != 0x55 || bs[511] != 0xAA {
            return Err(BuildError::NtfsError(
                "missing boot sector signature 0xAA55".into(),
            ));
        }
        crate::debug!("[DEBUG NtfsImage::from_bytes] 0xAA55 signature found at 503-504");
        // Byte offsets match the NTFS v3.0+ BPB layout per [MS-FSCC] §2.3,
        // which is also the layout the kernel's `read_mft_record` consumes:
        //   offset 0x00..0x02  jump
        //   offset 0x03..0x0A  oem_id ("NTFS    ")
        //   offset 0x0B..0x0C  bytes_per_sector (u16 LE)
        //   offset 0x0D        sectors_per_cluster (u8)
        //   offset 0x0E..0x27  reserved/zeros/media/CHS/hidden_sectors
        //   offset 0x28..0x2F  total_sectors (u64 LE)
        //   offset 0x30..0x37  mft_cluster_location (u64 LE)
        //   offset 0x38..0x3F  mft_mirror_cluster_location (u64 LE)
        //   offset 0x40        clusters_per_mft_record (i8)
        //   offset 0x44        clusters_per_index_record (i8)
        //   offset 0x42..0x47  reserved
        //   offset 0x48..0x4F  volume_serial_number (u64 LE)
        //   offset 0x50..0x53  checksum (u32 LE)
        //   offset 0x54..0x1FC bootstrap_code (425 bytes)
        //   offset 0x1FD..0x1FE end_of_sector_marker (0xAA55 LE)
        let bytes_per_sector = u16::from_le_bytes([bs[11], bs[12]]) as u32;
        if bytes_per_sector != 512 {
            return Err(BuildError::NtfsError(format!(
                "NTFS parser only supports 512-byte sectors (got {})",
                bytes_per_sector
            )));
        }
        let sectors_per_cluster = bs[13] as u32;
        let cluster_size = sectors_per_cluster * bytes_per_sector;
        // Per NTFS spec, total_sectors is at 0x28 (the kernel and the
        // on-disk struct both agree on this offset).
        let total_sectors = u64::from_le_bytes([
            bs[40], bs[41], bs[42], bs[43], bs[44], bs[45], bs[46], bs[47],
        ]);
        let mft_cluster = u64::from_le_bytes([
            bs[48], bs[49], bs[50], bs[51], bs[52], bs[53], bs[54], bs[55],
        ]);
        let mft_mirror_cluster = u64::from_le_bytes([
            bs[56], bs[57], bs[58], bs[59], bs[60], bs[61], bs[62], bs[63],
        ]);
        let clusters_per_mft_raw = bs[64] as i8;
        let _clusters_per_index_raw = bs[0x44] as i8;
        let mft_record_size = if clusters_per_mft_raw < 0 {
            1u32.checked_shl(u32::from(clusters_per_mft_raw.unsigned_abs()))
                .unwrap_or(0)
        } else {
            (clusters_per_mft_raw as u32) * cluster_size
        };
        crate::debug!("[DEBUG NtfsImage] total_sectors={}, mft_cluster={}, clusters_per_mft_raw={}, mft_record_size={}, cluster_size={}",
            total_sectors, mft_cluster, clusters_per_mft_raw, mft_record_size, cluster_size);
        let invalid_mft = || BuildError::NtfsError("Invalid $MFT data stream".into());
        if !sectors_per_cluster.is_power_of_two()
            || !(512..=65536).contains(&mft_record_size)
            || !mft_record_size.is_power_of_two()
            || total_sectors > (data.len() / 512) as u64
        {
            return Err(invalid_mft());
        }
        let mft_byte_offset = mft_cluster
            .checked_mul(u64::from(cluster_size))
            .and_then(|offset| usize::try_from(offset).ok())
            .ok_or_else(invalid_mft)?;
        crate::debug!(
            "[DEBUG NtfsImage] mft_byte_offset={}, data.len()={}",
            mft_byte_offset,
            data.len()
        );
        let mut base_record = data
            .get(
                mft_byte_offset
                    ..mft_byte_offset
                        .checked_add(mft_record_size as usize)
                        .ok_or_else(invalid_mft)?,
            )
            .ok_or_else(invalid_mft)?
            .to_vec();
        restore_file_record(&mut base_record).ok_or_else(invalid_mft)?;
        let mft = MftStream::from_record(
            &base_record,
            u64::from(sectors_per_cluster),
            mft_cluster,
            total_sectors / u64::from(sectors_per_cluster),
        )
        .ok_or_else(invalid_mft)?;
        let max_records = usize::try_from(mft.initialized / u64::from(mft_record_size))
            .ok()
            .filter(|count| *count <= u32::MAX as usize)
            .ok_or_else(invalid_mft)?;

        // Record: per-MFT-index info.
        struct Rec {
            name: String,
            parent_mft: u32,
            is_dir: bool,
            data: Vec<u8>,
            non_resident: bool,
        }
        impl Clone for Rec {
            fn clone(&self) -> Self {
                Self {
                    name: self.name.clone(),
                    parent_mft: self.parent_mft,
                    is_dir: self.is_dir,
                    data: self.data.clone(),
                    non_resident: self.non_resident,
                }
            }
        }
        let mut by_mft: std::collections::HashMap<u32, Rec> = std::collections::HashMap::new();

        let mut total_seen = 0;
        let mut file_records_found = 0;
        let mut original_security_ids = std::collections::HashMap::new();
        let mut original_sds_extent = None;
        let mut original_secure_record = None;
        let mut original_volume_record = None;
        let mut unsupported_original_security = false;
        for rec_idx in 0..max_records {
            if rec_idx == BITMAP_RECORD {
                continue;
            }
            let mut rec = Vec::with_capacity(mft_record_size as usize);
            for sector in mft
                .record_sectors(
                    rec_idx as u64,
                    u64::from(mft_record_size),
                    u64::from(sectors_per_cluster),
                )
                .ok_or_else(invalid_mft)?
            {
                let offset = sector as usize * 512;
                rec.extend_from_slice(data.get(offset..offset + 512).ok_or_else(invalid_mft)?);
            }
            total_seen += 1;
            if rec.len() < 48 || &rec[0..4] != b"FILE" {
                continue;
            }
            file_records_found += 1;
            if file_records_found <= 5 || rec_idx >= 24 {
                crate::debug!("[DEBUG from_bytes] rec_idx={} has FILE sig", rec_idx);
            }
            let secure_record = (rec_idx == SECURE_RECORD).then(|| rec.clone());
            let volume_record = (rec_idx == VOLUME_RECORD).then(|| rec.clone());
            if restore_file_record(&mut rec).is_none() {
                continue;
            }
            let first_attr_offset = u16::from_le_bytes([rec[20], rec[21]]) as usize;
            let flags = u16::from_le_bytes([rec[22], rec[23]]);
            if flags & 0x01 == 0 {
                continue; // not in use
            }
            if let Some(volume_record) = volume_record {
                original_volume_record = Some(volume_record);
                continue;
            }
            if rec_idx == SECURE_RECORD {
                original_sds_extent =
                    Self::sds_extent(&rec, first_attr_offset, u64::from(cluster_size));
                unsupported_original_security |= original_sds_extent.is_none();
                original_secure_record = secure_record;
                continue;
            }
            let mut attr_off = first_attr_offset;
            let mut file_name: Option<String> = None;
            let mut parent_ref: u32 = 5;
            let mut is_dir_record = false;
            let mut file_data: Vec<u8> = Vec::new();
            let mut data_non_resident = false;

            while attr_off + 16 <= rec.len() {
                let attr_type = u32::from_le_bytes([
                    rec[attr_off],
                    rec[attr_off + 1],
                    rec[attr_off + 2],
                    rec[attr_off + 3],
                ]);
                if attr_type == 0xFFFFFFFF {
                    break;
                }
                let attr_len = u32::from_le_bytes([
                    rec[attr_off + 4],
                    rec[attr_off + 5],
                    rec[attr_off + 6],
                    rec[attr_off + 7],
                ]) as usize;
                if attr_len < 24 || attr_len > rec.len() - attr_off {
                    break;
                }
                let resident = rec[attr_off + 8];
                match attr_type {
                    ATTR_TYPE_STANDARD_INFORMATION if rec_idx == 5 || rec_idx >= 16 => {
                        let attr = &rec[attr_off..attr_off + attr_len];
                        let value_len =
                            u32::from_le_bytes(attr[16..20].try_into().unwrap()) as usize;
                        let start =
                            usize::from(u16::from_le_bytes(attr[20..22].try_into().unwrap()));
                        let value = attr.get(start..).and_then(|value| value.get(..value_len));
                        match value
                            .filter(|_| resident == 0 && start >= RESIDENT_ATTRIBUTE_HEADER_SIZE)
                        {
                            Some(value) if value.len() == STANDARD_INFORMATION_VALUE_LENGTH => {
                                let id = u32::from_le_bytes(value[52..56].try_into().unwrap());
                                if id < DEFAULT_SECURITY_ID
                                    || original_security_ids.insert(rec_idx as u64, id).is_some()
                                {
                                    unsupported_original_security = true;
                                }
                            }
                            Some(value) if value.len() == 48 => {}
                            _ => unsupported_original_security = true,
                        }
                    }
                    0x50 if rec_idx == 5 || rec_idx >= 16 => unsupported_original_security = true,
                    0x30 => {
                        if resident == 0 {
                            // Resident attribute header (24 bytes total):
                            //   0x00: type (4)
                            //   0x04: length (4)
                            //   0x08: non-resident (1)
                            //   0x09: name_length (1)
                            //   0x0A: name_offset (2)
                            //   0x0C: flags (2)
                            //   0x0E: instance (2)
                            //   0x10: value_length (4)
                            //   0x14: value_offset (2) ← confirmed at offset 0x14 from attr start
                            //   0x16: reserved (2)
                            let vstart = attr_off
                                + u16::from_le_bytes([rec[attr_off + 0x14], rec[attr_off + 0x15]])
                                    as usize;

                            // Read parent_ref from FILE_NAME offset 0x00.
                            if vstart + 8 <= rec.len() {
                                let parent = u64::from_le_bytes([
                                    rec[vstart],
                                    rec[vstart + 1],
                                    rec[vstart + 2],
                                    rec[vstart + 3],
                                    rec[vstart + 4],
                                    rec[vstart + 5],
                                    rec[vstart + 6],
                                    rec[vstart + 7],
                                ]);
                                parent_ref = (parent & 0x0000_FFFF_FFFF_FFFF) as u32;
                            }

                            // Standard FILE_NAME value layout:
                            //   0x00: parent_ref (8)
                            //   0x08-0x27: times (4 × u64 = 32 bytes)
                            //   0x28: allocated_length (8)
                            //   0x30: file_size (8)
                            //   0x38: file_attributes (4)
                            //   0x3C: packed_ea_size (2)
                            //   0x3E: reserved (2)
                            //   0x40: name_length (1)
                            //   0x41: name_namespace (1)
                            //   0x42+: filename UTF-16LE (name_length * 2 bytes)
                            let name_len_off = vstart + 0x40;
                            let name_ns_off = vstart + 0x41;
                            let name_chars_off = vstart + 0x42;
                            let name_len = rec.get(name_len_off).copied().unwrap_or(0) as usize;
                            let name_ns = rec.get(name_ns_off).copied().unwrap_or(3);

                            if name_len > 0 && name_chars_off + name_len * 2 <= rec.len() {
                                let mut name = String::new();
                                for i in 0..name_len {
                                    let cu = u16::from_le_bytes([
                                        rec[name_chars_off + i * 2],
                                        rec[name_chars_off + i * 2 + 1],
                                    ]);
                                    if cu == 0 {
                                        break;
                                    }
                                    if let Some(ch) = char::from_u32(cu as u32) {
                                        name.push(ch);
                                    }
                                }
                                crate::debug!("[DEBUG 0x30]   parsed name={:?}", name);
                                // Prefer Win32/DOS or POSIX name; reject DOS-only.
                                if (name_ns != 0x02 || file_name.is_none())
                                    && (file_name.is_none() || name_ns == 0x03 || name_ns == 0x01)
                                {
                                    file_name = Some(name);
                                }
                            }
                        }
                    }
                    0x80 => {
                        if resident == 0 {
                            let val_size = u32::from_le_bytes([
                                rec[attr_off + 16],
                                rec[attr_off + 17],
                                rec[attr_off + 18],
                                rec[attr_off + 19],
                            ]) as usize;
                            let val_off =
                                u16::from_le_bytes([rec[attr_off + 20], rec[attr_off + 21]])
                                    as usize;
                            if attr_off + val_off + val_size <= rec.len() {
                                file_data =
                                    rec[attr_off + val_off..attr_off + val_off + val_size].to_vec();
                            }
                        } else {
                            data_non_resident = true;
                            file_data =
                                read_non_resident_data(&rec, attr_off, data, cluster_size as u64);
                        }
                    }
                    0x90 => {
                        is_dir_record = true;
                    }
                    _ => {}
                }
                attr_off += attr_len;
            }

            if let Some(name) = file_name {
                if name == "."
                    || name == ".."
                    || (rec_idx == MFT_MIRROR_RECORD && name == MFT_MIRROR_NAME)
                {
                    continue;
                }
                by_mft.insert(
                    rec_idx as u32,
                    Rec {
                        name,
                        parent_mft: parent_ref,
                        is_dir: is_dir_record,
                        data: file_data,
                        non_resident: data_non_resident,
                    },
                );
            }
        } // end for rec_idx

        let mut entries: Vec<NtfsEntry> = Vec::new();
        let mut seen_paths: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut original_record_numbers: std::collections::HashMap<String, u64> =
            std::collections::HashMap::new();
        let mut children_by_parent: std::collections::HashMap<u32, Vec<u32>> =
            std::collections::HashMap::new();
        for (record, rec) in &by_mft {
            children_by_parent
                .entry(rec.parent_mft)
                .or_default()
                .push(*record);
        }
        for children in children_by_parent.values_mut() {
            children.sort_unstable();
        }
        crate::debug!(
            "[DEBUG from_bytes] by_mft has {} keys: {:?}",
            by_mft.len(),
            by_mft.keys().copied().collect::<Vec<_>>()
        );

        // Resolve full paths with a deterministic depth-first walk.  The old
        // per-record parent-chain loop stopped at the first ancestor and
        // produced leaf-only paths whenever that ancestor had already been
        // seen, which made repeated edits lose nested files.
        let mut pending: Vec<(u32, String)> = children_by_parent
            .get(&5)
            .map(|children| {
                children
                    .iter()
                    .rev()
                    .map(|&record| (record, String::new()))
                    .collect()
            })
            .unwrap_or_default();
        while let Some((record, parent_path)) = pending.pop() {
            let rec = match by_mft.get(&record) {
                Some(rec) => rec,
                None => continue,
            };
            let path = if parent_path.is_empty() {
                rec.name.clone()
            } else {
                format!("{}\\{}", parent_path, rec.name)
            };
            let path_key = path
                .strip_prefix('\\')
                .unwrap_or(&path)
                .to_ascii_lowercase();
            if !seen_paths.insert(path_key.clone()) {
                continue;
            }
            original_record_numbers.insert(path_key, record as u64);
            crate::debug!(
                "[DEBUG from_bytes] record={}, parent_path={:?}, path={:?}",
                record,
                parent_path,
                path
            );
            let entry = if rec.is_dir {
                NtfsEntry::new_dir(&path)
            } else {
                NtfsEntry::new_file(&path, rec.data.clone())
            };
            entries.push(entry);
            if let Some(children) = children_by_parent.get(&{ record }) {
                for &child in children.iter().rev() {
                    pending.push((child, path.clone()));
                }
            }
        }
        crate::debug!(
            "[DEBUG from_bytes] MFT scan: total_seen={}, file_records_found={}, entries.len()={}",
            total_seen,
            file_records_found,
            entries.len()
        );

        let mirror_volume_record = mft_mirror_cluster
            .checked_mul(u64::from(cluster_size))
            .and_then(|offset| usize::try_from(offset).ok())
            .and_then(|offset| offset.checked_add(VOLUME_RECORD * mft_record_size as usize))
            .and_then(|start| data.get(start..)?.get(..mft_record_size as usize));
        let original_volume_record =
            original_volume_record.filter(|record| Some(record.as_slice()) == mirror_volume_record);

        let size_mb = (data.len() / (1024 * 1024)) as u32;
        let total_sectors = (data.len() as u64) / bytes_per_sector as u64;
        Ok(Self {
            size_mb: size_mb.max(1),
            sector_size: bytes_per_sector,
            sectors_per_cluster: sectors_per_cluster as u8,
            total_sectors,
            mft_record_size: mft_record_size as i32,
            mft_cluster,
            entries,
            volume_serial: u64::from_le_bytes([
                bs[72], bs[73], bs[74], bs[75], bs[76], bs[77], bs[78], bs[79],
            ]),
            hidden_sectors: u32::from_le_bytes([bs[28], bs[29], bs[30], bs[31]]),
            // Parsed images don't carry the build-tool allocator state.
            // The cursor is set high enough that subsequent non-resident
            // appends (none today) won't collide with anything.
            data_cluster_cursor: mft_cluster + 256,
            data_cluster_assignments: std::collections::HashMap::new(),
            directory_indexes: std::collections::HashMap::new(),
            original_record_numbers,
            original_security_ids,
            original_sds_extent,
            original_secure_record,
            original_volume_record,
            unsupported_original_security,
            // Store original bytes so finalize() can preserve existing data.
            original_bytes: Some(input.into_owned()),
        })
    }

    /// Create a new NTFS image
    ///
    /// # Arguments
    /// * `size_mb` - Image size in megabytes
    /// * `cluster_size` - Cluster size in bytes (512, 1024, 2048, 4096, etc.)
    pub fn new(size_mb: u32, cluster_size: u32) -> Result<Self> {
        // Validate sector size (always 512 for NTFS)
        // Validate cluster size (must be power of 2 and >= sector size)
        if cluster_size < 512 {
            return Err(BuildError::NtfsError(format!(
                "Cluster size {} is too small (minimum 512)",
                cluster_size
            )));
        }

        let sectors_per_cluster = (cluster_size / 512) as u8;
        if sectors_per_cluster.count_ones() != 1 {
            return Err(BuildError::NtfsError(format!(
                "Cluster size {} is not a power of 2",
                cluster_size
            )));
        }

        let sector_size: u32 = 512;
        let total_sectors = (size_mb as u64) * 1024 * 1024 / (sector_size as u64);

        // Calculate MFT record size. The NTFS kernel in `nt61/src/fs/ntfs/mod.rs`
        // reads `clusters_per_mft_record` from the BPB and treats any
        // value outside `1..=4096` as garbage, falling back to 1024
        // (see `read_mft_record`'s `record_size` clamp). The build
        // tool therefore pins MFT records to 1024 bytes regardless
        // of cluster size so the BPB hint and the record layout
        // agree on the same value. Without this fix the build tool
        // writes 4096-byte records to disk but the kernel reads
        // Real Windows uses 1024 or 4096 byte MFT records. With the
        // full Win7 boot chain we now populate System32 (record 15)
        // with ~12 system image files plus the `drivers` and `config`
        // sub-directories, and `drivers` (record ~17) with ~13 boot
        // driver .sys files. Each INDEX_ENTRY is ~120 bytes once the
        // $FILE_NAME attribute and key length are accounted for, so
        // 1024-byte records run out of room in INDEX_ROOT (~6
        // entries) and trigger the boot-time
        //   [NTFS]   skipping attr 0x90 at off=200 len=... (>record end=1024)
        //   [NTFS]   no match for 'XXX'
        // fallback that silently drops every directory entry past
        // the cap. Bump to 4096 bytes, which matches the standard
        // NTFS configuration triggered by lots of files per
        // directory.
        let mft_record_size = 4096i32;

        // MFT starts at cluster 4, leaving clusters 0..3 for the boot
        // sector and backup boot sectors. Setting it to 0 would cause
        // the MFT records (which are written into `image` by
        // `finalize`) to overwrite the boot sector at offset 0.
        let mft_cluster = 4;

        // Generate volume serial number
        let volume_serial = rand_u64();

        Ok(Self {
            size_mb,
            sector_size,
            sectors_per_cluster,
            total_sectors,
            mft_record_size,
            mft_cluster,
            entries: Vec::new(),
            volume_serial,
            hidden_sectors: 0,
            // File data lives after the MFT. The MFT occupies at most
            // ~ceil((entries+1)/records_per_cluster) clusters starting at
            // `mft_cluster`. We start the data cursor at cluster
            // `mft_cluster + 256` to leave generous headroom for the
            // MFT to grow without colliding with non-resident data.
            // If a build somehow exhausts the MFT region (it shouldn't
            // with the current ~70-entry staging tree), the
            // `allocate_data_clusters` call panics below.
            data_cluster_cursor: mft_cluster + 256,
            data_cluster_assignments: std::collections::HashMap::new(),
            directory_indexes: std::collections::HashMap::new(),
            original_record_numbers: std::collections::HashMap::new(),
            original_security_ids: std::collections::HashMap::new(),
            original_sds_extent: None,
            original_secure_record: None,
            original_volume_record: None,
            unsupported_original_security: false,
            // No original bytes for newly created images.
            original_bytes: None,
        })
    }

    /// List the immediate children of `path` (backslash). Returns empty
    /// if the path does not exist or is not a directory.
    pub fn list_dir_path(&self, path: &str) -> Result<Vec<DirEntry>> {
        crate::debug!(
            "[DEBUG] list_dir_path: path={:?}, entries.len()={}",
            path,
            self.entries.len()
        );
        // Normalize path to backslash to match entries (which are stored with
        // backslash by write_file_path / mkdir_path / from_bytes).
        let normalized = path.replace('/', "\\");
        let normalized = normalized
            .strip_prefix("\\\\")
            .or_else(|| normalized.strip_prefix('\\'))
            .unwrap_or(&normalized)
            .to_string();
        let prefix = normalized.trim_end_matches('\\');
        crate::debug!(
            "[DEBUG] list_dir_path: normalized={:?}, prefix={:?}",
            normalized,
            prefix
        );
        let mut out = Vec::new();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for e in &self.entries {
            crate::debug!("[DEBUG]   entry: path={:?}, is_dir={}", e.path, e.is_dir);
            let ep = &e.path;
            // entry must start with prefix (backslash-separated).
            let inside = if prefix.is_empty() {
                // Root: direct children have no additional separator.
                !ep.contains('\\')
            } else {
                ep.eq(prefix) || ep.starts_with(&format!("{}\\", prefix))
            };
            if !inside {
                continue;
            }
            // Extract the first path segment after prefix (direct child only).
            let rel = if prefix.is_empty() {
                ep.strip_prefix('\\').unwrap_or(ep.as_str())
            } else if ep.len() > prefix.len() {
                &ep[prefix.len() + 1..]
            } else {
                continue;
            };
            if rel.contains('\\') {
                continue;
            }
            if seen.insert(rel.to_string()) {
                if e.is_dir {
                    out.push(DirEntry::dir(rel));
                } else {
                    out.push(DirEntry::file(rel, e.data.len() as u64));
                }
            }
        }
        crate::debug!("[DEBUG] list_dir_path: returning {} entries", out.len());
        Ok(out)
    }

    /// Read the file at `path` (forward-slash).
    pub fn read_file_path(&self, path: &str) -> Result<Vec<u8>> {
        let normalized = path.replace('/', "\\");
        let normalized = normalized
            .strip_prefix("\\\\")
            .or_else(|| normalized.strip_prefix('\\'))
            .unwrap_or(&normalized);
        for e in &self.entries {
            if !e.is_dir && e.path == normalized {
                return Ok(e.data.clone());
            }
        }
        // Try case-insensitive match.
        for e in &self.entries {
            if !e.is_dir && e.path.eq_ignore_ascii_case(normalized) {
                return Ok(e.data.clone());
            }
        }
        Err(BuildError::MissingFile(path.into()))
    }

    /// Write or overwrite the file at `path` (forward-slash).
    pub fn write_file_path(&mut self, path: &str, data: &[u8]) -> Result<()> {
        let normalized = path.replace('/', "\\");
        let normalized = normalized
            .strip_prefix("\\\\")
            .or_else(|| normalized.strip_prefix('\\'))
            .unwrap_or(&normalized)
            .to_string();
        for e in &mut self.entries {
            if !e.is_dir && e.path.eq_ignore_ascii_case(&normalized) {
                e.data = data.to_vec();
                return Ok(());
            }
        }
        self.entries
            .push(NtfsEntry::new_file(&normalized, data.to_vec()));
        Ok(())
    }

    /// Create a directory at `path` (backslash, matching entry storage).
    pub fn mkdir_path(&mut self, path: &str) -> Result<()> {
        let normalized = path.replace('/', "\\");
        let normalized = normalized
            .strip_prefix("\\\\")
            .or_else(|| normalized.strip_prefix('\\'))
            .unwrap_or(&normalized)
            .to_string();
        if normalized.is_empty() {
            return Ok(());
        }
        if let Some((parent, _)) = normalized.rsplit_once('\\') {
            self.mkdir_path(parent)?;
        }
        for e in &self.entries {
            if e.is_dir && e.path.eq_ignore_ascii_case(&normalized) {
                return Ok(());
            }
        }
        self.entries.push(NtfsEntry::new_dir(&normalized));
        Ok(())
    }

    /// Remove a file or directory (recursive for directories).
    pub fn remove_path_ntfs(&mut self, path: &str) -> Result<()> {
        let normalized = path.replace('/', "\\");
        let normalized = normalized
            .strip_prefix("\\\\")
            .or_else(|| normalized.strip_prefix('\\'))
            .unwrap_or(&normalized)
            .to_string();
        if normalized.is_empty() {
            return Ok(());
        }
        let prefix_with_slash = if normalized.is_empty() {
            String::new()
        } else {
            format!("{}\\", normalized)
        };
        self.entries.retain(|e| {
            !(e.path.eq_ignore_ascii_case(&normalized)
                || (e.path.starts_with(&prefix_with_slash) && !normalized.is_empty()))
        });
        Ok(())
    }

    /// Create a directory in the image
    pub fn create_dir(&mut self, path: &str) -> Result<&mut Self> {
        self.mkdir_path(path)?;
        Ok(self)
    }

    /// Write a file to the image
    pub fn write_file(&mut self, path: &str, data: &[u8]) -> Result<&mut Self> {
        // Normalize path (convert forward slashes to backslashes)
        let normalized = path.replace('/', "\\");
        let normalized = normalized
            .strip_prefix("\\\\")
            .or_else(|| normalized.strip_prefix('\\'))
            .unwrap_or(&normalized)
            .to_string();
        self.entries
            .push(NtfsEntry::new_file(&normalized, data.to_vec()));
        Ok(self)
    }

    /// Build the boot sector
    fn build_boot_sector(&self, mirror_cluster: u64) -> NtfsBootSector {
        use nt61_boot_types::ntfs::{has_system_mirror_profile, SYSTEM_MIRROR_PROFILE};
        let mut bootstrap_code = [0; 426];
        if self
            .original_bytes
            .as_deref()
            .is_none_or(has_system_mirror_profile)
        {
            bootstrap_code[..SYSTEM_MIRROR_PROFILE.len()].copy_from_slice(&SYSTEM_MIRROR_PROFILE);
        }
        NtfsBootSector {
            jump: [0xEB, 0x52, 0x90], // Standard NTFS jump
            oem_id: *b"NTFS    ",
            bytes_per_sector: self.sector_size as u16,
            sectors_per_cluster: self.sectors_per_cluster,
            reserved_sectors: 0,
            zeros1: [0; 3],
            not_used1: 0,
            media_descriptor: 0xF8, // Fixed disk
            not_used2: 0,
            sectors_per_track: 63,
            number_of_heads: 255,
            hidden_sectors: self.hidden_sectors,
            not_used3: [0u8; 8],
            total_sectors: self.total_sectors,
            mft_cluster_location: self.mft_cluster,
            mft_mirror_cluster_location: mirror_cluster,
            clusters_per_mft_record: {
                // BPB encoding: a negative value means "2^n bytes
                // per record", a non-negative value means
                // "(value) clusters per record" — and the byte
                // field is `i8`, so anything > 127 overflows to
                // a negative number on disk. The kernel falls back
                // to 1024 bytes when it sees a value outside
                // 1..=4096, which is exactly what we want here:
                // 1024-byte records = -10 (2^10 = 1024).
                -(self.mft_record_size.ilog2() as i8)
            },
            // INDX nodes emitted by index_leaf are always 4096 bytes.
            reserved_mft: [0; 3],
            clusters_per_index_record: -12,
            not_used4: [0; 3],
            volume_serial_number: self.volume_serial,
            checksum: 0, // No checksum for now
            bootstrap_code,
            end_of_sector_marker: 0xAA55,
        }
    }

    /// Build standard information attribute
    fn build_standard_info(&self, is_dir: bool, record_num: u64) -> Vec<u8> {
        let mut value = [0u8; STANDARD_INFORMATION_VALUE_LENGTH];
        let attributes = if is_dir { 0x10u32 } else { 0x20u32 };
        value[32..36].copy_from_slice(&attributes.to_le_bytes());
        let security_id = self
            .original_security_ids
            .get(&record_num)
            .copied()
            .unwrap_or(DEFAULT_SECURITY_ID);
        value[52..56].copy_from_slice(&security_id.to_le_bytes());
        let mut data = build_attr_header(ATTR_TYPE_STANDARD_INFORMATION, value.len() as u32);
        data.extend_from_slice(&value);
        fill_attr_length(&mut data);
        data
    }

    /// Build data attribute
    fn build_data_attr(&self, data: &[u8]) -> Vec<u8> {
        let mut attr = build_attr_header(ATTR_TYPE_DATA, data.len() as u32);
        attr.extend_from_slice(data);
        fill_attr_length(&mut attr);
        attr
    }

    /// Allocate a contiguous run of clusters for `byte_count` bytes
    /// worth of non-resident file data. Returns the starting LCN
    /// and the cluster count.
    ///
    /// We use a simple bump allocator that hands out consecutive
    /// cluster ranges starting at `data_cluster_cursor`. Real NTFS
    /// uses a bitmap-driven free-space manager; that's overkill for
    /// the build tool's static layout.
    fn allocate_data_clusters(&mut self, byte_count: usize) -> Result<(u64, u64)> {
        let cluster_size = self.sectors_per_cluster as u64 * self.sector_size as u64;
        let clusters_needed = (byte_count as u64).div_ceil(cluster_size);
        let start = self.data_cluster_cursor;
        let max_clusters = self.total_sectors / self.sectors_per_cluster as u64;
        let end = start
            .checked_add(clusters_needed)
            .filter(|end| *end < max_clusters)
            .ok_or_else(|| {
                BuildError::NtfsError("Not enough space for non-resident data".into())
            })?;
        self.data_cluster_cursor = end;
        Ok((start, clusters_needed))
    }

    /// Build a non-resident `$DATA` attribute that points to
    /// `file_clusters` (start_lcn, cluster_count). The run list is
    /// a single `clusters_needed`-long run starting at `start_lcn`.
    /// The file's actual bytes are NOT embedded in the attribute —
    /// they live in the cluster window that the caller writes to
    /// the image after `build_mft_record` returns.
    fn build_non_resident_data_attr(
        &self,
        entry: &NtfsEntry,
        file_clusters: (u64, u64),
    ) -> Vec<u8> {
        self.build_non_resident_data_attr_sized(entry.data.len() as u64, file_clusters)
    }

    fn build_non_resident_data_attr_sized(
        &self,
        byte_size: u64,
        file_clusters: (u64, u64),
    ) -> Vec<u8> {
        let (start_lcn, cluster_count) = file_clusters;
        let cluster_size = self.sectors_per_cluster as u64 * self.sector_size as u64;
        let alloc_size = cluster_count * cluster_size;
        let real_size = byte_size;

        // Non-resident attribute header layout (NTFS spec):
        //   0x00: u32 type (0x80)
        //   0x04: u32 length
        //   0x08: u8  non_resident (1)
        //   0x09: u8  name_length (0)
        //   0x0A: u16 name_offset (0)
        //   0x0C: u16 flags (0)
        //   0x0E: u16 instance (0)
        //   0x10: u64 starting_vcn (0)
        //   0x18: u64 last_vcn   (cluster_count - 1)
        //   0x20: u16 run_list_offset (from attr start)
        //   0x22: u16 compression_unit (0)
        //   0x24: u32 padding (0)
        //   0x28: u64 allocated_size
        //   0x30: u64 real_size
        //   0x38: u64 initialised_size (== real_size)
        //   0x40: run list
        //
        // The previous version of this function conflated the
        // run_list_offset field with the compression_unit field and
        // placed the value 0x40 at byte 0x20 of the attribute, which
        // is actually the lowest byte of the allocated_size field.
        // That made every non-resident $DATA look malformed to
        // anyone reading the MFT record by hand: the run list
        // offset was reported as a wild value (0xfe00) and the
        // allocated/real/initialised sizes were all shifted by
        // eight bytes. The boot manager's stripped-down NTFS reader
        // then walked a garbage run list, but the cluster window
        // it ended up reading was large enough to cover the file's
        // size, so it returned the requested 851456 bytes — except
        // the bytes were *not* the file's actual contents, which is
        // why UEFI's `LoadImage` rejected winload.efi with
        // `EFI_LOAD_ERROR` (the apparent PE in memory had its
        // OptionalHeader bytes scrambled).
        let mut data = Vec::new();
        data.extend_from_slice(&ATTR_TYPE_DATA.to_le_bytes()); // 0x00 type
        data.extend_from_slice(&0u32.to_le_bytes()); // 0x04 length (placeholder)
        data.push(1); // 0x08 non_resident
        data.push(0); // 0x09 name_length
        data.extend_from_slice(&0u16.to_le_bytes()); // 0x0A name_offset
        data.extend_from_slice(&0u16.to_le_bytes()); // 0x0C flags
        data.extend_from_slice(&0u16.to_le_bytes()); // 0x0E instance
        data.extend_from_slice(&0u64.to_le_bytes()); // 0x10 starting_vcn
        data.extend_from_slice(&(cluster_count - 1).to_le_bytes()); // 0x18 last_vcn
        data.extend_from_slice(&0x40u16.to_le_bytes()); // 0x20 run_list_offset
        data.extend_from_slice(&0u16.to_le_bytes()); // 0x22 compression_unit
        data.extend_from_slice(&0u32.to_le_bytes()); // 0x24 padding
        data.extend_from_slice(&alloc_size.to_le_bytes()); // 0x28 alloc_size
        data.extend_from_slice(&real_size.to_le_bytes()); // 0x30 real_size
        data.extend_from_slice(&real_size.to_le_bytes()); // 0x38 init_size
                                                          // 0x40: run list data
        let run = encode_single_run(cluster_count, start_lcn);
        data.extend_from_slice(&run);

        fill_attr_length(&mut data);
        data
    }

    /// Build end marker attribute
    fn build_end_marker() -> Vec<u8> {
        let mut marker = Vec::new();
        marker.extend_from_slice(&0xFFFFFFFF_u32.to_le_bytes());
        marker.extend_from_slice(&0u32.to_le_bytes());
        marker
    }

    /// Build an INDEX entry for a file/directory in INDEX_ROOT.
    ///
    /// INDEX entry structure (standard NTFS):
    ///   +0x00: MFT reference (8 bytes): (sequence_number << 48) | record_number
    ///   +0x08: entry_length (2 bytes): total size of this entry including header
    ///   +0x0A: key_length (2 bytes): size of the FILE_NAME key value
    ///   +0x0C: flags (2 bytes): 0x0001 = END node, 0x0002 = child exists
    ///   +0x0E: (padding to 16 bytes)
    ///   +0x10+: FILE_NAME key value
    fn build_index_entry(&self, mft_ref: u64, file_name_key: &[u8], flags: u16) -> Vec<u8> {
        let mut entry = Vec::new();
        // MFT reference (8 bytes)
        entry.extend_from_slice(&mft_ref.to_le_bytes());

        let entry_length = (INDEX_ENTRY_HEADER_SIZE + file_name_key.len() as u16 + 7) & !7;
        entry.extend_from_slice(&entry_length.to_le_bytes());

        // Indexed attribute length (FILE_NAME key size)
        entry.extend_from_slice(&(file_name_key.len() as u16).to_le_bytes());

        // Flags
        entry.extend_from_slice(&flags.to_le_bytes());

        // Pad the fixed 16-byte INDEX_ENTRY header to an even boundary;
        // the FILE_NAME key itself starts immediately at offset 16.
        entry.extend_from_slice(&[0u8; 2]);
        while entry.len() < 16 {
            entry.push(0);
        }

        // FILE_NAME key value
        entry.extend_from_slice(file_name_key);
        while entry.len() < entry_length as usize {
            entry.push(0);
        }

        entry
    }

    /// Named resident $I30 attribute (INDEX_ROOT or BITMAP).
    fn index_resident_attr(kind: u32, value: &[u8]) -> Vec<u8> {
        let mut attr = build_attr_header(kind, value.len() as u32);
        attr[9] = 4;
        attr[10..12].copy_from_slice(&24u16.to_le_bytes());
        attr[20..22].copy_from_slice(&32u16.to_le_bytes());
        for c in "$I30".encode_utf16() {
            attr.extend_from_slice(&c.to_le_bytes());
        }
        attr.extend_from_slice(value);
        fill_attr_length(&mut attr);
        attr
    }

    fn index_end(child: Option<u64>) -> Vec<u8> {
        let mut entry = vec![0; if child.is_some() { 24 } else { 16 }];
        let len = entry.len() as u16;
        entry[8..10].copy_from_slice(&len.to_le_bytes());
        entry[12..14].copy_from_slice(&(2u16 | u16::from(child.is_some())).to_le_bytes());
        if let Some(vcn) = child {
            entry[16..24].copy_from_slice(&vcn.to_le_bytes());
        }
        entry
    }

    fn index_root(entries: &[u8], large: bool) -> Vec<u8> {
        let mut value = vec![0; 32];
        value[0..4].copy_from_slice(&ATTR_TYPE_FILE_NAME.to_le_bytes());
        value[4..8].copy_from_slice(&1u32.to_le_bytes()); // FILE_NAME collation
        value[8..12].copy_from_slice(&4096u32.to_le_bytes());
        value[12] = 1;
        value[16..20].copy_from_slice(&16u32.to_le_bytes());
        let size = (16 + entries.len()) as u32;
        value[20..24].copy_from_slice(&size.to_le_bytes());
        value[24..28].copy_from_slice(&size.to_le_bytes());
        value[28] = u8::from(large);
        value.extend_from_slice(entries);
        Self::index_resident_attr(ATTR_TYPE_INDEX_ROOT, &value)
    }

    fn index_entries(&self, children: Option<&[(u64, &NtfsEntry)]>) -> Vec<Vec<u8>> {
        let mut children = children.unwrap_or_default().to_vec();
        children.sort_by_key(|(_, e)| e.path.rsplit('\\').next().unwrap_or(&e.path).to_uppercase());
        children
            .iter()
            .map(|(rn, e)| {
                let name = self.build_file_name_attr_for_record(e, Some(0));
                self.build_index_entry((1u64 << 48) | rn, &name[24..], 0)
            })
            .collect()
    }

    fn build_index_root_attr(
        &self,
        entry: &NtfsEntry,
        children: Option<&[(u64, &NtfsEntry)]>,
    ) -> Vec<u8> {
        if let Some(index) = self.directory_indexes.get(&entry.path) {
            return index.root.clone();
        }
        let mut entries = self.index_entries(children).concat();
        entries.extend(Self::index_end(None));
        Self::index_root(&entries, false)
    }

    /// Promote separators into a resident root, storing sorted leaves in
    /// standard 4 KiB INDX records with per-sector update sequence protection.
    fn prepare_directory_index(
        &mut self,
        path: &str,
        children: &[(u64, String)],
        records: &std::collections::HashMap<String, u64>,
    ) -> Result<()> {
        let refs: Vec<_> = children
            .iter()
            .filter_map(|(rn, p)| {
                self.entries
                    .iter()
                    .find(|e| e.path.trim_start_matches('\\') == p)
                    .map(|e| (*rn, e))
            })
            .collect();
        let mut entries = self.index_entries(Some(&refs));
        let parent_ref = records.get(path).copied().unwrap_or(5) | (1u64 << 48);
        for entry in &mut entries {
            entry[16..24].copy_from_slice(&parent_ref.to_le_bytes());
        }
        // Reserve space for FILE/USA, STANDARD_INFORMATION, FILE_NAME, and END.
        if entries.iter().map(Vec::len).sum::<usize>() + 16 <= 2800 {
            return Ok(());
        }
        let cluster_size = self.sectors_per_cluster as usize * 512;
        let vcn_stride = if cluster_size <= 4096 {
            4096 / cluster_size
        } else {
            8
        };
        let mut allocation = Vec::new();
        let mut nodes = Vec::new();
        let mut vcn = 0u64;
        let mut leaf = Vec::new();
        let mut leaf_first = None;
        for entry in entries {
            if leaf.len() + entry.len() + 16 > 4096 - 64 && !leaf.is_empty() {
                allocation.extend(Self::index_node(&leaf, vcn, None));
                nodes.push(IndexNode {
                    vcn,
                    first_key: leaf_first.take().unwrap(),
                });
                leaf.clear();
                vcn += vcn_stride as u64;
            }
            leaf_first.get_or_insert_with(|| entry.clone());
            leaf.extend(entry);
        }
        allocation.extend(Self::index_node(&leaf, vcn, None));
        nodes.push(IndexNode {
            vcn,
            first_key: leaf_first.expect("a spilled directory has index entries"),
        });
        vcn += vcn_stride as u64;

        while Self::index_root(&Self::index_children(&nodes), true).len() > 2800 {
            let mut next_nodes = Vec::new();
            let mut start = 0;
            while start < nodes.len() {
                let mut end = start + 2;
                while end < nodes.len()
                    && 32 + Self::index_children(&nodes[start..=end]).len() <= 4096 - 64
                {
                    end += 1;
                }
                if nodes.len() - end == 1 && end > start + 2 {
                    end -= 1;
                }
                let group = &nodes[start..end.min(nodes.len())];
                assert!(
                    group.len() >= 2,
                    "directory index fanout is too large: {path}"
                );
                let node_entries = Self::index_separators(group);
                allocation.extend(Self::index_node(
                    &node_entries,
                    vcn,
                    group.last().map(|node| node.vcn),
                ));
                next_nodes.push(IndexNode {
                    vcn,
                    first_key: group[0].first_key.clone(),
                });
                vcn += vcn_stride as u64;
                start = end.min(nodes.len());
            }
            nodes = next_nodes;
        }
        let root = Self::index_root(&Self::index_children(&nodes), true);
        let clusters = self.allocate_data_clusters(allocation.len())?;
        self.directory_indexes.insert(
            path.to_owned(),
            DirectoryIndex {
                root,
                allocation,
                clusters,
            },
        );
        Ok(())
    }

    fn index_entry_with_child(mut entry: Vec<u8>, vcn: u64) -> Vec<u8> {
        let length = (entry.len() + 8) as u16;
        entry[8..10].copy_from_slice(&length.to_le_bytes());
        entry[12..14].copy_from_slice(&2u16.to_le_bytes());
        entry.extend_from_slice(&vcn.to_le_bytes());
        entry
    }

    fn index_children(children: &[IndexNode]) -> Vec<u8> {
        let mut entries = Self::index_separators(children);
        entries.extend(Self::index_end(children.last().map(|node| node.vcn)));
        entries
    }

    fn index_separators(children: &[IndexNode]) -> Vec<u8> {
        let mut entries = Vec::new();
        for pair in children.windows(2) {
            entries.extend(Self::index_entry_with_child(
                pair[1].first_key.clone(),
                pair[0].vcn,
            ));
        }
        entries
    }

    fn index_node(entries: &[u8], vcn: u64, child: Option<u64>) -> Vec<u8> {
        let mut node = vec![0; 4096];
        node[..4].copy_from_slice(b"INDX");
        node[4..6].copy_from_slice(&40u16.to_le_bytes());
        node[6..8].copy_from_slice(&9u16.to_le_bytes());
        node[16..24].copy_from_slice(&vcn.to_le_bytes());
        node[24..28].copy_from_slice(&40u32.to_le_bytes()); // relative to INDEX_HEADER
        let end = Self::index_end(child);
        node[28..32].copy_from_slice(&((40 + entries.len() + end.len()) as u32).to_le_bytes());
        node[32..36].copy_from_slice(&4072u32.to_le_bytes());
        node[36] = u8::from(child.is_some());
        node[64..64 + entries.len()].copy_from_slice(entries);
        node[64 + entries.len()..64 + entries.len() + end.len()].copy_from_slice(&end);
        node[40..42].copy_from_slice(&1u16.to_le_bytes());
        for sector in 0..8 {
            let end = (sector + 1) * 512 - 2;
            let tail = [node[end], node[end + 1]];
            node[42 + sector * 2..44 + sector * 2].copy_from_slice(&tail);
            node[end..end + 2].copy_from_slice(&1u16.to_le_bytes());
        }
        node
    }

    fn index_allocation_attr(&self, index: &DirectoryIndex) -> Vec<u8> {
        let dummy = NtfsEntry::new_file("$I30", vec![0; index.allocation.len()]);
        let mut attr = self.build_non_resident_data_attr(&dummy, index.clusters);
        // Insert the UTF-16 attribute name before the mapping pairs.
        attr.splice(64..64, "$I30".encode_utf16().flat_map(u16::to_le_bytes));
        attr[0..4].copy_from_slice(&0xA0u32.to_le_bytes());
        attr[9] = 4;
        attr[10..12].copy_from_slice(&64u16.to_le_bytes());
        attr[32..34].copy_from_slice(&72u16.to_le_bytes());
        fill_attr_length(&mut attr);
        attr
    }

    fn sds_extent(record: &[u8], mut offset: usize, cluster_size: u64) -> Option<(u64, u64)> {
        while let Some(header) = record.get(offset..offset + 24) {
            let kind = u32::from_le_bytes(header[..4].try_into().ok()?);
            let length = u32::from_le_bytes(header[4..8].try_into().ok()?) as usize;
            if length < 24 || !length.is_multiple_of(8) {
                return None;
            }
            let attribute = record.get(offset..offset + length)?;
            if kind == ATTR_TYPE_DATA
                && header[8..12] == [1, 4, 64, 0]
                && attribute.get(64..72)? == b"$\0S\0D\0S\0"
            {
                let clusters = (SDS_CAPACITY as u64).div_ceil(cluster_size);
                if u64::from_le_bytes(attribute[40..48].try_into().ok()?) != clusters * cluster_size
                    || attribute[32..34] != 72u16.to_le_bytes()
                {
                    return None;
                }
                let pairs = attribute.get(72..)?;
                let run = *pairs.first()?;
                let count_len = usize::from(run & 0xf);
                let start_len = usize::from(run >> 4);
                if !(1..=8).contains(&count_len) || !(1..=8).contains(&start_len) {
                    return None;
                }
                let count = pairs.get(1..1 + count_len)?;
                let offset = pairs.get(1 + count_len..1 + count_len + start_len)?;
                let mut address = [0; 8];
                address[..start_len].copy_from_slice(offset);
                let start = u64::from_le_bytes(address);
                if start == 0
                    || start > i64::MAX as u64
                    || start_len != signed_bytes_needed_u64(start)
                    || ![
                        bytes_needed_u64(clusters),
                        signed_bytes_needed_u64(clusters),
                    ]
                    .contains(&count_len)
                    || count != &clusters.to_le_bytes()[..count_len]
                    || pairs.get(1 + count_len + start_len) != Some(&0)
                {
                    return None;
                }
                return Some((start, clusters));
            }
            offset += length;
        }
        None
    }

    fn security_index(name: &[u8; 8], header: &[u8], by_hash: bool) -> Vec<u8> {
        let key_length = if by_hash { 8 } else { 4 };
        let entry_length = if by_hash { 48 } else { 40 };
        let mut value = vec![0; 32 + entry_length + 16];
        let collation: u32 = if by_hash { 0x12 } else { 0x10 };
        value[4..8].copy_from_slice(&collation.to_le_bytes());
        value[8..12].copy_from_slice(&4096u32.to_le_bytes());
        value[12] = 1;
        value[16..20].copy_from_slice(&16u32.to_le_bytes());
        let index_size = (value.len() - 16) as u32;
        value[20..24].copy_from_slice(&index_size.to_le_bytes());
        value[24..28].copy_from_slice(&index_size.to_le_bytes());
        let entry = &mut value[32..32 + entry_length];
        let data_offset = 16 + key_length;
        entry[..2].copy_from_slice(&(data_offset as u16).to_le_bytes());
        entry[2..4].copy_from_slice(&20u16.to_le_bytes());
        entry[8..10].copy_from_slice(&(entry_length as u16).to_le_bytes());
        entry[10..12].copy_from_slice(&(key_length as u16).to_le_bytes());
        entry[16..data_offset].copy_from_slice(&header[8 - key_length..8]);
        entry[data_offset..data_offset + 20].copy_from_slice(header);
        if by_hash {
            entry[44..48].copy_from_slice(&0x0049_0049u32.to_le_bytes());
        }
        let end = 32 + entry_length;
        value[end + 8..end + 10].copy_from_slice(&16u16.to_le_bytes());
        value[end + 12..end + 14].copy_from_slice(&2u16.to_le_bytes());
        let mut attr = build_attr_header(ATTR_TYPE_INDEX_ROOT, value.len() as u32);
        attr[9] = 4;
        attr[10..12].copy_from_slice(&24u16.to_le_bytes());
        attr[20..22].copy_from_slice(&32u16.to_le_bytes());
        attr.extend_from_slice(name);
        attr.extend_from_slice(&value);
        fill_attr_length(&mut attr);
        attr
    }

    fn build_secure_record(&self, stream: (u64, u64), entry: &[u8]) -> Vec<u8> {
        let mut attributes = self
            .build_non_resident_data_attr_sized((SDS_MIRROR_OFFSET + entry.len()) as u64, stream);
        attributes.splice(64..64, *b"$\0S\0D\0S\0");
        attributes[9] = 4;
        attributes[10..12].copy_from_slice(&64u16.to_le_bytes());
        attributes[32..34].copy_from_slice(&72u16.to_le_bytes());
        fill_attr_length(&mut attributes);
        attributes.extend(Self::security_index(b"$\0S\0D\0H\0", &entry[..20], true));
        attributes.extend(Self::security_index(b"$\0S\0I\0I\0", &entry[..20], false));
        self.build_mft_record_with_data(
            &NtfsEntry::new_file("$Secure", Vec::new()),
            SECURE_RECORD as u64,
            Some(5),
            None,
            Some(&attributes),
        )
    }

    /// Finalize the NTFS image, recording `partition_offset_bytes` in
    /// the boot sector's `hidden_sectors` field. This is what makes
    /// the image recognisable as a partition (rather than a whole-disk
    /// NTFS install) when it is embedded inside a larger disk image
    /// such as partition 2 of a dual-partition GPT layout.
    pub fn finalize_with_offset(&mut self, partition_offset_bytes: usize) -> Result<Vec<u8>> {
        self.hidden_sectors = u32::try_from(partition_offset_bytes / 512)
            .ok()
            .filter(|_| partition_offset_bytes.is_multiple_of(512))
            .ok_or_else(|| {
                BuildError::NtfsError("Partition offset does not fit the NTFS boot sector".into())
            })?;
        self.finalize()
    }

    /// Finalize using the existing partition offset, which is zero for a new standalone volume.
    ///
    /// Key design decisions:
    /// - MFT record 0 ($MFT) is a self-referencing entry for the MFT volume itself.
    ///   It is NOT one of the user's filesystem entries. We create it as a synthetic
    ///   entry and put it at index 0 so the kernel sees a valid FILE record.
    /// - User entries (from `self.entries`) are written starting at MFT index 1.
    ///   This is correct because index 0 is reserved for the MFT itself.
    /// - The MFT cluster starts at cluster 4. Each cluster holds
    ///   `cluster_size / mft_record_size` records. We extend the image buffer
    ///   as needed to hold all records.
    /// - Files larger than `MAX_RESIDENT_DATA_SIZE` bytes use a non-resident DATA
    ///   attribute. All other data is stored resident inside the MFT record.
    pub fn finalize(&mut self) -> Result<Vec<u8>> {
        if self.unsupported_original_security
            || (self.original_sds_extent.is_none() && !self.original_security_ids.is_empty())
        {
            return Err(BuildError::NtfsError(
                "Cannot preserve the input volume's security layout".into(),
            ));
        }
        if self.original_bytes.is_some() && self.original_volume_record.is_none() {
            return Err(BuildError::NtfsError(
                "Cannot preserve missing, damaged or mismatched $Volume records".into(),
            ));
        }
        if let Some(entry) = self.entries.iter().find(|entry| {
            [BITMAP_NAME, MFT_MIRROR_NAME, VOLUME_NAME]
                .iter()
                .any(|name| entry.path.eq_ignore_ascii_case(name))
        }) {
            return Err(BuildError::NtfsError(format!(
                "The root name {} is reserved for NTFS metadata",
                entry.path
            )));
        }
        let cluster_size = (self.sectors_per_cluster as u32) * self.sector_size;
        let image_size = (self.size_mb as usize) * 1024 * 1024;

        // If we have original bytes (parsed image), copy the original MFT region
        // to preserve all existing records. We'll then overwrite specific records
        // with new/updated ones from self.entries.
        let mut image = match &self.original_bytes {
            Some(orig) => {
                crate::debug!(
                    "[DEBUG finalize] Preserving original MFT region from {} bytes",
                    orig.len()
                );
                let mut img = orig.clone();
                if img.len() < image_size {
                    img.resize(image_size, 0);
                }
                img
            }
            None => vec![0u8; image_size],
        };

        let mft_record_size = self.mft_record_size as usize;

        // How many MFT records fit in one cluster?
        let records_per_cluster = cluster_size as usize / mft_record_size;

        // Compute MFT cluster 0's byte offset within the image.
        // Cluster 0 = sectors [0, spc), cluster 1 = sectors [spc, 2*spc), etc.
        // MFT starts at cluster 4.
        let mft_cluster_byte_offset = (self.mft_cluster * cluster_size as u64) as usize;

        // Pre-compute how many clusters we need for all records.
        // Record 0 = $MFT (synthetic), records 1..N = user entries.
        // Reserve one slot for record 0 (the MFT itself).
        let total_user_records = self.entries.len();
        // N+1 total records: index 0 is $MFT, indices 1..N are user entries
        let total_records = total_user_records.saturating_add(1);
        let needed_clusters = total_records.div_ceil(records_per_cluster);
        let needed_bytes = mft_cluster_byte_offset + needed_clusters * cluster_size as usize;

        // Extend the image buffer if the MFT needs more space than initially allocated.
        if needed_bytes > image.len() {
            image.resize(needed_bytes, 0);
        }

        // For parsed images (original_bytes is Some), we need to find where to
        // insert new records. The original image has existing records at indices
        // that we should NOT overwrite. We'll find the first available record slot.
        let first_new_slot = self
            .original_record_numbers
            .values()
            .copied()
            .max()
            .map_or(FIRST_USER_RECORD, |last| {
                (last as usize + 1).max(FIRST_USER_RECORD)
            });

        // --- Build synthetic $MFT entry for record 0 ---
        // This entry has the path "$MFT" so the kernel's verify_record sees
        // a valid "FILE" signature and can identify the record.
        let mft_entry = NtfsEntry::new_file("$MFT", Vec::new());

        // Build a map: entry index in self.entries -> MFT record number
        // self.entries[i] -> MFT record (i + first_new_slot)
        // This allows us to set parent MFT references in FILE_NAME attributes.

        // --- Build child map for INDEX_ROOT population ---
        // Map: parent_path -> list of (record_num, entry) for children
        // Paths in self.entries are backslash-separated NTFS-style
        // relative to the volume root, e.g. "Windows\System32\winload.efi".
        // We collect owned (path, is_dir, record_num, data_len) tuples
        // up front so the immutable borrow on `self.entries` ends as
        // soon as the loop finishes — leaving us free to mutate
        // `self.data_cluster_assignments` later without borrow-
        // checker gymnastics.
        let mut child_meta: Vec<(String, bool, u64, usize)> =
            Vec::with_capacity(self.entries.len());
        let mut next_new_slot = first_new_slot;
        let mut record_assignment: std::collections::HashMap<String, u64> =
            std::collections::HashMap::new();
        for entry in &self.entries {
            let stripped = entry.path.strip_prefix('\\').unwrap_or(&entry.path);
            let record_num = self
                .original_record_numbers
                .get(&stripped.to_ascii_lowercase())
                .copied()
                .unwrap_or_else(|| {
                    let assigned = next_new_slot;
                    next_new_slot += 1;
                    assigned as u64
                });
            record_assignment.insert(stripped.to_string(), record_num);
            child_meta.push((
                entry.path.clone(),
                entry.is_dir,
                record_num,
                entry.data.len(),
            ));
        }

        // child_meta is owned, so we can now mutate self freely.
        // Group children by parent path for INDEX_ROOT lookups.
        //
        // Important: an NTFS $INDEX_ROOT must list EVERY child of
        // the directory — both subdirectories AND regular files.
        // The boot manager walks the parent's index to resolve
        // `Windows\System32\winload.efi`, so `winload.efi` itself
        // has to be present as an index entry in `System32`'s
        // INDEX_ROOT (record 15). The earlier version of this
        // loop filtered `if !is_dir { continue; }`, which silently
        // dropped every file from the index and left the boot
        // manager unable to find `winload.efi`. Include both.
        let mut child_map: std::collections::HashMap<String, Vec<(u64, String)>> =
            std::collections::HashMap::new();
        for (path, _is_dir, record_num, _data_len) in &child_meta {
            // Strip leading backslash if present (from from_bytes parsing).
            let stripped = path.strip_prefix('\\').unwrap_or(path);
            let parent_path = match stripped.rfind('\\') {
                Some(idx) => stripped[..idx].to_string(),
                None => String::new(),
            };
            child_map
                .entry(parent_path)
                .or_default()
                .push((*record_num, stripped.to_string()));
        }

        let highest_record = record_assignment
            .values()
            .copied()
            .max()
            .unwrap_or(5)
            .max(5);
        // Reserve space for new files as well as the installed resources. The
        // runtime reads this capacity from $MFT::$DATA, rather than guessing a
        // fixed record limit or scanning into ordinary file content.
        let mft_records = (highest_record + 1 + 1024).next_multiple_of(1024);
        let clusters_for_records = |records: u64| {
            (records * self.mft_record_size as u64).div_ceil(u64::from(cluster_size))
        };
        let mut mft_clusters = clusters_for_records(mft_records);
        if let Some((start, _)) = self.original_sds_extent {
            let available = start.saturating_sub(self.mft_cluster);
            if clusters_for_records(highest_record + 1) > available {
                return Err(BuildError::NtfsError(
                    "MFT records overlap the existing $SDS allocation".into(),
                ));
            }
            mft_clusters = mft_clusters.min(available);
        }
        let mft_end = self.mft_cluster + mft_clusters;
        let total_clusters = self.total_sectors / self.sectors_per_cluster as u64;
        if mft_end >= total_clusters {
            return Err(BuildError::NtfsError(
                "MFT reserve exceeds volume capacity".into(),
            ));
        }
        image[mft_cluster_byte_offset..(mft_end * u64::from(cluster_size)) as usize].fill(0);
        self.data_cluster_assignments
            .insert("$MFT".into(), (self.mft_cluster, mft_clusters));
        self.data_cluster_cursor = self.data_cluster_cursor.max(mft_end);
        let secure_offset = mft_cluster_byte_offset + SECURE_RECORD * mft_record_size;
        if let Some((start, count)) = self.original_sds_extent {
            let original_clusters = self
                .original_bytes
                .as_ref()
                .map_or(0, |bytes| bytes.len() as u64 / u64::from(cluster_size));
            let Some(end) = start.checked_add(count).filter(|end| {
                start >= mft_end && *end < total_clusters && *end <= original_clusters
            }) else {
                return Err(BuildError::NtfsError(
                    "Cannot preserve the existing $SDS allocation".into(),
                ));
            };
            let record = self
                .original_secure_record
                .as_ref()
                .ok_or_else(|| BuildError::NtfsError("Missing original $Secure record".into()))?;
            image[secure_offset..secure_offset + mft_record_size].copy_from_slice(record);
            self.data_cluster_cursor = self.data_cluster_cursor.max(end);
        } else {
            let store_clusters = (SDS_CAPACITY as u64).div_ceil(u64::from(cluster_size));
            if self.data_cluster_cursor + store_clusters >= total_clusters {
                return Err(BuildError::NtfsError("Not enough space for $Secure".into()));
            }
            let stream = self.allocate_data_clusters(SDS_CAPACITY)?;
            let mut descriptor = vec![0; 20];
            descriptor[0] = 1;
            descriptor[2..4].copy_from_slice(&0x8004u16.to_le_bytes());
            for (field, component) in [
                (4, ADMINISTRATORS.as_slice()),
                (8, ADMINISTRATORS.as_slice()),
                (16, &default_dacl()),
            ] {
                let offset = descriptor.len() as u32;
                descriptor[field..field + 4].copy_from_slice(&offset.to_le_bytes());
                descriptor.extend_from_slice(component);
            }
            let mut entry = vec![0; 20];
            entry[..4].copy_from_slice(&sds_hash(&descriptor).to_le_bytes());
            entry[4..8].copy_from_slice(&DEFAULT_SECURITY_ID.to_le_bytes());
            entry[16..20].copy_from_slice(&((20 + descriptor.len()) as u32).to_le_bytes());
            entry.extend_from_slice(&descriptor);
            let secure_record = self.build_secure_record(stream, &entry);
            image[secure_offset..secure_offset + mft_record_size].copy_from_slice(&secure_record);
            let primary = stream.0 as usize * cluster_size as usize;
            for offset in [primary, primary + SDS_MIRROR_OFFSET] {
                image[offset..offset + entry.len()].copy_from_slice(&entry);
            }
        }
        self.directory_indexes.clear();
        for (path, children) in &child_map {
            let key = if path.is_empty() {
                "C:\\"
            } else {
                path.as_str()
            };
            self.prepare_directory_index(key, children, &record_assignment)?;
        }

        // --- Pre-allocate cluster ranges for non-resident files ---
        // For each non-resident file, allocate a contiguous cluster
        // range so the MFT record can carry a run list pointing at
        // it. We do this here (in &mut self) so the MFT record
        // builder can take &self later.
        let non_resident: Vec<(String, usize)> = child_meta
            .iter()
            .filter(|(path, is_dir, _, data_len)| {
                !*is_dir && self.uses_nonresident_data(path, *data_len)
            })
            .map(|(path, _, _, data_len)| (path.clone(), *data_len))
            .collect();
        for (path, len) in non_resident {
            let assignment = self.allocate_data_clusters(len)?;
            self.data_cluster_assignments.insert(path, assignment);
        }

        // Runtime file growth allocates clusters through metadata record 6.
        // Include the bitmap's own allocation before marking used clusters.
        let mirror_bytes = (4 * mft_record_size).max(cluster_size as usize);
        let mirror_extent = self.allocate_data_clusters(mirror_bytes)?;
        let (mirror_cluster, _) = mirror_extent;
        let bitmap_bytes = (total_clusters * u64::from(cluster_size) / mft_record_size as u64)
            .div_ceil(8)
            .next_multiple_of(8) as usize;
        let record_bitmap_clusters = self.allocate_data_clusters(bitmap_bytes)?;
        let boot_bytes = self.build_boot_sector(mirror_cluster).as_bytes();
        image[..boot_bytes.len()].copy_from_slice(&boot_bytes);
        let backup = (self.total_sectors as usize - 1) * 512;
        image[backup..backup + boot_bytes.len()].copy_from_slice(&boot_bytes);
        let bitmap_len = (total_clusters.div_ceil(8) as usize).next_multiple_of(8);
        let bitmap_clusters = self.allocate_data_clusters(bitmap_len)?;
        self.data_cluster_assignments
            .insert(BITMAP_NAME.into(), bitmap_clusters);
        let mut bitmap = vec![0u8; bitmap_len];
        for cluster in 0..self.data_cluster_cursor {
            bitmap[cluster as usize / 8] |= 1 << (cluster % 8);
        }
        // NTFS keeps a backup boot sector at the end of the volume. Padding
        // bits outside the volume must never appear as available storage.
        for cluster in total_clusters.saturating_sub(1)..bitmap_len as u64 * 8 {
            bitmap[cluster as usize / 8] |= 1 << (cluster % 8);
        }
        let bitmap_entry = NtfsEntry::new_file(BITMAP_NAME, bitmap);
        let bitmap_record =
            self.build_mft_record(&bitmap_entry, BITMAP_RECORD as u64, Some(5), None);
        let bitmap_record_offset = mft_cluster_byte_offset + BITMAP_RECORD * mft_record_size;
        image[bitmap_record_offset..bitmap_record_offset + mft_record_size]
            .copy_from_slice(&bitmap_record);
        let bitmap_offset = bitmap_clusters.0 as usize * cluster_size as usize;
        image[bitmap_offset..bitmap_offset + bitmap_entry.data.len()]
            .copy_from_slice(&bitmap_entry.data);

        // --- Build root directory entry (MFT record 5) ---
        // The root directory has no parent, so parent_ref = 0
        // Its children are all entries where parent_path is "" or "C:".
        // We don't keep the value around — the canonical root record
        // is built later from the entry-record map populated above.
        let _root_entry = NtfsEntry::new_dir("C:\\");

        // --- Write all MFT records ---
        // Record 0: $MFT self-reference
        let mft_bytes = mft_clusters * u64::from(cluster_size);
        let mut record_bitmap = vec![0; bitmap_bytes];
        for number in [
            0,
            MFT_MIRROR_RECORD as u64,
            5,
            BITMAP_RECORD as u64,
            SECURE_RECORD as u64,
        ]
        .into_iter()
        .chain(record_assignment.values().copied())
        {
            record_bitmap[number as usize / 8] |= 1 << (number % 8);
        }
        let volume_offset = mft_cluster_byte_offset + VOLUME_RECORD * mft_record_size;
        let volume_slot = &mut image[volume_offset..volume_offset + mft_record_size];
        if let Some(record) = &self.original_volume_record {
            volume_slot.copy_from_slice(record);
        } else {
            let value = &nt61_boot_types::ntfs::CLEAN_VOLUME_INFORMATION;
            let mut information =
                build_attr_header(ATTR_TYPE_VOLUME_INFORMATION, value.len() as u32);
            information.extend_from_slice(value);
            fill_attr_length(&mut information);
            let record = self.build_mft_record_with_data(
                &NtfsEntry::new_file(VOLUME_NAME, Vec::new()),
                VOLUME_RECORD as u64,
                Some(5),
                None,
                Some(&information),
            );
            volume_slot.copy_from_slice(&record);
        }
        record_bitmap[VOLUME_RECORD / 8] |= 1 << (VOLUME_RECORD % 8);
        let mut mft_attributes =
            self.build_non_resident_data_attr_sized(mft_bytes, (self.mft_cluster, mft_clusters));
        let mut bitmap_attribute =
            self.build_non_resident_data_attr_sized(bitmap_bytes as u64, record_bitmap_clusters);
        bitmap_attribute[..4].copy_from_slice(&0xb0u32.to_le_bytes());
        mft_attributes.extend(bitmap_attribute);
        let record_bitmap_offset = record_bitmap_clusters.0 as usize * cluster_size as usize;
        image[record_bitmap_offset..record_bitmap_offset + bitmap_bytes]
            .copy_from_slice(&record_bitmap);
        let record_0 =
            self.build_mft_record_with_data(&mft_entry, 0, None, None, Some(&mft_attributes));
        image[mft_cluster_byte_offset..mft_cluster_byte_offset + mft_record_size]
            .copy_from_slice(&record_0);
        let mirror_record = self.build_mft_record_with_data(
            &NtfsEntry::new_file(MFT_MIRROR_NAME, Vec::new()),
            MFT_MIRROR_RECORD as u64,
            Some(5),
            None,
            Some(&self.build_non_resident_data_attr_sized(mirror_bytes as u64, mirror_extent)),
        );
        let mirror_record_offset = mft_cluster_byte_offset + MFT_MIRROR_RECORD * mft_record_size;
        image[mirror_record_offset..mirror_record_offset + mft_record_size]
            .copy_from_slice(&mirror_record);

        // Build a map: entry path -> record number for children lookup
        let mut entry_record_map: std::collections::HashMap<String, u64> =
            std::collections::HashMap::new();

        // Records first_new_slot..N: user entries (sequential from first_new_slot)
        // For parsed images, first_new_slot > 1, so we append to the end.
        // For new images, first_new_slot = 1, so we write starting at record 1.
        for (i, entry) in self.entries.iter().enumerate() {
            let stripped_path = entry.path.strip_prefix('\\').unwrap_or(&entry.path);
            let record_num = record_assignment
                .get(stripped_path)
                .copied()
                .unwrap_or((first_new_slot + i) as u64);
            // Strip leading backslash if present (from from_bytes parsing).
            let entry_path = entry.path.strip_prefix('\\').unwrap_or(&entry.path);
            entry_record_map.insert(String::from(entry_path), record_num);
            // Use stripped path for parent_ref lookup.
            let parent_ref =
                self.compute_parent_ref_with_map(&entry_record_map, entry_path, record_num);
            // Get children for this directory (for INDEX_ROOT).
            // child_map is keyed by stripped paths (no leading backslash).
            let own_path_stripped = entry.path.strip_prefix('\\').unwrap_or(&entry.path);
            let children_owned = child_map.get(own_path_stripped).cloned();
            let children_slice: Option<Vec<(u64, &NtfsEntry)>> = children_owned.as_ref().map(|v| {
                v.iter()
                    .filter_map(|(rn, p)| {
                        self.entries
                            .iter()
                            .find(|e| e.path.strip_prefix('\\').unwrap_or(&e.path) == *p)
                            .map(|e| (*rn, e))
                    })
                    .collect()
            });
            let children = children_slice.as_deref();
            let record = self.build_mft_record(entry, record_num, parent_ref, children);

            let record_offset = mft_cluster_byte_offset + record_num as usize * mft_record_size;
            if record_offset + mft_record_size <= image.len() {
                image[record_offset..record_offset + mft_record_size].copy_from_slice(&record);
            }
        }

        // Parsed images also need a rebuilt root index: preserving record 5
        // leaves appended MFT records unreachable to the mounted filesystem.
        {
            // --- Build root directory entry (MFT record 5) ---
            let root_entry = NtfsEntry::new_dir("C:\\");
            // Build owned (record_num, path) pairs for direct children
            // of the root by walking `child_meta` so we can sort and
            // slice without borrowing self.entries.
            // Paths from from_bytes have a leading backslash for root entries
            // (e.g., "\.ssh", "\Program Files"). We strip it to get the bare path.
            let mut root_children_owned: Vec<(u64, String)> = Vec::new();
            for (path, _is_dir, record_num, _data_len) in &child_meta {
                // Strip leading backslash if present (from from_bytes parsing).
                let stripped = path.strip_prefix('\\').unwrap_or(path);
                let first_slash = stripped.find('\\');
                let parent_of_entry = match first_slash {
                    Some(idx) => &stripped[..idx],
                    None => "",
                };
                if parent_of_entry.is_empty() {
                    root_children_owned.push((*record_num, stripped.to_string()));
                }
            }
            // Order root children so critical boot directories are first.
            // The MFT record is only 1024 bytes and the in-tree INDEX_ROOT
            // is capped at MAX_CHILDREN_PER_DIR entries; sort so Windows /
            // Program Files / ProgramData always survive the cap.
            root_children_owned.sort_by_key(|(rn, path)| {
                let leaf = path.rsplit('\\').next().unwrap_or(path.as_str());
                let priority = match leaf.to_ascii_lowercase().as_str() {
                    "windows" => 0,
                    "program files" => 1,
                    "programdata" => 2,
                    "program files (x86)" => 3,
                    "system" => 4,
                    _ => 5,
                };
                (priority, *rn)
            });
            // Materialise to (u64, &NtfsEntry) for the MFT record builder.
            let mut root_children: Vec<(u64, &NtfsEntry)> = Vec::new();
            for (rn, path) in &root_children_owned {
                if let Some(e) = self
                    .entries
                    .iter()
                    .find(|e| e.path.strip_prefix('\\').unwrap_or(&e.path) == *path)
                {
                    root_children.push((*rn, e));
                }
            }
            let root_record = self.build_mft_record(
                &root_entry,
                5,
                Some(0u64),
                if root_children.is_empty() {
                    None
                } else {
                    Some(&root_children)
                },
            );
            // Order root children so critical boot directories are first.
            // The MFT record is only 1024 bytes and the in-tree INDEX_ROOT
            // is capped at MAX_CHILDREN_PER_DIR entries (set inside
            // `build_index_root_attr`); if we leave root_children in
            // source order, `Program Files (x86)` or `Users` can push
            // `Windows` past the cutoff and winload.efi becomes
            // unreachable. Sort so Windows / Program Files / ProgramData
            // always survive the cap.
            root_children.sort_by_key(|(rn, e)| {
                let leaf = e.path.rsplit('\\').next().unwrap_or(&e.path);
                let priority = match leaf.to_ascii_lowercase().as_str() {
                    "windows" => 0,
                    "program files" => 1,
                    "programdata" => 2,
                    "program files (x86)" => 3,
                    "system" => 4,
                    _ => 5,
                };
                (priority, *rn)
            });
            let root_record_offset = mft_cluster_byte_offset + 5 * mft_record_size;
            // Ensure we have enough space
            if root_record_offset + mft_record_size > image.len() {
                image.resize(root_record_offset + mft_record_size + 4096, 0);
            }
            image[root_record_offset..root_record_offset + mft_record_size]
                .copy_from_slice(&root_record);
        }

        for index in self.directory_indexes.values() {
            let offset = index.clusters.0 as usize * cluster_size as usize;
            image[offset..offset + index.allocation.len()].copy_from_slice(&index.allocation);
        }

        // --- Write non-resident file data into its cluster window ---
        // For each entry whose file body didn't fit in the resident
        // MFT record, copy `entry.data` into the contiguous cluster
        // range we allocated in `build_mft_record`. The run list in
        // the on-disk MFT record points at exactly this range, so
        // the boot manager's NTFS reader will fetch the bytes from
        // here when the kernel asks for the file.
        for (path, (start_lcn, cluster_count)) in &self.data_cluster_assignments {
            let entry = match self.entries.iter().find(|e| &e.path == path) {
                Some(e) => e,
                None => continue,
            };
            let byte_offset = (*start_lcn as usize) * cluster_size as usize;
            let byte_count = (*cluster_count as usize) * cluster_size as usize;
            if byte_offset + byte_count > image.len() {
                image.resize(byte_offset + byte_count, 0);
            }
            // Write only `entry.data.len()` real bytes; the rest of
            // the cluster allocation stays zero (real_size tells the
            // reader where the file ends).
            image[byte_offset..byte_offset + entry.data.len()].copy_from_slice(&entry.data);
        }

        let mirror_offset = mirror_cluster as usize * cluster_size as usize;
        image.copy_within(
            mft_cluster_byte_offset..mft_cluster_byte_offset + mirror_bytes,
            mirror_offset,
        );
        Ok(image)
    }

    /// Compute parent MFT reference using a pre-built map of entry path -> record number.
    fn compute_parent_ref_with_map(
        &self,
        entry_map: &std::collections::HashMap<String, u64>,
        path: &str,
        _record_num: u64,
    ) -> Option<u64> {
        // Strip leading backslash if present (from from_bytes parsing).
        let stripped = path.strip_prefix('\\').unwrap_or(path);
        let last_bs = stripped.rfind('\\');
        let parent_path = last_bs.map(|p| &stripped[..p]).unwrap_or("");
        if parent_path.is_empty() {
            // Root directory = MFT record 5.
            return Some(5u64);
        }

        // Look up parent in the map
        if let Some(&parent_record) = entry_map.get(parent_path) {
            return Some(parent_record);
        }

        // Parent not found — treat as root
        Some(5u64)
    }

    const MAX_RESIDENT_DATA_SIZE: usize = 700;

    fn mft_attributes_offset(&self) -> usize {
        (48 + (self.mft_record_size as usize / 512 + 1) * 2).next_multiple_of(8)
    }

    fn uses_nonresident_data(&self, path: &str, data_len: usize) -> bool {
        let leaf = path.rsplit('\\').next().unwrap_or(path);
        let name_size = RESIDENT_ATTRIBUTE_HEADER_SIZE
            + FILE_NAME_MINIMUM_LENGTH
            + 2 * leaf.encode_utf16().count();
        let metadata = self.mft_attributes_offset()
            + 2 * RESIDENT_ATTRIBUTE_HEADER_SIZE
            + STANDARD_INFORMATION_VALUE_LENGTH
            + name_size.next_multiple_of(8)
            + 8;
        let capacity = (self.mft_record_size as usize).saturating_sub(metadata);
        data_len > capacity.min(Self::MAX_RESIDENT_DATA_SIZE)
    }

    /// Build a complete MFT record for `entry` at `record_num`.
    ///
    /// `parent_ref` is the MFT reference of the parent directory (for the
    /// FILE_NAME attribute). Pass None for the $MFT self-reference record.
    /// `children` is a list of (record_num, entry) for children (for INDEX_ROOT).
    fn build_mft_record(
        &self,
        entry: &NtfsEntry,
        record_num: u64,
        parent_ref: Option<u64>,
        children: Option<&[(u64, &NtfsEntry)]>,
    ) -> Vec<u8> {
        self.build_mft_record_with_data(entry, record_num, parent_ref, children, None)
    }

    fn build_mft_record_with_data(
        &self,
        entry: &NtfsEntry,
        record_num: u64,
        parent_ref: Option<u64>,
        children: Option<&[(u64, &NtfsEntry)]>,
        stream_attributes: Option<&[u8]>,
    ) -> Vec<u8> {
        let mft_record_size = self.mft_record_size as usize;
        let sectors_per_record = mft_record_size / 512;
        let fixup_offset = 48usize;
        let fixup_size = sectors_per_record + 1;
        let attributes_offset = self.mft_attributes_offset();

        // Build the 48-byte MFT record header as a fixed-size array first.
        // This avoids any issues with Vec::extend_from_slice.
        let record_flags: u16 = if entry.is_dir { 0x0003 } else { 0x0001 };
        let mut header = [0u8; 48];
        header[0..4].copy_from_slice(b"FILE"); // 0x00: signature
        header[4..6].copy_from_slice(&(fixup_offset as u16).to_le_bytes());
        header[6..8].copy_from_slice(&(fixup_size as u16).to_le_bytes());
        // header[8..16] = LSN = 0 (already 0)
        header[16..18].copy_from_slice(&1u16.to_le_bytes()); // 0x10: sequence_number
        header[18..20].copy_from_slice(&1u16.to_le_bytes()); // 0x12: link_count
        header[20..22].copy_from_slice(&(attributes_offset as u16).to_le_bytes());
        header[22..24].copy_from_slice(&record_flags.to_le_bytes()); // 0x16: flags
                                                                     // header[24..28] = used_size (placeholder, filled later)
        let used_size_offset = 24;
        header[28..32].copy_from_slice(&(mft_record_size as u32).to_le_bytes()); // 0x1C: allocated_size
                                                                                 // header[32..40] = base_mft_record = 0 (already 0)
                                                                                 // record_number is u32 at offset 0x2C (bytes 44..48)
        header[44..48].copy_from_slice(&(record_num as u32).to_le_bytes());

        let mut record = Vec::with_capacity(mft_record_size);
        record.extend_from_slice(&header);
        record.resize(attributes_offset, 0);

        // --- Attributes start here (offset 48) ---
        // 1. $STANDARD_INFORMATION
        let std_info = self.build_standard_info(entry.is_dir, record_num);
        record.extend_from_slice(&std_info);

        // 2. $FILE_NAME
        let file_name = self.build_file_name_attr_for_record(entry, parent_ref);
        record.extend_from_slice(&file_name);

        // 3. $INDEX_ROOT (directories only)
        if entry.is_dir {
            let index_root = self.build_index_root_attr(entry, children);
            record.extend_from_slice(&index_root);
            if let Some(index) = self.directory_indexes.get(&entry.path) {
                record.extend(self.index_allocation_attr(index));
                let count = index.allocation.len() / 4096;
                let mut bitmap = vec![0; count.div_ceil(8)];
                for i in 0..count {
                    bitmap[i / 8] |= 1 << (i % 8);
                }
                record.extend(Self::index_resident_attr(0xB0, &bitmap));
            }
        }

        // 4. $DATA — resident for small files, non-resident for large ones.
        // Small files (<= MAX_RESIDENT_DATA_SIZE) store their bytes inside
        // the MFT record. Large files need an external cluster allocation
        // and a run list in the attribute header. Without non-resident
        // support the boot manager only ever sees the first 700 bytes of
        // a PE file, which truncates winload.efi mid-header and makes
        // LoadImage fail with EFI_UNSUPPORTED.
        if let Some(attributes) = stream_attributes {
            record.extend_from_slice(attributes);
        } else if !entry.is_dir {
            if let Some(&file_clusters) = self.data_cluster_assignments.get(&entry.path) {
                let data_attr = self.build_non_resident_data_attr(entry, file_clusters);
                record.extend_from_slice(&data_attr);
            } else {
                let data_attr = self.build_data_attr(&entry.data);
                record.extend_from_slice(&data_attr);
            }
        }

        let mut attr_offset = attributes_offset;
        let mut attr_id = 0u16;
        while attr_offset < record.len() {
            let length =
                u32::from_le_bytes(record[attr_offset + 4..attr_offset + 8].try_into().unwrap());
            record[attr_offset + 14..attr_offset + 16].copy_from_slice(&attr_id.to_le_bytes());
            attr_offset += length as usize;
            attr_id += 1;
        }
        record[40..42].copy_from_slice(&attr_id.to_le_bytes());

        // 5. End marker
        record.extend_from_slice(&Self::build_end_marker());

        // --- Fill used_size ---
        let used_size = record.len() as u32;
        record[used_size_offset..used_size_offset + 4].copy_from_slice(&used_size.to_le_bytes());

        assert!(
            record.len() <= mft_record_size,
            "NTFS MFT record overflow for {}: {} > {}",
            entry.path,
            record.len(),
            mft_record_size
        );
        record.resize(mft_record_size, 0);

        // Apply NTFS Multi-Sector Transfer protection. Each 512-byte
        // sector tail is saved in the update sequence array and then
        // overwritten with the sequence number. The kernel reverses
        // this transformation before using the record.
        let update_sequence_number = 1u16;
        record[fixup_offset..fixup_offset + 2]
            .copy_from_slice(&update_sequence_number.to_le_bytes());
        for sector_index in 0..sectors_per_record {
            let sector_end = ((sector_index + 1) * 512) - 2;
            let stored_offset = fixup_offset + 2 + sector_index * 2;
            for tail_index in 0..2 {
                record[stored_offset + tail_index] = record[sector_end + tail_index];
            }
            record[sector_end..sector_end + 2]
                .copy_from_slice(&update_sequence_number.to_le_bytes());
        }

        record
    }

    /// Build a FILE_NAME attribute matching the standard NTFS layout.
    ///
    /// FILE_NAME value structure:
    ///   0x00: parent_ref (8 bytes)
    ///   0x08: creation_time (8 bytes)
    ///   0x10: modification_time (8 bytes)
    ///   0x18: mft_change_time (8 bytes)
    ///   0x20: last_access_time (8 bytes)
    ///   0x28: allocated_size (8 bytes)
    ///   0x30: file_size (8 bytes)
    ///   0x38: file_attributes (4 bytes)
    ///   0x3C: reserved (2 bytes)
    ///   0x3E: name_length (1 byte)
    ///   0x3F: namespace (1 byte)
    ///   0x40+: filename (UTF-16LE)
    fn build_file_name_attr_for_record(
        &self,
        entry: &NtfsEntry,
        parent_ref: Option<u64>,
    ) -> Vec<u8> {
        let mut data = Vec::new();
        // Extract the filename component (last backslash-separated component)
        let file_name = entry.path.rsplit('\\').next().unwrap_or(&entry.path);

        let name_utf16: Vec<u16> = file_name.encode_utf16().collect();
        let name_len = name_utf16.len() as u8;

        // Attribute header (24 bytes) per the NTFS attribute-record spec:
        //   0x00: u32 type
        //   0x04: u32 length (filled below)
        //   0x08: u8  non-resident (0 = resident)
        // Use the standard 24-byte resident attribute header so the
        // kernel's `parse_attribute` (which reads value_length at
        // attr+20 and value_offset at attr+24) finds the right
        // fields. Earlier versions wrote only 20 bytes of header and
        // landed `value_length` at attr+0x0C and `value_offset` at
        // attr+0x10, which the kernel decodes as part of the value
        // data — every read of a FILE_NAME attribute returned
        // garbage.
        // Correct FILE_NAME value layout: packed_ea_size is u16 (2 bytes) at 0x3C.
        // Total fixed fields = 0x42 bytes, then filename of name_len*2 bytes.
        // name_length at value offset 0x40, namespace at 0x41, filename at 0x42.
        let value_length = 0x42u32 + (name_len as u32) * 2;
        data.extend_from_slice(&build_attr_header(ATTR_TYPE_FILE_NAME, value_length));

        let filetime = current_windows_filetime();

        // FILE_NAME value (starts at attr_offset + 24)
        let parent_ref_val = parent_ref.unwrap_or(0u64);
        data.extend_from_slice(&parent_ref_val.to_le_bytes()); // 0x00: parent_ref (8)
        data.extend_from_slice(&filetime.to_le_bytes()); // 0x08: creation_time (8)
        data.extend_from_slice(&filetime.to_le_bytes()); // 0x10: modification_time (8)
        data.extend_from_slice(&filetime.to_le_bytes()); // 0x18: mft_change_time (8)
        data.extend_from_slice(&filetime.to_le_bytes()); // 0x20: last_access_time (8)
        let file_size = if entry.is_dir {
            0
        } else {
            entry.data.len() as u64
        };
        let allocated_size = self
            .data_cluster_assignments
            .get(&entry.path)
            .map(|(_, count)| count * self.sectors_per_cluster as u64 * self.sector_size as u64)
            .unwrap_or_else(|| file_size.next_multiple_of(8));
        data.extend_from_slice(&allocated_size.to_le_bytes()); // 0x28
        data.extend_from_slice(&file_size.to_le_bytes()); // 0x30
        let file_attrs = if entry.is_dir { 0x10u32 } else { 0x20u32 };
        data.extend_from_slice(&file_attrs.to_le_bytes()); // 0x38: file_attributes (4)
                                                           // NTFS FILE_NAME value: packed_ea_size (2) + reserved (2) + name_length (1) + namespace (1) = 6 bytes before filename.
                                                           // name_length is at value offset 0x40, namespace at 0x41, filename at 0x42.
        data.extend_from_slice(&0u16.to_le_bytes()); // 0x3C: packed_ea_size (2)
        data.extend_from_slice(&0u16.to_le_bytes()); // 0x3E: reserved (2)
        data.push(name_len); // 0x40: name_length (1)
        data.push(FILENAME_NAMESPACE_WIN32); // 0x41: namespace (1)
                                             // Filename at 0x42 (2 bytes per char)
        for c in name_utf16 {
            data.extend_from_slice(&c.to_le_bytes());
        }

        fill_attr_length(&mut data);
        data
    }

    /// Get the sector size
    pub fn sector_size(&self) -> u32 {
        self.sector_size
    }

    /// Get the sectors per cluster
    pub fn sectors_per_cluster(&self) -> u8 {
        self.sectors_per_cluster
    }

    /// Get the MFT record size
    pub fn mft_record_size(&self) -> i32 {
        self.mft_record_size
    }
}
fn read_non_resident_data(rec: &[u8], attr_off: usize, image: &[u8], cluster_size: u64) -> Vec<u8> {
    if attr_off + 0x3A > rec.len() {
        return Vec::new();
    }
    let mapping_pairs_offset =
        u16::from_le_bytes([rec[attr_off + 0x20], rec[attr_off + 0x21]]) as usize;
    let data_size =
        u64::from_le_bytes(rec[attr_off + 0x30..attr_off + 0x38].try_into().unwrap()) as usize;
    let mut result = Vec::new();
    let mut lcn: i64 = 0;
    let mut cursor = attr_off + mapping_pairs_offset;
    while result.len() < data_size && cursor < rec.len() {
        let header = rec[cursor];
        if header == 0 {
            break;
        }
        cursor += 1;
        let count_size = (header & 0x0F) as usize;
        let offset_size = (header >> 4) as usize;
        if count_size == 0 || count_size > 8 || cursor + count_size > rec.len() {
            break;
        }
        let mut count = 0u64;
        for i in 0..count_size {
            count |= u64::from(rec[cursor + i]) << (i * 8);
        }
        cursor += count_size;
        let mut offset_delta_raw = 0u64;
        if offset_size != 0 {
            if offset_size > 8 || cursor + offset_size > rec.len() {
                break;
            }
            for i in 0..offset_size {
                offset_delta_raw |= u64::from(rec[cursor + i]) << (i * 8);
            }
            if offset_size < 8 && rec[cursor + offset_size - 1] & 0x80 != 0 {
                let shift = 64 - offset_size * 8;
                offset_delta_raw = ((offset_delta_raw << shift) as i64 >> shift) as u64;
            }
            cursor += offset_size;
        }
        let offset_delta = offset_delta_raw as i64;
        let count = usize::try_from(count).unwrap_or(0);
        lcn += offset_delta;
        if lcn >= 0 {
            let first = (lcn as u64 * cluster_size) as usize;
            let remaining = (data_size - result.len()).div_ceil(cluster_size as usize);
            let take = count.min(remaining).saturating_mul(cluster_size as usize);
            if first.saturating_add(take) <= image.len() {
                result.extend_from_slice(&image[first..first + take]);
            }
        }
    }
    result.truncate(data_size);
    result
}

// =====================================================================
// Byte Serialization
// =====================================================================

impl NtfsBootSector {
    fn as_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(512);
        bytes.extend_from_slice(&self.jump);
        bytes.extend_from_slice(&self.oem_id);
        bytes.extend_from_slice(&self.bytes_per_sector.to_le_bytes());
        bytes.push(self.sectors_per_cluster);
        bytes.extend_from_slice(&self.reserved_sectors.to_le_bytes());
        bytes.extend_from_slice(&self.zeros1);
        bytes.extend_from_slice(&self.not_used1.to_le_bytes());
        bytes.push(self.media_descriptor);
        bytes.extend_from_slice(&self.not_used2.to_le_bytes());
        bytes.extend_from_slice(&self.sectors_per_track.to_le_bytes());
        bytes.extend_from_slice(&self.number_of_heads.to_le_bytes());
        bytes.extend_from_slice(&self.hidden_sectors.to_le_bytes());
        bytes.extend_from_slice(&self.not_used3); // 8 bytes reserved at 0x20..0x27
        bytes.extend_from_slice(&self.total_sectors.to_le_bytes());
        bytes.extend_from_slice(&self.mft_cluster_location.to_le_bytes());
        bytes.extend_from_slice(&self.mft_mirror_cluster_location.to_le_bytes());
        bytes.push(self.clusters_per_mft_record as u8);
        bytes.extend_from_slice(&self.reserved_mft);
        bytes.push(self.clusters_per_index_record as u8);
        bytes.extend_from_slice(&self.not_used4);
        bytes.extend_from_slice(&self.volume_serial_number.to_le_bytes());
        bytes.extend_from_slice(&self.checksum.to_le_bytes());
        bytes.extend_from_slice(&self.bootstrap_code);
        bytes.extend_from_slice(&self.end_of_sector_marker.to_le_bytes());

        // Pad to 512 bytes
        bytes.resize(512, 0);
        bytes
    }
}

/// Current UTC time in Windows FILETIME (100ns since 1601-01-01).
fn current_windows_filetime() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    const UNIX_TO_FILETIME_SECONDS: u64 = 11_644_473_600;
    const TICKS_PER_SECOND: u64 = 10_000_000;
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    UNIX_TO_FILETIME_SECONDS * TICKS_PER_SECOND
        + duration.as_secs() * TICKS_PER_SECOND
        + u64::from(duration.subsec_nanos()) / 100
}

/// Simple random number generator for volume serial
fn rand_u64() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    ((duration.as_secs() ^ duration.subsec_nanos() as u64) << 32) | duration.as_millis() as u64
}

// =====================================================================
// FsBackend implementation
// =====================================================================

impl FsBackend for NtfsImage {
    fn kind(&self) -> &'static str {
        "ntfs"
    }

    fn list_dir(&self, path: &str) -> Result<Vec<DirEntry>> {
        self.list_dir_path(path)
    }

    fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        self.read_file_path(path)
    }

    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<()> {
        self.write_file_path(path, data)
    }

    fn mkdir(&mut self, path: &str) -> Result<()> {
        self.mkdir_path(path)
    }

    fn remove(&mut self, path: &str) -> Result<()> {
        self.remove_path_ntfs(path)
    }

    fn finalize(&mut self) -> Result<Vec<u8>> {
        NtfsImage::finalize(self)
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }
}

// =====================================================================
// Tests
// =====================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_and_file_records_declare_the_complete_standard_information() {
        let mut volume = NtfsImage::new(16, 4096).unwrap();
        volume.write_file("child.exe", b"bytes").unwrap();
        let record_size = volume.mft_record_size() as usize;
        let bytes = volume.finalize().unwrap();
        let mft_base = u64::from_le_bytes(bytes[48..56].try_into().unwrap()) as usize * 4096;
        for (record_number, attributes) in [(5, 0x10u32), (FIRST_USER_RECORD, 0x20)] {
            let start = mft_base + record_number * record_size;
            let record = &bytes[start..start + record_size];
            assert_eq!(&record[..4], b"FILE");
            let attribute_start = u16::from_le_bytes(record[20..22].try_into().unwrap()) as usize;
            let attribute = &record[attribute_start..];
            assert_eq!(
                u32::from_le_bytes(attribute[..4].try_into().unwrap()),
                ATTR_TYPE_STANDARD_INFORMATION
            );
            let length = u32::from_le_bytes(attribute[16..20].try_into().unwrap()) as usize;
            let offset = u16::from_le_bytes(attribute[20..22].try_into().unwrap()) as usize;
            let value = &attribute[offset..offset + length];
            assert_eq!(value.len(), STANDARD_INFORMATION_VALUE_LENGTH);
            assert_eq!(
                u32::from_le_bytes(value[32..36].try_into().unwrap()),
                attributes
            );
            assert_eq!(
                u32::from_le_bytes(value[52..56].try_into().unwrap()),
                DEFAULT_SECURITY_ID
            );
        }
    }

    #[test]
    fn rebuild_preserves_security_stream_and_file_bindings() {
        let mut volume = NtfsImage::new(16, 4096).unwrap();
        volume.write_file("target.bin", b"target").unwrap();
        volume.write_file("sibling.bin", b"sibling").unwrap();
        let mut image = volume.finalize().unwrap();
        let parsed = NtfsImage::from_bytes(&image).unwrap();
        let (start, count) = parsed.original_sds_extent.unwrap();
        let stream_start = start as usize * 4096;
        let stream_end = stream_start + count as usize * 4096;
        let entry_len = u32::from_le_bytes(
            image[stream_start + 16..stream_start + 20]
                .try_into()
                .unwrap(),
        ) as usize;
        let entry = &image[stream_start..stream_start + entry_len];
        assert_eq!(
            entry,
            &image[stream_start + SDS_MIRROR_OFFSET..stream_start + SDS_MIRROR_OFFSET + entry_len]
        );
        assert_eq!(
            u32::from_le_bytes(entry[..4].try_into().unwrap()),
            sds_hash(&entry[20..])
        );

        let mft = parsed.mft_cluster as usize * 4096;
        let record_size = parsed.mft_record_size as usize;
        let secure = &image[mft + SECURE_RECORD * record_size..][..record_size];
        assert_eq!(u16::from_le_bytes(secure[40..42].try_into().unwrap()), 5);
        let mut offset = parsed.mft_attributes_offset();
        for instance in 0..5u16 {
            let header = &secure[offset..offset + 16];
            assert_eq!(
                u16::from_le_bytes(header[14..16].try_into().unwrap()),
                instance
            );
            let length = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
            assert!(length > 0 && length.is_multiple_of(8));
            offset += length;
        }

        image[stream_end - 1] = 0x5a;
        let mut reopened = NtfsImage::from_bytes(&image).unwrap();
        let original_ids = reopened.original_security_ids.clone();
        reopened.write_file("new.bin", b"new").unwrap();
        let rebuilt = reopened.finalize().unwrap();
        assert_eq!(
            rebuilt[stream_start..stream_end],
            image[stream_start..stream_end]
        );
        let parsed = NtfsImage::from_bytes(&rebuilt).unwrap();
        for (record, security_id) in original_ids {
            assert_eq!(
                parsed.original_security_ids.get(&record),
                Some(&security_id)
            );
        }
        assert_eq!(parsed.read_file_path("target.bin").unwrap(), b"target");
        assert_eq!(parsed.read_file_path("sibling.bin").unwrap(), b"sibling");
    }

    #[test]
    fn reopening_and_editing_preserves_partition_location() {
        let mut original = NtfsImage::new(16, 4096).unwrap();
        let image = original.finalize_with_offset(133_120 * 512).unwrap();
        let mut reopened = NtfsImage::from_bytes(&image).unwrap();
        let backend: &mut dyn FsBackend = &mut reopened;
        backend.write_file("injected.exe", b"fixture").unwrap();
        let rebuilt = backend.finalize().unwrap();
        assert_eq!(&rebuilt[..512], &image[..512]);
        let verified = NtfsImage::from_bytes(&rebuilt).unwrap();
        assert_eq!(verified.read_file_path("injected.exe").unwrap(), b"fixture");
    }

    #[test]
    fn long_names_with_small_data_spill_to_clusters_without_truncation() {
        let mut volume = NtfsImage::new(16, 4096).unwrap();
        let name = format!("{}.txt", "a".repeat(180));
        let payload = vec![0x5a; 680];
        volume.write_file(&name, &payload).unwrap();
        let disk = volume.finalize().unwrap();
        let parsed = NtfsImage::from_bytes(&disk).unwrap();
        assert_eq!(parsed.read_file_path(&name).unwrap(), payload);
    }

    #[test]
    fn edited_volume_publishes_new_root_files_to_firmware_reader() {
        struct Reader(Vec<u8>);
        impl nt61_bootfs::SectorReader for Reader {
            fn read_sectors(&self, lba: u64, count: u32) -> Option<Vec<u8>> {
                let start = usize::try_from(lba.checked_mul(512)?).ok()?;
                let end = start.checked_add(count as usize * 512)?;
                Some(self.0.get(start..end)?.to_vec())
            }
        }
        let mut volume = NtfsImage::new(32, 4096).unwrap();
        volume.create_dir("Windows/System32").unwrap();
        volume
            .write_file("Windows/System32/installed.dll", b"installed")
            .unwrap();
        let mut bytes = volume.finalize().unwrap();
        for i in 0..30 {
            let mut edited = NtfsImage::from_bytes(&bytes).unwrap();
            edited
                .write_file_path(&format!("picture{i:02}.bmp"), &[i; 5000])
                .unwrap();
            bytes = edited.finalize().unwrap();
            let reader = Reader(bytes.clone());
            assert_eq!(
                nt61_bootfs::ntfs::read_file(&reader, "/Windows/System32/installed.dll"),
                Some(b"installed".to_vec())
            );
            for n in 0..=i {
                assert!(
                    nt61_bootfs::ntfs::read_file(&reader, &format!("/picture{n:02}.bmp"))
                        == Some(vec![n; 5000]),
                    "edit {i}, root file {n}"
                );
            }
        }
    }

    #[test]
    fn single_data_run_has_explicit_terminator_and_positive_signed_values() {
        assert_eq!(encode_single_run(4, 0xbba2), [0x31, 4, 0xa2, 0xbb, 0, 0]);
        assert_eq!(encode_single_run(1, 10), [0x11, 1, 10, 0]);
        assert_eq!(encode_single_run(127, 10), [0x11, 127, 10, 0]);
        assert_eq!(encode_single_run(128, 10), [0x12, 128, 0, 10, 0]);
        assert_eq!(encode_single_run(32768, 10), [0x13, 0, 128, 0, 10, 0]);
    }

    #[test]
    fn volume_bitmap_reserves_metadata_data_and_padding() {
        let mut volume = NtfsImage::new(17, 4096).unwrap();
        volume
            .write_file("document.bmp", &vec![0x5a; 12000])
            .unwrap();
        let bytes = volume.finalize().unwrap();
        let record_start = volume.mft_cluster as usize * 4096 + 6 * volume.mft_record_size as usize;
        let record = &bytes[record_start..record_start + volume.mft_record_size as usize];
        assert_eq!(
            &record[..4],
            b"FILE",
            "$Bitmap record 6 must exist for runtime allocation"
        );
        let mut at = u16::from_le_bytes(record[20..22].try_into().unwrap()) as usize;
        while u32::from_le_bytes(record[at..at + 4].try_into().unwrap()) != ATTR_TYPE_DATA {
            assert_ne!(&record[at..at + 4], &[255; 4], "$Bitmap must have DATA");
            at += u32::from_le_bytes(record[at + 4..at + 8].try_into().unwrap()) as usize;
        }
        assert_eq!(
            record[at + 8],
            1,
            "allocator reads non-resident bitmap data"
        );
        let run = at + u16::from_le_bytes(record[at + 32..at + 34].try_into().unwrap()) as usize;
        let length_bytes = (record[run] & 15) as usize;
        let offset_bytes = (record[run] >> 4) as usize;
        let mut lcn = 0usize;
        for (i, byte) in record[run + 1 + length_bytes..run + 1 + length_bytes + offset_bytes]
            .iter()
            .enumerate()
        {
            lcn |= (*byte as usize) << (8 * i);
        }
        let total = volume.total_sectors / volume.sectors_per_cluster as u64;
        let allocated = volume.data_cluster_cursor as usize;
        let bitmap = &bytes[lcn * 4096..lcn * 4096 + (total as usize).div_ceil(8)];
        for cluster in 0..total as usize {
            assert_eq!(
                bitmap[cluster / 8] & (1 << (cluster % 8)) != 0,
                cluster < allocated || cluster == total as usize - 1,
                "cluster {cluster}"
            );
        }
        let mft = volume.data_cluster_assignments["$MFT"];
        assert!(volume.data_cluster_assignments["document.bmp"].0 >= mft.0 + mft.1);
    }

    #[test]
    fn repacked_volume_bitmap_reserves_its_new_allocation() {
        let mut volume = NtfsImage::new(64, 4096).unwrap();
        let original = volume.finalize().unwrap();
        let original_bitmap = volume.data_cluster_assignments[BITMAP_NAME];
        let mut reopened = NtfsImage::from_bytes(&original).unwrap();
        reopened
            .write_file_path("probe.exe", &[0x5a; 12000])
            .unwrap();
        let repacked = reopened.finalize().unwrap();
        let (start, length) = reopened.data_cluster_assignments[BITMAP_NAME];
        assert!(start > original_bitmap.0);
        let bitmap = &repacked[start as usize * 4096..][..length as usize * 4096];
        for cluster in 0..=reopened.data_cluster_cursor as usize {
            assert_eq!(
                bitmap[cluster / 8] & (1 << (cluster % 8)) != 0,
                cluster < reopened.data_cluster_cursor as usize,
                "cluster {cluster}"
            );
        }
    }

    #[test]
    fn mft_mirror_metadata_and_contents_survive_repacking() {
        let mut volume = NtfsImage::new(16, 4096).unwrap();
        let attribute = |record: &[u8], wanted: u32| {
            let mut offset = u16::from_le_bytes(record[20..22].try_into().unwrap()) as usize;
            loop {
                let kind = u32::from_le_bytes(record[offset..offset + 4].try_into().unwrap());
                if kind == wanted {
                    return offset;
                }
                assert_ne!(kind, u32::MAX);
                offset +=
                    u32::from_le_bytes(record[offset + 4..offset + 8].try_into().unwrap()) as usize;
            }
        };
        let mut original_volume = None;
        for repack in 0..3 {
            if repack == 1 {
                volume.write_file("new.bin", b"new").unwrap();
            }
            let mut image = volume.finalize().unwrap();
            let primary = u64::from_le_bytes(image[0x30..0x38].try_into().unwrap()) as usize * 4096;
            let mirror = u64::from_le_bytes(image[0x38..0x40].try_into().unwrap()) as usize * 4096;
            let record_size = volume.mft_record_size as usize;
            let mft = &image[primary..primary + record_size];
            let mirror_record = &image[primary + record_size..primary + 2 * record_size];
            let mirrored = read_non_resident_data(
                mirror_record,
                attribute(mirror_record, ATTR_TYPE_DATA),
                &image,
                4096,
            );
            assert_eq!(mirrored.len(), 4 * record_size);
            assert_eq!(mirrored, image[mirror..mirror + mirrored.len()]);
            assert_eq!(mirrored, image[primary..primary + mirrored.len()]);
            let records =
                read_non_resident_data(mft, attribute(mft, ATTR_TYPE_BITMAP), &image, 4096);
            assert_ne!(records[0] & (1 << MFT_MIRROR_RECORD), 0);
            assert_ne!(records[0] & (1 << VOLUME_RECORD), 0);
            let volume_offset = primary + VOLUME_RECORD * record_size;
            let volume_record = &image[volume_offset..volume_offset + record_size];
            if let Some(expected) = &original_volume {
                assert_eq!(volume_record, expected);
            }
            let mut restored = volume_record.to_vec();
            restore_file_record(&mut restored).expect("$Volume must have valid fixups");
            assert_eq!(
                nt61_boot_types::ntfs::volume_allows_writes(&restored),
                repack < 2
            );
            let bitmap_record = &image[primary + 6 * record_size..primary + 7 * record_size];
            let clusters = read_non_resident_data(
                bitmap_record,
                attribute(bitmap_record, ATTR_TYPE_DATA),
                &image,
                4096,
            );
            let mirror_lcn = mirror / 4096;
            assert_ne!(clusters[mirror_lcn / 8] & (1 << (mirror_lcn % 8)), 0);
            if repack == 1 {
                let information = attribute(&restored, ATTR_TYPE_VOLUME_INFORMATION);
                let value = u16::from_le_bytes(
                    restored[information + 20..information + 22]
                        .try_into()
                        .unwrap(),
                ) as usize;
                image[volume_offset + information + value + 10] |= 1;
                let mut mismatched = NtfsImage::from_bytes(&image).unwrap();
                assert!(
                    matches!(mismatched.finalize(), Err(BuildError::NtfsError(message))
                    if message.contains("$Volume"))
                );
                let dirty_record = image[volume_offset..volume_offset + record_size].to_vec();
                let mirror_offset = mirror + VOLUME_RECORD * record_size;
                image[mirror_offset..mirror_offset + record_size].copy_from_slice(&dirty_record);
            }
            original_volume = Some(image[volume_offset..volume_offset + record_size].to_vec());
            volume = NtfsImage::from_bytes(&image).unwrap();
            if repack > 0 {
                assert_eq!(volume.read_file_path("new.bin").unwrap(), b"new");
            }
        }
    }

    #[test]
    fn resource_heavy_volume_describes_and_reserves_writable_mft_capacity() {
        let mut volume = NtfsImage::new(32, 4096).unwrap();
        for directory in 0..12 {
            volume
                .create_dir(&format!("assets-{directory:02}"))
                .unwrap();
        }
        for i in 0..1200 {
            volume
                .write_file(
                    &format!("assets-{:02}/asset-{i:04}.cur", i / 100),
                    b"cursor",
                )
                .unwrap();
        }
        volume
            .write_file("document.bmp", &vec![0x5a; 12000])
            .unwrap();
        let installed_records = FIRST_USER_RECORD + volume.entries.len();
        let bytes = volume.finalize().unwrap();
        let (start, clusters) = volume.data_cluster_assignments["$MFT"];
        let record_size = volume.mft_record_size as usize;
        let record = &bytes[start as usize * 4096..start as usize * 4096 + record_size];
        let mut at = u16::from_le_bytes(record[20..22].try_into().unwrap()) as usize;
        while u32::from_le_bytes(record[at..at + 4].try_into().unwrap()) != ATTR_TYPE_DATA {
            assert_ne!(&record[at..at + 4], &[255; 4]);
            at += u32::from_le_bytes(record[at + 4..at + 8].try_into().unwrap()) as usize;
        }
        assert_eq!(record[at + 8], 1, "$MFT must describe its actual extent");
        let size = u64::from_le_bytes(record[at + 48..at + 56].try_into().unwrap());
        assert_eq!(size, clusters * 4096);
        assert!(size / record_size as u64 >= installed_records as u64 + 1024);
        assert_eq!(
            read_non_resident_data(record, at, &bytes, 4096),
            bytes[start as usize * 4096..(start + clusters) as usize * 4096]
        );
        let free_start = start as usize * 4096 + installed_records * record_size;
        assert!(bytes[free_start..(start + clusters) as usize * 4096]
            .iter()
            .all(|b| *b == 0));
        assert!(volume.data_cluster_assignments["document.bmp"].0 >= start + clusters);
    }

    #[test]
    fn firmware_reader_resolves_normalized_paths_and_large_directories() {
        struct Reader(Vec<u8>);
        impl nt61_bootfs::SectorReader for Reader {
            fn read_sectors(&self, lba: u64, count: u32) -> Option<Vec<u8>> {
                let start = usize::try_from(lba.checked_mul(512)?).ok()?;
                let end = start.checked_add(count as usize * 512)?;
                Some(self.0.get(start..end)?.to_vec())
            }
        }
        let mut image = NtfsImage::new(32, 4096).unwrap();
        image.create_dir("Windows/System32").unwrap();
        for i in 0..1200 {
            image
                .write_file(
                    &format!("Windows/System32/file{i:04}.exe"),
                    &vec![i as u8; 5000 + i],
                )
                .unwrap();
        }
        let reader = Reader(image.finalize().unwrap());
        // The kernel sizes INDX reads from the signed BPB field at 0x44.
        let index_encoding = reader.0[0x44] as i8;
        let index_bytes = if index_encoding < 0 {
            1u32 << -(index_encoding as i32)
        } else {
            index_encoding as u32 * reader.0[0x0d] as u32 * 512
        };
        assert_eq!(index_bytes, 4096);
        for i in 0..1200 {
            for separator in ['/', '\\'] {
                let path = format!("/Windows/System32/file{i:04}.exe")
                    .replace('/', &separator.to_string());
                assert!(
                    nt61_bootfs::ntfs::read_file(&reader, &path) == Some(vec![i as u8; 5000 + i]),
                    "firmware path {path}"
                );
            }
        }
    }

    #[test]
    fn test_ntfs_creation() {
        let mut image = NtfsImage::new(64, 4096).unwrap();
        image.create_dir("Windows").unwrap();
        image.create_dir("Windows/System32").unwrap();
        image
            .write_file("Windows/System32/test.txt", b"Hello")
            .unwrap();

        let data = image.finalize().unwrap();
        assert!(data.len() > 0);

        // Check boot sector signature
        let oem = &data[3..11];
        assert_eq!(oem, b"NTFS    ");

        // Check end marker
        assert_eq!(data[510], 0x55);
        assert_eq!(data[511], 0xAA);
    }

    #[test]
    fn large_directory_preserves_all_sorted_keys_and_sector_fixups() {
        let mut image = NtfsImage::new(16, 4096).unwrap();
        image.create_dir("Windows/System32").unwrap();
        for i in 0..160 {
            image
                .write_file(
                    &format!("Windows/System32/file{i:03}.exe"),
                    &vec![i as u8; 1025],
                )
                .unwrap();
        }
        let bytes = image.finalize().unwrap();
        let index = image
            .directory_indexes
            .get("Windows\\System32")
            .expect("spilled directory");
        let mut keys = Vec::new();
        fn names(entries: &[u8], keys: &mut Vec<String>) {
            let mut off = 0;
            while off + 16 <= entries.len() {
                let len =
                    u16::from_le_bytes(entries[off + 8..off + 10].try_into().unwrap()) as usize;
                assert!(len >= 16 && off + len <= entries.len());
                let flags = entries[off + 12];
                if flags & 2 != 0 {
                    break;
                }
                let n = entries[off + 16 + 64] as usize;
                let name: Vec<u16> = entries[off + 82..off + 82 + n * 2]
                    .chunks_exact(2)
                    .map(|p| u16::from_le_bytes([p[0], p[1]]))
                    .collect();
                keys.push(String::from_utf16(&name).unwrap());
                off += len;
            }
        }
        names(&index.root[64..], &mut keys);
        for raw in index.allocation.chunks_exact(4096) {
            let mut node = raw.to_vec();
            assert_eq!(&node[..4], b"INDX");
            for sector in 0..8 {
                let end = (sector + 1) * 512 - 2;
                assert_eq!(&node[end..end + 2], &node[40..42]);
                let tail = [node[42 + sector * 2], node[43 + sector * 2]];
                node[end..end + 2].copy_from_slice(&tail);
            }
            let start = 24 + u32::from_le_bytes(node[24..28].try_into().unwrap()) as usize;
            let end = 24 + u32::from_le_bytes(node[28..32].try_into().unwrap()) as usize;
            names(&node[start..end], &mut keys);
        }
        keys.sort();
        assert_eq!(keys.len(), 160);
        for (i, key) in keys.iter().enumerate() {
            assert_eq!(key, &format!("file{i:03}.exe"));
        }
        let parsed = NtfsImage::from_bytes(&bytes).unwrap();
        for i in 0..160 {
            assert_eq!(
                parsed
                    .read_file_path(&format!("Windows/System32/file{i:03}.exe"))
                    .unwrap(),
                vec![i as u8; 1025]
            );
        }
    }

    #[test]
    fn repack_uses_existing_mft_reserve_before_sds() {
        let mut image = NtfsImage::new(16, 4096).unwrap();
        image.write_file("original", b"original").unwrap();
        let mut parsed = NtfsImage::from_bytes(&image.finalize().unwrap()).unwrap();
        let extent = parsed.original_sds_extent.unwrap();
        let capacity = (extent.0 - parsed.mft_cluster) * 4096 / parsed.mft_record_size as u64;
        assert!(capacity >= 2048);
        for directory in 0..capacity.div_ceil(64) {
            parsed.create_dir(&format!("added{directory:03}")).unwrap();
        }
        for index in 0..1024 {
            parsed
                .write_file(&format!("added{:03}/file{index:04}", index / 64), b"new")
                .unwrap();
        }
        let output = parsed.finalize().unwrap();
        let repacked = NtfsImage::from_bytes(&output).unwrap();
        assert_eq!(repacked.original_sds_extent, Some(extent));
        assert_eq!(repacked.read_file_path("original").unwrap(), b"original");
        assert_eq!(
            repacked.read_file_path("added015/file1023").unwrap(),
            b"new"
        );

        for index in 1024..capacity {
            parsed
                .write_file(&format!("added{:03}/file{index:04}", index / 64), b"new")
                .unwrap();
        }
        assert!(parsed
            .finalize()
            .unwrap_err()
            .to_string()
            .contains("overlap the existing $SDS"));
    }

    #[test]
    fn test_invalid_cluster_size() {
        // Power of 2 check
        let result = NtfsImage::new(64, 3000);
        assert!(result.is_err());
    }

    #[test]
    fn test_mft_record_size() {
        let image = NtfsImage::new(64, 4096).unwrap();
        assert!(image.mft_record_size() >= 1024);
    }
}
