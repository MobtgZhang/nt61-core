//! BCD hive parser (REGF format) for the Windows 7 SP1 boot path.
//
//! Parses the BCD file as a Windows-style registry hive (REGF format).
//! Standard Windows 7 BCD structure:
//!   - Root key: "NewStoreRoot" or "System"
//!   - Objects: "NewStoreRoot/Objects/{guid}"
//!   - Elements: "NewStoreRoot/Objects/{guid}/Elements/{type-id}/Element"
//
//! Common BCD element types (stored as node names under Elements/):
//!   - 11000001: Device (device path binary)
//!   - 12000002: FilePath (string) - Application path
//!   - 12000004: Description (string)
//!   - 12000005: Locale (string)
//!   - 14000006: Inherited objects (string list)
//!   - 24000001: Boot Manager DisplayOrder (string list)
//!   - 25000004: Boot Manager Timeout (binary integer)
//!   - 15000013: BootMenuPolicy (DWORD)
//!   - 15000014: BootStatusPolicy (QWORD)
//!   - 21000001: OsDevice (device path binary)
//!   - 22000001: OsLoadOptions (string)
//!   - 22000002: SystemRoot (string)
//!   - 23000003: AssociatedLocator (string)
//!   - 24000001: BcdDeviceLocator (string list)
//!   - 25000004: DebuggerType (DWORD)
//!   - 26000010: EmulatorAlwaysStartPolicy (binary)
//!   - 26000022: DebuggerSettingsBlock (binary)
//
//! Object types:
//!   - 0x10100002: Boot Manager
//!   - 0x10200003: Windows Boot Loader
//!   - 0x10200004: Resume from Hibernate
//!   - 0x10100010: Firmware Boot Manager
//!   - 0x1020000A: BootApp (EFI application)
//

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::bcd::BcdStore;
#[cfg(any(
    test,
    target_arch = "mips64",
    all(target_arch = "x86_64", target_os = "uefi")
))]
use crate::bcd_registry::KeyNode;
use crate::bcd_registry::{Hive, HiveError, REG_DWORD};

pub(crate) const BCD_PATHS: [&str; 3] = ["EFI/Microsoft/Boot/BCD", "BCD", "EFI/Boot/BCD"];

pub(crate) fn read_boot_store(
    mut read: impl FnMut(&str) -> Option<Vec<u8>>,
) -> Option<(&'static str, Vec<u8>, BcdStore)> {
    BCD_PATHS.into_iter().find_map(|path| {
        let bytes = read(path)?;
        let store = BcdHive::parse(&bytes).ok()?.into_store();
        (store.entry_count != 0).then_some((path, bytes, store))
    })
}

static BOOT_MANAGER_WINDOWS_GUID: [u8; 16] = [
    0x2c, 0x86, 0xea, 0x9d, 0xdd, 0x5c, 0x70, 0x4e, 0xac, 0xc1, 0xf3, 0x2b, 0x34, 0x4d, 0x47, 0x95,
];

#[cfg(all(target_arch = "x86_64", target_os = "uefi"))]
pub const MEMORY_DIAGNOSTIC_GUID: [u8; 16] = [
    0xb2, 0x72, 0x1d, 0x73, 0x1d, 0xb4, 0x4c, 0x62, 0xbf, 0x78, 0xc5, 0x48, 0xa8, 0x80, 0x14, 0x2d,
];

#[cfg(any(test, all(target_arch = "x86_64", target_os = "uefi")))]
const MEMORY_DIAGNOSTIC_NAME: &str = "{b2721d73-1db4-4c62-bf78-c548a880142d}";

pub(crate) fn windows_guid(mut guid: [u8; 16]) -> [u8; 16] {
    guid[..4].reverse();
    guid[4..6].reverse();
    guid[6..8].reverse();
    guid
}

/// BCD parsing errors
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BcdError {
    TooSmall,
    InvalidSignature,
    InvalidVersion,
    Truncated,
    MissingObject,
    #[cfg(any(test, all(target_arch = "x86_64", target_os = "uefi")))]
    UnsafeInPlaceUpdate,
}

impl From<HiveError> for BcdError {
    fn from(e: HiveError) -> Self {
        match e {
            HiveError::TooSmall => BcdError::TooSmall,
            HiveError::BadMagic => BcdError::InvalidSignature,
            HiveError::Truncated => BcdError::Truncated,
            HiveError::OutOfBounds => BcdError::MissingObject,
            HiveError::BadVersion => BcdError::InvalidVersion,
            HiveError::BadChecksum => BcdError::InvalidSignature,
        }
    }
}

/// BCD parser result type
pub type BcdResult<T> = core::result::Result<T, BcdError>;

/// A single boot entry extracted from the BCD hive.
#[derive(Debug, Clone)]
pub struct BcdEntry {
    /// Object GUID (16 bytes, raw).
    pub guid: [u8; 16],
    /// Friendly description from the `12000004` element.
    pub description: String,
    /// Application device path / file path from `12000002` (FilePath).
    pub application_path: String,
    pub load_options: String,
}

// ============================================================================
// Friendly name alias table for BCD element types
// ============================================================================

/// Get friendly-name aliases for a given BCD element type ID.
/// Some BCD implementations use friendly names instead of numeric type IDs.
fn aliases_for(type_id: &str) -> &'static [&'static str] {
    match type_id {
        "12000002" => &["ApplicationPath", "FilePath", "path"],
        "12000004" => &["Description", "description"],
        "12000005" => &["Locale", "locale"],
        "21000001" => &["OsDevice", "osdevice"],
        "22000001" => &["OsLoadOptions", "loadoptions"],
        "22000002" => &["SystemRoot", "systemroot"],
        "23000003" => &["AssociatedLocator", "associatedlocator"],
        "14000006" => &["DisplayOrder", "displayorder"],
        "15000011" => &["Timeout", "timeout"],
        "15000013" => &["BootMenuPolicy"],
        "15000014" => &["BootStatusPolicy"],
        _ => &[],
    }
}

// ============================================================================
// Object type constants
// ============================================================================

/// Object type: Windows Boot Loader
pub const OBJECT_TYPE_WINDOWS_BOOT_LOADER: u32 = 0x1020_0003;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "uefi")))]
const OBJECT_TYPE_WINDOWS_RESUME: u32 = 0x1020_0004;
/// Object type: BootApp (EFI application)

/// Top-level BCD hive wrapper.
pub struct BcdHive<'a> {
    hive: Hive<'a>,
}

impl<'a> BcdHive<'a> {
    /// Parse a BCD hive from a byte slice.
    pub fn parse(data: &'a [u8]) -> BcdResult<Self> {
        let hive = Hive::parse(data).map_err(BcdError::from)?;
        Ok(Self { hive })
    }

    #[cfg(all(target_arch = "x86_64", target_os = "uefi"))]
    pub fn memory_diagnostic(&self) -> BcdResult<Option<([u8; 16], String)>> {
        let Some(manager) = self.try_open_boot_manager() else {
            return Ok(None);
        };
        let Ok(order) = self.hive.open_at(&manager, "Elements/24000010") else {
            return Ok(None);
        };
        let value = self
            .hive
            .get_value(&order, "Element")?
            .ok_or(BcdError::MissingObject)?;
        if value.value_type != 7 || value.data.len() % 2 != 0 {
            return Err(BcdError::Truncated);
        }
        let words: Vec<u16> = value
            .data
            .chunks_exact(2)
            .map(|word| u16::from_le_bytes([word[0], word[1]]))
            .collect();
        let listed = words.split(|&word| word == 0).any(|name| {
            String::from_utf16(name)
                .is_ok_and(|name| name.eq_ignore_ascii_case(MEMORY_DIAGNOSTIC_NAME))
        });
        if !listed {
            return Ok(None);
        }
        Ok(Some((
            MEMORY_DIAGNOSTIC_GUID,
            self.memory_diagnostic_path()?,
        )))
    }

    #[cfg(any(test, all(target_arch = "x86_64", target_os = "uefi")))]
    fn memory_diagnostic_path(&self) -> BcdResult<String> {
        let objects = self.try_open_objects().ok_or(BcdError::MissingObject)?;
        let object = self.hive.open_at(&objects, MEMORY_DIAGNOSTIC_NAME)?;
        self.get_element_string(&object, "12000002")
            .ok_or(BcdError::MissingObject)
    }

    #[cfg(any(test, all(target_arch = "x86_64", target_os = "uefi")))]
    pub fn scheduled_memory_diagnostic(&self) -> BcdResult<Option<(String, usize, Vec<u8>)>> {
        let Some(manager) = self.try_open_boot_manager() else {
            return Ok(None);
        };
        let Ok(sequence) = self.hive.open_at(&manager, "Elements/24000002") else {
            return Ok(None);
        };
        let value = self
            .hive
            .get_value(&sequence, "Element")?
            .ok_or(BcdError::MissingObject)?;
        if value.value_type != 7
            || value.data.len() != (MEMORY_DIAGNOSTIC_NAME.len() + 2) * 2
            || !value.data.ends_with(&[0; 4])
            || !decode_utf16(&value.data)
                .is_some_and(|name| name.eq_ignore_ascii_case(MEMORY_DIAGNOSTIC_NAME))
        {
            return Ok(None);
        }
        let offset = value.data_offset().ok_or(BcdError::Truncated)?;
        let guid_length = MEMORY_DIAGNOSTIC_NAME.len() * 2;
        if !self.hive.has_clean_header() || offset / 512 != (offset + guid_length - 1) / 512 {
            return Err(BcdError::UnsafeInPlaceUpdate);
        }
        Ok(Some((self.memory_diagnostic_path()?, offset, value.data)))
    }

    #[cfg(any(test, all(target_arch = "x86_64", target_os = "uefi")))]
    pub fn scheduled_resume(&self) -> BcdResult<Option<([u8; 16], String, usize)>> {
        let Some(manager) = self.try_open_boot_manager() else {
            return Ok(None);
        };
        let Ok(request) = self.hive.open_at(&manager, "Elements/26000005") else {
            return Ok(None);
        };
        let Some(value) = self.hive.get_value(&request, "Element")? else {
            return Ok(None);
        };
        if value.value_type != 3 || value.data != [1] {
            return Ok(None);
        }
        let mut guid = [0; 16];
        let Some(target) = self
            .get_element_string(&manager, "23000006")
            .and_then(|name| parse_guid_braced(&name, &mut guid))
            .and_then(|_| self.try_open_objects())
            .and_then(|objects| self.find_object(&objects, guid))
        else {
            return Ok(None);
        };
        if self.get_object_type(&target) != OBJECT_TYPE_WINDOWS_RESUME {
            return Ok(None);
        }
        let Some(path) = self
            .get_element_string(&target, "12000002")
            .filter(|path| !path.is_empty())
        else {
            return Ok(None);
        };
        if !self.hive.has_clean_header() {
            return Err(BcdError::UnsafeInPlaceUpdate);
        }
        let offset = value.data_offset().ok_or(BcdError::Truncated)?;
        Ok(Some((guid, path, offset)))
    }

    #[cfg(all(target_arch = "x86_64", target_os = "uefi"))]
    pub fn windows_application(
        &self,
        guid: [u8; 16],
    ) -> Option<crate::windows_boot_application::Application> {
        let objects = self.try_open_objects()?;
        let node = self.find_object(&objects, guid)?;
        let mut options = Vec::new();
        self.collect_application_options(&objects, &node, &mut options, &mut Vec::new())?;
        if ![0x11000001, 0x12000002]
            .iter()
            .all(|required| options.iter().any(|(id, _)| id == required))
        {
            return None;
        }
        options.sort_by_key(|(id, _)| *id);

        let ramdisk_options = options
            .iter()
            .find(|(kind, _)| *kind == 0x1100_0001)
            .and_then(|(_, device)| self.windows_ramdisk_options(device));
        let boot_device = self.windows_boot_manager_device().or_else(|| {
            let options = ramdisk_options.as_ref()?;
            let (_, sdi_device) = options.iter().find(|(kind, _)| *kind == 0x3100_0003)?;
            let device = sdi_device.get(16..)?;
            crate::windows_boot_application::is_boot_partition(device).then(|| device.to_vec())
        })?;
        let guid = windows_guid(guid);
        let resume = self.get_object_type(&node) == OBJECT_TYPE_WINDOWS_RESUME;
        Some(crate::windows_boot_application::Application {
            guid,
            options,
            boot_device,
            ramdisk_options,
            resume,
        })
    }

    #[cfg(any(test, all(target_arch = "x86_64", target_os = "uefi")))]
    pub fn windows_ramdisk_options(&self, device: &[u8]) -> Option<Vec<(u32, Vec<u8>)>> {
        if device.get(16..20)? != 0u32.to_le_bytes() || device.get(32..36)? != 3u32.to_le_bytes() {
            return None;
        }
        let guid = windows_guid(device.get(..16)?.try_into().ok()?);
        if guid == [0; 16] {
            return None;
        }
        let objects = self.try_open_objects()?;
        let node = self.find_object(&objects, guid)?;
        let mut options = Vec::new();
        self.collect_application_options(&objects, &node, &mut options, &mut Vec::new())?;
        options.retain(|(kind, _)| matches!(kind, 0x1200_0004 | 0x3100_0003 | 0x3200_0004));
        if ![0x3100_0003, 0x3200_0004]
            .iter()
            .all(|required| options.iter().any(|(kind, _)| kind == required))
        {
            return None;
        }
        options.sort_by_key(|(kind, _)| *kind);
        Some(options)
    }

    #[cfg(any(
        test,
        target_arch = "mips64",
        all(target_arch = "x86_64", target_os = "uefi")
    ))]
    pub fn windows_recovery_entries(
        &self,
        guid: [u8; 16],
        automatic: bool,
    ) -> Option<Vec<([u8; 16], String)>> {
        self.windows_boot_manager_device()?;
        let mut entries = Vec::new();
        let Some(objects) = self.try_open_objects() else {
            return Some(entries);
        };
        let Some(loader) = self.find_object(&objects, guid) else {
            return Some(entries);
        };
        if automatic && self.get_object_type(&loader) != OBJECT_TYPE_WINDOWS_BOOT_LOADER {
            return Some(entries);
        }
        let mut options = Vec::new();
        if self
            .collect_application_options(&objects, &loader, &mut options, &mut Vec::new())
            .is_none()
        {
            return Some(entries);
        }
        if automatic
            && !options
                .iter()
                .any(|(kind, data)| *kind == 0x1600_0009 && data == &[1, 0])
        {
            return Some(entries);
        }
        let Some((_, sequence)) = options.iter().find(|(kind, _)| *kind == 0x1400_0008) else {
            return Some(entries);
        };
        for id in sequence.chunks_exact(16) {
            let target_guid = windows_guid(id.try_into().ok()?);
            if guid == target_guid || entries.iter().any(|(id, _)| *id == target_guid) {
                continue;
            }
            let Some(target) = self.find_object(&objects, target_guid) else {
                continue;
            };
            if self.get_object_type(&target) != OBJECT_TYPE_WINDOWS_BOOT_LOADER {
                continue;
            }
            if let Some(path) = self
                .get_element_string(&target, "12000002")
                .filter(|path| !path.is_empty())
            {
                entries.push((target_guid, path));
            }
        }
        Some(entries)
    }

    #[cfg(any(
        test,
        target_arch = "mips64",
        all(target_arch = "x86_64", target_os = "uefi")
    ))]
    fn windows_boot_manager_device(&self) -> Option<Vec<u8>> {
        let manager = self.try_open_boot_manager()?;
        let device = self.hive.open_at(&manager, "Elements/11000001").ok()?;
        let device = self.hive.get_value(&device, "Element").ok()??;
        let size = u32::from_le_bytes(device.data.get(24..28)?.try_into().ok()?) as usize;
        if device.value_type != 3 || size < 16 {
            return None;
        }
        Some(device.data.get(16..16usize.checked_add(size)?)?.to_vec())
    }

    #[cfg(any(
        test,
        target_arch = "mips64",
        all(target_arch = "x86_64", target_os = "uefi")
    ))]
    fn find_object(&self, objects: &KeyNode, guid: [u8; 16]) -> Option<KeyNode> {
        self.hive.subkeys(objects).ok()?.into_iter().find(|node| {
            let mut raw = [0; 16];
            parse_guid_braced(&node.name, &mut raw).is_some() && raw == guid
        })
    }

    #[cfg(any(
        test,
        target_arch = "mips64",
        all(target_arch = "x86_64", target_os = "uefi")
    ))]
    fn collect_application_options(
        &self,
        objects: &crate::bcd_registry::KeyNode,
        node: &crate::bcd_registry::KeyNode,
        options: &mut Vec<(u32, Vec<u8>)>,
        visited: &mut Vec<String>,
    ) -> Option<()> {
        if visited
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&node.name))
        {
            return Some(());
        }
        if visited.len() == 32 {
            return None;
        }
        visited.push(node.name.clone());
        let elements = self.hive.open_at(node, "Elements").ok()?;
        let mut inherits = Vec::new();
        for element in self.hive.subkeys(&elements).ok()? {
            let Ok(kind) = u32::from_str_radix(&element.name, 16) else {
                continue;
            };
            let Some(value) = self.hive.get_value(&element, "Element").ok()? else {
                continue;
            };
            let mut data = value.data;
            match (kind >> 24) & 0xf {
                3 => {
                    let name = decode_utf16(&data)?;
                    let mut guid = [0; 16];
                    parse_guid_braced(&name, &mut guid)?;
                    guid[..4].reverse();
                    guid[4..6].reverse();
                    guid[6..8].reverse();
                    data = guid.to_vec();
                }
                4 => {
                    let words: Vec<u16> = data
                        .chunks_exact(2)
                        .map(|part| u16::from_le_bytes([part[0], part[1]]))
                        .collect();
                    data.clear();
                    for name in words
                        .split(|&word| word == 0)
                        .filter(|name| !name.is_empty())
                    {
                        let name = String::from_utf16(name).ok()?;
                        let mut guid = [0; 16];
                        parse_guid_braced(&name, &mut guid)?;
                        if kind == 0x14000006 {
                            inherits.push(name);
                        }
                        guid[..4].reverse();
                        guid[4..6].reverse();
                        guid[6..8].reverse();
                        data.extend_from_slice(&guid);
                    }
                }
                6 if data.len() == 1 => data.push(0),
                _ => {}
            }
            if !options.iter().any(|(existing, _)| *existing == kind) {
                options.push((kind, data));
            }
        }
        for name in inherits {
            if let Ok(parent) = self.hive.open_at(objects, &name) {
                self.collect_application_options(objects, &parent, options, visited)?;
            }
        }
        Some(())
    }

    /// Try to open the Boot Manager object, supporting both "NewStoreRoot" and "System" root keys.
    fn try_open_boot_manager(&self) -> Option<crate::bcd_registry::KeyNode> {
        let manager_id = core::hint::black_box(&BOOT_MANAGER_WINDOWS_GUID);
        let objects = self.try_open_objects()?;
        self.hive.subkeys(&objects).ok()?.into_iter().find(|node| {
            let mut guid = [0; 16];
            parse_guid_braced(&node.name, &mut guid).is_some() && windows_guid(guid) == *manager_id
        })
    }

    /// Try to open the Objects key, supporting both "NewStoreRoot" and "System" root keys.
    fn try_open_objects(&self) -> Option<crate::bcd_registry::KeyNode> {
        // Try NewStoreRoot (Windows 8+ style)
        if let Ok(objs) = self.hive.open("NewStoreRoot/Objects") {
            return Some(objs);
        }
        // Try direct Objects (some layouts have it directly under root)
        if let Ok(objs) = self.hive.open("Objects") {
            return Some(objs);
        }
        // Try System (Windows 7 style)
        if let Ok(objs) = self.hive.open("System/Objects") {
            return Some(objs);
        }
        None
    }

    /// Open `\Objects` and enumerate every immediate subkey as a boot entry.
    pub fn boot_entries(&self) -> BcdResult<Vec<BcdEntry>> {
        // BCD structure: NewStoreRoot\Objects\{guid} or System\Objects\{guid}
        let objects = match self.try_open_objects() {
            Some(o) => o,
            None => {
                crate::debug_println!("[BCD] ERROR: Could not find Objects key");
                return Ok(Vec::new());
            }
        };

        let children = self.hive.subkeys(&objects)?;
        crate::debug_println!("[BCD] Found {} subkeys under Objects", children.len());

        let mut out = Vec::new();

        for node in &children {
            // BCD object names are `{xxxxxxxx-xxxx-...}` (38 chars).
            if !node.name.starts_with('{') || !node.name.ends_with('}') {
                continue;
            }

            // Parse GUID
            let mut guid = [0u8; 16];
            if parse_guid_braced(&node.name, &mut guid).is_none() {
                continue;
            }

            let object_type = self.get_object_type(node);

            // Filter by object type: only include entries the Windows 7 boot
            // manager offers in its normal OS menu. Resume objects are BCD
            // metadata for winresume.efi, not user-selectable boot loaders.
            // Skip: Boot Manager (0x10100002), Firmware Boot Manager (0x10100010)
            if object_type != OBJECT_TYPE_WINDOWS_BOOT_LOADER {
                crate::debug_println!("[BCD]   Skipping non-OS-loader entry: {}", node.name);
                continue;
            }

            // Get description from 12000004 element (with friendly alias fallback)
            let description = self
                .get_element_string(node, "12000004")
                .unwrap_or_else(|| "Unknown".to_string());

            // Skip entries with no description
            if description.is_empty() || description == "Unknown" {
                continue;
            }

            // Get application path from 12000002 element
            let application_path = self
                .get_element_string(node, "12000002")
                .unwrap_or_default();

            if application_path.is_empty() {
                crate::debug_println!("[BCD]   Skipping invalid entry: {}", node.name);
                continue;
            }

            crate::debug_println!("[BCD]   Entry: {} ({})", description, node.name);

            out.push(BcdEntry {
                guid,
                description,
                application_path,
                load_options: self
                    .get_element_string(node, "22000001")
                    .unwrap_or_default(),
            });
        }

        Ok(out)
    }

    /// Get object type from the Description/r#type subkey value.
    fn get_object_type(&self, node: &crate::bcd_registry::KeyNode) -> u32 {
        // Look for Description subkey using relative path
        if let Ok(desc_node) = self.hive.open_at(node, "Description") {
            if let Ok(Some(v)) = self.hive.get_value(&desc_node, "Type") {
                if let Some(t) = v.as_u32() {
                    return t;
                }
            }
        }
        0
    }

    /// Get a string element value by type ID (e.g., "12000004").
    /// Tries multiple layouts in order:
    /// 1. Standard: Elements\{type}\Element
    /// 2. Flat: Elements\{type}=value
    /// 3. Direct: {type}=value on object node
    /// 4. Friendly aliases on object node
    fn get_element_string(
        &self,
        node: &crate::bcd_registry::KeyNode,
        element_type: &str,
    ) -> Option<String> {
        // 1. Standard layout: Elements\{type}\Element
        if let Ok(elements_node) = self.hive.open_at(node, "Elements") {
            if let Ok(element_node) = self.hive.open_at(&elements_node, element_type) {
                if let Ok(Some(v)) = self.hive.get_value(&element_node, "Element") {
                    if let Some(s) = v.as_string() {
                        return Some(s);
                    }
                }
            }
            // 2. Flat layout: Elements\{type}=value
            if let Ok(Some(v)) = self.hive.get_value(&elements_node, element_type) {
                if let Some(s) = v.as_string() {
                    return Some(s);
                }
            }
        }

        // 3. Direct value on object node
        if let Ok(Some(v)) = self.hive.get_value(node, element_type) {
            if let Some(s) = v.as_string() {
                return Some(s);
            }
        }

        // 4. Try friendly aliases
        for alias in aliases_for(element_type) {
            if let Ok(Some(v)) = self.hive.get_value(node, alias) {
                if let Some(s) = v.as_string() {
                    return Some(s);
                }
            }
        }

        None
    }

    /// Get a DWORD element value by type ID (e.g., "15000011").
    /// The DWORD may be stored as:
    /// 1. Standard: Elements\{type}\Element (REG_DWORD)
    /// 2. Binary: Elements\{type}\Element with 4-byte binary data
    /// 3. Direct: {type}=value on object node
    /// 4. Friendly aliases
    fn get_element_dword(
        &self,
        node: &crate::bcd_registry::KeyNode,
        element_type: &str,
    ) -> Option<u32> {
        // 1. Standard layout: Elements\{type}\Element
        if let Ok(elements_node) = self.hive.open_at(node, "Elements") {
            if let Ok(element_node) = self.hive.open_at(&elements_node, element_type) {
                if let Ok(Some(v)) = self.hive.get_value(&element_node, "Element") {
                    // Try as REG_DWORD first
                    if v.value_type == REG_DWORD {
                        if let Some(n) = v.as_u32() {
                            return Some(n);
                        }
                    }
                    // Try as binary (4 bytes)
                    if v.data.len() >= 4 {
                        return Some(u32::from_le_bytes([
                            v.data[0], v.data[1], v.data[2], v.data[3],
                        ]));
                    }
                }
            }
            // 2. Flat layout: Elements\{type}=value
            if let Ok(Some(v)) = self.hive.get_value(&elements_node, element_type) {
                if v.value_type == REG_DWORD {
                    if let Some(n) = v.as_u32() {
                        return Some(n);
                    }
                }
                if v.data.len() >= 4 {
                    return Some(u32::from_le_bytes([
                        v.data[0], v.data[1], v.data[2], v.data[3],
                    ]));
                }
            }
        }

        // 3. Direct value on object node
        if let Ok(Some(v)) = self.hive.get_value(node, element_type) {
            if v.value_type == REG_DWORD {
                if let Some(n) = v.as_u32() {
                    return Some(n);
                }
            }
            if v.data.len() >= 4 {
                return Some(u32::from_le_bytes([
                    v.data[0], v.data[1], v.data[2], v.data[3],
                ]));
            }
        }

        // 4. Try friendly aliases
        for alias in aliases_for(element_type) {
            if let Ok(Some(v)) = self.hive.get_value(node, alias) {
                if v.value_type == REG_DWORD {
                    if let Some(n) = v.as_u32() {
                        return Some(n);
                    }
                }
                if v.data.len() >= 4 {
                    return Some(u32::from_le_bytes([
                        v.data[0], v.data[1], v.data[2], v.data[3],
                    ]));
                }
            }
        }

        None
    }

    /// Look up the boot manager timeout, defaulting to five seconds.
    pub fn timeout_seconds(&self) -> u32 {
        if let Some(bm) = self.try_open_boot_manager() {
            if let Ok(timeout) = self.hive.open_at(&bm, "Elements/25000004") {
                return self
                    .hive
                    .get_value(&timeout, "Element")
                    .ok()
                    .flatten()
                    .filter(|value| value.value_type == 3)
                    .and_then(|value| value.data.as_slice().try_into().ok())
                    .map(u64::from_le_bytes)
                    .map(|seconds| u32::try_from(seconds).unwrap_or(u32::MAX))
                    .unwrap_or(5);
            }
            if let Some(timeout) = self.get_element_dword(&bm, "15000011") {
                return timeout;
            }
        }
        5
    }

    /// Convert the parsed hive into a `BcdStore`.
    pub fn into_store(self) -> crate::bcd::BcdStore {
        use crate::bcd::{BcdStore, BootEntry};
        let mut store = BcdStore::new();

        let mut entries = match self.boot_entries() {
            Ok(e) => e,
            Err(_) => return store,
        };

        if let Some(bm) = self.try_open_boot_manager() {
            store.default = self.get_element_string(&bm, "23000003").and_then(|s| {
                let mut raw = [0; 16];
                parse_guid_braced(&s, &mut raw).map(|_| crate::bcd::Guid(raw))
            });
            let order = self.hive.open_at(&bm, "Elements/24000001");
            let legacy_order = order.is_err();
            if let Ok(order) = order.or_else(|_| self.hive.open_at(&bm, "Elements/14000006")) {
                if let Ok(Some(value)) = self.hive.get_value(&order, "Element") {
                    let mut guids = Vec::new();
                    if value.value_type == 7 && value.data.len() % 2 == 0 {
                        let words: Vec<u16> = value
                            .data
                            .chunks_exact(2)
                            .map(|p| u16::from_le_bytes([p[0], p[1]]))
                            .collect();
                        for name in words.split(|&c| c == 0).filter(|s| !s.is_empty()) {
                            if let Ok(name) = String::from_utf16(name) {
                                let mut raw = [0; 16];
                                if parse_guid_braced(&name, &mut raw).is_some() {
                                    guids.push(raw);
                                }
                            }
                        }
                    } else if value.value_type == 3 && value.data.len() % 16 == 0 {
                        for raw in value.data.chunks_exact(16) {
                            let mut guid: [u8; 16] = raw.try_into().unwrap();
                            guid[..4].reverse();
                            guid[4..6].reverse();
                            guid[6..8].reverse();
                            guids.push(guid);
                        }
                    }
                    if !guids.is_empty()
                        && (!legacy_order
                            || entries.iter().any(|entry| guids.contains(&entry.guid)))
                    {
                        entries.retain(|entry| guids.contains(&entry.guid));
                        entries.sort_by_key(|entry| {
                            guids
                                .iter()
                                .position(|g| g == &entry.guid)
                                .unwrap_or(usize::MAX)
                        });
                    }
                }
            }
        }

        let timeout = self.timeout_seconds();
        store.timeout = timeout;

        for (i, e) in entries.iter().enumerate() {
            if i >= crate::bcd::MAX_ENTRIES {
                break;
            }

            let guid = crate::bcd::Guid(e.guid);
            let entry = BootEntry {
                guid,
                description: crate::bcd::StaticStr::from_str(&e.description),
                application: crate::bcd::StaticStr::from_str(&e.application_path),
                load_options: crate::bcd::StaticStr::from_str(&e.load_options),
            };
            store.entries[i] = Some(entry);
            store.display_order[i] = Some(guid);
            store.entry_count += 1;
            store.display_count += 1;
        }

        store
    }

    #[cfg(target_arch = "mips64")]
    pub fn application_partition(&self, guid: [u8; 16]) -> Option<([u8; 16], u32, u64, u64)> {
        let objects = self.try_open_objects()?;
        let object = self.find_object(&objects, guid)?;
        let key = self.hive.open_at(&object, "Elements/11000001").ok()?;
        let value = self.hive.get_value(&key, "Element").ok()??;
        let data = value.data.as_slice();
        if value.value_type != 3 || data.len() != 40 || data[..4] != [4, 1, 40, 0] {
            return None;
        }
        Some((
            windows_guid(data[4..20].try_into().ok()?),
            u32::from_le_bytes(data[20..24].try_into().ok()?),
            u64::from_le_bytes(data[24..32].try_into().ok()?),
            u64::from_le_bytes(data[32..40].try_into().ok()?),
        ))
    }
}

// ============================================================================
// GUID parsing
// ============================================================================

/// Parse a canonical Windows GUID string (`{xxxxxxxx-xxxx-...}`) into raw 16 bytes.
/// Windows GUIDs are stored in mixed-endian form on disk: the first three fields
/// are little-endian, the last two are big-endian.
fn parse_guid_braced(s: &str, out: &mut [u8; 16]) -> Option<()> {
    if s.len() != 38 || !s.starts_with('{') || !s.ends_with('}') {
        return None;
    }
    let inner = &s[1..37];
    let p1_bytes = hex_to_bytes_4(&inner[0..8])?;
    let p2_bytes = hex_to_bytes_2(&inner[9..13])?;
    let p3_bytes = hex_to_bytes_2(&inner[14..18])?;
    let p4 = hex_to_bytes_1(&inner[19..21])?;
    let p5 = hex_to_bytes_1(&inner[21..23])?;
    let p6 = hex_to_bytes_6(&inner[24..36])?;
    out[0] = p1_bytes[0];
    out[1] = p1_bytes[1];
    out[2] = p1_bytes[2];
    out[3] = p1_bytes[3];
    out[4] = p2_bytes[0];
    out[5] = p2_bytes[1];
    out[6] = p3_bytes[0];
    out[7] = p3_bytes[1];
    out[8] = p4[0];
    out[9] = p5[0];
    out[10] = p6[0];
    out[11] = p6[1];
    out[12] = p6[2];
    out[13] = p6[3];
    out[14] = p6[4];
    out[15] = p6[5];
    Some(())
}

#[cfg(any(
    test,
    target_arch = "mips64",
    all(target_arch = "x86_64", target_os = "uefi")
))]
fn decode_utf16(bytes: &[u8]) -> Option<String> {
    if bytes.len() % 2 != 0 {
        return None;
    }
    let words: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|part| u16::from_le_bytes([part[0], part[1]]))
        .take_while(|word| *word != 0)
        .collect();
    String::from_utf16(&words).ok()
}

fn hex_to_bytes_4(s: &str) -> Option<[u8; 4]> {
    if s.len() != 8 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 4];
    for i in 0..4 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_to_bytes_2(s: &str) -> Option<[u8; 2]> {
    if s.len() != 4 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 2];
    for i in 0..2 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_to_bytes_1(s: &str) -> Option<[u8; 1]> {
    if s.len() != 2 {
        return None;
    }
    let bytes = s.as_bytes();
    let hi = hex_nibble(bytes[0])?;
    let lo = hex_nibble(bytes[1])?;
    Some([(hi << 4) | lo])
}

fn hex_to_bytes_6(s: &str) -> Option<[u8; 6]> {
    if s.len() != 12 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 6];
    for i in 0..6 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}
