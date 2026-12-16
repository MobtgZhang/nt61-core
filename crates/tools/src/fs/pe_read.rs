//! A minimal PE32+ reader used by the regression tests.
//!
//! The emitter in `fs::pe` and this reader are deliberately
//! independent implementations: the reader follows the PE/COFF spec
//! directly, so a mistake in the emitter cannot hide behind a shared
//! helper. The reader is test-only, but it lives in the library so
//! the build tools can also use it to inspect images they emit.

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};

pub(super) fn pe64_machine(input: impl Read + Seek) -> Option<u16> {
    let (machine, magic, _, _) = pe_file_header(input)?;
    (magic == 0x020b).then_some(machine)
}

pub(super) fn pe_file_header(mut input: impl Read + Seek) -> Option<(u16, u16, u16, u16)> {
    let mut dos = [0; 64];
    input.read_exact(&mut dos).ok()?;
    if dos[..2] != *b"MZ" {
        return None;
    }
    let offset = u32::from_le_bytes(dos[60..64].try_into().ok()?);
    if offset < 64 {
        return None;
    }
    input.seek(SeekFrom::Start(u64::from(offset))).ok()?;
    let mut header = [0; 26];
    input.read_exact(&mut header).ok()?;
    if header[..4] != *b"PE\0\0" {
        return None;
    }
    let machine = u16::from_le_bytes(header[4..6].try_into().ok()?);
    let sections = u64::from(u16::from_le_bytes(header[6..8].try_into().ok()?));
    let optional_size = u64::from(u16::from_le_bytes(header[20..22].try_into().ok()?));
    let flags = u16::from_le_bytes(header[22..24].try_into().ok()?);
    let magic = u16::from_le_bytes(header[24..26].try_into().ok()?);
    let minimum = match magic {
        0x010b => 96,
        0x020b => 112,
        _ => return None,
    };
    let section_end = u64::from(offset) + 24 + optional_size + sections * 40;
    if optional_size < minimum
        || sections == 0
        || flags & 2 == 0
        || section_end > input.seek(SeekFrom::End(0)).ok()?
    {
        return None;
    }
    input
        .seek(SeekFrom::Start(u64::from(offset) + 24 + 68))
        .ok()?;
    let mut subsystem = [0; 2];
    input.read_exact(&mut subsystem).ok()?;
    Some((machine, magic, flags, u16::from_le_bytes(subsystem)))
}

/// A parsed PE32+ image.
#[derive(Clone, Debug)]
pub struct PeImage {
    /// The optional header magic (`0x20B` for PE32+).
    pub magic: u16,
    /// The COFF machine identifier.
    pub machine: u16,
    /// The number of sections.
    pub number_of_sections: u16,
    /// The COFF characteristics.
    pub characteristics: u16,
    /// The preferred load address.
    pub image_base: u64,
    /// The RVA of the entry point.
    pub entry_point: u32,
    /// The total size of the mapped image.
    pub size_of_image: u32,
    /// The size of the headers.
    pub size_of_headers: u32,
    /// The subsystem.
    pub subsystem: u16,
    /// The DLL characteristics.
    pub dll_characteristics: u16,
    /// The data directories.
    pub data_directories: Vec<(u32, u32)>,
    /// The section table.
    pub sections: Vec<PeSection>,
    /// The parsed exports, keyed by name.
    pub exports_by_name: BTreeMap<String, u32>,
    /// The parsed exports, keyed by ordinal.
    pub exports_by_ordinal: BTreeMap<u16, u32>,
    /// The forwarder targets, keyed by name.
    pub forwarders: BTreeMap<String, String>,
    /// Forwarder targets keyed by RVA, including unnamed exports.
    pub forwarders_by_rva: BTreeMap<u32, String>,
    /// The import modules and their symbols.
    pub imports: Vec<PeImport>,
    /// The base relocation entries, as RVAs.
    pub relocations: Vec<u32>,
}

/// One section of a parsed image.
#[derive(Clone, Debug)]
pub struct PeSection {
    /// The section name.
    pub name: String,
    /// The virtual size.
    pub virtual_size: u32,
    /// The RVA.
    pub virtual_address: u32,
    /// The raw size on disk.
    pub size_of_raw_data: u32,
    /// The file offset of the raw data.
    pub pointer_to_raw_data: u32,
    /// The characteristics.
    pub characteristics: u32,
}

/// One imported module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeImport {
    /// The DLL name.
    pub dll_name: String,
    /// The imported symbols. `None` means "by ordinal".
    pub symbols: Vec<Option<String>>,
    /// The ordinals, for the ordinal-only imports.
    pub ordinals: Vec<u16>,
}

/// Parse a PE32+ image.
pub fn parse(bytes: &[u8]) -> Option<PeImage> {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew =
        u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    if e_lfanew + 24 > bytes.len() {
        return None;
    }
    if &bytes[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return None;
    }

    let coff = e_lfanew + 4;
    let machine = u16::from_le_bytes([bytes[coff], bytes[coff + 1]]);
    let number_of_sections = u16::from_le_bytes([bytes[coff + 2], bytes[coff + 3]]);
    let characteristics = u16::from_le_bytes([bytes[coff + 18], bytes[coff + 19]]);
    let size_of_optional_header = u16::from_le_bytes([bytes[coff + 16], bytes[coff + 17]]) as usize;

    let opt = coff + 20;
    if opt + size_of_optional_header > bytes.len() {
        return None;
    }
    let magic = u16::from_le_bytes([bytes[opt], bytes[opt + 1]]);
    if magic != 0x20B && magic != 0x10B {
        return None;
    }

    let entry_point = read_u32(bytes, opt + 0x10);
    let pe32 = magic == 0x10b;
    let image_base = if pe32 {
        u64::from(read_u32(bytes, opt + 0x1c))
    } else {
        read_u64(bytes, opt + 0x18)
    };
    let size_of_image = read_u32(bytes, opt + 0x38);
    let size_of_headers = read_u32(bytes, opt + 0x3C);
    let subsystem = u16::from_le_bytes([bytes[opt + 0x44], bytes[opt + 0x45]]);
    let dll_characteristics = u16::from_le_bytes([bytes[opt + 0x46], bytes[opt + 0x47]]);
    let directory_offset = if pe32 { 0x60 } else { 0x70 };
    let number_of_rva_and_sizes = read_u32(bytes, opt + directory_offset - 4) as usize;

    let mut data_directories = Vec::with_capacity(number_of_rva_and_sizes);
    for index in 0..number_of_rva_and_sizes {
        let at = opt + directory_offset + index * 8;
        if at + 8 > bytes.len() {
            break;
        }
        data_directories.push((read_u32(bytes, at), read_u32(bytes, at + 4)));
    }

    let sect_table = opt + size_of_optional_header;
    let mut sections = Vec::with_capacity(number_of_sections as usize);
    for index in 0..number_of_sections as usize {
        let at = sect_table + index * 40;
        if at + 40 > bytes.len() {
            break;
        }
        let name_bytes = &bytes[at..at + 8];
        let name_end = name_bytes.iter().position(|b| *b == 0).unwrap_or(8);
        sections.push(PeSection {
            name: String::from_utf8_lossy(&name_bytes[..name_end]).to_string(),
            virtual_size: read_u32(bytes, at + 8),
            virtual_address: read_u32(bytes, at + 12),
            size_of_raw_data: read_u32(bytes, at + 16),
            pointer_to_raw_data: read_u32(bytes, at + 20),
            characteristics: read_u32(bytes, at + 36),
        });
    }

    // Resolve an RVA to a file offset using the section table.
    let rva_to_file = |rva: u32| -> Option<usize> {
        for section in &sections {
            let start = section.virtual_address;
            let end = start + section.size_of_raw_data.max(section.virtual_size);
            if rva >= start && rva < end {
                let offset = section.pointer_to_raw_data as usize + (rva - start) as usize;
                if offset < bytes.len() {
                    return Some(offset);
                }
            }
        }
        // The headers live at RVA 0.
        if (rva as usize) < bytes.len() {
            return Some(rva as usize);
        }
        None
    };

    let read_cstr = |rva: u32| -> Option<String> {
        let offset = rva_to_file(rva)?;
        let end = bytes[offset..].iter().position(|b| *b == 0)?;
        Some(String::from_utf8_lossy(&bytes[offset..offset + end]).to_string())
    };

    // -----------------------------------------------------------------
    //  Exports
    // -----------------------------------------------------------------
    let mut exports_by_name = BTreeMap::new();
    let mut exports_by_ordinal = BTreeMap::new();
    let mut forwarders = BTreeMap::new();
    let mut forwarders_by_rva = BTreeMap::new();

    if let Some(&(export_rva, export_size)) = data_directories.first() {
        if export_rva != 0 && export_size != 0 {
            if let Some(dir) = rva_to_file(export_rva) {
                let number_of_functions = read_u32(bytes, dir + 0x14);
                let number_of_names = read_u32(bytes, dir + 0x18);
                let functions_rva = read_u32(bytes, dir + 0x1C);
                let names_rva = read_u32(bytes, dir + 0x20);
                let ordinals_rva = read_u32(bytes, dir + 0x24);
                let ordinal_base = read_u32(bytes, dir + 0x10);

                // Every function slot, indexed by ordinal.
                for index in 0..number_of_functions as usize {
                    let at = match rva_to_file(functions_rva + index as u32 * 4) {
                        Some(at) => at,
                        None => break,
                    };
                    let rva = read_u32(bytes, at);
                    let Ok(ordinal) = u16::try_from(ordinal_base as usize + index) else {
                        break;
                    };
                    if rva == 0 {
                        continue;
                    }
                    exports_by_ordinal.insert(ordinal, rva);
                    if rva >= export_rva && rva - export_rva < export_size {
                        if let Some(target) = read_cstr(rva) {
                            forwarders_by_rva.insert(rva, target);
                        }
                    }
                }

                // The named exports.
                for index in 0..number_of_names as usize {
                    let name_at = match rva_to_file(names_rva + index as u32 * 4) {
                        Some(at) => at,
                        None => break,
                    };
                    let name_rva = read_u32(bytes, name_at);
                    let ordinal_at = match rva_to_file(ordinals_rva + index as u32 * 2) {
                        Some(at) => at,
                        None => break,
                    };
                    let slot = u16::from_le_bytes([bytes[ordinal_at], bytes[ordinal_at + 1]]);
                    let Some(name) = read_cstr(name_rva) else {
                        continue;
                    };
                    let Ok(ordinal) = u16::try_from(ordinal_base as usize + usize::from(slot))
                    else {
                        continue;
                    };
                    let Some(&rva) = exports_by_ordinal.get(&ordinal) else {
                        continue;
                    };
                    exports_by_name.insert(name.clone(), rva);
                    if let Some(target) = forwarders_by_rva.get(&rva) {
                        forwarders.insert(name, target.clone());
                    }
                }
            }
        }
    }

    // -----------------------------------------------------------------
    //  Imports
    // -----------------------------------------------------------------
    let mut imports = Vec::new();
    if let Some(&(import_rva, import_size)) = data_directories.get(1) {
        if import_rva != 0 && import_size != 0 {
            let mut at = rva_to_file(import_rva);
            while let Some(offset) = at {
                if offset + 20 > bytes.len() {
                    break;
                }
                let ilt_rva = read_u32(bytes, offset);
                let name_rva = read_u32(bytes, offset + 12);
                let iat_rva = read_u32(bytes, offset + 16);
                if ilt_rva == 0 && name_rva == 0 && iat_rva == 0 {
                    break;
                }
                let dll_name = read_cstr(name_rva).unwrap_or_default();

                let mut symbols = Vec::new();
                let mut ordinals = Vec::new();
                let table = if ilt_rva != 0 { ilt_rva } else { iat_rva };
                let mut entry_index = 0u32;
                loop {
                    let width = if pe32 { 4 } else { 8 };
                    let entry = rva_to_file(table + entry_index * width);
                    let Some(entry_offset) = entry else {
                        break;
                    };
                    if entry_offset + width as usize > bytes.len() {
                        break;
                    }
                    let value = if pe32 {
                        u64::from(read_u32(bytes, entry_offset))
                    } else {
                        read_u64(bytes, entry_offset)
                    };
                    if value == 0 {
                        break;
                    }
                    if value & (if pe32 { 1u64 << 31 } else { 1u64 << 63 }) == 0 {
                        let rva = (value & 0x7FFF_FFFF) as u32;
                        symbols.push(read_cstr(rva + 2));
                    } else {
                        symbols.push(None);
                        ordinals.push((value & 0xFFFF) as u16);
                    }
                    entry_index += 1;
                }
                imports.push(PeImport {
                    dll_name,
                    symbols,
                    ordinals,
                });
                at = rva_to_file(import_rva + imports.len() as u32 * 20);
            }
        }
    }

    // -----------------------------------------------------------------
    //  Base relocations
    // -----------------------------------------------------------------
    let mut relocations = Vec::new();
    if let Some(&(reloc_rva, reloc_size)) = data_directories.get(5) {
        if reloc_rva != 0 && reloc_size != 0 {
            if let Some(start) = rva_to_file(reloc_rva) {
                let end = start + reloc_size as usize;
                let mut at = start;
                while at + 8 <= end.min(bytes.len()) {
                    let page = read_u32(bytes, at);
                    let block_size = read_u32(bytes, at + 4) as usize;
                    if block_size < 8 {
                        break;
                    }
                    let entries = (block_size - 8) / 2;
                    for index in 0..entries {
                        let entry_at = at + 8 + index * 2;
                        if entry_at + 2 > bytes.len() {
                            break;
                        }
                        let value = u16::from_le_bytes([bytes[entry_at], bytes[entry_at + 1]]);
                        let kind = value >> 12;
                        if kind == 0 {
                            continue; // IMAGE_REL_BASED_ABSOLUTE
                        }
                        relocations.push(page | u32::from(value & 0x0FFF));
                    }
                    at += block_size;
                }
            }
        }
    }

    Some(PeImage {
        magic,
        machine,
        number_of_sections,
        characteristics,
        image_base,
        entry_point,
        size_of_image,
        size_of_headers,
        subsystem,
        dll_characteristics,
        data_directories,
        sections,
        exports_by_name,
        exports_by_ordinal,
        forwarders,
        forwarders_by_rva,
        imports,
        relocations,
    })
}

fn read_u32(bytes: &[u8], at: usize) -> u32 {
    if at + 4 > bytes.len() {
        return 0;
    }
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn read_u64(bytes: &[u8], at: usize) -> u64 {
    if at + 8 > bytes.len() {
        return 0;
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(buf)
}
