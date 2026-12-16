//! Checked PE layout and PE32+ relocation operations shared by all boot architectures.
//!
//! This validates file layout, not NT loader/driver ABI compatibility or image signatures.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub subsystem: u16,
    pub image_base: u64,
    pub image_size: usize,
    pub headers_size: usize,
    pub entry_rva: u32,
    pub is_dll: bool,
    pub optional_offset: usize,
    machine: u16,
    relocations_stripped: bool,
    sections_offset: usize,
    section_count: usize,
    directory_count: usize,
}

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
const MAX_STATIC_TLS_BYTES: usize = 1024 * 1024;
const MAX_STATIC_TLS_CALLBACKS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticTls<'image> {
    pub template: &'image [u8],
    pub zero_fill: usize,
    pub alignment: Option<usize>,
    pub index_rva: usize,
    pub callback_count: usize,
}

fn range(data: &[u8], offset: usize, size: usize) -> Option<&[u8]> {
    data.get(offset..offset.checked_add(size)?)
}
fn u16_at(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(range(data, offset, 2)?.try_into().ok()?))
}
fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(range(data, offset, 4)?.try_into().ok()?))
}
fn u64_at(data: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(range(data, offset, 8)?.try_into().ok()?))
}

/// Locate an optional header without casting untrusted, potentially unaligned bytes.
/// Both the COFF declaration and the actual buffer must contain the complete header.
pub fn optional_header_offset(data: &[u8]) -> Option<usize> {
    if range(data, 0, 2)? != b"MZ" {
        return None;
    }
    let pe = usize::try_from(i32::from_le_bytes(range(data, 0x3c, 4)?.try_into().ok()?)).ok()?;
    if pe < 64 || range(data, pe, 4)? != b"PE\0\0" {
        return None;
    }
    let optional = pe.checked_add(24)?;
    let size = u16_at(data, pe.checked_add(20)?)? as usize;
    range(data, optional, size)?;
    // CheckSum occupies bytes 0x40..0x44 in both PE32 and PE32+.
    if size < 0x44 || !matches!(u16_at(data, optional)?, 0x10b | 0x20b) {
        return None;
    }
    Some(optional)
}

impl Header {
    /// Validate a raw boot image before allocating or writing any mapped memory.
    pub fn parse(data: &[u8], expected_machine: u16) -> Result<Self, &'static str> {
        Self::parse_layout(data, expected_machine, 0x20b)
    }

    fn parse_layout(data: &[u8], expected_machine: u16, magic: u16) -> Result<Self, &'static str> {
        let optional = optional_header_offset(data).ok_or("invalid PE header")?;
        let coff = optional - 20;
        if u16_at(data, coff) != Some(expected_machine) {
            return Err("PE machine mismatch");
        }
        if u16_at(data, optional) != Some(magic) {
            return Err("PE optional-header format mismatch");
        }
        let optional_size = u16_at(data, coff + 16).ok_or("missing optional size")? as usize;
        let directory_offset = if magic == 0x10b { 0x60 } else { 0x70 };
        if optional_size < directory_offset {
            return Err("short PE optional header");
        }
        let directory_count = u32_at(data, optional + directory_offset - 4)
            .ok_or("missing directory count")? as usize;
        if directory_count > (optional_size - directory_offset) / 8 {
            return Err("truncated data directories");
        }
        let section_count = u16_at(data, coff + 2).ok_or("missing sections")? as usize;
        if section_count == 0 || section_count > 96 {
            return Err("invalid section count");
        }
        let sections_offset = optional
            .checked_add(optional_size)
            .ok_or("section offset overflow")?;
        let table_size = section_count
            .checked_mul(40)
            .ok_or("section size overflow")?;
        range(data, sections_offset, table_size).ok_or("truncated section table")?;
        let image_size = u32_at(data, optional + 0x38).ok_or("missing image size")? as usize;
        let headers_size = u32_at(data, optional + 0x3c).ok_or("missing headers size")? as usize;
        let entry_rva = u32_at(data, optional + 0x10).ok_or("missing entry point")?;
        if image_size == 0 || image_size > 256 * 1024 * 1024 {
            return Err("invalid image size");
        }
        if headers_size < sections_offset + table_size || headers_size > image_size {
            return Err("headers exceed image or omit section table");
        }
        range(data, 0, headers_size).ok_or("truncated headers")?;
        if entry_rva as usize >= image_size {
            return Err("entry point outside image");
        }
        let characteristics = u16_at(data, coff + 18).ok_or("missing COFF characteristics")?;
        let image_base = if magic == 0x10b {
            u32_at(data, optional + 0x1c).map(u64::from)
        } else {
            u64_at(data, optional + 0x18)
        }
        .ok_or("missing image base")?;
        let header = Self {
            subsystem: u16_at(data, optional + 0x44).ok_or("missing subsystem")?,
            image_base,
            image_size,
            headers_size,
            entry_rva,
            is_dll: characteristics & 0x2000 != 0,
            optional_offset: optional,
            machine: expected_machine,
            relocations_stripped: characteristics & 0x0001 != 0,
            sections_offset,
            section_count,
            directory_count,
        };
        let mut executable_entry = entry_rva == 0;
        for i in 0..section_count {
            let section = header.section(data, i)?;
            let extent = section.virtual_size.max(section.raw_size);
            let end = section
                .rva
                .checked_add(extent)
                .ok_or("section RVA overflow")?;
            if end > image_size || (extent != 0 && section.rva < headers_size) {
                return Err("section outside image or overlaps headers");
            }
            if section.raw_size != 0 {
                if section.raw_offset < headers_size {
                    return Err("section raw data overlaps headers");
                }
                range(data, section.raw_offset, section.raw_size)
                    .ok_or("truncated section data")?;
            }
            let initialized_size = if section.virtual_size == 0 {
                section.raw_size
            } else {
                section.raw_size.min(section.virtual_size)
            };
            executable_entry |= section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0
                && (section.rva..section.rva + initialized_size).contains(&(entry_rva as usize));
            for j in 0..i {
                let previous = header.section(data, j)?;
                let previous_end = previous.rva + previous.virtual_size.max(previous.raw_size);
                if extent != 0
                    && previous_end > previous.rva
                    && section.rva < previous_end
                    && previous.rva < end
                {
                    return Err("overlapping virtual sections");
                }
            }
        }
        if !executable_entry {
            return Err("entry point outside file-backed executable section");
        }
        Ok(header)
    }

    fn section(self, data: &[u8], index: usize) -> Result<Section, &'static str> {
        let offset = self.sections_offset + index * 40;
        Ok(Section {
            virtual_size: u32_at(data, offset + 8).ok_or("missing virtual size")? as usize,
            rva: u32_at(data, offset + 12).ok_or("missing section RVA")? as usize,
            raw_size: u32_at(data, offset + 16).ok_or("missing raw size")? as usize,
            raw_offset: u32_at(data, offset + 20).ok_or("missing raw offset")? as usize,
            characteristics: u32_at(data, offset + 36).ok_or("missing section flags")?,
        })
    }

    /// Inspect the PE32+ static TLS metadata in the same raw image passed to `parse`.
    /// None means no TLS directory. The returned template still needs relocation,
    /// and this routine does not install TLS, write the index or invoke callbacks.
    pub fn static_tls(self, data: &[u8]) -> Result<Option<StaticTls<'_>>, &'static str> {
        if self.directory_count <= 9 {
            return Ok(None);
        }
        let error = "invalid native static TLS directory";
        let directory = self.optional_offset + 0x70 + 9 * 8;
        let tls_rva = u32_at(data, directory).ok_or(error)? as usize;
        let tls_size = u32_at(data, directory + 4).ok_or(error)? as usize;
        if (tls_rva, tls_size) == (0, 0) {
            return Ok(None);
        }
        if tls_size < 40 || tls_rva == 0 || self.image_base == 0 {
            return Err(error);
        }
        let fields = range(
            self.tls_initialized(data, tls_rva, IMAGE_SCN_MEM_READ)
                .ok_or(error)?,
            0,
            tls_size,
        )
        .ok_or(error)?;
        let to_rva = |offset| {
            let address = u64_at(fields, offset).ok_or(error)?;
            if address == 0 {
                return Ok(None);
            }
            let relative = address.checked_sub(self.image_base).ok_or(error)?;
            let rva = usize::try_from(relative).map_err(|_| error)?;
            (rva <= self.image_size).then_some(Some(rva)).ok_or(error)
        };
        let zero_fill = u32_at(fields, 32).ok_or(error)? as usize;
        let flags = u32_at(fields, 36).ok_or(error)?;
        let alignment_code = (flags >> 20) & 0xf;
        if flags & !0x00f0_0000 != 0 || alignment_code == 15 {
            return Err(error);
        }
        let template = match (to_rva(0)?, to_rva(8)?) {
            (None, None) => &[][..],
            (Some(start), Some(end)) if start == end => &[][..],
            (Some(start), Some(end)) => {
                let length = end.checked_sub(start).ok_or(error)?;
                let backing = self
                    .tls_initialized(data, start, IMAGE_SCN_MEM_READ)
                    .ok_or(error)?;
                backing.get(..length).ok_or(error)?
            }
            _ => return Err(error),
        };
        if template
            .len()
            .checked_add(zero_fill)
            .is_none_or(|length| length > MAX_STATIC_TLS_BYTES)
        {
            return Err("native static TLS template exceeds the per-module limit");
        }
        let index_rva = to_rva(16)?.filter(|rva| rva % 4 == 0).ok_or(error)?;
        let index_end = index_rva
            .checked_add(4)
            .filter(|&end| end <= self.image_size)
            .ok_or(error)?;
        let writable_index = (0..self.section_count).any(|section_index| {
            self.section(data, section_index).is_ok_and(|section| {
                section.characteristics & (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
                    == IMAGE_SCN_MEM_WRITE
                    && index_rva >= section.rva
                    && section
                        .rva
                        .checked_add(section.virtual_size.max(section.raw_size))
                        .is_some_and(|end| index_end <= end)
            })
        });
        if !writable_index {
            return Err(error);
        }
        let callback_count = match to_rva(24)? {
            None => 0,
            Some(table) if table % 8 == 0 => {
                let bytes = self
                    .tls_initialized(data, table, IMAGE_SCN_MEM_READ)
                    .ok_or(error)?;
                let mut terminator = None;
                for (index, entry) in bytes
                    .chunks_exact(8)
                    .take(MAX_STATIC_TLS_CALLBACKS + 1)
                    .enumerate()
                {
                    let address = u64_at(entry, 0).ok_or(error)?;
                    if address == 0 {
                        terminator = Some(index);
                        break;
                    }
                    let rva = address
                        .checked_sub(self.image_base)
                        .and_then(|rva| usize::try_from(rva).ok())
                        .ok_or(error)?;
                    self.tls_initialized(data, rva, IMAGE_SCN_MEM_EXECUTE)
                        .ok_or(error)?;
                }
                terminator.ok_or(error)?
            }
            Some(_) => return Err(error),
        };
        let alignment = alignment_code.checked_sub(1).map(|shift| 1usize << shift);
        Ok(Some(StaticTls {
            template,
            zero_fill,
            alignment,
            index_rva,
            callback_count,
        }))
    }

    fn tls_initialized<'image>(
        self,
        data: &'image [u8],
        rva: usize,
        flags: u32,
    ) -> Option<&'image [u8]> {
        for index in 0..self.section_count {
            let section = self.section(data, index).ok()?;
            if section.characteristics & flags != flags || rva < section.rva {
                continue;
            }
            let initialized = if section.virtual_size == 0 {
                section.raw_size
            } else {
                section.virtual_size.min(section.raw_size)
            };
            let offset = rva - section.rva;
            if offset < initialized && section.rva.checked_add(initialized)? <= self.image_size {
                return range(
                    data,
                    section.raw_offset.checked_add(offset)?,
                    initialized - offset,
                );
            }
        }
        None
    }

    pub fn native_boot_driver(
        self,
        data: &[u8],
        machine: u16,
    ) -> Result<crate::boot_driver::NativeBootImage, &'static str> {
        use crate::boot_driver::*;
        let base = native_driver_base(machine).ok_or("no native boot driver address")?;
        if self.machine != machine
            || self.is_dll
            || self.subsystem != 1
            || self.image_base != base
            || self.entry_rva == 0
            || self.image_size > NATIVE_DRIVER_MAX_PAGES * NATIVE_DRIVER_PAGE
            || self.headers_size != NATIVE_DRIVER_PAGE
            || range(data, self.optional_offset + 0x70, self.directory_count * 8)
                .is_none_or(|bytes| bytes.iter().any(|&byte| byte != 0))
        {
            return Err("unsupported native boot driver layout");
        }
        let mut mapping = NativeBootImage {
            virtual_base: base,
            entry_rva: self.entry_rva.into(),
            ..NativeBootImage::EMPTY
        };
        let mut has_marker = false;
        for index in 0..self.section_count {
            let section = self.section(data, index)?;
            let bytes = section.virtual_size.max(section.raw_size);
            if section.rva % NATIVE_DRIVER_PAGE != 0 || bytes % NATIVE_DRIVER_PAGE != 0 {
                return Err("native driver section is not page aligned");
            }
            let execute = section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0;
            let writable = section.characteristics & 0x8000_0000 != 0;
            if !execute && !writable && section.raw_size != 0 {
                has_marker |=
                    range(data, section.raw_offset, section.raw_size).is_some_and(|bytes| {
                        bytes
                            .windows(NATIVE_DRIVER_MARKER.len())
                            .any(|window| window == NATIVE_DRIVER_MARKER)
                    });
            }
            let first = section.rva / NATIVE_DRIVER_PAGE;
            for page in first..first + bytes / NATIVE_DRIVER_PAGE {
                if execute {
                    mapping.executable |= 1 << page;
                }
                if writable {
                    mapping.writable |= 1 << page;
                }
            }
        }
        if !has_marker || !mapping.is_valid(self.image_size) {
            return Err("native boot driver ABI or protection mismatch");
        }
        Ok(mapping)
    }

    /// Map validated sections, including raw data whose VirtualSize is zero.
    pub fn map(self, raw: &[u8], destination: &mut [u8]) -> Result<usize, &'static str> {
        // Revalidate: callers cannot turn an arbitrary/mismatched Header into a write primitive.
        if Self::parse(raw, self.machine)? != self || destination.len() < self.image_size {
            return Err("mapped image size mismatch");
        }
        destination[..self.image_size].fill(0);
        destination[..self.headers_size].copy_from_slice(&raw[..self.headers_size]);
        let mut count = 0;
        for index in 0..self.section_count {
            let section = self.section(raw, index)?;
            if section.raw_size != 0 {
                destination[section.rva..section.rva + section.raw_size].copy_from_slice(
                    &raw[section.raw_offset..section.raw_offset + section.raw_size],
                );
                count += 1;
            }
        }
        Ok(count)
    }

    /// Apply the project-emitted HIGHLOW/DIR64 relocations to a mapped image.
    /// Every block and write target is checked before any relocation is applied.
    /// A nonzero slide requires an explicit relocation directory. A known
    /// position-independent payload can carry a valid ABSOLUTE-only block;
    /// absence of a table never proves arbitrary external code is relocatable.
    pub fn relocate(self, mapped: &mut [u8], load_base: u64) -> Result<usize, &'static str> {
        self.walk_relocations(mapped, load_base, true)
    }

    /// Check the entire relocation stream without modifying any mapped bytes.
    pub fn validate_relocations(
        self,
        mapped: &mut [u8],
        load_base: u64,
    ) -> Result<(), &'static str> {
        self.walk_relocations(mapped, load_base, false).map(|_| ())
    }

    fn walk_relocations(
        self,
        mapped: &mut [u8],
        load_base: u64,
        write: bool,
    ) -> Result<usize, &'static str> {
        if mapped.len() < self.image_size {
            return Err("short mapped image");
        }
        if load_base == self.image_base {
            return Ok(0);
        }
        if self.relocations_stripped {
            return Err("image relocations are stripped");
        }
        if self.directory_count <= 5 {
            return Err("image has no base relocation directory");
        }
        let directory = self.optional_offset + 0x70 + 5 * 8;
        let start = u32_at(mapped, directory).ok_or("missing relocation directory")? as usize;
        let size = u32_at(mapped, directory + 4).ok_or("missing relocation size")? as usize;
        if start == 0 && size == 0 {
            return Err("image has no base relocation directory");
        }
        let end = start
            .checked_add(size)
            .ok_or("relocation directory overflow")?;
        if start == 0 || size == 0 || end > self.image_size {
            return Err("relocation directory outside image");
        }
        let delta = load_base.wrapping_sub(self.image_base);
        let mut count = 0;
        // Pass one validates the entire stream; pass two writes. Reject writes into
        // the stream itself so an earlier relocation cannot alter a later descriptor.
        for apply in [false, true] {
            if apply && !write {
                break;
            }
            let mut block = start;
            while block < end {
                if end - block < 8 {
                    return Err("truncated relocation block");
                }
                let page = u32_at(mapped, block).ok_or("missing relocation page")? as usize;
                let block_size =
                    u32_at(mapped, block + 4).ok_or("missing relocation block size")? as usize;
                if block_size < 8 || block_size % 2 != 0 || block_size > end - block {
                    return Err("invalid relocation block size");
                }
                for offset in (block + 8..block + block_size).step_by(2) {
                    let entry = u16_at(mapped, offset).ok_or("missing relocation entry")?;
                    let width = match entry >> 12 {
                        0 => continue,
                        3 => 4,
                        10 => 8,
                        _ => return Err("unsupported boot relocation type"),
                    };
                    let target = page
                        .checked_add((entry & 0xfff) as usize)
                        .ok_or("relocation target overflow")?;
                    let target_end = target
                        .checked_add(width)
                        .ok_or("relocation target overflow")?;
                    if target_end > self.image_size || (target < end && start < target_end) {
                        return Err("relocation target outside image or overlaps table");
                    }
                    if apply {
                        if width == 8 {
                            let value = u64_at(mapped, target).ok_or("short relocation target")?;
                            mapped[target..target_end]
                                .copy_from_slice(&value.wrapping_add(delta).to_le_bytes());
                        } else {
                            let value = u32_at(mapped, target).ok_or("short relocation target")?;
                            mapped[target..target_end]
                                .copy_from_slice(&value.wrapping_add(delta as u32).to_le_bytes());
                        }
                        count += 1;
                    }
                }
                block += block_size;
            }
        }
        Ok(count)
    }
}

/// Check PE32/PE32+ file layout and the presence of an executable Native driver entry point.
pub fn validate_native_driver_layout(data: &[u8], machine: u16) -> Result<(), &'static str> {
    let magic = if machine == 0x014c { 0x10b } else { 0x20b };
    let header = Header::parse_layout(data, machine, magic)?;
    let characteristics =
        u16_at(data, header.optional_offset - 2).ok_or("missing COFF characteristics")?;
    if characteristics & 0x0002 == 0 || header.subsystem != 1 || header.entry_rva == 0 {
        return Err("missing Native driver entry point or executable image flag");
    }
    Ok(())
}

struct Section {
    virtual_size: usize,
    rva: usize,
    raw_size: usize,
    raw_offset: usize,
    characteristics: u32,
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use self::alloc::{vec, vec::Vec};
    use super::*;
    fn put16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    fn put32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn put64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    fn image(machine: u16) -> Vec<u8> {
        let mut bytes = vec![0; 0x400];
        bytes[..2].copy_from_slice(b"MZ");
        put32(&mut bytes, 0x3c, 0x80);
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        put16(&mut bytes, 0x84, machine);
        put16(&mut bytes, 0x86, 1);
        put16(&mut bytes, 0x94, 0xf0);
        put16(&mut bytes, 0x98, 0x20b);
        put32(&mut bytes, 0xa8, 0x1000);
        put32(&mut bytes, 0xb0, 0x400000);
        put32(&mut bytes, 0xd0, 0x2000);
        put32(&mut bytes, 0xd4, 0x200);
        put32(&mut bytes, 0x104, 16);
        put32(&mut bytes, 0x190, 0x200);
        put32(&mut bytes, 0x194, 0x1000);
        put32(&mut bytes, 0x198, 0x200);
        put32(&mut bytes, 0x19c, 0x200);
        put32(&mut bytes, 0x1ac, IMAGE_SCN_MEM_EXECUTE);
        bytes
    }

    fn tls_image(machine: u16) -> Vec<u8> {
        let mut raw = image(machine);
        raw.resize(0x600, 0);
        put16(&mut raw, 0x86, 2);
        put32(&mut raw, 0xd0, 0x3000);
        put32(&mut raw, 0x150, 0x2020);
        put32(&mut raw, 0x154, 40);
        put32(&mut raw, 0x1b8, 0x300);
        put32(&mut raw, 0x1bc, 0x2000);
        put32(&mut raw, 0x1c0, 0x200);
        put32(&mut raw, 0x1c4, 0x400);
        put32(&mut raw, 0x1d4, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE);
        put64(&mut raw, 0x420, 0x402060);
        put64(&mut raw, 0x428, 0x402064);
        put64(&mut raw, 0x430, 0x402200);
        put64(&mut raw, 0x438, 0x402080);
        put32(&mut raw, 0x440, 12);
        put32(&mut raw, 0x444, 5 << 20);
        raw[0x460..0x464].copy_from_slice(b"tls!");
        put64(&mut raw, 0x480, 0x401000);
        raw
    }

    #[test]
    fn static_tls_reads_file_backed_data_and_allows_a_zero_initialized_index() {
        for machine in [0x8664, 0xaa64, 0x5064, 0x6264] {
            let mut raw = tls_image(machine);
            let header = Header::parse(&raw, machine).unwrap();
            assert_eq!(
                header.static_tls(&raw),
                Ok(Some(StaticTls {
                    template: b"tls!",
                    zero_fill: 12,
                    alignment: Some(16),
                    index_rva: 0x2200,
                    callback_count: 1,
                }))
            );
            put64(&mut raw, 0x420, 0);
            put64(&mut raw, 0x428, 0);
            put64(&mut raw, 0x438, 0);
            assert_eq!(
                header.static_tls(&raw),
                Ok(Some(StaticTls {
                    template: b"",
                    zero_fill: 12,
                    alignment: Some(16),
                    index_rva: 0x2200,
                    callback_count: 0,
                }))
            );
            put32(&mut raw, 0x150, 0);
            put32(&mut raw, 0x154, 0);
            assert_eq!(header.static_tls(&raw), Ok(None));
        }
    }

    #[test]
    fn static_tls_rejects_invalid_ranges_alignment_and_unterminated_callbacks() {
        let machine = 0x8664;
        for (offset, value) in [
            (0x420, 0x3fffff),
            (0x428, 0x40205f),
            (0x428, 0x402201),
            (0x430, 0x401000),
            (0x430, 0x402203),
            (0x438, 0x402081),
            (0x480, 0x402060),
            (0x480, 0x401200),
            (0x480, u64::MAX),
        ] {
            let mut raw = tls_image(machine);
            put64(&mut raw, offset, value);
            let header = Header::parse(&raw, machine).unwrap();
            assert_eq!(
                header.static_tls(&raw),
                Err("invalid native static TLS directory")
            );
        }
        for (offset, value) in [
            (0x150, 0x200),
            (0x150, 0x21f0),
            (0x154, 39),
            (0x444, 15 << 20),
        ] {
            let mut raw = tls_image(machine);
            put32(&mut raw, offset, value);
            let header = Header::parse(&raw, machine).unwrap();
            assert_eq!(
                header.static_tls(&raw),
                Err("invalid native static TLS directory")
            );
        }
        let mut raw = tls_image(machine);
        put64(&mut raw, 0x438, 0x4021f8);
        put64(&mut raw, 0x5f8, 0x401000);
        let header = Header::parse(&raw, machine).unwrap();
        assert_eq!(
            header.static_tls(&raw),
            Err("invalid native static TLS directory")
        );
        put32(&mut raw, 0x440, MAX_STATIC_TLS_BYTES as u32);
        assert_eq!(
            header.static_tls(&raw),
            Err("native static TLS template exceeds the per-module limit")
        );
    }

    #[test]
    fn nonzero_entry_must_be_initialized_executable_code() {
        for machine in [0x8664, 0xaa64, 0x5064, 0x6264, 0x0166] {
            for (entry, virtual_size, raw_size, flags) in [
                (0x100, 0x200, 0x200, IMAGE_SCN_MEM_EXECUTE),
                (0x1000, 0x200, 0x200, 0x4000_0040),
                (0x1100, 0x200, 0x100, IMAGE_SCN_MEM_EXECUTE),
                (0x1100, 0x100, 0x200, IMAGE_SCN_MEM_EXECUTE),
            ] {
                let mut raw = image(machine);
                put32(&mut raw, 0xa8, entry);
                put32(&mut raw, 0x190, virtual_size);
                put32(&mut raw, 0x198, raw_size);
                put32(&mut raw, 0x1ac, flags);
                assert_eq!(
                    Header::parse(&raw, machine),
                    Err("entry point outside file-backed executable section")
                );
            }
            let mut raw = image(machine);
            put32(&mut raw, 0xa8, 0);
            put32(&mut raw, 0x1ac, 0x4000_0040);
            assert!(Header::parse(&raw, machine).is_ok());
        }
    }

    #[test]
    fn native_driver_layout_checks_pe32_and_pe32_plus_without_mapping() {
        for (machine, magic, optional_size) in [(0x014c, 0x10b, 0xe0), (0x8664, 0x20b, 0xf0)] {
            let mut raw = image(machine);
            put16(&mut raw, 0x96, 0x0002);
            put16(&mut raw, 0xdc, 1);
            if magic == 0x10b {
                raw.copy_within(0x188..0x1b0, 0x178);
                put32(&mut raw, 0xb4, 0x400000);
                put32(&mut raw, 0xf4, 16);
                put16(&mut raw, 0x94, optional_size);
                put16(&mut raw, 0x98, magic);
                assert!(Header::parse(&raw, machine).is_err());
            }
            assert_eq!(validate_native_driver_layout(&raw, machine), Ok(()));
            put32(&mut raw, 0xa8, 0);
            assert!(validate_native_driver_layout(&raw, machine).is_err());
        }
    }

    #[test]
    fn native_boot_driver_requires_native_machine_marker_and_disjoint_page_permissions() {
        use crate::boot_driver::{native_driver_base, NATIVE_DRIVER_MARKER};

        for machine in [0xaa64, 0x5064, 0x6264, 0x0166] {
            let base = native_driver_base(machine).unwrap();
            let mut raw = image(machine);
            raw.resize(0x3000, 0);
            put16(&mut raw, 0x86, 2);
            raw[0xb0..0xb8].copy_from_slice(&base.to_le_bytes());
            put32(&mut raw, 0xd0, 0x3000);
            put32(&mut raw, 0xd4, 0x1000);
            put16(&mut raw, 0xdc, 1);
            put32(&mut raw, 0x190, 0x1000);
            put32(&mut raw, 0x198, 0x1000);
            put32(&mut raw, 0x19c, 0x1000);
            put32(&mut raw, 0x1b8, 0x1000);
            put32(&mut raw, 0x1bc, 0x2000);
            put32(&mut raw, 0x1c0, 0x1000);
            put32(&mut raw, 0x1c4, 0x2000);
            put32(&mut raw, 0x1d4, 0x4000_0040);
            raw[0x2000..0x2010].copy_from_slice(&NATIVE_DRIVER_MARKER);

            let check = |raw: &[u8]| Header::parse(raw, machine)?.native_boot_driver(raw, machine);
            let mapping = check(&raw).unwrap();
            assert_eq!(mapping.virtual_base, base);
            assert_eq!(mapping.executable, 2);
            assert_eq!(mapping.writable, 0);
            assert!(Header::parse(&raw, 0x8664).is_err());
            raw[0x2000] ^= 1;
            assert!(check(&raw).is_err());
            raw[0x2000] ^= 1;
            put32(&mut raw, 0x1ac, IMAGE_SCN_MEM_EXECUTE | 0x8000_0000);
            assert!(check(&raw).is_err());
        }
    }

    #[test]
    fn native_machines_and_raw_with_zero_virtual_size() {
        for machine in [0x8664, 0xaa64, 0x5064, 0x6264, 0x0166] {
            let mut raw = image(machine);
            put32(&mut raw, 0x190, 0);
            raw[0x200] = 0xcc;
            let header = Header::parse(&raw, machine).unwrap();
            let mut mapped = vec![0xa5; header.image_size];
            header.map(&raw, &mut mapped).unwrap();
            assert_eq!(mapped[0x1000], 0xcc);
            assert_eq!(mapped[0x1800], 0);
            assert!(Header::parse(&raw, machine ^ 1).is_err());
        }
    }

    #[test]
    fn non_x86_boot_images_reject_amd64_pe() {
        let amd64_image = image(0x8664);
        for native_machine in [0xaa64, 0x5064, 0x6264, 0x0166] {
            assert_eq!(
                Header::parse(&amd64_image, native_machine),
                Err("PE machine mismatch")
            );
        }
    }
    #[test]
    fn malformed_headers_and_truncated_sections_are_rejected() {
        let original = image(0x8664);
        for (offset, value) in [
            (0x3c, u32::MAX),
            (0xd4, 0x3000),
            (0xa8, 0x2000),
            (0x104, 17),
            (0x198, 0x300),
            (0x194, 0x1f00),
            (0x19c, 0x100),
        ] {
            let mut raw = original.clone();
            put32(&mut raw, offset, value);
            assert!(Header::parse(&raw, 0x8664).is_err(), "offset {offset:x}");
        }
        let mut raw = original;
        put16(&mut raw, 0x94, 2);
        assert!(Header::parse(&raw, 0x8664).is_err());
    }
    #[test]
    fn mapping_rejects_cross_machine_header_reuse_without_writing() {
        let raw = image(0x8664);
        let header = Header::parse(&raw, 0x8664).unwrap();
        let mut mapped = vec![0xa5; header.image_size];
        assert!(header.map(&image(0xaa64), &mut mapped).is_err());
        assert!(mapped.iter().all(|&byte| byte == 0xa5));
    }

    fn reloc_image(machine: u16) -> (Header, Vec<u8>) {
        let mut raw = image(machine);
        put32(&mut raw, 0x130, 0x1100);
        put32(&mut raw, 0x134, 12);
        let header = Header::parse(&raw, machine).unwrap();
        let mut mapped = vec![0; header.image_size];
        header.map(&raw, &mut mapped).unwrap();
        put32(&mut mapped, 0x1100, 0x1000);
        put32(&mut mapped, 0x1104, 12);
        put16(&mut mapped, 0x1108, 0xa020);
        mapped[0x1020..0x1028].copy_from_slice(&0x401234u64.to_le_bytes());
        (header, mapped)
    }
    #[test]
    fn dir64_relocates_at_lower_base_on_all_four_machines() {
        for machine in [0x8664, 0xaa64, 0x5064, 0x6264] {
            let (header, mut mapped) = reloc_image(machine);
            assert_eq!(header.relocate(&mut mapped, 0x100000), Ok(1));
            assert_eq!(u64_at(&mapped, 0x1020), Some(0x101234));
        }
    }
    #[test]
    fn validation_never_applies_relocations_and_high_canonical_base_wraps() {
        let (mut header, mut mapped) = reloc_image(0x8664);
        let before = mapped.clone();
        assert_eq!(header.validate_relocations(&mut mapped, 0x100000), Ok(()));
        assert_eq!(mapped, before);
        header.image_base = 0xffff_f800_0000_0000;
        mapped[0x1020..0x1028].copy_from_slice(&0xffff_f800_0000_1234u64.to_le_bytes());
        assert_eq!(header.relocate(&mut mapped, 0x200000), Ok(1));
        assert_eq!(u64_at(&mapped, 0x1020), Some(0x201234));
    }

    #[test]
    fn a_slide_requires_an_explicit_relocation_directory() {
        let raw = image(0x8664);
        let header = Header::parse(&raw, 0x8664).unwrap();
        let mut mapped = vec![0; header.image_size];
        header.map(&raw, &mut mapped).unwrap();
        assert_eq!(header.relocate(&mut mapped, header.image_base), Ok(0));
        assert!(header.relocate(&mut mapped, 0x100000).is_err());
        assert!(header.validate_relocations(&mut mapped, 0x100000).is_err());
    }

    #[test]
    fn stripped_images_require_the_preferred_base_even_with_a_directory() {
        let mut raw = image(0x8664);
        put16(&mut raw, 0x96, 1);
        put32(&mut raw, 0x130, 0x1100);
        put32(&mut raw, 0x134, 12);
        let header = Header::parse(&raw, 0x8664).unwrap();
        let (_, mut mapped) = reloc_image(0x8664);
        put16(&mut mapped, 0x96, 1);
        let before = mapped.clone();
        assert_eq!(header.relocate(&mut mapped, header.image_base), Ok(0));
        assert_eq!(
            header.validate_relocations(&mut mapped, 0x100000),
            Err("image relocations are stripped")
        );
        assert_eq!(
            header.relocate(&mut mapped, 0x100000),
            Err("image relocations are stripped")
        );
        assert_eq!(mapped, before);
    }

    #[test]
    fn malformed_late_relocation_does_not_partially_write() {
        for entry in [0xafff, 0xa108, 0x7020] {
            let (header, mut mapped) = reloc_image(0x8664);
            put16(&mut mapped, 0x110a, entry);
            let before = mapped.clone();
            assert!(header.relocate(&mut mapped, 0x100000).is_err());
            assert_eq!(mapped, before);
        }
    }
    #[test]
    fn malformed_relocation_blocks_and_directory_are_rejected() {
        for block_size in [0, 7, 9, 14] {
            let (header, mut mapped) = reloc_image(0x8664);
            put32(&mut mapped, 0x1104, block_size);
            assert!(header.relocate(&mut mapped, 0x100000).is_err());
        }
        let (header, mut mapped) = reloc_image(0x8664);
        put32(&mut mapped, 0x130, 0x1fff);
        assert!(header.relocate(&mut mapped, 0x100000).is_err());
    }
    #[test]
    fn every_truncated_prefix_is_safe() {
        let raw = image(0x8664);
        for end in 0..raw.len() {
            assert!(Header::parse(&raw[..end], 0x8664).is_err());
        }
    }
}
