use super::{KSEG0, LOW_RAM_END, PAGE};

const SECTION_SIZE: usize = 40;

pub struct Kernel<'image> {
    headers: &'image [u8],
    pub header_data: &'image [u8],
    pub image: &'image [u8],
    pub entry: u64,
    pub physical_base: u64,
    pub page_count: usize,
}

pub struct Section<'image> {
    pub rva: usize,
    pub contents: &'image [u8],
    memory_size: usize,
    pub executable: bool,
}

impl<'image> Kernel<'image> {
    pub fn parse(image: &'image [u8]) -> Option<Self> {
        Self::parse_kind(image, false)
    }

    pub fn parse_kind(image: &'image [u8], dll: bool) -> Option<Self> {
        if image.get(..2)? != b"MZ" {
            return None;
        }
        let pe = read32(image, 0x3c)? as usize;
        let coff = image.get(pe..)?.strip_prefix(b"PE\0\0")?;
        let count = usize::from(read16(coff, 2)?);
        let opt_size = usize::from(read16(coff, 16)?);
        let kind = if dll { 0x2003 } else { 3 };
        if read16(coff, 0)? != 0x0166
            || !(1..=64).contains(&count)
            || read16(coff, 18)? & 0x2003 != kind
        {
            return None;
        }
        let opt = coff.get(20..20 + opt_size)?;
        let directories = read32(opt, 108)? as usize;
        if read16(opt, 0)? != 0x20b
            || read16(opt, 68)? != 1
            || read32(opt, 32)? != PAGE as u32
            || read32(opt, 36)? != PAGE as u32
            || directories > 16
        {
            return None;
        }
        let directory_data = opt.get(112..112 + directories * 8)?;
        let exports = if dll {
            let start = read32(directory_data, 0)? as usize;
            let size = read32(directory_data, 4)? as usize;
            if start == 0 || size < 40 || directory_data[8..].iter().any(|&byte| byte != 0) {
                return None;
            }
            Some(start..start.checked_add(size)?)
        } else {
            if directory_data.iter().any(|&byte| byte != 0) {
                return None;
            }
            None
        };
        let base = read64(opt, 24)?;
        let physical_base = base.checked_sub(KSEG0)?;
        let size = read32(opt, 56)? as usize;
        let header_size = read32(opt, 60)? as usize;
        let entry_rva = read32(opt, 16)? as usize;
        let end_headers = pe.checked_add(24 + opt_size + SECTION_SIZE * count)?;
        if physical_base < PAGE
            || base & 0xffff != 0
            || physical_base.checked_add(size as u64)? > LOW_RAM_END
            || size % PAGE as usize != 0
            || !(end_headers..size).contains(&header_size)
            || header_size % PAGE as usize != 0
            || entry_rva % 4 != 0
        {
            return None;
        }
        let header_data = image.get(..header_size)?;
        let headers = image.get(end_headers - SECTION_SIZE * count..end_headers)?;
        let mut end = header_size;
        let mut entry_valid = false;
        let mut exports_valid = exports.is_none();
        for header in headers.chunks_exact(SECTION_SIZE) {
            let section = section(image, header, header_size)?;
            if section.rva < end {
                return None;
            }
            end = section.rva.checked_add(section.memory_size)?;
            if end > size {
                return None;
            }
            entry_valid |= section.executable
                && entry_rva >= section.rva
                && entry_rva - section.rva + 4 <= section.contents.len();
            exports_valid |= exports.as_ref().is_some_and(|range| {
                read32(header, 36).is_some_and(|flags| flags & 0xe000_0000 == 0x4000_0000)
                    && range.start >= section.rva
                    && range.end <= section.rva + section.contents.len()
            });
        }
        (entry_valid && exports_valid && end == size).then_some(Self {
            headers,
            header_data,
            image,
            entry: base + entry_rva as u64,
            physical_base,
            page_count: size / PAGE as usize,
        })
    }

    pub fn sections(&self) -> impl Iterator<Item = Section<'image>> + '_ {
        self.headers
            .chunks_exact(SECTION_SIZE)
            .filter_map(|header| section(self.image, header, self.header_data.len()))
    }
}

fn section<'image>(
    image: &'image [u8],
    header: &[u8],
    header_size: usize,
) -> Option<Section<'image>> {
    let memory_size = read32(header, 8)? as usize;
    let rva = read32(header, 12)? as usize;
    let raw_size = read32(header, 16)? as usize;
    let raw = read32(header, 20)? as usize;
    if memory_size == 0
        || raw_size > memory_size
        || [rva, memory_size, raw, raw_size]
            .iter()
            .any(|value| value % PAGE as usize != 0)
        || (raw_size != 0 && raw < header_size)
    {
        return None;
    }
    Some(Section {
        rva,
        contents: image.get(raw..raw.checked_add(raw_size)?)?,
        memory_size,
        executable: read32(header, 36)? & 0x2000_0000 != 0,
    })
}

fn read16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn read32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn read64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}
