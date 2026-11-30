use super::{KSEG0, LOW_RAM_END, PAGE};

const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const HEADER_SIZE: usize = 64;
const PROGRAM_HEADER_SIZE: usize = 56;

pub struct Segment<'image> {
    pub physical: u64,
    pub contents: &'image [u8],
    pub memory_size: u64,
    executable: bool,
}

pub struct Kernel<'image> {
    bytes: &'image [u8],
    headers: &'image [u8],
    pub entry: u64,
    pub physical_base: u64,
    pub page_count: usize,
}

impl<'image> Kernel<'image> {
    pub fn parse(bytes: &'image [u8]) -> Option<Self> {
        if bytes.get(..7)? != b"\x7fELF\x02\x01\x01"
            || read16(bytes, 16)? != 2
            || read16(bytes, 18)? != 8
            || read32(bytes, 20)? != 1
            || usize::from(read16(bytes, 52)?) != HEADER_SIZE
            || usize::from(read16(bytes, 54)?) != PROGRAM_HEADER_SIZE
        {
            return None;
        }
        let start = usize::try_from(read64(bytes, 32)?).ok()?;
        let count = usize::from(read16(bytes, 56)?);
        if start < HEADER_SIZE || count == 0 || count > 64 {
            return None;
        }
        let headers = bytes.get(start..start.checked_add(count * PROGRAM_HEADER_SIZE)?)?;
        let entry = read64(bytes, 24)?;
        if entry % 4 != 0 {
            return None;
        }
        let entry_phys = entry.checked_sub(KSEG0)?;
        let mut first = LOW_RAM_END;
        let mut last = 0;
        let mut valid_entry = false;
        for (index, header) in headers.chunks_exact(PROGRAM_HEADER_SIZE).enumerate() {
            let kind = read32(header, 0)?;
            if kind == 2 || kind == 3 {
                return None;
            }
            if kind != PT_LOAD {
                continue;
            }
            let segment = parse_segment(bytes, header)?;
            let end = segment.physical + segment.memory_size;
            for previous in headers[..index * PROGRAM_HEADER_SIZE].chunks_exact(PROGRAM_HEADER_SIZE)
            {
                if read32(previous, 0)? == PT_LOAD {
                    let earlier = parse_segment(bytes, previous)?;
                    if segment.physical < earlier.physical + earlier.memory_size
                        && earlier.physical < end
                    {
                        return None;
                    }
                }
            }
            first = first.min(segment.physical);
            last = last.max(end);
            valid_entry |= segment.executable
                && entry_phys >= segment.physical
                && entry_phys + 4 <= segment.physical + segment.contents.len() as u64;
        }
        if !valid_entry {
            return None;
        }
        let physical_base = first & !(PAGE - 1);
        let page_count = ((last.next_multiple_of(PAGE) - physical_base) / PAGE) as usize;
        Some(Self {
            bytes,
            headers,
            entry,
            physical_base,
            page_count,
        })
    }

    pub fn segments(&self) -> impl Iterator<Item = Segment<'image>> + '_ {
        self.headers
            .chunks_exact(PROGRAM_HEADER_SIZE)
            .filter_map(|header| {
                (read32(header, 0)? == PT_LOAD)
                    .then(|| parse_segment(self.bytes, header))
                    .flatten()
            })
    }
}

fn parse_segment<'image>(bytes: &'image [u8], header: &[u8]) -> Option<Segment<'image>> {
    let physical = read64(header, 24)?;
    let memory_size = read64(header, 40)?;
    let file_size = read64(header, 32)?;
    if !(PAGE..LOW_RAM_END).contains(&physical)
        || read64(header, 16)? != KSEG0 + physical
        || memory_size == 0
        || file_size > memory_size
        || physical.checked_add(memory_size)? > LOW_RAM_END
    {
        return None;
    }
    let start = usize::try_from(read64(header, 8)?).ok()?;
    let contents = bytes.get(start..start.checked_add(usize::try_from(file_size).ok()?)?)?;
    Some(Segment {
        physical,
        contents,
        memory_size,
        executable: read32(header, 4)? & PF_X != 0,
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
