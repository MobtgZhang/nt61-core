use super::super::{
    allocate, catalog, free, invoke, read, resources, status_error, word, ApiError, GuestImage,
    GuestServices, MAX_BUFFER, READ, WRITE,
};
use super::{State, MAX_IMAGES};
use alloc::vec::Vec;

const BITMAP_HANDLE_BASE: u64 = 0x4d00_0000;
const MAX_BITMAPS: usize = 256;
const MAX_STORED_PIXELS: usize = 2 * 1024 * 1024;
const MAX_DIMENSION: usize = 32_768;
const INVALID_BITMAP: u32 = 13;
const LR_LOADFROMFILE: u32 = 0x0010;
const LR_CREATEDIBSECTION: u32 = 0x2000;
const CLR_DEFAULT: u32 = 0xff00_0000;
const ADD_FAILED: u64 = u32::MAX as u64;

pub(in super::super) struct Bitmap {
    pub(in super::super) width: usize,
    pub(in super::super) height: usize,
    pub(in super::super) colors: Vec<u32>,
}

pub(super) struct Bitmaps {
    next_handle: u64,
    objects: Vec<(u64, Bitmap)>,
}

impl Bitmaps {
    pub(super) fn new() -> Self {
        Self {
            next_handle: BITMAP_HANDLE_BASE,
            objects: Vec::new(),
        }
    }

    fn insert(&mut self, bitmap: Bitmap) -> Result<u64, ApiError> {
        let pixels: usize = self
            .objects
            .iter()
            .map(|(_, object)| object.colors.len())
            .sum();
        if self.objects.len() >= MAX_BITMAPS
            || pixels + bitmap.colors.len() > MAX_STORED_PIXELS
            || self.next_handle >= BITMAP_HANDLE_BASE + 0x0100_0000
        {
            return Err(1816u32.into());
        }
        self.objects.try_reserve(1).map_err(|_| 8u32)?;
        let handle = self.next_handle;
        self.next_handle += 1;
        self.objects.push((handle, bitmap));
        Ok(handle)
    }

    pub(super) fn delete(&mut self, handle: u64) -> bool {
        let Some(index) = self.objects.iter().position(|(id, _)| *id == handle) else {
            return false;
        };
        self.objects.swap_remove(index);
        true
    }

    pub(super) fn get(&self, handle: u64) -> Option<&Bitmap> {
        self.objects
            .iter()
            .find(|(id, _)| *id == handle)
            .map(|(_, bitmap)| bitmap)
    }
}

pub(super) struct ImageEntry {
    pub(super) index: u32,
    colors_and_mask: Vec<u32>,
}

fn bitmap_bytes(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    path: u64,
) -> Result<Vec<u8>, ApiError> {
    let create = catalog::find("kernel32.dll", "CreateFileW").ok_or(ApiError::Unsupported)?;
    let fetch = catalog::find("kernel32.dll", "ReadFile").ok_or(ApiError::Unsupported)?;
    let close = catalog::find("kernel32.dll", "CloseHandle").ok_or(ApiError::Unsupported)?;
    let handle = invoke(image, create, &[path, 0x8000_0000, 1, 0, 3, 0, 0], services)?;
    let result = (|| -> Result<Vec<u8>, ApiError> {
        let length = services.file_size(handle).map_err(status_error)?;
        if !(54..=MAX_BUFFER as u64).contains(&length) {
            return Err(INVALID_BITMAP.into());
        }
        let scratch = allocate(image, 0, length + 4, READ | WRITE)?;
        let count = scratch + length;
        let contents = (|| {
            invoke(image, fetch, &[handle, scratch, length, count, 0], services)?;
            if word(&mut image.memory, count, 4)? != length {
                return Err(INVALID_BITMAP.into());
            }
            Ok(read(&mut image.memory, scratch, length as usize)?)
        })();
        free(image, scratch)?;
        contents
    })();
    let closed = invoke(image, close, &[handle], services);
    let bytes = result?;
    closed?;
    Ok(bytes)
}

fn decode_bitmap(bytes: &[u8], file: bool) -> Option<Bitmap> {
    let field = |offset: usize| -> Option<u32> {
        Some(u32::from_le_bytes(
            bytes.get(offset..offset + 4)?.try_into().ok()?,
        ))
    };
    let dib = if file {
        if bytes.get(..2)? != b"BM" {
            return None;
        }
        14
    } else {
        0
    };
    let header = usize::try_from(field(dib)?).ok()?;
    if !matches!(header, 40 | 52 | 56 | 108 | 124) || field(dib + 16)? != 0 {
        return None;
    }
    let width = usize::try_from(field(dib + 4)? as i32).ok()?;
    let signed_height = field(dib + 8)? as i32;
    let height = signed_height.unsigned_abs() as usize;
    let planes_and_depth = field(dib + 12)?;
    let depth = (planes_and_depth >> 16) as usize;
    if planes_and_depth as u16 != 1
        || !matches!(depth, 1 | 4 | 8 | 24)
        || !(1..=MAX_DIMENSION).contains(&width)
        || !(1..=MAX_DIMENSION).contains(&height)
    {
        return None;
    }
    let pixels = width.checked_mul(height)?;
    if pixels > MAX_STORED_PIXELS {
        return None;
    }
    let palette_used = usize::try_from(field(dib + 32)?).ok()?;
    let indexed = depth <= 8;
    let palette_size = if indexed && palette_used == 0 {
        1 << depth
    } else {
        palette_used
    };
    if (indexed && palette_size > 1 << depth) || palette_size > MAX_STORED_PIXELS {
        return None;
    }
    let palette_end = dib + header + palette_size * 4;
    let palette = bytes.get(dib + header..palette_end)?;
    let offset = if file {
        usize::try_from(field(10)?).ok()?
    } else {
        palette_end
    };
    if offset < palette_end {
        return None;
    }
    let stride = (width * depth).div_ceil(32) * 4;
    let rows = bytes.get(offset..offset.checked_add(stride.checked_mul(height)?)?)?;
    let mut colors = Vec::new();
    colors.try_reserve_exact(pixels).ok()?;
    for row in 0..height {
        let source = if signed_height < 0 {
            row
        } else {
            height - row - 1
        };
        let row_data = &rows[source * stride..(source + 1) * stride];
        for column in 0..width {
            let color = if indexed {
                let bit = column * depth;
                let index =
                    (usize::from(row_data[bit / 8]) >> (8 - depth - bit % 8)) & ((1 << depth) - 1);
                palette.get(index * 4..index * 4 + 3)?
            } else {
                &row_data[column * 3..column * 3 + 3]
            };
            colors.push(u32::from_le_bytes([color[2], color[1], color[0], 0]));
        }
    }
    Some(Bitmap {
        width,
        height,
        colors,
    })
}

pub(in super::super) fn load_bitmap(
    image: &mut GuestImage,
    args: &[u64],
    services: &mut dyn GuestServices,
) -> Result<u64, ApiError> {
    let flags = args[5] as u32;
    if flags & !(LR_LOADFROMFILE | LR_CREATEDIBSECTION) != 0 {
        return Err(120u32.into());
    }
    let from_file = flags & LR_LOADFROMFILE != 0;
    let bytes = if from_file {
        if args[0] != 0 {
            return Err(87u32.into());
        }
        bitmap_bytes(image, services, args[1])?
    } else {
        resources::template(image, services, args[0], 2, args[1], MAX_BUFFER)?
    };
    let bitmap = decode_bitmap(&bytes, from_file).ok_or(INVALID_BITMAP)?;
    let width = if args[3] == 0 {
        bitmap.width
    } else {
        args[3] as u32 as usize
    };
    let height = if args[4] == 0 {
        bitmap.height
    } else {
        args[4] as u32 as usize
    };
    image
        .win32
        .gui
        .bitmaps
        .insert(resize_bitmap(bitmap, width, height)?)
}

fn resize_bitmap(bitmap: Bitmap, width: usize, height: usize) -> Result<Bitmap, ApiError> {
    if (width, height) == (bitmap.width, bitmap.height) {
        return Ok(bitmap);
    }
    if !(1..=MAX_DIMENSION).contains(&width)
        || !(1..=MAX_DIMENSION).contains(&height)
        || width * height > MAX_STORED_PIXELS
    {
        return Err(87u32.into());
    }
    let mut colors = Vec::new();
    colors.try_reserve_exact(width * height).map_err(|_| 8u32)?;
    for row in 0..height {
        let source = row * bitmap.height / height * bitmap.width;
        for column in 0..width {
            colors.push(bitmap.colors[source + column * bitmap.width / width]);
        }
    }
    Ok(Bitmap {
        width,
        height,
        colors,
    })
}

pub(super) fn add_masked(state: &mut State, list: u64, bitmap: u64, key: u32) -> u64 {
    let Some(bitmap) = state
        .bitmaps
        .objects
        .iter()
        .find(|(handle, _)| *handle == bitmap)
        .map(|(_, object)| object)
    else {
        return ADD_FAILED;
    };
    let stored: usize = state
        .image_lists
        .iter()
        .flat_map(|list| &list.entries)
        .map(|entry| entry.colors_and_mask.len())
        .sum();
    let Some(list) = state
        .image_lists
        .iter_mut()
        .find(|entry| entry.handle == list)
    else {
        return ADD_FAILED;
    };
    let width = list.width as usize;
    let height = list.height as usize;
    if bitmap.height != height
        || !bitmap.width.is_multiple_of(width)
        || stored + bitmap.colors.len() > MAX_STORED_PIXELS
    {
        return ADD_FAILED;
    }
    let count = bitmap.width / width;
    if list.count as usize + count > MAX_IMAGES as usize || list.entries.try_reserve(count).is_err()
    {
        return ADD_FAILED;
    }
    let Ok(entries) = masked_entries(bitmap, width, list.count, list.masked, key) else {
        return ADD_FAILED;
    };
    let first = list.count;
    list.count += count as u32;
    list.entries.extend(entries);
    u64::from(first)
}

fn masked_entries(
    bitmap: &Bitmap,
    width: usize,
    first: u32,
    masked: bool,
    key: u32,
) -> Result<Vec<ImageEntry>, alloc::collections::TryReserveError> {
    let key = if key == CLR_DEFAULT {
        bitmap.colors[0]
    } else {
        key & 0x00ff_ffff
    };
    let count = bitmap.width / width;
    let mut entries = Vec::new();
    entries.try_reserve_exact(count)?;
    for index in 0..count {
        let mut colors_and_mask = Vec::new();
        colors_and_mask.try_reserve_exact(width * bitmap.height)?;
        let start = index * width;
        for row in bitmap.colors.chunks_exact(bitmap.width) {
            colors_and_mask.extend(row[start..start + width].iter().map(|&color| {
                if masked && color == key {
                    0
                } else {
                    0xff00_0000 | color
                }
            }));
        }
        entries.push(ImageEntry {
            index: first + index as u32,
            colors_and_mask,
        });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn indexed_resource() -> [u8; 56] {
        let mut dib = [0; 56];
        dib[..4].copy_from_slice(&40u32.to_le_bytes());
        dib[4..8].copy_from_slice(&4u32.to_le_bytes());
        dib[8..12].copy_from_slice(&2u32.to_le_bytes());
        dib[12..16].copy_from_slice(&[1, 0, 4, 0]);
        dib[32..36].copy_from_slice(&2u32.to_le_bytes());
        dib[40..48].copy_from_slice(&[0xff, 0, 0xff, 0, 0, 0, 0xff, 0]);
        dib[48..].copy_from_slice(&[0x10, 0x01, 0, 0, 0x01, 0x10, 0, 0]);
        dib
    }

    #[test]
    fn indexed_strip_decodes_top_down_and_copies_each_masked_tile() {
        let bytes = indexed_resource();
        let bitmap = decode_bitmap(&bytes, false).unwrap();
        let entries = masked_entries(&bitmap, 2, 3, true, CLR_DEFAULT).unwrap();
        assert_eq!(entries[0].index, 3);
        assert_eq!(entries[0].colors_and_mask, [0, 0xff00_00ff, 0xff00_00ff, 0]);
        assert_eq!(entries[1].index, 4);
        assert_eq!(entries[1].colors_and_mask, [0xff00_00ff, 0, 0, 0xff00_00ff]);
        assert_eq!(bitmap.colors[0], 0xff00ff);
        let solid = masked_entries(&bitmap, 2, 0, false, 0xff00ff).unwrap();
        assert_eq!(solid[0].colors_and_mask[0], 0xffff_00ff);
    }

    #[test]
    fn indexed_bitmap_rejects_truncation_bad_palette_indexes_and_invalid_file_offset() {
        let mut bytes = indexed_resource();
        for length in 0..bytes.len() {
            assert!(decode_bitmap(&bytes[..length], false).is_none());
        }
        bytes[48] = 0x20;
        assert!(decode_bitmap(&bytes, false).is_none());
        let mut file = [0; 70];
        file[..2].copy_from_slice(b"BM");
        file[14..].copy_from_slice(&indexed_resource());
        file[10..14].copy_from_slice(&61u32.to_le_bytes());
        assert!(decode_bitmap(&file, true).is_none());
        file[10..14].copy_from_slice(&62u32.to_le_bytes());
        assert!(decode_bitmap(&file, true).is_some());
    }

    #[test]
    fn bgr24_bitmap_decodes_padded_rows_and_signed_height() {
        let mut file = [0; 62];
        file[..2].copy_from_slice(b"BM");
        file[10..14].copy_from_slice(&54u32.to_le_bytes());
        file[14..18].copy_from_slice(&40u32.to_le_bytes());
        file[18..22].copy_from_slice(&1u32.to_le_bytes());
        file[22..26].copy_from_slice(&2i32.to_le_bytes());
        file[26..30].copy_from_slice(&[1, 0, 24, 0]);
        file[54..].copy_from_slice(&[0xff, 0, 0, 0xa5, 0, 0, 0xff, 0xa5]);
        assert_eq!(
            decode_bitmap(&file, true).unwrap().colors,
            [0x0000ff, 0xff0000]
        );
        file[22..26].copy_from_slice(&(-2i32).to_le_bytes());
        assert_eq!(
            decode_bitmap(&file, true).unwrap().colors,
            [0xff0000, 0x0000ff]
        );
        assert!(decode_bitmap(&file[..61], true).is_none());
    }
}
