extern crate alloc;

use super::png::Image;
use alloc::vec;
use alloc::vec::Vec;

#[derive(Debug)]
pub enum DecodeError {
    Truncated,
    Unsupported,
}

pub(crate) struct DirectoryEntry {
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) bit_count: u8,
    pub(crate) payload: Vec<u8>,
    hotspot: (u16, u16),
}

impl DirectoryEntry {
    fn area(&self) -> u64 {
        u64::from(self.width) * u64::from(self.height)
    }

    fn quality(&self) -> u8 {
        if self.payload.get(0..4) == Some(&[0x89, 0x50, 0x4E, 0x47]) {
            32
        } else {
            self.bit_count
        }
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    bytes
        .get(offset..offset + 2)
        .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    bytes
        .get(offset..offset + 4)
        .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

pub(crate) fn directory_entries(bytes: &[u8]) -> Result<Vec<DirectoryEntry>, DecodeError> {
    if bytes.len() < 6 || bytes[0..2] != [0, 0] {
        return Err(DecodeError::Unsupported);
    }
    let type_id = read_u16(bytes, 2).ok_or(DecodeError::Truncated)?;
    if type_id != 1 && type_id != 2 {
        return Err(DecodeError::Unsupported);
    }
    let count = read_u16(bytes, 4).ok_or(DecodeError::Truncated)? as usize;
    if count == 0 || count > 64 {
        return Err(DecodeError::Unsupported);
    }

    let mut entries = Vec::with_capacity(count);
    for index in 0..count {
        let header_offset = 6 + index * 16;
        let width = *bytes.get(header_offset).ok_or(DecodeError::Truncated)? as u32;
        let width = if width == 0 { 256 } else { width };
        let height = *bytes.get(header_offset + 1).ok_or(DecodeError::Truncated)? as u32;
        let height = if height == 0 { 256 } else { height };
        let bit_count = *bytes.get(header_offset + 6).ok_or(DecodeError::Truncated)?;
        let size = read_u32(bytes, header_offset + 8).ok_or(DecodeError::Truncated)? as usize;
        let offset = read_u32(bytes, header_offset + 12).ok_or(DecodeError::Truncated)? as usize;
        let end = offset.checked_add(size).ok_or(DecodeError::Truncated)?;
        let payload = bytes
            .get(offset..end)
            .ok_or(DecodeError::Truncated)?
            .to_vec();
        entries.push(DirectoryEntry {
            width,
            height,
            bit_count,
            payload,
            hotspot: if type_id == 2 {
                (
                    read_u16(bytes, header_offset + 4).ok_or(DecodeError::Truncated)?,
                    read_u16(bytes, header_offset + 6).ok_or(DecodeError::Truncated)?,
                )
            } else {
                (0, 0)
            },
        });
    }
    Ok(entries)
}

pub(crate) fn decode_bmp(payload: &[u8]) -> Result<Image, DecodeError> {
    let header_size = read_u32(payload, 0).ok_or(DecodeError::Truncated)? as usize;
    let word = |offset| read_u16(payload, offset).ok_or(DecodeError::Truncated);
    let dword = |offset| read_u32(payload, offset).ok_or(DecodeError::Truncated);
    let (width, stored_height, planes, bit_count, palette_stride, colors_used) = match header_size {
        12 => (
            u32::from(word(4)?),
            u32::from(word(6)?),
            word(8)?,
            word(10)?,
            3,
            0,
        ),
        40 | 52 | 56 | 108 | 124 => {
            if dword(16)? != 0 {
                return Err(DecodeError::Unsupported);
            }
            (
                dword(4)?,
                dword(8)?,
                word(12)?,
                word(14)?,
                4,
                dword(32)? as usize,
            )
        }
        _ => return Err(DecodeError::Unsupported),
    };
    if !(1..=256).contains(&width)
        || !(2..=512).contains(&stored_height)
        || stored_height % 2 != 0
        || planes != 1
    {
        return Err(DecodeError::Unsupported);
    }
    let height = stored_height / 2;
    let pixel_stride = (width as usize * bit_count as usize).div_ceil(32) * 4;
    let mask_stride = (width as usize).div_ceil(32) * 4;
    let pixel_bytes = pixel_stride * height as usize;
    let palette_limit = match bit_count {
        1 | 4 | 8 => 1usize << bit_count,
        24 | 32 => 0,
        _ => return Err(DecodeError::Unsupported),
    };
    let palette_colors = if colors_used == 0 {
        palette_limit
    } else {
        colors_used
    };
    if palette_colors > palette_limit {
        return Err(DecodeError::Unsupported);
    }
    let palette_offset = header_size;
    let pixel_offset = palette_offset + palette_colors * palette_stride;
    let mask_offset = pixel_offset + pixel_bytes;
    if payload.len() < mask_offset + mask_stride * height as usize {
        return Err(DecodeError::Truncated);
    }
    let mut pixels = vec![0u8; width as usize * height as usize * 4];
    for y in 0..height as usize {
        let source_row = pixel_offset + y * pixel_stride;
        let destination_row = (height as usize - y - 1) * width as usize * 4;
        for x in 0..width as usize {
            let (blue, green, red, alpha) = match bit_count {
                32 => {
                    let offset = source_row + x * 4;
                    let bytes = payload
                        .get(offset..offset + 4)
                        .ok_or(DecodeError::Truncated)?;
                    (bytes[0], bytes[1], bytes[2], bytes[3])
                }
                24 => {
                    let offset = source_row + x * 3;
                    let bytes = payload
                        .get(offset..offset + 3)
                        .ok_or(DecodeError::Truncated)?;
                    (bytes[0], bytes[1], bytes[2], 255)
                }
                bit_count @ (1 | 4 | 8) => {
                    let byte_offset = source_row + x * bit_count as usize / 8;
                    let byte = *payload.get(byte_offset).ok_or(DecodeError::Truncated)?;
                    let shift = 8 - bit_count as u32 - (x as u32 * bit_count as u32 % 8);
                    let index = ((byte >> shift) as usize) & ((1u32 << bit_count) as usize - 1);
                    if index >= palette_colors {
                        return Err(DecodeError::Unsupported);
                    }
                    let offset = palette_offset + index * palette_stride;
                    let palette = &payload[offset..offset + 3];
                    (palette[0], palette[1], palette[2], 255)
                }
                _ => return Err(DecodeError::Unsupported),
            };
            let mask_offset_x = mask_offset + y * mask_stride + x / 8;
            let mask_bit =
                *payload.get(mask_offset_x).ok_or(DecodeError::Truncated)? & (0x80 >> (x % 8));
            let alpha = if bit_count == 32 {
                if alpha == 0 && mask_bit == 0 {
                    255
                } else {
                    alpha
                }
            } else if mask_bit == 0 {
                255
            } else {
                0
            };
            let destination = destination_row + x * 4;
            pixels[destination] = red;
            pixels[destination + 1] = green;
            pixels[destination + 2] = blue;
            pixels[destination + 3] = alpha;
        }
    }
    Ok(Image {
        width,
        height,
        pixels,
    })
}

#[allow(dead_code)]
pub fn decode_ico(bytes: &[u8]) -> Result<Image, DecodeError> {
    let mut selected = None;
    let mut selected_area = 0u64;
    let mut selected_quality = 0u8;
    for entry in directory_entries(bytes)? {
        let area = entry.area();
        let quality = entry.quality();
        if (quality, area) <= (selected_quality, selected_area) {
            continue;
        }
        let image = if entry.payload.get(0..4) == Some(&[0x89, 0x50, 0x4E, 0x47]) {
            match super::png::decode_png(&entry.payload) {
                Ok(image) => image,
                Err(_) => continue,
            }
        } else {
            match decode_bmp(&entry.payload) {
                Ok(image) => image,
                Err(_) => continue,
            }
        };
        selected = Some(image);
        selected_area = area;
        selected_quality = quality;
    }
    selected.ok_or(DecodeError::Unsupported)
}

#[allow(dead_code)]
pub fn decode_ico_preferred(bytes: &[u8], preferred_size: u32) -> Result<Image, DecodeError> {
    decode_preferred(bytes, preferred_size).map(|(image, _)| image)
}

#[allow(dead_code)]
pub fn decode_cur_preferred(
    bytes: &[u8],
    preferred_size: u32,
) -> Result<(Image, (u16, u16)), DecodeError> {
    if read_u16(bytes, 2) != Some(2) {
        return Err(DecodeError::Unsupported);
    }
    decode_preferred(bytes, preferred_size)
}

fn decode_preferred(bytes: &[u8], preferred_size: u32) -> Result<(Image, (u16, u16)), DecodeError> {
    let mut selected = None;
    let mut selected_distance = u32::MAX;
    let mut selected_quality = 0u8;
    let mut selected_area = 0u64;
    for entry in directory_entries(bytes)? {
        let distance = entry.width.abs_diff(preferred_size) + entry.height.abs_diff(preferred_size);
        let area = entry.area();
        let quality = entry.quality();
        let better = distance < selected_distance
            || (distance == selected_distance
                && (quality > selected_quality
                    || (quality == selected_quality && area > selected_area)));
        if !better {
            continue;
        }
        let image = if entry.payload.get(0..4) == Some(&[0x89, 0x50, 0x4E, 0x47]) {
            match super::png::decode_png(&entry.payload) {
                Ok(image) => image,
                Err(_) => continue,
            }
        } else {
            match decode_bmp(&entry.payload) {
                Ok(image) => image,
                Err(_) => continue,
            }
        };
        selected = Some((image, entry.hotspot));
        selected_distance = distance;
        selected_quality = quality;
        selected_area = area;
    }
    selected.ok_or(DecodeError::Unsupported)
}

#[cfg(test)]
mod tests {
    #[test]
    fn decodes_win7_flag_ico() {
        let bytes = include_bytes!("../../../assets/windows7/icons/shell32/ICON34_1.ico");
        match super::decode_ico(bytes) {
            Ok(image) => assert!(image.width > 0 && image.height > 0),
            Err(error) => panic!("flag ICO decode failed: {error:?}"),
        }
    }
}
