//! Read-only BitLocker FVE v2 volume access for fully encrypted AES-CBC volumes.

use alloc::{vec, vec::Vec};
use core::ops::Range;

use crate::crypto::cipher::{Aes128, Aes256};
use crate::crypto::hash::{sha256, Sha256};
use ntoskrnl::native_exports::crc32;

const SIGNATURE: &[u8; 8] = b"-FVE-FS-";
const FORMAT_ID: &[u8; 16] = b"\x3b\xd6\x67\x49\x29\x2e\xd8\x4a\x83\x99\xf6\xa3\x39\xe3\xd0\x01";
const METADATA_REGION: u64 = 64 * 1024;
const CBC_128: u16 = 0x8002;
const CBC_256: u16 = 0x8003;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Io,
    NotBitLocker,
    UnsupportedFormat,
    InvalidMetadata,
    InvalidRecoveryPassword,
    ProtectorUnavailable,
    WrongPassword,
    InvalidRead,
}

pub enum Password<'a> {
    User(&'a str),
    Recovery(&'a str),
}

enum Cipher {
    Aes128(Aes128),
    Aes256(Aes256),
}

struct Secret<const N: usize>([u8; N]);

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            // Keep the overwrite even after the secret's last use.
            unsafe { core::ptr::write_volatile(byte, 0) };
        }
    }
}

/// A decrypted, sector-addressable view over an immutable FVE volume.
/// CBC provides confidentiality. Authentication applies to the keys and
/// metadata, and the filesystem must validate the contents of data sectors.
pub struct Volume<R> {
    read_at: R,
    cipher: Cipher,
    volume_size: u64,
    sector_size: usize,
    metadata_offsets: [u64; 3],
    relocated: Range<u64>,
    fat_to_go: bool,
}

impl<R: FnMut(u64, &mut [u8]) -> bool> Volume<R> {
    /// Open a volume using a callback that fills the entire requested byte range.
    /// Byte zero is the start of the BitLocker partition. The backing source must
    /// remain immutable and the callback must return false for incomplete reads.
    pub fn unlock(mut read_at: R, source_size: u64, password: Password<'_>) -> Result<Self, Error> {
        let mut boot = [0; 512];
        if source_size < boot.len() as u64 {
            return Err(Error::NotBitLocker);
        }
        if !read_at(0, &mut boot) {
            return Err(Error::Io);
        }
        let (guid_offset, fat_to_go) = match &boot[3..11] {
            value if value == SIGNATURE => (160, false),
            b"MSWIN4.1" => (424, true),
            _ => return Err(Error::NotBitLocker),
        };
        if &boot[guid_offset..guid_offset + 16] != FORMAT_ID {
            return Err(if fat_to_go {
                Error::NotBitLocker
            } else {
                Error::UnsupportedFormat
            });
        }

        let sector_size = le16(&boot, 11)? as usize;
        if !matches!(sector_size, 512 | 4096) {
            return Err(Error::UnsupportedFormat);
        }
        let table_start = guid_offset + 16;
        let offsets = [
            le64(&boot, table_start)?,
            le64(&boot, table_start + 8)?,
            le64(&boot, table_start + 16)?,
        ];
        let (protector, initial_hash) = initial_hash(password)?;
        let mut error = Error::Io;
        for (index, offset) in offsets.into_iter().enumerate() {
            if offset == 0
                || offset % sector_size as u64 != 0
                || !range_within(offset, METADATA_REGION, source_size)
                || offsets[..index].contains(&offset)
            {
                continue;
            }
            let mut header = [0; 64];
            if !read_at(offset, &mut header) {
                continue;
            }
            let size = usize::from(le16(&header, 8)?) * 16;
            if &header[..8] != SIGNATURE || size < 112 || (size + 88) as u64 > METADATA_REGION {
                error = Error::InvalidMetadata;
                continue;
            }
            if le16(&header, 10)? != 2 {
                return Err(Error::UnsupportedFormat);
            }
            let mut block = vec![0; size + 88];
            if !read_at(offset, &mut block) {
                continue;
            }

            match parse_metadata(
                &block,
                size,
                &offsets,
                source_size,
                sector_size,
                protector,
                &initial_hash,
            ) {
                Ok((cipher, volume_size, relocated)) => {
                    return Ok(Self {
                        read_at,
                        cipher,
                        volume_size,
                        sector_size,
                        metadata_offsets: offsets,
                        relocated,
                        fat_to_go,
                    });
                }
                // Intact metadata copies normally contain identical protectors.
                Err(
                    e @ (Error::WrongPassword
                    | Error::UnsupportedFormat
                    | Error::ProtectorUnavailable),
                ) => {
                    return Err(e);
                }
                Err(e) => error = e,
            }
        }
        Err(error)
    }

    pub fn sector_size(&self) -> usize {
        self.sector_size
    }

    pub fn sector_count(&self) -> u64 {
        self.volume_size / self.sector_size as u64
    }

    /// True for the FAT format with the BitLocker To Go discovery volume.
    pub fn has_to_go_discovery_volume(&self) -> bool {
        self.fat_to_go
    }

    /// Read one or more aligned logical sectors. Reserved metadata areas read as zero.
    pub fn read_sectors(&mut self, first_sector: u64, data: &mut [u8]) -> Result<(), Error> {
        let sector_size = self.sector_size as u64;
        let start = first_sector
            .checked_mul(sector_size)
            .ok_or(Error::InvalidRead)?;
        if data.len() % self.sector_size != 0
            || !range_within(start, data.len() as u64, self.volume_size)
        {
            return Err(Error::InvalidRead);
        }
        for (index, sector) in data.chunks_exact_mut(self.sector_size).enumerate() {
            let logical = start + index as u64 * sector_size;
            let physical = if logical < self.relocated.end - self.relocated.start {
                self.relocated.start + logical
            } else if self.relocated.contains(&logical)
                || self
                    .metadata_offsets
                    .iter()
                    .any(|&offset| (offset..offset + METADATA_REGION).contains(&logical))
            {
                sector.fill(0);
                continue;
            } else {
                logical
            };
            if !(self.read_at)(physical, sector) {
                return Err(Error::Io);
            }
            self.cipher.decrypt_sector(physical, sector);
        }
        Ok(())
    }
}

fn parse_metadata(
    block: &[u8],
    size: usize,
    offsets: &[u64; 3],
    source_size: u64,
    sector_size: usize,
    protector: u16,
    initial: &Secret<32>,
) -> Result<(Cipher, u64, Range<u64>), Error> {
    let validation = &block[size..];
    if &block[..8] != SIGNATURE
        || usize::from(le16(block, 8)?) * 16 != size
        || le16(block, 10)? != 2
        || le16(validation, 0)? < 88
        || le16(validation, 2)? != 2
        || le32(validation, 4)? != crc32::compute(0, &block[..size])
        || le32(block, 68)? != 1
        || le32(block, 72)? != 48
        || le32(block, 64)? != le32(block, 76)?
    {
        return Err(Error::InvalidMetadata);
    }
    if le16(block, 12)? != 4 || le16(block, 14)? != 4 {
        return Err(Error::UnsupportedFormat);
    }
    for (index, &offset) in offsets.iter().enumerate() {
        if offset != le64(block, 32 + index * 8)? {
            return Err(Error::InvalidMetadata);
        }
    }
    let method = le16(block, 100)?;
    if !matches!(method, CBC_128 | CBC_256) {
        return Err(Error::UnsupportedFormat);
    }
    let volume_size = le64(block, 16)?;
    let sector_size = sector_size as u64;
    if volume_size == 0 || volume_size % sector_size != 0 || volume_size > source_size {
        return Err(Error::InvalidMetadata);
    }

    let entries_end = 64 + usize::try_from(le32(block, 64)?).map_err(|_| Error::InvalidMetadata)?;
    let mut entries = block
        .get(112..entries_end)
        .filter(|_| entries_end <= size)
        .ok_or(Error::InvalidMetadata)?;
    let mut relocation = None;
    let mut fvek = None;
    let mut protectors = Vec::new();
    while let Some((role, value, data)) = next_entry(&mut entries)? {
        match (role, value) {
            (2, 8) if le16(data, 26)? == protector => protectors.push(data),
            (3, 5) if fvek.is_none() => fvek = Some(data),
            (15, 15) if relocation.is_none() => relocation = Some(data),
            (3, 5) | (15, 15) => return Err(Error::InvalidMetadata),
            _ => {}
        }
    }
    let fvek = fvek.ok_or(Error::InvalidMetadata)?;
    let relocation = relocation.ok_or(Error::InvalidMetadata)?;
    let moved_at = le64(relocation, 0)?;
    let moved_size = le64(relocation, 8)?;
    if moved_at != le64(block, 56)?
        || moved_size != u64::from(le32(block, 28)?) * sector_size
        || moved_size == 0
        || moved_at % sector_size != 0
        || moved_at < moved_size
        || !range_within(moved_at, moved_size, volume_size)
    {
        return Err(Error::InvalidMetadata);
    }
    let moved_end = moved_at + moved_size;
    for (index, &offset) in offsets.iter().enumerate() {
        if offset < moved_size
            || offset % sector_size != 0
            || !range_within(offset, METADATA_REGION, volume_size)
            || (offset < moved_end && moved_at < offset + METADATA_REGION)
            || offsets[..index]
                .iter()
                .any(|&other| other.abs_diff(offset) < METADATA_REGION)
        {
            return Err(Error::InvalidMetadata);
        }
    }

    let mut validation_entry = &validation[8..];
    let (role, value, validation_hash) =
        next_entry(&mut validation_entry)?.ok_or(Error::InvalidMetadata)?;
    if (role, value) != (0, 5) || !validation_entry.is_empty() {
        return Err(Error::InvalidMetadata);
    }
    if protectors.is_empty() {
        return Err(Error::ProtectorUnavailable);
    }
    for entry in protectors {
        let Some(vmk) = unlock_vmk(&entry[28..], protector, initial)? else {
            continue;
        };
        let vmk_cipher = Aes256::new(plain_key(&vmk, 0x2003)?);
        let hash = unwrap_key::<44>(&vmk_cipher, validation_hash).ok_or(Error::InvalidMetadata)?;
        if plain_key::<32, 44>(&hash, 0x2005)? != &sha256(&block[..size]) {
            return Err(Error::InvalidMetadata);
        }
        let cipher = match method {
            CBC_128 => {
                let key = unwrap_key::<28>(&vmk_cipher, fvek).ok_or(Error::InvalidMetadata)?;
                Cipher::Aes128(Aes128::new(plain_key(&key, u32::from(method))?))
            }
            CBC_256 => {
                let key = unwrap_key::<44>(&vmk_cipher, fvek).ok_or(Error::InvalidMetadata)?;
                Cipher::Aes256(Aes256::new(plain_key(&key, u32::from(method))?))
            }
            _ => unreachable!(),
        };
        return Ok((cipher, volume_size, moved_at..moved_end));
    }
    Err(Error::WrongPassword)
}

fn unlock_vmk(
    mut properties: &[u8],
    protector: u16,
    initial: &Secret<32>,
) -> Result<Option<Secret<44>>, Error> {
    let mut salt = None;
    let mut wrapped = None;
    while let Some((role, value, data)) = next_entry(&mut properties)? {
        match (role, value) {
            (0, 3) if salt.is_none() => {
                let expected = if protector == 0x0800 { 0x1000 } else { 0x1001 };
                if le32(data, 0)? != expected {
                    return Err(Error::UnsupportedFormat);
                }
                salt = data.get(4..20);
            }
            (0, 5) if wrapped.is_none() => wrapped = Some(data),
            (0, 3) | (0, 5) => return Err(Error::InvalidMetadata),
            _ => {}
        }
    }
    let salt = salt.ok_or(Error::InvalidMetadata)?;
    let wrapped = wrapped
        .filter(|data| data.len() == 72)
        .ok_or(Error::InvalidMetadata)?;

    let mut input = Secret([0; 88]);
    input.0[32..64].copy_from_slice(&initial.0);
    input.0[64..80].copy_from_slice(salt);
    for count in 0..0x100000u64 {
        input.0[80..].copy_from_slice(&count.to_le_bytes());
        let digest = Secret(sha256(&input.0));
        input.0[..32].copy_from_slice(&digest.0);
    }
    let cipher = Aes256::new(input.0[..32].try_into().unwrap());
    Ok(unwrap_key(&cipher, wrapped))
}

fn initial_hash(password: Password<'_>) -> Result<(u16, Secret<32>), Error> {
    match password {
        Password::User(password) => {
            let mut hash = Sha256::new();
            for unit in password.encode_utf16() {
                hash.update(&unit.to_le_bytes());
            }
            let first = Secret(hash.finalize());
            Ok((0x2000, Secret(sha256(&first.0))))
        }
        Password::Recovery(password) => {
            let mut key = Secret([0; 16]);
            let mut groups = password.split('-');
            for pair in key.0.chunks_exact_mut(2) {
                let group = groups
                    .next()
                    .filter(|group| group.len() == 6)
                    .ok_or(Error::InvalidRecoveryPassword)?;
                let mut number = 0;
                for digit in group.bytes() {
                    if !digit.is_ascii_digit() {
                        return Err(Error::InvalidRecoveryPassword);
                    }
                    number = number * 10 + u32::from(digit - b'0');
                }
                if number % 11 != 0 || number / 11 > u32::from(u16::MAX) {
                    return Err(Error::InvalidRecoveryPassword);
                }
                pair.copy_from_slice(&((number / 11) as u16).to_le_bytes());
            }
            if groups.next().is_some() {
                return Err(Error::InvalidRecoveryPassword);
            }
            Ok((0x0800, Secret(sha256(&key.0))))
        }
    }
}

// FVE uses the fixed CCM profile with a 12-byte nonce, a 16-byte tag,
// a 3-byte length field and no associated data.
fn unwrap_key<const N: usize>(cipher: &Aes256, wrapped: &[u8]) -> Option<Secret<N>> {
    if wrapped.len() != 28 + N {
        return None;
    }
    let mut counter = [0; 16];
    counter[0] = 2;
    counter[1..13].copy_from_slice(&wrapped[..12]);
    let mut tag_mask = counter;
    cipher.encrypt_block(&mut tag_mask);

    let mut mac = counter;
    mac[0] = 0x3a;
    mac[13..].copy_from_slice(&(N as u32).to_be_bytes()[1..]);
    cipher.encrypt_block(&mut mac);
    let mut plaintext = Secret([0; N]);
    for (i, chunk) in plaintext.0.chunks_mut(16).enumerate() {
        counter[13..].copy_from_slice(&((i + 1) as u32).to_be_bytes()[1..]);
        let mut stream = counter;
        cipher.encrypt_block(&mut stream);
        for (j, output) in chunk.iter_mut().enumerate() {
            *output = wrapped[28 + 16 * i + j] ^ stream[j];
            mac[j] ^= *output;
        }
        cipher.encrypt_block(&mut mac);
    }

    let mut mismatch = 0;
    for i in 0..16 {
        mismatch |= wrapped[12 + i] ^ mac[i] ^ tag_mask[i];
    }
    (mismatch == 0).then_some(plaintext)
}

fn plain_key<const K: usize, const N: usize>(
    plain: &Secret<N>,
    method: u32,
) -> Result<&[u8; K], Error> {
    if le32(&plain.0, 0)? as usize != N
        || le16(&plain.0, 4)? != 1
        || le16(&plain.0, 6)? != 0
        || le32(&plain.0, 8)? != method
    {
        return Err(Error::InvalidMetadata);
    }
    plain.0[12..].try_into().map_err(|_| Error::InvalidMetadata)
}

impl Cipher {
    fn encrypt(&self, block: &mut [u8; 16]) {
        match self {
            Self::Aes128(cipher) => cipher.encrypt_block(block),
            Self::Aes256(cipher) => cipher.encrypt_block(block),
        }
    }

    fn decrypt_sector(&self, offset: u64, sector: &mut [u8]) {
        let mut previous = u128::from(offset).to_le_bytes();
        self.encrypt(&mut previous);
        for bytes in sector.chunks_exact_mut(16) {
            let block: &mut [u8; 16] = bytes.try_into().unwrap();
            let encrypted = *block;
            match self {
                Self::Aes128(cipher) => cipher.decrypt_block(block),
                Self::Aes256(cipher) => cipher.decrypt_block(block),
            }
            for (byte, chain) in block.iter_mut().zip(previous) {
                *byte ^= chain;
            }
            previous = encrypted;
        }
    }
}

fn next_entry<'a>(bytes: &mut &'a [u8]) -> Result<Option<(u16, u16, &'a [u8])>, Error> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let size = usize::from(le16(bytes, 0)?);
    if size < 8 || size > bytes.len() {
        return Err(Error::InvalidMetadata);
    }
    let (entry, rest) = bytes.split_at(size);
    *bytes = rest;
    Ok(Some((le16(entry, 2)?, le16(entry, 4)?, &entry[8..])))
}

fn range_within(start: u64, size: u64, limit: u64) -> bool {
    start.checked_add(size).is_some_and(|end| end <= limit)
}

fn le16(bytes: &[u8], offset: usize) -> Result<u16, Error> {
    Ok(u16::from_le_bytes(field(bytes, offset)?))
}

fn le32(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(field(bytes, offset)?))
}

fn le64(bytes: &[u8], offset: usize) -> Result<u64, Error> {
    Ok(u64::from_le_bytes(field(bytes, offset)?))
}

fn field<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], Error> {
    bytes
        .get(offset..offset + N)
        .and_then(|field| field.try_into().ok())
        .ok_or(Error::InvalidMetadata)
}
