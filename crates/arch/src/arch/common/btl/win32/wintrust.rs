//! Checked Generic Verify V2 file dispatch for the translated WinTrust ABI.
use super::*;

const GENERIC_VERIFY_V2: [u8; 16] = [
    0x6b, 0xc5, 0xaa, 0x00, 0x44, 0xcd, 0xd0, 0x11, 0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee,
];
const PROVIDER_UNKNOWN: u32 = 0x800b_0001;
const SUBJECT_FORM_UNKNOWN: u32 = 0x800b_0003;
const SUBJECT_NOT_TRUSTED: u32 = 0x800b_0004;
const NO_SIGNATURE: u32 = 0x800b_0100;
const E_INVALIDARG: u32 = 0x8007_0057;
const E_HANDLE: u32 = 0x8007_0006;
const MAX_VERIFICATION_BYTES: usize = 16 * 1024 * 1024;

fn hresult(error: u32) -> u32 {
    if error == 0 {
        SUBJECT_NOT_TRUSTED
    } else {
        (error & 0xffff) | 0x8007_0000
    }
}

fn embedded_signature(
    length: u64,
    mut read_at: impl FnMut(u64, usize) -> Result<Vec<u8>, u32>,
) -> Result<Option<core::ops::Range<u64>>, u32> {
    let mut exact = |offset: u64, count: usize| {
        if offset
            .checked_add(count as u64)
            .is_none_or(|end| end > length)
        {
            return Err(SUBJECT_FORM_UNKNOWN);
        }
        let bytes = read_at(offset, count).map_err(|status| hresult(status_error(status)))?;
        if bytes.len() != count {
            return Err(SUBJECT_FORM_UNKNOWN);
        }
        Ok(bytes)
    };
    let dos = exact(0, 64)?;
    if &dos[..2] != b"MZ" {
        return Err(SUBJECT_FORM_UNKNOWN);
    }
    let dword =
        |bytes: &[u8], offset| u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
    let nt = u64::from(dword(&dos, 60));
    if nt < 64 {
        return Err(SUBJECT_FORM_UNKNOWN);
    }
    let header = exact(nt, 24)?;
    if &header[..4] != b"PE\0\0" {
        return Err(SUBJECT_FORM_UNKNOWN);
    }
    let optional = exact(
        nt + 24,
        usize::from(u16::from_le_bytes([header[20], header[21]])),
    )?;
    let directory_base = match optional.get(..2) {
        Some([0x0b, 1]) => 96,
        Some([0x0b, 2]) => 112,
        _ => return Err(SUBJECT_FORM_UNKNOWN),
    };
    if optional.len() < directory_base {
        return Err(SUBJECT_FORM_UNKNOWN);
    }
    if dword(&optional, directory_base - 4) <= 4 {
        return Ok(None);
    }
    let directory = directory_base + 4 * 8;
    if optional.len() < directory + 8 {
        return Err(SUBJECT_FORM_UNKNOWN);
    }
    let mut offset = u64::from(dword(&optional, directory));
    let size = u64::from(dword(&optional, directory + 4));
    if size == 0 && offset == 0 {
        return Ok(None);
    }
    let end = offset + size;
    if offset % 8 != 0 || offset < u64::from(dword(&optional, 60)) || end > length || size < 8 {
        return Err(SUBJECT_FORM_UNKNOWN);
    }
    let mut signature = None;
    for _ in 0..256 {
        if offset == end {
            return Ok(signature);
        }
        if end - offset < 8 {
            return Err(SUBJECT_FORM_UNKNOWN);
        }
        let certificate = exact(offset, 8)?;
        let size = u64::from(dword(&certificate, 0));
        if size < 8 || size.next_multiple_of(8) > end - offset {
            return Err(SUBJECT_FORM_UNKNOWN);
        }
        if size > 8 && certificate[4..] == [0, 2, 2, 0] && signature.is_none() {
            signature = Some(offset + 8..offset + size);
        }
        offset += size.next_multiple_of(8);
    }
    Err(SUBJECT_FORM_UNKNOWN)
}

fn verify(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    action: u64,
    data: u64,
) -> Result<u32, u32> {
    if action == 0 || read(&mut image.memory, action, 16).map_err(hresult)? != GENERIC_VERIFY_V2 {
        return Err(PROVIDER_UNKNOWN);
    }
    let x64 = image.thread.context.mode == DecodeMode::X64;
    let (width, data_size, choice_at, file_at, action_at, state_at) = if x64 {
        (8, 80, 32, 40, 48, 56)
    } else {
        (4, 48, 20, 24, 28, 32)
    };
    let field = |image: &mut GuestImage, base: u64, offset: u64, width: usize| {
        word(
            &mut image.memory,
            base.checked_add(offset).ok_or(E_INVALIDARG)?,
            width,
        )
        .map_err(hresult)
    };
    if data == 0 || field(image, data, 0, 4)? < data_size {
        return Err(E_INVALIDARG);
    }
    let state_action = field(image, data, action_at, 4)?;
    let state = field(image, data, state_at, width)?;
    if state_action == 2 {
        return if state == 0 { Ok(0) } else { Err(E_HANDLE) };
    }
    if state_action > 1 || (state_action == 1 && state != 0) {
        return Err(E_INVALIDARG);
    }
    if field(image, data, choice_at, 4)? != 1 {
        return Err(SUBJECT_FORM_UNKNOWN);
    }
    let file = field(image, data, file_at, width)?;
    if file == 0 || field(image, file, 0, 4)? < (width * 4) as u64 {
        return Err(E_INVALIDARG);
    }
    let supplied = field(image, file, (2 * width) as u64, width)?;
    let abi = if x64 {
        GuestAbi::X86_64
    } else {
        GuestAbi::X86_32
    };
    let handle = if supplied != 0 {
        supplied
    } else {
        let path = field(image, file, width as u64, width)?;
        if path == 0 {
            return Err(E_INVALIDARG);
        }
        let path = string(&mut image.memory, path, true).map_err(hresult)?;
        if path.is_empty() || named_pipe_name(&path).is_some() {
            return Err(SUBJECT_FORM_UNKNOWN);
        }
        let path = directory::path(image, &path).map_err(|error| match error {
            ApiError::Windows(code) => hresult(code),
            _ => E_INVALIDARG,
        })?;
        directory::open_file(
            image,
            services,
            abi,
            &path,
            directory::FileOpen {
                access: 0x8000_0000,
                share: 1,
                disposition: 1,
                options: 0x60,
                attributes: 0,
                object_attributes: 0x40,
            },
        )
        .map_err(hresult)?
        .0
    };
    let result = match services.retain_file_mapping(Some(handle), false) {
        Ok((mapping, length)) => {
            let signature = embedded_signature(length, |offset, size| {
                services.read_file_mapping(mapping, offset, size)
            });
            let verdict = signature.and_then(|signature| {
                if signature.is_none() {
                    return Err(NO_SIGNATURE);
                }
                let length = usize::try_from(length)
                    .ok()
                    .filter(|&len| len <= MAX_VERIFICATION_BYTES)
                    .ok_or(SUBJECT_NOT_TRUSTED)?;
                let mut bytes = Vec::new();
                bytes.try_reserve_exact(length).map_err(|_| hresult(8))?;
                while bytes.len() < length {
                    let count = (length - bytes.len()).min(64 * 1024);
                    let chunk = services
                        .read_file_mapping(mapping, bytes.len() as u64, count)
                        .map_err(|status| hresult(status_error(status)))?;
                    if chunk.len() != count {
                        return Err(SUBJECT_FORM_UNKNOWN);
                    }
                    bytes.extend_from_slice(&chunk);
                }
                let signature = embedded_signature(length as u64, |offset, count| {
                    Ok(bytes[offset as usize..offset as usize + count].to_vec())
                })?
                .ok_or(NO_SIGNATURE)?;
                Err(services
                    .check_pe_signature(&bytes, signature.start as usize..signature.end as usize))
            });
            services.release_file_mapping(mapping);
            verdict
        }
        Err(status) => Err(hresult(status_error(status))),
    };
    if supplied == 0 {
        services.call(abi, Service::Close, &[handle], &mut image.memory);
    }
    result
}

pub(super) fn invoke(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    name: &str,
    args: &[u64],
) -> Result<u64, ApiError> {
    match name {
        "WinVerifyTrust" | "WinVerifyTrustEx" => verify(image, services, args[1], args[2])
            .map(u64::from)
            .map_err(|status| ApiError::Hresult(status, "WinTrust file verification")),
        "WTHelperProvDataFromStateData" => Ok(0),
        _ => Err(ApiError::Unsupported),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspects_pe_security_directory_without_granting_trust() {
        for (magic, base) in [(0x10bu16, 96), (0x20b, 112)] {
            let mut file = [0u8; 0x210];
            let opt = 88;
            file[..2].copy_from_slice(b"MZ");
            file[60] = 64;
            file[64..68].copy_from_slice(b"PE\0\0");
            file[84] = (base + 128) as u8;
            file[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
            file[opt + base - 4] = 16;
            let probe = |file: &[u8]| {
                embedded_signature(file.len() as u64, |offset, size| {
                    Ok(file[offset as usize..offset as usize + size].to_vec())
                })
            };
            assert_eq!(probe(&file), Ok(None));
            let directory = opt + base + 32;
            file[directory..directory + 4].copy_from_slice(&0x200u32.to_le_bytes());
            file[directory + 4] = 16;
            file[0x200] = 12;
            file[0x205] = 2;
            file[0x206] = 2;
            assert_eq!(probe(&file), Ok(Some(0x208..0x20c)));
            file[0x200] = 17;
            assert_eq!(probe(&file), Err(SUBJECT_FORM_UNKNOWN));
        }
    }
}
