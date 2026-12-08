use super::*;

const IO_CHUNK: usize = 65536;
const FILE_NOT_FOUND: u32 = 2;

pub(super) fn invoke(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    name: &str,
    args: &[u64],
) -> Result<u64, ApiError> {
    let section = optional_string(image, args[0])?;
    let key = optional_string(image, args[1])?;
    let writing = name == "WritePrivateProfileStringW";
    let reading_string = name == "GetPrivateProfileStringW";
    let value = if writing || reading_string {
        optional_string(image, args[2])?
    } else {
        None
    };
    let file = if reading_string { args[5] } else { args[3] };
    if writing && section.is_none() && key.is_none() && value.is_none() {
        return Ok(0);
    }
    let file = optional_string(image, file)?.unwrap_or_else(|| String::from("win.ini"));
    if file.is_empty() {
        return Err(INVALID_PARAMETER.into());
    }
    let path = if file.contains(['\\', '/', ':']) {
        directory::path(image, &file)?
    } else {
        alloc::format!("C:\\Windows\\{file}")
    };
    let abi = if image.thread.context.mode == DecodeMode::X86 {
        GuestAbi::X86_32
    } else {
        GuestAbi::X86_64
    };
    let section = section.as_deref();
    let key = key.as_deref();
    if writing {
        let section = section
            .filter(|section| !section.trim().is_empty())
            .ok_or(INVALID_PARAMETER)?;
        let disposition = if key.is_some() && value.is_some() {
            3
        } else {
            1
        };
        let result = with_file(
            image,
            services,
            abi,
            &path,
            true,
            disposition,
            |io, image, services| {
                let bytes = io.read_all(image, services)?;
                let profile = Profile::decode(&bytes)?;
                let updated = profile.edit(section, key, value.as_deref());
                if updated != profile.text {
                    let updated = profile.encode(&updated)?;
                    io.replace(image, services, &updated, bytes.len())?;
                }
                Ok(1)
            },
        );
        return match result {
            Err(FILE_NOT_FOUND) if disposition == 1 => Ok(1),
            result => Ok(result?),
        };
    }

    let profile = match with_file(
        image,
        services,
        abi,
        &path,
        false,
        1,
        |io, image, services| Profile::decode(&io.read_all(image, services)?),
    ) {
        Ok(profile) => profile,
        Err(code) => {
            error(image, code);
            Profile {
                text: String::new(),
                encoding: Encoding::Ansi,
            }
        }
    };
    let lines = profile.text.split_inclusive('\n');
    match (section, key) {
        (Some(section), Some(key)) => {
            let entry = section_lines(lines, section)
                .filter_map(entry)
                .find(|(name, _)| matches_name(name, key))
                .map(|(_, value)| unquote(value));
            if reading_string {
                let default = value.as_deref().unwrap_or_default().trim_end_matches(' ');
                write_output(
                    image,
                    args[3],
                    args[4],
                    entry.unwrap_or(default).encode_utf16().collect(),
                    false,
                )
            } else {
                Ok(u64::from(entry.and_then(integer).unwrap_or(args[2] as u32)))
            }
        }
        _ if !reading_string => Ok(u64::from(args[2] as u32)),
        _ => {
            let mut output = Vec::new();
            let names: Vec<_> = match section {
                Some(section) => section_lines(lines, section)
                    .filter_map(entry)
                    .map(|(name, _)| name)
                    .collect(),
                None => lines.filter_map(header).collect(),
            };
            for name in names {
                output.extend(name.encode_utf16().chain([0]));
            }
            write_output(image, args[3], args[4], output, true)
        }
    }
}

fn optional_string(image: &mut GuestImage, address: u64) -> Result<Option<String>, u32> {
    (address != 0)
        .then(|| string(&mut image.memory, address, true))
        .transpose()
}

fn header(line: &str) -> Option<&str> {
    let body = line.trim_start().strip_prefix('[')?;
    Some(body.split_once(']')?.0.trim())
}

fn entry(line: &str) -> Option<(&str, &str)> {
    let line = line.trim();
    if line.starts_with(';') {
        return None;
    }
    let (name, value) = line.split_once('=')?;
    Some((name.trim_end(), value.trim_start()))
}

fn matches_name(name: &str, query: &str) -> bool {
    nt61_boot_types::unicode::eq_ignore_case(name, query.trim())
}

fn section_lines<'a>(
    lines: impl Iterator<Item = &'a str>,
    section: &'a str,
) -> impl Iterator<Item = &'a str> {
    lines
        .skip_while(move |line| !header(line).is_some_and(|name| matches_name(name, section)))
        .skip(1)
        .take_while(|line| header(line).is_none())
}

fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .or_else(|| {
            value
                .strip_prefix('\'')
                .and_then(|value| value.strip_suffix('\''))
        })
        .unwrap_or(value)
}

fn integer(value: &str) -> Option<u32> {
    let negative = value.starts_with('-');
    let value = value.strip_prefix(['-', '+']).unwrap_or(value);
    let (radix, digits) = match value.as_bytes() {
        [b'0', b'x' | b'X', ..] => (16, &value[2..]),
        _ => (10, value),
    };
    let mut digits = digits.chars().map_while(|digit| digit.to_digit(radix));
    let first = digits.next()?;
    let number = digits.fold(first, |number, digit| {
        number.wrapping_mul(radix).wrapping_add(digit)
    });
    Some(if negative {
        number.wrapping_neg()
    } else {
        number
    })
}

fn write_output(
    image: &mut GuestImage,
    address: u64,
    size: u64,
    mut units: Vec<u16>,
    multi: bool,
) -> Result<u64, ApiError> {
    let capacity = size as u32 as usize;
    if capacity == 0 {
        return Ok(0);
    }
    let mut length = units.len().min(capacity - 1);
    if multi && (units.is_empty() || units.len() >= capacity) {
        length = units.len().min(capacity.saturating_sub(2));
        units.truncate(length);
        if capacity >= 2 {
            units.push(0);
        }
    } else {
        units.truncate(length);
    }
    units.push(0);
    let bytes: Vec<_> = units.into_iter().flat_map(u16::to_le_bytes).collect();
    if address == 0 || !image.memory.write_virt(address, &bytes) {
        return Err(NOACCESS.into());
    }
    Ok(length as u64)
}

#[derive(Clone, Copy)]
enum Encoding {
    Ansi,
    Utf16Le,
    Utf16Be,
}

struct Profile {
    text: String,
    encoding: Encoding,
}

impl Profile {
    fn decode(bytes: &[u8]) -> Result<Self, u32> {
        let (encoding, units) = match bytes {
            [0xff, 0xfe, body @ ..] | [0xfe, 0xff, body @ ..] => {
                if body.len() % 2 != 0 {
                    return Err(1113);
                }
                let little_endian = bytes[0] == 0xff;
                let units = body
                    .chunks_exact(2)
                    .map(|pair| {
                        let pair = [pair[0], pair[1]];
                        if little_endian {
                            u16::from_le_bytes(pair)
                        } else {
                            u16::from_be_bytes(pair)
                        }
                    })
                    .collect::<Vec<_>>();
                (
                    if little_endian {
                        Encoding::Utf16Le
                    } else {
                        Encoding::Utf16Be
                    },
                    units,
                )
            }
            _ => (
                Encoding::Ansi,
                bytes.iter().copied().map(nls::decode_ansi).collect(),
            ),
        };
        Ok(Self {
            text: String::from_utf16(&units).map_err(|_| 1113u32)?,
            encoding,
        })
    }

    fn encode(&self, text: &str) -> Result<Vec<u8>, u32> {
        match self.encoding {
            Encoding::Ansi => text
                .encode_utf16()
                .map(|unit| nls::encode_ansi(unit).ok_or(1113))
                .collect(),
            Encoding::Utf16Le => Ok([0xfeff]
                .into_iter()
                .chain(text.encode_utf16())
                .flat_map(u16::to_le_bytes)
                .collect()),
            Encoding::Utf16Be => Ok([0xfeff]
                .into_iter()
                .chain(text.encode_utf16())
                .flat_map(u16::to_be_bytes)
                .collect()),
        }
    }

    fn edit(&self, section: &str, key: Option<&str>, value: Option<&str>) -> String {
        let lines: Vec<_> = self.text.split_inclusive('\n').collect();
        let mut output = String::with_capacity(self.text.len());
        let start = lines
            .iter()
            .position(|line| header(line).is_some_and(|name| matches_name(name, section)));
        if let Some(start) = start {
            let end = lines[start + 1..]
                .iter()
                .position(|line| header(line).is_some())
                .map_or(lines.len(), |index| start + 1 + index);
            output.extend(lines[..start].iter().copied());
            if let Some(key) = key {
                output.push_str(lines[start]);
                let mut found = false;
                for line in &lines[start + 1..end] {
                    if !found && entry(line).is_some_and(|(name, _)| matches_name(name, key)) {
                        found = true;
                        if let Some(value) = value {
                            append_setting(&mut output, key, value);
                        }
                    } else {
                        output.push_str(line);
                    }
                }
                if let Some(value) = value.filter(|_| !found) {
                    append_setting(&mut output, key, value);
                }
            }
            output.extend(lines[end..].iter().copied());
        } else {
            output.push_str(&self.text);
            if let (Some(key), Some(value)) = (key, value) {
                terminate_line(&mut output);
                output.push('[');
                output.push_str(section);
                output.push_str("]\r\n");
                append_setting(&mut output, key, value);
            }
        }
        output
    }
}

fn terminate_line(output: &mut String) {
    if !output.is_empty() && !output.ends_with('\n') {
        output.push_str("\r\n");
    }
}

fn append_setting(output: &mut String, key: &str, value: &str) {
    terminate_line(output);
    output.push_str(key);
    output.push('=');
    output.push_str(value);
    output.push_str("\r\n");
}

struct FileIo {
    abi: GuestAbi,
    handle: u64,
    scratch: u64,
}

fn with_file<T>(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    abi: GuestAbi,
    path: &str,
    writing: bool,
    disposition: u64,
    action: impl FnOnce(&FileIo, &mut GuestImage, &mut dyn GuestServices) -> Result<T, u32>,
) -> Result<T, u32> {
    let (handle, _) = directory::open_file(
        image,
        services,
        abi,
        path,
        directory::FileOpen {
            access: if writing { 0xc000_0000 } else { 0x8000_0000 },
            share: u32::from(!writing),
            disposition,
            options: 0x60,
            attributes: 0x80,
            object_attributes: 0x40,
        },
    )?;
    let result = (|| {
        let scratch = allocate(image, 0, (IO_CHUNK + 16) as u64, READ | WRITE)?;
        let result = action(
            &FileIo {
                abi,
                handle,
                scratch,
            },
            image,
            services,
        );
        let release = free(image, scratch);
        result.and_then(|value| release.map(|_| value))
    })();
    let close = match services.call(abi, Service::Close, &[handle], &mut image.memory) {
        ServiceResult::Return(0) => Ok(()),
        ServiceResult::Return(status) => Err(status_error(status)),
        _ => Err(120),
    };
    result.and_then(|value| close.map(|_| value))
}

impl FileIo {
    fn transfer(
        &self,
        image: &mut GuestImage,
        services: &mut dyn GuestServices,
        service: Service,
        count: usize,
    ) -> Result<usize, u32> {
        let args = [
            self.handle,
            0,
            0,
            0,
            self.scratch,
            self.scratch + 16,
            count as u64,
            0,
            0,
        ];
        let width = if self.abi == GuestAbi::X86_32 { 4 } else { 8 };
        match services.call(self.abi, service, &args, &mut image.memory) {
            ServiceResult::Return(0) => {
                let transferred = word(&mut image.memory, self.scratch + width as u64, width)?;
                if transferred > count as u64 {
                    return Err(1117);
                }
                Ok(transferred as usize)
            }
            ServiceResult::Return(0xc000_0011) if service == Service::ReadFile => Ok(0),
            ServiceResult::Return(status) => Err(status_error(status)),
            _ => Err(120),
        }
    }

    fn read_all(
        &self,
        image: &mut GuestImage,
        services: &mut dyn GuestServices,
    ) -> Result<Vec<u8>, u32> {
        let mut bytes = Vec::new();
        loop {
            let count = self.transfer(image, services, Service::ReadFile, IO_CHUNK)?;
            if bytes.len() + count > MAX_BUFFER {
                return Err(223);
            }
            bytes.extend(read(&mut image.memory, self.scratch + 16, count)?);
            if count < IO_CHUNK {
                return Ok(bytes);
            }
        }
    }

    fn replace(
        &self,
        image: &mut GuestImage,
        services: &mut dyn GuestServices,
        bytes: &[u8],
        old_len: usize,
    ) -> Result<(), u32> {
        if bytes.len() > MAX_BUFFER {
            return Err(223);
        }
        services
            .seek_file(self.handle, 0, 0, i64::MAX as u64)
            .map_err(file_seek_error)?;
        let mut offset = 0;
        while offset < bytes.len() {
            let end = (offset + IO_CHUNK).min(bytes.len());
            if !image
                .memory
                .write_virt(self.scratch + 16, &bytes[offset..end])
            {
                return Err(NOACCESS);
            }
            let count = self.transfer(image, services, Service::WriteFile, end - offset)?;
            if count == 0 {
                return Err(1117);
            }
            offset += count;
        }
        if bytes.len() < old_len {
            services
                .set_end_of_file(self.handle)
                .map_err(status_error)?;
        }
        Ok(())
    }
}
