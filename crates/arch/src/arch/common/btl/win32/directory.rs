//! Process-owned FindFirst/FindNext cursors over copied mounted-volume data.
use super::*;

struct Search {
    handle: u64,
    entries: Vec<nt61::DirectoryEntry>,
    position: usize,
}
#[derive(Default)]
pub(super) struct State {
    searches: Vec<Search>,
    next: u32,
}

pub(super) struct FileOpen {
    pub access: u32,
    pub share: u32,
    pub disposition: u64,
    pub options: u64,
    pub attributes: u32,
    pub object_attributes: u64,
}

pub(super) fn open_file(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    abi: GuestAbi,
    path: &str,
    request: FileOpen,
) -> Result<(u64, u64), u32> {
    let length = path.encode_utf16().count() * 2;
    if length > 32000 {
        return Err(INVALID_PARAMETER);
    }
    let scratch = allocate(image, 0, (length + 130) as u64, READ | WRITE)?;
    let width = if abi == GuestAbi::X86_32 { 4 } else { 8 };
    let result = (|| {
        let memory = &mut image.memory;
        let iosb = scratch + 48;
        let unicode_string = scratch + 64;
        let output = scratch + 96;
        let buffer = scratch + 128;
        put(memory, scratch, (width * 6) as u64, 4)?;
        put(memory, scratch + (width * 2) as u64, unicode_string, width)?;
        put(
            memory,
            scratch + (width * 3) as u64,
            request.object_attributes,
            4,
        )?;
        put(memory, unicode_string, length as u64, 2)?;
        put(memory, unicode_string + 2, (length + 2) as u64, 2)?;
        put(memory, unicode_string + width as u64, buffer, width)?;
        write_string(memory, buffer, path, true)?;
        let args = [
            output,
            u64::from(request.access),
            scratch,
            iosb,
            0,
            u64::from(request.attributes),
            u64::from(request.share),
            request.disposition,
            request.options,
            0,
            0,
        ];
        match services.call(abi, Service::CreateFile, &args, memory) {
            ServiceResult::Return(0) => Ok((
                word(memory, output, width)?,
                word(memory, iosb + width as u64, width)?,
            )),
            ServiceResult::Return(0xc000_0035) if request.disposition == 2 => Err(80),
            ServiceResult::Return(status) => Err(status_error(status)),
            _ => Err(120),
        }
    })();
    free(image, scratch)?;
    result
}

pub(super) fn temp_file_name(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    abi: GuestAbi,
    args: &[u64],
    wide: bool,
) -> Result<u64, ApiError> {
    let directory = input(image, args[0], wide)?;
    if directory.is_empty() {
        return Err(3u32.into());
    }
    if directory.encode_utf16().count() > 246 {
        return Err(111u32.into());
    }
    let prefix: String = if args[1] == 0 {
        String::new()
    } else {
        input(image, args[1], wide)?.chars().take(3).collect()
    };
    if prefix
        .chars()
        .any(|character| character < ' ' || "\\/:<>\"|?*".contains(character))
    {
        return Err(123u32.into());
    }
    let unique = args[2] as u32;
    let mut number = unique as u16;
    if unique == 0 {
        let scratch = allocate(image, 0, 8, READ | WRITE)?;
        let time = match services.call(abi, Service::QuerySystemTime, &[scratch], &mut image.memory)
        {
            ServiceResult::Return(0) => word(&mut image.memory, scratch, 8),
            ServiceResult::Return(status) => Err(status_error(status)),
            _ => Err(120),
        };
        free(image, scratch)?;
        number = ((time? / 10_000) as u16).max(1);
    }
    let separator = if directory.ends_with(['\\', '/']) {
        ""
    } else {
        "\\"
    };
    let output = args[3];
    for _ in 0..u16::MAX {
        let name = alloc::format!("{directory}{separator}{prefix}{number:X}.TMP");
        let bytes = if wide {
            name.encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>()
        } else {
            name.encode_utf16()
                .map(|unit| nls::encode_ansi(unit).ok_or(1113u32))
                .chain([Ok(0)])
                .collect::<Result<Vec<_>, _>>()?
        };
        if bytes.len() > if wide { 520 } else { 260 } {
            return Err(111u32.into());
        }
        if !image.memory.probe_write(output, bytes.len()) {
            return Err(NOACCESS.into());
        }
        if unique != 0 {
            if !image.memory.write_virt(output, &bytes) {
                return Err(NOACCESS.into());
            }
            return Ok(u64::from(unique));
        }
        let full_path = path(image, &name)?;
        match open_file(
            image,
            services,
            abi,
            &full_path,
            FileOpen {
                access: 0x4000_0000,
                share: 0,
                disposition: 2,
                options: 0x60,
                attributes: 0x80,
                object_attributes: 0x40,
            },
        ) {
            Ok((handle, _)) => {
                match services.call(abi, Service::Close, &[handle], &mut image.memory) {
                    ServiceResult::Return(0) => {
                        if !image.memory.write_virt(output, &bytes) {
                            return Err(NOACCESS.into());
                        }
                        return Ok(u64::from(number));
                    }
                    ServiceResult::Return(status) => return Err(status_error(status).into()),
                    _ => return Err(120u32.into()),
                }
            }
            Err(80) => number = number.wrapping_add(1).max(1),
            Err(error) => return Err(error.into()),
        }
    }
    Err(80u32.into())
}

pub(super) fn path(image: &mut GuestImage, input: &str) -> Result<String, ApiError> {
    let input = input.replace('/', "\\");
    if input.starts_with("\\\\") || input.starts_with("\\?\\") {
        return Err(120u32.into());
    }
    if input.as_bytes().get(1..3) == Some(b":\\") {
        return Ok(input);
    }
    // Drive-relative and rooted paths need per-drive current-directory state.
    if input.contains(':') || input.starts_with('\\') {
        return Err(120u32.into());
    }
    let directory = current_directory(image)?;
    Ok(alloc::format!(
        "{}\\{input}",
        directory.trim_end_matches('\\')
    ))
}

fn current_directory_descriptor(image: &mut GuestImage) -> Result<(u64, u64), ApiError> {
    let x86 = image.thread.context.mode == DecodeMode::X86;
    let width = if x86 { 4 } else { 8 };
    let parameters = word(
        &mut image.memory,
        image.peb + if x86 { 0x10 } else { 0x20 },
        width,
    )?;
    let descriptor = parameters
        .checked_add(if x86 { 0x24 } else { 0x38 })
        .ok_or(NOACCESS)?;
    let pointer = word(&mut image.memory, descriptor + width as u64, width)?;
    Ok((descriptor, pointer))
}

fn current_directory(image: &mut GuestImage) -> Result<String, ApiError> {
    let (descriptor, pointer) = current_directory_descriptor(image)?;
    let len = word(&mut image.memory, descriptor, 2)? as usize;
    let capacity = word(&mut image.memory, descriptor + 2, 2)? as usize;
    if len == 0 || len % 2 != 0 || len > capacity {
        return Err(INVALID_PARAMETER.into());
    }
    let bytes = read(&mut image.memory, pointer, len)?;
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .collect();
    String::from_utf16(&units).map_err(|_| 1113u32.into())
}

pub(super) fn get_current_directory(
    image: &mut GuestImage,
    args: &[u64],
    wide: bool,
) -> Result<u64, ApiError> {
    let directory = current_directory(image)?;
    let directory = if directory.len() > 3 {
        directory.trim_end_matches('\\')
    } else {
        &directory
    };
    let count = directory.encode_utf16().count();
    if (args[0] as u32 as usize) <= count {
        return Ok((count + 1) as u64);
    }
    let bytes = encode_path(directory, wide)?;
    if !image.memory.probe_write(args[1], bytes.len()) || !image.memory.write_virt(args[1], &bytes)
    {
        return Err(NOACCESS.into());
    }
    Ok(count as u64)
}

pub(super) fn set_current_directory(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    abi: GuestAbi,
    address: u64,
    wide: bool,
) -> Result<u64, ApiError> {
    let input = input(image, address, wide)?;
    if input.chars().any(|c| c < ' ' || "<>\"|?*".contains(c)) {
        return Err(123u32.into());
    }
    let mut path = resolve_full_path(image, &input)?;
    if path.len() > 3 && path.ends_with('\\') {
        path.pop();
    }
    if !path.as_bytes()[..2].eq_ignore_ascii_case(b"C:") {
        return Err(15u32.into());
    }
    if path.encode_utf16().count() >= 260 {
        return Err(206u32.into());
    }
    let mut stored_path = path.clone();
    if !stored_path.ends_with('\\') {
        stored_path.push('\\');
    }
    let bytes = encode_path(&stored_path, true)?;
    let (descriptor, pointer) = current_directory_descriptor(image)?;
    let capacity = word(&mut image.memory, descriptor + 2, 2)? as usize;
    if bytes.len() > capacity {
        return Err(206u32.into());
    }
    if !image.memory.probe_write(pointer, bytes.len()) || !image.memory.probe_write(descriptor, 2) {
        return Err(NOACCESS.into());
    }
    // Open an existing directory with FILE_TRAVERSE and SYNCHRONIZE, using
    // the caller's file token and the currently selected WOW64 filesystem view.
    let (handle, _) = open_file(
        image,
        services,
        abi,
        &path,
        FileOpen {
            access: 0x0010_0020,
            share: 3,
            disposition: 1,
            options: 0x21,
            attributes: 0,
            object_attributes: 0x40,
        },
    )
    .map_err(|error| if error == 2 { 3 } else { error })?;
    match services.call(abi, Service::Close, &[handle], &mut image.memory) {
        ServiceResult::Return(0) => (),
        ServiceResult::Return(status) => return Err(status_error(status).into()),
        _ => return Err(120u32.into()),
    }
    if !image.memory.write_virt(pointer, &bytes) {
        return Err(NOACCESS.into());
    }
    put(&mut image.memory, descriptor, (bytes.len() - 2) as u64, 2)?;
    Ok(1)
}

// The bounded initial matcher accepts literal names, '*' and '*.*'. Other
// DOS expressions require the volume's $UpCase/wildcard implementation.
pub(super) fn matches(pattern: &[u16], name: &[u16]) -> Result<bool, ApiError> {
    let star = b'*' as u16;
    let pattern = if pattern == [star, b'.' as u16, star] {
        &[b'*' as u16][..]
    } else {
        pattern
    };
    if pattern
        .iter()
        .any(|v| matches!(*v, 0x3f | 0x3c | 0x3e | 0x22))
    {
        return Err(120u32.into());
    }
    let fold = |input: &[u16]| -> Result<Vec<u16>, ApiError> {
        input
            .iter()
            .map(|&unit| nls::map_case(unit, true))
            .collect()
    };
    let pattern = fold(pattern)?;
    let name = fold(name)?;
    let mut row = vec![false; name.len() + 1];
    row[0] = true;
    for token in pattern {
        let mut next = vec![false; name.len() + 1];
        if token == star {
            next[0] = row[0];
            for i in 1..next.len() {
                next[i] = row[i] || next[i - 1];
            }
        } else {
            for i in 1..next.len() {
                next[i] = row[i - 1] && name[i - 1] == token;
            }
        }
        row = next;
    }
    Ok(row[name.len()])
}

fn input(image: &mut GuestImage, address: u64, wide: bool) -> Result<String, ApiError> {
    if wide {
        return Ok(string(&mut image.memory, address, true)?);
    }
    let mut units = Vec::new();
    for index in 0..32768 {
        let pointer = address.checked_add(index).ok_or(NOACCESS)?;
        let byte = word(&mut image.memory, pointer, 1)? as u8;
        if byte == 0 {
            return String::from_utf16(&units).map_err(|_| 1113u32.into());
        }
        units.push(nls::decode_ansi(byte));
    }
    Err(INVALID_PARAMETER.into())
}

fn resolve_full_path(image: &mut GuestImage, path: &str) -> Result<String, ApiError> {
    let path = path.replace('/', "\\");
    if path.is_empty() {
        return Err(123u32.into());
    }
    if path.starts_with("\\\\") {
        return Err(120u32.into());
    }
    let absolute = |path: &str| {
        path.as_bytes().get(1..3) == Some(b":\\") && path.as_bytes()[0].is_ascii_alphabetic()
    };
    let joined = if absolute(&path) {
        path
    } else {
        let cwd = current_directory(image)?;
        if !absolute(&cwd) {
            return Err(120u32.into());
        }
        if let Some(relative) = path.strip_prefix('\\') {
            alloc::format!("{}\\{relative}", &cwd[..2])
        } else {
            let relative = if path.as_bytes().get(1) == Some(&b':') {
                let drive = path.get(..2).ok_or(123u32)?;
                if !drive.eq_ignore_ascii_case(&cwd[..2]) {
                    return Err(120u32.into());
                }
                &path[2..]
            } else {
                &path
            };
            if relative.is_empty() {
                cwd
            } else {
                alloc::format!("{}\\{relative}", cwd.trim_end_matches('\\'))
            }
        }
    };
    let trailing = joined.ends_with('\\');
    let mut components = Vec::new();
    for component in joined[3..].split('\\') {
        match component {
            "" | "." => {}
            ".." => {
                components.pop();
            }
            part if part.ends_with([' ', '.']) || part.contains(':') => return Err(120u32.into()),
            part => components.push(part),
        }
    }
    let mut resolved = alloc::format!("{}{}", &joined[..3], components.join("\\"));
    if trailing && !resolved.ends_with('\\') {
        resolved.push('\\');
    }
    Ok(resolved)
}

fn encode_path(path: &str, wide: bool) -> Result<Vec<u8>, ApiError> {
    if wide {
        Ok(path
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect())
    } else {
        Ok(path
            .encode_utf16()
            .map(|unit| nls::encode_ansi(unit).ok_or(1113u32))
            .chain([Ok(0)])
            .collect::<Result<Vec<_>, _>>()?)
    }
}

pub(super) fn full_path_name(
    image: &mut GuestImage,
    args: &[u64],
    wide: bool,
) -> Result<u64, ApiError> {
    let input = input(image, args[0], wide)?;
    let resolved = resolve_full_path(image, &input)?;
    let leaf_units = if resolved.ends_with('\\') {
        None
    } else {
        resolved
            .rfind('\\')
            .map(|index| resolved[..=index].encode_utf16().count())
    };
    let unit = if wide { 2 } else { 1 };
    let units = resolved.encode_utf16().count() + 1;
    if (args[1] as u32 as usize) < units {
        return Ok(units as u64);
    }
    let bytes = encode_path(&resolved, wide)?;
    let ptr_width = if image.thread.context.mode == DecodeMode::X86 {
        4
    } else {
        8
    };
    let output = args[2];
    let file_part = args[3];
    let leaf_address = match leaf_units {
        Some(units) => output.checked_add((units * unit) as u64).ok_or(NOACCESS)?,
        None => 0,
    };
    if !image.memory.probe_write(output, bytes.len())
        || (file_part != 0 && !image.memory.probe_write(file_part, ptr_width))
    {
        return Err(NOACCESS.into());
    }
    if !image.memory.write_virt(output, &bytes) {
        return Err(NOACCESS.into());
    }
    if file_part != 0 {
        put(&mut image.memory, file_part, leaf_address, ptr_width)?;
    }
    Ok((units - 1) as u64)
}

pub(super) fn final_path_name(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    args: &[u64],
) -> Result<u64, ApiError> {
    const VOLUME_NAME_NONE: u32 = 4;
    const FILE_NAME_OPENED: u32 = 8;
    let flags = args[3] as u32;
    let volume = match flags & !FILE_NAME_OPENED {
        0 => true,
        VOLUME_NAME_NONE => false,
        1 | 2 => return Err(120u32.into()),
        _ => return Err(INVALID_PARAMETER.into()),
    };
    let path = services
        .file_handle_path(args[0], flags & FILE_NAME_OPENED != 0)
        .map_err(status_error)?;
    if path.as_bytes().get(1..3) != Some(b":\\") {
        return Err(120u32.into());
    }
    let output = if volume {
        alloc::format!("\\\\?\\{path}")
    } else {
        path[2..].into()
    };
    let bytes = encode_path(&output, true)?;
    let required = (bytes.len() / 2) as u64;
    if u64::from(args[2] as u32) < required {
        return Ok(required);
    }
    if !image.memory.write_virt(args[1], &bytes) {
        return Err(NOACCESS.into());
    }
    Ok(required - 1)
}

pub(super) fn path_name(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    abi: GuestAbi,
    args: &[u64],
    short: bool,
) -> Result<u64, ApiError> {
    let input = input(image, args[0], true)?.replace('/', "\\");
    if input.is_empty() {
        return Err(123u32.into());
    }
    let absolute = input.as_bytes().get(1..3) == Some(b":\\");
    let relative = !absolute && !input.starts_with('\\') && !input.contains(':');
    if !absolute && !relative {
        return Err(120u32.into());
    }
    let requested = input.trim_end_matches('\\');
    if relative
        && requested
            .split('\\')
            .any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(120u32.into());
    }
    let resolved = resolve_full_path(image, &input)?;
    let mut path = services
        .path_name(abi, &resolved, short)
        .map_err(status_error)?;
    if relative {
        let components = requested.split('\\').count();
        let offset = path
            .rmatch_indices('\\')
            .nth(components - 1)
            .ok_or(123u32)?
            .0
            + 1;
        path.drain(..offset);
    }
    if input.ends_with('\\') && !path.ends_with('\\') {
        path.push('\\');
    }
    let bytes = encode_path(&path, true)?;
    let required = (bytes.len() / 2) as u64;
    let capacity = u64::from(args[2] as u32);
    if required > capacity {
        return Ok(required);
    }
    if args[1] == 0 {
        return Err(INVALID_PARAMETER.into());
    }
    if !image.memory.write_virt(args[1], &bytes) {
        return Err(NOACCESS.into());
    }
    Ok(required - 1)
}

fn attribute_data(attributes: u32, times: [u64; 3], size: u64) -> [u8; 36] {
    let mut bytes = [0; 36];
    bytes[..4].copy_from_slice(&attributes.to_le_bytes());
    for (field, time) in bytes[4..28].chunks_exact_mut(8).zip(times) {
        field.copy_from_slice(&time.to_le_bytes());
    }
    bytes[28..32].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
    bytes[32..36].copy_from_slice(&(size as u32).to_le_bytes());
    bytes
}

fn output(
    image: &mut GuestImage,
    address: u64,
    entry: &nt61::DirectoryEntry,
    wide: bool,
) -> Result<(), ApiError> {
    if entry.name.len() > 259 || entry.name.contains(&0) {
        return Err(206u32.into());
    }
    let mut bytes = [0u8; 592]; // WIN32_FIND_DATAW is identical in both guest ABIs.
    bytes[..36].copy_from_slice(&attribute_data(
        entry.attributes,
        [entry.creation_time, entry.access_time, entry.write_time],
        entry.size,
    ));
    // Reparse tags and alternate (8.3) names are not captured by this backend.
    if entry.attributes & 0x400 != 0 {
        return Err(120u32.into());
    }
    let length = if wide {
        for (index, unit) in entry.name.iter().enumerate() {
            bytes[44 + index * 2..46 + index * 2].copy_from_slice(&unit.to_le_bytes());
        }
        592
    } else {
        for (index, unit) in entry.name.iter().enumerate() {
            bytes[44 + index] = nls::encode_ansi(*unit).ok_or(1113u32)?;
        }
        320
    };
    if !image.memory.write_virt(address, &bytes[..length]) {
        return Err(NOACCESS.into());
    }
    Ok(())
}

pub(super) fn invoke(
    image: &mut GuestImage,
    name: &str,
    a: &[u64],
    services: &mut dyn GuestServices,
) -> Result<u64, ApiError> {
    let wide = !name.ends_with('A');
    let copy = matches!(name, "CopyFileW" | "CopyFileExW");
    if copy || matches!(name, "MoveFileA" | "MoveFileW" | "MoveFileExW") {
        if name == "MoveFileExW" {
            const COPY_ALLOWED: u32 = 2;
            const DELAY_UNTIL_REBOOT: u32 = 4;
            let flags = a[2] as u32;
            let delayed = flags & DELAY_UNTIL_REBOOT != 0;
            if flags & !0x3f != 0
                || (a[1] == 0 && !delayed)
                || (delayed && flags & COPY_ALLOWED != 0)
            {
                return Err(INVALID_PARAMETER.into());
            }
            if flags != 0 {
                return Err(120u32.into());
            }
        }
        let overwrite = if name == "CopyFileExW" {
            const FAIL_IF_EXISTS: u32 = 1;
            let flags = a[5] as u32;
            if a[2] != 0 || flags & !FAIL_IF_EXISTS != 0 {
                return Err(120u32.into());
            }
            // This backend performs the copy synchronously while the guest
            // image is paused, so its private cancellation flag is stable.
            if a[4] != 0 && word(&mut image.memory, a[4], 4)? != 0 {
                return Err(1235u32.into()); // ERROR_REQUEST_ABORTED
            }
            flags & FAIL_IF_EXISTS == 0
        } else {
            a.get(2).is_none_or(|arg| *arg as u32 == 0)
        };
        let file_path = |image: &mut GuestImage, address| -> Result<String, ApiError> {
            let value = input(image, address, wide)?;
            if value.is_empty()
                || value.ends_with(['\\', '/'])
                || value.chars().enumerate().any(|(index, character)| {
                    character < ' '
                        || "<>\"|?*".contains(character)
                        || (character == ':' && index != 1)
                })
            {
                return Err(123u32.into());
            }
            let full = path(image, &value)?;
            if !full
                .as_bytes()
                .get(..3)
                .is_some_and(|drive| drive.eq_ignore_ascii_case(b"C:\\"))
            {
                return Err(120u32.into());
            }
            Ok(full)
        };
        let source = file_path(image, a[0])?;
        let destination = file_path(image, a[1])?;
        let abi = if image.thread.context.mode == DecodeMode::X86 {
            GuestAbi::X86_32
        } else {
            GuestAbi::X86_64
        };
        if copy {
            services
                .copy_file(abi, &source, &destination, overwrite)
                .map_err(|status| match status {
                    0xc000_0035 => 80, // ERROR_FILE_EXISTS
                    0xc000_00d4 => 32, // The source already has a read-only share.
                    _ => status_error(status),
                })?;
        } else {
            services
                .move_file(abi, &source, &destination)
                .map_err(status_error)?;
        }
        return Ok(1);
    }
    if matches!(
        name,
        "GetFileAttributesA"
            | "GetFileAttributesW"
            | "GetFileAttributesExA"
            | "GetFileAttributesExW"
            | "SetFileAttributesA"
            | "SetFileAttributesW"
            | "DeleteFileA"
            | "DeleteFileW"
    ) {
        let input = input(image, a[0], wide)?;
        if input.is_empty()
            || input
                .chars()
                .any(|character| character < ' ' || "<>\"|?*".contains(character))
        {
            return Err(123u32.into());
        }
        let delete = matches!(name, "DeleteFileA" | "DeleteFileW");
        if delete
            && input.bytes().enumerate().any(|(offset, byte)| {
                byte == b':' && (offset != 1 || !input.as_bytes()[0].is_ascii_alphabetic())
            })
        {
            return Err(123u32.into());
        }
        let full = path(image, &input)?;
        let abi = if image.thread.context.mode == DecodeMode::X86 {
            GuestAbi::X86_32
        } else {
            GuestAbi::X86_64
        };
        if matches!(name, "GetFileAttributesExA" | "GetFileAttributesExW") {
            if a[1] as u32 != 0 {
                return Err(INVALID_PARAMETER.into());
            }
            if !image.memory.probe_write(a[2], 36) {
                return Err(NOACCESS.into());
            }
            let info = services
                .file_basic_information(abi, &full)
                .map_err(status_error)?;
            if !image.memory.write_virt(
                a[2],
                &attribute_data(info.attributes, info.times, info.size),
            ) {
                return Err(NOACCESS.into());
            }
            return Ok(1);
        }
        if delete {
            services.delete_file(abi, &full).map_err(status_error)?;
            return Ok(1);
        }
        if matches!(name, "SetFileAttributesA" | "SetFileAttributesW") {
            services
                .set_file_attributes(abi, &full, a[1] as u32)
                .map_err(status_error)?;
            return Ok(1);
        }
        return services
            .file_attributes(abi, &full)
            .map(u64::from)
            .map_err(|status| status_error(status).into());
    }
    if matches!(
        name,
        "CreateDirectoryA" | "CreateDirectoryW" | "RemoveDirectoryA" | "RemoveDirectoryW"
    ) {
        let remove = matches!(name, "RemoveDirectoryA" | "RemoveDirectoryW");
        let input = input(image, a[0], wide)?;
        if input.is_empty() {
            return Err(123u32.into());
        }
        let mut full = path(image, &input)?;
        if full.len() > 3 && full.ends_with('\\') {
            full.pop();
        }
        let tail = full
            .get(3..)
            .filter(|_| {
                full.as_bytes().get(1..3) == Some(b":\\")
                    && full.as_bytes()[0].is_ascii_alphabetic()
            })
            .ok_or(123u32)?;
        if remove && tail.is_empty() {
            return Err(5u32.into());
        }
        if tail.is_empty()
            || tail.split('\\').any(|part| {
                part.is_empty()
                    || part == "."
                    || part == ".."
                    || part.ends_with([' ', '.'])
                    || part.chars().any(|c| c < ' ' || "<>:\"|?*".contains(c))
            })
        {
            return Err(123u32.into());
        }
        let abi = if image.thread.context.mode == DecodeMode::X86 {
            GuestAbi::X86_32
        } else {
            GuestAbi::X86_64
        };
        if remove {
            services
                .remove_directory(abi, &full)
                .map_err(status_error)?;
            return Ok(1);
        }
        let security = if a[1] == 0 {
            None
        } else {
            advapi::capture_directory_security(image, a[1])?
        };
        let result = match security {
            Some(descriptor) => services.create_directory_with_security(abi, &full, &descriptor),
            None => services.create_directory(abi, &full),
        };
        result.map_err(|status| {
            // CreateDirectory reports ERROR_ALREADY_EXISTS, rather than
            // CreateFile(CREATE_NEW)'s ERROR_FILE_EXISTS.
            if status == 0xc0000035 {
                ApiError::Windows(183)
            } else {
                status_error(status).into()
            }
        })?;
        return Ok(1);
    }
    if name == "FindClose" {
        let index = image
            .win32
            .directory
            .searches
            .iter()
            .position(|s| s.handle == a[0])
            .ok_or(6u32)?;
        image.win32.directory.searches.remove(index);
        return Ok(1);
    }
    if matches!(name, "FindNextFileA" | "FindNextFileW") {
        let index = image
            .win32
            .directory
            .searches
            .iter()
            .position(|s| s.handle == a[0])
            .ok_or(6u32)?;
        let search = &image.win32.directory.searches[index];
        let entry = search.entries.get(search.position).ok_or(18u32)?.clone();
        output(image, a[1], &entry, wide)?;
        image.win32.directory.searches[index].position += 1;
        return Ok(1);
    }
    let extended = name == "FindFirstFileExW";
    // FindExInfoBasic omits the alternate filename, as does this backend.
    // Standard requests need short-name capture before full support.
    let output_address = if extended {
        if a[1] as u32 != 1 || a[3] as u32 > 1 || a[4] != 0 || a[5] as u32 & !2 != 0 {
            return Err(120u32.into());
        }
        a[2]
    } else {
        a[1]
    };
    if !image
        .memory
        .probe_write(output_address, if wide { 592 } else { 320 })
    {
        return Err(NOACCESS.into());
    }
    let input = input(image, a[0], wide)?;
    let full = path(image, &input)?;
    let (parent, pattern) = full.rsplit_once('\\').ok_or(INVALID_PARAMETER)?;
    if pattern.is_empty() {
        return Err(2u32.into());
    }
    if parent.contains(['*', '?']) {
        return Err(123u32.into());
    }
    let parent = if parent.ends_with(':') {
        alloc::format!("{parent}\\")
    } else {
        String::from(parent)
    };
    let pattern: Vec<u16> = pattern.encode_utf16().collect();
    // Validate the pattern even if the directory has no entries.
    let _ = matches(&pattern, &[])?;
    let abi = if image.thread.context.mode == DecodeMode::X86 {
        GuestAbi::X86_32
    } else {
        GuestAbi::X86_64
    };
    let entries = services
        .directory_entries(abi, &parent)
        .map_err(status_error)?;
    let mut selected = Vec::new();
    for entry in entries {
        if extended && a[3] as u32 == 1 && entry.attributes & 0x10 == 0 {
            continue;
        }
        if matches(&pattern, &entry.name)? {
            selected.push(entry);
        }
    }
    let first = selected.first().ok_or(2u32)?;
    if image.win32.directory.searches.len() >= 64 {
        return Err(4u32.into());
    }
    let next = image
        .win32
        .directory
        .next
        .checked_add(1)
        .filter(|v| *v <= 0x00ff_ffff)
        .ok_or(4u32)?;
    let handle = 0x4700_0000 | u64::from(next);
    output(image, output_address, first, wide)?;
    image.win32.directory.searches.push(Search {
        handle,
        entries: selected,
        position: 1,
    });
    image.win32.directory.next = next;
    Ok(handle)
}
