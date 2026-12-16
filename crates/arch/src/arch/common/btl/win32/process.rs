use super::{
    environment, nls, put, read, string, word, ApiError, DecodeMode, GuestImage, GuestMemory,
    GuestServices, NOACCESS,
};
use crate::arch::common::btl::{
    abi::GuestAbi,
    nt61::{ChildRequest, Service},
};
use alloc::string::String;
use alloc::vec::Vec;

const CREATE_UNICODE_ENVIRONMENT: u32 = 0x400;
const CREATE_DEFAULT_ERROR_MODE: u32 = 0x0400_0000;
const MAX_RESTART_CMD_LINE: usize = 1024;
const RESTART_FLAGS: u32 = 0x0f;
const E_INVALIDARG: u32 = 0x8007_0057;
const E_NOTIMPL: u32 = 0x8000_4001;
const RESTART_NOT_REGISTERED: u32 = 0x8007_0490;
const RESTART_BUFFER_TOO_SMALL: u32 = 0x8007_007a;

pub(super) struct ApplicationRestart {
    // Store Win32 WCHARs verbatim, including the terminator.
    command_line: Vec<u8>,
    flags: u32,
}

fn restart_memory_error() -> ApiError {
    ApiError::Hresult(0x8007_0000 | NOACCESS, "invalid application restart buffer")
}

pub(super) fn register_restart(
    image: &mut GuestImage,
    command: u64,
    flags: u32,
) -> Result<u64, ApiError> {
    if flags & !RESTART_FLAGS != 0 {
        return Err(ApiError::Hresult(
            E_INVALIDARG,
            "invalid application restart flags",
        ));
    }
    let mut command_line = Vec::new();
    for index in 0..MAX_RESTART_CMD_LINE {
        let unit = if command == 0 {
            0
        } else {
            let address = command
                .checked_add(index as u64 * 2)
                .ok_or_else(restart_memory_error)?;
            word(&mut image.memory, address, 2).map_err(|_| restart_memory_error())? as u16
        };
        command_line.extend_from_slice(&unit.to_le_bytes());
        if unit == 0 {
            image.win32.application_restart = Some(ApplicationRestart {
                command_line,
                flags,
            });
            return Ok(0);
        }
    }
    Err(ApiError::Hresult(
        E_INVALIDARG,
        "application restart command exceeds MAX_RESTART_CMD_LINE",
    ))
}

pub(super) fn get_restart_settings(
    image: &mut GuestImage,
    args: &[u64],
    services: &dyn GuestServices,
) -> Result<u64, ApiError> {
    let [handle, buffer, capacity, flags] = [args[0], args[1], args[2], args[3]];
    let current_process = match image.thread.context.mode {
        DecodeMode::X86 => u64::from(u32::MAX),
        DecodeMode::X64 => u64::MAX,
    };
    if handle != current_process {
        services.child_info(handle, false).map_err(|error| {
            ApiError::Hresult(
                0x8007_0000 | error,
                "invalid application restart process handle",
            )
        })?;
        return Err(ApiError::Hresult(
            E_NOTIMPL,
            "cross-process application restart query unavailable",
        ));
    }
    let restart = image
        .win32
        .application_restart
        .as_ref()
        .ok_or(ApiError::Hresult(
            RESTART_NOT_REGISTERED,
            "process has no application restart registration",
        ))?;
    let memory = &mut image.memory;
    let input_capacity = if buffer == 0 {
        0
    } else {
        word(memory, capacity, 4).map_err(|_| restart_memory_error())?
    };
    let required = (restart.command_line.len() / 2) as u64;
    let too_small = input_capacity != 0 && input_capacity < required;
    let copy_command = input_capacity >= required;
    if !memory.probe_write(capacity, 4)
        || (!too_small && flags != 0 && !memory.probe_write(flags, 4))
        || (copy_command && !memory.probe_write(buffer, restart.command_line.len()))
    {
        return Err(restart_memory_error());
    }
    put(memory, capacity, required, 4).map_err(|_| restart_memory_error())?;
    if too_small {
        return Err(ApiError::Hresult(
            RESTART_BUFFER_TOO_SMALL,
            "application restart buffer too small",
        ));
    }
    if copy_command && !memory.write_virt(buffer, &restart.command_line) {
        return Err(restart_memory_error());
    }
    if flags != 0 {
        put(memory, flags, u64::from(restart.flags), 4).map_err(|_| restart_memory_error())?;
    }
    Ok(0)
}

pub(super) fn computer_name(
    image: &mut GuestImage,
    extended: bool,
    wide: bool,
    args: &[u64],
) -> Result<u64, ApiError> {
    // The guest uses the same single-label name as the COMPUTERNAME
    // environment variable and hostname command. It has no DNS suffix.
    let (name, buffer, capacity) = if extended {
        let name = match args[0] as u32 {
            0 | 1 | 3 | 4 | 5 | 7 => "NT61",
            2 | 6 => "",
            _ => return Err(87u32.into()),
        };
        (name, args[1], args[2])
    } else {
        ("NT61", args[0], args[1])
    };
    let memory = &mut image.memory;
    let available = word(memory, capacity, 4)?;
    let required = name.len() as u64 + 1;
    if !memory.probe_write(capacity, 4) {
        return Err(NOACCESS.into());
    }
    if available < required {
        put(memory, capacity, required, 4)?;
        // ERROR_MORE_DATA (Ex) or ERROR_BUFFER_OVERFLOW (legacy).
        return Err(if extended { 234u32 } else { 111u32 }.into());
    }
    super::write_string(memory, buffer, name, wide)?;
    put(memory, capacity, required - 1, 4)?;
    Ok(1)
}

pub(super) fn process_string(
    memory: &mut dyn GuestMemory,
    address: u64,
    wide: bool,
) -> Result<Option<String>, u32> {
    if address == 0 {
        return Ok(None);
    }
    if wide {
        return string(memory, address, true).map(Some);
    }
    let mut value = String::new();
    for index in 0..32767 {
        let address = address.checked_add(index).ok_or(NOACCESS)?;
        let mut byte = [0];
        if memory.read_virt(address, &mut byte) != 1 {
            return Err(NOACCESS);
        }
        if byte[0] == 0 {
            return Ok(Some(value));
        }
        value.push(char::from_u32(u32::from(nls::decode_ansi(byte[0]))).ok_or(1113u32)?);
    }
    Err(87)
}

pub(super) fn create(
    image: &mut GuestImage,
    args: &[u64],
    services: &mut dyn GuestServices,
    wide: bool,
) -> Result<u64, ApiError> {
    let x86 = image.thread.context.mode == DecodeMode::X86;
    let width = if x86 { 4 } else { 8 };
    let startup_size = if x86 { 68 } else { 104 };
    let startup = read(&mut image.memory, args[8], startup_size)?;
    if u32::from_le_bytes(startup[..4].try_into().unwrap()) as usize != startup_size {
        return Err(87u32.into());
    }
    // Without STARTF_* flags, position, size, display and standard-handle
    // fields have no meaning. Callers may leave those fields uninitialized.
    let (pointer_start, flags_offset, reserved_size, reserved_pointer) = if x86 {
        (4, 44, 50, 52)
    } else {
        (8, 60, 66, 72)
    };
    let startup_options = [
        &startup[pointer_start..pointer_start + 3 * width],
        &startup[flags_offset..flags_offset + 4],
        &startup[reserved_size..reserved_size + 2],
        &startup[reserved_pointer..reserved_pointer + width],
    ];
    let flags = args[5] as u32;
    if args[2..5].iter().any(|&argument| argument != 0)
        || flags & !(CREATE_UNICODE_ENVIRONMENT | CREATE_DEFAULT_ERROR_MODE) != 0
        || startup_options.into_iter().flatten().any(|&byte| byte != 0)
    {
        return Err(120u32.into());
    }
    let information_size = width * 2 + 8;
    if !image.memory.probe_write(args[9], information_size) {
        return Err(NOACCESS.into());
    }
    let application = process_string(&mut image.memory, args[0], wide)?;
    let command_line = process_string(&mut image.memory, args[1], wide)?;
    if application.is_none() && command_line.as_deref().is_none_or(str::is_empty) {
        return Err(87u32.into());
    }
    let parameters = word(
        &mut image.memory,
        image.peb + if x86 { 0x10 } else { 0x20 },
        width,
    )?;
    let parent_directory = current_directory(image, parameters, x86)?;
    let directory = process_string(&mut image.memory, args[7], wide)?
        .unwrap_or_else(|| parent_directory.clone());
    let search_path = if application.is_none() && parameters != 0 {
        let name: alloc::vec::Vec<u16> = "PATH".encode_utf16().collect();
        environment::lookup(image, &name)?.map(|value| String::from_utf16_lossy(&value))
    } else {
        None
    };
    let environment = if args[6] != 0 {
        Some(environment::capture(
            &mut image.memory,
            args[6],
            flags & CREATE_UNICODE_ENVIRONMENT != 0,
        )?)
    } else if parameters != 0 {
        Some(environment::snapshot(image)?)
    } else {
        None
    };
    let abi = if x86 {
        GuestAbi::X86_32
    } else {
        GuestAbi::X86_64
    };
    let error_mode = if flags & CREATE_DEFAULT_ERROR_MODE == 0 {
        image.win32.error_mode
    } else {
        0
    };
    let information = services.create_process(ChildRequest {
        application,
        command_line,
        directory,
        parent_directory,
        search_path,
        environment,
        error_mode,
        abi,
        redirect: !image.win32.local.fs_redirection_disabled,
    })?;
    let mut bytes = [0; 24];
    bytes[..4].copy_from_slice(&information[0].to_le_bytes());
    bytes[width..width + 4].copy_from_slice(&information[1].to_le_bytes());
    bytes[width * 2..width * 2 + 4].copy_from_slice(&information[2].to_le_bytes());
    bytes[width * 2 + 4..information_size].copy_from_slice(&information[3].to_le_bytes());
    if !image.memory.write_virt(args[9], &bytes[..information_size]) {
        return Err(NOACCESS.into());
    }
    Ok(1)
}

fn current_directory(image: &mut GuestImage, parameters: u64, x86: bool) -> Result<String, u32> {
    if parameters == 0 {
        return Ok(String::from("C:\\"));
    }
    let width = if x86 { 4 } else { 8 };
    let buffer = parameters
        .checked_add(if x86 { 0x28 } else { 0x40 })
        .ok_or(NOACCESS)?;
    let path = word(&mut image.memory, buffer, width)?;
    string(&mut image.memory, path, true)
}

pub(super) fn shell_execute(
    image: &mut GuestImage,
    args: &[u64],
    services: &mut dyn GuestServices,
) -> Result<u64, ApiError> {
    let verb = process_string(&mut image.memory, args[1], true)?;
    let file = process_string(&mut image.memory, args[2], true)?.ok_or(87u32)?;
    if verb
        .as_deref()
        .is_some_and(|verb| !verb.eq_ignore_ascii_case("open"))
        || !file
            .rsplit_once('.')
            .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("exe"))
        || file.contains('"')
    {
        return Ok(31); // SE_ERR_NOASSOC
    }

    let x86 = image.thread.context.mode == DecodeMode::X86;
    let width = if x86 { 4 } else { 8 };
    let abi = if x86 {
        GuestAbi::X86_32
    } else {
        GuestAbi::X86_64
    };
    let parameters = word(
        &mut image.memory,
        image.peb + if x86 { 0x10 } else { 0x20 },
        width,
    )?;
    let parent_directory = current_directory(image, parameters, x86)?;
    let directory = process_string(&mut image.memory, args[4], true)?
        .unwrap_or_else(|| parent_directory.clone());
    let arguments = process_string(&mut image.memory, args[3], true)?.unwrap_or_default();
    let command_line = alloc::format!("\"{file}\" {arguments}");
    let environment = if parameters != 0 {
        Some(environment::snapshot(image)?)
    } else {
        None
    };
    let information = services.create_process(ChildRequest {
        application: Some(file),
        command_line: Some(command_line),
        directory,
        parent_directory,
        search_path: None,
        environment,
        error_mode: image.win32.error_mode,
        abi,
        redirect: !image.win32.local.fs_redirection_disabled,
    });
    match information {
        Ok([process, thread, ..]) => {
            for handle in [thread, process] {
                services.call(abi, Service::Close, &[u64::from(handle)], &mut image.memory);
            }
            Ok(33)
        }
        Err(error) => Ok(match error {
            2 | 3 | 5 | 8 | 11 => u64::from(error),
            193 => 11,
            267 => 3,
            _ => 31,
        }),
    }
}

pub(super) fn create_as_user(
    image: &mut GuestImage,
    args: &[u64],
    services: &mut dyn GuestServices,
    wide: bool,
) -> Result<u64, ApiError> {
    if args[0] != 0 {
        image.win32.tokens.check_process_creation_token(args[0])?;
    }
    create(image, &args[1..], services, wide)
}

pub(super) fn child_info(
    image: &mut GuestImage,
    args: &[u64],
    services: &dyn GuestServices,
    name: &str,
) -> Result<u64, ApiError> {
    let thread = matches!(
        name,
        "GetThreadId" | "GetExitCodeThread" | "GetProcessIdOfThread"
    );
    let (id, process_id, code) = services.child_info(args[0], thread)?;
    match name {
        "GetProcessIdOfThread" => Ok(u64::from(process_id)),
        "GetExitCodeThread" | "GetExitCodeProcess" => {
            put(&mut image.memory, args[1], u64::from(code), 4)?;
            Ok(1)
        }
        _ => Ok(u64::from(id)),
    }
}
