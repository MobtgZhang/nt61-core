use super::{nls, ApiError, GuestImage, GuestMemory, GuestServices};

const TIMERR_NOCANDO: u64 = 97;
const TIMERR_STRUCT: u64 = 129;
const TIME_MS: u32 = 1;
const MAX_PERIOD_MS: u32 = 1_000_000;
const INTERVALS_PER_MS: u32 = 10_000;
const MMIO_TOUPPER: u32 = 0x10;
const MAX_WIDE_FOURCC_BYTES: u64 = 65_536;

fn string_to_fourcc(
    memory: &mut dyn GuestMemory,
    input: u64,
    flags: u32,
    wide: bool,
) -> Result<u64, ApiError> {
    if input == 0 {
        return if wide {
            Err(ApiError::MemoryFault)
        } else {
            Ok(0)
        };
    }
    let upper = flags & MMIO_TOUPPER != 0;
    let mut bytes = [b' '; 4];
    let mut append = |index, value| -> Result<(), ApiError> {
        let byte = if upper {
            nls::encode_ansi(nls::map_case(nls::decode_ansi(value), true)?).unwrap_or(value)
        } else {
            value
        };
        bytes[index] = byte;
        Ok(())
    };
    let read_unit = |memory: &mut dyn GuestMemory, offset, size| {
        let pointer = input.checked_add(offset).ok_or(ApiError::MemoryFault)?;
        let mut unit = [0; 2];
        if memory.read_virt(pointer, &mut unit[..size]) != size {
            return Err(ApiError::MemoryFault);
        }
        Ok(u16::from_le_bytes(unit))
    };
    if wide {
        for offset in (0..MAX_WIDE_FOURCC_BYTES).step_by(2) {
            let unit = read_unit(memory, offset, 2)?;
            if unit == 0 {
                return Ok(u64::from(u32::from_le_bytes(bytes)));
            }
            if offset < 8 {
                let byte = if (0xff01..=0xff5e).contains(&unit) {
                    (unit - 0xfee0) as u8
                } else {
                    nls::encode_ansi(unit).unwrap_or(b'?')
                };
                append((offset / 2) as usize, byte)?;
            }
        }
        Err(ApiError::MemoryFault)
    } else {
        for offset in 0..4 {
            let byte = read_unit(memory, offset, 1)? as u8;
            if byte == 0 {
                break;
            }
            append(offset as usize, byte)?;
        }
        Ok(u64::from(u32::from_le_bytes(bytes)))
    }
}

fn milliseconds(services: &mut dyn GuestServices) -> Result<u32, ApiError> {
    let elapsed = services
        .unbiased_interrupt_time()
        .map_err(|_| ApiError::Unsupported)?;
    Ok((elapsed / u64::from(INTERVALS_PER_MS)) as u32)
}

fn write_pair(
    memory: &mut dyn GuestMemory,
    output: u64,
    first: u32,
    second: u32,
) -> Result<u64, ApiError> {
    let mut bytes = [0; 8];
    bytes[..4].copy_from_slice(&first.to_le_bytes());
    bytes[4..].copy_from_slice(&second.to_le_bytes());
    if !memory.probe_write(output, bytes.len()) || !memory.write_virt(output, &bytes) {
        return Err(ApiError::MemoryFault);
    }
    Ok(0)
}

pub(super) fn invoke(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    name: &str,
    args: &[u64],
) -> Result<u64, ApiError> {
    match name {
        "mmsystemGetVersion" => Ok(0x030a),
        "mmioStringToFOURCCA" | "mmioStringToFOURCCW" => string_to_fourcc(
            &mut image.memory,
            args[0],
            args[1] as u32,
            name.ends_with('W'),
        ),
        "timeGetTime" => Ok(u64::from(milliseconds(services)?)),
        "timeGetSystemTime" => {
            if args[0] == 0 || (args[1] as u32) < 12 {
                return Ok(TIMERR_STRUCT);
            }
            write_pair(&mut image.memory, args[0], TIME_MS, milliseconds(services)?)
        }
        "timeGetDevCaps" | "timeBeginPeriod" | "timeEndPeriod" => {
            if name == "timeGetDevCaps" && (args[0] == 0 || (args[1] as u32) < 8) {
                return Ok(TIMERR_NOCANDO);
            }
            let Ok(clock) = services.time_adjustment() else {
                return Ok(TIMERR_NOCANDO);
            };
            let minimum = (clock.increment / INTERVALS_PER_MS).max(1);
            if name == "timeGetDevCaps" {
                write_pair(&mut image.memory, args[0], minimum, MAX_PERIOD_MS)
            } else if (args[0] as u32) < minimum {
                Ok(TIMERR_NOCANDO)
            } else {
                Ok(0)
            }
        }
        _ => Err(ApiError::Unsupported),
    }
}
