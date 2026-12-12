//! Module snapshots of the current translated process.
use super::*;

const SNAP_MODULE: u32 = 0x08;
const SNAP_MODULE32: u32 = 0x10;
const HANDLE_BASE: u64 = 0x4e00_0000;
const HANDLE_END: u64 = 0x4f00_0000;
const MAX_SNAPSHOTS: usize = 64;
const INVALID_HANDLE: u32 = 6;
const NOT_ENOUGH_MEMORY: u32 = 8;
const NO_MORE_FILES: u32 = 18;
const BAD_LENGTH: u32 = 24;
const NOT_SUPPORTED: u32 = 50;

struct Module {
    base: u64,
    size: u32,
    name: String,
    path: String,
}

struct Snapshot {
    handle: u64,
    modules: Vec<Module>,
    next_module: Option<usize>,
}

#[derive(Default)]
pub(super) struct State {
    snapshots: Vec<Snapshot>,
    next_handle: u64,
}

pub(super) fn is_handle(handle: u64) -> bool {
    (HANDLE_BASE..HANDLE_END).contains(&handle)
}

pub(super) fn snapshot(image: &mut GuestImage, flags: u32, pid: u32) -> Result<u64, u32> {
    if flags == 0 {
        return Err(INVALID_PARAMETER);
    }
    if flags & !(SNAP_MODULE | SNAP_MODULE32) != 0 || (pid != 0 && pid != image.process_id()) {
        return Err(NOT_SUPPORTED);
    }
    let state = &mut image.win32.toolhelp;
    let handle = HANDLE_BASE + state.next_handle;
    if state.snapshots.len() == MAX_SNAPSHOTS || !is_handle(handle) {
        return Err(NOT_ENOUGH_MEMORY);
    }
    let mut modules = Vec::new();
    if flags & SNAP_MODULE != 0 || image.thread.context.mode == DecodeMode::X86 {
        modules
            .try_reserve_exact(image.win32.modules.len())
            .map_err(|_| NOT_ENOUGH_MEMORY)?;
        for (name, base) in &image.win32.modules {
            let base = *base;
            let Some(metadata) = image
                .module_metadata
                .iter()
                .find(|module| module.base == base)
            else {
                continue;
            };
            let path = if base == image.image_base {
                image.process_image_path.as_str()
            } else {
                image
                    .win32
                    .module_paths
                    .iter()
                    .find(|(address, _)| *address == base)
                    .map_or(name.as_str(), |(_, path)| path.as_str())
            };
            let name = if base == image.image_base {
                path.rsplit(['\\', '/']).next().unwrap_or_default()
            } else {
                name.as_str()
            };
            modules.push(Module {
                base,
                size: metadata.size as u32,
                name: name.into(),
                path: path.into(),
            });
        }
    }
    state.snapshots.push(Snapshot {
        handle,
        modules,
        next_module: None,
    });
    state.next_handle += 4;
    Ok(handle)
}

pub(super) fn close(image: &mut GuestImage, handle: u64) -> Result<(), u32> {
    let snapshots = &mut image.win32.toolhelp.snapshots;
    let index = snapshots
        .iter()
        .position(|snapshot| snapshot.handle == handle)
        .ok_or(INVALID_HANDLE)?;
    snapshots.swap_remove(index);
    Ok(())
}

fn utf16_field(bytes: &mut [u8], value: &str) {
    let capacity = bytes.len() / 2 - 1;
    for (slot, unit) in bytes
        .chunks_exact_mut(2)
        .zip(value.encode_utf16().take(capacity))
    {
        slot.copy_from_slice(&unit.to_le_bytes());
    }
}

pub(super) fn module_entry(
    image: &mut GuestImage,
    handle: u64,
    output: u64,
    first: bool,
) -> Result<u64, u32> {
    let pid = image.process_id();
    let snapshot = image
        .win32
        .toolhelp
        .snapshots
        .iter_mut()
        .find(|snapshot| snapshot.handle == handle)
        .ok_or(INVALID_HANDLE)?;
    let (pointer_size, base_offset, handle_offset, name_offset, size) =
        match image.thread.context.mode {
            DecodeMode::X86 => (4, 20, 28, 32, 1064),
            DecodeMode::X64 => (8, 24, 40, 48, 1080),
        };
    if word(&mut image.memory, output, 4)? < size as u64 {
        return Err(BAD_LENGTH);
    }
    let index = if first {
        0
    } else {
        snapshot.next_module.ok_or(NO_MORE_FILES)?
    };
    let module = snapshot.modules.get(index).ok_or(NO_MORE_FILES)?;
    let mut record = [0u8; 1080];
    record[..4].copy_from_slice(&(size as u32).to_le_bytes());
    record[4..8].copy_from_slice(&1u32.to_le_bytes());
    record[8..12].copy_from_slice(&pid.to_le_bytes());
    record[12..16].copy_from_slice(&0xffffu32.to_le_bytes());
    record[16..20].copy_from_slice(&0xffffu32.to_le_bytes());
    record[base_offset..base_offset + pointer_size]
        .copy_from_slice(&module.base.to_le_bytes()[..pointer_size]);
    record[base_offset + pointer_size..base_offset + pointer_size + 4]
        .copy_from_slice(&module.size.to_le_bytes());
    record[handle_offset..handle_offset + pointer_size]
        .copy_from_slice(&module.base.to_le_bytes()[..pointer_size]);
    let path_offset = name_offset + 512;
    utf16_field(&mut record[name_offset..path_offset], &module.name);
    utf16_field(&mut record[path_offset..size], &module.path);
    if !image.memory.write_virt(output, &record[..size]) {
        return Err(NOACCESS);
    }
    snapshot.next_module = Some(index + 1);
    Ok(1)
}
