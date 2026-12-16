use super::*;

const MOVEABLE: u32 = 0x02;
const ZERO_INIT: u32 = 0x40;
const MODIFY: u32 = 0x80;
const INVALID_HANDLE: u32 = 6;
const DISCARDED: u32 = 157;
const NOT_LOCKED: u32 = 158;

pub(super) struct EditBuffer {
    pub hwnd: u32,
    pub wide: bool,
    pub app_owned: bool,
    pub snapshot: String,
}

struct Block {
    handle: u64,
    address: u64,
    locks: u8,
    edit: Option<EditBuffer>,
}

#[derive(Default)]
pub(super) struct State {
    blocks: Vec<Block>,
    next_handle: u32,
}

impl State {
    fn index(&self, handle: u64) -> Result<usize, u32> {
        self.blocks
            .iter()
            .position(|block| block.handle == handle)
            .ok_or(INVALID_HANDLE)
    }

    pub fn edit_handle(&self, hwnd: u32) -> Option<u64> {
        self.blocks
            .iter()
            .find_map(|block| (block.edit.as_ref()?.hwnd == hwnd).then_some(block.handle))
    }
}

fn handle_tag(abi: GuestAbi) -> u64 {
    if abi == GuestAbi::X86_64 {
        8
    } else {
        4
    }
}

fn allocate_movable(image: &mut GuestImage, size: u64, abi: GuestAbi) -> Result<u64, u32> {
    let state = &mut image.win32.local_memory;
    let next = state
        .next_handle
        .checked_add(1)
        .filter(|value| *value < 0x1000_0000)
        .ok_or(8u32)?;
    state.blocks.try_reserve(1).map_err(|_| 8u32)?;
    let handle = (u64::from(next) << 4) | handle_tag(abi);
    let address = if size == 0 {
        0
    } else {
        heap_allocate(image, size)?
    };
    let state = &mut image.win32.local_memory;
    state.next_handle = next;
    state.blocks.push(Block {
        handle,
        address,
        locks: 0,
        edit: None,
    });
    Ok(handle)
}

fn size(image: &GuestImage, address: u64) -> Result<u64, u32> {
    image
        .win32
        .heap_allocations
        .iter()
        .find(|entry| entry.0 == address)
        .map(|entry| entry.1 as u64)
        .ok_or(INVALID_PARAMETER)
}

fn release(image: &mut GuestImage, index: usize) -> Result<(), u32> {
    heap_free(image, image.win32.local_memory.blocks[index].address)?;
    image.win32.local_memory.blocks.swap_remove(index);
    Ok(())
}

fn resize(image: &mut GuestImage, index: usize, length: u64, flags: u32) -> Result<(), u32> {
    let block = &image.win32.local_memory.blocks[index];
    let address = block.address;
    let new_address = match (address, length) {
        (0, 0) => 0,
        (0, _) => heap_allocate(image, length)?,
        (_, 0) if flags & MOVEABLE != 0 => {
            if block.locks != 0 {
                return Err(8);
            }
            heap_free(image, address)?;
            0
        }
        _ => {
            let flags = if block.locks == 0 {
                flags
            } else {
                flags & !MOVEABLE
            };
            local_reallocate(image, address, length, flags)?
        }
    };
    image.win32.local_memory.blocks[index].address = new_address;
    Ok(())
}

fn write_edit_text(
    image: &mut GuestImage,
    index: usize,
    text: &str,
    wide: bool,
) -> Result<(), ApiError> {
    if !wide && !text.is_ascii() {
        return Err(1113u32.into());
    }
    let required = if wide {
        (text.encode_utf16().count() + 1) * 2
    } else {
        text.len() + 1
    } as u64;
    let address = image.win32.local_memory.blocks[index].address;
    if address == 0 || size(image, address)? < required {
        resize(image, index, required.max(32), MOVEABLE | ZERO_INIT)?;
    }
    write_string(
        &mut image.memory,
        image.win32.local_memory.blocks[index].address,
        text,
        wide,
    )?;
    Ok(())
}

pub(super) fn attach_new_edit(
    image: &mut GuestImage,
    abi: GuestAbi,
    hwnd: u32,
    wide: bool,
    text: String,
) -> Result<u64, ApiError> {
    let handle = allocate_movable(image, 0, abi)?;
    let index = image.win32.local_memory.index(handle)?;
    if let Err(error) = write_edit_text(image, index, &text, wide) {
        release(image, index)?;
        return Err(error);
    }
    image.win32.local_memory.blocks[index].edit = Some(EditBuffer {
        hwnd,
        wide,
        app_owned: true,
        snapshot: text,
    });
    Ok(handle)
}

fn refresh_edit(
    image: &mut GuestImage,
    index: usize,
    services: &mut dyn GuestServices,
) -> Result<(), ApiError> {
    let block = &image.win32.local_memory.blocks[index];
    if block.locks != 0 {
        return Ok(());
    }
    let Some(edit) = block.edit.as_ref() else {
        return Ok(());
    };
    let text = user::edit_text(services, edit.hwnd)?;
    if text != edit.snapshot {
        let wide = edit.wide;
        write_edit_text(image, index, &text, wide)?;
        if let Some(edit) = &mut image.win32.local_memory.blocks[index].edit {
            edit.snapshot = text;
        }
    }
    Ok(())
}

pub(super) fn get_edit(
    image: &mut GuestImage,
    handle: u64,
    services: &mut dyn GuestServices,
) -> Result<u64, ApiError> {
    let index = image.win32.local_memory.index(handle)?;
    refresh_edit(image, index, services)?;
    if let Some(edit) = &mut image.win32.local_memory.blocks[index].edit {
        edit.app_owned = true;
    }
    Ok(handle)
}

pub(super) fn edit_contents(
    image: &mut GuestImage,
    handle: u64,
    hwnd: u32,
    wide: bool,
) -> Result<String, ApiError> {
    let index = image.win32.local_memory.index(handle)?;
    let block = &image.win32.local_memory.blocks[index];
    if block.address == 0 || block.edit.as_ref().is_some_and(|edit| edit.hwnd != hwnd) {
        return Err(INVALID_HANDLE.into());
    }
    let width = if wide { 2 } else { 1 };
    let length = size(image, block.address)?.min(2048) as usize;
    let bytes = read(&mut image.memory, block.address, length)?;
    let count = bytes
        .chunks_exact(width)
        .position(|unit| unit.iter().all(|&byte| byte == 0))
        .ok_or(INVALID_PARAMETER)?;
    let bytes = &bytes[..count * width];
    if wide {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
            .collect();
        Ok(String::from_utf16(&units).map_err(|_| 1113u32)?)
    } else if bytes.is_ascii() {
        Ok(String::from_utf8(bytes.to_vec()).map_err(|_| 1113u32)?)
    } else {
        Err(1113u32.into())
    }
}

pub(super) fn adopt_edit(image: &mut GuestImage, handle: u64, edit: EditBuffer) -> Result<(), u32> {
    if let Some(previous) = image
        .win32
        .local_memory
        .edit_handle(edit.hwnd)
        .filter(|previous| *previous != handle)
    {
        let index = image.win32.local_memory.index(previous)?;
        if image.win32.local_memory.blocks[index]
            .edit
            .as_ref()
            .is_some_and(|edit| edit.app_owned)
        {
            image.win32.local_memory.blocks[index].edit = None;
        } else {
            release(image, index)?;
        }
    }
    let index = image.win32.local_memory.index(handle)?;
    image.win32.local_memory.blocks[index].edit = Some(edit);
    Ok(())
}

pub(super) fn remove_edit(image: &mut GuestImage, hwnd: u32) {
    if let Some(handle) = image.win32.local_memory.edit_handle(hwnd) {
        if let Ok(index) = image.win32.local_memory.index(handle) {
            if let Some(edit) = image.win32.local_memory.blocks[index].edit.take() {
                if !edit.app_owned {
                    let _ = release(image, index);
                }
            }
        }
    }
}

pub(super) fn invoke(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    abi: GuestAbi,
    name: &str,
    arguments: &[u64],
) -> Result<u64, ApiError> {
    let handle = arguments[0];
    if name == "LocalAlloc" {
        let flags = handle as u32;
        if flags & !(MOVEABLE | ZERO_INIT) != 0 {
            return Err(INVALID_PARAMETER.into());
        }
        return Ok(if flags & MOVEABLE != 0 {
            allocate_movable(image, arguments[1], abi)?
        } else {
            heap_allocate(image, arguments[1])?
        });
    }
    if handle & handle_tag(abi) == 0 {
        if handle != 0
            && image
                .win32
                .local_memory
                .blocks
                .iter()
                .any(|block| block.address == handle)
        {
            return Err(INVALID_HANDLE.into());
        }
        return Ok(match name {
            "LocalReAlloc" => local_reallocate(image, handle, arguments[1], arguments[2] as u32)?,
            "LocalLock" => {
                if size(image, handle).is_ok() {
                    handle
                } else {
                    0
                }
            }
            "LocalUnlock" => return Err(NOT_LOCKED.into()),
            "LocalFree" => {
                heap_free(image, handle)?;
                0
            }
            "LocalSize" => size(image, handle)?,
            _ => return Err(ApiError::Unsupported),
        });
    }
    let index = image.win32.local_memory.index(handle)?;
    Ok(match name {
        "LocalLock" => {
            refresh_edit(image, index, services)?;
            let block = &mut image.win32.local_memory.blocks[index];
            if block.address == 0 {
                return Err(DISCARDED.into());
            }
            block.locks = block.locks.saturating_add(1);
            block.address
        }
        "LocalUnlock" => {
            let block = &mut image.win32.local_memory.blocks[index];
            block.locks = block.locks.checked_sub(1).ok_or(NOT_LOCKED)?;
            if block.locks == 0 {
                error(image, 0);
                0
            } else {
                1
            }
        }
        "LocalFree" => {
            release(image, index)?;
            0
        }
        "LocalSize" => {
            refresh_edit(image, index, services)?;
            let address = image.win32.local_memory.blocks[index].address;
            if address == 0 {
                0
            } else {
                size(image, address)?
            }
        }
        "LocalReAlloc" => {
            let flags = arguments[2] as u32;
            if flags & !0x0ff2 != 0 || flags & 0x0f00 != 0 && flags & MODIFY == 0 {
                return Err(INVALID_PARAMETER.into());
            }
            if flags & MODIFY == 0 {
                resize(image, index, arguments[1], flags)?;
            }
            handle
        }
        _ => return Err(ApiError::Unsupported),
    })
}
