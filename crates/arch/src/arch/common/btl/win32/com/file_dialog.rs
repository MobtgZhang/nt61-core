use super::*;
use crate::arch::common::btl::dialog_wire as wire;

const IUNKNOWN: u128 = 0x4600_0000_0000_00c0_0000_0000_0000_0000;
const I_MODAL_WINDOW: u128 = 0x0218_5c5a_cb6f_3e8e_485e_70d7_b4db_1657;
const I_FILE_DIALOG: u128 = 0xc85f_135d_07e4_f185_439c_db7e_42f8_5136;
const I_FILE_SAVE_DIALOG: u128 = 0xab78_3db8_64af_a4ae_4cdb_5fde_84bc_cd23;
const I_FILE_OPEN_DIALOG: u128 = 0x60d9_3253_969d_02be_4768_d4ad_d57c_7288;
const I_CUSTOMIZE: u128 = 0x3470_a31b_9fa6_8c9c_4975_163f_e6fd_d21a;
const I_SHELL_ITEM: u128 = 0xfe7b_c361_e2a1_55bc_42ee_e718_4382_6d1e;
const CLASS_SAVE: u128 = 0x8beb_46c9_5e33_ba8d_4773_ba21_c0b4_e2f3;
const CLASS_OPEN: u128 = 0xf7ae_202a_f860_a1a5_4dde_e88a_dc1c_5a9c;

const E_NOTIMPL: u32 = 0x8000_4001;
const E_NOINTERFACE: u32 = 0x8000_4002;
const E_POINTER: u32 = 0x8000_4003;
const E_FAIL: u32 = 0x8000_4005;
const E_INVALIDARG: u32 = 0x8007_0057;
const E_OUTOFMEMORY: u32 = 0x8007_000e;
const ERROR_CANCELLED: u32 = 0x8007_04c7;

const FOS_OVERWRITEPROMPT: u32 = 2;
const FOS_NOCHANGEDIR: u32 = 8;
const FOS_FORCEFILESYSTEM: u32 = 0x40;
const FOS_PATHMUSTEXIST: u32 = 0x800;
const FOS_FILEMUSTEXIST: u32 = 0x1000;
const FOS_NOREADONLYRETURN: u32 = 0x8000;
const FOS_DONTADDTORECENT: u32 = 0x0200_0000;
const SUPPORTED_OPTIONS: u32 = FOS_OVERWRITEPROMPT
    | FOS_NOCHANGEDIR
    | FOS_FORCEFILESYSTEM
    | FOS_PATHMUSTEXIST
    | FOS_FILEMUSTEXIST
    | FOS_NOREADONLYRETURN
    | FOS_DONTADDTORECENT;

pub(in super::super) const DIALOG_BASE: u32 = 0xff00;
const CUSTOMIZE_BASE: u32 = DIALOG_BASE + 32;
const ITEM_BASE: u32 = CUSTOMIZE_BASE + 30;
pub(in super::super) const DIALOG_END: u32 = ITEM_BASE + 8;
use super::METHOD_STUB_SIZE as STUB_SIZE;
const TABLE_OFFSET: u64 = 16;
const CUSTOMIZE_OFFSET: u64 = TABLE_OFFSET + 32 * 8;

const DIALOG_ARGUMENTS: [u8; 32] = [
    3, 1, 1, 2, 3, 2, 2, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 2, 2, 1, 2, 2, 2, 3, 2, 5,
];
const CUSTOMIZE_ARGUMENTS: [u8; 30] = [
    3, 1, 1, 2, 3, 3, 2, 2, 4, 3, 2, 3, 3, 3, 3, 3, 3, 3, 3, 4, 3, 2, 4, 4, 3, 3, 3, 1, 2, 4,
];
const ITEM_ARGUMENTS: [u8; 8] = [3, 1, 1, 5, 2, 3, 3, 4];

#[derive(Default)]
pub(super) struct State {
    stubs: Option<u64>,
    objects: Vec<Object>,
}

struct Object {
    address: u64,
    references: u32,
    kind: Kind,
}

enum Kind {
    Dialog(alloc::boxed::Box<Dialog>),
    Item(String),
}

struct Dialog {
    save: bool,
    options: u32,
    filter_index: u32,
    filename: String,
    folder: String,
    default_folder: String,
    title: String,
    extension: String,
    filters: Vec<u8>,
    encoding_control: Option<EncodingControl>,
    result: Option<String>,
}

struct EncodingControl {
    id: u32,
    selected: u32,
    items: Vec<(u32, String)>,
}

fn x86(image: &GuestImage) -> bool {
    image.thread.context.mode == DecodeMode::X86
}

fn width(image: &GuestImage) -> usize {
    if x86(image) {
        4
    } else {
        8
    }
}

fn guid(memory: &mut dyn GuestMemory, pointer: u64) -> Result<u128, u32> {
    let mut data = [0; 16];
    if pointer == 0 || memory.read_virt(pointer, &mut data) != data.len() {
        return Err(E_POINTER);
    }
    Ok(u128::from_le_bytes(data))
}

fn output(memory: &mut dyn GuestMemory, pointer: u64, value: u64, width: usize) -> Result<(), u32> {
    if pointer == 0 {
        return Err(E_POINTER);
    }
    put(memory, pointer, value, width).map_err(|_| E_POINTER)
}

fn text(memory: &mut dyn GuestMemory, pointer: u64) -> Result<String, u32> {
    if pointer == 0 {
        return Err(E_POINTER);
    }
    let value = string(memory, pointer, true).map_err(|_| E_INVALIDARG)?;
    if value.len() >= 1024 {
        return Err(E_INVALIDARG);
    }
    Ok(value)
}

fn create_stubs(image: &mut GuestImage) -> Result<u64, u32> {
    if let Some(stubs) = image.win32.com.dialogs.stubs {
        return Ok(stubs);
    }
    let argument_counts = DIALOG_ARGUMENTS
        .iter()
        .chain(&CUSTOMIZE_ARGUMENTS)
        .chain(&ITEM_ARGUMENTS)
        .copied();
    let stubs = super::method_stubs(image, DIALOG_BASE, argument_counts)?;
    image.win32.com.dialogs.stubs = Some(stubs);
    Ok(stubs)
}

fn object(image: &mut GuestImage, kind: Kind, out: u64, customize: bool) -> Result<u64, u32> {
    let width = width(image);
    output(&mut image.memory, out, 0, width)?;
    let stubs = create_stubs(image)?;
    image
        .win32
        .com
        .dialogs
        .objects
        .try_reserve(1)
        .map_err(|_| E_OUTOFMEMORY)?;
    let address = allocate(image, 0, PAGE as u64, READ | WRITE).map_err(|_| E_OUTOFMEMORY)?;
    let table = address + TABLE_OFFSET;
    let build = (|| {
        output(&mut image.memory, address, table, width)?;
        let (first, count) = match &kind {
            Kind::Item(_) => (ITEM_BASE, ITEM_ARGUMENTS.len()),
            Kind::Dialog(dialog) => (
                DIALOG_BASE,
                if dialog.save {
                    DIALOG_ARGUMENTS.len()
                } else {
                    29
                },
            ),
        };
        for index in 0..count {
            let stub = stubs + (u64::from(first - DIALOG_BASE) + index as u64) * STUB_SIZE as u64;
            output(
                &mut image.memory,
                table + (index * width) as u64,
                stub,
                width,
            )?;
        }
        if matches!(&kind, Kind::Dialog(_)) {
            let table = address + CUSTOMIZE_OFFSET;
            output(&mut image.memory, address + 8, table, width)?;
            for index in 0..CUSTOMIZE_ARGUMENTS.len() {
                let stub = stubs
                    + (u64::from(CUSTOMIZE_BASE - DIALOG_BASE) + index as u64) * STUB_SIZE as u64;
                output(
                    &mut image.memory,
                    table + (index * width) as u64,
                    stub,
                    width,
                )?;
            }
        }
        protect(image, address, PAGE as u64, 2).map_err(|_| E_FAIL)?;
        output(
            &mut image.memory,
            out,
            address + if customize { 8 } else { 0 },
            width,
        )
    })();
    if let Err(error) = build {
        let _ = free(image, address);
        return Err(error);
    }
    image.win32.com.dialogs.objects.push(Object {
        address,
        references: 1,
        kind,
    });
    Ok(0)
}

fn dialog_interface(save: bool, iid: u128) -> bool {
    matches!(iid, IUNKNOWN | I_MODAL_WINDOW | I_FILE_DIALOG | I_CUSTOMIZE)
        || iid
            == if save {
                I_FILE_SAVE_DIALOG
            } else {
                I_FILE_OPEN_DIALOG
            }
}

pub(super) fn create_instance(
    image: &mut GuestImage,
    args: &[u64],
) -> Option<Result<u64, ApiError>> {
    let save = match guid(&mut image.memory, args[0]) {
        Ok(CLASS_SAVE) => true,
        Ok(CLASS_OPEN) => false,
        Ok(_) => return None,
        Err(error) => return Some(Err(ApiError::Hresult(error, "unreadable COM class ID"))),
    };
    let create = (|| {
        let iid = guid(&mut image.memory, args[3])?;
        if args[1] != 0 {
            return Err(0x8004_0110);
        }
        if args[2] & 1 == 0 {
            return Err(0x8004_0154);
        }
        if !dialog_interface(save, iid) {
            return Err(E_NOINTERFACE);
        }
        let options = FOS_PATHMUSTEXIST
            | if save {
                FOS_OVERWRITEPROMPT | FOS_NOREADONLYRETURN
            } else {
                FOS_FILEMUSTEXIST
            };
        object(
            image,
            Kind::Dialog(alloc::boxed::Box::new(Dialog {
                save,
                options,
                filter_index: 1,
                filename: String::new(),
                folder: String::new(),
                default_folder: String::new(),
                title: String::new(),
                extension: String::new(),
                filters: Vec::new(),
                encoding_control: None,
                result: None,
            })),
            args[4],
            iid == I_CUSTOMIZE,
        )
    })();
    Some(create.map_err(|error| ApiError::Hresult(error, "file dialog activation failed")))
}

pub(in super::super) fn shell_item_from_path(
    image: &mut GuestImage,
    args: &[u64],
    services: &mut dyn GuestServices,
) -> Result<u64, ApiError> {
    let width = width(image);
    let result = (|| {
        output(&mut image.memory, args[3], 0, width)?;
        if !matches!(guid(&mut image.memory, args[2])?, I_SHELL_ITEM | IUNKNOWN) {
            return Err(E_NOINTERFACE);
        }
        if args[1] != 0 {
            return Err(E_NOTIMPL);
        }
        let path = text(&mut image.memory, args[0])?;
        let abi = if width == 4 {
            GuestAbi::X86_32
        } else {
            GuestAbi::X86_64
        };
        let path = guest_file_path(abi, &path, false).map_err(|_| E_INVALIDARG)?;
        services
            .file_attributes(abi, &path)
            .map_err(|_| 0x8007_0002u32)?;
        object(image, Kind::Item(path), args[3], false)
    })();
    result.map_err(|error| ApiError::Hresult(error, "shell path lookup failed"))
}

pub(in super::super) fn dispatch_dialog(
    image: &mut GuestImage,
    id: u32,
    services: &mut dyn GuestServices,
) -> Result<Outcome, StopReason> {
    let abi = if x86(image) {
        GuestAbi::X86_32
    } else {
        GuestAbi::X86_64
    };
    let (slot, counts) = if id >= ITEM_BASE {
        (id - ITEM_BASE, ITEM_ARGUMENTS.as_slice())
    } else if id >= CUSTOMIZE_BASE {
        (id - CUSTOMIZE_BASE, CUSTOMIZE_ARGUMENTS.as_slice())
    } else {
        (id - DIALOG_BASE, DIALOG_ARGUMENTS.as_slice())
    };
    let count = counts[slot as usize] as usize;
    let args = nt61::capture_arguments(abi, &image.thread.context.regs, count, &mut image.memory)
        .map_err(|_| StopReason::DataFault {
        pc: image.thread.context.rip,
    })?;
    Ok(Outcome::Return(
        invoke(image, id, slot, &args[..count], services).unwrap_or_else(u64::from),
    ))
}

fn invoke(
    image: &mut GuestImage,
    id: u32,
    slot: u32,
    args: &[u64],
    services: &mut dyn GuestServices,
) -> Result<u64, u32> {
    let width = width(image);
    let customize = (CUSTOMIZE_BASE..ITEM_BASE).contains(&id);
    let address = args[0]
        .checked_sub(if customize { 8 } else { 0 })
        .ok_or(E_POINTER)?;
    let objects = &mut image.win32.com.dialogs.objects;
    let index = objects
        .iter()
        .position(|object| object.address == address)
        .ok_or(E_POINTER)?;
    let current = &mut objects[index];
    if matches!(current.kind, Kind::Item(_)) != (id >= ITEM_BASE) {
        return Err(E_NOINTERFACE);
    }
    match slot {
        0 => {
            output(&mut image.memory, args[2], 0, width)?;
            let iid = guid(&mut image.memory, args[1])?;
            let supported = match &current.kind {
                Kind::Dialog(dialog) => dialog_interface(dialog.save, iid),
                Kind::Item(_) => matches!(iid, IUNKNOWN | I_SHELL_ITEM),
            };
            if !supported {
                return Err(E_NOINTERFACE);
            }
            let references = current.references.checked_add(1).ok_or(E_OUTOFMEMORY)?;
            output(
                &mut image.memory,
                args[2],
                address + if iid == I_CUSTOMIZE { 8 } else { 0 },
                width,
            )?;
            current.references = references;
            return Ok(0);
        }
        1 => {
            current.references = current.references.checked_add(1).ok_or(E_OUTOFMEMORY)?;
            return Ok(u64::from(current.references));
        }
        2 => {
            current.references -= 1;
            let references = current.references;
            if references == 0 {
                free(image, address).map_err(|_| E_FAIL)?;
                image.win32.com.dialogs.objects.swap_remove(index);
            }
            return Ok(u64::from(references));
        }
        _ => {}
    }
    if let Kind::Item(path) = &current.kind {
        if slot != 5 {
            return Err(E_NOTIMPL);
        }
        output(&mut image.memory, args[2], 0, width)?;
        let display = String::from(match args[1] as u32 {
            0x8005_8000 | 0x8002_8000 => path.as_str(),
            0 => path
                .rsplit('\\')
                .find(|part| !part.is_empty())
                .unwrap_or(path),
            _ => return Err(E_NOTIMPL),
        });
        return task_string(image, display, args[2], width);
    }

    let folder = if !customize && matches!(slot, 11 | 12) {
        let item = objects
            .iter()
            .find(|item| item.address == args[1])
            .ok_or(E_INVALIDARG)?;
        let Kind::Item(path) = &item.kind else {
            return Err(E_INVALIDARG);
        };
        Some(path.clone())
    } else {
        None
    };
    let Kind::Dialog(dialog) = &mut objects[index].kind else {
        return Err(E_NOINTERFACE);
    };
    if customize {
        return customize_dialog(dialog, &mut image.memory, slot, args);
    }
    match slot {
        3 => show(dialog, args[1] as u32, services)?,
        4 => {
            if !(1..=64).contains(&args[1]) || args[2] == 0 || !dialog.filters.is_empty() {
                return Err(E_INVALIDARG);
            }
            let mut filters = Vec::new();
            for index in 0..args[1] * 2 {
                let field = args[2].checked_add(index * width as u64).ok_or(E_POINTER)?;
                let pointer = word(&mut image.memory, field, width).map_err(|_| E_POINTER)?;
                let field = text(&mut image.memory, pointer)?;
                if field.is_empty() || filters.len() + field.len() + 1 >= 1024 {
                    return Err(E_INVALIDARG);
                }
                filters.extend(field.bytes());
                filters.push(0);
            }
            dialog.filters = filters;
        }
        5 => {
            let count = dialog.filters.iter().filter(|byte| **byte == 0).count() / 2;
            if args[1] == 0 || args[1] > count as u64 {
                return Err(E_INVALIDARG);
            }
            dialog.filter_index = args[1] as u32;
        }
        6 => output(
            &mut image.memory,
            args[1],
            u64::from(dialog.filter_index),
            4,
        )?,
        9 => {
            if args[1] as u32 & !SUPPORTED_OPTIONS != 0 {
                return Err(E_NOTIMPL);
            }
            dialog.options = args[1] as u32;
        }
        10 => output(&mut image.memory, args[1], u64::from(dialog.options), 4)?,
        11 => dialog.default_folder = folder.ok_or(E_INVALIDARG)?,
        12 => dialog.folder = folder.ok_or(E_INVALIDARG)?,
        15 => dialog.filename = text(&mut image.memory, args[1])?,
        16 => {
            output(&mut image.memory, args[1], 0, width)?;
            let filename = dialog.filename.clone();
            return task_string(image, filename, args[1], width);
        }
        17 => dialog.title = text(&mut image.memory, args[1])?,
        20 => {
            output(&mut image.memory, args[1], 0, width)?;
            let path = dialog.result.clone().ok_or(E_FAIL)?;
            return object(image, Kind::Item(path), args[1], false);
        }
        22 => dialog.extension = text(&mut image.memory, args[1])?,
        29 if dialog.save && args[1] == 0 && args[2] == 0 => {}
        _ => return Err(E_NOTIMPL),
    }
    Ok(0)
}

fn task_string(image: &mut GuestImage, value: String, out: u64, width: usize) -> Result<u64, u32> {
    let pointer = shell::task_alloc(image, ((value.encode_utf16().count() + 1) * 2) as u64)
        .map_err(|_| E_OUTOFMEMORY)?;
    if write_string(&mut image.memory, pointer, &value, true).is_err()
        || output(&mut image.memory, out, pointer, width).is_err()
    {
        let _ = shell::task_free(image, pointer);
        return Err(E_POINTER);
    }
    Ok(0)
}

fn customize_dialog(
    dialog: &mut Dialog,
    memory: &mut dyn GuestMemory,
    slot: u32,
    args: &[u64],
) -> Result<u64, u32> {
    if slot == 27 {
        return Ok(0);
    }
    let id = args[1] as u32;
    if slot == 26 {
        text(memory, args[2])?;
        return Ok(0);
    }
    if slot == 6 {
        if dialog.encoding_control.is_some() {
            return Err(E_NOTIMPL);
        }
        dialog.encoding_control = Some(EncodingControl {
            id,
            selected: 0,
            items: Vec::new(),
        });
        return Ok(0);
    }
    let control = dialog.encoding_control.as_mut().ok_or(E_NOTIMPL)?;
    if id != control.id {
        return Err(E_INVALIDARG);
    }
    match slot {
        19 => {
            if control.items.len() == wire::FILE_MAX_ENCODINGS
                || control.items.iter().any(|(id, _)| *id == args[2] as u32)
            {
                return Err(E_INVALIDARG);
            }
            control.items.push((args[2] as u32, text(memory, args[3])?));
        }
        24 => output(memory, args[2], u64::from(control.selected), 4)?,
        25 => {
            if !control.items.iter().any(|(id, _)| *id == args[2] as u32) {
                return Err(E_INVALIDARG);
            }
            control.selected = args[2] as u32;
        }
        _ => return Err(E_NOTIMPL),
    }
    Ok(0)
}

fn show(dialog: &mut Dialog, owner: u32, services: &mut dyn GuestServices) -> Result<(), u32> {
    dialog.result = None;
    let mut packet = wire::EMPTY;
    let kind = if dialog.save { wire::SAVE } else { wire::OPEN };
    packet.values[0] = kind;
    packet.values[4] = dialog.filter_index;
    packet.values[60] = owner;
    let folder = if dialog.folder.is_empty() {
        &dialog.default_folder
    } else {
        &dialog.folder
    };
    let file = if dialog.filename.contains(['\\', '/']) || folder.is_empty() {
        dialog.filename.clone()
    } else {
        alloc::format!("{}\\{}", folder.trim_end_matches('\\'), dialog.filename)
    };
    if !packet.set_string(0, &file)
        || !packet.set_string(1, &dialog.title)
        || !packet.set_string(3, &dialog.extension)
    {
        return Err(E_INVALIDARG);
    }
    packet.text[2][..dialog.filters.len()].copy_from_slice(&dialog.filters);
    if let Some(control) = dialog.encoding_control.as_ref() {
        packet.values[wire::FILE_ENCODING_COUNT] = control.items.len() as u32;
        packet.values[wire::FILE_ENCODING_SELECTION] = control
            .items
            .iter()
            .position(|(id, _)| *id == control.selected)
            .unwrap_or(0) as u32;
        let mut offset = dialog.filters.len() + 1;
        for (_, title) in &control.items {
            if offset + title.len() >= packet.text[2].len() {
                return Err(E_INVALIDARG);
            }
            packet.text[2][offset..offset + title.len()].copy_from_slice(title.as_bytes());
            offset += title.len() + 1;
        }
    }
    let mut bytes = vec![0; wire::PACKET_SIZE];
    packet.encode(&mut bytes);
    let response = services.desktop_dialog(&bytes).map_err(|_| E_FAIL)?;
    let reply = wire::Packet::decode(&response).ok_or(E_FAIL)?;
    if reply.values[0] != kind {
        return Err(E_FAIL);
    }
    match reply.values[1] {
        wire::CANCELLED => return Err(ERROR_CANCELLED),
        wire::ACCEPTED => {}
        _ => return Err(E_FAIL),
    }
    dialog.result = Some(
        reply
            .string(0)
            .filter(|path| !path.is_empty())
            .ok_or(E_FAIL)?
            .into(),
    );
    dialog.filter_index = reply.values[4];
    if let Some(control) = dialog.encoding_control.as_mut() {
        if let Some((id, _)) = control
            .items
            .get(reply.values[wire::FILE_ENCODING_SELECTION] as usize)
        {
            control.selected = *id;
        }
    }
    Ok(())
}
