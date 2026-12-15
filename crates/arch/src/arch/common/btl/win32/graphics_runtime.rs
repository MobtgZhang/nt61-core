//! Guest COM entry points that work before a WDDM adapter is available.
use super::*;

const E_FAIL: u32 = 0x8000_4005;
const E_NOINTERFACE: u32 = 0x8000_4002;
const E_NOTIMPL: u32 = 0x8000_4001;
const E_POINTER: u32 = 0x8000_4003;
const E_OUTOFMEMORY: u32 = 0x8007_000e;
const DXGI_ERROR_INVALID_CALL: u32 = 0x887a_0001;
const DXGI_ERROR_NOT_FOUND: u32 = 0x887a_0002;
const D3DERR_INVALIDCALL: u32 = 0x8876_086c;

const IUNKNOWN: u128 = 0x4600_0000_0000_00c0_0000_0000_0000_0000;
const IDXGIOBJECT: u128 = 0x2e7a_a643_eb28_e09b_4639_76f3_aec2_2fb8;
const IDXGIFACTORY: u128 = 0x69e3_1a32_aec9_1ab2_44ae_21c7_7b71_66ec;
const IDXGIFACTORY1: u128 = 0x87b3_d183_3c25_29a8_4dba_f26f_770a_ae78;
const ID3DBLOB: u128 = 0x0201_3a9c_980d_58ac_40e2_5195_8ba5_fb08;

// IDXGIObject, IDXGIFactory, then IDXGIFactory1. Counts include This.
const FACTORY_METHODS: [u8; 14] = [3, 1, 1, 4, 3, 4, 3, 3, 3, 2, 4, 3, 3, 1];
const BLOB_METHODS: [u8; 5] = [3, 1, 1, 1, 1];
pub(super) const METHOD_BASE: u32 = 0xff80;
const BLOB_BASE: u32 = METHOD_BASE + FACTORY_METHODS.len() as u32;
pub(super) const METHOD_END: u32 = BLOB_BASE + BLOB_METHODS.len() as u32;

#[derive(Default)]
pub(super) struct State {
    method_stubs: Option<u64>,
    objects: Vec<Object>,
}

struct Object {
    address: u64,
    references: u32,
    kind: Kind,
}

#[derive(Clone, Copy)]
enum Kind {
    Factory { version1: bool },
    Blob { buffer: u64, length: u64 },
}

impl Kind {
    fn supports(self, iid: u128) -> bool {
        match self {
            Self::Factory { version1 } => {
                matches!(iid, IUNKNOWN | IDXGIOBJECT | IDXGIFACTORY)
                    || (version1 && iid == IDXGIFACTORY1)
            }
            Self::Blob { .. } => matches!(iid, IUNKNOWN | ID3DBLOB),
        }
    }
}

fn abi(image: &GuestImage) -> (GuestAbi, usize) {
    if image.thread.context.mode == DecodeMode::X86 {
        (GuestAbi::X86_32, 4)
    } else {
        (GuestAbi::X86_64, 8)
    }
}

fn iid(memory: &mut dyn GuestMemory, address: u64) -> Result<u128, u32> {
    let mut bytes = [0; 16];
    if address == 0 || memory.read_virt(address, &mut bytes) != bytes.len() {
        return Err(E_POINTER);
    }
    Ok(u128::from_le_bytes(bytes))
}

fn store(memory: &mut dyn GuestMemory, address: u64, value: u64, width: usize) -> Result<(), u32> {
    if address == 0 {
        return Err(E_POINTER);
    }
    put(memory, address, value, width).map_err(|_| E_POINTER)
}

fn new_object(image: &mut GuestImage, kind: Kind, output: u64, width: usize) -> Result<u64, u32> {
    image
        .win32
        .graphics_runtime
        .objects
        .try_reserve(1)
        .map_err(|_| E_OUTOFMEMORY)?;
    let stubs = if let Some(stubs) = image.win32.graphics_runtime.method_stubs {
        stubs
    } else {
        let stubs = com::method_stubs(
            image,
            METHOD_BASE,
            FACTORY_METHODS.into_iter().chain(BLOB_METHODS),
        )?;
        image.win32.graphics_runtime.method_stubs = Some(stubs);
        stubs
    };
    let address = allocate(image, 0, PAGE as u64, READ | WRITE).map_err(|_| E_OUTOFMEMORY)?;
    let table = address + width as u64;
    let (first, count) = match kind {
        Kind::Factory { version1: true } => (0, FACTORY_METHODS.len()),
        Kind::Factory { version1: false } => (0, FACTORY_METHODS.len() - 2),
        Kind::Blob { .. } => (FACTORY_METHODS.len(), BLOB_METHODS.len()),
    };
    let build = (|| {
        store(&mut image.memory, address, table, width)?;
        for slot in 0..count {
            let method = stubs + ((first + slot) * com::METHOD_STUB_SIZE) as u64;
            store(
                &mut image.memory,
                table + (slot * width) as u64,
                method,
                width,
            )?;
        }
        protect(image, address, PAGE as u64, 2).map_err(|_| E_FAIL)?;
        store(&mut image.memory, output, address, width)
    })();
    if let Err(error) = build {
        let _ = free(image, address);
        return Err(error);
    }
    image.win32.graphics_runtime.objects.push(Object {
        address,
        references: 1,
        kind,
    });
    Ok(0)
}

fn create_blob(image: &mut GuestImage, length: u64, output: u64, width: usize) -> Result<u64, u32> {
    if output == 0 {
        return Err(D3DERR_INVALIDCALL);
    }
    if !image.memory.probe_write(output, width) {
        return Err(E_POINTER);
    }
    let buffer = allocate(image, 0, length.max(1), READ | WRITE).map_err(|_| E_OUTOFMEMORY)?;
    let result = new_object(image, Kind::Blob { buffer, length }, output, width);
    if result.is_err() {
        let _ = free(image, buffer);
    }
    result
}

fn create_factory(
    image: &mut GuestImage,
    version1: bool,
    requested_iid: u64,
    output: u64,
    width: usize,
) -> Result<u64, u32> {
    store(&mut image.memory, output, 0, width)?;
    let kind = Kind::Factory { version1 };
    if !kind.supports(iid(&mut image.memory, requested_iid)?) {
        return Err(E_NOINTERFACE);
    }
    new_object(image, kind, output, width)
}

pub(super) fn invoke(image: &mut GuestImage, name: &str, args: &[u64]) -> Result<u64, ApiError> {
    let (_, width) = abi(image);
    let result = match name {
        "D3D10CreateBlob" => create_blob(image, args[0], args[1], width),
        "CreateDXGIFactory" | "CreateDXGIFactory1" => {
            create_factory(image, name == "CreateDXGIFactory1", args[0], args[1], width)
        }
        _ => return Err(ApiError::Unsupported),
    };
    Ok(result.unwrap_or_else(u64::from))
}

pub(super) fn dispatch_method(image: &mut GuestImage, id: u32) -> Result<Outcome, StopReason> {
    let (abi, width) = abi(image);
    let blob = id >= BLOB_BASE;
    let (slot, method_counts) = if blob {
        (id - BLOB_BASE, &BLOB_METHODS[..])
    } else {
        (id - METHOD_BASE, &FACTORY_METHODS[..])
    };
    let count = usize::from(method_counts[slot as usize]);
    let args = nt61::capture_arguments(abi, &image.thread.context.regs, count, &mut image.memory)
        .map_err(|_| StopReason::DataFault {
        pc: image.thread.context.rip,
    })?;
    let result = method(image, blob, slot, &args[..count], width);
    Ok(Outcome::Return(result.unwrap_or_else(u64::from)))
}

fn method(
    image: &mut GuestImage,
    blob: bool,
    slot: u32,
    args: &[u64],
    width: usize,
) -> Result<u64, u32> {
    let objects = &mut image.win32.graphics_runtime.objects;
    let index = objects
        .iter()
        .position(|object| object.address == args[0])
        .ok_or(E_POINTER)?;
    let object = &mut objects[index];
    if blob != matches!(object.kind, Kind::Blob { .. }) {
        return Err(E_NOINTERFACE);
    }
    match slot {
        0 => {
            store(&mut image.memory, args[2], 0, width)?;
            if !object.kind.supports(iid(&mut image.memory, args[1])?) {
                return Err(E_NOINTERFACE);
            }
            let references = object.references.checked_add(1).ok_or(E_OUTOFMEMORY)?;
            store(&mut image.memory, args[2], object.address, width)?;
            object.references = references;
            return Ok(0);
        }
        1 => {
            object.references = object.references.checked_add(1).ok_or(E_OUTOFMEMORY)?;
            return Ok(u64::from(object.references));
        }
        2 => {
            object.references -= 1;
            let references = object.references;
            if references == 0 {
                let object = objects.swap_remove(index);
                let _ = free(image, object.address);
                if let Kind::Blob { buffer, .. } = object.kind {
                    let _ = free(image, buffer);
                }
            }
            return Ok(u64::from(references));
        }
        _ => {}
    }
    match (object.kind, slot) {
        (Kind::Blob { buffer, .. }, 3) => Ok(buffer),
        (Kind::Blob { length, .. }, 4) => Ok(length),
        (Kind::Factory { .. }, 6) => {
            store(&mut image.memory, args[2], 0, width)?;
            Err(E_NOINTERFACE)
        }
        // The Basic session has no WDDM adapter. Firmware and paravirtual
        // framebuffer devices cannot service a DXGI adapter handle.
        (Kind::Factory { .. }, 7) | (Kind::Factory { version1: true }, 12) => {
            store(&mut image.memory, args[2], 0, width).map_err(|_| DXGI_ERROR_INVALID_CALL)?;
            Err(DXGI_ERROR_NOT_FOUND)
        }
        (Kind::Factory { version1: true }, 13) => Ok(1),
        (Kind::Factory { version1: false }, 12 | 13) => Err(E_NOINTERFACE),
        _ => Err(E_NOTIMPL),
    }
}
