use super::*;

const RT_DIALOG: u16 = 5;
const WS_CHILD: u32 = 0x4000_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_TABSTOP: u32 = 0x0001_0000;
const WS_DISABLED: u32 = 0x0800_0000;
const DS_SETFONT: u32 = 0x40;
const WM_INITDIALOG: u64 = 0x110;
const WM_COMMAND: u64 = 0x111;
const WM_DESTROY: u64 = 2;
const WM_NCDESTROY: u64 = 0x82;
const ERROR_INVALID_WINDOW_HANDLE: u32 = 1400;
const ERROR_INVALID_DATA: u32 = 13;
const ERROR_NOT_SUPPORTED: u32 = 50;
pub(in super::super) const GATEWAY: u32 = 0xfffd;

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], ApiError> {
        let (field, rest) = self.0.split_first_chunk().ok_or(ERROR_INVALID_DATA)?;
        self.0 = rest;
        Ok(*field)
    }

    fn skip(&mut self, count: usize) -> Result<(), ApiError> {
        self.0 = self.0.get(count..).ok_or(ERROR_INVALID_DATA)?;
        Ok(())
    }

    fn short(&mut self) -> Result<u16, ApiError> {
        Ok(u16::from_le_bytes(self.take()?))
    }

    fn dword(&mut self) -> Result<u32, ApiError> {
        Ok(u32::from_le_bytes(self.take()?))
    }

    fn rect(&mut self) -> Result<[i16; 4], ApiError> {
        let mut rect = [0; 4];
        for unit in &mut rect {
            *unit = self.short()? as i16;
        }
        if rect[2] < 0 || rect[3] < 0 {
            return Err(ERROR_INVALID_DATA.into());
        }
        Ok(rect)
    }

    fn field(&mut self) -> Result<Field, ApiError> {
        let first = self.short()?;
        if first == 0xffff {
            return Ok(Field::Ordinal(self.short()?));
        }
        let mut text = Vec::new();
        let mut unit = first;
        while unit != 0 {
            if text.len() == 1023 {
                return Err(ERROR_INVALID_DATA.into());
            }
            text.push(unit);
            unit = self.short()?;
        }
        Ok(Field::Text(String::from_utf16_lossy(&text)))
    }
}

enum Field {
    Ordinal(u16),
    Text(String),
}

impl Field {
    fn text(self) -> Result<String, ApiError> {
        match self {
            Self::Text(text) => Ok(text),
            Self::Ordinal(_) => Err(ERROR_NOT_SUPPORTED.into()),
        }
    }

    fn control(&self) -> Result<u32, ApiError> {
        let class = match self {
            Self::Ordinal(0x80) => "button",
            Self::Ordinal(0x81) => "edit",
            Self::Ordinal(0x82) => "static",
            Self::Ordinal(0x85) => "combobox",
            Self::Ordinal(_) => return Err(ERROR_NOT_SUPPORTED.into()),
            Self::Text(text) => text,
        };
        Ok(match class.to_ascii_lowercase().as_str() {
            "button" => 6,
            "edit" => w::EDIT_CONTROL,
            "static" => w::STATIC_CONTROL,
            "combobox" => 4,
            "syslistview32" => 1,
            "msctls_progress32" => w::PROGRESS_CONTROL,
            _ => return Err(ERROR_NOT_SUPPORTED.into()),
        })
    }
}

struct Control {
    id: u32,
    kind: u32,
    style: u32,
    rect: [i16; 4],
    title: String,
}

struct Template {
    style: u32,
    rect: [i16; 4],
    title: String,
    logfont: Option<[u8; 92]>,
    controls: Vec<Control>,
}

impl Template {
    fn parse(bytes: &[u8]) -> Result<Self, ApiError> {
        let mut reader = Reader(bytes);
        let extended = bytes.get(2..4) == Some(&[0xff, 0xff]);
        let style = if extended {
            if reader.short()? != 1 {
                return Err(ERROR_INVALID_DATA.into());
            }
            reader.skip(10)?;
            reader.dword()?
        } else {
            let style = reader.dword()?;
            reader.skip(4)?;
            style
        };
        let count = usize::from(reader.short()?);
        let rect = reader.rect()?;
        let menu = reader.field()?.text()?;
        let class = reader.field()?.text()?;
        if !menu.is_empty() || !(class.is_empty() || class == "#32770") {
            return Err(ERROR_NOT_SUPPORTED.into());
        }
        let title = reader.field()?.text()?;
        let logfont = if style & DS_SETFONT != 0 {
            let point_size = i32::from(reader.short()?);
            let mut logfont = [0; 92];
            // Convert points at the desktop's 96 DPI. A negative LOGFONT
            // height describes the glyphs rather than the full line cell.
            let height = -(point_size * 96 + 36) / 72;
            logfont[..4].copy_from_slice(&height.to_le_bytes());
            let (weight, italic, charset) = if extended {
                let weight = reader.short()?;
                let [italic, charset] = reader.take()?;
                (i32::from(weight), italic, charset)
            } else {
                (400i32, 0, 1)
            };
            logfont[16..20].copy_from_slice(&weight.to_le_bytes());
            logfont[20] = italic;
            logfont[23] = charset;
            for (field, unit) in logfont[28..90]
                .chunks_exact_mut(2)
                .zip(reader.field()?.text()?.encode_utf16())
            {
                field.copy_from_slice(&unit.to_le_bytes());
            }
            Some(logfont)
        } else {
            None
        };
        if count >= 256 {
            return Err(ERROR_INVALID_DATA.into());
        }
        let mut controls = Vec::with_capacity(count);
        for _ in 0..count {
            let offset = bytes.len() - reader.0.len();
            reader.skip(offset.next_multiple_of(4) - offset)?;
            let style = if extended {
                reader.skip(8)?;
                reader.dword()?
            } else {
                let style = reader.dword()?;
                reader.skip(4)?;
                style
            };
            let rect = reader.rect()?;
            let id = if extended {
                reader.dword()?
            } else {
                u32::from(reader.short()?)
            };
            let kind = reader.field()?.control()?;
            let title = reader.field()?.text()?;
            if reader.short()? != 0 {
                return Err(ERROR_NOT_SUPPORTED.into());
            }
            controls.push(Control {
                id,
                kind,
                style,
                rect,
                title,
            });
        }
        Ok(Self {
            style,
            rect,
            title,
            logfont,
            controls,
        })
    }
}

#[derive(Clone, Copy)]
pub(super) struct Modal {
    hwnd: u32,
    owner: u32,
    restore_owner: bool,
    message: u64,
    return_pc: u64,
    result: Option<u64>,
    buttons: Option<MessageBoxButtons>,
}

#[derive(Clone, Copy)]
struct MessageBoxButtons {
    available: &'static [(u32, &'static str)],
    default: u32,
    cancel: Option<u32>,
}

impl MessageBoxButtons {
    fn from_style(style: u32) -> Result<Self, ApiError> {
        let (available, cancel): (&[_], _) = match style & 0xf {
            0 => (&[(1, "OK")], Some(1)),
            1 => (&[(1, "OK"), (2, "Cancel")], Some(2)),
            2 => (&[(3, "Abort"), (4, "Retry"), (5, "Ignore")], None),
            3 => (&[(6, "Yes"), (7, "No"), (2, "Cancel")], Some(2)),
            4 => (&[(6, "Yes"), (7, "No")], None),
            5 => (&[(4, "Retry"), (2, "Cancel")], Some(2)),
            6 => (
                &[(2, "Cancel"), (10, "Try Again"), (11, "Continue")],
                Some(2),
            ),
            _ => return Err(87u32.into()),
        };
        let index = ((style >> 8) & 3) as usize;
        let default = available.get(index).unwrap_or(&available[0]).0;
        Ok(Self {
            available,
            default,
            cancel,
        })
    }

    fn result(self, message: Message) -> Option<u32> {
        match (message.message, message.wp as u32) {
            (0x10, _) | (0x100 | 0x102, 27) => self.cancel,
            (0x100 | 0x102, 13) => Some(self.default),
            (0x111, id) if self.available.iter().any(|(button, _)| *button == id) => Some(id),
            _ => None,
        }
    }
}

impl Modal {
    pub(super) fn owns(&self, hwnd: u32) -> bool {
        self.hwnd == hwnd
    }
}

pub(super) fn create_window(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    mut request: Box<w::Packet>,
    title: String,
    procedure: u64,
) -> Result<u32, ApiError> {
    let hwnd = image.win32.user.next;
    let next = hwnd.checked_add(1).ok_or(8u32)?;
    request.values[5] = hwnd;
    copied_text(&mut request, &title)?;
    let response = send(services, &request)?;
    let (width, height) = if (request.values[6] == 0
        && matches!(
            request.values[23],
            w::RESOURCE_DIALOG_WINDOW | w::MESSAGE_BOX_WINDOW
        ))
        || (request.values[6] != 0 && response.values[22] == w::MESSAGE_BOX_WINDOW)
    {
        (response.values[15], response.values[16])
    } else {
        (request.values[15], request.values[16])
    };
    image.win32.user.next = next;
    let thread_id = image.thread_id();
    image.win32.user.windows.push(Window {
        thread_id,
        hwnd,
        parent: request.values[6],
        style: request.values[18],
        system_menu: None,
        menu: 0,
        id: request.values[17],
        kind: request.values[7],
        control_font: 0,
        static_bitmap: 0,
        procedure,
        resource_dialog: request.values[23] == w::RESOURCE_DIALOG_WINDOW,
        class: if request.values[6] == 0 {
            "#32770".into()
        } else {
            String::new()
        },
        title,
        width,
        height,
        wide: true,
        ex_style: 0,
        instance: 0,
        user_data: 0,
        extra: Vec::new(),
        scroll_positions: [0; 2],
        update_region: None,
        redraw_enabled: true,
    });
    Ok(hwnd)
}

pub(super) fn window_request(
    parent: u32,
    kind: u32,
    id: u32,
    style: u32,
    rect: [i16; 4],
) -> Box<w::Packet> {
    let mut request = packet(1, 0);
    request.values[6] = parent;
    request.values[7] = kind;
    request.values[17] = id;
    request.values[18] = style;
    for (index, unit) in rect.into_iter().enumerate() {
        let pixels = if index % 2 == 0 {
            i32::from(unit) * 7 / 4
        } else {
            i32::from(unit) * 15 / 8
        };
        request.values[13 + index] = pixels as u32;
    }
    request
}

pub(super) fn remove(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    hwnd: u32,
) -> Result<(), ApiError> {
    send(services, &packet(2, hwnd))?;
    remove_windows(image, hwnd, services);
    Ok(())
}

fn trampoline(image: &mut GuestImage) -> Result<u64, ApiError> {
    if let Some(address) = image.win32.user.dialog_trampoline {
        return Ok(address);
    }
    let address = create_trampoline(image, GATEWAY)?;
    image.win32.user.dialog_trampoline = Some(address);
    Ok(address)
}

pub(super) fn create_trampoline(image: &mut GuestImage, gateway: u32) -> Result<u64, ApiError> {
    let address = allocate(image, 0, 16, READ | WRITE | EXECUTE)?;
    let mut code = [0; 7];
    code[0] = 0xb8;
    code[1..5].copy_from_slice(&(catalog::GATEWAY_BASE | gateway).to_le_bytes());
    code[5..].copy_from_slice(if image.thread.context.mode == DecodeMode::X86 {
        &[0xcd, 0x2e]
    } else {
        &[0x0f, 0x05]
    });
    if !image.memory.write_virt(address, &code) {
        return Err(NOACCESS.into());
    }
    Ok(address)
}

pub(super) fn create(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    args: &[u64],
    modal: bool,
) -> Result<u64, ApiError> {
    let owner = args[2] as u32;
    let procedure = args[3];
    if procedure == 0 {
        return Err(ERROR_INVALID_WINDOW_HANDLE.into());
    }
    let template = Template::parse(&resources::template(
        image, services, args[0], RT_DIALOG, args[1], 65536,
    )?)?;
    let child = template.style & WS_CHILD != 0;
    let thread = image.thread_id();
    if (child && (modal || owner == 0))
        || (owner != 0
            && !image.win32.user.windows.iter().any(|window| {
                window.hwnd == owner && window.thread_id == thread && (child || window.parent == 0)
            }))
    {
        return Err(ERROR_INVALID_WINDOW_HANDLE.into());
    }
    if image.win32.user.windows.len() + template.controls.len() + 1 > 256 {
        return Err(8u32.into());
    }
    let message = if modal {
        trampoline(image)?;
        heap_allocate(image, 48)?
    } else {
        0
    };
    let parent = if child { owner } else { 0 };
    let mut request = window_request(parent, 0, 0, template.style & !WS_VISIBLE, template.rect);
    request.values[23] = w::RESOURCE_DIALOG_WINDOW;
    let root = create_window(image, services, request, template.title, procedure);
    let hwnd = match root {
        Ok(hwnd) => hwnd,
        Err(error) => {
            if modal {
                heap_free(image, message)?;
            }
            return Err(error);
        }
    };
    let mut focus = 0;
    for control in template.controls {
        let mut request =
            window_request(hwnd, control.kind, control.id, control.style, control.rect);
        if let Some(logfont) = &template.logfont {
            request.values[w::CONTROL_HAS_LOGFONT] = 1;
            request.text[1][..logfont.len()].copy_from_slice(logfont);
        }
        match create_window(image, services, request, control.title, 0) {
            Ok(child)
                if focus == 0
                    && control.style & (WS_TABSTOP | WS_VISIBLE | WS_DISABLED)
                        == (WS_TABSTOP | WS_VISIBLE) =>
            {
                focus = child
            }
            Ok(_) => {}
            Err(error) => {
                let _ = remove(image, services, hwnd);
                if modal {
                    heap_free(image, message)?;
                }
                return Err(error);
            }
        }
    }
    if modal {
        if let Err(error) = enter_modal(image, services, hwnd, owner, message, None) {
            let _ = remove(image, services, hwnd);
            heap_free(image, message)?;
            return Err(error);
        }
    }
    image.win32.local.user.completion = Some(Completion::DialogInit {
        hwnd,
        focus,
        show: modal || template.style & WS_VISIBLE != 0,
        modal,
    });
    image.win32.local.user.callback = Some((
        procedure,
        [u64::from(hwnd), WM_INITDIALOG, u64::from(focus), args[4]],
    ));
    Ok(u64::from(hwnd))
}

fn enter_modal(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    hwnd: u32,
    owner: u32,
    message: u64,
    buttons: Option<MessageBoxButtons>,
) -> Result<(), ApiError> {
    let restore_owner =
        owner != 0 && invoke(image, "EnableWindow", &[u64::from(owner), 0], services)? == 0;
    image.win32.local.user.modals.push(Modal {
        hwnd,
        owner,
        restore_owner,
        message,
        return_pc: image.thread.context.rip,
        result: None,
        buttons,
    });
    Ok(())
}

fn message_box_string(
    memory: &mut dyn GuestMemory,
    address: u64,
    wide: bool,
) -> Result<String, u32> {
    if wide {
        return string(memory, address, true);
    }
    let mut text = String::new();
    for offset in 0..32768 {
        let byte = word(memory, address.checked_add(offset).ok_or(NOACCESS)?, 1)? as u8;
        if byte == 0 {
            return Ok(text);
        }
        text.push(char::from_u32(u32::from(nls::decode_ansi(byte))).ok_or(1113u32)?);
    }
    Err(87)
}

fn stage_message_box_text(
    services: &mut dyn GuestServices,
    hwnd: u32,
    text: &str,
) -> Result<(), ApiError> {
    let mut request = packet(w::MESSAGE_BOX_TEXT_CHUNK, hwnd);
    let mut offset = 0;
    while offset < text.len() {
        let capacity = request.text.as_flattened().len();
        let mut end = (offset + capacity).min(text.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        let chunk = &text.as_bytes()[offset..end];
        request.values[9] = offset as u32;
        request.values[10] = chunk.len() as u32;
        request.text.as_flattened_mut()[..chunk.len()].copy_from_slice(chunk);
        send(services, &request)?;
        offset = end;
    }
    Ok(())
}

fn stage_message_box_icon(
    services: &mut dyn GuestServices,
    hwnd: u32,
    bytes: &[u8],
) -> Result<(), ApiError> {
    let mut request = packet(w::MESSAGE_BOX_ICON_CHUNK, hwnd);
    let capacity = request.text.as_flattened().len();
    for (index, chunk) in bytes.chunks(capacity).enumerate() {
        request.values[9] = (index * capacity) as u32;
        request.values[10] = chunk.len() as u32;
        request.text.as_flattened_mut()[..chunk.len()].copy_from_slice(chunk);
        send(services, &request)?;
    }
    Ok(())
}

pub(super) fn message_box(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    name: &str,
    args: &[u64],
) -> Result<u64, ApiError> {
    let indirect = matches!(name, "MessageBoxIndirectA" | "MessageBoxIndirectW");
    let wide = name.ends_with('W');
    let (owner, text, caption, style, module, icon) = if indirect {
        let pointer = args[0];
        let width = if image.thread.context.mode == DecodeMode::X86 {
            4
        } else {
            8
        };
        let size = width * 10;
        let bytes = read(&mut image.memory, pointer, size)?;
        let field = |index: usize| {
            let mut value = [0; 8];
            value[..width].copy_from_slice(&bytes[index * width..(index + 1) * width]);
            u64::from_le_bytes(value)
        };
        if field(0) as u32 != size as u32 {
            return Err(87u32.into());
        }
        if field(8) != 0 {
            return Err(ERROR_NOT_SUPPORTED.into());
        }
        (
            field(1),
            field(3),
            field(4),
            field(5) as u32,
            field(2),
            field(6),
        )
    } else {
        (args[0], args[1], args[2], args[3] as u32, 0, 0)
    };
    let icon_style = style & 0xf0;
    if style & !0x3ff != 0
        || !(matches!(icon_style, 0 | 0x10 | 0x20 | 0x30 | 0x40) || indirect && icon_style == 0x80)
    {
        return Err(ERROR_NOT_SUPPORTED.into());
    }
    let buttons = MessageBoxButtons::from_style(style)?;
    let owner = u32::try_from(owner).map_err(|_| ERROR_INVALID_WINDOW_HANDLE)?;
    if owner != 0
        && !image.win32.user.windows.iter().any(|window| {
            window.hwnd == owner && window.parent == 0 && window.thread_id == image.thread_id()
        })
    {
        return Err(ERROR_INVALID_WINDOW_HANDLE.into());
    }
    let title = if caption == 0 {
        "Error".into()
    } else {
        message_box_string(&mut image.memory, caption, wide)?
    };
    let text = if text == 0 {
        String::new()
    } else {
        message_box_string(&mut image.memory, text, wide)?
    };
    let custom_icon = if icon_style == 0x80 {
        let name = if icon > u16::MAX.into() {
            message_box_string(&mut image.memory, icon, wide)?
        } else {
            String::new()
        };
        let frame =
            resources::image_frame(image, services, module, (icon, &name), false, (32, 32))?;
        if frame.bytes.len() > w::MESSAGE_BOX_MAX_ICON_BYTES {
            return Err(ERROR_INVALID_DATA.into());
        }
        Some(frame.bytes)
    } else {
        None
    };
    if image.win32.user.windows.len() + buttons.available.len() + 1 > 256 {
        return Err(8u32.into());
    }
    let mut request = window_request(0, 0, 0, 0x80c8_0000, [0; 4]);
    let mut remaining = text.as_str();
    for index in 1..request.text.len() {
        let mut end = remaining.len().min(request.text[index].len() - 1);
        while !remaining.is_char_boundary(end) {
            end -= 1;
        }
        if !request.set_string(index, &remaining[..end]) {
            return Err(ERROR_NOT_SUPPORTED.into());
        }
        remaining = &remaining[end..];
    }
    let staged = !remaining.is_empty();
    if staged {
        request.values[w::MESSAGE_BOX_TEXT_LENGTH] = text.len() as u32;
    }
    request.values[23] = w::MESSAGE_BOX_WINDOW;
    request.values[w::MESSAGE_BOX_ICON] = icon_style;
    request.values[w::MESSAGE_BOX_ICON_LENGTH] =
        custom_icon.as_ref().map_or(0, |bytes| bytes.len() as u32);
    request.values[w::MESSAGE_BOX_BUTTONS] = buttons.available.len() as u32;
    request.values[w::MESSAGE_BOX_OWNER] = owner;
    request.values[w::MESSAGE_BOX_CAN_CLOSE] = u32::from(buttons.cancel.is_some());
    trampoline(image)?;
    let message = heap_allocate(image, 48)?;
    let hwnd = image.win32.user.next;
    let created = (|| {
        if staged {
            stage_message_box_text(services, hwnd, &text)?;
        }
        if let Some(bytes) = &custom_icon {
            stage_message_box_icon(services, hwnd, bytes)?;
        }
        create_window(image, services, request, title, 0)
    })();
    let hwnd = match created {
        Ok(hwnd) => hwnd,
        Err(error) => {
            if staged {
                let _ = send(services, &packet(w::MESSAGE_BOX_TEXT_CHUNK, hwnd));
            }
            if custom_icon.is_some() {
                let _ = send(services, &packet(w::MESSAGE_BOX_ICON_CHUNK, hwnd));
            }
            heap_free(image, message)?;
            return Err(error);
        }
    };
    let setup = (|| {
        for &(id, label) in buttons.available {
            let default = if id == buttons.default {
                w::BS_DEFPUSHBUTTON
            } else {
                0
            };
            let request = window_request(hwnd, 6, id, WS_VISIBLE | WS_TABSTOP | default, [0; 4]);
            create_window(image, services, request, label.into(), 0)?;
        }
        invoke(image, "ShowWindow", &[u64::from(hwnd), 5], services)?;
        invoke(image, "SetActiveWindow", &[u64::from(hwnd)], services)?;
        enter_modal(image, services, hwnd, owner, message, Some(buttons))
    })();
    if let Err(error) = setup {
        let _ = remove(image, services, hwnd);
        heap_free(image, message)?;
        return Err(error);
    }
    if matches!(icon_style, 0x10 | 0x20 | 0x30 | 0x40) {
        services.message_beep(icon_style);
    }
    Ok(0)
}

pub(super) fn end(image: &mut GuestImage, hwnd: u64, result: u64) -> Result<u64, ApiError> {
    let modal = image
        .win32
        .local
        .user
        .modals
        .iter_mut()
        .rev()
        .find(|modal| u64::from(modal.hwnd) == hwnd)
        .ok_or(ERROR_INVALID_WINDOW_HANDLE)?;
    modal.result.get_or_insert(result);
    Ok(1)
}

pub(super) fn initialized(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    hwnd: u32,
    focus: u32,
    show: bool,
    modal: bool,
    default_focus: bool,
) -> Result<Outcome, ApiError> {
    let exists = image
        .win32
        .user
        .windows
        .iter()
        .any(|window| window.hwnd == hwnd);
    let ended = modal
        && image
            .win32
            .local
            .user
            .modals
            .last()
            .is_some_and(|current| current.result.is_some());
    if exists && !ended {
        if show {
            invoke(image, "ShowWindow", &[u64::from(hwnd), 5], services)?;
            if modal {
                invoke(image, "SetActiveWindow", &[u64::from(hwnd)], services)?;
            }
        }
        if default_focus && focus != 0 {
            invoke(image, "SetFocus", &[u64::from(focus)], services)?;
        }
    }
    if modal {
        resume(image)
    } else {
        Ok(Outcome::Return(if exists { u64::from(hwnd) } else { 0 }))
    }
}

pub(in super::super) fn resume(image: &mut GuestImage) -> Result<Outcome, ApiError> {
    image.thread.context.rip = image
        .win32
        .user
        .dialog_trampoline
        .ok_or(ERROR_INVALID_DATA)?;
    Ok(Outcome::Continue)
}

pub(in super::super) fn poll(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
) -> Result<Outcome, StopReason> {
    let pc = image.thread.context.rip;
    poll_inner(image, services).map_err(|_| StopReason::DataFault { pc })
}

fn poll_inner(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
) -> Result<Outcome, ApiError> {
    let modal = image
        .win32
        .local
        .user
        .modals
        .last()
        .copied()
        .ok_or(ERROR_INVALID_DATA)?;
    let hwnd = u64::from(modal.hwnd);
    let procedure = image
        .win32
        .user
        .windows
        .iter()
        .find(|window| window.hwnd == modal.hwnd)
        .map(|window| window.procedure);
    if let Some(buttons) = modal.buttons {
        if procedure.is_none() {
            return finish(image, services);
        }
        match invoke(image, "GetMessageW", &[modal.message, hwnd, 0, 0], services) {
            Err(ApiError::Retry) => return Ok(Outcome::Retry),
            Ok(0) => {
                let message = message_read(image, modal.message)?;
                queue(image, message)?;
            }
            Ok(_) => {
                let Some(result) = buttons.result(message_read(image, modal.message)?) else {
                    return resume(image);
                };
                end(image, hwnd, u64::from(result))?;
            }
            Err(error) => return Err(error),
        }
        remove(image, services, modal.hwnd)?;
        return finish(image, services);
    }
    if let Some(procedure) = procedure {
        if modal.result.is_some() {
            image.win32.local.user.completion = Some(Completion::DialogDestroy {
                hwnd: modal.hwnd,
                procedure,
                final_message: false,
            });
            enter_callback(image, procedure, [hwnd, WM_DESTROY, 0, 0])?;
            return Ok(Outcome::Continue);
        }
        let polled = invoke(image, "GetMessageW", &[modal.message, hwnd, 0, 0], services);
        match polled {
            Err(ApiError::Retry) => return Ok(Outcome::Retry),
            Ok(0) => {
                let message = message_read(image, modal.message)?;
                queue(image, message)?;
                end(image, hwnd, 0)?;
                return resume(image);
            }
            Ok(_) => {}
            Err(error) => return Err(error),
        }
        let message = message_read(image, modal.message)?;
        if message.hwnd != hwnd || (message.message == super::WM_TIMER && message.lp != 0) {
            invoke(image, "DispatchMessageW", &[modal.message], services)?;
            if let Some((callback, args)) = image.win32.local.user.callback.take() {
                let notification = match image.win32.local.user.completion.take() {
                    Some(Completion::FreeValue(pointer)) => Some(pointer),
                    _ => None,
                };
                image.win32.local.user.completion = Some(Completion::DialogMessage {
                    close: false,
                    notification,
                });
                enter_callback(image, callback, args)?;
                return Ok(Outcome::Continue);
            }
            return resume(image);
        }
        let notification = if message.message == 0x004e {
            let notifications = &mut image.win32.user.notifications;
            notifications
                .iter()
                .position(|pointer| *pointer == message.lp)
                .map(|index| notifications.remove(index))
        } else {
            None
        };
        let cancel = message.message == 0x102 && message.wp == 27;
        image.win32.local.user.completion = Some(Completion::DialogMessage {
            close: message.message == 0x10 || cancel,
            notification,
        });
        let args = if cancel {
            [hwnd, WM_COMMAND, 2, 0]
        } else {
            [hwnd, u64::from(message.message), message.wp, message.lp]
        };
        enter_callback(image, procedure, args)?;
        Ok(Outcome::Continue)
    } else {
        finish(image, services)
    }
}

pub(super) fn message_complete(
    image: &mut GuestImage,
    close: bool,
    handled: bool,
) -> Result<Outcome, ApiError> {
    if close && !handled {
        let hwnd = image
            .win32
            .local
            .user
            .modals
            .last()
            .ok_or(ERROR_INVALID_DATA)?
            .hwnd;
        end(image, u64::from(hwnd), 2)?;
    }
    resume(image)
}

pub(super) fn destroy_complete(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    hwnd: u32,
    procedure: u64,
    final_message: bool,
) -> Result<Outcome, ApiError> {
    if final_message {
        remove(image, services, hwnd)?;
        finish(image, services)
    } else {
        image.win32.local.user.completion = Some(Completion::DialogDestroy {
            hwnd,
            procedure,
            final_message: true,
        });
        enter_callback(image, procedure, [u64::from(hwnd), WM_NCDESTROY, 0, 0])?;
        Ok(Outcome::Continue)
    }
}

fn finish(image: &mut GuestImage, services: &mut dyn GuestServices) -> Result<Outcome, ApiError> {
    let modal = image
        .win32
        .local
        .user
        .modals
        .pop()
        .ok_or(ERROR_INVALID_DATA)?;
    heap_free(image, modal.message)?;
    if modal.owner != 0
        && image
            .win32
            .user
            .windows
            .iter()
            .any(|window| window.hwnd == modal.owner)
    {
        if modal.restore_owner {
            invoke(
                image,
                "EnableWindow",
                &[u64::from(modal.owner), 1],
                services,
            )?;
            let thread = &mut image.win32.local.user;
            thread.focus_root = modal.owner;
            invoke(
                image,
                "SetActiveWindow",
                &[u64::from(modal.owner)],
                services,
            )?;
        }
    }
    image.thread.context.rip = modal.return_pc;
    Ok(Outcome::Return(modal.result.unwrap_or(0)))
}
