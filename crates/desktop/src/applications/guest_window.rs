//! HWND-backed controls hosted in the Aero compositor. Protocol values never
//! contain pointers: nested Win32 structures are unpacked by the guest runtime.
use crate::{
    controls::*,
    graphics::font::{FontLib, FontLibrary},
    graphics::{Rect, Surface},
    shell::{
        chrome::{FRAME_HEIGHT, FRAME_WIDTH},
        ShellModel,
    },
    widgets::{
        combo_box::ComboBox,
        popup_menu::{PopupItem, PopupKey, PopupMenu, PopupResult},
        textbox::TextBox,
    },
};
use alloc::{
    borrow::Cow,
    rc::Rc,
    string::{String, ToString},
    vec::Vec,
};
use nt61_abi::dialog_bridge as w;
mod message_box;
pub(super) use message_box::draw_button as draw_dialog_button;
use message_box::MessageBox;

fn button_caption(text: &str) -> Cow<'_, str> {
    if !text.contains('&') {
        return Cow::Borrowed(text);
    }
    let mut caption = String::with_capacity(text.len());
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        if character == '&' {
            if let Some(next) = characters.next() {
                caption.push(next);
            }
        } else {
            caption.push(character);
        }
    }
    Cow::Owned(caption)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Model {
    List {
        view: ListView,
        extended_style: u32,
    },
    Tree(TreeView),
    Bar(Toolbar),
    Combo {
        items: Vec<PopupItem>,
        combo: ComboBox,
    },
    Text(String),
    Dialog,
    Progress {
        min: i32,
        max: i32,
        position: i32,
        step: i32,
    },
    Button(String),
    Status(Vec<StatusPart>),
    Edit {
        contents: TextBox,
        selection: Option<(u32, u32)>,
        viewport: EditViewport,
        multiline: bool,
        read_only: bool,
        modified: bool,
        text_limit: u32,
        font: Option<EditFont>,
    },
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct EditViewport {
    first_line: usize,
    left: u32,
}

impl EditViewport {
    fn scroll_to_caret(
        &mut self,
        contents: &TextBox,
        rect: Rect,
        font: Option<&EditFont>,
        fonts: &FontLibrary,
    ) {
        let end = edit_byte_range(&contents.text, contents.cursor, contents.cursor).start;
        let prefix = &contents.text[..end];
        let row = prefix.bytes().filter(|&byte| byte == b'\n').count();
        let line = prefix
            .rsplit('\n')
            .next()
            .unwrap_or_default()
            .trim_end_matches('\r');
        let (width, line_height) = font
            .and_then(|choice| {
                let (face, height) = choice.resolve(fonts)?;
                Some((face.measure(line, choice.pixels)?.width, height))
            })
            .unwrap_or_else(|| ((line.chars().count() as u32).saturating_mul(8), 20));
        let rows = (rect.height.saturating_sub(3) / line_height).max(1) as usize;
        self.first_line = self.first_line.clamp(row.saturating_sub(rows - 1), row);
        let visible_width = rect.width.saturating_sub(9);
        self.left = self.left.clamp(width.saturating_sub(visible_width), width);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EditFont {
    pixels: u32,
    face: super::notepad::Font,
}
impl EditFont {
    fn resolve(&self, fonts: &FontLibrary) -> Option<(Rc<FontLib>, u32)> {
        let face = fonts.get(self.face.bytes()).ok()?;
        let line_height = face.line_metrics(self.pixels)?.line_height.max(1);
        Some((face, line_height))
    }

    fn from_logfont(bytes: &[u8; 1024]) -> Self {
        let height = i32::from_le_bytes(bytes[..4].try_into().unwrap()).unsigned_abs();
        let weight = i32::from_le_bytes(bytes[16..20].try_into().unwrap());
        let name: Vec<u16> = bytes[28..92]
            .chunks_exact(2)
            .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
            .take_while(|&unit| unit != 0)
            .collect();
        let name = String::from_utf16_lossy(&name);
        let fixed = bytes[27] & 3 == 1
            || [
                "Lucida Console",
                "Consolas",
                "Courier New",
                "DejaVu Sans Mono",
            ]
            .iter()
            .any(|family| name.eq_ignore_ascii_case(family));
        Self {
            pixels: if height == 0 {
                13
            } else {
                height.clamp(1, 128)
            },
            face: super::notepad::Font {
                sans: !fixed,
                style: u8::from(weight >= 700) | (u8::from(bytes[20] != 0) << 1),
                ..Default::default()
            },
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct StatusPart {
    right: i32,
    style: u32,
    text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StaticBitmap {
    width: u32,
    height: u32,
    colors: Vec<u32>,
}

impl StaticBitmap {
    fn draw(&self, frame: &mut Surface, bounds: Rect, style: u32) {
        let (width, height) = if style & w::SS_REALSIZECONTROL != 0 {
            (bounds.width, bounds.height)
        } else {
            (self.width, self.height)
        };
        let (x, y) = if style & w::SS_CENTERIMAGE != 0 {
            (
                bounds.x + (bounds.width as i32 - width as i32) / 2,
                bounds.y + (bounds.height as i32 - height as i32) / 2,
            )
        } else {
            (bounds.x, bounds.y)
        };
        let bitmap = Rect::new(x, y, width, height);
        let Some(visible) = bitmap
            .intersection(&bounds)
            .and_then(|rect| rect.intersection(&frame.drawing_bounds()))
        else {
            return;
        };
        for row in visible.y..visible.y + visible.height as i32 {
            let source_row = (row - y) as usize * self.height as usize / height as usize;
            for column in visible.x..visible.x + visible.width as i32 {
                let source_column = (column - x) as usize * self.width as usize / width as usize;
                frame.set_pixel(
                    column as u32,
                    row as u32,
                    self.colors[source_row * self.width as usize + source_column],
                );
            }
        }
    }
}
impl StatusPart {
    fn new(text: String) -> Self {
        Self {
            right: -1,
            style: 0,
            text,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Control {
    hwnd: u32,
    id: u32,
    parent: u32,
    rect: Rect,
    model: Model,
    visible: bool,
    enabled: bool,
    tab_stop: bool,
    folder_tree: bool,
    previous: u64,
    button_style: u32,
    button_check: u32,
    button_pushed: bool,
    static_style: Option<u32>,
    static_bitmap: Option<StaticBitmap>,
    label_font: Option<EditFont>,
    fills: Vec<(Rect, u32)>,
}
impl Control {
    fn is_group_box(&self) -> bool {
        self.button_style == w::BS_GROUPBOX && matches!(self.model, Model::Button(_))
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scene {
    pub client: u32,
    pub hwnd: u32,
    controls: Vec<Control>,
    events: Vec<w::Packet>,
    pub(crate) pointer_position: (i32, i32),
    focus: Option<u32>,
    hidden_minimized: Option<bool>,
    minimized_position: [i32; 2],
    maximized_position: [i32; 2],
    enabled: bool,
    close_enabled: bool,
    dialog: bool,
    folder_picker: bool,
    message_box: Option<MessageBox>,
    pub(crate) message_box_owner: u32,
    body: Rect,
    capture: Option<u32>,
    folder_click: Option<(u32, u64, i32, i32)>,
    fonts: FontLibrary,
    fills: Vec<(Rect, u32)>,
    popup: Option<(u32, PopupMenu, PopupResult)>,
    pending_static_bitmap: Option<(u32, u64, StaticBitmap)>,
}
fn scalar(p: &mut w::Packet, value: u64) {
    p.values[20] = value as u32;
    p.values[21] = (value >> 32) as u32;
}
fn value(p: &w::Packet, index: usize) -> u64 {
    p.values[index] as u64 | ((p.values[index + 1] as u64) << 32)
}
impl Scene {
    pub(super) fn message_box_copy(&self, title: &str) -> Option<String> {
        let message_box = self.message_box.as_ref().filter(|_| self.enabled)?;
        let buttons = self
            .controls
            .iter()
            .filter_map(|control| match &control.model {
                Model::Button(label) if control.visible => Some(label.as_str()),
                _ => None,
            });
        Some(message_box.clipboard_text(title, buttons))
    }

    pub(crate) fn resize_folder_picker(&mut self, width_delta: i32, height_delta: i32) {
        for control in &mut self.controls {
            match &mut control.model {
                Model::Tree(tree) => {
                    control.rect.width = control.rect.width.saturating_add_signed(width_delta);
                    control.rect.height = control.rect.height.saturating_add_signed(height_delta);
                    tree.scroll(0, TreeView::folder_rows_in(control.rect));
                }
                Model::Edit { .. } => {
                    control.rect.width = control.rect.width.saturating_add_signed(width_delta);
                    control.rect.y += height_delta;
                }
                Model::Button(_) => {
                    control.rect.y += height_delta;
                    if matches!(control.id, w::FOLDER_PICKER_OK | w::FOLDER_PICKER_CANCEL) {
                        control.rect.x += width_delta;
                    }
                }
                Model::Text(_) if control.id == w::FOLDER_PICKER_PATH_LABEL => {
                    control.rect.y += height_delta;
                }
                Model::Text(_) => {
                    control.rect.width = control.rect.width.saturating_add_signed(width_delta);
                }
                _ => {}
            }
        }
    }

    pub fn captures_pointer(&self) -> bool {
        self.capture.is_some()
            || self
                .popup
                .as_ref()
                .is_some_and(|(_, menu, _)| menu.is_open())
            || self
                .controls
                .iter()
                .any(|c| matches!(&c.model,Model::Combo{combo,..}if combo.popup().is_open()))
    }
    fn contains(&self, hwnd: u32) -> bool {
        self.hwnd == hwnd || self.controls.iter().any(|c| c.hwnd == hwnd)
    }
    fn event(&mut self, hwnd: u32, message: u32, wp: u64, lp: u64) {
        if self.events.len() >= 256 {
            return;
        }
        let mut p = w::EMPTY;
        p.values[5] = hwnd;
        p.values[8] = message;
        p.values[9] = wp as u32;
        p.values[10] = (wp >> 32) as u32;
        p.values[11] = lp as u32;
        p.values[12] = (lp >> 32) as u32;
        p.values[w::WINDOW_EVENT_POSITION].copy_from_slice(&[
            self.pointer_position.0 as u32,
            self.pointer_position.1 as u32,
        ]);
        p.values[w::WINDOW_EVENT_HAS_POSITION] = 1;
        self.events.push(p);
    }
    pub fn close_request(&mut self) {
        if self.enabled && self.close_enabled && !self.events.iter().any(|p| p.values[8] == 0x10) {
            self.event(self.hwnd, 0x10, 0, 0);
        }
    }
    fn notify(&mut self, hwnd: u32, id: u32, notification: CommonNotification) {
        let parent = self
            .controls
            .iter()
            .find(|control| control.hwnd == hwnd)
            .map_or(self.hwnd, |control| control.parent);
        if let Some(control) = self
            .controls
            .iter_mut()
            .find(|c| c.hwnd == hwnd && c.folder_tree)
        {
            let Model::Tree(tree) = &control.model else {
                return;
            };
            let selected = tree.selected().unwrap_or(0);
            let previous = core::mem::replace(&mut control.previous, selected);
            if selected != previous {
                self.event(
                    self.hwnd,
                    w::FOLDER_TREE_SELECTED,
                    selected,
                    u64::from(hwnd),
                );
            }
            match notification {
                CommonNotification::Expanded {
                    item,
                    expanded: true,
                    ..
                } => {
                    self.event(self.hwnd, w::FOLDER_TREE_EXPANDED, item, u64::from(hwnd));
                }
                CommonNotification::Activated { item, .. } => {
                    self.event(self.hwnd, w::FOLDER_TREE_ACTIVATED, item, u64::from(hwnd));
                }
                _ => {}
            }
            return;
        }
        let mut detail = [0u32; 8];
        if let Some(c) = self.controls.iter_mut().find(|c| c.hwnd == hwnd) {
            match &c.model {
                Model::List { view: v, .. } => {
                    let item = match notification {
                        CommonNotification::SelectionChanged { item, .. }
                        | CommonNotification::Activated { item, .. }
                        | CommonNotification::Checked { item, .. } => item,
                        _ => 0,
                    };
                    if let Some(i) = v.rows().iter().position(|r| r.id == item) {
                        detail[0] = i as u32;
                        detail[1] = v.rows()[i].data as u32;
                        detail[2] = (v.rows()[i].data as u64 >> 32) as u32;
                        detail[3] = if v.selected().any(|r| r.id == item) {
                            2
                        } else {
                            0
                        };
                    }
                }
                Model::Tree(v) => {
                    let item = match notification {
                        CommonNotification::SelectionChanged { item, .. }
                        | CommonNotification::Activated { item, .. }
                        | CommonNotification::Expanded { item, .. }
                        | CommonNotification::Checked { item, .. } => item,
                        _ => 0,
                    };
                    detail[0] = item as u32;
                    if let Some(i) = v.item(item) {
                        detail[1] = i.data as u32;
                        detail[2] = (i.data as u64 >> 32) as u32;
                        detail[3] = u32::from(i.expanded) * 0x20;
                    }
                    detail[4] = c.previous as u32;
                    if let Some(i) = v.item(c.previous) {
                        detail[5] = i.data as u32;
                        detail[6] = (i.data as u64 >> 32) as u32;
                    }
                    c.previous = v.selected().unwrap_or(0);
                }
                _ => {}
            }
        }
        match notification {
            CommonNotification::Command { command, .. } => {
                self.event(parent, 0x111, command as u64, hwnd as u64)
            }
            CommonNotification::DropDown { command, .. } => {
                self.event(self.hwnd, 0x4e, id as u64, hwnd as u64);
                if let Some(p) = self.events.last_mut() {
                    p.values[22] = (-710i32) as u32;
                    p.values[23] = command;
                }
            }
            CommonNotification::SelectionChanged { item, .. }
            | CommonNotification::Activated { item, .. }
            | CommonNotification::Expanded { item, .. }
            | CommonNotification::Checked { item, .. } => {
                let tree = self
                    .controls
                    .iter()
                    .find(|c| c.hwnd == hwnd)
                    .is_some_and(|c| matches!(c.model, Model::Tree(_)));
                let code = match notification {
                    CommonNotification::Activated { .. } => -3,
                    CommonNotification::Expanded { .. } => -455,
                    _ => {
                        if tree {
                            -451
                        } else {
                            -101
                        }
                    }
                };
                self.event(self.hwnd, 0x4e, id as u64, hwnd as u64);
                if let Some(p) = self.events.last_mut() {
                    p.values[22] = code as u32;
                    p.values[23] = item as u32;
                }
            }
            CommonNotification::ColumnClick { column, .. } => {
                self.event(self.hwnd, 0x4e, id as u64, hwnd as u64);
                if let Some(p) = self.events.last_mut() {
                    p.values[22] = (-108i32) as u32;
                    p.values[23] = column as u32;
                }
            }
        }
        if let Some(p) = self.events.last_mut() {
            p.values[24..32].copy_from_slice(&detail);
        }
    }
    fn bounds(&self, control: &Control, body: Rect) -> Rect {
        let mut bounds = Rect::new(
            body.x + control.rect.x,
            body.y + control.rect.y,
            control.rect.width,
            control.rect.height,
        );
        let mut parent = control.parent;
        while let Some(ancestor) = self.controls.iter().find(|item| item.hwnd == parent) {
            bounds = bounds.translate(ancestor.rect.x, ancestor.rect.y);
            parent = ancestor.parent;
        }
        bounds
    }

    fn button_pressed(&self, control: &Control, hovered: bool) -> bool {
        control.button_pushed || (hovered && self.capture == Some(control.hwnd))
    }

    fn control_visible(&self, control: &Control) -> bool {
        let mut item = control;
        loop {
            if !item.visible {
                return false;
            }
            let Some(parent) = self.controls.iter().find(|entry| entry.hwnd == item.parent) else {
                return true;
            };
            item = parent;
        }
    }

    fn draw_fills(frame: &mut Surface, bounds: Rect, fills: &[(Rect, u32)]) {
        for (rect, color) in fills {
            if let Some(rect) = rect.translate(bounds.x, bounds.y).intersection(&bounds) {
                frame.fill_rect(rect.x, rect.y, rect.width, rect.height, *color);
            }
        }
    }

    pub fn draw<F: Fn(&mut Surface, &str, Rect, u32)>(
        &self,
        frame: &mut Surface,
        body: Rect,
        text: &F,
    ) {
        frame.fill_rect(body.x, body.y, body.width, body.height, 0xfff0f0f0);
        let old = frame.drawing_bounds();
        let clip = old.intersection(&body).unwrap_or(Rect::new(0, 0, 0, 0));
        frame.set_draw_clip(Some(clip));
        let ui_font = self.fonts.get(crate::graphics::font::UI_FONT).ok();
        if let (Some(message_box), Some(font)) = (&self.message_box, &ui_font) {
            message_box.draw(frame, body, font);
        }
        Self::draw_fills(frame, body, &self.fills);
        for c in self.controls.iter().filter(|c| self.control_visible(c)) {
            let r = self.bounds(c, body);
            let label = |frame: &mut Surface, caption: &str, bounds: Rect, color| {
                let Some((font, face, line_height)) = c.label_font.and_then(|font| {
                    let (face, line_height) = font.resolve(&self.fonts)?;
                    Some((font, face, line_height))
                }) else {
                    return text(frame, caption, bounds, color);
                };
                let Some(text_clip) = clip.intersection(&bounds) else {
                    return;
                };
                frame.set_draw_clip(Some(text_clip));
                for (row, line) in caption
                    .lines()
                    .take(bounds.height.div_ceil(line_height) as usize)
                    .enumerate()
                {
                    let y = bounds.y + (row as u32 * line_height) as i32;
                    let _ = face.draw_text(frame, line, bounds.x, y, font.pixels, color);
                }
                frame.set_draw_clip(Some(clip));
            };
            match &c.model {
                Model::Dialog => frame.fill_rect(r.x, r.y, r.width, r.height, 0xfff0f0f0),
                Model::Progress {
                    min, max, position, ..
                } => {
                    frame.fill_rect(r.x, r.y, r.width, r.height, 0xffe6e9ec);
                    frame.stroke_rounded_rect(r, 2, 1, 0xff8a969d);
                    let range = i64::from(*max) - i64::from(*min);
                    if range > 0 {
                        let length = u64::from(r.width.saturating_sub(2));
                        let progress =
                            (i64::from(*position) - i64::from(*min)).clamp(0, range) as u64;
                        frame.fill_rect(
                            r.x + 1,
                            r.y + 1,
                            (length * progress / range as u64) as u32,
                            r.height.saturating_sub(2),
                            0xff53b65b,
                        );
                    }
                }
                Model::List { view, .. } => view.draw(frame, r, text),
                Model::Tree(v) if c.folder_tree => {
                    v.draw_folders(frame, r, self.focus == Some(c.hwnd), text);
                }
                Model::Tree(v) => v.draw(frame, r, text),
                Model::Bar(v) => v.draw(frame, r, text),
                Model::Combo { combo, .. } => combo.draw(frame, r, text),
                Model::Text(_) if c.static_style.is_some() => {
                    if let (Some(style), Some(bitmap)) = (c.static_style, &c.static_bitmap) {
                        bitmap.draw(frame, r, style);
                    }
                }
                Model::Text(s) => label(frame, s, r, 0xff000000),
                Model::Status(parts) => {
                    frame.fill_rect(r.x, r.y, r.width, r.height, 0xfff0f0f0);
                    let mut left = 0;
                    for part in parts {
                        let right = if part.right == -1 {
                            r.width
                        } else {
                            part.right.max(0) as u32
                        }
                        .min(r.width);
                        let panel =
                            Rect::new(r.x + left as i32, r.y, right.saturating_sub(left), r.height);
                        if let Some(panel_clip) = clip.intersection(&panel) {
                            frame.set_draw_clip(Some(panel_clip));
                            if part.style & 0x100 == 0 {
                                let color = if part.style & 0x200 != 0 {
                                    0xff888888
                                } else {
                                    0xffcccccc
                                };
                                frame.fill_rect(panel.x, panel.y, panel.width, 1, color);
                                frame.fill_rect(
                                    panel.x + panel.width as i32 - 1,
                                    panel.y,
                                    1,
                                    panel.height,
                                    color,
                                );
                            }
                            let inset = Rect::new(
                                panel.x + 4,
                                panel.y + 2,
                                panel.width.saturating_sub(8),
                                panel.height.saturating_sub(4),
                            );
                            text(frame, &part.text, inset, 0xff000000);
                            frame.set_draw_clip(Some(clip));
                        }
                        left = right;
                    }
                }
                Model::Edit {
                    contents,
                    font,
                    viewport,
                    ..
                } => {
                    frame.fill_rect(r.x, r.y, r.width, r.height, 0xffffffff);
                    let folder_edit = self.folder_picker;
                    let focused = self.focus == Some(c.hwnd);
                    if folder_edit {
                        frame.stroke_rounded_rect(
                            r,
                            2,
                            1,
                            if focused { 0xff367eac } else { 0xffaabac5 },
                        );
                    }
                    if let Some(edit_clip) = clip.intersection(&r) {
                        frame.set_draw_clip(Some(edit_clip));
                        let mut y = r.y + 3;
                        let start = if folder_edit && focused {
                            contents
                                .cursor
                                .saturating_sub(r.width.saturating_sub(12) as usize / 8)
                        } else {
                            0
                        };
                        let offset = contents
                            .text
                            .char_indices()
                            .nth(start)
                            .map_or(contents.text.len(), |(offset, _)| offset);
                        let display_font = font.and_then(|choice| {
                            choice
                                .resolve(&self.fonts)
                                .map(|(face, line_height)| (face, choice.pixels, line_height))
                        });
                        let scroll = if folder_edit {
                            EditViewport::default()
                        } else {
                            *viewport
                        };
                        let left = scroll.left.min(i32::MAX as u32) as i32;
                        let text_x = (r.x + 4).saturating_sub(left);
                        for line in contents.text[offset..].split('\n').skip(scroll.first_line) {
                            if y >= r.y + r.height as i32 {
                                break;
                            }
                            let line = line.trim_end_matches('\r');
                            if let Some((face, pixels, line_height)) = &display_font {
                                let _ = face.draw_text(frame, line, text_x, y, *pixels, 0xff000000);
                                y += *line_height as i32;
                            } else {
                                let width = r.width.saturating_sub(8).saturating_add(left as u32);
                                text(frame, line, Rect::new(text_x, y, width, 20), 0xff000000);
                                y += 20;
                            }
                        }
                        if folder_edit && focused {
                            let caret = r.x + 4 + contents.cursor.saturating_sub(start) as i32 * 8;
                            frame.fill_rect(
                                caret,
                                r.y + 4,
                                1,
                                r.height.saturating_sub(8),
                                0xff244a63,
                            );
                        }
                        frame.set_draw_clip(Some(clip));
                    }
                }
                Model::Button(s) if c.is_group_box() => {
                    let caption = button_caption(s);
                    let font = c.label_font.and_then(|font| {
                        let (face, _) = font.resolve(&self.fonts)?;
                        Some((face, font.pixels))
                    });
                    let measured = font
                        .as_ref()
                        .map(|(face, pixels)| (face, *pixels))
                        .or_else(|| ui_font.as_ref().map(|face| (face, 12)))
                        .and_then(|(face, pixels)| face.measure(&caption, pixels));
                    let height = measured
                        .as_ref()
                        .map_or(12, |layout| layout.height)
                        .min(r.height);
                    let top = if caption.is_empty() { 0 } else { height / 2 };
                    let outline = Rect::new(r.x, r.y + top as i32, r.width, r.height - top);
                    frame.stroke_rounded_rect(outline, 2, 1, 0xffa5adb4);
                    if !caption.is_empty() {
                        let text_width = measured.map_or(r.width, |layout| layout.width);
                        let width = text_width.saturating_add(4).min(r.width.saturating_sub(12));
                        frame.fill_rect(r.x + 6, r.y + top as i32, width, 1, 0xfff0f0f0);
                        let caption_bounds =
                            Rect::new(r.x + 8, r.y, width.saturating_sub(4), height + 2);
                        label(
                            frame,
                            &caption,
                            caption_bounds,
                            if c.enabled { 0xff000000 } else { 0xff777777 },
                        );
                    }
                }
                Model::Button(s) => {
                    let caption = button_caption(s);
                    let hovered = r.contains(self.pointer_position.0, self.pointer_position.1);
                    let pressed = self.button_pressed(c, hovered);
                    if matches!(c.button_style, 2..=6 | 9) {
                        let glyph = match (matches!(c.button_style, 4 | 9), c.button_check) {
                            (true, 0) => "○",
                            (true, _) => "●",
                            (false, 0) => "□",
                            (false, 2) => "▣",
                            (false, _) => "☑",
                        };
                        let color = if c.enabled { 0xff000000 } else { 0xff777777 };
                        let glyph_color = if self.enabled && c.enabled && pressed {
                            0xff2c628b
                        } else {
                            color
                        };
                        text(
                            frame,
                            glyph,
                            Rect::new(r.x + 2, r.y, 16, r.height),
                            glyph_color,
                        );
                        label(
                            frame,
                            &caption,
                            Rect::new(r.x + 20, r.y, r.width.saturating_sub(20), r.height),
                            color,
                        );
                        continue;
                    }
                    let focused = self.focus == Some(c.hwnd);
                    let custom = c.label_font.and_then(|font| {
                        let (face, _) = font.resolve(&self.fonts)?;
                        Some((face, font.pixels))
                    });
                    let face = custom
                        .as_ref()
                        .map(|(face, pixels)| (face, *pixels))
                        .or_else(|| ui_font.as_ref().map(|face| (face, 12)));
                    let color = if c.enabled { 0xff000000 } else { 0xff777777 };
                    if let Some((font, pixels)) =
                        face.filter(|_| self.dialog && !self.folder_picker)
                    {
                        let enabled = self.enabled && c.enabled;
                        message_box::draw_button(
                            frame,
                            r,
                            font,
                            &caption,
                            enabled,
                            focused
                                || (self.focus.is_none() && c.button_style == w::BS_DEFPUSHBUTTON),
                            pressed,
                            hovered && self.capture.is_none(),
                            pixels,
                        );
                    } else {
                        if pressed && self.enabled && c.enabled {
                            frame.rounded_rect(r, 3, 0xff2c628b);
                            frame.rounded_rect(
                                Rect::new(
                                    r.x + 1,
                                    r.y + 1,
                                    r.width.saturating_sub(2),
                                    r.height.saturating_sub(2),
                                ),
                                2,
                                0xffabdbf5,
                            );
                        } else if self.folder_picker {
                            let default = c.enabled
                                && (focused
                                    || c.id == w::FOLDER_PICKER_OK
                                    || c.button_style == w::BS_DEFPUSHBUTTON);
                            frame.fill_rect(
                                r.x + 1,
                                r.y + 1,
                                r.width.saturating_sub(2),
                                r.height.saturating_sub(2),
                                if c.enabled { 0xfff7fafc } else { 0xffeeeeee },
                            );
                            frame.stroke_rounded_rect(
                                r,
                                3,
                                if default { 2 } else { 1 },
                                if default { 0xff367eac } else { 0xffa5adb4 },
                            );
                        } else {
                            crate::compositor::aero::menu_item(frame, r, true);
                            if c.enabled && c.button_style == w::BS_DEFPUSHBUTTON {
                                frame.stroke_rounded_rect(r, 3, 2, 0xff367eac);
                            }
                        }
                        if let Some((font, pixels)) = face {
                            font.draw_centered_line(frame, &caption, r, pixels, color);
                        } else {
                            label(frame, &caption, r, color);
                        }
                    }
                }
            }
            Self::draw_fills(frame, r, &c.fills);
        }
        for c in &self.controls {
            if let Model::Combo { combo, .. } = &c.model {
                combo.draw_popup(frame, text);
            }
        }
        frame.set_draw_clip(Some(old));
        if let Some((_, menu, _)) = &self.popup {
            menu.draw(frame, text);
        }
    }
    pub fn pointer(&mut self, body: Rect, x: i32, y: i32, down: bool, held: bool, now: u64) {
        if let Some((_, menu, result)) = self.popup.as_mut().filter(|(_, menu, _)| menu.is_open()) {
            *result = menu.pointer(x, y, down);
            return;
        }
        if !self.enabled {
            return;
        }
        self.body = body;
        let release = !down && !held;
        let popup = self
            .controls
            .iter()
            .position(|c| matches!(&c.model,Model::Combo{combo,..}if combo.popup().is_open()));
        let capture = self
            .capture
            .and_then(|h| self.controls.iter().position(|c| c.hwnd == h));
        let target = popup.or(capture).or_else(|| {
            self.controls.iter().rposition(|c| {
                self.control_visible(c)
                    && c.enabled
                    && !c.is_group_box()
                    && (!self.folder_picker || !matches!(c.model, Model::Text(_)))
                    && self.bounds(c, body).contains(x, y)
            })
        });
        let Some(index) = target else {
            return;
        };
        let r = self.bounds(&self.controls[index], body);
        let c = &mut self.controls[index];
        let (hwnd, id) = (c.hwnd, c.id);
        if down {
            self.capture = Some(hwnd);
            self.focus = Some(hwnd);
        }
        let double_click = down
            && c.folder_tree
            && self.folder_click.is_some_and(|(last, time, px, py)| {
                last == hwnd
                    && now.saturating_sub(time) <= 500
                    && x.abs_diff(px) <= 4
                    && y.abs_diff(py) <= 4
            });
        if down {
            self.folder_click = (c.folder_tree && !double_click).then_some((hwnd, now, x, y));
        }
        let action = if down {
            PointerAction::Down
        } else if release {
            PointerAction::Up
        } else {
            PointerAction::Move
        };
        let notification = match &mut c.model {
            Model::List { view: v, .. } => {
                if down {
                    v.click(r, x, y, Modifiers::default(), false)
                } else {
                    None
                }
            }
            Model::Tree(v) if c.folder_tree => v.folder_pointer(r, x, y, action, double_click),
            Model::Tree(v) if down => v.click(r, x, y, false),
            Model::Bar(v) => v.pointer(action, r, x, y),
            Model::Combo { combo, .. } => {
                if matches!(combo.pointer(x, y, down, r, body), PopupResult::Selected(_)) {
                    self.event(self.hwnd, 0x111, (id | 0x10000) as u64, hwnd as u64);
                }
                None
            }
            Model::Button(_) => {
                let click_on_release = self.folder_picker || self.message_box.is_some();
                if c.visible
                    && c.enabled
                    && ((!click_on_release && down)
                        || (click_on_release && release && capture.is_some() && r.contains(x, y)))
                {
                    match c.button_style {
                        3 => c.button_check = u32::from(c.button_check == 0),
                        6 => c.button_check = (c.button_check + 1) % 3,
                        9 => c.button_check = 1,
                        _ => {}
                    }
                    Some(CommonNotification::Command {
                        control: id,
                        command: id,
                    })
                } else {
                    None
                }
            }
            _ => None,
        };
        if release {
            self.capture = None;
        }
        if let Some(n) = notification {
            self.notify(hwnd, id, n);
        }
    }
    pub fn wheel(&mut self, body: Rect, x: i32, y: i32, delta: i32) -> bool {
        if !self.enabled {
            return false;
        }
        if let Some(layout) = self.message_box.as_mut() {
            return body.contains(x, y) && layout.scroll((delta as isize).saturating_mul(-3));
        }
        let Some(index) = self.controls.iter().position(|c| {
            c.folder_tree && c.enabled && c.visible && self.bounds(c, body).contains(x, y)
        }) else {
            return false;
        };
        let control = &mut self.controls[index];
        let Model::Tree(tree) = &mut control.model else {
            return false;
        };
        tree.scroll(
            delta.saturating_mul(-3),
            TreeView::folder_rows_in(control.rect),
        );
        true
    }
    pub fn key(&mut self, key: u8) {
        use super::explorer::input;
        if let Some((_, menu, result)) = self.popup.as_mut().filter(|(_, menu, _)| menu.is_open()) {
            let action = match key {
                input::UP => PopupKey::Up,
                input::DOWN => PopupKey::Down,
                input::HOME => PopupKey::Home,
                input::END => PopupKey::End,
                input::PAGE_UP => PopupKey::PageUp,
                input::PAGE_DOWN => PopupKey::PageDown,
                13 => PopupKey::Enter,
                27 => PopupKey::Escape,
                9 => PopupKey::Tab,
                b' ' => PopupKey::Space,
                _ => return,
            };
            *result = menu.key(action);
            return;
        }
        if !self.enabled {
            return;
        }
        if let Some(layout) = self.message_box.as_mut() {
            match key {
                27 => self.close_request(),
                9 | input::SHIFT_TAB | input::LEFT | input::RIGHT => {
                    let reverse = matches!(key, input::SHIFT_TAB | input::LEFT);
                    let mut cycle = self.controls.iter().map(|c| c.hwnd).collect::<Vec<_>>();
                    if reverse {
                        cycle.reverse();
                    }
                    let start = cycle
                        .iter()
                        .position(|&hwnd| Some(hwnd) == self.focus)
                        .map_or(0, |index| index + 1);
                    self.focus = cycle
                        .iter()
                        .cycle()
                        .skip(start)
                        .take(cycle.len())
                        .copied()
                        .find(|&hwnd| {
                            self.controls
                                .iter()
                                .any(|c| c.hwnd == hwnd && c.visible && c.enabled)
                        });
                }
                13 | b' ' => {
                    if let Some(button) = self.controls.iter().find(|c| {
                        Some(c.hwnd) == self.focus && self.control_visible(c) && c.enabled
                    }) {
                        self.event(
                            self.hwnd,
                            0x111,
                            u64::from(button.id),
                            u64::from(button.hwnd),
                        );
                    }
                }
                input::UP => {
                    layout.scroll(-1);
                }
                input::DOWN => {
                    layout.scroll(1);
                }
                input::PAGE_UP => {
                    layout.scroll(-8);
                }
                input::PAGE_DOWN => {
                    layout.scroll(8);
                }
                _ => {}
            }
            return;
        }
        if !self.dialog && matches!(key, 1..=7 | 11..=12 | 14..=26) {
            let pending = self.events.len();
            self.event(self.hwnd, 0x0100, u64::from(b'A' + key - 1), 1);
            if let Some(event) = self.events.get_mut(pending) {
                event.values[13] = w::WINDOW_KEY_CONTROL;
            }
            return;
        }
        let common = match key {
            input::UP => Some(CommonKey::Up),
            input::DOWN => Some(CommonKey::Down),
            input::LEFT => Some(CommonKey::Left),
            input::RIGHT => Some(CommonKey::Right),
            input::HOME => Some(CommonKey::Home),
            input::END => Some(CommonKey::End),
            input::PAGE_UP => Some(CommonKey::PageUp),
            input::PAGE_DOWN => Some(CommonKey::PageDown),
            13 => Some(CommonKey::Enter),
            b' ' => Some(CommonKey::Space),
            _ => None,
        };
        if key == 27 {
            for c in &mut self.controls {
                if let Model::Combo { combo, .. } = &mut c.model {
                    if combo.popup().is_open() {
                        combo.close();
                        return;
                    }
                }
            }
        }
        if self.dialog && key == 27 {
            self.event(self.hwnd, 0x111, u64::from(w::FOLDER_PICKER_CANCEL), 0);
            return;
        }
        if key == 9 || (key == input::SHIFT_TAB && self.dialog) {
            if self.dialog {
                let controls = self.controls.iter().filter(|c| {
                    self.control_visible(c)
                        && c.enabled
                        && !c.is_group_box()
                        && if self.folder_picker {
                            !matches!(c.model, Model::Text(_))
                        } else {
                            c.tab_stop
                        }
                });
                self.focus = if key == input::SHIFT_TAB {
                    controls
                        .clone()
                        .rev()
                        .skip_while(|c| Some(c.hwnd) != self.focus)
                        .nth(1)
                        .or_else(|| controls.last())
                } else {
                    controls
                        .clone()
                        .skip_while(|c| Some(c.hwnd) != self.focus)
                        .nth(1)
                        .or_else(|| controls.into_iter().next())
                }
                .map(|c| c.hwnd);
                return;
            }
            let next = self
                .controls
                .iter()
                .position(|c| Some(c.hwnd) == self.focus)
                .map_or(0, |i| i + 1);
            self.focus = self
                .controls
                .iter()
                .skip(next)
                .chain(self.controls.iter().take(next))
                .find(|control| !control.is_group_box())
                .map(|c| c.hwnd);
            return;
        }
        if self.dialog && !self.folder_picker && matches!(key, 13 | b' ') {
            let focused = self
                .controls
                .iter()
                .find(|c| Some(c.hwnd) == self.focus && c.visible && c.enabled);
            let is_push_button = |c: &&Control| {
                matches!(c.model, Model::Button(_)) && c.button_style <= w::BS_DEFPUSHBUTTON
            };
            let button = focused.filter(is_push_button).or_else(|| {
                if key != 13
                    || focused.is_some_and(|c| {
                        matches!(
                            &c.model,
                            Model::Edit {
                                multiline: true,
                                ..
                            } | Model::Combo { .. }
                        )
                    })
                {
                    return None;
                }
                self.controls.iter().find(|c| {
                    self.control_visible(c)
                        && c.enabled
                        && (c.button_style == w::BS_DEFPUSHBUTTON || c.id == 1)
                        && is_push_button(c)
                })
            });
            if let Some(button) = button {
                self.notify(
                    button.hwnd,
                    button.id,
                    CommonNotification::Command {
                        control: button.id,
                        command: button.id,
                    },
                );
                return;
            }
        }
        if let Some(index) = self
            .controls
            .iter()
            .position(|c| Some(c.hwnd) == self.focus && c.visible && c.enabled)
        {
            let anchor = self.bounds(&self.controls[index], self.body);
            let c = &mut self.controls[index];
            let (hwnd, id) = (c.hwnd, c.id);
            if self.folder_picker && key == 13 && matches!(c.model, Model::Edit { .. }) {
                self.event(self.hwnd, 0x111, u64::from(w::FOLDER_PICKER_OK), 0);
                return;
            }
            if let Model::Edit {
                contents,
                selection,
                multiline,
                read_only,
                modified,
                text_limit,
                font,
                viewport,
            } = &mut c.model
            {
                let previous_cursor = contents.cursor;
                let (start, end) = selection.as_ref().map_or(
                    (contents.cursor, contents.cursor),
                    |&(anchor, caret)| {
                        (
                            edit_character_index(&contents.text, anchor.min(caret)),
                            edit_character_index(&contents.text, anchor.max(caret)),
                        )
                    },
                );
                let changed = match key {
                    input::LEFT => {
                        if start < end {
                            contents.cursor = start;
                        } else {
                            contents.move_cursor_left();
                        }
                        *selection = None;
                        false
                    }
                    input::RIGHT => {
                        if start < end {
                            contents.cursor = end;
                        } else {
                            contents.move_cursor_right();
                        }
                        *selection = None;
                        false
                    }
                    input::HOME | input::CTRL_HOME => {
                        contents.cursor = 0;
                        *selection = None;
                        false
                    }
                    input::END | input::CTRL_END => {
                        contents.cursor = contents.text.chars().count();
                        *selection = None;
                        false
                    }
                    8 | 127 | input::DELETE if !*read_only && start < end => {
                        let range = edit_byte_range(&contents.text, start, end);
                        contents.text.replace_range(range, "");
                        contents.cursor = start;
                        true
                    }
                    8 | 127 if !*read_only => contents.backspace(),
                    input::DELETE if !*read_only && contents.move_cursor_right() => {
                        contents.backspace()
                    }
                    13 if *multiline && !*read_only => {
                        edit_insert(contents, start, end, "\r\n", *text_limit)
                    }
                    b' '..=b'~' if !*read_only => edit_insert(
                        contents,
                        start,
                        end,
                        char::from(key).encode_utf8(&mut [0; 4]),
                        *text_limit,
                    ),
                    _ => false,
                };
                if !self.folder_picker && (changed || previous_cursor != contents.cursor) {
                    viewport.scroll_to_caret(contents, c.rect, font.as_ref(), &self.fonts);
                }
                if changed {
                    *selection = None;
                    *modified = true;
                    if self.folder_picker {
                        let nonempty = !contents.text.is_empty();
                        self.event(
                            self.hwnd,
                            w::FOLDER_PATH_CHANGED,
                            u64::from(nonempty),
                            u64::from(hwnd),
                        );
                    } else {
                        self.event(
                            self.hwnd,
                            0x0111,
                            u64::from((id & 0xffff) | 0x0300_0000),
                            u64::from(hwnd),
                        );
                    }
                }
                return;
            }
            if let Some(key) = common {
                let n = match &mut c.model {
                    Model::List { view, .. } => view.key(key, Modifiers::default(), 10),
                    Model::Tree(v) if c.folder_tree => {
                        let rows = TreeView::folder_rows_in(anchor);
                        let event = v.key(key, rows);
                        if matches!(
                            event,
                            Some(CommonNotification::Expanded {
                                expanded: false,
                                ..
                            })
                        ) {
                            v.scroll(0, rows);
                        }
                        event
                    }
                    Model::Tree(v) => v.key(key, TreeView::rows_in(anchor)),
                    Model::Button(_)
                        if self.folder_picker
                            && matches!(key, CommonKey::Enter | CommonKey::Space) =>
                    {
                        Some(CommonNotification::Command {
                            control: id,
                            command: id,
                        })
                    }
                    Model::Bar(v) => v.key(key),
                    Model::Combo { combo, .. } => {
                        let k = match key {
                            CommonKey::Up => PopupKey::Up,
                            CommonKey::Down => PopupKey::Down,
                            CommonKey::Enter => PopupKey::Enter,
                            CommonKey::Space => PopupKey::Space,
                            _ => return,
                        };
                        combo.focused = true;
                        if matches!(combo.key(k, anchor, self.body), PopupResult::Selected(_)) {
                            self.event(self.hwnd, 0x111, (id | 0x10000) as u64, hwnd as u64);
                        }
                        None
                    }
                    _ => None,
                };
                if let Some(n) = n {
                    self.notify(hwnd, id, n);
                }
                return;
            }
        }
        self.event(self.hwnd, 0x102, key as u64, 1);
    }
}
fn set_static_bitmap(scene: &mut Scene, hwnd: u32, packet: &w::Packet) -> Result<(), u32> {
    let index = scene
        .controls
        .iter()
        .position(|control| control.hwnd == hwnd)
        .ok_or(1400u32)?;
    if scene.controls[index].static_style.is_none() {
        return Err(87);
    }
    let width = packet.values[13];
    let height = packet.values[14];
    let offset = packet.values[15] as usize;
    let count = packet.values[16] as usize;
    let update = value(packet, 9);
    if (width, height, offset, count) == (0, 0, 0, 0) {
        if scene
            .pending_static_bitmap
            .as_ref()
            .is_some_and(|(target, _, _)| *target == hwnd)
        {
            scene.pending_static_bitmap = None;
        }
        scene.controls[index].static_bitmap = None;
        return Ok(());
    }
    let pixels = (width as usize).checked_mul(height as usize).ok_or(87u32)?;
    if update == 0
        || pixels == 0
        || pixels > w::STATIC_BITMAP_PIXELS
        || offset >= pixels
        || count != (pixels - offset).min(w::STATIC_BITMAP_CHUNK)
    {
        return Err(87);
    }
    if offset == 0 {
        let stored: usize = scene
            .controls
            .iter()
            .enumerate()
            .filter(|(entry, _)| *entry != index)
            .filter_map(|(_, control)| control.static_bitmap.as_ref())
            .map(|bitmap| bitmap.colors.len())
            .sum();
        if stored + pixels > w::STATIC_BITMAP_PIXELS {
            return Err(8);
        }
        let mut colors = Vec::new();
        colors.try_reserve_exact(pixels).map_err(|_| 8u32)?;
        scene.pending_static_bitmap = Some((
            hwnd,
            update,
            StaticBitmap {
                width,
                height,
                colors,
            },
        ));
    }
    let (target, pending, bitmap) = scene.pending_static_bitmap.as_mut().ok_or(87u32)?;
    if (*target, *pending) != (hwnd, update)
        || (bitmap.width, bitmap.height, bitmap.colors.len()) != (width, height, offset)
    {
        return Err(87);
    }
    let colors = packet
        .text
        .iter()
        .flat_map(|block| block.chunks_exact(4))
        .take(count);
    bitmap
        .colors
        .extend(colors.map(|color| 0xff00_0000 | u32::from_le_bytes(color.try_into().unwrap())));
    if bitmap.colors.len() == pixels {
        scene.controls[index].static_bitmap = scene
            .pending_static_bitmap
            .take()
            .map(|(_, _, bitmap)| bitmap);
    }
    Ok(())
}

pub fn execute(shell: &mut ShellModel, p: &mut w::Packet) {
    p.values[1] = w::ACCEPTED;
    p.values[19] = 0;
    let action = p.values[4];
    if action == w::CURSOR_POSITION {
        let (x, y) = shell.pointer_position;
        p.values[20] = x as u32;
        p.values[21] = y as u32;
        return;
    }
    if action == w::SYSTEM_COLOR {
        // The guest desktop currently supports the captured Basic defaults.
        // Native USER consumers use win32k's mutable system palette; theme and
        // per-user color updates still need a shared session settings service.
        let color = nt61_win32_metrics::BASIC_96_COLORS
            .get(p.values[6] as usize)
            .copied()
            .unwrap_or(0);
        scalar(p, color as u64);
        return;
    }
    if action == w::SYSTEM_METRICS {
        let width = shell.viewport.0.min(i32::MAX as u32) as i32;
        let height = shell.viewport.1.min(i32::MAX as u32) as i32;
        let value = nt61_win32_metrics::Display {
            width,
            height,
            work_width: width,
            work_height: height
                .saturating_sub(crate::shell::TASKBAR_HEIGHT as i32)
                .max(0),
            max_track_padding: shell.metrics.max_track_padding(),
        }
        .basic_96_metric(p.values[6] as i32);
        scalar(p, value as u32 as u64);
        return;
    }
    if action == w::SYSTEM_WORK_AREA {
        p.values[20..24].copy_from_slice(&[
            0,
            0,
            shell.viewport.0.min(i32::MAX as u32),
            shell
                .viewport
                .1
                .min(i32::MAX as u32)
                .saturating_sub(crate::shell::TASKBAR_HEIGHT),
        ]);
        return;
    }
    let hwnd = p.values[5];
    let parent = p.values[6];
    let client = p.values[63];
    if action == w::MESSAGE_BOX_ICON_CHUNK {
        let key = (client, hwnd);
        let offset = p.values[9] as usize;
        let length = p.values[10] as usize;
        if length == 0 {
            shell.guest_message_box_icons.remove(&key);
            return;
        }
        if length > p.text.as_flattened().len()
            || offset.saturating_add(length) > w::MESSAGE_BOX_MAX_ICON_BYTES
        {
            p.values[19] = 87;
            return;
        }
        if !shell.guest_message_box_icons.contains_key(&key)
            && (offset != 0 || shell.guest_message_box_icons.len() >= 64)
        {
            p.values[19] = if offset != 0 { 87 } else { 8 };
            return;
        }
        let icon = shell.guest_message_box_icons.entry(key).or_default();
        if offset == 0 {
            icon.clear();
        }
        if offset != icon.len() {
            p.values[19] = 87;
            return;
        }
        if icon.try_reserve(length).is_err() {
            p.values[19] = 8;
            return;
        }
        icon.extend_from_slice(&p.text.as_flattened()[..length]);
        scalar(p, 1);
        return;
    }
    if action == w::MESSAGE_BOX_TEXT_CHUNK {
        let key = (client, hwnd);
        let offset = p.values[9] as usize;
        let length = p.values[10] as usize;
        if length == 0 {
            shell.guest_message_box_text.remove(&key);
            return;
        }
        let capacity = p.text.as_flattened().len();
        if length > capacity || offset.saturating_add(length) > w::MESSAGE_BOX_MAX_TEXT {
            p.values[19] = 87;
            return;
        }
        let Ok(chunk) = core::str::from_utf8(&p.text.as_flattened()[..length]) else {
            p.values[19] = 13;
            return;
        };
        if chunk.contains('\0') {
            p.values[19] = 13;
            return;
        }
        if !shell.guest_message_box_text.contains_key(&key)
            && (offset != 0 || shell.guest_message_box_text.len() >= 64)
        {
            p.values[19] = if offset != 0 { 87 } else { 8 };
            return;
        }
        let text = shell.guest_message_box_text.entry(key).or_default();
        if offset == 0 {
            text.clear();
        }
        if offset != text.len() {
            p.values[19] = 87;
            return;
        }
        text.push_str(chunk);
        scalar(p, 1);
        return;
    }
    if action == w::CLIPBOARD_FORMAT_AVAILABLE {
        let text = shell.files.clipboard_text();
        scalar(
            p,
            u64::from(!text.is_empty() && matches!(p.values[6], 1 | 7 | 13 | 16)),
        );
        return;
    }
    if matches!(
        action,
        w::OPEN_CLIPBOARD | w::CLOSE_CLIPBOARD | w::EMPTY_CLIPBOARD | w::SET_CLIPBOARD_TEXT
    ) {
        let owner = (client, p.values[6]);
        if action == w::OPEN_CLIPBOARD {
            if hwnd != 0
                && !shell.applications.iter().any(|app| {
                    app.guest_window
                        .as_ref()
                        .is_some_and(|scene| scene.client == client && scene.contains(hwnd))
                })
            {
                p.values[19] = 1400;
                return;
            }
            if shell
                .guest_clipboard_lock
                .is_some_and(|holder| holder != owner)
            {
                p.values[19] = 5;
                return;
            }
            if shell.guest_clipboard_lock.is_none() {
                shell.guest_clipboard_open_hwnd = hwnd;
                shell.guest_clipboard_write = false;
                shell.guest_clipboard_lock = Some(owner);
            }
        } else if shell.guest_clipboard_lock != Some(owner) {
            p.values[19] = 1418;
            return;
        } else {
            match action {
                w::CLOSE_CLIPBOARD => shell.guest_clipboard_lock = None,
                w::EMPTY_CLIPBOARD => {
                    shell.files.set_clipboard_text("");
                    shell.guest_clipboard_write = shell.guest_clipboard_open_hwnd != 0;
                }
                w::SET_CLIPBOARD_TEXT => {
                    if !shell.guest_clipboard_write {
                        p.values[19] = 5;
                        return;
                    }
                    let Some(text) = p.string(0) else {
                        p.values[19] = 13;
                        return;
                    };
                    shell.files.set_clipboard_text(text);
                }
                _ => unreachable!(),
            }
        }
        scalar(p, 1);
        return;
    }
    if action == w::FOREGROUND_WINDOW {
        let foreground = shell
            .selected_window
            .filter(|id| {
                shell
                    .taskbar
                    .windows
                    .iter()
                    .any(|window| window.id == *id && !window.minimized)
            })
            .and_then(|id| shell.applications.iter().find(|app| app.window_id == id))
            .and_then(|app| app.guest_window.as_ref())
            .filter(|scene| scene.client == client)
            .map_or(0, |scene| u64::from(scene.hwnd));
        scalar(p, foreground);
        return;
    }
    if action == 8 {
        shell
            .guest_message_box_text
            .retain(|(holder, _), _| *holder != client);
        shell
            .guest_message_box_icons
            .retain(|(holder, _), _| *holder != client);
        if shell
            .guest_clipboard_lock
            .is_some_and(|(holder, _)| holder == client)
        {
            shell.guest_clipboard_lock = None;
        }
        let ids: Vec<u32> = shell
            .applications
            .iter()
            .filter(|app| {
                app.guest_window
                    .as_ref()
                    .is_some_and(|scene| scene.client == client)
            })
            .map(|app| app.window_id)
            .collect();
        for id in ids {
            if let Some(app) = shell
                .applications
                .iter_mut()
                .find(|app| app.window_id == id)
            {
                app.guest_window = None;
            }
            shell.close_window(id);
        }
        scalar(p, 1);
        return;
    }
    if action == 1 && parent == 0 {
        let staged_text = shell.guest_message_box_text.remove(&(client, hwnd));
        let staged_icon = shell.guest_message_box_icons.remove(&(client, hwnd));
        if shell
            .applications
            .iter()
            .filter(|a| a.guest_window.is_some())
            .count()
            >= 64
        {
            p.values[19] = 8;
            return;
        }
        let dialog = p.values[23] != 0;
        let resource_dialog = p.values[23] == w::RESOURCE_DIALOG_WINDOW;
        let folder_picker = p.values[23] == w::FOLDER_PICKER_WINDOW;
        let message_box = if p.values[23] == w::MESSAGE_BOX_WINDOW {
            if staged_text.as_ref().map_or(0, String::len)
                != p.values[w::MESSAGE_BOX_TEXT_LENGTH] as usize
                || staged_icon.as_ref().map_or(0, Vec::len)
                    != p.values[w::MESSAGE_BOX_ICON_LENGTH] as usize
                || staged_icon.is_some() != (p.values[w::MESSAGE_BOX_ICON] == 0x80)
            {
                p.values[19] = 87;
                return;
            }
            let Some(layout) = shell
                .fonts
                .get(crate::graphics::font::UI_FONT)
                .ok()
                .and_then(|font| {
                    MessageBox::new(
                        &font,
                        p,
                        shell.viewport,
                        staged_text,
                        staged_icon.as_deref(),
                    )
                })
            else {
                p.values[19] = 50;
                return;
            };
            Some(layout)
        } else {
            None
        };
        let owner = message_box
            .as_ref()
            .and_then(|_| {
                shell.applications.iter().find(|app| {
                    app.guest_window.as_ref().is_some_and(|scene| {
                        scene.client == client && scene.hwnd == p.values[w::MESSAGE_BOX_OWNER]
                    })
                })
            })
            .and_then(|app| {
                shell
                    .taskbar
                    .windows
                    .iter()
                    .find(|win| win.id == app.window_id)
            })
            .map(|win| win.bounds());
        let id = shell.launch_application(super::AppId::Notepad);
        let hidden = p.values[18] & 0x1000_0000 == 0;
        if let Some(win) = shell.taskbar.windows.iter_mut().find(|v| v.id == id) {
            win.title = p.string(0).unwrap_or("").into();
            if p.values[13] != 0x8000_0000 {
                win.x = p.values[13] as i32;
            }
            if p.values[14] != 0x8000_0000 {
                win.y = p.values[14] as i32;
            }
            win.width = p.values[15].clamp(160, 1920) as i32;
            win.height = p.values[16].clamp(100, 1080) as i32;
            if resource_dialog {
                win.width = p.values[15].min(1920) as i32 + FRAME_WIDTH;
                win.height = p.values[16].min(1080) as i32 + FRAME_HEIGHT;
                win.resource_dialog_style = Some(p.values[18]);
                p.values[15] = win.width as u32;
                p.values[16] = win.height as u32;
            }
            if folder_picker {
                win.x = ((shell.viewport.0 as i32 - win.width) / 2).max(0);
                win.y = ((shell.viewport.1 as i32 - win.height) / 2).max(0);
                win.folder_picker = true;
                win.folder_picker_minimum =
                    (p.values[18] & 0x0004_0000 != 0).then_some((win.width, win.height));
            }
            if let Some(layout) = &message_box {
                let bounds = layout.position(shell.viewport, owner);
                win.x = bounds.x;
                win.y = bounds.y;
                win.width = bounds.width as i32;
                win.height = bounds.height as i32;
                win.message_box = true;
                win.caption_close_enabled = p.values[w::MESSAGE_BOX_CAN_CLOSE] != 0;
                p.values[15] = bounds.width;
                p.values[16] = bounds.height;
            }
            if hidden {
                win.minimized = true;
            }
        }
        let body = shell
            .application_body(id)
            .unwrap_or(Rect::new(0, 0, 640, 480));
        shell
            .applications
            .iter_mut()
            .find(|a| a.window_id == id)
            .unwrap()
            .guest_window = Some(Scene {
            client,
            hwnd,
            controls: Vec::new(),
            events: Vec::new(),
            pointer_position: shell.pointer_position,
            focus: None,
            hidden_minimized: hidden.then_some(false),
            minimized_position: [-1, -1],
            maximized_position: [-1, -1],
            enabled: p.values[18] & 0x08000000 == 0,
            close_enabled: message_box.is_none() || p.values[w::MESSAGE_BOX_CAN_CLOSE] != 0,
            dialog,
            folder_picker,
            message_box_owner: if message_box.is_some() {
                p.values[w::MESSAGE_BOX_OWNER]
            } else {
                0
            },
            message_box,
            body,
            capture: None,
            folder_click: None,
            fonts: shell.fonts.clone(),
            fills: Vec::new(),
            popup: None,
            pending_static_bitmap: None,
        });
        scalar(p, hwnd as u64);
        return;
    }
    let Some(index) = shell.applications.iter().position(|a| {
        a.guest_window.as_ref().is_some_and(|s| {
            s.client == client && s.contains(if action == 1 { parent } else { hwnd })
        })
    }) else {
        p.values[19] = 1400;
        return;
    };
    let id = shell.applications[index].window_id;
    if matches!(action, w::TRACK_POPUP | w::POLL_POPUP) {
        let scene = shell.applications[index].guest_window.as_mut().unwrap();
        if action == w::POLL_POPUP {
            let Some((_, _, result)) = scene.popup.as_ref().filter(|(owner, _, _)| *owner == hwnd)
            else {
                p.values[20] = w::CANCELLED;
                return;
            };
            match *result {
                PopupResult::None => p.values[20] = w::PENDING,
                PopupResult::Cancelled => p.values[20] = w::CANCELLED,
                PopupResult::Selected(command) => {
                    p.values[20] = w::ACCEPTED;
                    p.values[21] = command;
                }
            }
            if p.values[20] != w::PENDING {
                scene.popup = None;
            }
            return;
        }
        let count = p.values[9] as usize;
        if count > w::POPUP_MAX_ITEMS || scene.popup.is_some() {
            p.values[19] = 87;
            return;
        }
        let mut items = Vec::with_capacity(count);
        let mut width = 120;
        for index in 0..count {
            let offset = index % 4 * w::POPUP_ITEM_STRIDE;
            let field = &p.text[index / 4][offset..offset + w::POPUP_ITEM_STRIDE];
            let Some(label) = field
                .iter()
                .position(|byte| *byte == 0)
                .and_then(|end| core::str::from_utf8(&field[..end]).ok())
            else {
                p.values[19] = 13;
                return;
            };
            let flags = p.values[23 + index * 2];
            let label = if flags & 8 != 0 {
                alloc::format!("✓ {label}")
            } else {
                label.into()
            };
            width = width.max((label.chars().count() as u32 * 8 + 28).min(640));
            items.push(PopupItem {
                id: p.values[22 + index * 2],
                text: label,
                enabled: flags & 3 == 0,
                separator: flags & 0x800 != 0,
            });
        }
        let mut menu = PopupMenu::new(items);
        let x = (p.values[13] as i32).saturating_sub(match p.values[18] & 0x0c {
            4 => width as i32 / 2,
            8 => width as i32,
            _ => 0,
        });
        let height = (count as i32 * 24) + 2;
        let y = (p.values[14] as i32).saturating_sub(match p.values[18] & 0x30 {
            0x10 => height / 2,
            0x20 => height,
            _ => 0,
        });
        menu.open(
            Rect::new(x, y, width, 0),
            Rect::new(
                0,
                0,
                shell.viewport.0,
                shell
                    .viewport
                    .1
                    .saturating_sub(crate::shell::TASKBAR_HEIGHT),
            ),
            None,
        );
        let result = if menu.is_open() {
            PopupResult::None
        } else {
            PopupResult::Cancelled
        };
        scene.popup = Some((hwnd, menu, result));
        if result == PopupResult::None {
            shell.select_window(id);
        }
        return;
    }
    if action == w::SET_SYSTEM_CLOSE_ENABLED {
        let scene = shell.applications[index].guest_window.as_mut().unwrap();
        if scene.hwnd != hwnd {
            p.values[19] = 1400;
            return;
        }
        scene.close_enabled = p.values[9] != 0;
        if let Some(window) = shell
            .taskbar
            .windows
            .iter_mut()
            .find(|window| window.id == id)
        {
            window.caption_close_enabled = p.values[9] != 0;
        }
        scalar(p, 1);
        return;
    }
    if action == w::CHILD_WINDOW_FROM_POINT {
        let scene = shell.applications[index].guest_window.as_ref().unwrap();
        let bounds = if scene.hwnd == hwnd {
            shell.application_body(id)
        } else {
            scene
                .controls
                .iter()
                .find(|control| control.hwnd == hwnd)
                .map(|control| control.rect)
        };
        let x = p.values[9] as i32;
        let y = p.values[10] as i32;
        let target =
            if bounds.is_some_and(|rect| Rect::new(0, 0, rect.width, rect.height).contains(x, y)) {
                scene
                    .controls
                    .iter()
                    .rev()
                    .find(|control| control.parent == hwnd && control.rect.contains(x, y))
                    .map_or(hwnd, |control| control.hwnd)
            } else {
                0
            };
        scalar(p, u64::from(target));
        return;
    }
    if action == w::SCREEN_TO_CLIENT {
        let Some(mut bounds) = shell.application_body(id) else {
            p.values[19] = 1400;
            return;
        };
        let scene = shell.applications[index].guest_window.as_ref().unwrap();
        if let Some(control) = scene.controls.iter().find(|control| control.hwnd == hwnd) {
            bounds = scene.bounds(control, bounds);
        }
        p.values[20] = (p.values[9] as i32).wrapping_sub(bounds.x) as u32;
        p.values[21] = (p.values[10] as i32).wrapping_sub(bounds.y) as u32;
        return;
    }
    if action == w::GET_WINDOW_RECT {
        let scene = shell.applications[index].guest_window.as_ref().unwrap();
        let bounds = if scene.hwnd == hwnd {
            shell
                .taskbar
                .windows
                .iter()
                .find(|window| window.id == id)
                .map(|window| {
                    Rect::new(
                        window.x,
                        window.y,
                        window.width as u32,
                        window.height as u32,
                    )
                })
        } else {
            shell.application_body(id).and_then(|body| {
                scene
                    .controls
                    .iter()
                    .find(|control| control.hwnd == hwnd)
                    .map(|control| scene.bounds(control, body))
            })
        };
        let Some(bounds) = bounds else {
            p.values[19] = 1400;
            return;
        };
        p.values[20..24].copy_from_slice(&[
            bounds.x as u32,
            bounds.y as u32,
            bounds.x.saturating_add_unsigned(bounds.width) as u32,
            bounds.y.saturating_add_unsigned(bounds.height) as u32,
        ]);
        return;
    }
    if matches!(action, w::GET_WINDOW_PLACEMENT | w::SET_WINDOW_PLACEMENT) {
        let scene = shell.applications[index].guest_window.as_mut().unwrap();
        let Some(window) = shell
            .taskbar
            .windows
            .iter_mut()
            .find(|window| window.id == id && scene.hwnd == hwnd)
        else {
            p.values[19] = 1400;
            return;
        };
        let fields = &mut p.values[w::WINDOW_PLACEMENT_FIELDS];
        if action == w::GET_WINDOW_PLACEMENT {
            let minimized = scene.hidden_minimized.unwrap_or(window.minimized);
            let show = if minimized {
                2
            } else if window.maximized {
                3
            } else {
                1
            };
            let (x, y, width, height) = window.restore_geometry.unwrap_or((
                window.x,
                window.y,
                window.width,
                window.height,
            ));
            let [min_x, min_y] = scene.minimized_position;
            let [max_x, max_y] = scene.maximized_position;
            fields.copy_from_slice(&[
                0,
                show,
                min_x as u32,
                min_y as u32,
                max_x as u32,
                max_y as u32,
                x as u32,
                y as u32,
                x.saturating_add(width) as u32,
                y.saturating_add(height) as u32,
            ]);
            return;
        }
        let [flags, show, min_x, min_y, max_x, max_y, left, top, right, bottom] =
            core::array::from_fn(|index| fields[index] as i32);
        let Some(width) = right.checked_sub(left).filter(|width| *width >= 0) else {
            p.values[19] = 87;
            return;
        };
        let Some(height) = bottom.checked_sub(top).filter(|height| *height >= 0) else {
            p.values[19] = 87;
            return;
        };
        if !(0..=11).contains(&show) || flags & !7 != 0 {
            p.values[19] = 87;
            return;
        }
        if flags & 1 != 0 {
            scene.minimized_position = [min_x, min_y];
        }
        scene.maximized_position = [max_x, max_y];
        let was_maximized = window.maximized;
        window.restore_normal_placement();
        window.x = left;
        window.y = top;
        window.width = width.clamp(160, 1920);
        window.height = height.clamp(100, 1080);
        let minimized = matches!(show, 2 | 6 | 7 | 11);
        let maximized = show == 3
            || (minimized && flags & 2 != 0)
            || (matches!(show, 0 | 5 | 8) && was_maximized);
        if maximized {
            window.maximize(
                shell.viewport.0,
                shell
                    .viewport
                    .1
                    .saturating_sub(crate::shell::TASKBAR_HEIGHT),
            );
            if scene.maximized_position != [-1, -1] {
                [window.x, window.y] = scene.maximized_position;
            }
        }
        if show == 0 {
            scene.hidden_minimized.get_or_insert(window.minimized);
        } else {
            scene.hidden_minimized = None;
        }
        window.minimized = minimized || show == 0;
        p.values[30] = window.width as u32;
        p.values[31] = window.height as u32;
        return;
    }
    if action == 7
        && shell.applications[index]
            .guest_window
            .as_ref()
            .unwrap()
            .hwnd
            == hwnd
    {
        if let Some(window) = shell
            .taskbar
            .windows
            .iter_mut()
            .find(|window| window.id == id)
        {
            let flags = p.values[9];
            if flags & (w::SWP_NOMOVE | w::SWP_NOSIZE) == 0 {
                window.restore_normal_placement();
            }
            if flags & w::SWP_NOMOVE == 0 {
                window.x = p.values[13] as i32;
                window.y = p.values[14] as i32;
            }
            if flags & w::SWP_NOSIZE == 0 {
                window.width = p.values[15].clamp(160, 1920) as i32;
                window.height = p.values[16].clamp(100, 1080) as i32;
            }
            let scene = shell.applications[index].guest_window.as_mut().unwrap();
            if flags & w::SWP_SHOWWINDOW != 0 {
                window.minimized = scene.hidden_minimized.take().unwrap_or(window.minimized);
            } else if flags & w::SWP_HIDEWINDOW != 0 {
                scene.hidden_minimized.get_or_insert(window.minimized);
                window.minimized = true;
            }
            scalar(p, 1);
            return;
        }
    }
    if action == w::IS_ICONIC {
        let scene = shell.applications[index].guest_window.as_ref().unwrap();
        let minimized = scene.hwnd == hwnd
            && scene.hidden_minimized.unwrap_or_else(|| {
                shell
                    .taskbar
                    .windows
                    .iter()
                    .any(|window| window.id == id && window.minimized)
            });
        scalar(p, u64::from(minimized));
        return;
    }
    if action == w::ACTIVATE_WINDOW {
        if shell.applications[index]
            .guest_window
            .as_ref()
            .unwrap()
            .hwnd
            != hwnd
        {
            p.values[19] = 1400;
            return;
        }
        let foreground_client = shell.selected_window.and_then(|selected| {
            shell
                .applications
                .iter()
                .find(|app| app.window_id == selected)
                .and_then(|app| app.guest_window.as_ref())
                .map(|scene| scene.client)
        });
        let visible = shell
            .taskbar
            .windows
            .iter()
            .any(|window| window.id == id && !window.minimized);
        if visible && (shell.selected_window.is_none() || foreground_client == Some(client)) {
            shell.select_window(id);
        }
        scalar(p, u64::from(visible && shell.selected_window == Some(id)));
        return;
    }
    if action == 2
        && shell.applications[index]
            .guest_window
            .as_ref()
            .unwrap()
            .hwnd
            == hwnd
    {
        shell.applications[index].guest_window = None;
        shell.close_window(id);
        scalar(p, 1);
        return;
    }
    if action == 5
        && shell.applications[index]
            .guest_window
            .as_ref()
            .unwrap()
            .hwnd
            == hwnd
    {
        if let Some(win) = shell.taskbar.windows.iter_mut().find(|v| v.id == id) {
            let scene = shell.applications[index].guest_window.as_mut().unwrap();
            match p.values[9] {
                0 => {
                    scene.hidden_minimized.get_or_insert(win.minimized);
                    win.minimized = true;
                }
                2 | 6 | 7 | 11 => {
                    scene.hidden_minimized = None;
                    win.minimized = true;
                }
                5 | 8 => {
                    win.minimized = scene.hidden_minimized.take().unwrap_or(win.minimized);
                }
                3 => {
                    scene.hidden_minimized = None;
                    win.minimized = false;
                    win.maximize(
                        shell.viewport.0,
                        shell
                            .viewport
                            .1
                            .saturating_sub(crate::shell::TASKBAR_HEIGHT),
                    );
                }
                9 => {
                    if !scene.hidden_minimized.take().unwrap_or(win.minimized) {
                        win.restore_normal_placement();
                    }
                    win.minimized = false;
                }
                _ => {
                    scene.hidden_minimized = None;
                    win.minimized = false;
                }
            }
        }
        scalar(p, 1);
        return;
    }
    if action == w::FILL_CLIENT_RECT {
        let body = shell.application_body(id);
        let scene = shell.applications[index].guest_window.as_mut().unwrap();
        let (width, height, fills) = if scene.hwnd == hwnd {
            let body = body.unwrap_or(scene.body);
            (body.width, body.height, &mut scene.fills)
        } else if let Some(control) = scene
            .controls
            .iter_mut()
            .find(|control| control.hwnd == hwnd)
        {
            (control.rect.width, control.rect.height, &mut control.fills)
        } else {
            p.values[19] = 1400;
            return;
        };
        let left = (p.values[20] as i32).max(0);
        let top = (p.values[21] as i32).max(0);
        let right = (p.values[22] as i32).min(width as i32);
        let bottom = (p.values[23] as i32).min(height as i32);
        if left < right && top < bottom {
            let rect = Rect::new(left, top, (right - left) as u32, (bottom - top) as u32);
            fills.retain(|(previous, _)| rect.intersection(previous) != Some(*previous));
            if fills.len() >= 4096 || fills.try_reserve(1).is_err() {
                p.values[19] = 8;
                return;
            }
            fills.push((rect, 0xff00_0000 | (p.values[24] & 0x00ff_ffff)));
        }
        scalar(p, 1);
        return;
    }
    let scene = shell.applications[index].guest_window.as_mut().unwrap();
    if action == w::IS_WINDOW_VISIBLE {
        let visible = scene.hidden_minimized.is_none()
            && (scene.hwnd == hwnd
                || scene
                    .controls
                    .iter()
                    .any(|control| control.hwnd == hwnd && scene.control_visible(control)));
        scalar(p, u64::from(visible));
        return;
    }
    if action == w::IS_WINDOW_ENABLED {
        let enabled = if scene.hwnd == hwnd {
            scene.enabled
        } else {
            scene
                .controls
                .iter()
                .any(|control| control.hwnd == hwnd && control.enabled)
        };
        scalar(p, u64::from(enabled));
        return;
    }
    if action == w::ENABLE_WINDOW {
        let enabled = p.values[9] != 0;
        let previous = if scene.hwnd == hwnd {
            if !enabled {
                scene.capture = None;
            }
            core::mem::replace(&mut scene.enabled, enabled)
        } else {
            let Some(control) = scene
                .controls
                .iter_mut()
                .find(|control| control.hwnd == hwnd)
            else {
                p.values[19] = 1400;
                return;
            };
            if !enabled && scene.focus == Some(hwnd) {
                scene.focus = None;
            }
            core::mem::replace(&mut control.enabled, enabled)
        };
        scalar(p, u64::from(!previous));
        return;
    }
    if action == w::FOCUS {
        scalar(p, u64::from(scene.focus.unwrap_or(0)));
        if p.values[9] != 0 {
            let target = p.values[6];
            if target != 0
                && target != scene.hwnd
                && !scene.controls.iter().any(|control| {
                    control.hwnd == target && control.enabled && scene.control_visible(control)
                })
            {
                p.values[19] = 1400;
                return;
            }
            scene.focus = (target != 0).then_some(target);
        }
        return;
    }
    if action == 4 {
        if let Some(event) = scene.events.first().copied() {
            if p.values[9] != 0 {
                scene.events.remove(0);
            }
            let client = p.values[63];
            *p = event;
            p.values[0] = w::WINDOW;
            p.values[1] = w::ACCEPTED;
            p.values[63] = client;
            p.values[20] = 1;
        } else {
            p.values[20] = 0;
        }
        return;
    }
    if action == 1 {
        if scene.controls.len() >= 256 || scene.contains(hwnd) {
            p.values[19] = 8;
            return;
        }
        let id = p.values[17];
        let message_rect = if let Some(layout) = &scene.message_box {
            let Some(rect) = layout.button(scene.controls.len()) else {
                p.values[19] = 87;
                return;
            };
            if parent != scene.hwnd || p.values[7] != 6 {
                p.values[19] = 87;
                return;
            }
            if p.values[18] & w::BS_TYPEMASK == w::BS_DEFPUSHBUTTON {
                scene.focus = Some(hwnd);
            }
            p.values[15] = rect.width;
            p.values[16] = rect.height;
            p.values[22] = w::MESSAGE_BOX_WINDOW;
            Some(rect)
        } else {
            None
        };
        let text = p.string(0).unwrap_or("");
        let font =
            (p.values[w::CONTROL_HAS_LOGFONT] != 0).then(|| EditFont::from_logfont(&p.text[1]));
        let model = match p.values[7] {
            0 if p.values[23] == w::RESOURCE_DIALOG_WINDOW => Model::Dialog,
            w::PROGRESS_CONTROL => Model::Progress {
                min: 0,
                max: 100,
                position: 0,
                step: 10,
            },
            1 => {
                let mut list = ListView::new(id);
                list.multi_select = p.values[18] & 4 == 0;
                Model::List {
                    view: list,
                    extended_style: 0,
                }
            }
            2 => Model::Tree(TreeView::new(id)),
            w::FOLDER_TREE_CONTROL => Model::Tree(TreeView::for_folder_picker(id)),
            3 => Model::Bar(Toolbar::new(id)),
            4 => Model::Combo {
                items: Vec::new(),
                combo: ComboBox::new(id, Vec::new()),
            },
            6 => Model::Button(text.into()),
            w::STATUS_CONTROL => Model::Status(alloc::vec![StatusPart::new(text.into())]),
            w::EDIT_CONTROL => Model::Edit {
                contents: TextBox {
                    text: text.into(),
                    ..TextBox::new(id)
                },
                selection: None,
                viewport: EditViewport::default(),
                multiline: p.values[18] & 4 != 0,
                read_only: p.values[18] & 0x800 != 0,
                modified: false,
                text_limit: 0x7fff,
                font,
            },
            _ => Model::Text(text.into()),
        };
        scene.controls.push(Control {
            hwnd,
            id,
            parent,
            rect: message_rect.unwrap_or_else(|| {
                Rect::new(
                    p.values[13] as i32,
                    p.values[14] as i32,
                    p.values[15].min(4096),
                    // CBS_DROPDOWN/CBS_DROPDOWNLIST height includes the dropped
                    // list. Only the closed field participates in sibling layout.
                    if p.values[7] == 4 {
                        25
                    } else {
                        p.values[16].min(4096)
                    },
                )
            }),
            model,
            visible: p.values[18] & 0x10000000 != 0,
            enabled: p.values[18] & 0x8000000 == 0,
            tab_stop: p.values[18] & 0x0001_0000 != 0,
            folder_tree: p.values[7] == w::FOLDER_TREE_CONTROL,
            previous: 0,
            button_style: p.values[18] & w::BS_TYPEMASK,
            button_check: 0,
            button_pushed: false,
            static_style: (p.values[7] == w::STATIC_CONTROL
                && p.values[18] & w::SS_TYPEMASK == w::SS_BITMAP)
                .then_some(p.values[18]),
            static_bitmap: None,
            label_font: font,
            fills: Vec::new(),
        });
        if message_rect.is_some() && scene.focus.is_none() {
            scene.focus = Some(hwnd);
        }
        scalar(p, hwnd as u64);
        return;
    }
    if action == 2 {
        // Every child is created after its parent.
        let mut removed = alloc::vec![hwnd];
        scene.controls.retain(|control| {
            if removed.contains(&control.parent) {
                removed.push(control.hwnd);
            }
            !removed.contains(&control.hwnd)
        });
        scene
            .events
            .retain(|event| !removed.contains(&event.values[5]));
        if scene
            .pending_static_bitmap
            .as_ref()
            .is_some_and(|(target, _, _)| {
                !scene.controls.iter().any(|control| control.hwnd == *target)
            })
        {
            scene.pending_static_bitmap = None;
        }
        if scene.focus.is_some_and(|focused| !scene.contains(focused)) {
            scene.focus = None;
        }
        scalar(p, 1);
        return;
    }
    if action == w::SET_STATIC_BITMAP {
        match set_static_bitmap(scene, hwnd, p) {
            Ok(()) => scalar(p, 1),
            Err(error) => p.values[19] = error,
        }
        return;
    }
    let Some(index) = scene.controls.iter().position(|c| c.hwnd == hwnd) else {
        if action == 6 {
            if let Some(win) = shell.taskbar.windows.iter_mut().find(|v| v.id == id) {
                win.title = p.string(0).unwrap_or("").into();
            }
            scalar(p, 1);
            return;
        }
        p.values[19] = 120;
        return;
    };
    let control = &scene.controls[index];
    if action == 3 && p.values[8] == w::BM_GETSTATE && matches!(control.model, Model::Button(_)) {
        let (x, y) = scene.pointer_position;
        let hovered = scene.bounds(control, scene.body).contains(x, y);
        let pressed = scene.button_pressed(control, hovered);
        let state = control.button_check
            | if pressed { w::BST_PUSHED } else { 0 }
            | if scene.focus == Some(hwnd) {
                w::BST_FOCUS
            } else {
                0
            };
        scalar(p, u64::from(state));
        return;
    }
    let control = &mut scene.controls[index];
    if action == 3
        && p.values[8] == w::WM_SETFONT
        && matches!(control.model, Model::Text(_) | Model::Button(_))
    {
        control.label_font =
            (p.values[w::CONTROL_HAS_LOGFONT] != 0).then(|| EditFont::from_logfont(&p.text[1]));
        scalar(p, 0);
        return;
    }
    if action == 3 && matches!(control.model, Model::Button(_)) {
        match p.values[8] {
            w::BM_SETSTATE => {
                control.button_pushed = p.values[9] != 0;
                scalar(p, 0);
                return;
            }
            w::BM_SETSTYLE => {
                control.button_style = p.values[9] & w::BS_TYPEMASK;
                scalar(p, 0);
                return;
            }
            0x00f0 => {
                scalar(p, u64::from(control.button_check));
                return;
            }
            0x00f1 => {
                control.button_check = match control.button_style {
                    5 | 6 => p.values[9].min(2),
                    2..=4 | 9 => p.values[9].min(1),
                    _ => 0,
                };
                scalar(p, 0);
                return;
            }
            _ => {}
        }
    }
    if action == 5 {
        let old = control.visible;
        control.visible = p.values[9] != 0;
        scalar(p, u64::from(old));
        return;
    }
    if action == 7 {
        if p.values[9] & w::SWP_NOMOVE == 0 {
            control.rect.x = p.values[13] as i32;
            control.rect.y = p.values[14] as i32;
        }
        if p.values[9] & w::SWP_NOSIZE == 0 {
            control.rect.width = p.values[15].min(4096);
            control.rect.height = p.values[16].min(4096);
        }
        if p.values[9] & w::SWP_SHOWWINDOW != 0 {
            control.visible = true;
        } else if p.values[9] & w::SWP_HIDEWINDOW != 0 {
            control.visible = false;
        }
        scalar(p, 1);
        return;
    }
    if action == 6 {
        match &mut control.model {
            Model::Text(s) | Model::Button(s) => *s = p.string(0).unwrap_or("").into(),
            Model::Status(parts) => parts[0].text = p.string(0).unwrap_or("").into(),
            Model::Edit {
                contents,
                selection,
                modified,
                viewport,
                ..
            } => {
                contents.text = p.string(0).unwrap_or("").into();
                contents.cursor = if control.id == 101 {
                    contents.text.chars().count()
                } else {
                    0
                };
                *selection = None;
                *modified = false;
                *viewport = EditViewport::default();
            }
            _ => {
                p.values[19] = 120;
                return;
            }
        }
        scalar(p, 1);
        return;
    }
    let wp = value(p, 9);
    let lp = value(p, 11);
    let text = p.string(0).unwrap_or("").to_string();
    let result = match &mut control.model {
        Model::Dialog => 0,
        Model::Progress {
            min,
            max,
            position,
            step,
        } => {
            let old = *position;
            let result = match p.values[8] {
                w::PBM_SETRANGE | w::PBM_SETRANGE32 => {
                    let old_range = (*min as u16 as u32) | ((*max as u16 as u32) << 16);
                    (*min, *max) = if p.values[8] == w::PBM_SETRANGE {
                        (lp as i16 as i32, (lp >> 16) as i16 as i32)
                    } else {
                        (wp as i32, lp as i32)
                    };
                    old_range as u64
                }
                w::PBM_SETPOS => {
                    *position = wp as i32;
                    old as u32 as u64
                }
                w::PBM_DELTAPOS => {
                    *position = old.saturating_add(wp as i32);
                    old as u32 as u64
                }
                w::PBM_SETSTEP => u64::from(core::mem::replace(step, wp as i32) as u32),
                w::PBM_STEPIT => {
                    *position = old.saturating_add(*step);
                    old as u32 as u64
                }
                w::PBM_GETRANGE => {
                    p.values[22] = *min as u32;
                    p.values[23] = *max as u32;
                    (if wp != 0 { *min } else { *max }) as i64 as u64
                }
                w::PBM_GETPOS => old as u32 as u64,
                _ => 0,
            };
            *position = (*position).max(*min).min((*max).max(*min));
            result
        }
        Model::List {
            view: v,
            extended_style,
        } => match p.values[8] {
            w::LVM_SETEXTENDEDLISTVIEWSTYLE => {
                let previous = *extended_style;
                let mask = if wp as u32 == 0 { u32::MAX } else { wp as u32 };
                *extended_style = (previous & !mask) | (lp as u32 & mask);
                u64::from(previous)
            }
            w::LVM_GETEXTENDEDLISTVIEWSTYLE => u64::from(*extended_style),
            0x1004 => v.rows().len() as u64,
            0x1007 | 0x104d => {
                if v.rows().len() >= 16384 {
                    p.values[19] = 8;
                    return;
                }
                let i = p.values[24] as usize;
                v.insert(i, alloc::vec![text], lp as isize)
                    .map(|_| i as u64)
                    .unwrap_or(u64::MAX)
            }
            0x101b | 0x1061 => {
                if wp as usize != v.columns.len() {
                    p.values[19] = 120;
                    return;
                }
                v.add_column(&text, p.values[25]);
                wp
            }
            0x102e | 0x1074 => {
                let Some(row) = v.rows().get(wp as usize) else {
                    scalar(p, 0);
                    return;
                };
                u64::from(v.set_text(row.id, p.values[25] as usize, &text))
            }
            0x102d | 0x1073 => {
                let value = v
                    .rows()
                    .get(wp as usize)
                    .and_then(|r| r.cells.get(p.values[25] as usize))
                    .cloned()
                    .unwrap_or_default();
                let length = value.encode_utf16().count();
                p.set_string(0, &value);
                length as u64
            }
            0x1008 => {
                let item = v.rows().get(wp as usize).map(|r| r.id);
                u64::from(item.is_some_and(|id| v.remove(id)))
            }
            0x1009 => {
                v.clear();
                1
            }
            0x1032 => v.selected().count() as u64,
            0x1013 => {
                let item = v.rows().get(wp as usize).map(|r| r.id);
                u64::from(item.is_some_and(|id| v.ensure_visible(id, 10)))
            }
            _ => {
                p.values[19] = 120;
                return;
            }
        },
        Model::Tree(v) => match p.values[8] {
            0x1100 | 0x1132 => {
                if v.items().len() >= 16384 {
                    p.values[19] = 8;
                    return;
                }
                v.insert(
                    if wp == 0 || wp as u32 == 0xffff0000 {
                        None
                    } else {
                        Some(wp)
                    },
                    &text,
                    lp as isize,
                )
                .unwrap_or(0)
            }
            0x1101 => {
                if lp as u32 == 0xffff0000 {
                    v.clear();
                    1
                } else {
                    u64::from(v.remove(lp))
                }
            }
            0x1102 => {
                v.expand(lp, wp & 2 != 0);
                if control.folder_tree && wp & 2 == 0 {
                    v.scroll(0, TreeView::folder_rows_in(control.rect));
                }
                1
            }
            0x1105 => v.items().len() as u64,
            0x110a => v.selected().unwrap_or(0),
            0x110b => {
                v.select(lp);
                if control.folder_tree {
                    v.ensure_visible(lp, TreeView::folder_rows_in(control.rect));
                    control.previous = v.selected().unwrap_or(0);
                }
                1
            }
            w::FOLDER_TREE_SET_EXPANDABLE if control.folder_tree => {
                u64::from(v.set_has_children(lp, wp != 0))
            }
            0x110d | 0x113f => u64::from(v.set_text(lp, &text)),
            _ => {
                p.values[19] = 120;
                return;
            }
        },
        Model::Bar(v) => match p.values[8] {
            0x41e => v.buttons().len() as u64,
            0x414 => {
                let Some(command) = v.buttons().get(wp as usize).map(|b| b.command) else {
                    scalar(p, 0);
                    return;
                };
                u64::from(v.remove(command))
            }
            0x415 | 0x444 => {
                let style = p.values[25];
                let kind = if style & 1 != 0 {
                    ToolbarKind::Separator
                } else if style & 8 != 0 {
                    ToolbarKind::DropDown
                } else if style & 2 != 0 {
                    ToolbarKind::Check
                } else {
                    ToolbarKind::Button
                };
                let mut button = ToolbarButton::new(p.values[24], &text, kind);
                button.enabled = p.values[26] & 4 != 0;
                button.checked = p.values[26] & 1 != 0;
                u64::from(v.add(button))
            }
            0x401 => u64::from(v.set_enabled(wp as u32, lp != 0)),
            0x402 => u64::from(v.set_checked(wp as u32, lp != 0)),
            0x404 => u64::from(v.set_hidden(wp as u32, lp != 0)),
            0x421 => 1,
            _ => {
                p.values[19] = 120;
                return;
            }
        },
        Model::Combo { items, combo } => match p.values[8] {
            0x143 => {
                if items.len() >= 16384 {
                    p.values[19] = 8;
                    return;
                }
                let i = items.len() as u32;
                items.push(PopupItem::new(i, &text));
                let selected = combo.selected();
                *combo = ComboBox::new(control.id, items.clone());
                if let Some(id) = selected {
                    combo.select(id);
                } else {
                    combo.clear_selection();
                }
                i as u64
            }
            0x146 => items.len() as u64,
            0x147 => combo.selected().map_or(u64::MAX, |i| i as u64),
            0x14e => {
                if combo.select(wp as u32) {
                    wp
                } else {
                    u64::MAX
                }
            }
            0x148 | 0x149 => {
                let s = items
                    .get(wp as usize)
                    .map(|v| v.text.as_str())
                    .unwrap_or("");
                let n = s.encode_utf16().count();
                p.set_string(0, s);
                n as u64
            }
            0x14b => {
                items.clear();
                *combo = ComboBox::new(control.id, Vec::new());
                0
            }
            _ => {
                p.values[19] = 120;
                return;
            }
        },
        Model::Edit {
            contents,
            selection,
            modified,
            read_only,
            multiline,
            text_limit,
            font,
            viewport,
        } => match p.values[8] {
            w::WM_SETFONT => {
                *font = (p.values[w::CONTROL_HAS_LOGFONT] != 0)
                    .then(|| EditFont::from_logfont(&p.text[1]));
                *viewport = EditViewport::default();
                0
            }
            0x000c => {
                contents.text = text;
                contents.cursor = 0;
                *selection = None;
                *modified = false;
                *viewport = EditViewport::default();
                1
            }
            0x000d => {
                p.set_string(0, &contents.text);
                contents.text.encode_utf16().count() as u64
            }
            0x000e => contents.text.encode_utf16().count() as u64,
            w::EM_GETSEL => {
                let (anchor, caret) = selection.unwrap_or_else(|| {
                    let caret = edit_caret_offset(contents);
                    (caret, caret)
                });
                p.values[22] = anchor.min(caret);
                p.values[23] = anchor.max(caret);
                0
            }
            w::EM_SETSEL => {
                let limit = contents.text.encode_utf16().count() as u32;
                let (anchor, caret) = if wp as u32 == u32::MAX {
                    let caret =
                        selection.map_or_else(|| edit_caret_offset(contents), |(_, caret)| caret);
                    (caret, caret)
                } else {
                    ((wp as u32).min(limit), (lp as u32).min(limit))
                };
                contents.cursor = edit_character_index(&contents.text, caret);
                *selection = Some((anchor, caret));
                0
            }
            w::EM_SCROLLCARET => {
                viewport.scroll_to_caret(contents, control.rect, font.as_ref(), &scene.fonts);
                0
            }
            w::WM_VSCROLL => {
                if *multiline {
                    let height = font
                        .as_ref()
                        .and_then(|font| font.resolve(&scene.fonts))
                        .map_or(20, |(_, height)| height);
                    let page = (control.rect.height.saturating_sub(3) / height).max(1) as usize;
                    let lines = contents.text.split('\n').count();
                    let bottom = lines.saturating_sub(page);
                    let first = viewport.first_line;
                    viewport.first_line = match wp as u16 {
                        0 => first.saturating_sub(1),
                        1 => first.saturating_add(1),
                        2 => first.saturating_sub(page),
                        3 => first.saturating_add(page),
                        4 | 5 => usize::from((wp >> 16) as u16),
                        6 => 0,
                        7 => bottom,
                        _ => first,
                    }
                    .min(bottom);
                }
                0
            }
            0x00b8 => u64::from(*modified),
            0x00b9 => {
                *modified = wp != 0;
                0
            }
            0x00bb => edit_line_index(contents, *multiline, wp as i32),
            w::EM_SETLIMITTEXT => {
                *text_limit = match (*multiline, wp) {
                    (true, 0) => u32::MAX,
                    (true, _) => wp as u32,
                    (false, 0) => 0x7fff_fffe,
                    (false, _) => wp.min(0x7fff_fffe) as u32,
                };
                1
            }
            0x00cf => {
                *read_only = wp != 0;
                1
            }
            w::EM_GETLIMITTEXT => u64::from(*text_limit),
            _ => {
                p.values[19] = 120;
                return;
            }
        },
        Model::Status(parts) => match p.values[8] {
            0x0404 => {
                let count = wp as usize;
                if (1..=p.text[1].len() / 4).contains(&count) && wp == count as u64 {
                    parts.resize_with(count, || StatusPart::new(String::new()));
                    for (part, edge) in parts.iter_mut().zip(p.text[1].chunks_exact(4)) {
                        part.right = i32::from_le_bytes(edge.try_into().unwrap());
                    }
                    1
                } else {
                    0
                }
            }
            0x0406 => {
                for (part, edge) in parts.iter().zip(p.text[1].chunks_exact_mut(4)) {
                    edge.copy_from_slice(&part.right.to_le_bytes());
                }
                parts.len() as u64
            }
            0x000c | 0x0401 | 0x040b => {
                let index = if p.values[8] == 0x000c {
                    0
                } else {
                    (wp & 0xff) as usize
                };
                let style = if p.values[8] == 0x000c { 0 } else { wp & !0xff };
                if index == 0xff || style & !0x300 != 0 {
                    p.values[19] = 120;
                    return;
                }
                if let Some(part) = parts.get_mut(index) {
                    part.style = style as u32;
                    part.text = text;
                    1
                } else {
                    0
                }
            }
            0x000e => parts[0].text.encode_utf16().count() as u64,
            0x040c => parts.get(wp as usize).map_or(0, |part| {
                part.text.encode_utf16().count() as u64 | u64::from(part.style) << 16
            }),
            _ => {
                p.values[19] = 120;
                return;
            }
        },
        Model::Text(s) | Model::Button(s) => match p.values[8] {
            0x000e => s.encode_utf16().count() as u64,
            0x000c => {
                *s = text;
                1
            }
            _ => {
                p.values[19] = 120;
                return;
            }
        },
    };
    scalar(p, result);
}

fn edit_caret_offset(contents: &TextBox) -> u32 {
    contents
        .text
        .chars()
        .take(contents.cursor)
        .map(char::len_utf16)
        .sum::<usize>() as u32
}

fn edit_character_index(text: &str, utf16_offset: u32) -> usize {
    let mut remaining = utf16_offset as usize;
    text.chars()
        .take_while(|character| {
            let units = character.len_utf16();
            if remaining < units {
                return false;
            }
            remaining -= units;
            true
        })
        .count()
}

fn edit_byte_range(text: &str, start: usize, end: usize) -> core::ops::Range<usize> {
    let mut indices = text.char_indices();
    let first = indices.nth(start).map_or(text.len(), |(offset, _)| offset);
    let last = if end == start {
        first
    } else {
        indices
            .nth(end - start - 1)
            .map_or(text.len(), |(offset, _)| offset)
    };
    first..last
}

fn edit_insert(
    contents: &mut TextBox,
    start: usize,
    end: usize,
    inserted: &str,
    limit: u32,
) -> bool {
    let range = edit_byte_range(&contents.text, start, end);
    if contents.text.len() - range.len() + inserted.len() >= w::EMPTY.text[0].len()
        || contents.text.encode_utf16().count()
            - contents.text[range.clone()].encode_utf16().count()
            + inserted.encode_utf16().count()
            > limit as usize
    {
        return false;
    }
    contents.text.replace_range(range, inserted);
    contents.cursor = start + inserted.chars().count();
    true
}

fn edit_line_index(contents: &TextBox, multiline: bool, line: i32) -> u64 {
    let line = match line {
        -1 if multiline => contents
            .text
            .chars()
            .take(contents.cursor)
            .filter(|character| *character == '\n')
            .count(),
        -1 | 0 => return 0,
        1.. if multiline => line as usize,
        _ => return u64::MAX,
    };
    if line == 0 {
        return 0;
    }
    let mut offset = 0;
    for (index, text) in contents.text.split_inclusive('\n').enumerate() {
        offset += text.encode_utf16().count() as u64;
        if index + 1 == line && text.ends_with('\n') {
            return offset;
        }
    }
    u64::MAX
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::Theme;
    fn call(
        shell: &mut ShellModel,
        action: u32,
        hwnd: u32,
        parent: u32,
        kind: u32,
        msg: u32,
        wp: u64,
        lp: u64,
        text: &str,
    ) -> w::Packet {
        let mut p = w::EMPTY;
        p.values[0] = w::WINDOW;
        p.values[4] = action;
        p.values[5] = hwnd;
        p.values[6] = parent;
        p.values[7] = kind;
        p.values[8] = msg;
        p.values[9] = wp as u32;
        p.values[10] = (wp >> 32) as u32;
        p.values[11] = lp as u32;
        p.values[12] = (lp >> 32) as u32;
        p.values[63] = 41;
        p.values[15] = 640;
        p.values[16] = 460;
        p.values[18] = 0x10000000;
        p.set_string(0, text);
        execute(shell, &mut p);
        assert_eq!(p.values[19], 0);
        p
    }
    #[test]
    fn message_box_icon_chunks_are_ordered_and_isolated_by_client() {
        let mut shell = ShellModel::new(Theme::aero());
        let submit = |shell: &mut ShellModel, client, offset, data: &[u8]| {
            let mut packet = w::EMPTY;
            packet.values[4] = w::MESSAGE_BOX_ICON_CHUNK;
            packet.values[5] = 42;
            packet.values[9] = offset;
            packet.values[10] = data.len() as u32;
            packet.values[63] = client;
            packet.text.as_flattened_mut()[..data.len()].copy_from_slice(data);
            execute(shell, &mut packet);
            packet.values[19]
        };
        assert_eq!(submit(&mut shell, 41, 0, &[1, 2]), 0);
        assert_eq!(submit(&mut shell, 42, 2, &[3]), 87);
        assert_eq!(submit(&mut shell, 42, 0, &[4]), 0);
        assert_eq!(submit(&mut shell, 41, 4, &[5]), 87);
        assert_eq!(submit(&mut shell, 41, 2, &[3]), 0);
        assert_eq!(shell.guest_message_box_icons[&(41, 42)], [1, 2, 3]);
        assert_eq!(shell.guest_message_box_icons[&(42, 42)], [4]);
        assert_eq!(submit(&mut shell, 41, 0, &[]), 0);
        assert!(!shell.guest_message_box_icons.contains_key(&(41, 42)));
        assert_eq!(shell.guest_message_box_icons[&(42, 42)], [4]);
    }

    #[test]
    fn message_box_modal_title_bar_keyboard_and_pointer_follow_button_policy() {
        for can_close in [false, true] {
            let mut shell = ShellModel::new(Theme::aero());
            call(&mut shell, 1, 40, 0, 0, 0, 0, 0, "Owner");
            let owner = shell.selected_window.unwrap();
            let mut root = w::EMPTY;
            root.values[4] = 1;
            root.values[5] = 42;
            root.values[18] = 0x10000000;
            root.values[23] = w::MESSAGE_BOX_WINDOW;
            root.values[w::MESSAGE_BOX_ICON] = 0x20;
            root.values[w::MESSAGE_BOX_BUTTONS] = 2;
            root.values[w::MESSAGE_BOX_OWNER] = 40;
            root.values[w::MESSAGE_BOX_CAN_CLOSE] = u32::from(can_close);
            root.values[63] = 41;
            assert!(root.set_string(0, "Setup"));
            assert!(root.set_string(1, "Do you want to continue?"));
            execute(&mut shell, &mut root);
            assert_eq!(root.values[19], 0);
            let id = shell.selected_window.unwrap();
            for (hwnd, command, label, style) in
                [(43, 6, "Yes", 0), (44, 7, "No", w::BS_DEFPUSHBUTTON)]
            {
                let mut child = w::EMPTY;
                child.values[4] = 1;
                child.values[5] = hwnd;
                child.values[6] = 42;
                child.values[7] = 6;
                child.values[17] = command;
                child.values[18] = 0x10010000 | style;
                child.values[63] = 41;
                child.set_string(0, label);
                execute(&mut shell, &mut child);
                assert_eq!(child.values[19], 0);
                assert_eq!(&child.values[15..17], [75, 23]);
            }
            assert_eq!(shell.guest_modal_for(owner), Some(id));
            shell.files.set_clipboard_text("Previously copied");
            shell.guest_clipboard_lock = Some((77, 1));
            assert!(shell.application_key(id, 3));
            assert_eq!(shell.files.clipboard_text(), "Previously copied");
            shell.guest_clipboard_lock = None;
            assert!(shell.application_key(id, 3));
            assert_eq!(
                shell.files.clipboard_text(),
                concat!(
                    "---------------------------\r\nSetup\r\n",
                    "---------------------------\r\nDo you want to continue?\r\n",
                    "---------------------------\r\nYes   No   \r\n",
                    "---------------------------\r\n",
                )
            );
            assert!(shell.application_key(owner, 13));
            let window = shell
                .taskbar
                .windows
                .iter()
                .find(|window| window.id == id)
                .unwrap();
            let [minimize, maximize, close] = window.caption_controls();
            assert_eq!((minimize.width, maximize.width), (0, 0));
            assert_eq!(
                window.caption_control_at(close.x + 1, close.y + 1),
                can_close.then_some(2)
            );
            assert!(window.resize_edge_at(window.x + 1, window.y + 1).is_none());
            let body = shell.application_body(id).unwrap();
            let scene = shell
                .applications
                .iter_mut()
                .find(|app| app.window_id == id)
                .unwrap()
                .guest_window
                .as_mut()
                .unwrap();
            assert_eq!(scene.focus, Some(44));
            assert!(scene.events.is_empty());
            scene.key(13);
            assert_eq!(scene.events.pop().unwrap().values[9], 7);
            scene.key(crate::applications::explorer::input::SHIFT_TAB);
            scene.key(b' ');
            assert_eq!(scene.events.pop().unwrap().values[9], 6);
            scene.key(27);
            assert_eq!(
                scene.events.pop().map(|event| event.values[8]),
                can_close.then_some(0x10)
            );
            let button = scene.bounds(&scene.controls[1], body);
            scene.pointer(body, button.x + 2, button.y + 2, true, false, 1);
            assert!(scene.events.is_empty());
            scene.pointer(body, body.x, body.y, false, false, 2);
            assert!(!scene.captures_pointer());
            assert!(scene.events.is_empty());
            scene.pointer(body, button.x + 2, button.y + 2, true, false, 3);
            scene.pointer(body, button.x + 2, button.y + 2, false, false, 4);
            assert_eq!(scene.events.pop().unwrap().values[9], 7);
        }
    }
    #[test]
    fn setup_push_button_labels_are_centered_in_the_guest_scene() {
        let mut shell = ShellModel::new(Theme::aero());
        let mut root = w::EMPTY;
        root.values[4] = 1;
        root.values[5] = 42;
        root.values[15..17].copy_from_slice(&[325, 136]);
        root.values[18] = 0x90c8_00c0;
        root.values[23] = w::RESOURCE_DIALOG_WINDOW;
        root.values[63] = 41;
        assert!(root.set_string(0, "Setup"));
        execute(&mut shell, &mut root);
        assert_eq!(root.values[19], 0);
        let buttons = [(43, 1, w::BS_DEFPUSHBUTTON, "OK"), (44, 2, 0, "Cancel")];
        for (hwnd, id, style, caption) in buttons {
            let mut child = w::EMPTY;
            child.values[4] = 1;
            child.values[5..8].copy_from_slice(&[hwnd, 42, 6]);
            child.values[13..17].copy_from_slice(&[28 + 98 * id, 93, 87, 26]);
            child.values[17] = id;
            child.values[18] = 0x1001_0000 | style;
            child.values[63] = 41;
            assert!(child.set_string(0, caption));
            execute(&mut shell, &mut child);
            assert_eq!(child.values[19], 0);
        }
        let id = shell
            .applications
            .iter()
            .find(|app| app.guest_window.is_some())
            .unwrap()
            .window_id;
        let window = shell
            .taskbar
            .windows
            .iter()
            .find(|window| window.id == id)
            .unwrap();
        let bounds = window.bounds();
        let body = shell.application_body(id).unwrap();
        assert_eq!([body.width, body.height], [325, 136]);
        assert_eq!(root.values[15..17], [bounds.width, bounds.height]);
        assert_eq!(window.caption_control_group().width, 44);
        assert!(window.resize_edge_at(bounds.x, bounds.y).is_none());
        let paint = |shell: &ShellModel| {
            let scene = shell
                .applications
                .iter()
                .find_map(|app| app.guest_window.as_ref())
                .unwrap();
            assert!(scene.dialog && scene.message_box.is_none());
            let mut frame = Surface::new(
                bounds.x as u32 + bounds.width,
                bounds.y as u32 + bounds.height,
            );
            scene.draw(&mut frame, body, &|_, _, _, _| {
                panic!("expected the button font to render")
            });
            frame
        };
        let set_text = |shell: &mut ShellModel, blank| {
            for (hwnd, _, _, caption) in buttons {
                call(
                    shell,
                    3,
                    hwnd,
                    0,
                    0,
                    0x000c,
                    0,
                    0,
                    if blank { "" } else { caption },
                );
            }
        };
        for custom_font in [false, true] {
            if custom_font {
                for (hwnd, _, _, _) in buttons {
                    let mut request = w::EMPTY;
                    request.values[4..6].copy_from_slice(&[3, hwnd]);
                    request.values[8] = w::WM_SETFONT;
                    request.values[24] = 1;
                    request.values[63] = 41;
                    request.text[1][..4].copy_from_slice(&(-17i32).to_le_bytes());
                    request.text[1][16..20].copy_from_slice(&700i32.to_le_bytes());
                    request.text[1][27] = 1;
                    execute(&mut shell, &mut request);
                    assert_eq!(request.values[19], 0);
                }
            }
            let labeled = paint(&shell);
            for (hwnd, caption) in [(43, "&OK"), (44, "C&ancel")] {
                call(&mut shell, 3, hwnd, 0, 0, 0x000c, 0, 0, caption);
            }
            assert!(paint(&shell).pixels() == labeled.pixels());
            let scene = shell
                .applications
                .iter()
                .find_map(|app| app.guest_window.as_ref())
                .unwrap();
            assert!(matches!(&scene.controls[0].model, Model::Button(caption) if caption == "&OK"));
            assert_eq!(button_caption("Save && E&xit"), "Save & Exit");
            assert_eq!(
                call(&mut shell, 3, 43, 0, 0, w::BM_SETSTATE, 1, 0, "").values[20],
                0
            );
            assert_eq!(
                call(&mut shell, 3, 43, 0, 0, w::BM_GETSTATE, 0, 0, "").values[20],
                w::BST_PUSHED
            );
            assert!(paint(&shell).pixels() != labeled.pixels());
            assert_eq!(
                call(&mut shell, 3, 43, 0, 0, w::BM_SETSTATE, 0, 0, "").values[20],
                0
            );
            assert_eq!(
                call(&mut shell, 3, 43, 0, 0, w::BM_GETSTATE, 0, 0, "").values[20],
                0
            );
            assert!(paint(&shell).pixels() == labeled.pixels());
            set_text(&mut shell, true);
            let blank = paint(&shell);
            set_text(&mut shell, false);
            let scene = shell
                .applications
                .iter()
                .find_map(|app| app.guest_window.as_ref())
                .unwrap();
            for (control, (_, _, _, caption)) in scene.controls.iter().zip(buttons) {
                assert_eq!(
                    control.label_font.map(|font| font.pixels),
                    custom_font.then_some(17)
                );
                let bounds = scene.bounds(control, body);
                assert_eq!(body.intersection(&bounds), Some(bounds));
                let (mut left, mut top, mut right, mut bottom) =
                    (bounds.width, bounds.height, 0, 0);
                for row in 0..bounds.height {
                    for column in 0..bounds.width {
                        let x = bounds.x as u32 + column;
                        let y = bounds.y as u32 + row;
                        let background = blank.pixel(x, y).unwrap() & 0xff;
                        let painted = labeled.pixel(x, y).unwrap() & 0xff;
                        if background != painted && painted * 2 <= background {
                            left = left.min(column);
                            top = top.min(row);
                            right = right.max(column);
                            bottom = bottom.max(row);
                        }
                    }
                }
                assert!(left < right && top < bottom, "{caption} did not render");
                assert!(
                    (left + right).abs_diff(bounds.width - 1) <= 1,
                    "{caption} x {left}..{right}"
                );
                assert!(
                    (top + bottom).abs_diff(bounds.height - 1) <= 1,
                    "{caption} y {top}..{bottom}"
                );
            }
        }
        let scene = shell
            .applications
            .iter_mut()
            .find_map(|app| app.guest_window.as_mut())
            .unwrap();
        scene.key(13);
        scene.key(9);
        scene.key(9);
        scene.key(13);
        scene.key(crate::applications::explorer::input::SHIFT_TAB);
        scene.key(b' ');
        scene.key(27);
        assert_eq!(
            scene
                .events
                .iter()
                .map(|event| (event.values[8], event.values[9], event.values[11]))
                .collect::<Vec<_>>(),
            [
                (0x111, 1, 43),
                (0x111, 2, 44),
                (0x111, 1, 43),
                (0x111, 2, 0)
            ]
        );
    }
    #[test]
    fn dialog_group_box_leaves_overlapping_controls_visible_and_interactive() {
        let mut shell = ShellModel::new(Theme::aero());
        let mut dialog = w::EMPTY;
        dialog.values[4] = 1;
        dialog.values[5] = 100;
        dialog.values[15] = 150;
        dialog.values[16] = 90;
        dialog.values[18] = 0x1000_0000;
        dialog.values[23] = w::RESOURCE_DIALOG_WINDOW;
        dialog.values[63] = 41;
        execute(&mut shell, &mut dialog);

        for (hwnd, id, style, rect, caption) in [
            (101, 1, w::BS_DEFPUSHBUTTON, [35, 37, 55, 22], "Browse"),
            (
                102,
                2,
                w::BS_GROUPBOX,
                [10, 8, 130, 72],
                "Destination Folder",
            ),
        ] {
            let mut control = w::EMPTY;
            control.values[4] = 1;
            control.values[5] = hwnd;
            control.values[6] = 100;
            control.values[7] = 6;
            control.values[13..17].copy_from_slice(&rect);
            control.values[17] = id;
            control.values[18] = 0x1001_0000 | style;
            control.values[63] = 41;
            control.set_string(0, caption);
            execute(&mut shell, &mut control);
            assert_eq!(control.values[19], 0);
        }

        let scene = shell
            .applications
            .iter_mut()
            .find_map(|app| app.guest_window.as_mut())
            .unwrap();
        let body = Rect::new(0, 0, 150, 90);
        let mut frame = Surface::new(150, 90);
        scene.draw(&mut frame, body, &|_, _, _, _| {});
        assert_eq!(frame.pixel(115, 40), Some(0xfff0f0f0));
        assert_ne!(frame.pixel(10, 40), Some(0xfff0f0f0));
        assert_ne!(frame.pixel(39, 40), Some(0xfff0f0f0));

        scene.key(9);
        scene.key(9);
        assert_eq!(scene.focus, Some(101));
        scene.pointer(body, 115, 40, true, false, 0);
        assert!(scene.events.is_empty());
        scene.pointer(body, 60, 45, true, false, 1);
        assert_eq!(scene.events[0].values[11], 101);
    }
    #[test]
    fn button_style_message_switches_default_button() {
        let mut shell = ShellModel::new(Theme::aero());
        call(&mut shell, 1, 100, 0, 0, 0, 0, 0, "Wizard");
        call(&mut shell, 1, 101, 100, 6, 0, 0, 0, "Next");

        for button_type in [w::BS_DEFPUSHBUTTON, 0] {
            let result = call(
                &mut shell,
                3,
                101,
                0,
                0,
                w::BM_SETSTYLE,
                u64::from(button_type),
                1,
                "",
            );
            assert_eq!(result.values[20], 0);
            let scene = shell
                .applications
                .iter()
                .find_map(|app| app.guest_window.as_ref())
                .unwrap();
            assert_eq!(scene.controls[0].button_style, button_type);
        }
    }
    #[test]
    fn window_position_flags_preserve_ignored_geometry() {
        let mut shell = ShellModel::new(Theme::aero());
        call(&mut shell, 1, 100, 0, 0, 0, 0, 0, "Wizard");
        call(&mut shell, 1, 101, 100, 6, 0, 0, 0, "Next");
        let position = |shell: &mut ShellModel, hwnd, flags, bounds: [u32; 4]| {
            let mut packet = w::EMPTY;
            packet.values[4] = 7;
            packet.values[5] = hwnd;
            packet.values[9] = flags;
            packet.values[13..17].copy_from_slice(&bounds);
            packet.values[63] = 41;
            execute(shell, &mut packet);
            assert_eq!((packet.values[19], packet.values[20]), (0, 1));
        };
        for hwnd in [100, 101] {
            position(&mut shell, hwnd, 0, [10, 20, 300, 200]);
            position(&mut shell, hwnd, w::SWP_NOSIZE, [30, 40, 1, 1]);
            position(&mut shell, hwnd, w::SWP_NOMOVE, [50, 60, 330, 220]);
            position(
                &mut shell,
                hwnd,
                w::SWP_NOSIZE | w::SWP_NOMOVE,
                [70, 80, 1, 1],
            );
        }
        let scene = shell
            .applications
            .iter()
            .find_map(|app| app.guest_window.as_ref())
            .unwrap();
        assert_eq!(scene.controls[0].rect, Rect::new(30, 40, 330, 220));
        let window = shell.taskbar.windows.last().unwrap();
        assert_eq!(
            (window.x, window.y, window.width, window.height),
            (30, 40, 330, 220)
        );
    }
    #[test]
    fn child_dialog_tracks_control_geometry_visibility_and_notifications() {
        let mut shell = ShellModel::new(Theme::aero());
        call(&mut shell, 1, 100, 0, 0, 0, 0, 0, "Installer");
        let mut child = w::EMPTY;
        child.values[4..8].copy_from_slice(&[1, 101, 100, 0]);
        child.values[13..17].copy_from_slice(&[7, 9, 160, 120]);
        child.values[18] = 0x4000_0000;
        child.values[23] = w::RESOURCE_DIALOG_WINDOW;
        child.values[63] = 41;
        execute(&mut shell, &mut child);
        assert_eq!((child.values[19], child.values[20]), (0, 101));

        for (hwnd, kind, id) in [
            (102, w::PROGRESS_CONTROL, 1004),
            (103, 1, 1016),
            (104, 6, 3),
        ] {
            let mut control = w::EMPTY;
            control.values[4..8].copy_from_slice(&[1, hwnd, 101, kind]);
            control.values[13..17].copy_from_slice(&[4, 6, 70, 20]);
            control.values[17] = id;
            control.values[18] = 0x5000_0000;
            control.values[63] = 41;
            execute(&mut shell, &mut control);
            assert_eq!((control.values[19], control.values[20]), (0, hwnd));
            assert_eq!(
                call(&mut shell, w::IS_WINDOW_VISIBLE, hwnd, 0, 0, 0, 0, 0, "").values[20],
                0
            );
        }
        let position = u64::from(w::SWP_NOSIZE | w::SWP_NOMOVE | w::SWP_SHOWWINDOW);
        call(&mut shell, 7, 101, 0, 0, 0, position, 0, "");
        assert_eq!(
            call(&mut shell, w::IS_WINDOW_VISIBLE, 102, 0, 0, 0, 0, 0, "").values[20],
            1
        );

        let range = call(
            &mut shell,
            3,
            102,
            0,
            0,
            w::PBM_SETRANGE32,
            (-20i64) as u64,
            90_000,
            "",
        );
        assert_eq!(value(&range, 20), 100 << 16);
        let range = call(&mut shell, 3, 102, 0, 0, w::PBM_GETRANGE, 1, 0, "");
        assert_eq!(value(&range, 20) as i64, -20);
        assert_eq!((range.values[22] as i32, range.values[23]), (-20, 90_000));
        let range = call(&mut shell, 3, 102, 0, 0, w::PBM_GETRANGE, 0, 0, "");
        assert_eq!(value(&range, 20), 90_000);
        assert_eq!(
            call(&mut shell, 3, 102, 0, 0, w::PBM_SETPOS, 42, 0, "").values[20],
            0
        );
        assert_eq!(
            call(&mut shell, 3, 102, 0, 0, w::PBM_GETPOS, 0, 0, "").values[20],
            42
        );
        assert_eq!(
            call(&mut shell, 3, 103, 0, 0, 0x1004, 0, 0, "").values[20],
            0
        );
        let id = shell.selected_window.unwrap();
        let body = shell.application_body(id).unwrap();
        let scene = shell
            .applications
            .iter_mut()
            .find_map(|app| app.guest_window.as_mut())
            .unwrap();
        assert_eq!(
            scene.bounds(&scene.controls[1], body),
            Rect::new(body.x + 11, body.y + 15, 70, 20)
        );
        scene.notify(
            104,
            3,
            CommonNotification::Command {
                control: 3,
                command: 3,
            },
        );
        assert_eq!(scene.events[0].values[5], 101);
        call(&mut shell, 2, 101, 0, 0, 0, 0, 0, "");
        let scene = shell
            .applications
            .iter()
            .find_map(|app| app.guest_window.as_ref())
            .unwrap();
        assert!(scene.controls.is_empty());
        assert!(scene.events.is_empty());
    }
    #[test]
    fn metrics_query_needs_no_hwnd_and_follows_current_viewport() {
        let mut shell = ShellModel::new(Theme::aero());
        let before = shell.applications.len();
        for ((width, height), index, expected) in [
            ((800, 600), 0, 800),
            ((1024, 768), 1, 768),
            ((1024, 768), 17, 706),
            ((1024, 768), 61, 1040),
            ((1024, 768), 59, 1036),
            ((800, 600), 59, 812),
            ((1024, 768), 68, 4),
            ((1024, 768), -1, 0),
        ] {
            shell.refresh_controls(width, height);
            let mut p = w::EMPTY;
            p.values[4] = w::SYSTEM_METRICS;
            p.values[6] = index as u32;
            execute(&mut shell, &mut p);
            assert_eq!(p.values[1], w::ACCEPTED);
            assert_eq!(p.values[19], 0);
            assert_eq!(p.values[20], expected);
            assert_eq!(p.values[21], 0);
            assert_eq!(shell.applications.len(), before);
        }
    }
    #[test]
    fn shutdown_waits_for_guest_window_destruction() {
        use crate::{session::Screen, shell::PowerAction};

        let mut shell = ShellModel::new(Theme::aero());
        call(&mut shell, 1, 42, 0, 0, 0, 0, 0, "Guest application");
        shell.power_action = Some(PowerAction::ShutDown);
        assert_eq!(shell.advance_session(100), None);
        let id = shell.selected_window.unwrap();
        let scene = shell
            .applications
            .iter_mut()
            .find(|app| app.window_id == id)
            .unwrap()
            .guest_window
            .as_mut()
            .unwrap();
        assert_eq!(scene.events.remove(0).values[8], 0x10);
        assert_eq!(shell.advance_session(200), None);
        assert_eq!(shell.session.pending_close, Some(PowerAction::ShutDown));

        call(&mut shell, 2, 42, 0, 0, 0, 0, 0, "");
        assert_eq!(shell.advance_session(300), Some(PowerAction::ShutDown));
        assert_eq!(shell.session.screen, Screen::Progress);
    }

    #[test]
    fn shutdown_timeout_preserves_an_open_guest_window() {
        use crate::{session::Screen, shell::PowerAction};

        let mut shell = ShellModel::new(Theme::aero());
        call(&mut shell, 1, 42, 0, 0, 0, 0, 0, "Guest application");
        call(
            &mut shell,
            w::SET_SYSTEM_CLOSE_ENABLED,
            42,
            0,
            0,
            0,
            0,
            0,
            "",
        );
        let id = shell.selected_window.unwrap();
        shell.power_action = Some(PowerAction::ShutDown);
        assert_eq!(shell.advance_session(1_000), None);
        assert_eq!(shell.advance_session(5_999), None);
        assert_eq!(shell.session.pending_close, Some(PowerAction::ShutDown));
        assert_eq!(shell.advance_session(6_000), None);
        assert_eq!(shell.session.screen, Screen::ShutDown);
        assert_eq!(shell.session.pending_close, None);
        assert!(shell.application(id).is_some());
    }

    #[test]
    fn disabling_system_close_suppresses_desktop_close_requests() {
        let mut shell = ShellModel::new(Theme::aero());
        call(&mut shell, 1, 42, 0, 0, 0, 0, 0, "System menu");
        let id = shell.selected_window.unwrap();
        call(
            &mut shell,
            w::SET_SYSTEM_CLOSE_ENABLED,
            42,
            0,
            0,
            0,
            0,
            0,
            "",
        );
        shell.close_window(id);
        assert!(shell
            .application(id)
            .unwrap()
            .guest_window
            .as_ref()
            .unwrap()
            .events
            .is_empty());
        call(
            &mut shell,
            w::SET_SYSTEM_CLOSE_ENABLED,
            42,
            0,
            0,
            0,
            1,
            0,
            "",
        );
        shell.close_window(id);
        let scene = shell
            .application(id)
            .unwrap()
            .guest_window
            .as_ref()
            .unwrap();
        assert_eq!(scene.events.len(), 1);
        assert_eq!(scene.events[0].values[8], 0x10);
    }
    #[test]
    fn static_bitmap_updates_atomically_and_draws_only_within_the_control() {
        let mut shell = ShellModel::new(Theme::aero());
        call(&mut shell, 1, 100, 0, 0, 0, 0, 0, "Wizard");
        let mut create = w::EMPTY;
        create.values[4] = 1;
        create.values[5..8].copy_from_slice(&[101, 100, w::STATIC_CONTROL]);
        create.values[13..19].copy_from_slice(&[2, 3, 6, 4, 0, 0x5000_0000 | w::SS_BITMAP]);
        create.values[63] = 41;
        execute(&mut shell, &mut create);
        assert_eq!(create.values[19], 0);

        let send = |shell: &mut ShellModel, width, height, offset, count, color: u32| {
            let mut packet = w::EMPTY;
            packet.values[4] = w::SET_STATIC_BITMAP;
            packet.values[5] = 101;
            packet.values[9] = 1;
            packet.values[13..17].copy_from_slice(&[width, height, offset, count]);
            packet.values[63] = 41;
            for bytes in packet
                .text
                .iter_mut()
                .flat_map(|block| block.chunks_exact_mut(4))
            {
                bytes.copy_from_slice(&color.to_le_bytes());
            }
            execute(shell, &mut packet);
            packet.values[19]
        };
        let draw = |shell: &ShellModel| {
            let scene = shell
                .applications
                .iter()
                .find_map(|app| app.guest_window.as_ref())
                .unwrap();
            let mut frame = Surface::new(24, 24);
            scene.draw(&mut frame, Rect::new(4, 4, 18, 18), &|_, _, _, _| {});
            frame
        };

        assert_eq!(send(&mut shell, 2, 2, 0, 4, 0x00ff00), 0);
        assert_eq!(send(&mut shell, 64, 17, 0, 1024, 0xff0000), 0);
        assert_eq!(send(&mut shell, 64, 17, 1023, 65, 0xff0000), 87);
        assert_eq!(draw(&shell).pixel(6, 7), Some(0xff00ff00));
        assert_eq!(send(&mut shell, 64, 17, 1024, 64, 0xff0000), 0);
        let frame = draw(&shell);
        assert_eq!(frame.pixel(6, 7), Some(0xffff0000));
        assert_eq!(frame.pixel(11, 10), Some(0xffff0000));
        assert_eq!(frame.pixel(12, 10), Some(0xfff0f0f0));
        assert_eq!(frame.pixel(11, 11), Some(0xfff0f0f0));
        assert_eq!(send(&mut shell, 0, 0, 0, 0, 0), 0);
        assert_eq!(draw(&shell).pixel(6, 7), Some(0xfff0f0f0));
    }
    #[test]
    fn client_fill_clips_to_window_and_is_presented_in_the_scene() {
        let mut shell = ShellModel::new(Theme::aero());
        call(&mut shell, 1, 100, 0, 0, 0, 0, 0, "Paint");
        let mut request = w::EMPTY;
        request.values[0] = w::WINDOW;
        request.values[4] = w::FILL_CLIENT_RECT;
        request.values[5] = 100;
        request.values[63] = 41;
        request.values[20..25].copy_from_slice(&[(-10i32) as u32, 2, 12, 8, 0x123456]);
        execute(&mut shell, &mut request);
        assert_eq!(request.values[19], 0);
        assert_eq!(request.values[20], 1);
        let scene = shell
            .applications
            .iter()
            .find_map(|app| app.guest_window.as_ref())
            .unwrap();
        let mut frame = Surface::new(24, 24);
        scene.draw(&mut frame, Rect::new(4, 4, 18, 18), &|_, _, _, _| {});
        assert_eq!(frame.pixels()[6 * 24 + 4], 0xff123456);
        assert_eq!(frame.pixels()[11 * 24 + 15], 0xff123456);
        assert_eq!(frame.pixels()[12 * 24 + 15], 0xfff0f0f0);
        assert_eq!(frame.pixels()[6 * 24 + 3], 0);
    }
    #[test]
    fn rectangle_and_visibility_follow_owned_windows_and_controls() {
        let mut shell = ShellModel::new(Theme::aero());
        call(&mut shell, 1, 100, 0, 0, 0, 0, 0, "Parent");
        call(&mut shell, 1, 101, 100, 7, 0, 0, 0, "Child");
        let id = shell.selected_window.unwrap();
        let window = shell
            .taskbar
            .windows
            .iter_mut()
            .find(|window| window.id == id)
            .unwrap();
        window.x = -30;
        window.y = 20;
        let outer = [-30i32, 20, 610, 480].map(|value| value as u32);
        let rectangle = call(&mut shell, w::GET_WINDOW_RECT, 100, 0, 0, 0, 0, 0, "");
        assert_eq!(rectangle.values[20..24], outer);
        let body = shell.application_body(id).unwrap();
        let rectangle = call(&mut shell, w::GET_WINDOW_RECT, 101, 0, 0, 0, 0, 0, "");
        assert_eq!(rectangle.values[20..22], [body.x as u32, body.y as u32]);
        for (show, expected) in [(2, 1), (0, 0), (9, 1)] {
            call(&mut shell, 5, 100, 0, 0, 0, show, 0, "");
            for hwnd in [100, 101] {
                let result = call(&mut shell, w::IS_WINDOW_VISIBLE, hwnd, 0, 0, 0, 0, 0, "");
                assert_eq!(result.values[20], expected);
            }
        }
        call(&mut shell, 5, 101, 0, 0, 0, 0, 0, "");
        assert_eq!(
            call(&mut shell, w::IS_WINDOW_VISIBLE, 101, 0, 0, 0, 0, 0, "").values[20],
            0
        );
        assert_eq!(
            call(&mut shell, w::IS_WINDOW_VISIBLE, 100, 0, 0, 0, 0, 0, "").values[20],
            1
        );
    }
    #[test]
    fn coordinate_queries_follow_pointer_and_owned_client_origins() {
        let mut shell = ShellModel::new(Theme::aero());
        shell.set_pointer_position(430, 260);
        let cursor = call(&mut shell, w::CURSOR_POSITION, 0, 0, 0, 0, 0, 0, "");
        assert_eq!(&cursor.values[20..22], &[430, 260]);

        call(&mut shell, 1, 100, 0, 0, 0, 0, 0, "Guest");
        call(&mut shell, 1, 101, 100, 7, 0, 0, 0, "Editor");
        let window_id = shell.selected_window.unwrap();
        let mut move_child = w::EMPTY;
        move_child.values[4] = 7;
        move_child.values[5] = 101;
        move_child.values[13] = 17;
        move_child.values[14] = 8;
        move_child.values[15] = 224;
        move_child.values[16] = 90;
        move_child.values[63] = 41;
        execute(&mut shell, &mut move_child);
        assert_eq!(move_child.values[19], 0);

        let body = shell.application_body(window_id).unwrap();
        let point = u64::from((body.x + 14) as u32) | (u64::from((body.y + 5) as u32) << 32);
        let root = call(&mut shell, w::SCREEN_TO_CLIENT, 100, 0, 0, 0, point, 0, "");
        assert_eq!(&root.values[20..22], &[14, 5]);
        let child = call(&mut shell, w::SCREEN_TO_CLIENT, 101, 0, 0, 0, point, 0, "");
        assert_eq!(&child.values[20..22], &[(-3i32) as u32, (-3i32) as u32]);
        let mut foreign = child;
        foreign.values[63] = 42;
        execute(&mut shell, &mut foreign);
        assert_eq!(foreign.values[19], 1400);
    }
    #[test]
    fn edit_paints_with_the_copied_logfont_and_can_restore_its_default() {
        let mut shell = ShellModel::new(Theme::aero());
        call(&mut shell, 1, 100, 0, 0, 0, 0, 0, "Guest");
        call(&mut shell, 1, 101, 100, w::EDIT_CONTROL, 0, 0, 0, "Edit");
        let mut request = w::EMPTY;
        request.values[4] = 3;
        request.values[5] = 101;
        request.values[8] = w::WM_SETFONT;
        request.values[24] = 1;
        request.values[63] = 41;
        request.text[1][..4].copy_from_slice(&(-20i32).to_le_bytes());
        request.text[1][16..20].copy_from_slice(&700i32.to_le_bytes());
        request.text[1][20] = 1;
        request.text[1][27] = 1;
        execute(&mut shell, &mut request);
        assert_eq!(request.values[19], 0);
        let guest_scene = |shell: &ShellModel| {
            shell
                .applications
                .iter()
                .position(|app| app.guest_window.is_some())
                .unwrap()
        };
        let index = guest_scene(&shell);
        let scene = shell.applications[index].guest_window.as_ref().unwrap();
        let Model::Edit {
            font: Some(font), ..
        } = scene.controls[0].model
        else {
            panic!("expected edit font")
        };
        assert_eq!(font.pixels, 20);
        assert_eq!(font.face.style, 3);
        assert!(!font.face.sans);
        let mut pixels = Surface::new(240, 80);
        scene.draw(&mut pixels, Rect::new(0, 0, 240, 80), &|_, _, _, _| {});
        assert!(pixels.pixels().contains(&0xff000000));
        call(&mut shell, 3, 101, 0, 0, w::WM_SETFONT, 0, 0, "");
        let scene = shell.applications[index].guest_window.as_ref().unwrap();
        assert!(matches!(
            scene.controls[0].model,
            Model::Edit { font: None, .. }
        ));
    }
    #[test]
    fn edit_limit_applies_to_input_but_not_to_wm_settext() {
        let mut shell = ShellModel::new(Theme::aero());
        call(&mut shell, 1, 100, 0, 0, 0, 0, 0, "Guest");
        call(&mut shell, 1, 101, 100, w::EDIT_CONTROL, 0, 0, 0, "");
        let get_limit = |shell: &mut ShellModel| {
            value(&call(shell, 3, 101, 0, 0, w::EM_GETLIMITTEXT, 0, 0, ""), 20)
        };
        assert_eq!(get_limit(&mut shell), 0x7fff);
        assert_eq!(
            value(
                &call(&mut shell, 3, 101, 0, 0, w::EM_SETLIMITTEXT, 2, 0, ""),
                20
            ),
            1
        );
        assert_eq!(get_limit(&mut shell), 2);
        let scene = shell
            .applications
            .iter_mut()
            .find_map(|app| app.guest_window.as_mut())
            .unwrap();
        scene.focus = Some(101);
        for key in *b"abc" {
            scene.key(key);
        }
        assert_eq!(
            call(&mut shell, 3, 101, 0, 0, 0x000d, 0, 0, "").string(0),
            Some("ab")
        );
        call(&mut shell, 3, 101, 0, 0, 0x000c, 0, 0, "a😀b");
        assert_eq!(
            call(&mut shell, 3, 101, 0, 0, 0x000d, 0, 0, "").string(0),
            Some("a😀b")
        );
        assert_eq!(get_limit(&mut shell), 2);
        call(&mut shell, 3, 101, 0, 0, w::EM_SETLIMITTEXT, 0, 0, "");
        assert_eq!(get_limit(&mut shell), 0x7fff_fffe);
        call(
            &mut shell,
            3,
            101,
            0,
            0,
            w::EM_SETLIMITTEXT,
            u64::MAX,
            0,
            "",
        );
        assert_eq!(get_limit(&mut shell), 0x7fff_fffe);
    }
    #[test]
    fn multiline_edit_limit_counts_utf16_and_crlf() {
        let mut shell = ShellModel::new(Theme::aero());
        call(&mut shell, 1, 100, 0, 0, 0, 0, 0, "Guest");
        let mut create = w::EMPTY;
        create.values[4] = 1;
        create.values[5] = 101;
        create.values[6] = 100;
        create.values[7] = w::EDIT_CONTROL;
        create.values[15..17].copy_from_slice(&[320, 120]);
        create.values[18] = 0x1000_0004;
        create.values[63] = 41;
        assert!(create.set_string(0, "😀"));
        execute(&mut shell, &mut create);
        assert_eq!(create.values[19], 0);
        call(&mut shell, 3, 101, 0, 0, w::EM_SETLIMITTEXT, 3, 0, "");
        let scene = shell
            .applications
            .iter_mut()
            .find_map(|app| app.guest_window.as_mut())
            .unwrap();
        scene.focus = Some(101);
        scene.key(super::super::explorer::input::END);
        scene.key(13);
        scene.key(b'a');
        assert_eq!(
            call(&mut shell, 3, 101, 0, 0, 0x000d, 0, 0, "").string(0),
            Some("😀a")
        );
        call(&mut shell, 3, 101, 0, 0, w::EM_SETLIMITTEXT, 0, 0, "");
        assert_eq!(
            value(
                &call(&mut shell, 3, 101, 0, 0, w::EM_GETLIMITTEXT, 0, 0, ""),
                20
            ),
            u64::from(u32::MAX)
        );
        let scene = shell
            .applications
            .iter_mut()
            .find_map(|app| app.guest_window.as_mut())
            .unwrap();
        scene.key(13);
        assert_eq!(
            call(&mut shell, 3, 101, 0, 0, 0x000d, 0, 0, "").string(0),
            Some("😀a\r\n")
        );
    }
    #[test]
    fn status_parts_keep_independent_labels_and_signed_edges() {
        let mut shell = ShellModel::new(Theme::aero());
        call(&mut shell, 1, 100, 0, 0, 0, 0, 0, "Guest");
        call(&mut shell, 1, 101, 100, w::STATUS_CONTROL, 0, 0, 0, "first");
        assert_eq!(
            value(&call(&mut shell, 3, 101, 0, 0, 0x040b, 1, 0, "missing"), 20),
            0
        );
        let mut request = w::EMPTY;
        request.values[4] = 3;
        request.values[5] = 101;
        request.values[8] = 0x0404;
        request.values[9] = 2;
        request.values[63] = 41;
        request.text[1][..4].copy_from_slice(&120i32.to_le_bytes());
        request.text[1][4..8].copy_from_slice(&(-1i32).to_le_bytes());
        execute(&mut shell, &mut request);
        assert_eq!(value(&request, 20), 1);
        assert_eq!(
            value(&call(&mut shell, 3, 101, 0, 0, 0x040b, 0x101, 0, "😀"), 20),
            1
        );
        assert_eq!(
            value(&call(&mut shell, 3, 101, 0, 0, 0x040c, 0, 0, ""), 20),
            5
        );
        assert_eq!(
            value(&call(&mut shell, 3, 101, 0, 0, 0x040c, 1, 0, ""), 20),
            0x0100_0002
        );
        let bounds = call(&mut shell, 3, 101, 0, 0, 0x0406, 2, 0, "");
        assert_eq!(value(&bounds, 20), 2);
        assert_eq!(&bounds.text[1][..8], &[120, 0, 0, 0, 255, 255, 255, 255]);
    }
    #[test]
    fn edit_get_selection_reports_the_live_utf16_caret() {
        let mut shell = ShellModel::new(Theme::aero());
        call(&mut shell, 1, 100, 0, 0, 0, 0, 0, "Guest");
        call(&mut shell, 1, 101, 100, w::EDIT_CONTROL, 0, 0, 0, "a😀b");
        let initial = call(&mut shell, 3, 101, 0, 0, 0x00b0, 0, 0, "");
        assert_eq!(initial.values[22..24], [0, 0]);
        let scene = shell
            .applications
            .iter_mut()
            .find_map(|app| app.guest_window.as_mut())
            .unwrap();
        let Model::Edit { contents, .. } = &mut scene.controls[0].model else {
            panic!("expected Edit")
        };
        contents.move_cursor_right();
        contents.move_cursor_right();
        let after_move = call(&mut shell, 3, 101, 0, 0, 0x00b0, 0, 0, "");
        assert_eq!(after_move.values[22..24], [3, 3]);
    }
    #[test]
    fn edit_set_selection_preserves_direction_and_replacement_uses_the_text_limit() {
        let mut shell = ShellModel::new(Theme::aero());
        call(&mut shell, 1, 100, 0, 0, 0, 0, 0, "Guest");
        call(&mut shell, 1, 101, 100, w::EDIT_CONTROL, 0, 0, 0, "a😀b");
        let set = |shell: &mut ShellModel, start, end| {
            call(shell, 3, 101, 0, 0, w::EM_SETSEL, start, end, "")
        };
        let get = |shell: &mut ShellModel| {
            let reply = call(shell, 3, 101, 0, 0, w::EM_GETSEL, 0, 0, "");
            [reply.values[22], reply.values[23]]
        };
        let key = |shell: &mut ShellModel, key| {
            let scene = shell
                .applications
                .iter_mut()
                .find_map(|app| app.guest_window.as_mut())
                .unwrap();
            scene.focus = Some(101);
            scene.key(key);
        };
        set(&mut shell, 3, 1);
        assert_eq!(get(&mut shell), [1, 3]);
        set(&mut shell, u32::MAX.into(), 4);
        assert_eq!(get(&mut shell), [1, 1]);
        set(&mut shell, 2, 2);
        assert_eq!(get(&mut shell), [2, 2]);
        set(&mut shell, 1, 3);
        call(&mut shell, 3, 101, 0, 0, w::EM_SETLIMITTEXT, 3, 0, "");
        key(&mut shell, b'x');
        assert_eq!(get(&mut shell), [2, 2]);
        assert_eq!(
            call(&mut shell, 3, 101, 0, 0, 0x000d, 0, 0, "").string(0),
            Some("axb")
        );
        assert_eq!(
            value(&call(&mut shell, 3, 101, 0, 0, 0x00b8, 0, 0, ""), 20),
            1
        );
        set(&mut shell, 0, u32::MAX.into());
        assert_eq!(get(&mut shell), [0, 3]);
        call(&mut shell, 3, 101, 0, 0, 0x00cf, 1, 0, "");
        key(&mut shell, 8);
        assert_eq!(get(&mut shell), [0, 3]);
        call(&mut shell, 3, 101, 0, 0, 0x00cf, 0, 0, "");
        key(&mut shell, 8);
        assert_eq!(get(&mut shell), [0, 0]);
        assert_eq!(
            call(&mut shell, 3, 101, 0, 0, 0x000d, 0, 0, "").string(0),
            Some("")
        );
    }
    #[test]
    fn edit_scroll_caret_moves_the_viewport_without_changing_selection() {
        let mut shell = ShellModel::new(Theme::aero());
        call(&mut shell, 1, 100, 0, 0, 0, 0, 0, "Guest");
        call(
            &mut shell,
            1,
            101,
            100,
            w::EDIT_CONTROL,
            0,
            0,
            0,
            "A\r\nB\r\n123456😀",
        );
        let edit = |shell: &mut ShellModel, message, start, end| {
            call(shell, 3, 101, 0, 0, message, start, end, "")
        };
        let control = &mut shell
            .applications
            .iter_mut()
            .find_map(|app| app.guest_window.as_mut())
            .unwrap()
            .controls[0];
        control.rect = Rect::new(0, 0, 33, 43);
        let viewport = |shell: &ShellModel| {
            let control = &shell
                .applications
                .iter()
                .find_map(|app| app.guest_window.as_ref())
                .unwrap()
                .controls[0];
            let Model::Edit { viewport, .. } = control.model else {
                panic!("expected Edit")
            };
            viewport
        };
        edit(&mut shell, w::EM_SETSEL, 6, 14);
        assert_eq!(viewport(&shell), EditViewport::default());
        assert_eq!(value(&edit(&mut shell, w::EM_SCROLLCARET, 0, 0), 20), 0);
        assert_eq!(
            viewport(&shell),
            EditViewport {
                first_line: 1,
                left: 32
            }
        );
        assert_eq!(edit(&mut shell, w::EM_GETSEL, 0, 0).values[22..24], [6, 14]);
        edit(&mut shell, w::EM_SETSEL, 14, 0);
        edit(&mut shell, w::EM_SCROLLCARET, 0, 0);
        assert_eq!(viewport(&shell), EditViewport::default());
        assert_eq!(edit(&mut shell, w::EM_GETSEL, 0, 0).values[22..24], [0, 14]);
        let control = &mut shell
            .applications
            .iter_mut()
            .find_map(|app| app.guest_window.as_mut())
            .unwrap()
            .controls[0];
        let Model::Edit { multiline, .. } = &mut control.model else {
            panic!("expected Edit")
        };
        *multiline = true;
        for (command, first_line) in [(7, 1), (1, 1), (6, 0), (5 | (99 << 16), 1), (2, 0)] {
            assert_eq!(value(&edit(&mut shell, w::WM_VSCROLL, command, 0), 20), 0);
            assert_eq!(
                viewport(&shell),
                EditViewport {
                    first_line,
                    left: 0
                }
            );
            assert_eq!(edit(&mut shell, w::EM_GETSEL, 0, 0).values[22..24], [0, 14]);
        }
    }
    #[test]
    fn edit_line_index_counts_utf16_units_and_trailing_empty_line() {
        let contents = TextBox {
            text: "a😀\r\nb\n".into(),
            cursor: 4,
            ..TextBox::new(101)
        };
        assert_eq!(edit_line_index(&contents, true, 0), 0);
        assert_eq!(edit_line_index(&contents, true, 1), 5);
        assert_eq!(edit_line_index(&contents, true, 2), 7);
        assert_eq!(edit_line_index(&contents, true, 3), u64::MAX);
        assert_eq!(edit_line_index(&contents, true, -1), 5);
        assert_eq!(edit_line_index(&contents, false, -1), 0);
        assert_eq!(edit_line_index(&contents, false, 1), u64::MAX);
    }
    #[test]
    fn child_hit_testing_checks_only_direct_children_in_client_coordinates() {
        let mut shell = ShellModel::new(Theme::aero());
        call(&mut shell, 1, 100, 0, 0, 0, 0, 0, "Guest");
        call(&mut shell, 1, 101, 100, w::EDIT_CONTROL, 0, 0, 0, "Editor");
        call(&mut shell, 1, 102, 101, 6, 0, 0, 0, "Nested control");
        call(&mut shell, 1, 103, 100, 6, 0, 0, 0, "Top sibling");
        let scene = shell
            .applications
            .iter_mut()
            .find_map(|app| app.guest_window.as_mut())
            .unwrap();
        scene.controls[0].rect = Rect::new(10, 20, 160, 120);
        scene.controls[1].rect = Rect::new(0, 0, 100, 100);
        scene.controls[2].rect = Rect::new(50, 50, 30, 30);
        scene.controls[2].visible = false;
        scene.controls[2].enabled = false;

        let query = |shell: &mut ShellModel, hwnd, x: i32, y: i32| {
            let point = u64::from(x as u32) | (u64::from(y as u32) << 32);
            call(
                shell,
                w::CHILD_WINDOW_FROM_POINT,
                hwnd,
                0,
                0,
                0,
                point,
                0,
                "",
            )
            .values[20]
        };
        assert_eq!(query(&mut shell, 100, 3, 3), 100);
        assert_eq!(query(&mut shell, 100, 15, 25), 101);
        assert_eq!(query(&mut shell, 100, 60, 60), 103);
        assert_eq!(query(&mut shell, 101, 15, 25), 102);
        assert_eq!(query(&mut shell, 101, 160, 25), 0);
        assert_eq!(query(&mut shell, 100, -1, 25), 0);
    }
    #[test]
    fn foreground_query_tracks_visibility_and_client_ownership() {
        let mut shell = ShellModel::new(Theme::aero());
        assert_eq!(
            call(&mut shell, w::FOREGROUND_WINDOW, 0, 0, 0, 0, 0, 0, "").values[20],
            0
        );
        call(&mut shell, 1, 100, 0, 0, 0, 0, 0, "Guest");
        assert_eq!(
            call(&mut shell, w::FOREGROUND_WINDOW, 0, 0, 0, 0, 0, 0, "").values[20],
            100
        );
        let mut foreign = w::EMPTY;
        foreign.values[4] = w::FOREGROUND_WINDOW;
        foreign.values[63] = 42;
        foreign.values[20] = u32::MAX;
        execute(&mut shell, &mut foreign);
        assert_eq!(foreign.values[20], 0);
        call(&mut shell, 5, 100, 0, 0, 0, 0, 0, "");
        assert_eq!(
            call(&mut shell, w::FOREGROUND_WINDOW, 0, 0, 0, 0, 0, 0, "").values[20],
            0
        );
    }
    #[test]
    fn iconic_query_distinguishes_hidden_and_minimized_windows() {
        let mut shell = ShellModel::new(Theme::aero());
        call(&mut shell, 1, 100, 0, 0, 0, 0, 0, "Guest");
        for (show, minimized) in [(0, 0), (6, 1), (0, 1), (5, 1), (9, 0)] {
            call(&mut shell, 5, 100, 0, 0, 0, show, 0, "");
            let reply = call(&mut shell, w::IS_ICONIC, 100, 0, 0, 0, 0, 0, "");
            assert_eq!(reply.values[19], 0);
            assert_eq!(reply.values[20], minimized);
        }
    }
    #[test]
    fn placement_reports_the_restore_rectangle_while_maximized_and_minimized() {
        let mut shell = ShellModel::new(Theme::aero());
        shell.refresh_controls(800, 600);
        call(&mut shell, 1, 100, 0, 0, 0, 0, 0, "Guest");
        let make_request = |action| {
            let mut packet = w::EMPTY;
            packet.values[4] = action;
            packet.values[5] = 100;
            packet.values[63] = 41;
            packet
        };
        let normal = [100, 120, 500, 420];
        let mut request = make_request(w::SET_WINDOW_PLACEMENT);
        request.values[20..26].copy_from_slice(&[0, 3, u32::MAX, u32::MAX, u32::MAX, u32::MAX]);
        request.values[26..30].copy_from_slice(&normal);
        execute(&mut shell, &mut request);
        assert_eq!(request.values[19], 0);
        assert!(shell.taskbar.windows[0].maximized);
        assert_ne!(shell.taskbar.windows[0].x, 100);
        for (command, expected_show) in [(None, 3), (Some(6), 2), (Some(9), 3), (Some(9), 1)] {
            if let Some(command) = command {
                call(&mut shell, 5, 100, 0, 0, 0, command, 0, "");
            }
            let mut query = make_request(w::GET_WINDOW_PLACEMENT);
            execute(&mut shell, &mut query);
            assert_eq!(query.values[19], 0);
            assert_eq!(query.values[21], expected_show);
            assert_eq!(query.values[26..30], normal);
        }
        let mut invalid = request;
        invalid.values[28] = 99;
        execute(&mut shell, &mut invalid);
        assert_eq!(invalid.values[19], 87);
        assert_eq!(shell.taskbar.windows[0].x, 100);
    }
    #[test]
    fn default_system_colors_match_original_capture_without_creating_a_window() {
        let mut shell = ShellModel::new(Theme::aero());
        for index in -1i32..=31 {
            let mut p = w::EMPTY;
            p.values[4] = w::SYSTEM_COLOR;
            p.values[6] = index as u32;
            execute(&mut shell, &mut p);
            let expected = if (0..31).contains(&index) {
                nt61_win32_metrics::BASIC_96_COLORS[index as usize]
            } else {
                0
            };
            assert_eq!(p.values[20], expected, "index={index}");
            assert_eq!(p.values[1], w::ACCEPTED);
            assert_eq!(p.values[19], 0);
            assert_eq!(p.values[21], 0);
            assert!(shell.applications.is_empty());
        }
    }
    #[test]
    fn list_view_extended_styles_are_masked_and_per_control() {
        let mut shell = ShellModel::new(Theme::aero());
        call(&mut shell, 1, 100, 0, 0, 0, 0, 0, "Guest");
        for hwnd in [101, 102] {
            call(&mut shell, 1, hwnd, 100, 1, 0, 0, 0, "");
        }
        let set = w::LVM_SETEXTENDEDLISTVIEWSTYLE;
        let get = w::LVM_GETEXTENDEDLISTVIEWSTYLE;
        assert_eq!(
            call(&mut shell, 3, 101, 0, 0, set, 0, 0x4020, "").values[20],
            0
        );
        assert_eq!(
            call(&mut shell, 3, 101, 0, 0, set, 0x0020, 0, "").values[20],
            0x4020
        );
        assert_eq!(
            call(&mut shell, 3, 101, 0, 0, get, 0, 0, "").values[20],
            0x4000
        );
        assert_eq!(call(&mut shell, 3, 102, 0, 0, get, 0, 0, "").values[20], 0);
        assert_eq!(
            call(&mut shell, 3, 101, 0, 0, set, 0, 0, "").values[20],
            0x4000
        );
        assert_eq!(call(&mut shell, 3, 101, 0, 0, get, 0, 0, "").values[20], 0);
    }
    #[test]
    fn hwnd_models_messages_notifications_and_client_isolation() {
        let mut shell = ShellModel::new(Theme::aero());
        call(&mut shell, 1, 100, 0, 0, 0, 0, 0, "Guest");
        for (hwnd, kind) in [(101, 1), (102, 2), (103, 3), (104, 4)] {
            call(&mut shell, 1, hwnd, 100, kind, 0, 0, 0, "");
        }
        let mut p = w::EMPTY;
        p.values[0] = w::WINDOW;
        p.values[4] = 3;
        p.values[5] = 101;
        p.values[63] = 41;
        p.values[8] = 0x1061;
        p.values[25] = 120;
        p.set_string(0, "Column");
        execute(&mut shell, &mut p);
        assert_eq!(p.values[19], 0);
        p.values[8] = 0x104d;
        p.values[24] = 0;
        p.values[11] = 0x12345678;
        p.set_string(0, "First row");
        execute(&mut shell, &mut p);
        assert_eq!(p.values[20], 0);
        assert_eq!(
            call(&mut shell, 3, 101, 0, 0, 0x1004, 0, 0, "").values[20],
            1
        );
        let tree = call(&mut shell, 3, 102, 0, 0, 0x1132, 0, 77, "Root").values[20];
        assert_ne!(tree, 0);
        call(&mut shell, 3, 102, 0, 0, 0x1132, tree as u64, 88, "Child");
        assert_eq!(
            call(&mut shell, 3, 102, 0, 0, 0x1105, 0, 0, "").values[20],
            2
        );
        call(&mut shell, 3, 104, 0, 0, 0x143, 0, 0, "One");
        call(&mut shell, 3, 104, 0, 0, 0x143, 0, 0, "Two");
        assert_eq!(
            call(&mut shell, 3, 104, 0, 0, 0x147, 0, 0, "").values[20],
            u32::MAX
        );
        call(&mut shell, 3, 104, 0, 0, 0x14e, 1, 0, "");
        assert_eq!(
            call(&mut shell, 3, 104, 0, 0, 0x148, 1, 0, "").string(0),
            Some("Two")
        );
        let scene = shell.applications[0].guest_window.as_mut().unwrap();
        scene.notify(
            101,
            0,
            CommonNotification::SelectionChanged {
                control: 0,
                item: 1,
            },
        );
        let event = call(&mut shell, 4, 100, 0, 0, 0, 1, 0, "");
        assert_eq!(event.values[8], 0x4e);
        assert_eq!(event.values[22], (-101i32) as u32);
        assert_eq!(event.values[24], 0);
        assert_eq!(event.values[25], 0x12345678);
        let mut foreign = w::EMPTY;
        foreign.values[4] = 3;
        foreign.values[5] = 101;
        foreign.values[63] = 42;
        execute(&mut shell, &mut foreign);
        assert_eq!(foreign.values[19], 1400);
        call(&mut shell, 5, 101, 0, 0, 0, 0, 0, "");
        assert!(
            !shell.applications[0]
                .guest_window
                .as_ref()
                .unwrap()
                .controls[0]
                .visible
        );
        call(&mut shell, 2, 102, 0, 0, 0, 0, 0, "");
        call(&mut shell, 8, 0, 0, 0, 0, 0, 0, "");
        assert!(shell.applications.is_empty());
    }
    #[test]
    fn modal_owner_blocks_input_close_and_activation_only_for_its_client() {
        let mut shell = ShellModel::new(Theme::aero());
        call(&mut shell, 1, 100, 0, 0, 0, 0, 0, "Owner");
        call(&mut shell, 1, 101, 100, 4, 0, 0, 0, "");
        let owner = shell.applications[0].window_id;
        let mut foreign = w::EMPTY;
        foreign.values[4] = 1;
        foreign.values[5] = 100;
        foreign.values[63] = 42;
        foreign.values[15] = 640;
        foreign.values[16] = 460;
        execute(&mut shell, &mut foreign);
        let other = shell.applications[1].window_id;
        let mut p = w::EMPTY;
        p.values[0] = w::FONT;
        p.values[60] = 100;
        p.values[63] = 41;
        shell.show_guest_dialog(7, p);
        let modal = shell.applications.last().unwrap().window_id;
        assert_eq!(shell.guest_modal_for(owner), Some(modal));
        assert_eq!(shell.guest_modal_for(other), None);
        shell.select_window(owner);
        assert_eq!(shell.selected_window, Some(modal));
        assert!(shell.application_key(owner, 9));
        assert!(shell.application_pointer(owner, 100, 150, true, false, false));
        shell.close_window(owner);
        assert!(shell.application(owner).is_some());
        let scene = shell
            .application(owner)
            .unwrap()
            .guest_window
            .as_ref()
            .unwrap();
        assert_eq!(scene.focus, None);
        assert!(scene.events.is_empty());
        shell.select_window(other);
        assert_eq!(shell.selected_window, Some(other));
        shell
            .applications
            .iter_mut()
            .find(|a| a.window_id == modal)
            .unwrap()
            .guest_dialog
            .as_mut()
            .unwrap()
            .packet
            .values[1] = w::CANCELLED;
        assert_eq!(shell.guest_modal_for(owner), None);
        shell.application_key(owner, 9);
        assert_eq!(
            shell
                .application(owner)
                .unwrap()
                .guest_window
                .as_ref()
                .unwrap()
                .focus,
            Some(101)
        );
    }
    #[test]
    fn dropdown_keyboard_uses_real_body_and_escape_captures_first() {
        let mut shell = ShellModel::new(Theme::aero());
        call(&mut shell, 1, 100, 0, 0, 0, 0, 0, "");
        call(&mut shell, 1, 101, 100, 4, 0, 0, 0, "");
        call(&mut shell, 3, 101, 0, 0, 0x143, 0, 0, "One");
        call(&mut shell, 3, 101, 0, 0, 0x143, 0, 0, "Two");
        let scene = shell.applications[0].guest_window.as_mut().unwrap();
        scene.key(9);
        scene.key(13);
        assert!(scene.captures_pointer());
        scene.key(27);
        assert!(!scene.captures_pointer());
        assert!(scene.events.is_empty());
    }

    #[test]
    fn folder_picker_preserves_tree_selection_and_skips_disabled_controls() {
        use super::super::explorer::input;
        let mut shell = ShellModel::new(Theme::aero());
        let mut window = w::EMPTY;
        window.values[4] = 1;
        window.values[5] = 100;
        window.values[15] = 357;
        window.values[16] = 358;
        window.values[18] = 0x1000_0000;
        window.values[23] = 2;
        window.values[63] = 41;
        execute(&mut shell, &mut window);
        call(&mut shell, 1, 101, 100, 5, 0, 0, 0, "Select a folder");
        call(&mut shell, 1, 102, 100, w::FOLDER_TREE_CONTROL, 0, 0, 0, "");
        call(&mut shell, 1, 103, 100, 6, 0, 0, 0, "OK");
        call(&mut shell, 1, 104, 100, 6, 0, 0, 0, "Cancel");
        assert_eq!(
            call(&mut shell, w::IS_WINDOW_ENABLED, 103, 0, 0, 0, 0, 0, "").values[20],
            1
        );
        call(&mut shell, w::ENABLE_WINDOW, 103, 0, 0, 0, 0, 0, "");
        assert_eq!(
            call(&mut shell, w::IS_WINDOW_ENABLED, 103, 0, 0, 0, 0, 0, "").values[20],
            0
        );
        assert_eq!(
            call(&mut shell, w::IS_WINDOW_ENABLED, 100, 0, 0, 0, 0, 0, "").values[20],
            1
        );
        let disk = value(
            &call(&mut shell, 3, 102, 0, 0, 0x1132, 0, 0, "Local Disk (C:)"),
            20,
        );
        call(
            &mut shell,
            3,
            102,
            0,
            0,
            w::FOLDER_TREE_SET_EXPANDABLE,
            1,
            disk,
            "",
        );
        call(&mut shell, 3, 102, 0, 0, 0x110b, 9, disk, "");
        let scene = shell.applications[0].guest_window.as_mut().unwrap();
        scene.key(9);
        assert_eq!(scene.focus, Some(102));
        scene.key(input::RIGHT);
        assert_eq!(scene.events.len(), 1);
        assert_eq!(scene.events[0].values[8], w::FOLDER_TREE_EXPANDED);
        assert_eq!(value(&scene.events[0], 9), disk);
        let child = value(
            &call(&mut shell, 3, 102, 0, 0, 0x1132, disk, 0, "Windows"),
            20,
        );
        let scene = shell.applications[0].guest_window.as_mut().unwrap();
        scene.key(input::RIGHT);
        assert_eq!(scene.events[1].values[8], w::FOLDER_TREE_SELECTED);
        assert_eq!(value(&scene.events[1], 9), child);
        scene.key(input::LEFT);
        assert_eq!(value(&scene.events[2], 9), disk);
        scene.key(9);
        assert_eq!(scene.focus, Some(104));
        scene.key(27);
        assert_eq!(scene.events.last().unwrap().values[8..10], [0x111, 2]);
    }

    #[test]
    fn folder_picker_resize_keeps_tree_and_action_buttons_anchored() {
        let mut shell = ShellModel::new(Theme::aero());
        let mut window = w::EMPTY;
        window.values[4] = 1;
        window.values[5] = 100;
        window.values[15] = 535;
        window.values[16] = 496;
        window.values[18] = 0x1004_0000;
        window.values[23] = w::FOLDER_PICKER_WINDOW;
        window.values[63] = 41;
        execute(&mut shell, &mut window);
        call(&mut shell, 1, 101, 100, w::FOLDER_TREE_CONTROL, 0, 0, 0, "");
        call(&mut shell, 1, 102, 100, 6, 0, 0, 0, "OK");
        let application = &mut shell.applications[0];
        let window_id = application.window_id;
        let scene = application.guest_window.as_mut().unwrap();
        scene.controls[0].rect = Rect::new(16, 55, 491, 323);
        let Model::Tree(tree) = &mut scene.controls[0].model else {
            panic!("expected folder tree")
        };
        for _ in 0..20 {
            tree.insert(None, "Folder", 0).unwrap();
        }
        tree.scroll(20, TreeView::folder_rows_in(Rect::new(16, 55, 491, 323)));
        assert_eq!(tree.offset(), 7);
        scene.controls[1].id = w::FOLDER_PICKER_OK;
        scene.controls[1].rect = Rect::new(337, 425, 81, 24);
        let frame = &shell.taskbar.windows[0];
        let group = frame.caption_control_group();
        assert_eq!(group.width, 44);
        assert_eq!(frame.caption_control_at(group.x - 12, group.y + 5), None);
        assert_eq!(frame.caption_control_at(group.x + 12, group.y + 5), Some(2));
        let (right, bottom) = (frame.x + frame.width - 8, frame.y + frame.height - 8);
        assert!(shell.begin_window_drag(window_id, right, bottom));
        assert!(shell.drag_window_to(right + 64, bottom + 80));
        shell.release_window_drag();
        let scene = shell
            .application(window_id)
            .unwrap()
            .guest_window
            .as_ref()
            .unwrap();
        assert_eq!(scene.controls[0].rect, Rect::new(16, 55, 555, 403));
        let Model::Tree(tree) = &scene.controls[0].model else {
            panic!("expected folder tree")
        };
        assert_eq!(tree.offset(), 4);
        assert_eq!(scene.controls[1].rect, Rect::new(401, 505, 81, 24));
    }
}
