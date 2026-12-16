use super::AppAction;
use crate::{
    control_browser::paint,
    file::{FileSystem, NodeKind},
    graphics::{font::FontLib, Rect, Surface},
};
use alloc::{format, string::String, vec::Vec};
use nt61_boot_types::repair_media::DESKTOP_IMAGE_PATH;

pub(super) const SIZE: (i32, i32) = (530, 368);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dialog {
    available: bool,
    cancel_focused: bool,
}

impl Dialog {
    pub(super) fn refresh(&mut self, files: &mut FileSystem) {
        self.available = files
            .resolve(DESKTOP_IMAGE_PATH)
            .and_then(|id| files.node(id))
            .is_some_and(|node| node.kind == NodeKind::File);
        self.cancel_focused = !self.available;
    }

    fn buttons(body: Rect) -> (Rect, Rect) {
        let x = body.x + body.width as i32 - 208;
        let y = body.y + body.height as i32 - 43;
        (Rect::new(x, y, 104, 28), Rect::new(x + 112, y, 86, 28))
    }

    pub(super) fn key(&mut self, key: u8) -> AppAction {
        match key {
            9 | super::explorer::input::SHIFT_TAB if self.available => {
                self.cancel_focused = !self.cancel_focused;
                AppAction::None
            }
            27 => AppAction::Close,
            13 | 32 if self.available && !self.cancel_focused => AppAction::SaveAs,
            13 | 32 => AppAction::Close,
            _ => AppAction::None,
        }
    }

    pub(super) fn click(&self, body: Rect, x: i32, y: i32) -> AppAction {
        let (create, cancel) = Self::buttons(body);
        if self.available && create.contains(x, y) {
            AppAction::SaveAs
        } else if cancel.contains(x, y) {
            AppAction::Close
        } else {
            AppAction::None
        }
    }

    pub(super) fn draw(&self, frame: &mut Surface, body: Rect, font: &FontLib, status: &str) {
        frame.fill_rect(body.x, body.y, body.width, body.height, 0xfff0f0f0);
        let area = |y, height| {
            Rect::new(
                body.x + 16,
                body.y + y,
                body.width.saturating_sub(32),
                height,
            )
        };
        paint::label(
            font,
            frame,
            "Create a system repair disc",
            area(14, 28),
            0xff003399,
            17,
        );
        paint::wrapped_label(
            font,
            frame,
            "A system repair disc can be used to boot your computer. It contains tools that can help you diagnose startup problems and check your computer for memory problems.",
            area(58, 72),
            0xff000000,
            12,
            18,
        );
        paint::label(font, frame, "Drive:", area(154, 25), 0xff000000, 12);
        let field = Rect::new(body.x + 70, body.y + 154, body.width.saturating_sub(86), 25);
        frame.fill_rect(field.x, field.y, field.width, field.height, 0xffffffff);
        frame.stroke_rounded_rect(field, 0, 1, 0xffa0a0a0);
        let label = if self.available {
            "ISO image file"
        } else {
            "System repair media is unavailable."
        };
        paint::label(
            font,
            frame,
            label,
            Rect::new(field.x + 6, field.y, field.width - 6, 25),
            0xff000000,
            12,
        );
        paint::wrapped_label(font, frame, status, area(194, 77), 0xff000000, 12, 17);
        let (create, cancel) = Self::buttons(body);
        paint::button(frame, create, "Create disc", self.available, font);
        paint::button(frame, cancel, "Cancel", true, font);
        let focused = if self.cancel_focused { cancel } else { create };
        frame.stroke_rounded_rect(focused, 3, 1, 0xff2479b1);
    }
}

pub(super) fn image(files: &mut FileSystem, name: &str) -> Result<Vec<u8>, String> {
    if !name.to_ascii_lowercase().ends_with(".iso") {
        return Err("Enter a file name with the .iso extension.".into());
    }
    let bytes = files
        .read_bytes(DESKTOP_IMAGE_PATH)
        .map_err(|code| format!("The system repair image could not be read (0x{code:08X})."))?;
    if bytes.get(32769..32774) != Some(b"CD001") {
        return Err("The system repair image is invalid.".into());
    }
    Ok(bytes)
}
