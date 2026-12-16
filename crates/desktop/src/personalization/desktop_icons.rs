use super::{button, Settings};
use crate::{
    control_browser::paint::label,
    graphics::{font::FontLib, Rect, Surface},
    platform::services,
    resources::ImageResource,
};
use alloc::format;
use nt61_abi::session_bridge::DESKTOP_ICONS_RECYCLE_BIN;
pub(crate) use nt61_abi::session_bridge::{
    DESKTOP_ICONS_MASK as MASK, DESKTOP_ICONS_UNCONFIGURED as UNCONFIGURED,
};

pub(crate) const USER_FILES: usize = 1;
pub(crate) const ICONS: [(&str, ImageResource); 5] = [
    ("Computer", ImageResource::Computer),
    ("User's Files", ImageResource::Folder),
    ("Network", ImageResource::Network),
    ("Recycle Bin", ImageResource::RecycleBin),
    ("Control Panel", ImageResource::ControlPanel),
];

const RESTORE: usize = ICONS.len();
const OK: usize = RESTORE + 1;
const CANCEL: usize = OK + 1;
const APPLY: usize = CANCEL + 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Editor {
    mask: u8,
    focus: usize,
    show_focus: bool,
}

impl Editor {
    pub fn new(mask: u8) -> Self {
        Self {
            mask,
            focus: 0,
            show_focus: false,
        }
    }
}

fn checkbox(b: Rect, index: usize) -> Rect {
    Rect::new(b.x + 46, b.y + 104 + 27 * index as i32, 180, 23)
}

fn restore(b: Rect) -> Rect {
    Rect::new(b.x + 32, b.y + 265, 132, 27)
}

fn command(b: Rect, index: i32) -> Rect {
    Rect::new(
        b.x + b.width as i32 - 284 + index * 86,
        b.y + b.height as i32 - 42,
        78,
        27,
    )
}

impl Settings {
    fn activate_icon_control(&mut self, editor: Editor, control: usize) {
        match control {
            0..RESTORE => {
                self.icon_selection = Some(Editor {
                    mask: editor.mask ^ (1 << control),
                    ..editor
                });
            }
            RESTORE => {
                self.icon_selection = Some(Editor {
                    mask: DESKTOP_ICONS_RECYCLE_BIN,
                    ..editor
                });
            }
            CANCEL => {
                self.back();
            }
            OK | APPLY => {
                self.icon_selection = Some(editor);
                if editor.mask != self.icon_mask {
                    if let Err(status) = services::session("desktop-icons-set", &[editor.mask]) {
                        self.message =
                            format!("Windows could not save the desktop icons (0x{status:08X}).");
                        return;
                    }
                    self.icon_mask = editor.mask;
                    self.message.clear();
                }
                if control == OK {
                    self.back();
                }
            }
            _ => unreachable!(),
        }
    }

    pub(super) fn click_desktop_icons(&mut self, b: Rect, x: i32, y: i32, mut editor: Editor) {
        if let Some(control) =
            (0..=APPLY).find(|&control| control_bounds(b, control).contains(x, y))
        {
            editor.focus = control;
            self.activate_icon_control(editor, control);
        }
    }

    pub(super) fn desktop_icons_key(&mut self, mut editor: Editor, key: u8) -> bool {
        editor.show_focus = true;
        match key {
            27 => self.activate_icon_control(editor, CANCEL),
            9 => {
                editor.focus = (editor.focus + 1) % (APPLY + 1);
                self.icon_selection = Some(editor);
            }
            b' ' => self.activate_icon_control(editor, editor.focus),
            13 | 10 => self.activate_icon_control(
                editor,
                if editor.focus < RESTORE {
                    OK
                } else {
                    editor.focus
                },
            ),
            _ => return false,
        }
        true
    }
}

fn control_bounds(b: Rect, control: usize) -> Rect {
    match control {
        0..RESTORE => checkbox(b, control),
        RESTORE => restore(b),
        _ => command(b, (control - OK) as i32),
    }
}

pub(super) fn draw(editor: Editor, message: &str, f: &mut Surface, b: Rect, font: &FontLib) {
    let text = 0xFF111111;
    label(
        font,
        f,
        "Desktop Icon Settings",
        Rect::new(b.x + 24, b.y + 22, b.width.saturating_sub(48), 24),
        0xFF003399,
        17,
    );
    label(
        font,
        f,
        "Select the icons you want to show on the desktop.",
        Rect::new(b.x + 24, b.y + 55, b.width.saturating_sub(48), 21),
        text,
        12,
    );
    f.stroke_rounded_rect(
        Rect::new(b.x + 32, b.y + 92, b.width.saturating_sub(64), 156),
        2,
        1,
        0xFFB9C7D7,
    );
    for (i, (name, _)) in ICONS.iter().enumerate() {
        let row = checkbox(b, i);
        let square = Rect::new(row.x, row.y + 4, 13, 13);
        f.stroke_rounded_rect(square, 1, 1, 0xFF59748C);
        if editor.mask & (1 << i) != 0 {
            font.draw_centered_line(f, "✓", square, 11, 0xFF085A89);
        }
        label(
            font,
            f,
            name,
            Rect::new(row.x + 21, row.y + 2, row.width - 21, 20),
            text,
            12,
        );
    }
    let defaults = restore(b);
    button(f, defaults);
    font.draw_centered_line(f, "Restore Default", defaults, 12, text);
    label(
        font,
        f,
        message,
        Rect::new(b.x + 32, b.y + 306, b.width.saturating_sub(64), 25),
        0xFF990000,
        12,
    );
    for (i, name) in ["OK", "Cancel", "Apply"].iter().enumerate() {
        let area = command(b, i as i32);
        button(f, area);
        font.draw_centered_line(f, name, area, 12, text);
    }
    if editor.show_focus {
        f.stroke_rounded_rect(control_bounds(b, editor.focus), 1, 1, 0xFF2675A8);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyboard_cancel_discards_only_the_icon_draft() {
        let mut settings = Settings::default();
        settings.icon_mask = UNCONFIGURED;
        settings.icon_selection = Some(Editor::new(settings.icon_mask));
        assert!(route_key(&mut settings, b' '));
        assert_eq!(settings.icon_selection.unwrap().mask, UNCONFIGURED ^ 1);
        assert!(route_key(&mut settings, 9));
        assert_eq!(settings.icon_selection.unwrap().focus, 1);
        assert_eq!(settings.desktop_icon_mask(), UNCONFIGURED);
        assert!(route_key(&mut settings, 27));
        assert!(!settings.subpage_open());
        assert_eq!(settings.desktop_icon_mask(), UNCONFIGURED);
    }

    fn route_key(settings: &mut Settings, key: u8) -> bool {
        settings.gallery_key(Rect::new(0, 0, 788, 528), key)
    }
}
