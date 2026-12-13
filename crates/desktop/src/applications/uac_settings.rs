//! Windows 7 notification-level settings for User Account Control.
use super::{
    explorer::{input, theme},
    AppAction,
};
use crate::{
    control_browser::paint::{button, label, wrapped_label},
    graphics::{font::FontLib, Rect, Surface},
    platform::services,
};
use nt61_abi::{
    desktop_bridge::{STATUS_ACCESS_DENIED, STATUS_NOT_SUPPORTED},
    session_bridge::{UAC_DEFAULT_LEVEL, UAC_SETTINGS},
};

pub const SIZE: (i32, i32) = (760, 558);
const BLUE: u32 = 0xff0066cc;
const TEXT: u32 = 0xff000000;
const TRACK_TOP: i32 = 149;
const STEP: i32 = 64;
const HELP: &str = "More information about User Account Control settings";
const PROGRAMS: &str = "Programs try to install software or make changes to my computer";
const WINDOWS: &str = "I make changes to Windows settings";
const NO_WINDOWS: &str = "Don't notify me when I make changes to Windows settings";

const LEVELS: [(&str, &[&str], &str); 4] = [
    ("Always notify me when:", &[PROGRAMS, WINDOWS],
        "Recommended if you routinely install new software and visit unfamiliar websites."),
    ("Default - Notify me only when programs try to make changes to my computer", &[NO_WINDOWS],
        "Recommended if you use familiar programs and visit familiar websites."),
    ("Notify me only when programs try to make changes to my computer (do not dim my desktop)",
        &[NO_WINDOWS], "Not recommended. Choose this only if it takes a long time to dim the desktop on your computer."),
    ("Never notify me when:", &[PROGRAMS, WINDOWS],
        "Not recommended. Choose this only if you need to use programs that are not certified for Windows 7 because they do not support User Account Control."),
];

#[derive(Clone, Debug, PartialEq)]
pub struct Dialog {
    original: u8,
    selected: u8,
    focus: u8,
    dragging: bool,
    help: bool,
    message: &'static str,
}

impl Default for Dialog {
    fn default() -> Self {
        Self {
            original: UAC_DEFAULT_LEVEL,
            selected: UAC_DEFAULT_LEVEL,
            focus: 0,
            dragging: false,
            help: false,
            message: "",
        }
    }
}

impl Dialog {
    pub fn refresh(&mut self) {
        match services::transfer(UAC_SETTINGS, "get", &[]).as_deref() {
            Ok([level @ 0..=3]) => {
                self.original = *level;
                self.selected = *level;
                self.message = "";
            }
            #[cfg(not(target_os = "none"))]
            Err(&STATUS_NOT_SUPPORTED) => {} // Host renderer has no machine hive.
            _ => self.message = "Windows could not read the User Account Control settings.",
        }
    }

    fn apply(&mut self) -> AppAction {
        if self.selected == self.original {
            return AppAction::Close;
        }
        let action = ["0", "1", "2", "3"][usize::from(self.selected)];
        match services::transfer(UAC_SETTINGS, action, &[]) {
            Ok(_) => AppAction::Close,
            Err(status) => {
                self.message = match status {
                    STATUS_ACCESS_DENIED => {
                        "You need administrator permission to change these settings."
                    }
                    STATUS_NOT_SUPPORTED => {
                        "Windows could not save these settings on this system volume."
                    }
                    _ => "Windows could not save the User Account Control settings.",
                };
                AppAction::None
            }
        }
    }

    pub fn key(&mut self, key: u8) -> AppAction {
        if self.help {
            if matches!(key, 13 | 27 | b' ') {
                self.help = false;
            }
            return AppAction::None;
        }
        match key {
            27 => return AppAction::Close,
            9 => self.focus = (self.focus + 1) % 4,
            input::SHIFT_TAB => self.focus = (self.focus + 3) % 4,
            input::HELP => self.help = true,
            13 | b' ' if self.focus == 0 => self.help = true,
            13 | b' ' if self.focus == 3 => return AppAction::Close,
            13 | b' ' if self.focus == 2 || key == 13 => return self.apply(),
            input::UP | input::LEFT => self.select(self.selected.saturating_sub(1)),
            input::DOWN | input::RIGHT => self.select((self.selected + 1).min(3)),
            input::HOME => self.select(0),
            input::END => self.select(3),
            _ => {}
        }
        AppAction::None
    }

    fn select(&mut self, level: u8) {
        self.focus = 1;
        if self.selected != level {
            self.selected = level;
            self.message = "";
        }
    }

    pub fn pointer(
        &mut self,
        b: Rect,
        x: i32,
        y: i32,
        down: bool,
        held: bool,
    ) -> (bool, AppAction) {
        let track = at(b, 116, TRACK_TOP - 13, 50, 219);
        if self.help {
            if down && buttons(b).0.contains(x, y) {
                self.help = false;
                return (true, AppAction::None);
            }
            return (false, AppAction::None);
        }
        if (down && track.contains(x, y)) || (held && self.dragging) {
            let level = ((y - b.y - TRACK_TOP + STEP / 2) / STEP).clamp(0, 3) as u8;
            self.select(level);
            self.dragging = true;
            return (true, AppAction::None);
        }
        if !held {
            self.dragging = false;
        }
        if down {
            let (ok, cancel) = buttons(b);
            if ok.contains(x, y) {
                self.focus = 2;
                return (true, self.apply());
            }
            if cancel.contains(x, y) {
                return (true, AppAction::Close);
            }
            if help_link(b).contains(x, y) {
                self.focus = 0;
                self.help = true;
                return (true, AppAction::None);
            }
        }
        (false, AppAction::None)
    }

    pub fn draw(&self, f: &mut Surface, b: Rect, font: &FontLib) {
        f.fill_rect(b.x, b.y, b.width, b.height, 0xffffffff);
        let footer = b.y + b.height.saturating_sub(61) as i32;
        f.fill_rect(b.x, footer, b.width, 1, 0xffc6c6c6);
        let (ok, cancel) = buttons(b);
        if self.help {
            label(
                font,
                f,
                "User Account Control settings",
                at(b, 88, 22, 570, 22),
                BLUE,
                16,
            );
            wrapped_label(font, f,
                "User Account Control helps prevent potentially harmful programs from making changes to your computer. The default setting notifies you when a program tries to change the computer. The highest setting also notifies you about changes you make to Windows settings.",
                at(b, 88, 62, 510, 160), TEXT, 13, 19);
            button(f, ok, "Back", true, font);
            return;
        }
        label(
            font,
            f,
            "Choose when to be notified about changes to your computer",
            at(b, 88, 22, 595, 24),
            0xff003399,
            16,
        );
        label(font, f, "User Account Control helps prevent potentially harmful programs from making changes to your computer.",
            at(b, 88, 55, b.width.saturating_sub(95), 18), TEXT, 12);
        let help = help_link(b);
        label(font, f, HELP, help, BLUE, 12);
        if let Some(layout) = font.measure(HELP, 12) {
            let width = layout.width;
            f.fill_rect(help.x, help.y + 13, width, 1, BLUE);
            if self.focus == 0 {
                f.stroke_rounded_rect(
                    Rect::new(help.x - 1, help.y - 1, width + 2, 16),
                    0,
                    1,
                    0xff9cb4cf,
                );
            }
        }
        label(font, f, "Always notify", at(b, 108, 110, 97, 18), TEXT, 12);
        label(font, f, "Never notify", at(b, 108, 368, 97, 18), TEXT, 12);
        let track_x = b.x + 140;
        let track_y = b.y + TRACK_TOP;
        f.fill_rect(track_x - 1, track_y - 5, 1, 203, 0xffb1b1b1);
        f.fill_rect(track_x, track_y - 5, 2, 203, 0xffe7e7e7);
        for level in 0..4 {
            let y = track_y + level * STEP;
            let height = if level == i32::from(UAC_DEFAULT_LEVEL) {
                2
            } else {
                1
            };
            f.fill_rect(track_x - 20, y, 8, height, TEXT);
            f.fill_rect(track_x + 14, y, 8, height, TEXT);
        }
        let thumb = Rect::new(
            track_x - 10,
            track_y + i32::from(self.selected) * STEP - 5,
            21,
            10,
        );
        let accent = if self.focus == 1 {
            0xff3c8fb5
        } else {
            0xff8c8c8c
        };
        f.fill_rect(thumb.x, thumb.y, thumb.width, thumb.height, accent);
        f.fill_rect(thumb.x + 1, thumb.y + 1, 19, 4, 0xfff8f8f8);
        f.fill_rect(
            thumb.x + 1,
            thumb.y + 5,
            19,
            4,
            if self.focus == 1 {
                0xffb9e7fa
            } else {
                0xffdedede
            },
        );

        let (heading, items, help) = LEVELS[usize::from(self.selected)];
        let panel = at(b, 218, 126, 350, 240);
        f.stroke_rounded_rect(panel, 0, 1, 0xffc6c6c6);
        wrapped_label(font, f, heading, at(b, 236, 144, 311, 49), TEXT, 13, 16);
        let item_y = if matches!(self.selected, 1 | 2) {
            195
        } else {
            176
        };
        for (i, item) in items.iter().enumerate() {
            let y = item_y + i as i32 * 28;
            label(font, f, "•", at(b, 241, y, 20, 17), TEXT, 13);
            wrapped_label(font, f, item, at(b, 263, y, 276, 32), TEXT, 12, 16);
        }
        let note_y = if self.selected == 3 { 295 } else { 312 };
        theme::icon(f, "Help", at(b, 236, note_y, 16, 16));
        wrapped_label(font, f, help, at(b, 263, note_y, 288, 60), TEXT, 12, 16);
        label(
            font,
            f,
            self.message,
            at(b, 88, 426, 620, 20),
            0xffa12116,
            12,
        );
        button(f, ok, "", true, font);
        theme::icon(f, "Shield", Rect::new(ok.x + 15, ok.y + 3, 16, 16));
        label(
            font,
            f,
            "OK",
            Rect::new(ok.x + 35, ok.y + 4, 32, 16),
            TEXT,
            12,
        );
        button(f, cancel, "Cancel", true, font);
        let focus = if self.focus == 3 { cancel } else { ok };
        f.stroke_rounded_rect(focus, 3, 1, 0xff0089d3);
    }
}

fn at(b: Rect, x: i32, y: i32, width: u32, height: u32) -> Rect {
    Rect::new(b.x + x, b.y + y, width, height)
}

fn help_link(b: Rect) -> Rect {
    at(b, 88, 73, 333, 18)
}

fn buttons(b: Rect) -> (Rect, Rect) {
    let x = b.width as i32 - 239;
    let y = b.height as i32 - 50;
    (at(b, x, y, 74, 23), at(b, x + 82, y, 74, 23))
}
