use super::{
    explorer::input,
    view::{Button, Command},
    AppAction, AppId,
};
use crate::{
    compositor::aero,
    graphics::{blit::blit_rgba, font::FontLib, surface::lerp_color, Rect, Surface},
    shell_resources::decode_icon,
};
use alloc::vec::Vec;

pub const FONT: &[u8] = crate::graphics::font::UI_FONT;
pub const TITLE: &str = "Windows Memory Diagnostic";
const HEADING: &str = "Check your computer for memory problems";
const INTRO: &str = "Memory problems can cause your computer to lose information or stop working.";
const RESTART: &str = "Restart now and check for problems (recommended)";
const SAVE_WORK: &str = "Save your work and close any open programs before restarting.";
const NEXT_BOOT: &str = "Check for problems the next time I start my computer";
const HELP: &str = "How does Windows diagnose memory problems?";
const CANCEL: &str = "Cancel";
const CLOSE: &str = "Close";
const SUCCESS: &str = "The memory test was scheduled successfully.";
const SUCCESS_TEXT: &str = "Windows will check for problems and display the test results the next time you start your computer.";
const ADMIN: &str = "You need to log on as an administrator.";
const ADMIN_TEXT: &str = "After you log on, try checking for memory problems again.";
const ERROR: &str = "Windows cannot check for memory problems";
const ERROR_TEXT: &str = "An error is preventing Windows from checking for memory problems during startup. To run Windows Memory Diagnostic manually, start your computer from the Windows installation disc, and then select Windows Memory Diagnostic from the Windows Boot Manager menu.";
pub const HELP_LINES: &[&str] = &[
    "Diagnosing memory problems on your computer",
    "If Windows detects possible problems with your computer's memory, it will prompt you to run the Memory Diagnostics Tool.",
    "Running the Memory Diagnostics Tool",
    "When you receive a notification about a possible memory problem, click it to choose when to run the Memory Diagnostics Tool.",
    RESTART,
    SAVE_WORK,
    NEXT_BOOT,
];

const BLUE: u32 = 0xFF003399;
const LINK: u32 = 0xFF0066CC;
const BLACK: u32 = 0xFF000000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Notice {
    Scheduled,
    Administrator,
    Error,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dialog {
    focus: usize,
    notice: Option<Notice>,
}

fn at(b: Rect, x: i32, y: i32, w: u32, h: u32) -> Rect {
    Rect::new(b.x + x, b.y + y, w, h)
}

impl Dialog {
    pub fn show_scheduled(&mut self) {
        self.notice = Some(Notice::Scheduled);
    }

    pub fn show_error(&mut self, status: u32) {
        self.notice = Some(
            if status == nt61_abi::desktop_bridge::STATUS_ACCESS_DENIED {
                Notice::Administrator
            } else {
                Notice::Error
            },
        );
    }

    pub fn dismiss_notice(&mut self) -> bool {
        self.notice.take().is_some()
    }

    pub fn key(&mut self, key: u8) -> AppAction {
        if self.notice.is_some() {
            if matches!(key, 27 | b'\r' | b'\n' | b' ' | b'c' | b'C') {
                self.dismiss_notice();
            }
            return AppAction::None;
        }
        match key {
            27 => AppAction::Close,
            b'\r' | b'\n' | b' ' => self.activate(self.focus),
            input::HELP => AppAction::MemoryDiagnosticHelp,
            b'\t' => {
                self.focus = (self.focus + 1) % 4;
                AppAction::None
            }
            input::SHIFT_TAB => {
                self.focus = (self.focus + 3) % 4;
                AppAction::None
            }
            input::UP | input::LEFT => {
                self.focus = self.focus.saturating_sub(1);
                AppAction::None
            }
            input::DOWN | input::RIGHT => {
                self.focus = (self.focus + 1).min(3);
                AppAction::None
            }
            _ => AppAction::None,
        }
    }

    pub fn activate(&mut self, index: usize) -> AppAction {
        if self.notice.is_some() {
            if index == 4 {
                self.dismiss_notice();
            }
            return AppAction::None;
        }
        self.focus = index;
        match index {
            0 => AppAction::ScheduleMemoryDiagnostic { restart: true },
            1 => AppAction::ScheduleMemoryDiagnostic { restart: false },
            2 => AppAction::Close,
            3 => AppAction::MemoryDiagnosticHelp,
            _ => AppAction::None,
        }
    }

    fn notice_bounds(&self, b: Rect) -> Rect {
        let (y, height) = if self.notice == Some(Notice::Error) {
            (6, 220)
        } else {
            (25, 176)
        };
        let width = b.width.min(465);
        at(b, ((b.width - width) / 2) as i32, y, width, height)
    }

    fn notice_buttons(&self, b: Rect) -> [Rect; 2] {
        let frame = self.notice_bounds(b);
        [
            at(
                frame,
                frame.width as i32 - 88,
                frame.height as i32 - 40,
                69,
                23,
            ),
            at(frame, frame.width as i32 - 41, 10, 30, 18),
        ]
    }

    pub fn buttons(&self, b: Rect) -> Vec<Button> {
        if self.notice.is_some() {
            return self
                .notice_buttons(b)
                .into_iter()
                .map(|bounds| Button {
                    bounds,
                    label: CLOSE.into(),
                    command: Command::MemoryDiagnostic(4),
                })
                .collect();
        }
        [
            (at(b, 54, 95, b.width.saturating_sub(67), 58), RESTART, 0),
            (at(b, 54, 154, b.width.saturating_sub(67), 41), NEXT_BOOT, 1),
            (at(b, b.width as i32 - 79, 215, 66, 23), CANCEL, 2),
            (at(b, 53, 62, 300, 17), HELP, 3),
        ]
        .into_iter()
        .map(|(bounds, label, command)| Button {
            bounds,
            label: label.into(),
            command: Command::MemoryDiagnostic(command),
        })
        .collect()
    }

    pub fn draw(&self, hot: Option<Rect>, frame: &mut Surface, b: Rect, font: &FontLib) {
        frame.blend_rect(b, 0xFFFFFFFF);
        footer(frame, at(b, 0, 205, b.width, b.height.saturating_sub(205)));
        super::icons::draw(frame, AppId::MemoryDiagnostic, at(b, 10, 10, 32, 32));
        draw_text(font, frame, b, HEADING, 53, 10, 16, BLUE);
        draw_text(font, frame, b, INTRO, 53, 45, 12, BLACK);
        draw_text(font, frame, b, HELP, 53, 62, 12, LINK);
        if let Some(layout) = font.measure(HELP, 12) {
            frame.blend_rect(at(b, 53, 76, layout.width, 1), LINK);
        }

        let mut main = self.clone();
        main.notice = None;
        let controls = main.buttons(b);
        for (i, (title, with_note)) in [(RESTART, true), (NEXT_BOOT, false)]
            .into_iter()
            .enumerate()
        {
            let r = controls[i].bounds;
            let focused = self.focus == i && self.notice.is_none();
            let hovered = hot == Some(r);
            if hovered || focused {
                let edge = if focused { 0xFF83D1F4 } else { 0xFFC9C9C9 };
                frame.stroke_rounded_rect(r, 3, 1, edge);
                if hovered {
                    gradient(
                        frame,
                        at(r, 1, 1, r.width - 2, r.height - 2),
                        0xFFFFFFFF,
                        0xFFF3F3F3,
                    );
                }
                if focused {
                    focus_ring(frame, r);
                }
            }
            blit_rgba(
                frame,
                include_bytes!("memory_diagnostic/resources/command-arrow.rgba"),
                64,
                at(r, 7, 13, 16, 16),
            );
            draw_text(font, frame, r, title, 32, 10, 16, BLUE);
            if with_note {
                draw_text(font, frame, r, SAVE_WORK, 32, 31, 12, BLUE);
            }
        }
        let cancel = controls[2].bounds;
        push_button(
            frame,
            font,
            cancel,
            CANCEL,
            self.focus == 2 && self.notice.is_none(),
            hot,
        );
        if self.focus == 3 && self.notice.is_none() {
            for control in &controls[3..] {
                focus_ring(frame, control.bounds);
            }
        }
        if let Some(notice) = self.notice {
            self.draw_notice(notice, hot, frame, b, font);
        }
    }

    fn draw_notice(
        &self,
        notice: Notice,
        hot: Option<Rect>,
        frame: &mut Surface,
        b: Rect,
        font: &FontLib,
    ) {
        let r = self.notice_bounds(b);
        frame.rounded_rect(r, 5, 0xFFB0C7DF);
        frame.stroke_rounded_rect(r, 5, 1, 0xFF282C30);
        let panel = at(r, 8, 30, r.width - 16, r.height - 38);
        frame.blend_rect(panel, 0xFFFFFFFF);
        footer(
            frame,
            at(panel, 0, panel.height as i32 - 43, panel.width, 43),
        );
        let (icon, heading, detail) = match notice {
            Notice::Scheduled => (
                &include_bytes!("../../assets/windows7/icons/imageres/ICON81_1.ico")[..],
                SUCCESS,
                SUCCESS_TEXT,
            ),
            Notice::Administrator => (
                &include_bytes!("../../assets/windows7/icons/imageres/ICON84_1.ico")[..],
                ADMIN,
                ADMIN_TEXT,
            ),
            Notice::Error => (
                &include_bytes!("../../assets/windows7/icons/imageres/ICON98_1.ico")[..],
                ERROR,
                ERROR_TEXT,
            ),
        };
        for (size, bounds) in [(16, at(r, 10, 10, 16, 16)), (32, at(panel, 10, 10, 32, 32))] {
            if let Some(image) = decode_icon(icon, size) {
                blit_rgba(frame, &image.pixels, image.width as usize * 4, bounds);
            }
        }
        draw_text(font, frame, r, TITLE, 29, 8, 12, BLACK);
        draw_text(font, frame, panel, heading, 52, 9, 16, BLUE);
        let mut remaining = detail;
        let mut y = 45;
        while !remaining.is_empty() {
            let Some(line) = font.fitting_prefix(remaining, 12, panel.width - 63) else {
                break;
            };
            if line.is_empty() {
                break;
            }
            draw_text(font, frame, panel, line, 52, y, 12, BLACK);
            y += 17;
            remaining = &remaining[line.len()..];
        }
        let [close, caption] = self.notice_buttons(b);
        push_button(frame, font, close, CLOSE, true, hot);
        aero::window_control_button(
            frame,
            caption,
            aero::WindowControlButtonKind::Close,
            hot == Some(caption),
        );
    }
}

fn draw_text(
    font: &FontLib,
    frame: &mut Surface,
    b: Rect,
    text: &str,
    x: i32,
    y: i32,
    size: u32,
    color: u32,
) {
    let _ = font.draw_text(frame, text, b.x + x, b.y + y, size, color);
}

fn footer(frame: &mut Surface, r: Rect) {
    frame.blend_rect(r, 0xFFF0F0F0);
    frame.blend_rect(at(r, 0, 0, r.width, 1), 0xFFDCDCDC);
}

fn gradient(frame: &mut Surface, r: Rect, top: u32, bottom: u32) {
    for y in 0..r.height {
        let color = lerp_color(top, bottom, y * 255 / r.height.saturating_sub(1).max(1));
        frame.blend_rect(at(r, 0, y as i32, r.width, 1), color);
    }
}

fn push_button(
    frame: &mut Surface,
    font: &FontLib,
    r: Rect,
    label: &str,
    focus: bool,
    hot: Option<Rect>,
) {
    let accent = focus || hot == Some(r);
    frame.stroke_rounded_rect(r, 3, 1, if accent { 0xFF007AC6 } else { 0xFF707070 });
    gradient(
        frame,
        at(r, 1, 1, r.width - 2, r.height - 2),
        0xFFFCFCFC,
        if accent { 0xFFC7ECFF } else { 0xFFCFCFCF },
    );
    if focus {
        focus_ring(frame, r);
    }
    font.draw_centered_line(frame, label, r, 12, BLACK);
}

fn focus_ring(frame: &mut Surface, r: Rect) {
    let (left, top) = (r.x + 2, r.y + 2);
    let (right, bottom) = (r.x + r.width as i32 - 3, r.y + r.height as i32 - 3);
    for x in (left..=right).step_by(2) {
        frame.blend_rect(Rect::new(x, top, 1, 1), BLACK);
        frame.blend_rect(Rect::new(x, bottom, 1, 1), BLACK);
    }
    for y in ((top + 2)..bottom).step_by(2) {
        frame.blend_rect(Rect::new(left, y, 1, 1), BLACK);
        frame.blend_rect(Rect::new(right, y, 1, 1), BLACK);
    }
}

pub(super) fn draw_help(app: &super::ApplicationSession, frame: &mut Surface, b: Rect) {
    let Ok(font) = app.notepad.fonts.get(FONT) else {
        return;
    };
    frame.blend_rect(b, 0xFFFFFFFF);
    let mut y = 18;
    for (index, mut paragraph) in HELP_LINES.iter().copied().enumerate() {
        let size = if index == 0 { 16 } else { 12 };
        let color = if index == 0 { BLUE } else { BLACK };
        while !paragraph.is_empty() {
            let Some(line) = font.fitting_prefix(paragraph, size, b.width.saturating_sub(28))
            else {
                break;
            };
            if line.is_empty() || y + 18 > b.height as i32 {
                break;
            }
            draw_text(&font, frame, b, line, 14, y, size, color);
            paragraph = &paragraph[line.len()..];
            y += 18;
        }
        y += 8;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn original_dialog_controls_and_notice_are_keyboard_accessible() {
        let mut dialog = Dialog::default();
        assert_eq!(
            dialog.key(b'\r'),
            AppAction::ScheduleMemoryDiagnostic { restart: true }
        );
        dialog.key(input::DOWN);
        assert_eq!(
            dialog.key(b'\r'),
            AppAction::ScheduleMemoryDiagnostic { restart: false }
        );
        dialog.show_scheduled();
        assert_eq!(dialog.buttons(Rect::new(0, 0, 370, 249)).len(), 2);
        assert_eq!(dialog.key(b'\r'), AppAction::None);
        assert_eq!(dialog.key(27), AppAction::Close);
    }

    #[test]
    fn english_strings_fit_the_primary_controls() {
        let font = FontLib::from_bytes(FONT).unwrap();
        for (line, size, width) in [
            (TITLE, 12, 200),
            (INTRO, 12, 499),
            (RESTART, 16, 453),
            (SAVE_WORK, 12, 453),
            (NEXT_BOOT, 16, 453),
        ] {
            assert!(line.chars().all(|c| font.has_glyph(c)), "{line}");
            assert_eq!(font.fitting_prefix(line, size, width), Some(line));
        }
        let mut frame = Surface::new(552, 249);
        Dialog::default().draw(None, &mut frame, Rect::new(0, 0, 552, 249), &font);
        assert!((10..32)
            .any(|y| (53..220).any(|x| { frame.pixel(x, y).is_some_and(|c| c != 0xFFFFFFFF) })));
    }
}
