//! System task dialogs shared by shell applications and the Win32 broker.
use super::{explorer::input, AppAction, AppId, AppState, ApplicationSession};
use crate::{
    control_browser::paint::wrapped_label,
    graphics::{font::FontLib, Rect, Surface},
    shell::{chrome, ShellModel, WindowKind, TASKBAR_HEIGHT},
};
use alloc::{boxed::Box, string::String, vec::Vec};
use nt61_abi::dialog_bridge as wire;

const MARGIN: u32 = 14;
const BUTTON_HEIGHT: u32 = 23;
const BUTTON_GAP: u32 = 8;
const FOOTER: u32 = 42;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskDialog {
    pub(crate) owner: Option<u32>,
    instruction: String,
    content: String,
    buttons: Vec<(u32, String, u32)>,
    selected: usize,
    pub(crate) can_cancel: bool,
    pressed: Option<usize>,
    hot: Option<usize>,
    content_top: u32,
    message_height: u32,
}

impl TaskDialog {
    fn new(packet: &wire::Packet, font: &FontLib, limit: u32) -> Option<(Self, u32)> {
        let [_, _, _, flags, common, custom, default, ..] = packet.values;
        let mut buttons = Vec::new();
        if custom != 0 {
            let title = packet.string(3)?;
            if title.is_empty() {
                return None;
            }
            buttons.push((custom, String::from(title)));
        }
        for (flag, id, title) in wire::TASK_DIALOG_COMMON_BUTTONS {
            if common & flag != 0 {
                if buttons.iter().any(|(other, _)| *other == id) {
                    return None;
                }
                buttons.push((id, String::from(title)));
            }
        }
        if buttons.is_empty() {
            buttons.push((1, String::from("OK")));
        }
        let selected = buttons
            .iter()
            .position(|(id, _)| *id == default)
            .unwrap_or(0);
        let can_cancel =
            flags & wire::TASK_DIALOG_CAN_CANCEL != 0 || buttons.iter().any(|(id, _)| *id == 2);
        let buttons: Vec<_> = buttons
            .into_iter()
            .map(|(id, title)| {
                let width = (font.measure(&title, 12)?.width + 22).max(75);
                Some((id, title, width))
            })
            .collect::<Option<_>>()?;
        let button_row = buttons
            .iter()
            .map(|(_, _, width)| width + BUTTON_GAP)
            .sum::<u32>()
            - BUTTON_GAP
            + 2 * MARGIN;
        if button_row > limit {
            return None;
        }
        let instruction = String::from(packet.string(1)?);
        let content = String::from(packet.string(2)?);
        let desired_width = font
            .measure(&instruction, 17)?
            .width
            .max(font.measure(&content, 12)?.width)
            + 2 * MARGIN;
        let width = desired_width
            .clamp(240.min(limit), 420.min(limit))
            .max(button_row);
        let mut content_top = MARGIN;
        if !instruction.is_empty() {
            content_top += text_height(font, &instruction, 17, width - 2 * MARGIN, 22)? + 6;
        }
        let message_height = content_top
            + if content.is_empty() {
                MARGIN
            } else {
                text_height(font, &content, 12, width - 2 * MARGIN, 16)? + MARGIN
            };
        Some((
            Self {
                owner: None,
                instruction,
                content,
                buttons,
                selected,
                can_cancel,
                pressed: None,
                hot: None,
                content_top,
                message_height,
            },
            width,
        ))
    }

    fn button(&self, body: Rect, index: usize) -> Rect {
        let width_from_right = self.buttons[index..]
            .iter()
            .map(|(_, _, width)| width + BUTTON_GAP)
            .sum::<u32>()
            - BUTTON_GAP;
        Rect::new(
            body.x + (body.width - MARGIN - width_from_right) as i32,
            body.y + (self.message_height + (FOOTER - BUTTON_HEIGHT) / 2) as i32,
            self.buttons[index].2,
            BUTTON_HEIGHT,
        )
    }

    pub(super) fn key(&mut self, key: u8) -> AppAction {
        match key {
            27 if self.can_cancel => AppAction::TaskDialogButton(2),
            13 | 10 | b' ' => AppAction::TaskDialogButton(self.buttons[self.selected].0),
            9 | input::RIGHT => {
                self.selected = (self.selected + 1) % self.buttons.len();
                AppAction::None
            }
            input::SHIFT_TAB | input::LEFT => {
                self.selected = (self.selected + self.buttons.len() - 1) % self.buttons.len();
                AppAction::None
            }
            _ => AppAction::None,
        }
    }

    pub(super) fn captures_pointer(&self) -> bool {
        self.pressed.is_some()
    }

    pub(super) fn pointer(
        &mut self,
        body: Rect,
        x: i32,
        y: i32,
        down: bool,
        held: bool,
    ) -> (bool, AppAction) {
        let hit = (0..self.buttons.len()).find(|&index| self.button(body, index).contains(x, y));
        let changed = self.hot != hit;
        self.hot = hit;
        if down {
            self.pressed = hit;
            if let Some(index) = hit {
                self.selected = index;
            }
        } else if !held {
            if let Some(index) = self.pressed.take() {
                let action = if hit == Some(index) {
                    AppAction::TaskDialogButton(self.buttons[index].0)
                } else {
                    AppAction::None
                };
                return (true, action);
            }
        }
        (changed || down, AppAction::None)
    }

    pub(super) fn draw(&self, frame: &mut Surface, body: Rect, font: &FontLib) {
        let footer_y = body.y + self.message_height as i32;
        frame.fill_rect(body.x, body.y, body.width, self.message_height, 0xffffffff);
        frame.fill_rect(body.x, footer_y, body.width, FOOTER, 0xfff0f0f0);
        frame.fill_rect(body.x, footer_y, body.width, 1, 0xffdfdfdf);
        let text_x = body.x + MARGIN as i32;
        let text_width = body.width.saturating_sub(2 * MARGIN);
        if !self.instruction.is_empty() {
            wrapped_label(
                font,
                frame,
                &self.instruction,
                Rect::new(
                    text_x,
                    body.y + MARGIN as i32,
                    text_width,
                    self.content_top - MARGIN,
                ),
                0xff003399,
                17,
                22,
            );
        }
        if !self.content.is_empty() {
            wrapped_label(
                font,
                frame,
                &self.content,
                Rect::new(
                    text_x,
                    body.y + self.content_top as i32,
                    text_width,
                    self.message_height - self.content_top,
                ),
                0xff000000,
                12,
                16,
            );
        }
        for (index, (_, title, _)) in self.buttons.iter().enumerate() {
            super::guest_window::draw_dialog_button(
                frame,
                self.button(body, index),
                font,
                title,
                true,
                self.selected == index,
                self.pressed == Some(index) && self.hot == Some(index),
                self.hot == Some(index),
                12,
            );
        }
    }
}

fn text_height(font: &FontLib, text: &str, size: u32, width: u32, line: u32) -> Option<u32> {
    let mut rows = 0u32;
    for paragraph in text.split('\n') {
        let mut rest = paragraph;
        rows += 1;
        while !rest.is_empty() {
            let fit = font.fitting_prefix(rest, size, width)?;
            if fit.len() == rest.len() {
                break;
            }
            let end = fit
                .rfind(char::is_whitespace)
                .filter(|&end| end != 0)
                .unwrap_or_else(|| fit.len().max(rest.chars().next().unwrap().len_utf8()));
            rest = rest[end..].trim_start();
            rows += 1;
        }
    }
    Some(rows * line)
}

impl ShellModel {
    pub(super) fn open_task_dialog(
        &mut self,
        packet: &wire::Packet,
        owner: Option<u32>,
    ) -> Option<u32> {
        let title = packet.string(0)?;
        let font = self.fonts.get(crate::graphics::font::UI_FONT).ok()?;
        let limit = self.viewport.0.checked_sub(chrome::FRAME_WIDTH as u32)?;
        let (mut dialog, width) = TaskDialog::new(packet, &font, limit)?;
        dialog.owner = owner;
        let width = width as i32 + chrome::FRAME_WIDTH;
        let height = (dialog.message_height + FOOTER) as i32 + chrome::FRAME_HEIGHT;
        let work_width = self.viewport.0 as i32;
        let work_height = self.viewport.1.saturating_sub(TASKBAR_HEIGHT) as i32;
        if height > work_height {
            return None;
        }
        let anchor = self
            .taskbar
            .windows
            .iter()
            .find(|win| Some(win.id) == owner);
        let x = anchor.map_or((work_width - width) / 2, |win| {
            win.x + (win.width - width) / 2
        });
        let y = anchor.map_or((work_height - height) / 2, |win| {
            win.y + (win.height - height) / 2
        });
        let app_id = owner
            .and_then(|id| self.application(id))
            .map_or(AppId::Notepad, |app| app.id);
        let id = self.open_window_with_kind(
            title,
            x.clamp(0, work_width - width),
            y.clamp(0, work_height - height),
            width,
            height,
            WindowKind::Application(app_id),
        );
        let window = self
            .taskbar
            .windows
            .iter_mut()
            .find(|win| win.id == id)
            .unwrap();
        window.message_box = true;
        window.caption_close_enabled = dialog.can_cancel;
        let mut app = ApplicationSession::new(id, app_id, 0);
        app.notepad.fonts = self.fonts.clone();
        app.state = AppState::TaskDialog(Box::new(dialog));
        self.applications.push(app);
        Some(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_confirmation_owns_input_until_dismissed() {
        use super::super::disk_cleanup::Command;

        let mut shell = ShellModel::new(crate::theme::Theme::aero());
        shell.refresh_controls(1024, 768);
        let windows = shell.files.mkdir(shell.files.root_id(), "Windows");
        let dump = shell.files.touch(windows, "MEMORY.DMP", b"sample dump");
        let owner = shell.launch_application(AppId::DiskCleanup);
        let app = shell
            .applications
            .iter_mut()
            .find(|app| app.window_id == owner)
            .unwrap();
        let AppState::DiskCleanup(cleanup) = &mut app.state else {
            panic!("expected Disk Cleanup");
        };
        cleanup.execute(Command::Toggle(0));
        assert!(shell.application_key(owner, 13));

        let modal = shell.guest_modal_for(owner).expect("owned task dialog");
        assert_eq!(shell.selected_window, Some(modal));
        assert!(shell
            .taskbar_windows()
            .all(|(_, window)| window.id != modal));
        let window = shell
            .taskbar
            .windows
            .iter()
            .find(|window| window.id == owner)
            .unwrap();
        let (x, y) = (window.x + 40, window.y + 14);
        assert!(shell.handle_window_control_click(owner, x, y, 1024, 728));
        assert!(!shell.begin_window_drag(owner, x, y));
        shell.request_application_close(owner);
        assert!(shell.application(owner).is_some());
        assert_eq!(shell.selected_window, Some(modal));

        shell.application_key(modal, 27);
        assert!(shell.flush_application_input(100));
        assert!(shell.application(modal).is_none());
        assert!(shell.application(owner).is_some());
        assert_eq!(shell.selected_window, Some(owner));
        assert!(!shell.files.node(dump).unwrap().deleted);

        assert!(shell.application_key(owner, 13));
        let modal = shell
            .guest_modal_for(owner)
            .expect("confirmation can be reopened");
        assert!(shell.application_key(modal, 13));
        assert!(shell.application(modal).is_none());
        assert!(shell.application(owner).is_none());
        assert!(shell.files.node(dump).unwrap().deleted);
    }
}
