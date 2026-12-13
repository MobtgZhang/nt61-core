//! Local desktop click recording and portable problem reports.
use super::{view, AppAction};
use crate::{
    control_browser::paint,
    graphics::{font::FontLib, Rect, Surface},
    widgets::textbox::TextBox,
};
use alloc::{collections::VecDeque, format, string::String, vec::Vec};
use core::fmt::Write;

pub const SIZE: (i32, i32) = (432, 70);
pub const SETTINGS_SIZE: (i32, i32) = (430, 211);
pub const COMMENT_SIZE: (i32, i32) = (464, 211);
const MAX_STEPS: usize = 1024;
// Leave room for MIME base64 and the HTML step list in a single VFS write.
const SCREENSHOT_BUDGET: usize = 2 * 1024 * 1024;
const DEFAULT_SCREENSHOTS: usize = 25;
const MAX_SCREENSHOTS: usize = 100;
const MAX_IMAGE: usize = 100 * 1024;
const RECORD_ICON: &[u8; 1024] = include_bytes!("steps_recorder/resources/record-16.rgba");
const PAUSE_ICON: &[u8; 1024] = include_bytes!("steps_recorder/resources/pause-16.rgba");
const RESUME_ICON: &[u8; 1024] = include_bytes!("steps_recorder/resources/resume-16.rgba");
const STOP_ICON: &[u8; 1024] = include_bytes!("steps_recorder/resources/stop-16.rgba");
const COMMENT_ICON: &[u8; 1024] = include_bytes!("steps_recorder/resources/comment-16.rgba");
const HELP_ICON: &[u8; 1024] = include_bytes!("steps_recorder/resources/help-16.rgba");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Start,
    Pause,
    Resume,
    Stop,
    Menu,
    Settings,
    Screenshots(bool),
    BrowseOutput,
    ApplySettings,
    CancelDialog,
    AddComment,
    ApplyComment,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum State {
    #[default]
    Ready,
    Recording,
    Paused,
    Stopped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Step {
    elapsed: u64,
    title: String,
    action: StepAction,
    jpeg: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum StepAction {
    Click { point: (i32, i32), right: bool },
    Comment(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SettingsField {
    Output,
    Limit,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    screenshots: bool,
    limit: String,
    pub(super) output: String,
    focus: SettingsField,
    select_all: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            screenshots: true,
            limit: format!("{DEFAULT_SCREENSHOTS}"),
            output: String::new(),
            focus: SettingsField::Output,
            select_all: false,
        }
    }
}

impl Settings {
    fn limit(&self) -> Option<usize> {
        self.limit
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=MAX_SCREENSHOTS).contains(n))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recorder {
    state: State,
    preferences: Settings,
    pub(super) settings: Option<Settings>,
    pub(super) comment: Option<TextBox>,
    pub(super) comment_image: Vec<u8>,
    menu: bool,
    seconds: u64,
    paused_at: u64,
    started: u64,
    steps: VecDeque<Step>,
}

impl Recorder {
    pub fn recording(&self) -> bool {
        self.state == State::Recording
    }

    pub fn execute(&mut self, command: Command, now: u64) -> AppAction {
        match (self.state, command) {
            (State::Ready | State::Stopped, Command::Start) => {
                self.state = State::Recording;
                self.started = now;
                self.seconds = 0;
                self.steps.clear();
                self.menu = false;
            }
            (State::Recording, Command::Pause) => {
                self.tick(now);
                self.paused_at = now;
                self.state = State::Paused;
            }
            (State::Paused, Command::Resume) => {
                self.started = self
                    .started
                    .saturating_add(now.saturating_sub(self.paused_at));
                self.state = State::Recording;
            }
            (State::Ready | State::Stopped, Command::Menu) => self.menu = !self.menu,
            (State::Ready | State::Stopped, Command::Settings) => {
                self.menu = false;
                return AppAction::RecorderSettings;
            }
            (_, Command::Screenshots(enabled)) => {
                if let Some(settings) = &mut self.settings {
                    settings.screenshots = enabled;
                }
            }
            (_, Command::BrowseOutput) if self.settings.is_some() => {
                return AppAction::BrowseRecorderOutput
            }
            (_, Command::ApplySettings)
                if self.settings.as_ref().and_then(Settings::limit).is_some() =>
            {
                return AppAction::ApplyRecorderSettings;
            }
            (_, Command::CancelDialog) if self.settings.is_some() || self.comment.is_some() => {
                return AppAction::Close;
            }
            (State::Recording, Command::AddComment) => return AppAction::RecorderComment,
            (_, Command::ApplyComment)
                if self
                    .comment
                    .as_ref()
                    .is_some_and(|entry| !entry.text.trim().is_empty()) =>
            {
                return AppAction::ApplyRecorderComment;
            }
            (State::Recording | State::Paused, Command::Stop) => {
                self.state = State::Stopped;
                self.seconds = 0;
                self.menu = false;
                if !self.steps.is_empty() {
                    return AppAction::SaveAs;
                }
            }
            _ => {}
        }
        AppAction::None
    }

    pub fn record(
        &mut self,
        frame: &Surface,
        point: (i32, i32),
        right: bool,
        title: String,
        now: u64,
    ) {
        if !self.recording() {
            return;
        }
        let jpeg = if self.preferences.screenshots {
            screenshot(frame, Some(point))
        } else {
            Vec::new()
        };
        self.push_step(Step {
            elapsed: self.elapsed(now),
            title,
            action: StepAction::Click { point, right },
            jpeg,
        });
    }

    pub(super) fn record_comment(&mut self, text: String, jpeg: Vec<u8>, now: u64) {
        if self.recording() && !text.trim().is_empty() {
            self.push_step(Step {
                elapsed: self.elapsed(now),
                title: String::new(),
                action: StepAction::Comment(text),
                jpeg: if self.preferences.screenshots {
                    jpeg
                } else {
                    Vec::new()
                },
            });
        }
    }

    fn elapsed(&self, now: u64) -> u64 {
        now.saturating_sub(self.started)
    }

    fn push_step(&mut self, step: Step) {
        if self.steps.len() == MAX_STEPS {
            self.steps.pop_front();
        }
        if !step.jpeg.is_empty() {
            let mut count = 1;
            let mut bytes = step.jpeg.len();
            let limit = self.preferences.limit().unwrap_or(DEFAULT_SCREENSHOTS);
            for step in self
                .steps
                .iter_mut()
                .rev()
                .filter(|step| !step.jpeg.is_empty())
            {
                if count >= limit || bytes + step.jpeg.len() > SCREENSHOT_BUDGET {
                    step.jpeg = Vec::new();
                } else {
                    count += 1;
                    bytes += step.jpeg.len();
                }
            }
        }
        self.steps.push_back(step);
    }

    pub fn tick(&mut self, now: u64) -> bool {
        if !self.recording() {
            return false;
        }
        let seconds = now.saturating_sub(self.started) / 1000;
        let changed = seconds != self.seconds;
        self.seconds = seconds;
        changed
    }

    pub(super) fn preferences(&self) -> Settings {
        self.preferences.clone()
    }

    pub(super) fn apply_settings(&mut self, mut settings: Settings) {
        settings.focus = SettingsField::Output;
        settings.select_all = false;
        self.preferences = settings;
    }

    pub(super) fn output(&self) -> &str {
        &self.preferences.output
    }

    fn menu_bounds(body: Rect) -> Rect {
        Rect::new(body.x + 171, body.y + 33, 247, 123)
    }

    fn menu_settings(body: Rect) -> Rect {
        let menu = Self::menu_bounds(body);
        Rect::new(menu.x + 2, menu.y + 31, menu.width - 4, 22)
    }

    fn settings_field(body: Rect, field: SettingsField) -> Rect {
        match field {
            SettingsField::Output => Rect::new(body.x + 24, body.y + 28, 285, 23),
            SettingsField::Limit => Rect::new(body.x + 279, body.y + 115, 35, 21),
        }
    }

    pub fn popup_contains(&self, body: Rect, x: i32, y: i32) -> bool {
        self.menu && Self::menu_bounds(body).contains(x, y)
    }

    pub fn dismiss_menu(&mut self) {
        self.menu = false;
    }

    pub(super) fn focus_at(&mut self, body: Rect, x: i32, y: i32) -> bool {
        if let Some(entry) = &mut self.comment {
            if Rect::new(body.x + 6, body.y + 23, body.width.saturating_sub(12), 118).contains(x, y)
            {
                entry.focused = true;
                return true;
            }
            return false;
        }
        let Some(settings) = &mut self.settings else {
            return false;
        };
        let Some(field) = [SettingsField::Output, SettingsField::Limit]
            .into_iter()
            .find(|&field| Self::settings_field(body, field).contains(x, y))
        else {
            return false;
        };
        settings.focus = field;
        settings.select_all = true;
        true
    }

    pub fn key(&mut self, key: u8, now: u64) -> AppAction {
        if let Some(entry) = &mut self.comment {
            use super::explorer::input;
            match key {
                27 => return AppAction::Close,
                9 | input::SHIFT_TAB => entry.focused = !entry.focused,
                13 | 10 if !entry.focused => return self.execute(Command::ApplyComment, now),
                _ if !entry.focused => {}
                8 => {
                    entry.backspace();
                }
                input::LEFT => {
                    entry.move_cursor_left();
                }
                input::RIGHT => {
                    entry.move_cursor_right();
                }
                input::CTRL_HOME => entry.cursor = 0,
                input::CTRL_END => entry.cursor = entry.text.chars().count(),
                13 | 10 if entry.text.len() < 256 => entry.insert('\n'),
                32..=126 if entry.text.len() < 256 => entry.insert(char::from(key)),
                _ => {}
            }
            return AppAction::None;
        }
        if let Some(settings) = &mut self.settings {
            match key {
                27 => return AppAction::Close,
                13 => return self.execute(Command::ApplySettings, now),
                9 => {
                    settings.focus = match settings.focus {
                        SettingsField::Output => SettingsField::Limit,
                        SettingsField::Limit => SettingsField::Output,
                    };
                    settings.select_all = true;
                }
                _ => {
                    let (field, max, allowed) = match settings.focus {
                        SettingsField::Output => (
                            &mut settings.output,
                            259,
                            key.is_ascii_graphic() || key == b' ',
                        ),
                        SettingsField::Limit => (&mut settings.limit, 3, key.is_ascii_digit()),
                    };
                    if key == 8 || allowed {
                        if settings.select_all {
                            field.clear();
                            settings.select_all = false;
                        } else if key == 8 {
                            field.pop();
                        }
                        if allowed && field.len() < max {
                            field.push(char::from(key));
                        }
                    }
                }
            }
            return AppAction::None;
        }
        if self.menu {
            return match key {
                13 => self.execute(Command::Settings, now),
                27 => {
                    self.dismiss_menu();
                    AppAction::None
                }
                _ => AppAction::None,
            };
        }
        match key.to_ascii_lowercase() {
            b'a' => self.execute(Command::Start, now),
            b'u' if self.recording() => self.execute(Command::Pause, now),
            b'u' => self.execute(Command::Resume, now),
            b'o' => self.execute(Command::Stop, now),
            b'c' => self.execute(Command::AddComment, now),
            _ => AppAction::None,
        }
    }

    pub fn buttons(&self, body: Rect) -> Vec<view::Button> {
        let control = |x, y, w, h, label: &str, command| view::Button {
            bounds: Rect::new(body.x + x, body.y + y, w, h),
            label: label.into(),
            command: view::Command::Steps(command),
        };
        if let Some(entry) = &self.comment {
            let mut buttons = alloc::vec![control(
                body.width.saturating_sub(81) as i32,
                145,
                73,
                23,
                "Cancel",
                Command::CancelDialog,
            )];
            if !entry.text.trim().is_empty() {
                buttons.push(control(
                    body.width.saturating_sub(161) as i32,
                    145,
                    73,
                    23,
                    "OK",
                    Command::ApplyComment,
                ));
            }
            return buttons;
        }
        if let Some(settings) = &self.settings {
            let mut buttons = alloc::vec![
                control(95, 95, 60, 21, "Yes", Command::Screenshots(true)),
                control(179, 95, 60, 21, "No", Command::Screenshots(false)),
                control(319, 28, 82, 23, "Browse...", Command::BrowseOutput),
                control(322, 149, 74, 21, "Cancel", Command::CancelDialog),
            ];
            if settings.limit().is_some() {
                buttons.push(control(240, 149, 74, 21, "OK", Command::ApplySettings));
            }
            return buttons;
        }
        let (label, command) = match self.state {
            State::Recording => ("Pause Record", Command::Pause),
            State::Paused => ("Resume Record", Command::Resume),
            _ => ("Start Record", Command::Start),
        };
        let mut buttons = alloc::vec![
            control(0, 1, 99, 29, label, command),
            control(398, 1, 20, 29, "Menu", Command::Menu),
        ];
        if matches!(self.state, State::Recording | State::Paused) {
            buttons.push(control(99, 1, 95, 29, "Stop Record", Command::Stop));
            if self.recording() {
                buttons.push(control(194, 1, 107, 29, "Add Comment", Command::AddComment));
            }
        } else if self.menu {
            buttons.push(view::Button {
                bounds: Self::menu_settings(body),
                label: "Settings...".into(),
                command: view::Command::Steps(Command::Settings),
            });
        }
        buttons
    }

    pub fn draw(&self, frame: &mut Surface, body: Rect, font: &FontLib, hot: Option<Rect>) {
        let at = |x, y, w, h| Rect::new(body.x + x, body.y + y, w, h);
        let text = |frame: &mut Surface, label: &str, bounds: Rect, color| {
            let offset = bounds.height.saturating_sub(15) / 2;
            let bounds = Rect::new(
                bounds.x,
                bounds.y + offset as i32,
                bounds.width,
                bounds.height - offset,
            );
            paint::label(font, frame, label, bounds, color, 12);
        };
        let button = |frame: &mut Surface, bounds, label: &str, enabled, default| {
            super::guest_window::draw_dialog_button(
                frame,
                bounds,
                font,
                label,
                enabled,
                default,
                false,
                hot == Some(bounds),
                12,
            );
        };
        if let Some(entry) = &self.comment {
            frame.fill_rect(body.x, body.y, body.width, body.height, 0xfff0f0f0);
            let width = body.width.saturating_sub(16);
            text(
                frame,
                "Highlight the problem area on the screen, and then type a comment:",
                at(8, 0, width, 22),
                0xff000000,
            );
            frame.fill_rect(
                body.x + 6,
                body.y + 23,
                body.width.saturating_sub(12),
                118,
                0xff7da2ce,
            );
            frame.fill_rect(
                body.x + 7,
                body.y + 24,
                body.width.saturating_sub(14),
                116,
                0xffffffff,
            );
            draw_comment_text(frame, font, entry, at(10, 27, width.saturating_sub(4), 109));
            button(
                frame,
                at(body.width.saturating_sub(161) as i32, 145, 73, 23),
                "OK",
                !entry.text.trim().is_empty(),
                !entry.focused,
            );
            button(
                frame,
                at(body.width.saturating_sub(81) as i32, 145, 73, 23),
                "Cancel",
                true,
                false,
            );
            return;
        }
        if let Some(settings) = &self.settings {
            frame.fill_rect(body.x, body.y, body.width, body.height, 0xfff0f0f0);
            text(frame, "Output Location:", at(24, 7, 285, 21), 0xff000000);
            button(frame, at(319, 28, 82, 23), "Browse...", true, false);
            frame.fill_rect(body.x + 24, body.y + 65, 374, 76, 0xffcccccc);
            frame.fill_rect(body.x + 25, body.y + 66, 372, 74, 0xfff0f0f0);
            frame.fill_rect(body.x + 31, body.y + 60, 91, 14, 0xfff0f0f0);
            text(frame, "Screen Capture", at(33, 56, 96, 21), 0xff000000);
            text(
                frame,
                "Enable screen capture:",
                at(54, 77, 186, 21),
                0xff000000,
            );
            text(
                frame,
                "Number of recent screen captures to store:",
                at(54, 114, 228, 21),
                0xff000000,
            );
            for (x, name, checked) in [
                (95, "Yes", settings.screenshots),
                (179, "No", !settings.screenshots),
            ] {
                circle(frame, body.x + x + 8, body.y + 106, 6, 0xff696969);
                circle(frame, body.x + x + 8, body.y + 106, 5, 0xffffffff);
                if checked {
                    circle(frame, body.x + x + 8, body.y + 106, 2, 0xff245281);
                }
                text(frame, name, at(x + 18, 95, 34, 21), 0xff000000);
            }
            for (field, value) in [
                (SettingsField::Output, &settings.output),
                (SettingsField::Limit, &settings.limit),
            ] {
                let field_bounds = Self::settings_field(body, field);
                let focused = settings.focus == field;
                let border = if focused { 0xff3399ff } else { 0xffa8a8a8 };
                frame.fill_rect(
                    field_bounds.x,
                    field_bounds.y,
                    field_bounds.width,
                    field_bounds.height,
                    border,
                );
                frame.fill_rect(
                    field_bounds.x + 1,
                    field_bounds.y + 1,
                    field_bounds.width - 2,
                    field_bounds.height - 2,
                    0xffffffff,
                );
                let selected = focused && settings.select_all && !value.is_empty();
                if selected {
                    let width = font
                        .measure(value, 12)
                        .map_or(0, |measure| measure.width)
                        .min(field_bounds.width - 6);
                    frame.fill_rect(
                        field_bounds.x + 3,
                        field_bounds.y + 3,
                        width,
                        field_bounds.height - 6,
                        0xff3399ff,
                    );
                }
                text(
                    frame,
                    value,
                    Rect::new(
                        field_bounds.x + 3,
                        field_bounds.y,
                        field_bounds.width - 6,
                        field_bounds.height,
                    ),
                    if selected { 0xffffffff } else { 0xff000000 },
                );
            }
            button(
                frame,
                at(240, 149, 74, 21),
                "OK",
                settings.limit().is_some(),
                true,
            );
            button(frame, at(322, 149, 74, 21), "Cancel", true, false);
            return;
        }

        frame.fill_rect(body.x, body.y, body.width, body.height, 0xffffffff);
        let active = matches!(self.state, State::Recording | State::Paused);
        let primary = match self.state {
            State::Recording => ("Pause Record", PAUSE_ICON),
            State::Paused => ("Resume Record", RESUME_ICON),
            _ => ("Start Record", RECORD_ICON),
        };
        for (bounds, label, icon, enabled) in [
            (at(0, 1, 99, 29), primary.0, primary.1, true),
            (at(99, 1, 95, 29), "Stop Record", STOP_ICON, active),
            (
                at(194, 1, 107, 29),
                "Add Comment",
                COMMENT_ICON,
                self.recording(),
            ),
        ] {
            if enabled && hot == Some(bounds) {
                frame.fill_rect(bounds.x, bounds.y, bounds.width, bounds.height, 0xffe5f1fb);
            }
            draw_toolbar_icon(frame, icon, bounds.x + 1, bounds.y + 6, enabled);
            paint::label(
                font,
                frame,
                label,
                Rect::new(
                    bounds.x + 18,
                    bounds.y + 8,
                    bounds.width - 18,
                    bounds.height - 8,
                ),
                if enabled { 0xff000000 } else { 0xff888888 },
                11,
            );
        }
        let clock = at(301, 5, 64, 22);
        frame.fill_rect(clock.x, clock.y, clock.width, clock.height, 0xffc2c2c2);
        frame.fill_rect(
            clock.x + 1,
            clock.y + 1,
            clock.width - 1,
            clock.height - 1,
            0xfff1f1f1,
        );
        let seconds = self.seconds;
        text(
            frame,
            &format!(
                "{:02}:{:02}:{:02}",
                seconds / 3600,
                seconds / 60 % 60,
                seconds % 60
            ),
            at(306, 5, 59, 22),
            0xff696969,
        );
        draw_toolbar_icon(frame, HELP_ICON, body.x + 376, body.y + 8, !active);
        button(frame, at(398, 1, 20, 29), "", !active, false);
        for row in 0..3 {
            frame.fill_rect(
                body.x + 405 + row,
                body.y + 14 + row,
                5 - row as u32 * 2,
                1,
                if active { 0xff888888 } else { 0xff303030 },
            );
        }
        if self.menu && !active {
            let menu = Self::menu_bounds(body);
            frame.fill_rect(menu.x, menu.y, menu.width, menu.height, 0xff777777);
            frame.fill_rect(
                menu.x + 1,
                menu.y + 1,
                menu.width - 2,
                menu.height - 2,
                0xfff0f0f0,
            );
            frame.fill_rect(menu.x + 28, menu.y + 1, 1, menu.height - 2, 0xffdddddd);
            frame.fill_rect(menu.x + 29, menu.y + 28, menu.width - 31, 1, 0xffdddddd);
            let settings = Self::menu_settings(body);
            if hot == Some(settings) {
                frame.fill_rect(
                    settings.x,
                    settings.y,
                    settings.width,
                    settings.height,
                    0xffe5f1fb,
                );
            }
            for (offset, label, enabled) in [
                (2, "Help", false),
                (31, "Settings...", true),
                (53, "Send to E-mail Recipient...", false),
                (75, "Run as administrator", false),
                (97, "About Problem Steps Recorder...", false),
            ] {
                text(
                    frame,
                    label,
                    Rect::new(menu.x + 34, menu.y + offset, menu.width - 37, 22),
                    if enabled { 0xff000000 } else { 0xff888888 },
                );
            }
            text(
                frame,
                "F1",
                Rect::new(menu.x + 213, menu.y + 2, 28, 22),
                0xff888888,
            );
        }
    }

    pub fn archive(&self) -> Option<Vec<u8>> {
        if self.steps.is_empty() || self.state != State::Stopped {
            return None;
        }
        let mut html = String::from("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Recorded Steps</title><h1>Recorded Steps</h1><ol>");
        for (index, step) in self.steps.iter().enumerate() {
            match &step.action {
                StepAction::Click {
                    point: (x, y),
                    right,
                } => {
                    let title = escape_html(&step.title);
                    let button = if *right { "Right click" } else { "Click" };
                    let _ = write!(
                        html,
                        "<li><p>{button} at ({x}, {y}) on {title}, {} ms after start.</p>",
                        step.elapsed
                    );
                }
                StepAction::Comment(text) => {
                    let comment = escape_html(text).replace('\n', "<br>");
                    let _ = write!(
                        html,
                        "<li><p>User Comment, {} ms after start.</p><p>{comment}</p>",
                        step.elapsed
                    );
                }
            }
            if !step.jpeg.is_empty() {
                let _ = write!(
                    html,
                    "<img alt=\"Desktop at step {}\" src=\"step-{index}.jpg\">",
                    index + 1
                );
            }
            html.push_str("</li>");
        }
        html.push_str("</ol></html>");

        let mut report = String::from(concat!(
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/related; type=\"text/html\"; boundary=\"nt61-steps\"\r\n\r\n"
        ));
        mime_part(
            &mut report,
            "text/html; charset=utf-8",
            "report.html",
            html.as_bytes(),
        );
        for (index, step) in self
            .steps
            .iter()
            .enumerate()
            .filter(|(_, step)| !step.jpeg.is_empty())
        {
            mime_part(
                &mut report,
                "image/jpeg",
                &format!("step-{index}.jpg"),
                &step.jpeg,
            );
        }
        report.push_str("--nt61-steps--\r\n");
        Some(super::wordpad::formats::package::write(&[(
            "Recorded Steps.mht",
            report.into_bytes(),
        )]))
    }
}

fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn draw_comment_text(frame: &mut Surface, font: &FontLib, entry: &TextBox, bounds: Rect) {
    const LINE: u32 = 15;
    let mut rows = Vec::new();
    let mut start = 0;
    for line in entry.text.split('\n') {
        let mut rest = line;
        loop {
            let count = font
                .fitting_prefix(rest, 12, bounds.width)
                .map_or(0, str::len)
                .max(rest.chars().next().map_or(0, char::len_utf8));
            rows.push((start, &rest[..count]));
            start += count;
            rest = &rest[count..];
            if rest.is_empty() {
                break;
            }
        }
        start += 1;
    }
    let cursor = entry
        .text
        .char_indices()
        .nth(entry.cursor)
        .map_or(entry.text.len(), |(index, _)| index);
    let current_row = rows
        .partition_point(|(start, _)| *start <= cursor)
        .saturating_sub(1);
    let visible = (bounds.height / LINE) as usize;
    let first = (current_row + 1).saturating_sub(visible);
    for (i, (start, text)) in rows.iter().enumerate().skip(first).take(visible) {
        let y = bounds.y + ((i - first) as u32 * LINE) as i32;
        paint::label(
            font,
            frame,
            text,
            Rect::new(bounds.x, y, bounds.width, LINE),
            0xff000000,
            12,
        );
        if i == current_row && entry.focused {
            let before_caret = &text[..cursor.saturating_sub(*start).min(text.len())];
            let x = font.measure(before_caret, 12).map_or(0, |m| m.width);
            frame.fill_rect(bounds.x + x as i32, y + 1, 1, 13, 0xff000000);
        }
    }
}

fn circle(frame: &mut Surface, x: i32, y: i32, radius: i32, color: u32) {
    for dy in -radius..=radius {
        for dx in -radius..=radius {
            if dx * dx + dy * dy <= radius * radius {
                frame.fill_rect(x + dx, y + dy, 1, 1, color);
            }
        }
    }
}

fn draw_toolbar_icon(frame: &mut Surface, icon: &[u8; 1024], x: i32, y: i32, enabled: bool) {
    for (index, pixel) in icon.chunks_exact(4).enumerate() {
        let mut rgba = [pixel[2], pixel[1], pixel[0], pixel[3]];
        if !enabled {
            let gray = ((u16::from(rgba[0]) + u16::from(rgba[1]) + u16::from(rgba[2])) / 3) as u8;
            rgba = [gray, gray, gray, rgba[3] / 2];
        }
        frame.blend_pixel(
            (x + (index % 16) as i32) as u32,
            (y + (index / 16) as i32) as u32,
            u32::from_le_bytes(rgba),
        );
    }
}

fn mime_part(report: &mut String, kind: &str, location: &str, data: &[u8]) {
    let _ = write!(report, "--nt61-steps\r\nContent-Type: {kind}\r\nContent-Location: {location}\r\nContent-Transfer-Encoding: base64\r\n\r\n");
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for line in data.chunks(57) {
        for chunk in line.chunks(3) {
            let a = chunk[0];
            let b = chunk.get(1).copied().unwrap_or(0);
            let c = chunk.get(2).copied().unwrap_or(0);
            report.push(ALPHABET[(a >> 2) as usize] as char);
            report.push(ALPHABET[(((a & 3) << 4) | (b >> 4)) as usize] as char);
            report.push(if chunk.len() > 1 {
                ALPHABET[(((b & 15) << 2) | (c >> 6)) as usize] as char
            } else {
                '='
            });
            report.push(if chunk.len() > 2 {
                ALPHABET[(c & 63) as usize] as char
            } else {
                '='
            });
        }
        report.push_str("\r\n");
    }
}

pub(super) fn screenshot(frame: &Surface, point: Option<(i32, i32)>) -> Vec<u8> {
    if frame.width() == 0 || frame.height() == 0 {
        return Vec::new();
    }
    let scale = frame
        .width()
        .div_ceil(768)
        .max(frame.height().div_ceil(576));
    let width = frame.width().div_ceil(scale);
    let height = frame.height().div_ceil(scale);
    let mut rgb = Vec::with_capacity((width * height * 3) as usize);
    let marker = point.map(|(x, y)| (x / scale as i32, y / scale as i32));
    for y in 0..height {
        for x in 0..width {
            let pixel = if marker.is_some_and(|(x_at, y_at)| {
                let dx = (x as i32 - x_at).abs();
                let dy = (y as i32 - y_at).abs();
                (dx == 6 && dy <= 6) || (dy == 6 && dx <= 6)
            }) {
                0xffe43424
            } else {
                frame.pixel(x * scale, y * scale).unwrap_or(0)
            };
            rgb.extend([(pixel >> 16) as u8, (pixel >> 8) as u8, pixel as u8]);
        }
    }
    let mut jpeg = Vec::new();
    if jpeg_encoder::Encoder::new(&mut jpeg, 70)
        .encode(
            &rgb,
            width as u16,
            height as u16,
            jpeg_encoder::ColorType::Rgb,
        )
        .is_err()
        || jpeg.len() > MAX_IMAGE
    {
        jpeg.clear();
    }
    jpeg
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::applications::wordpad::formats::package;

    #[test]
    fn recorder_settings_and_save_dialog_return_to_the_toolbar() {
        let mut shell = crate::shell::ShellModel::new(crate::theme::Theme::aero());
        shell.refresh_controls(1024, 768);
        let owner = shell.launch_application(super::super::AppId::StepsRecorder);
        let body = shell.application_body(owner).unwrap();
        shell.application_pointer(owner, body.x + 406, body.y + 15, true, true, false);
        let settings_row = Recorder::menu_settings(body);
        assert_eq!(
            shell.window_hit_test(settings_row.x + 35, settings_row.y + 5),
            Some(owner)
        );
        shell.application_pointer(
            owner,
            settings_row.x + 35,
            settings_row.y + 5,
            true,
            true,
            false,
        );
        let settings = shell.guest_modal_for(owner).expect("settings modal");
        assert_ne!(settings, owner);
        let settings_body = shell.application_body(settings).unwrap();
        shell.application_pointer(
            settings,
            settings_body.x + 187,
            settings_body.y + 106,
            true,
            true,
            false,
        );
        shell.application_key(settings, 13);
        assert_eq!(shell.selected_window, Some(owner));

        shell.application_key(owner, b'a');
        shell.record_desktop_click(&Surface::new(32, 24), (800, 500), false, 100);
        shell.application_key(owner, b'o');
        let save = shell.guest_modal_for(owner).expect("save modal");
        assert_eq!(shell.application_body(owner), Some(body));
        shell.application_key(save, 13);
        assert_eq!(shell.selected_window, Some(owner));

        let report = shell.files.read_bytes("C:\\Recorded Steps.zip").unwrap();
        let report = package::part(&report, "Recorded Steps.mht").unwrap();
        let report = core::str::from_utf8(&report).unwrap();
        assert!(report.contains("Content-Type: text/html; charset=utf-8"));
        assert!(!report.contains("Content-Type: image/jpeg"));
    }

    #[test]
    fn comment_dialog_saves_text_and_image_without_recording_its_controls() {
        use super::super::{AppId, AppState};
        let mut shell = crate::shell::ShellModel::new(crate::theme::Theme::aero());
        shell.refresh_controls(1024, 768);
        let owner = shell.launch_application(AppId::StepsRecorder);
        shell.application_key(owner, b'a');
        shell.application_key(owner, b'c');
        let comment = shell.recorder_comment_window().expect("comment dialog");
        let frame = Surface::new(32, 24);
        assert_eq!(shell.guest_modal_for(owner), Some(comment));
        assert_eq!(shell.record_desktop_click(&frame, (5, 6), false, 1), None);
        shell.set_recorder_comment_image(comment, Some(frame));
        for key in b"Wrong <value>\rCheck again" {
            shell.application_key(comment, *key);
        }
        shell.application_key(comment, 9);
        shell.application_key(comment, 13);
        assert_eq!(shell.selected_window, Some(owner));

        shell.application_key(owner, b'c');
        let cancelled = shell.recorder_comment_window().unwrap();
        shell.application_key(cancelled, b'x');
        shell.close_window(cancelled);
        shell.application_key(owner, b'o');
        let AppState::StepsRecorder(recorder) = &shell.application(owner).unwrap().state else {
            unreachable!()
        };
        assert_eq!(recorder.steps.len(), 1);
        assert!(recorder.steps[0].jpeg.starts_with(&[0xff, 0xd8]));
        let report = package::part(&recorder.archive().unwrap(), "Recorded Steps.mht").unwrap();
        assert!(core::str::from_utf8(&report)
            .unwrap()
            .contains("Content-Location: step-0.jpg"));
        assert_eq!(
            recorder.steps[0].action,
            StepAction::Comment("Wrong <value>\nCheck again".into())
        );
    }

    #[test]
    fn paused_steps_and_disabled_screenshots_are_excluded_from_the_report() {
        let mut recorder = Recorder::default();
        let frame = Surface::new(32, 24);
        recorder.preferences.screenshots = false;
        recorder.execute(Command::Start, 1);
        recorder.record(&frame, (3, 4), false, "Desktop".into(), 2);
        recorder.execute(Command::Pause, 3);
        recorder.record(&frame, (5, 6), false, "Desktop".into(), 4);
        recorder.execute(Command::Resume, 5);
        recorder.record(&frame, (7, 8), true, "Notepad".into(), 6);
        assert_eq!(recorder.steps.len(), 2);
        assert!(recorder.steps.iter().all(|step| step.jpeg.is_empty()));
        assert_eq!(recorder.execute(Command::Stop, 7), AppAction::SaveAs);
        let archive = recorder.archive().unwrap();
        let report = package::part(&archive, "Recorded Steps.mht").unwrap();
        let report = core::str::from_utf8(&report).unwrap();
        assert!(report.contains("Content-Type: text/html; charset=utf-8"));
        assert!(!report.contains("Content-Type: image/jpeg"));

        recorder.preferences.screenshots = true;
        recorder.execute(Command::Start, 9);
        recorder.record(&frame, (3, 4), false, "Desktop".into(), 10);
        assert_eq!(recorder.steps.len(), 1);
        assert!(recorder.steps[0].jpeg.starts_with(&[0xff, 0xd8]));
        recorder.execute(Command::Stop, 11);
        let report = package::part(&recorder.archive().unwrap(), "Recorded Steps.mht").unwrap();
        assert!(core::str::from_utf8(&report)
            .unwrap()
            .contains("Content-Type: image/jpeg"));
    }
}
