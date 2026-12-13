//! DirectX Diagnostic Tool using the desktop's live display and PnP snapshots.
use super::{
    device_manager::{self, Device},
    explorer::input,
    view::{Button, Command as ViewCommand},
    AppAction, Environment,
};
use crate::{
    control_browser::paint::label,
    graphics::{font::FontLib, Rect, Surface},
    platform::services,
};
use alloc::{format, string::String, vec::Vec};

mod report;

pub const FONT: &[u8] = crate::graphics::font::UI_FONT;
pub const PROMPT_SIZE: (i32, i32) = (496, 204);
pub const MAIN_SIZE: (i32, i32) = (740, 500);
const PAGES: [&str; 4] = ["System", "Display", "Sound", "Input"];
const INPUT_COLUMNS: [(&str, u32); 6] = [
    ("Device Name", 110),
    ("Status", 100),
    ("Controller ID", 88),
    ("Vendor ID", 77),
    ("Product ID", 77),
    ("Force Feedback Driver", 145),
];
const INK: u32 = 0xff000000;
const FACE: u32 = 0xffefefef;
const BORDER: u32 = 0xff9d9fa4;
const UNKNOWN: &str = "Not Available";
const NO_SOUND: &str = "No sound card was found. If one is expected, you should install a sound driver provided by the hardware manufacturer.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Signatures(bool),
    Page(usize),
    Next,
    ToggleWhql,
    ToggleInput(usize),
    Help,
    Save,
    Exit,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Diagnostic {
    page: usize,
    signatures: Option<bool>,
    prompt_no_focused: bool,
    expanded: [bool; 2],
    devices: Vec<Device>,
    device_error: Option<u32>,
    timestamp: String,
    report: Vec<u8>,
}

fn at(body: Rect, x: i32, y: i32, width: u32, height: u32) -> Rect {
    Rect::new(body.x + x, body.y + y, width, height)
}

fn line(frame: &mut Surface, font: &FontLib, text: &str, bounds: Rect) {
    label(font, frame, text, bounds, INK, 12);
}

fn box_frame(frame: &mut Surface, bounds: Rect) {
    frame.stroke_rounded_rect(bounds, 0, 1, BORDER);
    frame.fill_rect(
        bounds.x + 1,
        bounds.y + bounds.height as i32 - 2,
        bounds.width - 2,
        1,
        0xffffffff,
    );
    frame.fill_rect(
        bounds.x + bounds.width as i32 - 2,
        bounds.y + 1,
        1,
        bounds.height - 2,
        0xffffffff,
    );
}

fn group(frame: &mut Surface, font: &FontLib, bounds: Rect, name: &str) {
    frame.stroke_rounded_rect(bounds, 2, 1, 0xffd3dbe4);
    let width = font.measure(name, 12).map_or(0, |layout| layout.width) + 5;
    frame.blend_rect(at(bounds, 6, -6, width, 15), FACE);
    line(frame, font, name, at(bounds, 8, -7, width, 16));
}

fn read_devices() -> Result<Vec<Device>, u32> {
    let bytes = services::transfer(nt61_abi::session_bridge::DEVICES, "", &[])?;
    device_manager::decode(&bytes)
}

impl Diagnostic {
    pub fn refresh(&mut self) {
        match read_devices() {
            Ok(devices) => {
                self.device_error = None;
                self.devices = devices;
            }
            Err(status) => self.device_error = Some(status),
        }
        if let Ok(bytes) = services::transfer(nt61_abi::session_bridge::EVENT_LOG, "clock", &[]) {
            if let Ok(bytes) = bytes.as_slice().try_into() {
                self.timestamp = super::event_viewer::date_time(u64::from_le_bytes(bytes));
            }
        }
    }

    pub fn key(&mut self, key: u8) -> AppAction {
        if self.signatures.is_none() {
            return match key {
                9 | input::SHIFT_TAB | input::LEFT | input::RIGHT => {
                    self.prompt_no_focused = !self.prompt_no_focused;
                    AppAction::None
                }
                13 | b' ' => self.execute(Command::Signatures(!self.prompt_no_focused)),
                b'y' | b'Y' => self.execute(Command::Signatures(true)),
                b'n' | b'N' => self.execute(Command::Signatures(false)),
                27 => AppAction::Close,
                _ => AppAction::None,
            };
        }
        match key {
            input::HELP | b'h' | b'H' => self.execute(Command::Help),
            b'c' | b'C' if self.page == 0 => self.execute(Command::ToggleWhql),
            input::LEFT => self.execute(Command::Page(self.page.saturating_sub(1))),
            input::RIGHT | 13 | b'n' | b'N' => self.execute(Command::Next),
            b's' | b'S' => self.execute(Command::Save),
            27 | b'x' | b'X' => self.execute(Command::Exit),
            input::REFRESH => {
                self.refresh();
                AppAction::None
            }
            _ => AppAction::None,
        }
    }

    pub fn execute(&mut self, command: Command) -> AppAction {
        match command {
            Command::Signatures(check) => {
                self.signatures = Some(check);
                self.refresh();
                return AppAction::DirectXShowMain;
            }
            Command::Page(page) => self.page = page.min(PAGES.len() - 1),
            Command::Next => self.page = (self.page + 1).min(PAGES.len() - 1),
            Command::ToggleWhql => self.signatures = self.signatures.map(|check| !check),
            Command::ToggleInput(index) => self.expanded[index] = !self.expanded[index],
            Command::Help => return AppAction::Launch(super::AppId::Help),
            Command::Save => return AppAction::SaveAs,
            Command::Exit => return AppAction::Close,
        }
        AppAction::None
    }

    fn active_devices(&self) -> impl Iterator<Item = &Device> {
        self.devices.iter().filter(|d| !matches!(d.state, 7 | 10))
    }

    fn status(&self) -> String {
        self.device_error.map_or_else(
            || String::from(UNKNOWN),
            |status| format!("Not Available (0x{status:08X})"),
        )
    }

    fn system_rows(&self, env: &Environment) -> Vec<(&'static str, String)> {
        let architecture = if cfg!(target_pointer_width = "64") {
            64
        } else {
            32
        };
        let processors = env.processes.as_ref().map_or_else(
            || UNKNOWN.into(),
            |sample| format!("{} logical processors", sample.cpu_count),
        );
        let memory = env.monitor.as_ref().map_or_else(
            || UNKNOWN.into(),
            |sample| {
                format!(
                    "{}MB RAM",
                    sample.installed.unwrap_or(sample.total) / (1024 * 1024)
                )
            },
        );
        let timestamp = self
            .timestamp_parts()
            .map_or_else(String::new, |(year, month, day, time)| {
                format!("{month}/{day}/{year}, {time}")
            });
        alloc::vec![
            ("Current Date/Time", timestamp),
            ("Computer Name", "NT61".into()),
            (
                "Operating System",
                format!("NT61 {architecture}-bit (6.1, Build 7601)")
            ),
            ("Language", "English (United States)".into()),
            ("System Manufacturer", UNKNOWN.into()),
            ("System Model", UNKNOWN.into()),
            ("BIOS", UNKNOWN.into()),
            ("Processor", processors),
            ("Memory", memory),
            ("Page File", UNKNOWN.into()),
            ("DirectX Version", UNKNOWN.into()),
        ]
    }

    fn display_rows(&self, env: &Environment) -> Vec<(&'static str, String)> {
        let device = self.active_devices().find(|d| d.class() == 1);
        alloc::vec![
            ("Name", device.map_or_else(|| self.status(), Device::name)),
            ("Manufacturer", UNKNOWN.into()),
            ("Chip Type", UNKNOWN.into()),
            ("DAC Type", UNKNOWN.into()),
            ("Approx. Total Memory", UNKNOWN.into()),
            (
                "Current Display Mode",
                format!("{} x {} (32 bit)", env.width, env.height)
            ),
            (
                "Monitor",
                self.active_devices()
                    .find(|d| d.class() == 13)
                    .map_or_else(|| UNKNOWN.into(), Device::name)
            ),
        ]
    }

    fn audio_rows(&self, env: &Environment) -> Vec<(&'static str, String)> {
        let device = self.active_devices().find(|d| d.class() == 3);
        let name = device.map_or_else(
            || {
                if env.audio {
                    "System Audio Device".into()
                } else {
                    String::new()
                }
            },
            Device::name,
        );
        alloc::vec![
            ("Name", name),
            (
                "Hardware ID",
                device.map_or_else(String::new, |d| d.hardware.clone())
            ),
            ("Manufacturer ID", String::new()),
            ("Product ID", String::new()),
            ("Type", String::new()),
            (
                "Default Device",
                if env.audio {
                    "Yes".into()
                } else {
                    String::new()
                }
            ),
        ]
    }

    fn audio_note(&self, env: &Environment) -> &str {
        if !env.audio && !self.active_devices().any(|d| d.class() == 3) {
            NO_SOUND
        } else {
            ""
        }
    }

    pub fn prepare_report(&mut self, env: &Environment) {
        let report = report::format(self, env);
        self.report = core::iter::once(0xfeff)
            .chain(report.encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect();
    }

    fn timestamp_parts(&self) -> Option<(&str, &str, &str, &str)> {
        let (date, time) = self.timestamp.split_once(' ')?;
        let (year, month_day) = date.split_once('/')?;
        let (month, day) = month_day.split_once('/')?;
        Some((year, month, day, time))
    }

    pub fn report(&self) -> &[u8] {
        &self.report
    }

    pub fn buttons(&self, body: Rect) -> Vec<Button> {
        let mut buttons = Vec::new();
        let mut add = |bounds, text: &str, command| {
            buttons.push(Button {
                bounds,
                label: text.into(),
                command: ViewCommand::DirectX(command),
            });
        };
        if self.signatures.is_none() {
            add(at(body, 289, 124, 86, 28), "Yes", Command::Signatures(true));
            add(at(body, 385, 124, 86, 28), "No", Command::Signatures(false));
            return buttons;
        }
        let mut x = 12;
        for (index, &name) in PAGES.iter().enumerate() {
            let width = if self.page == index { 65 } else { 60 };
            add(
                at(body, x, if self.page == index { 11 } else { 13 }, width, 20),
                name,
                Command::Page(index),
            );
            x += width as i32;
        }
        if self.page == 0 {
            add(
                at(body, 36, 369, 245, 18),
                "Check for WHQL digital signatures",
                Command::ToggleWhql,
            );
        }
        if self.page == 3 {
            let mut y = 198;
            for (index, name) in ["USB Devices", "PS/2 Devices"].into_iter().enumerate() {
                add(at(body, 44, y, 115, 15), name, Command::ToggleInput(index));
                y += 15;
                if self.expanded[index] {
                    y += self.input_devices(index).count().max(1) as i32 * 15;
                }
            }
        }
        add(at(body, 13, 432, 126, 19), "Help", Command::Help);
        if self.page < PAGES.len() - 1 {
            add(at(body, 322, 432, 126, 19), "Next Page", Command::Next);
        }
        add(
            at(body, 455, 432, 126, 19),
            "Save All Information...",
            Command::Save,
        );
        add(at(body, 589, 432, 126, 19), "Exit", Command::Exit);
        buttons
    }

    fn input_devices(&self, group: usize) -> impl Iterator<Item = &Device> {
        self.active_devices().filter(move |d| {
            if group == 0 {
                d.bus == 3
            } else {
                matches!(d.class(), 10 | 11) && d.bus != 3
            }
        })
    }

    pub fn draw(
        &self,
        frame: &mut Surface,
        body: Rect,
        env: &Environment,
        font: &FontLib,
        hot: Option<Rect>,
    ) {
        frame.blend_rect(body, FACE);
        if self.signatures.is_none() {
            frame.blend_rect(at(body, 0, 0, body.width, 111), 0xffffffff);
            for (index, text) in [
                "Do you want to check if your drivers are digitally signed?",
                "To check your drivers, Windows might connect to the Internet, but doesn't send",
                "personal information about your computer.",
            ]
            .into_iter()
            .enumerate()
            {
                line(
                    frame,
                    font,
                    text,
                    at(body, 12, 29 + index as i32 * 17, body.width - 20, 16),
                );
            }
            for button in self.buttons(body) {
                let focused = matches!(button.command, ViewCommand::DirectX(Command::Signatures(yes))
                    if yes != self.prompt_no_focused);
                draw_button(
                    frame,
                    font,
                    button.bounds,
                    &button.label,
                    hot == Some(button.bounds),
                    true,
                    focused,
                );
            }
            return;
        }
        box_frame(frame, at(body, 12, 31, 702, 389));
        match self.page {
            0 => self.draw_system(frame, body, env, font),
            1 => self.draw_display(frame, body, env, font),
            2 => self.draw_sound(frame, body, env, font),
            _ => self.draw_input(frame, body, font),
        }
        for button in self.buttons(body) {
            match button.command {
                ViewCommand::DirectX(Command::Page(page)) => {
                    let selected = page == self.page;
                    frame.blend_rect(
                        button.bounds,
                        if selected { 0xffffffff } else { 0xffe0e2e5 },
                    );
                    box_frame(frame, button.bounds);
                    if selected {
                        frame
                            .blend_rect(at(button.bounds, 1, 18, button.bounds.width - 2, 4), FACE);
                    }
                    line(
                        frame,
                        font,
                        &button.label,
                        at(button.bounds, 7, 2, button.bounds.width - 14, 16),
                    );
                }
                ViewCommand::DirectX(Command::ToggleWhql) => {
                    let r = button.bounds;
                    frame.blend_rect(at(r, 1, 4, 13, 13), 0xfff8f8f8);
                    box_frame(frame, at(r, 1, 4, 13, 13));
                    if self.signatures == Some(true) {
                        for (x, y) in [(3, 9), (4, 10), (5, 11), (6, 10), (7, 9), (8, 8), (9, 7)] {
                            frame.fill_rect(r.x + x, r.y + y, 2, 2, INK);
                        }
                    }
                    line(frame, font, &button.label, at(r, 18, 1, r.width - 18, 17));
                }
                ViewCommand::DirectX(Command::ToggleInput(_)) => {}
                _ => draw_button(
                    frame,
                    font,
                    button.bounds,
                    &button.label,
                    hot == Some(button.bounds),
                    true,
                    button.command == ViewCommand::DirectX(Command::Next),
                ),
            }
        }
        if self.page == PAGES.len() - 1 {
            draw_button(
                frame,
                font,
                at(body, 322, 432, 126, 19),
                "Next Page",
                false,
                false,
                false,
            );
        }
    }

    fn draw_system(&self, frame: &mut Surface, body: Rect, env: &Environment, font: &FontLib) {
        line(
            frame,
            font,
            "This tool reports detailed information about the DirectX components and drivers installed on your system.",
            at(body, 26, 42, 675, 17),
        );
        line(
            frame,
            font,
            "If you know what area is causing the problem, click the appropriate tab above.",
            at(body, 26, 78, 672, 17),
        );
        line(
            frame,
            font,
            "Otherwise, you can use the Next Page button below to visit each page in sequence.",
            at(body, 26, 95, 672, 17),
        );
        group(
            frame,
            font,
            at(body, 27, 143, 675, 253),
            "System Information",
        );
        draw_rows(frame, font, body, 278, 157, 409, &self.system_rows(env));
    }

    fn draw_display(&self, frame: &mut Surface, body: Rect, env: &Environment, font: &FontLib) {
        group(frame, font, at(body, 27, 48, 387, 164), "Device");
        draw_rows(frame, font, body, 169, 58, 230, &self.display_rows(env));
        group(frame, font, at(body, 425, 48, 277, 164), "Drivers");
        let driver = [
            ("Main Driver", UNKNOWN.into()),
            ("Version", UNKNOWN.into()),
            ("Date", UNKNOWN.into()),
            ("WHQL Logo'd", UNKNOWN.into()),
            ("DDI Version", UNKNOWN.into()),
            ("Driver Model", UNKNOWN.into()),
        ];
        draw_rows(frame, font, body, 528, 58, 166, &driver);
        group(frame, font, at(body, 27, 224, 675, 102), "DirectX Features");
        for (index, feature) in [
            "DirectDraw Acceleration",
            "Direct3D Acceleration",
            "AGP Texture Acceleration",
        ]
        .into_iter()
        .enumerate()
        {
            draw_rows(
                frame,
                font,
                body,
                219,
                239 + index as i32 * 26,
                180,
                &[(feature, "Not Available".into())],
            );
        }
        notes(frame, font, body, "");
    }

    fn draw_sound(&self, frame: &mut Surface, body: Rect, env: &Environment, font: &FontLib) {
        group(frame, font, at(body, 27, 48, 387, 278), "Device");
        draw_rows(frame, font, body, 169, 58, 230, &self.audio_rows(env));
        group(frame, font, at(body, 425, 48, 277, 278), "Drivers");
        let driver = [
            "Name",
            "Version",
            "Date",
            "WHQL Logo'd",
            "Other Files",
            "Provider",
        ]
        .map(|name| (name, String::new()));
        draw_rows(frame, font, body, 528, 58, 166, &driver);
        notes(frame, font, body, self.audio_note(env));
    }

    fn draw_input(&self, frame: &mut Surface, body: Rect, font: &FontLib) {
        group(
            frame,
            font,
            at(body, 27, 50, 675, 125),
            "DirectInput Devices",
        );
        let devices = at(body, 36, 60, 658, 107);
        frame.blend_rect(devices, 0xffffffff);
        box_frame(frame, devices);
        let mut x = body.x + 37;
        for (name, width) in INPUT_COLUMNS {
            let column = Rect::new(x, body.y + 61, width, 23);
            frame.blend_rect(column, 0xfff6f6f6);
            frame.stroke_rounded_rect(column, 0, 1, 0xffe3e3e3);
            line(frame, font, name, at(column, 5, 4, width - 5, 17));
            x += width as i32;
        }
        for (row, device) in self
            .active_devices()
            .filter(|d| matches!(d.class(), 4 | 10 | 11))
            .take(5)
            .enumerate()
        {
            let name = match device.class() {
                10 => "Keyboard",
                11 => "Mouse",
                _ => &device.hardware,
            };
            let y = 84 + row as i32 * 16;
            let status = if device.bound {
                "Attached"
            } else {
                "Not Available"
            };
            let mut x = 42;
            for ((_, width), value) in INPUT_COLUMNS
                .into_iter()
                .zip([name, status, "n/a", "n/a", "n/a", "n/a"])
            {
                line(frame, font, value, at(body, x, y, width - 5, 16));
                x += width as i32;
            }
        }
        group(
            frame,
            font,
            at(body, 27, 189, 675, 134),
            "Input Related Devices",
        );
        let tree = at(body, 36, 198, 658, 117);
        frame.blend_rect(tree, 0xffffffff);
        box_frame(frame, tree);
        let mut y = 198;
        for (index, name) in ["USB Devices", "PS/2 Devices"].into_iter().enumerate() {
            let box_at = at(body, 46, y + 5, 9, 9);
            frame.stroke_rounded_rect(box_at, 0, 1, 0xff9da8b3);
            frame.fill_rect(box_at.x + 2, box_at.y + 4, 5, 1, 0xff4969a3);
            if !self.expanded[index] {
                frame.fill_rect(box_at.x + 4, box_at.y + 2, 1, 5, 0xff4969a3);
            }
            line(frame, font, name, at(body, 61, y + 1, 210, 15));
            y += 15;
            if self.expanded[index] {
                let mut devices = self.input_devices(index).peekable();
                if devices.peek().is_none() {
                    line(frame, font, UNKNOWN, at(body, 74, y + 1, 210, 15));
                    y += 15;
                }
                for device in devices {
                    if y + 15 > 315 {
                        break;
                    }
                    line(frame, font, &device.name(), at(body, 74, y + 1, 520, 15));
                    y += 15;
                }
            }
        }
        notes(frame, font, body, "");
    }
}

fn draw_rows(
    frame: &mut Surface,
    font: &FontLib,
    body: Rect,
    x: i32,
    y: i32,
    width: u32,
    rows: &[(&str, String)],
) {
    for (row, (name, value)) in rows.iter().enumerate() {
        let label_text = format!("{name}:");
        let label_width = font
            .measure(&label_text, 12)
            .map_or(0, |layout| layout.width);
        let y = y + row as i32 * 18;
        line(
            frame,
            font,
            &label_text,
            at(body, x - label_width as i32, y, label_width + 1, 17),
        );
        line(frame, font, value, at(body, x + 9, y, width, 17));
    }
}

fn notes(frame: &mut Surface, font: &FontLib, body: Rect, text: &str) {
    group(frame, font, at(body, 27, 339, 675, 69), "Notes");
    let bounds = at(body, 36, 347, 658, 52);
    frame.blend_rect(bounds, 0xffffffff);
    box_frame(frame, bounds);
    if !text.is_empty() {
        line(frame, font, "•", at(bounds, 4, 2, 11, 17));
        if let Some(prefix) = font.fitting_prefix(text, 12, 625) {
            let end = if prefix.len() < text.len() {
                prefix.rfind(' ').unwrap_or(prefix.len())
            } else {
                prefix.len()
            };
            line(frame, font, &text[..end], at(bounds, 26, 2, 625, 17));
            line(
                frame,
                font,
                text[end..].trim_start(),
                at(bounds, 26, 19, 625, 17),
            );
        }
    }
}

fn draw_button(
    frame: &mut Surface,
    font: &FontLib,
    bounds: Rect,
    text: &str,
    hot: bool,
    enabled: bool,
    default: bool,
) {
    let (edge, upper, lower) = if hot || default {
        (0xff3c7fb1, 0xffeaf6fd, 0xffbce4f9)
    } else if enabled {
        (0xff707070, 0xfff1f1f1, 0xffdddddd)
    } else {
        (0xffacacac, 0xfff4f4f4, 0xffefefef)
    };
    frame.blend_rounded_rect(bounds, 3, upper);
    let middle = bounds.height / 2;
    frame.blend_rect(
        at(bounds, 2, middle as i32, bounds.width - 4, middle - 1),
        lower,
    );
    frame.stroke_rounded_rect(bounds, 3, 1, edge);
    font.draw_centered_line(
        frame,
        text,
        bounds,
        12,
        if enabled { INK } else { 0xff838383 },
    );
}
