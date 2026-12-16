//! The System Configuration property sheet.
use super::{explorer::input, system_monitor::Service, AppAction, AppId};
use crate::{
    control_browser::paint::{button, label, wrapped_label},
    file::{valid_component, FileSystem, NodeKind},
    graphics::{font::FontLib, Rect, Surface},
    platform::services,
};
use alloc::{format, string::String, vec::Vec};
use nt61_abi::{desktop_bridge::STATUS_INVALID_PARAMETER, session_bridge::*};

pub const SIZE: (i32, i32) = (585, 365);
const FACE: u32 = 0xfff0f0f0;
const PAPER: u32 = 0xffffffff;
const TEXT: u32 = 0xff000000;
const DISABLED: u32 = 0xff6d6d6d;
const EDGE: u32 = 0xffa0a0a0;
const TABS: [(&str, u32); 5] = [
    ("General", 56),
    ("Boot", 44),
    ("Services", 63),
    ("Startup", 61),
    ("Tools", 44),
];

struct Tool {
    name: &'static str,
    description: &'static str,
    command: &'static str,
    app: Option<AppId>,
}

const TOOLS: &[Tool] = &[
    Tool {
        name: "About Windows",
        description: "Display Windows version information.",
        command: "winver.exe",
        app: None,
    },
    Tool {
        name: "Change UAC Settings",
        description: "Change User Account Control settings.",
        command: "UserAccountControlSettings.exe",
        app: Some(AppId::UacSettings),
    },
    Tool {
        name: "Action Center",
        description: "Open Action Center.",
        command: "wscui.cpl",
        app: Some(AppId::ActionCenter),
    },
    Tool {
        name: "Windows Troubleshooting",
        description: "Troubleshoot problems with your computer.",
        command: "control.exe /name Microsoft.Troubleshooting",
        app: None,
    },
    Tool {
        name: "Computer Management",
        description: "Manage local or remote computers.",
        command: "compmgmt.msc",
        app: Some(AppId::ComputerManagement),
    },
    Tool {
        name: "System Information",
        description: "View advanced information about hardware and software.",
        command: "msinfo32.exe",
        app: Some(AppId::SystemInformation),
    },
    Tool {
        name: "Event Viewer",
        description: "View monitoring and troubleshooting messages.",
        command: "eventvwr.exe",
        app: Some(AppId::EventViewer),
    },
    Tool {
        name: "Programs",
        description: "Uninstall or change programs and Windows features.",
        command: "appwiz.cpl",
        app: Some(AppId::ProgramsAndFeatures),
    },
    Tool {
        name: "System Properties",
        description: "View basic information about your computer.",
        command: "control.exe system",
        app: None,
    },
    Tool {
        name: "Internet Options",
        description: "Manage Internet settings.",
        command: "inetcpl.cpl",
        app: None,
    },
    Tool {
        name: "Internet Protocol Configuration",
        description: "View and configure network address settings.",
        command: "cmd.exe /k %windir%\\system32\\ipconfig.exe",
        app: None,
    },
    Tool {
        name: "Performance Monitor",
        description: "Monitor the performance of local or remote computers.",
        command: "perfmon.exe",
        app: Some(AppId::PerformanceMonitor),
    },
    Tool {
        name: "Resource Monitor",
        description: "Monitor the performance and resource usage of the local computer.",
        command: "resmon.exe",
        app: Some(AppId::ResourceMonitor),
    },
    Tool {
        name: "Task Manager",
        description: "View programs, processes, and services currently running.",
        command: "taskmgr.exe",
        app: Some(AppId::TaskManager),
    },
    Tool {
        name: "Command Prompt",
        description: "Open a command prompt window.",
        command: "cmd.exe",
        app: Some(AppId::CommandPrompt),
    },
    Tool {
        name: "Registry Editor",
        description: "Make changes to the Windows registry.",
        command: "regedt32.exe",
        app: Some(AppId::RegistryEditor),
    },
    Tool {
        name: "Remote Assistance",
        description: "Get help from a friend over the Internet.",
        command: "msra.exe",
        app: Some(AppId::RemoteAssistance),
    },
    Tool {
        name: "System Restore",
        description: "Restore your computer system to an earlier state.",
        command: "rstrui.exe",
        app: Some(AppId::SystemRestore),
    },
];

#[derive(Clone, Debug, PartialEq)]
struct BootEntry {
    description: String,
    root: String,
    default: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct BootMenu {
    timeout: Option<u64>,
    entries: Vec<BootEntry>,
}

#[derive(Clone, Debug, PartialEq)]
struct StartupItem {
    name: String,
    command: String,
    location: &'static str,
}

fn decode_startup_registry(mut bytes: &[u8]) -> Option<Vec<StartupItem>> {
    let mut items = Vec::new();
    while !bytes.is_empty() {
        let header = bytes.split_off(..STARTUP_RUN_HEADER)?;
        let source = u32::from_le_bytes(header[..4].try_into().ok()?);
        let name_len = u32::from_le_bytes(header[4..8].try_into().ok()?) as usize;
        let command_len = u32::from_le_bytes(header[8..12].try_into().ok()?) as usize;
        let name = core::str::from_utf8(bytes.split_off(..name_len)?).ok()?;
        let command = core::str::from_utf8(bytes.split_off(..command_len)?).ok()?;
        let location = match source {
            STARTUP_RUN_USER => r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            STARTUP_RUN_MACHINE => r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            STARTUP_RUN_MACHINE_32 => {
                r"HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"
            }
            _ => return None,
        };
        items.push(StartupItem {
            name: name.into(),
            command: command.into(),
            location,
        });
    }
    Some(items)
}

impl BootMenu {
    fn decode(mut bytes: &[u8]) -> Option<Self> {
        fn word(bytes: &mut &[u8]) -> Option<u32> {
            Some(u32::from_le_bytes(bytes.split_off(..4)?.try_into().ok()?))
        }
        fn text(bytes: &mut &[u8], size: usize) -> Option<String> {
            Some(core::str::from_utf8(bytes.split_off(..size)?).ok()?.into())
        }
        let seconds = u64::from_le_bytes(bytes.split_off(..8)?.try_into().ok()?);
        let count = word(&mut bytes)? as usize;
        if count > bytes.len() / 12 {
            return None;
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let default = word(&mut bytes)? == 1;
            let description_len = word(&mut bytes)? as usize;
            let root_len = word(&mut bytes)? as usize;
            let description = text(&mut bytes, description_len)?;
            let root = text(&mut bytes, root_len)?;
            entries.push(BootEntry {
                description,
                root,
                default,
            });
        }
        bytes.is_empty().then_some(Self {
            timeout: (seconds != u64::MAX).then_some(seconds),
            entries,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Dialog {
    page: usize,
    row: usize,
    first: usize,
    boot: Option<Result<BootMenu, u32>>,
    services: Option<Result<Vec<Service>, u32>>,
    startup: Vec<StartupItem>,
    startup_registry: Option<Result<Vec<StartupItem>, u32>>,
}

fn area(b: Rect, x: i32, y: i32, w: u32, h: u32) -> Rect {
    Rect::new(b.x + x, b.y + y, w, h)
}

fn tab(b: Rect, index: usize) -> Rect {
    let x = TABS[..index].iter().map(|(_, width)| *width).sum::<u32>();
    area(b, 8 + x as i32, 3, TABS[index].1, 20)
}

fn list(b: Rect, page: usize) -> Rect {
    match page {
        1 => area(b, 21, 34, 527, 98),
        2 => area(b, 15, 32, 533, 204),
        3 => area(b, 15, 32, 533, 222),
        _ => area(b, 18, 32, 530, 178),
    }
}

fn push(b: Rect, index: usize) -> Rect {
    area(b, 246 + 81 * index as i32, 298, 73, 20)
}

fn draw_text(frame: &mut Surface, font: &FontLib, text: &str, bounds: Rect, color: u32) {
    label(font, frame, text, bounds, color, 12);
}

fn panel(frame: &mut Surface, bounds: Rect, fill: u32) {
    frame.blend_rect(bounds, fill);
    frame.stroke_rounded_rect(bounds, 0, 1, EDGE);
}

fn group(frame: &mut Surface, font: &FontLib, b: Rect, title: &str) {
    frame.stroke_rounded_rect(b, 3, 1, 0xffd6dfe8);
    let width = font.measure(title, 12).map_or(90, |size| size.width + 9);
    let heading = area(b, 7, -8, width, 14);
    frame.blend_rect(heading, PAPER);
    draw_text(frame, font, title, area(heading, 4, 0, width - 4, 14), TEXT);
}

fn choice(
    frame: &mut Surface,
    font: &FontLib,
    b: Rect,
    title: &str,
    radio: bool,
    checked: bool,
    enabled: bool,
) {
    let symbol = area(b, 0, 1, 13, 13);
    if radio {
        frame.stroke_rounded_rect(symbol, 7, 1, EDGE);
        if checked {
            frame.blend_rounded_rect(area(symbol, 4, 4, 5, 5), 3, 0xff2878b8);
        }
    } else {
        frame.stroke_rounded_rect(symbol, 0, 1, EDGE);
        if checked {
            draw_text(
                frame,
                font,
                "✓",
                area(symbol, 1, -1, 12, 14),
                if enabled { TEXT } else { DISABLED },
            );
        }
    }
    draw_text(
        frame,
        font,
        title,
        area(b, 16, 0, b.width.saturating_sub(16), 15),
        if enabled { TEXT } else { DISABLED },
    );
}

impl Dialog {
    pub(crate) fn scan_startup_folders(&mut self, files: &mut FileSystem, user: &str) {
        const COMMON: &str = r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup";
        let per_user = format!(
            r"C:\Users\{user}\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
        );
        self.startup.clear();
        for (path, location) in [(COMMON, "Common Startup"), (&per_user, "Startup")] {
            if location == "Startup" && !valid_component(user) {
                continue;
            }
            let Some(directory) = files.resolve(path) else {
                continue;
            };
            if files.refresh_directory(directory).is_err() {
                continue;
            }
            let entries: Vec<_> = files
                .iter_children(directory)
                .filter(|entry| {
                    entry.kind == NodeKind::File && !entry.name.eq_ignore_ascii_case("desktop.ini")
                })
                .map(|entry| entry.name.clone())
                .collect();
            for name in entries {
                let path = format!("{path}\\{name}");
                let (stem, extension) = name.rsplit_once('.').unwrap_or((&name, ""));
                let (name, command) = if extension.eq_ignore_ascii_case("lnk") {
                    let Some(target) = files
                        .read_bytes(&path)
                        .ok()
                        .and_then(|bytes| crate::desktop_files::decode_shortcut(&bytes))
                    else {
                        continue;
                    };
                    (String::from(stem), target)
                } else {
                    (name, path)
                };
                self.startup.push(StartupItem {
                    name,
                    command,
                    location,
                });
            }
        }
        self.startup
            .sort_by_cached_key(|item| item.name.to_ascii_lowercase());
    }

    fn select_page(&mut self, page: usize) {
        self.page = page;
        self.row = 0;
        self.first = 0;
        match page {
            1 if self.boot.is_none() => {
                self.boot =
                    Some(services::transfer(BOOT_MENU, "", &[]).and_then(|bytes| {
                        BootMenu::decode(&bytes).ok_or(STATUS_INVALID_PARAMETER)
                    }));
            }
            2 if self.services.is_none() => {
                self.services = Some(services::service_console_list().map(|mut services| {
                    services.sort_by_cached_key(|service| service.description.to_ascii_lowercase());
                    services
                }));
            }
            3 => {
                self.startup_registry = Some(
                    services::transfer(STARTUP_REGISTRY, "", &[])
                        .and_then(|bytes| {
                            decode_startup_registry(&bytes).ok_or(STATUS_INVALID_PARAMETER)
                        })
                        .map(|mut items| {
                            items.sort_by_cached_key(|item| item.name.to_ascii_lowercase());
                            items
                        }),
                );
            }
            _ => {}
        }
    }

    fn registry_items(&self) -> &[StartupItem] {
        match &self.startup_registry {
            Some(Ok(items)) => items,
            _ => &[],
        }
    }

    fn rows(&self) -> usize {
        match self.page {
            1 => self
                .boot
                .as_ref()
                .and_then(|boot| boot.as_ref().ok())
                .map_or(0, |boot| boot.entries.len()),
            2 => self
                .services
                .as_ref()
                .and_then(|services| services.as_ref().ok())
                .map_or(0, Vec::len),
            3 => self.startup.len() + self.registry_items().len(),
            4 => TOOLS.len(),
            _ => 0,
        }
    }

    fn visible_rows(&self) -> usize {
        match self.page {
            1 => 6,
            2 => 11,
            3 => 13,
            4 => 10,
            _ => 0,
        }
    }

    fn select_row(&mut self, row: usize) {
        self.row = row.min(self.rows().saturating_sub(1));
        if self.row < self.first {
            self.first = self.row;
        } else if self.row >= self.first + self.visible_rows().max(1) {
            self.first = self.row + 1 - self.visible_rows().max(1);
        }
    }

    fn launch(&self) -> AppAction {
        TOOLS[self.row]
            .app
            .map_or(AppAction::None, AppAction::Launch)
    }

    pub fn key(&mut self, key: u8) -> AppAction {
        match key {
            27 => return AppAction::Close,
            input::LEFT => self.select_page((self.page + 4) % TABS.len()),
            input::RIGHT => self.select_page((self.page + 1) % TABS.len()),
            input::UP => self.select_row(self.row.saturating_sub(1)),
            input::DOWN => self.select_row(self.row.saturating_add(1)),
            input::HOME => self.select_row(0),
            input::END => self.select_row(self.rows().saturating_sub(1)),
            b'\r' | b'\n' if self.page == 4 => return self.launch(),
            b'\r' | b'\n' => return AppAction::Close,
            _ => {}
        }
        AppAction::None
    }

    pub fn wheel(&mut self, body: Rect, x: i32, y: i32, delta: i32) -> bool {
        if self.page == 0 || !list(body, self.page).contains(x, y) {
            return false;
        }
        let old = self.first;
        self.first = self
            .first
            .saturating_add_signed(-(delta as isize))
            .min(self.rows().saturating_sub(self.visible_rows()));
        old != self.first
    }

    pub fn click(&mut self, body: Rect, x: i32, y: i32) -> AppAction {
        if let Some(index) = (0..TABS.len()).find(|&index| tab(body, index).contains(x, y)) {
            self.select_page(index);
        } else if self.page == 4 && area(body, 475, 256, 73, 20).contains(x, y) {
            return self.launch();
        } else if push(body, 0).contains(x, y) || push(body, 1).contains(x, y) {
            return AppAction::Close;
        } else if self.page != 0 {
            let bounds = list(body, self.page);
            let header = if self.page == 1 { 2 } else { 21 };
            if bounds.contains(x, y) && y >= bounds.y + header {
                let row = self.first + ((y - bounds.y - header) / 15) as usize;
                if row < self.rows() {
                    self.select_row(row);
                }
            }
        }
        AppAction::None
    }

    pub fn draw(&self, frame: &mut Surface, body: Rect, font: &FontLib) {
        frame.blend_rect(body, FACE);
        let page = area(body, 6, 22, 555, 267);
        panel(frame, page, PAPER);
        for (index, (name, _)) in TABS.iter().enumerate() {
            let b = tab(body, index);
            let selected = index == self.page;
            panel(frame, b, if selected { PAPER } else { FACE });
            if selected {
                frame.fill_rect(b.x + 1, b.y + b.height as i32 - 1, b.width - 2, 2, PAPER);
            }
            draw_text(frame, font, name, area(b, 7, 2, b.width - 10, 15), TEXT);
        }
        match self.page {
            0 => self.draw_general(frame, body, font),
            1 => self.draw_boot(frame, body, font),
            _ => self.draw_report(frame, body, font),
        }
        for (index, title) in ["OK", "Cancel", "Apply", "Help"].iter().enumerate() {
            super::guest_window::draw_dialog_button(
                frame,
                push(body, index),
                font,
                title,
                index < 2,
                index == 0,
                false,
                false,
                12,
            );
        }
    }

    fn draw_general(&self, frame: &mut Surface, b: Rect, font: &FontLib) {
        group(frame, font, area(b, 19, 39, 528, 233), "Startup selection");
        for (index, title) in ["Normal startup", "Diagnostic startup", "Selective startup"]
            .iter()
            .enumerate()
        {
            choice(
                frame,
                font,
                area(b, 30, 55 + index as i32 * 42, 400, 16),
                title,
                true,
                index == 0,
                true,
            );
        }
        for (index, title) in [
            "Load all device drivers and services",
            "Load basic devices and services only",
        ]
        .iter()
        .enumerate()
        {
            draw_text(
                frame,
                font,
                title,
                area(b, 50, 72 + index as i32 * 42, 400, 15),
                TEXT,
            );
        }
        for (index, title) in [
            "Load system services",
            "Load startup items",
            "Use original boot configuration",
        ]
        .iter()
        .enumerate()
        {
            choice(
                frame,
                font,
                area(b, 60, 162 + index as i32 * 22, 400, 16),
                title,
                false,
                true,
                false,
            );
        }
    }

    fn draw_boot(&self, frame: &mut Surface, b: Rect, font: &FontLib) {
        let bounds = list(b, 1);
        panel(frame, bounds, PAPER);
        if let Some(Ok(boot)) = &self.boot {
            for (index, entry) in boot
                .entries
                .iter()
                .enumerate()
                .skip(self.first)
                .take(self.visible_rows())
            {
                let row = area(
                    bounds,
                    2,
                    2 + (index - self.first) as i32 * 15,
                    bounds.width - 4,
                    15,
                );
                let root = if entry.root.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", entry.root)
                };
                let status = if entry.default { " : Default OS" } else { "" };
                self.draw_row(
                    frame,
                    font,
                    row,
                    index == self.row,
                    &[(&format!("{}{root}{status}", entry.description), row.width)],
                );
            }
            if let Some(seconds) = boot.timeout {
                draw_text(
                    frame,
                    font,
                    &format!("{seconds}"),
                    area(b, 398, 182, 65, 17),
                    DISABLED,
                );
            }
        } else if self.boot.as_ref().is_some_and(Result::is_err) {
            draw_text(
                frame,
                font,
                "The boot configuration data store could not be opened.",
                area(bounds, 4, 4, bounds.width - 8, 16),
                TEXT,
            );
        }
        for (x, width, title) in [
            (21, 125, "Advanced options..."),
            (157, 105, "Set as default"),
            (271, 105, "Delete"),
        ] {
            button(frame, area(b, x, 137, width, 20), title, false, font);
        }
        group(frame, font, area(b, 21, 171, 354, 109), "Boot options");
        for (x, y, title, radio) in [
            (36, 184, "Safe boot", false),
            (52, 202, "Minimal", true),
            (52, 220, "Alternate shell", true),
            (52, 238, "Active Directory repair", true),
            (52, 256, "Network", true),
            (228, 184, "No GUI boot", false),
            (228, 202, "Boot log", false),
            (228, 220, "Base video", false),
            (228, 238, "OS boot information", false),
        ] {
            choice(
                frame,
                font,
                area(b, x, y, 154, 15),
                title,
                radio,
                false,
                false,
            );
        }
        draw_text(frame, font, "Timeout:", area(b, 395, 163, 80, 15), TEXT);
        frame.stroke_rounded_rect(area(b, 395, 180, 69, 19), 0, 1, 0xffd6dfe8);
        draw_text(frame, font, "seconds", area(b, 470, 182, 65, 15), TEXT);
        frame.stroke_rounded_rect(area(b, 395, 237, 13, 13), 0, 1, EDGE);
        wrapped_label(
            font,
            frame,
            "Make all boot settings permanent",
            area(b, 411, 236, 138, 32),
            DISABLED,
            12,
            14,
        );
    }

    fn draw_report(&self, frame: &mut Surface, b: Rect, font: &FontLib) {
        let bounds = list(b, self.page);
        panel(frame, bounds, PAPER);
        let columns: &[(&str, u32)] = match self.page {
            2 => &[
                ("Service", 193),
                ("Manufacturer", 132),
                ("Status", 83),
                ("Date Disabled", 115),
            ],
            3 => &[
                ("Startup Item", 103),
                ("Manufacturer", 126),
                ("Command", 116),
                ("Location", 80),
                ("Date Disabled", 99),
            ],
            _ => &[("Tool Name", 161), ("Description", 350)],
        };
        let mut x = 2;
        for (name, width) in columns {
            draw_text(
                frame,
                font,
                name,
                area(bounds, x + 4, 3, width - 6, 15),
                TEXT,
            );
            x += *width as i32;
            frame.fill_rect(bounds.x + x, bounds.y + 1, 1, 19, 0xffe5e5e5);
        }
        frame.fill_rect(bounds.x + 1, bounds.y + 20, bounds.width - 2, 1, 0xffd9d9d9);
        for index in self.first..(self.first + self.visible_rows()).min(self.rows()) {
            let row = area(
                bounds,
                1,
                21 + (index - self.first) as i32 * 15,
                bounds.width - 2,
                15,
            );
            if self.page == 4 {
                let tool = &TOOLS[index];
                self.draw_row(
                    frame,
                    font,
                    row,
                    index == self.row,
                    &[(tool.name, 161), (tool.description, 350)],
                );
            } else if self.page == 3 {
                let item = if index < self.startup.len() {
                    &self.startup[index]
                } else {
                    &self.registry_items()[index - self.startup.len()]
                };
                self.draw_row(
                    frame,
                    font,
                    row,
                    index == self.row,
                    &[
                        (&format!("☑ {}", item.name), 103),
                        ("Unknown", 126),
                        (&item.command, 116),
                        (item.location, 80),
                    ],
                );
            } else if let Some(Ok(services)) = &self.services {
                let service = &services[index];
                let name = if service.description.is_empty() {
                    &service.name
                } else {
                    &service.description
                };
                let status = if service.state == 4 {
                    "Running"
                } else {
                    "Stopped"
                };
                let marker = if service.start_type == 4 {
                    "☐"
                } else {
                    "☑"
                };
                self.draw_row(
                    frame,
                    font,
                    row,
                    index == self.row,
                    &[(&format!("{marker} {name}"), 193), ("", 132), (status, 83)],
                );
            }
        }
        if self.page == 4 {
            let tool = &TOOLS[self.row];
            draw_text(
                frame,
                font,
                "Selected command:",
                area(b, 18, 213, 530, 15),
                TEXT,
            );
            panel(frame, area(b, 18, 230, 530, 21), PAPER);
            draw_text(
                frame,
                font,
                &format!("C:\\Windows\\System32\\{}", tool.command),
                area(b, 21, 232, 524, 16),
                TEXT,
            );
            button(
                frame,
                area(b, 475, 256, 73, 20),
                "Launch",
                tool.app.is_some(),
                font,
            );
        } else {
            let (x, y) = if self.page == 2 {
                (331, 240)
            } else {
                (285, 261)
            };
            button(frame, area(b, x, y, 102, 19), "Enable all", false, font);
            button(
                frame,
                area(b, x + 111, y, 102, 19),
                "Disable all",
                false,
                font,
            );
            if self.page == 2 {
                if self.services.as_ref().is_some_and(Result::is_err) {
                    draw_text(
                        frame,
                        font,
                        "The service list is unavailable.",
                        area(bounds, 4, 22, bounds.width - 8, 15),
                        TEXT,
                    );
                }
                draw_text(
                    frame,
                    font,
                    "Note: Some secure Microsoft services cannot be disabled.",
                    area(b, 18, 242, 305, 16),
                    TEXT,
                );
                choice(
                    frame,
                    font,
                    area(b, 17, 266, 320, 16),
                    "Hide all Microsoft services",
                    false,
                    false,
                    false,
                );
            }
        }
    }

    fn draw_row(
        &self,
        frame: &mut Surface,
        font: &FontLib,
        row: Rect,
        selected: bool,
        fields: &[(&str, u32)],
    ) {
        if selected {
            frame.blend_rect(row, 0xff3399ff);
        }
        let mut x = 4;
        for (field, width) in fields {
            let bounds = area(row, x, 0, width.saturating_sub(6), 15);
            let mut displayed = String::new();
            let text = if font
                .measure(field, 12)
                .is_some_and(|size| size.width > bounds.width)
            {
                let ellipsis = font.measure("…", 12).map_or(0, |size| size.width);
                if let Some(prefix) =
                    font.fitting_prefix(field, 12, bounds.width.saturating_sub(ellipsis))
                {
                    displayed.push_str(prefix);
                    displayed.push('…');
                }
                displayed.as_str()
            } else {
                field
            };
            draw_text(
                frame,
                font,
                text,
                bounds,
                if selected { PAPER } else { TEXT },
            );
            x += *width as i32;
        }
    }
}
