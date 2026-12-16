//! Optional Windows components and their installation state.
use super::{
    explorer::{input, theme},
    AppAction,
};
use crate::{
    control_browser::paint::{button, label, wrapped_label},
    graphics::{font::FontLib, Rect, Surface},
    platform::services,
};
use alloc::vec::Vec;
use nt61_abi::{
    desktop_bridge::STATUS_ACCESS_DENIED,
    session_bridge::{
        FEATURE_IIS_WEB_SERVER, FEATURE_TELNET_CLIENT, FEATURE_TELNET_SERVER, FEATURE_TFTP_CLIENT,
        FEATURE_XPS_SERVICES, OPTIONAL_WINDOWS_FEATURES,
    },
};

pub const SIZE: (i32, i32) = (429, 425);
const VISIBLE: usize = 13;
const ROW: i32 = 20;

const FEATURES: &[(&str, &[&str])] = &[
    ("Indexing Service", &[]),
    ("Internet Explorer 8", &[]),
    ("Internet Information Services Hostable Web Core", &[]),
    (
        "Internet Information Services",
        &[
            "FTP Server",
            "Web Management Tools",
            "World Wide Web Services",
        ],
    ),
    (
        "Microsoft .NET Framework 3.5.1",
        &[
            "Windows Communication Foundation HTTP Activation",
            "Windows Communication Foundation Non-HTTP Activation",
        ],
    ),
    (
        "Microsoft Message Queue (MSMQ) Server",
        &["Microsoft Message Queue (MSMQ) Server Core"],
    ),
    (
        "Services for NFS",
        &["Administrative Tools", "Client for NFS"],
    ),
    ("RIP Listener", &[]),
    ("Tablet PC Components", &[]),
    ("Telnet Server", &[]),
    ("Telnet Client", &[]),
    ("TFTP Client", &[]),
    (
        "Windows Process Activation Service",
        &["Process Model", ".NET Environment", "Configuration APIs"],
    ),
    ("Windows Search", &[]),
    ("Windows TIFF IFilter", &[]),
    ("Windows Gadget Platform", &[]),
    ("XPS Viewer", &[]),
    ("XPS Services", &[]),
    (
        "Print and Document Services",
        &[
            "Internet Printing Client",
            "LPD Print Service",
            "LPR Port Monitor",
            "Windows Fax and Scan",
        ],
    ),
    ("Subsystem for UNIX-based Applications", &[]),
    ("Simple TCPIP services (i.e. echo, daytime etc)", &[]),
    (
        "Simple Network Management Protocol (SNMP)",
        &["WMI SNMP Provider"],
    ),
    (
        "Media Features",
        &[
            "Windows DVD Maker",
            "Windows Media Center",
            "Windows Media Player",
        ],
    ),
    (
        "Games",
        &[
            "Chess Titans",
            "FreeCell",
            "Hearts",
            "Mahjong Titans",
            "Minesweeper",
            "Purble Place",
            "Solitaire",
            "Spider Solitaire",
            "Internet Games",
        ],
    ),
    ("Remote Differential Compression", &[]),
];

#[derive(Clone, Copy)]
struct Row {
    root: usize,
    text: &'static str,
    child: bool,
    branch: bool,
}

impl Row {
    fn feature(self) -> u8 {
        match self.text {
            "Internet Information Services" | "World Wide Web Services" => FEATURE_IIS_WEB_SERVER,
            "Telnet Client" => FEATURE_TELNET_CLIENT,
            "Telnet Server" => FEATURE_TELNET_SERVER,
            "TFTP Client" => FEATURE_TFTP_CLIENT,
            "XPS Services" => FEATURE_XPS_SERVICES,
            _ => 0,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Dialog {
    installed: Option<u8>,
    desired: u8,
    expanded: [bool; FEATURES.len()],
    selected: usize,
    scroll: usize,
    focus: usize,
    info: &'static str,
}

impl Dialog {
    pub fn refresh(&mut self) {
        self.installed = match services::transfer(OPTIONAL_WINDOWS_FEATURES, "get", &[]).as_deref()
        {
            Ok([enabled]) => Some(*enabled),
            _ => None,
        };
        self.desired = self.installed.unwrap_or(0);
    }

    fn rows(&self) -> Vec<Row> {
        let mut rows = Vec::new();
        for (root, (text, children)) in FEATURES.iter().enumerate() {
            rows.push(Row {
                root,
                text,
                child: false,
                branch: !children.is_empty(),
            });
            if self.expanded[root] {
                rows.extend(children.iter().map(|text| Row {
                    root,
                    text,
                    child: true,
                    branch: false,
                }));
            }
        }
        rows
    }

    fn apply(&mut self) -> AppAction {
        let changed = self
            .installed
            .map_or(0, |installed| installed ^ self.desired);
        if changed == 0 {
            return AppAction::Close;
        }
        let input = [changed, self.desired & changed];
        match services::transfer(OPTIONAL_WINDOWS_FEATURES, "set", &input) {
            Ok(_) => AppAction::Close,
            Err(status) => {
                self.info = if status == STATUS_ACCESS_DENIED {
                    "You need administrator permission to change Windows features."
                } else {
                    "Windows could not save the feature change."
                };
                AppAction::None
            }
        }
    }

    fn toggle(&mut self, row: Row) {
        if row.feature() != 0 && self.installed.is_some() {
            self.desired ^= row.feature();
            self.info = "";
        } else {
            self.info = "This feature is unavailable on this installation.";
        }
    }

    pub fn key(&mut self, key: u8) -> AppAction {
        let rows = self.rows();
        let chosen = rows[self.selected];
        match key {
            27 => return AppAction::Close,
            9 => self.focus = (self.focus + 1) % 3,
            input::SHIFT_TAB => self.focus = (self.focus + 2) % 3,
            13 | b' ' if self.focus == 2 => return AppAction::Close,
            13 => return self.apply(),
            b' ' if self.focus == 1 => return self.apply(),
            b' ' => self.toggle(chosen),
            input::UP => self.selected = self.selected.saturating_sub(1),
            input::DOWN => self.selected = (self.selected + 1).min(rows.len() - 1),
            input::HOME => self.selected = 0,
            input::END => self.selected = rows.len() - 1,
            input::PAGE_UP => self.selected = self.selected.saturating_sub(VISIBLE),
            input::PAGE_DOWN => self.selected = (self.selected + VISIBLE).min(rows.len() - 1),
            input::LEFT | input::RIGHT if chosen.branch => {
                self.expanded[chosen.root] = key == input::RIGHT;
                self.scroll = self.scroll.min(self.rows().len().saturating_sub(VISIBLE));
            }
            _ => return AppAction::None,
        }
        if self.selected < self.scroll {
            self.scroll = self.selected;
        } else if self.selected >= self.scroll + VISIBLE {
            self.scroll = self.selected + 1 - VISIBLE;
        }
        AppAction::None
    }

    pub fn wheel(&mut self, delta: i32) -> bool {
        let old = self.scroll;
        let amount = (delta / 120).unsigned_abs().max(1) as usize;
        self.scroll = if delta > 0 {
            self.scroll.saturating_sub(amount)
        } else if delta < 0 {
            (self.scroll + amount).min(self.rows().len().saturating_sub(VISIBLE))
        } else {
            self.scroll
        };
        self.scroll != old
    }

    pub fn click(&mut self, b: Rect, x: i32, y: i32) -> AppAction {
        let (ok, cancel) = buttons(b);
        if ok.contains(x, y) {
            return self.apply();
        }
        if cancel.contains(x, y) {
            return AppAction::Close;
        }
        if at(b, 14, 9, 386, 24).contains(x, y) && x > b.x + 373 {
            self.info = "Select a check box to turn the corresponding Windows feature on.";
        }
        let tree = tree(b);
        if tree.contains(x, y) {
            let scrollbar = tree.x + tree.width as i32 - 16;
            if x >= scrollbar {
                let delta = if y < tree.y + tree.height as i32 / 2 {
                    120
                } else {
                    -120
                };
                self.wheel(delta);
                return AppAction::None;
            }
            let index = self.scroll + ((y - tree.y - 1).max(0) / ROW) as usize;
            if let Some(row) = self.rows().get(index).copied() {
                self.selected = index;
                self.focus = 0;
                self.info = "";
                if x < tree.x + 21 && row.branch {
                    self.expanded[row.root] = !self.expanded[row.root];
                    self.scroll = self.scroll.min(self.rows().len().saturating_sub(VISIBLE));
                } else if x >= tree.x + 23 + i32::from(row.child) * 19
                    && x < tree.x + 37 + i32::from(row.child) * 19
                {
                    self.toggle(row);
                }
            }
        }
        AppAction::None
    }

    pub fn draw(&self, f: &mut Surface, b: Rect, font: &FontLib) {
        f.fill_rect(b.x, b.y, b.width, b.height, 0xfff0f0f0);
        label(
            font,
            f,
            "Turn Windows features on or off",
            at(b, 13, 10, 354, 24),
            0xff003399,
            16,
        );
        theme::icon(f, "Help", at(b, 387, 11, 16, 16));
        let description = if self.info.is_empty() {
            "To turn a feature on, select its check box. To turn a feature off, clear its check box. A filled box means that only part of the feature is turned on."
        } else {
            self.info
        };
        wrapped_label(
            font,
            f,
            description,
            at(b, 13, 41, 391, 37),
            0xff000000,
            12,
            16,
        );
        let tree = tree(b);
        f.fill_rect(tree.x, tree.y, tree.width, tree.height, 0xffffffff);
        f.stroke_rounded_rect(tree, 0, 1, 0xffa0a0a0);
        let rows = self.rows();
        let old_clip = f.drawing_bounds();
        if let Some(clip) = old_clip.intersection(&Rect::new(
            tree.x + 1,
            tree.y + 1,
            tree.width - 17,
            tree.height - 2,
        )) {
            f.set_draw_clip(Some(clip));
            for (index, row) in rows.iter().enumerate().skip(self.scroll).take(VISIBLE) {
                let y = tree.y + 1 + (index - self.scroll) as i32 * ROW;
                let indent = if row.child { 19 } else { 0 };
                if row.branch {
                    let r = Rect::new(tree.x + 7, y + 7, 9, 9);
                    f.stroke_rounded_rect(r, 1, 1, 0xff91a3ba);
                    f.fill_rect(r.x + 2, r.y + 4, 5, 1, 0xff18477a);
                    if !self.expanded[row.root] {
                        f.fill_rect(r.x + 4, r.y + 2, 1, 5, 0xff18477a);
                    }
                }
                let x = tree.x + indent + 23;
                let enabled = row.feature() != 0 && self.installed.is_some();
                let check = Rect::new(x, y + 4, 13, 13);
                f.stroke_rounded_rect(check, 0, 1, if enabled { 0xff6286a4 } else { 0xffb2b2b2 });
                if enabled && self.desired & row.feature() != 0 {
                    label(
                        font,
                        f,
                        "✓",
                        Rect::new(x + 1, y + 2, 15, 15),
                        0xff174994,
                        12,
                    );
                }
                theme::icon(f, "Folder", Rect::new(x + 14, y + 2, 16, 16));
                let text = Rect::new(x + 33, y + 1, tree.width - 76 - indent as u32, 19);
                if self.focus == 0 && index == self.selected {
                    let width = font.measure(row.text, 12).map_or(text.width, |m| m.width);
                    f.fill_rect(
                        text.x - 1,
                        text.y,
                        (width + 3).min(text.width),
                        18,
                        0xff3399ff,
                    );
                    label(font, f, row.text, text, 0xffffffff, 12);
                } else {
                    label(
                        font,
                        f,
                        row.text,
                        text,
                        if enabled { 0xff111111 } else { 0xff6d6d6d },
                        12,
                    );
                }
            }
            f.set_draw_clip(Some(old_clip));
        }
        let x = tree.x + tree.width as i32 - 16;
        f.fill_rect(x, tree.y + 1, 15, tree.height - 2, 0xfff0f0f0);
        label(
            font,
            f,
            "▴",
            Rect::new(x + 3, tree.y + 1, 13, 17),
            0xff404040,
            12,
        );
        label(
            font,
            f,
            "▾",
            Rect::new(x + 3, tree.y + tree.height as i32 - 17, 13, 17),
            0xff404040,
            12,
        );
        let track = tree.height - 36;
        let thumb = track * VISIBLE as u32 / rows.len() as u32;
        let y = tree.y
            + 18
            + ((track - thumb) as usize * self.scroll / rows.len().saturating_sub(VISIBLE).max(1))
                as i32;
        f.fill_rect(x + 1, y, 13, thumb, 0xffd4d4d4);
        f.stroke_rounded_rect(Rect::new(x + 1, y, 13, thumb), 2, 1, 0xffa8a8a8);
        let (ok, cancel) = buttons(b);
        button(f, ok, "OK", true, font);
        button(f, cancel, "Cancel", true, font);
        f.stroke_rounded_rect(if self.focus == 2 { cancel } else { ok }, 3, 1, 0xff0089d3);
    }
}

fn at(b: Rect, x: i32, y: i32, w: u32, h: u32) -> Rect {
    Rect::new(b.x + x, b.y + y, w, h)
}

fn tree(b: Rect) -> Rect {
    at(b, 11, 85, 393, 260)
}

fn buttons(b: Rect) -> (Rect, Rect) {
    (at(b, 247, 353, 73, 23), at(b, 330, 353, 73, 23))
}
