//! Local Event Viewer. The rows and descriptions come from the kernel event logs.
mod filter;

use super::{
    explorer::input,
    view::{Button, Command as ViewCommand},
    AppAction, AppId,
};
use crate::{
    control_browser::paint::{button, label, wrapped_label},
    graphics::{font::FontLib, Rect, Surface},
    shell::CalendarDate,
};
use alloc::{format, string::String, vec::Vec};
use nt61_abi::{
    desktop_bridge::{STATUS_ACCESS_DENIED, STATUS_INVALID_PARAMETER},
    session_bridge::{EVENT_LOG, EVENT_LOG_CHANNELS, EVENT_LOG_CLASSIC_RECORD, EVENT_LOG_LIMIT},
};

pub const TITLE: &str = "Event Viewer";
pub const FONT: &[u8] = crate::graphics::font::UI_FONT;

const ROOT: &str = "Event Viewer (Local)";
pub(super) const CHANNELS: [&str; 5] = [
    "Application",
    "Security",
    "Setup",
    "System",
    "Forwarded Events",
];
const LEVELS: [&str; 6] = ["", "Critical", "Error", "Warning", "Information", "Verbose"];
const ROW: u32 = 21;
const TEXT: u32 = 0xff151515;
const BORDER: u32 = 0xff838383;
const SELECTED: u32 = 0xffcce7ff;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Event {
    time: u64,
    record_id: u64,
    event_id: u32,
    level: usize,
    task: u32,
    source: String,
    user: String,
    computer: String,
    data: String,
}

fn decode(mut bytes: &[u8]) -> Option<Vec<Event>> {
    bytes = bytes.strip_prefix(b"EVL1")?;
    let (count, rest) = bytes.split_at_checked(4)?;
    let count = u32::from_le_bytes(count.try_into().ok()?) as usize;
    if count > EVENT_LOG_LIMIT {
        return None;
    }
    bytes = rest;
    let mut events = Vec::with_capacity(count);
    for _ in 0..count {
        let (header, rest) = bytes.split_at_checked(44)?;
        bytes = rest;
        let word = |offset| u32::from_le_bytes(header[offset..offset + 4].try_into().unwrap());
        let mut field = |offset, limit| {
            let length = word(offset) as usize;
            if length > limit {
                return None;
            }
            let (text, rest) = bytes.split_at_checked(length)?;
            bytes = rest;
            Some(String::from(core::str::from_utf8(text).ok()?))
        };
        let level = word(20) as usize;
        if level >= LEVELS.len() {
            return None;
        }
        events.push(Event {
            time: u64::from_le_bytes(header[..8].try_into().unwrap()),
            record_id: u64::from_le_bytes(header[8..16].try_into().unwrap()),
            event_id: word(16),
            level,
            task: word(24),
            source: field(28, 192)?,
            user: field(32, 384)?,
            computer: field(36, 192)?,
            data: field(40, 768)?,
        });
    }
    bytes.is_empty().then_some(events)
}

pub(super) fn date_time(filetime: u64) -> String {
    let seconds = filetime / 10_000_000;
    let mut days = seconds / 86400;
    // 1601 starts the next complete Gregorian 400-year cycle.
    let cycles = days / 146097;
    if cycles > 20 {
        return String::new();
    }
    let mut date = CalendarDate {
        year: 1601 + cycles as u16 * 400,
        month: 1,
        day: 1,
    };
    days %= 146097;
    while days >= u64::from(date.days_in_month()) {
        days -= u64::from(date.days_in_month());
        date = date.shifted_month(1);
        if date.year == 9999 && date.month == 12 && days >= 31 {
            return String::new();
        }
    }
    format!(
        "{}/{}/{} {}:{:02}:{:02}",
        date.year,
        date.month,
        days + 1,
        seconds / 3600 % 24,
        seconds / 60 % 60,
        seconds % 60
    )
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Page {
    #[default]
    Root,
    WindowsLogs,
    Channel(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Overview,
    WindowsLogs,
    Expand,
    Channel(usize),
    Event(usize),
    Details(bool),
    ToggleDetails,
    Refresh,
    Back,
    Forward,
    ToggleTree,
    ToggleActions,
    Find,
    FindNext,
    DismissFind,
    Filter,
    FilterControl(filter::Control),
    ClearFilter,
    Menu(usize),
    Close,
    Help,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Viewer {
    page: Page,
    expanded: bool,
    counts: [Option<u32>; 5],
    events: Vec<Event>,
    selection: usize,
    offset: usize,
    details: bool,
    hide_details: bool,
    hide_tree: bool,
    hide_actions: bool,
    menu: Option<usize>,
    back: Vec<Page>,
    forward: Vec<Page>,
    error: Option<u32>,
    find: Option<Find>,
    find_text: String,
    page_rows: usize,
    filters: [filter::Filter; 5],
    filter_dialog: Option<filter::Dialog>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Find {
    searched: bool,
    missing: bool,
}

impl Viewer {
    pub(super) fn embedded(&mut self, hide_actions: bool) {
        self.hide_tree = true;
        self.hide_actions = hide_actions;
    }

    pub fn refresh(&mut self) {
        self.error = None;
        match self.page {
            Page::Channel(channel) => {
                let result = crate::platform::services::transfer(
                    EVENT_LOG,
                    EVENT_LOG_CHANNELS[channel],
                    &[],
                )
                .and_then(|bytes| decode(&bytes).ok_or(STATUS_INVALID_PARAMETER))
                .and_then(|mut events| {
                    let filter = &self.filters[channel];
                    let now = if filter.period == 0 {
                        0
                    } else {
                        let bytes = crate::platform::services::transfer(EVENT_LOG, "clock", &[])?;
                        u64::from_le_bytes(bytes.try_into().map_err(|_| STATUS_INVALID_PARAMETER)?)
                    };
                    if filter.active() {
                        filter.apply(&mut events, now);
                    }
                    Ok(events)
                });
                match result {
                    Ok(events) => {
                        let selected = self.events.get(self.selection).map(|event| event.record_id);
                        self.selection = selected
                            .and_then(|record| {
                                events.iter().position(|event| event.record_id == record)
                            })
                            .unwrap_or(0);
                        self.events = events;
                        self.offset = self.offset.min(self.selection);
                    }
                    Err(error) => {
                        self.error = Some(error);
                        self.events.clear();
                    }
                }
            }
            _ => {
                self.counts = [None; 5];
                match crate::platform::services::transfer(EVENT_LOG, "counts", &[]) {
                    Ok(bytes) if bytes.len() == 20 => {
                        for (slot, bytes) in self.counts.iter_mut().zip(bytes.chunks_exact(4)) {
                            let count = u32::from_le_bytes(bytes.try_into().unwrap());
                            *slot = (count != u32::MAX).then_some(count);
                        }
                    }
                    Ok(_) => self.error = Some(STATUS_INVALID_PARAMETER),
                    Err(error) => self.error = Some(error),
                }
            }
        }
    }

    fn set_page(&mut self, page: Page) {
        self.page = page;
        self.expanded |= matches!(page, Page::Channel(_));
        self.events.clear();
        self.selection = 0;
        self.offset = 0;
        self.details = false;
        self.hide_details = false;
        self.refresh();
    }

    fn navigate(&mut self, page: Page) {
        if self.page != page {
            self.back.push(self.page);
            self.forward.clear();
            self.set_page(page);
        }
    }

    pub fn execute(&mut self, command: Command) -> AppAction {
        let menu = self.menu.take();
        match command {
            Command::Overview => self.navigate(Page::Root),
            Command::WindowsLogs => self.navigate(Page::WindowsLogs),
            Command::Expand => self.expanded = !self.expanded,
            Command::Channel(index) if index < CHANNELS.len() => {
                self.navigate(Page::Channel(index))
            }
            Command::Channel(_) => {}
            Command::Event(index) => {
                self.selection = index;
                self.hide_details = false;
            }
            Command::Details(details) => self.details = details,
            Command::ToggleDetails => self.hide_details = !self.hide_details,
            Command::ToggleTree => self.hide_tree = !self.hide_tree,
            Command::ToggleActions => self.hide_actions = !self.hide_actions,
            Command::Find => {
                if matches!(self.page, Page::Channel(_)) {
                    self.find = Some(Find::default());
                }
            }
            Command::FindNext => self.find_next(),
            Command::DismissFind => self.find = None,
            Command::Filter => {
                if let Page::Channel(channel) = self.page {
                    self.filter_dialog = Some(filter::Dialog::new(self.filters[channel].clone()));
                }
            }
            Command::FilterControl(filter::Control::Cancel) => self.filter_dialog = None,
            Command::FilterControl(control) => {
                if let (Page::Channel(channel), Some(dialog)) = (self.page, &mut self.filter_dialog)
                {
                    if let Some(filter) = dialog.press(control) {
                        self.filters[channel] = filter;
                        self.filter_dialog = None;
                        self.refresh();
                    }
                }
            }
            Command::ClearFilter => {
                if let Page::Channel(channel) = self.page {
                    self.filters[channel] = filter::Filter::default();
                    self.refresh();
                }
            }
            Command::Refresh => self.refresh(),
            Command::Back => {
                if let Some(page) = self.back.pop() {
                    self.forward.push(self.page);
                    self.set_page(page);
                }
            }
            Command::Forward => {
                if let Some(page) = self.forward.pop() {
                    self.back.push(self.page);
                    self.set_page(page);
                }
            }
            Command::Menu(index) => self.menu = (menu != Some(index)).then_some(index),
            Command::Close => return AppAction::Close,
            Command::Help => return AppAction::Launch(AppId::Help),
        }
        AppAction::None
    }

    fn find_next(&mut self) {
        let needle = self.find_text.trim().to_lowercase();
        if needle.is_empty() || !matches!(self.page, Page::Channel(_)) {
            return;
        }
        let start = self.selection + usize::from(self.find.as_ref().is_none_or(|f| f.searched));
        let found = (start..self.events.len())
            .chain(0..start.min(self.events.len()))
            .find(|&index| {
                let event = &self.events[index];
                [
                    event.source.as_str(),
                    event.user.as_str(),
                    event.computer.as_str(),
                    event.data.as_str(),
                    LEVELS[event.level],
                    &format!("{}", event.event_id),
                ]
                .iter()
                .any(|field| field.to_lowercase().contains(&needle))
            });
        if let Some(find) = &mut self.find {
            find.searched = true;
            find.missing = found.is_none();
        }
        if let Some(index) = found {
            self.selection = index;
            if index < self.offset || index >= self.offset + self.page_rows.max(1) {
                self.offset = index.min(self.events.len().saturating_sub(self.page_rows.max(1)));
            }
            self.hide_details = false;
        }
    }

    pub fn key(&mut self, key: u8) -> AppAction {
        if let Some(dialog) = &mut self.filter_dialog {
            return match dialog.key(key) {
                Some(control) => self.execute(Command::FilterControl(control)),
                None => AppAction::None,
            };
        }
        if let Some(find) = &mut self.find {
            match key {
                8 => {
                    self.find_text.pop();
                    *find = Find::default();
                }
                0x20..=0x7e if self.find_text.len() < 255 => {
                    self.find_text.push(key as char);
                    *find = Find::default();
                }
                10 | 13 => self.find_next(),
                27 => self.find = None,
                _ => {}
            }
            return AppAction::None;
        }
        match key {
            27 => self.menu = None,
            6 => return self.execute(Command::Find),
            input::FIND_NEXT => self.find_next(),
            input::REFRESH => self.refresh(),
            input::BACK => return self.execute(Command::Back),
            input::FORWARD => return self.execute(Command::Forward),
            input::HELP => return self.execute(Command::Help),
            _ => {}
        }
        AppAction::None
    }

    pub fn wheel(&mut self, body: Rect, x: i32, y: i32, delta: i32) -> bool {
        if self.find.is_some() || self.filter_dialog.is_some() {
            return true;
        }
        let list = self.list_rect(self.panes(body).1);
        if !matches!(self.page, Page::Channel(_)) || !list.contains(x, y) {
            return false;
        }
        let page = (list.height.saturating_sub(24) / ROW) as usize;
        self.offset = self
            .offset
            .saturating_add_signed(-(delta as isize) * 3)
            .min(self.events.len().saturating_sub(page.max(1)));
        true
    }

    fn panes(&self, body: Rect) -> (Rect, Rect, Rect) {
        let area = at(
            body,
            2,
            52,
            body.width.saturating_sub(4),
            body.height.saturating_sub(73),
        );
        let tree = if self.hide_tree {
            0
        } else {
            197.min(area.width / 3)
        };
        let actions = if self.hide_actions {
            0
        } else {
            145.min(area.width / 4)
        };
        (
            at(area, 0, 0, tree, area.height),
            at(
                area,
                tree as i32 + 3,
                0,
                area.width.saturating_sub(tree + actions + 6),
                area.height,
            ),
            at(
                area,
                area.width.saturating_sub(actions) as i32,
                0,
                actions,
                area.height,
            ),
        )
    }

    fn list_rect(&self, center: Rect) -> Rect {
        let height = if self.hide_details || self.events.is_empty() {
            center.height.saturating_sub(25)
        } else {
            center.height.saturating_sub(25) * 3 / 5
        };
        at(center, 3, 24, center.width.saturating_sub(6), height)
    }

    pub fn update_layout(&mut self, body: Rect) {
        let list = self.list_rect(self.panes(body).1);
        self.page_rows = (list.height.saturating_sub(24) / ROW) as usize;
        self.offset = self
            .offset
            .min(self.events.len().saturating_sub(self.page_rows.max(1)));
    }

    fn find_dialog(body: Rect) -> Rect {
        let width = body.width.min(438);
        let height = body.height.min(136);
        at(
            body,
            ((body.width - width) / 2) as i32,
            ((body.height - height) / 2) as i32,
            width,
            height,
        )
    }

    fn find_buttons(dialog: Rect) -> [(Rect, &'static str, Command); 3] {
        let edge = dialog.width as i32;
        [
            (
                at(dialog, edge - 112, 39, 96, 25),
                "Find Next",
                Command::FindNext,
            ),
            (
                at(dialog, edge - 112, 88, 96, 25),
                "Cancel",
                Command::DismissFind,
            ),
            (at(dialog, edge - 40, 8, 29, 18), "×", Command::DismissFind),
        ]
    }

    pub fn buttons(&self, body: Rect) -> Vec<Button> {
        if let Some(dialog) = &self.filter_dialog {
            let mut controls = Vec::new();
            dialog.controls(body, |bounds, text, control| {
                if bounds.width > 0 && bounds.intersection(&body) == Some(bounds) {
                    controls.push(Button {
                        bounds,
                        label: text.into(),
                        command: ViewCommand::EventViewer(Command::FilterControl(control)),
                    });
                }
            });
            return controls;
        }
        if self.find.is_some() {
            return Self::find_buttons(Self::find_dialog(body))
                .into_iter()
                .filter(|(bounds, _, _)| bounds.intersection(&body) == Some(*bounds))
                .map(|(bounds, text, command)| Button {
                    bounds,
                    label: text.into(),
                    command: ViewCommand::EventViewer(command),
                })
                .collect();
        }
        self.main_buttons(body)
    }

    fn main_buttons(&self, body: Rect) -> Vec<Button> {
        let mut out = Vec::new();
        let mut add = |bounds: Rect, label: &str, command| {
            if bounds.width > 0 && bounds.height > 0 && bounds.intersection(&body) == Some(bounds) {
                out.push(Button {
                    bounds,
                    label: label.into(),
                    command: ViewCommand::EventViewer(command),
                });
            }
        };
        for (index, name) in ["File", "Action", "View", "Help"].into_iter().enumerate() {
            add(
                at(body, 4 + index as i32 * 56, 0, 53, 22),
                name,
                Command::Menu(index),
            );
        }
        for (x, name, command) in [
            (4, "‹", Command::Back),
            (27, "›", Command::Forward),
            (61, "▣", Command::ToggleTree),
            (88, "?", Command::Help),
            (112, "▣", Command::ToggleActions),
        ] {
            add(at(body, x, 24, 22, 21), name, command);
        }
        let (tree, center, actions) = self.panes(body);
        add(
            at(tree, 5, 2, tree.width.saturating_sub(10), 20),
            ROOT,
            Command::Overview,
        );
        add(at(tree, 8, 42, 16.min(tree.width), 20), "", Command::Expand);
        add(
            at(tree, 24, 42, tree.width.saturating_sub(29), 20),
            "Windows Logs",
            Command::WindowsLogs,
        );
        if self.expanded {
            for (index, channel) in CHANNELS.into_iter().enumerate() {
                add(
                    at(
                        tree,
                        42,
                        62 + index as i32 * 20,
                        tree.width.saturating_sub(47),
                        20,
                    ),
                    channel,
                    Command::Channel(index),
                );
            }
        }
        if matches!(self.page, Page::Channel(_)) {
            let list = self.list_rect(center);
            for (row, _) in self
                .events
                .iter()
                .skip(self.offset)
                .take((list.height.saturating_sub(24) / ROW) as usize)
                .enumerate()
            {
                add(
                    at(list, 0, 24 + (row as u32 * ROW) as i32, list.width, ROW),
                    "",
                    Command::Event(self.offset + row),
                );
            }
            if !self.events.is_empty() && !self.hide_details {
                let y = center.y + 26 + list.height as i32;
                add(
                    Rect::new(center.x + center.width as i32 - 25, y, 22, 21),
                    "×",
                    Command::ToggleDetails,
                );
                if !self.hide_details {
                    add(
                        Rect::new(center.x + 10, y + 30, 52, 22),
                        "General",
                        Command::Details(false),
                    );
                    add(
                        Rect::new(center.x + 62, y + 30, 58, 22),
                        "Details",
                        Command::Details(true),
                    );
                }
            }
        } else if self.page == Page::WindowsLogs {
            for (index, channel) in CHANNELS.into_iter().enumerate() {
                add(
                    at(
                        center,
                        3,
                        46 + index as i32 * 21,
                        center.width.saturating_sub(6),
                        21,
                    ),
                    channel,
                    Command::Channel(index),
                );
            }
        }
        let (refresh_y, help_y) = match self.page {
            Page::Channel(_) => (292, 316),
            _ => (164, 188),
        };
        add(
            at(actions, 6, refresh_y, actions.width.saturating_sub(12), 24),
            "Refresh",
            Command::Refresh,
        );
        add(
            at(actions, 6, help_y, actions.width.saturating_sub(12), 24),
            "Help",
            Command::Help,
        );
        if let Page::Channel(channel) = self.page {
            add(
                at(actions, 6, 144, actions.width.saturating_sub(12), 24),
                "Filter Current Log...",
                Command::Filter,
            );
            add(
                at(actions, 6, 192, actions.width.saturating_sub(12), 24),
                "Find...",
                Command::Find,
            );
            if self.filters[channel].active() {
                add(
                    at(actions, 6, 340, actions.width.saturating_sub(12), 24),
                    "Clear Filter",
                    Command::ClearFilter,
                );
            }
        }
        if let Some(menu) = self.menu {
            for (index, (name, command)) in menu_items(menu, self.page).iter().enumerate() {
                add(
                    at(body, 4 + menu as i32 * 56, 23 + index as i32 * 24, 146, 24),
                    name,
                    *command,
                );
            }
        }
        out
    }

    pub fn draw(&self, frame: &mut Surface, b: Rect, font: &FontLib, hot: Option<Rect>) {
        let (tree, center, actions) = self.panes(b);
        fill(frame, b, 0xfff0f0f0);
        fill(frame, at(b, 0, 0, b.width, 48), 0xffdce4f4);
        fill(frame, at(b, 0, 23, b.width, 1), 0xff9caac2);
        for pane in [tree, center, actions] {
            box_fill(frame, pane, 0xffffffff);
        }
        let buttons = self.main_buttons(b);
        for button in &buttons {
            if button.bounds.y >= b.y + 47 {
                continue;
            }
            if button.bounds.y < b.y + 23 || self.menu.is_none() {
                if hot == Some(button.bounds) {
                    fill(frame, button.bounds, SELECTED);
                }
                label(
                    font,
                    frame,
                    &button.label,
                    at(button.bounds, 4, 1, button.bounds.width - 4, 19),
                    TEXT,
                    12,
                );
            }
        }

        if tree.width > 0 {
            let root = at(tree, 5, 2, tree.width.saturating_sub(10), 20);
            if self.page == Page::Root {
                fill(frame, at(root, 0, 1, root.width.min(121), 18), SELECTED);
            }
            super::icons::draw(frame, AppId::EventViewer, at(root, 0, 1, 16, 16));
            label(
                font,
                frame,
                ROOT,
                at(root, 18, 1, root.width.saturating_sub(18), 18),
                TEXT,
                12,
            );
            tree_item(frame, font, tree, 22, "Custom Views", true, false);
            if self.page == Page::WindowsLogs {
                fill(
                    frame,
                    at(tree, 23, 43, tree.width.saturating_sub(26).min(102), 18),
                    SELECTED,
                );
            }
            tree_item(frame, font, tree, 42, "Windows Logs", true, self.expanded);
            if self.expanded {
                for (index, channel) in CHANNELS.into_iter().enumerate() {
                    let row = at(
                        tree,
                        42,
                        62 + index as i32 * 20,
                        tree.width.saturating_sub(46),
                        19,
                    );
                    if self.page == Page::Channel(index) {
                        fill(frame, row, SELECTED);
                    }
                    super::icons::draw(frame, AppId::EventViewer, at(row, 0, 1, 16, 16));
                    label(
                        font,
                        frame,
                        channel,
                        at(row, 20, 0, row.width.saturating_sub(20), 18),
                        TEXT,
                        12,
                    );
                }
            }
            let after_logs = if self.expanded { 162 } else { 62 };
            tree_item(
                frame,
                font,
                tree,
                after_logs,
                "Applications and Services Logs",
                true,
                false,
            );
            tree_item(
                frame,
                font,
                tree,
                after_logs + 20,
                "Subscriptions",
                false,
                false,
            );
        }

        let title = match self.page {
            Page::Root => ROOT,
            Page::WindowsLogs => "Windows Logs",
            Page::Channel(index) => CHANNELS[index],
        };
        fill(
            frame,
            at(center, 1, 1, center.width.saturating_sub(2), 22),
            0xff646464,
        );
        let channel_title = if matches!(self.page, Page::Channel(channel) if self.filters[channel].active())
        {
            format!(
                "{title}     Filtered: Number of events: {}",
                self.events.len()
            )
        } else {
            format!("{title}     Number of events: {}", self.events.len())
        };
        let heading = if matches!(self.page, Page::Channel(_)) {
            channel_title.as_str()
        } else {
            title
        };
        label(
            font,
            frame,
            heading,
            at(center, 9, 2, center.width.saturating_sub(13), 20),
            0xffffffff,
            12,
        );
        match self.page {
            Page::Root => self.draw_overview(frame, center, font),
            Page::WindowsLogs => self.draw_counts(
                frame,
                at(center, 3, 25, center.width.saturating_sub(6), 126),
                font,
            ),
            Page::Channel(index) => self.draw_channel(frame, center, font, CHANNELS[index]),
        }
        if let Some(error) = self.error {
            let message = if error == STATUS_ACCESS_DENIED {
                "Access is denied."
            } else {
                "Unable to read data."
            };
            fill(
                frame,
                at(center, 3, 49, center.width.saturating_sub(6), 23),
                0xffffffff,
            );
            label(
                font,
                frame,
                message,
                at(center, 9, 50, center.width.saturating_sub(13), 21),
                TEXT,
                12,
            );
        }

        if actions.width > 0 {
            fill(frame, at(actions, 1, 22, actions.width - 2, 24), 0xffb8d2ee);
            label(
                font,
                frame,
                "Actions",
                at(actions, 7, 1, actions.width - 9, 20),
                TEXT,
                12,
            );
            label(
                font,
                frame,
                title,
                at(actions, 7, 24, actions.width - 9, 20),
                TEXT,
                12,
            );
            let list: &[(i32, &str, bool)] = if matches!(self.page, Page::Channel(_)) {
                &[
                    (48, "Open Saved Log...", false),
                    (72, "Create Custom View...", false),
                    (96, "Import Custom View...", false),
                    (120, "Clear Log...", false),
                    (144, "Filter Current Log...", true),
                    (168, "Properties", false),
                    (192, "Find...", true),
                    (216, "Save All Events As...", false),
                    (240, "Attach a Task To this Log...", false),
                    (265, "View", false),
                    (292, "Refresh", true),
                    (316, "Help", true),
                ]
            } else {
                &[
                    (48, "Open Saved Log...", false),
                    (72, "Create Custom View...", false),
                    (96, "Import Custom View...", false),
                    (120, "Connect to Another Computer...", false),
                    (142, "View", false),
                    (164, "Refresh", true),
                    (188, "Help", true),
                ]
            };
            for &(y, text, active) in list {
                let row = at(actions, 6, y, actions.width.saturating_sub(12), 24);
                if active && hot == Some(row) {
                    fill(frame, row, SELECTED);
                }
                label(
                    font,
                    frame,
                    text,
                    at(row, 23, 0, row.width.saturating_sub(23), 22),
                    if active { TEXT } else { 0xff757575 },
                    12,
                );
            }
            if matches!(self.page, Page::Channel(channel) if self.filters[channel].active()) {
                let row = at(actions, 6, 340, actions.width.saturating_sub(12), 24);
                if hot == Some(row) {
                    fill(frame, row, SELECTED);
                }
                label(
                    font,
                    frame,
                    "Clear Filter",
                    at(row, 23, 0, row.width.saturating_sub(23), 22),
                    TEXT,
                    12,
                );
            }
        }

        if let Some(menu) = self.menu {
            let items = menu_items(menu, self.page);
            let rect = at(b, 4 + menu as i32 * 56, 23, 146, items.len() as u32 * 24);
            box_fill(frame, rect, 0xfff5f5f5);
            for (index, (text, _)) in items.iter().enumerate() {
                let row = at(rect, 0, index as i32 * 24, rect.width, 24);
                if hot == Some(row) {
                    fill(frame, row, SELECTED);
                }
                label(
                    font,
                    frame,
                    text,
                    at(row, 23, 1, row.width - 26, 20),
                    TEXT,
                    12,
                );
            }
        }
        if let Some(find) = &self.find {
            let dialog = Self::find_dialog(b);
            box_fill(frame, dialog, 0xfff0f0f0);
            let title = at(dialog, 1, 1, dialog.width.saturating_sub(2), 28);
            fill(frame, title, 0xffb8cde4);
            label(font, frame, "Find", at(title, 9, 1, 90, 24), TEXT, 12);
            label(
                font,
                frame,
                "Find what:",
                at(dialog, 22, 39, 94, 24),
                TEXT,
                12,
            );
            let edit = at(dialog, 115, 40, dialog.width.saturating_sub(243), 23);
            box_fill(frame, edit, 0xffffffff);
            label(
                font,
                frame,
                &self.find_text,
                at(edit, 4, 1, edit.width.saturating_sub(8), 20),
                TEXT,
                12,
            );
            for (bounds, text, command) in Self::find_buttons(dialog) {
                let enabled = command != Command::FindNext || !self.find_text.trim().is_empty();
                button(frame, bounds, text, enabled, font);
            }
            if find.missing {
                label(
                    font,
                    frame,
                    "No events were found that matched the search criteria.",
                    at(dialog, 22, 88, 230, 24),
                    TEXT,
                    12,
                );
            }
        }
        if let (Page::Channel(channel), Some(dialog)) = (self.page, &self.filter_dialog) {
            dialog.draw(
                frame,
                b,
                font,
                CHANNELS[channel],
                EVENT_LOG_CHANNELS[channel],
                hot,
            );
        }
    }

    fn draw_counts(&self, frame: &mut Surface, rect: Rect, font: &FontLib) {
        box_fill(frame, rect, 0xffffffff);
        header(
            frame,
            font,
            rect,
            &[("Log Name", 152), ("Number of Events", 74)],
        );
        for (index, channel) in CHANNELS.into_iter().enumerate() {
            let row = at(
                rect,
                2,
                21 + index as i32 * 21,
                rect.width.saturating_sub(4),
                20,
            );
            super::icons::draw(frame, AppId::EventViewer, at(row, 2, 1, 16, 16));
            label(
                font,
                frame,
                channel,
                at(row, 23, 0, 123.min(row.width.saturating_sub(23)), 19),
                TEXT,
                12,
            );
            if let Some(count) = self.counts[index] {
                label(
                    font,
                    frame,
                    &format!("{count}"),
                    at(row, 155, 0, row.width.saturating_sub(155), 19),
                    TEXT,
                    12,
                );
            }
        }
    }

    fn draw_overview(&self, frame: &mut Surface, center: Rect, font: &FontLib) {
        fill(
            frame,
            at(center, 1, 23, center.width.saturating_sub(2), 32),
            0xffa0a0a0,
        );
        label(
            font,
            frame,
            "Overview and Summary",
            at(center, 14, 24, center.width.saturating_sub(18), 28),
            0xffffffff,
            18,
        );
        let left = 12;
        let width = center.width.saturating_sub(24);
        for (y, heading, height) in [
            (66, "Overview", 78),
            (157, "Summary of Administrative Events", 78),
            (248, "Recently Viewed Nodes", 78),
            (339, "Log Summary", 151),
        ] {
            if center.height <= y as u32 {
                break;
            }
            let box_rect = at(center, left, y, width, height.min(center.height - y as u32));
            fill(frame, box_rect, 0xffeeeeee);
            box_fill(frame, at(box_rect, 0, 0, width, 24), 0xffc1c1c1);
            label(
                font,
                frame,
                heading,
                at(box_rect, 6, 3, width.saturating_sub(10), 19),
                TEXT,
                12,
            );
            match y {
                66 => {
                    super::icons::draw(frame, AppId::EventViewer, at(box_rect, 10, 31, 32, 32));
                    wrapped_label(font, frame, "To view events that have occurred on your computer, select the appropriate source, log, or custom view node in the console tree.",
                        at(box_rect, 52, 29, width.saturating_sub(62), box_rect.height.saturating_sub(30)), TEXT, 12, 16);
                }
                157 => header(
                    frame,
                    font,
                    at(box_rect, 9, 34, width.saturating_sub(18), 22),
                    &[
                        ("Event Type", 102),
                        ("Event ID", 64),
                        ("Source", 99),
                        ("Log", 68),
                    ],
                ),
                248 => header(
                    frame,
                    font,
                    at(box_rect, 9, 34, width.saturating_sub(18), 22),
                    &[("Name", 152), ("Description", 75), ("Modified", 110)],
                ),
                _ => {
                    let content = at(
                        box_rect,
                        9,
                        33,
                        width.saturating_sub(18),
                        box_rect.height.saturating_sub(36),
                    );
                    let old_clip = frame.drawing_bounds();
                    if let Some(clip) = content.intersection(&old_clip) {
                        frame.set_draw_clip(Some(clip));
                        self.draw_counts(frame, content, font);
                        frame.set_draw_clip(Some(old_clip));
                    }
                }
            }
        }
    }

    fn draw_channel(&self, frame: &mut Surface, center: Rect, font: &FontLib, channel: &str) {
        let list = self.list_rect(center);
        box_fill(frame, list, 0xffffffff);
        let columns = [
            ("Level", 100),
            ("Date and Time", 150),
            ("Source", 98),
            ("Event ID", 59),
            ("Task Category", 76),
        ];
        header(frame, font, list, &columns);
        for (visible, event) in self
            .events
            .iter()
            .skip(self.offset)
            .take((list.height.saturating_sub(24) / ROW) as usize)
            .enumerate()
        {
            let row = at(
                list,
                1,
                24 + visible as i32 * ROW as i32,
                list.width.saturating_sub(2),
                ROW,
            );
            if self.offset + visible == self.selection {
                fill(frame, row, 0xffededed);
            }
            let task = if event.task == 0 {
                String::from("None")
            } else {
                format!("{}", event.task)
            };
            let fields = [
                LEVELS[event.level],
                &date_time(event.time),
                &event.source,
                &format!("{}", event.event_id),
                &task,
            ];
            let mut x = 0;
            for ((_, width), field) in columns.into_iter().zip(fields) {
                label(
                    font,
                    frame,
                    field,
                    at(
                        row,
                        x + 5,
                        1,
                        width
                            .min(row.width.saturating_sub(x as u32))
                            .saturating_sub(6),
                        19,
                    ),
                    TEXT,
                    12,
                );
                x += width as i32;
            }
        }
        let Some(event) = self
            .events
            .get(self.selection)
            .filter(|_| !self.hide_details)
        else {
            return;
        };
        let top = 27 + list.height as i32;
        let detail = at(
            center,
            4,
            top,
            center.width.saturating_sub(8),
            center.height.saturating_sub(top as u32 + 4),
        );
        box_fill(frame, detail, 0xfff0f0f0);
        label(
            font,
            frame,
            &format!("Event {}, {}", event.event_id, event.source),
            at(detail, 5, 1, detail.width.saturating_sub(33), 21),
            TEXT,
            12,
        );
        label(
            font,
            frame,
            "×",
            at(detail, detail.width.saturating_sub(19) as i32, 0, 14, 19),
            TEXT,
            13,
        );
        for (index, name) in ["General", "Details"].into_iter().enumerate() {
            let tab = at(
                detail,
                6 + index as i32 * 52,
                29,
                if index == 0 { 52 } else { 58 },
                22,
            );
            box_fill(
                frame,
                tab,
                if (index == 1) == self.details {
                    0xffffffff
                } else {
                    0xffe7e7e7
                },
            );
            label(
                font,
                frame,
                name,
                at(tab, 7, 1, tab.width.saturating_sub(9), 20),
                TEXT,
                12,
            );
        }
        let paper = at(
            detail,
            6,
            51,
            detail.width.saturating_sub(12),
            detail.height.saturating_sub(57),
        );
        box_fill(frame, paper, 0xffffffff);
        let description = if self.details {
            format!(
                "Log Name: {channel}\nSource: {}\nEvent ID: {}\nEvent Record ID: {}\nUser: {}\nComputer: {}",
                event.source,
                event.event_id,
                event.record_id & !EVENT_LOG_CLASSIC_RECORD,
                event.user,
                event.computer
            )
        } else {
            format!(
                "{}\n\nLog Name: {channel}\nSource: {}\nDate: {}\nEvent ID: {}",
                event.data,
                event.source,
                date_time(event.time),
                event.event_id
            )
        };
        let mut y = 6;
        for line in description.lines() {
            let width = paper.width.saturating_sub(16);
            let lines = crate::control_browser::paint::wrapped_lines(font, line, width, 12).max(1);
            let height = (lines * 17).min(paper.height.saturating_sub(y as u32));
            wrapped_label(
                font,
                frame,
                line,
                at(paper, 8, y, width, height),
                TEXT,
                12,
                17,
            );
            y += height as i32;
        }
    }
}

fn menu_items(index: usize, page: Page) -> &'static [(&'static str, Command)] {
    match index {
        0 => &[("Exit", Command::Close)],
        1 if matches!(page, Page::Channel(_)) => &[
            ("Filter Current Log...", Command::Filter),
            ("Find...", Command::Find),
            ("Refresh", Command::Refresh),
        ],
        1 => &[("Refresh", Command::Refresh)],
        2 => &[
            ("Console Tree", Command::ToggleTree),
            ("Action Pane", Command::ToggleActions),
            ("Preview Pane", Command::ToggleDetails),
        ],
        _ => &[("Help Topics", Command::Help)],
    }
}

fn at(b: Rect, x: i32, y: i32, width: u32, height: u32) -> Rect {
    Rect::new(b.x + x, b.y + y, width, height)
}

fn fill(frame: &mut Surface, b: Rect, color: u32) {
    frame.fill_rect(b.x, b.y, b.width, b.height, color);
}

fn box_fill(frame: &mut Surface, b: Rect, color: u32) {
    if b.width > 2 && b.height > 2 {
        fill(frame, b, BORDER);
        fill(frame, at(b, 1, 1, b.width - 2, b.height - 2), color);
    }
}

fn header(frame: &mut Surface, font: &FontLib, b: Rect, columns: &[(&str, u32)]) {
    let height = 21.min(b.height);
    fill(
        frame,
        at(b, 1, 1, b.width.saturating_sub(2), height),
        0xfff5f5f5,
    );
    let mut x = 1;
    for &(column, width) in columns {
        let width = width.min(b.width.saturating_sub(x));
        if width < 6 {
            break;
        }
        label(
            font,
            frame,
            column,
            at(b, x as i32 + 5, 1, width - 5, height),
            TEXT,
            12,
        );
        fill(
            frame,
            at(b, (x + width - 1) as i32, 2, 1, height.saturating_sub(2)),
            0xffdddddd,
        );
        x += width;
    }
}

fn tree_item(
    frame: &mut Surface,
    font: &FontLib,
    tree: Rect,
    y: i32,
    text: &str,
    branch: bool,
    expanded: bool,
) {
    if branch {
        label(
            font,
            frame,
            if expanded { "▾" } else { "▹" },
            at(tree, 9, y, 14, 18),
            0xff606060,
            11,
        );
    }
    super::explorer::theme::icon(frame, "Folder", at(tree, 22, y + 1, 16, 16));
    label(
        font,
        frame,
        text,
        at(tree, 43, y, tree.width.saturating_sub(46), 19),
        TEXT,
        12,
    );
}
