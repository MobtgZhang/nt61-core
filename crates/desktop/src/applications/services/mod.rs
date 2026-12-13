//! Local Services console using the system Service Control Manager.
use super::{
    explorer::input,
    shared::scrollbar::Scrollbar,
    system_monitor::Service,
    view::{Button, Command as ViewCommand},
    AppAction, AppId, ApplicationSession,
};
use crate::graphics::{Rect, Surface};
use alloc::{format, string::String, vec::Vec};
use nt61_abi::desktop_bridge::{MAX_PATH, STATUS_INVALID_PARAMETER};

pub const TITLE: &str = "Services";
pub const FONT: &[u8] = crate::graphics::font::UI_FONT;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Configuration {
    image_path: String,
    description: String,
    dependencies: String,
    groups: String,
}

impl Configuration {
    pub fn decode(mut bytes: &[u8]) -> Result<Self, u32> {
        let mut field = || -> Result<String, u32> {
            let (size, rest) = bytes.split_at_checked(4).ok_or(STATUS_INVALID_PARAMETER)?;
            let size = u32::from_le_bytes(size.try_into().unwrap()) as usize;
            if size > MAX_PATH {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let (value, rest) = rest
                .split_at_checked(size)
                .ok_or(STATUS_INVALID_PARAMETER)?;
            bytes = rest;
            let value = core::str::from_utf8(value).map_err(|_| STATUS_INVALID_PARAMETER)?;
            if value.contains('\0') {
                return Err(STATUS_INVALID_PARAMETER);
            }
            Ok(value.into())
        };
        let configuration = Self {
            image_path: field()?,
            description: field()?,
            dependencies: field()?,
            groups: field()?,
        };
        if !bytes.is_empty() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(configuration)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control {
    Start,
    Stop,
    Pause,
    Continue,
}

impl Control {
    fn allowed(self, service: &Service) -> bool {
        match self {
            Self::Start => service.state == 1 && service.start_type != 4,
            Self::Stop => matches!(service.state, 4 | 7) && service.accepted & 1 != 0,
            Self::Pause => service.state == 4 && service.accepted & 2 != 0,
            Self::Continue => service.state == 7 && service.accepted & 2 != 0,
        }
    }
    fn command(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Pause => "pause",
            Self::Continue => "continue",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Refresh,
    Query(String),
    Control(String, Control),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Select(usize),
    Tab(bool),
    Sort(usize),
    Menu(usize),
    Refresh,
    ToggleTree,
    Properties,
    PropertyTab(usize),
    Dismiss,
    Control(Control),
    Help,
    Close,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Console {
    services: Vec<Service>,
    selected: Option<usize>,
    offset: usize,
    standard: bool,
    hide_tree: bool,
    sort: usize,
    descending: bool,
    property_tab: Option<usize>,
    configuration: Option<Configuration>,
    menu: Option<(usize, i32, i32)>,
    last_click: Option<(usize, u64)>,
    error: Option<u32>,
    page: usize,
    pub scroll_grab: Option<i32>,
}

fn display(service: &Service) -> &str {
    if service.description.is_empty() {
        &service.name
    } else {
        &service.description
    }
}

fn description(service: &Service) -> &str {
    include_str!("resources/descriptions.tsv")
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .find(|(name, _)| name.eq_ignore_ascii_case(&service.name))
        .map_or("", |(_, description)| description)
}

fn state(s: &Service) -> &'static str {
    match s.state {
        2 => "Starting",
        3 => "Stopping",
        4 => "Started",
        5 => "Resuming",
        6 => "Pausing",
        7 => "Paused",
        _ => "",
    }
}

fn startup(s: &Service) -> &'static str {
    match (s.start_type, s.delayed) {
        (0, _) => "Start",
        (1, _) => "System",
        (2, true) => "Automatic (Delayed Start)",
        (2, false) => "Automatic",
        (3, _) => "Manual",
        _ => "Disabled",
    }
}

fn account(service: &Service) -> &str {
    let account = service.account.as_str();
    if account.eq_ignore_ascii_case("LocalSystem") {
        "Local System"
    } else if account.eq_ignore_ascii_case("NT AUTHORITY\\LocalService") {
        "Local Service"
    } else if account.eq_ignore_ascii_case("NT AUTHORITY\\NetworkService") {
        "Network Service"
    } else {
        account
    }
}

fn field(s: &Service, col: usize) -> &str {
    match col {
        0 => display(s),
        1 => description(s),
        2 => state(s),
        3 => startup(s),
        _ => account(s),
    }
}

const MENUS: [&str; 4] = ["File", "Action", "View", "Help"];
const HEADER: [&str; 5] = ["Name", "Description", "Status", "Startup Type", "Log On As"];
const COLUMN_WIDTHS: [u32; 5] = [130, 80, 50, 87, 79];
const VIEW_TABS: [&str; 2] = ["Extended", "Standard"];
const PROPERTY_TABS: [&str; 4] = ["General", "Log On", "Recovery", "Dependencies"];
const CONTROLS: [(Control, &str, &str); 4] = [
    (Control::Start, "Start", "▶"),
    (Control::Stop, "Stop", "■"),
    (Control::Pause, "Pause", "Ⅱ"),
    (Control::Continue, "Resume", "▷"),
];
const PANEL: u32 = 0xfff0f0f0;
const WHITE: u32 = 0xffffffff;
const BLACK: u32 = 0xff000000;
const BORDER: u32 = 0xffa0a0a0;
const LINK: u32 = 0xff0066cc;
const ROW: u32 = 21;

struct Layout {
    scope: Rect,
    content: Rect,
    list: Rect,
    page: usize,
}

impl Layout {
    fn new(b: Rect, hide_tree: bool, standard: bool) -> Self {
        let scope_width = if hide_tree { 0 } else { 122 };
        let scope = at(b, 0, 53, scope_width, b.height.saturating_sub(95));
        let edge = scope_width + u32::from(!hide_tree) * 4;
        let content = at(
            b,
            edge as i32,
            53,
            b.width.saturating_sub(edge),
            scope.height,
        );
        let detail = if standard {
            0
        } else {
            213.min(content.width / 2)
        };
        let header_y = if standard { 0 } else { 43 };
        let list = at(
            content,
            detail as i32,
            header_y,
            content.width.saturating_sub(detail),
            content.height.saturating_sub(header_y as u32),
        );
        let page = (list.height.saturating_sub(23) / ROW) as usize;
        Self {
            scope,
            content,
            list,
            page,
        }
    }
    fn cell(&self, col: usize, y: i32, h: u32) -> Rect {
        let x: u32 = COLUMN_WIDTHS[..col].iter().sum();
        at(
            self.list,
            x as i32,
            y,
            COLUMN_WIDTHS[col].min(self.list.width.saturating_sub(16 + x)),
            h,
        )
    }
    fn row(&self, index: usize) -> Rect {
        at(
            self.list,
            0,
            23 + (index as u32 * ROW) as i32,
            self.list.width.saturating_sub(16),
            ROW,
        )
    }
}

fn at(b: Rect, x: i32, y: i32, w: u32, h: u32) -> Rect {
    Rect::new(b.x + x, b.y + y, w, h)
}

impl Console {
    pub(super) fn embedded(&mut self) {
        self.hide_tree = true;
    }

    pub fn refresh(&mut self) {
        match crate::platform::services::service_console_list() {
            Ok(records) => {
                let old = self.selected_service().map(|s| s.name.clone());
                self.services = records;
                self.sort_by(old.as_deref());
            }
            Err(status) => self.error = Some(status),
        }
    }

    fn sort_by(&mut self, selected: Option<&str>) {
        let (column, descending) = (self.sort, self.descending);
        self.services.sort_by(|a, b| {
            let order = field(a, column)
                .to_ascii_lowercase()
                .cmp(&field(b, column).to_ascii_lowercase());
            let order = if descending { order.reverse() } else { order };
            order.then_with(|| display(a).cmp(display(b)))
        });
        self.selected = selected.and_then(|name| self.services.iter().position(|s| s.name == name));
    }

    fn selected_service(&self) -> Option<&Service> {
        self.selected.and_then(|i| self.services.get(i))
    }

    pub fn handle(&mut self, request: Request) {
        match request {
            Request::Refresh => self.refresh(),
            Request::Query(name) => match crate::platform::services::service_configuration(&name) {
                Ok(configuration) => self.configuration = Some(configuration),
                Err(status) => self.error = Some(status),
            },
            Request::Control(name, control) => {
                let result = crate::platform::services::service_command(&name, control.command());
                self.refresh();
                if let Err(status) = result {
                    self.error = Some(status);
                }
            }
        }
    }

    fn scrollbar(&self, layout: &Layout) -> Option<Scrollbar> {
        Scrollbar::new(
            at(
                layout.list,
                layout.list.width.saturating_sub(16) as i32,
                0,
                16,
                layout.list.height,
            ),
            self.services.len(),
            layout.page,
            self.offset,
        )
    }

    fn scroll(&mut self, rows: i32, page: usize) {
        self.offset = self
            .offset
            .saturating_add_signed(rows as isize)
            .min(self.services.len().saturating_sub(page.max(1)));
    }

    pub fn wheel(&mut self, b: Rect, delta: i32) -> bool {
        if self.property_tab.is_some() || self.error.is_some() {
            return false;
        }
        self.scroll(
            delta.saturating_mul(-3),
            Layout::new(b, self.hide_tree, self.standard).page,
        );
        true
    }

    pub fn pointer_scroll(&mut self, b: Rect, x: i32, y: i32, down: bool, held: bool) -> bool {
        let layout = Layout::new(b, self.hide_tree, self.standard);
        self.page = layout.page;
        self.scroll(0, layout.page);
        let grab = if held {
            self.scroll_grab
        } else {
            self.scroll_grab.take()
        };
        if self.property_tab.is_some() || self.error.is_some() || self.menu.is_some() {
            return false;
        }
        let Some(bar) = self.scrollbar(&layout) else {
            return false;
        };
        if let Some(grab) = grab {
            if held {
                self.offset = bar.drag_offset(y, grab);
            }
            return true;
        }
        if !down || !bar.bounds.contains(x, y) {
            return false;
        }
        if bar.thumb.contains(x, y) {
            self.scroll_grab = Some(y - bar.thumb.y);
        } else if let Some(down) = bar.arrow(y) {
            self.scroll(if down { 1 } else { -1 }, layout.page);
        } else {
            let page = layout.page as i32;
            self.scroll(if y < bar.thumb.y { -page } else { page }, layout.page);
        }
        true
    }

    fn choose(&mut self, next: usize) {
        if self.services.is_empty() {
            return;
        }
        let next = next.min(self.services.len() - 1);
        self.selected = Some(next);
        let page = self.page.max(1);
        if next < self.offset {
            self.offset = next;
        } else if next >= self.offset + page {
            self.offset = next + 1 - page;
        }
    }

    pub fn key(&mut self, key: u8) -> AppAction {
        if self.has_dialog() {
            return match key {
                27 => self.execute(Command::Dismiss),
                13 if self.error.is_some() => self.execute(Command::Dismiss),
                input::LEFT | input::RIGHT if self.error.is_none() => {
                    let tab = self.property_tab.unwrap_or(0);
                    self.execute(Command::PropertyTab(if key == input::LEFT {
                        (tab + 3) % 4
                    } else {
                        (tab + 1) % 4
                    }))
                }
                _ => AppAction::None,
            };
        }
        if self.menu.is_some() && key == 27 {
            self.menu = None;
            return AppAction::None;
        }
        let page = self.page.max(1);
        let index = self.selected.unwrap_or(self.offset);
        match key {
            input::UP => self.choose(index.saturating_sub(1)),
            input::DOWN => self.choose(index + usize::from(self.selected.is_some())),
            input::HOME => self.choose(0),
            input::END => self.choose(self.services.len().saturating_sub(1)),
            input::PAGE_UP => self.choose(index.saturating_sub(page)),
            input::PAGE_DOWN => self.choose(index + page),
            input::ALT_FILE => self.menu = Some((0, 0, 23)),
            input::ALT_VIEW => self.menu = Some((2, 111, 23)),
            input::REFRESH => return self.execute(Command::Refresh),
            input::HELP => return self.execute(Command::Help),
            13 => return self.execute(Command::Properties),
            _ => {}
        }
        AppAction::None
    }

    pub fn click(&mut self, b: Rect, x: i32, y: i32, right: bool, now: u64) -> AppAction {
        let command = self.buttons(b).into_iter().rev().find_map(|button| {
            if !button.bounds.contains(x, y) {
                return None;
            }
            let ViewCommand::ServiceConsole(command) = button.command else {
                return None;
            };
            Some(command)
        });
        if let Some(Command::Select(index)) = command {
            self.choose(index);
            if right {
                self.menu = Some((1, x - b.x, y - b.y));
                self.last_click = None;
            } else if self
                .last_click
                .take()
                .is_some_and(|(i, t)| i == index && now.saturating_sub(t) <= 500)
            {
                return self.execute(Command::Properties);
            } else {
                self.last_click = Some((index, now));
            }
            return AppAction::None;
        }
        self.last_click = None;
        if right {
            return AppAction::None;
        }
        if let Some(command) = command {
            return self.execute(command);
        }
        self.menu = None;
        AppAction::None
    }

    fn execute(&mut self, command: Command) -> AppAction {
        let menu = self.menu.take();
        let request = match command {
            Command::Menu(i) => {
                if !menu.is_some_and(|(old, _, _)| old == i) {
                    self.menu = Some((i, menu_rect(Rect::new(0, 0, 0, 0), i).x, 23));
                }
                return AppAction::None;
            }
            Command::Close => return AppAction::Close,
            Command::Help => return AppAction::Launch(AppId::Help),
            Command::Select(i) => {
                self.choose(i);
                return AppAction::None;
            }
            Command::Tab(standard) => {
                self.standard = standard;
                return AppAction::None;
            }
            Command::ToggleTree => {
                self.hide_tree = !self.hide_tree;
                return AppAction::None;
            }
            Command::Sort(col) => {
                let selected = self.selected_service().map(|service| service.name.clone());
                self.descending = col == self.sort && !self.descending;
                self.sort = col;
                self.sort_by(selected.as_deref());
                self.offset = 0;
                return AppAction::None;
            }
            Command::Refresh => Request::Refresh,
            Command::Control(control) => {
                let Some(service) = self
                    .selected_service()
                    .filter(|service| control.allowed(service))
                else {
                    return AppAction::None;
                };
                Request::Control(service.name.clone(), control)
            }
            Command::Properties => {
                let Some(service) = self.selected_service() else {
                    return AppAction::None;
                };
                let name = service.name.clone();
                self.property_tab = Some(0);
                self.configuration = None;
                Request::Query(name)
            }
            Command::PropertyTab(i) => {
                self.property_tab = Some(i);
                return AppAction::None;
            }
            Command::Dismiss => {
                if self.error.take().is_none() {
                    self.property_tab = None;
                }
                return AppAction::None;
            }
        };
        AppAction::ServiceConsole(request)
    }

    fn menu_items(&self, kind: usize) -> Vec<(&'static str, Command)> {
        match kind {
            0 => alloc::vec![("Exit", Command::Close)],
            1 => {
                let mut items = Vec::new();
                if let Some(service) = self.selected_service() {
                    for (control, name, _) in CONTROLS {
                        if control.allowed(service) {
                            items.push((name, Command::Control(control)));
                        }
                    }
                    items.push(("Properties", Command::Properties));
                }
                items.push(("Refresh", Command::Refresh));
                items
            }
            2 => alloc::vec![
                ("Console Tree", Command::ToggleTree),
                ("Extended", Command::Tab(false)),
                ("Standard", Command::Tab(true))
            ],
            _ => alloc::vec![("Help Topics", Command::Help)],
        }
    }

    pub fn buttons(&self, b: Rect) -> Vec<Button> {
        let mut buttons = Vec::new();
        let mut add = |bounds: Rect, label: &str, command| {
            if let Some(bounds) = b.intersection(&bounds) {
                buttons.push(Button {
                    bounds,
                    label: label.into(),
                    command: ViewCommand::ServiceConsole(command),
                });
            }
        };
        if self.error.is_some() {
            add(modal_button(error_rect(b), 0), "OK", Command::Dismiss);
        } else if self.property_tab.is_some() {
            let panel = properties_rect(b);
            for (i, label) in PROPERTY_TABS.into_iter().enumerate() {
                add(property_tab(panel, i), label, Command::PropertyTab(i));
            }
            add(modal_button(panel, 0), "Cancel", Command::Dismiss);
            add(modal_button(panel, 1), "OK", Command::Dismiss);
        } else if let Some((kind, x, y)) = self.menu {
            for (i, (label, command)) in self.menu_items(kind).into_iter().enumerate() {
                add(menu_item(b, x, y, i), label, command);
            }
            for (i, label) in MENUS.into_iter().enumerate() {
                add(menu_rect(b, i), label, Command::Menu(i));
            }
        } else {
            let layout = Layout::new(b, self.hide_tree, self.standard);
            for (i, label) in MENUS.into_iter().enumerate() {
                add(menu_rect(b, i), label, Command::Menu(i));
            }
            add(at(b, 54, 25, 24, 22), "Console Tree", Command::ToggleTree);
            add(at(b, 85, 25, 22, 22), "Refresh", Command::Refresh);
            add(at(b, 143, 25, 22, 22), "Help", Command::Help);
            if let Some(service) = self.selected_service() {
                for (i, (control, label, _)) in CONTROLS.into_iter().enumerate() {
                    if control.allowed(service) {
                        add(
                            at(b, 195 + i as i32 * 23, 25, 22, 22),
                            label,
                            Command::Control(control),
                        );
                        if !self.standard {
                            add(
                                at(layout.content, 5, 90 + i as i32 * 20, 130, 19),
                                label,
                                Command::Control(control),
                            );
                        }
                    }
                }
            }
            for (i, label) in HEADER.into_iter().enumerate() {
                add(layout.cell(i, 0, 23), label, Command::Sort(i));
            }
            for i in 0..layout
                .page
                .min(self.services.len().saturating_sub(self.offset))
            {
                add(layout.row(i), "", Command::Select(self.offset + i));
            }
            for (i, label) in VIEW_TABS.into_iter().enumerate() {
                add(view_tab(layout.content, i), label, Command::Tab(i == 1));
            }
        }
        buttons
    }
}

fn menu_rect(b: Rect, i: usize) -> Rect {
    at(b, i as i32 * 56, 0, 56, 23)
}
fn menu_item(b: Rect, x: i32, y: i32, i: usize) -> Rect {
    let x = x.min(b.width.saturating_sub(126) as i32);
    let y = y.min(b.height.saturating_sub(148) as i32);
    at(b, x, y + i as i32 * 22, 126, 22)
}
fn view_tab(content: Rect, index: usize) -> Rect {
    at(content, index as i32 * 63, content.height as i32, 64, 21)
}
fn property_tab(panel: Rect, index: usize) -> Rect {
    at(panel, 12 + index as i32 * 76, 30, 76, 23)
}
fn centered(b: Rect, width: u32, height: u32) -> Rect {
    let (w, h) = (width.min(b.width), height.min(b.height));
    at(
        b,
        ((b.width - w) / 2) as i32,
        ((b.height - h) / 2) as i32,
        w,
        h,
    )
}
fn error_rect(b: Rect) -> Rect {
    centered(b, 358, 154)
}
fn properties_rect(b: Rect) -> Rect {
    centered(b, 422, 460)
}
fn modal_button(panel: Rect, index: i32) -> Rect {
    at(
        panel,
        panel.width.saturating_sub(87 + 84 * index as u32) as i32,
        panel.height.saturating_sub(35) as i32,
        75,
        23,
    )
}

impl Console {
    pub fn has_dialog(&self) -> bool {
        self.error.is_some() || self.property_tab.is_some()
    }

    pub fn draw(
        &self,
        app: &ApplicationSession,
        frame: &mut Surface,
        b: Rect,
        fallback: &impl Fn(&mut Surface, &str, Rect, u32),
    ) {
        self.draw_content(app, frame, b, fallback);
        if self.has_dialog() {
            self.draw_dialog(app, frame, b, fallback);
        }
    }

    pub fn draw_content(
        &self,
        app: &ApplicationSession,
        frame: &mut Surface,
        b: Rect,
        fallback: &impl Fn(&mut Surface, &str, Rect, u32),
    ) {
        let font = app.notepad.fonts.get(FONT).ok();
        let text = service_text(font.as_deref(), fallback);
        let layout = Layout::new(b, self.hide_tree, self.standard);
        frame.blend_rect(b, PANEL);
        frame.blend_rect(at(b, 0, 0, b.width, 23), 0xffe8edf7);
        for (i, label) in MENUS.into_iter().enumerate() {
            let r = menu_rect(b, i);
            if self.menu.is_some_and(|(kind, _, y)| kind == i && y == 23) {
                frame.blend_rect(r, 0xffcee4f6);
            }
            text(frame, label, at(r, 8, 3, r.width - 8, 18), BLACK);
        }
        frame.blend_rect(at(b, 0, 23, b.width, 1), BORDER);
        frame.blend_rect(at(b, 0, 24, b.width, 22), 0xffdce4f5);
        for (x, glyph, color) in [
            (5, "←", 0xff888888),
            (28, "→", 0xff888888),
            (58, "▣", 0xff417199),
            (91, "⟳", 0xff45931e),
            (115, "▤", 0xff628a52),
            (145, "?", 0xff285a98),
            (169, "▣", 0xff567c9f),
        ] {
            text(frame, glyph, at(b, x, 26, 22, 19), color);
        }
        let selected = self.selected_service();
        for (i, (control, _, glyph)) in CONTROLS.into_iter().enumerate() {
            let color = if selected.is_some_and(|service| control.allowed(service)) {
                if control == Control::Start || control == Control::Continue {
                    0xff238119
                } else {
                    BLACK
                }
            } else {
                0xff777777
            };
            text(frame, glyph, at(b, 200 + i as i32 * 23, 26, 22, 19), color);
        }
        frame.blend_rect(at(b, 0, 47, b.width, 1), BORDER);

        if layout.scope.width > 0 {
            frame.blend_rect(layout.scope, WHITE);
            frame.stroke_rounded_rect(layout.scope, 0, 1, BORDER);
            frame.blend_rect(at(layout.scope, 3, 3, 83, 19), 0xffdceefa);
            super::icons::draw(frame, AppId::Services, at(layout.scope, 4, 4, 16, 16));
            text(
                frame,
                "Services (Local)",
                at(layout.scope, 25, 4, 88, 19),
                BLACK,
            );
        }
        let content = layout.content;
        frame.blend_rect(content, WHITE);
        if !self.standard {
            frame.blend_rect(at(content, 0, 0, content.width, 41), 0xff99b4d1);
            super::icons::draw(frame, AppId::Services, at(content, 11, 7, 16, 16));
            text(
                frame,
                "Services (Local)",
                at(content, 34, 6, 120, 19),
                BLACK,
            );
            let detail = (layout.list.x - content.x).max(0) as u32;
            if let Some(service) = selected {
                text(
                    frame,
                    display(service),
                    at(content, 5, 47, detail.saturating_sub(10), 20),
                    BLACK,
                );
                for (i, (control, label, _)) in CONTROLS.into_iter().enumerate() {
                    if control.allowed(service) {
                        text(
                            frame,
                            &format!("{label} the service"),
                            at(content, 5, 92 + i as i32 * 20, 130, 19),
                            LINK,
                        );
                    }
                }
                text(
                    frame,
                    "Description:",
                    at(content, 5, 176, detail.saturating_sub(10), 18),
                    BLACK,
                );
                let mut remainder = description(service);
                for y in (195..content.height.saturating_sub(18)).step_by(18) {
                    let Some(font) = &font else { break };
                    if remainder.is_empty() {
                        break;
                    }
                    let width = detail.saturating_sub(12);
                    let Some(line) = font.fitting_prefix(remainder, 12, width) else {
                        break;
                    };
                    if line.is_empty() {
                        break;
                    }
                    text(frame, line, at(content, 5, y as i32, width, 17), BLACK);
                    remainder = remainder[line.len()..].trim_start();
                }
            } else {
                text(
                    frame,
                    "Select an item to view its description.",
                    at(content, 5, 47, detail.saturating_sub(8), 22),
                    BLACK,
                );
            }
        }
        frame.stroke_rounded_rect(content, 0, 1, BORDER);

        let list = layout.list;
        frame.blend_rect(at(list, 0, 0, list.width, 23), 0xfff6f6f6);
        for (i, label) in HEADER.into_iter().enumerate() {
            let r = layout.cell(i, 0, 23);
            if r.width != 0 {
                frame.stroke_rounded_rect(r, 0, 1, 0xffdce2e7);
                if i == self.sort {
                    frame.blend_rect(at(r, 1, 1, r.width.saturating_sub(2), 21), 0xffe2f2fa);
                    text(
                        frame,
                        if self.descending { "⌄" } else { "⌃" },
                        at(r, (r.width / 2) as i32, -3, 14, 13),
                        0xff39749a,
                    );
                }
                text(
                    frame,
                    label,
                    at(r, 5, 3, r.width.saturating_sub(9), 18),
                    BLACK,
                );
            }
        }
        for (i, service) in self
            .services
            .iter()
            .skip(self.offset)
            .take(layout.page)
            .enumerate()
        {
            let row = layout.row(i);
            let active = self.selected == Some(self.offset + i);
            if active {
                let width = COLUMN_WIDTHS.iter().sum::<u32>().min(row.width);
                frame.blend_rect(at(row, 16, 0, width.saturating_sub(16), ROW), 0xff1478cc);
            }
            if row.width >= 16 {
                super::icons::draw(frame, AppId::Services, at(row, 3, 2, 16, 16));
            }
            for c in 0..HEADER.len() {
                let cell = layout.cell(c, row.y - list.y, ROW);
                let indent = if c == 0 { 21 } else { 5 };
                text(
                    frame,
                    field(service, c),
                    at(
                        cell,
                        indent,
                        2,
                        cell.width.saturating_sub(indent as u32 + 2),
                        17,
                    ),
                    if active { WHITE } else { BLACK },
                );
            }
        }
        if let Some(scroll) = self.scrollbar(&layout) {
            scroll.draw(frame, false, self.scroll_grab.is_some());
        }
        if b.height >= 20 {
            frame.blend_rect(at(b, 0, b.height as i32 - 20, b.width, 1), BORDER);
        }
        for (i, label) in VIEW_TABS.into_iter().enumerate() {
            let r = view_tab(content, i);
            frame.blend_rect(
                r,
                if i == usize::from(self.standard) {
                    WHITE
                } else {
                    PANEL
                },
            );
            frame.stroke_rounded_rect(r, 0, 1, BORDER);
            text(frame, label, at(r, 6, 1, 34, 18), BLACK);
        }
        if let Some((kind, x, y)) = self.menu {
            let items = self.menu_items(kind);
            if !items.is_empty() {
                let first = menu_item(b, x, y, 0);
                let popup = at(
                    first,
                    -1,
                    -1,
                    first.width + 2,
                    items.len() as u32 * first.height + 2,
                );
                crate::compositor::aero::shadow(frame, popup, 4);
                frame.blend_rect(popup, PANEL);
                frame.stroke_rounded_rect(popup, 0, 1, BORDER);
                for (i, (label, _)) in items.into_iter().enumerate() {
                    let r = menu_item(b, x, y, i);
                    if app.hot == Some(r) {
                        frame.blend_rect(r, 0xffcee4f6);
                    }
                    text(frame, label, at(r, 20, 2, r.width - 20, 18), BLACK);
                }
            }
        }
    }

    pub fn draw_dialog(
        &self,
        app: &ApplicationSession,
        frame: &mut Surface,
        b: Rect,
        fallback: &impl Fn(&mut Surface, &str, Rect, u32),
    ) {
        let font = app.notepad.fonts.get(FONT).ok();
        let text = service_text(font.as_deref(), fallback);
        if let (Some(tab), Some(service)) = (self.property_tab, self.selected_service()) {
            self.draw_properties(frame, b, &text, service, tab);
        }
        if let Some(status) = self.error {
            let r = error_rect(b);
            dialog_chrome(frame, r, &text, "Services");
            let message = if status == nt61_abi::desktop_bridge::STATUS_ACCESS_DENIED {
                String::from("Access is denied.")
            } else if status & 0xffff0000 == 0xc0070000 {
                format!(
                    "Error {}: {}",
                    status & 0xffff,
                    super::task_manager::service_error(status & 0xffff)
                )
            } else {
                format!("The operation failed (0x{status:08X}).")
            };
            text(
                frame,
                &message,
                at(r, 16, 48, r.width.saturating_sub(32), 24),
                BLACK,
            );
            push_button(frame, modal_button(r, 0), &text, "OK");
        }
    }

    fn draw_properties(
        &self,
        frame: &mut Surface,
        b: Rect,
        text: &impl Fn(&mut Surface, &str, Rect, u32),
        service: &Service,
        tab: usize,
    ) {
        let r = properties_rect(b);
        dialog_chrome(
            frame,
            r,
            text,
            &format!("{} Properties (Local Computer)", display(service)),
        );
        for (i, label) in PROPERTY_TABS.into_iter().enumerate() {
            let tab_rect = property_tab(r, i);
            frame.blend_rect(tab_rect, if tab == i { WHITE } else { PANEL });
            frame.stroke_rounded_rect(tab_rect, 0, 1, BORDER);
            text(
                frame,
                label,
                at(tab_rect, 4, 4, tab_rect.width - 6, 17),
                BLACK,
            );
        }
        let panel = at(
            r,
            12,
            53,
            r.width.saturating_sub(24),
            r.height.saturating_sub(95),
        );
        frame.blend_rect(panel, WHITE);
        frame.stroke_rounded_rect(panel, 0, 1, BORDER);
        let config = self.configuration.as_ref();
        match tab {
            0 => {
                let detail = config.map_or("", |config| config.description.as_str());
                let detail = if detail.is_empty() {
                    description(service)
                } else {
                    detail
                };
                for (row, (label, value)) in [
                    ("Service name:", service.name.as_str()),
                    ("Display name:", display(service)),
                    ("Description:", detail),
                    (
                        "Path to executable:",
                        config.map_or("", |c| c.image_path.as_str()),
                    ),
                    ("Startup type:", startup(service)),
                    (
                        "Service status:",
                        if service.state == 1 {
                            "Stopped"
                        } else {
                            state(service)
                        },
                    ),
                ]
                .into_iter()
                .enumerate()
                {
                    let y = 16 + row as i32 * 44;
                    text(frame, label, at(panel, 10, y, 155, 17), BLACK);
                    text(
                        frame,
                        value,
                        at(panel, 10, y + 18, panel.width.saturating_sub(20), 17),
                        BLACK,
                    );
                }
            }
            1 => {
                text(frame, "Log on as:", at(panel, 10, 16, 254, 17), BLACK);
                text(
                    frame,
                    account(service),
                    at(panel, 10, 42, panel.width.saturating_sub(20), 17),
                    BLACK,
                );
            }
            2 => text(
                frame,
                "Unable to query recovery settings.",
                at(panel, 10, 16, 280, 17),
                BLACK,
            ),
            _ => {
                text(
                    frame,
                    "This service depends on the following system components:",
                    at(panel, 10, 16, 280, 17),
                    BLACK,
                );
                if let Some(config) = config {
                    for (i, component) in config
                        .dependencies
                        .lines()
                        .chain(config.groups.lines())
                        .take((panel.height.saturating_sub(59) / 19) as usize)
                        .enumerate()
                    {
                        text(
                            frame,
                            component,
                            at(
                                panel,
                                18,
                                42 + i as i32 * 19,
                                panel.width.saturating_sub(32),
                                18,
                            ),
                            BLACK,
                        );
                    }
                }
            }
        }
        push_button(frame, modal_button(r, 1), text, "OK");
        push_button(frame, modal_button(r, 0), text, "Cancel");
    }
}

fn service_text<'a>(
    font: Option<&'a crate::graphics::font::FontLib>,
    fallback: &'a impl Fn(&mut Surface, &str, Rect, u32),
) -> impl Fn(&mut Surface, &str, Rect, u32) + 'a {
    move |frame, value, bounds, color| {
        if bounds.width == 0 || bounds.height == 0 {
            return;
        }
        if let Some(font) = font {
            crate::control_browser::paint::label(font, frame, value, bounds, color, 12);
        } else {
            fallback(frame, value, bounds, color);
        }
    }
}

fn dialog_chrome(
    frame: &mut Surface,
    r: Rect,
    text: &impl Fn(&mut Surface, &str, Rect, u32),
    caption: &str,
) {
    crate::compositor::aero::shadow(frame, r, 10);
    frame.blend_rect(r, PANEL);
    frame.blend_rect(at(r, 0, 0, r.width, 25), 0xffb6cce2);
    frame.stroke_rounded_rect(r, 4, 1, 0xff61748a);
    text(
        frame,
        caption,
        at(r, 10, 4, r.width.saturating_sub(20), 20),
        BLACK,
    );
}

fn push_button(
    frame: &mut Surface,
    r: Rect,
    text: &impl Fn(&mut Surface, &str, Rect, u32),
    label: &str,
) {
    frame.blend_rect(r, 0xffe4eaf0);
    frame.stroke_rounded_rect(r, 3, 1, 0xff698fae);
    text(frame, label, at(r, 25, 3, 45, 18), BLACK);
}
