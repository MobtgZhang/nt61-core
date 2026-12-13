//! The local Computer Management MMC console and its hosted snap-ins.
use super::{
    device_manager, disk_management, event_viewer, explorer::input, services, view, AppAction,
    AppId, AppState, ApplicationSession,
};
use crate::{
    control_browser::paint::label,
    graphics::{blit::blit_rgba, font::FontLib, Rect, Surface},
};
use alloc::{boxed::Box, vec::Vec};

pub const TITLE: &str = "Computer Management";
pub const FONT: &[u8] = crate::graphics::font::UI_FONT;
const TREE_ICONS: &[u8] = include_bytes!("resources/tree.rgba");
const TOOLBAR: &[u8] = include_bytes!("resources/toolbar.rgba");
pub(super) fn draw_toolbar(frame: &mut Surface, bar: Rect) {
    blit_rgba(frame, TOOLBAR, 166 * 4, at(bar, 1, 0, 166, 22));
}
const MENUS: [&str; 4] = ["File", "Action", "View", "Help"];
const INK: u32 = 0xff000000;
const PAPER: u32 = 0xffffffff;
const BORDER: u32 = 0xff858585;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Node {
    #[default]
    Root,
    System,
    Scheduler,
    Events,
    CustomViews,
    WindowsLogs,
    Channel(usize),
    ApplicationsLogs,
    Subscriptions,
    Shares,
    Users,
    Performance,
    Devices,
    Storage,
    Disks,
    ServicesGroup,
    Services,
    Wmi,
}

impl Node {
    fn title(self) -> &'static str {
        match self {
            Self::Root => "Computer Management (Local)",
            Self::System => "System Tools",
            Self::Scheduler => "Task Scheduler",
            Self::Events => "Event Viewer",
            Self::CustomViews => "Custom Views",
            Self::WindowsLogs => "Windows Logs",
            Self::Channel(index) => event_viewer::CHANNELS[index],
            Self::ApplicationsLogs => "Applications and Services Logs",
            Self::Subscriptions => "Subscriptions",
            Self::Shares => "Shared Folders",
            Self::Users => "Local Users and Groups",
            Self::Performance => "Performance",
            Self::Devices => "Device Manager",
            Self::Storage => "Storage",
            Self::Disks => "Disk Management",
            Self::ServicesGroup => "Services and Applications",
            Self::Services => "Services",
            Self::Wmi => "WMI Control",
        }
    }

    fn children(self) -> &'static [Self] {
        match self {
            Self::Root => &[Self::System, Self::Storage, Self::ServicesGroup],
            Self::System => &[
                Self::Scheduler,
                Self::Events,
                Self::Shares,
                Self::Users,
                Self::Performance,
                Self::Devices,
            ],
            Self::Events => &[
                Self::CustomViews,
                Self::WindowsLogs,
                Self::ApplicationsLogs,
                Self::Subscriptions,
            ],
            Self::WindowsLogs => &[
                Self::Channel(0),
                Self::Channel(1),
                Self::Channel(2),
                Self::Channel(3),
                Self::Channel(4),
            ],
            Self::Storage => &[Self::Disks],
            Self::ServicesGroup => &[Self::Services, Self::Wmi],
            _ => &[],
        }
    }

    fn event_command(self) -> Option<event_viewer::Command> {
        match self {
            Self::Events => Some(event_viewer::Command::Overview),
            Self::WindowsLogs => Some(event_viewer::Command::WindowsLogs),
            Self::Channel(index) => Some(event_viewer::Command::Channel(index)),
            _ => None,
        }
    }

    fn icon(self, frame: &mut Surface, bounds: Rect) {
        let index = match self {
            Self::Root => 0,
            Self::System => 1,
            Self::Scheduler => 2,
            Self::Events | Self::Channel(_) => 3,
            Self::Shares | Self::CustomViews | Self::WindowsLogs | Self::ApplicationsLogs => 4,
            Self::Users => 5,
            Self::Performance => 6,
            Self::Devices => 7,
            Self::Storage => 8,
            Self::Disks => 9,
            Self::ServicesGroup | Self::Wmi | Self::Subscriptions => 10,
            Self::Services => return super::icons::draw(frame, AppId::Services, bounds),
        };
        let start = index * 16 * 16 * 4;
        blit_rgba(frame, &TREE_ICONS[start..][..16 * 16 * 4], 16 * 4, bounds);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Command {
    Close,
    Refresh,
    Rescan,
    ToggleTree,
    ToggleActions,
    Help,
}

struct Layout {
    tree: Rect,
    center: Rect,
    actions: Rect,
    status: Rect,
}

impl Layout {
    fn new(b: Rect, hide_tree: bool, hide_actions: bool) -> Self {
        let content_height = b.height.saturating_sub(73);
        let tree = if hide_tree { 0 } else { 190.min(b.width / 3) };
        let actions = if hide_actions {
            0
        } else {
            188.min(b.width / 4)
        };
        let center_left = if hide_tree { 2 } else { tree + 5 };
        let center_right = b
            .width
            .saturating_sub(if hide_actions { 2 } else { actions + 6 });
        Self {
            tree: at(b, 2, 53, tree, content_height),
            center: at(
                b,
                center_left as i32,
                53,
                center_right.saturating_sub(center_left),
                content_height,
            ),
            actions: at(
                b,
                b.width.saturating_sub(actions + 2) as i32,
                53,
                actions,
                content_height,
            ),
            status: at(b, 0, 53 + content_height as i32, b.width, 20),
        }
    }

    // The child layout uses its normal coordinates. Only its result pane is
    // visible below the shared MMC toolbar and above the shared status bar.
    fn child(&self, node: Node) -> (Rect, Rect) {
        let pane = self.center;
        if node.event_command().is_some() && self.actions.width != 0 {
            let width = (self.actions.x - pane.x).max(0) as u32 + self.actions.width;
            return (
                at(pane, -5, -52, width + 7, pane.height + 73),
                at(pane, 0, 0, width, pane.height),
            );
        }
        match node {
            Node::Disks => (at(pane, -2, -53, pane.width + 4, pane.height + 72), pane),
            Node::Devices => (at(pane, 0, -54, pane.width, pane.height + 74), pane),
            Node::Services => (at(pane, 0, -53, pane.width, pane.height + 76), pane),
            _ => (at(pane, -5, -52, pane.width + 8, pane.height + 73), pane),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Console {
    selected: Node,
    expanded: Vec<Node>,
    history: Vec<Node>,
    history_index: usize,
    hide_tree: bool,
    hide_actions: bool,
    tree_offset: usize,
    tree_focus: bool,
    list_selection: Option<usize>,
    list_click: Option<(usize, u64)>,
    menu: Option<usize>,
    menu_row: usize,
    more_actions: bool,
    disks: Option<disk_management::Manager>,
    events: Option<event_viewer::Viewer>,
    services: Option<services::Console>,
    devices: Option<Box<ApplicationSession>>,
}

impl Default for Console {
    fn default() -> Self {
        Self {
            selected: Node::Root,
            expanded: alloc::vec![Node::Root, Node::System, Node::Storage],
            history: alloc::vec![Node::Root],
            history_index: 0,
            hide_tree: false,
            hide_actions: false,
            tree_offset: 0,
            tree_focus: true,
            list_selection: None,
            list_click: None,
            menu: None,
            menu_row: 0,
            more_actions: false,
            disks: None,
            events: None,
            services: None,
            devices: None,
        }
    }
}

impl Console {
    fn layout(&self, body: Rect) -> Layout {
        Layout::new(body, self.hide_tree, self.hide_actions)
    }

    fn show(&mut self, node: Node) {
        self.selected = node;
        self.list_selection = None;
        self.list_click = None;
        self.menu = None;
        self.more_actions = false;
        if let Some(command) = node.event_command() {
            let viewer = self.events.get_or_insert_with(|| {
                let mut viewer = event_viewer::Viewer::default();
                viewer.embedded(self.hide_actions);
                viewer.refresh();
                viewer
            });
            viewer.execute(command);
        }
        match node {
            Node::Disks if self.disks.is_none() => {
                let mut manager = disk_management::Manager::default();
                manager.refresh(false);
                self.disks = Some(manager);
            }
            Node::Devices if self.devices.is_none() => {
                let mut app = Box::new(ApplicationSession::new(0, AppId::DeviceManager, 0));
                if let AppState::DeviceManager(manager) = &mut app.state {
                    manager.refresh();
                }
                self.devices = Some(app);
            }
            Node::Services if self.services.is_none() => {
                let mut console = services::Console::default();
                console.embedded();
                console.refresh();
                self.services = Some(console);
            }
            _ => {}
        }
    }

    fn navigate(&mut self, node: Node) {
        if self.selected == node {
            return;
        }
        self.history.truncate(self.history_index + 1);
        self.history.push(node);
        self.history_index += 1;
        self.show(node);
    }

    fn history(&mut self, step: isize) {
        let next = self
            .history_index
            .saturating_add_signed(step)
            .min(self.history.len() - 1);
        if self.history_index != next {
            self.history_index = next;
            self.show(self.history[next]);
        }
    }

    fn toggle(&mut self, node: Node) {
        if let Some(index) = self.expanded.iter().position(|row| node == *row) {
            self.expanded.remove(index);
            if !self.rows().iter().any(|(row, _)| *row == self.selected) {
                self.navigate(node);
            }
        } else if !node.children().is_empty() {
            self.expanded.push(node);
        }
    }

    fn rows(&self) -> Vec<(Node, i32)> {
        fn add(rows: &mut Vec<(Node, i32)>, expanded: &[Node], node: Node, depth: i32) {
            rows.push((node, depth));
            if expanded.contains(&node) {
                for &child in node.children() {
                    add(rows, expanded, child, depth + 1);
                }
            }
        }
        let mut rows = Vec::new();
        add(&mut rows, &self.expanded, Node::Root, 0);
        rows
    }

    fn menu_items(&self, index: usize) -> &'static [(&'static str, Command)] {
        match index {
            0 => &[("Exit", Command::Close)],
            1 if self.selected == Node::Disks => &[
                ("Refresh", Command::Refresh),
                ("Rescan Disks", Command::Rescan),
                ("Help", Command::Help),
            ],
            1 => &[("Refresh", Command::Refresh), ("Help", Command::Help)],
            2 => &[
                ("Console Tree", Command::ToggleTree),
                ("Action Pane", Command::ToggleActions),
            ],
            _ => &[("Help Topics", Command::Help)],
        }
    }

    fn execute(&mut self, command: Command, body: Rect) -> AppAction {
        match command {
            Command::Close => return AppAction::Close,
            Command::Help => return AppAction::Launch(AppId::Help),
            Command::ToggleTree => {
                self.hide_tree = !self.hide_tree;
                if self.hide_tree {
                    self.tree_focus = false;
                }
            }
            Command::ToggleActions => {
                self.hide_actions = !self.hide_actions;
                if let Some(viewer) = &mut self.events {
                    viewer.embedded(self.hide_actions);
                }
            }
            Command::Refresh | Command::Rescan => {
                let (child, _) = self.layout(body).child(self.selected);
                match self.selected {
                    Node::Disks => {
                        if let Some(manager) = &mut self.disks {
                            manager.refresh(command == Command::Rescan);
                        }
                    }
                    Node::Devices => {
                        if let Some(app) = &mut self.devices {
                            return device_manager::execute(
                                app,
                                device_manager::Command::Refresh,
                                child,
                            );
                        }
                    }
                    Node::Services => {
                        if let Some(console) = &mut self.services {
                            console.refresh();
                        }
                    }
                    node if node.event_command().is_some() => {
                        if let Some(viewer) = &mut self.events {
                            return viewer.execute(event_viewer::Command::Refresh);
                        }
                    }
                    _ => {}
                }
            }
        }
        AppAction::None
    }

    pub fn captures_pointer(&self) -> bool {
        match self.selected {
            Node::Devices => self.devices.as_ref().is_some_and(|app|
                matches!(&app.state, AppState::DeviceManager(manager) if manager.captures_pointer())
            ),
            Node::Disks => self.disks.as_ref().is_some_and(disk_management::Manager::captures_pointer),
            Node::Services => self.services.as_ref().is_some_and(|console| console.scroll_grab.is_some()),
            _ => false,
        }
    }

    pub fn wheel(&mut self, body: Rect, x: i32, y: i32, delta: i32) -> bool {
        let layout = self.layout(body);
        if layout.tree.contains(x, y) {
            self.tree_offset = self
                .tree_offset
                .saturating_add_signed(-(delta as isize) * 3)
                .min(
                    self.rows()
                        .len()
                        .saturating_sub((layout.tree.height / 20) as usize),
                );
            return true;
        }
        let (child, clip) = layout.child(self.selected);
        if !clip.contains(x, y) {
            return false;
        }
        match self.selected {
            Node::Disks => self
                .disks
                .as_mut()
                .is_some_and(|m| m.wheel(child, x, y, delta)),
            Node::Devices => {
                if let Some(AppState::DeviceManager(manager)) =
                    self.devices.as_mut().map(|a| &mut a.state)
                {
                    manager.scroll(delta, child);
                }
                true
            }
            Node::Services => self
                .services
                .as_mut()
                .is_some_and(|s| s.wheel(child, delta)),
            node if node.event_command().is_some() => self
                .events
                .as_mut()
                .is_some_and(|e| e.wheel(child, x, y, delta)),
            _ => false,
        }
    }

    pub fn key(&mut self, body: Rect, key: u8) -> AppAction {
        let layout = self.layout(body);
        if self.selected == Node::Services {
            if let Some(console) = self
                .services
                .as_mut()
                .filter(|console| console.has_dialog())
            {
                let action = console.key(key);
                return service_action(console, action);
            }
        }
        let menu = match key {
            input::ALT_FILE => Some(0),
            input::ALT_ACTION => Some(1),
            input::ALT_VIEW => Some(2),
            input::ALT_HELP => Some(3),
            _ => None,
        };
        if let Some(index) = menu {
            self.menu = Some(index);
            self.menu_row = 0;
            self.more_actions = false;
            return AppAction::None;
        }
        if let Some(index) = self.menu {
            let items = self.menu_items(index);
            match key {
                27 => self.menu = None,
                input::UP => self.menu_row = (self.menu_row + items.len() - 1) % items.len(),
                input::DOWN => self.menu_row = (self.menu_row + 1) % items.len(),
                input::LEFT | input::RIGHT => {
                    let step = if key == input::LEFT {
                        MENUS.len() - 1
                    } else {
                        1
                    };
                    self.menu = Some((index + step) % MENUS.len());
                    self.menu_row = 0;
                }
                13 => {
                    self.menu = None;
                    return self.execute(items[self.menu_row].1, body);
                }
                _ if key.is_ascii_alphabetic() => {
                    let accelerator = [key.to_ascii_uppercase(), b')'];
                    if let Some(&(_, command)) = items
                        .iter()
                        .find(|(label, _)| label.as_bytes().ends_with(&accelerator))
                    {
                        self.menu = None;
                        return self.execute(command, body);
                    }
                }
                _ => {}
            }
            return AppAction::None;
        }
        if matches!(key, 9 | input::SHIFT_TAB) {
            self.tree_focus = !self.hide_tree && !self.tree_focus;
            return AppAction::None;
        }
        if key == input::REFRESH {
            return self.execute(Command::Refresh, body);
        }
        if key == 27 && core::mem::take(&mut self.more_actions) {
            return AppAction::None;
        }
        let (child, _) = layout.child(self.selected);
        if !self.tree_focus {
            match self.selected {
                Node::Disks => {
                    return self
                        .disks
                        .as_mut()
                        .map_or(AppAction::None, |m| m.key(child, key))
                }
                Node::Devices => {
                    if let Some(app) = &mut self.devices {
                        if let AppState::DeviceManager(manager) = &mut app.state {
                            manager.viewport = child;
                        }
                        return device_manager::key(app, key);
                    }
                }
                Node::Services => {
                    if let Some(console) = &mut self.services {
                        let action = console.key(key);
                        return service_action(console, action);
                    }
                }
                node if node.event_command().is_some() => {
                    if let Some(viewer) = &mut self.events {
                        viewer.update_layout(child);
                        return viewer.key(key);
                    }
                }
                _ => {}
            }
        }
        let rows = self.rows();
        let index = rows
            .iter()
            .position(|(node, _)| *node == self.selected)
            .unwrap_or(0);
        match key {
            input::UP => self.navigate(rows[index.saturating_sub(1)].0),
            input::DOWN => self.navigate(rows[(index + 1).min(rows.len() - 1)].0),
            input::LEFT if self.expanded.contains(&self.selected) => self.toggle(self.selected),
            input::LEFT if rows[index].1 > 0 => {
                if let Some((node, _)) = rows[..index]
                    .iter()
                    .rev()
                    .find(|(_, depth)| *depth < rows[index].1)
                {
                    self.navigate(*node);
                }
            }
            input::RIGHT
                if self.expanded.contains(&self.selected)
                    && !self.selected.children().is_empty() =>
            {
                self.navigate(self.selected.children()[0]);
            }
            input::RIGHT | 13 => self.toggle(self.selected),
            _ => {}
        }
        let row = self
            .rows()
            .iter()
            .position(|(node, _)| *node == self.selected)
            .unwrap_or(0);
        let visible = ((layout.tree.height / 20) as usize).max(1);
        self.tree_offset = self
            .tree_offset
            .min(row)
            .max((row + 1).saturating_sub(visible));
        AppAction::None
    }

    pub fn pointer(
        &mut self,
        body: Rect,
        x: i32,
        y: i32,
        down: bool,
        held: bool,
        right: bool,
        now: u64,
    ) -> (bool, AppAction) {
        let layout = self.layout(body);
        let (child, clip) = layout.child(self.selected);
        if self.selected == Node::Services {
            if let Some(console) = self
                .services
                .as_mut()
                .filter(|console| console.has_dialog())
            {
                if down {
                    let action = console.click(body, x, y, right, now);
                    return (true, service_action(console, action));
                }
                return (false, AppAction::None);
            }
        }
        if self.captures_pointer() {
            return self.child_pointer(child, x, y, down, held, right, now);
        }
        if down && body.contains(x, y) {
            if let Some(index) = self.menu.take() {
                if let Some(command) =
                    menu_pick(menu_popup(body, index), self.menu_items(index), x, y)
                {
                    return (true, self.execute(command, body));
                }
                if y >= body.y + 23 {
                    return (true, AppAction::None);
                }
            }
            if core::mem::take(&mut self.more_actions) {
                if let Some(command) =
                    menu_pick(more_menu(layout.actions), self.menu_items(1), x, y)
                {
                    return (true, self.execute(command, body));
                }
                return (true, AppAction::None);
            }
            if (body.y..body.y + 23).contains(&y) {
                self.menu = (0..MENUS.len()).find(|&i| menu_button(body, i).contains(x, y));
                self.menu_row = 0;
                return (true, AppAction::None);
            }
            if (body.y + 24..body.y + 46).contains(&y) {
                let action = match x - body.x {
                    4..=24 => {
                        self.history(-1);
                        AppAction::None
                    }
                    25..=47 => {
                        self.history(1);
                        AppAction::None
                    }
                    58..=81 => self.execute(Command::ToggleTree, body),
                    90..=112 => self.execute(Command::Refresh, body),
                    119..=140 => self.execute(Command::Help, body),
                    143..=164 => self.execute(Command::ToggleActions, body),
                    _ => AppAction::None,
                };
                return (true, action);
            }
            if layout.tree.contains(x, y) {
                let index = self.tree_offset + ((y - layout.tree.y - 1).max(0) / 20) as usize;
                if let Some(&(node, depth)) = self.rows().get(index) {
                    self.tree_focus = true;
                    if x < layout.tree.x + 2 + depth * 19 {
                        self.toggle(node);
                    } else {
                        self.navigate(node);
                    }
                }
                return (true, AppAction::None);
            }
            if layout.actions.contains(x, y) && self.selected.event_command().is_none() {
                self.more_actions = at(
                    layout.actions,
                    1,
                    47,
                    layout.actions.width.saturating_sub(2),
                    23,
                )
                .contains(x, y);
                return (true, AppAction::None);
            }
            if clip.contains(x, y) {
                self.tree_focus = false;
                if !matches!(self.selected, Node::Disks | Node::Devices | Node::Services)
                    && self.selected.event_command().is_none()
                    && y >= layout.center.y + 24
                {
                    let index = ((y - layout.center.y - 24) / 20) as usize;
                    if let Some(&node) = self.selected.children().get(index) {
                        if self.list_click.is_some_and(|(old, when)| {
                            old == index && now.saturating_sub(when) <= 500
                        }) {
                            if !self.expanded.contains(&self.selected) {
                                self.expanded.push(self.selected);
                            }
                            self.navigate(node);
                        } else {
                            self.list_selection = Some(index);
                            self.list_click = Some((index, now));
                        }
                        return (true, AppAction::None);
                    }
                    self.list_selection = None;
                }
            }
        }
        if clip.contains(x, y) {
            return self.child_pointer(child, x, y, down, held, right, now);
        }
        (down && body.contains(x, y), AppAction::None)
    }

    fn child_pointer(
        &mut self,
        child: Rect,
        x: i32,
        y: i32,
        down: bool,
        held: bool,
        right: bool,
        now: u64,
    ) -> (bool, AppAction) {
        match self.selected {
            Node::Disks => {
                if let Some(manager) = &mut self.disks {
                    if !right && manager.pointer(child, x, y, down, held) {
                        return (true, AppAction::None);
                    }
                    if down {
                        return (true, manager.click(child, x, y, right));
                    }
                }
            }
            Node::Devices => {
                if let Some(app) = &mut self.devices {
                    app.input_time = now;
                    return device_manager::pointer(app, child, x, y, down, held, right);
                }
            }
            Node::Services => {
                if let Some(console) = &mut self.services {
                    if !right && console.pointer_scroll(child, x, y, down, held) {
                        return (true, AppAction::None);
                    }
                    if down {
                        let action = console.click(child, x, y, right, now);
                        return (true, service_action(console, action));
                    }
                }
            }
            node if down && node.event_command().is_some() => {
                if let Some(viewer) = &mut self.events {
                    viewer.update_layout(child);
                    let command = viewer.buttons(child).into_iter().rev().find_map(|button| {
                        if button.bounds.contains(x, y) {
                            if let view::Command::EventViewer(command) = button.command {
                                return Some(command);
                            }
                        }
                        None
                    });
                    if let Some(command) = command {
                        return (true, viewer.execute(command));
                    }
                }
            }
            _ => {}
        }
        (down, AppAction::None)
    }

    pub fn draw(
        &self,
        app: &ApplicationSession,
        frame: &mut Surface,
        body: Rect,
        fallback: &impl Fn(&mut Surface, &str, Rect, u32),
    ) {
        let Ok(font) = app.notepad.fonts.get(FONT) else {
            return;
        };
        let layout = self.layout(body);
        frame.blend_rect(body, 0xfff0f0f0);
        for y in 0..46 {
            let on_toolbar = y >= 24;
            let shade = if on_toolbar {
                243 - (y - 24)
            } else {
                240 - y / 3
            };
            let color = 0xff00_0000 | ((shade - 7) << 16) | (shade << 8) | (shade + 8);
            frame.fill_rect(body.x, body.y + y as i32, body.width, 1, color);
        }
        for y in [23, 46] {
            frame.fill_rect(body.x, body.y + y, body.width, 1, 0xffaab2c1);
        }
        for (i, text) in MENUS.iter().enumerate() {
            let button = menu_button(body, i);
            if self.menu == Some(i) {
                frame.blend_rect(button, 0xffd6e6fb);
            }
            label(&font, frame, text, at(button, 7, 1, 50, 21), INK, 12);
        }
        draw_toolbar(frame, at(body, 0, 24, body.width, 22));
        for pane in [layout.tree, layout.center, layout.actions, layout.status] {
            if pane.width > 0 {
                frame.blend_rect(
                    pane,
                    if pane == layout.status {
                        0xfff0f0f0
                    } else {
                        PAPER
                    },
                );
                frame.stroke_rounded_rect(pane, 0, 1, BORDER);
            }
        }
        self.draw_tree(frame, layout.tree, &font);
        let (child, clip) = layout.child(self.selected);
        let previous = frame.drawing_bounds();
        if let Some(visible) = previous.intersection(&clip) {
            frame.set_draw_clip(Some(visible));
            match self.selected {
                Node::Disks => {
                    if let (Some(manager), Ok(font)) =
                        (&self.disks, app.notepad.fonts.get(disk_management::FONT))
                    {
                        manager.draw(frame, child, &font);
                    }
                }
                Node::Devices => {
                    if let Some(device) = &self.devices {
                        device_manager::draw(
                            device,
                            frame,
                            child,
                            &|frame, text, bounds, color| {
                                label(&font, frame, text, bounds, color, 12);
                            },
                        );
                    }
                }
                Node::Services => {
                    if let Some(console) = &self.services {
                        console.draw_content(app, frame, child, fallback);
                    }
                }
                node if node.event_command().is_some() => {
                    if let (Some(viewer), Ok(font)) =
                        (&self.events, app.notepad.fonts.get(event_viewer::FONT))
                    {
                        viewer.draw(frame, child, &font, None);
                    }
                }
                _ => self.draw_list(frame, layout.center, &font),
            }
            frame.set_draw_clip(Some(previous));
        }
        if layout.actions.width > 0 && self.selected.event_command().is_none() {
            self.draw_actions(frame, layout.actions, &font);
        }
        if self.selected == Node::Services {
            if let Some(console) = self
                .services
                .as_ref()
                .filter(|console| console.has_dialog())
            {
                console.draw_dialog(app, frame, body, fallback);
            }
        }
        if let Some(index) = self.menu {
            draw_menu(
                frame,
                &font,
                menu_popup(body, index),
                self.menu_items(index),
                Some(self.menu_row),
            );
        }
        if self.more_actions {
            draw_menu(
                frame,
                &font,
                more_menu(layout.actions),
                self.menu_items(1),
                None,
            );
        }
    }

    fn draw_tree(&self, frame: &mut Surface, tree: Rect, font: &FontLib) {
        let previous = frame.drawing_bounds();
        let Some(clip) = previous.intersection(&tree) else {
            return;
        };
        frame.set_draw_clip(Some(clip));
        for (i, (node, depth)) in self.rows().into_iter().skip(self.tree_offset).enumerate() {
            let y = 2 + i as i32 * 20;
            if y + 18 > tree.height as i32 {
                break;
            }
            let x = 3 + depth * 19;
            let width = tree.width.saturating_sub(x as u32 + 3);
            if node == self.selected {
                let highlight = at(
                    tree,
                    x,
                    y,
                    (19 + node.title().chars().count() as u32 * 12).min(width),
                    19,
                );
                frame.blend_rect(
                    highlight,
                    if self.tree_focus {
                        0xffe2f2fc
                    } else {
                        0xffeeeeee
                    },
                );
                frame.stroke_rounded_rect(highlight, 1, 1, 0xff87b3eb);
            }
            if !node.children().is_empty() && node != Node::Root {
                let (left, top) = (tree.x + x - 13, tree.y + y + 6);
                if self.expanded.contains(&node) {
                    for row in 0..5 {
                        frame.fill_rect(left + 4 - row, top + row, (row + 1) as u32, 1, 0xff444444);
                    }
                } else {
                    for row in 0..9i32 {
                        let edge = 4 - (row - 4).abs();
                        frame.fill_rect(left, top - 2 + row, 1, 1, 0xff888888);
                        frame.fill_rect(left + edge, top - 2 + row, 1, 1, 0xff888888);
                    }
                }
            }
            node.icon(frame, at(tree, x, y + 1, 16, 16));
            label(
                font,
                frame,
                node.title(),
                at(tree, x + 19, y, width.saturating_sub(19), 19),
                INK,
                12,
            );
        }
        frame.set_draw_clip(Some(previous));
    }

    fn draw_list(&self, frame: &mut Surface, pane: Rect, font: &FontLib) {
        frame.blend_rect(at(pane, 1, 1, pane.width.saturating_sub(2), 22), 0xfff6f6f6);
        frame.fill_rect(
            pane.x + 1,
            pane.y + 23,
            pane.width.saturating_sub(2),
            1,
            0xffd7d7d7,
        );
        label(
            font,
            frame,
            "Name",
            at(pane, 8, 2, pane.width.saturating_sub(9), 20),
            INK,
            12,
        );
        for (i, &node) in self.selected.children().iter().enumerate() {
            let y = 25 + i as i32 * 20;
            if self.list_selection == Some(i) {
                frame.blend_rect(at(pane, 4, y, pane.width.saturating_sub(8), 20), 0xffe1f1fb);
            }
            node.icon(frame, at(pane, 6, y + 2, 16, 16));
            label(
                font,
                frame,
                node.title(),
                at(pane, 25, y, pane.width.saturating_sub(27), 20),
                INK,
                12,
            );
        }
    }

    fn draw_actions(&self, frame: &mut Surface, pane: Rect, font: &FontLib) {
        let width = pane.width.saturating_sub(2);
        frame.blend_rect(at(pane, 1, 1, width, 20), 0xfff1f1f1);
        label(
            font,
            frame,
            "Actions",
            at(pane, 6, 1, width.saturating_sub(5), 20),
            INK,
            12,
        );
        frame.blend_rect(at(pane, 1, 21, width, 26), 0xffa8c4e1);
        label(
            font,
            frame,
            self.selected.title(),
            at(pane, 7, 22, width.saturating_sub(22), 23),
            INK,
            12,
        );
        let x = pane.x + pane.width as i32 - 12;
        for row in 0..5 {
            frame.fill_rect(x - row, pane.y + 31 + row, (row * 2 + 1) as u32, 1, INK);
        }
        label(
            font,
            frame,
            "More Actions",
            at(pane, 31, 48, width.saturating_sub(45), 21),
            INK,
            12,
        );
        for row in 0..9i32 {
            frame.fill_rect(
                x - 1,
                pane.y + 54 + row,
                (5 - (row - 4).abs()) as u32,
                1,
                INK,
            );
        }
    }
}

fn service_action(console: &mut services::Console, action: AppAction) -> AppAction {
    if let AppAction::ServiceConsole(request) = action {
        console.handle(request);
        return AppAction::None;
    }
    action
}

fn at(b: Rect, x: i32, y: i32, width: u32, height: u32) -> Rect {
    Rect::new(b.x + x, b.y + y, width, height)
}

fn menu_button(body: Rect, index: usize) -> Rect {
    at(body, 2 + index as i32 * 56, 0, 56, 23)
}

fn menu_popup(body: Rect, index: usize) -> Rect {
    at(body, 2 + index as i32 * 56, 22, 173, 0)
}

fn more_menu(actions: Rect) -> Rect {
    at(actions, (actions.width as i32 - 174).max(0), 68, 173, 0)
}

fn menu_pick(bounds: Rect, items: &[(&str, Command)], x: i32, y: i32) -> Option<Command> {
    let popup = Rect::new(
        bounds.x,
        bounds.y,
        bounds.width,
        items.len() as u32 * 22 + 4,
    );
    if popup.contains(x, y) && y >= popup.y + 2 {
        return items
            .get(((y - popup.y - 2) / 22) as usize)
            .map(|(_, command)| *command);
    }
    None
}

fn draw_menu(
    frame: &mut Surface,
    font: &FontLib,
    bounds: Rect,
    items: &[(&str, Command)],
    selected: Option<usize>,
) {
    let popup = Rect::new(
        bounds.x,
        bounds.y,
        bounds.width,
        items.len() as u32 * 22 + 4,
    );
    frame.blend_rect(popup, 0xfff0f0f0);
    frame.stroke_rounded_rect(popup, 0, 1, BORDER);
    frame.blend_rect(at(popup, 26, 1, 1, popup.height - 2), 0xffd8d8d8);
    for (i, &(text, _)) in items.iter().enumerate() {
        if selected == Some(i) {
            let row = at(popup, 2, 2 + i as i32 * 22, popup.width - 4, 22);
            frame.blend_rect(row, 0xffcee4f6);
            frame.stroke_rounded_rect(row, 2, 1, 0xff8ebbe6);
        }
        label(
            font,
            frame,
            text,
            at(popup, 32, 3 + i as i32 * 22, popup.width - 36, 21),
            INK,
            12,
        );
    }
}
