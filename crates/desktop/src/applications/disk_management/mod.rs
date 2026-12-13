//! The local Disk Management snap-in.
mod volume;

use super::{explorer::input, AppAction, AppId};
use crate::{
    control_browser::paint::label,
    graphics::{blit::blit_rgba, font::FontLib, Rect, Surface},
};
use alloc::{format, string::String, vec::Vec};
use nt61_abi::session_bridge::DISK_MANAGEMENT;
use volume::{capacity, Disk, Partition, Region, Selection};

pub const TITLE: &str = "Disk Management";
pub const FONT: &[u8] = crate::graphics::font::UI_FONT;
const MENU: [&str; 4] = ["File", "Action", "View", "Help"];
const COLUMNS: [(&str, u32); 9] = [
    ("Volume", 129),
    ("Layout", 76),
    ("Type", 68),
    ("File System", 86),
    ("Status", 77),
    ("Capacity", 96),
    ("Free Space", 66),
    ("% Free", 68),
    ("Fault Tolerance", 56),
];
const TABLE_WIDTH: u32 = 722;
const HEAD: u32 = 21;
const ROW: u32 = 18;
const DISK_ROW: u32 = 114;
const TEXT: u32 = 0xff141414;
const GRAY: u32 = 0xffeeeeee;
const BORDER: u32 = 0xff858585;
const BLUE: u32 = 0xff000080;
const SELECT: u32 = 0xff3399ff;
const DRIVE: &[u8] = include_bytes!("../explorer/resources/shell/drive-16.rgba");
const TOOLBAR: &[u8] = include_bytes!("resources/toolbar.rgba");

#[derive(Clone, Copy)]
enum Action {
    Exit,
    Refresh,
    Rescan,
    Help,
}

const FILE_MENU: &[(&str, Option<Action>)] = &[("Exit", Some(Action::Exit))];
const ACTION_MENU: &[(&str, Option<Action>)] = &[
    ("Refresh", Some(Action::Refresh)),
    ("Rescan Disks", Some(Action::Rescan)),
    ("Create VHD", None),
    ("Attach VHD", None),
    ("All Tasks", None),
    ("Help", Some(Action::Help)),
];
const VIEW_MENU: &[(&str, Option<Action>)] =
    &[("Top", None), ("Bottom", None), ("Settings...", None)];
const HELP_MENU: &[(&str, Option<Action>)] = &[("Help Topics", Some(Action::Help))];
const MENUS: [&[(&str, Option<Action>)]; 4] = [FILE_MENU, ACTION_MENU, VIEW_MENU, HELP_MENU];

struct Layout {
    menu: Rect,
    toolbar: Rect,
    table: Rect,
    hscroll: Rect,
    map: Rect,
    legend: Rect,
    status: Rect,
}

impl Layout {
    fn new(b: Rect, fraction: u32) -> Self {
        let available = b.height.saturating_sub(88);
        let top = available * fraction / 100;
        let map = available.saturating_sub(top);
        let width = b.width.saturating_sub(4);
        Self {
            menu: at(b, 0, 0, b.width, 22),
            toolbar: at(b, 0, 22, b.width, 26),
            table: at(b, 2, 53, width, top),
            hscroll: at(b, 2, 53 + top as i32, width, 16),
            map: at(b, 2, 74 + top as i32, width, map.saturating_sub(23)),
            legend: at(b, 2, 51 + available as i32, width, 16),
            status: at(b, 0, 70 + available as i32, b.width, 19),
        }
    }

    fn horizontal_limit(&self) -> u32 {
        TABLE_WIDTH.saturating_sub(self.table.width)
    }

    fn table_rows(&self) -> usize {
        self.table.height.saturating_sub(HEAD).div_ceil(ROW) as usize
    }

    fn disk_scroll_limit(&self, count: usize) -> u32 {
        (count as u32 * DISK_ROW).saturating_sub(self.map.height)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Manager {
    disks: Vec<Disk>,
    selected: Option<Selection>,
    sort: Option<usize>,
    reverse: bool,
    scroll_x: u32,
    scroll_rows: usize,
    scroll_map: u32,
    menu: Option<usize>,
    error: Option<u32>,
    split: Option<u32>,
    split_drag: bool,
}

impl Manager {
    pub fn refresh(&mut self, rescan: bool) {
        let request = if rescan { "rescan" } else { "" };
        match crate::platform::services::transfer(DISK_MANAGEMENT, request, &[]).and_then(|bytes| {
            volume::decode(&bytes).ok_or(nt61_abi::desktop_bridge::STATUS_INVALID_PARAMETER)
        }) {
            Ok(disks) => {
                self.disks = disks;
                self.error = None;
                if !self.rows().iter().any(|row| Some(row.0) == self.selected) {
                    self.selected = self.rows().first().map(|row| row.0);
                }
            }
            Err(code) => self.error = Some(code),
        }
    }

    fn rows(&self) -> Vec<(Selection, &Partition)> {
        let mut rows: Vec<_> = self
            .disks
            .iter()
            .flat_map(|d| {
                d.partitions
                    .iter()
                    .filter(|p| p.is_volume())
                    .map(move |p| ((d.index, p.number), p))
            })
            .collect();
        if let Some(column) = self.sort {
            rows.sort_by(|a, b| {
                let (a, b) = (a.1, b.1);
                let order = match column {
                    0 => a.title().cmp(&b.title()),
                    3 => a.filesystem.cmp(&b.filesystem),
                    4 => a.status().cmp(&b.status()),
                    5 => a.length.cmp(&b.length),
                    6 => a.free.cmp(&b.free),
                    7 => percent(a).cmp(&percent(b)),
                    _ => core::cmp::Ordering::Equal,
                };
                if self.reverse {
                    order.reverse()
                } else {
                    order
                }
            });
        }
        rows
    }

    fn layout(&self, body: Rect) -> Layout {
        Layout::new(body, self.split.unwrap_or(46))
    }

    pub fn key(&mut self, body: Rect, key: u8) -> AppAction {
        let layout = self.layout(body);
        match key {
            input::REFRESH => self.refresh(false),
            input::HELP => return AppAction::Launch(AppId::Help),
            input::ALT_FILE => self.menu = Some(0),
            input::ALT_ACTION => self.menu = Some(1),
            input::ALT_VIEW => self.menu = Some(2),
            input::ALT_HELP => self.menu = Some(3),
            27 => self.menu = None,
            input::UP | input::DOWN | input::HOME | input::END => {
                let rows = self.rows();
                let here = rows
                    .iter()
                    .position(|row| Some(row.0) == self.selected)
                    .unwrap_or(0);
                let next = match key {
                    input::UP => here.saturating_sub(1),
                    input::DOWN => (here + 1).min(rows.len().saturating_sub(1)),
                    input::END => rows.len().saturating_sub(1),
                    _ => 0,
                };
                self.selected = rows.get(next).map(|row| row.0);
                let page = layout.table_rows().max(1);
                self.scroll_rows = self.scroll_rows.clamp(next.saturating_sub(page - 1), next);
            }
            _ => {}
        }
        AppAction::None
    }

    pub fn wheel(&mut self, body: Rect, x: i32, y: i32, delta: i32) -> bool {
        let l = self.layout(body);
        let direction = if delta > 0 { -1 } else { 1 };
        if l.map.contains(x, y) {
            let limit = l.disk_scroll_limit(self.disks.len());
            self.scroll_map = offset(self.scroll_map.min(limit), direction * 57, limit);
            true
        } else if l.table.contains(x, y) {
            let max = self.rows().len().saturating_sub(l.table_rows());
            self.scroll_rows = self
                .scroll_rows
                .saturating_add_signed(direction as isize * 3)
                .min(max);
            true
        } else {
            false
        }
    }

    pub fn captures_pointer(&self) -> bool {
        self.split_drag
    }

    pub fn pointer(&mut self, body: Rect, x: i32, y: i32, down: bool, held: bool) -> bool {
        let l = self.layout(body);
        let splitter = Rect::new(l.map.x, l.map.y - 5, l.map.width, 5);
        if down && splitter.contains(x, y) {
            self.split_drag = true;
        }
        if !self.split_drag {
            return false;
        }
        if held {
            let available = body.height.saturating_sub(88).max(1) as i32;
            self.split = Some(((y - body.y - 71) * 100 / available).clamp(15, 82) as u32);
        } else {
            self.split_drag = false;
        }
        true
    }

    pub fn click(&mut self, body: Rect, x: i32, y: i32, right: bool) -> AppAction {
        let l = self.layout(body);
        if !right {
            if let Some(index) = (0..MENU.len()).find(|&i| menu_button(l.menu, i).contains(x, y)) {
                self.menu = (self.menu != Some(index)).then_some(index);
                return AppAction::None;
            }
            if let Some(index) = self.menu.take() {
                let popup = menu_popup(body, index);
                if popup.contains(x, y) {
                    let i = (y - popup.y - 3).max(0) as usize / 22;
                    match MENUS[index].get(i).and_then(|item| item.1) {
                        Some(Action::Exit) => return AppAction::Close,
                        Some(Action::Refresh) => self.refresh(false),
                        Some(Action::Rescan) => self.refresh(true),
                        Some(Action::Help) => return AppAction::Launch(AppId::Help),
                        None => {}
                    }
                }
                return AppAction::None;
            }
            if at(l.toolbar, 87, 2, 20, 22).contains(x, y) {
                return AppAction::Launch(AppId::Help);
            }
            if at(l.toolbar, 142, 2, 20, 22).contains(x, y) {
                self.refresh(false);
                return AppAction::None;
            }
        }
        if l.table.contains(x, y) {
            let relative = y - l.table.y;
            if relative < HEAD as i32 {
                let mut column_end = l.table.x - self.scroll_x.min(l.horizontal_limit()) as i32;
                for (i, &(_, width)) in COLUMNS.iter().enumerate() {
                    column_end += width as i32;
                    if x < column_end {
                        self.reverse = self.sort == Some(i) && !self.reverse;
                        self.sort = Some(i);
                        self.scroll_rows = 0;
                        break;
                    }
                }
            } else {
                let rows = self.rows();
                let scroll = self
                    .scroll_rows
                    .min(rows.len().saturating_sub(l.table_rows()));
                let index = scroll + (relative - HEAD as i32) as usize / ROW as usize;
                self.selected = rows.get(index).map(|row| row.0);
            }
        } else if l.hscroll.contains(x, y) && !right {
            let width = l.hscroll.width as i32;
            let step = if x < l.hscroll.x + width / 2 { -72 } else { 72 };
            let limit = l.horizontal_limit();
            self.scroll_x = offset(self.scroll_x.min(limit), step, limit);
        } else if l.map.contains(x, y) {
            let map_end = l.map.x + l.map.width as i32;
            let limit = l.disk_scroll_limit(self.disks.len());
            if limit > 0 && x >= map_end - 16 {
                let step = if y < l.map.y + l.map.height as i32 / 2 {
                    -57
                } else {
                    57
                };
                self.scroll_map = offset(self.scroll_map.min(limit), step, limit);
            } else {
                let dy = (y - l.map.y) as u32 + self.scroll_map.min(limit);
                let index = (dy / DISK_ROW) as usize;
                if let Some(disk) = self.disks.get(index) {
                    let map_width = l.map.width.saturating_sub(if limit > 0 { 16 } else { 0 });
                    let bounds =
                        Rect::new(l.map.x, y - (dy % DISK_ROW) as i32, map_width, DISK_ROW);
                    self.selected =
                        partition_rects(disk, bounds)
                            .into_iter()
                            .find_map(|(r, region)| {
                                let Region::Partition(p) = region else {
                                    return None;
                                };
                                r.contains(x, y).then_some((disk.index, p.number))
                            });
                }
            }
        }
        AppAction::None
    }

    pub fn draw(&self, frame: &mut Surface, body: Rect, font: &FontLib) {
        let l = self.layout(body);
        fill(frame, body, GRAY);
        gradient(frame, l.menu, 0xffeff3fb, 0xffe6ebf9);
        for (i, name) in MENU.iter().enumerate() {
            let button = menu_button(l.menu, i);
            if self.menu == Some(i) {
                fill(frame, button, 0xffd6e6fb);
            }
            label(
                font,
                frame,
                name,
                at(button, 4, 2, button.width - 4, 18),
                TEXT,
                12,
            );
        }
        gradient(frame, l.toolbar, 0xfff1f4fb, 0xffcfd8e9);
        fill(frame, at(l.toolbar, 0, 25, l.toolbar.width, 1), 0xffaab7ca);
        blit_rgba(frame, TOOLBAR, 277 * 4, at(l.toolbar, 1, 2, 277, 22));
        self.draw_table(frame, font, &l);
        self.draw_map(frame, font, &l);
        for (x, title, color) in [
            (7, "Unallocated", 0xff000000),
            (64, "Primary partition", BLUE),
        ] {
            fill(frame, at(l.legend, x, 2, 11, 12), color);
            label(
                font,
                frame,
                title,
                at(l.legend, x + 14, 0, 45, 16),
                TEXT,
                12,
            );
        }
        frame.stroke_rounded_rect(l.status, 0, 1, 0xffc8c8c8);
        for x in [
            l.status.width.saturating_sub(218),
            l.status.width.saturating_sub(96),
        ] {
            fill(frame, at(l.status, x as i32, 1, 1, 16), 0xffd7d7d7);
        }
        if let Some(code) = self.error {
            let error = format!("Unable to connect to Virtual Disk Service. (0x{code:08X})");
            label(
                font,
                frame,
                &error,
                at(l.table, 8, 28, l.table.width.saturating_sub(16), 18),
                TEXT,
                12,
            );
        }
        if let Some(index) = self.menu {
            let popup = menu_popup(body, index);
            fill(frame, popup, 0xfff0f0f0);
            frame.stroke_rounded_rect(popup, 0, 1, 0xff7f7f7f);
            fill(frame, at(popup, 26, 1, 1, popup.height - 2), 0xffd5d5d5);
            for (i, (name, action)) in MENUS[index].iter().enumerate() {
                let r = at(popup, 32, 4 + i as i32 * 22, popup.width - 34, 20);
                label(
                    font,
                    frame,
                    name,
                    r,
                    if action.is_some() { TEXT } else { BORDER },
                    12,
                );
            }
        }
    }

    fn draw_table(&self, frame: &mut Surface, font: &FontLib, l: &Layout) {
        fill(frame, l.table, 0xffffffff);
        if let Some(previous) = clip(frame, l.table) {
            let mut x = l.table.x - self.scroll_x.min(l.horizontal_limit()) as i32;
            for &(name, width) in &COLUMNS {
                let r = Rect::new(x, l.table.y, width, HEAD);
                gradient(frame, r, 0xfffcfcfc, 0xffeeeeee);
                frame.stroke_rounded_rect(r, 0, 1, BORDER);
                label(font, frame, name, at(r, 6, 2, r.width - 7, 18), TEXT, 12);
                x += width as i32;
            }
            let rows = self.rows();
            let count = l.table_rows();
            let scroll = self.scroll_rows.min(rows.len().saturating_sub(count));
            for (i, &(selection, p)) in rows.iter().skip(scroll).take(count).enumerate() {
                let fields = [
                    p.title(),
                    String::from("Simple"),
                    String::from("Basic"),
                    p.filesystem.clone(),
                    p.status(),
                    capacity(p.length * 512),
                    p.free.map_or_else(String::new, capacity),
                    percent(p).map_or_else(String::new, |v| format!("{v} %")),
                    String::from("No"),
                ];
                let y = l.table.y + HEAD as i32 + i as i32 * ROW as i32;
                let mut x = l.table.x - self.scroll_x.min(l.horizontal_limit()) as i32;
                blit_rgba(frame, DRIVE, 16 * 4, Rect::new(x + 2, y, 16, 16));
                for (col, (field, &(_, width))) in fields.iter().zip(&COLUMNS).enumerate() {
                    let inset = if col == 0 { 19 } else { 6 };
                    let cell = Rect::new(x + inset, y, width - inset as u32 - 1, ROW);
                    let selected = col == 0 && self.selected == Some(selection);
                    if selected {
                        let highlight = font
                            .measure(field, 12)
                            .map_or(0, |layout| layout.width)
                            .saturating_add(5)
                            .min(cell.width);
                        fill(
                            frame,
                            Rect::new(cell.x, cell.y, highlight, cell.height),
                            SELECT,
                        );
                    }
                    label(
                        font,
                        frame,
                        field,
                        cell,
                        if selected { 0xffffffff } else { TEXT },
                        12,
                    );
                    x += width as i32;
                }
            }
            frame.set_draw_clip(Some(previous));
        }
        draw_scrollbar(frame, l.hscroll, self.scroll_x, l.horizontal_limit(), false);
        frame.stroke_rounded_rect(l.table, 0, 1, BORDER);
    }

    fn draw_map(&self, frame: &mut Surface, font: &FontLib, l: &Layout) {
        fill(frame, l.map, 0xfff4f4f4);
        let limit = l.disk_scroll_limit(self.disks.len());
        let width = l.map.width.saturating_sub(if limit > 0 { 16 } else { 0 });
        if let Some(previous) = clip(frame, l.map) {
            for (i, disk) in self.disks.iter().enumerate() {
                let bounds = Rect::new(
                    l.map.x,
                    l.map.y + i as i32 * DISK_ROW as i32 - self.scroll_map.min(limit) as i32,
                    width,
                    DISK_ROW,
                );
                if bounds.intersection(&l.map).is_none() {
                    continue;
                }
                let info = at(bounds, 0, 0, 116, DISK_ROW);
                fill(frame, info, GRAY);
                frame.stroke_rounded_rect(info, 0, 1, 0xffbcbcbc);
                blit_rgba(frame, DRIVE, 16 * 4, at(info, 9, 12, 16, 16));
                let name = format!("Disk {}", disk.index);
                for (x, y, field) in [
                    (31, 12, name.as_str()),
                    (9, 30, "Basic"),
                    (9, 48, &capacity(disk.sectors * 512)),
                    (9, 66, "Online"),
                ] {
                    label(
                        font,
                        frame,
                        field,
                        at(info, x, y, 116 - x as u32, 17),
                        TEXT,
                        12,
                    );
                }
                for (r, region) in partition_rects(disk, bounds) {
                    let (title, size, status, color, selected) = match region {
                        Region::Partition(p) => {
                            let title = p.title();
                            let size = format!("{} {}", capacity(p.length * 512), p.filesystem);
                            (
                                title,
                                size,
                                p.status(),
                                BLUE,
                                self.selected == Some((disk.index, p.number)),
                            )
                        }
                        Region::Free(length) => (
                            String::new(),
                            capacity(length * 512),
                            String::from("Unallocated"),
                            0xff000000,
                            false,
                        ),
                        Region::Unknown => (
                            String::new(),
                            String::new(),
                            String::from("Unknown"),
                            0xff777777,
                            false,
                        ),
                    };
                    fill(frame, r, 0xffffffff);
                    frame.stroke_rounded_rect(r, 0, 1, 0xff999999);
                    fill(frame, at(r, 1, 1, r.width.saturating_sub(2), 15), color);
                    if selected {
                        hatch(
                            frame,
                            at(
                                r,
                                4,
                                19,
                                r.width.saturating_sub(8),
                                r.height.saturating_sub(23),
                            ),
                        );
                    }
                    for (line, field) in [title, size, status].iter().enumerate() {
                        if field.is_empty() {
                            continue;
                        }
                        label(
                            font,
                            frame,
                            field,
                            at(r, 6, 22 + line as i32 * 17, r.width.saturating_sub(8), 17),
                            TEXT,
                            12,
                        );
                    }
                }
            }
            frame.set_draw_clip(Some(previous));
        }
        if limit > 0 {
            let scrollbar = at(l.map, width as i32, 0, 16, l.map.height);
            draw_scrollbar(frame, scrollbar, self.scroll_map, limit, true);
        }
        frame.stroke_rounded_rect(l.map, 0, 1, BORDER);
    }
}

fn partition_rects(disk: &Disk, bounds: Rect) -> Vec<(Rect, Region<'_>)> {
    let regions = disk.regions();
    let available = bounds.width.saturating_sub(119) as u64;
    let total: u64 = regions.iter().map(Region::length).sum();
    if total == 0 || available == 0 {
        return Vec::new();
    }
    // Give small partitions room for their label, then distribute the remainder proportionally.
    let minimum = (available / regions.len() as u64).min(145);
    let flexible = available - minimum * regions.len() as u64;
    let mut cumulative = 0u64;
    let mut end = 0u64;
    regions
        .into_iter()
        .enumerate()
        .map(|(i, region)| {
            let start = end;
            cumulative += region.length();
            end = minimum * (i as u64 + 1)
                + (u128::from(cumulative) * u128::from(flexible) / u128::from(total)) as u64;
            (
                at(
                    bounds,
                    117 + start as i32,
                    8,
                    (end - start) as u32,
                    DISK_ROW - 13,
                ),
                region,
            )
        })
        .collect()
}

fn at(b: Rect, x: i32, y: i32, width: u32, height: u32) -> Rect {
    Rect::new(b.x + x, b.y + y, width, height)
}

fn menu_button(b: Rect, i: usize) -> Rect {
    at(b, 5 + i as i32 * 56, 0, 54, 21)
}

fn menu_popup(b: Rect, i: usize) -> Rect {
    at(
        b,
        5 + i as i32 * 56,
        21,
        177,
        6 + MENUS[i].len() as u32 * 22,
    )
}

fn percent(p: &Partition) -> Option<u64> {
    p.free
        .map(|bytes| (u128::from(bytes) * 100 / u128::from(p.length * 512)) as u64)
}

fn clip(frame: &mut Surface, area: Rect) -> Option<Rect> {
    let previous = frame.drawing_bounds();
    frame.set_draw_clip(Some(previous.intersection(&area)?));
    Some(previous)
}

fn fill(frame: &mut Surface, r: Rect, color: u32) {
    frame.fill_rect(r.x, r.y, r.width, r.height, color);
}

fn offset(value: u32, step: i32, max: u32) -> u32 {
    value.saturating_add_signed(step).min(max)
}

fn hatch(frame: &mut Surface, r: Rect) {
    for y in 0..r.height {
        for x in (y % 7..r.width).step_by(7) {
            frame.fill_rect(r.x + x as i32, r.y + y as i32, 1, 1, 0xffb8b8b8);
        }
    }
}

fn draw_scrollbar(frame: &mut Surface, r: Rect, offset: u32, limit: u32, vertical: bool) {
    fill(frame, r, 0xfff1f1f1);
    let length = if vertical { r.height } else { r.width };
    for (start, flip) in [(0, false), (length.saturating_sub(16), true)] {
        let button = if vertical {
            at(r, 0, start as i32, 16, 16)
        } else {
            at(r, start as i32, 0, 16, 16)
        };
        gradient(frame, button, 0xfff6f6f6, 0xffdadada);
        frame.stroke_rounded_rect(button, 0, 1, 0xffbdbdbd);
        for row in 0..4 {
            let position = if flip { 6 + row } else { 9 - row };
            let span = (7 - row * 2) as u32;
            let arrow = if vertical {
                at(button, 4 + row, position, span, 1)
            } else {
                at(button, position, 4 + row, 1, span)
            };
            fill(
                frame,
                arrow,
                if limit == 0 { 0xff9f9f9f } else { 0xff505050 },
            );
        }
    }
    if limit == 0 || length <= 33 {
        return;
    }
    let track = length - 32;
    let thumb = ((u64::from(track) * u64::from(length)) / u64::from(length + limit)) as u32;
    let thumb = thumb.clamp(1, track);
    let position =
        (u64::from(track - thumb) * u64::from(offset.min(limit)) / u64::from(limit)) as i32;
    let thumb = if vertical {
        at(r, 1, 16 + position, 14, thumb)
    } else {
        at(r, 16 + position, 1, thumb, 14)
    };
    gradient(frame, thumb, 0xfff0f0f0, 0xffc8c8c8);
    frame.stroke_rounded_rect(thumb, 0, 1, 0xffa0a0a0);
}

fn gradient(frame: &mut Surface, r: Rect, top: u32, bottom: u32) {
    let denom = r.height.saturating_sub(1).max(1);
    for row in 0..r.height {
        let color = crate::graphics::surface::lerp_color(top, bottom, row * 255 / denom);
        frame.fill_rect(r.x, r.y + row as i32, r.width, 1, color);
    }
}
