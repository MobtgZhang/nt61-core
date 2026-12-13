use super::{at, Console, Operation};
use crate::{
    applications::{icons, system_icons, AppId},
    control_browser::paint,
    graphics::{font::FontLib, Rect, Surface},
};

const ROOT: &str = "Task Scheduler (Local)";
const LIBRARY: &str = "Task Scheduler Library";
const GRAY: u32 = 0xfff0f0f0;
const WHITE: u32 = 0xffffffff;
const INK: u32 = 0xff000000;
const BORDER: u32 = 0xff949494;
const SELECTION: u32 = 0xffd7eaf8;
const MENUS: [(&str, i32, u32); 4] = [
    ("File", 0, 36),
    ("Action", 36, 50),
    ("View", 86, 40),
    ("Help", 126, 42),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Hit {
    Overview,
    Library,
    Row(usize),
    Operation(Operation),
    None,
}

struct Panes {
    tree: Rect,
    details: Rect,
    actions: Rect,
    status: Rect,
}

impl Panes {
    fn new(body: Rect) -> Self {
        let left = (body.width / 4).min(185);
        let right = (body.width / 4).min(188);
        let height = body.height.saturating_sub(73);
        Self {
            tree: at(body, 2, 52, left, height),
            details: at(
                body,
                left as i32 + 5,
                52,
                body.width.saturating_sub(left + right + 10),
                height,
            ),
            actions: at(
                body,
                body.width.saturating_sub(right + 2) as i32,
                52,
                right,
                height,
            ),
            status: at(
                body,
                0,
                body.height.saturating_sub(20) as i32,
                body.width,
                20,
            ),
        }
    }

    fn tree_row(&self, page: usize) -> Rect {
        at(
            self.tree,
            2,
            1 + page as i32 * 20,
            self.tree.width.saturating_sub(4),
            20,
        )
    }

    fn table(&self) -> Rect {
        at(
            self.details,
            1,
            1,
            self.details.width.saturating_sub(2),
            self.details.height.saturating_sub(2) / 2,
        )
    }

    fn action(&self, index: usize) -> Rect {
        at(
            self.actions,
            4,
            45 + 24 * index as i32,
            self.actions.width.saturating_sub(8),
            24,
        )
    }
}

fn actions(console: &Console) -> &'static [(&'static str, Operation)] {
    use Operation::*;
    const TASK_ACTIONS: &[(&str, Operation)] = &[
        ("Create Task...", CreateTask),
        ("Refresh", Refresh),
        ("Properties...", EditTask),
        ("Delete", RemoveTask),
        ("Run", RunTask),
        ("Disable", SetTaskEnabled(false)),
    ];
    let task = console.selected.and_then(|index| console.rows.get(index));
    match task.filter(|_| console.page == 1) {
        None => &TASK_ACTIONS[..2],
        Some(row) if row.task_enabled => TASK_ACTIONS,
        Some(_) => &[
            ("Create Task...", CreateTask),
            ("Refresh", Refresh),
            ("Properties...", EditTask),
            ("Delete", RemoveTask),
            ("Enable", SetTaskEnabled(true)),
        ],
    }
}

pub(super) fn capacity(body: Rect) -> usize {
    (Panes::new(body).table().height.saturating_sub(24) / 20).max(1) as usize
}

fn menu_entries(console: &Console, index: usize) -> &[(&'static str, Operation)] {
    match index {
        0 => &[("Exit", Operation::Close)],
        1 => actions(console),
        2 => &[("Refresh", Operation::Refresh)],
        _ => &[],
    }
}

fn menu_row(body: Rect, menu: usize, row: usize) -> Rect {
    at(body, MENUS[menu].1, 22 + 22 * row as i32, 153, 22)
}

pub(super) fn hit(console: &mut Console, body: Rect, x: i32, y: i32) -> Hit {
    if let Some(index) = MENUS
        .iter()
        .position(|(_, left, width)| at(body, *left, 0, *width, 22).contains(x, y))
    {
        console.task_menu =
            if console.task_menu == Some(index) || menu_entries(console, index).is_empty() {
                None
            } else {
                Some(index)
            };
        return Hit::None;
    }
    if let Some(index) = console.task_menu.take() {
        return menu_entries(console, index)
            .iter()
            .enumerate()
            .find(|(row, _)| menu_row(body, index, *row).contains(x, y))
            .map_or(Hit::None, |(_, (_, op))| Hit::Operation(*op));
    }
    let panes = Panes::new(body);
    if panes.tree_row(0).contains(x, y) {
        return Hit::Overview;
    }
    if panes.tree_row(1).contains(x, y) {
        return Hit::Library;
    }
    if let Some((_, (_, operation))) = actions(console)
        .iter()
        .enumerate()
        .find(|(index, _)| panes.action(*index).contains(x, y))
    {
        return Hit::Operation(*operation);
    }
    let table = panes.table();
    if console.page == 1 && table.contains(x, y) && y >= table.y + 24 {
        let row = console.offset + ((y - table.y - 24) / 20) as usize;
        if row < console.rows.len() {
            return Hit::Row(row);
        }
    }
    Hit::None
}

pub(super) fn over_library(body: Rect, x: i32, y: i32) -> bool {
    Panes::new(body).table().contains(x, y)
}

fn heading(frame: &mut Surface, font: &FontLib, rect: Rect, title: &str) {
    frame.fill_rect(rect.x, rect.y, rect.width, rect.height, 0xffdde8f5);
    paint::label(
        font,
        frame,
        title,
        at(rect, 6, 1, rect.width.saturating_sub(10), rect.height),
        INK,
        12,
    );
}

pub(super) fn draw(console: &Console, frame: &mut Surface, body: Rect, font: &FontLib) {
    frame.fill_rect(body.x, body.y, body.width, body.height, GRAY);
    let panes = Panes::new(body);
    let label = |frame: &mut Surface, value: &str, bounds: Rect| {
        paint::label(font, frame, value, bounds, INK, 12);
    };
    for pane in [panes.tree, panes.details, panes.actions] {
        frame.fill_rect(pane.x, pane.y, pane.width, pane.height, WHITE);
        frame.stroke_rounded_rect(pane, 0, 1, BORDER);
    }
    for (index, (title, left, width)) in MENUS.into_iter().enumerate() {
        let button = at(body, left, 0, width, 22);
        if console.task_menu == Some(index) {
            frame.fill_rect(button.x, button.y, button.width, button.height, SELECTION);
        }
        label(frame, title, at(button, 7, 0, width.saturating_sub(8), 22));
    }
    super::super::computer_management::draw_toolbar(frame, at(body, 0, 24, body.width, 26));
    for (index, title) in [ROOT, LIBRARY].into_iter().enumerate() {
        let row = panes.tree_row(index);
        let inset = if index == 0 { 8 } else { 24 };
        if console.page == index {
            frame.fill_rect(
                row.x + inset,
                row.y + 1,
                row.width.saturating_sub(inset as u32),
                18,
                SELECTION,
            );
        }
        if index == 1 {
            system_icons::draw(
                frame,
                at(row, inset, 2, 16, 16),
                system_icons::Glyph::Folder,
            );
        } else {
            icons::draw(frame, AppId::TaskScheduler, at(row, inset, 2, 16, 16));
        }
        label(
            frame,
            title,
            at(
                row,
                inset + 19,
                1,
                row.width.saturating_sub((inset + 19) as u32),
                19,
            ),
        );
    }
    if console.page == 0 {
        let content = panes.details;
        heading(
            frame,
            font,
            at(content, 1, 1, content.width.saturating_sub(2), 25),
            ROOT,
        );
        for (index, text) in ["Task Scheduler Summary", "Task Status", "Active Tasks"]
            .into_iter()
            .enumerate()
        {
            let y = 37 + index as i32 * 95;
            if y + 55 > content.height as i32 {
                break;
            }
            let block = at(content, 12, y, content.width.saturating_sub(24), 61);
            frame.stroke_rounded_rect(block, 1, 1, 0xffb9b9b9);
            heading(
                frame,
                font,
                at(block, 1, 1, block.width.saturating_sub(2), 20),
                text,
            );
            let value = match index {
                0 => "Use Task Scheduler to create and manage common tasks.",
                1 if console.command.is_some() => "A task is running.",
                1 => "Select Task Scheduler Library to view tasks.",
                _ => "",
            };
            paint::wrapped_label(
                font,
                frame,
                value,
                at(block, 6, 26, block.width.saturating_sub(12), 33),
                INK,
                12,
                15,
            );
        }
    } else {
        let list = panes.table();
        let widths = [
            list.width / 3,
            list.width / 5,
            list.width - list.width / 3 - list.width / 5,
        ];
        let mut x = 0;
        for (title, width) in ["Name", "Status", "Triggers"].into_iter().zip(widths) {
            let header = at(list, x, 0, width, 23);
            frame.fill_rect(header.x, header.y + 22, header.width, 1, 0xffd6d6d6);
            frame.fill_rect(
                header.x + header.width as i32 - 1,
                header.y,
                1,
                22,
                0xffe4e4e4,
            );
            label(frame, title, at(header, 5, 2, width.saturating_sub(9), 19));
            x += width as i32;
        }
        for (index, row) in console
            .rows
            .iter()
            .enumerate()
            .skip(console.offset)
            .take(capacity(body))
        {
            let y = 24 + (index - console.offset) as i32 * 20;
            if console.selected == Some(index) {
                frame.fill_rect(list.x, list.y + y, list.width, 20, SELECTION);
            }
            label(
                frame,
                &row.name,
                at(list, 6, y, widths[0].saturating_sub(9), 20),
            );
            label(
                frame,
                if console.running.as_deref() == Some(&row.name) {
                    "Running"
                } else if !row.task_enabled {
                    "Disabled"
                } else {
                    "Ready"
                },
                at(
                    list,
                    widths[0] as i32 + 5,
                    y,
                    widths[1].saturating_sub(9),
                    20,
                ),
            );
            label(
                frame,
                &row.kind,
                at(
                    list,
                    (widths[0] + widths[1]) as i32 + 5,
                    y,
                    widths[2].saturating_sub(9),
                    20,
                ),
            );
        }
        let detail = at(
            panes.details,
            1,
            list.height as i32 + 2,
            panes.details.width.saturating_sub(2),
            panes.details.height.saturating_sub(list.height + 3),
        );
        heading(frame, font, at(detail, 0, 0, detail.width, 24), "General");
        if let Some(row) = console.selected.and_then(|index| console.rows.get(index)) {
            label(frame, "Name:", at(detail, 8, 32, 65, 20));
            label(
                frame,
                &row.name,
                at(detail, 82, 32, detail.width.saturating_sub(88), 20),
            );
            label(frame, "Program:", at(detail, 8, 58, 69, 20));
            label(
                frame,
                &row.info,
                at(detail, 82, 58, detail.width.saturating_sub(88), 20),
            );
        }
    }
    label(
        frame,
        "Actions",
        at(
            panes.actions,
            5,
            1,
            panes.actions.width.saturating_sub(10),
            22,
        ),
    );
    heading(
        frame,
        font,
        at(
            panes.actions,
            2,
            23,
            panes.actions.width.saturating_sub(4),
            21,
        ),
        if console.page == 0 { ROOT } else { LIBRARY },
    );
    for (index, (action, _)) in actions(console).iter().enumerate() {
        let bounds = panes.action(index);
        label(
            frame,
            action,
            at(bounds, 13, 2, bounds.width.saturating_sub(16), 20),
        );
    }
    label(
        frame,
        &console.status,
        at(
            panes.status,
            5,
            0,
            panes.status.width.saturating_sub(10),
            19,
        ),
    );
    if let Some(menu) = console.task_menu {
        for (index, (title, _)) in menu_entries(console, menu).iter().enumerate() {
            let bounds = menu_row(body, menu, index);
            frame.fill_rect(bounds.x, bounds.y, bounds.width, bounds.height, GRAY);
            label(
                frame,
                title,
                at(bounds, 22, 0, bounds.width.saturating_sub(23), 22),
            );
        }
    }
}
