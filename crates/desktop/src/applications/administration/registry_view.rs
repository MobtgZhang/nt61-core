use super::{at, registry, Operation, Row, ValueType};
use crate::{
    control_browser::paint,
    controls::PointerAction,
    controls::{CommonKey, CommonNotification, TreeView},
    graphics::{font::FontLib, Rect, Surface},
};
use alloc::{format, string::String, vec::Vec};

const MENU: [(&str, i32, u32, &[(&str, Operation)]); 3] = [
    (
        "File",
        0,
        38,
        &[
            ("Export...", Operation::ExportRegistry),
            ("Exit", Operation::Close),
        ],
    ),
    (
        "Edit",
        38,
        38,
        &[
            ("New Key...", Operation::NewKey),
            (
                "New String Value...",
                Operation::NewValue(ValueType::String),
            ),
            (
                "New Binary Value...",
                Operation::NewValue(ValueType::Binary),
            ),
            (
                "New DWORD (32-bit) Value...",
                Operation::NewValue(ValueType::Dword),
            ),
            (
                "New QWORD (64-bit) Value...",
                Operation::NewValue(ValueType::Qword),
            ),
            (
                "New Multi-String Value...",
                Operation::NewValue(ValueType::MultiString),
            ),
            (
                "New Expandable String Value...",
                Operation::NewValue(ValueType::ExpandString),
            ),
            ("Modify...", Operation::ModifyValue),
            ("Delete", Operation::DeleteValue),
        ],
    ),
    ("View", 76, 46, &[("Refresh", Operation::Refresh)]),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RegistryView {
    tree: TreeView,
    computer: u64,
    menu: Option<usize>,
}

pub(super) enum Click {
    None,
    Navigate(String),
    Select(usize),
    Act(Operation),
}

impl RegistryView {
    pub(super) fn new() -> Self {
        let mut tree = TreeView::for_folder_picker(1);
        let computer = tree.insert(None, "Computer", 2).unwrap();
        tree.select(computer);
        tree.focused = true;
        Self {
            tree,
            computer,
            menu: None,
        }
    }

    fn selected(&self) -> u64 {
        self.tree.selected().unwrap_or(self.computer)
    }

    pub(super) fn select_parent(&mut self) -> String {
        let selected = self.selected();
        let parent = self
            .tree
            .item(selected)
            .and_then(|item| item.parent)
            .unwrap_or(self.computer);
        self.tree.select(parent);
        self.path(parent)
    }

    pub(super) fn select_child(&mut self, name: &str) -> Option<String> {
        let parent = self.selected();
        let id = self
            .tree
            .items()
            .iter()
            .find(|item| item.parent == Some(parent) && item.text.eq_ignore_ascii_case(name))?
            .id;
        self.tree.focused = true;
        self.tree.select(id);
        Some(self.path(id))
    }

    fn path(&self, mut item: u64) -> String {
        let mut names = Vec::new();
        while let Some(node) = self.tree.item(item) {
            let Some(parent) = node.parent else { break };
            names.push(node.text.as_str());
            item = parent;
        }
        names.reverse();
        names.join("\\")
    }

    pub(super) fn sync_keys(&mut self, rows: &[Row]) {
        let parent = self.selected();
        let names: Vec<_> = rows
            .iter()
            .filter(|row| row.kind == "Key")
            .map(|row| &row.name)
            .collect();
        let removed: Vec<_> = self
            .tree
            .items()
            .iter()
            .filter(|item| item.parent == Some(parent) && !names.contains(&&item.text))
            .map(|item| item.id)
            .collect();
        for id in removed {
            self.tree.remove(id);
        }
        let mut next_sibling = None;
        for name in names.iter().rev() {
            let existing = self
                .tree
                .items()
                .iter()
                .find(|item| item.parent == Some(parent) && item.text == **name)
                .map(|item| item.id);
            next_sibling = existing.or_else(|| {
                let id = self
                    .tree
                    .insert_before(Some(parent), name, 0, next_sibling)?;
                self.tree.set_has_children(id, true);
                Some(id)
            });
        }
        self.tree.set_has_children(parent, !names.is_empty());
        if parent == self.computer {
            self.tree.expand(parent, true);
        }
    }

    fn navigate(&mut self, item: u64) -> Click {
        self.tree.select(item);
        Click::Navigate(self.path(item))
    }

    fn tree_event(&mut self, event: CommonNotification) -> Click {
        match event {
            CommonNotification::SelectionChanged { item, .. }
            | CommonNotification::Activated { item, .. } => self.navigate(item),
            CommonNotification::Expanded {
                item,
                expanded: true,
                ..
            } => self.navigate(item),
            CommonNotification::Expanded {
                expanded: false, ..
            } => Click::Navigate(self.path(self.selected())),
            _ => Click::None,
        }
    }

    pub(super) fn key(&mut self, body: Rect, code: u8) -> Click {
        use crate::applications::explorer::input;
        if matches!(code, 9 | input::SHIFT_TAB) {
            self.tree.focused = !self.tree.focused;
            self.menu = None;
            return Click::None;
        }
        if code == 27 && self.menu.take().is_some() {
            return Click::None;
        }
        if code == input::REFRESH {
            return Click::Act(Operation::Refresh);
        }
        if !self.tree.focused {
            return match code {
                13 => Click::Act(Operation::ModifyValue),
                127 => Click::Act(Operation::DeleteValue),
                _ => Click::None,
            };
        }
        let key = match code {
            127 => return Click::Act(Operation::DeleteKey),
            input::LEFT => CommonKey::Left,
            input::RIGHT => CommonKey::Right,
            input::UP => CommonKey::Up,
            input::DOWN => CommonKey::Down,
            input::HOME => CommonKey::Home,
            input::END => CommonKey::End,
            input::PAGE_UP => CommonKey::PageUp,
            input::PAGE_DOWN => CommonKey::PageDown,
            13 => CommonKey::Right,
            _ => return Click::None,
        };
        self.tree
            .key(key, TreeView::folder_rows_in(panes(body).0))
            .map_or(Click::None, |event| self.tree_event(event))
    }

    pub(super) fn cancel_menu(&mut self) -> bool {
        self.menu.take().is_some()
    }

    pub(super) fn values_focused(&self) -> bool {
        !self.tree.focused
    }

    pub(super) fn click(
        &mut self,
        body: Rect,
        x: i32,
        y: i32,
        count: usize,
        offset: &mut usize,
    ) -> Click {
        let (tree, values) = panes(body);
        if let Some(index) = MENU
            .iter()
            .position(|(_, start, width, _)| at(body, *start, 0, *width, 22).contains(x, y))
        {
            self.menu = (self.menu != Some(index)).then_some(index);
            return Click::None;
        }
        if let Some(index) = self.menu.take() {
            for (row, &(_, operation)) in MENU[index].3.iter().enumerate() {
                if menu_row(body, index, row).contains(x, y) {
                    return Click::Act(
                        if operation == Operation::DeleteValue && self.tree.focused {
                            Operation::DeleteKey
                        } else {
                            operation
                        },
                    );
                }
            }
            return Click::None;
        }
        if tree.contains(x, y) {
            let event = self
                .tree
                .folder_pointer(tree, x, y, PointerAction::Down, false);
            self.tree
                .folder_pointer(tree, x, y, PointerAction::Up, false);
            return event.map_or(Click::None, |event| self.tree_event(event));
        }
        if values.contains(x, y) && y >= values.y + 22 {
            self.tree.focused = false;
            if let Some(bar) =
                scrollbar(values, count, *offset).filter(|bar| bar.bounds.contains(x, y))
            {
                let direction = bar.arrow(y).map_or_else(
                    || {
                        if y < bar.thumb.y {
                            -(capacity(body) as i32)
                        } else {
                            capacity(body) as i32
                        }
                    },
                    |down| if down { 1 } else { -1 },
                );
                *offset = offset
                    .saturating_add_signed(direction as isize)
                    .min(count.saturating_sub(capacity(body)));
                return Click::None;
            }
            let row = *offset + ((y - values.y - 22) / 20) as usize;
            if row < count {
                return Click::Select(row);
            }
        }
        Click::None
    }

    pub(super) fn scroll(
        &mut self,
        body: Rect,
        x: i32,
        y: i32,
        delta: i32,
        count: usize,
        offset: &mut usize,
    ) -> bool {
        let (tree, values) = panes(body);
        if tree.contains(x, y) {
            self.tree
                .scroll(-delta.signum() * 3, TreeView::folder_rows_in(tree));
        } else if values.contains(x, y) {
            *offset = offset
                .saturating_add_signed((-delta.signum() * 3) as isize)
                .min(count.saturating_sub(capacity(body)));
        } else {
            return false;
        }
        true
    }

    pub(super) fn draw(
        &self,
        frame: &mut Surface,
        body: Rect,
        font: &FontLib,
        rows: &[Row],
        selected: Option<usize>,
        offset: usize,
        status: &str,
    ) {
        let (tree, values) = panes(body);
        let text = |frame: &mut Surface, label: &str, bounds: Rect, color| {
            paint::label(font, frame, label, bounds, color, 12);
        };
        frame.fill_rect(body.x, body.y, body.width, body.height, 0xfff0f0f0);
        self.tree
            .draw_folders(frame, tree, self.tree.focused, &text);
        frame.fill_rect(values.x, values.y, values.width, values.height, 0xffffffff);
        frame.stroke_rounded_rect(values, 0, 1, 0xffa0a0a0);
        let edges = [
            0,
            values.width * 3 / 10,
            values.width * 5 / 10,
            values.width.saturating_sub(17),
        ];
        for (range, label) in edges.windows(2).zip(["Name", "Type", "Data"]) {
            let header = at(values, range[0] as i32 + 1, 1, range[1] - range[0], 21);
            frame.fill_rect(header.x, header.y, header.width - 1, 1, 0xffeeeeee);
            frame.fill_rect(header.x, header.y + 20, header.width, 1, 0xffd5d5d5);
            frame.fill_rect(
                header.x + header.width as i32 - 1,
                header.y,
                1,
                20,
                0xffe2e2e2,
            );
            text(
                frame,
                label,
                at(header, 5, 2, header.width.saturating_sub(8), 17),
                0xff202020,
            );
        }
        for (index, row) in rows.iter().enumerate().skip(offset).take(capacity(body)) {
            let y = 22 + (index - offset) as i32 * 20;
            if selected == Some(index) {
                frame.fill_rect(
                    values.x + 1,
                    values.y + y,
                    values.width.saturating_sub(17),
                    20,
                    0xffd5eaf6,
                );
            }
            let name = if row.name.is_empty() {
                "(Default)"
            } else {
                &row.name
            };
            for (range, label) in edges.windows(2).zip([name, &row.kind, &row.info]) {
                text(
                    frame,
                    label,
                    at(
                        values,
                        range[0] as i32 + 5,
                        y + 1,
                        (range[1] - range[0]).saturating_sub(9),
                        19,
                    ),
                    0xff000000,
                );
            }
        }
        if let Some(bar) = scrollbar(values, rows.len(), offset) {
            bar.draw(frame, false, false);
        }
        let path = self.path(self.selected());
        let location = if path.is_empty() {
            "Computer".into()
        } else {
            format!("Computer\\{path}")
        };
        text(
            frame,
            if status.is_empty() { &location } else { status },
            at(
                body,
                5,
                body.height as i32 - 20,
                body.width.saturating_sub(10),
                19,
            ),
            0xff202020,
        );
        for (index, (label, x, width, _)) in MENU.iter().enumerate() {
            let bounds = at(body, *x, 0, *width, 22);
            if self.menu == Some(index) {
                frame.fill_rect(bounds.x, bounds.y, bounds.width, bounds.height, 0xffd5eaf6);
            }
            text(
                frame,
                label,
                at(bounds, 6, 2, bounds.width - 6, 19),
                0xff000000,
            );
        }
        if let Some(index) = self.menu {
            for (row, &(label, operation)) in MENU[index].3.iter().enumerate() {
                let bounds = menu_row(body, index, row);
                frame.fill_rect(bounds.x, bounds.y, bounds.width, bounds.height, 0xfff5f5f5);
                frame.fill_rect(bounds.x, bounds.y, 1, bounds.height, 0xff959595);
                frame.fill_rect(
                    bounds.x + bounds.width as i32 - 1,
                    bounds.y,
                    1,
                    bounds.height,
                    0xff959595,
                );
                text(
                    frame,
                    label,
                    at(bounds, 24, 2, bounds.width - 25, 19),
                    if operation == Operation::Close || !path.is_empty() {
                        0xff000000
                    } else {
                        0xff777777
                    },
                );
            }
        }
    }
}

fn menu_row(body: Rect, index: usize, row: usize) -> Rect {
    at(body, MENU[index].1, 22 + 23 * row as i32, 221, 23)
}

fn panes(body: Rect) -> (Rect, Rect) {
    let width = body.width * 2 / 5;
    let height = body.height.saturating_sub(44);
    (
        at(body, 1, 22, width.saturating_sub(1), height),
        at(
            body,
            width as i32 + 3,
            22,
            body.width.saturating_sub(width + 4),
            height,
        ),
    )
}

pub(super) fn capacity(body: Rect) -> usize {
    (panes(body).1.height.saturating_sub(24) / 20).max(1) as usize
}

use crate::applications::shared::scrollbar::Scrollbar;

fn scrollbar(values: Rect, count: usize, offset: usize) -> Option<Scrollbar> {
    let height = values.height.saturating_sub(24);
    Scrollbar::new(
        at(values, values.width as i32 - 16, 22, 15, height),
        count,
        (height / 20).max(1) as usize,
        offset,
    )
}

pub(super) fn rows(path: &str) -> Result<Vec<Row>, String> {
    let mut rows = registry::rows(path)?;
    if !path.is_empty() && rows.iter().all(|row| !row.name.is_empty()) {
        rows.insert(0, Row::new("", "REG_SZ", "(value not set)"));
    }
    Ok(rows)
}
