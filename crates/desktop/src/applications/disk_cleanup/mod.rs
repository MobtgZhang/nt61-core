use super::{
    explorer::input,
    view::{Button, Command as ViewCommand},
    AppAction, AppId,
};
use crate::{
    control_browser::paint::{button, label, wrapped_label},
    file::{valid_component, FileSystem, NodeKind},
    graphics::{font::FontLib, Rect, Surface},
};
use alloc::{format, string::String, vec::Vec};
use nt61_abi::dialog_bridge as wire;

pub(super) const DELETE_FILES: u32 = 1;

pub(super) fn confirmation() -> wire::Packet {
    let mut packet = wire::EMPTY;
    packet.values[0] = wire::TASK_DIALOG;
    packet.values[4..7].copy_from_slice(&[0x08, DELETE_FILES, DELETE_FILES]);
    packet.set_string(0, "Disk Cleanup");
    packet.set_string(
        1,
        "Are you sure you want to permanently delete these files?",
    );
    packet.set_string(3, "Delete Files");
    packet
}

const TEXT: u32 = 0xff000000;
const FACE: u32 = 0xfff0f0f0;
const PAPER: u32 = 0xffffffff;
const BORDER: u32 = 0xffa0a0a0;
const SELECTED: u32 = 0xffdceaf9;

const CATEGORIES: [(&str, &str); 3] = [
    (
        "System error memory dump files",
        "Remove memory dump files created when the system stopped unexpectedly.",
    ),
    (
        "System error minidump files",
        "Remove small memory dump files created when the system stopped unexpectedly.",
    ),
    (
        "Thumbnails",
        "Windows keeps a copy of your picture, video, and document thumbnails. The thumbnails will be recreated as needed.",
    ),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Select(usize),
    Toggle(usize),
    Ok,
    Cancel,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Candidate {
    id: u32,
    path: String,
    size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dialog {
    files: [Vec<Candidate>; CATEGORIES.len()],
    selected: usize,
    checked: [bool; CATEGORIES.len()],
    error: Option<u32>,
}

impl Default for Dialog {
    fn default() -> Self {
        Self {
            files: Default::default(),
            selected: 2,
            checked: [false, false, true],
            error: None,
        }
    }
}

fn at(b: Rect, x: i32, y: i32, width: u32, height: u32) -> Rect {
    Rect::new(b.x + x, b.y + y, width, height)
}

fn text(frame: &mut Surface, font: &FontLib, value: &str, b: Rect) {
    label(font, frame, value, b, TEXT, 12);
}

fn scan_directory(
    files: &mut FileSystem,
    path: &str,
    matches: impl Fn(&str) -> bool,
) -> Result<Vec<Candidate>, u32> {
    files.last_error = None;
    let Some(directory) = files.resolve(path) else {
        return match files.last_error {
            None => Ok(Vec::new()),
            Some(status) => Err(status),
        };
    };
    if !files
        .node(directory)
        .is_some_and(|node| node.kind == NodeKind::Directory)
    {
        return Ok(Vec::new());
    }
    files.refresh_directory(directory)?;
    Ok(files
        .iter_children(directory)
        .filter(|entry| entry.kind == NodeKind::File && matches(&entry.name))
        .filter_map(|entry| {
            Some(Candidate {
                id: entry.id,
                path: files.path(entry.id)?,
                size: super::explorer::file_size(entry),
            })
        })
        .collect())
}

fn is_minidump(name: &str) -> bool {
    let Some((stem, extension)) = name.rsplit_once('.') else {
        return false;
    };
    let mut parts = stem.split('-');
    extension.eq_ignore_ascii_case("dmp")
        && stem
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'-')
        && parts.next().is_some_and(|date| date.len() == 6)
        && parts
            .next()
            .is_some_and(|identifier| !identifier.is_empty())
        && parts.next().is_some_and(|sequence| !sequence.is_empty())
        && parts.next().is_none()
}

fn is_thumbnail_cache(name: &str) -> bool {
    ["32", "96", "256", "1024", "idx", "sr"]
        .iter()
        .any(|size| name.eq_ignore_ascii_case(&format!("thumbcache_{size}.db")))
}

fn scan(files: &mut FileSystem, user: &str) -> [Result<Vec<Candidate>, u32>; CATEGORIES.len()] {
    let dumps = scan_directory(files, r"C:\Windows", |name| {
        name.eq_ignore_ascii_case("MEMORY.DMP")
    });
    let minidumps = scan_directory(files, r"C:\Windows\Minidump", is_minidump);
    let caches = if valid_component(user) {
        let directory = format!(r"C:\Users\{user}\AppData\Local\Microsoft\Windows\Explorer");
        scan_directory(files, &directory, is_thumbnail_cache)
    } else {
        Ok(Vec::new())
    };
    [dumps, minidumps, caches]
}

fn size_text(bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    if bytes >= MIB {
        format!("{}.{:01} MB", bytes / MIB, (bytes % MIB) * 10 / MIB)
    } else {
        format!("{} KB", bytes.div_ceil(1024))
    }
}

impl Dialog {
    pub(super) fn report_error(&mut self, status: u32) {
        self.error = Some(status);
    }

    pub fn scan(&mut self, files: &mut FileSystem, user: &str) {
        self.error = None;
        for (slot, result) in self.files.iter_mut().zip(scan(files, user)) {
            *slot = match result {
                Ok(entries) => entries,
                Err(status) => {
                    self.error.get_or_insert(status);
                    Vec::new()
                }
            };
        }
    }

    pub fn clean(&mut self, files: &mut FileSystem, user: &str) -> bool {
        let preview = core::mem::take(&mut self.files);
        self.scan(files, user);
        let mut error = self.error;
        let mut changed = false;
        for (index, current) in self.files.iter().enumerate() {
            if !self.checked[index] {
                continue;
            }
            for candidate in current {
                if !preview[index].contains(candidate) {
                    error.get_or_insert(nt61_abi::desktop_bridge::STATUS_INVALID_PARAMETER);
                    continue;
                }
                match files.remove(candidate.id) {
                    Ok(()) => changed = true,
                    Err(status) => {
                        error.get_or_insert(status);
                    }
                }
            }
        }
        if changed {
            if let Err(status) = files.flush() {
                error.get_or_insert(status);
            }
            files.refresh_volume_space();
        }
        if let Some(status) = error {
            self.scan(files, user);
            self.error = Some(status);
            return false;
        }
        true
    }

    fn total(&self, checked_only: bool) -> u64 {
        self.files
            .iter()
            .enumerate()
            .filter(|(index, _)| !checked_only || self.checked[*index])
            .flat_map(|(_, entries)| entries)
            .fold(0u64, |total, candidate| {
                total.saturating_add(candidate.size)
            })
    }

    fn has_selection(&self) -> bool {
        self.checked
            .iter()
            .zip(&self.files)
            .any(|(checked, entries)| *checked && !entries.is_empty())
    }

    pub fn execute(&mut self, command: Command) -> AppAction {
        match command {
            Command::Select(index) => self.selected = index,
            Command::Toggle(index) => {
                self.selected = index;
                self.checked[index] = !self.checked[index];
            }
            Command::Ok if self.has_selection() => return AppAction::ConfirmDiskCleanup,
            Command::Ok | Command::Cancel => return AppAction::Close,
        }
        AppAction::None
    }

    pub fn key(&mut self, key: u8) -> AppAction {
        match key {
            input::UP => self.execute(Command::Select(self.selected.saturating_sub(1))),
            input::DOWN => self.execute(Command::Select(
                (self.selected + 1).min(CATEGORIES.len() - 1),
            )),
            b' ' => self.execute(Command::Toggle(self.selected)),
            b'\r' | b'\n' => self.execute(Command::Ok),
            27 => self.execute(Command::Cancel),
            _ => AppAction::None,
        }
    }

    fn button_rows(b: Rect) -> [(Rect, &'static str, Command); 2] {
        [
            (at(b, 229, 400, 75, 23), "OK", Command::Ok),
            (at(b, 312, 400, 75, 23), "Cancel", Command::Cancel),
        ]
    }

    pub fn buttons(b: Rect) -> Vec<Button> {
        let mut buttons: Vec<_> = Self::button_rows(b)
            .into_iter()
            .map(|(bounds, label, command)| Button {
                bounds,
                label: label.into(),
                command: ViewCommand::Cleanup(command),
            })
            .collect();
        for (index, (name, _)) in CATEGORIES.iter().enumerate() {
            let y = 144 + index as i32 * 20;
            buttons.push(Button {
                bounds: at(b, 24, y, 18, 20),
                label: (*name).into(),
                command: ViewCommand::Cleanup(Command::Toggle(index)),
            });
            buttons.push(Button {
                bounds: at(b, 42, y, 323, 20),
                label: (*name).into(),
                command: ViewCommand::Cleanup(Command::Select(index)),
            });
        }
        buttons
    }

    pub fn draw(&self, frame: &mut Surface, b: Rect, font: &FontLib) {
        frame.blend_rect(b, FACE);
        frame.blend_rect(at(b, 11, 32, 379, 353), PAPER);
        frame.stroke_rounded_rect(at(b, 11, 32, 379, 353), 0, 1, BORDER);
        frame.blend_rect(at(b, 11, 12, 96, 21), PAPER);
        frame.stroke_rounded_rect(at(b, 11, 12, 96, 21), 0, 1, BORDER);
        frame.blend_rect(at(b, 12, 31, 94, 2), PAPER);
        text(frame, font, "Disk Cleanup", at(b, 17, 16, 89, 17));
        super::icons::draw(frame, AppId::DiskCleanup, at(b, 23, 49, 32, 32));
        wrapped_label(
            font,
            frame,
            &format!(
                "You can use Disk Cleanup to free up to {} of disk space on (C:).",
                size_text(self.total(false))
            ),
            at(b, 67, 50, 290, 43),
            TEXT,
            12,
            16,
        );
        text(frame, font, "Files to delete:", at(b, 23, 117, 200, 18));
        frame.stroke_rounded_rect(at(b, 23, 139, 352, 123), 0, 1, BORDER);
        for (index, (name, _)) in CATEGORIES.iter().enumerate() {
            let y = 144 + index as i32 * 20;
            if index == self.selected {
                frame.blend_rect(at(b, 43, y, 328, 20), SELECTED);
            }
            let check = at(b, 28, y + 4, 13, 13);
            frame.stroke_rounded_rect(check, 0, 1, BORDER);
            if self.checked[index] {
                for (x, dy) in [(3, 6), (4, 7), (5, 8), (6, 7), (7, 6), (8, 5), (9, 4)] {
                    frame.fill_rect(check.x + x, check.y + dy, 1, 2, TEXT);
                }
            }
            text(frame, font, name, at(b, 48, y + 3, 236, 17));
            let size = self.files[index]
                .iter()
                .fold(0u64, |sum, entry| sum.saturating_add(entry.size));
            text(frame, font, &size_text(size), at(b, 293, y + 3, 76, 17));
        }
        text(
            frame,
            font,
            "Total amount of disk space you gain:",
            at(b, 23, 273, 264, 18),
        );
        text(
            frame,
            font,
            &size_text(self.total(true)),
            at(b, 293, 273, 80, 18),
        );
        text(frame, font, "Description", at(b, 23, 297, 260, 18));
        frame.stroke_rounded_rect(at(b, 23, 316, 352, 56), 0, 1, BORDER);
        let description = self.error.map_or_else(
            || String::from(CATEGORIES[self.selected].1),
            |status| format!("Disk Cleanup could not process all files (0x{status:08X})."),
        );
        wrapped_label(
            font,
            frame,
            &description,
            at(b, 29, 321, 338, 46),
            TEXT,
            12,
            15,
        );
        for (bounds, label, _) in Self::button_rows(b) {
            button(frame, bounds, label, true, font);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_only_removes_selected_files_seen_at_scan() {
        let mut files = FileSystem::new();
        let windows = files.mkdir(files.root_id(), "Windows");
        let minidump = files.mkdir(windows, "Minidump");
        let selected = files.touch(minidump, "121326-12345-01.dmp", b"first");
        let unrelated = files.touch(minidump, "notes.dmp", b"keep");
        let unchecked = files.touch(windows, "MEMORY.DMP", b"keep");
        let mut dialog = Dialog::default();
        dialog.scan(&mut files, "Administrator");
        dialog.execute(Command::Toggle(1));
        assert_eq!(dialog.total(true), 5);
        let later = files.touch(minidump, "121326-12345-02.dmp", b"new");
        assert_eq!(dialog.execute(Command::Ok), AppAction::ConfirmDiskCleanup);
        assert!(!dialog.clean(&mut files, "Administrator"));
        assert!(files.node(selected).unwrap().deleted);
        for id in [unrelated, unchecked, later] {
            assert!(!files.node(id).unwrap().deleted);
        }
        assert_eq!(dialog.execute(Command::Ok), AppAction::ConfirmDiskCleanup);
        assert!(dialog.clean(&mut files, "Administrator"));
        assert!(files.node(later).unwrap().deleted);
    }
}
