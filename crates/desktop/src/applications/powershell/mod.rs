mod engine;

use super::{document::Document, editor_view, explorer::input, AppAction};
use crate::{
    control_browser::paint,
    file::FileSystem,
    graphics::{
        font::{FontLibrary, MONOSPACE_FONT, UI_FONT},
        Rect, Surface,
    },
};
use alloc::{format, string::String, vec, vec::Vec};
use engine::{Event, Session};

pub(super) const CONSOLE_SIZE: (i32, i32) = (720, 414);
pub(super) const ISE_SIZE: (i32, i32) = (850, 600);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    pub script: Option<Document>,
    session: Session,
    command: Document,
    lines: Vec<(String, bool)>,
    script_focused: bool,
    history: Vec<String>,
    history_position: usize,
    draft: String,
    scroll: usize,
}

impl Host {
    pub(super) fn new(ise: bool) -> Self {
        Self {
            script: ise.then(|| Document::new("Untitled.ps1")),
            session: Session::new("C:\\".into()),
            command: Document::new(""),
            lines: vec![
                ("Windows PowerShell".into(), false),
                (
                    "NT61 command runtime. Type Get-Command to list supported commands.".into(),
                    false,
                ),
                (String::new(), false),
            ],
            script_focused: ise,
            history: Vec::new(),
            history_position: 0,
            draft: String::new(),
            scroll: 0,
        }
    }

    pub(super) fn set_home(&mut self, files: &mut FileSystem, user: &str) {
        if !user.is_empty() {
            let home = format!("C:\\Users\\{user}");
            if files.resolve(&home).is_some() {
                self.session.cwd = home;
            }
        }
    }

    pub(super) fn new_script(&mut self) {
        self.script = Some(Document::new("Untitled.ps1"));
        self.script_focused = true;
    }

    fn transcript(&mut self, line: String, error: bool) {
        if self.lines.len() >= 512 {
            self.lines.remove(0);
        }
        self.lines.push((line, error));
    }

    fn run(&mut self, files: &mut FileSystem, script: &str) {
        self.scroll = 0;
        for event in self.session.run(files, script) {
            match event {
                Event::Output(output) => self.transcript(output, false),
                Event::Error(error) => self.transcript(error, true),
                Event::Clear => self.lines.clear(),
            }
        }
    }

    fn run_script(&mut self, files: &mut FileSystem) {
        if let Some(script) = &self.script {
            let source = script.editor.text.clone();
            self.transcript(
                format!("PS {}> Run {}", self.session.cwd, script.filename),
                false,
            );
            self.run(files, &source);
        }
    }

    fn replace_command(&mut self, text: &str) {
        self.command = Document::new("");
        self.command.editor.text = text.into();
        self.command.editor.cursor = text.chars().count();
    }

    fn recall(&mut self, previous: bool) {
        let count = self.history.len();
        let target = if previous {
            if self.history_position == count {
                self.draft.clone_from(&self.command.editor.text);
            }
            self.history_position.saturating_sub(1)
        } else {
            self.history_position.saturating_add(1).min(count)
        };
        self.history_position = target;
        let text = self.history.get(target).unwrap_or(&self.draft).clone();
        self.replace_command(&text);
    }

    pub(super) fn key(&mut self, files: &mut FileSystem, key: u8) -> AppAction {
        if self.script.is_some() {
            match key {
                14 => return AppAction::NewDocument,
                15 => return AppAction::Open,
                19 => return self.save(),
                input::REFRESH => {
                    self.run_script(files);
                    return AppAction::None;
                }
                input::SHIFT_TAB => {
                    self.script_focused = !self.script_focused;
                    return AppAction::None;
                }
                _ => {}
            }
        }
        if let Some(script) = self.script.as_mut().filter(|_| self.script_focused) {
            return match key {
                3 => AppAction::Copy(script.selected_text()),
                24 => AppAction::Copy(script.cut()),
                22 => AppAction::Paste,
                26 => {
                    script.undo();
                    AppAction::None
                }
                25 => {
                    script.redo();
                    AppAction::None
                }
                _ => {
                    script.key(key);
                    AppAction::None
                }
            };
        }
        match key {
            13 | 10 => {
                let line = core::mem::take(&mut self.command.editor.text);
                self.command = Document::new("");
                if !line.trim().is_empty() && self.history.last() != Some(&line) {
                    if self.history.len() >= 64 {
                        self.history.remove(0);
                    }
                    self.history.push(line.clone());
                }
                self.draft.clear();
                self.history_position = self.history.len();
                if line.trim().eq_ignore_ascii_case("exit") {
                    return AppAction::RequestClose;
                }
                self.transcript(format!("PS {}> {line}", self.session.cwd), false);
                self.run(files, &line);
            }
            input::UP => self.recall(true),
            input::DOWN => self.recall(false),
            input::PAGE_UP => self.wheel(1),
            input::PAGE_DOWN => self.wheel(-1),
            3 => {
                let selection = self.command.selected_text();
                if !selection.is_empty() {
                    return AppAction::Copy(selection);
                }
                self.replace_command("");
            }
            22 => return AppAction::Paste,
            9 | 27 => {}
            _ if self.command.editor.text.len() < 4096 || !(0x20..=0x7e).contains(&key) => {
                self.command.key(key);
            }
            _ => {}
        }
        AppAction::None
    }

    pub(super) fn paste(&mut self, text: &str) {
        if let Some(script) = self.script.as_mut().filter(|_| self.script_focused) {
            script.insert(&text.replace("\r\n", "\n").replace('\r', "\n"));
        } else {
            let line: String = text
                .lines()
                .next()
                .unwrap_or("")
                .chars()
                .take(4096usize.saturating_sub(self.command.editor.text.len()))
                .collect();
            self.command.insert(&line);
        }
    }

    pub(super) fn save(&self) -> AppAction {
        self.script.as_ref().map_or(AppAction::None, |script| {
            AppAction::Save(script.filename.clone(), script.encoded())
        })
    }

    pub(super) fn wheel(&mut self, delta: i32) {
        self.scroll = if delta > 0 {
            (self.scroll + 3).min(self.lines.len().saturating_sub(1))
        } else {
            self.scroll.saturating_sub(3)
        };
    }

    fn toolbar(body: Rect) -> [Rect; 5] {
        let mut x = body.x + 7;
        [62, 65, 59, 104, 75].map(|w| {
            let button = Rect::new(x, body.y + 6, w, 26);
            x += w as i32 + 5;
            button
        })
    }

    fn script_body(body: Rect) -> Rect {
        Rect::new(
            body.x + 6,
            body.y + 55,
            body.width.saturating_sub(12),
            body.height.saturating_sub(58) / 2,
        )
    }

    fn console_body(&self, body: Rect) -> Rect {
        if self.script.is_none() {
            return body;
        }
        let script = Self::script_body(body);
        let offset = (script.y - body.y) as u32 + script.height + 2;
        Rect::new(
            body.x + 6,
            body.y + offset as i32,
            body.width.saturating_sub(12),
            body.height.saturating_sub(offset + 6),
        )
    }

    pub(super) fn pointer(
        &mut self,
        files: &mut FileSystem,
        body: Rect,
        x: i32,
        y: i32,
        down: bool,
        held: bool,
    ) -> (bool, AppAction) {
        if down && self.script.is_some() {
            if let Some(button) = Self::toolbar(body).iter().position(|r| r.contains(x, y)) {
                let action = match button {
                    0 => AppAction::NewDocument,
                    1 => AppAction::Open,
                    2 => self.save(),
                    3 => {
                        self.run_script(files);
                        AppAction::None
                    }
                    _ => {
                        self.lines.clear();
                        self.scroll = 0;
                        AppAction::None
                    }
                };
                return (true, action);
            }
            self.script_focused = Self::script_body(body).contains(x, y);
        }
        if let Some(script) = self.script.as_mut().filter(|_| self.script_focused) {
            return (
                editor_view::pointer(script, Self::script_body(body), x, y, down, held) || down,
                AppAction::None,
            );
        }
        (down, AppAction::None)
    }

    pub(super) fn draw<F: Fn(&mut Surface, &str, Rect, u32)>(
        &self,
        frame: &mut Surface,
        body: Rect,
        fonts: &FontLibrary,
        text: &F,
    ) {
        let Ok(font) = fonts.get(UI_FONT) else {
            return;
        };
        if let Some(script) = &self.script {
            frame.fill_rect(body.x, body.y, body.width, body.height, 0xffe7ecf2);
            for (r, title) in Self::toolbar(body).into_iter().zip([
                "New",
                "Open...",
                "Save",
                "Run Script (F5)",
                "Clear Host",
            ]) {
                paint::button(frame, r, title, true, &font);
            }
            let marker = if script.dirty { "*" } else { "" };
            text(
                frame,
                &format!("{}{marker}", script.filename),
                Rect::new(body.x + 13, body.y + 36, body.width.saturating_sub(26), 20),
                0xff163b60,
            );
            let editor = Self::script_body(body);
            let script_font = fonts.get(MONOSPACE_FONT).unwrap_or(font);
            editor_view::draw(script, frame, editor, &|frame, value, bounds, color| {
                paint::label(&script_font, frame, value, bounds, color, 12);
            });
            if self.script_focused {
                frame.stroke_rounded_rect(editor_view::bounds(editor), 0, 1, 0xff5c8cba);
            }
        }
        let console = self.console_body(body);
        frame.fill_rect(
            console.x,
            console.y,
            console.width,
            console.height,
            0xff012456,
        );
        let rows = (console.height.saturating_sub(9) / 18).max(1) as usize;
        let end = self.lines.len().saturating_sub(self.scroll);
        let start = end.saturating_sub(rows.saturating_sub(1));
        let draw_row = |frame: &mut Surface, row: usize, line: &str, color| {
            text(
                frame,
                line,
                Rect::new(
                    console.x + 8,
                    console.y + 5 + row as i32 * 18,
                    console.width.saturating_sub(16),
                    18,
                ),
                color,
            );
        };
        for (row, (line, error)) in self.lines[start..end].iter().enumerate() {
            draw_row(
                frame,
                row,
                line,
                if *error { 0xffffaaaa } else { 0xfff6f8fc },
            );
        }
        if self.scroll == 0 {
            let line = &self.command.editor.text;
            let caret = line
                .char_indices()
                .nth(self.command.editor.cursor)
                .map_or(line.len(), |(i, _)| i);
            let marker = if self.script_focused { "" } else { "▏" };
            draw_row(
                frame,
                end - start,
                &format!(
                    "PS {}> {}{marker}{}",
                    self.session.cwd,
                    &line[..caret],
                    &line[caret..]
                ),
                0xfff6f8fc,
            );
        }
    }
}
