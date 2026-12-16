//! Shared application chrome, rendering and hit geometry. Text is supplied by the host font renderer.
use super::{
    minesweeper::{Difficulty, Outcome},
    paint::{Tool, COLORS},
    AppAction, AppId, AppState, ApplicationSession, Environment,
};
use crate::{
    compositor::aero,
    graphics::{Rect, Surface},
};
use alloc::{format, string::String, vec::Vec};
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Photo(super::photo_viewer::Command),
    Device(super::device_manager::Command),
    TaskManager(super::task_manager::Command),
    Media(super::media_player::Command),
    WordPad(super::wordpad::Command),
    Notepad(super::notepad::Command),
    Calculator(super::calculator::Function),
    Recognize(usize),
    EraseInk,
    BackspaceExpression,
    Mobility(i8),
    Key(u8),
    File,
    EditorMenu(u8),
    WordWrap,
    FindNext,
    About,
    Open,
    Save,
    SaveAs,
    NewDocument,
    Exit,
    Redo,
    Cut,
    Find,
    Replace,
    PaintTab(bool),
    Rotate,
    Flip(bool),
    BrushSize,
    PaintZoom(i32),
    Grid,
    ResizeHalf,
    New,
    Undo,
    Bold,
    Italic,
    Copy,
    Paste,
    Color(usize),
    EditColors,
    Print,
    PageSetup,
    Tool(Tool),
    Character(u32),
    Page(i32),
    Run,
    SelectTask(u32),
    TaskPage(usize),
    ProcessPage(i32),
    ActivateTask,
    EndTask,
    Shift,
    Type(u8),
    Zoom(i32),
    Capture,
    CaptureRectangle,
    Recording(super::sound_recorder::Command),
    DiscardRecording,
    MemoryDiagnostic(usize),
    ServiceConsole(super::services::Command),
    EventViewer(super::event_viewer::Command),
    DirectX(super::directx_diagnostic::Command),
    Performance(super::performance_monitor::Command),
    Cleanup(super::disk_cleanup::Command),
    Steps(super::steps_recorder::Command),
    Game(usize),
    Difficulty(Difficulty),
    Flag(usize),
    Launch(AppId),
    Topic(usize),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Button {
    pub bounds: Rect,
    pub label: String,
    pub command: Command,
}
fn button(
    out: &mut Vec<Button>,
    body: Rect,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    label: &str,
    command: Command,
) {
    let bounds = Rect::new(body.x + x, body.y + y, w, h);
    if bounds.intersection(&body) == Some(bounds) {
        out.push(Button {
            bounds,
            label: label.into(),
            command,
        });
    }
}
pub fn buttons(app: &ApplicationSession, b: Rect, env: &Environment) -> Vec<Button> {
    let mut out = Vec::new();
    if app.id == AppId::PhotoViewer {
        return super::photo_viewer::buttons(app, b);
    }
    if app.id == AppId::DeviceManager {
        return super::device_manager::buttons(app, b);
    }
    if app.id == AppId::MediaPlayer {
        return super::media_player::buttons(app, b);
    }
    if app.id == AppId::TaskManager {
        return super::task_manager::buttons(app, b, env);
    }
    if app.id == AppId::WordPad {
        return super::wordpad::buttons(app, b);
    }
    if app.id == AppId::Notepad {
        for (i, label) in ["File", "Edit", "Format", "View", "Help"]
            .iter()
            .enumerate()
        {
            out.push(Button {
                bounds: super::notepad::menu_bar(b, i),
                label: (*label).into(),
                command: Command::EditorMenu(i as u8),
            });
        }
        if app.menu {
            for (bounds, item) in super::notepad::popup_rects(app, b) {
                if let Some(c) = item.command {
                    out.push(Button {
                        bounds,
                        label: item.label.into(),
                        command: Command::Notepad(c),
                    });
                }
            }
        }
        return out;
    }
    match &app.state {
        AppState::DiskCleanup(_) => return super::disk_cleanup::Dialog::buttons(b),
        AppState::StepsRecorder(recorder) => return recorder.buttons(b),
        AppState::MemoryDiagnostic(dialog) => return dialog.buttons(b),
        AppState::Services(console) => return console.buttons(b),
        AppState::EventViewer(viewer) => return viewer.buttons(b),
        AppState::DirectXDiagnostic(diagnostic) => return diagnostic.buttons(b),
        AppState::PerformanceMonitor(console) => return console.buttons(b),
        AppState::DiskManagement(_)
        | AppState::ComputerManagement(_)
        | AppState::TaskDialog(_)
        | AppState::SystemConfiguration(_)
        | AppState::Administration(_)
        | AppState::RepairDisc(_)
        | AppState::UacSettings(_)
        | AppState::WindowsFeatures(_)
        | AppState::RemoteAssistance(_) => {
            return out;
        }
        AppState::CommandPrompt(_)
        | AppState::PowerShell(_)
        | AppState::MediaPlayer(_)
        | AppState::PhotoViewer(_)
        | AppState::DeviceManager(_) => {}
        AppState::MathInput(panel) => {
            button(&mut out, b, 12, 8, 84, 26, "Erase Ink", Command::EraseInk);
            button(
                &mut out,
                b,
                100,
                8,
                84,
                26,
                "Backspace",
                Command::BackspaceExpression,
            );
            if !panel.expression.is_empty() {
                button(&mut out, b, 188, 8, 108, 26, "Copy Equation", Command::Copy);
            }
            let candidate_width = b.width.saturating_sub(36) / 3;
            for (i, candidate) in panel.candidates.iter().enumerate() {
                button(
                    &mut out,
                    b,
                    12 + (candidate_width + 6) as i32 * i as i32,
                    b.height.saturating_sub(62) as i32,
                    candidate_width,
                    28,
                    candidate,
                    Command::Recognize(i),
                );
            }
        }
        AppState::SoundRecorder(recorder) => {
            use super::sound_recorder::Command as Recording;
            if recorder.running {
                button(
                    &mut out,
                    b,
                    12,
                    20,
                    132,
                    30,
                    "Stop Recording",
                    Command::Recording(Recording::Stop),
                );
            } else if recorder.has_audio() {
                button(&mut out, b, 12, 20, 132, 30, "Save As", Command::SaveAs);
                button(
                    &mut out,
                    b,
                    12,
                    58,
                    132,
                    28,
                    "Discard Recording",
                    Command::DiscardRecording,
                );
            } else {
                button(
                    &mut out,
                    b,
                    12,
                    20,
                    132,
                    30,
                    "Start Recording",
                    Command::Recording(Recording::Start),
                );
            }
        }
        AppState::Mobility => {
            let mute = if env.muted { "Unmute" } else { "Mute" };
            if env.audio {
                for (i, (label, value)) in [("−", -5), ("+", 5), (mute, 0)].into_iter().enumerate()
                {
                    button(
                        &mut out,
                        b,
                        18 + i as i32 * 54,
                        72,
                        50,
                        28,
                        label,
                        Command::Mobility(value),
                    );
                }
            }
            button(
                &mut out,
                b,
                226,
                72,
                136,
                28,
                "Screen Resolution",
                Command::Mobility(1),
            );
        }
        AppState::Calculator(calc) => {
            use super::calculator::{Function as Calc, Mode, MODES};
            for (i, (mode, label)) in MODES.into_iter().enumerate() {
                button(
                    &mut out,
                    b,
                    12 + 75 * i as i32,
                    8,
                    73,
                    24,
                    label,
                    Command::Calculator(Calc::Mode(mode)),
                );
            }
            let rows: [&[(&str, u8)]; 6] = [
                &[("MC", b'x'), ("MR", b'p'), ("MS", b'm'), ("M+", b'a')],
                &[
                    ("Back", 8),
                    (
                        "CE",
                        if calc.mode == Mode::Programmer {
                            b'k'
                        } else {
                            b'e'
                        },
                    ),
                    ("C", b'c'),
                    ("+/-", b'n'),
                ],
                &[("7", b'7'), ("8", b'8'), ("9", b'9'), ("/", b'/')],
                &[("4", b'4'), ("5", b'5'), ("6", b'6'), ("*", b'*')],
                &[("1", b'1'), ("2", b'2'), ("3", b'3'), ("-", b'-')],
                &[("0", b'0'), (".", b'.'), ("=", b'='), ("+", b'+')],
            ];
            for (y, row) in rows.iter().enumerate() {
                for (x, (label, key)) in row.iter().enumerate() {
                    if calc.mode == Mode::Programmer
                        && (*key == b'.'
                            || key.is_ascii_digit() && u32::from(*key - b'0') >= calc.base)
                    {
                        continue;
                    }
                    button(
                        &mut out,
                        b,
                        16 + x as i32 * 68,
                        92 + y as i32 * 43,
                        62,
                        36,
                        label,
                        Command::Key(*key),
                    );
                }
            }
            let mut controls = Vec::new();
            match calc.mode {
                Mode::Standard => controls.extend([
                    ("%", Command::Key(b'%')),
                    ("√", Command::Key(b's')),
                    ("1/x", Command::Key(b'r')),
                ]),
                Mode::Scientific => {
                    controls.push((
                        if calc.radians { "Radians" } else { "Degrees" },
                        Command::Calculator(Calc::Radians),
                    ));
                    controls.extend(
                        [
                            ("sin", b's'),
                            ("cos", b'c'),
                            ("tan", b't'),
                            ("log", b'l'),
                            ("ln", b'n'),
                            ("x²", b'q'),
                            ("n!", b'!'),
                            ("π", b'p'),
                        ]
                        .map(|(name, op)| (name, Command::Calculator(Calc::Scientific(op)))),
                    );
                    controls.extend([("xʸ", Command::Key(b'^')), ("√", Command::Key(b's'))]);
                }
                Mode::Programmer => {
                    for (label, base) in [("Hex", 16), ("Dec", 10), ("Oct", 8), ("Bin", 2)] {
                        controls.push((label, Command::Calculator(Calc::Base(base))));
                    }
                    controls.push((
                        match calc.bits {
                            8 => "Byte",
                            16 => "Word",
                            32 => "DWORD",
                            _ => "QWORD",
                        },
                        Command::Calculator(Calc::WordSize),
                    ));
                    controls.extend(
                        [
                            ("And", b'&'),
                            ("Or", b'|'),
                            ("Xor", b'^'),
                            ("Not", b'~'),
                            ("<<", b'<'),
                            (">>", b'>'),
                        ]
                        .map(|(name, key)| (name, Command::Key(key))),
                    );
                    if calc.base == 16 {
                        controls.extend(
                            [
                                ("A", b'A'),
                                ("B", b'B'),
                                ("C", b'C'),
                                ("D", b'D'),
                                ("E", b'E'),
                                ("F", b'F'),
                            ]
                            .map(|(name, key)| (name, Command::Key(key))),
                        );
                    }
                }
                Mode::Statistics => controls.extend([
                    ("Add", Command::Calculator(Calc::AddSample)),
                    ("Remove", Command::Calculator(Calc::RemoveSample)),
                    ("Clear", Command::Calculator(Calc::ClearSamples)),
                    ("Mean", Command::Calculator(Calc::Statistic(b'a'))),
                    ("Sum", Command::Calculator(Calc::Statistic(b's'))),
                    ("Σx²", Command::Calculator(Calc::Statistic(b'q'))),
                    ("s", Command::Calculator(Calc::Statistic(b'd'))),
                ]),
            }
            for (i, (label, command)) in controls.into_iter().enumerate() {
                button(
                    &mut out,
                    b,
                    16 + i as i32 % 6 * 50,
                    354 + i as i32 / 6 * 29,
                    48,
                    26,
                    label,
                    command,
                );
            }
        }
        AppState::Paint(_) => out = super::paint::ui::buttons(app, b),
        AppState::Document(_) if app.id == AppId::Notepad => {
            for (i, (label, command)) in [
                ("File", Command::File),
                ("Edit", Command::EditorMenu(1)),
                ("Format", Command::EditorMenu(2)),
                ("Help", Command::EditorMenu(3)),
            ]
            .into_iter()
            .enumerate()
            {
                button(&mut out, b, 4 + i as i32 * 62, 4, 58, 26, label, command);
            }
        }
        AppState::Document(_) => {
            for (i, (label, command)) in [
                ("File", Command::File),
                ("Undo", Command::Undo),
                ("Redo", Command::Redo),
                ("Cut", Command::Cut),
                ("Copy", Command::Copy),
                ("Paste", Command::Paste),
                ("Find", Command::Find),
                ("Replace", Command::Replace),
            ]
            .into_iter()
            .enumerate()
            {
                button(&mut out, b, 4 + i as i32 * 67, 4, 63, 26, label, command);
            }
            if app.id == AppId::WordPad {
                button(&mut out, b, 544, 4, 32, 26, "B", Command::Bold);
                button(&mut out, b, 580, 4, 32, 26, "I", Command::Italic);
            }
        }
        AppState::CharacterMap { page, .. } => {
            button(&mut out, b, 10, 8, 82, 28, "Previous", Command::Page(-1));
            button(&mut out, b, 98, 8, 82, 28, "Next", Command::Page(1));
            button(
                &mut out,
                b,
                186,
                8,
                110,
                28,
                "Copy character",
                Command::Copy,
            );
            for i in 0..96 {
                let code = page + i;
                if let Some(ch) = char::from_u32(code) {
                    button(
                        &mut out,
                        b,
                        12 + (i % 16) as i32 * 32,
                        52 + (i / 16) as i32 * 38,
                        30,
                        34,
                        &ch.to_string(),
                        Command::Character(code),
                    );
                }
            }
        }
        AppState::TaskManager { page, offset, .. } => {
            for (i, label) in ["Applications", "Processes", "Performance"]
                .iter()
                .enumerate()
            {
                button(
                    &mut out,
                    b,
                    12 + i as i32 * 130,
                    8,
                    124,
                    27,
                    label,
                    Command::TaskPage(i),
                );
            }
            let y = b.height.saturating_sub(68) as i32;
            if *page == 0 {
                for (i, t) in env.tasks.iter().take(10).enumerate() {
                    button(
                        &mut out,
                        b,
                        12,
                        65 + i as i32 * 27,
                        b.width.saturating_sub(24),
                        25,
                        &format!(
                            "{}    {}",
                            t.title,
                            if t.minimized { "Minimized" } else { "Running" }
                        ),
                        Command::SelectTask(t.id),
                    );
                }
                button(
                    &mut out,
                    b,
                    12,
                    y,
                    110,
                    28,
                    "Switch To",
                    Command::ActivateTask,
                );
                button(&mut out, b, 132, y, 110, 28, "End Task", Command::EndTask);
            } else if *page == 1 {
                let count = env.processes.as_ref().map_or(0, |s| s.processes.len());
                if *offset > 0 {
                    button(
                        &mut out,
                        b,
                        12,
                        y,
                        110,
                        28,
                        "Previous",
                        Command::ProcessPage(-1),
                    );
                }
                if offset.saturating_add(8) < count {
                    button(
                        &mut out,
                        b,
                        132,
                        y,
                        110,
                        28,
                        "Next",
                        Command::ProcessPage(1),
                    );
                }
            }
        }
        AppState::ResourceMonitor(monitor) => {
            for (i, label) in ["Overview", "CPU", "Memory"].iter().enumerate() {
                button(
                    &mut out,
                    b,
                    12 + i as i32 * 130,
                    8,
                    124,
                    27,
                    label,
                    Command::TaskPage(i),
                );
            }
            if monitor.page != 0 {
                let count = env.processes.as_ref().map_or(0, |s| s.processes.len());
                let offset = monitor.visible_offset(count);
                let y = b.height.saturating_sub(68) as i32;
                if offset > 0 {
                    button(
                        &mut out,
                        b,
                        12,
                        y,
                        110,
                        28,
                        "Previous",
                        Command::ProcessPage(-1),
                    );
                }
                if offset.saturating_add(super::resource_monitor::PAGE_SIZE) < count {
                    button(
                        &mut out,
                        b,
                        132,
                        y,
                        110,
                        28,
                        "Next",
                        Command::ProcessPage(1),
                    );
                }
            }
        }
        AppState::Run { .. } => {
            button(&mut out, b, 12, 112, 90, 28, "OK", Command::Run);
        }
        AppState::Keyboard { shift } => {
            for (row, keys) in ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"]
                .iter()
                .enumerate()
            {
                for (col, key) in keys.bytes().enumerate() {
                    let key = if *shift {
                        key.to_ascii_uppercase()
                    } else {
                        key
                    };
                    button(
                        &mut out,
                        b,
                        12 + col as i32 * 43,
                        36 + row as i32 * 42,
                        39,
                        36,
                        &(key as char).to_string(),
                        Command::Type(key),
                    );
                }
            }
            for (i, (label, command)) in [
                ("Shift", Command::Shift),
                ("Space", Command::Type(b' ')),
                ("Back", Command::Type(8)),
                ("Enter", Command::Type(13)),
            ]
            .into_iter()
            .enumerate()
            {
                button(
                    &mut out,
                    b,
                    12 + i as i32 * 105,
                    212,
                    98,
                    32,
                    label,
                    command,
                );
            }
        }
        AppState::Magnifier { .. } => {
            button(&mut out, b, 10, 8, 64, 28, "-", Command::Zoom(-1));
            button(&mut out, b, 82, 8, 64, 28, "+", Command::Zoom(1));
            button(
                &mut out,
                b,
                154,
                8,
                150,
                28,
                "Refresh capture",
                Command::Capture,
            );
        }
        AppState::Snipping { image } => {
            button(
                &mut out,
                b,
                10,
                8,
                100,
                28,
                "Rectangular",
                Command::CaptureRectangle,
            );
            button(
                &mut out,
                b,
                116,
                8,
                100,
                28,
                "Full-screen",
                Command::Capture,
            );
            if image.is_some() {
                button(&mut out, b, 222, 8, 90, 28, "Save As", Command::SaveAs);
            }
        }
        AppState::Game(_) => {}
        AppState::Minesweeper(game) => {
            button(&mut out, b, 12, 8, 100, 28, "New game", Command::New);
            for (i, difficulty) in Difficulty::ALL.into_iter().enumerate() {
                button(
                    &mut out,
                    b,
                    117 + 112 * i as i32,
                    8,
                    108,
                    28,
                    difficulty.label(),
                    Command::Difficulty(difficulty),
                );
            }
            let cell = (b.width.saturating_sub(36) / game.width as u32)
                .min(b.height.saturating_sub(89) / game.height as u32)
                .min(29);
            for i in 0..game.mines.len() {
                button(
                    &mut out,
                    b,
                    18 + (i % game.width) as i32 * cell as i32,
                    60 + (i / game.width) as i32 * cell as i32,
                    cell.saturating_sub(1),
                    cell.saturating_sub(1),
                    "",
                    Command::Game(i),
                );
            }
        }
        AppState::Information { .. } => match app.id {
            AppId::GamesExplorer => {
                for (index, id) in AppId::GAMES.into_iter().enumerate() {
                    button(
                        &mut out,
                        b,
                        20 + 174 * (index % 3) as i32,
                        57 + 44 * (index / 3) as i32,
                        166,
                        36,
                        id.application().title,
                        Command::Launch(id),
                    );
                }
            }
            AppId::DefaultPrograms => {
                for (i, (label, id)) in [
                    ("Text documents: Notepad", AppId::Notepad),
                    ("RTF documents: WordPad", AppId::WordPad),
                    ("BMP images: Paint", AppId::Paint),
                ]
                .into_iter()
                .enumerate()
                {
                    button(
                        &mut out,
                        b,
                        20,
                        70 + i as i32 * 44,
                        300,
                        36,
                        label,
                        Command::Launch(id),
                    );
                }
            }
            AppId::EaseOfAccessCenter => {
                button(
                    &mut out,
                    b,
                    16,
                    148,
                    244,
                    36,
                    "Start Magnifier",
                    Command::Launch(AppId::Magnifier),
                );
                button(
                    &mut out,
                    b,
                    16,
                    196,
                    244,
                    36,
                    "Start On-Screen Keyboard",
                    Command::Launch(AppId::OnScreenKeyboard),
                );
            }
            AppId::GettingStarted | AppId::Help => {
                for (i, label) in [
                    "Desktop and applications",
                    "Files and documents",
                    "Keyboard shortcuts",
                    "System and compatibility",
                ]
                .iter()
                .enumerate()
                {
                    button(
                        &mut out,
                        b,
                        12,
                        55 + i as i32 * 36,
                        218,
                        30,
                        label,
                        Command::Topic(i),
                    );
                }
            }
            _ => {}
        },
    }
    if app.menu {
        let items: Vec<(&str, Command)> = match app.menu_kind {
            1 => alloc::vec![
                ("Undo    Ctrl+Z", Command::Undo),
                ("Redo    Ctrl+Y", Command::Redo),
                ("Cut    Ctrl+X", Command::Cut),
                ("Copy    Ctrl+C", Command::Copy),
                ("Paste    Ctrl+V", Command::Paste),
                (
                    "Delete    Del",
                    Command::Key(super::explorer::input::DELETE)
                ),
                ("Find...    Ctrl+F", Command::Find),
                ("Find Next", Command::FindNext),
                ("Replace...", Command::Replace),
                ("Select All    Ctrl+A", Command::Key(1))
            ],
            2 => alloc::vec![("Word Wrap", Command::WordWrap)],
            3 => alloc::vec![("About Notepad", Command::About)],
            _ => alloc::vec![
                ("New    Ctrl+N", Command::NewDocument),
                ("Open...    Ctrl+O", Command::Open),
                ("Save    Ctrl+S", Command::Save),
                ("Save As...", Command::SaveAs),
                ("Print...    Ctrl+P", Command::Print),
                ("Page setup...", Command::PageSetup),
                ("Exit", Command::Exit)
            ],
        };
        for (i, (label, command)) in items.into_iter().enumerate() {
            button(
                &mut out,
                b,
                6 + app.menu_kind as i32 * 62,
                33 + i as i32 * 29,
                218,
                29,
                label,
                command,
            );
        }
    }
    out
}
use alloc::string::ToString;
pub fn click(
    app: &mut ApplicationSession,
    body: Rect,
    env: &Environment,
    x: i32,
    y: i32,
    right: bool,
) -> AppAction {
    if let AppState::Game(game) = &mut app.state {
        super::games::click(game, body, x, y, right);
        return AppAction::None;
    }
    if app.id == AppId::PhotoViewer {
        return super::photo_viewer::pointer(app, body, x, y, true, true, right).1;
    }
    if app.id == AppId::DeviceManager {
        return super::device_manager::click(app, body, x, y, right);
    }
    if let AppState::Services(console) = &mut app.state {
        return console.click(body, x, y, right, app.input_time);
    }
    if let AppState::DiskManagement(manager) = &mut app.state {
        return manager.click(body, x, y, right);
    }
    if let AppState::WindowsFeatures(dialog) = &mut app.state {
        return if right {
            AppAction::None
        } else {
            dialog.click(body, x, y)
        };
    }
    if let AppState::SystemConfiguration(dialog) = &mut app.state {
        return if right {
            AppAction::None
        } else {
            dialog.click(body, x, y)
        };
    }
    if app.id == AppId::MediaPlayer {
        return super::media_player::click(app, body, x, y);
    }
    if app.id == AppId::TaskManager {
        return super::task_manager::click(app, body, env, x, y, right);
    }
    if app.common_dialog.is_some() {
        if !right {
            return super::common_dialogs::pointer(app, body, x, y);
        }
        return AppAction::None;
    }
    let Some(button) = buttons(app, body, env)
        .into_iter()
        .rev()
        .find(|button| button.bounds.contains(x, y))
    else {
        return AppAction::None;
    };
    if right {
        if let Command::Color(i) = button.command {
            if let AppState::Paint(p) = &mut app.state {
                p.background = COLORS[i];
            }
        }
        if let Command::Game(index) = button.command {
            if let AppState::Minesweeper(g) = &mut app.state {
                g.flag(index);
            }
        }
        return AppAction::None;
    }
    if !matches!(button.command, Command::File | Command::EditorMenu(_)) {
        app.menu = false;
    }
    match button.command {
        Command::Steps(command) => {
            if let AppState::StepsRecorder(recorder) = &mut app.state {
                app.status.clear();
                return recorder.execute(command, app.input_time);
            }
        }
        Command::Cleanup(command) => {
            if let AppState::DiskCleanup(dialog) = &mut app.state {
                return dialog.execute(command);
            }
        }
        Command::MemoryDiagnostic(index) => {
            if let AppState::MemoryDiagnostic(dialog) = &mut app.state {
                return dialog.activate(index);
            }
        }
        Command::TaskManager(_) | Command::Media(_) | Command::Photo(_) | Command::Device(_) => {}
        Command::ServiceConsole(_) => {}
        Command::EventViewer(command) => {
            if let AppState::EventViewer(viewer) = &mut app.state {
                return viewer.execute(command);
            }
        }
        Command::DirectX(command) => {
            if let AppState::DirectXDiagnostic(diagnostic) = &mut app.state {
                return diagnostic.execute(command);
            }
        }
        Command::Performance(command) => {
            if let AppState::PerformanceMonitor(console) = &mut app.state {
                return console.execute(command);
            }
        }
        Command::WordPad(command) => return super::wordpad::execute(app, command),
        Command::Notepad(command) => return super::notepad::execute(app, command),
        Command::File => {
            app.menu = if app.menu_kind == 0 { !app.menu } else { true };
            app.menu_kind = 0;
        }
        Command::EditorMenu(kind) => {
            app.menu = if app.menu_kind == kind {
                !app.menu
            } else {
                true
            };
            app.menu_kind = kind;
        }
        Command::WordWrap => {
            if let AppState::Document(d) = &mut app.state {
                d.word_wrap = !d.word_wrap;
            }
        }
        Command::FindNext => {
            if let (Some(s), AppState::Document(d)) = (&mut app.search, &mut app.state) {
                s.key(d, 13);
            } else {
                app.search = Some(super::editor_view::Search::new(false));
            }
        }
        Command::About => app.status = "Notepad — NT61, version 6.1.7601".into(),
        Command::Open => return AppAction::Open,
        Command::SaveAs => return AppAction::SaveAs,
        Command::Recording(command) => return AppAction::Recording(command),
        Command::DiscardRecording => {
            if let AppState::SoundRecorder(recorder) = &mut app.state {
                recorder.clear();
                app.status.clear();
            }
        }
        Command::NewDocument => return AppAction::NewDocument,
        Command::Exit => return AppAction::RequestClose,
        Command::Cut => {
            if let AppState::Document(d) = &mut app.state {
                return AppAction::Copy(d.cut());
            }
        }
        Command::Find | Command::Replace => {
            app.search = Some(super::editor_view::Search::new(
                button.command == Command::Replace,
            ))
        }
        Command::Redo => match &mut app.state {
            AppState::Document(d) => d.redo(),
            AppState::Paint(p) => p.redo(),
            _ => {}
        },
        Command::PaintTab(view) => {
            if let AppState::Paint(p) = &mut app.state {
                p.view_tab = view;
            }
        }
        Command::Rotate => {
            if let AppState::Paint(p) = &mut app.state {
                p.rotate();
            }
        }
        Command::Flip(horizontal) => {
            if let AppState::Paint(p) = &mut app.state {
                p.flip(horizontal);
            }
        }
        Command::BrushSize => {
            if let AppState::Paint(p) = &mut app.state {
                p.size = if p.size >= 8 { 1 } else { p.size * 2 };
            }
        }
        Command::Grid => {
            if let AppState::Paint(p) = &mut app.state {
                p.grid = !p.grid;
            }
        }
        Command::ResizeHalf => {
            if let AppState::Paint(p) = &mut app.state {
                if let Err(message) = p.resize(
                    (p.canvas.width() / 2).max(1),
                    (p.canvas.height() / 2).max(1),
                ) {
                    app.status = message.into();
                }
            }
        }
        Command::PaintZoom(delta) => {
            if let AppState::Paint(p) = &mut app.state {
                p.zoom = if delta == 0 {
                    100
                } else {
                    (p.zoom as i32 + delta).clamp(25, 400) as u32
                };
            }
        }
        Command::Key(key) => return app.key(key),
        Command::Calculator(function) => {
            if let AppState::Calculator(calc) = &mut app.state {
                calc.function(function);
            }
        }
        Command::Recognize(index) => {
            if let AppState::MathInput(panel) = &mut app.state {
                panel.accept(index);
            }
        }
        Command::EraseInk => {
            if let AppState::MathInput(panel) = &mut app.state {
                panel.clear_ink();
            }
        }
        Command::BackspaceExpression => {
            if let AppState::MathInput(panel) = &mut app.state {
                panel.expression.pop();
            }
        }
        Command::Mobility(command) => return AppAction::Mobility(command),
        Command::Save => return app.save(),
        Command::Launch(id) => return AppAction::Launch(id),
        Command::Run => return app.run(),
        Command::Capture | Command::CaptureRectangle => return AppAction::Capture,
        Command::Copy => match &app.state {
            AppState::MathInput(panel) => return AppAction::Copy(panel.expression.clone()),
            AppState::Document(d) => return AppAction::Copy(d.selected_text()),
            AppState::CharacterMap { selected, .. } => {
                return AppAction::Copy(char::from_u32(*selected).unwrap_or(' ').to_string())
            }
            _ => {}
        },
        Command::Paste => return AppAction::Paste,
        Command::New => match &mut app.state {
            AppState::Paint(p) => p.clear(),
            AppState::Minesweeper(g) => g.reset(g.difficulty),
            _ => {}
        },
        Command::Undo => match &mut app.state {
            AppState::Paint(p) => p.undo(),
            AppState::Document(d) => d.undo(),
            _ => {}
        },
        Command::Bold => {
            if let AppState::Document(d) = &mut app.state {
                d.bold = !d.bold;
                d.dirty = true;
            }
        }
        Command::Italic => {
            if let AppState::Document(d) = &mut app.state {
                d.italic = !d.italic;
                d.dirty = true;
            }
        }
        Command::EditColors => {
            super::common_dialogs::open_color(app, super::common_dialogs::ColorTarget::Paint)
        }
        Command::Print => super::common_dialogs::open_print(app),
        Command::PageSetup => super::common_dialogs::open_page(app),
        Command::Color(i) => {
            if let AppState::Paint(p) = &mut app.state {
                p.color = COLORS[i];
            }
        }
        Command::Tool(tool) => {
            if let AppState::Paint(p) = &mut app.state {
                p.tool = tool;
            }
        }
        Command::Character(code) => {
            if let AppState::CharacterMap { selected, .. } = &mut app.state {
                *selected = code;
            }
        }
        Command::Page(direction) => {
            if let AppState::CharacterMap { page, .. } = &mut app.state {
                *page = (*page as i32 + direction * 96).clamp(32, 0xFF60) as u32;
            }
        }
        Command::TaskPage(value) => match &mut app.state {
            AppState::TaskManager { page, .. } => *page = value,
            AppState::ResourceMonitor(monitor) => monitor.select_page(value),
            _ => {}
        },
        Command::ProcessPage(direction) => {
            let count = env.processes.as_ref().map_or(0, |s| s.processes.len());
            match &mut app.state {
                AppState::TaskManager { offset, .. } => {
                    *offset = if direction < 0 {
                        offset.saturating_sub(8)
                    } else {
                        offset
                            .saturating_add(8)
                            .min(count.saturating_sub(1) / 8 * 8)
                    }
                }
                AppState::ResourceMonitor(monitor) => monitor.scroll(direction, count),
                _ => {}
            }
        }
        Command::SelectTask(id) => {
            if let AppState::TaskManager { selected, .. } = &mut app.state {
                *selected = Some(id);
            }
        }
        Command::ActivateTask | Command::EndTask => {
            if let AppState::TaskManager {
                selected: Some(id), ..
            } = &app.state
            {
                return if button.command == Command::EndTask {
                    AppAction::EndTask(*id)
                } else {
                    AppAction::Activate(*id)
                };
            }
        }
        Command::Shift => {
            if let AppState::Keyboard { shift } = &mut app.state {
                *shift = !*shift;
            }
        }
        Command::Type(key) => return AppAction::Type(key),
        Command::Zoom(delta) => {
            if let AppState::Magnifier { zoom, .. } = &mut app.state {
                *zoom = (*zoom as i32 + delta).clamp(1, 8) as u32;
            }
        }
        Command::Game(index) => {
            if let AppState::Minesweeper(g) = &mut app.state {
                g.click(index, app.input_time);
            }
        }
        Command::Difficulty(difficulty) => {
            if let AppState::Minesweeper(g) = &mut app.state {
                if difficulty != g.difficulty {
                    g.reset(difficulty);
                }
            }
        }
        Command::Topic(value) => {
            if let AppState::Information { page } = &mut app.state {
                *page = value;
            }
        }
        Command::Flag(_) => {}
    }
    AppAction::None
}
pub fn paint_bounds(body: Rect) -> Rect {
    Rect::new(
        body.x + 8,
        body.y + 146,
        body.width.saturating_sub(16),
        body.height.saturating_sub(180),
    )
}
pub fn confirm_buttons(b: Rect) -> [Rect; 3] {
    [
        Rect::new(b.x + 18, b.y + 105, 100, 30),
        Rect::new(b.x + 130, b.y + 105, 110, 30),
        Rect::new(b.x + 252, b.y + 105, 100, 30),
    ]
}
fn preview(frame: &mut Surface, image: &Surface, b: Rect, zoom: u32) {
    for y in 0..b.height {
        for x in 0..b.width {
            let sx = x / zoom;
            let sy = y / zoom;
            if let Some(pixel) = image.pixel(sx, sy) {
                frame.set_pixel((b.x + x as i32) as u32, (b.y + y as i32) as u32, pixel);
            }
        }
    }
}
pub fn draw<F: Fn(&mut Surface, &str, Rect, u32)>(
    app: &ApplicationSession,
    frame: &mut Surface,
    b: Rect,
    env: &Environment,
    text: F,
) {
    if let AppState::StepsRecorder(recorder) = &app.state {
        if let Some(dialog) = &app.dialog {
            frame.fill_rect(b.x, b.y, b.width, b.height, 0xfff0f0f0);
            super::file_dialog::draw(dialog, frame, b, &text);
        } else if let Ok(font) = app.notepad.fonts.get(crate::graphics::font::UI_FONT) {
            recorder.draw(frame, b, &font, app.hot);
        }
        return;
    }
    if let AppState::TaskDialog(dialog) = &app.state {
        if let Ok(font) = app.notepad.fonts.get(crate::graphics::font::UI_FONT) {
            dialog.draw(frame, b, &font);
        }
        return;
    }
    if let AppState::DiskCleanup(dialog) = &app.state {
        if let Ok(font) = app.notepad.fonts.get(crate::graphics::font::UI_FONT) {
            dialog.draw(frame, b, &font);
        }
        return;
    }
    if let AppState::RepairDisc(disc) = &app.state {
        if let Some(dialog) = &app.dialog {
            frame.fill_rect(b.x, b.y, b.width, b.height, 0xfff0f0f0);
            super::file_dialog::draw(dialog, frame, b, &text);
        } else if let Ok(font) = app.notepad.fonts.get(crate::graphics::font::UI_FONT) {
            disc.draw(frame, b, &font, &app.status);
        }
        return;
    }
    if let AppState::RemoteAssistance(wizard) = &app.state {
        if let Some(dialog) = &app.dialog {
            frame.fill_rect(b.x, b.y, b.width, b.height, 0xfff0f0f0);
            super::file_dialog::draw(dialog, frame, b, &text);
        } else if let Ok(font) = app.notepad.fonts.get(crate::graphics::font::UI_FONT) {
            wizard.draw(frame, b, &font, &app.status);
        }
        return;
    }
    if let AppState::Administration(console) = &app.state {
        if let Ok(font) = app.notepad.fonts.get(crate::graphics::font::UI_FONT) {
            console.draw(frame, b, &font);
        }
        return;
    }
    if let AppState::WindowsFeatures(dialog) = &app.state {
        if let Ok(font) = app.notepad.fonts.get(crate::graphics::font::UI_FONT) {
            dialog.draw(frame, b, &font);
        }
        return;
    }
    if let AppState::UacSettings(dialog) = &app.state {
        if let Ok(font) = app.notepad.fonts.get(crate::graphics::font::UI_FONT) {
            dialog.draw(frame, b, &font);
        }
        return;
    }
    if let AppState::SystemConfiguration(dialog) = &app.state {
        if let Ok(font) = app.notepad.fonts.get(crate::graphics::font::UI_FONT) {
            dialog.draw(frame, b, &font);
        }
        return;
    }
    if let AppState::MemoryDiagnostic(dialog) = &app.state {
        if let Ok(font) = app.notepad.fonts.get(super::memory_diagnostic::FONT) {
            dialog.draw(app.hot, frame, b, &font);
        }
        return;
    }
    if let AppState::Services(console) = &app.state {
        console.draw(app, frame, b, &text);
        return;
    }
    if let AppState::EventViewer(viewer) = &app.state {
        if let Ok(font) = app.notepad.fonts.get(super::event_viewer::FONT) {
            viewer.draw(frame, b, &font, app.hot);
        }
        return;
    }
    if let AppState::DiskManagement(manager) = &app.state {
        if let Ok(font) = app.notepad.fonts.get(super::disk_management::FONT) {
            manager.draw(frame, b, &font);
        }
        return;
    }
    if let AppState::ComputerManagement(console) = &app.state {
        console.draw(app, frame, b, &text);
        return;
    }
    if let AppState::DirectXDiagnostic(diagnostic) = &app.state {
        if let Ok(font) = app.notepad.fonts.get(super::directx_diagnostic::FONT) {
            diagnostic.draw(frame, b, env, &font, app.hot);
        }
        if let Some(dialog) = &app.dialog {
            super::file_dialog::draw(dialog, frame, b, &text);
        }
        return;
    }
    if let AppState::PerformanceMonitor(console) = &app.state {
        if let Ok(font) = app.notepad.fonts.get(super::performance_monitor::FONT) {
            console.draw(frame, b, &font);
        }
        return;
    }
    if let AppState::Game(game) = &app.state {
        super::games::draw(game, frame, b, &text);
        return;
    }
    if app.id == AppId::PhotoViewer {
        super::photo_viewer::draw(app, frame, b, &text);
        if let Some(dialog) = &app.dialog {
            super::file_dialog::draw(dialog, frame, b, &text);
        }
        super::common_dialogs::draw(app, frame, b, &text);
        return;
    }
    if app.id == AppId::DeviceManager {
        super::device_manager::draw(app, frame, b, &text);
        return;
    }
    if app.id == AppId::MediaPlayer {
        super::media_player::draw(app, frame, b, &text);
        if let Some(dialog) = &app.dialog {
            super::file_dialog::draw(dialog, frame, b, &text);
        }
        return;
    }
    if app.id == AppId::TaskManager {
        super::task_manager::draw(app, frame, b, env, text);
        return;
    }
    if let Some(scene) = &app.guest_window {
        scene.draw(frame, b, &text);
        return;
    }
    if app.guest_dialog.is_some() {
        frame.fill_rect(b.x, b.y, b.width, b.height, 0xfff0f0f0);
        if let Some(dialog) = &app.dialog {
            super::file_dialog::draw(dialog, frame, b, &text);
        }
        super::common_dialogs::draw(app, frame, b, &text);
        return;
    }
    if app.id == AppId::WordPad {
        super::wordpad::draw(app, frame, b, &text);
        return;
    }
    if app.id == AppId::Notepad {
        super::notepad::draw(app, frame, b, &text);
        return;
    }
    let paper = if app.id == AppId::StickyNotes {
        0xFFFFF3A6
    } else {
        0xFFF3F5F7
    };
    frame.fill_rect(b.x, b.y, b.width, b.height, paper);
    match &app.state {
        AppState::MemoryDiagnostic(_)
        | AppState::Services(_)
        | AppState::EventViewer(_)
        | AppState::DiskManagement(_)
        | AppState::ComputerManagement(_)
        | AppState::DirectXDiagnostic(_)
        | AppState::PerformanceMonitor(_)
        | AppState::DiskCleanup(_)
        | AppState::SystemConfiguration(_)
        | AppState::Administration(_)
        | AppState::UacSettings(_)
        | AppState::WindowsFeatures(_)
        | AppState::StepsRecorder(_)
        | AppState::TaskDialog(_)
        | AppState::RepairDisc(_)
        | AppState::RemoteAssistance(_) => unreachable!(),
        AppState::PowerShell(host) => {
            host.draw(frame, b, &app.notepad.fonts, &text);
        }
        AppState::CommandPrompt(c) => {
            frame.fill_rect(b.x, b.y, b.width, b.height, 0xFF0C0C0C);
            let count = (b.height.saturating_sub(40) / 21).max(1) as usize;
            let lines: Vec<_> = c.lines.iter().rev().take(count.saturating_sub(1)).collect();
            for (i, line) in lines.into_iter().rev().enumerate() {
                text(
                    frame,
                    line,
                    Rect::new(
                        b.x + 10,
                        b.y + 10 + i as i32 * 21,
                        b.width.saturating_sub(20),
                        20,
                    ),
                    0xFFF4F4F4,
                );
            }
            let row = c.lines.len().min(count.saturating_sub(1));
            text(
                frame,
                &c.display_line(),
                Rect::new(
                    b.x + 10,
                    b.y + 10 + row as i32 * 21,
                    b.width.saturating_sub(20),
                    20,
                ),
                0xFFF4F4F4,
            );
        }
        AppState::MediaPlayer(_) | AppState::PhotoViewer(_) | AppState::DeviceManager(_) => {}
        AppState::MathInput(panel) => {
            let field = Rect::new(b.x + 12, b.y + 44, b.width.saturating_sub(24), 32);
            frame.fill_rect(field.x, field.y, field.width, field.height, 0xFFF4F7FC);
            text(
                frame,
                &panel.expression,
                Rect::new(field.x + 5, field.y + 6, field.width.saturating_sub(10), 20),
                0xFF16263B,
            );
            panel.draw_ink(frame, super::math_input::pad(b));
        }
        AppState::Mobility => {
            let volume = if env.audio {
                format!("{}%", env.volume)
            } else {
                "No audio device".into()
            };
            for (x, y, label) in [
                (18, 16, "Volume"),
                (226, 16, "Display"),
                (18, 44, volume.as_str()),
            ] {
                text(
                    frame,
                    label,
                    Rect::new(b.x + x, b.y + y, 180, 20),
                    0xFF16263B,
                );
            }
            text(
                frame,
                &format!("{} × {}", env.width, env.height),
                Rect::new(b.x + 226, b.y + 44, 180, 20),
                0xFF16263B,
            );
        }
        AppState::SoundRecorder(recorder) => {
            let seconds = recorder.duration();
            text(
                frame,
                &format!(
                    "{:02}:{:02}:{:02}",
                    seconds / 3600,
                    seconds / 60 % 60,
                    seconds % 60
                ),
                Rect::new(b.x + 160, b.y + 26, 108, 24),
                0xFF16263B,
            );
            let width = b.width.saturating_sub(180);
            frame.fill_rect(b.x + 160, b.y + 62, width, 10, 0xFFC8D0D8);
            frame.fill_rect(
                b.x + 160,
                b.y + 62,
                width * u32::from(recorder.level) / 32,
                10,
                0xFF3C9C40,
            );
        }
        AppState::Calculator(c) => {
            let r = Rect::new(b.x + 14, b.y + 37, 300, 48);
            aero::menu_item(frame, r, true);
            if c.mode == super::calculator::Mode::Programmer && c.display.len() > 32 {
                for (row, part) in c.display.as_bytes().chunks(32).enumerate() {
                    if let Ok(bits) = core::str::from_utf8(part) {
                        text(
                            frame,
                            bits,
                            Rect::new(r.x + 8, r.y + 5 + row as i32 * 18, r.width - 16, 18),
                            0xFF132A42,
                        );
                    }
                }
            } else {
                text(
                    frame,
                    &c.display,
                    Rect::new(r.x + 8, r.y + 18, r.width - 16, 24),
                    0xFF132A42,
                );
            }
            if c.has_memory() {
                text(frame, "M", Rect::new(r.x + 8, r.y + 1, 18, 16), 0xFF243A52);
            }
            if c.mode == super::calculator::Mode::Statistics {
                text(
                    frame,
                    &format!("n = {}", c.samples.len()),
                    Rect::new(b.x + 215, b.y + 40, 90, 18),
                    0xFF243A52,
                );
            }
        }
        AppState::Document(d) => super::editor_view::draw(d, frame, b, &text),
        AppState::Paint(p) => super::paint::ui::draw_canvas(p, frame, b, &text),
        AppState::CharacterMap { selected, .. } => text(
            frame,
            &format!(
                "U+{selected:04X}  {}",
                char::from_u32(*selected).unwrap_or(' ')
            ),
            Rect::new(b.x + 12, b.y + 290, b.width - 24, 24),
            0xFF182534,
        ),
        AppState::TaskManager { page, offset, .. } => {
            if *page == 0 {
                text(
                    frame,
                    &format!("{} desktop tasks (Explorer session)", env.tasks.len()),
                    Rect::new(b.x + 12, b.y + 40, b.width.saturating_sub(24), 18),
                    0xFF243A52,
                );
            } else if let Some(snapshot) = &env.processes {
                if *page == 1 {
                    text(
                        frame,
                        "Image / PID / Session / Working set / User",
                        Rect::new(b.x + 12, b.y + 40, b.width.saturating_sub(24), 20),
                        0xFF175E99,
                    );
                    for (i, p) in snapshot.processes.iter().skip(*offset).take(8).enumerate() {
                        text(
                            frame,
                            &format!(
                                "{}  |  {}  |  {}  |  {} K  |  {}",
                                p.name,
                                p.pid,
                                p.session,
                                p.working_set / 1024,
                                p.user
                            ),
                            Rect::new(
                                b.x + 12,
                                b.y + 68 + i as i32 * 29,
                                b.width.saturating_sub(24),
                                24,
                            ),
                            0xFF182534,
                        );
                    }
                } else {
                    let working_set = snapshot
                        .processes
                        .iter()
                        .fold(0u64, |sum, p| sum.saturating_add(p.working_set));
                    for (i, line) in [
                        format!("Logical processors: {}", snapshot.cpu_count),
                        format!("Kernel processes: {}", snapshot.processes.len()),
                        format!("Sum of process working sets: {} K", working_set / 1024),
                        "Counters refresh once per second while visible.".into(),
                    ]
                    .iter()
                    .enumerate()
                    {
                        text(
                            frame,
                            line,
                            Rect::new(
                                b.x + 16,
                                b.y + 65 + i as i32 * 34,
                                b.width.saturating_sub(32),
                                26,
                            ),
                            0xFF182534,
                        );
                    }
                }
            } else {
                text(
                    frame,
                    "Kernel process information is unavailable.",
                    Rect::new(b.x + 12, b.y + 65, b.width.saturating_sub(24), 24),
                    0xFF182534,
                );
            }
        }
        AppState::ResourceMonitor(monitor) => {
            if let Some(snapshot) = &env.processes {
                if monitor.page == 0 {
                    let sum = snapshot
                        .processes
                        .iter()
                        .fold(0u64, |sum, p| sum.saturating_add(p.working_set));
                    let lines = [
                        format!("Logical processors: {}", snapshot.cpu_count),
                        format!("Kernel processes: {}", snapshot.processes.len()),
                        format!("Sum of process working sets: {} K", sum / 1024),
                        "CPU: cumulative scheduler accounting ticks.".into(),
                        "Memory: process working sets, sorted by size.".into(),
                        "Disk / network I/O counters are unavailable.".into(),
                    ];
                    for (i, line) in lines.iter().enumerate() {
                        text(
                            frame,
                            line,
                            Rect::new(
                                b.x + 16,
                                b.y + 65 + i as i32 * 34,
                                b.width.saturating_sub(32),
                                26,
                            ),
                            0xFF182534,
                        );
                    }
                } else {
                    text(
                        frame,
                        if monitor.page == 1 {
                            "Image / PID / CPU accounting ticks"
                        } else {
                            "Image / PID / Working set (K) / User"
                        },
                        Rect::new(b.x + 12, b.y + 40, b.width.saturating_sub(24), 20),
                        0xFF175E99,
                    );
                    for (i, p) in monitor
                        .sorted(snapshot)
                        .into_iter()
                        .skip(monitor.visible_offset(snapshot.processes.len()))
                        .take(super::resource_monitor::PAGE_SIZE)
                        .enumerate()
                    {
                        let line = if monitor.page == 1 {
                            format!("{}  |  {}  |  {}", p.name, p.pid, p.cpu_ticks)
                        } else {
                            format!(
                                "{}  |  {}  |  {} K  |  {}",
                                p.name,
                                p.pid,
                                p.working_set / 1024,
                                p.user
                            )
                        };
                        text(
                            frame,
                            &line,
                            Rect::new(
                                b.x + 12,
                                b.y + 68 + i as i32 * 29,
                                b.width.saturating_sub(24),
                                24,
                            ),
                            0xFF182534,
                        );
                    }
                }
            } else {
                text(
                    frame,
                    "Kernel process information is unavailable.",
                    Rect::new(b.x + 12, b.y + 65, b.width.saturating_sub(24), 24),
                    0xFF182534,
                );
            }
        }
        AppState::Run { command } => {
            text(
                frame,
                "Type the name of a program to open it.",
                Rect::new(b.x + 12, b.y + 18, b.width - 24, 24),
                0xFF182534,
            );
            let r = Rect::new(b.x + 12, b.y + 58, b.width.saturating_sub(24), 32);
            frame.fill_rect(r.x, r.y, r.width, r.height, 0xFFFFFFFF);
            text(
                frame,
                &format!("{command}|"),
                Rect::new(r.x + 6, r.y + 7, r.width - 12, 22),
                0xFF182534,
            );
        }
        AppState::Keyboard { .. } => text(
            frame,
            "Keys go to the last active text window.",
            Rect::new(b.x + 12, b.y + 8, b.width - 24, 22),
            0xFF182534,
        ),
        AppState::Magnifier { zoom, image } => {
            text(
                frame,
                &format!("{}%", zoom * 100),
                Rect::new(b.x + 320, b.y + 12, 80, 22),
                0xFF182534,
            );
            if let Some(image) = image {
                preview(
                    frame,
                    image,
                    Rect::new(
                        b.x + 12,
                        b.y + 48,
                        b.width.saturating_sub(24),
                        b.height.saturating_sub(90),
                    ),
                    *zoom,
                );
            }
        }
        AppState::Snipping { image } => {
            if let Some(image) = image {
                preview(
                    frame,
                    image,
                    Rect::new(
                        b.x + 12,
                        b.y + 48,
                        b.width.saturating_sub(24),
                        b.height.saturating_sub(90),
                    ),
                    1,
                );
            }
        }
        AppState::Game(_) => {}
        AppState::Minesweeper(g) => {
            text(
                frame,
                &format!(
                    "Mines: {}    Time: {}    {}",
                    g.mine_count as isize - g.flags.iter().filter(|f| **f).count() as isize,
                    g.elapsed,
                    match g.outcome {
                        Outcome::Playing => "",
                        Outcome::Won => "You won!",
                        Outcome::Lost => "Game over",
                    },
                ),
                Rect::new(b.x + 18, b.y + 39, b.width.saturating_sub(36), 20),
                0xFF182534,
            );
        }
        AppState::Information { page } => {
            if app.id == AppId::Help && *page == 4 {
                super::memory_diagnostic::draw_help(app, frame, b);
                return;
            }
            let lines: Vec<String> =
                match app.id {
                    AppId::SystemInformation => alloc::vec![
                        "System Summary".into(),
                        "OS version: 6.1.7601 (native NT61)".into(),
                        format!("System type: {}", architecture()),
                        format!(
                            "Display: {} x {}, True Color (32 bit)",
                            env.width, env.height
                        ),
                        "Display stack: VirtIO GPU / boot framebuffer".into(),
                        format!("Network adapters detected: {}", env.network_adapters),
                        format!("Audio device detected: {}", env.audio),
                        format!("Desktop tasks: {}", env.tasks.len()),
                        env.processes.as_ref().map_or_else(
                            || "Kernel process information unavailable".into(),
                            |s| format!(
                                "Logical processors: {}   Processes: {}",
                                s.cpu_count,
                                s.processes.len()
                            )
                        ),
                        "Win32 binary compatibility: incomplete".into()
                    ],
                    AppId::GamesExplorer => alloc::vec!["Games".into()],
                    AppId::EaseOfAccessCenter => alloc::vec![
                        "Ease of Access Center".into(),
                        "Quick access to common tools".into(),
                        "Magnify the desktop or type with the mouse.".into(),
                        "Narration and system-wide settings are unavailable.".into()
                    ],
                    AppId::DefaultPrograms => {
                        core::iter::once(String::from("Default file associations"))
                            .chain(super::associations::ASSOCIATIONS.iter().map(|(ext, app)| {
                                format!(".{} -> {}", ext, app.application().title)
                            }))
                            .collect()
                    }
                    _ => {
                        let topics: [&[&str]; 4] = [
                            &[
                                "Welcome to NT61",
                                "Start: search by app name or executable.",
                                "Taskbar: switch, minimize and restore tasks.",
                                "Right-click the taskbar for Task Manager.",
                            ],
                            &[
                                "Files and documents",
                                "Explorer: Back, Up, New Folder, Copy, Paste, Delete.",
                                "Editors: Save, Undo, Copy, Paste.",
                                "Files currently live in this desktop session.",
                            ],
                            &[
                                "Keyboard shortcuts",
                                "Ctrl+S: save document   Ctrl+Z: undo",
                                "Ctrl+C / Ctrl+V: copy and paste text",
                                "Run: calc, mspaint, taskmgr, notepad, explorer",
                            ],
                            &[
                                "System and compatibility",
                                "Native binaries target NT version 6.1.7601.",
                                "ARM64, RISC-V and LoongArch are NT61 ports.",
                                "Full Microsoft Win32/COM/.NET is not available.",
                                "Help content is local; no network is required.",
                            ],
                        ];
                        topics[*page % 4].iter().map(|s| String::from(*s)).collect()
                    }
                };
            let x = if matches!(app.id, AppId::GettingStarted | AppId::Help) {
                250
            } else {
                16
            };
            for (i, line) in lines.iter().enumerate() {
                text(
                    frame,
                    line,
                    Rect::new(
                        b.x + x,
                        b.y + 12 + i as i32 * 27,
                        b.width.saturating_sub(x as u32 + 12),
                        24,
                    ),
                    if i == 0 { 0xFF175E99 } else { 0xFF182534 },
                );
            }
        }
    }
    for button in buttons(app, b, env) {
        if app.id == AppId::Paint && super::paint::ui::draw_button(app, frame, b, &button, &text) {
            continue;
        }
        let selected = match (&app.state, &button.command) {
            (
                AppState::Calculator(calc),
                Command::Calculator(super::calculator::Function::Mode(mode)),
            ) => calc.mode == *mode,
            (
                AppState::Calculator(calc),
                Command::Calculator(super::calculator::Function::Base(base)),
            ) => calc.base == *base,
            (AppState::CharacterMap { selected, .. }, Command::Character(c)) => selected == c,
            (AppState::TaskManager { selected, .. }, Command::SelectTask(id)) => {
                *selected == Some(*id)
            }
            (AppState::TaskManager { page, .. }, Command::TaskPage(id)) => page == id,
            (AppState::ResourceMonitor(monitor), Command::TaskPage(id)) => monitor.page == *id,
            (AppState::Paint(p), Command::Tool(tool)) => p.tool == *tool,
            (AppState::Paint(p), Command::Color(i)) => p.color == COLORS[*i],
            (AppState::Minesweeper(g), Command::Difficulty(d)) => g.difficulty == *d,
            (AppState::Document(d), Command::Bold) => d.bold,
            (AppState::Document(d), Command::Italic) => d.italic,
            (AppState::Document(d), Command::WordWrap) => d.word_wrap,
            _ => false,
        };
        aero::menu_item(
            frame,
            button.bounds,
            selected || app.hot == Some(button.bounds),
        );
        let mut label = button.label;
        if let Command::Game(i) = button.command {
            if let AppState::Minesweeper(g) = &app.state {
                if g.flags[i] {
                    label = "F".into();
                } else if g.mines[i] && (g.revealed[i] || g.outcome == Outcome::Lost) {
                    label = "*".into();
                } else if g.revealed[i] {
                    frame.fill_rect(
                        button.bounds.x,
                        button.bounds.y,
                        button.bounds.width,
                        button.bounds.height,
                        0xFFE0E5EA,
                    );
                    let n = g.adjacent(i);
                    if n != 0 {
                        label = format!("{n}");
                    }
                }
            }
        }
        if let Command::Color(i) = button.command {
            frame.fill_rect(
                button.bounds.x + 3,
                button.bounds.y + 3,
                button.bounds.width - 6,
                button.bounds.height - 6,
                COLORS[i],
            );
        }
        text(
            frame,
            &label,
            Rect::new(
                button.bounds.x + 6,
                button.bounds.y + 7,
                button.bounds.width.saturating_sub(10),
                button.bounds.height.saturating_sub(7),
            ),
            0xFF182534,
        );
    }
    let status = if app.status.is_empty() {
        match app.id {
            AppId::Minesweeper => "Left click: reveal   Right click: flag   N: new game",
            AppId::Paint => "Pencil / Eraser / Fill   |   BMP export",
            AppId::WordPad => "RTF export with document-wide bold and italic",
            _ => "Ready",
        }
    } else {
        &app.status
    };
    if !matches!(app.state, AppState::Document(_) | AppState::Paint(_)) || !app.status.is_empty() {
        // A transient message replaces the document's own status text.
        // Clear that row first so both strings are never painted together.
        if !app.status.is_empty() && matches!(app.state, AppState::Document(_) | AppState::Paint(_))
        {
            frame.fill_rect(
                b.x,
                b.y + b.height.saturating_sub(30) as i32,
                b.width,
                30.min(b.height),
                if app.id == AppId::StickyNotes {
                    0xFFFFF3A6
                } else {
                    0xFFF3F5F7
                },
            );
        }
        text(
            frame,
            status,
            Rect::new(
                b.x + 12,
                b.y + b.height.saturating_sub(27) as i32,
                b.width.saturating_sub(24),
                22,
            ),
            0xFF526578,
        );
    }
    if let Some(search) = &app.search {
        super::editor_view::search_draw(search, frame, b, &text);
    }
    if let Some(dialog) = &app.dialog {
        super::file_dialog::draw(dialog, frame, b, &text);
    }
    if app.confirm {
        frame.fill_rect(
            b.x + 8,
            b.y + 38,
            b.width.saturating_sub(16),
            112,
            0xFFF0F0F0,
        );
        text(
            frame,
            &format!("Save changes to {}?", app.file_name()),
            Rect::new(b.x + 18, b.y + 56, b.width.saturating_sub(36), 40),
            0xFF163B60,
        );
        for (r, label) in confirm_buttons(b)
            .into_iter()
            .zip(["Save", "Don't Save", "Cancel"])
        {
            aero::menu_item(frame, r, true);
            text(
                frame,
                label,
                Rect::new(r.x + 6, r.y + 5, r.width - 12, 24),
                0xFF182534,
            );
        }
    }
    super::common_dialogs::draw(app, frame, b, &text);
}

fn architecture() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else if cfg!(target_arch = "riscv64") {
        "riscv64"
    } else {
        "loongarch64"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graphics::font::FontLib;

    #[test]
    fn saved_status_replaces_existing_paint_status_pixels() {
        let mut app = ApplicationSession::new(1, AppId::Paint, 1);
        app.status = "Saved C:\\Users\\Administrator\\Documents\\Untitled.bmp".into();
        let env = Environment {
            width: 1024,
            height: 768,
            network_adapters: 0,
            audio: false,
            volume: 0,
            muted: false,
            tasks: Vec::new(),
            processes: None,
            monitor: None,
            services: Vec::new(),
            users: Vec::new(),
        };
        let body = Rect::new(0, 0, 640, 424);
        let mut frame = Surface::new(body.width, body.height);
        let font = FontLib::ui().expect("bundled UI font");
        let size = crate::shell::layout::UI_FONT_SIZE;
        draw(
            &app,
            &mut frame,
            body,
            &env,
            |frame, text, bounds, color| {
                font.draw_text(frame, text, bounds.x, bounds.y, size, color)
                    .unwrap();
            },
        );
        let mut expected = Surface::new(body.width, 30);
        expected.fill_rect(0, 0, body.width, 30, 0xFFF3F5F7);
        font.draw_text(&mut expected, &app.status, 12, 3, size, 0xFF526578)
            .unwrap();
        for y in 0..30 {
            for x in 0..body.width {
                assert_eq!(
                    frame.pixel(x, body.height - 30 + y),
                    expected.pixel(x, y),
                    "status pixel at ({x}, {y})"
                );
            }
        }
    }
}
