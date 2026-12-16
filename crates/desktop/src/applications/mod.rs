//! Built-in applications. Core behavior is shared by Explorer-hosted windows and native PE images.
//! Native application identities and compatibility limits live in `catalog`.
use crate::graphics::Surface;
use alloc::{boxed::Box, string::String, vec::Vec};
pub mod administration;
pub mod associations;
pub mod calculator;
pub mod catalog;
pub mod command_prompt;
pub mod common_dialogs;
pub mod document;
pub mod guest_dialog;
pub mod guest_window;
mod powershell;
pub mod printing;
mod remote_assistance;
mod repair_disc;
pub use wordpad::formats as rich_text;
pub mod computer_management;
pub mod device_manager;
pub mod directx_diagnostic;
pub mod disk_cleanup;
pub mod disk_management;
pub mod editor_view;
pub mod event_viewer;
pub mod explorer;
pub mod file_dialog;
pub mod games;
pub mod host;
pub mod icons;
pub mod math_input;
pub mod media_player;
pub mod memory_diagnostic;
pub mod minesweeper;
pub mod notepad;
pub mod paint;
pub mod performance_monitor;
pub mod photo_viewer;
pub mod processes;
pub mod resource_monitor;
pub mod services;
pub mod snipping_tool;
pub mod sound_recorder;
pub mod steps_recorder;
pub mod system_configuration;
pub mod system_icons;
pub mod system_monitor;
mod system_text;
pub mod task_dialog;
pub mod task_manager;
mod uac_settings;
pub mod view;
mod windows_features;
pub mod wordpad;
pub(crate) mod shared {
    pub mod scrollbar;
    pub mod toolbar;
}
use calculator::Calculator;
pub use catalog::{AppId, APPLICATIONS};
use document::Document;
use minesweeper::Minesweeper;
use paint::Paint;
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppAction {
    None,
    Close,
    RequestClose,
    Open,
    SaveAs,
    SaveXps(Vec<u8>),
    NewDocument,
    Launch(AppId),
    Save(String, Vec<u8>),
    Copy(String),
    Paste,
    Activate(u32),
    EndTask(u32),
    Type(u8),
    Capture,
    InsertTime,
    Manage(task_manager::Action),
    Media(media_player::Request),
    Photo(photo_viewer::Request),
    Mobility(i8),
    Recording(sound_recorder::Command),
    ScheduleMemoryDiagnostic { restart: bool },
    RestoreAndRestart(u64),
    MemoryDiagnosticHelp,
    ServiceConsole(services::Request),
    DirectXShowMain,
    ConfirmDiskCleanup,
    RecorderSettings,
    BrowseRecorderOutput,
    ApplyRecorderSettings,
    RecorderComment,
    ApplyRecorderComment,
    TaskDialogButton(u32),
}
#[derive(Clone, Debug, PartialEq)]
pub enum AppState {
    CommandPrompt(command_prompt::CommandPrompt),
    PowerShell(Box<powershell::Host>),
    Calculator(Calculator),
    MathInput(math_input::Panel),
    Mobility,
    SoundRecorder(sound_recorder::Recorder),
    StepsRecorder(Box<steps_recorder::Recorder>),
    MediaPlayer(Box<media_player::Player>),
    PhotoViewer(Box<photo_viewer::Viewer>),
    DeviceManager(Box<device_manager::Manager>),
    Paint(Box<Paint>),
    Document(Document),
    CharacterMap {
        page: u32,
        selected: u32,
    },
    TaskManager {
        selected: Option<u32>,
        page: usize,
        offset: usize,
    },
    Run {
        command: String,
    },
    Keyboard {
        shift: bool,
    },
    Magnifier {
        zoom: u32,
        image: Option<Surface>,
    },
    Snipping {
        image: Option<Surface>,
    },
    Minesweeper(Box<Minesweeper>),
    Game(Box<games::Game>),
    ResourceMonitor(resource_monitor::Monitor),
    PerformanceMonitor(Box<performance_monitor::Console>),
    MemoryDiagnostic(memory_diagnostic::Dialog),
    Services(Box<services::Console>),
    EventViewer(Box<event_viewer::Viewer>),
    DiskManagement(Box<disk_management::Manager>),
    DiskCleanup(Box<disk_cleanup::Dialog>),
    SystemConfiguration(Box<system_configuration::Dialog>),
    UacSettings(uac_settings::Dialog),
    WindowsFeatures(windows_features::Dialog),
    Administration(Box<administration::Console>),
    RepairDisc(repair_disc::Dialog),
    RemoteAssistance(remote_assistance::Wizard),
    TaskDialog(Box<task_dialog::TaskDialog>),
    ComputerManagement(Box<computer_management::Console>),
    DirectXDiagnostic(Box<directx_diagnostic::Diagnostic>),
    Information {
        page: usize,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pending {
    New,
    Open,
    Close,
}
#[derive(Clone, Debug, PartialEq)]
pub struct ApplicationSession {
    pub window_id: u32,
    pub id: AppId,
    pub state: AppState,
    pub status: String,
    pub hot: Option<crate::graphics::Rect>,
    pub dialog: Option<file_dialog::FileDialog>,
    pub common_dialog: Option<common_dialogs::Dialog>,
    pub common_scroll: (u32, u32),
    pub guest_dialog: Option<guest_dialog::Request>,
    pub guest_window: Option<guest_window::Scene>,
    pub(crate) modal_owner: Option<u32>,
    pub custom_colors: [u32; 16],
    pub pending: Option<Pending>,
    pub confirm: bool,
    pub menu: bool,
    pub menu_kind: u8,
    pub search: Option<editor_view::Search>,
    pub decoder: explorer::input::Decoder,
    pub input_time: u64,
    pub notepad: notepad::Notepad,
    pub wordpad: wordpad::WordPad,
    pub manager: task_manager::Manager,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Task {
    pub id: u32,
    pub icon: Option<AppId>,
    pub title: String,
    pub minimized: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Environment {
    pub width: u32,
    pub height: u32,
    pub network_adapters: u32,
    pub audio: bool,
    pub volume: u8,
    pub muted: bool,
    pub tasks: Vec<Task>,
    pub processes: Option<processes::Snapshot>,
    pub monitor: Option<system_monitor::Sample>,
    pub services: Vec<system_monitor::Service>,
    pub users: Vec<(String, bool)>,
}
impl ApplicationSession {
    pub fn new(window_id: u32, id: AppId, seed: u64) -> Self {
        let state = match id {
            AppId::CommandPrompt => AppState::CommandPrompt(command_prompt::CommandPrompt::new()),
            AppId::PowerShell | AppId::PowerShellIse => {
                AppState::PowerShell(Box::new(powershell::Host::new(id == AppId::PowerShellIse)))
            }
            AppId::BcdEdit => AppState::CommandPrompt(command_prompt::CommandPrompt::bcdedit()),
            AppId::DiskPart => AppState::CommandPrompt(command_prompt::CommandPrompt::diskpart()),
            AppId::MediaPlayer => AppState::MediaPlayer(Box::default()),
            AppId::PhotoViewer => AppState::PhotoViewer(Box::default()),
            AppId::DeviceManager => AppState::DeviceManager(Box::default()),
            AppId::Calculator => AppState::Calculator(Calculator::default()),
            AppId::MathInputPanel => AppState::MathInput(math_input::Panel::default()),
            AppId::MobilityCenter => AppState::Mobility,
            AppId::SoundRecorder => AppState::SoundRecorder(sound_recorder::Recorder::default()),
            AppId::StepsRecorder => AppState::StepsRecorder(Box::default()),
            AppId::MemoryDiagnostic => AppState::MemoryDiagnostic(Default::default()),
            AppId::Services => AppState::Services(Box::default()),
            AppId::EventViewer => AppState::EventViewer(Box::default()),
            AppId::DiskCleanup => AppState::DiskCleanup(Box::default()),
            AppId::RepairDisc => AppState::RepairDisc(Default::default()),
            AppId::RemoteAssistance => AppState::RemoteAssistance(Default::default()),
            AppId::SystemConfiguration => AppState::SystemConfiguration(Box::default()),
            AppId::UacSettings => AppState::UacSettings(Default::default()),
            AppId::WindowsFeatures => AppState::WindowsFeatures(Default::default()),
            id if id.is_administration_utility() => {
                AppState::Administration(Box::new(administration::Console::new(id)))
            }
            AppId::DiskManagement => AppState::DiskManagement(Box::default()),
            AppId::ComputerManagement => AppState::ComputerManagement(Box::default()),
            AppId::DirectXDiagnostic => AppState::DirectXDiagnostic(Box::default()),
            AppId::Paint => AppState::Paint(Box::new(Paint::new(480, 240))),
            AppId::StickyNotes | AppId::WordPad | AppId::Notepad => {
                AppState::Document(Document::new(if id == AppId::WordPad {
                    "Document.rtf"
                } else if id == AppId::StickyNotes {
                    "StickyNote.txt"
                } else {
                    "Untitled.txt"
                }))
            }
            AppId::CharacterMap => AppState::CharacterMap {
                page: 32,
                selected: 65,
            },
            AppId::TaskManager => AppState::TaskManager {
                selected: None,
                page: 0,
                offset: 0,
            },
            AppId::Run => AppState::Run {
                command: String::new(),
            },
            AppId::OnScreenKeyboard => AppState::Keyboard { shift: false },
            AppId::Magnifier => AppState::Magnifier {
                zoom: 2,
                image: None,
            },
            AppId::SnippingTool => AppState::Snipping { image: None },
            AppId::Minesweeper => AppState::Minesweeper(Box::new(Minesweeper::new(seed))),
            AppId::Solitaire
            | AppId::SpiderSolitaire
            | AppId::FreeCell
            | AppId::Hearts
            | AppId::Chess
            | AppId::Mahjong => AppState::Game(Box::new(games::Game::new(id, seed))),
            AppId::ResourceMonitor => {
                AppState::ResourceMonitor(resource_monitor::Monitor::default())
            }
            AppId::PerformanceMonitor => AppState::PerformanceMonitor(Box::default()),
            _ => AppState::Information { page: 0 },
        };
        let mut state = state;
        if id == AppId::WordPad {
            if let AppState::Document(d) = &mut state {
                d.enable_rich();
            }
        }
        if id == AppId::Notepad {
            if let AppState::Document(d) = &mut state {
                d.encoding = document::Encoding::Ansi;
            }
        }
        Self {
            window_id,
            id,
            state,
            status: String::new(),
            hot: None,
            dialog: None,
            common_dialog: None,
            common_scroll: (0, 0),
            guest_dialog: None,
            guest_window: None,
            modal_owner: None,
            custom_colors: [0xffffffff; 16],
            pending: None,
            confirm: false,
            menu: false,
            menu_kind: 0,
            search: None,
            decoder: explorer::input::Decoder::default(),
            input_time: 0,
            notepad: notepad::Notepad::default(),
            wordpad: wordpad::WordPad::default(),
            manager: task_manager::Manager::default(),
        }
    }
    pub fn key(&mut self, key: u8) -> AppAction {
        if let AppState::StepsRecorder(recorder) = &mut self.state {
            return recorder.key(key, self.input_time);
        }
        if let AppState::TaskDialog(dialog) = &mut self.state {
            return dialog.key(key);
        }
        if let AppState::DiskCleanup(dialog) = &mut self.state {
            return dialog.key(key);
        }
        if let AppState::RepairDisc(dialog) = &mut self.state {
            return dialog.key(key);
        }
        if let AppState::RemoteAssistance(wizard) = &mut self.state {
            return wizard.key(key);
        }
        if let AppState::WindowsFeatures(dialog) = &mut self.state {
            return dialog.key(key);
        }
        if let AppState::UacSettings(dialog) = &mut self.state {
            return dialog.key(key);
        }
        if let AppState::SystemConfiguration(dialog) = &mut self.state {
            return dialog.key(key);
        }
        if let AppState::MemoryDiagnostic(dialog) = &mut self.state {
            return dialog.key(key);
        }
        if let AppState::Services(console) = &mut self.state {
            return console.key(key);
        }
        if let AppState::EventViewer(viewer) = &mut self.state {
            return viewer.key(key);
        }
        if let AppState::DirectXDiagnostic(diagnostic) = &mut self.state {
            return diagnostic.key(key);
        }
        if let AppState::PerformanceMonitor(console) = &mut self.state {
            return console.key(key);
        }
        if self.id == AppId::PhotoViewer {
            return photo_viewer::key(self, key);
        }
        if self.id == AppId::DeviceManager {
            return device_manager::key(self, key);
        }
        if self.id == AppId::MediaPlayer {
            return media_player::key(self, key);
        }
        if self.id == AppId::TaskManager {
            return task_manager::key(self, key);
        }
        if let Some(scene) = &mut self.guest_window {
            scene.key(key);
            return AppAction::None;
        }
        if self.common_dialog.is_some() {
            return common_dialogs::key(self, key);
        }
        if key == 16 && matches!(self.state, AppState::Document(_) | AppState::Paint(_)) {
            common_dialogs::open_print(self);
            return AppAction::None;
        }
        if self.id == AppId::Notepad {
            return notepad::key(self, key);
        }
        if self.id == AppId::WordPad && self.search.is_none() {
            if let Some(a) = wordpad::key(self, key) {
                return a;
            }
        }
        if let Some(search) = &mut self.search {
            if key == 27 {
                self.search = None;
            } else if let AppState::Document(d) = &mut self.state {
                search.key(d, key);
            }
            return AppAction::None;
        }
        if matches!(self.state, AppState::Document(_) | AppState::Paint(_)) {
            match key {
                15 => return AppAction::Open,
                14 => return AppAction::NewDocument,
                19 => return self.save(),
                _ => {}
            }
        }
        match &mut self.state {
            AppState::Calculator(c) => c.press(key),
            AppState::Document(d) => match key {
                26 => d.undo(),
                25 => d.redo(),
                3 => return AppAction::Copy(d.selected_text()),
                24 => return AppAction::Copy(d.cut()),
                22 => return AppAction::Paste,
                6 => self.search = Some(editor_view::Search::new(false)),
                _ => {
                    d.key(key);
                    if key >= explorer::input::UP || matches!(key, 1) {
                        if let Some(r) = &mut d.rich {
                            r.typing = r.style(d.editor.cursor.saturating_sub(1));
                        }
                    }
                }
            },
            AppState::Paint(p) => match key {
                26 => p.undo(),
                25 => p.redo(),
                explorer::input::LEFT => p.scroll.0 = p.scroll.0.saturating_sub(32),
                explorer::input::RIGHT => p.scroll.0 = (p.scroll.0 + 32).min(p.canvas.width() - 1),
                explorer::input::UP => p.scroll.1 = p.scroll.1.saturating_sub(32),
                explorer::input::DOWN => p.scroll.1 = (p.scroll.1 + 32).min(p.canvas.height() - 1),
                _ => {}
            },
            AppState::Run { command } => match key {
                8 => {
                    command.pop();
                }
                13 | 10 => {
                    return self.run();
                }
                0x20..=0x7e => {
                    if command.len() < 260 {
                        command.push(key as char);
                    }
                }
                _ => {}
            },
            AppState::Minesweeper(g) if key == b'n' || key == b'N' => {
                g.reset(g.difficulty);
            }
            AppState::Game(game) => game.key(key),
            _ => {}
        }
        AppAction::None
    }
    pub fn save(&mut self) -> AppAction {
        match &mut self.state {
            AppState::PowerShell(host) => host.save(),
            AppState::Administration(console) if self.id == AppId::RegistryEditor => {
                match console.export_registry() {
                    Ok(bytes) => AppAction::Save(String::new(), bytes),
                    Err(message) => {
                        self.status = message;
                        AppAction::None
                    }
                }
            }
            AppState::DirectXDiagnostic(diagnostic) => {
                AppAction::Save("DxDiag.txt".into(), diagnostic.report().to_vec())
            }
            AppState::Document(d) => {
                if self.id == AppId::WordPad {
                    if let Some(r) = &d.rich {
                        if !r.warning.is_empty() {
                            self.status = r.warning.clone();
                            return AppAction::SaveAs;
                        }
                        match rich_text::Format::for_name(&d.filename)
                            .and_then(|f| r.encode(&d.editor.text, f))
                        {
                            Ok(bytes) => return AppAction::Save(d.filename.clone(), bytes),
                            Err(e) => {
                                self.status = e.into();
                                return AppAction::SaveAs;
                            }
                        }
                    }
                }
                AppAction::Save(d.filename.clone(), d.encoded())
            }
            AppState::Paint(p) => {
                p.end();
                AppAction::Save(p.filename.clone(), paint::encode_bmp(&p.canvas))
            }
            AppState::Snipping { image: Some(image) } => {
                AppAction::Save("Capture.bmp".into(), paint::encode_bmp(image))
            }
            AppState::SoundRecorder(recorder) => recorder.wav().map_or(AppAction::None, |bytes| {
                AppAction::Save("Recording.wav".into(), bytes)
            }),
            AppState::StepsRecorder(recorder) => {
                recorder.archive().map_or(AppAction::None, |bytes| {
                    AppAction::Save("Recorded Steps.zip".into(), bytes)
                })
            }
            _ => AppAction::None,
        }
    }
    pub fn dirty(&self) -> bool {
        match &self.state {
            AppState::PowerShell(host) => host.script.as_ref().is_some_and(|script| script.dirty),
            AppState::Document(d) => d.dirty,
            AppState::Paint(p) => p.dirty,
            AppState::SoundRecorder(recorder) => recorder.has_audio(),
            _ => false,
        }
    }
    pub fn current_file(&self) -> Option<u32> {
        match &self.state {
            AppState::PowerShell(host) => host.script.as_ref()?.file_id,
            AppState::Document(d) => d.file_id,
            AppState::Paint(p) => p.file_id,
            AppState::MediaPlayer(p) => p.current,
            AppState::PhotoViewer(p) => p.current,
            _ => None,
        }
    }
    pub fn file_name(&self) -> &str {
        match &self.state {
            AppState::PowerShell(host) => host.script.as_ref().map_or("", |s| &s.filename),
            AppState::Document(d) => &d.filename,
            AppState::Paint(p) => &p.filename,
            AppState::Snipping { .. } => "Capture.bmp",
            AppState::SoundRecorder(_) => "Recording.wav",
            AppState::StepsRecorder(_) => "Recorded Steps.zip",
            AppState::DirectXDiagnostic(_) => "DxDiag.txt",
            AppState::RepairDisc(_) => "System Repair Disc.iso",
            AppState::Administration(_) if self.id == AppId::RegistryEditor => "",
            AppState::MediaPlayer(p) => p.name(),
            AppState::PhotoViewer(p) => &p.name,
            _ => "Capture.bmp",
        }
    }
    pub fn saved(&mut self, id: u32, name: String) {
        match &mut self.state {
            AppState::PowerShell(host) => {
                if let Some(script) = &mut host.script {
                    script.file_id = Some(id);
                    script.filename = name;
                    script.mark_saved();
                }
            }
            AppState::PhotoViewer(p) => {
                p.current = Some(id);
                p.name = name;
            }
            AppState::SoundRecorder(recorder) => recorder.clear(),
            AppState::MediaPlayer(p) => {
                p.playlist_file = Some(id);
                p.playlist_name = name;
            }
            AppState::Document(d) => {
                d.file_id = Some(id);
                d.filename = name;
                d.mark_saved();
            }
            AppState::Paint(p) => {
                p.file_id = Some(id);
                p.filename = name;
                p.mark_saved();
            }
            _ => {}
        }
    }
    pub fn run(&mut self) -> AppAction {
        if let AppState::Run { command } = &self.state {
            if let Some(id) = catalog::resolve(command) {
                return AppAction::Launch(id);
            }
            self.status = "Program not found. Enter a registered executable name.".into();
        }
        AppAction::None
    }
    pub fn capture(&mut self, image: Surface) {
        match &mut self.state {
            AppState::Snipping { image: target } | AppState::Magnifier { image: target, .. } => {
                *target = Some(image)
            }
            _ => {}
        }
    }
    pub fn paste(&mut self, text: &str) {
        self.wordpad.manual_scroll = false;
        self.notepad.reveal();
        if let AppState::Document(d) = &mut self.state {
            d.insert(text);
        } else if let AppState::PowerShell(host) = &mut self.state {
            host.paste(text);
        }
    }
}
