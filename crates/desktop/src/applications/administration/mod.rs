//! Desktop front ends for local administration tools.
use super::{explorer::input, AppAction, AppId};
use crate::{
    control_browser::paint,
    file::FileSystem,
    graphics::{font::FontLib, Rect, Surface},
    platform::services,
};
use alloc::{format, string::String, vec, vec::Vec};
use nt61_abi::{desktop_bridge as file_ops, session_bridge as ops};

mod archive;
pub(super) mod defragmenter;
pub(super) mod odbc_view;
mod registry;
pub(crate) use registry::installed_programs;
use registry::ValueType;
mod registry_view;
mod restore;
pub(crate) use registry::run_is_disabled;
mod task_view;
mod tasks;
pub(crate) use tasks::run_due;

pub(crate) fn latest_restore_point() -> Result<Option<String>, String> {
    Ok(restore::list()?.into_iter().next().map(|point| point.info))
}

pub const SIZE: (i32, i32) = (740, 470);
const FIELD_LIMIT: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Operation {
    Close,
    Refresh,
    Analyze,
    ExportRegistry,
    DeleteKey,
    NewKey,
    NewValue(ValueType),
    ModifyValue,
    DeleteValue,
    CreateArchive,
    RestoreArchive,
    CreateTask,
    EditTask,
    SetTaskEnabled(bool),
    RunTask,
    RemoveTask,
    EditPolicy,
    AddFileDsn,
    ConfigureFileDsn,
    RemoveFileDsn,
    DiscoverPortal,
    CreateRestorePoint,
    ApplyRestorePoint,
    DeleteRestorePoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    Page(usize),
    Action(Operation),
    Row(usize),
    Field(usize),
    Previous,
    Next,
    Apply,
    Cancel,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Row {
    name: String,
    kind: String,
    info: String,
    restore_id: Option<u64>,
    task_enabled: bool,
}

impl Row {
    fn new(name: impl Into<String>, kind: impl Into<String>, info: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: kind.into(),
            info: info.into(),
            restore_id: None,
            task_enabled: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Form {
    operation: Operation,
    labels: &'static [&'static str],
    fields: Vec<String>,
    focus: usize,
    value_type: Option<ValueType>,
}

impl Form {
    fn multiline(&self, index: usize) -> bool {
        self.value_type == Some(ValueType::MultiString) && index + 1 == self.fields.len()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Console {
    id: AppId,
    page: usize,
    path: String,
    rows: Vec<Row>,
    selected: Option<usize>,
    offset: usize,
    status: String,
    form: Option<Form>,
    command: Option<u64>,
    running: Option<String>,
    task_menu: Option<usize>,
    next_poll: u64,
    analysis: Option<defragmenter::Analysis>,
    mounted_volume: bool,
    registry: Option<registry_view::RegistryView>,
}

impl Console {
    pub fn new(id: AppId) -> Self {
        Self {
            id,
            page: 0,
            path: String::new(),
            rows: Vec::new(),
            selected: None,
            offset: 0,
            status: String::new(),
            form: None,
            command: None,
            running: None,
            task_menu: None,
            next_poll: 0,
            analysis: None,
            mounted_volume: false,
            registry: (id == AppId::RegistryEditor).then(registry_view::RegistryView::new),
        }
    }

    fn pages(&self) -> &'static [&'static str] {
        match self.id {
            AppId::IscsiInitiator => &["Targets"],
            AppId::SystemRestore => &["Restore Points"],
            AppId::TaskScheduler => &["Task Library"],
            AppId::BackupAndRestore => &["File Backups"],
            AppId::WindowsEasyTransfer => &["File Transfer"],
            AppId::PrintManagement => &["Printers", "Output Files"],
            AppId::ComponentServices => &["COM Classes", "Application IDs"],
            AppId::LocalSecurityPolicy => &["Local Policies", "Local Accounts"],
            AppId::LocalGroupPolicyEditor => &["User Configuration"],
            _ => &[],
        }
    }

    fn actions(&self) -> &'static [(&'static str, Operation)] {
        use Operation::*;
        match self.id {
            AppId::IscsiInitiator => &[("Discover Portal...", DiscoverPortal)],
            AppId::SystemRestore => &[
                ("Create Point...", CreateRestorePoint),
                ("Restore...", ApplyRestorePoint),
                ("Delete Point...", DeleteRestorePoint),
                ("Refresh", Refresh),
            ],
            AppId::TaskScheduler => &[
                ("Create Task", CreateTask),
                ("Run", RunTask),
                ("Delete Task", RemoveTask),
                ("Refresh", Refresh),
            ],
            AppId::BackupAndRestore => &[
                ("Back Up Files", CreateArchive),
                ("Restore Files", RestoreArchive),
            ],
            AppId::WindowsEasyTransfer => &[
                ("Export Files", CreateArchive),
                ("Import Files", RestoreArchive),
            ],
            AppId::LocalGroupPolicyEditor => &[("Edit Setting", EditPolicy), ("Refresh", Refresh)],
            _ => &[("Refresh", Refresh)],
        }
    }

    fn columns(&self) -> [&'static str; 3] {
        match self.id {
            AppId::IscsiInitiator => ["Target", "Status", "Portal"],
            AppId::SystemRestore => ["Description", "Registry Hive", "Created (UTC)"],
            AppId::TaskScheduler => ["Name", "Trigger", "Program"],
            _ => ["Name", "Type", "Details"],
        }
    }

    fn location(&self) -> &str {
        match self.id {
            AppId::TaskScheduler => "Task Scheduler Library",
            AppId::SystemRestore => "Restore machine SOFTWARE settings and restart the computer",
            AppId::BackupAndRestore => "Browse for a folder or a file backup archive",
            AppId::WindowsEasyTransfer => "Transfer personal files using a ZIP archive",
            AppId::PrintManagement if self.page == 0 => "Local computer",
            AppId::PrintManagement => "Windows PostScript file output",
            AppId::ComponentServices if self.page == 0 => "Registered COM classes",
            AppId::ComponentServices => "Registered COM application IDs",
            AppId::LocalSecurityPolicy if self.page == 0 => {
                "Effective policy on the local computer"
            }
            AppId::LocalSecurityPolicy => "Local security accounts",
            AppId::LocalGroupPolicyEditor => "Administrative Templates / Start Menu and Taskbar",
            _ => "",
        }
    }

    pub fn refresh(&mut self, files: &mut FileSystem, user: &str) {
        if self.id == AppId::IscsiInitiator {
            return;
        }
        self.selected = None;
        self.offset = 0;
        self.rows.clear();
        self.status.clear();
        if self.id == AppId::DiskDefragmenter {
            files.refresh_volume_space();
            self.mounted_volume = files.volume_space.is_some();
            if !self.mounted_volume {
                self.analysis = None;
            }
            return;
        }
        match self.read_rows(files, user) {
            Ok(mut rows) => {
                if let Some(view) = &mut self.registry {
                    view.sync_keys(&rows);
                    rows.retain(|row| row.kind != "Key");
                }
                self.rows = rows;
            }
            Err(error) => self.status = error,
        }
    }

    fn read_rows(&self, files: &mut FileSystem, user: &str) -> Result<Vec<Row>, String> {
        match self.id {
            AppId::RegistryEditor => registry_view::rows(&self.path),
            AppId::SystemRestore => restore::list(),
            AppId::TaskScheduler => tasks::list(files, user),
            AppId::BackupAndRestore | AppId::WindowsEasyTransfer => Ok(Vec::new()),
            AppId::PrintManagement if self.page == 0 => Ok(vec![Row::new(
                "NT61 PostScript Document Writer",
                "Local",
                "Saves print jobs to Documents",
            )]),
            AppId::PrintManagement => {
                let parent = files
                    .resolve(r"C:\Users\Administrator\Documents")
                    .ok_or("The print output folder is unavailable.")?;
                files.refresh_directory(parent).map_err(status)?;
                Ok(files
                    .iter_children(parent)
                    .filter(|node| node.name.starts_with("Print-") && node.name.ends_with(".ps"))
                    .map(|node| {
                        Row::new(
                            node.name.clone(),
                            "PostScript",
                            format!("{} bytes", node.size.unwrap_or(node.contents.len() as u64)),
                        )
                    })
                    .collect())
            }
            AppId::ComponentServices => {
                let path = if self.page == 0 {
                    r"HKEY_CLASSES_ROOT\CLSID"
                } else {
                    r"HKEY_CLASSES_ROOT\AppID"
                };
                match registry::snapshot(path) {
                    Ok((keys, _)) => {
                        Ok(keys.into_iter().map(|key| Row::new(key, "", "")).collect())
                    }
                    Err(file_ops::STATUS_NOT_FOUND) => Ok(Vec::new()),
                    Err(error) => Err(status(error)),
                }
            }
            AppId::LocalSecurityPolicy if self.page == 0 => {
                let bytes =
                    services::transfer(ops::LOCAL_SECURITY_POLICY, "", &[]).map_err(status)?;
                let value = match bytes.as_slice() {
                    [0] => "Disabled",
                    [1] => "Enabled",
                    _ => return Err("The local policy reply is invalid.".into()),
                };
                Ok(vec![Row::new(
                    "Allow blank passwords at local sign-in",
                    "Account policy",
                    value,
                )])
            }
            AppId::LocalSecurityPolicy => Ok(services::accounts()
                .map_err(status)?
                .into_iter()
                .map(|account| {
                    Row::new(
                        account.name,
                        "Local account",
                        if account.enabled {
                            "Enabled"
                        } else {
                            "Disabled"
                        },
                    )
                })
                .collect()),
            AppId::OdbcAdministrator => odbc_view::rows(files, self.page),
            AppId::LocalGroupPolicyEditor => registry::group_policy(),
            _ => Ok(Vec::new()),
        }
    }

    fn open_form(
        &mut self,
        operation: Operation,
        labels: &'static [&'static str],
        defaults: Vec<String>,
    ) {
        self.status.clear();
        self.form = Some(Form {
            operation,
            labels,
            fields: defaults,
            focus: 0,
            value_type: None,
        });
    }

    fn run(&mut self, operation: Operation, files: &mut FileSystem, user: &str) {
        use Operation::*;
        self.status.clear();
        match operation {
            Refresh => self.refresh(files, user),
            DiscoverPortal if self.command.is_none() => {
                self.open_form(
                    operation,
                    &["IP address or DNS name", "Port"],
                    vec!["".into(), "3260".into()],
                );
            }
            DiscoverPortal => self.status = "Discovering targets...".into(),
            CreateRestorePoint => self.open_form(
                operation,
                &["Restore point description"],
                vec![String::new()],
            ),
            ApplyRestorePoint | DeleteRestorePoint => {
                if let Some(row) = self.selected.and_then(|index| self.rows.get(index)) {
                    let prompt: &'static [&'static str] = if operation == ApplyRestorePoint {
                        &["Type RESTORE to replace the machine SOFTWARE hive and restart"]
                    } else {
                        &["Type DELETE to permanently remove this restore point"]
                    };
                    let description = row.name.clone();
                    self.open_form(operation, prompt, vec![String::new()]);
                    self.status = description;
                } else {
                    self.status = "Select a restore point first.".into();
                }
            }
            ExportRegistry => {}
            Analyze => match services::transfer(ops::DISK_FRAGMENTATION, "C:\\", &[])
                .and_then(|bytes| defragmenter::Analysis::decode(&bytes))
            {
                Ok(report) => self.analysis = Some(report),
                Err(error) => {
                    self.analysis = None;
                    self.status = format!("Volume analysis failed. {}", status(error));
                }
            },
            NewKey if !self.path.is_empty() => {
                self.open_form(operation, &["Key name"], vec![String::new()])
            }
            NewValue(kind) if !self.path.is_empty() => {
                self.open_form(
                    operation,
                    &["Value name", "Value data"],
                    vec![
                        String::new(),
                        match kind {
                            ValueType::Dword | ValueType::Qword => "0".into(),
                            _ => String::new(),
                        },
                    ],
                );
                self.form.as_mut().unwrap().value_type = Some(kind);
            }
            ModifyValue => {
                let Some(row) = self.selected.and_then(|index| self.rows.get(index)) else {
                    self.status = "Select a value to modify.".into();
                    return;
                };
                match registry::value_for_edit(&self.path, &row.name) {
                    Ok((kind, value)) => {
                        self.open_form(operation, &["Value data"], vec![value]);
                        self.form.as_mut().unwrap().value_type = Some(kind);
                    }
                    Err(error) => self.status = error,
                }
            }
            DeleteKey => {
                if self.path.contains('\\') {
                    self.open_form(
                        operation,
                        &["Type the key name to confirm deletion of this key and its subkeys"],
                        vec![String::new()],
                    );
                }
            }
            DeleteValue => {
                if let Some(row) = self.selected.and_then(|index| self.rows.get(index)) {
                    if row.kind != "Key" && !(row.name.is_empty() && row.info == "(value not set)")
                    {
                        self.open_form(
                            operation,
                            &["Type the value name to confirm (blank for Default)"],
                            vec![String::new()],
                        );
                    }
                }
            }
            CreateArchive => self.open_form(
                operation,
                &["Source folder", "New ZIP archive"],
                vec![
                    format!(r"C:\Users\{user}\Documents"),
                    format!(r"C:\Users\{user}\Desktop\Files.zip"),
                ],
            ),
            RestoreArchive => self.open_form(
                operation,
                &["ZIP archive", "New destination folder"],
                vec![
                    format!(r"C:\Users\{user}\Desktop\Files.zip"),
                    format!(r"C:\Users\{user}\Documents\Restored Files"),
                ],
            ),
            CreateTask => self.open_form(
                operation,
                &[
                    "Task name",
                    "Command line",
                    "Daily time (HH:MM, blank for on demand)",
                ],
                vec![String::new(), String::new(), String::new()],
            ),
            EditTask => {
                if let Some(row) = self.selected.and_then(|index| self.rows.get(index)) {
                    match tasks::properties(files, user, &row.name) {
                        Ok(fields) => self.open_form(
                            operation,
                            &["Command line", "Daily time (HH:MM, blank for on demand)"],
                            fields,
                        ),
                        Err(error) => self.status = error,
                    }
                }
            }
            SetTaskEnabled(enabled) => {
                if let Some(row) = self.selected.and_then(|index| self.rows.get(index)) {
                    let name = row.name.clone();
                    self.status = match tasks::update(files, user, &name, None, Some(enabled)) {
                        Ok(message) => {
                            self.refresh(files, user);
                            self.selected = self.rows.iter().position(|row| row.name == name);
                            message
                        }
                        Err(error) => error,
                    };
                }
            }
            RunTask => {
                if self.command.is_some() {
                    self.status = "A task is already running in this window.".into();
                    return;
                }
                if let Some(row) = self.selected.and_then(|index| self.rows.get(index)) {
                    match tasks::run_now(files, user, &row.name) {
                        Ok(command) => {
                            self.command = Some(command);
                            self.running = Some(row.name.clone());
                            self.next_poll = 0;
                            self.status = "The task is running.".into();
                        }
                        Err(error) => self.status = error,
                    }
                }
            }
            RemoveTask => {
                if self.selected.is_some() {
                    self.open_form(
                        operation,
                        &["Type the task name to confirm"],
                        vec![String::new()],
                    );
                }
            }
            EditPolicy => {
                let value = self
                    .rows
                    .first()
                    .map_or("Not configured", |row| row.info.as_str())
                    .into();
                self.open_form(operation, &["Remove Run menu from Start Menu"], vec![value]);
                self.status = "Enter Enabled, Disabled, or Not configured.".into();
            }
            AddFileDsn => self.open_form(
                operation,
                &["File DSN name", "ODBC driver name"],
                vec![String::new(), String::new()],
            ),
            ConfigureFileDsn | RemoveFileDsn => {
                let Some(row) = self.selected.and_then(|index| self.rows.get(index)) else {
                    return;
                };
                if operation == ConfigureFileDsn {
                    match odbc_view::driver(files, &row.name) {
                        Ok(driver) => {
                            let name = row.name.clone();
                            self.open_form(operation, &["ODBC driver name"], vec![driver]);
                            self.status = name;
                        }
                        Err(error) => self.status = error,
                    }
                } else {
                    let name = row.name.clone();
                    self.open_form(
                        operation,
                        &["Type the File DSN name to confirm removal"],
                        vec![String::new()],
                    );
                    self.status = name;
                }
            }
            NewKey | NewValue(_) => self.status = "Open a registry key first.".into(),
            Close => {}
        }
    }

    fn accept(&mut self, files: &mut FileSystem, user: &str) -> AppAction {
        let Some(form) = self.form.take() else {
            return AppAction::None;
        };
        let first = form.fields[0].as_str();
        let second = form.fields.get(1).map_or("", String::as_str);
        use Operation::*;
        if form.operation == DiscoverPortal {
            match self.start_discovery(first.trim(), second.trim()) {
                Ok(()) => {
                    self.rows.clear();
                    self.selected = None;
                    self.offset = 0;
                    self.status = "Discovering targets...".into();
                }
                Err(error) => {
                    self.form = Some(form);
                    self.status = error;
                }
            }
            return AppAction::None;
        }
        let point = self
            .selected
            .and_then(|index| self.rows.get(index))
            .and_then(|row| row.restore_id);
        let result = match form.operation {
            CreateRestorePoint => restore::create(first),
            ApplyRestorePoint if first == "RESTORE" && point.is_some() => {
                return AppAction::RestoreAndRestart(point.unwrap());
            }
            ApplyRestorePoint => Err("Type RESTORE to continue.".into()),
            DeleteRestorePoint if first == "DELETE" && point.is_some() => {
                restore::delete(point.unwrap())
            }
            DeleteRestorePoint => Err("Type DELETE to continue.".into()),
            NewKey => registry::edit(&self.path, ops::REGISTRY_CREATE_KEY, first, &[]),
            NewValue(_) if first.is_empty() => Err("Enter a value name.".into()),
            NewValue(kind) => registry::set_value(&self.path, first, kind, second, true),
            ModifyValue => self
                .selected
                .and_then(|index| self.rows.get(index))
                .zip(form.value_type)
                .ok_or_else(|| String::from("Select a value to modify."))
                .and_then(|(row, kind)| {
                    registry::set_value(&self.path, &row.name, kind, first, false)
                }),
            DeleteKey => self
                .path
                .rsplit_once('\\')
                .filter(|(_, name)| *name == first)
                .ok_or_else(|| String::from("The key name does not match."))
                .and_then(|(parent, name)| {
                    registry::edit(parent, ops::REGISTRY_DELETE_KEY, name, &[])
                }),
            DeleteValue => self
                .selected
                .and_then(|index| self.rows.get(index))
                .filter(|row| row.kind != "Key" && row.name.as_str() == first)
                .ok_or_else(|| String::from("The value name does not match."))
                .and_then(|_| registry::edit(&self.path, ops::REGISTRY_DELETE_VALUE, first, &[])),
            CreateArchive => archive::save(files, first, second),
            RestoreArchive => archive::restore(files, first, second),
            CreateTask => tasks::create(files, user, first, second, &form.fields[2]),
            EditTask => self
                .selected
                .and_then(|index| self.rows.get(index))
                .ok_or_else(|| String::from("Select a task first."))
                .and_then(|row| tasks::update(files, user, &row.name, Some((first, second)), None)),
            RemoveTask => self
                .selected
                .and_then(|index| self.rows.get(index))
                .filter(|row| row.name == first)
                .ok_or_else(|| String::from("The task name does not match."))
                .and_then(|_| tasks::remove(files, user, first)),
            EditPolicy => registry::set_no_run(first.trim()),
            AddFileDsn => odbc_view::create(files, first, second),
            ConfigureFileDsn => self
                .selected
                .and_then(|index| self.rows.get(index))
                .ok_or_else(|| String::from("Select a File DSN first."))
                .and_then(|row| odbc_view::configure(files, &row.name, first)),
            RemoveFileDsn => self
                .selected
                .and_then(|index| self.rows.get(index))
                .filter(|row| row.name.eq_ignore_ascii_case(first))
                .ok_or_else(|| String::from("The File DSN name does not match."))
                .and_then(|row| odbc_view::remove(files, &row.name)),
            _ => return AppAction::None,
        };
        match result {
            Ok(message) => {
                if form.operation == DeleteKey {
                    if let Some(view) = &mut self.registry {
                        self.path = view.select_parent();
                    }
                }
                self.refresh(files, user);
                if form.operation == NewKey {
                    if let Some(path) = self
                        .registry
                        .as_mut()
                        .and_then(|view| view.select_child(first))
                    {
                        self.path = path;
                        self.refresh(files, user);
                    }
                }
                self.status = message;
            }
            Err(error) => {
                self.form = Some(form);
                self.status = error;
            }
        }
        AppAction::None
    }

    fn poll_task(&mut self, files: &mut FileSystem, user: &str) {
        let Some(job) = self.command else {
            self.refresh(files, user);
            return;
        };
        self.collect_task(job);
    }

    pub fn tick(&mut self, now: u64) -> bool {
        let Some(job) = self.command else {
            return false;
        };
        if now < self.next_poll {
            return false;
        }
        self.next_poll = now.saturating_add(200);
        self.collect_task(job)
    }

    pub fn close(&mut self) {
        if let Some(job) = self.command.take() {
            let _ = services::transfer(ops::COMMAND_DISCARD, &format!("{job}"), &[]);
        }
    }

    fn collect_task(&mut self, job: u64) -> bool {
        if self.id == AppId::IscsiInitiator {
            return self.collect_discovery(job);
        }
        match services::command_poll(job) {
            Ok(None) => return false,
            Ok(Some(result)) => {
                self.command = None;
                self.running = None;
                self.status = String::from_utf8_lossy(&result.bytes)
                    .lines()
                    .find(|line| !line.trim().is_empty())
                    .map_or_else(
                        || "Task ended.".into(),
                        |line| format!("Task output: {line}"),
                    );
            }
            Err(error) => {
                self.command = None;
                self.running = None;
                self.status = status(error);
            }
        }
        true
    }

    fn start_discovery(&mut self, host: &str, port: &str) -> Result<(), String> {
        if host.is_empty()
            || host.len() > 253
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return Err("Enter an IPv4 address or DNS name.".into());
        }
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|&port| port != 0)
            .ok_or("Enter a port between 1 and 65535.")?;
        let portal = format!("{host}:{port}");
        let bytes = services::transfer(ops::ISCSI_DISCOVER, &portal, &[]).map_err(status)?;
        self.command =
            Some(u64::from_le_bytes(bytes.as_slice().try_into().map_err(
                |_| "The discovery service returned an invalid job identifier.",
            )?));
        self.path = portal;
        Ok(())
    }

    fn collect_discovery(&mut self, job: u64) -> bool {
        self.status = match services::command_poll(job) {
            Ok(None) => return false,
            Ok(Some(result)) => {
                self.rows = String::from_utf8_lossy(&result.bytes)
                    .lines()
                    .filter_map(|line| line.split_once('\t'))
                    .map(|(name, portal)| {
                        Row::new(
                            name,
                            "Inactive",
                            if portal.is_empty() {
                                &self.path
                            } else {
                                portal
                            },
                        )
                    })
                    .collect();
                if self.rows.is_empty() {
                    "No targets were found.".into()
                } else {
                    "Discovery completed.".into()
                }
            }
            Err(0xc000_023d) => "The target portal could not be reached.".into(),
            Err(0xc000_0236) => "The target portal refused the connection.".into(),
            Err(0xc000_00b5) => "The target portal did not respond in time.".into(),
            Err(error) => status(error),
        };
        self.command = None;
        true
    }

    fn give_input(&mut self, text: &str) {
        if let Some(form) = &mut self.form {
            let multiline = form.multiline(form.focus);
            let Some(field) = form.fields.get_mut(form.focus) else {
                return;
            };
            for character in text.chars() {
                if (!character.is_control() || multiline && character == '\n')
                    && field.len() + character.len_utf8() <= FIELD_LIMIT
                {
                    field.push(character);
                }
            }
        }
    }

    pub fn key(&mut self, key: u8, body: Rect, files: &mut FileSystem, user: &str) -> AppAction {
        if let Some(form) = &mut self.form {
            match key {
                27 => {
                    self.form = None;
                    self.status.clear();
                }
                13 if form.multiline(form.focus) => self.give_input("\n"),
                13 => return self.accept(files, user),
                9 => form.focus = (form.focus + 1) % (form.fields.len() + 1),
                input::SHIFT_TAB => {
                    form.focus = (form.focus + form.fields.len()) % (form.fields.len() + 1)
                }
                8 | 127 => {
                    if let Some(field) = form.fields.get_mut(form.focus) {
                        field.pop();
                    }
                }
                1 => {
                    if let Some(field) = form.fields.get_mut(form.focus) {
                        field.clear();
                    }
                }
                22 => self.give_input(&String::from(files.clipboard_text())),
                32..=126 => self.give_input(core::str::from_utf8(&[key]).unwrap()),
                _ => {}
            }
            return AppAction::None;
        }
        if let Some(view) = &mut self.registry {
            if key == 27 && view.cancel_menu() {
                return AppAction::None;
            }
            if view.values_focused() {
                let row = self.selected.unwrap_or(0);
                let next = match key {
                    input::UP => Some(row.saturating_sub(1)),
                    input::DOWN => Some(self.selected.map_or(0, |index| index + 1)),
                    input::HOME => Some(0),
                    input::END => Some(usize::MAX),
                    input::PAGE_UP => Some(row.saturating_sub(registry_view::capacity(body))),
                    input::PAGE_DOWN => Some(row.saturating_add(registry_view::capacity(body))),
                    _ => None,
                };
                if let Some(next) = next {
                    self.select(next, body);
                    return AppAction::None;
                }
            }
            if !matches!(key, 27 | 3) {
                let action = view.key(body, key);
                return self.registry_event(action, files, user);
            }
        }
        if self.id == AppId::TaskScheduler {
            match key {
                27 if self.task_menu.take().is_some() => return AppAction::None,
                9 | input::SHIFT_TAB => self.page ^= 1,
                13 if self.page == 0 => self.page = 1,
                13 => self.run(Operation::RunTask, files, user),
                input::HOME if self.page == 1 => self.select(0, body),
                input::END if self.page == 1 => self.select(usize::MAX, body),
                _ => {}
            }
        }
        if self.id == AppId::OdbcAdministrator {
            let count = odbc_view::TABS.len();
            match key {
                13 | 27 => return AppAction::Close,
                input::RIGHT => self.page = (self.page + 1) % count,
                input::LEFT => self.page = (self.page + count - 1) % count,
                _ => return self.list_key(key, body, files, user),
            }
            self.refresh(files, user);
            return AppAction::None;
        }
        self.list_key(key, body, files, user)
    }

    fn list_key(&mut self, key: u8, body: Rect, files: &mut FileSystem, user: &str) -> AppAction {
        match key {
            27 => return AppAction::Close,
            13 if self.id == AppId::IscsiInitiator => {
                self.run(Operation::DiscoverPortal, files, user)
            }
            13 if self.id == AppId::SystemRestore => self.run(
                if self.selected.is_some() {
                    Operation::ApplyRestorePoint
                } else {
                    Operation::CreateRestorePoint
                },
                files,
                user,
            ),
            13 | b'a' | b'A' if self.id == AppId::DiskDefragmenter && self.mounted_volume => {
                self.run(Operation::Analyze, files, user);
            }
            input::REFRESH => self.poll_task(files, user),
            input::UP => self.select(self.selected.unwrap_or(0).saturating_sub(1), body),
            input::DOWN => self.select(self.selected.map_or(0, |row| row + 1), body),
            3 => {
                if let Some(row) = self.selected.and_then(|index| self.rows.get(index)) {
                    return AppAction::Copy(if row.info.is_empty() {
                        row.name.clone()
                    } else {
                        row.info.clone()
                    });
                }
            }
            _ => {}
        }
        AppAction::None
    }

    fn select(&mut self, row: usize, body: Rect) {
        if self.rows.is_empty() {
            return;
        }
        let row = row.min(self.rows.len() - 1);
        self.selected = Some(row);
        let capacity = if self.registry.is_some() {
            registry_view::capacity(body)
        } else if self.id == AppId::TaskScheduler {
            task_view::capacity(body)
        } else if self.id == AppId::OdbcAdministrator {
            odbc_view::capacity(body, self.page)
        } else {
            visible_rows(body)
        };
        if row < self.offset {
            self.offset = row;
        } else if row - self.offset >= capacity {
            self.offset = row + 1 - capacity;
        }
    }

    fn registry_event(
        &mut self,
        event: registry_view::Click,
        files: &mut FileSystem,
        user: &str,
    ) -> AppAction {
        match event {
            registry_view::Click::None => {}
            registry_view::Click::Navigate(path) => {
                self.path = path;
                self.refresh(files, user);
            }
            registry_view::Click::Select(row) => self.selected = Some(row),
            registry_view::Click::Act(Operation::Close) => return AppAction::Close,
            registry_view::Click::Act(Operation::ExportRegistry) => {
                if self.path.is_empty() {
                    self.status = "Select a registry key to export.".into();
                } else {
                    return AppAction::SaveAs;
                }
            }
            registry_view::Click::Act(operation) => self.run(operation, files, user),
        }
        AppAction::None
    }

    pub(super) fn export_registry(&self) -> Result<Vec<u8>, String> {
        registry::export_branch(&self.path)
    }

    pub(super) fn wheel(&mut self, body: Rect, x: i32, y: i32, delta: i32) -> bool {
        if self.id == AppId::OdbcAdministrator
            && self.form.is_none()
            && odbc_view::row_at(body, self.page, x, y).is_some()
        {
            self.offset = self
                .offset
                .saturating_add_signed((-delta.signum() * 3) as isize)
                .min(
                    self.rows
                        .len()
                        .saturating_sub(odbc_view::capacity(body, self.page)),
                );
            return true;
        }
        if self.id == AppId::TaskScheduler
            && self.form.is_none()
            && self.page == 1
            && task_view::over_library(body, x, y)
        {
            self.offset = self
                .offset
                .saturating_add_signed((-delta.signum() * 3) as isize)
                .min(self.rows.len().saturating_sub(task_view::capacity(body)));
            return true;
        }
        self.form.is_none()
            && self.registry.as_mut().is_some_and(|view| {
                view.scroll(body, x, y, delta, self.rows.len(), &mut self.offset)
            })
    }

    pub fn click(
        &mut self,
        body: Rect,
        x: i32,
        y: i32,
        files: &mut FileSystem,
        user: &str,
    ) -> AppAction {
        if self.id == AppId::DiskDefragmenter {
            if defragmenter::close(body).contains(x, y) {
                return AppAction::Close;
            }
            if self.mounted_volume && defragmenter::analyze(body).contains(x, y) {
                self.run(Operation::Analyze, files, user);
            }
            return AppAction::None;
        }
        if self.form.is_none() {
            if self.id == AppId::OdbcAdministrator {
                if odbc_view::closes(body, x, y) {
                    return AppAction::Close;
                }
                if let Some(page) = odbc_view::tab_at(body, x, y) {
                    self.page = page;
                    self.refresh(files, user);
                } else if let Some(operation) = (self.page == 2)
                    .then(|| odbc_view::file_action_at(body, x, y))
                    .flatten()
                {
                    self.run(operation, files, user);
                } else if let Some(row) = odbc_view::row_at(body, self.page, x, y) {
                    let index = self.offset + row;
                    if index < self.rows.len() {
                        self.select(index, body);
                    }
                }
                return AppAction::None;
            }
            if let Some(view) = &mut self.registry {
                let action = view.click(body, x, y, self.rows.len(), &mut self.offset);
                return self.registry_event(action, files, user);
            }
            if self.id == AppId::TaskScheduler {
                use task_view::Hit;
                match task_view::hit(self, body, x, y) {
                    Hit::Overview => self.page = 0,
                    Hit::Library => self.page = 1,
                    Hit::Row(index) => self.select(index, body),
                    Hit::Operation(Operation::Close) => return AppAction::Close,
                    Hit::Operation(Operation::Refresh) => self.poll_task(files, user),
                    Hit::Operation(op) => self.run(op, files, user),
                    Hit::None => {}
                }
                return AppAction::None;
            }
        }
        let Some((_, _, target)) = self
            .controls(body)
            .into_iter()
            .find(|(b, _, _)| b.contains(x, y))
        else {
            return AppAction::None;
        };
        match target {
            Target::Page(page) => {
                self.page = page;
                self.refresh(files, user);
            }
            Target::Action(Operation::Refresh) => self.poll_task(files, user),
            Target::Action(operation) => self.run(operation, files, user),
            Target::Row(row) => self.select(row, body),
            Target::Field(index) => {
                if let Some(form) = &mut self.form {
                    form.focus = index;
                }
            }
            Target::Previous => self.offset = self.offset.saturating_sub(visible_rows(body)),
            Target::Next => {
                self.offset =
                    (self.offset + visible_rows(body)).min(self.rows.len().saturating_sub(1))
            }
            Target::Apply => return self.accept(files, user),
            Target::Cancel => {
                self.form = None;
                self.status.clear();
            }
        }
        AppAction::None
    }

    fn controls(&self, b: Rect) -> Vec<(Rect, &'static str, Target)> {
        let mut controls = Vec::new();
        if let Some(form) = &self.form {
            for index in 0..form.fields.len() {
                controls.push((
                    at(
                        b,
                        24,
                        108 + 58 * index as i32,
                        b.width.saturating_sub(48),
                        if form.multiline(index) { 108 } else { 28 },
                    ),
                    "",
                    Target::Field(index),
                ));
            }
            let apply = match form.operation {
                Operation::ApplyRestorePoint => "Restart",
                Operation::CreateRestorePoint => "Create",
                Operation::DeleteRestorePoint => "Delete",
                Operation::AddFileDsn => "Add",
                Operation::RemoveFileDsn => "Remove",
                _ => "Apply",
            };
            for (index, (label, target)) in [(apply, Target::Apply), ("Cancel", Target::Cancel)]
                .into_iter()
                .enumerate()
            {
                controls.push((
                    at(b, 24 + index as i32 * 106, b.height as i32 - 79, 96, 27),
                    label,
                    target,
                ));
            }
            return controls;
        }
        for (index, label) in self.pages().iter().enumerate() {
            controls.push((
                at(b, 16 + 142 * index as i32, 16, 132, 29),
                label,
                Target::Page(index),
            ));
        }
        let width = (b.width.saturating_sub(32) / self.actions().len().max(1) as u32)
            .saturating_sub(6)
            .min(118);
        for (index, (label, op)) in self.actions().iter().enumerate() {
            controls.push((
                at(b, 16 + (width + 6) as i32 * index as i32, 82, width, 27),
                label,
                Target::Action(*op),
            ));
        }
        if self.offset > 0 {
            controls.push((
                at(b, b.width as i32 - 174, b.height as i32 - 72, 74, 24),
                "Previous",
                Target::Previous,
            ));
        }
        if self.offset + visible_rows(b) < self.rows.len() {
            controls.push((
                at(b, b.width as i32 - 94, b.height as i32 - 72, 74, 24),
                "Next",
                Target::Next,
            ));
        }
        for index in self.offset..self.rows.len().min(self.offset + visible_rows(b)) {
            controls.push((
                at(
                    b,
                    16,
                    143 + 23 * (index - self.offset) as i32,
                    b.width.saturating_sub(32),
                    23,
                ),
                "",
                Target::Row(index),
            ));
        }
        controls
    }

    pub fn draw(&self, frame: &mut Surface, b: Rect, font: &FontLib) {
        if self.id == AppId::DiskDefragmenter {
            defragmenter::draw(
                frame,
                b,
                font,
                self.mounted_volume,
                self.analysis,
                &self.status,
            );
            return;
        }
        if self.form.is_none() {
            if self.id == AppId::OdbcAdministrator {
                odbc_view::draw(self, frame, b, font);
                return;
            }
            if self.id == AppId::TaskScheduler {
                task_view::draw(self, frame, b, font);
                return;
            }
            if let Some(view) = &self.registry {
                view.draw(
                    frame,
                    b,
                    font,
                    &self.rows,
                    self.selected,
                    self.offset,
                    &self.status,
                );
                return;
            }
        }
        frame.fill_rect(b.x, b.y, b.width, b.height, 0xfff5f8fc);
        frame.fill_rect(b.x, b.y, b.width, 53, 0xffe6edf8);
        let text = |frame: &mut Surface, value: &str, area: Rect, color| {
            paint::label(font, frame, value, area, color, 12);
        };
        text(
            frame,
            self.location(),
            at(b, 18, 54, b.width.saturating_sub(36), 23),
            0xff183752,
        );
        if self.form.is_none() {
            let list = at(
                b,
                16,
                119,
                b.width.saturating_sub(32),
                (visible_rows(b) as u32) * 23 + 24,
            );
            frame.fill_rect(list.x, list.y, list.width, list.height, 0xffffffff);
            frame.fill_rect(list.x, list.y, list.width, 24, 0xffdee7f3);
            let first = list.width.saturating_mul(4) / 10;
            let middle = list.width / 5;
            let columns = [
                (0, first),
                (first, middle),
                (first + middle, list.width - first - middle),
            ];
            for ((x, width), label) in columns.into_iter().zip(self.columns()) {
                text(
                    frame,
                    label,
                    at(list, x as i32 + 5, 0, width.saturating_sub(8), 24),
                    0xff243442,
                );
            }
            if self.rows.is_empty() {
                let empty = if matches!(
                    self.id,
                    AppId::BackupAndRestore | AppId::WindowsEasyTransfer
                ) {
                    "Choose a file operation above."
                } else if self.id == AppId::SystemRestore {
                    "No restore points have been created."
                } else {
                    "No entries to display."
                };
                text(
                    frame,
                    empty,
                    at(list, 5, 26, list.width.saturating_sub(10), 24),
                    0xff526273,
                );
            }
            for (index, row) in self
                .rows
                .iter()
                .enumerate()
                .skip(self.offset)
                .take(visible_rows(b))
            {
                let y = 24 + (index - self.offset) as i32 * 23;
                if self.selected == Some(index) {
                    frame.fill_rect(list.x, list.y + y, list.width, 23, 0xffd7e9fc);
                }
                let name = if self.id == AppId::RegistryEditor && row.name.is_empty() {
                    "(Default)"
                } else {
                    &row.name
                };
                for ((x, width), value) in columns.into_iter().zip([name, &row.kind, &row.info]) {
                    text(
                        frame,
                        value,
                        at(list, x as i32 + 5, y, width.saturating_sub(8), 23),
                        0xff152535,
                    );
                }
            }
        }
        for (bounds, label, control) in self.controls(b) {
            match control {
                Target::Row(_) => {}
                Target::Field(index) => {
                    if let Some(form) = &self.form {
                        let focused = form.focus == index;
                        text(
                            frame,
                            if index + 1 == form.fields.len() {
                                form.value_type
                                    .map_or(form.labels[index], ValueType::field_label)
                            } else {
                                form.labels[index]
                            },
                            at(bounds, 0, -23, bounds.width, 20),
                            0xff23394c,
                        );
                        frame.fill_rect(
                            bounds.x,
                            bounds.y,
                            bounds.width,
                            bounds.height,
                            0xffffffff,
                        );
                        frame.stroke_rounded_rect(
                            bounds,
                            2,
                            1,
                            if focused { 0xff3574b3 } else { 0xffa3adba },
                        );
                        let value = &form.fields[index];
                        let lines = if form.multiline(index) { 6 } else { 1 };
                        let skip = value.split('\n').count().saturating_sub(lines);
                        for (line, value) in value.split('\n').skip(skip).enumerate() {
                            let start = value.ceil_char_boundary(value.len().saturating_sub(86));
                            text(
                                frame,
                                &value[start..],
                                at(
                                    bounds,
                                    6,
                                    3 + 17 * line as i32,
                                    bounds.width.saturating_sub(12),
                                    19,
                                ),
                                0xff132c43,
                            );
                        }
                    }
                }
                Target::Page(index) if index == self.page => {
                    frame.fill_rect(bounds.x, bounds.y, bounds.width, bounds.height, 0xffc8dcf3);
                    font.draw_centered_line(frame, label, bounds, 12, 0xff0b3c65);
                }
                Target::Apply
                    if self
                        .form
                        .as_ref()
                        .is_some_and(|form| form.focus == form.fields.len()) =>
                {
                    paint::button(frame, bounds, label, true, font);
                    frame.stroke_rounded_rect(bounds, 2, 1, 0xff3574b3);
                }
                _ => paint::button(frame, bounds, label, true, font),
            }
        }
        text(
            frame,
            &self.status,
            at(b, 17, b.height as i32 - 37, b.width.saturating_sub(34), 24),
            0xff21405b,
        );
    }
}

fn visible_rows(b: Rect) -> usize {
    (b.height.saturating_sub(221) / 23).max(1) as usize
}

fn at(body: Rect, x: i32, y: i32, width: u32, height: u32) -> Rect {
    Rect::new(body.x + x, body.y + y, width, height)
}

fn status(code: u32) -> String {
    match code {
        file_ops::STATUS_ACCESS_DENIED => "Access is denied.".into(),
        file_ops::STATUS_NOT_FOUND | 0xc000_003a => "The requested item could not be found.".into(),
        file_ops::STATUS_NOT_SUPPORTED => "The operation is unavailable on this system.".into(),
        code => format!("The operation failed (0x{code:08X})."),
    }
}
