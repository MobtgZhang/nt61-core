use super::{status, Row};
use crate::{
    file::{valid_component, FileSystem, NodeKind},
    platform::services,
};
use alloc::{format, string::String, vec::Vec};

const LIBRARY: &str = "NT61 Tasks";
const EXTENSION: &str = ".task";
const MINUTES_PER_DAY: u64 = 24 * 60;
const TICKS_PER_MINUTE: u64 = 600_000_000;
const FORMAT: &str = "NT61 Task 1";
const MANAGED_FORMAT: &str = "NT61 Task 2";

struct Task<'a> {
    command: &'a str,
    daily: Option<u64>,
    last_day: u64,
    enabled: bool,
}

impl<'a> Task<'a> {
    fn decode(data: &'a str) -> Option<Self> {
        let mut fields = data.split('\n');
        let format = fields.next()?;
        let trigger = fields.next()?;
        let daily = match (format, trigger) {
            (MANAGED_FORMAT, "") => None,
            (FORMAT | MANAGED_FORMAT, trigger) => Some(time_of_day(trigger)?),
            _ => return None,
        };
        let last_day = fields.next()?.parse().ok()?;
        let enabled = if format == MANAGED_FORMAT {
            match fields.next()? {
                "Enabled" => true,
                "Disabled" => false,
                _ => return None,
            }
        } else {
            true
        };
        let command = fields.next()?;
        (fields.next().is_none() && valid_command(command)).then_some(Self {
            command,
            daily,
            last_day,
            enabled,
        })
    }

    fn read(data: &'a str) -> Option<Self> {
        Self::decode(data).or_else(|| {
            valid_command(data).then_some(Self {
                command: data,
                daily: None,
                last_day: 0,
                enabled: true,
            })
        })
    }

    fn encode(&self) -> String {
        let trigger = self.time();
        let state = if self.enabled { "Enabled" } else { "Disabled" };
        format!(
            "{MANAGED_FORMAT}\n{trigger}\n{}\n{state}\n{}",
            self.last_day, self.command
        )
    }

    fn time(&self) -> String {
        self.daily.map_or_else(String::new, |minute| {
            format!("{:02}:{:02}", minute / 60, minute % 60)
        })
    }

    fn due(&self, minute: u64) -> bool {
        self.enabled
            && self.daily == Some(minute % MINUTES_PER_DAY)
            && self.last_day < minute / MINUTES_PER_DAY
    }
}

fn time_of_day(value: &str) -> Option<u64> {
    if value.len() != 5 {
        return None;
    }
    let (hour, minute) = value.split_once(':')?;
    if hour.len() != 2
        || !hour
            .bytes()
            .chain(minute.bytes())
            .all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let hour: u64 = hour.parse().ok()?;
    let minute: u64 = minute.parse().ok()?;
    (hour < 24 && minute < 60).then_some(hour * 60 + minute)
}

fn directory(files: &mut FileSystem, user: &str) -> Result<Option<u32>, String> {
    let profile = format!(r"C:\Users\{user}");
    if files.resolve(&profile).is_none() {
        return Err("The user profile was not found.".into());
    }
    Ok(files.resolve(&format!(r"{profile}\{LIBRARY}")))
}

fn entries(files: &mut FileSystem, user: &str) -> Result<Vec<(u32, String)>, String> {
    let Some(parent) = directory(files, user)? else {
        return Ok(Vec::new());
    };
    files.refresh_directory(parent).map_err(status)?;
    Ok(files
        .iter_children(parent)
        .filter(|node| node.kind == NodeKind::File)
        .filter_map(|node| {
            let name = node.name.strip_suffix(EXTENSION)?;
            let size = node.size.unwrap_or(node.contents.len() as u64);
            (size < nt61_abi::desktop_bridge::MAX_PATH as u64 + 64)
                .then(|| (node.id, String::from(name)))
        })
        .collect())
}

pub(super) fn list(files: &mut FileSystem, user: &str) -> Result<Vec<Row>, String> {
    let mut rows = Vec::new();
    for (id, name) in entries(files, user)? {
        let Some(path) = files.path(id) else { continue };
        let data = files.read_bytes(&path).map_err(status)?;
        if let Some(task) = core::str::from_utf8(&data).ok().and_then(Task::read) {
            let trigger = if task.daily.is_some() {
                format!("Daily at {}", task.time())
            } else {
                String::from("On demand")
            };
            let mut row = Row::new(name, trigger, task.command);
            row.task_enabled = task.enabled;
            rows.push(row);
        }
    }
    rows.sort_by_key(|row| row.name.to_ascii_lowercase());
    Ok(rows)
}

fn valid_command(line: &str) -> bool {
    !line.trim().is_empty()
        && line.len() < nt61_abi::desktop_bridge::MAX_PATH
        && !line.chars().any(char::is_control)
}

fn parse_trigger(trigger: &str) -> Result<Option<u64>, String> {
    let trigger = trigger.trim();
    if trigger.is_empty() {
        return Ok(None);
    }
    time_of_day(trigger)
        .map(Some)
        .ok_or_else(|| "Enter a time from 00:00 through 23:59.".into())
}

pub(super) fn create(
    files: &mut FileSystem,
    user: &str,
    name: &str,
    line: &str,
    trigger: &str,
) -> Result<String, String> {
    let filename = format!("{name}{EXTENSION}");
    if !valid_component(name) || !valid_component(&filename) || !valid_command(line) {
        return Err("Enter a valid task name and command line.".into());
    }
    let daily = parse_trigger(trigger)?;
    let parent = match directory(files, user)? {
        Some(parent) => parent,
        None => {
            let profile = files
                .resolve(&format!(r"C:\Users\{user}"))
                .ok_or("The user profile was not found.")?;
            let parent = files.mkdir(profile, LIBRARY);
            if parent == 0 {
                return Err("The task library could not be created.".into());
            }
            parent
        }
    };
    let task = Task {
        command: line,
        daily,
        last_day: 0,
        enabled: true,
    };
    let id = files.touch(parent, &filename, task.encode().as_bytes());
    if id == 0 {
        return Err(
            "The task could not be created. Check whether the name is already in use.".into(),
        );
    }
    files
        .flush()
        .map_err(|code| format!("The task was created in memory. {}", status(code)))?;
    Ok("Task created.".into())
}

pub(crate) fn run_due(files: &mut FileSystem, user: &str, nt_time: u64, last_minute: &mut u64) {
    let minute = nt_time / TICKS_PER_MINUTE;
    if minute == 0 || minute == *last_minute {
        return;
    }
    *last_minute = minute;
    let Ok(entries) = entries(files, user) else {
        return;
    };
    for (id, _) in entries {
        let Some(path) = files.path(id) else { continue };
        let Ok(data) = files.read_bytes(&path) else {
            continue;
        };
        let Some(mut task) = core::str::from_utf8(&data).ok().and_then(Task::decode) else {
            continue;
        };
        if !task.due(minute) {
            continue;
        }

        // Record the occurrence before submitting it so restarting Explorer
        // during this minute cannot start a second copy.
        task.last_day = minute / MINUTES_PER_DAY;
        if files
            .save(id, task.encode().as_bytes())
            .and_then(|()| files.flush())
            .is_err()
        {
            let _ = files.save(id, &data).and_then(|()| files.flush());
            continue;
        }
        match services::command_start(task.command, "C:\\") {
            Ok(job) => {
                let _ = services::transfer(
                    nt61_abi::session_bridge::COMMAND_DISCARD,
                    &format!("{job}"),
                    &[],
                );
            }
            Err(_) => {
                let _ = files.save(id, &data).and_then(|()| files.flush());
            }
        }
    }
}

fn task_id(files: &mut FileSystem, user: &str, name: &str) -> Result<u32, String> {
    let filename = format!("{name}{EXTENSION}");
    let parent = directory(files, user)?.ok_or("The task library was not found.")?;
    files.refresh_directory(parent).map_err(status)?;
    files
        .iter_children(parent)
        .find(|node| node.name.eq_ignore_ascii_case(&filename) && node.kind == NodeKind::File)
        .map(|node| node.id)
        .ok_or_else(|| "The task was not found.".into())
}

fn read_task(files: &mut FileSystem, id: u32) -> Result<String, String> {
    let path = files.path(id).ok_or("The task was not found.")?;
    let data = files.read_bytes(&path).map_err(status)?;
    if data.len() >= nt61_abi::desktop_bridge::MAX_PATH + 64 {
        return Err("The task file is too large.".into());
    }
    String::from_utf8(data).map_err(|_| "The task file is invalid.".into())
}

pub(super) fn properties(
    files: &mut FileSystem,
    user: &str,
    name: &str,
) -> Result<Vec<String>, String> {
    let id = task_id(files, user, name)?;
    let data = read_task(files, id)?;
    let task = Task::read(&data).ok_or("The task file is invalid.")?;
    Ok(alloc::vec![task.command.into(), task.time()])
}

pub(super) fn run_now(files: &mut FileSystem, user: &str, name: &str) -> Result<u64, String> {
    let id = task_id(files, user, name)?;
    let data = read_task(files, id)?;
    let task = Task::read(&data).ok_or("The task file is invalid.")?;
    if !task.enabled {
        return Err("Enable the task before running it.".into());
    }
    services::command_start(task.command, "C:\\").map_err(status)
}

pub(super) fn update(
    files: &mut FileSystem,
    user: &str,
    name: &str,
    properties: Option<(&str, &str)>,
    enabled: Option<bool>,
) -> Result<String, String> {
    let id = task_id(files, user, name)?;
    let data = read_task(files, id)?;
    let mut task = Task::read(&data).ok_or("The task file is invalid.")?;
    if let Some((command, time)) = properties {
        if !valid_command(command) {
            return Err("Enter a valid command line.".into());
        }
        task.command = command;
        task.daily = parse_trigger(time)?;
    }
    if let Some(enabled) = enabled {
        task.enabled = enabled;
    }
    files.save(id, task.encode().as_bytes()).map_err(status)?;
    if let Err(error) = files.flush() {
        let _ = files.save(id, data.as_bytes()).and_then(|()| files.flush());
        return Err(status(error));
    }
    Ok(match enabled {
        Some(true) => "Task enabled.",
        Some(false) => "Task disabled.",
        None => "Task updated.",
    }
    .into())
}

pub(super) fn remove(files: &mut FileSystem, user: &str, name: &str) -> Result<String, String> {
    let id = task_id(files, user, name)?;
    files.remove(id).map_err(status)?;
    files
        .flush()
        .map_err(|code| format!("The task was deleted in memory. {}", status(code)))?;
    Ok("Task deleted.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_task_can_be_disabled_edited_and_enabled() {
        let mut files = FileSystem::new();
        let users = files.mkdir(1, "Users");
        let profile = files.mkdir(users, "Administrator");
        let library = files.mkdir(profile, LIBRARY);
        let id = files.touch(library, "Example.task", b"NT61 Task 1\n12:30\n14\nver");
        assert_ne!(id, 0);
        assert_eq!(
            properties(&mut files, "Administrator", "Example").unwrap(),
            ["ver", "12:30"]
        );
        assert!(update(&mut files, "Administrator", "Example", None, Some(false)).is_ok());
        assert!(update(
            &mut files,
            "Administrator",
            "Example",
            Some(("hostname", "15:45")),
            None
        )
        .is_ok());
        let row = list(&mut files, "Administrator").unwrap().remove(0);
        assert_eq!(row.kind, "Daily at 15:45");
        assert!(!row.task_enabled);
        assert_eq!(
            run_now(&mut files, "Administrator", "Example"),
            Err("Enable the task before running it.".into())
        );
        let data = read_task(&mut files, id).unwrap();
        let task = Task::decode(&data).unwrap();
        let scheduled_minute = 15 * MINUTES_PER_DAY + 15 * 60 + 45;
        assert!(!task.due(scheduled_minute));
        assert!(update(&mut files, "Administrator", "Example", None, Some(true)).is_ok());
        let data = read_task(&mut files, id).unwrap();
        let task = Task::decode(&data).unwrap();
        assert_eq!(task.command, "hostname");
        assert!(task.due(scheduled_minute));
        assert!(!task.due(scheduled_minute + 1));
        assert!(!task.due(scheduled_minute - MINUTES_PER_DAY));
    }
}
