use super::{at, registry, status, FileSystem, Operation, Row};
use crate::{
    applications::document::{Document, Encoding},
    control_browser::paint,
    file::{valid_component, NodeKind},
    graphics::{font::FontLib, Rect, Surface},
};
use alloc::{format, string::String, vec::Vec};
use core::ops::Range;
use nt61_abi::desktop_bridge as file_ops;

pub(crate) const SIZE: (i32, i32) = (509, 423);
pub(super) const TABS: [(&str, u32); 7] = [
    ("User DSN", 63),
    ("System DSN", 75),
    ("File DSN", 55),
    ("Drivers", 49),
    ("Tracing", 53),
    ("Connection Pooling", 123),
    ("About", 46),
];

const FILE_DSN_PATH: &str = r"C:\Program Files\Common Files\ODBC\Data Sources";
const INK: u32 = 0xff000000;
const FACE: u32 = 0xfff0f0f0;
const PAPER: u32 = 0xffffffff;
const FILE_ACTIONS: [(&str, Operation); 3] = [
    ("Add...", Operation::AddFileDsn),
    ("Remove", Operation::RemoveFileDsn),
    ("Configure...", Operation::ConfigureFileDsn),
];
const MAX_DSN_BYTES: u64 = 64 * 1024;

pub(super) fn rows(files: &mut FileSystem, page: usize) -> Result<Vec<Row>, String> {
    match page {
        0 | 1 | 3 => registry::data_sources(page),
        2 => {
            let Some(directory) = files.resolve(FILE_DSN_PATH) else {
                return Ok(Vec::new());
            };
            files.refresh_directory(directory).map_err(status)?;
            let mut rows: Vec<_> = files
                .iter_children(directory)
                .filter(|node| {
                    node.kind == NodeKind::File && node.name.to_ascii_lowercase().ends_with(".dsn")
                })
                .map(|node| Row::new(node.name.clone(), "File Data Source", ""))
                .collect();
            rows.sort_by_key(|row| row.name.to_ascii_lowercase());
            Ok(rows)
        }
        _ => Ok(Vec::new()),
    }
}

pub(super) fn create(files: &mut FileSystem, name: &str, driver: &str) -> Result<String, String> {
    let name = name.trim();
    let name = if name.to_ascii_lowercase().ends_with(".dsn") {
        String::from(name)
    } else {
        format!("{name}.dsn")
    };
    if name.len() <= 4 || !valid_component(&name) {
        return Err("Enter a valid File DSN name.".into());
    }
    let driver = validate_driver(driver)?;
    let mut directory = files.root_id();
    for component in FILE_DSN_PATH[3..].split('\\') {
        files.refresh_directory(directory).map_err(status)?;
        let matching = files
            .iter_children(directory)
            .find(|node| node.name.eq_ignore_ascii_case(component))
            .map(|node| (node.id, node.kind));
        directory = match matching {
            Some((id, NodeKind::Directory)) => id,
            Some(_) => return Err("The File DSN folder path is occupied by a file.".into()),
            None => files.mkdir(directory, component),
        };
        if directory == 0 {
            return Err(status(
                files.last_error.unwrap_or(file_ops::STATUS_NOT_SUPPORTED),
            ));
        }
    }
    files.refresh_directory(directory).map_err(status)?;
    let contents = format!("[ODBC]\r\nDRIVER={driver}\r\n");
    let bytes = if contents.is_ascii() {
        contents.into_bytes()
    } else {
        [0xff, 0xfe]
            .into_iter()
            .chain(contents.encode_utf16().flat_map(u16::to_le_bytes))
            .collect()
    };
    if files.touch(directory, &name, &bytes) == 0 {
        return Err(match files.last_error {
            Some(file_ops::STATUS_OBJECT_NAME_COLLISION) => "That File DSN already exists.".into(),
            error => status(error.unwrap_or(file_ops::STATUS_NOT_SUPPORTED)),
        });
    }
    Ok("File data source added.".into())
}

fn file_id(files: &mut FileSystem, name: &str) -> Result<u32, String> {
    let directory = files
        .resolve(FILE_DSN_PATH)
        .ok_or("The File DSN folder could not be found.")?;
    files.refresh_directory(directory).map_err(status)?;
    files
        .iter_children(directory)
        .find(|node| node.kind == NodeKind::File && node.name.eq_ignore_ascii_case(name))
        .map(|node| node.id)
        .ok_or_else(|| "The selected File DSN could not be found.".into())
}

fn validate_driver(driver: &str) -> Result<&str, String> {
    let driver = driver.trim();
    if driver.is_empty() || driver.chars().any(char::is_control) {
        return Err("Enter a valid ODBC driver name.".into());
    }
    Ok(driver)
}

fn file_driver(text: &str) -> Result<Range<usize>, String> {
    let mut in_odbc = false;
    let mut start = 0;
    let mut driver = None;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_odbc = trimmed[1..trimmed.len() - 1].eq_ignore_ascii_case("ODBC");
        } else if let Some((key, _)) = line.split_once('=') {
            if in_odbc && key.trim().eq_ignore_ascii_case("DRIVER") {
                if driver.is_some() {
                    return Err("The File DSN has more than one DRIVER entry.".into());
                }
                driver = Some(start + key.len() + 1..start + line.trim_end_matches('\n').len());
            }
        }
        start += line.len();
    }
    driver.ok_or_else(|| "The File DSN has no DRIVER entry in its ODBC section.".into())
}

fn read_file(files: &mut FileSystem, name: &str) -> Result<(u32, Document, Range<usize>), String> {
    let id = file_id(files, name)?;
    let node = files
        .node(id)
        .ok_or("The selected File DSN could not be found.")?;
    if node.size.unwrap_or(node.contents.len() as u64) > MAX_DSN_BYTES {
        return Err("The File DSN is too large to configure.".into());
    }
    let path = files
        .path(id)
        .ok_or("The selected File DSN could not be found.")?;
    let bytes = files.read_bytes(&path).map_err(status)?;
    let mut document = Document::new(name);
    document.load(&bytes, false)?;
    let driver = file_driver(&document.editor.text)?;
    Ok((id, document, driver))
}

pub(super) fn driver(files: &mut FileSystem, name: &str) -> Result<String, String> {
    let (_, document, range) = read_file(files, name)?;
    let driver = document.editor.text[range].trim();
    if driver.len() > super::FIELD_LIMIT {
        return Err("The ODBC driver name is too long to edit.".into());
    }
    Ok(driver.into())
}

pub(super) fn configure(
    files: &mut FileSystem,
    name: &str,
    driver: &str,
) -> Result<String, String> {
    let driver = validate_driver(driver)?;
    let (id, mut document, range) = read_file(files, name)?;
    document.editor.text.replace_range(range, driver);
    if (document.encoding == Encoding::Ansi && !document.ansi_representable())
        || (document.encoding == Encoding::Utf8 && !driver.is_ascii())
    {
        document.encoding = Encoding::Utf16Le;
    }
    files.save(id, &document.encoded()).map_err(status)?;
    Ok("File data source updated.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_dsn_lifecycle_preserves_other_sections_and_connection_settings() {
        let mut files = FileSystem::new();
        let name = "Inventory.dsn";
        let path = format!(r"{FILE_DSN_PATH}\{name}");
        assert!(create(&mut files, r"..\Inventory", "SQL Server").is_err());
        assert!(create(&mut files, name, "SQL Server\nUID=admin").is_err());
        create(&mut files, "Inventory", "SQL Server").unwrap();
        assert!(create(&mut files, "inventory.DSN", "Other").is_err());
        assert_eq!(rows(&mut files, 2).unwrap()[0].name, name);
        assert_eq!(driver(&mut files, name).unwrap(), "SQL Server");

        let id = files.resolve(&path).unwrap();
        let settings =
            "[ODBC]\r\nDRIVER=SQL Server\r\nSERVER=inventory\r\n[Other]\r\nDRIVER=keep\r\n";
        files.save(id, settings.as_bytes()).unwrap();
        configure(&mut files, name, "Example Driver").unwrap();
        assert_eq!(driver(&mut files, name).unwrap(), "Example Driver");
        assert_eq!(
            files.read_bytes(&path).unwrap(),
            settings
                .replacen("SQL Server", "Example Driver", 1)
                .as_bytes()
        );
        remove(&mut files, name).unwrap();
        assert!(rows(&mut files, 2).unwrap().is_empty());
        assert!(files.resolve(&path).is_none());
    }
}

pub(super) fn remove(files: &mut FileSystem, name: &str) -> Result<String, String> {
    let id = file_id(files, name)?;
    files.remove(id).map_err(status)?;
    Ok("File data source removed.".into())
}

fn sheet(body: Rect) -> Rect {
    at(
        body,
        7,
        28,
        body.width.saturating_sub(14),
        body.height.saturating_sub(69),
    )
}

fn list(body: Rect, page: usize) -> Rect {
    let sheet = sheet(body);
    at(
        sheet,
        9,
        if page == 2 { 42 } else { 29 },
        sheet.width.saturating_sub(111),
        sheet
            .height
            .saturating_sub(if page == 2 { 113 } else { 100 }),
    )
}

pub(super) fn tab_at(body: Rect, x: i32, y: i32) -> Option<usize> {
    let mut left = 9;
    TABS.iter().position(|(_, width)| {
        let tab = at(body, left, 7, *width, 22);
        left += *width as i32;
        tab.contains(x, y)
    })
}

fn footer(body: Rect, index: usize) -> Rect {
    at(
        body,
        body.width as i32 - 321 + index as i32 * 79,
        body.height.saturating_sub(32) as i32,
        73,
        23,
    )
}

pub(super) fn closes(body: Rect, x: i32, y: i32) -> bool {
    footer(body, 0).contains(x, y) || footer(body, 1).contains(x, y)
}

pub(super) fn capacity(body: Rect, page: usize) -> usize {
    (list(body, page).height.saturating_sub(23) / 19).max(1) as usize
}

pub(super) fn row_at(body: Rect, page: usize, x: i32, y: i32) -> Option<usize> {
    let list = list(body, page);
    let relative_y = y - list.y - 23;
    (page < 4 && list.contains(x, y) && relative_y >= 0).then(|| (relative_y / 19) as usize)
}

fn source_button(body: Rect, page: usize, index: usize) -> Rect {
    let list = list(body, page);
    at(list, list.width as i32 + 8, 25 * index as i32, 79, 21)
}

pub(super) fn file_action_at(body: Rect, x: i32, y: i32) -> Option<Operation> {
    FILE_ACTIONS
        .iter()
        .enumerate()
        .find(|(index, _)| source_button(body, 2, *index).contains(x, y))
        .map(|(_, (_, operation))| *operation)
}

pub(super) fn draw(console: &super::Console, frame: &mut Surface, body: Rect, font: &FontLib) {
    let page = console.page;
    let panel = sheet(body);
    let labels = [
        "User Data Sources:",
        "System Data Sources:",
        "Look in:",
        "ODBC Drivers:",
    ];
    let descriptions = [
        "An ODBC User data source stores information about how to connect to the indicated data provider. A User data source is visible only to you and can only be used on the current machine.",
        "An ODBC System data source stores information about how to connect to the indicated data provider. A System data source is visible to all users on this machine.",
        "An ODBC File data source allows you to connect to a data provider. File DSNs can be shared by users who have the same drivers installed.",
        "An ODBC driver allows an ODBC-enabled application to obtain data from a data source.",
    ];
    let label = |frame: &mut Surface, text: &str, bounds: Rect| {
        paint::label(font, frame, text, bounds, INK, 12);
    };

    frame.fill_rect(body.x, body.y, body.width, body.height, FACE);
    frame.fill_rect(panel.x, panel.y, panel.width, panel.height, PAPER);
    frame.stroke_rounded_rect(panel, 1, 1, 0xffa3a3a3);
    let mut left = 9;
    for (index, (text, width)) in TABS.iter().enumerate() {
        let tab = at(
            body,
            left,
            if index == page { 5 } else { 7 },
            *width,
            if index == page { 24 } else { 21 },
        );
        frame.fill_rect(
            tab.x,
            tab.y,
            tab.width,
            tab.height,
            if index == page { PAPER } else { 0xffebebeb },
        );
        frame.stroke_rounded_rect(tab, 1, 1, 0xffa3a3a3);
        if index == page {
            frame.fill_rect(
                tab.x + 1,
                tab.y + tab.height as i32 - 1,
                tab.width - 2,
                1,
                PAPER,
            );
        }
        font.draw_centered_line(frame, text, tab, 12, INK);
        left += *width as i32;
    }

    if page < 4 {
        label(frame, labels[page], at(panel, 11, 7, 125, 20));
        if page == 2 {
            let field = at(panel, 66, 8, panel.width.saturating_sub(78), 22);
            frame.stroke_rounded_rect(field, 0, 1, 0xff9b9b9b);
            label(
                frame,
                FILE_DSN_PATH,
                at(field, 5, 0, field.width.saturating_sub(10), 22),
            );
        }
        let list = list(body, page);
        frame.stroke_rounded_rect(list, 0, 1, 0xff898f98);
        let first = list.width * 2 / 5;
        for (x, width, text) in [
            (1, first, "Name"),
            (
                first,
                list.width.saturating_sub(first + 1),
                if page == 2 {
                    "Type"
                } else if page == 3 {
                    "Status"
                } else {
                    "Driver"
                },
            ),
        ] {
            let header = at(list, x as i32, 1, width, 21);
            frame.fill_rect(header.x, header.y + 20, header.width, 1, 0xffd9d9d9);
            frame.fill_rect(header.x, header.y, 1, 20, 0xffe6e6e6);
            label(
                frame,
                text,
                at(header, 5, 0, header.width.saturating_sub(7), 20),
            );
        }
        for (index, row) in console
            .rows
            .iter()
            .enumerate()
            .skip(console.offset)
            .take(capacity(body, page))
        {
            let y = 23 + (index - console.offset) as i32 * 19;
            if console.selected == Some(index) {
                frame.fill_rect(
                    list.x + 1,
                    list.y + y,
                    list.width.saturating_sub(2),
                    19,
                    0xffd7eaf8,
                );
            }
            label(
                frame,
                &row.name,
                at(list, 5, y, first.saturating_sub(8), 19),
            );
            label(
                frame,
                if page == 2 { &row.kind } else { &row.info },
                at(
                    list,
                    first as i32 + 5,
                    y,
                    list.width.saturating_sub(first + 8),
                    19,
                ),
            );
        }
        if page != 3 {
            for (index, (text, _)) in FILE_ACTIONS.into_iter().enumerate() {
                paint::button(
                    frame,
                    source_button(body, page, index),
                    text,
                    page == 2 && (index == 0 || console.selected.is_some()),
                    font,
                );
            }
        }
        let description = at(
            panel,
            9,
            panel.height.saturating_sub(61) as i32,
            panel.width.saturating_sub(18),
            51,
        );
        frame.stroke_rounded_rect(description, 1, 1, 0xffd5e3ef);
        paint::wrapped_label(
            font,
            frame,
            if console.status.is_empty() {
                descriptions[page]
            } else {
                &console.status
            },
            at(description, 8, 5, description.width.saturating_sub(17), 44),
            INK,
            12,
            14,
        );
    } else {
        let text = match page {
            4 => "ODBC tracing is unavailable.",
            5 => "ODBC connection pooling is unavailable.",
            _ => "ODBC Data Source Administrator",
        };
        label(
            frame,
            text,
            at(panel, 12, 11, panel.width.saturating_sub(24), 22),
        );
    }

    for (index, text) in ["OK", "Cancel", "Apply", "Help"].into_iter().enumerate() {
        paint::button(frame, footer(body, index), text, index < 2, font);
    }
}
