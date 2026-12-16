use super::{status, Row};
use crate::platform::services;
use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;
use nt61_abi::{desktop_bridge as file_ops, session_bridge as ops};

const ROOTS: [&str; 5] = [
    "HKEY_CLASSES_ROOT",
    "HKEY_CURRENT_USER",
    "HKEY_LOCAL_MACHINE",
    "HKEY_USERS",
    "HKEY_CURRENT_CONFIG",
];

const DRIVERS: &str = r"HKEY_LOCAL_MACHINE\Software\ODBC\ODBCINST.INI\ODBC Drivers";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ValueType {
    String = 1,
    ExpandString = 2,
    Binary = 3,
    Dword = 4,
    MultiString = 7,
    Qword = 11,
}

impl ValueType {
    fn from_raw(kind: u32) -> Option<Self> {
        Some(match kind {
            1 => Self::String,
            2 => Self::ExpandString,
            3 => Self::Binary,
            4 => Self::Dword,
            7 => Self::MultiString,
            11 => Self::Qword,
            _ => return None,
        })
    }

    pub(super) fn field_label(self) -> &'static str {
        match self {
            Self::Binary => "Value data (hexadecimal bytes)",
            Self::Dword | Self::Qword => "Value data (decimal or 0x-prefixed hexadecimal)",
            Self::MultiString => "Value data (one string per line)",
            _ => "Value data",
        }
    }

    fn encode(self, value: &str) -> Result<Vec<u8>, String> {
        let invalid = || String::from("The value data is invalid for this type.");
        let mut bytes = (self as u32).to_le_bytes().to_vec();
        match self {
            Self::Dword | Self::Qword => {
                let value = value.trim();
                let number = if let Some(hex) = value
                    .strip_prefix("0x")
                    .or_else(|| value.strip_prefix("0X"))
                {
                    u64::from_str_radix(hex, 16)
                } else {
                    value.parse()
                }
                .map_err(|_| invalid())?;
                if self == Self::Dword {
                    bytes.extend(u32::try_from(number).map_err(|_| invalid())?.to_le_bytes());
                } else {
                    bytes.extend(number.to_le_bytes());
                }
            }
            Self::Binary => {
                for word in value.split_ascii_whitespace() {
                    if word.len() != 2 {
                        return Err(invalid());
                    }
                    bytes.push(u8::from_str_radix(word, 16).map_err(|_| invalid())?);
                }
            }
            Self::String | Self::ExpandString | Self::MultiString => {
                if value.contains('\0') {
                    return Err(invalid());
                }
                if self == Self::MultiString {
                    let value = value.trim_end_matches('\n');
                    if value.is_empty() {
                        bytes.extend([0, 0]);
                    } else {
                        for line in value.split('\n') {
                            if line.is_empty() {
                                return Err(invalid());
                            }
                            append_string(&mut bytes, line);
                        }
                    }
                    bytes.extend([0, 0]);
                } else {
                    append_string(&mut bytes, value);
                }
            }
        }
        Ok(bytes)
    }
}

fn append_string(bytes: &mut Vec<u8>, value: &str) {
    for unit in value.encode_utf16().chain(core::iter::once(0)) {
        bytes.extend(unit.to_le_bytes());
    }
}

pub(super) struct Value {
    name: String,
    kind: u32,
    data: Vec<u8>,
}

impl Value {
    fn string(&self) -> Option<String> {
        if !matches!(self.kind, 1 | 2 | 7) || self.data.len() % 2 != 0 {
            return None;
        }
        let units: Vec<u16> = self
            .data
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        let end = units
            .iter()
            .rposition(|&unit| unit != 0)
            .map_or(0, |index| index + 1);
        Some(String::from_utf16_lossy(&units[..end]).replace('\0', " | "))
    }

    fn row(self) -> Row {
        let kind = match self.kind {
            0 => "REG_NONE",
            1 => "REG_SZ",
            2 => "REG_EXPAND_SZ",
            3 => "REG_BINARY",
            4 => "REG_DWORD",
            7 => "REG_MULTI_SZ",
            11 => "REG_QWORD",
            _ => "Registry value",
        };
        let info = self
            .string()
            .unwrap_or_else(|| match (self.kind, self.data.as_slice()) {
                (4, data) if data.len() == 4 => {
                    let number = u32::from_le_bytes(data.try_into().unwrap());
                    format!("0x{number:08x} ({number})")
                }
                (11, data) if data.len() == 8 => {
                    let number = u64::from_le_bytes(data.try_into().unwrap());
                    format!("0x{number:016x} ({number})")
                }
                (_, data) => {
                    use core::fmt::Write;
                    let mut text = String::new();
                    for byte in data.iter().take(16) {
                        let _ = write!(text, "{byte:02x} ");
                    }
                    if data.len() > 16 {
                        let _ = write!(text, "… ({} bytes)", data.len());
                    }
                    text
                }
            });
        Row::new(self.name, kind, info)
    }
}

fn bytes<'a>(input: &mut &'a [u8], count: usize) -> Result<&'a [u8], u32> {
    let (field, tail) = input
        .split_at_checked(count)
        .ok_or(file_ops::STATUS_INVALID_PARAMETER)?;
    *input = tail;
    Ok(field)
}

fn number(input: &mut &[u8]) -> Result<u32, u32> {
    Ok(u32::from_le_bytes(bytes(input, 4)?.try_into().unwrap()))
}

fn field<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], u32> {
    let length = number(input)? as usize;
    bytes(input, length)
}

fn name(input: &mut &[u8]) -> Result<String, u32> {
    let field = field(input)?;
    core::str::from_utf8(field)
        .map(String::from)
        .map_err(|_| file_ops::STATUS_INVALID_PARAMETER)
}

pub(crate) fn installed_programs() -> Result<Vec<(String, String)>, u32> {
    const ROOTS: &[&str] = &[
        r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Uninstall",
        r"HKEY_LOCAL_MACHINE\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Uninstall",
    ];
    let mut programs = Vec::new();
    for root in ROOTS {
        let keys = match snapshot(root) {
            Ok((keys, _)) => keys,
            Err(file_ops::STATUS_NOT_FOUND) => continue,
            Err(status) => return Err(status),
        };
        for key in keys {
            let (_, values) = match snapshot(&format!("{root}\\{key}")) {
                Ok(entry) => entry,
                Err(file_ops::STATUS_NOT_FOUND) => continue,
                Err(status) => return Err(status),
            };
            if values.iter().any(|value| {
                value.name.eq_ignore_ascii_case("SystemComponent")
                    && value.kind == 4
                    && value.data.as_slice() == 1u32.to_le_bytes()
            }) {
                continue;
            }
            let string = |name: &str| {
                values
                    .iter()
                    .find(|value| value.name.eq_ignore_ascii_case(name))
                    .and_then(Value::string)
            };
            if let Some(name) = string("DisplayName").filter(|name| !name.is_empty()) {
                programs.push((name, string("Publisher").unwrap_or_default()));
            }
        }
    }
    programs.sort_by_cached_key(|(name, _)| name.to_ascii_lowercase());
    Ok(programs)
}

pub(super) fn snapshot(path: &str) -> Result<(Vec<String>, Vec<Value>), u32> {
    let response = services::transfer(ops::REGISTRY_BROWSE, path, &[])?;
    let mut input = response.as_slice();
    let keys = number(&mut input)? as usize;
    let values = number(&mut input)? as usize;
    if keys
        .saturating_mul(4)
        .saturating_add(values.saturating_mul(12))
        > input.len()
    {
        return Err(file_ops::STATUS_INVALID_PARAMETER);
    }
    let keys: Vec<_> = (0..keys)
        .map(|_| name(&mut input))
        .collect::<Result<_, _>>()?;
    let values = (0..values)
        .map(|_| {
            Ok(Value {
                kind: number(&mut input)?,
                name: name(&mut input)?,
                data: field(&mut input)?.to_vec(),
            })
        })
        .collect::<Result<_, u32>>()?;
    if !input.is_empty() {
        return Err(file_ops::STATUS_INVALID_PARAMETER);
    }
    Ok((keys, values))
}

const EXPORT_LIMIT: usize = file_ops::MAX_TRANSFER / 2 - 1;

pub(super) fn export_branch(path: &str) -> Result<Vec<u8>, String> {
    if path.is_empty() {
        return Err("Select a registry key to export.".into());
    }
    let mut pending = alloc::vec![String::from(path)];
    let mut text = String::from("Windows Registry Editor Version 5.00\r\n\r\n");
    let mut pending_bytes = path.len();
    while let Some(path) = pending.pop() {
        pending_bytes -= path.len();
        if path.len() > file_ops::MAX_PATH || path.contains(['\r', '\n', '\0']) {
            return Err("A key path cannot be exported.".into());
        }
        let (mut keys, mut values) = snapshot(&path).map_err(status)?;
        write!(text, "[{path}]\r\n").unwrap();
        values.sort_by_key(|value| value.name.to_ascii_lowercase());
        for value in &values {
            write_value(&mut text, value)?;
        }
        text.push_str("\r\n");
        if text.len() > EXPORT_LIMIT {
            return Err("The registry export exceeds 4 MiB.".into());
        }
        keys.sort_by_key(|key| key.to_ascii_lowercase());
        for key in keys.iter().rev() {
            pending_bytes += path.len() + 1 + key.len();
            if pending_bytes > EXPORT_LIMIT - text.len() {
                return Err("The registry export exceeds 4 MiB.".into());
            }
            pending.push(format!("{path}\\{key}"));
        }
    }
    Ok(core::iter::once(0xfeffu16)
        .chain(text.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect())
}

fn quoted(text: &mut String, value: &str) {
    text.push('"');
    for character in value.chars() {
        if matches!(character, '\\' | '"') {
            text.push('\\');
        }
        text.push(character);
    }
    text.push('"');
}

fn write_value(text: &mut String, value: &Value) -> Result<(), String> {
    if value.name.contains(['\r', '\n', '\0']) {
        return Err("A value name cannot be exported.".into());
    }
    let line_start = text.len();
    if value.name.is_empty() {
        text.push('@');
    } else {
        quoted(text, &value.name);
    }
    text.push('=');

    if value.kind == 1 && value.data.len() % 2 == 0 && value.data.ends_with(&[0, 0]) {
        let units: Vec<_> = value.data[..value.data.len() - 2]
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        if let Ok(string) = String::from_utf16(&units) {
            if !string.contains(['\r', '\n', '\0']) {
                quoted(text, &string);
                text.push_str("\r\n");
                return check_export_size(text);
            }
        }
    }
    if let (4, Ok(bytes)) = (value.kind, value.data.as_slice().try_into()) {
        write!(text, "dword:{:08x}\r\n", u32::from_le_bytes(bytes)).unwrap();
        return check_export_size(text);
    }

    if value.data.len() > EXPORT_LIMIT.saturating_sub(text.len()) / 3 {
        return Err("The registry export exceeds 4 MiB.".into());
    }
    if value.kind == 3 {
        text.push_str("hex:");
    } else {
        write!(text, "hex({:x}):", value.kind).unwrap();
    }
    let mut column = text[line_start..].encode_utf16().count();
    for (index, byte) in value.data.iter().enumerate() {
        if index != 0 {
            text.push(',');
            column += 1;
            if column + 3 > 78 {
                text.push_str("\\\r\n  ");
                column = 2;
            }
        }
        write!(text, "{byte:02x}").unwrap();
        column += 2;
    }
    text.push_str("\r\n");
    check_export_size(text)
}

#[cfg(test)]
mod export_tests {
    use super::*;

    #[test]
    fn exports_registry_names_and_data_in_regedit_syntax() {
        let mut text = String::new();
        let mut data = Vec::new();
        append_string(&mut data, r#"C:\Program Files\"App""#);
        write_value(
            &mut text,
            &Value {
                name: String::new(),
                kind: 1,
                data,
            },
        )
        .unwrap();
        write_value(
            &mut text,
            &Value {
                name: r#"a\"b"#.into(),
                kind: 4,
                data: 42u32.to_le_bytes().to_vec(),
            },
        )
        .unwrap();
        write_value(
            &mut text,
            &Value {
                name: "QWORD".into(),
                kind: 11,
                data: 42u64.to_le_bytes().to_vec(),
            },
        )
        .unwrap();
        assert_eq!(
            text,
            concat!(
                "@=\"C:\\\\Program Files\\\\\\\"App\\\"\"\r\n",
                "\"a\\\\\\\"b\"=dword:0000002a\r\n",
                "\"QWORD\"=hex(b):2a,00,00,00,00,00,00,00\r\n",
            )
        );
    }
}

fn check_export_size(text: &str) -> Result<(), String> {
    if text.len() > EXPORT_LIMIT {
        Err("The registry export exceeds 4 MiB.".into())
    } else {
        Ok(())
    }
}

pub(super) fn rows(path: &str) -> Result<Vec<Row>, String> {
    if path.is_empty() {
        return Ok(ROOTS
            .into_iter()
            .map(|root| Row::new(root, "Key", ""))
            .collect());
    }
    let (mut keys, mut values) = snapshot(path).map_err(status)?;
    keys.sort_by_key(|key| key.to_ascii_lowercase());
    values.sort_by_key(|value| value.name.to_ascii_lowercase());
    let mut rows: Vec<_> = keys
        .into_iter()
        .map(|key| Row::new(key, "Key", ""))
        .collect();
    rows.extend(values.into_iter().map(Value::row));
    Ok(rows)
}

pub(super) fn edit(path: &str, action: u32, name: &str, data: &[u8]) -> Result<String, String> {
    let mut request = action.to_le_bytes().to_vec();
    request.extend((name.len() as u32).to_le_bytes());
    request.extend(name.as_bytes());
    request.extend((data.len() as u32).to_le_bytes());
    request.extend(data);
    services::transfer(ops::REGISTRY_EDIT, path, &request).map_err(|code| {
        if code == file_ops::STATUS_OBJECT_NAME_COLLISION {
            "A value with that name already exists.".into()
        } else {
            status(code)
        }
    })?;
    Ok(match action {
        ops::REGISTRY_CREATE_KEY => "Key created.",
        ops::REGISTRY_DELETE_KEY => "Key deleted.",
        ops::REGISTRY_DELETE_VALUE => "Value deleted.",
        _ => "Value saved.",
    }
    .into())
}

pub(super) fn set_value(
    path: &str,
    name: &str,
    kind: ValueType,
    value: &str,
    create: bool,
) -> Result<String, String> {
    let data = kind.encode(value)?;
    let action = if create {
        ops::REGISTRY_CREATE_VALUE
    } else {
        ops::REGISTRY_SET_VALUE
    };
    edit(path, action, name, &data)
}

pub(super) fn value_for_edit(path: &str, name: &str) -> Result<(ValueType, String), String> {
    let (_, values) = snapshot(path).map_err(status)?;
    let Some(value) = values.iter().find(|value| value.name == name) else {
        return if name.is_empty() {
            Ok((ValueType::String, alloc::string::String::new()))
        } else {
            Err("The selected value was not found.".into())
        };
    };
    use ValueType::*;
    let invalid =
        || alloc::string::String::from("The registry value cannot be edited in this format.");
    let kind = ValueType::from_raw(value.kind).ok_or_else(invalid)?;
    let editable = match kind {
        String | ExpandString | MultiString if value.data.len() % 2 == 0 => {
            let units: Vec<_> = value
                .data
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            let end = units
                .iter()
                .rposition(|unit| *unit != 0)
                .map_or(0, |last| last + 1);
            let decoded =
                alloc::string::String::from_utf16(&units[..end]).map_err(|_| invalid())?;
            if decoded.contains('\n') || (kind != MultiString && decoded.contains('\0')) {
                return Err(invalid());
            }
            decoded.replace('\0', "\n")
        }
        Dword if value.data.len() == 4 => format!(
            "0x{:08x}",
            u32::from_le_bytes(value.data.as_slice().try_into().unwrap())
        ),
        Qword if value.data.len() == 8 => format!(
            "0x{:016x}",
            u64::from_le_bytes(value.data.as_slice().try_into().unwrap())
        ),
        Binary => {
            use core::fmt::Write;
            let mut text = alloc::string::String::new();
            for (index, byte) in value.data.iter().enumerate() {
                if index != 0 {
                    text.push(' ');
                }
                let _ = write!(text, "{byte:02x}");
            }
            text
        }
        _ => return Err(invalid()),
    };
    if editable.len() > super::FIELD_LIMIT {
        return Err("The registry value is too large to edit in this dialog.".into());
    }
    Ok((kind, editable))
}

pub(super) fn data_sources(page: usize) -> Result<Vec<Row>, String> {
    let (path, label) = match page {
        0 => (
            r"HKEY_CURRENT_USER\Software\ODBC\ODBC.INI\ODBC Data Sources",
            "User DSN",
        ),
        1 => (
            r"HKEY_LOCAL_MACHINE\Software\ODBC\ODBC.INI\ODBC Data Sources",
            "System DSN",
        ),
        _ => (DRIVERS, "Driver"),
    };
    match snapshot(path) {
        Ok((_, values)) => Ok(values
            .into_iter()
            .filter_map(|value| {
                let details = value.string()?;
                Some(Row::new(value.name, label, details))
            })
            .collect()),
        Err(file_ops::STATUS_NOT_FOUND) => Ok(Vec::new()),
        Err(error) => Err(status(error)),
    }
}

const EXPLORER_POLICY: &str = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";
const USER_ROOT: &str = "HKEY_CURRENT_USER";
const NO_RUN: &str = "NoRun";

fn no_run(root: &str) -> Result<Option<bool>, u32> {
    match snapshot(&format!(r"{root}\{EXPLORER_POLICY}")) {
        Ok((_, values)) => Ok(values.iter().find_map(|value| {
            if value.name.eq_ignore_ascii_case(NO_RUN) && value.kind == 4 {
                let bytes = value.data.as_slice().try_into().ok()?;
                Some(u32::from_le_bytes(bytes) != 0)
            } else {
                None
            }
        })),
        Err(file_ops::STATUS_NOT_FOUND) => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) const NO_RUN_LABEL: &str = "Remove Run menu from Start Menu";

pub fn run_is_disabled() -> bool {
    no_run("HKEY_LOCAL_MACHINE").ok().flatten().unwrap_or(false)
        || no_run(USER_ROOT).ok().flatten().unwrap_or(false)
}

pub(super) fn group_policy() -> Result<Vec<Row>, String> {
    let value = match no_run(USER_ROOT).map_err(status)? {
        Some(true) => "Enabled",
        Some(false) => "Disabled",
        None => "Not configured",
    };
    Ok(alloc::vec![Row::new(NO_RUN_LABEL, "User policy", value)])
}

pub(super) fn set_no_run(value: &str) -> Result<String, String> {
    let mut path = String::from(USER_ROOT);
    if value.eq_ignore_ascii_case("not configured") {
        if no_run(USER_ROOT).map_err(status)?.is_some() {
            path = format!(r"{path}\{EXPLORER_POLICY}");
            edit(&path, ops::REGISTRY_DELETE_VALUE, NO_RUN, &[])?;
        }
    } else {
        let enable = if value.eq_ignore_ascii_case("enabled") {
            1u32
        } else if value.eq_ignore_ascii_case("disabled") {
            0
        } else {
            return Err("Enter Enabled, Disabled, or Not configured.".into());
        };
        for component in EXPLORER_POLICY.split('\\') {
            let (keys, _) = snapshot(&path).map_err(status)?;
            if !keys.iter().any(|key| key.eq_ignore_ascii_case(component)) {
                edit(&path, ops::REGISTRY_CREATE_KEY, component, &[])?;
            }
            path.push('\\');
            path.push_str(component);
        }
        let mut data = 4u32.to_le_bytes().to_vec();
        data.extend(enable.to_le_bytes());
        edit(&path, ops::REGISTRY_SET_VALUE, NO_RUN, &data)?;
    }
    Ok("Policy updated.".into())
}
