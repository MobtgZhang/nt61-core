use super::paint::{button, label, wrapped_label};
use crate::{
    applications::explorer::input,
    graphics::{font::FontLib, Rect, Surface},
    login::SecretInput,
    platform::services,
};
use alloc::{format, string::String, vec::Vec};
use nt61_abi::{
    desktop_bridge::{STATUS_INVALID_PARAMETER, STATUS_NOT_FOUND, STATUS_OBJECT_NAME_COLLISION},
    session_bridge::{
        CREDENTIAL_PAGE_SIZE, CREDENTIAL_PASSWORD_LIMIT, CREDENTIAL_TARGET_LIMIT,
        CREDENTIAL_USERNAME_LIMIT, SESSION_CREDENTIALS,
    },
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct Credential {
    target: Vec<u16>,
    username: String,
}

const BLUE: u32 = 0xff175b89;
const TEXT: u32 = 0xff252b35;

#[derive(Default)]
struct AddCredential {
    fields: [String; 2],
    password: SecretInput<CREDENTIAL_PASSWORD_LIMIT>,
    focus: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Credentials {
    offset: usize,
    pending: Option<usize>,
    rows: Result<(bool, Vec<Credential>), u32>,
    form: Option<AddCredential>,
}

impl Clone for Credentials {
    fn clone(&self) -> Self {
        Self {
            offset: self.offset,
            pending: self.pending,
            rows: self.rows.clone(),
            form: self.form.as_ref().map(|form| AddCredential {
                fields: form.fields.clone(),
                focus: form.focus,
                ..AddCredential::default()
            }),
        }
    }
}

impl core::fmt::Debug for AddCredential {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AddCredential").finish_non_exhaustive()
    }
}

impl PartialEq for AddCredential {
    fn eq(&self, other: &Self) -> bool {
        self.fields == other.fields && self.focus == other.focus
    }
}

impl Eq for AddCredential {}

impl Credentials {
    pub(super) fn read() -> Self {
        let mut page = Self {
            offset: 0,
            pending: None,
            rows: Ok((false, Vec::new())),
            form: None,
        };
        page.refresh();
        page
    }

    fn refresh(&mut self) {
        self.pending = None;
        loop {
            self.rows =
                services::transfer(SESSION_CREDENTIALS, &format!("list:{}", self.offset), &[])
                    .and_then(|bytes| parse(&bytes).ok_or(STATUS_INVALID_PARAMETER));
            if self.offset == 0 || !matches!(&self.rows, Ok((false, rows)) if rows.is_empty()) {
                break;
            }
            self.offset -= CREDENTIAL_PAGE_SIZE;
        }
    }

    fn has_more(&self) -> bool {
        matches!(&self.rows, Ok((true, _)))
    }

    pub(super) fn cancel_form(&mut self) {
        self.form = None;
    }

    pub(super) fn adding(&self) -> bool {
        self.form.is_some()
    }

    fn save(&mut self, message: &mut String) {
        let Some(form) = &mut self.form else {
            return;
        };
        let [target, username] = &form.fields;
        if target.trim().is_empty() || username.trim().is_empty() {
            *message = "Enter a target and a user name.".into();
            return;
        }
        let result = form
            .password
            .as_str()
            .ok_or(STATUS_INVALID_PARAMETER)
            .and_then(|password| services::save_session_credential(target, username, password));
        form.password.clear();
        *message = match result {
            Ok(()) => "Credential saved for this sign-in session.",
            Err(STATUS_OBJECT_NAME_COLLISION) => "A credential with this target already exists.",
            Err(0xC000_009A) => "The session credential store is full.",
            Err(_) => "The credential could not be saved.",
        }
        .into();
        if result.is_ok() {
            self.cancel_form();
            self.refresh();
            while self.has_more() {
                self.offset += CREDENTIAL_PAGE_SIZE;
                self.refresh();
            }
        }
    }

    pub(super) fn key(&mut self, key: u8, message: &mut String) -> bool {
        let Some(form) = &mut self.form else {
            return false;
        };
        match key {
            27 => {
                self.cancel_form();
                message.clear();
            }
            13 | 10 => self.save(message),
            9 => form.focus = (form.focus + 1) % 3,
            input::SHIFT_TAB => form.focus = (form.focus + 2) % 3,
            8 if form.focus == 2 => form.password.backspace(),
            8 => {
                form.fields[form.focus].pop();
            }
            0x20..=0x7e if form.focus == 2 => form.password.append(key),
            0x20..=0x7e => {
                let field = &mut form.fields[form.focus];
                if field.len() < [CREDENTIAL_TARGET_LIMIT, CREDENTIAL_USERNAME_LIMIT][form.focus] {
                    field.push(key as char);
                }
            }
            _ => return false,
        }
        true
    }

    pub(super) fn click(&mut self, page: Rect, x: i32, y: i32, message: &mut String) -> bool {
        if let Some(form) = &mut self.form {
            for index in 0..3 {
                if form_field(page, index).contains(x, y) {
                    form.focus = index;
                    return true;
                }
            }
            if form_button(page, 0).contains(x, y) {
                self.save(message);
                return true;
            }
            if form_button(page, 1).contains(x, y) {
                self.cancel_form();
                message.clear();
                return true;
            }
            return false;
        }
        if add_button(page).contains(x, y) {
            if self.rows.is_ok() {
                self.form = Some(AddCredential::default());
                self.pending = None;
                message.clear();
            }
            return true;
        }
        for index in 0..3 {
            if !toolbar_button(page, index).contains(x, y) {
                continue;
            }
            match index {
                1 if self.offset > 0 => self.offset -= CREDENTIAL_PAGE_SIZE,
                2 if self.has_more() => self.offset += CREDENTIAL_PAGE_SIZE,
                0 => {}
                _ => return true,
            }
            message.clear();
            self.refresh();
            return true;
        }
        let Ok((_, rows)) = &self.rows else {
            return false;
        };
        for (index, row) in rows.iter().enumerate() {
            if row_button(page, index, 0).contains(x, y) {
                self.pending = (self.pending != Some(index)).then_some(index);
                message.clear();
                return true;
            }
            if self.pending == Some(index) && row_button(page, index, 1).contains(x, y) {
                let target: Vec<_> = row
                    .target
                    .iter()
                    .copied()
                    .flat_map(u16::to_le_bytes)
                    .collect();
                let result = services::transfer(SESSION_CREDENTIALS, "remove", &target);
                *message = match result {
                    Ok(_) => "The credential was removed.",
                    Err(STATUS_NOT_FOUND) => "The credential is no longer available.",
                    Err(_) => "Windows could not remove the credential.",
                }
                .into();
                self.refresh();
                return true;
            }
        }
        false
    }

    pub(super) fn draw(&self, message: &str, f: &mut Surface, page: Rect, font: &FontLib) {
        let width = page.width.saturating_sub(48);
        label(
            font,
            f,
            "Credential Manager",
            Rect::new(page.x + 24, page.y + 21, width, 24),
            BLUE,
            18,
        );
        label(
            font,
            f,
            "Generic credentials for this sign-in session",
            Rect::new(page.x + 24, page.y + 54, width, 20),
            TEXT,
            13,
        );
        if let Some(form) = &self.form {
            draw_form(form, message, f, page, font);
            return;
        }
        button(
            f,
            add_button(page),
            "Add credential",
            self.rows.is_ok(),
            font,
        );
        for (index, (text, enabled)) in [
            ("Refresh", true),
            ("Previous", self.offset > 0),
            ("Next", self.has_more()),
        ]
        .into_iter()
        .enumerate()
        {
            button(f, toolbar_button(page, index), text, enabled, font);
        }
        let entries = match &self.rows {
            Ok(_) if !message.is_empty() => message,
            Ok((_, rows)) if rows.is_empty() => {
                "No generic credentials are stored for this session."
            }
            Ok(_) => "",
            Err(_) => "Windows could not read the credentials for this session.",
        };
        wrapped_label(
            font,
            f,
            entries,
            Rect::new(page.x + 24, page.y + 117, width, 36),
            TEXT,
            12,
            16,
        );
        if let Ok((_, rows)) = &self.rows {
            for (index, row) in rows.iter().enumerate() {
                let y = row_y(page, index);
                f.fill_rect(page.x + 24, y, width, 56, 0xfff2f5f9);
                let text_width = width.saturating_sub(167);
                label(
                    font,
                    f,
                    &String::from_utf16_lossy(&row.target),
                    Rect::new(page.x + 33, y + 7, text_width, 19),
                    TEXT,
                    13,
                );
                label(
                    font,
                    f,
                    &row.username,
                    Rect::new(page.x + 33, y + 29, text_width, 18),
                    TEXT,
                    12,
                );
                let confirm = self.pending == Some(index);
                button(
                    f,
                    row_button(page, index, 0),
                    if confirm { "Cancel" } else { "Remove" },
                    true,
                    font,
                );
                if confirm {
                    button(f, row_button(page, index, 1), "Confirm", true, font);
                }
            }
        }
    }

    pub(super) fn height(&self) -> u32 {
        if self.form.is_some() {
            return 340;
        }
        match &self.rows {
            Ok((_, rows)) => (164 + 63 * rows.len() as u32).max(350),
            Err(_) => 350,
        }
    }
}

fn draw_form(form: &AddCredential, message: &str, f: &mut Surface, page: Rect, font: &FontLib) {
    let mask = "●".repeat(form.password.len().min(80));
    for (index, (title, value)) in [
        ("Target", form.fields[0].as_str()),
        ("User name", form.fields[1].as_str()),
        ("Password", mask.as_str()),
    ]
    .into_iter()
    .enumerate()
    {
        let field = form_field(page, index);
        label(
            font,
            f,
            title,
            Rect::new(field.x, field.y - 20, field.width, 18),
            TEXT,
            12,
        );
        f.fill_rect(field.x, field.y, field.width, field.height, 0xffffffff);
        f.stroke_rounded_rect(
            field,
            2,
            1,
            if index == form.focus {
                BLUE
            } else {
                0xff8a99a7
            },
        );
        let value = if index == form.focus {
            format!("{value}|")
        } else {
            value.into()
        };
        label(
            font,
            f,
            &value,
            Rect::new(field.x + 5, field.y + 4, field.width.saturating_sub(10), 18),
            TEXT,
            12,
        );
    }
    button(f, form_button(page, 0), "Save", true, font);
    button(f, form_button(page, 1), "Cancel", true, font);
    wrapped_label(
        font,
        f,
        message,
        Rect::new(page.x + 24, page.y + 290, page.width.saturating_sub(48), 36),
        TEXT,
        12,
        16,
    );
}

fn add_button(page: Rect) -> Rect {
    Rect::new(page.x + 288, page.y + 81, 102, 26)
}

fn form_field(page: Rect, index: usize) -> Rect {
    Rect::new(
        page.x + 24,
        page.y + 107 + index as i32 * 52,
        page.width.saturating_sub(48).min(340),
        25,
    )
}

fn form_button(page: Rect, index: usize) -> Rect {
    Rect::new(page.x + 24 + 90 * index as i32, page.y + 251, 78, 26)
}

fn toolbar_button(page: Rect, index: usize) -> Rect {
    Rect::new(page.x + 24 + index as i32 * 88, page.y + 81, 78, 26)
}

fn row_y(page: Rect, index: usize) -> i32 {
    page.y + 153 + index as i32 * 63
}

fn row_button(page: Rect, index: usize, button: usize) -> Rect {
    Rect::new(
        page.x + (page.width as i32 - 173).max(24) + button as i32 * 74,
        row_y(page, index) + 15,
        68,
        26,
    )
}

fn parse(bytes: &[u8]) -> Option<(bool, Vec<Credential>)> {
    let (&more, mut bytes) = bytes.split_first()?;
    let mut rows = Vec::new();
    while !bytes.is_empty() {
        let ([a, b, c, d], rest) = bytes.split_first_chunk::<4>()?;
        let target_len = u16::from_le_bytes([*a, *b]) as usize;
        let user_len = u16::from_le_bytes([*c, *d]) as usize;
        if !(1..=CREDENTIAL_TARGET_LIMIT).contains(&target_len)
            || user_len > CREDENTIAL_USERNAME_LIMIT
            || rows.len() == CREDENTIAL_PAGE_SIZE
        {
            return None;
        }
        let (target, rest) = rest.split_at_checked(target_len * 2)?;
        let (username, rest) = rest.split_at_checked(user_len * 2)?;
        let decode = |bytes: &[u8]| {
            bytes
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect::<Vec<_>>()
        };
        rows.push(Credential {
            target: decode(target),
            username: String::from_utf16_lossy(&decode(username)),
        });
        bytes = rest;
    }
    match more {
        0 => Some((false, rows)),
        1 if rows.len() == CREDENTIAL_PAGE_SIZE => Some((true, rows)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_list_preserves_target_code_units_and_rejects_truncated_rows() {
        let target = [0x0061u16, 0xd800];
        let user = 0x7528u16;
        let mut reply = alloc::vec![0, 2, 0, 1, 0];
        reply.extend(target.into_iter().chain([user]).flat_map(u16::to_le_bytes));
        let (more, rows) = parse(&reply).unwrap();
        assert!(!more);
        assert_eq!(rows[0].target, target);
        assert_eq!(rows[0].username, "用");
        for length in 2..reply.len() {
            assert!(parse(&reply[..length]).is_none());
        }
        reply[0] = 1;
        assert!(parse(&reply).is_none());
    }
}
