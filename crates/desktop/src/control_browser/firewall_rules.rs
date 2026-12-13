use super::paint::{button, label};
use crate::{
    applications::explorer::input,
    graphics::{font::FontLib, Rect, Surface},
    platform::services,
    widgets::textbox::TextBox,
};
use alloc::{format, string::String, vec::Vec};
use nt61_abi::{
    desktop_bridge::{STATUS_ACCESS_DENIED, STATUS_INVALID_PARAMETER, STATUS_NOT_FOUND},
    session_bridge::{FIREWALL_RULES, FIREWALL_RULE_LIMIT, FIREWALL_RULE_NAME_LIMIT},
};

const BLUE: u32 = 0xff175b89;
const TEXT: u32 = 0xff252b35;
const PROTOCOLS: [(u8, &str); 4] = [(0, "Any"), (6, "TCP"), (17, "UDP"), (1, "ICMPv4")];

#[derive(Clone, Debug, PartialEq, Eq)]
struct Rule {
    name: String,
    outbound: bool,
    block: bool,
    protocol: u8,
    local: u16,
    remote: u16,
}

impl Rule {
    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(8 + self.name.len());
        bytes.extend_from_slice(&[
            u8::from(self.outbound),
            u8::from(self.block),
            self.protocol,
            self.name.len() as u8,
        ]);
        bytes.extend_from_slice(&self.local.to_le_bytes());
        bytes.extend_from_slice(&self.remote.to_le_bytes());
        bytes.extend_from_slice(self.name.as_bytes());
        bytes
    }

    fn read_list(mut bytes: &[u8]) -> Option<Vec<Self>> {
        let mut rules = Vec::new();
        while !bytes.is_empty() {
            if rules.len() == FIREWALL_RULE_LIMIT {
                return None;
            }
            let [outbound @ (0 | 1), block @ (0 | 1), protocol @ (0 | 1 | 6 | 17), len, a, b, c, d, body @ ..] =
                bytes
            else {
                return None;
            };
            let (name, rest) = body.split_at_checked(*len as usize)?;
            if name.is_empty() {
                return None;
            }
            rules.push(Self {
                name: core::str::from_utf8(name).ok()?.into(),
                outbound: *outbound != 0,
                block: *block != 0,
                protocol: *protocol,
                local: u16::from_le_bytes([*a, *b]),
                remote: u16::from_le_bytes([*c, *d]),
            });
            bytes = rest;
        }
        Some(rules)
    }

    fn description(&self) -> String {
        let direction = if self.outbound { "Outbound" } else { "Inbound" };
        let action = if self.block { "Block" } else { "Allow" };
        let protocol = PROTOCOLS
            .iter()
            .find(|(id, _)| *id == self.protocol)
            .unwrap()
            .1;
        let port = |value| {
            if value == 0 {
                "Any".into()
            } else {
                format!("{value}")
            }
        };
        format!(
            "{direction} / {action} / {protocol}  ·  Local {}  ·  Remote {}",
            port(self.local),
            port(self.remote),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Form {
    fields: [TextBox; 3],
    focus: usize,
    outbound: bool,
    block: bool,
    protocol: usize,
}

impl Form {
    fn new() -> Self {
        Self {
            fields: [TextBox::new(0), TextBox::new(1), TextBox::new(2)],
            focus: 0,
            outbound: false,
            block: true,
            protocol: 1,
        }
    }

    fn supports_ports(&self) -> bool {
        matches!(PROTOCOLS[self.protocol].0, 6 | 17)
    }

    fn rule(&self) -> Result<Rule, &'static str> {
        let name = self.fields[0].text.trim();
        if name.is_empty() || name.eq_ignore_ascii_case("all") {
            return Err("Enter a rule name other than “all”.");
        }
        let port = |index: usize| {
            let text = &self.fields[index].text;
            if !self.supports_ports() || text.is_empty() {
                return Ok(0);
            }
            text.parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or("Enter a port from 1 to 65535 or leave it blank.")
        };
        Ok(Rule {
            name: name.into(),
            outbound: self.outbound,
            block: self.block,
            protocol: PROTOCOLS[self.protocol].0,
            local: port(1)?,
            remote: port(2)?,
        })
    }

    fn edit(&mut self, key: u8) {
        let field_count = if self.supports_ports() { 3 } else { 1 };
        match key {
            9 => self.focus = (self.focus + 1) % field_count,
            input::SHIFT_TAB => self.focus = (self.focus + field_count - 1) % field_count,
            8 => {
                self.fields[self.focus].backspace();
            }
            input::LEFT => {
                self.fields[self.focus].move_cursor_left();
            }
            input::RIGHT => {
                self.fields[self.focus].move_cursor_right();
            }
            0x20..=0x7e => {
                let field = &mut self.fields[self.focus];
                if (self.focus == 0 && field.text.len() < FIREWALL_RULE_NAME_LIMIT)
                    || (self.focus != 0 && key.is_ascii_digit() && field.text.len() < 5)
                {
                    field.insert(key as char);
                }
            }
            _ => {}
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Rules {
    rows: Result<Vec<Rule>, u32>,
    form: Option<Form>,
    pending: Option<usize>,
}

impl Rules {
    pub(super) fn read() -> Self {
        let mut rules = Self {
            rows: Ok(Vec::new()),
            form: None,
            pending: None,
        };
        rules.refresh();
        rules
    }

    fn refresh(&mut self) {
        self.rows = services::transfer(FIREWALL_RULES, "list", &[])
            .and_then(|bytes| Rule::read_list(&bytes).ok_or(STATUS_INVALID_PARAMETER));
        self.pending = None;
    }

    fn update(&mut self, operation: &str, rule: Rule, message: &mut String) {
        let result = services::transfer(FIREWALL_RULES, operation, &rule.encode());
        *message = match result {
            Ok(_) if operation == "add" => "Rule added.",
            Ok(_) => "Rule removed.",
            Err(STATUS_ACCESS_DENIED) => "Administrator permission is required to change rules.",
            Err(STATUS_NOT_FOUND) => "That rule is no longer available. The list was refreshed.",
            Err(0xC000_009A) => "The firewall rule limit has been reached.",
            Err(_) => "The firewall rule change could not be saved.",
        }
        .into();
        if result.is_ok() {
            self.form = None;
        }
        self.refresh();
    }

    fn save(&mut self, message: &mut String) {
        if let Some(form) = &self.form {
            match form.rule() {
                Ok(rule) => self.update("add", rule, message),
                Err(error) => *message = error.into(),
            }
        }
    }

    pub(super) fn key(&mut self, key: u8, message: &mut String) -> bool {
        let Some(form) = &mut self.form else {
            return false;
        };
        match key {
            27 => {
                self.form = None;
                message.clear();
            }
            13 | 10 => self.save(message),
            _ => form.edit(key),
        }
        true
    }

    pub(super) fn click(&mut self, page: Rect, x: i32, y: i32, message: &mut String) -> bool {
        if toolbar(page, 0).contains(x, y) {
            message.clear();
            self.refresh();
            return true;
        }
        if toolbar(page, 1).contains(x, y) {
            self.form = if self.form.is_some() || self.rows.is_err() {
                None
            } else {
                Some(Form::new())
            };
            self.pending = None;
            message.clear();
            return true;
        }
        if let Some(form) = &mut self.form {
            for index in 0..3 {
                if (index == 0 || form.supports_ports()) && field(page, index).contains(x, y) {
                    form.focus = index;
                    let text = &mut form.fields[index];
                    text.cursor = text.text.chars().count();
                    return true;
                }
            }
            for index in 0..4 {
                if form_button(page, index).contains(x, y) {
                    match index {
                        0 => form.outbound = !form.outbound,
                        1 => form.block = !form.block,
                        2 => {
                            form.protocol = (form.protocol + 1) % PROTOCOLS.len();
                            if !form.supports_ports() {
                                form.focus = 0;
                            }
                        }
                        _ => self.save(message),
                    }
                    return true;
                }
            }
            return false;
        }
        let Ok(rows) = &self.rows else {
            return false;
        };
        for (index, rule) in rows.iter().enumerate() {
            if row_button(page, index, 0).contains(x, y) {
                self.pending = (self.pending != Some(index)).then_some(index);
                message.clear();
                return true;
            }
            if self.pending == Some(index) && row_button(page, index, 1).contains(x, y) {
                self.update("remove", rule.clone(), message);
                return true;
            }
        }
        false
    }

    pub(super) fn height(&self) -> u32 {
        if self.form.is_some() {
            return 320;
        }
        let count = self.rows.as_ref().map_or(0, Vec::len) as u32;
        (125 + 62 * count).max(320)
    }

    pub(super) fn draw(&self, message: &str, f: &mut Surface, page: Rect, font: &FontLib) {
        let width = page.width.saturating_sub(48);
        label(
            font,
            f,
            "Advanced Firewall Rules",
            Rect::new(page.x + 24, page.y + 20, width, 28),
            BLUE,
            18,
        );
        button(f, toolbar(page, 0), "Refresh", true, font);
        button(
            f,
            toolbar(page, 1),
            if self.form.is_some() {
                "Cancel"
            } else {
                "New rule"
            },
            self.form.is_some() || self.rows.is_ok(),
            font,
        );
        let status = if !message.is_empty() {
            message
        } else {
            match &self.rows {
                Ok(rows) if rows.is_empty() && self.form.is_none() => {
                    "No IPv4 rules are configured."
                }
                Ok(_) => "",
                Err(_) => "The firewall rules could not be loaded.",
            }
        };
        label(
            font,
            f,
            status,
            Rect::new(page.x + 24, page.y + 93, width, 24),
            TEXT,
            12,
        );
        if let Some(form) = &self.form {
            draw_form(form, f, page, font);
        } else if let Ok(rows) = &self.rows {
            let clip = f.drawing_bounds();
            for (index, rule) in rows.iter().enumerate() {
                let y = row_y(page, index);
                let bounds = Rect::new(page.x + 24, y, width, 54);
                if clip.intersection(&bounds).is_none() {
                    continue;
                }
                let confirm = self.pending == Some(index);
                f.fill_rect(bounds.x, bounds.y, bounds.width, bounds.height, 0xfff2f5f9);
                let text_width = width.saturating_sub(170);
                label(
                    font,
                    f,
                    &rule.name,
                    Rect::new(page.x + 33, y + 6, text_width, 20),
                    TEXT,
                    13,
                );
                label(
                    font,
                    f,
                    &rule.description(),
                    Rect::new(page.x + 33, y + 29, text_width, 18),
                    TEXT,
                    12,
                );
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
}

fn draw_form(form: &Form, f: &mut Surface, page: Rect, font: &FontLib) {
    for (index, name) in ["Rule name", "Local port", "Remote port"]
        .into_iter()
        .enumerate()
    {
        let rect = field(page, index);
        let enabled = index == 0 || form.supports_ports();
        let focused = form.focus == index;
        label(
            font,
            f,
            name,
            Rect::new(rect.x, rect.y - 21, rect.width, 18),
            TEXT,
            12,
        );
        f.fill_rect(
            rect.x,
            rect.y,
            rect.width,
            rect.height,
            if focused { BLUE } else { 0xff9daabd },
        );
        f.fill_rect(
            rect.x + 1,
            rect.y + 1,
            rect.width.saturating_sub(2),
            rect.height - 2,
            if enabled { 0xffffffff } else { 0xffedf0f4 },
        );
        let textbox = &form.fields[index];
        let mut value = if enabled {
            textbox.text.clone()
        } else {
            String::new()
        };
        if focused {
            let caret = value
                .char_indices()
                .nth(textbox.cursor)
                .map_or(value.len(), |(offset, _)| offset);
            value.insert(caret, '|');
        } else if index != 0 && value.is_empty() && enabled {
            value = "Any".into();
        }
        label(
            font,
            f,
            &value,
            Rect::new(rect.x + 5, rect.y + 3, rect.width.saturating_sub(10), 20),
            TEXT,
            12,
        );
    }
    for (index, text) in [
        if form.outbound { "Outbound" } else { "Inbound" },
        if form.block { "Block" } else { "Allow" },
        PROTOCOLS[form.protocol].1,
        "Save rule",
    ]
    .into_iter()
    .enumerate()
    {
        button(f, form_button(page, index), text, true, font);
    }
}

fn toolbar(page: Rect, index: usize) -> Rect {
    Rect::new(page.x + 24 + index as i32 * 98, page.y + 57, 88, 27)
}

fn field(page: Rect, index: usize) -> Rect {
    match index {
        0 => Rect::new(
            page.x + 24,
            page.y + 143,
            page.width.saturating_sub(48).min(420),
            26,
        ),
        _ => Rect::new(
            page.x + 24 + (index as i32 - 1) * 122,
            page.y + 251,
            106,
            26,
        ),
    }
}

fn form_button(page: Rect, index: usize) -> Rect {
    if index == 3 {
        return Rect::new(page.x + 24, page.y + 286, 94, 26);
    }
    Rect::new(page.x + 24 + index as i32 * 110, page.y + 184, 100, 26)
}

fn row_y(page: Rect, index: usize) -> i32 {
    page.y + 122 + index as i32 * 62
}

fn row_button(page: Rect, index: usize, button: usize) -> Rect {
    Rect::new(
        page.x + (page.width as i32 - 173).max(24) + button as i32 * 74,
        row_y(page, index) + 13,
        68,
        27,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_records_preserve_names_and_ports_and_reject_partial_rows() {
        let rule = Rule {
            name: "规则".into(),
            outbound: true,
            block: false,
            protocol: 17,
            local: 65535,
            remote: 53,
        };
        let bytes = rule.encode();
        assert_eq!(Rule::read_list(&bytes), Some(alloc::vec![rule]));
        for length in 1..bytes.len() {
            assert!(Rule::read_list(&bytes[..length]).is_none());
        }
    }

    #[test]
    fn form_rejects_zero_port_and_clears_ports_for_other_protocols() {
        let mut form = Form::new();
        form.edit(b'A');
        form.edit(9);
        form.edit(b'0');
        assert!(form.rule().is_err());
        form.edit(8);
        form.edit(b'5');
        assert_eq!(form.rule().unwrap().local, 5);
        form.protocol = 3;
        assert_eq!(form.rule().unwrap().local, 0);
    }
}
