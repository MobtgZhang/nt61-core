use crate::platform::services;
use alloc::{format, string::String, vec::Vec};
use nt61_abi::session_bridge::{
    COMMAND_DISCARD, TELNET_FINISHED, TELNET_INPUT_ACCEPTED, TELNET_INPUT_MAX,
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
enum Escape {
    #[default]
    Text,
    Start,
    Sequence,
    String,
    StringEnd,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Terminal {
    ticket: u64,
    keys: Vec<u8>,
    line: Vec<u8>,
    column: usize,
    escape: Escape,
}

impl Terminal {
    pub(super) fn start(arguments: &str) -> Result<Self, u32> {
        Ok(Self {
            ticket: services::telnet_start(arguments)?,
            keys: Vec::new(),
            line: Vec::new(),
            column: 0,
            escape: Escape::Text,
        })
    }

    pub(super) fn input(&mut self, key: u8) {
        if self.keys.len() < TELNET_INPUT_MAX {
            self.keys.push(key);
        }
    }

    pub(super) fn display(&self) -> String {
        format!(
            "{}|{}",
            String::from_utf8_lossy(&self.line[..self.column]),
            String::from_utf8_lossy(&self.line[self.column..])
        )
    }

    pub(super) fn close(self) {
        let _ = services::transfer(COMMAND_DISCARD, &format!("{}", self.ticket), &[]);
    }

    pub(super) fn poll(&mut self, lines: &mut Vec<String>) -> (bool, bool) {
        match services::telnet_io(self.ticket, &self.keys) {
            Ok((output, flags)) => {
                if flags & TELNET_INPUT_ACCEPTED != 0 {
                    self.keys.clear();
                }
                self.append(&output, lines);
                let done = flags & TELNET_FINISHED != 0;
                if done && !self.line.is_empty() {
                    self.finish_line(lines);
                }
                (done || !output.is_empty(), done)
            }
            Err(status) => {
                let _ = services::transfer(COMMAND_DISCARD, &format!("{}", self.ticket), &[]);
                lines.push(format!("Telnet service failed (0x{status:08X})."));
                (true, true)
            }
        }
    }

    fn finish_line(&mut self, lines: &mut Vec<String>) {
        lines.push(String::from_utf8_lossy(&self.line).trim_end().into());
        self.line.clear();
        self.column = 0;
    }

    fn append(&mut self, output: &[u8], lines: &mut Vec<String>) {
        for &byte in output {
            self.escape = match self.escape {
                Escape::Text => {
                    match byte {
                        27 => {
                            self.escape = Escape::Start;
                            continue;
                        }
                        b'\n' => self.finish_line(lines),
                        b'\r' => self.column = 0,
                        8 => self.column = self.column.saturating_sub(1),
                        b'\t' => {
                            for _ in 0..(8 - self.column % 8) {
                                self.put(b' ', lines);
                            }
                        }
                        32..=126 | 128..=255 => self.put(byte, lines),
                        _ => {}
                    }
                    Escape::Text
                }
                Escape::Start => match byte {
                    b'[' => Escape::Sequence,
                    b']' | b'P' | b'X' | b'^' | b'_' => Escape::String,
                    _ => Escape::Text,
                },
                Escape::Sequence if byte >= 0x40 => Escape::Text,
                Escape::Sequence => Escape::Sequence,
                Escape::String if byte == 27 => Escape::StringEnd,
                Escape::String if byte == 7 => Escape::Text,
                Escape::String => Escape::String,
                Escape::StringEnd if byte == b'\\' => Escape::Text,
                Escape::StringEnd => Escape::String,
            };
        }
    }

    fn put(&mut self, byte: u8, lines: &mut Vec<String>) {
        if self.column == 512 {
            self.finish_line(lines);
        }
        if self.column == self.line.len() {
            self.line.push(byte);
        } else {
            self.line[self.column] = byte;
        }
        self.column += 1;
    }
}

pub(super) fn arguments(line: &str) -> Option<&str> {
    if line.contains(['&', '|', '<', '>']) {
        return None;
    }
    let end = line.find(char::is_whitespace).unwrap_or(line.len());
    let command = line[..end].trim_matches('"');
    (command.eq_ignore_ascii_case("telnet") || command.eq_ignore_ascii_case("telnet.exe"))
        .then(|| line[end..].trim_start())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retains_partial_lines_and_handles_split_escape_sequences() {
        let mut terminal = Terminal {
            ticket: 0,
            keys: Vec::new(),
            line: Vec::new(),
            column: 0,
            escape: Escape::Text,
        };
        let mut lines = Vec::new();
        terminal.append(b"remote: \x1b[3", &mut lines);
        assert_eq!(terminal.display(), "remote: |");
        terminal.append(b"2mwait\rready\r\nlogin: ", &mut lines);
        assert_eq!(lines, ["readye: wait"]);
        assert_eq!(terminal.display(), "login: |");
        terminal.append(b"a\x08b", &mut lines);
        assert_eq!(terminal.display(), "login: b|");
    }

    #[test]
    fn only_starts_telnet_for_direct_invocations() {
        assert_eq!(arguments("TeLnEt.exe test 2323"), Some("test 2323"));
        assert_eq!(arguments("telnet"), Some(""));
        assert_eq!(arguments("echo telnet"), None);
        assert_eq!(arguments("telnet test | more"), None);
    }
}
