//! Command-line Telnet client shared by the machine and desktop consoles.
use crate::ke::sync::{NotificationEvent, wait_single};
use crate::netstack::telnet::{ConnectError, Connection, DEFAULT_PORT};
use alloc::{format, vec::Vec};
use nt61_abi::session_bridge::FEATURE_TELNET_CLIENT;

const PROMPT: &[u8] = b"Microsoft Telnet> ";
const USAGE: &[u8] = b"TELNET [host [port]]\r\n";
const HELP: &[u8] = b"Commands may be abbreviated. Supported commands are:\r\n\
c    - close                   Close the current connection\r\n\
d    - display                 Show operating parameters\r\n\
o    - open host [port]        Connect to a host (default port 23)\r\n\
q    - quit                    Exit Telnet\r\n\
set  - set                     Set options (type 'set ?' for a list)\r\n\
sen  - send                    Send a string or command to the server\r\n\
st   - status                  Print status information\r\n\
u    - unset                   Reset options (type 'unset ?' for a list)\r\n\
?/h  - help                    Print help information\r\n";
const OPTIONS: &[u8] =
    b"crlf       Send CR and LF when Enter is pressed\r\nlocalecho  Echo input locally\r\n";
const SEND_HELP: &[u8] = b"ao   Send Abort Output\r\nayt  Send Are You There\r\nbrk  Send Break\r\nesc  Send the current escape character\r\nip   Send Interrupt Process\r\nAny other string is sent to the server as typed.\r\n";
const ESCAPE_INFO: &[u8] = b"Escape Character is 'CTRL+]'\r\n";
const ESCAPE: u8 = 0x1d;
static POLL_INTERVAL: NotificationEvent = NotificationEvent::new();

struct Settings {
    crlf: bool,
    local_echo: bool,
}

impl Settings {
    fn display(&self, output: &mut Vec<u8>) {
        output.extend_from_slice(ESCAPE_INFO);
        output.extend_from_slice(if self.local_echo {
            b"Local echo on\r\n"
        } else {
            b"Local echo off\r\n"
        });
        output.extend_from_slice(if self.crlf {
            b"New line mode - Causes return key to send CR and LF\r\n"
        } else {
            b"New line mode off\r\n"
        });
        output.extend_from_slice(b"Preferred terminal type is DUMB\r\n");
    }

    fn change(&mut self, option: &str, enabled: bool, output: &mut Vec<u8>) {
        match option.to_ascii_lowercase().as_str() {
            "crlf" => self.crlf = enabled,
            "localecho" => self.local_echo = enabled,
            "" | "?" => output.extend_from_slice(OPTIONS),
            _ => output.extend_from_slice(b"Invalid option. Type 'set ?' for help.\r\n"),
        }
    }

    fn echo(&self, key: u8, output: &mut Vec<u8>) {
        if !self.local_echo {
            return;
        }
        match key {
            b'\r' | b'\n' => output.extend_from_slice(b"\r\n"),
            8 | 127 => output.extend_from_slice(b"\x08 \x08"),
            32..=126 => output.push(key),
            _ => {}
        }
    }
}

pub fn run(arguments: &str, mut exchange: impl FnMut(&[u8]) -> Option<Vec<u8>>) -> u32 {
    let Ok(args) = super::command_tools::arguments(arguments) else {
        exchange(USAGE);
        return 1;
    };
    if args.len() == 1 && matches!(args[0].to_ascii_lowercase().as_str(), "/?" | "-?" | "/h") {
        exchange(USAGE);
        return 0;
    }
    let disabled: &[u8] = match super::guest_program::optional_features() {
        Ok(flags) if flags & FEATURE_TELNET_CLIENT != 0 => b"",
        Ok(_) => b"The Telnet Client is turned off. Open Windows Features to turn it on.\r\n",
        Err(_) => b"Windows could not read the Telnet Client installation state.\r\n",
    };
    if !disabled.is_empty() {
        exchange(disabled);
        return 1;
    }

    let mut connection = None;
    let mut output = Vec::new();
    let mut command = Vec::new();
    let mut settings = Settings {
        crlf: true,
        local_echo: false,
    };
    let mut at_prompt = args.is_empty();
    if at_prompt {
        output.extend_from_slice(b"Welcome to Microsoft Telnet Client\r\n\r\n");
        output.extend_from_slice(ESCAPE_INFO);
        output.extend_from_slice(b"\r\n");
        output.extend_from_slice(PROMPT);
    } else {
        connection = open(&args, &mut output);
        if connection.is_none() {
            exchange(&output);
            return 1;
        }
    }

    let mut after_cr = false;
    loop {
        if let Some(active) = connection.as_mut() {
            let result = active.receive(&mut output);
            if !matches!(result, Ok(true)) {
                connection = None;
                output.extend_from_slice(if result.is_ok() {
                    b"\r\nConnection to host lost.\r\n"
                } else {
                    b"\r\nThe connection was reset.\r\n"
                });
                if !at_prompt {
                    exchange(&output);
                    return u32::from(result.is_err());
                }
                redraw_prompt(&command, &mut output);
            }
        }

        let Some(input) = exchange(&output) else {
            return 1;
        };
        if input.is_empty() && output.is_empty() {
            wait_single(&POLL_INTERVAL.header, 10);
            continue;
        }
        output.clear();
        for key in input {
            let ignore = after_cr && key == b'\n';
            after_cr = key == b'\r';
            if ignore {
                continue;
            }
            let key = if key == 0x8e { 8 } else { key };
            if at_prompt {
                match key {
                    b'\r' | b'\n' => {
                        output.extend_from_slice(b"\r\n");
                        let line = core::str::from_utf8(&command).unwrap_or("");
                        if line.trim().is_empty() && connection.is_some() {
                            at_prompt = false;
                        } else if !line.trim().is_empty() {
                            let (verb, args) = line
                                .trim()
                                .split_once(char::is_whitespace)
                                .unwrap_or((line.trim(), ""));
                            let args = args.trim();
                            let verb = verb.to_ascii_lowercase();
                            match verb.as_str() {
                                "q" | "quit" if args.trim().is_empty() => {
                                    exchange(&output);
                                    return 0;
                                }
                                "o" | "open" if connection.is_none() => {
                                    connection = super::command_tools::arguments(args)
                                        .ok()
                                        .and_then(|args| open(&args, &mut output));
                                    at_prompt = connection.is_none();
                                }
                                "open" | "o" => {
                                    output.extend_from_slice(b"A connection is already open.\r\n")
                                }
                                "c" | "close" if args.trim().is_empty() => {
                                    let was_connected = connection.take().is_some();
                                    output.extend_from_slice(if was_connected {
                                        b"Connection closed.\r\n"
                                    } else {
                                        b"No connection.\r\n"
                                    });
                                }
                                "st" | "status" if args.is_empty() => {
                                    output.extend_from_slice(if connection.is_some() {
                                        b"Connected.\r\n"
                                    } else {
                                        b"No connection.\r\n"
                                    });
                                }
                                "d" | "display" if args.is_empty() => settings.display(&mut output),
                                "set" | "u" | "unset" => {
                                    settings.change(args, verb == "set", &mut output)
                                }
                                "sen" | "send" if args.is_empty() || args == "?" => {
                                    output.extend_from_slice(SEND_HELP);
                                }
                                "sen" | "send" => {
                                    if let Some(active) = connection.as_ref() {
                                        if active.send_prompt_command(args, ESCAPE).is_err() {
                                            connection = None;
                                            output.extend_from_slice(
                                                b"The connection was reset.\r\n",
                                            );
                                        }
                                    } else {
                                        output.extend_from_slice(b"No connection.\r\n");
                                    }
                                }
                                "?" | "h" | "help" if args.is_empty() => {
                                    output.extend_from_slice(HELP)
                                }
                                _ => output
                                    .extend_from_slice(b"Invalid command. Type ? for help.\r\n"),
                            }
                        }
                        command.clear();
                        if at_prompt {
                            output.extend_from_slice(PROMPT);
                        }
                    }
                    3 => {
                        command.clear();
                        output.extend_from_slice(b"^C\r\n");
                        output.extend_from_slice(PROMPT);
                    }
                    8 | 127 if command.pop().is_some() => output.extend_from_slice(b"\x08 \x08"),
                    32..=126 if command.len() < 512 => {
                        command.push(key);
                        output.push(key);
                    }
                    _ => {}
                }
            } else if key == ESCAPE {
                at_prompt = true;
                output.extend_from_slice(b"\r\n");
                output.extend_from_slice(PROMPT);
            } else if let Some(active) = connection.as_ref() {
                if active.input(key, settings.crlf).is_err() {
                    output.extend_from_slice(b"\r\nThe connection was reset.\r\n");
                    exchange(&output);
                    return 1;
                }
                settings.echo(key, &mut output);
            }
        }
        crate::ke::scheduler::yield_();
    }
}

fn redraw_prompt(command: &[u8], output: &mut Vec<u8>) {
    output.extend_from_slice(PROMPT);
    output.extend_from_slice(command);
}

fn open(args: &[alloc::string::String], output: &mut Vec<u8>) -> Option<Connection> {
    let [host, rest @ ..] = args else {
        output.extend_from_slice(USAGE);
        return None;
    };
    let port = match rest {
        [] => Some(DEFAULT_PORT),
        [port] => port.parse::<u16>().ok().filter(|port| *port != 0),
        _ => None,
    };
    let Some(port) = port.filter(|_| !host.is_empty()) else {
        output.extend_from_slice(USAGE);
        return None;
    };
    match Connection::open(host, port) {
        Ok(connection) => Some(connection),
        Err(ConnectError::Host) => {
            output.extend_from_slice(format!("Could not resolve {host}.\r\n").as_bytes());
            None
        }
        Err(ConnectError::Socket | ConnectError::Connection) => {
            output.extend_from_slice(
                format!(
                    "Could not open connection to the host, on port {port}: Connect failed\r\n"
                )
                .as_bytes(),
            );
            None
        }
    }
}
