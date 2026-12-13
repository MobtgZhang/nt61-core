//! Telnet Network Virtual Terminal over a single owned TCP connection.
use super::{dns, socket};
use alloc::vec::Vec;

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;
const ECHO: u8 = 1;
const SUPPRESS_GO_AHEAD: u8 = 3;
const TERMINAL_TYPE: u8 = 24;
pub const DEFAULT_PORT: u16 = 23;

#[derive(Default)]
enum State {
    #[default]
    Data,
    Command,
    Option(u8),
    SubOption,
    SubData,
    SubCommand,
}

#[derive(Default)]
struct Nvt {
    state: State,
    after_cr: bool,
    remote_echo: bool,
    remote_sga: bool,
    local_sga: bool,
    terminal_type: bool,
    sub_option: u8,
    sub_send: Option<bool>,
}

impl Nvt {
    fn receive(&mut self, bytes: &[u8], display: &mut Vec<u8>, replies: &mut Vec<u8>) {
        for &byte in bytes {
            self.state = match self.state {
                State::Data if byte == IAC => State::Command,
                State::Data => {
                    self.data(byte, display);
                    State::Data
                }
                State::Command => match byte {
                    IAC => {
                        self.data(IAC, display);
                        State::Data
                    }
                    WILL | WONT | DO | DONT => State::Option(byte),
                    SB => State::SubOption,
                    _ => State::Data,
                },
                State::Option(command) => {
                    self.negotiate(command, byte, replies);
                    State::Data
                }
                State::SubOption => {
                    self.sub_option = byte;
                    self.sub_send = None;
                    State::SubData
                }
                State::SubData if byte == IAC => State::SubCommand,
                State::SubData => {
                    self.sub_send = Some(self.sub_send.is_none() && byte == 1);
                    State::SubData
                }
                State::SubCommand if byte == SE => {
                    if self.sub_option == TERMINAL_TYPE
                        && self.terminal_type
                        && self.sub_send == Some(true)
                    {
                        replies.extend_from_slice(&[
                            IAC,
                            SB,
                            TERMINAL_TYPE,
                            0,
                            b'D',
                            b'U',
                            b'M',
                            b'B',
                            IAC,
                            SE,
                        ]);
                    }
                    State::Data
                }
                State::SubCommand => {
                    self.sub_send = Some(false);
                    State::SubData
                }
            };
        }
    }

    fn data(&mut self, byte: u8, display: &mut Vec<u8>) {
        if !(self.after_cr && byte == 0) {
            display.push(byte);
        }
        self.after_cr = byte == b'\r';
    }

    fn negotiate(&mut self, command: u8, option: u8, replies: &mut Vec<u8>) {
        let (flag, yes, no) = match command {
            WILL | WONT => {
                let flag = match option {
                    ECHO => Some(&mut self.remote_echo),
                    SUPPRESS_GO_AHEAD => Some(&mut self.remote_sga),
                    _ => None,
                };
                (flag, DO, DONT)
            }
            _ => {
                let flag = match option {
                    SUPPRESS_GO_AHEAD => Some(&mut self.local_sga),
                    TERMINAL_TYPE => Some(&mut self.terminal_type),
                    _ => None,
                };
                (flag, WILL, WONT)
            }
        };
        let enable = matches!(command, WILL | DO);
        if let Some(flag) = flag {
            if *flag != enable {
                *flag = enable;
                replies.extend_from_slice(&[IAC, if enable { yes } else { no }, option]);
            }
        } else if enable {
            replies.extend_from_slice(&[IAC, no, option]);
        }
    }
}

pub enum ConnectError {
    Host,
    Socket,
    Connection,
}

pub struct Connection {
    socket: u32,
    protocol: Nvt,
}

impl Connection {
    pub fn open(host: &str, port: u16) -> Result<Self, ConnectError> {
        let ip = dns::resolve(host).map_err(|_| ConnectError::Host)?;
        if ip == 0 || ip >= 0xe000_0000 {
            return Err(ConnectError::Host);
        }
        let connection = Self {
            socket: socket::socket_auto(socket::SocketType::Stream).ok_or(ConnectError::Socket)?,
            protocol: Nvt::default(),
        };
        socket::connect(connection.socket, &socket::SockAddr::new(2, port, ip))
            .map_err(|_| ConnectError::Connection)?;
        Ok(connection)
    }

    /// A successful zero-length receive means the peer closed its send side.
    pub fn receive(&mut self, output: &mut Vec<u8>) -> Result<bool, socket::SocketError> {
        let mut bytes = [0; 512];
        crate::drivers::net::poll_all();
        match socket::recv(self.socket, &mut bytes) {
            Ok(0) => Ok(false),
            Ok(n) => {
                let mut reply = Vec::new();
                self.protocol.receive(&bytes[..n], output, &mut reply);
                self.send(&reply)?;
                Ok(true)
            }
            Err(socket::SocketError::WouldBlock) => Ok(true),
            Err(error) => Err(error),
        }
    }

    pub fn input(&self, key: u8, crlf: bool) -> Result<(), socket::SocketError> {
        match key {
            b'\r' | b'\n' if crlf => self.send(b"\r\n"),
            b'\r' | b'\n' => self.send(b"\r\0"),
            IAC => self.send(&[IAC, IAC]),
            _ => self.send(&[key]),
        }
    }

    pub fn send_prompt_command(
        &self,
        command: &str,
        escape: u8,
    ) -> Result<(), socket::SocketError> {
        let code = match command.to_ascii_lowercase().as_str() {
            "ao" => 245,
            "ayt" => 246,
            "brk" => 243,
            "ip" => 244,
            "esc" => return self.input(escape, false),
            _ => return self.send(command.as_bytes()),
        };
        self.send(&[IAC, code])
    }

    fn send(&self, bytes: &[u8]) -> Result<(), socket::SocketError> {
        for chunk in bytes.chunks(1024) {
            let mut remaining = chunk;
            while !remaining.is_empty() {
                let written = socket::send(self.socket, remaining)?;
                if written == 0 {
                    return Err(socket::SocketError::ConnectionReset);
                }
                remaining = &remaining[written..];
            }
        }
        Ok(())
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        let _ = socket::close_owned(self.socket);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_negotiation_and_nvt_data() {
        let mut nvt = Nvt::default();
        let mut output = Vec::new();
        let mut replies = Vec::new();
        for byte in [
            IAC,
            WILL,
            ECHO,
            IAC,
            WILL,
            ECHO,
            IAC,
            DO,
            37,
            IAC,
            DO,
            TERMINAL_TYPE,
            IAC,
            SB,
            TERMINAL_TYPE,
            1,
            IAC,
            SE,
            b'a',
            b'\r',
            IAC,
            241,
            0,
            IAC,
            IAC,
            b'\r',
            b'\n',
            IAC,
            WONT,
            ECHO,
        ] {
            nvt.receive(&[byte], &mut output, &mut replies);
        }
        assert_eq!(output, b"a\r\xff\r\n");
        assert_eq!(
            replies,
            [
                IAC,
                DO,
                ECHO,
                IAC,
                WONT,
                37,
                IAC,
                WILL,
                TERMINAL_TYPE,
                IAC,
                SB,
                TERMINAL_TYPE,
                0,
                b'D',
                b'U',
                b'M',
                b'B',
                IAC,
                SE,
                IAC,
                DONT,
                ECHO,
            ]
        );
        assert!(!nvt.remote_echo);
    }

    #[test]
    fn ignores_foreign_or_malformed_subnegotiation() {
        let mut nvt = Nvt::default();
        let mut output = Vec::new();
        let mut replies = Vec::new();
        nvt.receive(
            &[
                IAC,
                SB,
                TERMINAL_TYPE,
                1,
                IAC,
                SE,
                IAC,
                DO,
                TERMINAL_TYPE,
                IAC,
                SB,
                TERMINAL_TYPE,
                1,
                IAC,
                IAC,
                IAC,
                SE,
                IAC,
                SB,
                42,
                1,
                IAC,
                SE,
                b'!',
            ],
            &mut output,
            &mut replies,
        );
        assert_eq!(output, b"!");
        assert_eq!(replies, [IAC, WILL, TERMINAL_TYPE]);
    }
}
