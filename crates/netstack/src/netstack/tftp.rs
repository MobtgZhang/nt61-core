//! RFC 1350 client. Each transfer owns a UDP socket and pins the server's
//! transfer identifier after its first valid reply.
use super::{dns, udp};
use alloc::vec::Vec;

pub const MAX_FILE: usize = 8 * 1024 * 1024;
const BLOCK: usize = 512;
const SERVER_PORT: u16 = 69;
const TIMEOUT_MS: u64 = 1_000;
const ATTEMPTS: usize = 5;
const RRQ: u16 = 1;
const WRQ: u16 = 2;
const DATA: u16 = 3;
const ACK: u16 = 4;
const ERROR: u16 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Host,
    Socket,
    Timeout,
    Remote(u16),
    FileName,
    TooLarge,
    InvalidNetascii,
}

pub fn get(host: &str, name: &str, binary: bool) -> Result<Vec<u8>, Error> {
    let request = request(RRQ, name, binary)?;
    let mut transfer = Transfer::open(host)?;
    let mut reply = [0; BLOCK + 5];
    let mut output = Vec::new();
    let mut block = 1u16;
    let mut count = transfer.exchange(&request, DATA, block, &mut reply)?;
    let limit = if binary { MAX_FILE } else { 2 * MAX_FILE };
    loop {
        let data = &reply[4..count];
        if output.len() + data.len() > limit {
            return Err(Error::TooLarge);
        }
        output
            .try_reserve(data.len())
            .map_err(|_| Error::TooLarge)?;
        output.extend_from_slice(data);
        let ack = header(ACK, block);
        if data.len() < BLOCK {
            let result = if binary {
                Ok(output)
            } else {
                decode_netascii(&output)
            };
            if result.is_ok() {
                transfer.finish(&ack, block, &mut reply);
            }
            return result;
        }
        block = block.wrapping_add(1);
        count = transfer.exchange(&ack, DATA, block, &mut reply)?;
    }
}

pub fn put(host: &str, name: &str, binary: bool, data: &[u8]) -> Result<(), Error> {
    let request = request(WRQ, name, binary)?;
    if data.len() > MAX_FILE {
        return Err(Error::TooLarge);
    }
    let converted;
    let mut rest = if binary {
        data
    } else {
        converted = encode_netascii(data)?;
        &converted
    };
    let mut transfer = Transfer::open(host)?;
    let mut reply = [0; BLOCK + 5];
    transfer.exchange(&request, ACK, 0, &mut reply)?;
    let mut block = 1u16;
    let mut packet = [0; BLOCK + 4];
    loop {
        let size = rest.len().min(BLOCK);
        packet[..4].copy_from_slice(&header(DATA, block));
        packet[4..4 + size].copy_from_slice(&rest[..size]);
        transfer.exchange(&packet[..4 + size], ACK, block, &mut reply)?;
        if size < BLOCK {
            return Ok(());
        }
        rest = &rest[size..];
        block = block.wrapping_add(1);
    }
}

fn request(op: u16, name: &str, binary: bool) -> Result<Vec<u8>, Error> {
    let mode: &[u8] = if binary { b"octet\0" } else { b"netascii\0" };
    if name.is_empty() || name.contains('\0') || 3 + name.len() + mode.len() > BLOCK {
        return Err(Error::FileName);
    }
    let mut packet = Vec::with_capacity(3 + name.len() + mode.len());
    packet.extend_from_slice(&op.to_be_bytes());
    packet.extend_from_slice(name.as_bytes());
    packet.push(0);
    packet.extend_from_slice(mode);
    Ok(packet)
}

fn header(op: u16, block: u16) -> [u8; 4] {
    let [hi, lo] = op.to_be_bytes();
    let [block_hi, block_lo] = block.to_be_bytes();
    [hi, lo, block_hi, block_lo]
}

fn now() -> u64 {
    crate::hal::common::pit::get_system_time_ms()
}

struct Transfer {
    socket: usize,
    ip: u32,
    port: Option<u16>,
}

impl Transfer {
    fn open(host: &str) -> Result<Self, Error> {
        let ip = dns::resolve(host).map_err(|_| Error::Host)?;
        // TFTP is a unicast transfer. Never send requests to broadcast or multicast destinations.
        if ip == 0 || ip >= 0xe000_0000 {
            return Err(Error::Host);
        }
        let socket = udp::create_socket(0, 0).ok_or(Error::Socket)?;
        Ok(Self {
            socket,
            ip,
            port: None,
        })
    }

    fn send(&self, packet: &[u8]) {
        // An unresolved next hop may drop the first send while ARP runs.
        // Retry on the same timeout schedule as a lost UDP datagram.
        udp::send(
            self.socket,
            self.ip,
            self.port.unwrap_or(SERVER_PORT),
            packet,
        );
    }

    fn receive(&self, buffer: &mut [u8]) -> Option<(u16, usize, u16, u16)> {
        crate::drivers::net::poll_all();
        let (source, port, len) = udp::receive(self.socket, buffer)?;
        if source != self.ip
            || port == 0
            || self.port.is_some_and(|expected| port != expected)
            || !(4..=BLOCK + 4).contains(&len)
        {
            return None;
        }
        let opcode = u16::from_be_bytes([buffer[0], buffer[1]]);
        let block = u16::from_be_bytes([buffer[2], buffer[3]]);
        Some((port, len, opcode, block))
    }

    fn exchange(
        &mut self,
        outbound: &[u8],
        expected_op: u16,
        expected_block: u16,
        reply: &mut [u8],
    ) -> Result<usize, Error> {
        for _ in 0..ATTEMPTS {
            self.send(outbound);
            let until = now().saturating_add(TIMEOUT_MS);
            while now() < until {
                if let Some((port, len, op, block)) = self.receive(reply) {
                    if op == ERROR && len >= 5 && reply[len - 1] == 0 {
                        return Err(Error::Remote(block));
                    }
                    if op == expected_op && (op != ACK || len == 4) {
                        if block == expected_block {
                            self.port = Some(port);
                            return Ok(len);
                        }
                        if op == DATA
                            && self.port.is_some()
                            && block == expected_block.wrapping_sub(1)
                        {
                            self.send(outbound);
                        }
                    }
                }
                crate::ke::scheduler::yield_();
            }
        }
        Err(Error::Timeout)
    }

    fn finish(&self, ack: &[u8; 4], last: u16, reply: &mut [u8]) {
        self.send(ack);
        let until = now().saturating_add(TIMEOUT_MS + 250);
        while now() < until {
            if let Some((_, len, DATA, block)) = self.receive(reply) {
                if block == last && len < BLOCK + 4 {
                    self.send(ack);
                }
            }
            crate::ke::scheduler::yield_();
        }
    }
}

impl Drop for Transfer {
    fn drop(&mut self) {
        udp::close_socket(self.socket);
    }
}

fn encode_netascii(mut input: &[u8]) -> Result<Vec<u8>, Error> {
    let mut output = Vec::new();
    output
        .try_reserve_exact(2 * input.len())
        .map_err(|_| Error::TooLarge)?;
    while let Some((&byte, rest)) = input.split_first() {
        input = rest;
        match byte {
            b'\r' if rest.starts_with(b"\n") => {
                output.extend_from_slice(b"\r\n");
                input = &rest[1..];
            }
            b'\r' => output.extend_from_slice(b"\r\0"),
            b'\n' => output.extend_from_slice(b"\r\n"),
            _ => output.push(byte),
        }
    }
    Ok(output)
}

fn decode_netascii(mut input: &[u8]) -> Result<Vec<u8>, Error> {
    let mut output = Vec::new();
    output
        .try_reserve_exact(input.len().min(MAX_FILE))
        .map_err(|_| Error::TooLarge)?;
    while let Some((&byte, rest)) = input.split_first() {
        input = rest;
        let bytes = if byte == b'\r' {
            let Some((&next, rest)) = rest.split_first() else {
                return Err(Error::InvalidNetascii);
            };
            input = rest;
            match next {
                b'\n' => b"\r\n".as_slice(),
                0 => b"\r".as_slice(),
                _ => return Err(Error::InvalidNetascii),
            }
        } else {
            core::slice::from_ref(&byte)
        };
        if output.len() + bytes.len() > MAX_FILE {
            return Err(Error::TooLarge);
        }
        output.extend_from_slice(bytes);
    }
    Ok(output)
}
