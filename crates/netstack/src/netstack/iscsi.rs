//! RFC 7143 target discovery over the kernel TCP stack.

use super::{
    dns, ethif,
    socket::{self, SockAddr, SocketError, SocketType},
};
use alloc::{collections::BTreeMap, format, string::String, vec::Vec};
use core::fmt::Write;

const HEADER: usize = 48;
const MAX_SEGMENT: usize = 8192;
const MAX_REPLY: usize = 32 * 1024;
const BAD_REPLY: u32 = 0xc000_00c3; // STATUS_INVALID_NETWORK_RESPONSE
const TIMEOUT: u32 = 0xc000_00b5; // STATUS_IO_TIMEOUT
const REFUSED: u32 = 0xc000_0236; // STATUS_CONNECTION_REFUSED
const UNREACHABLE: u32 = 0xc000_023d; // STATUS_HOST_UNREACHABLE
const DISCONNECTED: u32 = 0xc000_020c; // STATUS_CONNECTION_DISCONNECTED
const INVALID: u32 = 0xc000_000d;
const ACCESS_DENIED: u32 = 0xc000_0022;
const TASK_TAG: u32 = 1;
const RESERVED_TAG: u32 = u32::MAX;

fn clock() -> u64 {
    crate::hal::common::pit::get_system_time_ms()
}

fn number(header: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(header[offset..offset + 4].try_into().unwrap())
}

fn put(header: &mut [u8], offset: usize, value: u32) {
    header[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

struct Connection {
    socket: u32,
    deadline: u64,
    cmd_sn: u32,
    exp_stat_sn: u32,
}

impl Drop for Connection {
    fn drop(&mut self) {
        let _ = socket::close_owned(self.socket);
    }
}

impl Connection {
    fn read(&self, mut bytes: &mut [u8]) -> Result<(), u32> {
        while !bytes.is_empty() {
            if clock() >= self.deadline {
                return Err(TIMEOUT);
            }
            crate::drivers::net::poll_all();
            match socket::recv(self.socket, bytes) {
                Ok(0) => return Err(DISCONNECTED),
                Ok(count) => bytes = &mut bytes[count..],
                Err(SocketError::WouldBlock) => crate::ke::scheduler::yield_(),
                Err(_) => return Err(DISCONNECTED),
            }
        }
        Ok(())
    }

    fn send(&self, mut header: [u8; HEADER], text: &[u8]) -> Result<(), u32> {
        put(&mut header, 4, text.len() as u32);
        let mut frame = Vec::from(header);
        frame.extend_from_slice(text);
        frame.resize(HEADER + text.len().next_multiple_of(4), 0);
        if !matches!(socket::send(self.socket, &frame), Ok(count) if count == frame.len()) {
            return Err(DISCONNECTED);
        }
        Ok(())
    }

    fn receive(&mut self, opcode: u8) -> Result<([u8; HEADER], Vec<u8>), u32> {
        let mut header = [0; HEADER];
        self.read(&mut header)?;
        let length = number(&header, 4) as usize;
        if header[0] != opcode || number(&header, 16) != TASK_TAG || length > MAX_SEGMENT {
            return Err(BAD_REPLY);
        }
        let mut text = alloc::vec![0; length.next_multiple_of(4)];
        self.read(&mut text)?;
        text.truncate(length);
        self.exp_stat_sn = number(&header, 24).wrapping_add(1);
        self.cmd_sn = number(&header, 28);
        Ok((header, text))
    }

    fn login(&mut self, flags: u8, isid: &[u8; 6], text: &[u8]) -> Result<(), u32> {
        let mut header = [0; HEADER];
        header[0] = 0x43; // Immediate Login Request
        header[1] = flags;
        header[8..14].copy_from_slice(isid);
        put(&mut header, 16, TASK_TAG);
        put(&mut header, 24, self.cmd_sn);
        put(&mut header, 28, self.exp_stat_sn);
        self.send(header, text)?;

        let (reply, text) = self.receive(0x23)?;
        if reply[36] == 2 && matches!(reply[37], 1 | 2) {
            return Err(ACCESS_DENIED);
        }
        if reply[36] != 0 || reply[37] != 0 {
            return Err(REFUSED);
        }
        if reply[1] != flags || reply[3] != 0 || &reply[8..14] != isid {
            return Err(BAD_REPLY);
        }
        for key in text.split(|&byte| byte == 0) {
            if [b"AuthMethod=".as_slice(), b"HeaderDigest=", b"DataDigest="]
                .iter()
                .any(|prefix| key.starts_with(prefix) && &key[prefix.len()..] != b"None")
            {
                return Err(ACCESS_DENIED);
            }
        }
        Ok(())
    }

    fn send_targets(&mut self) -> Result<String, u32> {
        let mut data = Vec::new();
        let mut transfer_tag = RESERVED_TAG;
        let mut request = b"SendTargets=All\0".as_slice();
        for _ in 0..32 {
            let mut header = [0; HEADER];
            header[0] = 0x04; // Text Request
            header[1] = 0x80;
            put(&mut header, 16, TASK_TAG);
            put(&mut header, 20, transfer_tag);
            put(&mut header, 24, self.cmd_sn);
            put(&mut header, 28, self.exp_stat_sn);
            self.send(header, request)?;
            let (reply, text) = self.receive(0x24)?;
            if data.len() + text.len() > MAX_REPLY {
                return Err(BAD_REPLY);
            }
            data.extend_from_slice(&text);
            transfer_tag = number(&reply, 20);
            if reply[1] == 0x80 && transfer_tag == RESERVED_TAG {
                return discovery_rows(&data);
            }
            if reply[1] & !0x40 != 0 || transfer_tag == RESERVED_TAG {
                return Err(BAD_REPLY);
            }
            request = &[];
        }
        Err(BAD_REPLY)
    }

    fn logout(&self) {
        let mut header = [0; HEADER];
        header[0] = 0x46; // Immediate Logout Request
        header[1] = 0x80; // Close the discovery session.
        put(&mut header, 16, TASK_TAG + 1);
        put(&mut header, 24, self.cmd_sn);
        put(&mut header, 28, self.exp_stat_sn);
        let _ = self.send(header, &[]);
    }
}

fn discovery_rows(data: &[u8]) -> Result<String, u32> {
    if !data.is_empty() && !data.ends_with(&[0]) {
        return Err(BAD_REPLY);
    }
    let text = core::str::from_utf8(data).map_err(|_| BAD_REPLY)?;
    let mut targets = BTreeMap::<&str, Vec<&str>>::new();
    let mut current = None;
    for entry in text.split('\0').filter(|entry| !entry.is_empty()) {
        let (key, value) = entry.split_once('=').ok_or(BAD_REPLY)?;
        if value.is_empty() || value.chars().any(char::is_control) {
            return Err(BAD_REPLY);
        }
        match key {
            "TargetName" if value.len() <= 223 => {
                targets.entry(value).or_default();
                current = Some(value);
            }
            "TargetAddress" if value.is_ascii() => {
                let addresses = targets
                    .get_mut(current.ok_or(BAD_REPLY)?)
                    .ok_or(BAD_REPLY)?;
                if !addresses.contains(&value) {
                    addresses.push(value);
                }
            }
            _ => return Err(BAD_REPLY),
        }
    }
    let mut result = String::new();
    for (name, addresses) in targets {
        if addresses.is_empty() {
            writeln!(result, "{name}\t").unwrap();
        }
        for address in addresses {
            writeln!(result, "{name}\t{address}").unwrap();
            if result.len() > 60 * 1024 {
                return Err(BAD_REPLY);
            }
        }
    }
    Ok(result)
}

/// Run a bounded, unauthenticated discovery session against a single portal.
pub fn discover(portal: &str) -> Result<Vec<u8>, u32> {
    let (host, port) = match portal.split_once(':') {
        Some((host, port)) => (host, port.parse::<u16>().map_err(|_| INVALID)?),
        None => (portal, 3260),
    };
    if port == 0
        || host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(INVALID);
    }
    let ip = dns::resolve(host).map_err(|_| UNREACHABLE)?;
    let mac = ethif::get_primary_mac().ok_or(UNREACHABLE)?;
    // The random-format ISID reserves six bits in its first byte for the
    // format indicator. Use the interface address for the remaining bytes.
    let mut isid = mac;
    isid[0] = (isid[0] & 0x3f) | 0x80;
    let initiator = format!(
        "InitiatorName=iqn.2025-01.local.nt61:{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}\0SessionType=Discovery\0AuthMethod=None\0",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    );
    let mut connection = Connection {
        socket: socket::socket_auto(SocketType::Stream).ok_or(0xc000_009au32)?,
        deadline: 0,
        cmd_sn: 1,
        exp_stat_sn: 0,
    };
    socket::connect(connection.socket, &SockAddr::new(2, port, ip)).map_err(|_| REFUSED)?;
    connection.deadline = clock().saturating_add(5000);
    connection.login(0x81, &isid, initiator.as_bytes())?;
    connection.login(
        0x87,
        &isid,
        b"HeaderDigest=None\0DataDigest=None\0MaxRecvDataSegmentLength=8192\0",
    )?;
    let result = connection.send_targets();
    connection.logout();
    result.map(String::into_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn associates_portals_with_their_targets_and_rejects_incomplete_text() {
        assert_eq!(
            discovery_rows(b"TargetName=iqn.example:a\0TargetAddress=192.0.2.1:3260,1\0TargetName=iqn.example:b\0").unwrap(),
            "iqn.example:a\t192.0.2.1:3260,1\niqn.example:b\t\n"
        );
        assert!(discovery_rows(b"TargetName=iqn.example:a").is_err());
        assert!(discovery_rows(b"TargetAddress=192.0.2.1\0").is_err());
    }
}
