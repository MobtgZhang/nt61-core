//! Static HTTP site served by the optional World Wide Web Publishing Service.

use super::services::{BackendStarted, ServiceBackend, ServiceControl};
use crate::ke::sync::{self, DispatcherHeader, Spinlock};
use crate::netstack::socket::{self, SockAddr, SocketError, SocketType};
use alloc::{format, string::String, vec::Vec};

const SITE_ROOT: &str = r"C:\inetpub\wwwroot";
const MAX_HEADERS: usize = 8192;
const MAX_FILE: u64 = 4 * 1024 * 1024;
const TIMEOUT_MS: u64 = 5_000;
const MAX_CLIENTS: usize = 8;
const ERROR_NOT_READY: u32 = 21;

struct Connection {
    socket: u32,
    deadline: u64,
    request: Vec<u8>,
    reply: Option<Reply>,
}

static WORKER_WAIT: DispatcherHeader = DispatcherHeader::new(0);

struct Site {
    listener: Option<u32>,
    worker_started: bool,
}

static SITE: Spinlock<Site> = Spinlock::new(Site {
    listener: None,
    worker_started: false,
});

pub(super) const BACKEND: ServiceBackend = ServiceBackend {
    name: "W3SVC",
    start,
    control,
};

fn start() -> Result<BackendStarted, u32> {
    use crate::fs::system_volume;

    // The optional-service startup in SMSS retries after the ready queue exists.
    if !crate::ke::scheduler::bsp_ready_queue_initialized() {
        return Err(ERROR_NOT_READY);
    }
    if crate::fs::detect_system_partition_type() != crate::fs::FsType::Ntfs {
        return Err(50);
    }
    let mut created = false;
    for directory in [r"C:\inetpub", SITE_ROOT] {
        match system_volume::file_attributes(directory) {
            Ok(attributes) if attributes & 0x410 == 0x10 => {}
            Err(0xc000_0034 | 0xc000_003a) => {
                system_volume::mkdir(directory).map_err(|_| 5u32)?;
                created = true;
            }
            _ => return Err(5),
        }
    }
    if created {
        system_volume::flush().map_err(|_| 29u32)?;
    }

    let listener = socket::socket_auto(SocketType::Stream).ok_or(8u32)?;
    if socket::bind(listener, &SockAddr::new(2, 80, 0)).is_err()
        || socket::listen(listener, MAX_CLIENTS as u32).is_err()
    {
        let _ = socket::close_owned(listener);
        return Err(10048);
    }

    let mut site = SITE.lock();
    if !site.worker_started {
        let thread = crate::ps::thread::ps_create_system_thread(worker as *const () as u64, 0);
        if !thread.success {
            drop(site);
            let _ = socket::close_owned(listener);
            return Err(8);
        }
        site.worker_started = true;
    }
    site.listener = Some(listener);
    Ok(BackendStarted {
        process_id: 0,
        controls_accepted: 5,
    })
}

fn control(control: ServiceControl) -> Result<(), u32> {
    match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let listener = SITE.lock().listener.take();
            if let Some(listener) = listener {
                let _ = socket::close_owned(listener);
            }
            Ok(())
        }
        ServiceControl::Interrogate => Ok(()),
        _ => Err(1052),
    }
}

extern "C" fn worker(_: u64) {
    let mut clients: Vec<Connection> = Vec::with_capacity(MAX_CLIENTS);
    let mut active_listener = None;
    loop {
        let listener = SITE.lock().listener;
        if listener != active_listener {
            for client in clients.drain(..) {
                let _ = socket::close_owned(client.socket);
            }
            active_listener = listener;
        }
        if let Some(listener) = listener {
            let now = crate::hal::common::pit::get_system_time_ms();
            while clients.len() < MAX_CLIENTS {
                let Ok(peer) = socket::accept(listener) else {
                    break;
                };
                clients.push(Connection {
                    socket: peer,
                    deadline: now.saturating_add(TIMEOUT_MS),
                    request: Vec::new(),
                    reply: None,
                });
            }
            clients.retain_mut(|client| {
                if now < client.deadline && client.poll(listener, now) {
                    return true;
                }
                let _ = socket::close_owned(client.socket);
                false
            });
        }
        sync::wait_single(&WORKER_WAIT, if listener.is_some() { 10 } else { 250 });
    }
}

impl Connection {
    fn poll(&mut self, listener: u32, now: u64) -> bool {
        if let Some(reply) = self.reply.as_mut() {
            return SITE.lock().listener == Some(listener) && reply.send(self.socket);
        }
        let mut chunk = [0; 1024];
        let read = match socket::recv(self.socket, &mut chunk) {
            Ok(0) => return false,
            Ok(read) => read,
            Err(SocketError::WouldBlock) => return true,
            Err(_) => return false,
        };
        self.request.extend_from_slice(&chunk[..read]);
        let end = self
            .request
            .windows(4)
            .position(|bytes| bytes == b"\r\n\r\n");
        if end.is_none() && self.request.len() < MAX_HEADERS {
            return true;
        }
        let response = match end {
            Some(end) if end + 4 <= MAX_HEADERS => respond(&self.request[..end]),
            _ => Response::error("431 Request Header Fields Too Large", false),
        };
        self.reply = Some(response.into_reply());
        self.deadline = now.saturating_add(30_000);
        true
    }
}

struct Response {
    status: &'static str,
    content_type: &'static str,
    body: Vec<u8>,
    head: bool,
}

struct Reply {
    headers: String,
    body: Vec<u8>,
    sent: usize,
}

impl Reply {
    fn send(&mut self, peer: u32) -> bool {
        for _ in 0..16 {
            let data = if self.sent < self.headers.len() {
                &self.headers.as_bytes()[self.sent..]
            } else {
                &self.body[self.sent - self.headers.len()..]
            };
            if data.is_empty() {
                return matches!(socket::send_pending(peer), Ok(true));
            }
            match socket::send_windowed(peer, data) {
                Ok(0) => return true,
                Ok(count) => self.sent += count,
                Err(_) => return false,
            }
        }
        true
    }
}

impl Response {
    fn error(status: &'static str, head: bool) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8",
            body: status.as_bytes().to_vec(),
            head,
        }
    }

    fn into_reply(self) -> Reply {
        let allow = if self.status == "405 Method Not Allowed" {
            "Allow: GET, HEAD\r\n"
        } else {
            ""
        };
        let headers = format!(
            "HTTP/1.1 {}\r\nConnection: close\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\n{}\r\n",
            self.status, self.content_type, self.body.len(), allow,
        );
        Reply {
            headers,
            body: if self.head { Vec::new() } else { self.body },
            sent: 0,
        }
    }
}

fn respond(headers: &[u8]) -> Response {
    let request_line = headers
        .split(|byte| *byte == b'\r')
        .next()
        .unwrap_or_default();
    let Ok(line) = core::str::from_utf8(request_line) else {
        return Response::error("400 Bad Request", false);
    };
    let mut fields = line.split(' ');
    let method = fields.next().unwrap_or_default();
    let head = method == "HEAD";
    let target = fields.next().unwrap_or_default();
    if !matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1")) || fields.next().is_some() {
        return Response::error("400 Bad Request", head);
    }
    if !matches!(method, "GET" | "HEAD") {
        return Response::error("405 Method Not Allowed", head);
    }
    let Some(relative) = relative_path(target) else {
        return Response::error("400 Bad Request", head);
    };
    let content_type = match relative
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .as_deref()
    {
        Some("htm" | "html") => "text/html; charset=utf-8",
        Some("txt") => "text/plain; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("json") => "application/json",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("ico") => "image/x-icon",
        Some("pdf") => "application/pdf",
        _ => return Response::error("404 Not Found", head),
    };
    let body = match read_static(&format!(r"{SITE_ROOT}\{relative}")) {
        Ok(body) => body,
        Err(0xc000_0034) if target.split('?').next() == Some("/") => {
            b"<!doctype html><meta charset=utf-8><title>Default Web Site</title><h1>Default Web Site</h1>".to_vec()
        }
        Err(0xc000_0904) => return Response::error("413 Content Too Large", head),
        Err(_) => return Response::error("404 Not Found", head),
    };
    Response {
        status: "200 OK",
        content_type,
        body,
        head,
    }
}

fn relative_path(target: &str) -> Option<String> {
    let path = target.split('?').next()?.strip_prefix('/')?;
    if target.contains(['\r', '\n', '\0', '#']) {
        return None;
    }
    if path.is_empty() {
        return Some("index.htm".into());
    }
    if path.len() > 2048 {
        return None;
    }
    let mut result = String::new();
    let mut parts = path.split('/').peekable();
    while let Some(part) = parts.next() {
        if part.is_empty() && parts.peek().is_none() {
            result.push_str("index.htm");
            break;
        }
        let mut bytes = part.bytes();
        let mut decoded = Vec::with_capacity(part.len());
        while let Some(byte) = bytes.next() {
            let byte = if byte == b'%' {
                let high = (bytes.next()? as char).to_digit(16)?;
                let low = (bytes.next()? as char).to_digit(16)?;
                (high * 16 + low) as u8
            } else {
                byte
            };
            if byte.is_ascii_control() || b"/\\:<>\"|?*#".contains(&byte) {
                return None;
            }
            decoded.push(byte);
        }
        let component = core::str::from_utf8(&decoded).ok()?;
        if component.is_empty() || component.starts_with('.') || component.ends_with(['.', ' ']) {
            return None;
        }
        result.push_str(component);
        if parts.peek().is_some() {
            result.push('\\');
        }
    }
    Some(result)
}

fn read_static(path: &str) -> Result<Vec<u8>, u32> {
    use crate::arch::common::btl::io::FileLockKey;
    use crate::fs::system_volume;
    use crate::se::{
        sid::{sid, WellKnownSid},
        token::{Token, TokenGroup, SE_GROUP_ENABLED},
    };

    let mut token = Token::new_primary(sid::well_known(WellKnownSid::LocalService));
    for group in [WellKnownSid::World, WellKnownSid::Users] {
        token.add_group(TokenGroup::new(sid::well_known(group), SE_GROUP_ENABLED));
    }
    let opened = system_volume::open_guest_file(path, 1, 0x60, &token, 1, 1)?;
    let result = (|| {
        let size = system_volume::open_file_size(path, opened.identity)?;
        if size > MAX_FILE {
            return Err(0xc000_0904);
        }
        let mut body = Vec::new();
        body.try_reserve_exact(size as usize)
            .map_err(|_| 0xc000_0017u32)?;
        let key = opened
            .identity
            .map(|record| FileLockKey { record, owner: 0 });
        while body.len() < size as usize {
            let count = (size as usize - body.len()).min(64 * 1024);
            let chunk = system_volume::read_open_file(path, key, body.len() as u64, count)?;
            if chunk.is_empty() {
                return Err(0xc000_0001);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    })();
    if let Some(record) = opened.identity {
        system_volume::close_guest_file(record);
    }
    result
}
