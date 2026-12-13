use super::{put, status_error, ApiError, DecodeMode, GuestImage, GuestMemory, GuestServices};
use crate::arch::common::btl::pe::threads;
use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};

const FIRST_HANDLE: u64 = 0x4f00_0000;
const HANDLE_LIMIT: u64 = 0x5000_0000;
const MAX_PORTS: usize = 4096;
const MAX_PACKETS: usize = 4096;
pub(in crate::arch::common::btl) const WAIT_TIMEOUT: u32 = 258;
const ERROR_ABANDONED_WAIT_0: u32 = 735;

#[derive(Clone, Copy)]
struct Packet {
    bytes: u32,
    key: u64,
    overlapped: u64,
}

#[derive(Clone, Copy)]
struct FileAssociation {
    file: u64,
    port: u64,
    key: u64,
}

#[derive(Default)]
pub(super) struct State {
    serial: u64,
    ports: BTreeMap<u64, VecDeque<Packet>>,
    files: Vec<FileAssociation>,
}

pub(super) fn is_handle(handle: u64) -> bool {
    (FIRST_HANDLE..HANDLE_LIMIT).contains(&handle)
}

pub(super) fn close(image: &mut GuestImage, handle: u64) -> Result<(), u32> {
    image
        .win32
        .completion_ports
        .ports
        .remove(&handle)
        .ok_or(6u32)?;
    Ok(())
}

impl State {
    fn create_port(&mut self) -> Result<u64, u32> {
        if self.ports.len() == MAX_PORTS || self.serial == HANDLE_LIMIT - FIRST_HANDLE {
            return Err(8);
        }
        let handle = FIRST_HANDLE + self.serial;
        self.serial += 4;
        self.ports.insert(handle, VecDeque::new());
        Ok(handle)
    }

    pub(super) fn close_file(&mut self, handle: u64) {
        if let Some(index) = self
            .files
            .iter()
            .position(|association| association.file == handle)
        {
            self.files.swap_remove(index);
        }
    }

    pub(super) fn reserve_file_packet(
        &mut self,
        file: u64,
        event: u64,
    ) -> Result<Option<(u64, u64)>, u32> {
        if event & 1 != 0 {
            return Ok(None);
        }
        let Some(association) = self
            .files
            .iter()
            .find(|association| association.file == file)
        else {
            return Ok(None);
        };
        let Some(queue) = self.ports.get_mut(&association.port) else {
            return Ok(None);
        };
        reserve_packet(queue)?;
        Ok(Some((association.port, association.key)))
    }

    pub(super) fn complete_file_packet(
        &mut self,
        destination: (u64, u64),
        bytes: u32,
        overlapped: u64,
    ) {
        let (port, key) = destination;
        if let Some(queue) = self.ports.get_mut(&port) {
            queue.push_back(Packet {
                bytes,
                key,
                overlapped,
            });
        }
    }
}

fn reserve_packet(queue: &mut VecDeque<Packet>) -> Result<(), u32> {
    if queue.len() >= MAX_PACKETS {
        return Err(8);
    }
    queue.try_reserve(1).map_err(|_| 8)
}

#[derive(Clone, Copy)]
enum Output {
    Single {
        bytes: u64,
        key: u64,
        overlapped: u64,
    },
    Batch {
        entries: u64,
        capacity: u32,
        removed: u64,
    },
}

impl Output {
    fn validate(self, memory: &mut impl GuestMemory, width: usize) -> Result<(), u32> {
        let valid = match self {
            Self::Single {
                bytes,
                key,
                overlapped,
            } => {
                memory.probe_write(bytes, 4)
                    && memory.probe_write(key, width)
                    && memory.probe_write(overlapped, width)
            }
            Self::Batch {
                entries,
                capacity,
                removed,
            } => {
                let length = (capacity as usize).checked_mul(4 * width).ok_or(87u32)?;
                length != 0 && memory.probe_write(entries, length) && memory.probe_write(removed, 4)
            }
        };
        if valid {
            Ok(())
        } else {
            Err(998)
        }
    }
}

#[derive(Clone, Copy)]
pub struct Request {
    port: u64,
    output: Output,
    width: usize,
}

impl Request {
    pub(in crate::arch::common::btl) fn fail(self, image: &mut GuestImage, error: u32) -> u32 {
        if let Output::Single { overlapped, .. } = self.output {
            if put(&mut image.memory, overlapped, 0, self.width).is_err() {
                return 998;
            }
        }
        error
    }

    /// Poll through the same path for an immediate dequeue and a resumed waiter.
    pub(in crate::arch::common::btl) fn poll(self, image: &mut GuestImage) -> Result<bool, u32> {
        let Some(queue) = image.win32.completion_ports.ports.get_mut(&self.port) else {
            return Err(self.fail(image, ERROR_ABANDONED_WAIT_0));
        };
        let Some(packet) = queue.front() else {
            return Ok(false);
        };
        self.output.validate(&mut image.memory, self.width)?;
        let count = match self.output {
            Output::Single {
                bytes,
                key,
                overlapped,
            } => {
                put(&mut image.memory, bytes, u64::from(packet.bytes), 4)?;
                put(&mut image.memory, key, packet.key, self.width)?;
                put(&mut image.memory, overlapped, packet.overlapped, self.width)?;
                1
            }
            Output::Batch {
                entries,
                capacity,
                removed,
            } => {
                let count = (capacity as usize).min(queue.len());
                let mut records = Vec::new();
                records
                    .try_reserve_exact(count * 4 * self.width)
                    .map_err(|_| 8u32)?;
                for packet in queue.iter().take(count) {
                    for field in [packet.key, packet.overlapped, 0, u64::from(packet.bytes)] {
                        records.extend_from_slice(&field.to_le_bytes()[..self.width]);
                    }
                }
                if !image.memory.write_virt(entries, &records) {
                    return Err(998);
                }
                put(&mut image.memory, removed, count as u64, 4)?;
                count
            }
        };
        queue.drain(..count);
        Ok(true)
    }
}

pub(super) fn invoke(
    image: &mut GuestImage,
    services: &mut dyn GuestServices,
    name: &str,
    a: &[u64],
) -> Result<u64, ApiError> {
    let width = if image.thread.context.mode == DecodeMode::X86 {
        4
    } else {
        8
    };
    let state = &mut image.win32.completion_ports;
    match name {
        "CreateIoCompletionPort" => {
            let invalid_file = if width == 4 {
                u64::from(u32::MAX)
            } else {
                u64::MAX
            };
            if a[0] == invalid_file {
                if a[1] != 0 {
                    return Err(87u32.into());
                }
                return state.create_port().map_err(ApiError::Windows);
            }
            services
                .validate_completion_file(a[0])
                .map_err(status_error)?;
            if state
                .files
                .iter()
                .any(|association| association.file == a[0])
            {
                return Err(87u32.into());
            }
            state.files.try_reserve(1).map_err(|_| 8u32)?;
            let port = if a[1] == 0 {
                state.create_port()?
            } else {
                if !state.ports.contains_key(&a[1]) {
                    return Err(6u32.into());
                }
                a[1]
            };
            state.files.push(FileAssociation {
                file: a[0],
                port,
                key: a[2],
            });
            return Ok(port);
        }
        "PostQueuedCompletionStatus" => {
            let queue = state.ports.get_mut(&a[0]).ok_or(6u32)?;
            reserve_packet(queue)?;
            queue.push_back(Packet {
                bytes: a[1] as u32,
                key: a[2],
                overlapped: a[3],
            });
            return Ok(1);
        }
        _ => (),
    }

    let (output, alertable) = if name == "GetQueuedCompletionStatusEx" {
        let capacity = a[2] as u32;
        if capacity == 0 {
            return Err(87u32.into());
        }
        (
            Output::Batch {
                entries: a[1],
                capacity,
                removed: a[3],
            },
            a[5] as u32 != 0,
        )
    } else {
        (
            Output::Single {
                bytes: a[1],
                key: a[2],
                overlapped: a[3],
            },
            false,
        )
    };
    output.validate(&mut image.memory, width)?;
    let request = Request {
        port: a[0],
        output,
        width,
    };
    if !state.ports.contains_key(&a[0]) {
        return Err(request.fail(image, 6).into());
    }
    let milliseconds = a[4] as u32;
    if alertable && image.has_pending_apc() {
        return Err(ApiError::Pending(threads::completion_wait(
            image,
            request,
            u32::MAX,
            true,
            services,
        )?));
    }
    if request.poll(image)? {
        return Ok(1);
    }
    if milliseconds == 0 {
        return Err(request.fail(image, WAIT_TIMEOUT).into());
    }
    Err(ApiError::Pending(threads::completion_wait(
        image,
        request,
        milliseconds,
        alertable,
        services,
    )?))
}
