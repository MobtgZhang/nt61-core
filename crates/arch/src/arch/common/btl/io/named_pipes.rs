//! Local BTL named-pipe instances. The guest handle belongs to its IoServices
//! context, while the instance is shared by the server and client contexts.

use super::{ACCESS_DENIED, FILE_READ_DATA, FILE_WRITE_DATA, INVALID_HANDLE};
use alloc::{collections::VecDeque, string::String, vec::Vec};

#[cfg(not(test))]
static PIPES: crate::ke::sync::Spinlock<Vec<Instance>> = crate::ke::sync::Spinlock::new(Vec::new());
#[cfg(test)]
static PIPES: std::sync::Mutex<Vec<Instance>> = std::sync::Mutex::new(Vec::new());

const NOT_FOUND: u32 = 0xc000_0034;
pub(super) const NO_MEMORY: u32 = 0xc000_0017;
const PIPE_BUSY: u32 = 0xc000_00ae;
const PIPE_DISCONNECTED: u32 = 0xc000_00b0;
const PIPE_CLOSING: u32 = 0xc000_00b1;
const PIPE_CONNECTED: u32 = 0xc000_00b2;
const PIPE_LISTENING: u32 = 0xc000_00b3;
const PIPE_EMPTY: u32 = 0xc000_00d9;
const PIPE_BROKEN: u32 = 0xc000_014b;
const MAX_INSTANCES: usize = 256;
const MAX_BUFFER: usize = 64 * 1024;

fn instances() -> impl core::ops::DerefMut<Target = Vec<Instance>> {
    #[cfg(not(test))]
    let guard = PIPES.lock();
    #[cfg(test)]
    let guard = PIPES.lock().unwrap();
    guard
}

#[derive(Clone, Copy)]
pub struct PipeOptions {
    pub access: u32,
    pub max_instances: u8,
    pub nonblocking: bool,
    pub overlapped: bool,
    pub first_instance: bool,
    pub inheritable: bool,
    pub capacity: [usize; 2],
}

#[derive(PartialEq, Eq)]
enum Client {
    Available,
    Open,
    Closed,
}

struct Instance {
    id: u64,
    owner_sid: Vec<u8>,
    name: String,
    max_instances: u8,
    access: u32,
    server_open: bool,
    client: Client,
    generation: u64,
    capacity: [usize; 2],
    queues: [VecDeque<u8>; 2],
}

pub(super) struct Endpoint {
    id: u64,
    generation: Option<u64>, // None belongs to the server and survives disconnects
    pub(super) access: u32,
    pub(super) nonblocking: bool,
    pub(super) overlapped: bool,
    pub(super) inheritable: bool,
}

pub fn name(path: &str) -> Option<&str> {
    [r"\\.\pipe\", r"\??\pipe\", r"\Device\NamedPipe\"]
        .into_iter()
        .find_map(|prefix| {
            path.get(..prefix.len())
                .filter(|head| head.eq_ignore_ascii_case(prefix))?;
            path.get(prefix.len()..)
        })
}

fn normalized(name: &str) -> Result<String, u32> {
    if name.is_empty() || name.encode_utf16().count() > 256 || name.contains(['\\', '/', '\0']) {
        return Err(0xc000_0033);
    }
    Ok(name.to_uppercase())
}

impl Endpoint {
    pub(super) fn create(
        id: u64,
        sid: Vec<u8>,
        name: &str,
        options: PipeOptions,
    ) -> Result<Self, u32> {
        let name = normalized(name)?;
        let mut table = instances();
        let mut matches = table
            .iter()
            .filter(|instance| instance.server_open && instance.name == name);
        if let Some(existing) = matches.next() {
            if existing.owner_sid != sid || options.first_instance {
                return Err(ACCESS_DENIED);
            }
            if existing.max_instances != options.max_instances || existing.access != options.access
            {
                return Err(ACCESS_DENIED);
            }
            if options.max_instances < 255
                && matches.count() + 1 >= usize::from(options.max_instances)
            {
                return Err(PIPE_BUSY);
            }
        }
        if table.len() >= MAX_INSTANCES {
            return Err(NO_MEMORY);
        }
        table.try_reserve(1).map_err(|_| NO_MEMORY)?;
        table.push(Instance {
            id,
            owner_sid: sid,
            name,
            max_instances: options.max_instances,
            access: options.access,
            server_open: true,
            client: Client::Available,
            generation: 0,
            capacity: options.capacity.map(|size| {
                if size == 0 {
                    4096
                } else {
                    size.min(MAX_BUFFER)
                }
            }),
            queues: [VecDeque::new(), VecDeque::new()],
        });
        Ok(Self {
            id,
            generation: None,
            access: options.access,
            nonblocking: options.nonblocking,
            overlapped: options.overlapped,
            inheritable: options.inheritable,
        })
    }

    pub(super) fn open(
        sid: &[u8],
        name: &str,
        access: u32,
        overlapped: bool,
        inheritable: bool,
    ) -> Result<Self, u32> {
        let name = normalized(name)?;
        let access = (access & 3)
            | if access & 0x9000_0000 != 0 {
                FILE_READ_DATA
            } else {
                0
            }
            | if access & 0x5000_0000 != 0 {
                FILE_WRITE_DATA
            } else {
                0
            };
        let mut table = instances();
        let mut matches = table
            .iter_mut()
            .filter(|instance| instance.server_open && instance.name == name)
            .peekable();
        let first = matches.peek().ok_or(NOT_FOUND)?;
        let allowed =
            ((first.access & FILE_READ_DATA) << 1) | ((first.access & FILE_WRITE_DATA) >> 1);
        if first.owner_sid != sid || access & !allowed != 0 {
            return Err(ACCESS_DENIED);
        }
        let instance = matches
            .find(|instance| instance.client == Client::Available)
            .ok_or(PIPE_BUSY)?;
        instance.client = Client::Open;
        Ok(Self {
            id: instance.id,
            generation: Some(instance.generation),
            access,
            nonblocking: false,
            overlapped,
            inheritable,
        })
    }

    fn with_instance<T>(
        &self,
        operation: impl FnOnce(&mut Instance) -> Result<T, u32>,
    ) -> Result<T, u32> {
        let mut table = instances();
        let instance = table
            .iter_mut()
            .find(|instance| instance.id == self.id)
            .ok_or(PIPE_DISCONNECTED)?;
        if self
            .generation
            .is_some_and(|generation| generation != instance.generation)
        {
            return Err(PIPE_DISCONNECTED);
        }
        operation(instance)
    }

    pub(super) fn connect(&self, polling: bool) -> Result<(), u32> {
        if self.generation.is_some() {
            return Err(INVALID_HANDLE);
        }
        self.with_instance(|instance| match instance.client {
            Client::Open if polling => Ok(()),
            Client::Open => Err(PIPE_CONNECTED),
            Client::Closed => Err(PIPE_CLOSING),
            Client::Available if self.nonblocking => Err(PIPE_LISTENING),
            Client::Available => Err(0x103),
        })
    }

    pub(super) fn disconnect(&self) -> Result<(), u32> {
        if self.generation.is_some() {
            return Err(INVALID_HANDLE);
        }
        self.with_instance(|instance| {
            if instance.client == Client::Available {
                return Err(PIPE_DISCONNECTED);
            }
            instance.generation = instance.generation.checked_add(1).ok_or(NO_MEMORY)?;
            instance.client = Client::Available;
            instance.queues.iter_mut().for_each(VecDeque::clear);
            Ok(())
        })
    }

    pub(super) fn read(
        &self,
        max: usize,
        copy: impl FnOnce(&[u8]) -> Result<(), u32>,
    ) -> Result<usize, u32> {
        if self.access & FILE_READ_DATA == 0 {
            return Err(ACCESS_DENIED);
        }
        self.with_instance(|instance| {
            let server = self.generation.is_none();
            if server && instance.client == Client::Available {
                return Err(PIPE_LISTENING);
            }
            let peer_closed = if server {
                instance.client == Client::Closed
            } else {
                !instance.server_open
            };
            let queue = &mut instance.queues[usize::from(server)];
            if max == 0 {
                return Ok(0);
            }
            if queue.is_empty() {
                return Err(if peer_closed {
                    PIPE_BROKEN
                } else if self.nonblocking {
                    PIPE_EMPTY
                } else {
                    0x103
                });
            }
            let take = max.min(queue.len());
            copy(&queue.make_contiguous()[..take])?;
            queue.drain(..take);
            Ok(take)
        })
    }

    pub(super) fn write(&self, bytes: &[u8]) -> Result<usize, u32> {
        if self.access & FILE_WRITE_DATA == 0 {
            return Err(ACCESS_DENIED);
        }
        self.with_instance(|instance| {
            let server = self.generation.is_none();
            if server && instance.client == Client::Available {
                return Err(PIPE_LISTENING);
            }
            if (server && instance.client == Client::Closed) || !instance.server_open {
                return Err(PIPE_BROKEN);
            }
            let index = usize::from(!server);
            let queue = &mut instance.queues[index];
            let space = instance.capacity[index] - queue.len();
            let count = bytes.len().min(space);
            if count == 0 && !bytes.is_empty() && !self.nonblocking {
                return Err(0x103);
            }
            queue.try_reserve(count).map_err(|_| NO_MEMORY)?;
            queue.extend(&bytes[..count]);
            Ok(count)
        })
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        let mut table = instances();
        let Some(index) = table.iter().position(|instance| instance.id == self.id) else {
            return;
        };
        let instance = &mut table[index];
        if let Some(generation) = self.generation {
            if generation != instance.generation {
                return;
            }
            instance.client = Client::Closed;
        } else {
            instance.server_open = false;
        }
        if !instance.server_open && instance.client != Client::Open {
            table.swap_remove(index);
        }
    }
}
