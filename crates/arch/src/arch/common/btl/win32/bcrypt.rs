//! Process-owned CNG handles for the default hash providers.

#[path = "../../../../../../crypto/src/crypto/hash.rs"]
mod hash;

use super::{put, read, string, DecodeMode, GuestImage, GuestMemory};
use alloc::vec::Vec;

const INVALID_HANDLE: u32 = 0xc000_0008;
const INVALID_PARAMETER: u32 = 0xc000_000d;
const ACCESS_VIOLATION: u32 = 0xc000_0005;
const NO_MEMORY: u32 = 0xc000_0017;
const NOT_SUPPORTED: u32 = 0xc000_00bb;
const NOT_FOUND: u32 = 0xc000_0225;
const MAX_HANDLES: usize = 256;
const FIRST_HANDLE: u32 = 0x4a00_0000;
const END_HANDLES: u32 = 0x4b00_0000;

#[derive(Clone, Copy)]
enum Algorithm {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Algorithm {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "MD5" => Self::Md5,
            "SHA1" => Self::Sha1,
            "SHA256" => Self::Sha256,
            "SHA384" => Self::Sha384,
            "SHA512" => Self::Sha512,
            _ => return None,
        })
    }
}

enum Digest {
    Md5(hash::Md5),
    Sha1(hash::Sha1),
    Sha256(hash::Sha256),
    Sha384(hash::Sha384),
    Sha512(hash::Sha512),
}

impl Digest {
    fn new(algorithm: Algorithm) -> Self {
        match algorithm {
            Algorithm::Md5 => Self::Md5(hash::Md5::new()),
            Algorithm::Sha1 => Self::Sha1(hash::Sha1::new()),
            Algorithm::Sha256 => Self::Sha256(hash::Sha256::new()),
            Algorithm::Sha384 => Self::Sha384(hash::Sha384::new()),
            Algorithm::Sha512 => Self::Sha512(hash::Sha512::new()),
        }
    }

    fn size(&self) -> usize {
        match self {
            Self::Md5(_) => 16,
            Self::Sha1(_) => 20,
            Self::Sha256(_) => 32,
            Self::Sha384(_) => 48,
            Self::Sha512(_) => 64,
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Md5(digest) => digest.update(data),
            Self::Sha1(digest) => digest.update(data),
            Self::Sha256(digest) => digest.update(data),
            Self::Sha384(digest) => digest.update(data),
            Self::Sha512(digest) => digest.update(data),
        }
    }

    fn finish(&self, output: &mut [u8]) {
        match self {
            Self::Md5(digest) => output.copy_from_slice(&digest.clone().finalize()),
            Self::Sha1(digest) => output.copy_from_slice(&digest.clone().finalize()),
            Self::Sha256(digest) => output.copy_from_slice(&digest.clone().finalize()),
            Self::Sha384(digest) => output.copy_from_slice(&digest.clone().finalize()),
            Self::Sha512(digest) => output.copy_from_slice(&digest.clone().finalize()),
        }
    }
}

enum Handle {
    Provider(Algorithm),
    Hash(Option<Digest>),
}

#[derive(Default)]
pub(super) struct State {
    next: u32,
    handles: Vec<(u64, Handle)>,
}

impl State {
    fn insert(
        &mut self,
        memory: &mut dyn GuestMemory,
        output: u64,
        width: usize,
        value: Handle,
    ) -> Result<(), u32> {
        if self.handles.len() == MAX_HANDLES || self.next >= END_HANDLES {
            return Err(NO_MEMORY);
        }
        self.handles.try_reserve(1).map_err(|_| NO_MEMORY)?;
        let id = self.next.max(FIRST_HANDLE);
        put(memory, output, u64::from(id), width).map_err(|_| ACCESS_VIOLATION)?;
        self.handles.push((u64::from(id), value));
        self.next = id + 1;
        Ok(())
    }

    fn algorithm(&self, id: u64) -> Result<Algorithm, u32> {
        self.handles
            .iter()
            .find_map(|(key, handle)| match handle {
                Handle::Provider(algorithm) if *key == id => Some(*algorithm),
                _ => None,
            })
            .ok_or(INVALID_HANDLE)
    }

    fn hash(&mut self, id: u64) -> Result<&mut Option<Digest>, u32> {
        self.handles
            .iter_mut()
            .find_map(|(key, handle)| match handle {
                Handle::Hash(digest) if *key == id => Some(digest),
                _ => None,
            })
            .ok_or(INVALID_HANDLE)
    }

    fn close(&mut self, id: u64, is_provider: bool) -> Result<(), u32> {
        let index = self
            .handles
            .iter()
            .position(|(key, handle)| {
                *key == id && matches!(handle, Handle::Provider(_)) == is_provider
            })
            .ok_or(INVALID_HANDLE)?;
        self.handles.swap_remove(index);
        Ok(())
    }
}

pub(super) fn invoke(image: &mut GuestImage, name: &str, args: &[u64]) -> u32 {
    let pointer_width = if image.thread.context.mode == DecodeMode::X86 {
        4
    } else {
        8
    };
    let memory = &mut image.memory;
    let state = &mut image.win32.bcrypt;
    let result = (|| {
        match name {
            "BCryptOpenAlgorithmProvider" => {
                if args[3] as u32 != 0 {
                    return Err(NOT_SUPPORTED);
                }
                if args[2] != 0 {
                    let provider = string(memory, args[2], true).map_err(|_| ACCESS_VIOLATION)?;
                    if provider != "Microsoft Primitive Provider" {
                        return Err(NOT_FOUND);
                    }
                }
                if args[0] == 0 || args[1] == 0 {
                    return Err(INVALID_PARAMETER);
                }
                let name = string(memory, args[1], true).map_err(|_| ACCESS_VIOLATION)?;
                let algorithm = Algorithm::parse(&name).ok_or(NOT_FOUND)?;
                state.insert(memory, args[0], pointer_width, Handle::Provider(algorithm))
            }
            "BCryptCloseAlgorithmProvider" => {
                if args[1] as u32 != 0 {
                    return Err(INVALID_PARAMETER);
                }
                state.close(args[0], true)
            }
            "BCryptCreateHash" => {
                let algorithm = state.algorithm(args[0])?;
                // Win7 can allocate the hash object internally when both
                // object arguments are zero. HMAC and caller storage need
                // separate handling and must not quietly select plain hashing.
                if args[2..7].iter().any(|&argument| argument != 0) {
                    return Err(NOT_SUPPORTED);
                }
                if args[1] == 0 {
                    return Err(INVALID_PARAMETER);
                }
                state.insert(
                    memory,
                    args[1],
                    pointer_width,
                    Handle::Hash(Some(Digest::new(algorithm))),
                )
            }
            "BCryptHashData" => {
                if args[3] as u32 != 0 {
                    return Err(INVALID_PARAMETER);
                }
                let digest = state.hash(args[0])?.as_mut().ok_or(INVALID_PARAMETER)?;
                let length = args[2] as u32 as usize;
                if length > super::MAX_BUFFER {
                    return Err(INVALID_PARAMETER);
                }
                if length != 0 {
                    let data = read(memory, args[1], length).map_err(|_| ACCESS_VIOLATION)?;
                    digest.update(&data);
                }
                Ok(())
            }
            "BCryptFinishHash" => {
                if args[3] as u32 != 0 {
                    return Err(INVALID_PARAMETER);
                }
                let hash = state.hash(args[0])?;
                let digest = hash.as_ref().ok_or(INVALID_PARAMETER)?;
                let size = digest.size();
                if args[2] as u32 as usize != size {
                    return Err(INVALID_PARAMETER);
                }
                let mut output = [0; 64];
                digest.finish(&mut output[..size]);
                if !memory.probe_write(args[1], size)
                    || !memory.write_virt(args[1], &output[..size])
                {
                    return Err(ACCESS_VIOLATION);
                }
                *hash = None;
                Ok(())
            }
            "BCryptDestroyHash" => state.close(args[0], false),
            _ => Err(NOT_SUPPORTED),
        }
    })();
    result.err().unwrap_or(0)
}
