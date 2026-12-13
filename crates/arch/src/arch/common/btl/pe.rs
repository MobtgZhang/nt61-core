//! Checked PE32/PE32+ memory for the portable execution backend.
//!
//! Guest imports are linked only to checked guest DLL mappings, never to host
//! function pointers. Static TLS and process-attach callbacks execute on the
//! initial guest thread in dependency order. Images use their preferred bases.

use super::{
    ir::DecodeMode,
    memory::{AtomicMemoryError, GuestMemory},
    runtime::GuestThread,
};
use alloc::{vec, vec::Vec};

#[path = "pe/link.rs"]
mod link;
pub use link::{ImportResolver, ImportSymbol, LinkError, ResolvedLibrary};
#[path = "pe/reloc.rs"]
mod reloc;
#[path = "pe/source.rs"]
mod source;
pub use source::{read_image_file, ImageReadError};
#[path = "pe/threads.rs"]
pub mod threads;
#[path = "pe/tls.rs"]
mod tls;
#[path = "win32.rs"]
pub mod win32;

const PAGE: usize = 4096;
const GUEST_PROCESS_ID: u64 = 1;
const READ: u8 = 1;
const WRITE: u8 = 2;
const EXECUTE: u8 = 4;
const MAX_IMAGE: usize = 128 * 1024 * 1024;
const MAX_PROCESS_MEMORY: usize = 256 * 1024 * 1024;
const IMAGE_FILE_RELOCS_STRIPPED: u16 = 0x0001;
const IMAGE_FILE_LARGE_ADDRESS_AWARE: u16 = 0x0020;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadError {
    InvalidImage,
    UnsupportedMachine,
    ImportsRequired,
    TlsRequired,
    ImageTooLarge,
    OutOfMemory,
}

fn zeroed(length: usize) -> Result<Vec<u8>, LoadError> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| LoadError::OutOfMemory)?;
    bytes.resize(length, 0);
    Ok(bytes)
}

#[cfg(test)]
#[test]
fn impossible_image_allocation_is_recoverable() {
    assert_eq!(zeroed(usize::MAX), Err(LoadError::OutOfMemory));
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16, LoadError> {
    Ok(u16::from_le_bytes(
        bytes
            .get(offset..offset.checked_add(2).ok_or(LoadError::InvalidImage)?)
            .ok_or(LoadError::InvalidImage)?
            .try_into()
            .map_err(|_| LoadError::InvalidImage)?,
    ))
}
fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, LoadError> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset.checked_add(4).ok_or(LoadError::InvalidImage)?)
            .ok_or(LoadError::InvalidImage)?
            .try_into()
            .map_err(|_| LoadError::InvalidImage)?,
    ))
}
fn u64_at(bytes: &[u8], offset: usize) -> Result<u64, LoadError> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset.checked_add(8).ok_or(LoadError::InvalidImage)?)
            .ok_or(LoadError::InvalidImage)?
            .try_into()
            .map_err(|_| LoadError::InvalidImage)?,
    ))
}

struct Region {
    base: u64,
    bytes: Vec<u8>,
    permissions: Vec<u8>,
    // Mapping metadata belongs to the loader/allocator, never mutable guest
    // PE headers. Keep Windows protections separately from interpreter bits
    // (which also contain the section-occupancy marker).
    protections: Vec<u32>,
    allocation_protection: u32,
    image: bool,
}
impl Region {
    fn new(base: u64, length: usize, permission: u8) -> Result<Self, LoadError> {
        let mut permissions = zeroed(length.div_ceil(PAGE))?;
        permissions.fill(permission);
        let allocation_protection = win32::win_protection(permission);
        let mut protections = Vec::new();
        protections
            .try_reserve_exact(permissions.len())
            .map_err(|_| LoadError::OutOfMemory)?;
        protections.resize(permissions.len(), allocation_protection);
        Ok(Self {
            base,
            bytes: zeroed(length)?,
            permissions,
            protections,
            allocation_protection,
            image: false,
        })
    }
    fn range(&self, va: u64, len: usize, permission: u8) -> Option<core::ops::Range<usize>> {
        let start = usize::try_from(va.checked_sub(self.base)?).ok()?;
        let end = start.checked_add(len)?;
        if end > self.bytes.len() {
            return None;
        }
        if len != 0 {
            let first_page = start / PAGE;
            let last_page = (end - 1) / PAGE;
            if first_page == last_page {
                if self.permissions[first_page] & permission != permission {
                    return None;
                }
            } else if self.permissions[first_page..=last_page]
                .iter()
                .any(|p| p & permission != permission)
            {
                return None;
            }
        }
        Some(start..end)
    }
}

const REGION_HINTS: usize = 64;

/// Owned, disjoint guest mappings. No guest address is a host pointer.
pub struct ImageMemory {
    regions: Vec<Region>,
    region_hints: [usize; REGION_HINTS],
}
impl ImageMemory {
    fn access_range(
        &mut self,
        va: u64,
        len: usize,
        permission: u8,
    ) -> Option<(usize, core::ops::Range<usize>)> {
        // Entries are index hints only. Recheck the current region's bounds
        // and permissions on every access, including after remaps or removal.
        let page = va / PAGE as u64;
        let slot = ((page ^ (page >> 6) ^ (page >> 12)) as usize) & (REGION_HINTS - 1);
        let hint = self.region_hints[slot];
        if let Some(range) = self
            .regions
            .get(hint)
            .and_then(|region| region.range(va, len, permission))
        {
            return Some((hint, range));
        }
        let (index, range) = self
            .regions
            .iter()
            .enumerate()
            .find_map(|(index, region)| {
                region
                    .range(va, len, permission)
                    .map(|range| (index, range))
            })?;
        self.region_hints[slot] = index;
        Some((index, range))
    }

    fn mapped_bytes(&self) -> usize {
        self.regions.iter().map(|region| region.bytes.len()).sum()
    }

    pub(super) fn exchange_u32(
        &mut self,
        va: u64,
        replacement: u32,
    ) -> Result<u64, AtomicMemoryError> {
        self.locked_update(va, 4, |_| u64::from(replacement))
    }

    fn locked_update(
        &mut self,
        va: u64,
        width: u8,
        update: impl FnOnce(u64) -> u64,
    ) -> Result<u64, AtomicMemoryError> {
        use AtomicMemoryError::Fault;
        if !matches!(width, 1 | 2 | 4 | 8) {
            return Err(Fault);
        }
        // These mappings own Vec storage with no shared aliases. The exclusive
        // borrow covers read, arithmetic and write; no guest can interleave or
        // observe a partial update, including unaligned/cross-page operands.
        let mut bytes = [0; 8];
        let len = width as usize;
        if !self.probe_write(va, len) || self.read_virt(va, &mut bytes[..len]) != len {
            return Err(Fault);
        }
        let old = u64::from_le_bytes(bytes);
        let new = update(old);
        if !self.write_virt(va, &new.to_le_bytes()[..len]) {
            return Err(Fault);
        }
        Ok(old)
    }
}
impl GuestMemory for ImageMemory {
    fn locked_compare_exchange(
        &mut self,
        va: u64,
        width: u8,
        expected: u64,
        replacement: u64,
    ) -> Result<u64, AtomicMemoryError> {
        self.locked_update(va, width, |old| {
            let mask = u64::MAX >> ((8 - width) * 8);
            if old == expected & mask {
                replacement
            } else {
                old
            }
        })
    }
    fn locked_fetch_add(
        &mut self,
        va: u64,
        width: u8,
        addend: u64,
    ) -> Result<u64, AtomicMemoryError> {
        self.locked_update(va, width, |old| old.wrapping_add(addend))
    }
    fn locked_logic(
        &mut self,
        va: u64,
        width: u8,
        op: super::ir::AluOp,
        bits: u64,
    ) -> Result<u64, AtomicMemoryError> {
        use super::ir::AluOp;
        match op {
            AluOp::Or => self.locked_update(va, width, |old| old | bits),
            AluOp::And => self.locked_update(va, width, |old| old & bits),
            AluOp::Xor => self.locked_update(va, width, |old| old ^ bits),
            _ => Err(AtomicMemoryError::Unsupported),
        }
    }
    fn locked_inc_dec(
        &mut self,
        va: u64,
        width: u8,
        decrement: bool,
    ) -> Result<u64, AtomicMemoryError> {
        self.locked_fetch_add(va, width, if decrement { u64::MAX } else { 1 })
    }
    fn probe_write(&mut self, va: u64, len: usize) -> bool {
        self.access_range(va, len, WRITE).is_some()
    }
    fn read_virt(&mut self, va: u64, buf: &mut [u8]) -> usize {
        let Some((index, range)) = self.access_range(va, buf.len(), READ) else {
            return 0;
        };
        buf.copy_from_slice(&self.regions[index].bytes[range]);
        buf.len()
    }
    fn write_virt(&mut self, va: u64, data: &[u8]) -> bool {
        let Some((index, range)) = self.access_range(va, data.len(), WRITE) else {
            return false;
        };
        self.regions[index].bytes[range].copy_from_slice(data);
        true
    }
    fn fetch_virt(&mut self, va: u64, buf: &mut [u8]) -> usize {
        let Some((index, range)) = self.access_range(va, buf.len(), EXECUTE) else {
            return 0;
        };
        buf.copy_from_slice(&self.regions[index].bytes[range]);
        buf.len()
    }
}

#[cfg(test)]
mod memory_tests {
    use super::*;

    #[test]
    fn region_hints_recheck_permissions_and_removed_mappings() {
        let base = 0x10000;
        let address = base + PAGE as u64 - 1;
        let mut memory = ImageMemory {
            regions: vec![
                Region::new(base, 2 * PAGE, READ | WRITE | EXECUTE).unwrap(),
                Region::new(base + 2 * PAGE as u64, PAGE, READ | WRITE).unwrap(),
            ],
            region_hints: [usize::MAX; REGION_HINTS],
        };

        assert!(memory.write_virt(address, &[0x90, 0xc3]));
        let mut bytes = [0; 2];
        assert_eq!(memory.fetch_virt(address, &mut bytes), 2);
        assert_eq!(bytes, [0x90, 0xc3]);

        memory.regions[0].permissions[1] = READ;
        assert_eq!(memory.fetch_virt(address, &mut bytes), 0);
        assert!(!memory.write_virt(address, &[0, 0]));
        assert_eq!(memory.read_virt(address, &mut bytes), 2);
        assert_eq!(bytes, [0x90, 0xc3]);

        memory.regions.swap_remove(0);
        assert_eq!(memory.read_virt(address, &mut bytes), 0);
        memory
            .regions
            .push(Region::new(base, 2 * PAGE, READ | WRITE).unwrap());
        assert!(memory.write_virt(address, &[1, 2]));
        assert_eq!(memory.fetch_virt(address, &mut bytes), 0);
        assert_eq!(memory.read_virt(address, &mut bytes), 2);
        assert_eq!(bytes, [1, 2]);
    }
}

fn teb_size(mode: DecodeMode) -> usize {
    if mode == DecodeMode::X86 {
        PAGE
    } else {
        2 * PAGE
    }
}

pub struct GuestImage {
    pub thread: GuestThread,
    pub memory: ImageMemory,
    pub image_base: u64,
    pub peb: u64,
    pub teb: u64,
    startup: Option<tls::Startup>,
    pending_library: Option<win32::library::Pending>,
    initialization: tls::InitialThread,
    threads: threads::State,
    stack_reserve: usize,
    shutdown_code: Option<u32>,
    terminal: Option<ImageRunResult>,
    pub win32: win32::Runtime,
    module_metadata: Vec<ModuleMetadata>,
    process_image_path: alloc::string::String,
    process_id: u32,
    resource_satellites: Vec<(u64, u16, ModuleMetadata)>,
    /// Exclusive application allocation boundary for the SP1 address model.
    /// WOW64 LARGEADDRESSAWARE is an executable property, not a DLL property.
    user_address_end: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageRunResult {
    Yielded,
    Exited(u32),
    Fault(super::runtime::StopReason),
}

impl GuestImage {
    pub fn process_id(&self) -> u32 {
        self.process_id
    }

    pub fn mapped_instruction_location(&self) -> Option<(&str, u64)> {
        let pc = self.thread.context.rip;
        let (module, rva) = self.module_metadata.iter().find_map(|module| {
            let rva = pc.checked_sub(module.base)?;
            (rva < module.size as u64).then_some((module, rva))
        })?;
        let name = if module.base == self.image_base {
            "<main>"
        } else {
            self.win32
                .modules
                .iter()
                .find(|(_, base)| *base == module.base)?
                .0
                .as_str()
        };
        Some((name, rva))
    }

    pub fn instruction_mapping(&self) -> Option<(u64, bool, &[u8])> {
        let pc = self.thread.context.rip;
        let (region, range) = self
            .memory
            .regions
            .iter()
            .find_map(|region| region.range(pc, 1, 0).map(|range| (region, range)))?;
        let count = 8
            .min(PAGE - range.start % PAGE)
            .min(region.bytes.len() - range.start);
        let code = region
            .range(pc, count, EXECUTE)
            .map_or(&[][..], |range| &region.bytes[range]);
        Some((region.base, region.image, code))
    }

    pub fn assign_process_identity(&mut self) -> Result<(), LoadError> {
        use core::sync::atomic::{AtomicU32, Ordering};
        static NEXT_PROCESS_ID: AtomicU32 = AtomicU32::new(2);
        let id = NEXT_PROCESS_ID
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| {
                (id < 0x4000).then_some(id + 1)
            })
            .map_err(|_| LoadError::ImageTooLarge)?;
        let (offset, width) = if self.thread.context.mode == DecodeMode::X86 {
            (0x20, 4)
        } else {
            (0x40, 8)
        };
        if !self
            .memory
            .write_virt(self.teb + offset, &u64::from(id).to_le_bytes()[..width])
        {
            return Err(LoadError::InvalidImage);
        }
        self.assign_thread_identity(id << 12)?;
        self.process_id = id;
        Ok(())
    }
    /// Execute a scheduler quantum, including guest ABI service conversion.
    pub fn run(
        &mut self,
        quantum: u64,
        services: &mut dyn super::nt61::GuestServices,
    ) -> ImageRunResult {
        self.run_inner(quantum, services, None)
    }

    pub fn run_with_jit(
        &mut self,
        quantum: u64,
        services: &mut dyn super::nt61::GuestServices,
        jit: &mut super::runtime::jit::Jit<'_>,
    ) -> ImageRunResult {
        self.run_inner(quantum, services, Some(jit))
    }

    fn run_inner(
        &mut self,
        quantum: u64,
        services: &mut dyn super::nt61::GuestServices,
        mut jit: Option<&mut super::runtime::jit::Jit<'_>>,
    ) -> ImageRunResult {
        use super::{abi::GuestAbi, ir::X86Reg, nt61::ServiceResult, runtime::StopReason};
        if let Some(result) = self.terminal {
            return result;
        }
        let mut remaining = quantum;
        loop {
            if remaining == 0 {
                return ImageRunResult::Yielded;
            }
            if self.shutdown_code.is_none() {
                self.finish_detach(services);
                if let Some(code) = self.all_threads_exited() {
                    return self.complete_exit(code, services);
                }
            }
            win32::poll_registry_notifications(self, services);
            let scheduled = if self.shutdown_code.is_some() {
                self.schedule_shutdown(services)
            } else {
                self.schedule(services)
            };
            match scheduled {
                Ok(true) => {}
                Ok(false) => return ImageRunResult::Yielded,
                Err(reason) => {
                    let result = ImageRunResult::Fault(reason);
                    self.terminal = Some(result);
                    return result;
                }
            }
            if self.pending_library.is_some() {
                match win32::library::start_next(self) {
                    Ok(Some(code)) => {
                        self.exit_thread(code);
                        continue;
                    }
                    Ok(None) => {}
                    Err(reason) => {
                        let result = ImageRunResult::Fault(reason);
                        self.terminal = Some(result);
                        return result;
                    }
                }
            } else if let Some(startup) = &mut self.startup {
                if !startup.active() {
                    if let Err(reason) = startup.begin(&mut self.thread, &mut self.memory) {
                        let result = ImageRunResult::Fault(reason);
                        self.terminal = Some(result);
                        return result;
                    }
                    if !startup.active() {
                        self.startup = None;
                    }
                }
            }
            if let Some(code) = self.shutdown_code {
                if self.startup.is_none() {
                    return self.complete_exit(code, services);
                }
            } else {
                if self.startup.is_none() && self.detaching() {
                    continue;
                }
                if let Err(reason) = self.begin_apc() {
                    let result = ImageRunResult::Fault(reason);
                    self.terminal = Some(result);
                    return result;
                }
            }
            // A bounded interpreter slice provides preemption even when a
            // worker spins without calling an API.
            let slice = remaining.min(self.thread_slice());
            let start = self.start_thread_slice(services);
            let outcome = match jit.as_deref_mut() {
                Some(jit) => self.thread.run_with_jit(&mut self.memory, slice, jit),
                None => self.thread.run(&mut self.memory, slice),
            };
            remaining -= outcome.retired;
            let elapsed = start.and_then(|start| services.thread_counter()?.checked_sub(start));
            self.account_thread_slice(outcome.retired, elapsed);
            match win32::complete_exception(self, outcome.reason) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(reason) => {
                    let result = ImageRunResult::Fault(reason);
                    self.terminal = Some(result);
                    return result;
                }
            }
            if self.shutdown_code.is_none() && self.complete_apc(outcome.reason) {
                continue;
            }
            let completed = if self.pending_library.is_some() {
                win32::library::complete(self, outcome.reason)
            } else if let Some(startup) = &mut self.startup {
                startup.complete(&mut self.thread, outcome.reason)
            } else {
                Ok(false)
            };
            match completed {
                Ok(true) => continue,
                Ok(false) => {}
                Err(reason) => {
                    let result = ImageRunResult::Fault(reason);
                    self.terminal = Some(result);
                    return result;
                }
            }
            match outcome.reason {
                StopReason::SystemCall { number } => {
                    let abi = if self.thread.context.mode == DecodeMode::X86 {
                        GuestAbi::X86_32
                    } else {
                        GuestAbi::X86_64
                    };
                    services.select_file_view(!self.win32.local.fs_redirection_disabled);
                    if number & 0xffff_0000 == win32::catalog::GATEWAY_BASE {
                        match win32::dispatch(self, number, services) {
                            Ok(win32::Outcome::Return(value)) => self.thread.context.set_reg(
                                X86Reg::Rax,
                                if abi == GuestAbi::X86_32 {
                                    value as u32 as u64
                                } else {
                                    value
                                },
                            ),
                            Ok(win32::Outcome::Continue) => {}
                            Ok(win32::Outcome::Park(wait)) => self.park(wait),
                            Ok(win32::Outcome::ParkRetry(wait)) => {
                                self.thread.context.rip -= 2;
                                self.park(wait);
                            }
                            Ok(win32::Outcome::Retry) => {
                                // Retry the two-byte syscall/int 2e instruction
                                // with its original arguments after another thread
                                // or the host desktop has had a chance to run.
                                self.thread.context.rip -= 2;
                                self.yield_thread();
                                return ImageRunResult::Yielded;
                            }
                            Ok(win32::Outcome::ExitThread(_)) if self.shutdown_code.is_some() => {
                                return self.complete_exit(self.shutdown_code.unwrap(), services);
                            }
                            Ok(win32::Outcome::ExitThread(code))
                                if self.pending_library.is_none() =>
                            {
                                self.exit_thread(code)
                            }
                            Ok(win32::Outcome::ExitThread(_)) => {
                                let result = ImageRunResult::Fault(StopReason::UnsupportedApi {
                                    id: number,
                                });
                                self.terminal = Some(result);
                                return result;
                            }
                            Ok(win32::Outcome::Exit(code)) => {
                                return self.complete_exit(code, services);
                            }
                            Ok(win32::Outcome::ExitWithDetach(code)) => {
                                if let Some(shutdown_code) = self.shutdown_code {
                                    return self.complete_exit(shutdown_code, services);
                                }
                                if self.pending_library.is_some() || self.startup.is_some() {
                                    return self.complete_exit(code, services);
                                }
                                let routines =
                                    match self.initialization.shutdown_routines(self.image_base) {
                                        Ok(routines) => routines,
                                        Err(_) => return self.complete_exit(code, services),
                                    };
                                self.shutdown_code = Some(code);
                                self.startup = Some(tls::Startup::shutdown(routines, &self.thread));
                            }
                            Err(reason) => {
                                let result = ImageRunResult::Fault(reason);
                                self.terminal = Some(result);
                                return result;
                            }
                        }
                        continue;
                    }
                    let mut close_handle = None;
                    if super::nt61::resolve(abi, number) == Some(super::nt61::Service::Close) {
                        if let Ok(args) = super::nt61::capture_arguments(
                            abi,
                            &self.thread.context.regs,
                            1,
                            &mut self.memory,
                        ) {
                            if win32::mapping::close(self, services, args[0]) {
                                self.thread.context.set_reg(X86Reg::Rax, 0);
                                continue;
                            }
                            if let Some(status) = win32::close_token(self, args[0]) {
                                self.thread.context.set_reg(X86Reg::Rax, u64::from(status));
                                continue;
                            }
                            close_handle = Some(args[0]);
                        }
                    }
                    match super::nt61::dispatch(
                        abi,
                        number,
                        &self.thread.context.regs,
                        &mut self.memory,
                        services,
                    ) {
                        ServiceResult::Return(status) => {
                            if let (0, Some(handle)) = (status, close_handle) {
                                win32::close_completion_file(self, handle);
                            }
                            self.thread.context.set_reg(X86Reg::Rax, status as u64)
                        }
                        ServiceResult::ExitThread(status) if self.pending_library.is_none() => {
                            self.terminate_thread(status, services)
                        }
                        ServiceResult::ExitThread(_) => {
                            let result = ImageRunResult::Fault(StopReason::SystemCall { number });
                            self.terminal = Some(result);
                            return result;
                        }
                        ServiceResult::ExitProcess(status) => {
                            return self.complete_exit(status, services);
                        }
                    }
                }
                StopReason::QuantumExpired => {
                    if remaining == 0 {
                        return ImageRunResult::Yielded;
                    }
                }
                reason if self.returned_thread(reason) => {
                    self.exit_thread(self.thread.context.reg(X86Reg::Rax) as u32)
                }
                fault => {
                    let result = ImageRunResult::Fault(fault);
                    self.terminal = Some(result);
                    return result;
                }
            }
        }
    }

    fn complete_exit(
        &mut self,
        code: u32,
        services: &mut dyn super::nt61::GuestServices,
    ) -> ImageRunResult {
        let result = match win32::mapping::finish(self, services) {
            Ok(()) => ImageRunResult::Exited(code),
            Err(error) => {
                ImageRunResult::Fault(super::runtime::StopReason::MappedWritebackFailed { error })
            }
        };
        self.terminal = Some(result);
        result
    }

    /// Populate RTL_USER_PROCESS_PARAMETERS in the guest ABI, including UTF-16
    /// command line, current directory, environment and standard handles.
    /// Values live entirely in guest memory; no host strings/pointers leak in.
    pub fn set_process_parameters(
        &mut self,
        image_path: &str,
        command_line: &str,
        directory: &str,
    ) -> Result<(), LoadError> {
        self.set_process_parameters_with_environment(image_path, command_line, directory, None)
    }

    pub fn set_process_parameters_with_environment(
        &mut self,
        image_path: &str,
        command_line: &str,
        directory: &str,
        environment: Option<&[u8]>,
    ) -> Result<(), LoadError> {
        let base = 0x7ffc_0000u64;
        let length = 0x10000usize;
        if self.memory.mapped_bytes().saturating_add(length) > MAX_PROCESS_MEMORY {
            return Err(LoadError::ImageTooLarge);
        }
        if self
            .memory
            .regions
            .iter()
            .any(|r| r.base < base + length as u64 && base < r.base + r.bytes.len() as u64)
        {
            return Err(LoadError::InvalidImage);
        }
        let x86 = self.thread.context.mode == DecodeMode::X86;
        let width = if x86 { 4 } else { 8 };
        let mut params = Region::new(base, length, READ | WRITE)?;
        let mut cursor = 0x1000;
        for (offset, text, minimum_capacity) in [
            (if x86 { 0x24 } else { 0x38 }, directory, 522),
            (if x86 { 0x38 } else { 0x60 }, image_path, 0),
            (if x86 { 0x40 } else { 0x70 }, command_line, 0),
        ] {
            if text.contains('\0') {
                return Err(LoadError::InvalidImage);
            }
            let utf16: Vec<u16> = text.encode_utf16().collect();
            let bytes = utf16.len().checked_mul(2).ok_or(LoadError::InvalidImage)?;
            let capacity = (bytes + 2).max(minimum_capacity);
            if bytes > 32764 || cursor + capacity > length {
                return Err(LoadError::InvalidImage);
            }
            params.bytes[offset..offset + 2].copy_from_slice(&(bytes as u16).to_le_bytes());
            params.bytes[offset + 2..offset + 4].copy_from_slice(&(capacity as u16).to_le_bytes());
            let ptr = offset + width;
            params.bytes[ptr..ptr + width]
                .copy_from_slice(&(base + cursor as u64).to_le_bytes()[..width]);
            for value in utf16 {
                params.bytes[cursor..cursor + 2].copy_from_slice(&value.to_le_bytes());
                cursor += 2;
            }
            cursor += capacity - bytes;
        }
        // The installed mounted-volume image currently provisions this one
        // account (fs/system.rs), also used by CMD. Keep guest profile paths
        // consistent with that layout; never inherit the Linux host's user.
        let env = concat!(
            "SystemRoot=C:\\Windows\0WINDIR=C:\\Windows\0OS=Windows_NT\0USERNAME=Administrator\0",
            "USERPROFILE=C:\\Users\\Administrator\0HOMEDRIVE=C:\0HOMEPATH=\\Users\\Administrator\0",
            "APPDATA=C:\\Users\\Administrator\\AppData\\Roaming\0",
            "LOCALAPPDATA=C:\\Users\\Administrator\\AppData\\Local\0",
            "TEMP=C:\\Users\\Administrator\\AppData\\Local\\Temp\0",
            "TMP=C:\\Users\\Administrator\\AppData\\Local\\Temp\0ProgramData=C:\\ProgramData\0\0"
        );
        let env_offset = if x86 { 0x48 } else { 0x80 };
        let default_environment;
        let environment = match environment {
            Some(bytes) => bytes,
            None => {
                default_environment = env
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .collect::<Vec<_>>();
                &default_environment
            }
        };
        if environment.len() % 2 != 0 || !environment.ends_with(&[0; 4]) {
            return Err(LoadError::InvalidImage);
        }
        let inline_environment =
            if let Some(destination) = params.bytes.get_mut(cursor..cursor + environment.len()) {
                destination.copy_from_slice(environment);
                params.bytes[env_offset..env_offset + width]
                    .copy_from_slice(&(base + cursor as u64).to_le_bytes()[..width]);
                true
            } else {
                false
            };
        let structure_size = if x86 { 0x290u32 } else { 0x400u32 };
        params.bytes[..4].copy_from_slice(&(length as u32).to_le_bytes());
        params.bytes[4..8].copy_from_slice(&structure_size.to_le_bytes());
        params.bytes[8..12].copy_from_slice(&1u32.to_le_bytes()); // RTL_USER_PROC_PARAMS_NORMALIZED
        for (offset, handle) in [
            (if x86 { 0x18 } else { 0x20 }, super::io::STD_INPUT),
            (if x86 { 0x1c } else { 0x28 }, super::io::STD_OUTPUT),
            (if x86 { 0x20 } else { 0x30 }, super::io::STD_ERROR),
        ] {
            params.bytes[offset..offset + width].copy_from_slice(&handle.to_le_bytes()[..width]);
        }
        let pointer = self.peb + if x86 { 0x10 } else { 0x20 };
        if !self
            .memory
            .write_virt(pointer, &base.to_le_bytes()[..width])
        {
            return Err(LoadError::InvalidImage);
        }
        self.memory.regions.push(params);
        if !inline_environment {
            win32::install_process_environment(self, environment)
                .map_err(|_| LoadError::InvalidImage)?;
        }
        self.process_image_path = image_path.into();
        win32::crt_startup::initialize_data(self, command_line)
            .map_err(|_| LoadError::InvalidImage)?;
        Ok(())
    }

    /// Load a same-ISA guest DLL transactionally. New libraries with DLL
    /// initialization or static TLS remain explicitly unsupported here.
    pub fn load_library(
        &mut self,
        name: &str,
        resolver: &mut dyn ImportResolver,
    ) -> Result<u64, LinkError> {
        link::load_library(self, name, resolver, false, false)
    }

    /// Construct an isolated guest with no unresolved imports.
    pub fn load(file: &[u8]) -> Result<Self, LoadError> {
        let mapped = MappedImage::parse(file, false)?;
        if mapped.directories[1] != (0, 0) || mapped.directories[13] != (0, 0) {
            return Err(LoadError::ImportsRequired);
        }
        Self::from_mapped(mapped, Vec::new())
    }

    /// Link normal imports to guest PE DLLs supplied by a filesystem resolver.
    /// Delay imports remain guest code's responsibility. Static TLS callbacks
    /// and DLL_PROCESS_ATTACH execute before the executable's entry point.
    pub fn load_linked(file: &[u8], resolver: &mut dyn ImportResolver) -> Result<Self, LinkError> {
        link::load(file, resolver)
    }

    fn from_mapped(mapped: MappedImage, libraries: Vec<MappedImage>) -> Result<Self, LoadError> {
        let bad = LoadError::InvalidImage;
        let user_address_end = mapped.user_address_end();
        if core::iter::once(&mapped)
            .chain(libraries.iter())
            .any(|image| {
                image
                    .region
                    .base
                    .checked_add(image.region.bytes.len() as u64)
                    .is_none_or(|end| end > user_address_end)
            })
        {
            return Err(bad);
        }
        let initialization = tls::InitialThread::plan(&mapped, &libraries)?;
        let mut module_metadata = Vec::new();
        module_metadata
            .try_reserve_exact(libraries.len() + 1)
            .map_err(|_| LoadError::OutOfMemory)?;
        module_metadata.push(ModuleMetadata::from_image(&mapped));
        module_metadata.extend(libraries.iter().map(ModuleMetadata::from_image));
        let MappedImage {
            region: image,
            mode,
            entry,
            ..
        } = mapped;
        let base = image.base;
        let stack_reserve = if mode == DecodeMode::X86 {
            u32_at(&image.bytes, u32_at(&image.bytes, 0x3c)? as usize + 24 + 72)? as usize
        } else {
            usize::try_from(u64_at(
                &image.bytes,
                u32_at(&image.bytes, 0x3c)? as usize + 24 + 72,
            )?)
            .map_err(|_| bad)?
        };
        let stack_reserve = if stack_reserve == 0 {
            0x10_0000
        } else {
            stack_reserve.checked_add(0xffff).ok_or(bad)? / 0x10000 * 0x10000
        };
        let (mut stack_base, peb, teb): (u64, u64, u64) = if mode == DecodeMode::X86 {
            (0x0010_0000, 0x7ffd_f000, 0x7ffd_e000)
        } else {
            (
                0x0000_0000_0100_0000,
                0x0000_0000_7ffd_f000,
                0x0000_0000_7ffd_d000,
            )
        };
        const INITIAL_STACK_BYTES: u64 = 0x10_0000;
        // Keep the usual address when available, but place the stack beyond
        // any image that occupies it. Static dependencies are already bound.
        let stack_top = loop {
            let end = stack_base
                .checked_add(INITIAL_STACK_BYTES)
                .filter(|end| *end <= 0x7f00_0000)
                .ok_or(LoadError::OutOfMemory)?;
            let obstruction = core::iter::once(&image)
                .chain(libraries.iter().map(|library| &library.region))
                .map(|region| (region.base, region.base + region.bytes.len() as u64))
                .filter(|&(start, limit)| start < end && stack_base < limit)
                .map(|(_, limit)| limit)
                .max();
            let Some(limit) = obstruction else { break end };
            stack_base = (limit + 0xffff) & !0xffff;
        };
        let mut regions = vec![
            image,
            Region::new(stack_base, INITIAL_STACK_BYTES as usize, READ | WRITE)?,
            Region::new(peb, PAGE, READ | WRITE)?,
            Region::new(teb, teb_size(mode), READ | WRITE)?,
        ];
        regions.sort_by_key(|region| region.base);
        if regions
            .windows(2)
            .any(|r| r[0].base + r[0].bytes.len() as u64 > r[1].base)
        {
            return Err(bad);
        }
        regions.extend(libraries.into_iter().map(|image| image.region));
        regions.sort_by_key(|region| region.base);
        if regions
            .windows(2)
            .any(|r| r[0].base + r[0].bytes.len() as u64 > r[1].base)
        {
            return Err(LoadError::InvalidImage);
        }
        let mut memory = ImageMemory {
            regions,
            region_hints: [usize::MAX; REGION_HINTS],
        };
        // Win64 function entry has RSP % 16 == 8 (a return-address slot),
        // followed by the caller's 32-byte home area.
        let initial_sp = stack_top - if mode == DecodeMode::X86 { 0x40 } else { 0x48 };
        let mut thread = GuestThread::new(mode, base + entry as u64, initial_sp);
        // A return through an uninitialised process-start thunk is a fault,
        // not a call into host/kernel code. NT termination uses the syscall API.
        let mut put = |va, value: u64, width| memory.write_virt(va, &value.to_le_bytes()[..width]);
        let (version, csd, width) = if mode == DecodeMode::X86 {
            (peb + 0xa4, peb + 0x1f0, 4)
        } else {
            (peb + 0x118, peb + 0x2e8, 8)
        };
        let service_pack = "Service Pack 1";
        let csd_buffer = peb + 0xc00;
        let csd_length = (service_pack.len() * 2) as u64;
        for (offset, value, bytes) in [
            (0, 6, 4),
            (4, 1, 4),
            (8, 7601, 2),
            (10, 0x100, 2),
            (12, 2, 4),
        ] {
            if !put(version + offset, value, bytes) {
                return Err(bad);
            }
        }
        if !put(csd, csd_length, 2)
            || !put(csd + 2, csd_length + 2, 2)
            || !put(csd + width as u64, csd_buffer, width)
        {
            return Err(bad);
        }
        for (index, unit) in service_pack
            .encode_utf16()
            .chain(core::iter::once(0))
            .enumerate()
        {
            if !put(csd_buffer + 2 * index as u64, u64::from(unit), 2) {
                return Err(bad);
            }
        }
        if mode == DecodeMode::X86 {
            thread.context.fs_base = teb;
            for (offset, value) in [
                (0, 0xffff_ffff),
                (4, stack_top),
                (8, stack_base),
                (0x18, teb),
                (0x20, GUEST_PROCESS_ID),
                (0x24, 1),
                (0x30, peb),
            ] {
                if !put(teb + offset, value, 4) {
                    return Err(bad);
                }
            }
            if !put(peb + 8, base, 4) {
                return Err(bad);
            }
        } else {
            thread.context.gs_base = teb;
            for (offset, value) in [
                (8, stack_top),
                (0x10, stack_base),
                (0x30, teb),
                (0x40, GUEST_PROCESS_ID),
                (0x48, 1),
                (0x60, peb),
            ] {
                if !put(teb + offset, value, 8) {
                    return Err(bad);
                }
            }
            if !put(peb + 0x10, base, 8) {
                return Err(bad);
            }
        }
        let (startup, tls_base) =
            initialization.install(&mut memory, &thread, teb, user_address_end)?;
        Ok(Self {
            thread,
            memory,
            image_base: base,
            peb,
            teb,
            startup,
            pending_library: None,
            initialization,
            threads: threads::State::new(tls_base),
            stack_reserve,
            shutdown_code: None,
            terminal: None,
            win32: win32::Runtime::new(base),
            module_metadata,
            process_image_path: alloc::string::String::new(),
            process_id: GUEST_PROCESS_ID as u32,
            resource_satellites: Vec::new(),
            user_address_end,
        })
    }
}

/// Immutable loader metadata: guest writes to mapped headers must not replace
/// the linker identity or directory bounds used by later dynamic loads.
#[derive(Clone, Copy)]
struct ModuleMetadata {
    base: u64,
    size: usize,
    mode: DecodeMode,
    directories: [(u32, u32); 16],
    /// Loader-owned state for DLL_THREAD_ATTACH/DLL_THREAD_DETACH policy.
    /// Initial process attachment and TLS initialization are unaffected.
    thread_notifications_disabled: bool,
    system_library_search: bool,
}
impl ModuleMetadata {
    fn from_image(image: &MappedImage) -> Self {
        Self {
            base: image.region.base,
            size: image.region.bytes.len(),
            mode: image.mode,
            directories: image.directories,
            thread_notifications_disabled: false,
            system_library_search: false,
        }
    }
    fn mapped_region<'a>(&self, memory: &'a ImageMemory) -> Result<&'a Region, LoadError> {
        memory
            .regions
            .iter()
            .find(|region| region.base == self.base && region.bytes.len() == self.size)
            .ok_or(LoadError::InvalidImage)
    }
}

/// Validated file mapping reused by the guest DLL linker.
struct MappedImage {
    region: Region,
    mode: DecodeMode,
    entry: usize,
    characteristics: u16,
    directories: [(u32, u32); 16],
}
impl MappedImage {
    // This is the exclusive maximum observed for the SP1 AMD64 process and
    // its two WOW64 address models, including the top reserved 64 KiB.
    fn address_end(mode: DecodeMode, large_address: bool) -> u64 {
        if mode == DecodeMode::X64 {
            0x0000_07ff_ffff_0000
        } else if large_address {
            0xffff_0000
        } else {
            0x7fff_0000
        }
    }

    fn user_address_end(&self) -> u64 {
        Self::address_end(
            self.mode,
            self.characteristics & IMAGE_FILE_LARGE_ADDRESS_AWARE != 0,
        )
    }

    fn parse(file: &[u8], dll: bool) -> Result<Self, LoadError> {
        Self::parse_with_limit(file, dll, MAX_IMAGE)
    }

    fn parse_with_limit(file: &[u8], dll: bool, remaining: usize) -> Result<Self, LoadError> {
        Self::parse_image(file, Some(dll), remaining)
    }

    fn parse_image(
        file: &[u8],
        expected_dll: Option<bool>,
        remaining: usize,
    ) -> Result<Self, LoadError> {
        let bad = LoadError::InvalidImage;
        if file.get(..2) != Some(b"MZ") {
            return Err(bad);
        }
        let pe = u32_at(file, 0x3c)? as usize;
        if pe < 64 || file.get(pe..pe.checked_add(4).ok_or(bad)?) != Some(b"PE\0\0") {
            return Err(bad);
        }
        let coff = pe.checked_add(4).ok_or(bad)?;
        let count = u16_at(file, coff + 2)? as usize;
        let opt_len = u16_at(file, coff + 16)? as usize;
        let characteristics = u16_at(file, coff + 18)?;
        let dll = characteristics & 0x2000 != 0;
        if characteristics & 2 == 0
            || expected_dll.is_some_and(|expected| expected != dll)
            || count == 0
            || count > 96
        {
            return Err(bad);
        }
        let opt = coff.checked_add(20).ok_or(bad)?;
        let end = opt.checked_add(opt_len).ok_or(bad)?;
        let header = file.get(opt..end).ok_or(bad)?;
        let (mode, base, directory) = match (u16_at(file, coff)?, u16_at(header, 0)?) {
            (0x14c, 0x10b) => (DecodeMode::X86, u32_at(header, 28)? as u64, 96),
            (0x8664, 0x20b) => (DecodeMode::X64, u64_at(header, 24)?, 112),
            _ => return Err(LoadError::UnsupportedMachine),
        };
        let size = u32_at(header, 56)? as usize;
        let header_size = u32_at(header, 60)? as usize;
        let entry = u32_at(header, 16)? as usize;
        let section_alignment = u32_at(header, 32)? as usize;
        let file_alignment = u32_at(header, 36)? as usize;
        if size > MAX_IMAGE.min(remaining) {
            return Err(LoadError::ImageTooLarge);
        }
        if size == 0
            || size % PAGE != 0
            || base < 0x10000
            || base % 0x10000 != 0
            || section_alignment < PAGE
            || !section_alignment.is_power_of_two()
            || !(512..=65536).contains(&file_alignment)
            || !file_alignment.is_power_of_two()
            || section_alignment < file_alignment
            || header_size == 0
            || header_size > size
            || header_size > file.len()
            || header_size % file_alignment != 0
            || entry >= size
        {
            return Err(bad);
        }
        let image_end = base.checked_add(size as u64).ok_or(bad)?;
        // DLLs inherit the executable's narrower limit at link time. Their
        // own LAA bit must neither enlarge nor restrict that process limit.
        let limit = Self::address_end(
            mode,
            dll || characteristics & IMAGE_FILE_LARGE_ADDRESS_AWARE != 0,
        );
        if image_end > limit {
            return Err(bad);
        }
        let directory_count = u32_at(header, directory - 4)? as usize;
        if directory_count > 16
            || directory.checked_add(directory_count * 8).ok_or(bad)? > header.len()
        {
            return Err(bad);
        }
        let mut directories = [(0, 0); 16];
        for (index, slot) in directories.iter_mut().enumerate().take(directory_count) {
            *slot = (
                u32_at(header, directory + index * 8)?,
                u32_at(header, directory + index * 8 + 4)?,
            );
        }
        if directories[14] != (0, 0) {
            return Err(LoadError::UnsupportedMachine);
        }
        let sections_end = end.checked_add(count * 40).ok_or(bad)?;
        if sections_end > header_size {
            return Err(bad);
        }
        let mut image = Region::new(base, size, 0)?;
        image.image = true;
        image.allocation_protection = 0x80; // SEC_IMAGE: PAGE_EXECUTE_WRITECOPY
        image.protections.fill(0); // Unoccupied image pages are reserved.
        image.bytes[..header_size].copy_from_slice(&file[..header_size]);
        image.permissions[..header_size.div_ceil(PAGE)].fill(READ);
        image.protections[..header_size.div_ceil(PAGE)].fill(2);
        for index in 0..count {
            let section = file
                .get(end + index * 40..end + (index + 1) * 40)
                .ok_or(bad)?;
            let virtual_size = u32_at(section, 8)? as usize;
            let rva = u32_at(section, 12)? as usize;
            let raw_size = u32_at(section, 16)? as usize;
            let raw = u32_at(section, 20)? as usize;
            let flags = u32_at(section, 36)?;
            let length = virtual_size.max(raw_size);
            if length == 0 {
                continue;
            }
            let section_end = rva.checked_add(length).ok_or(bad)?;
            if rva % section_alignment != 0
                || rva < header_size.div_ceil(PAGE) * PAGE
                || section_end > size
                || (raw_size != 0
                    && (raw % file_alignment != 0
                        || raw_size % file_alignment != 0
                        // Packed PEs can start raw data after the actual
                        // headers but before SizeOfHeaders' alignment padding.
                        || raw < sections_end))
            {
                return Err(bad);
            }
            let pages = &mut image.permissions[rva / PAGE..section_end.div_ceil(PAGE)];
            if pages.iter().any(|p| *p != 0) {
                return Err(bad);
            }
            let mut permission = 0;
            if flags & 0x4000_0000 != 0 {
                permission |= READ;
            }
            if flags & 0x8000_0000 != 0 {
                permission |= WRITE;
            }
            if flags & 0x2000_0000 != 0 {
                permission |= EXECUTE;
            }
            // Even a section with no access occupies its address range.
            pages.fill(permission | 8);
            let protection = if permission & WRITE != 0 {
                if permission & EXECUTE != 0 {
                    0x80
                } else {
                    8
                }
            } else {
                win32::win_protection(permission)
            };
            image.protections[rva / PAGE..section_end.div_ceil(PAGE)].fill(protection);
            let data = file
                .get(raw..raw.checked_add(raw_size).ok_or(bad)?)
                .ok_or(bad)?;
            image.bytes[rva..rva + raw_size].copy_from_slice(data);
        }
        if (entry != 0 || !dll) && image.permissions[entry / PAGE] & EXECUTE == 0 {
            return Err(bad);
        }
        Ok(MappedImage {
            region: image,
            mode,
            entry,
            characteristics,
            directories,
        })
    }
}
