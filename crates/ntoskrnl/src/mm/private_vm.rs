use crate::libs::ntdll::{
    status::*,
    types::{mem, page, NTSTATUS},
};
use crate::mm::vas::{self, MmStatus};
use alloc::vec::Vec;
use spin::Mutex;

const PAGE_SIZE: u64 = 4096;
const RESERVE_ALIGNMENT: u64 = 65536;
#[cfg(target_arch = "x86_64")]
const ARENA_START: u64 = 0x0000_0200_0000_0000;
#[cfg(not(target_arch = "x86_64"))]
const ARENA_START: u64 = 0x0000_0020_0000_0000;
const ARENA_END: u64 = ARENA_START + (16 << 30);
const _: () = assert!(ARENA_END - 1 <= super::constants::USER_LIMIT);

struct Allocation {
    base: u64,
    initial_protect: u32,
    pages: Vec<u8>,
}

impl Allocation {
    fn end(&self) -> u64 {
        self.base + self.pages.len() as u64 * PAGE_SIZE
    }

    fn contains(&self, start: u64, end: u64) -> bool {
        self.base <= start && end <= self.end()
    }

    fn index(&self, address: u64) -> usize {
        ((address - self.base) / PAGE_SIZE) as usize
    }
}

pub struct Region {
    pub base: u64,
    pub size: u64,
    pub allocation_base: u64,
    pub allocation_protect: u32,
    pub state: u32,
    pub protect: u32,
}

pub struct PrivateVm(Mutex<Vec<Allocation>>);

impl PrivateVm {
    pub const fn new() -> Self {
        Self(Mutex::new(Vec::new()))
    }

    pub fn allocate(
        &self,
        root: u64,
        requested: u64,
        size: u64,
        flags: u32,
        protect: u32,
        zero_bits: usize,
    ) -> Result<(u64, u64), NTSTATUS> {
        let permissions = protection_bits(protect)?;
        if zero_bits != 0 || flags & !(mem::MEM_RESERVE | mem::MEM_COMMIT) != 0 || flags == 0 {
            return Err(STATUS_NOT_IMPLEMENTED);
        }
        let mut regions = self.0.try_lock().ok_or(STATUS_UNSUCCESSFUL)?;
        let commit = flags & mem::MEM_COMMIT != 0;
        if flags == mem::MEM_COMMIT && requested != 0 {
            let (start, end) = aligned_extent(requested, size, PAGE_SIZE)?;
            let region = regions
                .iter_mut()
                .find(|region| region.contains(start, end))
                .ok_or(STATUS_CONFLICTING_ADDRESSES)?;
            commit_pages(root, region, start, end, protect, permissions)?;
            return Ok((start, end - start));
        }

        let (start, end) = if requested == 0 {
            let (_, size) = aligned_extent(0, size, PAGE_SIZE)?;
            let mut start = ARENA_START;
            for region in regions.iter() {
                if size <= region.base.saturating_sub(start) {
                    break;
                }
                start = region.end().next_multiple_of(RESERVE_ALIGNMENT);
            }
            (
                start,
                start.checked_add(size).ok_or(STATUS_INVALID_PARAMETER)?,
            )
        } else {
            aligned_extent(requested, size, RESERVE_ALIGNMENT)?
        };
        if start < ARENA_START
            || end > ARENA_END
            || regions
                .iter()
                .any(|region| start < region.end() && region.base < end)
            || !vas::private_range_empty(root, start, end - start)
        {
            return Err(STATUS_CONFLICTING_ADDRESSES);
        }

        let count = ((end - start) / PAGE_SIZE) as usize;
        let mut region = Allocation {
            base: start,
            initial_protect: protect,
            pages: Vec::new(),
        };
        regions.try_reserve(1).map_err(|_| STATUS_NO_MEMORY)?;
        region
            .pages
            .try_reserve_exact(count)
            .map_err(|_| STATUS_NO_MEMORY)?;
        region.pages.resize(count, 0);
        if commit {
            commit_pages(root, &mut region, start, end, protect, permissions)?;
        }
        let insert_at = regions.partition_point(|region| region.base < start);
        regions.insert(insert_at, region);
        Ok((start, end - start))
    }

    pub fn free(
        &self,
        root: u64,
        base: u64,
        size: u64,
        flags: u32,
    ) -> Result<(u64, u64), NTSTATUS> {
        let mut regions = self.0.try_lock().ok_or(STATUS_UNSUCCESSFUL)?;
        match flags {
            mem::MEM_RELEASE if size == 0 => {
                let index = regions
                    .iter()
                    .position(|region| region.base == base)
                    .ok_or(STATUS_UNABLE_TO_FREE_VM)?;
                let region = &mut regions[index];
                let size = region.end() - region.base;
                decommit_pages(root, region, base, base + size)?;
                regions.remove(index);
                Ok((base, size))
            }
            mem::MEM_DECOMMIT => {
                let (start, end) = aligned_extent(base, size, PAGE_SIZE)?;
                let region = regions
                    .iter_mut()
                    .find(|region| region.contains(start, end))
                    .ok_or(STATUS_UNABLE_TO_DECOMMIT_VM)?;
                decommit_pages(root, region, start, end)?;
                Ok((start, end - start))
            }
            _ => Err(STATUS_INVALID_PARAMETER),
        }
    }

    pub fn protect(
        &self,
        root: u64,
        base: u64,
        size: u64,
        protect: u32,
    ) -> Result<(u64, u64, u32), NTSTATUS> {
        protection_bits(protect)?;
        let (start, end) = aligned_extent(base, size, PAGE_SIZE)?;
        let mut regions = self.0.try_lock().ok_or(STATUS_UNSUCCESSFUL)?;
        let region = regions
            .iter_mut()
            .find(|region| region.contains(start, end))
            .ok_or(STATUS_CONFLICTING_ADDRESSES)?;
        let first = region.index(start);
        let last = region.index(end);
        if region.pages[first..last].contains(&0) {
            return Err(STATUS_NOT_COMMITTED);
        }
        let old = region.pages[first];
        let mut changed = first;
        while changed < last {
            let address = region.base + changed as u64 * PAGE_SIZE;
            if vas::protect_user_range(root, address, PAGE_SIZE, protect) != MmStatus::Ok {
                for rollback in (first..changed).rev() {
                    let address = region.base + rollback as u64 * PAGE_SIZE;
                    if vas::protect_user_range(
                        root,
                        address,
                        PAGE_SIZE,
                        u32::from(region.pages[rollback]),
                    ) != MmStatus::Ok
                    {
                        region.pages[rollback] = protect as u8;
                    }
                }
                return Err(STATUS_UNSUCCESSFUL);
            }
            changed += 1;
        }
        region.pages[first..last].fill(protect as u8);
        Ok((start, end - start, u32::from(old)))
    }

    pub fn query(&self, root: u64, address: u64) -> Result<Region, NTSTATUS> {
        let base = address & !(PAGE_SIZE - 1);
        let regions = self.0.try_lock().ok_or(STATUS_UNSUCCESSFUL)?;
        if let Some(region) = regions
            .iter()
            .find(|region| region.contains(base, base.saturating_add(PAGE_SIZE)))
        {
            let index = region.index(base);
            let protect = region.pages[index];
            let count = region.pages[index..]
                .iter()
                .take_while(|&&entry| entry == protect)
                .count();
            return Ok(Region {
                base,
                size: count as u64 * PAGE_SIZE,
                allocation_base: region.base,
                allocation_protect: region.initial_protect,
                state: if protect == 0 {
                    mem::MEM_RESERVE
                } else {
                    mem::MEM_COMMIT
                },
                protect: u32::from(protect),
            });
        }
        if !vas::private_range_empty(root, base, PAGE_SIZE) {
            return Err(STATUS_NOT_IMPLEMENTED);
        }
        Ok(free_region(base))
    }

    pub fn release_all(&mut self, root: u64) {
        let regions = core::mem::take(self.0.get_mut());
        for mut region in regions {
            let start = region.base;
            let end = region.end();
            let _ = decommit_pages(root, &mut region, start, end);
        }
    }
}

fn free_region(base: u64) -> Region {
    Region {
        base,
        size: PAGE_SIZE,
        allocation_base: 0,
        allocation_protect: 0,
        state: mem::MEM_FREE,
        protect: 0,
    }
}

pub fn with_current<T>(
    operation: impl FnOnce(&PrivateVm, u64) -> Result<T, NTSTATUS>,
) -> Result<T, NTSTATUS> {
    let process = crate::arch::common::percpu::get_current_process();
    let process = unsafe { process.as_ref() }.ok_or(STATUS_ACCESS_DENIED)?;
    let root = process.pml4_phys;
    if root == 0 || root != vas::active_user_root() || root == vas::system_root_phys() {
        return Err(STATUS_ACCESS_DENIED);
    }
    operation(&process.private_vm, root)
}

fn aligned_extent(base: u64, size: u64, alignment: u64) -> Result<(u64, u64), NTSTATUS> {
    if size == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let end = base
        .checked_add(size)
        .and_then(|end| end.checked_next_multiple_of(PAGE_SIZE))
        .ok_or(STATUS_INVALID_PARAMETER)?;
    Ok((base & !(alignment - 1), end))
}

fn protection_bits(protect: u32) -> Result<u64, NTSTATUS> {
    let flags = match protect {
        page::PAGE_NOACCESS | page::PAGE_READONLY => vas::PTE_NX,
        page::PAGE_READWRITE => vas::PTE_NX | vas::PTE_RW,
        page::PAGE_EXECUTE | page::PAGE_EXECUTE_READ => 0,
        page::PAGE_EXECUTE_READWRITE => vas::PTE_RW,
        _ => return Err(STATUS_ACCESS_DENIED),
    };
    Ok(flags | vas::PTE_US)
}

fn commit_pages(
    root: u64,
    region: &mut Allocation,
    start: u64,
    end: u64,
    protect: u32,
    bits: u64,
) -> Result<(), NTSTATUS> {
    let first = region.index(start);
    let last = region.index(end);
    for index in first..last {
        if region.pages[index] != 0 {
            continue;
        }
        let base = region.base + index as u64 * PAGE_SIZE;
        let status = if !vas::private_range_empty(root, base, PAGE_SIZE) {
            MmStatus::AlreadyMapped
        } else {
            vas::map_user_pages(root, base, PAGE_SIZE, bits)
        };
        let error = match status {
            MmStatus::OutOfMemory => STATUS_NO_MEMORY,
            MmStatus::Ok if protect != page::PAGE_NOACCESS => continue,
            MmStatus::Ok => {
                if vas::protect_user_range(root, base, PAGE_SIZE, protect) == MmStatus::Ok {
                    continue;
                }
                unmap(root, base, PAGE_SIZE)?;
                STATUS_UNSUCCESSFUL
            }
            _ => STATUS_CONFLICTING_ADDRESSES,
        };
        for rollback in first..index {
            if region.pages[rollback] == 0 {
                unmap(root, region.base + rollback as u64 * PAGE_SIZE, PAGE_SIZE)?;
            }
        }
        return Err(error);
    }
    for entry in &mut region.pages[first..last] {
        if *entry == 0 {
            *entry = protect as u8;
        }
    }
    Ok(())
}

fn unmap(root: u64, base: u64, size: u64) -> Result<(), NTSTATUS> {
    if vas::unmap_user_pages(root, base, size) == MmStatus::Ok {
        Ok(())
    } else {
        Err(STATUS_UNSUCCESSFUL)
    }
}

fn decommit_pages(
    root: u64,
    region: &mut Allocation,
    start: u64,
    end: u64,
) -> Result<(), NTSTATUS> {
    let mut index = region.index(start);
    let last = region.index(end);
    while index < last {
        if region.pages[index] == 0 {
            index += 1;
            continue;
        }
        let first = index;
        while index < last && region.pages[index] != 0 {
            index += 1;
        }
        let base = region.base + first as u64 * PAGE_SIZE;
        unmap(root, base, (index - first) as u64 * PAGE_SIZE)?;
        region.pages[first..index].fill(0);
    }
    Ok(())
}
