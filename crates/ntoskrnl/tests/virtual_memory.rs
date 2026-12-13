//! Exercise production virtual-memory entry points with guarded host copies.
//! The host mapping backend records page ownership and injected failures.
#![allow(dead_code, non_camel_case_types)]
extern crate alloc;
use ntoskrnl::mm::constants;

pub mod ke {
    pub mod sync {
        pub struct Spinlock<T>(std::sync::Mutex<T>);
        unsafe impl<T> Sync for Spinlock<T> {}
        impl<T> Spinlock<T> {
            pub const fn new(value: T) -> Self {
                Self(std::sync::Mutex::new(value))
            }
            pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
                self.0.lock().unwrap()
            }
        }
    }
}
pub mod mm {
    pub use crate::private_vm;
    pub mod vas {
        use std::cell::{Cell, RefCell};
        use std::collections::BTreeMap;

        pub const PTE_NX: u64 = 1 << 63;
        pub const PTE_RW: u64 = 2;
        pub const PTE_US: u64 = 4;

        thread_local! {
            static MAPPINGS: RefCell<BTreeMap<(u64, u64), u64>> = RefCell::new(BTreeMap::new());
            pub static FAIL_VA: Cell<u64> = const { Cell::new(0) };
        }

        #[derive(PartialEq, Eq)]
        pub enum MmStatus {
            Ok,
            AlreadyMapped,
            InvalidAddress,
            OutOfMemory,
        }

        pub fn active_user_root() -> u64 {
            0x2000
        }
        pub fn system_root_phys() -> u64 {
            0x1000
        }

        pub fn private_range_empty(root: u64, base: u64, size: u64) -> bool {
            MAPPINGS.with_borrow(|pages| {
                pages
                    .range((root, base)..(root, base + size))
                    .next()
                    .is_none()
            })
        }

        pub fn map_user_pages(root: u64, base: u64, size: u64, bits: u64) -> MmStatus {
            assert_eq!(size, 4096);
            if FAIL_VA.get() == base {
                return MmStatus::OutOfMemory;
            }
            assert!(MAPPINGS
                .with_borrow_mut(|pages| pages.insert((root, base), bits))
                .is_none());
            MmStatus::Ok
        }

        pub fn unmap_user_pages(root: u64, base: u64, size: u64) -> MmStatus {
            MAPPINGS.with_borrow_mut(|pages| {
                pages.retain(|&(page_root, address), _| {
                    page_root != root || !(base..base + size).contains(&address)
                })
            });
            MmStatus::Ok
        }

        pub fn protect_user_range(root: u64, base: u64, size: u64, protect: u32) -> MmStatus {
            assert_eq!(size, 4096);
            MAPPINGS.with_borrow_mut(|pages| match pages.get_mut(&(root, base)) {
                Some(bits) => {
                    *bits = u64::from(protect);
                    MmStatus::Ok
                }
                None => MmStatus::InvalidAddress,
            })
        }
    }
    pub mod dynamic_paging {
        pub fn get_cr3() -> u64 {
            panic!("unexpected address-space switch")
        }
        pub fn set_cr3(_: u64) {
            panic!("unexpected address-space switch")
        }
    }
    pub mod user_copy {
        const ACCESS_VIOLATION: i32 = 0xc0000005u32 as i32;
        pub fn probe_user_write(address: u64, size: usize) -> Result<(), i32> {
            if size != 0 && address < 0x10000 {
                Err(ACCESS_VIOLATION)
            } else {
                Ok(())
            }
        }
        pub fn probe_user_read(address: u64, size: usize) -> Result<(), i32> {
            probe_user_write(address, size)
        }
        pub fn copy_from_user(output: &mut [u8], address: u64) -> Result<(), i32> {
            probe_user_write(address, output.len())?;
            // SAFETY: callers only pass real host allocations above the guarded
            // low range; the fixture intentionally rejects addresses 0 and 1.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    address as *const u8,
                    output.as_mut_ptr(),
                    output.len(),
                );
            }
            Ok(())
        }
        pub fn copy_to_user(address: u64, input: &[u8]) -> Result<(), i32> {
            probe_user_write(address, input.len())?;
            // SAFETY: same fixture allocation contract as copy_from_user.
            unsafe {
                std::ptr::copy_nonoverlapping(input.as_ptr(), address as *mut u8, input.len());
            }
            Ok(())
        }
        pub fn read_user_object<T: Copy>(address: u64) -> Result<T, i32> {
            probe_user_write(address, std::mem::size_of::<T>())?;
            // SAFETY: fixture passes live host allocations after the guard.
            Ok(unsafe { std::ptr::read_unaligned(address as *const T) })
        }
        pub fn write_user_object<T>(address: u64, value: &T) -> Result<(), i32> {
            probe_user_write(address, std::mem::size_of::<T>())?;
            // SAFETY: fixture passes live host allocations after the guard.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    value as *const T as *const u8,
                    address as *mut u8,
                    std::mem::size_of::<T>(),
                );
            }
            Ok(())
        }
    }
}
#[path = "../src/mm/private_vm.rs"]
pub mod private_vm;
pub mod arch {
    pub mod common {
        pub mod percpu {
            pub fn get_current_process() -> *mut crate::ps::process::Process {
                crate::TEST_PROCESS.with(|process| process.get())
            }
        }
    }
}
pub mod ps {
    pub mod process {
        pub struct Process {
            pub unique_process_id: u64,
            pub pml4_phys: u64,
            pub private_vm: crate::mm::private_vm::PrivateVm,
        }
        pub(crate) fn query_private_memory(
            pid: u64,
            address: u64,
        ) -> Result<crate::private_vm::Region, i32> {
            crate::REMOTE_PROCESS.with(|slot| {
                let process = unsafe { slot.get().as_ref() }
                    .filter(|process| process.unique_process_id == pid)
                    .ok_or(crate::status::STATUS_PROCESS_IS_TERMINATING)?;
                process.private_vm.query(process.pml4_phys, address)
            })
        }
    }
}
pub mod libs {
    pub mod ntdll {
        pub use crate::{status, types};
    }
}
#[path = "../../libs/ntdll/src/ntdll/status.rs"]
pub mod status;
#[path = "../../libs/ntdll/src/ntdll/types.rs"]
pub mod types;
pub mod file {
    use super::status::*;
    use super::types::HANDLE;

    pub fn reference_process_with_access(handle: HANDLE, access: u32) -> Result<u64, i32> {
        let (pid, granted) = match handle as usize {
            4 => (321, 0x0438),
            8 => (123, 0x0010),
            12 => (123, 0x0428),
            16 => return Err(STATUS_PROCESS_IS_TERMINATING),
            _ => return Err(STATUS_INVALID_HANDLE),
        };
        if granted & access != access {
            return Err(STATUS_ACCESS_DENIED);
        }
        Ok(pid)
    }
}
pub mod string {
    pub unsafe fn alloc_string(_: u32) -> *mut u8 {
        std::ptr::null_mut()
    }
}
#[path = "../../libs/ntdll/src/ntdll/virtual_mem.rs"]
pub mod virtual_mem;

use status::*;
use types::{HANDLE, PVOID};

thread_local! {
    static TEST_PROCESS: std::cell::Cell<*mut ps::process::Process> = const { std::cell::Cell::new(std::ptr::null_mut()) };
    static REMOTE_PROCESS: std::cell::Cell<*const ps::process::Process> = const { std::cell::Cell::new(std::ptr::null()) };
}

#[test]
fn virtual_memory_rejects_foreign_process_handles_before_capturing_pointers() {
    let foreign = 4usize as HANDLE;
    let mut size = 0x1000;
    let mut base = 0x100000usize as PVOID;
    let mut protection = 0xabcdef01;
    let invalid = 1usize as PVOID;
    unsafe {
        assert_eq!(
            virtual_mem::nt_allocate_virtual_memory(foreign, &mut base, 0, &mut size, 0x3000, 4),
            STATUS_ACCESS_DENIED
        );
        assert_eq!(
            virtual_mem::nt_free_virtual_memory(foreign, &mut base, &mut size, 0x8000),
            STATUS_ACCESS_DENIED
        );
        assert_eq!(
            virtual_mem::nt_protect_virtual_memory(
                foreign,
                &mut base,
                &mut size,
                2,
                &mut protection
            ),
            STATUS_ACCESS_DENIED
        );
        assert_eq!(
            virtual_mem::nt_query_virtual_memory(foreign, base, 0, invalid, 0x1000, &mut size),
            STATUS_ACCESS_VIOLATION
        );
    }
    assert_eq!(base as usize, 0x100000);
    assert_eq!(size, 0x1000);
    assert_eq!(protection, 0xabcdef01);
}

#[test]
fn query_virtual_memory_uses_the_authorized_remote_address_space() {
    let remote = ps::process::Process {
        unique_process_id: 321,
        pml4_phys: 0x3000,
        private_vm: private_vm::PrivateVm::new(),
    };
    let (base, size) = remote
        .private_vm
        .allocate(remote.pml4_phys, 0, 8192, 0x3000, 4, 0)
        .unwrap();
    REMOTE_PROCESS.with(|slot| slot.set(&remote));
    let mut info = virtual_mem::MemoryBasicInformation::default();
    let info_size = core::mem::size_of_val(&info);
    let mut returned = 0;
    let query = |handle, info: &mut virtual_mem::MemoryBasicInformation, returned: &mut usize| unsafe {
        virtual_mem::nt_query_virtual_memory(
            handle as HANDLE,
            base as PVOID,
            0,
            (info as *mut virtual_mem::MemoryBasicInformation).cast(),
            info_size,
            returned,
        )
    };
    assert_eq!(
        query(8usize, &mut info, &mut returned),
        STATUS_ACCESS_DENIED
    );
    assert_eq!(returned, 0);
    assert_eq!(query(4, &mut info, &mut returned), STATUS_SUCCESS);
    assert_eq!(returned, info_size);
    assert_eq!(info.allocation_base as u64, base);
    assert_eq!(info.region_size as u64, size);
    assert_eq!(info.protect, 4);
    REMOTE_PROCESS.with(|slot| slot.set(core::ptr::null()));
    returned = 0;
    assert_eq!(
        query(4, &mut info, &mut returned),
        STATUS_PROCESS_IS_TERMINATING
    );
    assert_eq!(returned, 0);
    assert_eq!(info.region_size as u64, size);
}

#[test]
fn allocation_rejects_an_overflowing_rounded_size() {
    let mut base: PVOID = core::ptr::null_mut();
    let mut size = usize::MAX;
    assert_eq!(
        unsafe {
            virtual_mem::nt_allocate_virtual_memory(
                -1isize as HANDLE,
                &mut base,
                0,
                &mut size,
                0x3000,
                4,
            )
        },
        STATUS_INVALID_PARAMETER
    );
    assert!(base.is_null());
    assert_eq!(size, usize::MAX);
}

#[test]
fn memory_transfer_denies_foreign_handles_and_preserves_outputs() {
    let mut source = [1u8, 2, 3];
    let mut output = [0u8; 3];
    let mut transferred = usize::MAX;
    let source_ptr = source.as_mut_ptr() as PVOID;
    let output_ptr = output.as_mut_ptr() as PVOID;
    unsafe {
        assert_eq!(
            virtual_mem::nt_read_virtual_memory(
                4usize as HANDLE,
                source_ptr,
                output_ptr,
                source.len(),
                &mut transferred
            ),
            STATUS_ACCESS_DENIED
        );
        assert_eq!(
            virtual_mem::nt_write_virtual_memory(
                4usize as HANDLE,
                output_ptr,
                source_ptr,
                source.len(),
                &mut transferred
            ),
            STATUS_ACCESS_DENIED
        );
        assert_eq!(output, [0; 3]);
        assert_eq!(transferred, usize::MAX);
        assert_eq!(
            virtual_mem::nt_read_virtual_memory(
                -1isize as HANDLE,
                source_ptr,
                output_ptr,
                source.len(),
                &mut transferred
            ),
            STATUS_SUCCESS
        );
    }
    assert_eq!(output, source);
    assert_eq!(transferred, source.len());
}

#[test]
fn current_process_handles_enforce_distinct_vm_rights() {
    let mut process = ps::process::Process {
        unique_process_id: 123,
        pml4_phys: 0x2000,
        private_vm: mm::private_vm::PrivateVm::new(),
    };
    TEST_PROCESS.with(|slot| slot.set(&mut process));
    let read_handle = 8usize as HANDLE;
    let control_handle = 12usize as HANDLE;
    let mut source = [11u8, 22, 33];
    let mut output = [0u8; 3];
    let source_ptr = source.as_mut_ptr().cast();
    let output_ptr = output.as_mut_ptr().cast();
    let mut transferred = usize::MAX;
    let mut base = core::ptr::null_mut();
    let mut size = 4096;
    let mut info = virtual_mem::MemoryBasicInformation::default();
    let info_size = core::mem::size_of_val(&info);
    unsafe {
        assert_eq!(
            virtual_mem::nt_allocate_virtual_memory(
                read_handle,
                &mut base,
                0,
                &mut size,
                0x3000,
                4
            ),
            STATUS_ACCESS_DENIED
        );
        assert_eq!(
            virtual_mem::nt_read_virtual_memory(
                16usize as HANDLE,
                source_ptr,
                output_ptr,
                source.len(),
                &mut transferred
            ),
            STATUS_PROCESS_IS_TERMINATING
        );
        assert_eq!(
            virtual_mem::nt_write_virtual_memory(
                read_handle,
                output_ptr,
                source_ptr,
                source.len(),
                &mut transferred
            ),
            STATUS_ACCESS_DENIED
        );
        assert_eq!(
            virtual_mem::nt_write_virtual_memory(
                control_handle,
                output_ptr,
                source_ptr,
                source.len(),
                core::ptr::without_provenance_mut(1)
            ),
            STATUS_ACCESS_VIOLATION
        );
        assert_eq!(output, [0; 3]);
        assert_eq!(transferred, usize::MAX);
        assert_eq!(
            virtual_mem::nt_read_virtual_memory(
                read_handle,
                source_ptr,
                output_ptr,
                source.len(),
                &mut transferred
            ),
            STATUS_SUCCESS
        );
        assert_eq!(
            virtual_mem::nt_allocate_virtual_memory(
                control_handle,
                &mut base,
                0,
                &mut size,
                0x3000,
                4
            ),
            STATUS_SUCCESS
        );
        assert_eq!(
            virtual_mem::nt_query_virtual_memory_kernel(
                read_handle,
                base,
                0,
                &mut info,
                info_size,
                &mut transferred
            ),
            STATUS_ACCESS_DENIED
        );
        assert_eq!(
            virtual_mem::nt_query_virtual_memory_kernel(
                control_handle,
                base,
                0,
                &mut info,
                info_size,
                &mut transferred
            ),
            STATUS_SUCCESS
        );
        assert_eq!(info.state, types::mem::MEM_COMMIT);
        assert_eq!(
            virtual_mem::nt_free_virtual_memory(control_handle, &mut base, &mut 0, 0x8000),
            STATUS_SUCCESS
        );
    }
    assert_eq!(output, source);
    TEST_PROCESS.with(|slot| slot.set(std::ptr::null_mut()));
}

#[test]
fn free_captures_base_before_dereferencing() {
    let mut size = 0usize;
    assert_eq!(
        unsafe {
            virtual_mem::nt_free_virtual_memory(
                -1isize as HANDLE,
                1usize as *mut PVOID,
                &mut size,
                0x8000,
            )
        },
        STATUS_ACCESS_VIOLATION
    );
}

#[test]
fn protect_captures_base_before_dereferencing() {
    let mut size = 0x1000usize;
    let mut old = 0;
    assert_eq!(
        unsafe {
            virtual_mem::nt_protect_virtual_memory(
                -1isize as HANDLE,
                1usize as *mut PVOID,
                &mut size,
                4,
                &mut old,
            )
        },
        STATUS_ACCESS_VIOLATION
    );
}

#[test]
fn invalid_capture_leaves_other_outputs_unchanged() {
    let mut base = 0x100000usize as PVOID;
    let mut old = 0xabcdef01;
    assert_eq!(
        unsafe {
            virtual_mem::nt_protect_virtual_memory(
                -1isize as HANDLE,
                &mut base,
                1usize as *mut usize,
                4,
                &mut old,
            )
        },
        STATUS_ACCESS_VIOLATION
    );
    assert_eq!(base as usize, 0x100000);
    assert_eq!(old, 0xabcdef01);
}

#[test]
fn trusted_query_retains_production_output() {
    let mut process = ps::process::Process {
        unique_process_id: 123,
        pml4_phys: 0x2000,
        private_vm: mm::private_vm::PrivateVm::new(),
    };
    TEST_PROCESS.with(|slot| slot.set(&mut process));
    let mut information = virtual_mem::MemoryBasicInformation::default();
    let mut length = 0;
    let status = unsafe {
        virtual_mem::nt_query_virtual_memory_kernel(
            -1isize as HANDLE,
            0x123456usize as PVOID,
            0,
            &mut information,
            std::mem::size_of::<virtual_mem::MemoryBasicInformation>(),
            &mut length,
        )
    };
    assert_eq!(status, STATUS_SUCCESS);
    assert_eq!(information.base_address as usize, 0x123000);
    assert_eq!(information.region_size, 0x1000);
    assert_eq!(information.state, types::mem::MEM_FREE);
    assert_eq!(length, std::mem::size_of_val(&information));
    TEST_PROCESS.with(|slot| slot.set(std::ptr::null_mut()));
}

#[test]
fn reserve_commit_protect_and_release_are_process_local() {
    use mm::vas;
    use private_vm::PrivateVm;
    use types::{mem, page};

    let mut vm = PrivateVm::new();
    let mut other = PrivateVm::new();
    let root = 0x2000;
    let other_root = 0x3000;
    let (base, size) = vm
        .allocate(root, 0, 2 * 4096, mem::MEM_RESERVE, page::PAGE_READWRITE, 0)
        .unwrap();
    assert_eq!(vm.query(root, base).unwrap().state, mem::MEM_RESERVE);
    assert!(vas::private_range_empty(root, base, size));
    assert_eq!(other.query(other_root, base).unwrap().state, mem::MEM_FREE);
    assert_eq!(
        other
            .allocate(
                other_root,
                base,
                size,
                mem::MEM_RESERVE | mem::MEM_COMMIT,
                page::PAGE_READWRITE,
                0
            )
            .unwrap()
            .0,
        base
    );

    vas::FAIL_VA.set(base + 4096);
    assert_eq!(
        vm.allocate(root, base, size, mem::MEM_COMMIT, page::PAGE_READWRITE, 0),
        Err(STATUS_NO_MEMORY)
    );
    assert!(vas::private_range_empty(root, base, size));
    assert_eq!(vm.query(root, base).unwrap().state, mem::MEM_RESERVE);
    vas::FAIL_VA.set(0);
    vm.allocate(root, base, size, mem::MEM_COMMIT, page::PAGE_READWRITE, 0)
        .unwrap();
    assert_eq!(
        vm.protect(root, base + 4097, 1, page::PAGE_NOACCESS)
            .unwrap(),
        (base + 4096, 4096, page::PAGE_READWRITE)
    );
    assert_eq!(vm.query(root, base).unwrap().size, 4096);
    assert_eq!(
        vm.query(root, base + 4096).unwrap().protect,
        page::PAGE_NOACCESS
    );
    assert_eq!(
        other.query(other_root, base + 4096).unwrap().protect,
        page::PAGE_READWRITE
    );

    vm.free(root, base, 4096, mem::MEM_DECOMMIT).unwrap();
    assert_eq!(vm.query(root, base).unwrap().state, mem::MEM_RESERVE);
    assert!(vas::private_range_empty(root, base, 4096));
    vm.free(root, base, 0, mem::MEM_RELEASE).unwrap();
    assert!(vas::private_range_empty(root, base, size));
    assert!(!vas::private_range_empty(other_root, base, size));
    vm.release_all(root);
    other.release_all(other_root);
    assert!(vas::private_range_empty(other_root, base, size));
}
