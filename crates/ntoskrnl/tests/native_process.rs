//! Host execution of the actual native process adapter and handle storage.
//! Only the process registry, current-thread pointer and user-copy boundary
//! are supplied by this fixture; no query/open implementation is duplicated.
#![allow(dead_code, non_camel_case_types)]
extern crate alloc;
#[path = "native_process/kernel32.rs"]
pub mod kernel32;
#[path = "native_process/ntdll.rs"]
pub mod ntdll;
#[path = "../src/ps/process_id.rs"]
mod process_id;
pub mod libs {
    pub use crate::ntdll;
}
pub mod ke {
    pub mod time {
        pub struct TimeSnapshot {
            pub system_time: u64,
            pub interrupt_time: u64,
        }
        pub fn get_time_snapshot() -> TimeSnapshot {
            TimeSnapshot {
                system_time: 0,
                interrupt_time: 0,
            }
        }
    }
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
    pub mod scheduler {
        pub fn yield_() {}

        pub fn with_current_thread(f: impl FnOnce(&mut crate::ps::thread::Ethread)) {
            let pointer = crate::ps::thread::get_current_ethread();
            if !pointer.is_null() {
                f(unsafe { &mut *pointer });
            }
        }
    }
}
pub mod ps {
    pub mod job {
        pub fn close_native_job(_: u64) {
            panic!("process-only fixture closed a job");
        }
    }
    pub mod process {
        use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};
        pub const PID_SYSTEM: u64 = 4;
        pub struct Affinity {
            pub mask: [u64; 1],
        }
        pub struct HandleTable {
            pub slots: [u64; 8],
            pub valid: [bool; 8],
            pub next_slot: usize,
            pub handle_count: AtomicU32,
        }
        pub struct Eprocess {
            pub unique_process_id: u64,
            pub exit_status: i32,
            pub peb: *mut (),
            pub affinity: Affinity,
            pub base_priority: i8,
            pub spare5: u64,
            pub wow64_flag: bool,
            pub wow64_peb32_va: u32,
            pub object_table: *mut HandleTable,
        }
        impl Eprocess {
            pub fn is_wow64_process(&self) -> bool {
                self.wow64_flag
            }
            pub fn get_wow64_peb32_va(&self) -> u32 {
                self.wow64_peb32_va
            }
        }
        pub static TARGET: AtomicPtr<Eprocess> = AtomicPtr::new(core::ptr::null_mut());
        pub static PID_ALLOCATED: AtomicBool = AtomicBool::new(false);
        pub static CHILD_PUBLISHED: AtomicBool = AtomicBool::new(false);
        pub fn get_by_pid(pid: u64) -> Option<&'static mut Eprocess> {
            let pointer = TARGET.load(std::sync::atomic::Ordering::SeqCst);
            unsafe { pointer.as_mut() }.filter(|process| process.unique_process_id == pid)
        }
        pub fn process_exists(pid: u64) -> bool {
            get_by_pid(pid).is_some()
        }
        pub fn process_exit(exit_code: u32) -> ! {
            panic!("unexpected syscall exit in host fixture: {exit_code}")
        }
        pub fn is_only_user_thread(_: *mut super::thread::Ethread) -> bool {
            false
        }
        pub fn next_user_pid() -> Option<u64> {
            (!PID_ALLOCATED.swap(true, Ordering::SeqCst)).then_some(932)
        }
        pub fn free_pid(pid: u64) {
            assert_eq!(pid, 932);
            PID_ALLOCATED.store(false, Ordering::SeqCst);
        }
        pub fn create_user_process_from_path_with_publish(
            path: &str,
            pid: u64,
            publish: impl FnOnce() -> bool,
        ) -> Option<&'static mut Eprocess> {
            assert_eq!(pid, 932);
            if path != "\\SystemRoot\\System32\\newproc.exe" || !publish() {
                return None;
            }
            CHILD_PUBLISHED.store(true, Ordering::SeqCst);
            get_by_pid(731)
        }
    }
    pub mod thread {
        use std::sync::atomic::{AtomicPtr, Ordering};
        #[derive(Clone, Copy)]
        pub struct ThreadId {
            pub unique_process: u64,
            pub unique_thread: u64,
        }
        pub enum KThreadState {
            Running,
            Terminated,
        }
        pub struct Kthread {
            pub process: *mut super::process::Eprocess,
            pub state: KThreadState,
            pub affinity_mask: u64,
            pub priority: i8,
            pub base_priority: i8,
        }
        pub struct Ethread {
            pub kthread: Kthread,
            pub client_id: ThreadId,
        }
        pub static CURRENT: AtomicPtr<Ethread> = AtomicPtr::new(core::ptr::null_mut());
        pub fn get_current_ethread() -> *mut Ethread {
            CURRENT.load(Ordering::SeqCst)
        }
    }
}
pub mod mm {
    pub mod pool {
        pub enum PoolType {
            NonPaged,
        }
        pub fn allocate(_: PoolType, _: usize) -> *mut u8 {
            core::ptr::null_mut()
        }
        pub fn free(_: *mut u8) {}
    }
    pub mod user_copy {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        pub static FAIL_WRITE: AtomicU64 = AtomicU64::new(0);
        pub static REJECT_USER_ACCESS: AtomicBool = AtomicBool::new(false);
        pub fn probe_user_write(address: u64, _: usize) -> Result<(), i32> {
            if address < 0x1000 || REJECT_USER_ACCESS.load(Ordering::SeqCst) {
                Err(0xc0000005u32 as i32)
            } else {
                Ok(())
            }
        }
        pub fn read_user_object<T: Copy>(address: u64) -> Result<T, i32> {
            probe_user_write(address, core::mem::size_of::<T>())?;
            Ok(unsafe { (address as *const T).read_unaligned() })
        }
        pub fn read_user_unicode_string(address: u64, maximum: usize) -> Result<Vec<u16>, i32> {
            use crate::ntdll::status::STATUS_ACCESS_VIOLATION;
            let name: crate::ntdll::types::UnicodeString = read_user_object(address)?;
            let length = usize::from(name.length);
            if length == 0
                || length % 2 != 0
                || length > maximum
                || name.length > name.maximum_length
            {
                return Err(STATUS_ACCESS_VIOLATION);
            }
            let mut units = vec![0u16; length / 2];
            let bytes =
                unsafe { core::slice::from_raw_parts_mut(units.as_mut_ptr().cast(), length) };
            copy_from_user(bytes, name.buffer as u64)?;
            Ok(units)
        }
        pub fn write_user_object<T: Copy>(address: u64, value: &T) -> Result<(), i32> {
            probe_user_write(address, core::mem::size_of::<T>())?;
            if FAIL_WRITE.load(Ordering::SeqCst) == address {
                return Err(0xc0000005u32 as i32);
            }
            unsafe { (address as *mut T).write_unaligned(*value) };
            Ok(())
        }
        pub fn copy_from_user(bytes: &mut [u8], source: u64) -> Result<(), i32> {
            probe_user_write(source, bytes.len())?;
            unsafe {
                core::ptr::copy_nonoverlapping(source as *const u8, bytes.as_mut_ptr(), bytes.len())
            };
            Ok(())
        }
        pub fn copy_to_user(target: u64, bytes: &[u8]) -> Result<(), i32> {
            probe_user_write(target, bytes.len())?;
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), target as *mut u8, bytes.len())
            };
            Ok(())
        }
    }
}

pub mod arch {
    pub fn current_teb() -> Option<u64> {
        Some(0x7fff_0000)
    }
}

use ntdll::{
    file::{self, *},
    process::*,
    status::*,
    types::*,
};
use std::sync::atomic::Ordering;
static CURRENT_FIXTURE: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn process_query_uses_64_bit_layout_real_targets_and_safe_outputs() {
    let _fixture = CURRENT_FIXTURE.lock().unwrap();
    assert_eq!(core::mem::size_of::<ProcessBasicInformation>(), 48);
    let mut process = ps::process::Eprocess {
        unique_process_id: 731,
        exit_status: 0x103,
        peb: 0x7fffff000000usize as *mut (),
        affinity: ps::process::Affinity { mask: [0xa5] },
        base_priority: -3,
        spare5: 417,
        wow64_flag: true,
        wow64_peb32_va: 0x7efde000,
        object_table: core::ptr::null_mut(),
    };
    ps::process::TARGET.store(&mut process, Ordering::SeqCst);
    let mut thread = ps::thread::Ethread {
        kthread: ps::thread::Kthread {
            process: &mut process,
            state: ps::thread::KThreadState::Running,
            affinity_mask: 1,
            priority: 8,
            base_priority: 8,
        },
        client_id: ps::thread::ThreadId {
            unique_process: 731,
            unique_thread: 732,
        },
    };
    ps::thread::CURRENT.store(&mut thread, Ordering::SeqCst);
    let handle = alloc_process_handle(731, 0x0400, false).unwrap();
    let wrong_kind = alloc_handle(HandleKind::Event, 731);
    let another_pid = alloc_process_handle(999, 0x1000, false).unwrap();
    let no_query_access = alloc_process_handle(731, 1, false).unwrap();
    let mut output = [0xaau8; 64];
    let mut length = 0;
    unsafe {
        for target in [handle, nt_current_process()] {
            assert_eq!(
                nt_query_information_process(
                    target,
                    0,
                    output.as_mut_ptr().cast(),
                    48,
                    &mut length
                ),
                STATUS_SUCCESS
            );
            assert_eq!(length, 48);
            assert_eq!(&output[0..4], &0x103i32.to_le_bytes());
            assert_eq!(&output[4..8], &[0; 4]);
            assert_eq!(&output[8..16], &0x7fffff000000u64.to_le_bytes());
            assert_eq!(&output[16..24], &0xa5u64.to_le_bytes());
            assert_eq!(&output[24..28], &(-3i32).to_le_bytes());
            assert_eq!(&output[28..32], &[0; 4]);
            assert_eq!(&output[32..40], &731u64.to_le_bytes());
            assert_eq!(&output[40..48], &417u64.to_le_bytes());
            assert_eq!(&output[48..], &[0xaa; 16]);
        }
        for size in [0, 24, 47, 49, 64] {
            output.fill(0xaa);
            assert_eq!(
                nt_query_information_process(
                    handle,
                    0,
                    output.as_mut_ptr().cast(),
                    size,
                    &mut length
                ),
                STATUS_INFO_LENGTH_MISMATCH
            );
            assert_eq!(length, 48);
            assert_eq!(output, [0xaa; 64]);
        }
        for (target, status) in [
            (core::ptr::null_mut(), STATUS_INVALID_HANDLE),
            (731usize as HANDLE, STATUS_INVALID_HANDLE),
            (wrong_kind, STATUS_OBJECT_TYPE_MISMATCH),
            (another_pid, STATUS_ACCESS_DENIED),
            (no_query_access, STATUS_ACCESS_DENIED),
        ] {
            assert_eq!(
                nt_query_information_process(
                    target,
                    0,
                    output.as_mut_ptr().cast(),
                    48,
                    &mut length
                ),
                status
            );
        }
        assert_eq!(
            nt_query_information_process(handle, 0, 1usize as PVOID, 48, &mut length),
            STATUS_ACCESS_VIOLATION
        );
        assert_eq!(
            nt_query_information_process(
                handle,
                0,
                output.as_mut_ptr().cast(),
                48,
                1usize as *mut u32
            ),
            STATUS_ACCESS_VIOLATION
        );
        assert_eq!(
            nt_query_information_process(handle, 26, output.as_mut_ptr().cast(), 8, &mut length),
            STATUS_SUCCESS
        );
        assert_eq!(&output[..8], &0x7efde000u64.to_le_bytes());
        assert_eq!(length, 8);
        (*ps::process::TARGET.load(Ordering::SeqCst)).wow64_flag = false;
        assert_eq!(
            nt_query_information_process(handle, 26, output.as_mut_ptr().cast(), 8, &mut length),
            STATUS_SUCCESS
        );
        assert_eq!(&output[..8], &[0; 8]);
        for size in [0, 16, 17, 64] {
            output.fill(0xaa);
            assert_eq!(
                nt_query_information_process(
                    handle,
                    27,
                    output.as_mut_ptr().cast(),
                    size,
                    &mut length
                ),
                STATUS_NOT_IMPLEMENTED
            );
            assert_eq!(output, [0xaa; 64]);
        }
        assert_eq!(
            nt_query_information_process(handle, 999, output.as_mut_ptr().cast(), 64, &mut length),
            STATUS_INVALID_INFO_CLASS
        );
        let before = handle_count();
        let mut opened = core::ptr::null_mut();
        let mut cid = client_id {
            unique_process: 731usize as HANDLE,
            unique_thread: core::ptr::null_mut(),
        };
        assert_eq!(
            nt_open_process(1usize as *mut HANDLE, 0, core::ptr::null_mut(), &mut cid),
            STATUS_ACCESS_VIOLATION
        );
        assert_eq!(handle_count(), before);
        mm::user_copy::FAIL_WRITE.store((&mut opened as *mut HANDLE) as u64, Ordering::SeqCst);
        assert_eq!(
            nt_open_process(&mut opened, 0, core::ptr::null_mut(), &mut cid),
            STATUS_ACCESS_VIOLATION
        );
        assert_eq!(
            handle_count(),
            before,
            "failed output copy must release the allocated handle"
        );
        mm::user_copy::FAIL_WRITE.store(0, Ordering::SeqCst);
        assert_eq!(
            nt_open_process(&mut opened, 0, core::ptr::null_mut(), &mut cid),
            STATUS_SUCCESS
        );
        assert_eq!(lookup_handle(opened).unwrap().target, 731);
        free_handle(opened);
        cid.unique_thread = 732usize as HANDLE;
        let mut attributes = ObjectAttributes::new();
        attributes.attributes = obj::OBJ_INHERIT | obj::OBJ_CASE_INSENSITIVE;
        assert_eq!(
            nt_open_process(&mut opened, 0, &mut attributes, &mut cid),
            STATUS_SUCCESS
        );
        free_handle(opened);
        let previous = opened;
        assert_eq!(
            nt_open_process(&mut opened, 0, 1usize as *mut ObjectAttributes, &mut cid),
            STATUS_ACCESS_VIOLATION
        );
        attributes.length = 0;
        assert_eq!(
            nt_open_process(&mut opened, 0, &mut attributes, &mut cid),
            STATUS_INVALID_PARAMETER
        );
        cid.unique_thread = 733usize as HANDLE;
        assert_eq!(
            nt_open_process(&mut opened, 0, core::ptr::null_mut(), &mut cid),
            0xc000000b_u32 as i32
        );
        assert_eq!(opened, previous);
        assert_eq!(handle_count(), before);
        cid.unique_thread = core::ptr::null_mut();
        assert_eq!(
            nt_open_process(
                &mut opened,
                0,
                core::ptr::null_mut(),
                1usize as *mut client_id
            ),
            STATUS_ACCESS_VIOLATION
        );
        cid.unique_process = 999usize as HANDLE;
        assert_eq!(
            nt_open_process(&mut opened, 0, core::ptr::null_mut(), &mut cid),
            0xc000000bu32 as i32
        );
        // Kernel32 receives a PID and returns a handle by value. Reject every
        // user-memory operation to prove this trusted path does not probe its
        // own stack while the native user entry still enforces that boundary.
        mm::user_copy::REJECT_USER_ACCESS.store(true, Ordering::SeqCst);
        cid.unique_process = 731usize as HANDLE;
        assert_eq!(
            nt_open_process(&mut opened, 0, core::ptr::null_mut(), &mut cid),
            STATUS_ACCESS_VIOLATION
        );
        let trusted = kernel32::process::open_process(0, 0, 731);
        assert!(!trusted.is_null());
        assert_eq!(lookup_handle(trusted).unwrap().target, 731);
        free_handle(trusted);
        assert!(kernel32::process::open_process(0, 0, 999).is_null());
        assert_eq!(kernel32::error::get_last_error(), 87);
        mm::user_copy::REJECT_USER_ACCESS.store(false, Ordering::SeqCst);

        let access_limited = open_current_process_handle(731, 0, false).unwrap();
        let another_process = alloc_process_handle(999, 1, false).unwrap();
        let set_information = open_current_process_handle(731, 0x0200, false).unwrap();
        let foreign_set_information = alloc_process_handle(999, 0x0200, false).unwrap();
        let mut setting = 1u32;
        for (target, input, size, status) in [
            (
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                4,
                STATUS_INVALID_HANDLE,
            ),
            (
                access_limited,
                core::ptr::null_mut(),
                4,
                STATUS_ACCESS_DENIED,
            ),
            (
                foreign_set_information,
                core::ptr::null_mut(),
                4,
                STATUS_ACCESS_DENIED,
            ),
            (
                set_information,
                core::ptr::null_mut(),
                0,
                STATUS_INFO_LENGTH_MISMATCH,
            ),
            (
                set_information,
                core::ptr::null_mut(),
                4,
                STATUS_ACCESS_VIOLATION,
            ),
            (
                set_information,
                (&mut setting as *mut u32).cast(),
                4,
                STATUS_NOT_IMPLEMENTED,
            ),
        ] {
            assert_eq!(nt_set_information_process(target, 14, input, size), status);
        }
        assert_eq!(setting, 1);
        free_handle(set_information);
        free_handle(foreign_set_information);
        for (candidate, status) in [
            (core::ptr::null_mut(), STATUS_INVALID_HANDLE),
            (0x3456usize as HANDLE, STATUS_INVALID_HANDLE),
            (wrong_kind, STATUS_OBJECT_TYPE_MISMATCH),
            (access_limited, STATUS_ACCESS_DENIED),
            (another_process, STATUS_ACCESS_DENIED),
        ] {
            assert_eq!(nt_terminate_process(candidate, 42), status);
        }
        assert_eq!(process.exit_status, 0x103);
        assert!(matches!(
            thread.kthread.state,
            ps::thread::KThreadState::Running
        ));

        let terminate = open_current_process_handle(731, 1, false).unwrap();
        let waitable = open_current_process_handle(731, 0x0010_0000, false).unwrap();
        assert!(matches!(
            begin_wait(&[waitable], false, 731, 1, Some(0), None),
            Ok(WaitStart::Complete(STATUS_TIMEOUT))
        ));
        file::OWNER.store(732, Ordering::SeqCst);
        assert_eq!(nt_terminate_process(terminate, 42), STATUS_INVALID_HANDLE);
        assert!(matches!(
            begin_wait(&[waitable], false, 732, 1, None, None),
            Err(STATUS_INVALID_HANDLE)
        ));
        assert!(!free_handle(terminate));
        file::OWNER.store(731, Ordering::SeqCst);
        assert_eq!(nt_terminate_process(terminate, 42), STATUS_SUCCESS);
        assert_eq!(process.exit_status, 42);
        assert!(matches!(
            thread.kthread.state,
            ps::thread::KThreadState::Terminated
        ));
        for handle in [terminate, waitable, access_limited, another_process] {
            free_handle(handle);
        }

        opened = core::ptr::null_mut();
        mm::user_copy::FAIL_WRITE.store((&mut opened as *mut HANDLE) as u64, Ordering::SeqCst);
        assert_eq!(
            nt_create_process(
                &mut opened,
                1,
                core::ptr::null_mut(),
                nt_current_process(),
                0,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut()
            ),
            STATUS_ACCESS_VIOLATION
        );
        assert!(opened.is_null());
        assert!(!ps::process::PID_ALLOCATED.load(Ordering::SeqCst));
        assert!(!ps::process::CHILD_PUBLISHED.load(Ordering::SeqCst));
        assert_eq!(handle_count(), before);
        mm::user_copy::FAIL_WRITE.store(0, Ordering::SeqCst);
    }
    for handle in [handle, wrong_kind, another_pid, no_query_access] {
        free_handle(handle);
    }
    ps::thread::CURRENT.store(core::ptr::null_mut(), Ordering::SeqCst);
    ps::process::TARGET.store(core::ptr::null_mut(), Ordering::SeqCst);
}

#[test]
fn process_exit_signals_waits_and_retains_query_information_for_other_owners() {
    let _fixture = CURRENT_FIXTURE.lock().unwrap();
    file::OWNER.store(732, Ordering::SeqCst);
    let handle = alloc_process_handle(929, 0x0010_1000, false).unwrap();
    let other_reference = alloc_process_handle(929, 0x0010_0000, false).unwrap();
    let Ok(WaitStart::Pending(wait)) = begin_wait(&[handle], false, 732, 1, None, None) else {
        panic!("a live process must wait");
    };
    assert_eq!(wait.poll(), None);
    assert!(free_handle(handle));
    let parent_handle = alloc_process_handle(929, 0x1000, false).unwrap();
    file::OWNER.store(929, Ordering::SeqCst);
    let owned_handle = alloc_process_handle(929, 0x0010_0000, false).unwrap();
    signal_process_exit(ProcessInformation {
        pid: 929,
        parent_pid: 732,
        peb: 0x7efc0000,
        wow64_peb: 0,
        affinity: 1,
        base_priority: 8,
        exit_status: 42,
    });
    retire_process_handles(929);
    assert!(!free_handle(owned_handle));
    assert_eq!(wait.poll(), Some(STATUS_SUCCESS));
    file::OWNER.store(732, Ordering::SeqCst);
    for _ in 0..2 {
        assert!(matches!(
            begin_wait(&[other_reference], false, 732, 1, Some(0), None),
            Ok(WaitStart::Complete(STATUS_SUCCESS))
        ));
    }
    let mut information = [0u8; 48];
    let status = unsafe {
        nt_query_information_process(
            parent_handle,
            0,
            information.as_mut_ptr().cast(),
            48,
            core::ptr::null_mut(),
        )
    };
    assert_eq!(status, STATUS_SUCCESS);
    assert_eq!(&information[..4], &42i32.to_le_bytes());
    assert_eq!(&information[32..40], &929u64.to_le_bytes());
    assert_eq!(&information[40..48], &732u64.to_le_bytes());
    assert!(matches!(
        exited_process_information(other_reference, 0x1000),
        Err(STATUS_ACCESS_DENIED)
    ));
    let reused_pid = alloc_process_handle(929, 0x0010_1000, false).unwrap();
    assert_eq!(
        reference_process_with_access(parent_handle, 0x1000),
        Err(STATUS_PROCESS_IS_TERMINATING)
    );
    assert_eq!(reference_process_with_access(reused_pid, 0x1000), Ok(929));
    assert!(matches!(
        begin_wait(&[reused_pid], false, 732, 1, Some(0), None),
        Ok(WaitStart::Complete(STATUS_TIMEOUT))
    ));
    let original = exited_process_information(parent_handle, 0x1000)
        .unwrap()
        .unwrap();
    signal_process_exit(ProcessInformation {
        exit_status: 61,
        ..original
    });
    assert_eq!(
        exited_process_information(parent_handle, 0x1000)
            .unwrap()
            .unwrap()
            .exit_status,
        42
    );
    assert_eq!(
        exited_process_information(reused_pid, 0x1000)
            .unwrap()
            .unwrap()
            .exit_status,
        61
    );
    assert!(free_handle(reused_pid));
    assert!(free_handle(parent_handle));
    assert!(free_handle(other_reference));
    file::OWNER.store(731, Ordering::SeqCst);
}

#[test]
fn thread_exit_signals_pinned_waits_and_preserves_basic_information() {
    use ntdll::thread::{nt_query_information_thread, publish_thread_exit};
    use ps::thread::{Ethread, KThreadState, Kthread, ThreadId};

    let _fixture = CURRENT_FIXTURE.lock().unwrap();
    file::OWNER.store(731, Ordering::SeqCst);
    let thread = Ethread {
        kthread: Kthread {
            process: core::ptr::null_mut(),
            state: KThreadState::Terminated,
            affinity_mask: 3,
            priority: 9,
            base_priority: 8,
        },
        client_id: ThreadId {
            unique_process: 731,
            unique_thread: 943,
        },
    };
    let wait_handle = alloc_thread_handle(943, 0x0010_0000, false).unwrap();
    let query_handle = alloc_thread_handle(943, 0x0010_0800, false).unwrap();
    let limited_handle = alloc_thread_handle(943, 0x0800, false).unwrap();
    let unrelated = alloc_thread_handle(944, 0x0010_0000, false).unwrap();
    assert!(matches!(
        begin_wait(&[wait_handle], false, 731, 732, Some(0), None),
        Ok(WaitStart::Complete(STATUS_TIMEOUT))
    ));
    assert!(matches!(
        begin_wait(&[limited_handle], false, 731, 732, Some(0), None),
        Err(STATUS_ACCESS_DENIED)
    ));
    let Ok(WaitStart::Pending(wait)) = begin_wait(&[wait_handle], false, 731, 732, None, None)
    else {
        panic!("a live thread must wait");
    };
    assert!(free_handle(wait_handle));
    assert_eq!(wait.poll(), None);

    publish_thread_exit(&thread, 53, 0x7fff_0000);
    publish_thread_exit(&thread, 99, 0);
    assert_eq!(
        reference_thread_with_access(query_handle, 0x0800),
        Err(STATUS_THREAD_IS_TERMINATING)
    );
    assert_eq!(wait.poll(), Some(STATUS_SUCCESS));
    for _ in 0..2 {
        assert!(matches!(
            begin_wait(&[query_handle], false, 731, 732, Some(0), None),
            Ok(WaitStart::Complete(STATUS_SUCCESS))
        ));
    }
    assert!(matches!(
        begin_wait(&[unrelated], false, 731, 732, Some(0), None),
        Ok(WaitStart::Complete(STATUS_TIMEOUT))
    ));
    let mut information = [0u8; 48];
    let status = unsafe {
        nt_query_information_thread(
            query_handle,
            0,
            information.as_mut_ptr().cast(),
            48,
            core::ptr::null_mut(),
        )
    };
    assert_eq!(status, STATUS_SUCCESS);
    assert_eq!(&information[..4], &53i32.to_le_bytes());
    assert_eq!(&information[8..16], &0x7fff_0000u64.to_le_bytes());
    assert_eq!(&information[16..24], &731u64.to_le_bytes());
    assert_eq!(&information[24..32], &943u64.to_le_bytes());
    for handle in [query_handle, limited_handle, unrelated] {
        assert!(free_handle(handle));
    }
}

#[test]
fn thread_handles_are_owned_and_unsupported_operations_do_not_change_state() {
    use ntdll::thread::*;
    use ps::thread::{Ethread, KThreadState, Kthread, ThreadId, CURRENT};

    let _fixture = CURRENT_FIXTURE.lock().unwrap();
    let mut thread = Ethread {
        kthread: Kthread {
            process: core::ptr::null_mut(),
            state: KThreadState::Running,
            affinity_mask: 5,
            priority: 9,
            base_priority: 8,
        },
        client_id: ThreadId {
            unique_process: 731,
            unique_thread: 732,
        },
    };
    CURRENT.store(&mut thread, Ordering::SeqCst);
    let null: PVOID = core::ptr::null_mut();
    let mut cid = client_id {
        unique_process: 731usize as HANDLE,
        unique_thread: 732usize as HANDLE,
    };
    let mut handle = null;
    let count = handle_count();
    unsafe {
        assert_eq!(
            nt_open_thread(
                core::ptr::without_provenance_mut(1),
                0x40,
                null.cast(),
                &mut cid
            ),
            STATUS_ACCESS_VIOLATION
        );
        cid.unique_process = 4usize as HANDLE;
        assert_eq!(
            nt_open_thread(&mut handle, 0x40, null.cast(), &mut cid),
            STATUS_ACCESS_DENIED
        );
        cid.unique_process = 731usize as HANDLE;
        cid.unique_thread = 733usize as HANDLE;
        assert_eq!(
            nt_open_thread(&mut handle, 0x40, null.cast(), &mut cid) as u32,
            0xc000000b
        );
        cid.unique_thread = 732usize as HANDLE;
        mm::user_copy::FAIL_WRITE.store((&mut handle as *mut HANDLE) as u64, Ordering::SeqCst);
        assert_eq!(
            nt_open_thread(&mut handle, 0x40, null.cast(), &mut cid),
            STATUS_ACCESS_VIOLATION
        );
        mm::user_copy::FAIL_WRITE.store(0, Ordering::SeqCst);
        assert!(handle.is_null());
        assert_eq!(handle_count(), count);
        assert_eq!(
            nt_open_thread(&mut handle, 0x40, 1usize as *mut ObjectAttributes, &mut cid),
            STATUS_ACCESS_VIOLATION
        );
        assert!(handle.is_null());
        let mut attributes = ObjectAttributes::new();
        attributes.attributes = 2; // OBJ_INHERIT
        assert_eq!(
            nt_open_thread(&mut handle, 0x40, &mut attributes, &mut cid),
            STATUS_SUCCESS
        );
        assert_eq!(file::handle_flags(handle), Ok(1));

        let mut output = [0xabu8; 48];
        let mut length = 0;
        assert_eq!(
            nt_query_information_thread(handle, 0, output.as_mut_ptr().cast(), 48, &mut length),
            STATUS_SUCCESS
        );
        assert_eq!(length, 48);
        assert_eq!(&output[4..8], &[0; 4]);
        assert_eq!(&output[8..16], &0x7fff_0000u64.to_le_bytes());
        assert_eq!(&output[16..24], &731u64.to_le_bytes());
        assert_eq!(&output[24..32], &732u64.to_le_bytes());
        assert_eq!(&output[32..40], &5u64.to_le_bytes());
        assert_eq!(&output[40..44], &9i32.to_le_bytes());
        assert_eq!(nt_terminate_thread(handle, 0), STATUS_ACCESS_DENIED);
        assert_eq!(
            nt_set_context_thread(handle, core::ptr::null()),
            STATUS_ACCESS_DENIED
        );
        assert_eq!(
            nt_suspend_thread(handle, core::ptr::without_provenance_mut(1)),
            STATUS_ACCESS_DENIED
        );

        let mut previous = 55;
        assert_eq!(
            nt_resume_thread(nt_current_thread(), &mut previous),
            STATUS_NOT_IMPLEMENTED
        );
        assert_eq!(previous, 55);
        let mut untouched = null;
        assert_eq!(
            nt_create_thread_ex(
                &mut untouched,
                0,
                null.cast(),
                nt_current_process(),
                1usize as PVOID,
                null,
                0,
                0,
                0,
                0,
                null
            ),
            STATUS_NOT_IMPLEMENTED
        );
        assert!(untouched.is_null());
        assert!(matches!(thread.kthread.state, KThreadState::Running));

        let alertable = alloc_thread_handle(732, 2, false).unwrap();
        assert_eq!(thread_alert_target(alertable), Ok(732));
        file::OWNER.store(932, Ordering::SeqCst);
        assert_eq!(thread_alert_target(alertable), Err(STATUS_INVALID_HANDLE));
        assert_eq!(
            nt_query_information_thread(handle, 0, output.as_mut_ptr().cast(), 48, &mut length),
            STATUS_INVALID_HANDLE
        );
        assert!(!free_handle(handle));
        file::OWNER.store(731, Ordering::SeqCst);
        retire_process_handles(731);
        assert_eq!(handle_count(), count);
    }
    CURRENT.store(core::ptr::null_mut(), Ordering::SeqCst);
}
