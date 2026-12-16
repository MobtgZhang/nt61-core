//! Dynamic TLS for native processes. PE static TLS has a separate lifecycle.

use super::status::{
    STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED, STATUS_NO_MEMORY, STATUS_SUCCESS,
};
use super::types::{NTSTATUS, PVOID};
use crate::ke::sync::Spinlock;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use nt61_abi::thread_bridge::ThreadService;
use nt61_abi::{
    ERROR_INVALID_PARAMETER, ERROR_NOT_ENOUGH_MEMORY, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
};

#[path = "tls_slots.rs"]
mod tls_slots;
use tls_slots::{ProcessTls, SLOT_COUNT};

pub const TLS_OUT_OF_INDEXES: u32 = u32::MAX;
static PROCESSES: Spinlock<Vec<ProcessTls>> = Spinlock::new(Vec::new());

fn with_current_thread<R>(operation: impl FnOnce(&crate::ps::thread::Ethread) -> R) -> Option<R> {
    let current = crate::ps::thread::get_current_ethread();
    let owner = crate::arch::common::percpu::get_current_process();
    unsafe {
        let thread = current.as_ref()?;
        let owner_ref = owner.as_ref()?;
        let pid = thread.client_id.unique_process;
        let tid = thread.client_id.unique_thread;
        (pid > crate::ps::process::PID_SYSTEM
            && tid != 0
            && thread.threads_process == owner
            && thread.kthread.process == owner
            && pid == owner_ref.unique_process_id
            && !thread.execution_request.is_terminating())
        .then(|| operation(thread))
    }
}

fn current_identity() -> Option<(u64, u64)> {
    with_current_thread(|thread| {
        (
            thread.client_id.unique_process,
            thread.client_id.unique_thread,
        )
    })
}

pub fn process_exit(pid: u64) {
    PROCESSES.lock().retain(|process| process.pid != pid);
}

pub fn thread_exit(pid: u64, tid: u64) {
    if let Some(process) = PROCESSES
        .lock()
        .iter_mut()
        .find(|process| process.pid == pid)
    {
        process.remove_thread(tid);
    }
}

fn process_state(state: &mut Vec<ProcessTls>, pid: u64) -> Result<&mut ProcessTls, u32> {
    if let Some(index) = state.iter().position(|process| process.pid == pid) {
        return Ok(&mut state[index]);
    }
    state.try_reserve(1).map_err(|_| ERROR_NOT_ENOUGH_MEMORY)?;
    state.push(ProcessTls::new(pid));
    state.last_mut().ok_or(ERROR_NOT_ENOUGH_MEMORY)
}

fn allocate_slot() -> Result<u32, u32> {
    let mut state = PROCESSES.lock();
    let (pid, tid) = current_identity().ok_or(ERROR_INVALID_PARAMETER)?;
    process_state(&mut state, pid)?
        .alloc(tid)
        .ok_or(ERROR_NO_MORE_ITEMS)
}

pub extern "C" fn tls_alloc() -> u32 {
    allocate_slot().unwrap_or(TLS_OUT_OF_INDEXES)
}

pub extern "C" fn tls_free(index: u32) -> u32 {
    let mut state = PROCESSES.lock();
    let Some((pid, _)) = current_identity() else {
        return 0;
    };
    u32::from(
        state
            .iter_mut()
            .find(|process| process.pid == pid)
            .is_some_and(|process| process.free(index as usize)),
    )
}

pub fn get_value(index: u32) -> Option<usize> {
    if index as usize >= SLOT_COUNT {
        return None;
    }
    let state = PROCESSES.lock();
    let (pid, tid) = current_identity()?;
    match state.iter().find(|process| process.pid == pid) {
        Some(process) => process.get(tid, index as usize),
        None => Some(0),
    }
}

pub extern "C" fn tls_get_value(index: u32) -> PVOID {
    get_value(index).unwrap_or_default() as PVOID
}

pub fn set_value(index: u32, value: usize) -> Result<(), u32> {
    if index as usize >= SLOT_COUNT {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let mut state = PROCESSES.lock();
    let (pid, tid) = current_identity().ok_or(ERROR_INVALID_PARAMETER)?;
    process_state(&mut state, pid)?.set(tid, index as usize, value)
}

pub extern "C" fn tls_set_value(index: u32, value: PVOID) -> u32 {
    u32::from(set_value(index, value as usize).is_ok())
}

pub(crate) fn native_last_error() -> Option<u32> {
    with_current_thread(|thread| thread.win32_last_error.load(Ordering::Relaxed))
}

pub(crate) fn set_native_last_error(value: u32) -> bool {
    with_current_thread(|thread| thread.win32_last_error.store(value, Ordering::Relaxed)).is_some()
}

pub fn dispatch(service: ThreadService, first: u64, second: u64) -> u64 {
    let index = first as u32;
    match service {
        ThreadService::GetLastError => native_last_error().unwrap_or_default() as u64,
        ThreadService::SetLastError => {
            set_native_last_error(index);
            0
        }
        ThreadService::TlsAlloc => match allocate_slot() {
            Ok(slot) => slot as u64,
            Err(error) => {
                set_native_last_error(error);
                TLS_OUT_OF_INDEXES as u64
            }
        },
        ThreadService::TlsFree => {
            let result = tls_free(index);
            if result == 0 {
                set_native_last_error(ERROR_INVALID_PARAMETER);
            }
            result as u64
        }
        ThreadService::TlsGetValue => match get_value(index) {
            Some(value) => {
                set_native_last_error(ERROR_SUCCESS);
                value as u64
            }
            None => {
                set_native_last_error(ERROR_INVALID_PARAMETER);
                0
            }
        },
        ThreadService::TlsSetValue => match set_value(index, second as usize) {
            Ok(()) => 1,
            Err(error) => {
                set_native_last_error(error);
                0
            }
        },
    }
}

/// # Safety
/// `index` must be a valid, writable kernel pointer.
pub unsafe extern "C" fn rtl_allocate_thread_local_storage_index(index: *mut u32) -> NTSTATUS {
    if index.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let slot = tls_alloc();
    if slot == TLS_OUT_OF_INDEXES {
        return STATUS_NO_MEMORY;
    }
    unsafe {
        index.write(slot);
    }
    STATUS_SUCCESS
}

pub extern "C" fn rtl_free_thread_local_storage_index(index: u32) -> NTSTATUS {
    if tls_free(index) != 0 {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_PARAMETER
    }
}

pub extern "C" fn rtl_fls_alloc(_callback: PVOID, _index: *mut u32) -> NTSTATUS {
    STATUS_NOT_IMPLEMENTED
}

pub extern "C" fn rtl_fls_free(_index: u32) -> NTSTATUS {
    STATUS_NOT_IMPLEMENTED
}
