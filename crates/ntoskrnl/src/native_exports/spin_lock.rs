//! WDM KSPIN_LOCK and KLOCK_QUEUE_HANDLE storage, owned by the caller.

use core::ptr::{addr_of_mut, null_mut};
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

const WAITING: usize = 1;

#[repr(C)]
struct QueueEntry {
    next: AtomicPtr<QueueEntry>,
    lock_and_wait: AtomicUsize,
}

#[repr(C)]
pub(super) struct LockQueueHandle {
    entry: QueueEntry,
    pub old_irql: u8,
}

const _: () = {
    assert!(core::mem::size_of::<LockQueueHandle>() == 0x18);
    assert!(core::mem::offset_of!(LockQueueHandle, old_irql) == 0x10);
};

pub(super) unsafe fn try_acquire(lock: *mut usize) -> bool {
    unsafe { AtomicUsize::from_ptr(lock) }
        .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
}

pub(super) unsafe fn acquire(lock: *mut usize) {
    let state = unsafe { AtomicUsize::from_ptr(lock) };
    while !unsafe { try_acquire(lock) } {
        while state.load(Ordering::Relaxed) != 0 {
            core::hint::spin_loop();
        }
    }
}

pub(super) unsafe fn release(lock: *mut usize) {
    unsafe { AtomicUsize::from_ptr(lock) }.store(0, Ordering::Release);
}

// WDM requires callers to use one acquisition discipline per lock. A queued
// spin lock contains the queue tail. Each caller's handle must stay at the same
// address until release returns.
pub(super) unsafe fn acquire_queued(lock: *mut usize, handle: *mut LockQueueHandle) {
    let entry = unsafe { addr_of_mut!((*handle).entry) };
    unsafe {
        entry.write(QueueEntry {
            next: AtomicPtr::new(null_mut()),
            lock_and_wait: AtomicUsize::new(lock as usize | WAITING),
        });
    }
    let tail = unsafe { AtomicPtr::from_ptr(lock.cast()) };
    let previous = tail.swap(entry, Ordering::AcqRel);
    let this = unsafe { &*entry };
    if previous.is_null() {
        this.lock_and_wait.store(lock as usize, Ordering::Relaxed);
    } else {
        unsafe { &*previous }.next.store(entry, Ordering::Release);
        while this.lock_and_wait.load(Ordering::Acquire) & WAITING != 0 {
            core::hint::spin_loop();
        }
    }
}

pub(super) unsafe fn release_queued(handle: *mut LockQueueHandle) {
    let entry = unsafe { addr_of_mut!((*handle).entry) };
    let this = unsafe { &*entry };
    let mut next = this.next.load(Ordering::Acquire);
    if next.is_null() {
        let lock = this.lock_and_wait.load(Ordering::Relaxed) as *mut *mut QueueEntry;
        let tail = unsafe { AtomicPtr::from_ptr(lock) };
        if tail
            .compare_exchange(entry, null_mut(), Ordering::Release, Ordering::Relaxed)
            .is_ok()
        {
            return;
        }
        // A successor claimed the tail and is still publishing its link.
        loop {
            next = this.next.load(Ordering::Acquire);
            if !next.is_null() {
                break;
            }
            core::hint::spin_loop();
        }
    }
    unsafe { &*next }
        .lock_and_wait
        .fetch_and(!WAITING, Ordering::Release);
    this.next.store(null_mut(), Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::MaybeUninit;
    use std::thread;

    #[test]
    fn try_lock_only_succeeds_when_unlocked() {
        let mut lock = 0;
        unsafe {
            assert!(try_acquire(&mut lock));
            assert!(!try_acquire(&mut lock));
            release(&mut lock);
            acquire(&mut lock);
            release(&mut lock);
        }
        assert_eq!(lock, 0);
    }

    #[test]
    fn queued_lock_serializes_contended_updates_and_releases_tail() {
        let tail = AtomicPtr::<QueueEntry>::new(null_mut());
        let total = AtomicUsize::new(0);
        let start = std::sync::Barrier::new(8);
        thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let lock = tail.as_ptr().cast();
                    let mut handle = MaybeUninit::<LockQueueHandle>::uninit();
                    start.wait();
                    for _ in 0..2_000 {
                        unsafe { acquire_queued(lock, handle.as_mut_ptr()) };
                        let count = total.load(Ordering::Relaxed);
                        total.store(count + 1, Ordering::Relaxed);
                        unsafe { release_queued(handle.as_mut_ptr()) };
                    }
                });
            }
        });
        assert!(tail.load(Ordering::Relaxed).is_null());
        assert_eq!(total.load(Ordering::Relaxed), 16_000);
    }
}
