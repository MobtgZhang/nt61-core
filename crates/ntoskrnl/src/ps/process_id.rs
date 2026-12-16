use core::sync::atomic::{AtomicU64, Ordering};

pub(super) const FIRST_DYNAMIC_PID: u64 = 0x2000;
const LAST_DYNAMIC_PID: u64 = i32::MAX as u64;

pub(super) fn allocate(next: &AtomicU64) -> Option<u64> {
    next.try_update(Ordering::Relaxed, Ordering::Relaxed, |pid| {
        (pid <= LAST_DYNAMIC_PID).then(|| pid + 1)
    })
    .ok()
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    #[test]
    fn dynamic_ids_do_not_wrap() {
        let next = AtomicU64::new(LAST_DYNAMIC_PID - 1);
        assert_eq!(allocate(&next), Some(LAST_DYNAMIC_PID - 1));
        assert_eq!(allocate(&next), Some(LAST_DYNAMIC_PID));
        assert_eq!(allocate(&next), None);
        assert_eq!(allocate(&next), None);
    }

    #[test]
    fn concurrent_creators_receive_distinct_ids() {
        let next = AtomicU64::new(FIRST_DYNAMIC_PID);
        let mut ids: Vec<_> = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        (0..128)
                            .map(|_| allocate(&next).unwrap())
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            workers
                .into_iter()
                .flat_map(|worker| worker.join().unwrap())
                .collect()
        });
        ids.sort_unstable();
        assert!(ids
            .into_iter()
            .eq(FIRST_DYNAMIC_PID..FIRST_DYNAMIC_PID + 512));
    }
}
