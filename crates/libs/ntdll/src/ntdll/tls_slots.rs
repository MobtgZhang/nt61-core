//! Dynamic TLS data for a single process, with storage owned by each thread.

use alloc::vec::Vec;
use nt61_abi::{ERROR_INVALID_PARAMETER, ERROR_NOT_ENOUGH_MEMORY};

pub(super) const SLOT_COUNT: usize = 1088;

struct ThreadTls {
    tid: u64,
    values: Vec<usize>,
}

pub(super) struct ProcessTls {
    pub(super) pid: u64,
    allocated: [u64; SLOT_COUNT / 64],
    threads: Vec<ThreadTls>,
}

impl ProcessTls {
    pub(super) fn new(pid: u64) -> Self {
        Self {
            pid,
            allocated: [0; SLOT_COUNT / 64],
            threads: Vec::new(),
        }
    }

    pub(super) fn alloc(&mut self, tid: u64) -> Option<u32> {
        let (word_index, word) = self
            .allocated
            .iter_mut()
            .enumerate()
            .find(|(_, word)| **word != u64::MAX)?;
        let bit = word.trailing_ones();
        *word |= 1 << bit;
        let index = word_index * 64 + bit as usize;
        if let Some(value) = self
            .threads
            .iter_mut()
            .find(|thread| thread.tid == tid)
            .and_then(|thread| thread.values.get_mut(index))
        {
            *value = 0;
        }
        Some(index as u32)
    }

    fn contains(&self, index: usize) -> bool {
        self.allocated
            .get(index / 64)
            .is_some_and(|word| word & (1 << (index % 64)) != 0)
    }

    pub(super) fn free(&mut self, index: usize) -> bool {
        if !self.contains(index) {
            return false;
        }
        self.allocated[index / 64] &= !(1 << (index % 64));
        for thread in &mut self.threads {
            if let Some(value) = thread.values.get_mut(index) {
                *value = 0;
            }
        }
        true
    }

    pub(super) fn remove_thread(&mut self, tid: u64) {
        self.threads.retain(|thread| thread.tid != tid);
    }

    pub(super) fn get(&self, tid: u64, index: usize) -> Option<usize> {
        if index >= SLOT_COUNT {
            return None;
        }
        Some(
            self.threads
                .iter()
                .find(|thread| thread.tid == tid)
                .and_then(|thread| thread.values.get(index))
                .copied()
                .unwrap_or_default(),
        )
    }

    pub(super) fn set(&mut self, tid: u64, index: usize, value: usize) -> Result<(), u32> {
        if index >= SLOT_COUNT {
            return Err(ERROR_INVALID_PARAMETER);
        }
        let position = match self.threads.iter().position(|thread| thread.tid == tid) {
            Some(position) => position,
            None => {
                self.threads
                    .try_reserve(1)
                    .map_err(|_| ERROR_NOT_ENOUGH_MEMORY)?;
                self.threads.push(ThreadTls {
                    tid,
                    values: Vec::new(),
                });
                self.threads.len() - 1
            }
        };
        let values = &mut self.threads[position].values;
        if index >= values.len() {
            values
                .try_reserve(index + 1 - values.len())
                .map_err(|_| ERROR_NOT_ENOUGH_MEMORY)?;
            values.resize(index + 1, 0);
        }
        values[index] = value;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_indices_thread_values_and_reuse_are_isolated() {
        let mut first = ProcessTls::new(10);
        let mut second = ProcessTls::new(20);
        assert_ne!(first.pid, second.pid);
        for index in 0..SLOT_COUNT as u32 {
            assert_eq!(first.alloc(1), Some(index));
        }
        assert_eq!(first.alloc(1), None);
        assert_eq!(second.alloc(1), Some(0));
        assert_eq!(second.get(1, 64), Some(0));
        assert_eq!(second.get(1, SLOT_COUNT), None);
        assert!(second.set(1, SLOT_COUNT, 1).is_err());
        for index in [0, 64, SLOT_COUNT - 1] {
            first.set(1, index, usize::MAX).unwrap();
            first.set(2, index, 5).unwrap();
            assert_eq!(first.get(1, index), Some(usize::MAX));
            assert_eq!(first.get(2, index), Some(5));
            assert_eq!(first.get(3, index), Some(0));
            first.remove_thread(1);
            assert_eq!(first.get(1, index), Some(0));
            assert_eq!(first.get(2, index), Some(5));
            assert!(first.free(index));
            assert!(!first.free(index));
            assert_eq!(first.alloc(1), Some(index as u32));
            assert_eq!(first.get(2, index), Some(0));
        }
    }

    #[test]
    fn unallocated_slots_are_thread_local_and_allocation_clears_the_calling_thread() {
        let mut process = ProcessTls::new(10);
        assert!(!process.free(0));
        process.set(1, 0, 9).unwrap();
        process.set(1, 1087, 7).unwrap();
        assert_eq!(process.get(2, 0), Some(0));
        assert_eq!(process.get(1, 0), Some(9));
        assert_eq!(process.alloc(1), Some(0));
        assert_eq!(process.get(1, 0), Some(0));
        assert_eq!(process.get(1, 1087), Some(7));
    }
}
