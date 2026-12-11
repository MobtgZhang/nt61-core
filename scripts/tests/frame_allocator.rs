//! Host regression tests for the kernel's actual buddy allocator.
//! Run: rustc --edition 2021 --test scripts/tests/frame_allocator.rs -o /tmp/nt61-frame-tests && /tmp/nt61-frame-tests
#![allow(dead_code)]
#[macro_export]
macro_rules! boot_debug_println { ($($arg:tt)*) => {}; }
mod ke { pub mod sync {
    pub struct Spinlock<T>(std::sync::Mutex<T>);
    unsafe impl<T> Sync for Spinlock<T> {}
    impl<T> Spinlock<T> {
        pub const fn new(value: T) -> Self { Self(std::sync::Mutex::new(value)) }
        pub fn lock(&self) -> std::sync::MutexGuard<'_, T> { self.0.lock().unwrap() }
    }
}}
mod hal { pub mod serial {
    pub fn write_string(_: &str) {}
    pub fn write_hex_u64(_: u64) {}
}}
mod mm {
    pub mod constants { pub const PAGE_SIZE: u64 = 4096; }
    pub mod pfn {
        pub fn frame_sync_claim(_:u64,_:u64)->bool { true }
        pub fn frame_sync_is_initialized() -> bool { false }
        pub fn frame_sync_reserve(_: u64) -> bool { true }
        pub fn frame_sync_release(_: u64) {}
        pub fn reference_pfn(_: u64) -> bool { true }
        pub fn dereference_pfn(_: u64) -> bool { true }
    }
    pub use crate::frame_impl as frame;
}
#[path = "../../crates/ntoskrnl/src/mm/frame.rs"]
pub mod frame_impl;
#[test]
fn allocations_never_overlap_and_free_coalesces() {
    let mut allocator = mm::frame::BuddyAllocator::new();
    let mut storage = vec![0u64; 4096 * 8];
    unsafe { allocator.init(0x100000, 4096 * 4096, storage.as_mut_ptr().cast(), storage.len() * 8); }
    let large = allocator.allocate(1024).unwrap();
    let mut small = Vec::new();
    while let Some(page) = allocator.allocate(1) {
        assert!(page < large || page >= large + 1024 * 4096);
        assert!(!small.contains(&page));
        small.push(page);
    }
    assert_eq!(small.len(), 3072);
    for page in small { allocator.free(page, 1); }
    allocator.free(large, 1024);
    assert_eq!(allocator.allocate(4096), Some(0x100000));
    assert_eq!(allocator.allocate(1), None);
}
#[test]
fn firmware_holes_leave_other_pages_allocatable() {
    mm::frame::init_with_range(0x80000000, 16 * 1024 * 1024);
    mm::frame::reserve_range(0x80000000 + 1024 * 4096, 1024 * 4096);
    let mut count = 0;
    while let Some(page) = mm::frame::allocate_frame() {
        assert!(page < 0x80400000 || page >= 0x80800000);
        count += 1;
    }
    assert_eq!(count, 3072);
}

#[test]
fn oversized_requests_fail_without_consuming_frames() {
    let mut allocator = mm::frame::BuddyAllocator::new();
    let mut storage = vec![0u64; 4096 * 8];
    unsafe { allocator.init(0x100000, 4096 * 4096, storage.as_mut_ptr().cast(), storage.len() * 8); }
    assert_eq!(allocator.allocate(4097), None);
    assert_eq!(allocator.allocate(1 << 22), None);
    assert_eq!(allocator.free_count(), 4096);
    let first = allocator.allocate(3).unwrap();
    let second = allocator.allocate(4).unwrap();
    assert!(first + 4 * 4096 <= second || second + 4 * 4096 <= first);
    assert_eq!(allocator.free_count(), 4088);
}
