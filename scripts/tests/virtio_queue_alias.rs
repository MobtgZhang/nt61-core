//! Run the real split ring with separate CPU and DMA views of physical RAM.
#![allow(dead_code)]
extern crate alloc;
use std::sync::Mutex;
static MEMORY: Mutex<(u64, u64, bool)> = Mutex::new((0, 0, false));
static FREED: Mutex<Option<(u64, u64)>> = Mutex::new(None);
static UNMAPPED: Mutex<Option<(u64, u64)>> = Mutex::new(None);
static TEST_LOCK: Mutex<()> = Mutex::new(());
static FAIL_MAP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
mod hal { pub mod serial {
    pub fn write_string_always(_: &str) {}
    pub fn write_hex_u64_always(_: u64) {}
}}
mod arch {
    pub fn identity_map_region(_: u64, _: u64) -> bool { true }
    pub fn read_current_page_root() -> u64 { 0 }
}
mod mm {
    pub fn allocate_pages(_: u64) -> Option<u64> { Some(super::MEMORY.lock().unwrap().0) }
    pub fn free_pages(p: u64, n: u64) { *super::FREED.lock().unwrap() = Some((p, n)); }
    pub fn virt_to_phys(p: u64) -> Option<u64> {
        let &(physical, alias, replaced) = &*super::MEMORY.lock().unwrap();
        if (alias..alias + 8192).contains(&p) { return Some(physical + p - alias); }
        if replaced && (physical..physical + 8192).contains(&p) { return Some(0x40000000 + p - physical); }
        Some(p)
    }
    pub mod syspte {
        pub fn map_io_space(_: u64, _: u64) -> Option<u64> {
            if super::super::FAIL_MAP.load(std::sync::atomic::Ordering::Relaxed) { return None; }
            Some(super::super::MEMORY.lock().unwrap().1)
        }
        pub fn release_system_ptes(p: u64, n: u64) { *super::super::UNMAPPED.lock().unwrap() = Some((p, n)); }
    }
    pub mod vas { pub fn refresh_kernel_mappings(_: u64) {} }
}
#[path="../../crates/drivers/src/drivers/virtio/queue.rs"] mod queue;

#[test]
fn user_image_cannot_replace_cpu_ring_mapping_or_dma_addresses() {
    let _test = TEST_LOCK.lock().unwrap();
    *FREED.lock().unwrap() = None;
    *UNMAPPED.lock().unwrap() = None;
    unsafe extern "C" {
        fn memfd_create(name: *const i8, flags: u32) -> i32;
        fn ftruncate(fd: i32, length: i64) -> i32;
        fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut u8;
        fn munmap(addr: *mut u8, len: usize) -> i32;
        fn close(fd: i32) -> i32;
    }
    unsafe {
        let fd = memfd_create(c"virtqueue-alias".as_ptr(), 0);
        assert!(fd >= 0);
        assert_eq!(ftruncate(fd, 8192), 0);
        let low = mmap(core::ptr::null_mut(), 8192, 3, 1, fd, 0);
        let dma = mmap(core::ptr::null_mut(), 8192, 3, 1, fd, 0);
        assert_ne!(low as isize, -1);
        assert_ne!(dma as isize, -1);
        *MEMORY.lock().unwrap() = (low as u64, dma as u64, false);
        let mut ring = queue::QueueLayout::allocate(64).unwrap();
        assert_eq!(ring.desc_physical(), Some(low as u64));
        let avail = (ring.avail_physical().unwrap() - low as u64) as usize;
        let used = (ring.used_physical().unwrap() - low as u64) as usize;
        // Replace only the CPU's old identity view, as LogonUI does when its
        // user image covers the low virtual address of this physical frame.
        assert_eq!(mmap(low, 8192, 3, 0x32, -1, 0), low);
        core::ptr::write_bytes(low, 0xa5, 8192);
        MEMORY.lock().unwrap().2 = true;
        assert_eq!(ring.desc_physical(), Some(low as u64), "device must retain original RAM");
        let mut command = [0u8; 32];
        let mut response = [0u8; 24];
        for index in 0..150u16 {
            let head = ring.add_chain(&[
                queue::QueueBuffer::new(command.as_mut_ptr(), 32, false),
                queue::QueueBuffer::new(response.as_mut_ptr(), 24, true),
            ]).unwrap();
            assert_eq!((dma.add(avail + 2) as *const u16).read_volatile(), index + 1);
            let descriptor = (dma as *const queue::Descriptor).add(head as usize).read();
            assert_eq!(descriptor.addr, command.as_ptr() as u64);
            assert_eq!(descriptor.len, 32);
            let slot = dma.add(used + 4 + (index as usize % 64) * 8) as *mut queue::UsedElement;
            slot.write_volatile(queue::UsedElement { id: head as u32, len: 24 });
            (dma.add(used + 2) as *mut u16).write_volatile(index + 1);
            assert_eq!(ring.pop_used(), Some((head, 24)));
            assert_eq!(ring.pop_used(), None);
            assert_eq!(ring.free_count(), 64);
        }
        assert!(core::slice::from_raw_parts(low, 8192).iter().all(|&b| b == 0xa5));
        drop(ring);
        assert_eq!(*FREED.lock().unwrap(), Some((low as u64, 2)));
        assert_eq!(*UNMAPPED.lock().unwrap(), Some((dma as u64, 2)));
        assert_eq!(munmap(low, 8192), 0);
        assert_eq!(munmap(dma, 8192), 0);
        assert_eq!(close(fd), 0);
    }
}

#[test]
fn missing_kernel_alias_releases_physical_allocation_without_identity_fallback() {
    let _test = TEST_LOCK.lock().unwrap();
    *MEMORY.lock().unwrap() = (0x808000, 0, false);
    *FREED.lock().unwrap() = None;
    *UNMAPPED.lock().unwrap() = None;
    FAIL_MAP.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(queue::QueueLayout::allocate(0).is_none());
    assert!(queue::QueueLayout::allocate(3).is_none());
    assert_eq!(*FREED.lock().unwrap(), None);
    assert!(queue::QueueLayout::allocate(64).is_none());
    assert_eq!(*FREED.lock().unwrap(), Some((0x808000, 2)));
    assert_eq!(*UNMAPPED.lock().unwrap(), None);
    FAIL_MAP.store(false, std::sync::atomic::Ordering::Relaxed);
}
