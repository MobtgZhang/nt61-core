extern crate alloc;

use std::sync::Mutex;

mod ke {
    pub mod sync {
        pub type Spinlock<T> = parking::Spinlock<T>;
        mod parking {
            use std::sync::{Mutex, MutexGuard};

            pub struct Spinlock<T>(Mutex<T>);

            impl<T> Spinlock<T> {
                pub const fn new(value: T) -> Self {
                    Self(Mutex::new(value))
                }

                pub fn lock(&self) -> MutexGuard<'_, T> {
                    self.0.lock().unwrap()
                }
            }
        }
    }
}

#[path = "../../crates/drivers/src/drivers/storage/disk.rs"]
pub mod storage_disk;
mod drivers {
    pub mod storage {
        pub use crate::storage_disk as disk;
    }
}

struct Ramdisk {
    base: *const u8,
    size: usize,
    block_size: u32,
}

unsafe impl Send for Ramdisk {}

static SYS_RAMDISK: ke::sync::Spinlock<Option<Ramdisk>> = ke::sync::Spinlock::new(None);

#[path = "../../crates/fs/src/fs/system_mirror.rs"]
mod system_mirror;

use storage_disk::{DiskBackend, DiskInfo};

const SECTOR: usize = 512;
const FIRST_SECTOR: usize = 2;
const IO_ERROR: u32 = 0xc0000001;
const UNSUPPORTED: u32 = 0xc00000bb;

struct Device {
    boot: [u8; SECTOR],
    operations: Vec<(usize, u8)>,
    flushes: usize,
    fail_flush: Option<usize>,
    fail_write: Option<usize>,
    cloned: bool,
}

static DEVICE: Mutex<Device> = Mutex::new(Device {
    boot: [0; SECTOR],
    operations: Vec::new(),
    flushes: 0,
    fail_flush: None,
    fail_write: None,
    cloned: false,
});

struct Backend;

impl DiskBackend for Backend {
    unsafe fn init(&self) {}

    fn disk_count(&self) -> usize {
        if DEVICE.lock().unwrap().cloned { 2 } else { 1 }
    }

    fn disk_read(&self, _: usize, offset: u64, length: usize, buffer: &mut [u8]) -> usize {
        assert_eq!((offset as usize, length), (FIRST_SECTOR * SECTOR, SECTOR));
        buffer.copy_from_slice(&DEVICE.lock().unwrap().boot);
        SECTOR
    }

    fn disk_write(&self, index: usize, offset: u64, length: usize, buffer: &[u8]) -> usize {
        assert_eq!((index, length), (0, SECTOR));
        let sector = offset as usize / SECTOR - FIRST_SECTOR;
        let mut state = DEVICE.lock().unwrap();
        state.operations.push((sector, buffer[0]));
        if state.fail_write == Some(sector) { 0 } else { SECTOR }
    }

    fn flush(&self, index: usize) -> bool {
        assert_eq!(index, 0);
        let mut state = DEVICE.lock().unwrap();
        state.flushes += 1;
        state.fail_flush != Some(state.flushes)
    }

    fn get_disk(&self, _: usize) -> Option<DiskInfo> {
        Some(DiskInfo { sector_count: 16 })
    }

    fn smoke_test(&self) -> bool { true }
    fn read_count(&self) -> u32 { 0 }
    fn write_count(&self) -> u32 { 0 }
}

#[test]
fn ambiguous_media_and_failed_writes_never_acknowledge_durability() {
    unsafe { storage_disk::register_backend(&Backend); }
    let mut mirror = [0u8; SECTOR * 4];
    mirror[3..11].copy_from_slice(b"NTFS    ");
    mirror[11..13].copy_from_slice(&[0, 2]);
    mirror[28..32].copy_from_slice(&(FIRST_SECTOR as u32).to_le_bytes());
    mirror[510..SECTOR].copy_from_slice(&[0x55, 0xaa]);
    mirror[SECTOR..2 * SECTOR].fill(17);
    mirror[3 * SECTOR..].fill(37);
    {
        let mut state = DEVICE.lock().unwrap();
        state.boot.copy_from_slice(&mirror[..SECTOR]);
        state.cloned = true;
    }
    {
        let mut mounted = SYS_RAMDISK.lock();
        *mounted = Some(Ramdisk { base: mirror.as_ptr(), size: mirror.len(), block_size: SECTOR as u32 });
        system_mirror::reset(mirror.len());
        system_mirror::mark(SECTOR, 1);
        system_mirror::mark(3 * SECTOR, 1);
    }
    assert_eq!(system_mirror::flush(), Err(UNSUPPORTED));
    {
        let mut state = DEVICE.lock().unwrap();
        assert!(state.operations.is_empty());
        assert_eq!(state.flushes, 0);
        state.cloned = false;
        state.fail_flush = Some(1);
    }
    assert_eq!(system_mirror::flush(), Err(UNSUPPORTED));
    {
        let mut state = DEVICE.lock().unwrap();
        assert!(state.operations.is_empty());
        state.fail_write = Some(3);
    }
    assert_eq!(system_mirror::flush(), Err(IO_ERROR));
    {
        let mut state = DEVICE.lock().unwrap();
        assert_eq!(state.operations, [(1, 17), (3, 37)]);
        state.operations.clear();
        state.fail_write = None;
        state.fail_flush = Some(state.flushes + 2);
    }
    assert_eq!(system_mirror::flush(), Err(IO_ERROR));
    {
        let mut state = DEVICE.lock().unwrap();
        assert_eq!(state.operations, [(1, 17), (3, 37)]);
        state.operations.clear();
        state.fail_flush = None;
    }
    assert_eq!(system_mirror::flush(), Ok(()));
    assert_eq!(DEVICE.lock().unwrap().operations, [(1, 17), (3, 37)]);
    assert_eq!(system_mirror::flush(), Ok(()));
    assert_eq!(DEVICE.lock().unwrap().operations, [(1, 17), (3, 37)]);
    *SYS_RAMDISK.lock() = None;
}
