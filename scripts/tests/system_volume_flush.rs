extern crate alloc;
extern crate self as nt61_boot_types;

#[path = "../../crates/boot-types/src/ntfs.rs"]
pub mod ntfs;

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
    bytes: Vec<u8>,
    durable: Vec<u8>,
    flushes: usize,
    fail_flush: Option<usize>,
    fail_write: Option<usize>,
    write_through: bool,
    cloned: bool,
}

static DEVICE: Mutex<Device> = Mutex::new(Device {
    boot: [0; SECTOR],
    operations: Vec::new(),
    bytes: Vec::new(),
    durable: Vec::new(),
    flushes: 0,
    fail_flush: None,
    fail_write: None,
    write_through: false,
    cloned: false,
});

struct Backend;

impl DiskBackend for Backend {
    unsafe fn init(&self) {}

    fn disk_count(&self) -> usize {
        if DEVICE.lock().unwrap().cloned { 2 } else { 1 }
    }

    fn disk_read(&self, _: usize, offset: u64, length: usize, buffer: &mut [u8]) -> usize {
        assert_eq!(length, SECTOR);
        let state = DEVICE.lock().unwrap();
        let start = offset as usize - FIRST_SECTOR * SECTOR;
        buffer.copy_from_slice(&state.bytes[start..start + SECTOR]);
        SECTOR
    }

    fn disk_write(&self, index: usize, offset: u64, length: usize, buffer: &[u8]) -> usize {
        assert_eq!((index, length), (0, SECTOR));
        let sector = offset as usize / SECTOR - FIRST_SECTOR;
        let mut state = DEVICE.lock().unwrap();
        let value = if sector == 7 || sector == 23 { buffer[90] } else { buffer[0] };
        state.operations.push((sector, value));
        if state.fail_write == Some(state.operations.len()) {
            return 0;
        }
        state.bytes[sector * SECTOR..(sector + 1) * SECTOR].copy_from_slice(buffer);
        if state.write_through {
            state.durable[sector * SECTOR..(sector + 1) * SECTOR].copy_from_slice(buffer);
        }
        SECTOR
    }

    fn flush(&self, index: usize) -> bool {
        assert_eq!(index, 0);
        let mut state = DEVICE.lock().unwrap();
        state.flushes += 1;
        if state.fail_flush == Some(state.flushes) {
            return false;
        }
        state.durable = state.bytes.clone();
        true
    }

    fn get_disk(&self, _: usize) -> Option<DiskInfo> {
        Some(DiskInfo { sector_count: 34 })
    }

    fn smoke_test(&self) -> bool { true }
    fn read_count(&self) -> u32 { 0 }
    fn write_count(&self) -> u32 { 0 }
}

#[test]
fn ambiguous_media_and_failed_writes_never_acknowledge_durability() {
    unsafe { storage_disk::register_backend(&Backend); }
    let mut mirror = [0u8; SECTOR * 32];
    mirror[3..11].copy_from_slice(b"NTFS    ");
    mirror[11..13].copy_from_slice(&[0, 2]);
    mirror[13] = 1;
    mirror[40..48].copy_from_slice(&32u64.to_le_bytes());
    mirror[48..56].copy_from_slice(&4u64.to_le_bytes());
    mirror[56..64].copy_from_slice(&20u64.to_le_bytes());
    mirror[64] = (-9i8) as u8;
    let profile = ntfs::SYSTEM_MIRROR_PROFILE_OFFSET;
    mirror[profile..profile + ntfs::SYSTEM_MIRROR_PROFILE.len()].copy_from_slice(&ntfs::SYSTEM_MIRROR_PROFILE);
    mirror[28..32].copy_from_slice(&(FIRST_SECTOR as u32).to_le_bytes());
    mirror[510..SECTOR].copy_from_slice(&[0x55, 0xaa]);
    mirror.copy_within(..SECTOR, 31 * SECTOR);
    mirror[SECTOR..2 * SECTOR].fill(17);
    mirror[3 * SECTOR..4 * SECTOR].fill(37);
    for sector in [7, 23] {
        let record = &mut mirror[sector * SECTOR..(sector + 1) * SECTOR];
        record[..4].copy_from_slice(b"FILE");
        record[4..8].copy_from_slice(&[48, 0, 2, 0]);
        record[20] = 56;
        record[22] = 1;
        record[24] = 100;
        record[48] = 1;
        record[56] = 0x70;
        record[60] = 40;
        record[72] = 12;
        record[76] = 24;
        record[80..92].copy_from_slice(&ntfs::CLEAN_VOLUME_INFORMATION);
        record[96..100].fill(0xff);
        record[510] = 1;
        assert_eq!(ntfs::writeback_dirty_flag(record), Some(90));
    }
    let primary = 7 * SECTOR;
    let mirror_record = 23 * SECTOR;
    mirror.copy_within(primary..primary + SECTOR, mirror_record);
    {
        let mut state = DEVICE.lock().unwrap();
        state.boot.copy_from_slice(&mirror[..SECTOR]);
        state.bytes = mirror.to_vec();
        state.durable = mirror.to_vec();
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
        state.fail_write = Some(4);
    }
    assert_eq!(system_mirror::flush(), Err(IO_ERROR));
    {
        let mut state = DEVICE.lock().unwrap();
        assert_eq!(state.operations, [(7, 1), (23, 1), (1, 17), (3, 37)]);
        assert_eq!(state.durable[7 * SECTOR + 90], 1);
        assert_eq!(state.durable[23 * SECTOR + 90], 1);
        state.operations.clear();
        state.fail_write = None;
        state.fail_flush = Some(state.flushes + 4);
    }
    assert_eq!(system_mirror::flush(), Err(IO_ERROR));
    {
        let mut state = DEVICE.lock().unwrap();
        assert_eq!(state.operations, [(7, 1), (23, 1), (1, 17), (3, 37)]);
        state.operations.clear();
        state.fail_flush = None;
    }
    assert_eq!(system_mirror::flush(), Ok(()));
    let complete = [(7, 1), (23, 1), (1, 17), (3, 37), (23, 0), (7, 0)];
    assert_eq!(DEVICE.lock().unwrap().operations, complete);
    assert_eq!(system_mirror::flush(), Ok(()));
    assert_eq!(DEVICE.lock().unwrap().operations, complete);
    for (write_through, fail_write) in [false, true].into_iter().flat_map(|mode| (0..=6).map(move |nth| (mode, nth))) {
        for fail_flush in 0..=6 {
            {
                let mut state = DEVICE.lock().unwrap();
                state.bytes = mirror.to_vec();
                state.durable = mirror.to_vec();
                state.bytes[SECTOR..2 * SECTOR].fill(0);
                state.bytes[3 * SECTOR..4 * SECTOR].fill(0);
                state.durable = state.bytes.clone();
                state.operations.clear();
                state.flushes = 0;
                state.fail_write = (fail_write > 0).then_some(fail_write);
                state.fail_flush = (fail_flush > 0).then_some(fail_flush);
                state.write_through = write_through;
            }
            system_mirror::reset(mirror.len());
            system_mirror::mark(SECTOR, 1);
            system_mirror::mark(3 * SECTOR, 1);
            let outcome = system_mirror::flush();
            {
                let mut state = DEVICE.lock().unwrap();
                let primary = &state.durable[7 * SECTOR..8 * SECTOR];
                let mirror_record = &state.durable[23 * SECTOR..24 * SECTOR];
                let reboot_writable = ntfs::clean_writeback_pair(primary, mirror_record).is_some();
                let persisted_data = (state.durable[SECTOR] == 17 && state.durable[3 * SECTOR] == 37)
                    || (state.durable[SECTOR] == 0 && state.durable[3 * SECTOR] == 0);
                assert!(persisted_data || !reboot_writable, "crash left a writable partial volume");
                assert!(!outcome.is_ok() || reboot_writable, "successful flush did not leave a clean volume");
                if state.operations.iter().any(|&(sector, _)| sector == 1 || sector == 3) {
                    let committed = state.durable[SECTOR] == 17 && state.durable[3 * SECTOR] == 37;
                    assert!(committed || state.durable[7 * SECTOR + 90] == 1);
                }
                assert_eq!(outcome.is_ok(), fail_write == 0 && fail_flush == 0);
                state.fail_write = None;
                state.fail_flush = None;
            }
            assert_eq!(system_mirror::flush(), Ok(()));
            assert_eq!(DEVICE.lock().unwrap().durable, mirror);
        }
    }
    {
        let mut state = DEVICE.lock().unwrap();
        state.bytes[7 * SECTOR + 90] = 1;
        state.operations.clear();
    }
    system_mirror::reset(mirror.len());
    system_mirror::mark(SECTOR, 1);
    assert_eq!(system_mirror::flush(), Err(UNSUPPORTED));
    assert!(DEVICE.lock().unwrap().operations.is_empty());
    *SYS_RAMDISK.lock() = None;
}
