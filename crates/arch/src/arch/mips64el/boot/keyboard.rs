use core::arch::asm;

use super::{
    efi::{BootServices, InputKey, LOADER_DATA},
    FIRMWARE_RAM_ALIAS, LOW_RAM_END, PAGE, UNCACHED,
};

const PCI: usize = UNCACHED | 0x1a04_8000;
const BAR: u32 = 0x7f01_0000;
const MMIO: usize = UNCACHED | BAR as usize;
const BAR_SIZE: usize = 0x4000;
const MAX_QUEUE: u16 = 64;
const AVAIL: usize = 0x400;
const USED: usize = 0x500;
const EVENTS: usize = 0x800;

struct Capability {
    address: usize,
    length: usize,
    multiplier: usize,
}

pub struct Keyboard<'a> {
    boot: &'a BootServices,
    firmware_page: u64,
    ring: usize,
    common: usize,
    notify: usize,
    size: u16,
    next: u16,
    avail: u16,
}

impl<'a> Keyboard<'a> {
    /// Opens the dedicated QEMU PCI keyboard at 00:09.0, if present.
    ///
    /// # Safety
    /// Boot Services must stay active until the returned keyboard is dropped.
    pub unsafe fn open(boot: &'a BootServices) -> Option<Self> {
        if read::<u32>(PCI) != 0x1052_1af4 || read::<u16>(PCI + 6) & 0x10 == 0 {
            return None;
        }
        let common = capability(1, 56)?.address;
        let notify = capability(2, 2)?;
        let old_command = read::<u16>(PCI + 4);
        write(PCI + 4, old_command & !7);
        write(PCI + 0x20, BAR);
        write(PCI + 0x24, 0u32);
        write(PCI + 4, (old_command & !1) | 0x406);

        let setup = (|| {
            write(common + 20, 0u8);
            write(common + 20, 3u8);
            write(common, 1u32);
            if read::<u32>(common + 4) & 1 == 0 {
                return None;
            }
            write(common + 8, 0u32);
            write(common + 12, 0u32);
            write(common + 8, 1u32);
            write(common + 12, 1u32);
            write(common + 20, 11u8);
            if read::<u8>(common + 20) != 11 {
                return None;
            }
            write(common + 22, 0u16);
            let size = read::<u16>(common + 24).min(MAX_QUEUE);
            if !size.is_power_of_two() {
                return None;
            }
            let offset = usize::from(read::<u16>(common + 30)).checked_mul(notify.multiplier)?;
            if offset % 2 != 0 || offset.checked_add(2)? > notify.length {
                return None;
            }
            let mut firmware_page = 0;
            if (boot.allocate_pages)(0, LOADER_DATA, 1, &mut firmware_page) != 0 {
                return None;
            }
            let Some(physical) = firmware_page
                .checked_sub(FIRMWARE_RAM_ALIAS)
                .filter(|&address| address < LOW_RAM_END && address % PAGE == 0)
            else {
                (boot.free_pages)(firmware_page, 1);
                return None;
            };
            let ring = UNCACHED | physical as usize;
            core::ptr::write_bytes(ring as *mut u8, 0, PAGE as usize);
            write(ring + AVAIL, 1u16);
            for index in 0..size {
                let index_offset = usize::from(index);
                let desc = ring + index_offset * 16;
                write(desc, physical + (EVENTS + index_offset * 8) as u64);
                write(desc + 8, 8u32);
                write(desc + 12, 2u16);
                write(ring + AVAIL + 4 + index_offset * 2, index);
            }
            write(ring + AVAIL + 2, size);
            write(common + 24, size);
            write_address(common + 32, physical);
            write_address(common + 40, physical + AVAIL as u64);
            write_address(common + 48, physical + USED as u64);
            barrier();
            write(common + 28, 1u16);
            write(common + 20, 15u8);
            let notify = notify.address + offset;
            write(notify, 0u16);
            Some(Self {
                boot,
                firmware_page,
                ring,
                common,
                notify,
                size,
                next: 0,
                avail: size,
            })
        })();
        if setup.is_none() {
            write(common + 20, 0u8);
            write(PCI + 4, old_command & !7);
        }
        setup
    }

    pub fn read_key(&mut self) -> Option<InputKey> {
        unsafe {
            let pending = read::<u16>(self.ring + USED + 2).wrapping_sub(self.next);
            if pending > self.size {
                return None;
            }
            barrier();
            for _ in 0..pending {
                let slot = usize::from(self.next & (self.size - 1));
                let used = self.ring + USED + 4 + slot * 8;
                let id = read::<u32>(used);
                self.next = self.next.wrapping_add(1);
                if id >= u32::from(self.size) {
                    continue;
                }
                let event = self.ring + EVENTS + id as usize * 8;
                let key = if read::<u32>(used + 4) == 8
                    && read::<u16>(event) == 1
                    && read::<u32>(event + 4) == 1
                {
                    Some(scan_key(read::<u16>(event + 2)))
                } else {
                    None
                };
                let slot = usize::from(self.avail & (self.size - 1));
                write(self.ring + AVAIL + 4 + slot * 2, id as u16);
                self.avail = self.avail.wrapping_add(1);
                barrier();
                write(self.ring + AVAIL + 2, self.avail);
                barrier();
                write(self.notify, 0u16);
                if key.is_some() {
                    return key;
                }
            }
            None
        }
    }
}

impl Drop for Keyboard<'_> {
    fn drop(&mut self) {
        unsafe {
            write(self.common + 20, 0u8);
            let stopped = read::<u8>(self.common + 20) == 0;
            write(PCI + 4, read::<u16>(PCI + 4) & !7);
            if stopped {
                (self.boot.free_pages)(self.firmware_page, 1);
            }
        }
    }
}

unsafe fn capability(kind: u8, required: usize) -> Option<Capability> {
    let mut offset = usize::from(read::<u8>(PCI + 0x34));
    for _ in 0..48 {
        if !(0x40..=0xf0).contains(&offset) || offset % 4 != 0 {
            return None;
        }
        let cap = PCI + offset;
        let size = if kind == 2 { 20 } else { 16 };
        if read::<u8>(cap) == 9
            && read::<u8>(cap + 3) == kind
            && usize::from(read::<u8>(cap + 2)) >= size
            && offset + size <= 256
            && read::<u8>(cap + 4) == 4
        {
            let start = read::<u32>(cap + 8) as usize;
            let length = read::<u32>(cap + 12) as usize;
            if start % 4 != 0 || length < required || start.checked_add(length)? > BAR_SIZE {
                return None;
            }
            let multiplier = if kind == 2 {
                read::<u32>(cap + 16) as usize
            } else {
                0
            };
            return Some(Capability {
                address: MMIO + start,
                length,
                multiplier,
            });
        }
        offset = usize::from(read::<u8>(cap + 1));
    }
    None
}

fn scan_key(code: u16) -> InputKey {
    let (scan, unicode) = match code {
        1 => (0x17, 0),
        15 => (0, 9),
        28 | 96 => (0, 13),
        66 => (0x12, 0),
        103 => (1, 0),
        108 => (2, 0),
        _ => (0, 0),
    };
    InputKey { scan, unicode }
}

unsafe fn write_address(register: usize, address: u64) {
    write(register, address as u32);
    write(register + 4, (address >> 32) as u32);
}

unsafe fn read<Value>(address: usize) -> Value {
    (address as *const Value).read_volatile()
}

unsafe fn write<Value>(address: usize, value: Value) {
    (address as *mut Value).write_volatile(value);
}

unsafe fn barrier() {
    asm!("sync", options(nostack));
}
