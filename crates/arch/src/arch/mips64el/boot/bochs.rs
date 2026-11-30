use core::ptr;

use super::UNCACHED;

pub const WIDTH: u32 = 1024;
pub const HEIGHT: u32 = 768;

const PCI_CONFIG: usize = UNCACHED | 0x1a04_0000;
pub const VIDEO_RAM: usize = 0x7e00_0000;
const VIDEO_REGS: usize = 0x7f00_0000;
const INDEX_PORT: usize = UNCACHED | VIDEO_REGS | 0x500;

pub struct Display;

impl Display {
    pub unsafe fn is_active() -> bool {
        let config = PCI_CONFIG as *const u32;
        config.read_volatile() == 0x1111_1234
            && config.add(1).cast::<u16>().read_volatile() & 2 != 0
            && config.add(4).read_volatile() & !0xf == VIDEO_RAM as u32
            && config.add(6).read_volatile() & !0xf == VIDEO_REGS as u32
            && Self::read_register(1) == WIDTH as u16
            && Self::read_register(2) == HEIGHT as u16
            && Self::read_register(3) == 32
            && Self::read_register(4) & 0x41 == 0x41
            && Self::read_register(6) == WIDTH as u16
            && Self::read_register(8) == 0
            && Self::read_register(9) == 0
    }

    pub unsafe fn open() -> Option<Self> {
        let config = PCI_CONFIG as *mut u32;
        if config.read_volatile() != 0x1111_1234 || config.add(2).read_volatile() >> 16 != 0x0380 {
            return None;
        }
        let command = config.add(1).cast::<u16>();
        let old = command.read_volatile();
        command.write_volatile(old & !2);
        config.add(4).write_volatile(VIDEO_RAM as u32);
        config.add(6).write_volatile(VIDEO_REGS as u32);
        command.write_volatile(old | 2);

        if !(0xb0c0..=0xb0c5).contains(&(INDEX_PORT as *const u16).read_volatile()) {
            command.write_volatile(old & !2);
            return None;
        }
        Self::register(4, 0);
        Self::register(1, WIDTH as u16);
        Self::register(2, HEIGHT as u16);
        Self::register(3, 32);
        Self::register(6, WIDTH as u16);
        Self::register(8, 0);
        Self::register(9, 0);
        Self::register(4, 0x41);
        Some(Self)
    }

    unsafe fn register(index: usize, value: u16) {
        ((INDEX_PORT as *mut u16).add(index)).write_volatile(value);
    }

    unsafe fn read_register(index: usize) -> u16 {
        ((INDEX_PORT as *const u16).add(index)).read_volatile()
    }

    pub fn present(&mut self, pixels: &[u32]) {
        assert_eq!(pixels.len(), (WIDTH * HEIGHT) as usize);
        let framebuffer = (UNCACHED | VIDEO_RAM) as *mut u32;
        for (offset, &pixel) in pixels.iter().enumerate() {
            unsafe { ptr::write_volatile(framebuffer.add(offset), pixel) };
        }
    }
}
