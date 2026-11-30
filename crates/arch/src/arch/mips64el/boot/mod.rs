#[cfg(all(target_arch = "mips64", target_endian = "little"))]
pub mod bochs;
#[cfg(all(target_arch = "mips64", target_endian = "little"))]
pub mod efi;
pub mod elf;
#[cfg(all(target_arch = "mips64", target_endian = "little"))]
pub mod keyboard;
pub mod memory_map;
pub mod pe;
#[cfg(all(target_arch = "mips64", target_endian = "little"))]
pub mod qemu;

pub const KSEG0: u64 = 0xffff_ffff_8000_0000;
pub const PAGE: u64 = 4096;
pub use super::platform::LOW_RAM_END;
pub const FIRMWARE_RAM_ALIAS: u64 = 0x9800_0000_0000_0000;
#[cfg(all(target_arch = "mips64", target_endian = "little"))]
const UNCACHED: usize = 0x9000_0000_0000_0000;

#[cfg(all(target_arch = "mips64", target_endian = "little"))]
#[inline]
pub unsafe fn write_virt_uart(message: &[u8]) {
    const UART: *mut u8 = 0xffff_ffff_bfe0_01e0u64 as *mut u8;
    for &byte in message {
        while UART.add(5).read_volatile() & 0x20 == 0 {
            core::hint::spin_loop();
        }
        UART.write_volatile(byte);
    }
}
