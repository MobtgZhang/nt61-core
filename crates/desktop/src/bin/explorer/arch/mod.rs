#[cfg(target_arch = "x86_64")]
pub mod x86_64;

#[cfg(target_arch = "x86_64")]
pub use x86_64::*;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;

#[cfg(target_arch = "aarch64")]
pub use aarch64::*;

#[cfg(target_arch = "riscv64")]
pub mod riscv64;

#[cfg(target_arch = "riscv64")]
pub use riscv64::*;

#[cfg(target_arch = "loongarch64")]
pub mod loongarch64;

#[cfg(target_arch = "loongarch64")]
pub use loongarch64::*;

#[cfg(target_arch = "mips64")]
#[path = "../../../mips64el_syscall.rs"]
mod mips64el;
#[cfg(target_arch = "mips64")]
pub use mips64el::*;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DesktopFramebufferInfo {
    pub address: u64,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub bpp: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DesktopMouseState {
    pub x: i32,
    pub y: i32,
    pub buttons: u32,
    /// Signed vertical wheel notches in this completed report.
    pub wheel: i32,
}

pub fn shell_time() -> u64 {
    syscall5(0x0306, 0, 0, 0, 0, 0)
}
pub fn shell_ticks() -> u64 {
    syscall5(0x0307, 0, 0, 0, 0, 0)
}
pub fn shell_devices() -> u64 {
    syscall5(0x0309, 0, 0, 0, 0, 0)
}
pub fn shell_audio(volume: u8, muted: bool) -> u64 {
    syscall5(0x0308, volume as usize, usize::from(muted), 0, 0, 0)
}
