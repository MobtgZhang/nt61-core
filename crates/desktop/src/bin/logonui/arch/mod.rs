#[cfg(target_arch = "x86_64")]
#[allow(dead_code)]
pub mod x86_64;

#[cfg(target_arch = "x86_64")]
pub use x86_64::*;

#[cfg(target_arch = "aarch64")]
#[allow(dead_code)]
pub mod aarch64;

#[cfg(target_arch = "aarch64")]
pub use aarch64::*;

#[cfg(target_arch = "riscv64")]
#[allow(dead_code)]
pub mod riscv64;

#[cfg(target_arch = "riscv64")]
pub use riscv64::*;

#[cfg(target_arch = "loongarch64")]
#[allow(dead_code)]
pub mod loongarch64;

#[cfg(target_arch = "loongarch64")]
pub use loongarch64::*;

#[cfg(target_arch = "mips64")]
#[path = "../../../mips64el_syscall.rs"]
#[allow(dead_code)]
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

/// Monotonic milliseconds shared with the shell animation clock.
pub fn ticks() -> u64 {
    syscall5(0x0307, 0, 0, 0, 0, 0)
}
