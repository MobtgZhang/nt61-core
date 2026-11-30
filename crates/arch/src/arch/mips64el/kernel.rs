#[path = "serial.rs"]
pub mod serial;
#[path = "syscall.rs"]
pub mod syscall;
#[path = "paging.rs"]
pub mod paging;
#[path = "timer.rs"]
pub mod timer;
#[path = "trap.rs"]
pub mod trap;
#[path = "context.rs"]
pub mod context;
#[path = "percpu.rs"]
mod percpu;
#[path = "smp.rs"]
pub mod smp;
#[path = "platform.rs"]
pub mod platform;
const _BOOT_LINKER_SCRIPT: &[u8] = include_bytes!("boot/kernel.ld");

pub(crate) static QEMU_VIRT_BOOT: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

pub const QEMU_PCIE_ECAM: (u64, u64) = (0x1a00_0000, 0x0200_0000);

pub mod keyboard {
    pub fn init() {}

    pub fn try_read_byte() -> Option<u8> {
        crate::hal::common::keyboard_unified::try_read_byte()
    }

    pub fn peek() -> bool {
        crate::hal::common::keyboard_unified::peek()
    }

    pub fn poll() {
        crate::hal::common::keyboard_unified::poll();
    }
}

pub fn interrupts_enabled() -> bool {
    let status: u64;
    unsafe {
        core::arch::asm!("dmfc0 {status}, $12", status = out(reg) status, options(nomem, nostack));
    }
    status & 7 == 1
}
