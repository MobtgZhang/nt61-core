//! Hardware Abstraction Layer
//
//! Provides architecture-independent hardware interfaces
//
//! # Top-level API
//
//! `init()` is the bootstrap entry point. It is called by
//! `kernel_main` during Phase 0 and re-routes to the
//! architecture-specific implementation.
//
//! `hal_init_system(loader_block)` mirrors the Windows 6.1
//! `hal.dll` `hal_init_system` entry. The OS Loader calls it
//! after the kernel and `hal.dll` are mapped.

pub mod common;
pub mod hal_export;
pub mod native_exports;

#[cfg(target_arch = "x86_64")]
pub mod x86_64;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;

#[cfg(target_arch = "loongarch64")]
pub mod loongarch64;

#[cfg(target_arch = "riscv64")]
pub mod riscv64;

#[cfg(all(target_arch = "mips64", target_endian = "little"))]
pub mod mips64el;

// Common HAL submodules
pub mod pit {
    //! Timer interface
    #[cfg(not(target_arch = "x86_64"))]
    pub use crate::hal::common::pit::*;
    #[cfg(target_arch = "x86_64")]
    pub use crate::hal::x86_64::pit::*;
}

pub mod serial {
    //! Serial interface
    #[cfg(target_arch = "aarch64")]
    pub use crate::hal::aarch64::serial::*;
    #[cfg(target_arch = "riscv64")]
    pub use crate::hal::riscv64::serial::*;
    #[cfg(target_arch = "x86_64")]
    pub use crate::hal::x86_64::serial::*;
    // LoongArch64: the canonical serial implementation lives in
    // `crate::arch::loongarch64::serial` (mirrors `crate::hal::loongarch64`
    // for the basic init/write helpers). Re-export from the arch path so
    // the `read_char` / `write_u32_hex` helpers are also visible through
    // the unified `crate::hal::serial` facade.
    #[cfg(target_arch = "loongarch64")]
    pub use crate::arch::loongarch64::serial::*;
    #[cfg(all(target_arch = "mips64", target_endian = "little"))]
    pub use crate::arch::mips64el::serial::*;

    /// Re-export the runtime serial-disable gate at the unified
    /// `hal::serial` facade so call sites don't need to know about
    /// `hal::common::serial_disable`.
    pub use crate::hal::common::serial_disable::{is_disabled, set_disabled, with_serial_unmasked};
}

pub mod io_port {
    //! I/O port interface
    #[cfg(not(target_arch = "x86_64"))]
    pub use crate::hal::common::io_port::*;
    #[cfg(target_arch = "x86_64")]
    pub use crate::hal::x86_64::io_port::*;
}

pub mod framebuffer {
    //! Framebuffer interface
    #[cfg(not(target_arch = "x86_64"))]
    pub use crate::hal::common::framebuffer::*;
    #[cfg(target_arch = "x86_64")]
    pub use crate::hal::x86_64::framebuffer::*;
}

// Architecture-specific HAL submodules. These exist only on x86_64;
// on other architectures the call sites in non-arch modules should
// route through the `arch::*` facade instead. The wrappers here keep
// the unified API discoverable from `crate::hal::*`.
pub mod pic {
    //! 8259A PIC (Programmable Interrupt Controller).
    #[cfg(target_arch = "x86_64")]
    pub use crate::hal::x86_64::pic::*;
}

pub mod cmos {
    //! CMOS / RTC (Real-Time Clock).
    #[cfg(target_arch = "x86_64")]
    pub use crate::hal::x86_64::cmos::*;
}

pub mod hpet {
    //! HPET (High Precision Event Timer).
    #[cfg(target_arch = "x86_64")]
    pub use crate::hal::x86_64::hpet::*;
}

pub mod keyboard {
    //! PS/2 keyboard controller.
    #[cfg(target_arch = "x86_64")]
    pub use crate::hal::x86_64::keyboard::*;
}

pub mod keyboard_unified {
    //! Unified keyboard input ring.
    //!
    //! x86_64 routes to the PS/2 + USB-HID implementation;
    //! aarch64 / riscv64 / loongarch64 route to the cross-arch
    //! serial (PL011 / NS16550A / 8250) + virtio-input ring.
    #[cfg(not(target_arch = "x86_64"))]
    pub use crate::hal::common::keyboard_unified::*;
    #[cfg(target_arch = "x86_64")]
    pub use crate::hal::x86_64::keyboard_unified::*;
}

pub mod text_console {
    //! Cross-architecture text console facade.
    //!
    //! The unified interface used by the SafeBootMode CMD shell,
    //! the kernel log view, and the user-facing prompt. On x86_64
    //! this routes to the canonical VGA / bootvid module; on the
    //! other architectures it routes to a serial + log-ring
    //! backend that has the same API.
    pub use crate::hal::common::text_console::*;
}

pub mod keyboard_input {
    //! Cross-architecture polled keyboard input facade.
    //!
    //! SafeBootMode runs with interrupts disabled, so the CMD
    //! shell can't rely on the keyboard ISR. Instead it polls a
    //! backend (PS/2 controller on x86_64, PL011/NS16550A UART on
    //! the other architectures) for new characters. The same
    //! API is used everywhere so the shell code is portable.
    pub use crate::hal::common::keyboard_input::*;
}

/// Initialize HAL — runs the per-architecture `init()` once.
pub fn init() {
    #[cfg(target_arch = "x86_64")]
    {
        //         // // // crate::kprintln!("  Initializing x86_64 HAL...");
        x86_64::init();
    }

    #[cfg(target_arch = "aarch64")]
    {
        crate::hal::serial::write_string("hal_mod_init:about_to_call_aarch64\r\n");
        crate::arch::boot::early_write_str(b"[TRACE] hal-mod-enter\r\n");
        aarch64::init();
    }

    #[cfg(target_arch = "riscv64")]
    {
        //         // // // crate::kprintln!("  Initializing RISC-V64 HAL...");
        riscv64::init();
    }

    #[cfg(target_arch = "loongarch64")]
    {
        //         // // // crate::kprintln!("  Initializing LoongArch64 HAL...");
        loongarch64::init();
    }
}

/// `hal_init_system` — the public `hal.dll` entry point. `loader_block`
/// is a pointer to the OS Loader's parameter block; the value is
/// opaque to us. Returns 0 on success, NTSTATUS-style negative on
/// failure.
pub fn hal_init_system(loader_block: *const u8) -> i32 {
    #[cfg(target_arch = "mips64")]
    {
        let _ = loader_block;
        crate::arch::mips64el::trap::enable_timer_interrupt();
        return 0;
    }
    #[cfg(target_arch = "x86_64")]
    {
        #[cfg(target_arch = "x86_64")]
        crate::hal::x86_64::hal_init_system(loader_block)
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = loader_block;
        crate::hal::aarch64::init();
        0
    }
    #[cfg(target_arch = "riscv64")]
    {
        let _ = loader_block;
        crate::hal::riscv64::init();
        0
    }
    #[cfg(target_arch = "loongarch64")]
    {
        let _ = loader_block;
        crate::hal::loongarch64::init();
        0
    }
}

/// `hal_initialize_processor` — per-CPU entry. Returns 0 on success.
pub fn hal_initialize_processor(cpu_id: u32, alloc_ist: bool) -> i32 {
    #[cfg(target_arch = "mips64")]
    {
        let _ = alloc_ist;
        return if cpu_id == 0 {
            0
        } else {
            0xc000_00bbu32 as i32
        };
    }
    #[cfg(target_arch = "x86_64")]
    {
        #[cfg(target_arch = "x86_64")]
        crate::hal::x86_64::hal_initialize_processor(cpu_id, alloc_ist)
    }
    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    ))]
    {
        let _ = (cpu_id, alloc_ist);
        0
    }
}

/// Shutdown hardware
pub fn shutdown() {
    crate::hal::common::shutdown();
}
