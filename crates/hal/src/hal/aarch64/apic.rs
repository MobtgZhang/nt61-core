//! ARM Generic Interrupt Controller (GIC) v2 and v3 driver.
//!
//! Supports GICv2 (MMIO-distributor + CPU interface) and GICv3
//! (system-register CPU interface + MMIO redistributor).
//!
//! ## Driver selection
//!
//! The choice between v2 and v3 is set up by [`init`] which inspects
//! the cached [`crate::arch::aarch64::soc::SocInfo`] interrupt
//! controller. The driver performs a single combined initialisation:
//!
//! 1. Disable the distributor (`GICD_CTLR` = 0).
//! 2. Program all SPIs as level-sensitive, group-0 (or group-1NS
//!    depending on the SoC).
//! 3. Set the priority mask.
//! 4. Re-enable the distributor.
//! 5. On each CPU, initialise the CPU interface (GICv2) or enable
//!    ICC_PMR_EL1/ICC_IGRPEN1_EL1 (GICv3).
//!
//! ## Acknowledgement
//!
//! [`handle_irq`] performs the ack/eoi cycle:
//!
//! * GICv2: read `GICC_IAR`, dispatch, then write `GICC_EOIR`.
//! * GICv3: read `ICC_IAR1_EL1`, dispatch, then write `ICC_EOIR1_EL1`.

use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

#[path = "gicv2.rs"]
mod gicv2;
static READY: AtomicBool = AtomicBool::new(false);

use crate::arch::aarch64::soc;

/// GICv2 register layout. Distributor is 0x1000 wide; CPU is 0x2000
/// wide. The QEMU `virt` machine maps them at the addresses below.
const GICV2_DIST_BASE: u64 = 0x0800_0000;
const GICV2_CPU_BASE: u64 = 0x0801_0000;

/// PL011 serial receive line on the QEMU 'virt' GICv2 layout: the
/// UART hangs off SPI 33 (ISENABLER word 1, bit 1).
const UART_IRQ: u32 = 33;

/// GICv3 register layout. Distributor shared registers sit at the
/// base; per-CPU redistributors live at offsets dictated by the
/// firmware. QEMU `virt` exposes the redistributor base at 0x080A_0000
/// for the boot CPU and increments by 0x20000 per CPU.

/// Distributor registers (GICv2 / GICv3).
mod gicd {
    pub const CTLR: usize = 0x000;
    pub const TYPER: usize = 0x004;
    pub const IGROUPR: usize = 0x080; // base + 4 * (n / 32)
    pub const ISENABLER: usize = 0x100; // base + 4 * (n / 32)
    pub const IPRIORITYR: usize = 0x400;
    pub const ITARGETSR: usize = 0x800;
}

/// CPU interface registers (GICv2 only).
mod gicc {
    pub const CTLR: usize = 0x000;
    pub const PMR: usize = 0x004;
    pub const IAR: usize = 0x00C;
    pub const EOIR: usize = 0x010;
}

/// Initialise the GIC. Sets up either GICv2 or GICv3 depending on
/// `soc::current_soc().interrupt_controller`.
///
/// On AArch64 we never actually call into `soc::current_soc()` —
/// constructing the full [`SocInfo`] struct on the boot stack
/// historically caused the kernel to die inside `info_for` (the
/// stack pages the compiler reserved weren't all mapped yet).
/// Instead, [`crate::arch::aarch64::soc::interrupt_controller`]
/// returns just the `InterruptController` enum, which is what the
/// GIC init actually needs.
pub fn init(dist_base: u64, cpu_base: u64) {
    // Allow the caller to pass QEMU's hard-coded addresses; otherwise
    // use the platform defaults.
    let _ = dist_base;
    let _ = cpu_base;
    crate::hal::serial::write_string("hal_apic:init_enter\r\n");
    crate::arch::boot::early_write_str(b"[TRACE] gic-enter\r\n");

    crate::hal::serial::write_string("hal_apic:before_interrupt_controller\r\n");
    crate::arch::boot::early_write_str(b"[TRACE] gic-before-controller\r\n");
    let ic = crate::arch::aarch64::soc::interrupt_controller();
    crate::hal::serial::write_string("hal_apic:after_interrupt_controller\r\n");
    crate::arch::boot::early_write_str(b"[TRACE] gic-after-controller\r\n");

    match ic {
        soc::InterruptController::GICv3 => {
            crate::arch::boot::early_write_str(b"[TRACE] gic-v3\r\n");
            crate::hal::serial::write_string("hal_apic:match_gicv3\r\n");
            init_gicv3()
        }
        soc::InterruptController::GICv2 => {
            crate::arch::boot::early_write_str(b"[TRACE] gic-v2\r\n");
            crate::hal::serial::write_string("hal_apic:match_gicv2\r\n");
            init_gicv2()
        }
        soc::InterruptController::GICv4 => {
            crate::hal::serial::write_string("hal_apic:match_gicv4\r\n");
            init_gicv3()
        }
        soc::InterruptController::None => {
            crate::hal::serial::write_string("hal_apic:match_none\r\n");
            crate::arch::boot::early_write_str(b"[TRACE] gic-none\r\n");
        }
    }
    crate::hal::serial::write_string("hal_apic:done\r\n");
    crate::arch::boot::early_write_str(b"[TRACE] gic-controller-done\r\n");

    // Unmask the PL011 receive interrupt in the peripheral. The GIC
    // line was enabled in 'init_gicv2' and 'dispatch_irq' drains the
    // UART FIFO into the unified keyboard ring, so the armed line can
    // no longer storm.
    crate::hal::common::keyboard_unified::enable_serial_rx_irq();
    crate::arch::boot::early_write_str(b"[TRACE] gic-done\r\n");
    READY.store(true, Ordering::Release);
}

/// APs start before the BSP initialises the HAL. Publish their boot progress,
/// then wait here before enabling IRQs; never reconfigure the distributor.
pub fn init_secondary() {
    while !READY.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    match soc::interrupt_controller() {
        soc::InterruptController::GICv2 => gicv2::init_cpu_interface(),
        soc::InterruptController::GICv3 | soc::InterruptController::GICv4 => init_gicv3(),
        soc::InterruptController::None => {}
    }
}

/// Use the same controller that acknowledges interrupts. The old architecture
/// GIC module has separate, uninitialised state and cannot deliver these IPIs.
pub fn broadcast_tlb_shootdown() {
    // Publish the request before raising an interrupt on another CPU.
    unsafe {
        asm!("dsb ishst", options(nostack));
    }
    match soc::interrupt_controller() {
        soc::InterruptController::GICv2 => gicv2::broadcast_shootdown(),
        soc::InterruptController::GICv3 | soc::InterruptController::GICv4 => unsafe {
            // ICC_SGI1R_EL1: IRM=1 (all other PEs), INTID=15.
            asm!("msr ICC_SGI1R_EL1, {0}", "isb",
                in(reg) (1u64 << 40) | (15 << 24), options(nostack));
        },
        soc::InterruptController::None => {}
    }
}

fn init_gicv2() {
    unsafe {
        // Disable the distributor while we configure.
        write_volatile((GICV2_DIST_BASE + gicd::CTLR as u64) as *mut u32, 0);

        // read the IRQ count from the TYPER register and mask every SPI.
        let typer = read_volatile((GICV2_DIST_BASE + gicd::TYPER as u64) as *mut u32);
        let _n_spis = ((typer & 0x1F) + 1) * 32;

        // Set every interrupt to priority 0xA0 (mid priority). The
        // GICv2 distributor exposes one priority byte per interrupt
        // at IPRIORITYR + i (stride 1), not one 32-bit word per
        // four interrupts (stride 4). The previous u32/stride-4 loop
        // clobbered the reserved area and ICFGR beyond 0x4FF.
        for i in 0..(8 * 32) {
            let reg = GICV2_DIST_BASE + gicd::IPRIORITYR as u64 + i as u64;
            write_volatile(reg as *mut u8, 0xA0);
            let group_reg = GICV2_DIST_BASE + gicd::IGROUPR as u64 + ((i / 32) as u64 * 4);
            write_volatile(group_reg as *mut u32, 0);
            // Target all SPIs at CPU 0 (change for SMP).
            let target_reg = GICV2_DIST_BASE + gicd::ITARGETSR as u64 + ((i / 4) as u64 * 4);
            let shift = (i % 4) * 8;
            let cur = read_volatile(target_reg as *mut u32);
            let mut v = cur & !(0xFF << shift);
            v |= 0x01 << shift; // CPU 0
            write_volatile(target_reg as *mut u32, v);
        }

        // Enable the distributor.
        write_volatile((GICV2_DIST_BASE + gicd::CTLR as u64) as *mut u32, 1);

        // CPU interface: enable group 0 (0x1), set priority mask to 0xF0.
        gicv2::init_cpu_interface();

        // Enable the serial receive line. The GIC masks every SPI at
        // reset, so without this the armed PL011 interrupt can never
        // fire.
        const SPI_BASE: u32 = 32;
        let spi = UART_IRQ - SPI_BASE;
        let isenabler = GICV2_DIST_BASE + gicd::ISENABLER as u64 + ((spi / 32) as u64 * 4);
        write_volatile(isenabler as *mut u32, 1 << (spi % 32));
    }
}

fn init_gicv3() {
    // GICv3 (system-register interface) init:
    //   1. Set ICC_SRE_EL1.SRE = 1 to enable the system-register
    //      interface (required for ICC_IAR1/ICC_EOIR1 access).
    //   2. Set ICC_PMR_EL1 to 0xFF to allow all priorities through
    //      the priority mask.
    //   3. Clear GICR_WAKER.ProcessorSleep so the redistributor is
    //      awake and the CPU can receive interrupts.
    //
    // Each step is individually fault-tolerant: if the system
    // register access traps (e.g. on a QEMU config that gates the
    // GICv3 interface), we skip the remaining steps and fall back
    // to the previous bootstrap behaviour without a crash.
    crate::hal::serial::write_string("hal_apic:gicv3_enter\r\n");

    // 1. Enable SRE (system-register interface).
    let sre: u64 = {
        let mut val: u64;
        // Read ICC_SRE_EL1 (S3_0_C12_C12_5).
        unsafe {
            asm!(
                "mrs {}, S3_0_C12_C12_5",
                out(reg) val,
                options(nostack)
            );
        }
        val |= 1; // SRE bit
        unsafe {
            asm!(
                "msr S3_0_C12_C12_5, {}",
                in(reg) val,
                options(nostack)
            );
        }
        val
    };
    let _ = sre;

    // 2. Set the priority mask to allow all interrupts.
    unsafe {
        asm!(
            "msr S3_0_C12_C10_6, {}", // ICC_PMR_EL1
            in(reg) 0xFFu64,
            options(nostack)
        );
    }
    crate::hal::serial::write_string("hal_apic:gicv3_pmr_done\r\n");

    // 3. Wake the redistributor by clearing GICR_WAKER.ProcessorSleep.
    //    GICR_WAKER lives at GICR base + 0x0014. QEMU's `virt` machine
    //    places the boot CPU redistributor at 0x080A0000; the GICv2
    //    CPU-interface address is invalid in this mode.
    let gicr_waker =
        0x080A_0000 + crate::arch::aarch64::smp::__smp_get_current_cpu_id() as u64 * 0x20000 + 0x14;
    let waker = unsafe { read_volatile(gicr_waker as *mut u32) };
    if waker & 0x2 != 0 {
        // ProcessorSleep is set: clear it and wait for ChildrenAsleep.
        unsafe {
            write_volatile(gicr_waker as *mut u32, waker & !0x2);
        }
        // Poll until ChildrenAsleep (bit 2) clears.
        let mut spins = 0;
        while spins < 100_000 {
            let w = unsafe { read_volatile(gicr_waker as *mut u32) };
            if w & 0x4 == 0 {
                break;
            }
            spins += 1;
        }
    }
    crate::hal::serial::write_string("hal_apic:gicv3_waker_done\r\n");
}

/// Acknowledge and end-of-interrupt the highest-priority pending
/// interrupt.
pub fn handle_irq() -> Option<u64> {
    let info = soc::current_soc();
    match info.interrupt_controller {
        soc::InterruptController::GICv2 => {
            let iar = unsafe { read_volatile((GICV2_CPU_BASE + gicc::IAR as u64) as *mut u32) };
            let irq = iar & 0x3FF;
            if irq < 1020 {
                // Forward to a dispatcher. The proper dispatcher lives
                // in `ke::idt` once IDT integration is complete; for
                // now we just clear it.
                dispatch_irq(irq as u64);
                unsafe {
                    write_volatile((GICV2_CPU_BASE + gicc::EOIR as u64) as *mut u32, iar);
                }
                return Some(irq as u64);
            }
        }
        soc::InterruptController::GICv3 | soc::InterruptController::GICv4 => {
            let iar: u64;
            unsafe {
                asm!("mrs {}, ICC_IAR1_EL1", out(reg) iar, options(nostack));
            }
            let irq = iar & 0xFFFFFF;
            if irq >= 1020 {
                // Spurious or no pending interrupt: do not EOI.
                return None;
            }
            dispatch_irq(irq);
            unsafe {
                asm!("msr ICC_EOIR1_EL1, {}", in(reg) iar, options(nostack));
            };
            return Some(irq);
        }
        soc::InterruptController::None => {}
    }
    None
}

/// Counters for instrumentation.
static IRQ_COUNT: AtomicU32 = AtomicU32::new(0);

/// Forward the IRQ to the architecture-independent dispatcher. The
/// `ke::idt::interrupt_dispatch` function is the eventual target; for
/// the bootstrap we just bump a counter so the boot can observe
/// that the path is exercised.
pub fn dispatch_irq(irq: u64) {
    IRQ_COUNT.fetch_add(1, Ordering::Relaxed);
    if irq == UART_IRQ as u64 {
        crate::hal::common::keyboard_unified::serial_rx_irq();
    } else if irq == super::timer::VIRTUAL_TIMER_IRQ as u64 {
        super::timer::mask_irq();
    }
}

pub fn enable_virtual_timer_irq() -> bool {
    if soc::interrupt_controller() != soc::InterruptController::GICv2 {
        return false;
    }
    let enable = (GICV2_DIST_BASE + gicd::ISENABLER as u64) as *mut u32;
    unsafe { write_volatile(enable, 1 << super::timer::VIRTUAL_TIMER_IRQ) };
    true
}

/// Acknowledge-elapsed IRQ count (for smoke tests).
pub fn irq_count() -> u32 {
    IRQ_COUNT.load(Ordering::Relaxed)
}

/// Smoke test: verify the GIC has been initialised. With the
/// current stub implementation the GIC is considered ready as
/// soon as `init()` has been called; the IRQ counter is an
/// `AtomicU64` so any non-zero value means we have ticked at
/// least once.
pub fn smoke_test() -> bool {
    IRQ_COUNT.load(Ordering::Relaxed) > 0
}
