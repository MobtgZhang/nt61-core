//! LoongArch64 trap / exception dispatch.
//!
//! Phase 1 of the LA64 plan introduces the high-level dispatch
//! routine that runs after `loongarch64_exception` (in `idt.rs`)
//! has saved the trap frame. We map the LoongArch `ESTAT.ExcCode`
//! field onto a `TrapKind` enum and dispatch:
//!
//! * `Syscall`     — branch into `syscall::dispatch_syscall`.
//! * `PageFault`   — currently a panic; Phase 2 will wire this into
//!                    the page-fault handler in `mm::vas`.
//! * `IllegalInst`,
//!   `AddressError`,
//!   `Breakpoint`,
//!   `Other`       — panic with diagnostic info.
//!
//! The trap frame layout must match the order in which
//! `loongarch64_exception` saves registers. See `arch::loongarch64::idt`
//! for the layout.

use core::arch::asm;

/// Exception code values from the LoongArch `ESTAT` register.
///
/// Reference: LoongArch Reference Manual, Volume 1, §7.4
/// ("Exception Status Register"). Only the subset used by this
/// kernel is enumerated.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapKind {
    Int = 0,
    PageInvalidLoad = 1,
    PageInvalidStore = 2,
    PageInvalidFetch = 3,
    PageModified = 4,
    PageNotReadable = 5,
    PageNotExecutable = 6,
    PagePrivilegeError = 7,
    AddressErrorFetch = 8,
    AddressErrorLoad = 9,
    BoundaryCheck = 10,
    Syscall = 11,
    Breakpoint = 12,
    IllegalInstruction = 13,
    PrivilegedInstruction = 14,
    FloatingPointDisabled = 15,
    Vector128Disabled = 16,
    Vector256Disabled = 17,
    FloatingPointException = 18,
    WatchpointFetch = 19,
    DebugBreakpoint = 26,
    Other(u32),
}

impl From<u32> for TrapKind {
    fn from(code: u32) -> Self {
        match code {
            0 => TrapKind::Int,
            1 => TrapKind::PageInvalidLoad,
            2 => TrapKind::PageInvalidStore,
            3 => TrapKind::PageInvalidFetch,
            4 => TrapKind::PageModified,
            5 => TrapKind::PageNotReadable,
            6 => TrapKind::PageNotExecutable,
            7 => TrapKind::PagePrivilegeError,
            8 => TrapKind::AddressErrorFetch,
            9 => TrapKind::AddressErrorLoad,
            10 => TrapKind::BoundaryCheck,
            11 => TrapKind::Syscall,
            12 => TrapKind::Breakpoint,
            13 => TrapKind::IllegalInstruction,
            14 => TrapKind::PrivilegedInstruction,
            15 => TrapKind::FloatingPointDisabled,
            16 => TrapKind::Vector128Disabled,
            17 => TrapKind::Vector256Disabled,
            18 => TrapKind::FloatingPointException,
            19 => TrapKind::WatchpointFetch,
            26 => TrapKind::DebugBreakpoint,
            other => TrapKind::Other(other),
        }
    }
}

/// Complete exception context, including the return CSRs and FPU state.
/// The offsets are shared with the assembly entry in `idt.rs`.
#[repr(C)]
#[derive(Debug, Default)]
pub struct TrapFrame {
    pub ra: u64,
    pub tp: u64,
    pub s: [u64; 9], // s0..s8
    pub fp: u64,
    pub a: [u64; 8], // a0..a7
    pub t: [u64; 8], // t0..t7
    /// User-mode stack pointer saved by the EENTRY stub.
    pub sp: u64,
    pub t8: u64,
    pub r21: u64,
    pub era: u64,
    pub prmd: u64,
    pub euen: u64,
    pub badv: u64,
    pub estat: u64,
    pub fpr: [u64; 32],
    pub fcsr: u64,
    pub fcc: [u8; 8],
}

const _: () = {
    assert!(core::mem::offset_of!(TrapFrame, sp) == 224);
    assert!(core::mem::offset_of!(TrapFrame, era) == 248);
    assert!(core::mem::offset_of!(TrapFrame, fpr) == 288);
    assert!(core::mem::offset_of!(TrapFrame, fcsr) == 544);
    assert!(core::mem::offset_of!(TrapFrame, fcc) == 552);
    assert!(core::mem::size_of::<TrapFrame>() == 560);
};

/// Address-error / page-fault information extracted from the
/// `BADV` (Bad Virtual Address) CSR.
#[derive(Debug, Clone, Copy)]
pub struct FaultInfo {
    pub badv: u64,
    pub is_write: bool,
    pub is_instruction: bool,
}

/// read ESTAT (Exception Status) CSR (0x5).
///
/// CSR number per the LoongArch Reference Manual Vol. 1 §6.2:
/// 0x0 CRMD, 0x1 PRMD, 0x2 EUEN, 0x3 MISC, 0x4 ECFG, 0x5 ESTAT,
/// 0x6 ERA, 0x7 BADV, 0x8 BADI, 0xC EENTRY.
#[inline(always)]
pub fn read_estat() -> u32 {
    let v: u32;
    unsafe {
        asm!("csrrd {0}, 0x5", out(reg) v, options(nostack));
    }
    v
}

/// read ERA (Exception Return Address) CSR (0x6).
#[inline(always)]
pub fn read_era() -> u64 {
    let v: u64;
    unsafe {
        asm!("csrrd {0}, 0x6", out(reg) v, options(nostack));
    }
    v
}

/// read BADV (Bad Virtual Address) CSR (0x7).
#[inline(always)]
pub fn read_badv() -> u64 {
    let v: u64;
    unsafe {
        asm!("csrrd {0}, 0x7", out(reg) v, options(nostack));
    }
    v
}

/// Read PRMD: PPLV in bits 1:0 and PIE in bit 2.
#[inline(always)]
pub fn read_prmd() -> u32 {
    let v: u32;
    unsafe {
        asm!("csrrd {0}, 0x1", out(reg) v, options(nostack));
    }
    v
}

/// Top-level trap dispatcher invoked from `handle_trap` in
/// `arch::loongarch64::idt`. We read ESTAT to determine the cause,
/// branch accordingly, and return whether the trap was handled.
///
/// For Phase 1, only `TrapKind::Syscall` is meaningfully routed;
/// the rest either panic or print a diagnostic via the (disabled)
/// `kprintln!` to keep the build small.
#[no_mangle]
pub extern "C" fn trap_dispatch(frame: *mut TrapFrame) {
    // SAFETY: the assembly entry supplies a live, uniquely owned frame.
    let context = unsafe { &mut *frame };
    let estat = context.estat as u32;
    let exc_code = (estat >> 16) & 0x3F;
    let kind: TrapKind = exc_code.into();

    match kind {
        TrapKind::Syscall => {
            // Syscall numbers arrive in $a7 (per Linux/LA convention);
            // arguments in $a0..$a5. We hand them off to the syscall
            // module which fills in $a0 with the return value and
            // patches the trap frame so the saved ERA advances past
            // the syscall instruction (we don't actually replay it).
            let from_user = context.prmd & 3 == 3;
            if from_user {
                crate::arch::enable_interrupts();
            }
            unsafe {
                crate::arch::loongarch64::syscall::dispatch_syscall(frame);
            }
            if from_user {
                crate::arch::disable_interrupts();
            }
        }
        TrapKind::PageInvalidFetch
        | TrapKind::PageInvalidLoad
        | TrapKind::PageInvalidStore
        | TrapKind::PageModified
        | TrapKind::PageNotReadable
        | TrapKind::PageNotExecutable => {
            let badv = context.badv;
            // PME (code 4): store to a V=1/W=0 page. PNR (5) / PNX (6):
            // read/fetch denied by the extended permission bits. Route
            // all of them into the generic access-fault handler so
            // COW, demand-zero, and permission diagnostics behave the
            // same as for the PIL/PIS/PIF codes.
            let is_write = matches!(kind, TrapKind::PageInvalidStore | TrapKind::PageModified);
            let is_inst = matches!(
                kind,
                TrapKind::PageInvalidFetch | TrapKind::PageNotExecutable
            );
            let access = crate::mm::access_fault::AccessFlags {
                read: !is_write && !is_inst,
                write: is_write,
                execute: is_inst,
                user: context.prmd & 3 == 3,
                reserved_bit: false,
                instruction_fetch: is_inst,
            };
            if matches!(
                crate::mm::access_fault::handle(badv, access),
                crate::mm::access_fault::FaultStatus::Handled
            ) {
                return;
            }
            panic!(
                "LA64 page fault @ {:#x} (write={}, inst={})",
                badv, is_write, is_inst
            );
        }
        TrapKind::IllegalInstruction => {
            let era = context.era;
            panic!("LA64 illegal instruction @ ERA={:#x}", era);
        }
        TrapKind::Breakpoint => {
            context.era = context.era.wrapping_add(4);
        }
        TrapKind::Int => {
            let is = estat & 0x7FFF; // IS[14:0]
                                     // Acknowledge the hardware IPI line before participating in the
                                     // architecture-independent rendezvous. IS[1] is a software IRQ.
            if (u64::from(is) & super::ipi::INTERRUPT_BIT) != 0 {
                crate::arch::loongarch64::interrupt::clear_ipi();
                crate::ke::tlb_shootdown::handle_shootdown_interrupt();
            }

            // IS[2] is the QEMU virt EXTIOI UART line.  Drain the unified
            // keyboard ring and clear only the per-core line; clearing the
            // device-level ISR here would lose coalesced input.
            if (is & (1 << 2)) != 0 {
                crate::hal::common::keyboard_unified::serial_rx_irq();
                crate::arch::loongarch64::pic::core_ack(2);
            }

            // IS[11] is the constant-timer tick. It must be cleared via
            // TICLR (CSR 0x44) bit 0 — otherwise the interrupt stays
            // pending and the CPU re-enters the handler immediately
            // after `ertn`, producing an interrupt storm that looks
            // exactly like a silent boot hang.
            if (is & (1 << 11)) != 0 {
                unsafe {
                    core::arch::asm!(
                        "li.d {v}, 1",
                        "csrwr {v}, 0x44", // TICLR: clear timer tick
                        v = out(reg) _,
                        options(nostack),
                    );
                }
                crate::ke::timer::tick();
                crate::ke::scheduler::tick_with_mode(context.prmd & 3 != 0);
                crate::ke::psss::psss_tick();
                crate::ke::scheduler::dispatch_pending_reschedule();
            }
        }
        _ => {
            let era = context.era;
            panic!(
                "LA64 unhandled trap: {:?} (ESTAT={:#x}) @ ERA={:#x}",
                kind, estat, era
            );
        }
    }
}
