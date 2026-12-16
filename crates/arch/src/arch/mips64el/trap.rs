use crate::arch::common::percpu::{self, PerCpuArea};
use core::arch::{asm, global_asm};

global_asm!(
    include_str!("vectors.S"),
    percpu_size = const core::mem::size_of::<PerCpuArea>(),
    kernel_rsp = const core::mem::offset_of!(PerCpuArea, kernel_rsp),
);

#[repr(C)]
struct TrapFrame {
    registers: [u64; 32],
    hi: u64,
    lo: u64,
    pc: u64,
    status: u64,
    cause: u64,
    bad_va: u64,
}

const _: () = assert!(core::mem::size_of::<TrapFrame>() == 304);

extern "C" {
    static nt61_mips64el_vectors: u8;
    fn nt61_mips64el_eret(entry: u64, stack: u64, status: u64) -> !;
}

pub fn init() {
    let base = core::ptr::addr_of!(nt61_mips64el_vectors) as u32 | super::smp::current_cpu() as u32;
    unsafe {
        asm!("di", "ehb", "mtc0 {base}, $15, 1", "mtc0 $0, $6", "ehb",
             base = in(reg) base, options(nostack));
        let mut grain: u64;
        asm!("dmfc0 {grain}, $5, 1", grain = out(reg) grain, options(nomem, nostack));
        grain |= (1 << 31) | (1 << 30);
        asm!("dmtc0 {grain}, $5, 1", "ehb", grain = in(reg) grain, options(nostack));
        let status = 0xe0u32;
        asm!("mtc0 $0, $13", "mtc0 {status}, $12", "ehb",
             status = in(reg) status, options(nostack));
    }
    super::paging::flush_tlb();
    super::timer::init();
}

pub fn enable_timer_interrupt() {
    enable_interrupt_mask(1 << 15);
}

pub fn enable_ipi_interrupt() {
    enable_interrupt_mask(1 << 14);
}

pub fn ipi_pending() -> bool {
    let cause: u32;
    unsafe { asm!("mfc0 {cause}, $13", cause = out(reg) cause, options(nomem, nostack)) };
    cause & (1 << 14) != 0
}

fn enable_interrupt_mask(mask: u32) {
    let status: u32;
    unsafe {
        asm!("mfc0 {status}, $12", status = out(reg) status, options(nomem, nostack));
        let status = status | mask;
        asm!("mtc0 {status}, $12", "ehb", status = in(reg) status, options(nostack));
    }
}

pub unsafe fn enter_user(entry: u64, stack: u64) -> ! {
    crate::arch::disable_interrupts();
    super::paging::flush_tlb();
    let current = percpu::get_current_thread();
    let kernel_stack = current
        .as_ref()
        .map_or(0, |thread| thread.kthread.kernel_stack);
    percpu::set_kernel_stack(kernel_stack);
    let interrupts = if crate::arch::common::smp::cpu_count() > 1 {
        0xc000
    } else {
        0x8000
    };
    nt61_mips64el_eret(entry, stack, interrupts | 0xf3)
}

#[no_mangle]
extern "C" fn nt61_mips64el_exception(frame: &mut TrapFrame) {
    let user = frame.status & 0x18 == 0x10;
    let exception = (frame.cause >> 2) & 31;
    if matches!(exception, 1..=3 | 20) {
        let write = matches!(exception, 1 | 3);
        let execute = exception == 20;
        if super::paging::refill(frame.bad_va, user, write, execute)
            || (user
                && matches!(exception, 2 | 3)
                && !execute
                && super::paging::commit_image_zero(frame.bad_va)
                && super::paging::refill(frame.bad_va, user, write, execute))
        {
            return;
        }
    }
    if exception == 0 {
        if frame.cause & frame.status & (1 << 14) != 0 {
            super::smp::handle_ipi();
        }
        if frame.cause & (1 << 30) != 0 {
            super::timer::on_interrupt();
            crate::ke::tlb_shootdown::lazy_flush_if_pending();
            super::timer::advance_kernel_clock();
            if user {
                crate::ke::scheduler::tick_user_on_mips();
            }
        }
        if user && percpu::try_get_current().is_some_and(|area| area.kernel_rsp != 0) {
            crate::ke::scheduler::dispatch_pending_reschedule();
        }
        return;
    }
    if exception == 8 && user && frame.cause & (1 << 31) == 0 {
        unsafe {
            let number = frame.registers[2] as u32;
            frame.registers[2] =
                super::syscall::dispatch_desktop(number, frame.registers[4..9].try_into().unwrap())
                    .unwrap_or_else(|| {
                        if let Some(service) =
                            nt61_abi::thread_bridge::ThreadService::from_number(u64::from(number))
                        {
                            return crate::libs::ntdll::tls::dispatch(
                                service,
                                frame.registers[4],
                                frame.registers[5],
                            );
                        }
                        let status = crate::ke::ssdt_common::dispatch_syscall_with_stack(
                            number as usize,
                            core::array::from_fn(|index| frame.registers[4 + index] as usize),
                            crate::ke::ssdt_common::INTEGER_REGISTER_ARGUMENTS,
                            frame.registers[29] as usize,
                        );
                        status as i32 as i64 as u64
                    });
        }
        frame.pc += 4;
        return;
    }
    let mut writer = SerialWriter;
    let _ = core::fmt::Write::write_fmt(
        &mut writer,
        format_args!("[MIPS64EL] unhandled exception={exception} pc={:#x} va={:#x} status={:#x} cause={:#x}\r\n",
            frame.pc, frame.bad_va, frame.status, frame.cause),
    );
    crate::arch::disable_interrupts();
    crate::arch::halt_loop();
}

struct SerialWriter;

impl core::fmt::Write for SerialWriter {
    fn write_str(&mut self, value: &str) -> core::fmt::Result {
        super::serial::write_string_always(value);
        Ok(())
    }
}
