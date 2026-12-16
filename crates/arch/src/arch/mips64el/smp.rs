use core::arch::{asm, global_asm};
use core::sync::atomic::{fence, AtomicBool, AtomicU32, Ordering};

pub const MAX_CPUS: usize = 4;
const IPI_BASE: u64 = 0x3ff0_1000;
const IPI_STATUS: usize = 0;
const IPI_ENABLE: usize = 4;
const IPI_SET: usize = 8;
const IPI_CLEAR: usize = 12;
const MAIL_ENTRY: usize = 0x20;
const MAIL_STACK: usize = 0x28;
const MAIL_GP: usize = 0x30;
const MAIL_ARGUMENT: usize = 0x38;
const SHOOTDOWN: u32 = 1;
const RESCHEDULE: u32 = 2;
const STACK_BYTES: usize = 64 * 1024;

#[repr(C, align(16))]
struct Stack([u8; STACK_BYTES]);

static mut STACKS: [Stack; MAX_CPUS - 1] = [const { Stack([0; STACK_BYTES]) }; MAX_CPUS - 1];
static ONLINE: AtomicU32 = AtomicU32::new(1);
static FIRMWARE_CPUS: AtomicU32 = AtomicU32::new(1);
static REVERSED_IPI: AtomicBool = AtomicBool::new(false);
static SHOOTDOWN_IPI_CPUS: AtomicU32 = AtomicU32::new(0);
static DISPATCH_STARTED: AtomicU32 = AtomicU32::new(0);
static DISPATCH_DONE: AtomicU32 = AtomicU32::new(0);
static DISPATCH_LOCK: crate::ke::sync::Spinlock<u32> = crate::ke::sync::Spinlock::new(0);
const DISPATCH_ROUNDS: u32 = 256;

global_asm!(
    ".text",
    ".set push",
    ".set noreorder",
    ".option pic0",
    ".globl nt61_mips64el_secondary_start",
    "nt61_mips64el_secondary_start:",
    "di",
    "ehb",
    "dla $25, nt61_mips64el_secondary_entry",
    "jr $25",
    "move $4, $5",
    ".set pop",
);

extern "C" {
    fn nt61_mips64el_secondary_start();
}

pub fn current_cpu() -> usize {
    let ebase: u32;
    unsafe { asm!("mfc0 {ebase}, $15, 1", ebase = out(reg) ebase, options(nomem, nostack)) };
    (ebase & 0x3ff) as usize
}

fn register(cpu: usize, offset: usize) -> *mut u32 {
    (super::paging::io_alias(IPI_BASE) as usize + cpu * 0x100 + offset) as *mut u32
}

fn write(cpu: usize, offset: usize, value: u32) {
    unsafe { register(cpu, offset).write_volatile(value) };
}

fn write_mail(cpu: usize, offset: usize, value: u64) {
    write(cpu, offset, value as u32);
    write(cpu, offset + 4, (value >> 32) as u32);
}

fn ipi_slot(cpu: usize) -> usize {
    if REVERSED_IPI.load(Ordering::Relaxed) {
        FIRMWARE_CPUS.load(Ordering::Relaxed) as usize - 1 - cpu
    } else {
        cpu
    }
}

fn probe_ipi_route(count: usize) {
    for (slot, reversed) in [(0, false), (count - 1, true)] {
        write(slot, IPI_CLEAR, u32::MAX);
        write(slot, IPI_ENABLE, RESCHEDULE);
        write(slot, IPI_SET, RESCHEDULE);
        fence(Ordering::SeqCst);
        let pending = (0..1024).any(|_| super::trap::ipi_pending());
        write(slot, IPI_CLEAR, RESCHEDULE);
        write(slot, IPI_ENABLE, 0);
        if pending {
            REVERSED_IPI.store(reversed, Ordering::Relaxed);
            return;
        }
    }
    panic!("MIPS64EL boot CPU did not receive an IPI on either controller route");
}

fn init_ipi(cpu: usize) {
    let slot = ipi_slot(cpu);
    write(slot, IPI_CLEAR, u32::MAX);
    write(slot, IPI_ENABLE, SHOOTDOWN | RESCHEDULE);
    super::trap::enable_ipi_interrupt();
}

pub fn send_reschedule(cpu: usize) {
    if cpu != current_cpu() && cpu < __smp_cpu_count() as usize {
        fence(Ordering::SeqCst);
        write(ipi_slot(cpu), IPI_SET, RESCHEDULE);
    }
}

pub fn broadcast_shootdown() {
    let current = current_cpu();
    for cpu in 0..__smp_cpu_count() as usize {
        if cpu != current {
            write(ipi_slot(cpu), IPI_SET, SHOOTDOWN);
        }
    }
}

pub fn handle_ipi() {
    let cpu = current_cpu();
    let slot = ipi_slot(cpu);
    let pending = unsafe { register(slot, IPI_STATUS).read_volatile() };
    write(slot, IPI_CLEAR, pending);
    if pending & SHOOTDOWN != 0 {
        crate::ke::tlb_shootdown::handle_shootdown_interrupt();
        SHOOTDOWN_IPI_CPUS.fetch_or(1 << cpu, Ordering::Release);
    }
    if pending & RESCHEDULE != 0 {
        crate::ke::scheduler::request_reschedule(cpu);
    }
}

#[no_mangle]
pub extern "Rust" fn __smp_cpu_count() -> u32 {
    ONLINE.load(Ordering::Acquire)
}

#[no_mangle]
pub extern "Rust" fn __smp_get_current_cpu_id() -> u32 {
    current_cpu() as u32
}

#[no_mangle]
pub extern "Rust" fn __smp_boot_secondary(root_pfn: u64) {
    let count = FIRMWARE_CPUS.load(Ordering::Relaxed) as usize;
    crate::hal::serial::write_string_always(&alloc::format!("[SMP] enumerated={count}\r\n"));
    if count == 1 {
        return;
    }
    crate::ke::scheduler::init_smp(count as u32);
    probe_ipi_route(count);
    init_ipi(0);
    for cpu in 1..count {
        super::paging::set_secondary_root(cpu, root_pfn);
        let stack = core::ptr::addr_of_mut!(STACKS).cast::<Stack>();
        let stack_top = unsafe { stack.add(cpu) } as u64;
        let physical = super::paging::direct_phys(stack_top).expect("AP stack in KSEG0");
        write_mail(cpu, MAIL_STACK, physical);
        write_mail(cpu, MAIL_GP, 0);
        write_mail(cpu, MAIL_ARGUMENT, cpu as u64);
        fence(Ordering::SeqCst);
        write(
            cpu,
            MAIL_ENTRY,
            nt61_mips64el_secondary_start as *const () as usize as u32,
        );
        let start = super::timer::get_system_time_ms();
        while __smp_cpu_count() <= cpu as u32 {
            assert!(
                super::timer::get_system_time_ms().wrapping_sub(start) < 5000,
                "MIPS64EL CPU {cpu} did not enter the kernel"
            );
            core::hint::spin_loop();
        }
    }
}

pub fn set_firmware_cpu_count(count: u32) {
    FIRMWARE_CPUS.store(count.clamp(1, MAX_CPUS as u32), Ordering::Relaxed);
}

#[no_mangle]
extern "C" fn nt61_mips64el_secondary_entry(expected: usize) -> ! {
    let cpu = current_cpu();
    assert_eq!(cpu, expected);
    super::trap::init();
    init_ipi(cpu);
    super::trap::enable_timer_interrupt();
    crate::ke::scheduler::init_smp_this_cpu(cpu as u32);
    crate::hal::serial::write_string_always(&alloc::format!("[SMP] online cpu={cpu}\r\n"));
    ONLINE.store(cpu as u32 + 1, Ordering::Release);
    crate::ke::scheduler::idle_loop();
}

pub fn check_dispatch() {
    let count = __smp_cpu_count();
    if count < 2 {
        return;
    }
    let expected = (1 << count) - 1;
    for cpu in 1..count {
        let thread = crate::ps::thread::ps_create_system_thread_affinity(
            dispatch_worker as *const () as u64,
            u64::from(cpu),
            1 << cpu,
        );
        assert!(
            thread.success,
            "could not create SMP check worker for CPU {cpu}"
        );
    }
    dispatch_count(0, expected);
    let start = super::timer::get_system_time_ms();
    while DISPATCH_DONE.load(Ordering::Acquire) != expected {
        assert!(
            super::timer::get_system_time_ms().wrapping_sub(start) < 5000,
            "MIPS64EL SMP check workers did not complete"
        );
        core::hint::spin_loop();
    }
    let updates = *DISPATCH_LOCK.lock();
    assert_eq!(updates, count * DISPATCH_ROUNDS);
    let (completed, _) = crate::ke::tlb_shootdown::stats();
    SHOOTDOWN_IPI_CPUS.store(0, Ordering::Relaxed);
    crate::ke::tlb_shootdown::invalidate_va_all_cpus(0);
    assert!(
        crate::ke::tlb_shootdown::stats().0 > completed,
        "MIPS64EL TLB shootdown was not acknowledged"
    );
    let start = super::timer::get_system_time_ms();
    while SHOOTDOWN_IPI_CPUS.load(Ordering::Acquire) & (expected & !1) != expected & !1 {
        assert!(
            super::timer::get_system_time_ms().wrapping_sub(start) < 5000,
            "MIPS64EL TLB shootdown did not interrupt all secondary CPUs"
        );
        core::hint::spin_loop();
    }
    crate::hal::serial::write_string_always(&alloc::format!(
        "[SMP] dispatch/spinlock cpu_mask={expected:#x} updates={updates} shootdown=ok\r\n"
    ));
}

extern "C" fn dispatch_worker(expected_cpu: usize) -> ! {
    assert_eq!(current_cpu(), expected_cpu);
    dispatch_count(expected_cpu, (1 << __smp_cpu_count()) - 1);
    crate::ps::thread::ps_exit_system_thread(0)
}

fn dispatch_count(cpu: usize, expected: u32) {
    let bit = 1 << cpu;
    DISPATCH_STARTED.fetch_or(bit, Ordering::AcqRel);
    let start = super::timer::get_system_time_ms();
    while DISPATCH_STARTED.load(Ordering::Acquire) != expected {
        assert!(
            super::timer::get_system_time_ms().wrapping_sub(start) < 5000,
            "MIPS64EL SMP check workers did not reach the barrier"
        );
        core::hint::spin_loop();
    }
    for _ in 0..DISPATCH_ROUNDS {
        *DISPATCH_LOCK.lock() += 1;
    }
    DISPATCH_DONE.fetch_or(bit, Ordering::AcqRel);
}
