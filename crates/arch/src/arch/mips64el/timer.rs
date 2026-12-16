use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

pub const FREQUENCY: u64 = 100_000_000;
const INTERVAL: u32 = (FREQUENCY / 1000) as u32;
struct Counter {
    extended: AtomicU64,
    initial: AtomicU64,
    offset: AtomicU64,
}

impl Counter {
    const fn new() -> Self {
        Self {
            extended: AtomicU64::new(0),
            initial: AtomicU64::new(0),
            offset: AtomicU64::new(0),
        }
    }
}

static COUNTERS: [Counter; super::smp::MAX_CPUS] = [const { Counter::new() }; super::smp::MAX_CPUS];
static NOW: AtomicU64 = AtomicU64::new(0);
static BSP_CLOCK_SAMPLE_MS: AtomicU64 = AtomicU64::new(u64::MAX);

fn count() -> u32 {
    let count: u32;
    unsafe { asm!("mfc0 {count}, $9", count = out(reg) count, options(nomem, nostack)) };
    count
}

pub fn read_counter() -> u64 {
    let counter = &COUNTERS[super::smp::current_cpu()];
    let mut previous = counter.extended.load(Ordering::Relaxed);
    loop {
        let sample = count();
        let elapsed = u64::from(sample.wrapping_sub(previous as u32));
        let extended = previous + elapsed;
        match counter.extended.compare_exchange_weak(
            previous,
            extended,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => {
                let elapsed = extended.saturating_sub(counter.initial.load(Ordering::Relaxed));
                let now = counter.offset.load(Ordering::Relaxed) + elapsed;
                return NOW.fetch_max(now, Ordering::Relaxed).max(now);
            }
            Err(current) => previous = current,
        }
    }
}

fn arm() {
    let next = count().wrapping_add(INTERVAL);
    unsafe { asm!("mtc0 {next}, $11", "ehb", next = in(reg) next, options(nostack)) };
}

pub fn init() {
    let counter = &COUNTERS[super::smp::current_cpu()];
    let initial = u64::from(count());
    counter.extended.store(initial, Ordering::Relaxed);
    counter.initial.store(initial, Ordering::Relaxed);
    counter
        .offset
        .store(NOW.load(Ordering::Relaxed), Ordering::Relaxed);
    arm();
}

pub fn on_interrupt() {
    arm();
    read_counter();
}

pub fn start_kernel_clock() {
    BSP_CLOCK_SAMPLE_MS.store(get_system_time_ms(), Ordering::Release);
}

pub fn advance_kernel_clock() {
    if super::smp::current_cpu() != 0 {
        return;
    }
    let previous = BSP_CLOCK_SAMPLE_MS.load(Ordering::Acquire);
    if previous == u64::MAX {
        return;
    }
    let now = get_system_time_ms();
    let elapsed = now.saturating_sub(previous);
    if elapsed != 0 {
        BSP_CLOCK_SAMPLE_MS.store(now, Ordering::Relaxed);
        crate::ke::time::advance_ticks(elapsed);
        crate::libs::ntdll::file::tick_timers();
    }
}

pub fn get_ticks() -> u64 {
    read_counter()
}

pub fn get_system_time_ms() -> u64 {
    read_counter() / (FREQUENCY / 1000)
}

pub fn get_system_time_us() -> u64 {
    read_counter() / (FREQUENCY / 1_000_000)
}

pub fn increment_ticks() {
    read_counter();
}
