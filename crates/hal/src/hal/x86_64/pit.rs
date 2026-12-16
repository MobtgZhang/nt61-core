//! 8253 / 8254 Programmable Interval Timer (PIT)
//
//! Three counters, six modes. The kernel uses channel 0 in mode 2
//! (rate generator) as the legacy timer interrupt source. Channel
//! 2 is connected to the PC speaker; we drive that for
//! `hal_make_beep`.

#![cfg(target_arch = "x86_64")]

use core::arch::asm;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

#[cfg(target_arch = "x86_64")]
use crate::hal::x86_64::io_port::{read_port_uchar, write_port_uchar};

/// PIT input frequency. The 8253/8254 is fed by a 1.19318 MHz
/// crystal on every PC since the original IBM PC.
pub const PIT_FREQUENCY: u64 = 1_193_180;

/// Channel 0 data port (system timer).
pub const PIT_CHANNEL0: u16 = 0x40;
/// Channel 1 data port (DRAM refresh; unused in modern systems).
pub const PIT_CHANNEL1: u16 = 0x41;
/// Channel 2 data port (PC speaker).
pub const PIT_CHANNEL2: u16 = 0x42;
/// Mode/command register.
pub const PIT_COMMAND: u16 = 0x43;

/// 8254 mode bits for the mode/command register.
pub mod mode {
    /// Channel select (bits 7..6).
    pub const SEL_CHAN0: u8 = 0b00_000_000;
    pub const SEL_CHAN1: u8 = 0b01_000_000;
    pub const SEL_CHAN2: u8 = 0b10_000_000;
    pub const READ_BACK: u8 = 0b11_000_000;
    /// Access mode (bits 5..4). 0=latch, 1=lo, 2=hi, 3=lo/hi.
    pub const ACCESS_LATCH: u8 = 0b00_000_000;
    pub const ACCESS_LO: u8 = 0b00_010_000;
    pub const ACCESS_HI: u8 = 0b00_100_000;
    pub const ACCESS_LOHI: u8 = 0b00_110_000;
    /// Operating mode (bits 3..1).
    pub const MODE_0: u8 = 0b000;
    pub const MODE_1: u8 = 0b010;
    pub const MODE_2: u8 = 0b100;
    pub const MODE_3: u8 = 0b110;
    pub const MODE_4: u8 = 0b1000;
    pub const MODE_5: u8 = 0b1010;
    /// BCD / binary.
    pub const BINARY: u8 = 0b000_0000;
    pub const BCD: u8 = 0b000_0001;
}

/// 8042 keyboard controller / system command port. The speaker
/// enable gates (bits 0 and 1) live here.
const PORT_B_SYS: u16 = 0x61;

static PIT_HZ: AtomicU32 = AtomicU32::new(0);
static PIT_RELOAD: AtomicU32 = AtomicU32::new(0);
static PIT_TICKS: AtomicU64 = AtomicU64::new(0);
static TSC_HZ: AtomicU64 = AtomicU64::new(0);

/// Probe the invariant TSC frequency. Intel leaves 0x15/0x16 are
/// available on the host CPU under KVM; when absent, fall back to a
/// conservative frequency so timeouts eventually expire.
fn probe_tsc_frequency_hz() -> u64 {
    const DEFAULT_TSC_HZ: u64 = 2_400_000_000;

    let leaf15 = core::arch::x86_64::__cpuid_count(0x15, 0);
    let (denominator, numerator, crystal) =
        (leaf15.eax as u64, leaf15.ebx as u64, leaf15.ecx as u64);
    if denominator != 0 && crystal != 0 {
        let frequency = numerator
            .checked_mul(crystal)
            .and_then(|value| value.checked_div(denominator));
        if let Some(frequency @ 1_000_000..=10_000_000_000) = frequency {
            return frequency;
        }
    }

    let leaf16 = core::arch::x86_64::__cpuid_count(0x16, 0);
    let mhz = leaf16.eax as u64;
    if (1..=10_000).contains(&mhz) {
        return mhz * 1_000_000;
    }

    DEFAULT_TSC_HZ
}

/// Get the current PIT tick count
pub fn get_ticks() -> u64 {
    PIT_TICKS.load(Ordering::Relaxed)
}

pub fn tsc_frequency_hz() -> u64 {
    let cached = TSC_HZ.load(Ordering::Acquire);
    if cached != 0 {
        return cached;
    }
    let frequency = probe_tsc_frequency_hz();
    TSC_HZ.store(frequency, Ordering::Release);
    frequency
}

/// Calibrate the invariant TSC against the free-running PIT channel 0.
///
/// This avoids CPUID frequency leaves, which do not necessarily describe
/// the guest TSC rate under KVM/QEMU. The PIT runs at a fixed 1.193182 MHz,
/// so a single ~17 ms sample is sufficient for animation pacing.
pub fn calibrate_tsc_from_pit(sample_counts: u16) -> bool {
    let reload = PIT_RELOAD.load(Ordering::Acquire);
    if reload == 0 || sample_counts == 0 {
        return false;
    }
    let mut previous = u32::from(pit_counter());
    if previous > reload {
        return false;
    }
    let start_tsc = unsafe { core::arch::x86_64::_rdtsc() };
    let mut elapsed_counts = 0;
    let deadline_ticks = probe_tsc_frequency_hz() / 2;
    let elapsed_tsc = loop {
        let current = u32::from(pit_counter());
        let elapsed = unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(start_tsc);
        if elapsed >= deadline_ticks || current > reload {
            return false;
        }
        elapsed_counts += pit_elapsed_counts(previous, current, reload);
        if elapsed_counts >= u32::from(sample_counts) {
            break elapsed;
        }
        previous = current;
        core::hint::spin_loop();
    };

    let frequency = elapsed_tsc.saturating_mul(PIT_FREQUENCY) / u64::from(elapsed_counts);
    if (100_000_000..=10_000_000_000).contains(&frequency) {
        TSC_HZ.store(frequency, Ordering::Release);
        true
    } else {
        false
    }
}

fn pit_elapsed_counts(previous: u32, current: u32, reload: u32) -> u32 {
    if previous >= current {
        previous - current
    } else {
        reload - current + previous
    }
}

/// Increment the PIT tick count (called from PIT interrupt handler)
pub fn increment_ticks() {
    PIT_TICKS.fetch_add(1, Ordering::Relaxed);
}

/// Get system time in milliseconds since PIT initialization
pub fn get_system_time_ms() -> u64 {
    let frequency = tsc_frequency_hz();
    unsafe { core::arch::x86_64::_rdtsc() }
        .saturating_mul(1000)
        .saturating_div(frequency.max(1))
}

/// Get system time in microseconds since PIT initialization
pub fn get_system_time_us() -> u64 {
    let frequency = tsc_frequency_hz();
    unsafe { core::arch::x86_64::_rdtsc() }
        .saturating_mul(1_000_000)
        .saturating_div(frequency.max(1))
}

#[inline]
fn io_wait() {
    unsafe {
        asm!("out 0x80, al", in("al") 0u8, options(nomem, nostack));
    }
}

/// Set the rate generator on channel 0 to `hz` interrupts per
/// second. Returns `true` on success.
pub fn init(hz: u32) -> bool {
    if hz == 0 {
        return false;
    }
    let divisor = PIT_FREQUENCY / u64::from(hz);
    if !(1..=u64::from(u16::MAX)).contains(&divisor) {
        return false;
    }

    let command = mode::SEL_CHAN0 | mode::ACCESS_LOHI | mode::MODE_2 | mode::BINARY;
    write_port_uchar(PIT_COMMAND, command);
    write_port_uchar(PIT_CHANNEL0, (divisor & 0xFF) as u8);
    write_port_uchar(PIT_CHANNEL0, ((divisor >> 8) & 0xFF) as u8);
    PIT_RELOAD.store(divisor as u32, Ordering::Release);
    PIT_HZ.store(hz, Ordering::Release);
    true
}

/// read the current programmed frequency in Hz.
pub fn pit_freq_hz() -> u32 {
    PIT_HZ.load(Ordering::Acquire)
}

/// read the 16-bit counter value of channel 0. The PIT
/// "read-back" command latches the value, so we issue the latch
/// command first and then read lo/hi.
pub fn pit_counter() -> u16 {
    // Latch channel 0.
    write_port_uchar(PIT_COMMAND, mode::SEL_CHAN0 | mode::ACCESS_LATCH);
    let lo = read_port_uchar(PIT_CHANNEL0);
    let hi = read_port_uchar(PIT_CHANNEL0);
    ((hi as u16) << 8) | (lo as u16)
}

/// Program channel 2 with a divisor for the supplied frequency.
/// `freq` is the tone frequency in Hz; returns the divisor.
fn pit2_program(freq: u32) -> u16 {
    let freq = freq.max(1) as u64;
    let divisor = (PIT_FREQUENCY / freq).max(1) as u16;
    let cmd = mode::SEL_CHAN2 | mode::ACCESS_LOHI | mode::MODE_3 | mode::BINARY;
    write_port_uchar(PIT_COMMAND, cmd);
    write_port_uchar(PIT_CHANNEL2, (divisor & 0xFF) as u8);
    io_wait();
    write_port_uchar(PIT_CHANNEL2, ((divisor >> 8) & 0xFF) as u8);
    io_wait();
    divisor
}

/// Make the PC speaker emit a tone at `frequency` Hz for
/// `duration` milliseconds. Matches the surface of
/// `hal.dll`'s `hal_make_beep(frequency, duration)` export.
///
/// Returns `true` if the tone was scheduled, `false` if the
/// supplied arguments were out of range.
pub fn hal_make_beep(frequency: u32, duration: u32) -> bool {
    if !(20..=20_000).contains(&frequency) {
        return false;
    }
    pit2_program(frequency);

    // read the current value of port 0x61, set bits 0 and 1 to
    // enable the speaker gate and the timer channel 2 output.
    let prev = read_port_uchar(PORT_B_SYS);
    write_port_uchar(PORT_B_SYS, prev | 0x03);
    // Busy-wait the duration. We use a calibrated spin because
    // the kernel has no millisecond-resolution scheduler yet. The
    // spin is bounded so a caller asking for an absurd tone length
    // cannot pin a CPU indefinitely; real Beep() durations are far
    // below the cap, and longer waits must use timer objects once a
    // schedulable wait model exists.
    const BEEP_MAX_BUSY_MS: u64 = 10_000;
    let dur_ms = (duration as u64).min(BEEP_MAX_BUSY_MS);
    let hz = pit_freq_hz().max(18) as u64;
    let iter = dur_ms * hz / 1000;
    for _ in 0..iter {
        core::hint::spin_loop();
    }
    // Disable the speaker.
    write_port_uchar(PORT_B_SYS, prev & !0x03);
    true
}

/// Initialise the PIT but leave channel 0 masked at the PIC
/// (i.e. the IRQ0 line will not deliver interrupts). This is the
/// legacy behaviour when the system is using a different timer
/// source (HPET or LAPIC).
pub fn init_masked(hz: u32) -> bool {
    if !init(hz) {
        return false;
    }
    // Mask IRQ0 at the master PIC. 0x21 bit 0 = 1 disables IRQ0.
    let mask = read_port_uchar(0x21);
    write_port_uchar(0x21, mask | 0x01);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_accumulates_mode_two_periods() {
        let reload = 11_931;
        let counts = [8000, 3000, 11_900, 7000, 1000, 11_000];
        let deltas = [5000, 3031, 4900, 6000, 1931];
        for (pair, expected) in counts.windows(2).zip(deltas) {
            assert_eq!(pit_elapsed_counts(pair[0], pair[1], reload), expected);
        }
        assert_eq!(pit_elapsed_counts(1, reload, reload), 1);
    }

    #[test]
    fn divisor_calculation() {
        // 100 Hz should give divisor 11931 (rounded down).
        let d = (PIT_FREQUENCY / 100) as u16;
        assert_eq!(d, 11931);

        // 1000 Hz should give 1193.
        let d = (PIT_FREQUENCY / 1000) as u16;
        assert_eq!(d, 1193);
    }
}
