//! Boot-time display-mode selection, IRQ masking and boot animation.

use crate::boot_types::BootMode;
use crate::drivers::bootvid::{BOOT_ANIMATION_FADE_MS, BOOT_ANIMATION_FRAME_INTERVAL_MS};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static BOOT_ANIMATION_RUNNING: AtomicBool = AtomicBool::new(false);
static BOOT_ANIMATION_TARGET_READY: AtomicBool = AtomicBool::new(false);
static BOOT_ANIMATION_FINISHED: AtomicBool = AtomicBool::new(false);
static BOOT_ANIMATION_LOADER_ELAPSED_MS: AtomicU64 = AtomicU64::new(0);
static BOOT_ANIMATION_STARTED_MS: AtomicU64 = AtomicU64::new(0);
static BOOT_ANIMATION_LAST_FRAME_MS: AtomicU64 = AtomicU64::new(0);
static BOOT_ANIMATION_FADE_STARTED_MS: AtomicU64 = AtomicU64::new(u64::MAX);
static BOOT_ANIMATION_PAINTING: AtomicBool = AtomicBool::new(false);

/// Bring up the platform's text console (VGA mirror on x86_64,
/// log-ring on the other architectures). Idempotent across
/// re-entry.
pub fn init_text_console() {
    #[cfg(target_arch = "x86_64")]
    {
        // gui_log is the VGA mirror; it's only defined on x86_64.
        crate::hal::x86_64::text_console::init();
    }
    // The unified log-ring lives in hal::common; harmless to call
    // on every arch.
    crate::hal::common::text_console::init();
}
/// Initialise the platform serial port. Idempotent.
pub fn init_serial() {
    crate::hal::serial::init();
}

/// Mask every legacy 8259 IRQ line. On x86_64 this writes the
/// OCW1 mask to the master/slave pair; on every other
/// architecture the legacy PIC is absent and the per-arch
/// interrupt controller is handled inside `arch::init_hardware()`,
/// so this is a no-op.
pub fn mask_legacy_pic_irqs() {
    #[cfg(target_arch = "x86_64")]
    crate::hal::x86_64::pic::init_and_mask_all();
}

/// Belt-and-braces mask used by the Safe-Mode polling shell:
/// every maskable IRQ is dropped at the controller so the
/// PIT/IRQ keyboard cannot fire while the shell owns the CPU.
///
/// On x86_64 we mask the legacy 8259 with the OCW1 mask
/// `0xFF/0xFF` (all 16 lines). The other architectures mask at
/// the platform controller inside `arch::init_hardware()` already;
/// we still call into the per-arch helper to leave room for
/// future per-arch masks.
pub fn mask_all_irqs_for_polled_io() {
    #[cfg(target_arch = "x86_64")]
    {
        crate::hal::x86_64::pic::write_mask(0xFFFF);
    }
    // The other architectures have already masked their
    // respective controllers in `arch::init_hardware()`, so no
    // additional action is needed here.
}

/// Configure the boot-time display mode (logo, SOS, ...).
///
/// `Desktop` / `Cmd`  -> NT 6.1 animation, no log output.
/// `DebugCmd`         -> SOS mode (verbose log) + ntbtlog.
/// `SafeMode`         -> SOS mode, distinct Safe Mode banner.
pub fn configure_boot_display(mode: BootMode) {
    use crate::drivers::bootvid::{set_boot_mode, BootDisplayMode};

    // Gate the boot log on the selected mode. Desktop and Cmd modes
    // show only the animation; DebugCmd and SafeMode show the full
    // verbose boot trace.
    crate::rtl::klog::set_boot_log_visible(!mode.suppress_boot_log());

    match mode {
        BootMode::Desktop | BootMode::Cmd => {
            set_boot_mode(BootDisplayMode::Normal);
            crate::drivers::bootvid::set_gui_console_active(true);
        }
        BootMode::DebugCmd => {
            set_boot_mode(BootDisplayMode::Sos);
            crate::rtl::ntbtlog::enable_boot_log();
            crate::rtl::ntbtlog::begin_boot_sequence();
            crate::rtl::ntbtlog::log_ntoskrnl();
        }
        BootMode::SafeMode => {
            set_boot_mode(BootDisplayMode::Sos);
            crate::rtl::ntbtlog::enable_boot_log();
            crate::rtl::ntbtlog::begin_boot_sequence();
            crate::rtl::ntbtlog::log_ntoskrnl();
            crate::boot_println!("Starting in Safe Mode");
        }
    }
}

/// Start the normal boot animation for Desktop and CMD.
pub fn run_boot_animation() {
    start_boot_animation(0);
}

/// Resume the firmware sequence, or start it when the loader had no scanout.
pub fn start_boot_animation(loader_elapsed_ms: u32) {
    if BOOT_ANIMATION_FINISHED.load(Ordering::Acquire) {
        crate::hal::serial::write_string_always("[ANIM] run skip finished\r\n");
        return;
    }
    if BOOT_ANIMATION_RUNNING.load(Ordering::Acquire)
        || BOOT_ANIMATION_PAINTING.swap(true, Ordering::AcqRel)
    {
        return;
    }
    if BOOT_ANIMATION_FINISHED.load(Ordering::Acquire)
        || BOOT_ANIMATION_RUNNING.swap(true, Ordering::AcqRel)
    {
        BOOT_ANIMATION_PAINTING.store(false, Ordering::Release);
        return;
    }
    crate::hal::serial::write_string_always("[ANIM] run start\r\n");

    crate::drivers::bootvid::set_gui_console_active(true);
    // Polls may arrive while the first frame is being prepared. Use the
    // paint guard until the start timestamp and first frame are published.
    let now_ms = boot_now_ms();
    BOOT_ANIMATION_LOADER_ELAPSED_MS.store(u64::from(loader_elapsed_ms), Ordering::Relaxed);
    crate::drivers::bootvid::paint_boot_screen_time(loader_elapsed_ms, 0);
    BOOT_ANIMATION_STARTED_MS.store(now_ms, Ordering::Relaxed);
    BOOT_ANIMATION_LAST_FRAME_MS.store(now_ms, Ordering::Relaxed);
    if loader_elapsed_ms != 0 {
        crate::hal::serial::write_string_always("[ANIM] kernel resumed loader frame\r\n");
    }
    crate::hal::serial::write_string_always("[ANIM] first paint done\r\n");
    BOOT_ANIMATION_PAINTING.store(false, Ordering::Release);
}

/// Whether the early boot animation still owns the boot display.
pub fn is_boot_animation_running() -> bool {
    BOOT_ANIMATION_RUNNING.load(Ordering::Acquire)
}

/// Whether the early boot animation has fully completed or handed off.
pub fn is_boot_animation_finished() -> bool {
    BOOT_ANIMATION_FINISHED.load(Ordering::Acquire)
}

/// Safe/debug boots hand the display to the shell without starting a sequence.
pub fn skip_boot_animation() {
    BOOT_ANIMATION_RUNNING.store(false, Ordering::Release);
    BOOT_ANIMATION_FINISHED.store(true, Ordering::Release);
}

/// Release the scanout once the next owner is ready to paint.
pub fn finish_boot_animation() {
    if !is_boot_animation_running() {
        return;
    }
    if !BOOT_ANIMATION_TARGET_READY.swap(true, Ordering::AcqRel) {
        crate::hal::serial::write_string_always("[ANIM] display target ready\r\n");
    }
    while !is_boot_animation_finished() {
        poll_boot_animation();
        core::hint::spin_loop();
    }
}

/// Present the frame for the current time from a boot phase, the display
/// thread, or the handoff caller. The paint guard serializes all three.
pub fn poll_boot_animation() {
    if !BOOT_ANIMATION_RUNNING.load(Ordering::Acquire)
        || BOOT_ANIMATION_PAINTING
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return;
    }

    let now_ms = boot_now_ms();
    let last_frame_ms = BOOT_ANIMATION_LAST_FRAME_MS.load(Ordering::Relaxed);
    if BOOT_ANIMATION_RUNNING.load(Ordering::Relaxed)
        && now_ms.saturating_sub(last_frame_ms) >= BOOT_ANIMATION_FRAME_INTERVAL_MS
    {
        let started_ms = BOOT_ANIMATION_STARTED_MS.load(Ordering::Relaxed);
        let elapsed_ms = now_ms
            .saturating_sub(started_ms)
            .saturating_add(BOOT_ANIMATION_LOADER_ELAPSED_MS.load(Ordering::Relaxed))
            .min(u64::from(u32::MAX)) as u32;
        let mut fade_started = BOOT_ANIMATION_FADE_STARTED_MS.load(Ordering::Relaxed);
        if fade_started == u64::MAX
            && BOOT_ANIMATION_TARGET_READY.load(Ordering::Acquire)
        {
            fade_started = now_ms;
            BOOT_ANIMATION_FADE_STARTED_MS.store(now_ms, Ordering::Relaxed);
        }
        let fade_ms = now_ms
            .saturating_sub(fade_started)
            .min(u64::from(BOOT_ANIMATION_FADE_MS)) as u32;
        BOOT_ANIMATION_LAST_FRAME_MS.store(now_ms, Ordering::Relaxed);
        crate::drivers::bootvid::paint_boot_screen_time(elapsed_ms, fade_ms);
        if fade_ms >= BOOT_ANIMATION_FADE_MS {
            BOOT_ANIMATION_RUNNING.store(false, Ordering::Release);
            crate::hal::serial::write_string_always("[ANIM] sequence complete\r\n");
            BOOT_ANIMATION_FINISHED.store(true, Ordering::Release);
        }
    }

    BOOT_ANIMATION_PAINTING.store(false, Ordering::Release);
}

fn boot_now_ms() -> u64 {
    crate::hal::common::pit::get_system_time_ms()
}
