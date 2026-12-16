//! Boot animation and desktop scanout on VirtIO GPU or a firmware framebuffer.

pub mod animation;

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::drivers::virtio::gpu::GpuSession;
use crate::drivers::virtio::pci::PciTransport;
use crate::ke::sync::Spinlock;

pub(super) use animation::{FADE_MS, FRAME_INTERVAL_MS};

struct AnimationCanvas {
    ptr: *mut u8,
    len: usize,
}

unsafe impl Send for AnimationCanvas {}

impl AnimationCanvas {
    const fn new() -> Self {
        Self {
            ptr: core::ptr::null_mut(),
            len: 0,
        }
    }
}

static ANIMATION_CANVAS: Spinlock<AnimationCanvas> = Spinlock::new(AnimationCanvas::new());
// A GPU resource is not a CPU-visible firmware framebuffer. Keep the
// desktop's backing store separate from the resource used for scanout.
static SOFTWARE_FRAMEBUFFER: Spinlock<AnimationCanvas> = Spinlock::new(AnimationCanvas::new());
static BOOT_GPU: Spinlock<Option<GpuSession>> = Spinlock::new(None);
static BOOT_GPU_UNAVAILABLE: AtomicBool = AtomicBool::new(false);
static DEBUG_FRAME: AtomicU32 = AtomicU32::new(0);
static GPU_PROBE_DEBUG: AtomicBool = AtomicBool::new(false);
static GPU_PRESENT_FAILED: AtomicBool = AtomicBool::new(false);

fn gpu_present(width: u32, height: u32, canvas_ptr: *mut u8) -> bool {
    if !GPU_PROBE_DEBUG.load(Ordering::Acquire) {
        GPU_PROBE_DEBUG.store(true, Ordering::Release);
        crate::hal::serial::write_string_always("[ANIM] gpu present attempt\r\n");
    }
    if canvas_ptr.is_null() || BOOT_GPU_UNAVAILABLE.load(Ordering::Acquire) {
        return false;
    }

    let mut session_guard = BOOT_GPU.lock();
    if session_guard.is_none() {
        let mut transport = None;
        for bus in 0..2u8 {
            for device in 0..32u8 {
                let vendor = crate::hal::common::pci::read_config_word(bus, device, 0, 0);
                let device_id = crate::hal::common::pci::read_config_word(bus, device, 0, 2);
                if vendor != 0x1af4 || device_id != 0x1050 {
                    continue;
                }
                let Some(candidate) = (unsafe { PciTransport::probe(0, bus, device, 0) }) else {
                    continue;
                };
                crate::hal::serial::write_string_always("[ANIM] gpu transport probe ok\r\n");
                transport = Some(candidate);
                break;
            }
            if transport.is_some() {
                break;
            }
        }

        let Some(mut transport) = transport else {
            // PCI mappings can become available after the first boot frame.
            // A failed transport probe must not disable the later handover.
            return false;
        };
        // Allocate the CPU framebuffer before handing any backing memory to
        // the device. Allocation failure can then be retried without leaving
        // an active DMA resource owned by a discarded GPU session.
        let software_framebuffer = {
            let mut framebuffer = SOFTWARE_FRAMEBUFFER.lock();
            let Some((pointer, _)) = ensure_canvas(&mut framebuffer, width, height) else {
                return false;
            };
            // Reserve both stores and their system page tables before user
            // address spaces exist. Even a firmware-backed boot needs this
            // store for later mode switches; the runtime page-table allocator
            // still depends on low identity aliases that a user image can own.
            (!super::is_lfb_active()).then_some(pointer)
        };
        let Some(mut gpu) =
            (unsafe { crate::drivers::virtio::gpu::VirtioGpu::probe(0, &mut transport) })
        else {
            crate::hal::serial::write_string_always("[ANIM] gpu device probe failed\r\n");
            BOOT_GPU_UNAVAILABLE.store(true, Ordering::Release);
            return false;
        };
        let initialized =
            unsafe { gpu.initialize_display(&mut transport, 0, canvas_ptr, width, height) };
        if !initialized {
            crate::hal::serial::write_string_always("[ANIM] gpu display init failed\r\n");
            BOOT_GPU_UNAVAILABLE.store(true, Ordering::Release);
            return false;
        }
        crate::hal::serial::write_string_always("[ANIM] gpu display init ok\r\n");
        if let Some(pointer) = software_framebuffer {
            let info = crate::hal::common::framebuffer_impl::FramebufferInfo {
                address: pointer as u64,
                width,
                height,
                pitch: width * 4,
                bpp: 32,
            };
            crate::hal::common::framebuffer_impl::init(info);
            #[cfg(target_arch = "x86_64")]
            crate::hal::framebuffer::init(Some(crate::hal::framebuffer::FramebufferInfo {
                address: info.address,
                width,
                height,
                pitch: info.pitch,
                bpp: 32,
            }));
            super::init_from_framebuffer(info.address, width, height, info.pitch);
            crate::hal::serial::write_string_always(
                "[ANIM] installed GPU software framebuffer\r\n",
            );
        }
        *session_guard = Some(GpuSession { gpu, transport });
        return true;
    }

    let result = session_guard
        .as_mut()
        .map(|session| session.gpu.present_display(&mut session.transport))
        .unwrap_or(false);
    if result && DEBUG_FRAME.load(Ordering::Acquire) % 60 == 0 {
        crate::hal::serial::write_string_always("[ANIM] gpu present done\r\n");
    }
    result
}

pub(super) fn paint_boot_screen_time(t_ms: u32, fade_ms: u32) {
    let _debug_frame = DEBUG_FRAME.fetch_add(1, Ordering::AcqRel);
    let has_lfb = super::is_lfb_active() && super::fb_base() != 0;
    let (width, height, pitch) = if has_lfb {
        (super::fb_width(), super::fb_height(), super::fb_pitch())
    } else {
        const WIDTH: u32 = 1024;
        const HEIGHT: u32 = 768;
        (WIDTH, HEIGHT, WIDTH * 4)
    };
    if width == 0 || height == 0 || pitch == 0 {
        return;
    }

    let mut canvas_guard = ANIMATION_CANVAS.lock();
    let Some((canvas_ptr, canvas_len)) = ensure_canvas(&mut canvas_guard, width, height) else {
        return;
    };
    // The persistent canvas is page aligned and held exclusively through
    // drawing and presentation, with one BGRX word per pixel.
    let pixels =
        unsafe { core::slice::from_raw_parts_mut(canvas_ptr.cast::<u32>(), canvas_len / 4) };
    animation::render(pixels, width as usize, height as usize, t_ms, fade_ms);

    let presented = gpu_present(width, height, canvas_ptr);
    if !presented && !GPU_PRESENT_FAILED.swap(true, Ordering::AcqRel) {
        crate::hal::serial::write_string_always("[ANIM] gpu present failed once\r\n");
    }
    // On handoff also clear the desktop's CPU-visible backing store so
    // the first mirror tick starts from the same black frame as scanout.
    if !presented || fade_ms >= FADE_MS {
        copy_canvas_to_lfb(canvas_ptr, width, height, pitch);
    }
}

/// Safe/debug modes still need a live scanout, even without the animation.
pub(super) fn initialize_basic_display() {
    if !super::is_lfb_active() || super::fb_base() == 0 {
        return;
    }
    let (width, height, pitch) = (super::fb_width(), super::fb_height(), super::fb_pitch());
    if width == 0 || height == 0 || pitch < width.saturating_mul(4) {
        return;
    }
    // Scanout and the mirror must share the same persistent, tightly packed
    // backing store. Firmware framebuffers may have padding between rows.
    let mut canvas = ANIMATION_CANVAS.lock();
    let Some((pointer, _)) = ensure_canvas(&mut canvas, width, height) else {
        return;
    };
    for row in 0..height as usize {
        unsafe {
            core::ptr::copy_nonoverlapping(
                (super::fb_base() as *const u8).add(row * pitch as usize),
                pointer.add(row * width as usize * 4),
                width as usize * 4,
            );
        }
    }
    let _ = gpu_present(width, height, pointer);
    crate::hal::common::framebuffer_impl::mark_damage(0, 0, width, height);
}

fn ensure_canvas(
    canvas: &mut AnimationCanvas,
    width: u32,
    height: u32,
) -> Option<(*mut u8, usize)> {
    let canvas_len = width as usize * height as usize * 4;
    if canvas.ptr.is_null() || canvas.len < canvas_len {
        // Reserve the supported mode envelope once. DMA backing addresses stay
        // stable across mode switches and repeated Apply/Revert never leaks pages.
        let allocation_len = canvas_len.max(1920 * 1200 * 4);
        let pages = allocation_len.div_ceil(4096) as u64;
        let canvas_phys = crate::mm::allocate_pages(pages)?;
        // Physical RAM may overlap a process's image virtual addresses. Keep
        // x86 framebuffer mappings in the supervisor system-PTE range, so a
        // runtime mode change never installs identity pages over Explorer.
        #[cfg(target_arch = "x86_64")]
        let pointer = {
            let Some(mapped) = crate::mm::syspte::map_io_space(canvas_phys, pages) else {
                crate::mm::free_pages(canvas_phys, pages);
                return None;
            };
            crate::mm::vas::refresh_kernel_mappings(crate::arch::read_current_page_root());
            mapped as *mut u8
        };
        #[cfg(not(target_arch = "x86_64"))]
        let pointer = {
            if !crate::arch::identity_map_region(canvas_phys, pages * 4096) {
                crate::mm::free_pages(canvas_phys, pages);
                return None;
            }
            canvas_phys as *mut u8
        };
        unsafe {
            core::ptr::write_bytes(pointer, 0, canvas_len);
        }
        canvas.ptr = pointer;
        canvas.len = allocation_len;
    }
    Some((canvas.ptr, canvas_len))
}

fn copy_canvas_to_lfb(canvas: *mut u8, width: u32, height: u32, pitch: u32) {
    let fb_base = super::fb_base();
    if fb_base == 0 || pitch == 0 || width == 0 || height == 0 {
        return;
    }
    if pitch == width * 4 {
        unsafe {
            core::ptr::copy_nonoverlapping(
                canvas,
                fb_base as *mut u8,
                width as usize * height as usize * 4,
            );
        }
        return;
    }
    for row in 0..height {
        unsafe {
            let source = canvas.add((row * width * 4) as usize);
            let target = (fb_base as *mut u8).add((row * pitch) as usize);
            core::ptr::copy_nonoverlapping(source, target, (width * 4) as usize);
        }
    }
}

/// VirtIO 2D accepts arbitrary scanout rectangles within the allocated envelope.
/// Firmware-only displays expose their current mode until a modesetting driver owns them.
pub fn display_modes() -> alloc::vec::Vec<(u32, u32)> {
    if BOOT_GPU.lock().is_some() && !BOOT_GPU_UNAVAILABLE.load(Ordering::Acquire) {
        alloc::vec![
            (800, 600),
            (1024, 768),
            (1152, 864),
            (1280, 720),
            (1280, 800),
            (1280, 960),
            (1280, 1024),
            (1360, 768),
            (1366, 768),
            (1440, 900),
            (1600, 900),
            (1600, 1200),
            (1680, 1050),
            (1920, 1080),
            (1920, 1200)
        ]
    } else {
        alloc::vec![(super::fb_width(), super::fb_height())]
    }
}
pub fn change_display_mode(width: u32, height: u32) -> bool {
    if !display_modes().contains(&(width, height)) {
        return false;
    }
    if (width, height) == (super::fb_width(), super::fb_height()) {
        return true;
    }
    // Same lock order as the presentation path. Never publish geometry before
    // the device accepts its new scanout and a CPU backing store is available.
    let mut canvas = ANIMATION_CANVAS.lock();
    let Some((pointer, _)) = ensure_canvas(&mut canvas, width, height) else {
        return false;
    };
    let mut software = SOFTWARE_FRAMEBUFFER.lock();
    let Some((cpu, _)) = ensure_canvas(&mut software, width, height) else {
        return false;
    };
    let mut gpu = BOOT_GPU.lock();
    let Some(session) = gpu.as_mut() else {
        return false;
    };
    if !unsafe {
        session
            .gpu
            .change_display(&mut session.transport, pointer, width, height)
    } {
        return false;
    }
    unsafe {
        core::ptr::write_bytes(cpu, 0, width as usize * height as usize * 4);
    }
    let info = crate::hal::common::framebuffer_impl::FramebufferInfo {
        address: cpu as u64,
        width,
        height,
        pitch: width * 4,
        bpp: 32,
    };
    crate::hal::common::framebuffer_impl::init(info);
    #[cfg(target_arch = "x86_64")]
    crate::hal::framebuffer::init(Some(crate::hal::framebuffer::FramebufferInfo {
        address: info.address,
        width,
        height,
        pitch: info.pitch,
        bpp: 32,
    }));
    // Boot initialization deliberately ignores a second framebuffer. A live
    // mode change must replace the mirror's geometry as well as HAL's, or
    // presentation keeps copying the old dimensions and rejects the scanout.
    super::FB_BASE.store(info.address, Ordering::Release);
    super::FB_WIDTH.store(width, Ordering::Release);
    super::FB_HEIGHT.store(height, Ordering::Release);
    super::FB_PITCH.store(info.pitch, Ordering::Release);
    crate::drivers::input::virtio_input::set_mouse_screen_bounds(width, height);
    nt61_win32_metrics::record_display_mode_change();
    true
}

pub(super) fn present_desktop_frame() -> bool {
    if !super::MODE_LFB.load(Ordering::Acquire) {
        return false;
    }
    // Firmware framebuffers are already visible; only an owned VirtIO
    // scanout needs the mirror. Preserve canvas -> session lock ordering.
    if BOOT_GPU_UNAVAILABLE.load(Ordering::Acquire) || BOOT_GPU.lock().is_none() {
        return true;
    }
    // Modesetting uses this same lock. Read geometry only after acquiring it,
    // so a presenter cannot retain old dimensions across a scanout change.
    let mut canvas_guard = ANIMATION_CANVAS.lock();
    let width = super::FB_WIDTH.load(Ordering::Acquire);
    let height = super::FB_HEIGHT.load(Ordering::Acquire);
    let pitch = super::FB_PITCH.load(Ordering::Acquire);
    let fb_base = super::fb_base();
    if fb_base == 0 || width == 0 || height == 0 || pitch == 0 {
        return false;
    }
    let Some(mut damage) = crate::hal::common::framebuffer_impl::take_damage() else {
        return true; // An idle desktop never copies or submits a frame.
    };
    // A queued rectangle can belong to the previous, larger desktop.
    damage.width = damage.width.min(width.saturating_sub(damage.x));
    damage.height = damage.height.min(height.saturating_sub(damage.y));
    if damage.width == 0 || damage.height == 0 {
        return true;
    }
    let Some((canvas_ptr, _)) = ensure_canvas(&mut canvas_guard, width, height) else {
        crate::hal::common::framebuffer_impl::mark_damage(
            damage.x,
            damage.y,
            damage.width,
            damage.height,
        );
        return false;
    };
    for row in damage.y..damage.y + damage.height {
        // SAFETY: damage is clipped to the installed framebuffer; the canvas
        // is a persistent tightly packed BGRX allocation of the same geometry.
        unsafe {
            let source =
                (fb_base as *const u8).add(row as usize * pitch as usize + damage.x as usize * 4);
            let target = canvas_ptr.add((row as usize * width as usize + damage.x as usize) * 4);
            core::ptr::copy_nonoverlapping(source, target, damage.width as usize * 4);
        }
    }
    let mut session_guard = BOOT_GPU.lock();
    let result = session_guard.as_mut().is_some_and(|session| {
        session.gpu.display_geometry() == Some((width, height))
            && session.gpu.present_region(
                &mut session.transport,
                damage.x,
                damage.y,
                damage.width,
                damage.height,
            )
    });
    if !result {
        crate::hal::common::framebuffer_impl::mark_damage(
            damage.x,
            damage.y,
            damage.width,
            damage.height,
        );
    }
    result
}
