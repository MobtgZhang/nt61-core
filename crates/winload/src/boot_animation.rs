//! Playback at UEFI application priority between boot I/O operations.

use alloc::vec::Vec;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU32, Ordering};
use ntoskrnl::drivers::bootvid::win7::animation::{
    FRAME_INTERVAL_MS, artwork_region, render_region,
};
use uefi::Event;
use uefi::boot::{self, EventType, TimerTrigger, Tpl};
use uefi::proto::console::gop::{BltOp, BltPixel, BltRegion, GraphicsOutput, PixelFormat};

use super::FramebufferInfo;

static ELAPSED_MS: AtomicU32 = AtomicU32::new(1);

pub(super) struct Animation {
    event: Event,
    display: Display,
    dimensions: (usize, usize),
    region: (usize, usize, usize, usize),
    pixels: Vec<u32>,
    elapsed_ms: u32,
}

enum Display {
    Gop(NonNull<GraphicsOutput>),
    Linear(FramebufferInfo),
}

impl Animation {
    pub(super) fn start(framebuffer: Option<FramebufferInfo>) -> Option<Self> {
        let gop = gop_from_boot_manager();
        let mode = gop.map(|gop| unsafe { gop.as_ref() }.current_mode_info());
        let linear = framebuffer.filter(|fb| {
            let dimensions = (fb.width as usize, fb.height as usize);
            let size = u64::from(fb.stride) * u64::from(fb.height);
            fb.base != 0
                && u64::from(fb.stride) >= u64::from(fb.width) * 4
                && size <= fb.size
                && fb
                    .base
                    .checked_add(size)
                    .is_some_and(|end| end <= usize::MAX as u64)
                && mode.is_none_or(|mode| {
                    mode.pixel_format() == PixelFormat::Bgr && mode.resolution() == dimensions
                })
        });
        let (display, dimensions) = match linear {
            Some(fb) => (Display::Linear(fb), (fb.width as usize, fb.height as usize)),
            // The suspended boot manager holds this protocol open until the
            // loader exits boot services.
            None => (Display::Gop(gop?), mode?.resolution()),
        };
        let (width, height) = dimensions;
        let region = artwork_region(width, height);
        let pixel_count = region.2.checked_mul(region.3)?;
        if pixel_count == 0 || pixel_count > 64 * 1024 * 1024 / 4 {
            return None;
        }

        let mut pixels = Vec::new();
        pixels.try_reserve_exact(pixel_count).ok()?;
        pixels.resize(pixel_count, 0);
        let event = unsafe {
            boot::create_event(
                EventType::TIMER | EventType::NOTIFY_SIGNAL,
                Tpl::CALLBACK,
                Some(on_timer),
                None,
            )
        }
        .ok()?;
        ELAPSED_MS.store(1, Ordering::Relaxed);
        let mut animation = Self {
            event,
            display,
            dimensions,
            region,
            pixels,
            elapsed_ms: 1,
        };
        if !animation.clear_screen()
            || !animation.present(1)
            || boot::set_timer(
                &animation.event,
                TimerTrigger::Periodic(FRAME_INTERVAL_MS * 10_000),
            )
            .is_err()
        {
            animation.finish();
            return None;
        }
        uefi::println!("[ANIM] loader first paint done");
        Some(animation)
    }

    pub(super) fn poll(animation: &mut Option<Self>) {
        let Some(animation) = animation else { return };
        let elapsed = ELAPSED_MS.load(Ordering::Relaxed);
        if elapsed != animation.elapsed_ms && animation.present(elapsed) {
            let first_update = animation.elapsed_ms == 1;
            animation.elapsed_ms = elapsed;
            if first_update {
                uefi::println!("[ANIM] loader playback advanced");
            }
        }
    }

    /// Stop firmware painting before refreshing the final EFI memory map.
    pub(super) fn finish(self) -> u32 {
        let _ = boot::set_timer(&self.event, TimerTrigger::Cancel);
        let _ = boot::close_event(self.event);
        self.elapsed_ms
    }

    fn present(&mut self, elapsed_ms: u32) -> bool {
        let (left, top, width, height) = self.region;
        render_region(
            &mut self.pixels,
            self.dimensions,
            self.region,
            elapsed_ms,
            0,
        );
        match &mut self.display {
            Display::Gop(gop) => {
                // GOP pixels and the renderer's little-endian u32 words both
                // store blue, green, red, and a reserved byte in that order.
                let pixels = unsafe {
                    core::slice::from_raw_parts(
                        self.pixels.as_ptr().cast::<BltPixel>(),
                        self.pixels.len(),
                    )
                };
                unsafe { gop.as_mut() }
                    .blt(BltOp::BufferToVideo {
                        buffer: pixels,
                        src: BltRegion::Full,
                        dest: (left, top),
                        dims: (width, height),
                    })
                    .is_ok()
            }
            Display::Linear(fb) => {
                for (row, pixels) in self.pixels.chunks_exact(width).enumerate() {
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            pixels.as_ptr().cast::<u8>(),
                            (fb.base as *mut u8).add((top + row) * fb.stride as usize + left * 4),
                            pixels.len() * 4,
                        );
                    }
                }
                true
            }
        }
    }

    fn clear_screen(&mut self) -> bool {
        match &mut self.display {
            Display::Gop(gop) => unsafe { gop.as_mut() }
                .blt(BltOp::VideoFill {
                    color: BltPixel::new(0, 0, 0),
                    dest: (0, 0),
                    dims: self.dimensions,
                })
                .is_ok(),
            Display::Linear(fb) => {
                for row in 0..self.dimensions.1 {
                    unsafe {
                        (fb.base as *mut u8)
                            .add(row * fb.stride as usize)
                            .write_bytes(0, self.dimensions.0 * 4);
                    }
                }
                true
            }
        }
    }
}

pub(super) fn gop_from_boot_manager() -> Option<NonNull<GraphicsOutput>> {
    let guid = uefi::Guid::from_bytes(nt61_boot_types::BOOT_GOP_TABLE_GUID);
    uefi::system::with_config_table(|entries| {
        let entry = entries.iter().find(|entry| entry.guid == guid)?;
        NonNull::new(entry.address.cast_mut().cast())
    })
}

unsafe extern "efiapi" fn on_timer(_event: Event, _context: Option<NonNull<core::ffi::c_void>>) {
    // The callback can interrupt firmware block I/O. Drawing and GOP calls
    // are left to the main loader at TPL_APPLICATION.
    ELAPSED_MS.fetch_add(FRAME_INTERVAL_MS as u32, Ordering::Relaxed);
}
