//! Shared boot-media progress screen. Included by the two EFI applications.

use alloc::vec::Vec;
use core::ptr::NonNull;
use uefi::proto::console::gop::{BltOp, BltPixel, BltRegion, GraphicsOutput};

const CAPTION: &[u8; 324 * 21] = include_bytes!("../assets/loading.alpha");

pub(crate) struct LoadingBar {
    gop: NonNull<GraphicsOutput>,
    x: usize,
    y: usize,
    width: usize,
    height: usize,
    filled: usize,
}

impl LoadingBar {
    /// The boot manager owns the GOP loan for the duration of the read.
    pub(crate) fn start(mut gop: NonNull<GraphicsOutput>) -> Option<Self> {
        let display = unsafe { gop.as_mut() };
        let (width, height) = display.current_mode_info().resolution();
        if width < 320 || height < 200 {
            return None;
        }
        let scale_x = |x| width * x / 1024;
        let scale_y = |y| height * y / 768;
        let (caption_width, caption_height) = (scale_x(324), scale_y(21));
        let mut caption = Vec::new();
        caption.try_reserve_exact(caption_width * caption_height).ok()?;
        for y in 0..caption_height {
            for x in 0..caption_width {
                let intensity = CAPTION[y * 21 / caption_height * 324 + x * 324 / caption_width];
                caption.push(BltPixel::new(intensity, intensity, intensity));
            }
        }
        let bar = Self {
            gop,
            x: scale_x(56),
            y: scale_y(639),
            width: width - 2 * scale_x(56),
            height: scale_y(30),
            filled: 0,
        };
        display.blt(BltOp::VideoFill {
            color: BltPixel::new(0, 0, 0),
            dest: (0, 0),
            dims: (width, height),
        }).ok()?;
        display.blt(BltOp::BufferToVideo {
            buffer: &caption,
            src: BltRegion::Full,
            dest: (scale_x(330), scale_y(587)),
            dims: (caption_width, caption_height),
        }).ok()?;
        display.blt(BltOp::VideoFill {
            color: BltPixel::new(127, 127, 127),
            dest: (bar.x, bar.y),
            dims: (bar.width, bar.height),
        }).ok()?;
        Some(bar)
    }

    pub(crate) fn update(&mut self, loaded: usize, total: usize) {
        let next = ((loaded as u128 * self.width as u128) / total as u128) as usize;
        let span = next.saturating_sub(self.filled);
        if span >= (self.width / 48).max(1) || (loaded == total && span > 0) {
            if unsafe { self.gop.as_mut() }.blt(BltOp::VideoFill {
                color: BltPixel::new(191, 191, 191),
                dest: (self.x + self.filled, self.y),
                dims: (span, self.height),
            }).is_ok() {
                self.filled = next;
            }
        }
    }
}
