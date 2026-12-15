//! Kernel-side USER/GDI window surfaces for a desktop compositor.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;

use super::super::dc;
use super::super::surface::{GdiSurface, PIXEL_FORMAT_32BPP};
use super::{paint_clip::drawable, Rect, WindowManager, WindowObject, WINDOW_MANAGER};

const MAX_SURFACE_PIXELS: usize = 16 * 1024 * 1024;

pub(crate) struct Backing(GdiSurface);

impl core::fmt::Debug for Backing {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_tuple("Backing").field(&self.size()).finish()
    }
}

// The surface metadata never changes once published. Pixel access through a
// paint DC and through copy_surface is serialized by the same DC table lock.
// The window and each bound paint DC keep their own reference to the allocation.
unsafe impl Send for Backing {}
unsafe impl Sync for Backing {}

impl Backing {
    fn new(width: i32, height: i32) -> Option<Arc<Self>> {
        let pixels = (width as usize).checked_mul(height as usize)?;
        if pixels > MAX_SURFACE_PIXELS {
            return None;
        }
        let mut surface = GdiSurface::new(width, height, PIXEL_FORMAT_32BPP)?;
        surface.clear(0);
        Some(Arc::new(Self(surface)))
    }

    fn size(&self) -> (i32, i32) {
        (self.0.width, self.0.height)
    }

    pub(crate) fn as_gdi_surface(&self) -> u64 {
        core::ptr::addr_of!(self.0) as u64
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SurfaceInfo {
    pub hwnd: u64,
    pub bounds: Rect,
    pub width: u32,
    pub height: u32,
    pub visible: bool,
}

impl SurfaceInfo {
    fn from_window(window: &WindowObject) -> Option<Self> {
        let backing = window.redirection.as_ref()?;
        let (width, height) = backing.size();
        if dimensions(window.rect)? != (width, height) {
            return None;
        }
        Some(Self {
            hwnd: window.hwnd,
            bounds: window.rect,
            width: width as u32,
            height: height as u32,
            visible: drawable(window),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CopyError {
    Unavailable,
    BufferTooSmall(SurfaceInfo),
}

/// Attach or detach the backing store for one top-level window. The desktop
/// compositor owns policy and must call this through a trusted kernel path.
pub fn set_enabled(hwnd: u64, enabled: bool) -> bool {
    let mut wm = WINDOW_MANAGER.lock();
    if hwnd == wm.desktop_window.load(Ordering::Relaxed) {
        return false;
    }
    let Some(window) = wm.get_window_mut(hwnd).filter(|window| window.parent.is_none()) else {
        return false;
    };
    if enabled == window.redirection.is_some() {
        return true;
    }
    window.redirection = if enabled {
        let Some(backing) =
            dimensions(window.rect).and_then(|(width, height)| Backing::new(width, height))
        else {
            return false;
        };
        Some(backing)
    } else {
        None
    };
    wm.invalidate_client_subtree(hwnd, None);
    true
}

/// Enumerate the current redirected surfaces from back to front. Hidden and
/// minimized windows keep their backing stores for consumers such as thumbnails.
pub fn enumerate() -> Option<Vec<SurfaceInfo>> {
    let wm = WINDOW_MANAGER.lock();
    let mut surfaces = Vec::new();
    surfaces.try_reserve(wm.z_order.len()).ok()?;
    surfaces.extend(
        wm.z_order
            .iter()
            .filter_map(|&hwnd| SurfaceInfo::from_window(wm.get_window(hwnd)?)),
    );
    Some(surfaces)
}

/// Copy a coherent GDI surface into a compositor-owned buffer. Pixels are
/// tightly packed XRGB8888 from the window's top left.
pub fn copy_surface(hwnd: u64, output: &mut [u32]) -> Result<SurfaceInfo, CopyError> {
    let wm = WINDOW_MANAGER.lock();
    let window = wm.get_window(hwnd).ok_or(CopyError::Unavailable)?;
    let info = SurfaceInfo::from_window(window).ok_or(CopyError::Unavailable)?;
    let pixels = info.width as usize * info.height as usize;
    if output.len() < pixels {
        return Err(CopyError::BufferTooSmall(info));
    }
    let surface = &window.redirection.as_ref().ok_or(CopyError::Unavailable)?.0;
    let _dc_table = dc::get_dc_table();
    // The window lock pins the allocation. The DC lock excludes raster writes
    // during the copy, and the buffer cannot alias kernel-owned surface memory.
    unsafe {
        core::ptr::copy_nonoverlapping(
            surface.bits,
            output.as_mut_ptr().cast(),
            pixels * core::mem::size_of::<u32>(),
        );
    }
    Ok(info)
}

fn dimensions(bounds: Rect) -> Option<(i32, i32)> {
    let width = bounds.right.checked_sub(bounds.left)?;
    let height = bounds.bottom.checked_sub(bounds.top)?;
    (width > 0 && height > 0).then_some((width, height))
}

impl WindowManager {
    /// Children paint into their top-level ancestor's surface. The returned
    /// screen bounds are used to translate the client origin into that surface.
    pub(crate) fn redirected_paint_target(
        &mut self,
        hwnd: u64,
    ) -> Result<Option<(Rect, Arc<Backing>)>, ()> {
        if hwnd == self.desktop_window.load(Ordering::Relaxed) {
            return Ok(None);
        }
        const GA_ROOT: u32 = 2;
        let root = self.ancestor(hwnd, GA_ROOT).ok_or(())?;
        let window = self.get_window_mut(root).ok_or(())?;
        let Some(backing) = window.redirection.as_mut() else {
            return Ok(None);
        };
        let size = dimensions(window.rect).ok_or(())?;
        if backing.size() != size {
            *backing = Backing::new(size.0, size.1).ok_or(())?;
        }
        Ok(Some((window.rect, Arc::clone(backing))))
    }
}
