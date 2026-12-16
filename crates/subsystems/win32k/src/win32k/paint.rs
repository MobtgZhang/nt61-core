//! WmPaint and Coordinate System for win32k.sys
//
//! Implements the painting subsystem including BeginPaint, EndPaint,
//! invalidate_rect, and coordinate transformations.

use super::region_geometry::{Region, RegionCombineMode, RegionError};
use super::window::{Rect, WindowObject, WINDOW_MANAGER};

// =============================================================================
// Coordinate Systems
// =============================================================================

/// Point in screen coordinates
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct POINT {
    pub x: i32,
    pub y: i32,
}

impl POINT {
    pub fn new(x: i32, y: i32) -> Self {
        Self { x, y }
    }
}

/// Paint structure for BeginPaint/EndPaint
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct PAINTSTRUCT {
    /// handle to the device context
    pub hdc: u64,
    /// Whether the background needs erasing
    pub f_erase: u32,
    /// Rectangle that needs updating
    pub rc_paint_left: i32,
    pub rc_paint_top: i32,
    pub rc_paint_right: i32,
    pub rc_paint_bottom: i32,
    /// Reserved
    pub f_restore: u32,
    pub f_inc_update: u32,
    pub rgb_reserved: [u8; 32],
}

/// Update region flags as a bitmask wrapper.
/// These are bitmask values matching Windows RDW_* constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct UpdateRegionFlags(u32);

impl UpdateRegionFlags {
    pub const RDW_INVALIDATE: u32 = 0x0001;
    pub const RDW_INTERNALPAINT: u32 = 0x0002;
    pub const RDW_ERASE: u32 = 0x0004;
    pub const RDW_VALIDATE: u32 = 0x0008;
    pub const RDW_NOINTERNALPAINT: u32 = 0x0010;
    pub const RDW_NOERASE: u32 = 0x0020;
    pub const RDW_NOCHILDREN: u32 = 0x0040;
    pub const RDW_ALLCHILDREN: u32 = 0x0080;
    pub const RDW_UPDATENOW: u32 = 0x0100;
    pub const RDW_ERASENOW: u32 = 0x0200;
    pub const RDW_FRAME: u32 = 0x0400;
    pub const RDW_NOFRAME: u32 = 0x0800;

    pub const fn new(bits: u32) -> Self {
        Self(bits)
    }
    pub const fn bits(&self) -> u32 {
        self.0
    }
    pub fn set(&mut self, flag: u32) {
        self.0 |= flag;
    }
    pub fn contains(&self, flag: u32) -> bool {
        (self.0 & flag) == flag
    }
}

// =============================================================================
// Window Coordinate Transformations
// =============================================================================

/// Coordinate space types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum CoordinateSpace {
    /// Device units (pixels)
    DEVICE = 0,
    /// Logical units (dependent on mapping mode)
    LOGICAL = 1,
    /// Page units (1/96 inch in MM_TEXT)
    PAGE = 2,
    /// World coordinates (transformed)
    WORLD = 3,
}

/// Transform logical points to device points using DC's mapping mode.
/// Windows mapping modes:
/// - MM_TEXT: 1 logical unit = 1 pixel (default)
/// - MM_LOMETRIC: 1 logical unit = 0.1 mm
/// - MM_HIMETRIC: 1 logical unit = 0.01 mm
/// - MM_LOENGLISH: 1 logical unit = 0.01 inch
/// - MM_HIENGLISH: 1 logical unit = 0.001 inch
///   Formula: Device = (Logical - WindowOrg) * (ViewportExt / WindowExt) + ViewportOrg
pub fn lp_to_dp(hdc: u64, points: &mut [POINT]) -> bool {
    let mut table = crate::libs::win32k::dc::get_dc_table();
    let _ = &table;
    let _ = &table;
    if let Some(dc) = table.get(hdc) {
        let vx = dc.viewport_ext.cx as f32;
        let _ = &vx;
        let _ = &vx;
        let vy = dc.viewport_ext.cy as f32;
        let _ = &vy;
        let _ = &vy;
        let wx = dc.window_ext.cx as f32;
        let _ = &wx;
        let _ = &wx;
        let wy = dc.window_ext.cy as f32;
        let _ = &wy;
        let _ = &wy;
        let pox = dc.viewport_org.x as f32;
        let _ = &pox;
        let _ = &pox;
        let poy = dc.viewport_org.y as f32;
        let _ = &poy;
        let _ = &poy;
        let wox = dc.effective_window_origin().x as f32;
        let _ = &wox;
        let _ = &wox;
        let woy = dc.window_org.y as f32;
        let _ = &woy;
        let _ = &woy;

        // Avoid division by zero
        let scale_x = if wx != 0.0 { vx / wx } else { 1.0 };
        let _ = &scale_x;
        let _ = &scale_x;
        let scale_y = if wy != 0.0 { vy / wy } else { 1.0 };
        let _ = &scale_y;
        let _ = &scale_y;

        for pt in points.iter_mut() {
            // Formula: D = (L - WO) * (VE / WE) + VO
            let dx = ((pt.x as f32 - wox) * scale_x + pox) as i32;
            let _ = &dx;
            let _ = &dx;
            let dy = ((pt.y as f32 - woy) * scale_y + poy) as i32;
            let _ = &dy;
            let _ = &dy;
            pt.x = dx;
            pt.y = dy;
        }
        // kprintln!("[win32k] lp_to_dp: hdc={:#x}, {} points, scale=({:.2},{:.2})",
        //             hdc, points.len(), scale_x, scale_y);
        true
    } else {
        // kprintln!("[win32k] lp_to_dp: hdc={:#x} not found", hdc);
        false
    }
}

/// Transform device points to logical points using DC's mapping mode.
/// Formula: Logical = (Device - ViewportOrg) * (WindowExt / ViewportExt) + WindowOrg
pub fn dp_to_lp(hdc: u64, points: &mut [POINT]) -> bool {
    let mut table = crate::libs::win32k::dc::get_dc_table();
    let _ = &table;
    let _ = &table;
    if let Some(dc) = table.get(hdc) {
        let vx = dc.viewport_ext.cx as f32;
        let _ = &vx;
        let _ = &vx;
        let vy = dc.viewport_ext.cy as f32;
        let _ = &vy;
        let _ = &vy;
        let wx = dc.window_ext.cx as f32;
        let _ = &wx;
        let _ = &wx;
        let wy = dc.window_ext.cy as f32;
        let _ = &wy;
        let _ = &wy;
        let pox = dc.viewport_org.x as f32;
        let _ = &pox;
        let _ = &pox;
        let poy = dc.viewport_org.y as f32;
        let _ = &poy;
        let _ = &poy;
        let wox = dc.effective_window_origin().x as f32;
        let _ = &wox;
        let _ = &wox;
        let woy = dc.window_org.y as f32;
        let _ = &woy;
        let _ = &woy;

        // Avoid division by zero
        let scale_x = if vx != 0.0 { wx / vx } else { 1.0 };
        let _ = &scale_x;
        let _ = &scale_x;
        let scale_y = if vy != 0.0 { wy / vy } else { 1.0 };
        let _ = &scale_y;
        let _ = &scale_y;

        for pt in points.iter_mut() {
            // Formula: L = (D - VO) * (WE / VE) + WO
            let lx = ((pt.x as f32 - pox) * scale_x + wox) as i32;
            let _ = &lx;
            let _ = &lx;
            let ly = ((pt.y as f32 - poy) * scale_y + woy) as i32;
            let _ = &ly;
            let _ = &ly;
            pt.x = lx;
            pt.y = ly;
        }
        // kprintln!("[win32k] dp_to_lp: hdc={:#x}, {} points, scale=({:.2},{:.2})",
        //             hdc, points.len(), scale_x, scale_y);
        true
    } else {
        // kprintln!("[win32k] dp_to_lp: hdc={:#x} not found", hdc);
        false
    }
}

/// Transform a rectangle from logical to device coordinates
pub fn rect_lp_to_dp(hdc: u64, rect: &mut crate::libs::win32k::window::Rect) -> bool {
    let mut points = [
        POINT::new(rect.left, rect.top),
        POINT::new(rect.right, rect.bottom),
    ];

    if lp_to_dp(hdc, &mut points) {
        // Get new bounds
        let left = points[0].x.min(points[1].x);
        let _ = &left;
        let _ = &left;
        let top = points[0].y.min(points[1].y);
        let _ = &top;
        let _ = &top;
        let right = points[0].x.max(points[1].x);
        let _ = &right;
        let _ = &right;
        let bottom = points[0].y.max(points[1].y);
        let _ = &bottom;
        let _ = &bottom;

        rect.left = left;
        rect.top = top;
        rect.right = right;
        rect.bottom = bottom;

        // kprintln!("[win32k] rect_lp_to_dp: hdc={:#x}, ({},{})-({},{}) -> ({},{})-({},{})",
        //             hdc, rect.left, rect.top, rect.right, rect.bottom,
        //             rect.left, rect.top, rect.right, rect.bottom);
        true
    } else {
        false
    }
}

/// Transform a rectangle from device to logical coordinates
pub fn rect_dp_to_lp(hdc: u64, rect: &mut crate::libs::win32k::window::Rect) -> bool {
    let mut points = [
        POINT::new(rect.left, rect.top),
        POINT::new(rect.right, rect.bottom),
    ];

    if dp_to_lp(hdc, &mut points) {
        let left = points[0].x.min(points[1].x);
        let _ = &left;
        let _ = &left;
        let top = points[0].y.min(points[1].y);
        let _ = &top;
        let _ = &top;
        let right = points[0].x.max(points[1].x);
        let _ = &right;
        let _ = &right;
        let bottom = points[0].y.max(points[1].y);
        let _ = &bottom;
        let _ = &bottom;

        rect.left = left;
        rect.top = top;
        rect.right = right;
        rect.bottom = bottom;

        // kprintln!("[win32k] rect_dp_to_lp: hdc={:#x}, ({},{})-({},{}) -> ({},{})-({},{})",
        //             hdc, rect.left, rect.top, rect.right, rect.bottom,
        //             rect.left, rect.top, rect.right, rect.bottom);
        true
    } else {
        false
    }
}

// =============================================================================
// BeginPaint / EndPaint
// =============================================================================

/// Publish the paint DC and validate the update only after publication succeeds.
pub fn begin_paint(hwnd: u64, publish: impl FnOnce(&PAINTSTRUCT) -> bool) -> Option<u64> {
    use super::dc;
    let (process, thread) = super::window::input_context::caller_identity();
    let mut wm = WINDOW_MANAGER.lock();
    let window = wm.get_window(hwnd)?;
    if (window.process_id, window.thread_id) != (process, thread) {
        return None;
    }
    let clip = update_region(window).ok()?;
    let paint_rect = clip.bounds();
    let hdc = window_dc(&mut wm, hwnd, clip, false, false)?;
    let window = wm.get_window_mut(hwnd)?;
    let paint_struct = PAINTSTRUCT {
        hdc,
        f_erase: u32::from(window.erase_pending && !paint_rect.is_empty()),
        rc_paint_left: paint_rect.left,
        rc_paint_top: paint_rect.top,
        rc_paint_right: paint_rect.right,
        rc_paint_bottom: paint_rect.bottom,
        f_restore: 0,
        f_inc_update: 0,
        rgb_reserved: [0; 32],
    };
    if !publish(&paint_struct) {
        dc::gre_delete_dc(hdc);
        return None;
    }

    window.dirty = false;
    window.dirty_rects.clear();
    window.erase_pending = false;
    Some(hdc)
}

fn window_dc(
    wm: &mut super::window::WindowManager,
    hwnd: u64,
    mut clip: Region,
    whole_window: bool,
    common_dc: bool,
) -> Option<u64> {
    let mut origin = wm.client_screen_origin(Some(hwnd))?;
    if whole_window {
        let window = wm.get_window(hwnd)?;
        origin.0 -= i64::from(window.client_rect.left);
        origin.1 -= i64::from(window.client_rect.top);
    }
    let redirected = wm.redirected_paint_target(hwnd).ok()?;
    let (surface, backing) = if let Some((bounds, backing)) = redirected {
        origin.0 -= i64::from(bounds.left);
        origin.1 -= i64::from(bounds.top);
        (backing.as_gdi_surface(), Some(backing))
    } else {
        (super::surface::get_primary_surface() as u64, None)
    };
    let (x, y) = (i32::try_from(origin.0).ok()?, i32::try_from(origin.1).ok()?);
    clip.offset(x, y).ok()?;
    let clip = wm
        .clip_paint_region(hwnd, origin, clip, backing.is_none(), whole_window)
        .ok()?;
    let mut table = super::dc::get_dc_table();
    let hdc = table.create_display(surface);
    let dc = table.get(hdc)?;
    dc.hwnd = hwnd;
    dc.common_dc = common_dc;
    dc.viewport_org.x = x;
    dc.viewport_org.y = y;
    dc.paint_clip = Some(clip);
    dc.paint_surface = backing;
    Some(hdc)
}

pub fn get_window_dc(hwnd: u64, whole_window: bool) -> Option<u64> {
    if hwnd == 0 {
        let mut table = super::dc::get_dc_table();
        let hdc = table.create_display(super::surface::get_primary_surface() as u64);
        table.get(hdc)?.common_dc = true;
        return Some(hdc);
    }
    let mut wm = WINDOW_MANAGER.lock();
    let window = wm.get_window(hwnd)?;
    let bounds = if whole_window {
        Rect::new(0, 0, window.rect.width(), window.rect.height())
    } else {
        window.client_bounds()
    };
    window_dc(&mut wm, hwnd, Region::rectangle(bounds).ok()?, whole_window, true)
}

/// Release a paint DC belonging to this window and caller.
pub fn end_paint(hwnd: u64, hdc: u64) -> bool {
    release_dc(hdc, Some(hwnd))
}

pub fn release_common_dc(hdc: u64) -> bool {
    release_dc(hdc, None)
}

fn release_dc(hdc: u64, paint_hwnd: Option<u64>) -> bool {
    let (process, thread) = super::window::input_context::caller_identity();
    let mut table = super::dc::get_dc_table();
    let Some(dc) = table.get(hdc) else {
        return false;
    };
    let matches = match paint_hwnd {
        Some(hwnd) => !dc.common_dc && dc.hwnd == hwnd && dc.paint_clip.is_some(),
        None => dc.common_dc,
    };
    if !matches || (dc.process_id, dc.thread_id) != (process, thread) {
        return false;
    }
    let screen_target = dc.paint_surface.is_none();
    let released = table.delete(hdc);
    drop(table);
    if released && screen_target {
        super::dc::present_display();
    }
    released
}

fn update_region(window: &WindowObject) -> Result<Region, RegionError> {
    if !window.dirty {
        return Ok(Region::default());
    }
    let client = Region::rectangle(window.client_bounds())?;
    if window.dirty_rects.is_empty() {
        return Ok(client);
    }
    Region::from_rectangles(&window.dirty_rects)?.combine(&client, RegionCombineMode::Intersection)
}

/// Return the client-coordinate bounds of a pending update.
pub fn get_update_rect(hwnd: u64) -> Option<Rect> {
    let wm = WINDOW_MANAGER.lock();
    Some(update_region(wm.get_window(hwnd)?).ok()?.bounds())
}

// =============================================================================
// invalidate_rect / validate_rect
// =============================================================================

/// Add to the region that drives the window's pending WM_PAINT.
pub fn invalidate_rect(
    hwnd: u64,
    rect: Option<crate::libs::win32k::window::Rect>,
    erase: bool,
) -> bool {
    crate::libs::win32k::window::invalidate_rect_with_erase_internal(hwnd, rect, erase)
}

/// validate_rect - Remove a rectangle from the update region.
/// Prevents WmPaint from being generated for this area.
pub fn validate_rect(hwnd: u64, rect: Option<crate::libs::win32k::window::Rect>) -> bool {
    let mut wm = WINDOW_MANAGER.lock();
    let Some(window) = wm.get_window_mut(hwnd) else {
        return false;
    };
    if !window.dirty {
        return true;
    }
    if let Some(rect) = rect {
        let Some(rect) = rect.intersect(&window.client_bounds()) else {
            return true;
        };
        let remaining = update_region(window).and_then(|existing| {
            existing.combine(&Region::rectangle(rect)?, RegionCombineMode::Difference)
        });
        let Ok(remaining) = remaining else {
            return false;
        };
        window.dirty_rects = remaining.into_rectangles();
        window.dirty = !window.dirty_rects.is_empty();
    } else {
        window.dirty = false;
        window.dirty_rects.clear();
    }
    if !window.dirty {
        window.erase_pending = false;
    }
    true
}

// =============================================================================
// RedrawWindow / update_window
// =============================================================================

/// update_window - Send WmPaint directly to a window.
/// Unlike invalidate_rect, this sends WmPaint immediately.
pub fn update_window(hwnd: u64) -> bool {
    // kprintln!("[win32k] update_window: hwnd={:#x}", hwnd);
    crate::libs::win32k::window::update_window_internal(hwnd)
}

/// RedrawWindow - Redraw all or part of a window.
/// More powerful than invalidate_rect.
pub fn redraw_window(
    hwnd: u64,
    rect: Option<crate::libs::win32k::window::Rect>,
    rgn: u64,
    flags: u32,
) -> bool {
    let _ = (hwnd, rect, rgn, flags);
    // kprintln!("[win32k] RedrawWindow: hwnd={:#x}, flags={:#x}", hwnd, flags);

    let flags = UpdateRegionFlags::new(flags);

    let _ = &flags;
    let _ = &flags;

    if flags.contains(UpdateRegionFlags::RDW_INVALIDATE) {
        invalidate_rect(hwnd, rect, flags.contains(UpdateRegionFlags::RDW_ERASE));
    }

    if flags.contains(UpdateRegionFlags::RDW_VALIDATE) {
        validate_rect(hwnd, rect);
    }

    if flags.contains(UpdateRegionFlags::RDW_UPDATENOW) {
        update_window(hwnd);
    }

    if flags.contains(UpdateRegionFlags::RDW_ERASENOW) {
        // Would send WmErasebkgnd
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::libs::win32k::window::{WindowStyle, WINDOW_MANAGER};

    fn window(style: u32) -> u64 {
        WINDOW_MANAGER
            .lock()
            .create_window(&[], &[], style, 0, 50, 70, 120, 100, None, 0, 0)
            .unwrap()
    }

    #[test]
    fn begin_paint_publishes_before_validation_and_end_paint_releases_its_dc() {
        let hwnd = window(WindowStyle::VISIBLE);
        assert!(validate_rect(hwnd, None));
        invalidate_rect(hwnd, Some(Rect::new(12, 18, 32, 38)), false);
        let pending = get_update_rect(hwnd).unwrap();
        assert_eq!(pending, Rect::new(12, 18, 32, 38));

        let mut failed_publish = false;
        assert!(begin_paint(hwnd, |_| {
            failed_publish = true;
            false
        })
        .is_none());
        assert!(failed_publish);
        assert_eq!(get_update_rect(hwnd).unwrap(), pending);

        let mut observed = None;
        let hdc = begin_paint(hwnd, |structure| {
            observed = Some(*structure);
            true
        })
        .unwrap();
        let structure = observed.unwrap();
        assert_eq!(structure.hdc, hdc);
        assert_eq!(
            Rect::new(
                structure.rc_paint_left,
                structure.rc_paint_top,
                structure.rc_paint_right,
                structure.rc_paint_bottom,
            ),
            pending
        );
        assert_eq!(structure.f_erase, 0);
        assert!(get_update_rect(hwnd).unwrap().is_empty());
        let next_update = Rect::new(3, 4, 5, 6);
        assert!(invalidate_rect(hwnd, Some(next_update), true));
        assert!(end_paint(hwnd, hdc));
        assert!(!end_paint(hwnd, hdc));
        assert_eq!(get_update_rect(hwnd), Some(next_update));
        assert!(crate::libs::win32k::window::destroy_window_internal(hwnd));
    }

    #[test]
    fn partial_validation_preserves_client_relative_region_and_erase_request() {
        let hwnd = WINDOW_MANAGER.lock().create_window(
            &[], &[], WindowStyle::VISIBLE | WindowStyle::CAPTION | WindowStyle::BORDER,
            0, 1050, 1070, 120, 100, None, 0, 0,
        ).unwrap();
        assert_eq!(
            WINDOW_MANAGER.lock().get_client_rect(hwnd).unwrap(),
            Rect::new(2, 22, 118, 98)
        );
        assert!(validate_rect(hwnd, None));
        invalidate_rect(hwnd, Some(Rect::new(-5, 3, 15, 12)), true);
        invalidate_rect(hwnd, Some(Rect::new(20, 25, 30, 30)), false);
        invalidate_rect(hwnd, Some(Rect::new(40, 35, 55, 50)), true);
        assert_eq!(get_update_rect(hwnd).unwrap(), Rect::new(0, 3, 55, 50));
        assert!(validate_rect(hwnd, Some(Rect::new(0, 0, 19, 60))));
        assert_eq!(get_update_rect(hwnd).unwrap(), Rect::new(20, 25, 55, 50));

        let mut observed = None;
        let hdc = begin_paint(hwnd, |structure| {
            observed = Some(*structure);
            true
        })
        .unwrap();
        assert_eq!(observed.unwrap().f_erase, 1);
        {
            let dc = crate::libs::win32k::dc::get_dc(hdc).unwrap();
            let clip = dc.paint_clip.as_ref().unwrap();
            assert_eq!(
                clip.rectangles(),
                &[Rect::new(1072, 1117, 1082, 1122), Rect::new(1092, 1127, 1107, 1142)]
            );
        }
        assert!(end_paint(hwnd, hdc));
        assert!(crate::libs::win32k::window::destroy_window_internal(hwnd));
    }

    #[test]
    fn begin_paint_does_not_overwrite_a_covering_window_and_repaints_after_close() {
        let (lower, upper) = {
            let mut manager = WINDOW_MANAGER.lock();
            let style = WindowStyle::VISIBLE;
            let lower = manager.create_window(&[], &[], style, 0, 2000, 2000, 100, 100, None, 0, 0).unwrap();
            let upper = manager.create_window(&[], &[], style, 0, 2050, 2000, 100, 100, None, 0, 0).unwrap();
            (lower, upper)
        };
        assert!(invalidate_rect(lower, None, false));
        for (left, right) in [(2000, 2050), (2050, 2100)] {
            let hdc = begin_paint(lower, |_| true).unwrap();
            assert_eq!(
                super::super::dc::get_dc(hdc).unwrap().paint_clip.as_ref().unwrap().rectangles(),
                &[Rect::new(left, 2000, right, 2100)],
            );
            assert!(end_paint(lower, hdc));
            if right == 2050 {
                assert!(crate::libs::win32k::window::destroy_window_internal(upper));
            }
        }
        assert!(crate::libs::win32k::window::destroy_window_internal(lower));
    }

    #[test]
    fn common_dc_clips_client_and_nonclient_regions_and_requires_its_acquiring_thread() {
        use crate::ps::thread::IDENTITY;
        use super::super::{dc, window::destroy_window_internal};

        let (lower, upper) = {
            let mut wm = WINDOW_MANAGER.lock();
            let style = WindowStyle::VISIBLE | WindowStyle::CAPTION | WindowStyle::BORDER;
            let lower = wm.create_window(&[], &[], style, 0, 3000, 3000, 120, 100, None, 0, 0)
                .unwrap();
            let upper = wm.create_window(&[], &[], WindowStyle::VISIBLE, 0, 3060, 3000, 60, 100,
                None, 0, 0).unwrap();
            (lower, upper)
        };
        let initial_paint = begin_paint(lower, |_| true).unwrap();
        assert!(end_paint(lower, initial_paint));
        assert!(invalidate_rect(lower, Some(Rect::new(4, 4, 10, 10)), false));
        let client = get_window_dc(lower, false).unwrap();
        let whole_window = get_window_dc(lower, true).unwrap();
        for (hdc, clip) in [
            (client, Rect::new(3002, 3022, 3060, 3098)),
            (whole_window, Rect::new(3000, 3000, 3060, 3100)),
        ] {
            let dc = dc::get_dc(hdc).unwrap();
            assert_eq!((dc.viewport_org.x, dc.viewport_org.y), (clip.left, clip.top));
            assert_eq!(dc.paint_clip.as_ref().unwrap().rectangles(), &[clip]);
        }
        assert_eq!(get_update_rect(lower), Some(Rect::new(4, 4, 10, 10)));
        assert!(!end_paint(lower, client));
        let owner = IDENTITY.get();
        IDENTITY.set((owner.0, owner.1 + 1));
        let released_by_other_thread = release_common_dc(client);
        IDENTITY.set(owner);
        assert!(!released_by_other_thread);
        assert!(release_common_dc(client));
        assert!(!release_common_dc(client));
        assert!(release_common_dc(whole_window));

        let paint = begin_paint(lower, |_| true).unwrap();
        assert!(!release_common_dc(paint));
        assert!(end_paint(lower, paint));
        assert!(destroy_window_internal(upper));
        assert!(destroy_window_internal(lower));
    }

    #[test]
    fn child_common_dc_writes_to_its_redirected_ancestor_and_clips_to_the_parent() {
        use super::super::{dc, raster, window::{destroy_window_internal, redirection}};

        let (parent, child) = {
            let mut wm = WINDOW_MANAGER.lock();
            let parent = wm.create_window(&[], &[], WindowStyle::VISIBLE, 0, 3500, 3500, 80, 60,
                None, 0, 0).unwrap();
            let child = wm.create_window(&[], &[], WindowStyle::VISIBLE | WindowStyle::CHILD,
                0, 55, 30, 50, 30, Some(parent), 0, 0).unwrap();
            (parent, child)
        };
        assert!(redirection::set_enabled(parent, true));
        let hdc = get_window_dc(child, false).unwrap();
        {
            let dc = dc::get_dc(hdc).unwrap();
            assert_eq!((dc.viewport_org.x, dc.viewport_org.y), (55, 30));
            assert_eq!(dc.paint_clip.as_ref().unwrap().rectangles(), &[Rect::new(55, 30, 80, 60)]);
            assert!(raster::set_pixel(&dc, 24, 1, 0xff));
            assert!(!raster::set_pixel(&dc, 25, 1, 0xff));
        }
        assert!(release_common_dc(hdc));
        let mut pixels = vec![0; 80 * 60];
        redirection::copy_surface(parent, &mut pixels).unwrap();
        assert_eq!(pixels[31 * 80 + 79], 0xff0000);
        assert_eq!(pixels[32 * 80], 0);
        assert!(destroy_window_internal(parent));
    }
}

// =============================================================================
// Coordinate Conversion Helpers
// =============================================================================

/// Convert client coordinates to screen coordinates
pub fn client_to_screen(hwnd: u64, point: &mut POINT) -> bool {
    if let Some(client_rect) = crate::libs::win32k::window::get_window_rect_internal(hwnd) {
        point.x += client_rect.left;
        point.y += client_rect.top;
        // kprintln!("[win32k] ClientToScreen: hwnd={:#x}, ({},{}) -> ({},{})",
        //             hwnd, point.x - client_rect.left, point.y - client_rect.top, point.x, point.y);
        true
    } else {
        false
    }
}

/// Convert screen coordinates to client coordinates
pub fn screen_to_client(hwnd: u64, point: &mut POINT) -> bool {
    if let Some(client_rect) = crate::libs::win32k::window::get_window_rect_internal(hwnd) {
        point.x -= client_rect.left;
        point.y -= client_rect.top;
        // kprintln!("[win32k] ScreenToClient: hwnd={:#x}, ({},{}) -> ({},{})",
        //             hwnd, point.x + client_rect.left, point.y + client_rect.top, point.x, point.y);
        true
    } else {
        false
    }
}

/// Map window coordinates to screen coordinates
pub fn map_window_points(hwnd_src: u64, hwnd_dst: u64, points: &mut [POINT]) -> bool {
    // Get source window position
    let src_rect = match crate::libs::win32k::window::get_window_rect_internal(hwnd_src) {
        Some(r) => r,
        None => return false,
    };
    // Get destination window position
    let dst_rect = match crate::libs::win32k::window::get_window_rect_internal(hwnd_dst) {
        Some(r) => r,
        None => return false,
    };

    // Transform from source to screen, then to destination
    for point in points.iter_mut() {
        point.x += src_rect.left - dst_rect.left;
        point.y += src_rect.top - dst_rect.top;
    }

    true
}

// =============================================================================
// fill_rect helper
// =============================================================================

/// Fill a rectangle with a brush.
/// Common helper used by WmErasebkgnd and other handlers.
pub fn fill_rect(hdc: u64, rect: &Rect, hbr: u64) -> i32 {
    // kprintln!("[win32k] fill_rect: hdc={:#x}, rect={:?}, hbr={:#x}",
    //         hdc, rect, hbr);

    // Get the brush color/style
    if hbr == 0 {
        // Stock NULL_BRUSH
        return 0;
    }

    // Fill the rectangle
    if let Some(mut dc) = crate::libs::win32k::dc::get_dc(hdc) {
        let _ = crate::libs::win32k::gdi_ops::gre_rectangle(
            &mut dc,
            rect.left,
            rect.top,
            rect.right,
            rect.bottom,
        );
        1
    } else {
        0
    }
}

/// Get the system background brush for a window class
pub fn get_class_long_ptr(hwnd: u64, index: i32) -> u64 {
    let _ = hwnd;
    // In a full implementation, look up the window class
    match index {
        -16 => 0, // GCLP_HBRBACKGROUND
        -12 => 0, // GCLP_HCURSOR
        -14 => 0, // GCLP_HICON
        -24 => 0, // GCLP_WNDPROC
        _ => 0,
    }
}
