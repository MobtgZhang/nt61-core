//! Visible regions for USER painting on screen and on redirected surfaces.

use super::super::region_geometry::{Region, RegionCombineMode as Mode, RegionError};
use super::{Rect, WindowManager, WindowObject, WindowStyle, MAX_WINDOWS};
use core::sync::atomic::Ordering;

impl WindowManager {
    pub(crate) fn pending_paint(
        &self,
        caller: (u64, u64),
        mut matches: impl FnMut(u64) -> bool,
    ) -> Option<u64> {
        self.windows.iter().flatten().find_map(|window| {
            (window.dirty
                && (window.process_id, window.thread_id) == caller
                && matches(window.hwnd)
                && self.is_window_drawable(window.hwnd))
            .then_some(window.hwnd)
        })
    }

    fn is_window_drawable(&self, mut hwnd: u64) -> bool {
        for _ in 0..MAX_WINDOWS {
            let Some(window) = self.get_window(hwnd).filter(|window| drawable(window)) else {
                return false;
            };
            let Some(parent) = window.parent else {
                return true;
            };
            hwnd = parent;
        }
        false
    }

    /// Clip an update to the window hierarchy in the target surface's coordinates.
    pub(crate) fn clip_paint_region(
        &self,
        mut hwnd: u64,
        mut origin: (i64, i64),
        mut update: Region,
        screen_target: bool,
        whole_window: bool,
    ) -> Result<Region, RegionError> {
        let desktop = self.desktop_window.load(Ordering::Relaxed);
        for depth in 0..MAX_WINDOWS {
            let Some(window) = self.get_window(hwnd).filter(|window| drawable(window)) else {
                return Ok(Region::default());
            };
            if depth == 0 && whole_window {
                // The caller already limited the update to the window bounds.
                origin.0 += i64::from(window.client_rect.left);
                origin.1 += i64::from(window.client_rect.top);
            } else {
                let Some(client) =
                    screen_intersection(window.client_bounds(), origin, update.bounds())
                else {
                    return Ok(Region::default());
                };
                update = update.combine(&Region::rectangle(client)?, Mode::Intersection)?;
            }
            if depth == 0 && window.style & WindowStyle::CLIP_CHILDREN != 0 {
                self.subtract_windows(&mut update, window.children.iter().copied(), origin)?;
            }

            // Top-level windows always exclude overlapping windows above them.
            // Child windows only exclude sibling windows with WS_CLIPSIBLINGS.
            origin.0 -= i64::from(window.rect.left) + i64::from(window.client_rect.left);
            origin.1 -= i64::from(window.rect.top) + i64::from(window.client_rect.top);
            match window.parent {
                Some(parent) => {
                    if window.style & WindowStyle::CLIP_SIBLINGS != 0 {
                        let parent = self.get_window(parent).ok_or(RegionError::InvalidData)?;
                        let above = parent
                            .children
                            .iter()
                            .rev()
                            .copied()
                            .take_while(|&other| other != hwnd);
                        self.subtract_windows(&mut update, above, origin)?;
                    }
                    hwnd = parent;
                }
                None => {
                    if screen_target {
                        let above = self
                            .z_order
                            .iter()
                            .rev()
                            .copied()
                            .take_while(|&other| hwnd == desktop || other != hwnd)
                            .filter(|&other| {
                                other != desktop
                                    && self.get_window(other).is_some_and(|w| w.parent.is_none())
                            });
                        self.subtract_windows(&mut update, above, origin)?;
                    }
                    return Ok(update);
                }
            }
        }
        Err(RegionError::InvalidData)
    }

    fn subtract_windows(
        &self,
        update: &mut Region,
        windows: impl Iterator<Item = u64>,
        origin: (i64, i64),
    ) -> Result<(), RegionError> {
        for hwnd in windows {
            if let Some(window) = self.get_window(hwnd).filter(|window| drawable(window)) {
                if let Some(overlap) = screen_intersection(window.rect, origin, update.bounds()) {
                    *update = update.combine(&Region::rectangle(overlap)?, Mode::Difference)?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn invalidate_exposed_clients(&mut self, former_window: u64, old_bounds: Rect) {
        let Some(window) = self.get_window(former_window) else {
            return;
        };
        if let Some(parent) = window.parent {
            let Some(parent_window) = self
                .get_window(parent)
                .filter(|_| self.is_window_drawable(parent))
            else {
                return;
            };
            let Some(exposed) = parent_window.client_bounds().intersect(&old_bounds) else {
                return;
            };
            let Some(origin) = self.client_screen_origin(Some(parent)) else {
                return;
            };
            let Some(screen) = screen_intersection(exposed, origin, SCREEN_COORDINATES) else {
                return;
            };
            let sibling_count = parent_window.children.len();
            self.invalidate_rect_with_erase(parent, Some(exposed), true);
            for index in 0..sibling_count {
                let Some(&hwnd) = self
                    .get_window(parent)
                    .and_then(|window| window.children.get(index))
                else {
                    break;
                };
                if hwnd == former_window {
                    break;
                }
                self.invalidate_client_subtree(hwnd, Some(screen));
            }
            return;
        }

        for index in 0..self.z_order.len() {
            let hwnd = self.z_order[index];
            if hwnd == former_window {
                break;
            }
            if self
                .get_window(hwnd)
                .is_some_and(|window| window.parent.is_none())
            {
                self.invalidate_client_subtree(hwnd, Some(old_bounds));
            }
        }
    }

    /// Descendants have their own update regions, including controls beneath a
    /// WS_CLIPCHILDREN parent. Walk the existing tree without kernel recursion.
    pub(super) fn invalidate_client_subtree(&mut self, root: u64, screen: Option<Rect>) {
        let mut hwnd = root;
        for _ in 0..MAX_WINDOWS {
            let Some(window) = self.get_window(hwnd) else {
                break;
            };
            let mut child = None;
            if drawable(window) {
                child = window.children.first().copied();
                if let Some(damage) = screen {
                    if let Some(origin) = self.client_screen_origin(Some(hwnd)) {
                        if let Some(overlap) =
                            screen_intersection(window.client_bounds(), origin, damage)
                        {
                            let (x, y) = origin;
                            let client = Rect::new(
                                (i64::from(overlap.left) - x) as i32,
                                (i64::from(overlap.top) - y) as i32,
                                (i64::from(overlap.right) - x) as i32,
                                (i64::from(overlap.bottom) - y) as i32,
                            );
                            self.invalidate_rect_with_erase(hwnd, Some(client), true);
                        } else {
                            // A child can draw only inside its parent's client area.
                            child = None;
                        }
                    }
                } else {
                    self.invalidate_rect_with_erase(hwnd, None, true);
                }
            }
            let Some(next) = child.or_else(|| self.next_after_subtree(root, hwnd)) else {
                break;
            };
            hwnd = next;
        }
    }

    fn next_after_subtree(&self, root: u64, mut hwnd: u64) -> Option<u64> {
        while hwnd != root {
            let parent = self.get_window(hwnd)?.parent?;
            let siblings = &self.get_window(parent)?.children;
            let index = siblings.iter().position(|&child| child == hwnd)?;
            if let Some(&sibling) = siblings.get(index + 1) {
                return Some(sibling);
            }
            hwnd = parent;
        }
        None
    }
}

const SCREEN_COORDINATES: Rect = Rect {
    left: i32::MIN,
    top: i32::MIN,
    right: i32::MAX,
    bottom: i32::MAX,
};

pub(super) fn drawable(window: &WindowObject) -> bool {
    window.visible && window.style & WindowStyle::MINIMIZE == 0
}

fn screen_intersection(rect: Rect, origin: (i64, i64), limit: Rect) -> Option<Rect> {
    let left = (i64::from(rect.left) + origin.0).max(i64::from(limit.left));
    let top = (i64::from(rect.top) + origin.1).max(i64::from(limit.top));
    let right = (i64::from(rect.right) + origin.0).min(i64::from(limit.right));
    let bottom = (i64::from(rect.bottom) + origin.1).min(i64::from(limit.bottom));
    (left < right && top < bottom)
        .then(|| Rect::new(left as i32, top as i32, right as i32, bottom as i32))
}
