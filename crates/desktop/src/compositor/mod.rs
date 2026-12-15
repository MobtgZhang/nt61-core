pub mod transition;
use crate::graphics::Surface;
use crate::window::Rect;
use alloc::vec::Vec;

pub mod aero;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SurfaceHandle(pub u32);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectedSurface {
    pub handle: SurfaceHandle,
    pub owner: u32,
    pub bounds: Rect,
    pub visible: bool,
    pub opaque: bool,
    pub z_order: u32,
    pub pixels: Vec<u32>,
}

impl RedirectedSurface {
    pub fn new(handle: u32, owner: u32, bounds: Rect, z_order: u32) -> Self {
        Self {
            handle: SurfaceHandle(handle),
            owner,
            bounds,
            visible: true,
            opaque: true,
            z_order,
            pixels: alloc::vec![0; bounds.width as usize * bounds.height as usize],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Compositor {
    pub width: u32,
    pub height: u32,
    pub surfaces: Vec<RedirectedSurface>,
    next_surface: u32,
}

impl Compositor {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            surfaces: Vec::new(),
            next_surface: 1,
        }
    }

    pub fn begin(&mut self, owner: u32, bounds: Rect) -> SurfaceHandle {
        let handle = SurfaceHandle(self.next_surface.min(0xFFFF).max(1));
        self.next_surface = self.next_surface.saturating_add(1);
        let z_order = self
            .surfaces
            .last()
            .map_or(1, |surface| surface.z_order + 1);
        self.surfaces
            .push(RedirectedSurface::new(handle.0, owner, bounds, z_order));
        handle
    }

    pub fn surface(&self, handle: SurfaceHandle) -> Option<&RedirectedSurface> {
        self.surfaces
            .iter()
            .find(|surface| surface.handle == handle)
    }

    pub fn surface_mut(&mut self, handle: SurfaceHandle) -> Option<&mut RedirectedSurface> {
        self.surfaces
            .iter_mut()
            .find(|surface| surface.handle == handle)
    }

    pub fn remove(&mut self, handle: SurfaceHandle) -> bool {
        let before = self.surfaces.len();
        self.surfaces.retain(|surface| surface.handle != handle);
        if self.surfaces.len() != before {
            self.surfaces
                .iter_mut()
                .enumerate()
                .for_each(|(index, surface)| surface.z_order = index as u32 + 1);
            true
        } else {
            false
        }
    }

    pub fn bring_to_front(&mut self, handle: SurfaceHandle) {
        let Some(position) = self
            .surfaces
            .iter()
            .position(|surface| surface.handle == handle)
        else {
            return;
        };
        let surface = self.surfaces.remove(position);
        self.surfaces.push(surface);
        self.surfaces
            .iter_mut()
            .enumerate()
            .for_each(|(index, surface)| {
                surface.z_order = index as u32 + 1;
            });
    }

    pub fn topmost_at(&self, x: i32, y: i32) -> Option<SurfaceHandle> {
        self.surfaces
            .iter()
            .filter(|surface| surface.visible && surface.bounds.contains(x, y))
            .max_by_key(|surface| surface.z_order)
            .map(|surface| surface.handle)
    }

    pub fn invalidate(&mut self, handle: SurfaceHandle) {
        if let Some(surface) = self.surface_mut(handle) {
            surface.pixels.fill(0);
        }
    }

    pub fn compose(&self, wallpaper: &Surface) -> Surface {
        let mut output = Surface::new(self.width, self.height);
        for y in 0..self.height {
            for x in 0..self.width {
                output.set_pixel(x, y, wallpaper.pixel(x, y).unwrap_or(0xFF00_0000));
            }
        }
        for surface in &self.surfaces {
            if !surface.visible {
                continue;
            }
            for row in 0..surface.bounds.height {
                for column in 0..surface.bounds.width {
                    let index = row as usize * surface.bounds.width as usize + column as usize;
                    if let Some(source) = surface.pixels.get(index) {
                        let x = surface.bounds.x + column as i32;
                        let y = surface.bounds.y + row as i32;
                        if x >= 0 && y >= 0 && x < self.width as i32 && y < self.height as i32 {
                            if surface.opaque {
                                output.set_pixel(x as u32, y as u32, *source | 0xFF00_0000);
                            } else {
                                output.blend_pixel(x as u32, y as u32, *source);
                            }
                        }
                    }
                }
            }
        }
        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graphics::Surface;

    #[test]
    fn redirected_surfaces_compose_by_z_order() {
        let backdrop = Surface::new(64, 64);
        let mut compositor = Compositor::new(64, 64);
        let bottom = compositor.begin(1, Rect::new(0, 0, 64, 64));
        let top = compositor.begin(2, Rect::new(8, 8, 32, 32));
        compositor.surfaces[(bottom.0 - 1) as usize].pixels[0] = 0xFF00_00FF;
        compositor.surfaces[(top.0 - 1) as usize].pixels[0] = 0xFF00_FF00;
        let output = compositor.compose(&backdrop);
        assert_eq!(output.pixel(0, 0), Some(0xFF00_00FF));
        assert_eq!(output.pixel(8, 8), Some(0xFF00_FF00));
    }
}

pub mod damage;
