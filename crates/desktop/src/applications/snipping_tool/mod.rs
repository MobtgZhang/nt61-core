use crate::graphics::{Rect, Surface};

pub struct Selection {
    pub window: u32,
    desktop: Surface,
    start: Option<(i32, i32)>,
    end: (i32, i32),
}

impl Selection {
    pub fn new(window: u32, desktop: Surface) -> Self {
        Self {
            window,
            desktop,
            start: None,
            end: (0, 0),
        }
    }

    pub fn pointer(&mut self, point: (i32, i32), pressed: bool) {
        let point = (
            point
                .0
                .clamp(0, self.desktop.width().saturating_sub(1) as i32),
            point
                .1
                .clamp(0, self.desktop.height().saturating_sub(1) as i32),
        );
        if pressed {
            self.start = Some(point);
        }
        self.end = point;
    }

    pub fn dragging(&self) -> bool {
        self.start.is_some()
    }

    fn bounds(&self) -> Option<Rect> {
        let (x, y) = self.start?;
        let (target_x, target_y) = self.end;
        Some(Rect::new(
            x.min(target_x),
            y.min(target_y),
            1 + x.abs_diff(target_x),
            1 + y.abs_diff(target_y),
        ))
    }

    pub fn capture(&self) -> Option<Surface> {
        let bounds = self.bounds()?;
        if bounds.width == 1 && bounds.height == 1 {
            return None;
        }
        let mut image = Surface::new(bounds.width, bounds.height);
        image.copy_region(&self.desktop, bounds, 0, 0);
        Some(image)
    }

    pub fn draw(&self, frame: &mut Surface) {
        frame.copy_from(&self.desktop);
        frame.blend_rect(Rect::new(0, 0, frame.width(), frame.height()), 0xA0FFFFFF);
        if let Some(bounds) = self.bounds() {
            frame.copy_region(&self.desktop, bounds, bounds.x, bounds.y);
            frame.stroke_rounded_rect(bounds, 0, 1, 0xFFD92323);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_drag_crops_unshaded_pixels_and_clips_to_screen() {
        let mut desktop = Surface::new(5, 4);
        desktop.fill_rect(0, 0, 5, 4, 0xff008800);
        let mut selection = Selection::new(1, desktop);
        selection.pointer((4, 3), true);
        selection.pointer((2, -1), false);
        let mut preview = Surface::new(5, 4);
        selection.draw(&mut preview);
        assert_ne!(preview.pixel(0, 0), Some(0xff008800));
        let image = selection.capture().unwrap();
        assert_eq!((image.width(), image.height()), (3, 4));
        assert!(image.pixels().iter().all(|&pixel| pixel == 0xff008800));
    }
}
