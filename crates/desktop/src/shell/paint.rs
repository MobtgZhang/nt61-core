//! Repaint the shell's opaque Basic-style windows into the display staging bitmap.
use crate::graphics::{Rect, Surface};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Repaint {
    None,
    All,
    Window(u32),
}

pub struct DesktopPaint {
    desktop: Surface,
    valid: bool,
    damage: Option<Rect>,
}

impl DesktopPaint {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            desktop: Surface::new(width, height),
            valid: false,
            damage: None,
        }
    }

    pub fn begin(
        &mut self,
        frame: &mut Surface,
        all: bool,
        dirty: Option<u32>,
        damage: Option<Rect>,
        foremost: Option<(u32, Rect)>,
    ) -> Repaint {
        frame.set_draw_clip(None);
        self.damage = None;
        if all || !self.valid {
            return Repaint::All;
        }
        let Some(id) = dirty else {
            // Shell popups are drawn after this bitmap is saved.
            frame.copy_from(&self.desktop);
            return Repaint::None;
        };
        if let Some((front, bounds)) = foremost.filter(|(front, _)| *front == id) {
            let Some(region) = damage.unwrap_or(bounds).intersection(&bounds) else {
                frame.copy_from(&self.desktop);
                return Repaint::None;
            };
            frame.copy_from(&self.desktop);
            self.damage = Some(region);
            frame.set_draw_clip(Some(region));
            return Repaint::Window(front);
        }
        if let Some(region) = damage {
            frame.copy_from(&self.desktop);
            self.damage = Some(region);
            frame.set_draw_clip(Some(region));
        }
        Repaint::All
    }

    pub fn damage(&self) -> Option<Rect> {
        self.damage
    }

    pub fn finish(&mut self, frame: &Surface) {
        if let Some(rect) = self.damage {
            self.desktop.copy_region(frame, rect, rect.x, rect.y);
        } else {
            self.desktop.copy_from(frame);
        }
        self.valid = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_opaque_windows_repaint_and_expose_the_latest_pixels() {
        let back = Rect::new(2, 2, 24, 18);
        let front = Rect::new(12, 4, 16, 14);
        let mut cache = DesktopPaint::new(32, 24);
        let mut frame = Surface::new(32, 24);
        let mut draw = |all, dirty, damage, foremost, back_color, front_color| {
            let plan = cache.begin(&mut frame, all, dirty, damage, foremost);
            if plan == Repaint::All {
                frame.fill_rect(0, 0, 32, 24, 0xff112233);
                frame.fill_rect(back.x, back.y, back.width, back.height, back_color);
            }
            if foremost.is_some() && plan != Repaint::None {
                frame.fill_rect(front.x, front.y, front.width, front.height, front_color);
            }
            cache.finish(&frame);
            (plan, frame.pixel(5, 5), frame.pixel(15, 5))
        };
        let foremost = Some((2, front));
        draw(true, None, None, foremost, 0xff445566, 0xff778899);
        assert_eq!(
            draw(false, Some(1), Some(back), foremost, 0xffaabbcc, 0xff778899),
            (Repaint::All, Some(0xffaabbcc), Some(0xff778899)),
        );
        assert_eq!(
            draw(
                false,
                Some(2),
                Some(front),
                foremost,
                0xffaabbcc,
                0xffddeeff
            ),
            (Repaint::Window(2), Some(0xffaabbcc), Some(0xffddeeff)),
        );
        assert_eq!(
            draw(true, None, None, None, 0xffaabbcc, 0xffddeeff),
            (Repaint::All, Some(0xffaabbcc), Some(0xffaabbcc)),
        );
    }
}
