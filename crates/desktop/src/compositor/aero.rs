//! Primitives for drawing themed controls, window chrome and menus.

use crate::graphics::surface::lerp_color;
use crate::graphics::Rect;
use crate::graphics::Surface;

fn graphics_rect(rect: Rect) -> crate::graphics::Rect {
    crate::graphics::Rect::new(rect.x, rect.y, rect.width, rect.height)
}

pub const WINDOW_BODY: u32 = 0xFFF0_F0F0;
pub const WINDOW_BORDER: u32 = 0xB300_0000;
pub const ELEMENT_BORDER: u32 = 0xFF8E_8F8F;
pub const ELEMENT_HOVER_BORDER: u32 = 0xFF3C_7FB1;
pub const ELEMENT_ACTIVE_BORDER: u32 = 0xFF6D_91AB;
pub const ELEMENT_SURFACE: u32 = 0xFFF2_F2F2;

pub fn blend_rect(surface: &mut Surface, bounds: Rect, color: u32) {
    surface.blend_rect(bounds, color);
}

pub fn blend_rounded_rect(surface: &mut Surface, bounds: Rect, radius: u32, color: u32) {
    surface.blend_rounded_rect(bounds, radius, color);
}

pub fn vertical_gradient(surface: &mut Surface, top: u32, bottom: u32) {
    surface.vertical_gradient(top, bottom);
}

pub fn radial_blend(
    surface: &mut Surface,
    center_x: u32,
    center_y: u32,
    diameter: u32,
    center: u32,
    edge: u32,
    center_alpha: u8,
    edge_alpha: u8,
) {
    let radius = diameter as i32 / 2;
    let left = center_x.saturating_sub(radius.max(0) as u32);
    let top = center_y.saturating_sub(radius.max(0) as u32);
    for row in 0..diameter {
        for column in 0..diameter {
            let dx = column as i32 - radius;
            let dy = row as i32 - radius;
            let distance_squared = (dx * dx + dy * dy) as u64;
            let limit = (radius.max(0) as u64).pow(2);
            if distance_squared > limit {
                continue;
            }
            let scale = if limit == 0 {
                0
            } else {
                (distance_squared * 255 / limit) as u32
            };
            let color = lerp_color(center, edge, scale);
            let alpha = ((center_alpha as u32 * (255 - scale) + edge_alpha as u32 * scale) / 255)
                .min(255) as u8;
            surface.blend_pixel(
                left + column,
                top + row,
                ((alpha as u32) << 24) | (color & 0x00FF_FFFF),
            );
        }
    }
}

pub fn glass_button(surface: &mut Surface, bounds: Rect, selected: bool) {
    let fill = if selected { 0xE86B_B2E6 } else { 0x88FF_FFFF };
    surface.blend_rounded_rect(bounds, 3, fill);
    surface.blend_rect(
        Rect::new(
            bounds.x + 1,
            bounds.y + 1,
            bounds.width.saturating_sub(2),
            1,
        ),
        0x90FF_FFFF,
    );
}

pub fn superbar_button(surface: &mut Surface, bounds: Rect, selected: bool) {
    let denominator = bounds.height.saturating_sub(1).max(1);
    for row in 0..bounds.height {
        let scale = row * 255 / denominator;
        let color = if selected {
            if scale < 128 {
                alpha_lerp(0xB8E6_F5FF, 0x7089_C5EA, scale * 255 / 128)
            } else {
                alpha_lerp(0x8825_6E9E, 0xC87B_C9F0, (scale - 128) * 255 / 127)
            }
        } else if scale < 115 {
            alpha_lerp(0x80FF_FFFF, 0x4DFF_FFFF, scale * 255 / 115)
        } else if scale < 128 {
            alpha_lerp(0x4DFF_FFFF, 0x1A00_0000, (scale - 115) * 255 / 13)
        } else if scale < 192 {
            0x1A00_0000
        } else {
            alpha_lerp(0x1A00_0000, 0x80FF_FFFF, (scale - 192) * 255 / 63)
        };
        surface.blend_rect(
            Rect::new(bounds.x, bounds.y + row as i32, bounds.width, 1),
            color,
        );
    }
    surface.blend_rounded_rect(bounds, 3, 0x20FF_FFFF);
    surface.blend_rect(Rect::new(bounds.x, bounds.y, bounds.width, 1), 0xB4FF_FFFF);
    surface.blend_rect(
        Rect::new(
            bounds.x,
            bounds.y + bounds.height.saturating_sub(1) as i32,
            bounds.width,
            1,
        ),
        0x4D00_0000,
    );
}

pub fn window_body(surface: &mut Surface, bounds: Rect) {
    surface.fill_rect(bounds.x, bounds.y, bounds.width, bounds.height, WINDOW_BODY);
    surface.blend_rect(
        Rect::new(bounds.x, bounds.y, bounds.width, 1),
        WINDOW_BORDER,
    );
    surface.blend_rect(
        Rect::new(
            bounds.x,
            bounds.y + bounds.height.saturating_sub(1) as i32,
            bounds.width,
            1,
        ),
        WINDOW_BORDER,
    );
    surface.blend_rect(
        Rect::new(bounds.x, bounds.y, 1, bounds.height),
        WINDOW_BORDER,
    );
    surface.blend_rect(
        Rect::new(
            bounds.x + bounds.width.saturating_sub(1) as i32,
            bounds.y,
            1,
            bounds.height,
        ),
        WINDOW_BORDER,
    );
    surface.blend_rect(Rect::new(bounds.x, bounds.y, bounds.width, 1), 0x40FF_FFFF);
}

pub fn shadow(surface: &mut Surface, bounds: Rect, radius: u32) {
    surface.shadow_rect(bounds, radius);
}

pub fn control_group(surface: &mut Surface, bounds: Rect, active: bool) {
    let alpha = if active { 0x33FF_FFFF } else { 0x1FFF_FFFF };
    surface.blend_rect(bounds, alpha);
    surface.blend_rect(bounds, 0x4D00_0000);
    surface.blend_rect(Rect::new(bounds.x, bounds.y, bounds.width, 1), 0xA0FF_FFFF);
    surface.blend_rect(
        Rect::new(
            bounds.x,
            bounds.y + bounds.height.saturating_sub(1) as i32,
            bounds.width,
            1,
        ),
        0x80FF_FFFF,
    );
    surface.blend_rect(Rect::new(bounds.x, bounds.y, 1, bounds.height), 0x80FF_FFFF);
    surface.blend_rect(
        Rect::new(
            bounds.x + bounds.width.saturating_sub(1) as i32,
            bounds.y,
            1,
            bounds.height,
        ),
        0x80FF_FFFF,
    );
    for offset in [29, 58] {
        let separator_x = bounds.x + offset;
        surface.blend_rect(
            Rect::new(separator_x, bounds.y, 1, bounds.height),
            0x4D00_0000,
        );
    }
}

pub fn arrow_right(surface: &mut Surface, bounds: Rect, color: u32) {
    arrow_horizontal(surface, bounds, color, false);
}

pub fn arrow_left(surface: &mut Surface, bounds: Rect, color: u32) {
    arrow_horizontal(surface, bounds, color, true);
}

fn arrow_horizontal(surface: &mut Surface, bounds: Rect, color: u32, left: bool) {
    let half_height = bounds.height.saturating_sub(1) as f32 / 2.0;
    for row in 0..bounds.height {
        for column in 0..bounds.width {
            let column_from_base = if left {
                bounds.width - 1 - column
            } else {
                column
            };
            let ratio =
                1.0 - column_from_base as f32 / bounds.width.saturating_sub(1).max(1) as f32;
            let distance = (row as f32 - half_height).abs();
            let coverage = if distance <= half_height * ratio - 1.0 {
                255
            } else if distance <= half_height * ratio {
                ((half_height * ratio - distance) * 255.0) as u8
            } else {
                0
            };
            if coverage != 0 {
                let alpha = ((color >> 24) * coverage as u32 / 255) as u8;
                surface.blend_pixel(
                    bounds.x.saturating_add(column as i32) as u32,
                    bounds.y.saturating_add(row as i32) as u32,
                    ((alpha as u32) << 24) | (color & 0x00FF_FFFF),
                );
            }
        }
    }
}

pub fn shadow_rect(surface: &mut Surface, bounds: Rect, radius: u32) {
    surface.shadow_rect(bounds, radius);
}

pub fn rounded_window(surface: &mut Surface, bounds: Rect, radius: u32, fill: u32) {
    if bounds.width == 0 || bounds.height == 0 {
        return;
    }
    let rect = graphics_rect(bounds);
    surface.rounded_rect(rect, radius, fill);
    let highlight = Rect::new(bounds.x, bounds.y, bounds.width, 1);
    surface.fill_rect(highlight.x, highlight.y, highlight.width, 1, 0xB4FF_FFFF);
}

/// Paint the outer and inner outlines without altering the interior.
pub fn window_border(surface: &mut Surface, bounds: Rect, radius: u32) {
    surface.stroke_rounded_rect(bounds, radius, 1, 0xA020_3040);
    let inner = Rect::new(
        bounds.x + 1,
        bounds.y + 1,
        bounds.width.saturating_sub(2),
        bounds.height.saturating_sub(2),
    );
    surface.stroke_rounded_rect(inner, radius.saturating_sub(1), 1, 0xA0FF_FFFF);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WindowControlButtonKind {
    Minimize,
    Maximize,
    Restore,
    Close,
    DisabledClose,
}

pub fn window_control_group(surface: &mut Surface, bounds: Rect, active: bool) {
    let fill = if active { 0x4DFF_FFFF } else { 0x33FF_FFFF };
    surface.blend_rounded_rect(bounds, 5, fill);
    surface.blend_rounded_rect(bounds, 5, 0x4D00_0000);
    surface.blend_rect(
        Rect::new(bounds.x + 1, bounds.y, bounds.width.saturating_sub(2), 1),
        0xB4FF_FFFF,
    );
    for offset in [29, 58].into_iter().filter(|_| bounds.width > 44) {
        let separator_x = bounds.x + offset;
        surface.blend_rect(
            Rect::new(separator_x, bounds.y, 1, bounds.height),
            0x4D00_0000,
        );
    }
}

pub fn window_control_button(
    surface: &mut Surface,
    bounds: Rect,
    kind: WindowControlButtonKind,
    hovered: bool,
) {
    let denominator = bounds.height.saturating_sub(1).max(1);
    for row in 0..bounds.height {
        let scale = row * 255 / denominator;
        let color = match kind {
            WindowControlButtonKind::Minimize
            | WindowControlButtonKind::Maximize
            | WindowControlButtonKind::Restore => {
                if hovered {
                    if scale < 128 {
                        alpha_lerp(0xB8E6_F5FF, 0x7089_C5EA, scale * 255 / 128)
                    } else {
                        alpha_lerp(0x8825_6E9E, 0xC87B_C9F0, (scale - 128) * 255 / 127)
                    }
                } else if scale < 115 {
                    alpha_lerp(0x80FF_FFFF, 0x4DFF_FFFF, scale * 255 / 115)
                } else if scale < 128 {
                    alpha_lerp(0x4DFF_FFFF, 0x1A00_0000, (scale - 115) * 255 / 13)
                } else if scale < 192 {
                    0x1A00_0000
                } else {
                    alpha_lerp(0x1A00_0000, 0x80FF_FFFF, (scale - 192) * 255 / 63)
                }
            }
            WindowControlButtonKind::Close => {
                if !hovered {
                    alpha_lerp(0xD8CF_8B7E, 0xD89D_3324, scale)
                } else if scale < 128 {
                    alpha_lerp(0xFFE0_A197, 0xFFCF_796A, scale * 255 / 128)
                } else {
                    alpha_lerp(0xFFCF_796A, 0xFFD5_4F36, (scale - 128) * 255 / 127)
                }
            }
            WindowControlButtonKind::DisabledClose => alpha_lerp(0x80EA_F0F8, 0x4086_96AB, scale),
        };
        surface.blend_rect(
            Rect::new(bounds.x, bounds.y + row as i32, bounds.width, 1),
            color,
        );
    }
    surface.blend_rect(Rect::new(bounds.x, bounds.y, bounds.width, 1), 0x60FF_FFFF);
    surface.blend_rect(
        Rect::new(
            bounds.x,
            bounds.y + bounds.height.saturating_sub(1) as i32,
            bounds.width,
            1,
        ),
        0x4D00_0000,
    );
    let cx = bounds.x + bounds.width as i32 / 2;
    let cy = bounds.y + bounds.height as i32 / 2;
    let ink = match kind {
        WindowControlButtonKind::Close => 0xFFFFFFFF,
        WindowControlButtonKind::DisabledClose => 0xFF81909D,
        _ => 0xFF183046,
    };
    match kind {
        WindowControlButtonKind::Minimize => surface.fill_rect(cx - 4, cy + 2, 8, 2, ink),
        WindowControlButtonKind::Maximize => {
            surface.fill_rect(cx - 4, cy - 4, 9, 2, ink);
            surface.fill_rect(cx - 4, cy + 3, 9, 1, ink);
            surface.fill_rect(cx - 4, cy - 2, 1, 5, ink);
            surface.fill_rect(cx + 4, cy - 2, 1, 5, ink);
        }
        WindowControlButtonKind::Restore => {
            for (x, y) in [(cx - 1, cy - 4), (cx - 4, cy - 1)] {
                surface.fill_rect(x, y, 7, 2, ink);
                surface.fill_rect(x, y + 6, 7, 1, ink);
                surface.fill_rect(x, y + 2, 1, 4, ink);
                surface.fill_rect(x + 6, y + 2, 1, 4, ink);
            }
        }
        WindowControlButtonKind::Close | WindowControlButtonKind::DisabledClose => {
            for n in -4..=4 {
                surface.fill_rect(cx + n, cy + n, 2, 1, ink);
                surface.fill_rect(cx - n, cy + n, 2, 1, ink);
            }
        }
    }
}

/// Explorer's translucent icon highlight: pale border, inner highlight and
/// a blue lower gradient. It must be composited before the icon itself.
pub fn desktop_selection(surface: &mut Surface, b: Rect, selected: bool, hovered: bool) {
    if hovered {
        selection(surface, b, selected, hovered);
    }
}

#[cfg(test)]
mod desktop_selection_tests {
    use super::*;

    #[test]
    fn moving_away_from_a_clicked_icon_restores_the_wallpaper() {
        let mut background = Surface::new(96, 96);
        background.fill_rect(0, 0, 96, 96, 0xff327ca4);
        let mut frame = background.clone();
        desktop_selection(&mut frame, Rect::new(8, 8, 72, 80), true, false);
        assert!(
            frame == background,
            "selection must not leave a hover shadow"
        );
        desktop_selection(&mut frame, Rect::new(8, 8, 72, 80), true, true);
        assert_ne!(frame, background);
    }
}

pub fn selection(surface: &mut Surface, b: Rect, selected: bool, hovered: bool) {
    let border = if selected { 0xD06C_AAD9 } else { 0xA0D7_EEFF };
    surface.blend_rounded_rect(b, 3, border);
    let inner = Rect::new(
        b.x + 1,
        b.y + 1,
        b.width.saturating_sub(2),
        b.height.saturating_sub(2),
    );
    surface.blend_rounded_rect(inner, 2, 0x80FF_FFFF);
    let (top, bottom) = if selected {
        (if hovered { 0x685C_BCFF } else { 0x405C_BCFF }, 0x8862_AFE3)
    } else {
        (0x20FF_FFFF, 0x484E_A5DE)
    };
    for y in 0..inner.height {
        let color = alpha_lerp(top, bottom, y * 255 / inner.height.max(1));
        surface.blend_rect(
            Rect::new(
                inner.x + 1,
                inner.y + y as i32,
                inner.width.saturating_sub(2),
                1,
            ),
            color,
        );
    }
}

fn alpha_lerp(a: u32, b: u32, t: u32) -> u32 {
    let alpha = ((a >> 24) * (255 - t) + (b >> 24) * t) / 255;
    (alpha << 24) | (lerp_color(a, b, t) & 0xffffff)
}

/// Win7 context menus have an opaque neutral body; the glass belongs to
/// the window frame and Start panel, while menu shadows remain translucent.
pub fn menu_surface(surface: &mut Surface, b: Rect) {
    shadow(surface, b, 5);
    surface.fill_rect(b.x, b.y, b.width, b.height, 0xFF979797);
    surface.fill_rect(
        b.x + 1,
        b.y + 1,
        b.width.saturating_sub(2),
        b.height.saturating_sub(2),
        0xFFF5F5F5,
    );
    surface.fill_rect(b.x + 2, b.y + 2, 26, b.height.saturating_sub(4), 0xFFF0F0F0);
    surface.fill_rect(b.x + 28, b.y + 3, 1, b.height.saturating_sub(6), 0xFFE1E1E1);
    surface.fill_rect(b.x + 29, b.y + 3, 1, b.height.saturating_sub(6), 0xFFFFFFFF);
}

pub fn menu_item(surface: &mut Surface, b: Rect, hovered: bool) {
    if !hovered {
        return;
    }
    surface.blend_rounded_rect(b, 3, 0xFFAECEE7);
    let inner = Rect::new(
        b.x + 1,
        b.y + 1,
        b.width.saturating_sub(2),
        b.height.saturating_sub(2),
    );
    surface.blend_rounded_rect(inner, 2, 0xFFF0F8FF);
    for y in 1..inner.height.saturating_sub(1) {
        let color = lerp_color(0xFFF2F8FD, 0xFFD9EBFA, y * 255 / inner.height.max(1));
        surface.fill_rect(
            inner.x + 1,
            inner.y + y as i32,
            inner.width.saturating_sub(2),
            1,
            color,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_outline_preserves_the_frame_interior() {
        let mut surface = Surface::new(80, 60);
        surface.fill_rect(0, 0, 80, 60, 0xFF4080C0);
        window_border(&mut surface, Rect::new(8, 8, 64, 44), 6);
        assert_eq!(surface.pixel(40, 20), Some(0xFF4080C0));
        assert_eq!(surface.pixel(7, 20), Some(0xFF4080C0));
        assert_ne!(surface.pixel(8, 20), Some(0xFF4080C0));
        assert_ne!(surface.pixel(9, 20), Some(0xFF4080C0));
    }

    #[test]
    fn caption_gradients_retain_the_backdrop() {
        let bounds = Rect::new(0, 0, 29, 20);
        let mut dark = Surface::new(29, 20);
        let mut light = Surface::new(29, 20);
        dark.fill_rect(0, 0, 29, 20, 0xFF104060);
        light.fill_rect(0, 0, 29, 20, 0xFFA0C0E0);
        window_control_button(&mut dark, bounds, WindowControlButtonKind::Minimize, false);
        window_control_button(&mut light, bounds, WindowControlButtonKind::Minimize, false);
        // Away from the glyph, a translucent gradient must depend on the backdrop.
        assert_ne!(dark.pixel(2, 4), light.pixel(2, 4));
        assert_eq!(alpha_lerp(0x40FFFFFF, 0x80000000, 128) >> 24, 96);
    }

    #[test]
    fn menu_arrow_points_right() {
        let mut surface = Surface::new(9, 11);
        arrow_right(&mut surface, Rect::new(0, 0, 9, 11), 0xFFFFFFFF);
        let left = (0..11)
            .filter(|y| surface.pixel(1, *y).unwrap() != 0)
            .count();
        let right = (0..11)
            .filter(|y| surface.pixel(7, *y).unwrap() != 0)
            .count();
        assert!(left > right, "the triangle base must be on the left");
    }

    #[test]
    fn shadow_and_rounded_window_are_composed() {
        let mut surface = Surface::new(48, 48);
        let bounds = Rect::new(8, 8, 32, 24);
        shadow_rect(&mut surface, bounds, 4);
        rounded_window(&mut surface, bounds, 6, 0xE8F4_F9FD);

        assert_ne!(surface.pixel(7, 8), Some(0));
        assert_ne!(surface.pixel(8, 8), Some(0));
        assert_eq!(
            surface.pixel(bounds.x as u32, bounds.y as u32),
            Some(0xB4FF_FFFF)
        );
        assert_ne!(
            surface.pixel(bounds.x as u32 + 31, bounds.y as u32 + 1),
            Some(0xB4FF_FFFF)
        );
    }
}
