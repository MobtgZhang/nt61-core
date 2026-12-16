use crate::graphics::{surface::lerp_color, Rect, Surface};
use alloc::{format, string::String};
use nt61_win32_metrics::{colorref_to_argb, VISUAL_STYLE_COLORS};

pub fn paint_basic_frame(surface: &mut Surface, bounds: Rect, active: bool) {
    ThemeTokens::windows7_basic().paint_window_frame(surface, bounds, active);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeKind {
    Aero,
    Basic,
    Classic,
    HighContrast,
    HighContrastOne,
    HighContrastTwo,
    HighContrastWhite,
}

impl ThemeKind {
    pub fn is_high_contrast(self) -> bool {
        matches!(self, Self::HighContrast | Self::HighContrastOne | Self::HighContrastTwo | Self::HighContrastWhite)
    }

    pub fn desktop_color(self) -> u32 {
        colorref_to_argb(self.system_colors()[1])
    }

    pub fn system_colors(self) -> &'static [u32; 31] {
        &VISUAL_STYLE_COLORS[match self {
            Self::Aero | Self::Basic => 0,
            Self::Classic => 1,
            Self::HighContrast => 2,
            Self::HighContrastOne => 3,
            Self::HighContrastTwo => 4,
            Self::HighContrastWhite => 5,
        }]
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Theme {
    pub kind: ThemeKind,
    pub name: String,
    pub composition: bool,
    pub glass: bool,
    pub base: String,
    pub frame: String,
    pub text: String,
    pub taskbar: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThemeTokens {
    pub window_background: u32,
    pub window_frame_active: u32,
    pub window_frame_inactive: u32,
    pub text_primary: u32,
    pub button_normal: u32,
    pub button_hover: u32,
    pub button_pressed: u32,
    pub button_disabled: u32,
    pub highlight: u32,
    pub titlebar_height: u32,
    pub window_corner_radius: u32,
    pub taskbar_height: u32,
    pub taskbar_background: u32,
    pub taskbar_text: u32,
    taskbar_notification: u32,
    taskbar_border: u32,
    taskbar_highlight: u32,
    caption_text: [u32; 2],
}

impl ThemeTokens {
    pub fn windows7_basic() -> Self {
        Self {
            window_background: 0xFFF0F0F0,
            window_frame_active: 0xFF9AA5B1,
            window_frame_inactive: 0xFFB8C0C8,
            text_primary: 0xFF101418,
            button_normal: 0xFFF2F2F2,
            button_hover: 0xFFDCEAFB,
            button_pressed: 0xFFC2D9F5,
            button_disabled: 0xFFE5E8EA,
            highlight: 0xFF386CA6,
            titlebar_height: 30,
            window_corner_radius: 4,
            taskbar_height: 40,
            // Sampled from the 800x600 SP1 Basic captures in docs/desktop/baselines.
            taskbar_background: 0xFFA7C0DC,
            taskbar_text: 0xFFFFFFFF,
            taskbar_notification: 0xFF8194AA,
            taskbar_border: 0xFF434D58,
            taskbar_highlight: 0xFFCAD9EA,
            caption_text: [0xFF000000; 2],
        }
    }

    pub fn aero() -> Self {
        Self {
            window_frame_active: 0xFF4580C4,
            window_frame_inactive: 0xFF6D96C7,
            button_normal: 0xFFF2F2F2,
            caption_text: [0xFFFFFFFF, 0xFF000000],
            ..Self::windows7_basic()
        }
    }

    pub fn classic() -> Self {
        Self {
            window_background: 0xFFD4D0C8,
            window_frame_active: 0xFF0A246A,
            window_frame_inactive: 0xFF808080,
            text_primary: 0xFF000000,
            button_normal: 0xFFD4D0C8,
            button_hover: 0xFFD4D0C8,
            button_pressed: 0xFFC0C0C0,
            button_disabled: 0xFFD4D0C8,
            highlight: 0xFF000080,
            titlebar_height: 18,
            window_corner_radius: 0,
            taskbar_height: 28,
            taskbar_background: 0xFFD4D0C8,
            taskbar_text: 0xFF000000,
            taskbar_notification: 0xFFD4D0C8,
            taskbar_border: 0xFFD4D0C8,
            taskbar_highlight: 0xFFFFFFFF,
            caption_text: [0xFFFFFFFF, 0xFFD4D0C8],
        }
    }

    pub fn high_contrast() -> Self {
        Self::high_contrast_for(ThemeKind::HighContrast)
    }

    fn high_contrast_for(kind: ThemeKind) -> Self {
        let palette = kind.system_colors();
        let color = |index: usize| colorref_to_argb(palette[index]);
        Self {
            window_background: color(5),
            window_frame_active: color(2),
            window_frame_inactive: color(3),
            text_primary: color(8),
            button_normal: color(15),
            button_hover: color(22),
            button_pressed: color(16),
            button_disabled: color(15),
            highlight: color(13),
            titlebar_height: 30,
            window_corner_radius: 0,
            taskbar_height: 40,
            taskbar_background: color(15),
            taskbar_text: color(18),
            taskbar_notification: color(15),
            taskbar_border: color(6),
            taskbar_highlight: color(15),
            caption_text: [color(9), color(19)],
        }
    }

    pub fn for_theme(kind: ThemeKind) -> Self {
        match kind {
            ThemeKind::Aero => Self::aero(),
            ThemeKind::Basic => Self::windows7_basic(),
            ThemeKind::Classic => Self::classic(),
            _ => Self::high_contrast_for(kind),
        }
    }

    pub fn for_palette(kind: ThemeKind, palette: &[u32; 31]) -> Self {
        let defaults = kind.system_colors();
        let mut tokens = Self::for_theme(kind);
        let override_color = |target: &mut u32, index: usize| {
            if palette[index] != defaults[index] {
                *target = colorref_to_argb(palette[index]);
            }
        };
        override_color(&mut tokens.window_background, if kind.is_high_contrast() { 5 } else { 15 });
        override_color(&mut tokens.window_frame_active, 2);
        override_color(&mut tokens.window_frame_inactive, 3);
        override_color(&mut tokens.caption_text[0], 9);
        override_color(&mut tokens.caption_text[1], 19);
        override_color(&mut tokens.text_primary, 8);
        override_color(&mut tokens.button_normal, 15);
        override_color(&mut tokens.highlight, 13);
        if kind == ThemeKind::Classic || kind.is_high_contrast() {
            override_color(&mut tokens.taskbar_background, 15);
            override_color(&mut tokens.taskbar_notification, 15);
            override_color(&mut tokens.taskbar_text, 18);
        }
        tokens
    }

    pub fn paint_window_frame(&self, surface: &mut Surface, bounds: Rect, active: bool) {
        let color = if active {
            self.window_frame_active
        } else {
            self.window_frame_inactive
        };
        surface.fill_rect(bounds.x, bounds.y, bounds.width, bounds.height, color);
    }

    pub fn caption_text(&self, active: bool) -> u32 {
        self.caption_text[usize::from(!active)]
    }

    pub fn paint_taskbar(&self, surface: &mut Surface, bounds: Rect, notification_left: i32) {
        let notification_offset = (i64::from(notification_left) - i64::from(bounds.x))
            .clamp(0, i64::from(bounds.width)) as u32;
        surface.fill_rect(
            bounds.x, bounds.y, bounds.width, bounds.height, self.taskbar_background,
        );
        surface.fill_rect(
            bounds.x + notification_offset as i32,
            bounds.y,
            bounds.width - notification_offset,
            bounds.height,
            self.taskbar_notification,
        );
        if self.taskbar_notification != self.taskbar_background && notification_offset < bounds.width {
            let fade_width = 44.min(notification_offset);
            let notification_x = bounds.x + notification_offset as i32;
            for column in 0..fade_width {
                let mix = (column + 1) * 255 / (fade_width + 1);
                let color = lerp_color(self.taskbar_background, self.taskbar_notification, mix);
                surface.fill_rect(notification_x - fade_width as i32 + column as i32,
                    bounds.y, 1, bounds.height, color);
            }
        }
        surface.fill_rect(bounds.x, bounds.y, bounds.width, bounds.height.min(1), self.taskbar_border);
        if bounds.height > 1 {
            surface.fill_rect(bounds.x, bounds.y + 1, bounds.width, 1, self.taskbar_highlight);
        }
    }
}

impl Theme {
    pub fn for_theme(kind: ThemeKind) -> Self {
        match kind {
            ThemeKind::Aero => Self::aero(),
            ThemeKind::Basic => Self::windows7_basic(),
            ThemeKind::Classic => Self::classic(),
            ThemeKind::HighContrast => Self::high_contrast(),
            ThemeKind::HighContrastOne => Self::high_contrast_variant(kind, "High Contrast #1"),
            ThemeKind::HighContrastTwo => Self::high_contrast_variant(kind, "High Contrast #2"),
            ThemeKind::HighContrastWhite => Self::high_contrast_variant(kind, "High Contrast White"),
        }
    }

    fn high_contrast_variant(kind: ThemeKind, name: &str) -> Self {
        let colors = ThemeTokens::for_theme(kind);
        let hex = |color| format!("#{:06X}", color & 0xFFFFFF);
        Self {
            kind,
            name: String::from(name),
            base: hex(colors.window_background),
            frame: hex(colors.window_frame_active),
            text: hex(colors.text_primary),
            taskbar: hex(colors.taskbar_background),
            ..Self::high_contrast()
        }
    }

    pub fn windows7_basic() -> Self {
        Self {
            kind: ThemeKind::Basic,
            name: String::from("Windows 7 Basic"),
            composition: false,
            glass: false,
            base: String::from("#F0F4F8"),
            frame: String::from("#9AA5B1"),
            text: String::from("#101418"),
            taskbar: String::from("#A7C0DC"),
        }
    }

    pub fn aero() -> Self {
        Self {
            kind: ThemeKind::Aero,
            name: String::from("Aero"),
            composition: true,
            glass: true,
            base: String::from("#EAF2FB"),
            frame: String::from("#4580C4"),
            text: String::from("#101418"),
            taskbar: String::from("#1F2937"),
        }
    }

    pub fn classic() -> Self {
        Self {
            kind: ThemeKind::Classic,
            name: String::from("Windows Classic"),
            composition: false,
            glass: false,
            base: String::from("#D4D0C8"),
            frame: String::from("#0A246A"),
            text: String::from("#000000"),
            taskbar: String::from("#D4D0C8"),
        }
    }

    pub fn high_contrast() -> Self {
        Self {
            kind: ThemeKind::HighContrast,
            name: String::from("High Contrast Black"),
            composition: false,
            glass: false,
            base: String::from("#000000"),
            frame: String::from("#800080"),
            text: String::from("#FFFFFF"),
            taskbar: String::from("#000000"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_theme_is_win7_basic_not_win10() {
        let theme = Theme::windows7_basic();
        assert_eq!(theme.kind, ThemeKind::Basic);
        assert!(!theme.composition);
        assert!(!theme.glass);
    }

    #[test]
    fn aero_is_composited_and_glass() {
        let theme = Theme::aero();
        assert!(theme.composition && theme.glass);
    }

    #[test]
    fn theme_tokens_cover_named_widget_styles_and_metrics() {
        let basic = ThemeTokens::for_theme(ThemeKind::Basic);
        assert_eq!(basic.titlebar_height, 30);
        assert_eq!(basic.taskbar_height, 40);
        assert_eq!(
            ThemeTokens::for_theme(ThemeKind::Aero).window_frame_active,
            ThemeTokens::aero().window_frame_active
        );
    }

    #[test]
    fn basic_taskbar_uses_sp1_colors_and_a_blended_notification_boundary() {
        let mut surface = Surface::new(100, 40);
        ThemeTokens::windows7_basic().paint_taskbar(&mut surface, Rect::new(0, 0, 100, 40), 80);
        let pixel = |x, y| surface.pixel(x, y).unwrap();
        assert_eq!(pixel(30, 0), 0xFF434D58);
        assert_eq!(pixel(30, 1), 0xFFCAD9EA);
        assert_eq!(pixel(30, 20), 0xFFA7C0DC);
        assert_eq!(pixel(80, 20), 0xFF8194AA);
        assert_ne!(pixel(60, 20), pixel(30, 20));
        assert_ne!(pixel(60, 20), pixel(80, 20));
    }
}
