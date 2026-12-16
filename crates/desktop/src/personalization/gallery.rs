use super::{Settings, THEMES, VISUAL_STYLES};
use crate::{
    control_browser::paint::label,
    graphics::{font::FontLib, Rect, Surface},
    shell::WindowKind,
    theme::{ThemeKind, ThemeTokens},
};

const SIDEBAR: u32 = 200;
const TILE_WIDTH: u32 = 136;
const TILE_HEIGHT: u32 = 126;
const SECTION_HEIGHT: u32 = 26;
const SCROLLBAR_WIDTH: u32 = 16;
const BLUE: u32 = 0xFF0066CC;
const DARK_BLUE: u32 = 0xFF003399;
const TEXT: u32 = 0xFF111111;
const MUTED: u32 = 0xFF606060;
const INACTIVE: u32 = 0xFF767676;

// Windows 7 Personalization groups presets above the non-composited styles.
const PRESET_ORDER: [usize; 6] = [0, 4, 3, 2, 1, 5];
const STYLE_ORDER: [usize; 6] = [0, 1, 3, 4, 2, 5];

#[derive(Clone, Copy)]
pub(super) enum Hit {
    Preset(usize),
    Style(usize),
    Background,
    WindowColor,
    DesktopIcons,
    Fonts,
    Navigate(WindowKind),
}

#[derive(Clone, Copy)]
pub(super) struct Layout {
    sidebar: u32,
    gallery: Rect,
    columns: u32,
    presets_height: u32,
    styles_height: u32,
    bounds: Rect,
}

impl Layout {
    pub(super) fn new(bounds: Rect) -> Self {
        // Keep room for the preview grid when opened inside a small Control Panel window.
        let sidebar = bounds.width.saturating_sub(410).min(SIDEBAR);
        let gallery = Rect::new(
            bounds.x + sidebar as i32 + 23,
            bounds.y + 73,
            bounds.width.saturating_sub(sidebar + 34),
            bounds.height.saturating_sub(247),
        );
        let columns = (gallery.width.saturating_sub(24 + SCROLLBAR_WIDTH) / TILE_WIDTH).max(1);
        Self {
            sidebar,
            gallery,
            columns,
            presets_height: SECTION_HEIGHT + (THEMES.len() as u32).div_ceil(columns) * TILE_HEIGHT,
            styles_height: SECTION_HEIGHT
                + (VISUAL_STYLES.len() as u32).div_ceil(columns) * TILE_HEIGHT,
            bounds,
        }
    }

    pub(super) fn scroll_limit(self) -> u32 {
        (self.presets_height + self.styles_height + 8).saturating_sub(self.gallery.height)
    }

    pub(super) fn initial_scroll(self) -> u32 {
        self.presets_height
            .saturating_sub(24)
            .min(self.scroll_limit())
    }

    pub(super) fn page_step(self) -> u32 {
        self.gallery.height.saturating_sub(20)
    }

    fn tiles(self, styles: bool, scroll: u32) -> impl Iterator<Item = (usize, Rect)> {
        let order = if styles { &STYLE_ORDER } else { &PRESET_ORDER };
        let y = self.gallery.y + SECTION_HEIGHT as i32 - scroll as i32;
        let y = if styles {
            y + self.presets_height as i32
        } else {
            y
        };
        order.iter().copied().enumerate().map(move |(slot, index)| {
            let slot = slot as u32;
            (
                index,
                Rect::new(
                    self.gallery.x + 11 + (slot % self.columns * TILE_WIDTH) as i32,
                    y + (slot / self.columns * TILE_HEIGHT) as i32,
                    TILE_WIDTH,
                    TILE_HEIGHT,
                ),
            )
        })
    }

    fn footer(self, index: u32) -> Rect {
        let width = self.gallery.width / 4;
        Rect::new(
            self.gallery.x + (width * index) as i32,
            self.gallery.y + self.gallery.height as i32 + 20,
            width,
            96,
        )
    }

    fn sidebar_link(self, index: usize) -> Rect {
        let top = self.bounds.y + 14;
        let bottom = self.bounds.y + self.bounds.height as i32;
        Rect::new(
            self.bounds.x + 28,
            [top, top + 36, top + 84, bottom - 86, bottom - 61, bottom - 36][index],
            self.sidebar.saturating_sub(36),
            22,
        )
    }

    fn viewport(self) -> Rect {
        Rect::new(
            self.gallery.x + 1,
            self.gallery.y + 1,
            self.gallery.width.saturating_sub(SCROLLBAR_WIDTH + 1),
            self.gallery.height.saturating_sub(2),
        )
    }

    fn bar(self) -> Rect {
        Rect::new(
            self.gallery.x + self.gallery.width.saturating_sub(SCROLLBAR_WIDTH) as i32,
            self.gallery.y + 1,
            SCROLLBAR_WIDTH - 1,
            self.gallery.height.saturating_sub(2),
        )
    }

    fn thumb(self, scroll: u32) -> Rect {
        let bar = self.bar();
        let track = bar.height.saturating_sub(34);
        let height = (track * self.gallery.height
            / (self.gallery.height + self.scroll_limit()).max(1))
        .clamp(18.min(track), track);
        let top = (track - height) * scroll / self.scroll_limit().max(1);
        Rect::new(bar.x + 1, bar.y + 17 + top as i32, bar.width - 2, height)
    }

    pub(super) fn scrollbar_grab(self, scroll: u32, x: i32, y: i32) -> Option<i32> {
        let thumb = self.thumb(scroll);
        (self.scroll_limit() != 0 && thumb.contains(x, y)).then_some(y - thumb.y)
    }

    pub(super) fn drag_scrollbar(self, grab: i32, y: i32) -> u32 {
        let bar = self.bar();
        let range = bar.height.saturating_sub(34 + self.thumb(0).height);
        let top = (y - grab - (bar.y + 17)).clamp(0, range as i32) as u32;
        (top * self.scroll_limit() + range / 2) / range.max(1)
    }

    pub(super) fn inside(self, x: i32, y: i32) -> bool {
        self.gallery.contains(x, y)
    }

    pub(super) fn click(self, scroll: &mut u32, x: i32, y: i32) -> Option<Hit> {
        if self.viewport().contains(x, y) {
            return [false, true].into_iter().find_map(|styles| {
                let (index, _) = self
                    .tiles(styles, *scroll)
                    .find(|(_, tile)| tile.contains(x, y))?;
                Some(if styles {
                    Hit::Style(index)
                } else {
                    Hit::Preset(index)
                })
            });
        }
        let bar = self.bar();
        if bar.contains(x, y) {
            let step = if y < bar.y + 17 {
                -36
            } else if y >= bar.y + bar.height as i32 - 17 {
                36
            } else if y < self.thumb(*scroll).y {
                -(self.page_step() as i32)
            } else if y >= self.thumb(*scroll).y + self.thumb(*scroll).height as i32 {
                self.page_step() as i32
            } else {
                0
            };
            *scroll = scroll.saturating_add_signed(step).min(self.scroll_limit());
            return None;
        }
        for (i, (_, hit)) in SIDEBAR_LINKS.iter().enumerate() {
            if self.sidebar_link(i).contains(x, y) {
                return Some(*hit);
            }
        }
        if self.footer(0).contains(x, y) {
            return Some(Hit::Background);
        }
        if self.footer(1).contains(x, y) {
            return Some(Hit::WindowColor);
        }
        if self.footer(2).contains(x, y) {
            return Some(Hit::Navigate(WindowKind::SoundSettings));
        }
        None
    }
}

const SIDEBAR_LINKS: [(&str, Hit); 6] = [
    ("Control Panel Home", Hit::Navigate(WindowKind::ControlPanel)),
    ("Change desktop icons", Hit::DesktopIcons),
    ("Change your account picture", Hit::Navigate(WindowKind::UserAccounts)),
    (
        "Display",
        Hit::Navigate(WindowKind::ControlPage(crate::control_browser::Page::TextSize)),
    ),
    ("Fonts", Hit::Fonts),
    (
        "Ease of Access Center",
        Hit::Navigate(WindowKind::Application(crate::applications::AppId::EaseOfAccessCenter)),
    ),
];

pub(super) fn draw(state: &Settings, frame: &mut Surface, bounds: Rect, font: &FontLib) {
    let layout = Layout::new(bounds);
    let scroll = state.scroll(layout);
    let gallery = layout.gallery;
    frame.fill_rect(
        bounds.x,
        bounds.y,
        layout.sidebar,
        bounds.height,
        0xFFE6F0FC,
    );
    for (i, (caption, _)) in SIDEBAR_LINKS.iter().enumerate() {
        label(font, frame, caption, layout.sidebar_link(i), DARK_BLUE, 12);
    }
    label(
        font,
        frame,
        "See also",
        Rect::new(
            bounds.x + 28,
            bounds.y + bounds.height as i32 - 110,
            layout.sidebar.saturating_sub(36),
            20,
        ),
        MUTED,
        12,
    );
    label(
        font,
        frame,
        "Change the visuals and sounds on your computer",
        Rect::new(gallery.x, bounds.y + 20, gallery.width, 24),
        DARK_BLUE,
        16,
    );
    label(font, frame, "Click a theme to change the desktop background, window color, sounds, and screen saver all at once.",
        Rect::new(gallery.x, bounds.y + 50, gallery.width, 20), TEXT, 12);

    frame.stroke_rounded_rect(gallery, 0, 1, 0xFF646464);
    let previous = frame.drawing_bounds();
    if let Some(clip) = previous.intersection(&layout.viewport()) {
        frame.set_draw_clip(Some(clip));
        for (styles, heading, y) in [
            (false, "Aero Themes (6)", gallery.y - scroll as i32),
            (
                true,
                "Basic and High Contrast Themes (6)",
                gallery.y + layout.presets_height as i32 - scroll as i32,
            ),
        ] {
            let x = gallery.x + 11;
            let heading_width = font
                .measure(heading, 12)
                .map_or(240, |metrics| metrics.width)
                + 8;
            label(
                font,
                frame,
                heading,
                Rect::new(x, y + 7, heading_width, 19),
                DARK_BLUE,
                12,
            );
            frame.fill_rect(
                x + heading_width as i32,
                y + 14,
                gallery.width.saturating_sub(heading_width + 38),
                1,
                0xFFE4E4E4,
            );
            for (index, tile) in layout.tiles(styles, scroll) {
                if tile.intersection(&clip).is_none() {
                    continue;
                }
                let (name, kind, preview, selected) = if styles {
                    let (kind, name) = VISUAL_STYLES[index];
                    (
                        name,
                        kind,
                        if index == 0 {
                            state.preset_preview(0)
                        } else {
                            None
                        },
                        state.selected_preset().is_none() && state.visual_style == index,
                    )
                } else {
                    (
                        THEMES[index].name,
                        ThemeKind::Aero,
                        state.preset_preview(index),
                        state.selected_preset() == Some(index),
                    )
                };
                if selected {
                    frame.fill_rect(
                        tile.x + 1,
                        tile.y + 1,
                        tile.width - 2,
                        tile.height - 2,
                        0xFFD9EBFF,
                    );
                    frame.stroke_rounded_rect(tile, 2, 1, 0xFF7DA2CE);
                }
                let picture = Rect::new(tile.x + 33, tile.y + 10, 96, 61);
                preview_image(frame, picture, preview, kind);
                window_preview(frame, Rect::new(tile.x + 5, tile.y + 37, 62, 63), kind);
                font.draw_centered_line(
                    frame,
                    name,
                    Rect::new(tile.x, tile.y + 102, tile.width, 24),
                    12,
                    TEXT,
                );
            }
        }
        frame.set_draw_clip(Some(previous));
    }
    let bar = layout.bar();
    frame.fill_rect(bar.x, bar.y, bar.width, bar.height, 0xFFF1F1F1);
    frame.fill_rect(bar.x, bar.y, 1, bar.height, 0xFFD6D6D6);
    if layout.scroll_limit() > 0 && bar.height > 34 {
        let thumb = layout.thumb(scroll);
        frame.fill_rect(thumb.x, thumb.y, thumb.width, thumb.height, 0xFFDADADA);
        frame.stroke_rounded_rect(thumb, 1, 1, 0xFF969696);
        font.draw_centered_line(
            frame,
            "▴",
            Rect::new(bar.x, bar.y, bar.width, 16),
            10,
            MUTED,
        );
        font.draw_centered_line(
            frame,
            "▾",
            Rect::new(bar.x, bar.y + bar.height as i32 - 16, bar.width, 16),
            10,
            MUTED,
        );
    }

    let (background, sound) = state
        .selected_preset()
        .map_or((state.background_label(), "Windows Default"), |i| {
            (THEMES[i].name, THEMES[i].sound_name)
        });
    for (i, (title, value)) in [
        ("Desktop Background", background),
        ("Window Color", VISUAL_STYLES[state.visual_style].1),
        ("Sounds", sound),
        ("Screen Saver", "None"),
    ]
    .into_iter()
    .enumerate()
    {
        let tile = layout.footer(i as u32);
        let cx = tile.x + (tile.width / 2) as i32;
        let icon = Rect::new(cx - 24, tile.y, 48, 48);
        match i {
            0 => preview_image(
                frame,
                Rect::new(cx - 36, tile.y, 72, 48),
                state.desktop_preview.as_ref(),
                state.theme_kind(),
            ),
            1 => window_preview(frame, icon, state.theme_kind()),
            2 => crate::applications::explorer::theme::control_category(frame, 2, icon),
            _ => {
                window_preview(frame, icon, ThemeKind::Basic);
                font.draw_centered_line(frame, "×", icon, 23, 0xFFD64C31);
            }
        }
        font.draw_centered_line(
            frame,
            title,
            Rect::new(tile.x, tile.y + 50, tile.width, 21),
            12,
            if i == 3 { INACTIVE } else { BLUE },
        );
        font.draw_centered_line(
            frame,
            value,
            Rect::new(tile.x, tile.y + 74, tile.width, 20),
            12,
            MUTED,
        );
    }
    let note = Rect::new(gallery.x, layout.footer(0).y + 109, gallery.width, 21);
    label(
        font,
        frame,
        "Aero desktop composition is unavailable with the current display adapter.",
        note,
        MUTED,
        12,
    );
    if !state.message.is_empty() {
        let note = Rect::new(note.x, note.y + 20, note.width, note.height);
        label(font, frame, &state.message, note, 0xFF990000, 12);
    }
}

fn preview_image(frame: &mut Surface, bounds: Rect, preview: Option<&Surface>, kind: ThemeKind) {
    if let Some(preview) = preview {
        // Preview surfaces are already downsampled when they are added to the gallery.
        for y in 0..bounds.height {
            for x in 0..bounds.width {
                if let Some(color) = preview.pixel(
                    x * preview.width() / bounds.width,
                    y * preview.height() / bounds.height,
                ) {
                    let px = bounds.x + x as i32;
                    let py = bounds.y + y as i32;
                    if px >= 0 && py >= 0 {
                        frame.set_pixel(px as u32, py as u32, color);
                    }
                }
            }
        }
    } else {
        let color = match kind {
            ThemeKind::Classic => 0xFF3A6EA5,
            ThemeKind::Basic | ThemeKind::Aero => 0xFF176FAE,
            _ => ThemeTokens::for_theme(kind).window_background,
        };
        frame.fill_rect(bounds.x, bounds.y, bounds.width, bounds.height, color);
    }
    frame.stroke_rounded_rect(bounds, 0, 1, 0x50606060);
}

fn window_preview(frame: &mut Surface, bounds: Rect, kind: ThemeKind) {
    let colors = ThemeTokens::for_theme(kind);
    let header = bounds.height / 3;
    frame.fill_rect(
        bounds.x,
        bounds.y,
        bounds.width,
        bounds.height,
        colors.window_background,
    );
    frame.fill_rect(
        bounds.x + 3,
        bounds.y + 3,
        bounds.width - 6,
        header,
        colors.window_frame_active,
    );
    frame.fill_rect(
        bounds.x + 8,
        bounds.y + 10,
        bounds.width / 2,
        4,
        colors.caption_text(true),
    );
    frame.fill_rect(
        bounds.x + 8,
        bounds.y + header as i32 + 10,
        bounds.width / 2 - 4,
        4,
        colors.text_primary,
    );
    frame.stroke_rounded_rect(bounds, 1, 1, 0xFF5A5A5A);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offscreen_theme_tiles_do_not_steal_footer_clicks() {
        let layout = Layout::new(Rect::new(0, 0, 788, 528));
        let mut scroll = 0;
        let footer = layout.footer(0);
        let (_, hidden) = layout.tiles(true, scroll).next().unwrap();
        let (x, y) = (footer.x + 20, footer.y + 25);
        assert!(hidden.contains(x, y));
        assert!(!layout.viewport().contains(x, y));
        assert!(matches!(
            layout.click(&mut scroll, x, y),
            Some(Hit::Background)
        ));
    }

    #[test]
    fn a_dragged_thumb_reaches_both_ends_of_the_gallery() {
        let layout = Layout::new(Rect::new(0, 0, 788, 528));
        let scroll = layout.initial_scroll();
        let thumb = layout.thumb(scroll);
        let grab = layout
            .scrollbar_grab(scroll, thumb.x + 3, thumb.y + 4)
            .unwrap();
        assert_eq!(layout.drag_scrollbar(grab, -100), 0);
        assert_eq!(layout.drag_scrollbar(grab, 800), layout.scroll_limit());
    }
}
