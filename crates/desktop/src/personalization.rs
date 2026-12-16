//! Personalization settings, theme previews and the Desktop Background picker.
use crate::{
    file::{FileSystem, NodeKind},
    graphics::{font::FontLib, Rect, Surface},
    platform::services,
    shell::WindowKind,
    theme::ThemeKind,
};
use alloc::{format, string::String, vec::Vec};
use zune_jpeg::{
    zune_core::{colorspace::ColorSpace, options::DecoderOptions},
    JpegDecoder,
};

mod gallery;
pub(crate) mod desktop_icons;
mod window_color;

pub const DEFAULT_PATH: &str = nt61_abi::session_bridge::DEFAULT_WALLPAPER;
pub const POSITIONS: &[&str] = &["Fill", "Fit", "Stretch", "Tile", "Center"];
#[derive(Clone, Copy)]
struct ThemePreset {
    name: &'static str,
    wallpaper: &'static str,
    logon_wallpaper: &'static str,
    sound_scheme: u8,
    sound_name: &'static str,
}
const THEMES: &[ThemePreset] = &[
    ThemePreset {
        name: "Windows 7",
        wallpaper: DEFAULT_PATH,
        logon_wallpaper: "C:\\Windows\\Web\\Wallpaper\\login-1024.png",
        sound_scheme: 0,
        sound_name: "Windows Default",
    },
    ThemePreset {
        name: "Nature",
        wallpaper: "C:\\Windows\\Web\\Wallpaper\\Nature\\img1.jpg",
        logon_wallpaper: "C:\\Windows\\Web\\Wallpaper\\Nature\\img2.jpg",
        sound_scheme: 11,
        sound_name: "Garden",
    },
    ThemePreset {
        name: "Landscapes",
        wallpaper: "C:\\Windows\\Web\\Wallpaper\\Landscapes\\img7.jpg",
        logon_wallpaper: "C:\\Windows\\Web\\Wallpaper\\Landscapes\\img8.jpg",
        sound_scheme: 4,
        sound_name: "Landscape",
    },
    ThemePreset {
        name: "Characters",
        wallpaper: "C:\\Windows\\Web\\Wallpaper\\Characters\\img21.jpg",
        logon_wallpaper: "C:\\Windows\\Web\\Wallpaper\\Characters\\img22.jpg",
        sound_scheme: 1,
        sound_name: "Characters",
    },
    ThemePreset {
        name: "Architecture",
        wallpaper: "C:\\Windows\\Web\\Wallpaper\\Architecture\\img13.jpg",
        logon_wallpaper: "C:\\Windows\\Web\\Wallpaper\\Architecture\\img14.jpg",
        sound_scheme: 7,
        sound_name: "Cityscape",
    },
    ThemePreset {
        name: "Scenes",
        wallpaper: "C:\\Windows\\Web\\Wallpaper\\Scenes\\img25.jpg",
        logon_wallpaper: "C:\\Windows\\Web\\Wallpaper\\Scenes\\img26.jpg",
        sound_scheme: 3,
        sound_name: "Festival",
    },
];
const VISUAL_STYLES: &[(ThemeKind, &str)] = &[
    (ThemeKind::Basic, "Windows 7 Basic"),
    (ThemeKind::Classic, "Windows Classic"),
    (ThemeKind::HighContrast, "High Contrast Black"),
    (ThemeKind::HighContrastOne, "High Contrast #1"),
    (ThemeKind::HighContrastTwo, "High Contrast #2"),
    (ThemeKind::HighContrastWhite, "High Contrast White"),
];
const FONT_CHOICES: &[(&str, &str)] = &[
    ("Open Sans", "C:\\Windows\\Fonts\\OpenSans-Regular.ttf"),
    (
        "Liberation Sans",
        "C:\\Windows\\Fonts\\LiberationSans-Regular.ttf",
    ),
    (
        "Liberation Serif",
        "C:\\Windows\\Fonts\\LiberationSerif-Regular.ttf",
    ),
    (
        "Liberation Mono",
        "C:\\Windows\\Fonts\\LiberationMono-Regular.ttf",
    ),
];
const PAGE_SIZE: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preference {
    pub path: String,
    pub position: u8,
}
impl Default for Preference {
    fn default() -> Self {
        Self {
            path: DEFAULT_PATH.into(),
            position: 0,
        }
    }
}
impl Preference {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (&position, path) = bytes.split_first()?;
        let path = core::str::from_utf8(path).ok()?;
        if position > 4 || path.len() > 260 || path.contains('\0') {
            return None;
        }
        Some(Self {
            path: path.into(),
            position,
        })
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut b = alloc::vec![self.position];
        b.extend_from_slice(self.path.as_bytes());
        b
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Picture {
    pub path: String,
    pub group: String,
    pub thumbnail: Option<Surface>,
    pub failed: bool,
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    pub current: Preference,
    pub saved: Preference,
    pub pictures: Vec<Picture>,
    pub background_page: bool,
    pub font_page: bool,
    icon_selection: Option<desktop_icons::Editor>,
    icon_mask: u8,
    colors: Option<[u32; nt61_abi::session_bridge::SYSTEM_COLOR_COUNT]>,
    appearance: Option<window_color::Editor>,
    pub font_revision: u64,
    pub selected_font: usize,
    pub first: usize,
    pub position_open: bool,
    pub revision: u64,
    pub message: String,
    desktop_preview: Option<Surface>,
    preview_preference: Option<Preference>,
    preset_previews: Vec<Option<Surface>>,
    selected_theme: Option<usize>,
    gallery_scroll: Option<u32>,
    scrollbar_grab: Option<i32>,
    open: bool,
    pub visual_style: usize,
}
impl Settings {
    pub fn theme_kind(&self) -> ThemeKind {
        VISUAL_STYLES[self.visual_style].0
    }

    pub fn system_colors(&self) -> &[u32; nt61_abi::session_bridge::SYSTEM_COLOR_COUNT] {
        self.colors.as_ref().unwrap_or_else(|| self.theme_kind().system_colors())
    }

    pub fn theme_tokens(&self) -> crate::theme::ThemeTokens {
        crate::theme::ThemeTokens::for_palette(self.theme_kind(), self.system_colors())
    }

    pub fn load(&mut self) {
        self.icon_mask = services::session("desktop-icons-get", &[])
            .ok()
            .and_then(|bytes| match bytes.as_slice() {
                &[mask] if mask & !desktop_icons::MASK == 0 => Some(mask),
                _ => None,
            })
            .unwrap_or(desktop_icons::UNCONFIGURED);
        self.visual_style = services::session("visual-style-get", &[])
            .ok()
            .and_then(|bytes| match bytes.as_slice() {
                &[index] if usize::from(index) < VISUAL_STYLES.len() => Some(usize::from(index)),
                _ => None,
            })
            .unwrap_or(0);
        self.colors = services::session("colors-get", &[])
            .ok()
            .and_then(|bytes| nt61_abi::session_bridge::decode_system_colors(&bytes));
        match services::session("wallpaper-get", &[]) {
            Ok(bytes) => match Preference::decode(&bytes) {
                Some(p) => {
                    self.saved = p.clone();
                    self.current = p;
                    self.revision += 1;
                    self.message.clear();
                }
                None => self.message = "Cannot read the desktop background setting.".into(),
            },
            Err(s) => self.message = format!("Cannot load desktop background (0x{s:08X})."),
        }
    }
    pub fn open(&mut self, files: &mut FileSystem) {
        self.background_page = false;
        self.font_page = false;
        self.icon_selection = None;
        self.appearance = None;
        self.position_open = false;
        self.current = self.saved.clone();
        self.open = true;
        self.gallery_scroll = None;
        self.scrollbar_grab = None;
        self.selected_theme = THEMES
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, theme)| theme.wallpaper.eq_ignore_ascii_case(&self.current.path))
            .map(|(index, _)| index);
        if let Ok(path) = services::session("font-name-get", &[]) {
            if let Ok(path) = core::str::from_utf8(&path) {
                self.selected_font = FONT_CHOICES
                    .iter()
                    .position(|(_, candidate)| candidate.eq_ignore_ascii_case(path))
                    .unwrap_or(0);
            }
        }
        if self.pictures.is_empty() {
            self.catalog(files, "C:\\Windows\\Web\\Wallpaper", 0);
            self.catalog(files, "C:\\Windows\\Globalization\\MCT", 0);
            self.pictures.sort_by(|a, b| a.path.cmp(&b.path));
        }
        self.first = self
            .pictures
            .iter()
            .position(|p| p.path.eq_ignore_ascii_case(&self.current.path))
            .unwrap_or(0)
            / PAGE_SIZE
            * PAGE_SIZE;
    }
    fn catalog(&mut self, files: &mut FileSystem, path: &str, depth: u8) {
        if depth > 5 || self.pictures.len() >= 512 {
            return;
        }
        let Some(id) = files.resolve(path) else {
            return;
        };
        if files.load_directory(id).is_err() {
            return;
        }
        let children: Vec<_> = files
            .iter_children(id)
            .map(|n| (n.name.clone(), n.kind))
            .collect();
        for (name, kind) in children {
            let full = format!("{path}\\{name}");
            if kind == NodeKind::Directory {
                self.catalog(files, &full, depth + 1);
            } else if name.to_ascii_lowercase().ends_with(".jpg") && self.pictures.len() < 512 {
                let group = path.rsplit('\\').next().unwrap_or(path).into();
                self.pictures.push(Picture {
                    path: full,
                    group,
                    thumbnail: None,
                    failed: false,
                });
            }
        }
    }
    /// Decode just one visible thumbnail per event-loop turn. Keep at most one
    /// page in memory instead of retaining every full-size installed JPEG.
    pub fn work(&mut self, files: &mut FileSystem) -> bool {
        if !self.open || self.font_page || self.icon_selection.is_some() || self.appearance.is_some() {
            return false;
        }
        if !self.background_page {
            if self.preview_preference.as_ref() != Some(&self.saved) {
                self.desktop_preview = if self.saved.path.is_empty() {
                    None
                } else {
                    thumbnail(files, &self.saved.path, self.saved.position)
                };
                self.preview_preference = Some(self.saved.clone());
                return true;
            }
            if let Some(theme) = THEMES.get(self.preset_previews.len()) {
                self.preset_previews
                    .push(thumbnail(files, theme.wallpaper, 0));
                return true;
            }
            return false;
        }
        let end = (self.first + PAGE_SIZE).min(self.pictures.len());
        let Some(index) = (self.first..end)
            .find(|&i| self.pictures[i].thumbnail.is_none() && !self.pictures[i].failed)
        else {
            return false;
        };
        let picture = &mut self.pictures[index];
        match files
            .read_bytes(&picture.path)
            .ok()
            .and_then(|b| decode_jpeg(&b))
        {
            Some(image) => {
                let mut thumb = Surface::new(112, 70);
                render(&image, &mut thumb, 0);
                picture.thumbnail = Some(thumb);
            }
            None => picture.failed = true,
        }
        true
    }
    pub fn cancel(&mut self) {
        if self.current != self.saved {
            self.current = self.saved.clone();
            self.revision += 1;
        }
        self.position_open = false;
        self.background_page = false;
        self.font_page = false;
        self.icon_selection = None;
        self.appearance = None;
        self.scrollbar_grab = None;
        self.open = false;
    }
    pub fn back(&mut self) -> bool {
        if !self.subpage_open() {
            return false;
        }
        self.cancel();
        self.open = true;
        self.message.clear();
        true
    }

    pub(crate) fn open_background(&mut self) {
        self.background_page = true;
    }

    pub(crate) fn subpage_open(&self) -> bool {
        self.background_page || self.font_page || self.icon_selection.is_some() || self.appearance.is_some()
    }

    pub fn desktop_icon_mask(&self) -> u8 {
        self.icon_mask
    }

    fn scroll(&self, layout: gallery::Layout) -> u32 {
        self.gallery_scroll
            .unwrap_or_else(|| layout.initial_scroll())
            .min(layout.scroll_limit())
    }

    pub fn scroll_gallery(&mut self, b: Rect, x: i32, y: i32, amount: i32) -> bool {
        let layout = gallery::Layout::new(b);
        if self.subpage_open() || !layout.inside(x, y) {
            return false;
        }
        let previous = self.scroll(layout);
        let next = previous
            .saturating_add_signed(amount)
            .min(layout.scroll_limit());
        self.gallery_scroll = Some(next);
        previous != next
    }

    pub(crate) fn captures_pointer(&self) -> bool {
        self.scrollbar_grab.is_some() || self.appearance.as_ref().is_some_and(window_color::Editor::dragging)
    }

    pub(crate) fn pointer(&mut self, b: Rect, x: i32, y: i32, held: bool) -> bool {
        if let Some(editor) = &mut self.appearance {
            return editor.pointer(b, x, y, held);
        }
        let Some(grab) = self.scrollbar_grab else {
            return false;
        };
        if !held {
            self.scrollbar_grab = None;
            return false;
        }
        let layout = gallery::Layout::new(b);
        let next = layout.drag_scrollbar(grab, y);
        let changed = self.scroll(layout) != next;
        self.gallery_scroll = Some(next);
        changed
    }

    pub(crate) fn gallery_key(&mut self, b: Rect, key: u8) -> bool {
        use crate::applications::explorer::input::{DOWN, END, HOME, PAGE_DOWN, PAGE_UP, UP};
        if let Some(editor) = self.icon_selection {
            return self.desktop_icons_key(editor, key);
        }
        if let Some(editor) = &mut self.appearance {
            match editor.key(key) {
                window_color::Action::Apply(close) => self.apply_colors(close),
                window_color::Action::Close => { self.back(); }
                window_color::Action::None => {}
            }
            return true;
        }
        if key == 27 {
            return self.back();
        }
        if self.subpage_open() {
            return false;
        }
        let layout = gallery::Layout::new(b);
        let previous = self.scroll(layout);
        let page = layout.page_step() as i32;
        let next = match key {
            HOME => 0,
            END => layout.scroll_limit(),
            UP => previous.saturating_sub(36),
            DOWN => previous.saturating_add(36),
            PAGE_UP => previous.saturating_add_signed(-page),
            PAGE_DOWN => previous.saturating_add_signed(page),
            _ => return false,
        };
        self.gallery_scroll = Some(next.min(layout.scroll_limit()));
        true
    }

    fn background_label(&self) -> &str {
        if self.saved.path.is_empty() {
            "Solid Color"
        } else if self.saved.path.eq_ignore_ascii_case(DEFAULT_PATH) {
            "Harmony"
        } else {
            "Picture"
        }
    }

    fn preset_preview(&self, index: usize) -> Option<&Surface> {
        self.preset_previews.get(index).and_then(Option::as_ref)
    }

    fn selected_preset(&self) -> Option<usize> {
        if self.visual_style == 0 {
            self.selected_theme
        } else {
            None
        }
    }

    fn page(&mut self, next: bool) {
        self.first = if next {
            (self.first + PAGE_SIZE)
                .min(self.pictures.len().saturating_sub(1) / PAGE_SIZE * PAGE_SIZE)
        } else {
            self.first.saturating_sub(PAGE_SIZE)
        };
        for p in &mut self.pictures {
            p.thumbnail = None;
        }
    }
    /// Return a Control Panel destination when a link leaves Personalization.
    pub fn click(&mut self, b: Rect, x: i32, y: i32) -> Option<WindowKind> {
        if let Some(editor) = &mut self.appearance {
            match editor.click(b, x, y) {
                window_color::Action::Apply(close) => self.apply_colors(close),
                window_color::Action::Close => { self.back(); }
                window_color::Action::None => {}
            }
            return None;
        }
        if let Some(editor) = self.icon_selection {
            self.click_desktop_icons(b, x, y, editor);
            return None;
        }
        if self.font_page {
            if font_back(b).contains(x, y) {
                self.font_page = false;
                return None;
            }
            for (i, (_, path)) in FONT_CHOICES.iter().enumerate() {
                if font_choice(b, i).contains(x, y) {
                    match services::session("font-set", path.as_bytes()) {
                        Ok(_) => {
                            self.selected_font = i;
                            self.font_revision += 1;
                            self.message.clear();
                        }
                        Err(status) => {
                            self.message =
                                format!("Cannot change the system font (0x{status:08X}).");
                        }
                    }
                    return None;
                }
            }
            return None;
        }
        if !self.background_page {
            use gallery::Hit;
            let layout = gallery::Layout::new(b);
            let mut scroll = self.scroll(layout);
            self.scrollbar_grab = layout.scrollbar_grab(scroll, x, y);
            if self.scrollbar_grab.is_some() {
                return None;
            }
            let hit = layout.click(&mut scroll, x, y);
            self.gallery_scroll = Some(scroll);
            match hit {
                Some(Hit::Style(i)) => match services::session("visual-style-set", &[i as u8]) {
                    Ok(_) => {
                        self.visual_style = i;
                        self.colors = None;
                        self.current = Preference {
                            path: if i == 0 {
                                DEFAULT_PATH.into()
                            } else {
                                String::new()
                            },
                            position: 0,
                        };
                        self.saved = self.current.clone();
                        self.revision += 1;
                        self.selected_theme = None;
                        self.message.clear();
                    }
                    Err(status) => {
                        self.message =
                            format!("Cannot apply {} (0x{status:08X}).", VISUAL_STYLES[i].1)
                    }
                },
                Some(Hit::Preset(i)) => self.apply_theme(i),
                Some(Hit::Background) => {
                    self.background_page = true;
                    self.message.clear();
                }
                Some(Hit::WindowColor) => {
                    self.appearance = Some(window_color::Editor::new(*self.system_colors()));
                    self.message.clear();
                }
                Some(Hit::DesktopIcons) => {
                    self.icon_selection = Some(desktop_icons::Editor::new(self.icon_mask));
                    self.message.clear();
                }
                Some(Hit::Fonts) => self.font_page = true,
                Some(Hit::Navigate(destination)) => return Some(destination),
                None => {}
            }
            return None;
        }
        if self.position_open {
            self.position_open = false;
            for i in 0..5 {
                if position_item(b, i).contains(x, y) {
                    self.current.position = i as u8;
                    self.revision += 1;
                    return None;
                }
            }
            return None;
        }
        if cancel_button(b).contains(x, y) {
            self.back();
            return None;
        }
        if save_button(b).contains(x, y) {
            if self.current.path.is_empty() && self.saved.path.is_empty() {
                self.back();
                return None;
            }
            match services::session("wallpaper-set", &self.current.encode()) {
                Ok(_) => {
                    self.saved = self.current.clone();
                    self.selected_theme = None;
                    self.back();
                    return None;
                }
                Err(s) => self.message = format!("Cannot save desktop background (0x{s:08X})."),
            }
            return None;
        }
        if position_box(b).contains(x, y) {
            self.position_open = true;
            return None;
        }
        for i in 0..PAGE_SIZE {
            if picture_box(b, i).contains(x, y) {
                if let Some(p) = self.pictures.get(self.first + i) {
                    self.current.path = p.path.clone();
                    self.revision += 1;
                    self.message.clear();
                }
                return None;
            }
        }
        if previous_button(b).contains(x, y) {
            self.page(false);
        }
        if next_button(b).contains(x, y) {
            self.page(true);
        }
        None
    }
    fn apply_theme(&mut self, index: usize) {
        let Some(theme) = THEMES.get(index).copied() else {
            return;
        };
        let mut data = b"THM1".to_vec();
        data.extend_from_slice(&[theme.sound_scheme, 0]);
        data.extend_from_slice(&(theme.wallpaper.len() as u16).to_le_bytes());
        data.extend_from_slice(&(theme.logon_wallpaper.len() as u16).to_le_bytes());
        data.extend_from_slice(theme.wallpaper.as_bytes());
        data.extend_from_slice(theme.logon_wallpaper.as_bytes());
        match services::session("theme-set", &data) {
            Ok(_) => {
                self.current = Preference {
                    path: theme.wallpaper.into(),
                    position: 0,
                };
                self.saved = self.current.clone();
                self.selected_theme = Some(index);
                self.visual_style = 0;
                self.colors = None;
                self.revision += 1;
                self.message.clear();
            }
            Err(status) => {
                self.message = format!("Cannot apply {} theme (0x{status:08X}).", theme.name);
            }
        }
    }

    fn apply_colors(&mut self, close: bool) {
        let Some(editor) = &self.appearance else {
            return;
        };
        let colors = editor.colors;
        if &colors != self.system_colors() {
            let bytes: Vec<u8> = colors.into_iter().flat_map(u32::to_le_bytes).collect();
            if let Err(status) = services::session("colors-set", &bytes) {
                self.message = format!("Cannot apply the window colors (0x{status:08X}).");
                return;
            }
            self.colors = Some(colors);
            self.revision += 1;
            self.message.clear();
        }
        if close {
            self.back();
        }
    }
}

fn thumbnail(files: &mut FileSystem, path: &str, position: u8) -> Option<Surface> {
    let image = decode_jpeg(&files.read_bytes(path).ok()?)?;
    let mut surface = Surface::try_new(96, 61)?;
    render(&image, &mut surface, position).then_some(surface)
}

pub fn decode_jpeg(bytes: &[u8]) -> Option<crate::png::Image> {
    if bytes.len() > 4 * 1024 * 1024 {
        return None;
    }
    let options = DecoderOptions::default()
        .set_max_width(4096)
        .set_max_height(4096)
        .jpeg_set_max_scans(64)
        .set_use_unsafe(false)
        .jpeg_set_out_colorspace(ColorSpace::RGBA);
    let mut decoder = JpegDecoder::new_with_options(bytes, options);
    decoder.decode_headers().ok()?;
    let (w, h) = decoder.dimensions()?;
    if w.checked_mul(h)? > 8 * 1024 * 1024 {
        return None;
    }
    let pixels = decoder.decode().ok()?;
    if pixels.len() != w.checked_mul(h)?.checked_mul(4)? {
        return None;
    }
    Some(crate::png::Image {
        width: w as u32,
        height: h as u32,
        pixels,
    })
}

/// Windows 7 WallpaperStyle/TileWallpaper placement, centered on the monitor.
pub fn render(image: &crate::png::Image, target: &mut Surface, position: u8) -> bool {
    let (sw, sh, tw, th) = (
        image.width as i64,
        image.height as i64,
        target.width() as i64,
        target.height() as i64,
    );
    if sw == 0
        || sh == 0
        || tw == 0
        || th == 0
        || image.pixels.len() != sw as usize * sh as usize * 4
    {
        return false;
    }
    target.fill_rect(0, 0, tw as u32, th as u32, 0xFF000000);
    let (dw, dh) = match position {
        0 if sw * th > tw * sh => (sw * th / sh, th),
        0 => (tw, sh * tw / sw),
        1 if sw * th > tw * sh => (tw, (sh * tw / sw).max(1)),
        1 => ((sw * th / sh).max(1), th),
        2 => (tw, th),
        _ => (sw, sh),
    };
    let (ox, oy) = ((tw - dw) / 2, (th - dh) / 2);
    for y in 0..th {
        for x in 0..tw {
            let (sx, sy) = if position == 3 {
                (x % sw, y % sh)
            } else {
                if x < ox || y < oy || x >= ox + dw || y >= oy + dh {
                    continue;
                }
                ((x - ox) * sw / dw, (y - oy) * sh / dh)
            };
            let i = (sy as usize * sw as usize + sx as usize) * 4;
            target.set_pixel(
                x as u32,
                y as u32,
                0xFF000000
                    | u32::from(image.pixels[i]) << 16
                    | u32::from(image.pixels[i + 1]) << 8
                    | u32::from(image.pixels[i + 2]),
            );
        }
    }
    true
}
fn position_box(b: Rect) -> Rect {
    Rect::new(b.x + 24, b.y + b.height as i32 - 94, 144, 26)
}
fn position_item(b: Rect, i: usize) -> Rect {
    let p = position_box(b);
    Rect::new(p.x, p.y - 5 * 24 + i as i32 * 24, p.width, 24)
}
fn save_button(b: Rect) -> Rect {
    Rect::new(
        b.x + b.width as i32 - 246,
        b.y + b.height as i32 - 38,
        130,
        26,
    )
}
fn cancel_button(b: Rect) -> Rect {
    Rect::new(
        b.x + b.width as i32 - 104,
        b.y + b.height as i32 - 38,
        80,
        26,
    )
}
fn previous_button(b: Rect) -> Rect {
    Rect::new(b.x + b.width as i32 - 98, b.y + 64, 30, 24)
}
fn next_button(b: Rect) -> Rect {
    Rect::new(b.x + b.width as i32 - 60, b.y + 64, 30, 24)
}
fn picture_box(b: Rect, i: usize) -> Rect {
    Rect::new(
        b.x + 24 + (i % 4) as i32 * 132,
        b.y + 106 + (i / 4) as i32 * 108,
        124,
        100,
    )
}
fn font_choice(b: Rect, i: usize) -> Rect {
    Rect::new(b.x + 24, b.y + 72 + i as i32 * 48, 360, 38)
}
fn font_back(b: Rect) -> Rect {
    Rect::new(
        b.x + b.width as i32 - 118,
        b.y + b.height as i32 - 44,
        90,
        28,
    )
}
pub fn draw(s: &Settings, f: &mut Surface, b: Rect, font: &FontLib) {
    let text = |f: &mut Surface, value: &str, r: Rect, color| {
        crate::control_browser::paint::label(font, f, value, r, color, 12);
    };
    f.fill_rect(b.x, b.y, b.width, b.height, 0xFFFFFFFF);
    if let Some(editor) = &s.appearance {
        editor.draw(f, b, font, s.system_colors(), &s.message);
        return;
    }
    if let Some(editor) = s.icon_selection {
        desktop_icons::draw(editor, &s.message, f, b, font);
        return;
    }
    let blue = 0xFF003399;
    let black = 0xFF111111;
    if s.font_page {
        text(
            f,
            "Window fonts",
            Rect::new(b.x + 24, b.y + 18, b.width - 48, 28),
            blue,
        );
        for (i, (name, _)) in FONT_CHOICES.iter().enumerate() {
            let tile = font_choice(b, i);
            f.fill_rect(
                tile.x,
                tile.y,
                tile.width,
                tile.height,
                if s.selected_font == i {
                    0xFFCDE8FF
                } else {
                    0xFFE8EEF4
                },
            );
            text(
                f,
                name,
                Rect::new(tile.x + 12, tile.y + 8, tile.width - 24, 22),
                black,
            );
        }
        text(
            f,
            &s.message,
            Rect::new(b.x + 24, b.y + b.height as i32 - 50, b.width - 160, 30),
            0xFF990000,
        );
        let back = font_back(b);
        button(f, back);
        text(f, "Back", Rect::new(back.x + 20, back.y + 6, 60, 20), black);
        return;
    }
    if !s.background_page {
        gallery::draw(s, f, b, font);
        return;
    }
    text(
        f,
        "Choose your desktop background",
        Rect::new(b.x + 24, b.y + 16, b.width - 48, 26),
        blue,
    );
    text(
        f,
        "Picture location:   Windows Desktop Backgrounds",
        Rect::new(b.x + 24, b.y + 65, b.width - 138, 24),
        black,
    );
    for (r, label) in [(previous_button(b), "<"), (next_button(b), ">")] {
        button(f, r);
        text(f, label, Rect::new(r.x + 10, r.y + 4, 20, 20), black);
    }
    for i in 0..PAGE_SIZE {
        let Some(p) = s.pictures.get(s.first + i) else {
            break;
        };
        let r = picture_box(b, i);
        if p.path.eq_ignore_ascii_case(&s.current.path) {
            f.fill_rect(r.x, r.y, r.width, r.height, 0xFFC1DDFC);
        }
        if let Some(t) = &p.thumbnail {
            f.copy_region(t, Rect::new(0, 0, 112, 70), r.x + 6, r.y + 4);
        }
        text(
            f,
            &format!("{} / {}", p.group, p.path.rsplit('\\').next().unwrap_or("")),
            Rect::new(r.x + 5, r.y + 78, 114, 20),
            black,
        );
    }
    text(
        f,
        "Picture position:",
        Rect::new(b.x + 24, b.y + b.height as i32 - 118, 180, 22),
        black,
    );
    let p = position_box(b);
    button(f, p);
    text(
        f,
        POSITIONS
            .get(s.current.position as usize)
            .copied()
            .unwrap_or("Fill"),
        Rect::new(p.x + 8, p.y + 5, 110, 20),
        black,
    );
    text(f, "v", Rect::new(p.x + 124, p.y + 5, 16, 20), black);
    text(
        f,
        &s.message,
        Rect::new(
            b.x + 184,
            b.y + b.height as i32 - 112,
            b.width.saturating_sub(208),
            54,
        ),
        0xFF990000,
    );
    for (r, label) in [
        (save_button(b), "Save changes"),
        (cancel_button(b), "Cancel"),
    ] {
        button(f, r);
        text(
            f,
            label,
            Rect::new(r.x + 10, r.y + 5, r.width - 16, 20),
            black,
        );
    }
    if s.position_open {
        for i in 0..5 {
            let r = position_item(b, i);
            button(f, r);
            text(
                f,
                POSITIONS[i],
                Rect::new(r.x + 8, r.y + 4, r.width - 16, 20),
                black,
            );
        }
    }
}
fn button(f: &mut Surface, r: Rect) {
    f.fill_rect(r.x, r.y, r.width, r.height, 0xFF8A99A8);
    f.fill_rect(r.x + 1, r.y + 1, r.width - 2, r.height - 2, 0xFFF0F0F0);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn theme_presets_reference_installed_wallpapers_and_sound_schemes() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/windows7");
        let mut wallpapers = Vec::new();
        let mut logon_wallpapers = Vec::new();
        let mut default_sounds = Vec::new();
        for theme in THEMES {
            let source = |path: &str| {
                let relative = path
                    .strip_prefix("C:\\Windows\\Web\\Wallpaper\\")
                    .expect("theme wallpaper uses the installed Windows path")
                    .replace('\\', "/");
                let direct = root.join("wallpapers").join(&relative);
                let desktop = root.join("wallpapers/Desktop").join(&relative);
                if direct.is_file() {
                    direct
                } else {
                    desktop
                }
            };
            let wallpaper = source(theme.wallpaper);
            let logon_wallpaper = source(theme.logon_wallpaper);
            assert!(wallpaper.is_file(), "{}", theme.wallpaper);
            assert!(logon_wallpaper.is_file(), "{}", theme.logon_wallpaper);
            wallpapers.push(std::fs::read(wallpaper).unwrap());
            logon_wallpapers.push(std::fs::read(logon_wallpaper).unwrap());
            let sound_dir = if theme.sound_scheme == 0 {
                root.join("sounds")
            } else {
                root.join("sounds").join(theme.sound_name)
            };
            let sound = sound_dir.join("Windows Default.wav");
            assert!(sound.is_file(), "{}", sound.display());
            default_sounds.push(std::fs::read(sound).unwrap());
        }
        for assets in [&wallpapers, &logon_wallpapers, &default_sounds] {
            for (index, asset) in assets.iter().enumerate() {
                assert!(assets[index + 1..].iter().all(|other| asset != other));
            }
        }
    }

    #[test]
    fn placement_handles_letterboxing_tiling_and_center_cropping() {
        let image = crate::png::Image {
            width: 2,
            height: 1,
            pixels: alloc::vec![255, 0, 0, 255, 0, 0, 255, 255],
        };
        let mut f = Surface::new(4, 4);
        assert!(render(&image, &mut f, 1));
        assert_eq!(f.pixel(0, 0), Some(0xFF000000));
        assert_eq!(f.pixel(0, 1), Some(0xFFFF0000));
        assert_eq!(f.pixel(3, 2), Some(0xFF0000FF));
        assert_eq!(f.pixel(0, 3), Some(0xFF000000));
        render(&image, &mut f, 3);
        assert_eq!(f.pixel(2, 3), Some(0xFFFF0000));
        assert_eq!(f.pixel(3, 3), Some(0xFF0000FF));
        render(&image, &mut f, 4);
        assert_eq!(f.pixel(1, 1), Some(0xFFFF0000));
        assert_eq!(f.pixel(2, 1), Some(0xFF0000FF));
        render(&image, &mut f, 2);
        assert_eq!(f.pixel(0, 3), Some(0xFFFF0000));
        assert_eq!(f.pixel(3, 3), Some(0xFF0000FF));
        render(&image, &mut f, 0);
        assert_ne!(f.pixel(0, 0), Some(0xFF000000));
    }
    #[test]
    fn cancel_restores_live_preview_and_leaves_saved_setting_unchanged() {
        let mut s = Settings::default();
        let saved = s.saved.clone();
        s.current.path = "C:\\Pictures\\other.jpg".into();
        s.current.position = 3;
        s.revision = 8;
        s.background_page = true;
        s.cancel();
        assert_eq!(s.current, saved);
        assert_eq!(s.saved, saved);
        assert_eq!(s.revision, 9);
        assert!(!s.background_page);
        assert!(Preference::decode(&[9, b'x']).is_none());
        assert!(Preference::decode(b"\0bad\0path").is_none());
        assert_eq!(Preference::decode(&saved.encode()), Some(saved));
    }
    #[test]
    fn installed_jpeg_catalog_decodes_with_bounded_memory() {
        fn visit(path: &std::path::Path, count: &mut usize) {
            for entry in std::fs::read_dir(path).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    visit(&path, count);
                } else if path
                    .extension()
                    .is_some_and(|v| v.eq_ignore_ascii_case("jpg"))
                {
                    let bytes = std::fs::read(&path).unwrap();
                    let image = decode_jpeg(&bytes)
                        .unwrap_or_else(|| panic!("failed to decode {}", path.display()));
                    assert!(image.pixels.chunks_exact(4).all(|p| p[3] == 255));
                    *count += 1;
                }
            }
        }
        let root =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/windows7/wallpapers");
        let mut count = 0;
        visit(&root.join("Desktop"), &mut count);
        visit(&root.join("Desktop Regional"), &mut count);
        assert_eq!(count, 139);
        for bad in [b"".as_slice(), b"\xff\xd8\xff", b"\xff\xd8\xff\xd9"] {
            assert!(decode_jpeg(bad).is_none());
        }
    }
}
