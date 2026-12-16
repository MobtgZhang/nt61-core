//! Explorer chrome. All interactive rectangles come from the shared model layout.
use super::{arch, png, Shell};
use nt61_desktop::shell::layout::ShellLayout;
use nt61_desktop::{
    compositor::aero,
    graphics::{lerp_color, Rect, Surface},
    shell::*,
    theme::ThemeKind,
};

const TEXT: u32 = 0xFF182534;
const BLUE: u32 = 0xFF1764A0;

fn inset(b: Rect, pad: u32) -> Rect {
    Rect::new(
        b.x + pad as i32,
        b.y + pad as i32,
        b.width.saturating_sub(pad * 2),
        b.height.saturating_sub(pad * 2),
    )
}
fn image(frame: &mut Surface, source: &png::Image, b: Rect) {
    let stride = source.stride();
    for y in 0..b.height {
        for x in 0..b.width {
            let i = (y * source.height / b.height) as usize * stride
                + (x * source.width / b.width) as usize * 4;
            let p = &source.pixels[i..i + 4];
            frame.blend_pixel(
                (b.x + x as i32) as u32,
                (b.y + y as i32) as u32,
                ((p[3] as u32) << 24) | ((p[0] as u32) << 16) | ((p[1] as u32) << 8) | p[2] as u32,
            );
        }
    }
}

fn paint_basic_start_frame(frame: &mut Surface, bounds: Rect, pane: Rect, search: Rect) {
    // SP1 Basic at 96 DPI. Normalize the frame gradient to the available height.
    const STOPS: [(u32, u32); 7] = [
        (0, 0xFF8EA3BB),
        (53, 0xFF748599),
        (133, 0xFF525E6C),
        (234, 0xFF434D58),
        (324, 0xFF515D6B),
        (426, 0xFF7F92A7),
        (480, 0xFFA6BFDB),
    ];
    const EDGE: u32 = 0xFF3A434D;
    frame.blend_rounded_rect(bounds, 7, EDGE);
    frame.blend_rounded_rect(inset(bounds, 1), 6, 0xFFABBBCC);
    frame.blend_rounded_rect(inset(bounds, 2), 5, STOPS[0].1);
    let mut stop = 0;
    for row in 7..bounds.height {
        let position = (row - 2) * 480 / bounds.height.saturating_sub(5).max(1);
        while stop + 2 < STOPS.len() && position >= STOPS[stop + 1].0 {
            stop += 1;
        }
        let (start, top) = STOPS[stop];
        let (end, bottom) = STOPS[stop + 1];
        let (rim, color) = match bounds.height - row {
            1 => (EDGE, EDGE),
            2 => (0xFFBCCFE4, 0xFFBCCFE4),
            _ => {
                let color = lerp_color(
                    top,
                    bottom,
                    (position.min(end) - start) * 255 / (end - start),
                );
                (lerp_color(color, 0xFFFFFFFF, 64), color)
            }
        };
        let y = bounds.y + row as i32;
        frame.fill_rect(bounds.x, y, bounds.width, 1, EDGE);
        frame.fill_rect(bounds.x + 1, y, bounds.width.saturating_sub(2), 1, rim);
        frame.fill_rect(bounds.x + 2, y, bounds.width.saturating_sub(4), 1, color);
    }
    frame.blend_rounded_rect(pane, 5, 0xFF626B75);
    let inner = inset(pane, 1);
    frame.blend_rounded_rect(inner, 4, 0xFFF1F5FB);
    let footer_top = (search.y - 12).clamp(inner.y, inner.y + inner.height as i32);
    let program_height = ((footer_top - inner.y) as u32 + 4).min(inner.height);
    frame.blend_rounded_rect(
        Rect::new(inner.x, inner.y, inner.width, program_height),
        4,
        0xFFFFFFFF,
    );
    for (offset, color) in [0xFFCCD9EA, 0xFFD9E3F0, 0xFFE8EEF7]
        .into_iter()
        .take((inner.y + inner.height as i32 - footer_top) as usize)
        .enumerate()
    {
        frame.fill_rect(inner.x, footer_top + offset as i32, inner.width, 1, color);
    }
}

impl Shell {
    fn item(&self, frame: &mut Surface, b: Rect, id: u32, selected: bool) {
        if selected
            || self.model.controls.hot() == id
            || self.model.controls.pressed() == id
            || self.model.controls.focus() == id
        {
            aero::shadow(frame, b, 2);
            aero::menu_item(frame, b, true);
            if self.model.controls.pressed() == id {
                aero::blend_rounded_rect(frame, inset(b, 1), 2, 0x304896CC);
            }
        }
    }
    pub(super) fn label(&self, frame: &mut Surface, text: &str, b: Rect, color: u32) {
        self.fonts.draw_fit(frame, text, b.x, b.y, b.width, color);
    }
    pub(super) fn centered(&self, frame: &mut Surface, text: &str, b: Rect, color: u32) {
        let x = b.x + (b.width.saturating_sub(self.fonts.measure(text)) / 2) as i32;
        self.fonts.draw_fit(frame, text, x, b.y, b.width, color);
    }
    fn program_icon(&self, frame: &mut Surface, program: StartProgram, b: Rect) {
        match program {
            StartProgram::Folder(_) => image(frame, &self.folder, b),
            StartProgram::Unavailable(title) => {
                const TITLES: &[&str] = &[
                    "Desktop Gadget Gallery", "Internet Explorer (64-bit)", "Internet Explorer",
                    "Windows DVD Maker", "Windows Fax and Scan", "Windows Media Center",
                    "Windows Update", "XPS Viewer", "Connect to a Network Projector",
                    "Connect to a Projector", "Remote Desktop Connection", "Sync Center",
                    "Internet Explorer (No Add-ons)", "Private Character Editor", "Task Scheduler",
                    "Windows Easy Transfer Reports", "Internet Backgammon", "Internet Checkers",
                    "Internet Spades", "More Games from Microsoft", "Purble Place",
                ];
                const ICONS: &[u8; 21 * 16 * 16 * 4] =
                    include_bytes!("../../../assets/windows7/icons/start-menu-16.rgba");
                if let Some(index) = TITLES.iter().position(|name| *name == title) {
                    let icon = &ICONS[index * 1024..][..1024];
                    nt61_desktop::graphics::blit::blit_rgba(frame, icon, 16 * 4, b);
                }
            }
            StartProgram::Application(id) => nt61_desktop::applications::icons::draw(frame, id, b),
            StartProgram::Notepad => nt61_desktop::applications::icons::draw(
                frame,
                nt61_desktop::applications::AppId::Notepad,
                b,
            ),
            StartProgram::Computer => image(frame, &self.computer, b),
            StartProgram::ControlPanel => {
                nt61_desktop::applications::explorer::theme::control_category(frame, 0, b)
            }
            StartProgram::Explorer => image(frame, &self.folder, b),
            StartProgram::CommandPrompt => nt61_desktop::applications::icons::draw(
                frame,
                nt61_desktop::applications::AppId::CommandPrompt,
                b,
            ),
        }
    }
    pub(super) fn draw_namespace_window(&self, frame: &mut Surface, body: Rect, kind: WindowKind) {
        if kind == WindowKind::Personalization {
            if let Ok(font) = self.model.fonts.get(nt61_desktop::control_browser::paint::FONT) {
                nt61_desktop::personalization::draw(&self.model.personalization, frame, body, &font);
            }
            return;
        }
        if kind == WindowKind::SoundSettings {
            nt61_desktop::sound_settings::draw(
                &self.model.sound_settings,
                frame,
                body,
                |f, t, b, c| self.label(f, t, b, c),
            );
            return;
        }
        if kind == WindowKind::UserAccounts {
            if let Ok(font) = self
                .model
                .fonts
                .get(nt61_desktop::control_browser::paint::FONT)
            {
                nt61_desktop::control_panel::draw(
                    &self.model.account_settings,
                    frame,
                    body,
                    &font,
                    |f, t, b, c| self.label(f, t, b, c),
                );
            }
            return;
        }
        if kind == WindowKind::System {
            let Ok(font) = self
                .model
                .fonts
                .get(nt61_desktop::control_browser::paint::FONT)
            else {
                return;
            };
            nt61_desktop::applications::explorer::system::draw(
                frame,
                body,
                self.model.process_snapshot.as_ref().map(|s| s.cpu_count),
                &font,
                |frame, value, rect, color| self.label(frame, value, rect, color),
            );
            return;
        }
        frame.fill_rect(body.x, body.y, body.width, body.height, 0xFFFFFFFF);
        let heading = match kind {
            WindowKind::System => "View basic information about your computer",
            WindowKind::ControlPanel => "Adjust your computer's settings",
            WindowKind::ControlCategory(index) => match index {
                0 => "System and Security",
                1 => "Network and Internet",
                2 => "Hardware and Sound",
                3 => "Programs",
                4 => "User Accounts and Family Safety",
                5 => "Appearance and Personalization",
                6 => "Clock, Language, and Region",
                _ => "Ease of Access",
            },
            WindowKind::ComputerManagement => "Computer Management (Local)",
            WindowKind::RecycleBin => "Recycle Bin",
            WindowKind::RecycleBinProperties => "Recycle Bin Properties",
            WindowKind::DisplaySettings => "Change the appearance of your display",
            WindowKind::Personalization => "Change the visuals and sounds on your computer",
            _ => "Delete Items",
        };
        self.label(
            frame,
            heading,
            Rect::new(body.x + 16, body.y + 14, body.width.saturating_sub(32), 20),
            BLUE,
        );
        if kind == WindowKind::DisplaySettings {
            let Ok(font) = self
                .model
                .fonts
                .get(nt61_desktop::control_browser::paint::FONT)
            else {
                return;
            };
            nt61_desktop::display_settings::draw(
                &self.model.display,
                frame,
                body,
                self.model.display.now,
                &font,
                |f, t, b, c| self.label(f, t, b, c),
            );
            return;
        }
        let links = ShellModel::namespace_links(kind);
        for (index, (title, _)) in links.iter().enumerate() {
            let row = self.model.namespace_link_rect(body, kind, index);
            if kind == WindowKind::ControlPanel && body.width >= 640 {
                nt61_desktop::applications::explorer::theme::control_category(
                    frame,
                    index,
                    Rect::new(row.x, row.y + 2, 48, 48),
                );
                self.label(
                    frame,
                    title,
                    Rect::new(row.x + 60, row.y + 4, row.width.saturating_sub(60), 22),
                    0xFF006600,
                );
                let descriptions = [
                    "System and administrative tools",
                    "Network and Sharing Center",
                    "Sound and display settings",
                    "Default Programs",
                    "User Accounts",
                    "Personalization and resolution",
                    "Date and Time",
                    "Accessibility tools",
                ];
                self.label(
                    frame,
                    descriptions[index],
                    Rect::new(row.x + 60, row.y + 30, row.width.saturating_sub(60), 22),
                    TEXT,
                );
                continue;
            }
            aero::blend_rounded_rect(frame, row, 3, 0xFFF0F7FC);
            self.label(
                frame,
                title,
                Rect::new(row.x + 12, row.y + 8, row.width.saturating_sub(24), 18),
                BLUE,
            );
        }
        if !links.is_empty() {
            return;
        }
        let lines: alloc::vec::Vec<alloc::string::String> = match kind {
            WindowKind::System => alloc::vec![
                "NT 6.1".into(),
                alloc::format!(
                    "System type: {}",
                    nt61_desktop::applications::explorer::system::architecture()
                ),
                "Version 6.1.7601".into(),
                alloc::format!("Network adapters detected: {}", self.model.network_adapters),
                alloc::format!("Audio device available: {}", self.model.audio_available),
            ],
            WindowKind::DisplaySettings => alloc::vec![
                "Display: Primary monitor".into(),
                alloc::format!("Resolution: {} x {}", frame.width(), frame.height()),
                "Colors: True Color (32 bit)".into(),
                "Orientation: Landscape".into(),
            ],
            WindowKind::Personalization => alloc::vec![alloc::format!(
                "Current theme: {}",
                self.model.taskbar.theme.name
            ),],
            WindowKind::RecycleBinProperties => alloc::vec![
                alloc::format!("Recycled items: {}", self.model.files.recycle_bin().len()),
                "Location: Desktop".into(),
                "Empty Recycle Bin requires confirmation.".into(),
                "Use Restore all items in the Recycle Bin to recover items.".into(),
            ],
            WindowKind::ConfirmEmptyRecycleBin => {
                self.label(
                    frame,
                    "Permanently delete all items in the Recycle Bin?",
                    Rect::new(body.x + 16, body.y + 50, body.width - 32, 20),
                    TEXT,
                );
                for (offset, title) in [(194, "Yes"), (102, "No")] {
                    let b = Rect::new(
                        body.x + body.width as i32 - offset,
                        body.y + body.height as i32 - 36,
                        80,
                        26,
                    );
                    aero::menu_item(frame, b, true);
                    self.centered(frame, title, Rect::new(b.x, b.y + 5, b.width, 18), TEXT);
                }
                return;
            }
            WindowKind::RecycleBin => {
                let restore = Rect::new(body.x + 12, body.y + 40, 140, 26);
                aero::menu_item(frame, restore, true);
                self.label(
                    frame,
                    "Restore all items",
                    Rect::new(restore.x + 6, restore.y + 5, 128, 18),
                    BLUE,
                );
                let items = self.model.files.recycle_bin();
                if items.is_empty() {
                    alloc::vec!["The Recycle Bin is empty.".into()]
                } else {
                    items
                        .iter()
                        .map(|n| {
                            alloc::format!(
                                "{}    {}",
                                n.name,
                                n.original_path.as_deref().unwrap_or("")
                            )
                        })
                        .collect()
                }
            }
            _ => alloc::vec![],
        };
        let top = if kind == WindowKind::RecycleBin {
            84
        } else {
            56
        };
        for (index, line) in lines.iter().enumerate() {
            if top + index as u32 * 30 + 18 > body.height {
                break;
            }
            self.label(
                frame,
                line,
                Rect::new(
                    body.x + 18,
                    body.y + top as i32 + index as i32 * 30,
                    body.width.saturating_sub(36),
                    20,
                ),
                TEXT,
            );
        }
    }

    pub(super) fn draw_taskbar(&self, frame: &mut Surface, fb: &arch::DesktopFramebufferInfo) {
        let l = ShellLayout::new(fb.width, fb.height);
        let top = l.taskbar_top();
        let colors = self.model.personalization.theme_tokens();
        colors.paint_taskbar(
            frame,
            Rect::new(0, top, fb.width, TASKBAR_HEIGHT),
            l.tray_left(),
        );
        let b = l.pinned();
        if self.model.controls.hot() == CONTROL_PIN_EXPLORER {
            aero::superbar_button(frame, b, false);
        }
        image(frame, &self.folder, Rect::new(b.x + 10, b.y + 3, 32, 32));
        for (display, (i, w)) in self.model.taskbar_windows().enumerate() {
            let b = l.window_button(display, self.model.taskbar_windows().count());
            let active = self.model.selected_window == Some(w.id) && !w.minimized;
            aero::superbar_button(frame, b, active);
            if self.model.controls.hot() == CONTROL_TASKBAR_BASE + i as u32 {
                aero::blend_rounded_rect(frame, inset(b, 1), 3, 0x40FFFFFF);
            }
            let program = match w.kind {
                WindowKind::Application(id) => StartProgram::Application(id),
                WindowKind::Computer => StartProgram::Computer,
                WindowKind::Notepad => StartProgram::Notepad,
                WindowKind::CommandPrompt => StartProgram::CommandPrompt,
                _ => StartProgram::Explorer,
            };
            if b.width >= 28 {
                self.program_icon(frame, program, Rect::new(b.x + 4, top + 8, 24, 24));
            }
            self.label(
                frame,
                &w.title,
                Rect::new(b.x + 39, top + 14, b.width.saturating_sub(45), 16),
                colors.taskbar_text,
            );
        }
        let active = self.model.start_menu.open || self.model.controls.pressed() == CONTROL_START;
        let orb = if active {
            &self.start_button_pressed
        } else if self.model.controls.hot() == CONTROL_START {
            &self.start_button_hover
        } else {
            &self.start_button_normal
        };
        image(frame, orb, l.start_orb());
        self.draw_notification_area(frame, fb, colors.taskbar_text);
    }
    pub(super) fn draw_notification_area(
        &self,
        frame: &mut Surface,
        fb: &arch::DesktopFramebufferInfo,
        text_color: u32,
    ) {
        let l = ShellLayout::new(fb.width, fb.height);
        for (index, id, kind) in [
            (0, CONTROL_OVERFLOW, Flyout::Overflow),
            (1, CONTROL_TRAY_ACTION_CENTER, Flyout::ActionCenter),
            (2, CONTROL_TRAY_NETWORK, Flyout::Network),
            (3, CONTROL_TRAY_VOLUME, Flyout::Volume),
        ] {
            let b = l.tray(index);
            if self.model.controls.hot() == id || self.model.flyout == Some(kind) {
                aero::blend_rounded_rect(frame, inset(b, 1), 3, 0x50FFFFFF);
            }
            self.tray_glyph(frame, kind, Rect::new(b.x + 4, b.y + 11, 16, 16));
        }
        let c = l.clock();
        if self.model.controls.hot() == CONTROL_CLOCK || self.model.flyout == Some(Flyout::Clock) {
            aero::blend_rect(frame, c, 0x30FFFFFF);
        }
        self.centered(
            frame,
            &self.model.taskbar.clock,
            Rect::new(c.x, c.y + 5, c.width, 14),
            text_color,
        );
        let date = self
            .model
            .taskbar
            .date
            .map(|d| alloc::format!("{}/{}/{:02}", d.month, d.day, d.year % 100));
        self.centered(
            frame,
            date.as_deref().unwrap_or("No RTC"),
            Rect::new(c.x, c.y + 22, c.width, 14),
            text_color,
        );
        let p = l.peek();
        aero::blend_rect(
            frame,
            p,
            if self.model.controls.hot() == CONTROL_SHOW_DESKTOP {
                0x90FFFFFF
            } else {
                0x30FFFFFF
            },
        );
        frame.fill_rect(p.x, p.y, 1, p.height, 0xC0FFFFFF);
        frame.fill_rect(p.x + 1, p.y + 1, 1, p.height - 2, 0x50000000);
    }
    fn tray_glyph(&self, frame: &mut Surface, kind: Flyout, b: Rect) {
        let white = 0xFFF6FAFF;
        let dark = 0xFF304459;
        match kind {
            Flyout::Overflow => {
                for n in 0..4 {
                    frame.fill_rect(b.x + 4 + n, b.y + 8 - n, 2, 2, white);
                    frame.fill_rect(b.x + 8 + n, b.y + 5 + n, 2, 2, white);
                }
            }
            Flyout::ActionCenter => {
                frame.fill_rect(b.x + 3, b.y + 1, 2, 15, dark);
                frame.fill_rect(b.x + 4, b.y + 1, 1, 15, white);
                frame.fill_rect(b.x + 5, b.y + 2, 9, 7, white);
                frame.fill_rect(b.x + 10, b.y + 8, 4, 3, white);
            }
            Flyout::Network => {
                nt61_desktop::applications::explorer::theme::network_tray(
                    frame,
                    b,
                    self.model.network_settings.link_up(),
                );
            }
            Flyout::Volume => {
                frame.fill_rect(b.x + 1, b.y + 6, 4, 6, white);
                for n in 0..4 {
                    frame.fill_rect(b.x + 4 + n, b.y + 6 - n, 1, (6 + n * 2) as u32, white);
                }
                if self.model.muted {
                    self.fonts.draw_color(frame, "x", b.x + 9, b.y + 3, white);
                } else {
                    frame.fill_rect(b.x + 10, b.y + 5, 1, 7, white);
                    frame.fill_rect(b.x + 13, b.y + 3, 1, 11, white);
                }
            }
            _ => {}
        }
    }
    pub(super) fn draw_start_menu(&self, frame: &mut Surface, fb: &arch::DesktopFramebufferInfo) {
        let l = ShellLayout::new(fb.width, fb.height);
        let state = &self.model.start_menu;
        let b = l.start_bounds(state.getting_started);
        let left = l.left_width();
        let kind = self.model.taskbar.theme.kind;
        let basic = kind == ThemeKind::Basic;
        let search = l.search();
        let (edge, panel, menu, menu_text, link_text, radius) = match kind {
            ThemeKind::Basic => (
                0xFF3A434D, 0xFF434D58, 0xFFFFFFFF, 0xFF000000, 0xFFFFFFFF, 7,
            ),
            ThemeKind::Classic => (
                0xFF808080, 0xFFD4D0C8, 0xFFF0F0F0, 0xFF000000, 0xFF000000, 0,
            ),
            ThemeKind::HighContrast | ThemeKind::HighContrastOne | ThemeKind::HighContrastTwo
            | ThemeKind::HighContrastWhite => {
                let colors = self.model.personalization.theme_tokens();
                (
                    colors.text_primary, colors.window_background, colors.window_background,
                    colors.text_primary, colors.text_primary, 0,
                )
            }
            ThemeKind::Aero => (0xFF1B3148, 0xFF23405C, 0xFFFFFFFF, TEXT, 0xFFFFFFFF, 8),
        };
        if basic {
            paint_basic_start_frame(frame, b, l.program_pane(), search);
        } else {
            aero::blend_rounded_rect(frame, b, radius, edge);
            aero::blend_rounded_rect(frame, inset(b, 1), radius.saturating_sub(1), panel);
            aero::blend_rounded_rect(frame, l.program_pane(), radius.min(4), menu);
        }
        let results = state.program_tree();
        let compact = state.compact_rows();
        let rows = l.program_rows(compact);
        let offset = state.program_offset(rows, results.len());
        let scrollable = results.len() > rows;
        for (i, (program, depth)) in results.iter().enumerate().skip(offset).take(rows) {
            let mut row = l.program(i - offset, compact);
            if scrollable {
                row.width = row.width.saturating_sub(15);
            }
            let x = row.x + 3 + *depth as i32 * 19;
            self.item(frame, row, CONTROL_MENU_BASE + i as u32,
                state.highlighted == i && !state.query.is_empty());
            let size = if compact { 16 } else { 32 }.min(row.height.saturating_sub(2));
            let icon = Rect::new(x, row.y + (row.height.saturating_sub(size) / 2) as i32, size, size);
            if !compact && size == 32 {
                const ICONS: &[u8; 9 * 32 * 32 * 4] =
                    include_bytes!("../../../assets/windows7/icons/start-menu-32.rgba");
                nt61_desktop::graphics::blit::blit_rgba(frame, &ICONS[i * 4096..][..4096], 32 * 4, icon);
            } else {
                self.program_icon(frame, *program, icon);
            }
            self.label(frame, program.title(),
                Rect::new(x + size as i32 + 6, row.y + (row.height.saturating_sub(14) / 2) as i32,
                    (row.x + row.width as i32 - x - size as i32 - 10).max(0) as u32, 16),
                if program.enabled() || program.title() == "(empty)" { menu_text } else { 0xFF777777 });
            if i == 0 && !compact {
                aero::arrow_right(frame, Rect::new(row.x + row.width as i32 - 14, row.y + 15, 5, 8), menu_text);
            }
        }
        if results.is_empty() {
            self.label(frame, "No items match your search.",
                Rect::new(b.x + 30, b.y + 30, left.saturating_sub(38), 18), menu_text);
        }
        if scrollable {
            let scrollbar = l.program_scrollbar();
            frame.fill_rect(scrollbar.x, scrollbar.y, scrollbar.width, scrollbar.height, 0xFFF0F0F0);
            let thumb = l.program_scroll_thumb(rows, results.len(), offset);
            frame.fill_rect(thumb.x, thumb.y, thumb.width, thumb.height, 0xFFBDC6D1);
            for (next, glyph) in [(false, "▴"), (true, "▾")] {
                let arrow = l.program_scroll_arrow(next);
                self.item(frame, arrow, if next { CONTROL_PROGRAM_NEXT } else { CONTROL_PROGRAM_PREV }, false);
                self.label(frame, glyph, Rect::new(arrow.x + 4, arrow.y, 11, 15), menu_text);
            }
        }
        let a = l.all_programs();
        frame.fill_rect(a.x + 8, a.y - 1, a.width.saturating_sub(9), 1, 0xFFD6E5F5);
        self.item(frame, a, CONTROL_ALL_PROGRAMS, false);
        let arrow = Rect::new(a.x + 9, a.y + 9, 7, 10);
        if self.model.start_menu.all_programs_view {
            aero::arrow_left(frame, arrow, menu_text);
        } else {
            aero::arrow_right(frame, arrow, menu_text);
        }
        self.label(
            frame,
            if self.model.start_menu.all_programs_view {
                "Back"
            } else {
                "All Programs"
            },
            Rect::new(a.x + 27, a.y + 8, a.width.saturating_sub(32), 16),
            menu_text,
        );
        frame.fill_rect(
            search.x,
            search.y,
            search.width,
            search.height,
            if self.model.controls.focus() == CONTROL_SEARCH
                || self.model.controls.hot() == CONTROL_SEARCH
            {
                if basic {
                    0xFF6C6C6C
                } else {
                    0xFF3C7FB1
                }
            } else {
                0xFF829DB3
            },
        );
        let interior = inset(search, 1);
        frame.fill_rect(
            interior.x,
            interior.y,
            interior.width,
            interior.height,
            menu,
        );
        let text = if self.model.start_menu.query.is_empty() {
            "Search programs and files"
        } else {
            &self.model.start_menu.query
        };
        self.label(
            frame,
            text,
            Rect::new(
                search.x + 5,
                search.y + 4,
                search.width.saturating_sub(26),
                16,
            ),
            if self.model.start_menu.query.is_empty() && !kind.is_high_contrast() {
                0xFF707070
            } else {
                menu_text
            },
        );
        if self.model.controls.focus() == CONTROL_SEARCH && !self.model.start_menu.query.is_empty()
        {
            let advance = self.fonts.measure(&self.model.start_menu.query);
            let caret_x = search.x + 5 + advance.min(search.width.saturating_sub(30)) as i32;
            frame.fill_rect(caret_x, search.y + 4, 1, 16, menu_text);
        }
        // Search magnifier stays inside its own box.
        aero::blend_rounded_rect(
            frame,
            Rect::new(search.x + search.width as i32 - 17, search.y + 6, 8, 8),
            4,
            0xFF236697,
        );
        aero::blend_rounded_rect(
            frame,
            Rect::new(search.x + search.width as i32 - 16, search.y + 7, 6, 6),
            3,
            menu,
        );
        for step in 0..4 {
            frame.fill_rect(
                search.x + search.width as i32 - 14 - step,
                search.y + 12 + step,
                2,
                1,
                0xFF236697,
            );
        }
        if state.getting_started {
            const ICONS: &[u8; 9 * 16 * 16 * 4] =
                include_bytes!("../../../assets/windows7/icons/start-tasks-16.rgba");
            let panel = Rect::new(left as i32, b.y + 8, b.width.saturating_sub(left + 8), b.height.saturating_sub(62));
            frame.fill_rect(panel.x, panel.y, panel.width, panel.height, 0xFFF4F7FB);
            self.label(frame, "Tasks", Rect::new(panel.x + 14, panel.y + 5, panel.width - 20, 18), BLUE);
            frame.fill_rect(panel.x + 45, panel.y + 12, panel.width.saturating_sub(47), 1, 0xFFB2C3D8);
            for (index, (label, kind)) in GETTING_STARTED_TASKS.iter().enumerate() {
                let row = l.start_task(index);
                self.item(frame, row, CONTROL_START_TASK_BASE + index as u32, false);
                nt61_desktop::graphics::blit::blit_rgba(
                    frame, &ICONS[index * 1024..][..1024], 64,
                    Rect::new(row.x + 3, row.y + 2, 16, 16),
                );
                self.label(frame, label, Rect::new(row.x + 25, row.y + 3, row.width.saturating_sub(28), 16),
                    if kind.is_some() { TEXT } else { 0xFF777777 });
            }
        } else {
            let avatar_x = b.x + left as i32 + ((b.width - left) / 2) as i32 - 28;
            let avatar = Rect::new(avatar_x, b.y + 7, 56, 56);
            aero::shadow(frame, avatar, 3);
            aero::blend_rounded_rect(frame, avatar, 5, 0xFFAABAC5);
            aero::blend_rounded_rect(frame, inset(avatar, 1), 4, 0xFFF0F6FC);
            image(frame, &self.avatar, inset(avatar, 4));
            aero::blend_rect(frame, Rect::new(avatar.x + 4, avatar.y + 4, 48, 15), 0x30FFFFFF);
            for (i, (title, _)) in START_LINKS.iter().enumerate() {
                let row = l.link(i);
                self.item(frame, row, CONTROL_START_LINK_BASE + i as u32, false);
                self.label(frame, if i == 0 { &self.model.session.user } else { title },
                    Rect::new(row.x + 8, row.y + (row.height.saturating_sub(15) / 2) as i32,
                        row.width.saturating_sub(10), 16), link_text);
                if matches!(i, 3 | 5) {
                    frame.fill_rect(row.x + 8, row.y + row.height as i32 - 1, row.width - 8, 1, 0x607D98B0);
                }
            }
        }
        let primary = l.shutdown();
        let arrow = l.power_arrow();
        let joined = Rect::new(
            primary.x,
            primary.y,
            primary.width + arrow.width,
            primary.height,
        );
        // One frame with a narrow internal seam: the primary command is
        // sized to its label rather than stretched across the entire right pane.
        aero::blend_rounded_rect(
            frame,
            joined,
            3,
            if basic { 0xFF606E7E } else { 0xE017293B },
        );
        let inner = inset(joined, 1);
        for row in 0..inner.height {
            let color = if basic {
                let middle = (inner.height / 2).max(1);
                if row < middle {
                    lerp_color(0xFFDEE4EB, 0xFF91A2B5, row * 255 / middle)
                } else {
                    lerp_color(0xFF7D90A5, 0xFF9AAFC6, (row - middle) * 255 / middle)
                }
            } else {
                let color = lerp_color(0xFF819EB3, 0xFF354F68, row * 255 / inner.height);
                (color & 0x00FFFFFF) | 0xC0000000
            };
            let corner = u32::from(row == 0 || row + 1 == inner.height);
            frame.blend_rect(
                Rect::new(
                    inner.x + corner as i32,
                    inner.y + row as i32,
                    inner.width.saturating_sub(corner * 2),
                    1,
                ),
                color,
            );
        }
        frame.blend_rect(
            Rect::new(inner.x + 1, inner.y, inner.width - 2, 1),
            0xA0ECF7FF,
        );
        frame.blend_rect(
            Rect::new(inner.x, inner.y + 1, inner.width, inner.height / 2 - 1),
            0x20FFFFFF,
        );
        for (button, id) in [(primary, CONTROL_SHUTDOWN), (arrow, CONTROL_POWER_ARROW)] {
            let pressed = self.model.controls.pressed() == id
                || (id == CONTROL_POWER_ARROW && self.model.flyout == Some(Flyout::Power));
            if pressed || self.model.controls.hot() == id {
                aero::blend_rounded_rect(
                    frame,
                    inset(button, 1),
                    2,
                    if pressed { 0x80618AAB } else { 0x607AC8FC },
                );
            }
            if self.model.controls.focus() == id {
                frame.stroke_rounded_rect(inset(button, 2), 2, 1, 0xB0C1E5FF);
            }
        }
        frame.blend_rect(
            Rect::new(arrow.x, arrow.y + 1, 1, arrow.height - 2),
            0xB0254058,
        );
        frame.blend_rect(
            Rect::new(arrow.x + 1, arrow.y + 2, 1, arrow.height - 4),
            0x60D4E9F8,
        );
        self.centered(
            frame,
            "Shut down",
            Rect::new(primary.x, primary.y + 5, primary.width, 16),
            0xFFFFFFFF,
        );
        aero::arrow_right(frame, Rect::new(arrow.x + 6, arrow.y + 8, 5, 8), 0xFFFFFFFF);
    }
    pub(super) fn draw_flyout(&self, frame: &mut Surface, fb: &arch::DesktopFramebufferInfo) {
        let Some(kind) = self.model.flyout else {
            return;
        };
        let l = ShellLayout::new(fb.width, fb.height);
        let b = l.flyout(kind);
        aero::shadow(frame, b, 6);
        aero::blend_rounded_rect(frame, b, 5, 0xFF7C9CB2);
        aero::blend_rounded_rect(frame, inset(b, 1), 4, 0xFFEAF3FA);
        frame.fill_rect(b.x + 7, b.y + 7, b.width - 14, b.height - 14, 0xFFFFFFFF);
        let title = match kind {
            Flyout::Overflow => "Notification Area",
            Flyout::Volume => {
                if self.model.audio_available {
                    "Speakers"
                } else {
                    "No audio device"
                }
            }
            Flyout::Network => "Network",
            Flyout::ActionCenter => "Action Center",
            Flyout::Clock => "Date and Time",
            Flyout::Power => "Power options",
        };
        let footer = l.flyout_footer(kind);
        if kind != Flyout::Power {
            self.centered(
                frame,
                title,
                Rect::new(b.x + 12, b.y + 16, b.width - 24, 18),
                TEXT,
            );
            frame.fill_rect(b.x + 8, footer.y - 5, b.width - 16, 1, 0xFFD7E1E9);
            self.item(frame, footer, CONTROL_FLYOUT_LINK, false);
        }
        match kind {
            Flyout::Volume => {
                let track = l.volume_track();
                frame.fill_rect(track.x + 8, track.y, 4, track.height, 0xFF9CAEB9);
                let filled = track.height * self.model.volume as u32 / 100;
                frame.fill_rect(
                    track.x + 9,
                    track.y + (track.height - filled) as i32,
                    2,
                    filled,
                    0xFF56AC41,
                );
                let thumb = Rect::new(
                    track.x + 1,
                    track.y + (track.height - filled) as i32 - 4,
                    18,
                    9,
                );
                aero::blend_rounded_rect(frame, thumb, 2, 0xFF63859F);
                aero::blend_rounded_rect(frame, inset(thumb, 1), 1, 0xFFE0EFFA);
                self.centered(
                    frame,
                    &alloc::format!("{}%", self.model.volume),
                    Rect::new(b.x + 10, b.y + 34, b.width - 20, 14),
                    TEXT,
                );
                let mute = Rect::new(b.x + 54, b.y + b.height as i32 - 70, 52, 30);
                self.item(frame, mute, CONTROL_MUTE, self.model.muted);
                // The glyph's white speaker sits on a contrasting blue tile.
                frame.fill_rect(mute.x + 12, mute.y + 3, 28, 24, 0xFF507A9C);
                self.tray_glyph(
                    frame,
                    Flyout::Volume,
                    Rect::new(mute.x + 18, mute.y + 7, 16, 16),
                );
                self.centered(
                    frame,
                    "Mixer",
                    Rect::new(footer.x, footer.y + 6, footer.width, 16),
                    BLUE,
                );
            }
            Flyout::Network => {
                image(frame, &self.network, Rect::new(b.x + 24, b.y + 58, 40, 40));
                self.label(
                    frame,
                    if self.model.network_settings.adapters.is_empty() {
                        "No network adapters detected"
                    } else {
                        "Local Area Connection"
                    },
                    Rect::new(b.x + 78, b.y + 60, b.width - 92, 18),
                    TEXT,
                );
                self.label(
                    frame,
                    &self
                        .model
                        .network_settings
                        .adapters
                        .first()
                        .map(|adapter| {
                            if adapter.configured {
                                let [a, b, c, d] = adapter.address.to_be_bytes();
                                alloc::format!("IPv4 address: {a}.{b}.{c}.{d}")
                            } else {
                                alloc::string::String::from("No network address")
                            }
                        })
                        .unwrap_or_else(|| {
                            if self.model.network_settings.message.is_empty() {
                                alloc::string::String::from("No network connection")
                            } else {
                                self.model.network_settings.message.clone()
                            }
                        }),
                    Rect::new(b.x + 18, b.y + 120, b.width - 36, 18),
                    0xFF677888,
                );
                self.centered(
                    frame,
                    "Open Network and Sharing Center",
                    Rect::new(footer.x, footer.y + 6, footer.width, 16),
                    BLUE,
                );
            }
            Flyout::ActionCenter => {
                if self.model.taskbar.notifications.is_empty() {
                    self.label(
                        frame,
                        "No new messages",
                        Rect::new(b.x + 24, b.y + 65, b.width - 48, 18),
                        TEXT,
                    );
                } else {
                    for (i, n) in self.model.taskbar.notifications.iter().take(3).enumerate() {
                        self.label(
                            frame,
                            &n.text,
                            Rect::new(b.x + 24, b.y + 56 + i as i32 * 28, b.width - 48, 18),
                            TEXT,
                        );
                    }
                }
                self.centered(
                    frame,
                    "Open Action Center",
                    Rect::new(footer.x, footer.y + 6, footer.width, 16),
                    BLUE,
                );
            }
            Flyout::Overflow => {
                if self.model.task_manager_tray().is_some() {
                    self.program_icon(
                        frame,
                        StartProgram::Application(nt61_desktop::applications::AppId::TaskManager),
                        Rect::new(b.x + 18, b.y + 48, 32, 32),
                    );
                    self.label(
                        frame,
                        "Windows Task Manager",
                        Rect::new(b.x + 58, b.y + 55, b.width.saturating_sub(66), 24),
                        TEXT,
                    );
                } else {
                    self.centered(
                        frame,
                        if self.model.taskbar.notifications.is_empty() {
                            "No hidden notification icons"
                        } else {
                            "Notifications are shown in Action Center"
                        },
                        Rect::new(b.x + 12, b.y + 64, b.width - 24, 18),
                        0xFF617484,
                    );
                }
                self.centered(
                    frame,
                    "Customize...",
                    Rect::new(footer.x, footer.y + 6, footer.width, 16),
                    BLUE,
                );
            }
            Flyout::Clock => {
                self.draw_calendar(frame, b);
                self.centered(
                    frame,
                    "Change date and time settings...",
                    Rect::new(footer.x, footer.y + 6, footer.width, 16),
                    BLUE,
                );
            }
            Flyout::Power => {
                for (i, (title, action)) in START_POWER_ITEMS.iter().enumerate() {
                    let row = l.start_power_row(i);
                    if matches!(i, 3 | 4) {
                        frame.fill_rect(row.x + 21, row.y - 4, row.width - 21, 1, 0xFFD5D5D5);
                    }
                    if action.is_some() {
                        self.item(frame, row, CONTROL_POWER_BASE + i as u32, false);
                    }
                    self.label(frame, title, Rect::new(row.x + 22, row.y + 2, row.width - 24, 16),
                        if action.is_some() { TEXT } else { 0xFF888888 });
                }
            }
        }
    }
    pub(super) fn draw_shell_settings(&self, frame: &mut Surface, b: Rect, kind: Flyout) {
        if kind == Flyout::Network {
            nt61_desktop::network_settings::draw(
                &self.model.network_settings,
                frame,
                b,
                |f, t, b, c| self.label(f, t, b, c),
            );
            return;
        }
        frame.fill_rect(b.x, b.y, b.width, b.height, 0xFFFFFFFF);
        let (heading, lines) = match kind {
            Flyout::Volume => (
                "Master volume",
                alloc::vec![
                    alloc::format!(
                        "Playback device: {}",
                        if self.model.audio_available {
                            "available"
                        } else {
                            "not detected"
                        }
                    ),
                    alloc::format!("Volume: {}%", self.model.volume),
                    alloc::format!("Mute: {}", if self.model.muted { "on" } else { "off" }),
                    alloc::string::String::from("Use the taskbar speaker slider to adjust volume."),
                    alloc::string::String::from("Per-application audio sessions are unavailable."),
                ],
            ),
            Flyout::Network => (
                "View your network information",
                alloc::vec![
                    alloc::format!("Network adapters detected: {}", self.model.network_adapters),
                    alloc::string::String::from(
                        "Link state and IP configuration are not reported."
                    ),
                    alloc::string::String::from(
                        "No connection status is assumed from device presence."
                    ),
                ],
            ),
            Flyout::ActionCenter => {
                let mut lines: alloc::vec::Vec<alloc::string::String> = self
                    .model
                    .taskbar
                    .notifications
                    .iter()
                    .map(|n| n.text.clone())
                    .collect();
                if lines.is_empty() {
                    lines.push(alloc::string::String::from("No new messages."));
                }
                ("Review recent messages", lines)
            }
            Flyout::Clock => (
                "System date and time",
                alloc::vec![
                    self.model
                        .taskbar
                        .date
                        .map(|date| alloc::format!(
                            "Date: {:04}-{:02}-{:02}",
                            date.year,
                            date.month,
                            date.day
                        ))
                        .unwrap_or_else(|| alloc::string::String::from(
                            "No platform real-time clock is available."
                        )),
                    alloc::format!("Time: {}", self.model.taskbar.clock),
                    alloc::string::String::from(
                        "The calendar arrows browse months without changing time."
                    ),
                    alloc::string::String::from("Changing the system clock is not available yet."),
                ],
            ),
            Flyout::Overflow => (
                "Icons in the notification area",
                alloc::vec![
                    alloc::string::String::from("Action Center       Always shown"),
                    alloc::string::String::from("Network               Always shown"),
                    alloc::string::String::from("Volume                Always shown"),
                    alloc::string::String::from(
                        "No application has registered a hidden tray icon."
                    ),
                ],
            ),
            Flyout::Power => return,
        };
        self.label(
            frame,
            heading,
            Rect::new(b.x + 20, b.y + 20, b.width.saturating_sub(40), 20),
            BLUE,
        );
        for (i, line) in lines.iter().take(7).enumerate() {
            self.label(
                frame,
                line,
                Rect::new(
                    b.x + 20,
                    b.y + 62 + i as i32 * 28,
                    b.width.saturating_sub(40),
                    18,
                ),
                TEXT,
            );
        }
    }
    fn draw_calendar(&self, frame: &mut Surface, b: Rect) {
        let Some(month) = self.model.calendar_month else {
            self.centered(
                frame,
                "The system clock is unavailable.",
                Rect::new(b.x + 12, b.y + 100, b.width - 24, 18),
                TEXT,
            );
            return;
        };
        const MONTHS: [&str; 12] = [
            "January",
            "February",
            "March",
            "April",
            "May",
            "June",
            "July",
            "August",
            "September",
            "October",
            "November",
            "December",
        ];
        self.centered(
            frame,
            &alloc::format!("{} {}", MONTHS[month.month as usize - 1], month.year),
            Rect::new(b.x + 40, b.y + 48, b.width - 80, 18),
            TEXT,
        );
        for (id, x, label) in [
            (CONTROL_CALENDAR_PREV, b.x + 12, "<"),
            (CONTROL_CALENDAR_NEXT, b.x + b.width as i32 - 38, ">"),
        ] {
            self.item(frame, Rect::new(x, b.y + 42, 26, 26), id, false);
            self.centered(frame, label, Rect::new(x, b.y + 48, 26, 18), BLUE);
        }
        let cell = (b.width - 30) / 7;
        let left = b.x + 15;
        for (i, label) in ["Su", "Mo", "Tu", "We", "Th", "Fr", "Sa"]
            .iter()
            .enumerate()
        {
            self.centered(
                frame,
                label,
                Rect::new(left + i as i32 * cell as i32, b.y + 82, cell, 18),
                0xFF617484,
            );
        }
        for day in 1..=month.days_in_month() {
            let n = month.weekday() + day as usize - 1;
            let row = Rect::new(
                left + (n % 7) as i32 * cell as i32,
                b.y + 108 + (n / 7) as i32 * 24,
                cell,
                23,
            );
            if self.model.taskbar.date == Some(CalendarDate { day, ..month }) {
                aero::blend_rounded_rect(frame, inset(row, 2), 2, 0xFFCCE6FB);
            }
            self.centered(
                frame,
                &alloc::format!("{day}"),
                Rect::new(row.x, row.y + 4, row.width, 16),
                TEXT,
            );
        }
    }
}
