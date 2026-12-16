//! Painting uses the same rectangles as hit testing, clipped to the client area.
use super::*;
use crate::control_browser::strings;
use crate::graphics::font::FontLib;
const BLUE: u32 = 0xFF0066CC;
const TEXT: u32 = 0xFF151515;
pub const FONT: &[u8] = crate::graphics::font::UI_FONT;

pub fn label(font: &FontLib, f: &mut Surface, value: &str, b: Rect, color: u32, size: u32) {
    if b.width == 0 || b.height == 0 {
        return;
    }
    let Some(clip) = f.drawing_bounds().intersection(&b) else {
        return;
    };
    let previous = f.drawing_bounds();
    f.set_draw_clip(Some(clip));
    let prefix = font.fitting_prefix(value, size, b.width).unwrap_or("");
    let _ = font.draw_text(f, prefix, b.x, b.y, size, color);
    f.set_draw_clip(Some(previous));
}
pub fn wrapped_lines(font: &FontLib, value: &str, width: u32, size: u32) -> u32 {
    let mut rest = value.trim();
    let mut count = 0;
    while !rest.is_empty() {
        let fit = font.fitting_prefix(rest, size, width).unwrap_or("");
        if fit.is_empty() {
            return count.max(1);
        }
        let len = if fit.len() < rest.len() {
            fit.rfind(' ').filter(|n| *n > 0).unwrap_or(fit.len())
        } else {
            fit.len()
        };
        rest = rest[len..].trim_start();
        count += 1;
    }
    count.max(1)
}
pub fn wrapped_label(
    font: &FontLib,
    f: &mut Surface,
    value: &str,
    b: Rect,
    color: u32,
    size: u32,
    line_height: u32,
) {
    let mut rest = value.trim();
    let mut y = b.y;
    while !rest.is_empty() && y < b.y + b.height as i32 {
        let fit = font.fitting_prefix(rest, size, b.width).unwrap_or("");
        if fit.is_empty() {
            break;
        }
        let len = if fit.len() < rest.len() {
            fit.rfind(' ').filter(|n| *n > 0).unwrap_or(fit.len())
        } else {
            fit.len()
        };
        label(
            font,
            f,
            &rest[..len],
            Rect::new(b.x, y, b.width, line_height),
            color,
            size,
        );
        rest = rest[len..].trim_start();
        y += line_height as i32;
    }
}
pub fn button(f: &mut Surface, b: Rect, value: &str, enabled: bool, font: &FontLib) {
    f.stroke_rounded_rect(b, 3, 1, if enabled { 0xFF707070 } else { 0xFFBABABA });
    f.blend_rounded_rect(
        Rect::new(
            b.x + 1,
            b.y + 1,
            b.width.saturating_sub(2),
            b.height.saturating_sub(2),
        ),
        2,
        0xFFF0F0F0,
    );
    f.fill_rect(
        b.x + 2,
        b.y + 2,
        b.width.saturating_sub(4),
        b.height.saturating_sub(4) / 2,
        0xFFFAFAFA,
    );
    font.draw_centered_line(f, value, b, 12, if enabled { TEXT } else { 0xFF999999 });
}
fn chrome(
    browser: &Browser,
    f: &mut Surface,
    b: Rect,
    font: &FontLib,
    account_page: AccountPage,
    personalization_subpage: bool,
) {
    f.blend_rect(Rect::new(b.x, b.y, b.width, TOOLBAR), 0xA0EFF5FA);
    let has_account_parent = browser.current().kind == WindowKind::UserAccounts
        && matches!(
            account_page,
            AccountPage::Create
                | AccountPage::Details
                | AccountPage::Pictures
                | AccountPage::Password
        );
    theme::navigation(
        f,
        back(b),
        false,
        browser.can_back() || has_account_parent || personalization_subpage,
        false,
        false,
    );
    theme::navigation(f, forward(b), true, browser.can_forward(), false, false);
    let a = address(b);
    f.fill_rect(a.x - 1, a.y - 1, a.width + 25, a.height + 2, 0xFF91A7BA);
    f.fill_rect(a.x, a.y, a.width, a.height, 0xFFFFFFFF);
    theme::control_category(f, 0, Rect::new(a.x + 4, a.y + 3, 16, 16));
    for (r, value, _) in breadcrumbs(b, browser.current().kind, account_page, font) {
        label(
            font,
            f,
            value,
            Rect::new(r.x, r.y + 4, r.width.saturating_sub(16), 18),
            TEXT,
            12,
        );
        label(
            font,
            f,
            "›",
            Rect::new(r.x + r.width as i32 - 13, r.y + 4, 12, 18),
            TEXT,
            12,
        );
    }
    theme::icon(
        f,
        "Refresh",
        Rect::new(a.x + a.width as i32 + 4, a.y + 3, 16, 16),
    );
    let r = search(b);
    f.fill_rect(
        r.x - 1,
        r.y - 1,
        r.width + 2,
        r.height + 2,
        if browser.search_focus {
            0xFF3A88CD
        } else {
            0xFF91A7BA
        },
    );
    f.fill_rect(r.x, r.y, r.width, r.height, 0xFFFFFFFF);
    let query = &browser.current().query;
    label(
        font,
        f,
        if query.is_empty() {
            strings::SEARCH_CONTROL_PANEL
        } else {
            query
        },
        Rect::new(r.x + 5, r.y + 4, r.width.saturating_sub(26), 18),
        if query.is_empty() { 0xFF707070 } else { TEXT },
        12,
    );
    theme::icon(
        f,
        "Search",
        Rect::new(r.x + r.width as i32 - 20, r.y + 4, 16, 16),
    );
    f.fill_rect(b.x, b.y + 35, b.width, 1, 0xFFD7DDE4);
}
fn heading(font: &FontLib, f: &mut Surface, b: Rect, value: &str) {
    label(
        font,
        f,
        value,
        Rect::new(
            b.x + (b.width / 8).clamp(28, 72) as i32,
            b.y + 20,
            b.width.saturating_sub(200),
            25,
        ),
        0xFF003399,
        16,
    );
}
fn view_menu(browser: &Browser, f: &mut Surface, b: Rect, font: &FontLib) {
    let r = view_rect(b);
    label(
        font,
        f,
        strings::VIEW_BY,
        Rect::new(r.x, r.y + 4, 62, 20),
        TEXT,
        12,
    );
    let text = match browser.current().view {
        View::Category => strings::CATEGORY,
        View::LargeIcons => strings::LARGE_ICONS,
        View::SmallIcons => strings::SMALL_ICONS,
    };
    label(
        font,
        f,
        text,
        Rect::new(r.x + 52, r.y + 4, 80, 20),
        BLUE,
        12,
    );
    if browser.view_open {
        f.shadow_rect(Rect::new(r.x, r.y + 25, r.width, 80), 3);
        f.fill_rect(r.x, r.y + 25, r.width, 80, 0xFF909090);
        f.fill_rect(r.x + 1, r.y + 26, r.width - 2, 78, 0xFFFFFFFF);
        for (i, value) in [
            strings::CATEGORY_2,
            strings::LARGE_ICONS_2,
            strings::SMALL_ICONS_2,
        ]
        .iter()
        .enumerate()
        {
            let y = r.y + 29 + i as i32 * 26;
            label(
                font,
                f,
                value,
                Rect::new(r.x + 24, y, r.width - 28, 20),
                TEXT,
                12,
            );
            if i == match browser.current().view {
                View::Category => 0,
                View::LargeIcons => 1,
                View::SmallIcons => 2,
            } {
                label(font, f, "✓", Rect::new(r.x + 6, y, 16, 20), TEXT, 12);
            }
        }
    }
}
pub fn draw(
    model: &ShellModel,
    id: u32,
    f: &mut Surface,
    b: Rect,
    english: impl Fn(&mut Surface, &str, Rect, u32),
) {
    let Some(browser) = model.control_browser(id) else {
        return;
    };
    let Ok(font) = model.fonts.get(FONT) else {
        return;
    };
    let previous = f.drawing_bounds();
    let Some(clip) = previous.intersection(&b) else {
        return;
    };
    f.set_draw_clip(Some(clip));
    let c = content(b);
    let visit = browser.current();
    f.fill_rect(c.x, c.y, c.width, c.height, 0xFFFFFFFF);
    let height = browser.content_height(c.width, &font, model.account_settings.page);
    let page = page_rect(c, height, visit.scroll);
    let Some(page_clip) = clip.intersection(&c) else {
        f.set_draw_clip(Some(previous));
        return;
    };
    f.set_draw_clip(Some(page_clip));
    let t = |f: &mut Surface, value: &str, r: Rect, color| label(&font, f, value, r, color, 12);
    if !visit.query.is_empty()
        || matches!(visit.kind, WindowKind::ControlPage(Page::AllItems))
        || visit.kind == WindowKind::ControlPanel && visit.view != View::Category
    {
        label(
            &font,
            f,
            if visit.query.is_empty() {
                strings::ADJUST_YOUR_COMPUTER_S_SETTINGS
            } else {
                strings::SEARCH_RESULTS
            },
            Rect::new(page.x + 17, page.y + 20, page.width.saturating_sub(200), 25),
            0xFF003399,
            16,
        );
        f.fill_rect(page.x + 10, page.y + 60, page.width.saturating_sub(20), 1, 0xFFD7E4F2);
        let mut any = false;
        for (i, item) in filtered_items(&visit.query).enumerate() {
            any = true;
            let r = item_rect(page, i, visit.view);
            let small = visit.view == View::SmallIcons;
            let size = if small { 16 } else { 32 };
            let icon = Rect::new(r.x, r.y + ((r.height - size) / 2) as i32, size, size);
            if visit.query.is_empty() {
                reference_item_icon(f, i, icon);
            } else {
                item_icon(f, item.kind, icon);
            }
            let row = if small { 15 } else { 20 };
            let label_width = r.width.saturating_sub(size + 12);
            let line_count = wrapped_lines(&font, item.text, label_width, if small { 12 } else { 16 });
            wrapped_label(
                &font,
                f,
                item.text,
                Rect::new(
                    r.x + size as i32 + if small { 4 } else { 11 },
                    r.y + (r.height.saturating_sub(row * line_count) / 2) as i32,
                    label_width,
                    r.height,
                ),
                0xFF008000,
                if small { 12 } else { 16 },
                row,
            );
        }
        if !any {
            t(
                f,
                strings::NO_ITEMS_MATCH_YOUR_SEARCH,
                Rect::new(page.x + 30, page.y + 70, page.width.saturating_sub(50), 24),
                TEXT,
            );
        }
    } else {
        match visit.kind {
            WindowKind::ControlPanel => {
                heading(&font, f, page, strings::ADJUST_YOUR_COMPUTER_S_SETTINGS);
                for index in 0..8 {
                    let (r, title, links) = category_layout(page, index, &font);
                    theme::control_category(f, index, Rect::new(r.x, r.y + 2, 48, 48));
                    wrapped_label(&font, f, CATEGORIES[index], title, 0xFF008000, 16, 21);
                    for (rect, link) in links.iter().zip(SHORTCUTS[index]) {
                        wrapped_label(&font, f, link.text, *rect, BLUE, 12, 18);
                    }
                }
            }
            WindowKind::ControlCategory(index) => {
                f.fill_rect(c.x, c.y, 200, c.height, 0xFFEAF1FB);
                for (row, destination, title) in category_sidebar(c, &font) {
                    let current = destination == visit.kind;
                    if current {
                        f.fill_rect(row.x - 6, row.y + 7, 4, 4, 0xFF123762);
                    }
                    wrapped_label(&font, f, title, row, if current { TEXT } else { BLUE }, 12, 13);
                }
                for (row, link, heading) in category_rows(page, index as usize, &font) {
                    if heading {
                        let icon = Rect::new(row.x - 40, row.y + 2, 32, 32);
                        if let Some(index) = ITEMS.iter().position(|item| item.text == link.text) {
                            reference_item_icon(f, index, icon);
                        } else {
                            item_icon(f, link.kind, icon);
                        }
                    }
                    label(&font, f, link.text, row,
                        if heading { 0xFF008000 } else { BLUE },
                        if heading { 15 } else { 12 });
                }
            }
            WindowKind::System => crate::applications::explorer::system::draw_scrolled(
                f,
                c,
                page,
                model.process_snapshot.as_ref().map(|s| s.cpu_count),
                model.monitor_sample.as_ref().and_then(|s| s.installed),
                &font,
                t,
            ),
            WindowKind::DisplaySettings => {
                crate::display_settings::draw(&model.display, f, page, model.display.now, &font, t)
            }
            WindowKind::ControlPage(
                Page::ProgramsAndFeatures
                | Page::ActionCenter
                | Page::Firewall
                | Page::CredentialManager
                | Page::FirewallRules,
            ) => {
                maintenance::draw(&browser.data, &browser.message, model, f, page, &font);
            }
            WindowKind::ControlPage(kind) => draw_page(model, kind, f, page, &font),
            WindowKind::UserAccounts => {
                crate::control_panel::draw(&model.account_settings, f, page, &font, &english)
            }
            WindowKind::SoundSettings => {
                crate::sound_settings::draw(&model.sound_settings, f, c, &english)
            }
            WindowKind::Personalization => {
                crate::personalization::draw(&model.personalization, f, c, &font)
            }
            WindowKind::ShellSettings(Flyout::Network) => {
                crate::network_settings::draw(&model.network_settings, f, c, &english)
            }
            WindowKind::Application(_) => {
                if let Some(app) = model.application(id) {
                    crate::applications::view::draw(
                        app,
                        f,
                        c,
                        &model.application_environment(),
                        &english,
                    );
                }
            }
            WindowKind::ComputerManagement => {
                heading(&font, f, page, strings::ADMINISTRATIVE_TOOLS);
                for (i, (_, kind)) in ShellModel::namespace_links(visit.kind).iter().enumerate() {
                    let r = category_item_rect(page, i);
                    t(f, title(*kind), r, BLUE);
                }
            }
            WindowKind::ShellSettings(Flyout::Clock) => {
                heading(&font, f, page, strings::DATE_AND_TIME);
                t(
                    f,
                    &model.taskbar.clock,
                    Rect::new(page.x + 40, page.y + 80, 300, 25),
                    TEXT,
                );
                t(
                    f,
                    strings::DATE_AND_TIME_ARE_PROVIDED_BY_THE_SYSTEM_CLOCK,
                    Rect::new(page.x + 40, page.y + 120, 400, 25),
                    TEXT,
                );
            }
            _ => {}
        }
    }
    // Page clipping never permits content to overpaint the navigation bar.
    f.set_draw_clip(Some(clip));
    chrome(
        browser,
        f,
        b,
        &font,
        model.account_settings.page,
        visit.kind == WindowKind::Personalization
            && model.personalization.subpage_open(),
    );
    if matches!(
        visit.kind,
        WindowKind::ControlPanel | WindowKind::ControlPage(Page::AllItems)
    ) && visit.query.is_empty()
    {
        f.set_draw_clip(Some(page_clip));
        view_menu(browser, f, c, &font);
    }
    if c.height < height {
        let x = c.x + c.width as i32 - 15;
        f.fill_rect(x, c.y, 15, c.height, 0xFFF1F1F1);
        t(f, "▴", Rect::new(x + 2, c.y, 13, 16), TEXT);
        t(
            f,
            "▾",
            Rect::new(x + 2, c.y + c.height as i32 - 16, 13, 16),
            TEXT,
        );
        let track = c.height.saturating_sub(34);
        let thumb = (track * c.height / height).max(20).min(track);
        let top = c.y
            + 17
            + (track.saturating_sub(thumb) * visit.scroll / (height - c.height).max(1)) as i32;
        f.fill_rect(x + 2, top, 11, thumb, 0xFFCDD3D9);
    }
    f.set_draw_clip(Some(previous));
}
fn reference_item_icon(f: &mut Surface, index: usize, r: Rect) {
    const SMALL: &[u8; 45 * 16 * 16 * 3] =
        include_bytes!("../../assets/windows7/icons/control-panel-16.rgb");
    const LARGE: &[u8; 45 * 32 * 32 * 3] =
        include_bytes!("../../assets/windows7/icons/control-panel-32.rgb");
    let (atlas, size): (&[u8], usize) = if r.width == 16 { (SMALL, 16) } else { (LARGE, 32) };
    let bytes_per_icon = size * size * 3;
    let pixels = &atlas[index * bytes_per_icon..][..bytes_per_icon];
    for y in 0..r.height {
        for x in 0..r.width {
            let offset = (y as usize * size + x as usize) * 3;
            let color = u32::from_be_bytes([255, pixels[offset], pixels[offset + 1], pixels[offset + 2]]);
            f.set_pixel((r.x + x as i32) as u32, (r.y + y as i32) as u32, color);
        }
    }
}

fn item_icon(f: &mut Surface, kind: WindowKind, r: Rect) {
    match kind {
        WindowKind::System => theme::large_icon(f, "Computer", r),
        WindowKind::DisplaySettings | WindowKind::ControlPage(Page::TextSize) => {
            theme::control_category(f, 5, r)
        }
        WindowKind::Personalization => theme::control_category(f, 5, r),
        WindowKind::UserAccounts | WindowKind::ControlPage(Page::CredentialManager) => {
            theme::control_category(f, 4, r)
        }
        WindowKind::ShellSettings(Flyout::Network) => theme::control_category(f, 1, r),
        WindowKind::Application(app) => crate::applications::icons::draw(f, app, r),
        WindowKind::SoundSettings => theme::control_category(f, 2, r),
        _ => theme::control_category(f, 0, r),
    }
}
pub fn property_tab(b: Rect, i: usize) -> Rect {
    let offsets = [0, 24, 39, 57, 82, 100];
    let w = b.width.saturating_sub(40);
    Rect::new(
        b.x + 20 + (w * offsets[i] / 100) as i32,
        b.y + 30,
        w * (offsets[i + 1] - offsets[i]) / 100,
        28,
    )
}
pub fn property_device_link(b: Rect) -> Rect {
    Rect::new(b.x + 40, b.y + 115, 170, 28)
}
pub fn property_restore_link(b: Rect) -> Rect {
    Rect::new(b.x + 40, b.y + 198, 120, 26)
}
pub fn property_ok(b: Rect) -> Rect {
    Rect::new(
        b.x + b.width as i32 - 258,
        b.y + b.height as i32 - 42,
        72,
        25,
    )
}
pub fn property_cancel(b: Rect) -> Rect {
    Rect::new(
        b.x + b.width as i32 - 178,
        b.y + b.height as i32 - 42,
        72,
        25,
    )
}
pub fn return_link(b: Rect) -> Rect {
    Rect::new(b.x + 30, b.y + 55, 280, 25)
}
fn draw_page(model: &ShellModel, page: Page, f: &mut Surface, b: Rect, font: &FontLib) {
    let t = |f: &mut Surface, value: &str, r: Rect, color| {
        wrapped_label(font, f, value, r, color, 12, 17)
    };
    match page {
        Page::Properties(tab) => {
            f.fill_rect(b.x, b.y, b.width, b.height, 0xFFF0F0F0);
            let panel = Rect::new(
                b.x + 18,
                b.y + 56,
                b.width.saturating_sub(36),
                b.height.saturating_sub(112),
            );
            f.fill_rect(panel.x, panel.y, panel.width, panel.height, 0xFF898C95);
            f.fill_rect(
                panel.x + 1,
                panel.y + 1,
                panel.width - 2,
                panel.height - 2,
                0xFFFFFFFF,
            );
            for (i, value) in [
                strings::COMPUTER_NAME,
                strings::HARDWARE,
                strings::ADVANCED,
                strings::SYSTEM_PROTECTION,
                strings::REMOTE,
            ]
            .iter()
            .enumerate()
            {
                let r = property_tab(b, i);
                button(f, r, value, true, font);
                if i == tab as usize {
                    f.fill_rect(
                        r.x + 1,
                        r.y + r.height as i32 - 2,
                        r.width - 2,
                        3,
                        0xFFFFFFFF,
                    );
                }
            }
            let x = b.x + 40;
            let w = b.width.saturating_sub(80);
            match tab {
                0 => {
                    t(f,strings::WINDOWS_USES_THIS_INFORMATION_TO_IDENTIFY_YOUR_COMPUTER_ON_THE_NETWORK,Rect::new(x,b.y+85,w,24),TEXT);
                    t(
                        f,
                        strings::FULL_COMPUTER_NAME_NT61,
                        Rect::new(x, b.y + 130, w, 24),
                        TEXT,
                    );
                    t(
                        f,
                        strings::WORKGROUP_NOT_JOINED,
                        Rect::new(x, b.y + 170, w, 24),
                        TEXT,
                    );
                    t(
                        f,
                        strings::COMPUTER_RENAMING_AND_DOMAIN_MEMBERSHIP_ARE_NOT_AVAILABLE,
                        Rect::new(x, b.y + 230, w, 40),
                        0xFF666666,
                    );
                    button(
                        f,
                        Rect::new(x, b.y + 275, 100, 26),
                        strings::CHANGE,
                        false,
                        font,
                    );
                }
                1 => {
                    t(
                        f,
                        strings::DEVICE_MANAGER,
                        Rect::new(x, b.y + 85, w, 24),
                        TEXT,
                    );
                    button(
                        f,
                        property_device_link(b),
                        strings::DEVICE_MANAGER,
                        true,
                        font,
                    );
                    t(
                        f,
                        strings::VIEW_AND_MANAGE_THE_DEVICES_AND_DRIVERS_INSTALLED_ON_THIS_COMPUTER,
                        Rect::new(x, b.y + 155, w, 24),
                        TEXT,
                    );
                }
                2 => {
                    for (i,(name,desc)) in [(strings::PERFORMANCE,strings::VISUAL_EFFECTS_PROCESSOR_SCHEDULING_MEMORY_USAGE_AND_VIRTUAL_MEMORY),(strings::USER_PROFILES,strings::DESKTOP_SETTINGS_RELATED_TO_YOUR_SIGN_IN),(strings::STARTUP_AND_RECOVERY,strings::SYSTEM_STARTUP_SYSTEM_FAILURE_AND_DEBUGGING_INFORMATION)].iter().enumerate(){let y=b.y+83+i as i32*86;t(f,name,Rect::new(x,y,w,22),TEXT);t(f,desc,Rect::new(x,y+26,w.saturating_sub(110),32),TEXT);button(f,Rect::new(x+w as i32-100,y+24,95,26),strings::SETTINGS,false,font);}
                    t(
                        f,
                        strings::THESE_SYSTEM_CONFIGURATION_SERVICES_ARE_NOT_AVAILABLE,
                        Rect::new(x, b.y + 350, w, 24),
                        0xFF666666,
                    );
                }
                3 => {
                    t(
                        f,
                        strings::USE_SYSTEM_PROTECTION_TO_UNDO_UNWANTED_SYSTEM_CHANGES,
                        Rect::new(x, b.y + 85, w, 24),
                        TEXT,
                    );
                    t(
                        f,
                        strings::PROTECTION_SETTINGS,
                        Rect::new(x, b.y + 130, w, 24),
                        TEXT,
                    );
                    t(
                        f,
                        strings::SYSTEM_RESTORE_REGISTRY_SCOPE,
                        Rect::new(x, b.y + 165, w, 24),
                        TEXT,
                    );
                    button(
                        f,
                        property_restore_link(b),
                        strings::SYSTEM_RESTORE,
                        true,
                        font,
                    );
                }
                _ => {
                    t(
                        f,
                        strings::REMOTE_ASSISTANCE,
                        Rect::new(x, b.y + 85, w, 24),
                        TEXT,
                    );
                    t(
                        f,
                        strings::ALLOW_REMOTE_ASSISTANCE_CONNECTIONS_TO_THIS_COMPUTER,
                        Rect::new(x, b.y + 125, w, 24),
                        0xFF888888,
                    );
                    t(
                        f,
                        strings::REMOTE_DESKTOP,
                        Rect::new(x, b.y + 185, w, 24),
                        TEXT,
                    );
                    t(
                        f,
                        strings::DON_T_ALLOW_CONNECTIONS_TO_THIS_COMPUTER,
                        Rect::new(x, b.y + 225, w, 24),
                        TEXT,
                    );
                    t(
                        f,
                        strings::REMOTE_DESKTOP_SERVICES_ARE_NOT_AVAILABLE,
                        Rect::new(x, b.y + 285, w, 24),
                        0xFF666666,
                    );
                }
            }
            button(f, property_ok(b), strings::OK, true, font);
            button(f, property_cancel(b), strings::CANCEL, true, font);
            button(
                f,
                Rect::new(
                    b.x + b.width as i32 - 98,
                    b.y + b.height as i32 - 42,
                    80,
                    25,
                ),
                strings::APPLY,
                false,
                font,
            );
        }
        Page::DisplayAdvanced => {
            heading(font, f, b, strings::DISPLAY_ADAPTER_PROPERTIES);
            t(
                f,
                strings::RETURN_TO_SCREEN_RESOLUTION,
                return_link(b),
                BLUE,
            );
            theme::large_icon(f, "Computer", Rect::new(b.x + 35, b.y + 100, 48, 48));
            for (i, value) in [
                strings::ADAPTER_CURRENT_SYSTEM_DISPLAY_DRIVER,
                strings::MONITOR_GENERIC_NON_PNP_MONITOR,
                strings::COLORS_TRUE_COLOR_32_BIT,
                strings::MODES_REPORTED_BY_THE_CURRENT_DISPLAY_DRIVER,
            ]
            .iter()
            .enumerate()
            {
                t(
                    f,
                    value,
                    Rect::new(
                        b.x + 105,
                        b.y + 100 + i as i32 * 30,
                        b.width.saturating_sub(130),
                        24,
                    ),
                    TEXT,
                );
            }
            let columns = (b.width.saturating_sub(80) / 150).max(1);
            for (i, (w, h)) in model.display.modes.iter().enumerate() {
                t(
                    f,
                    &alloc::format!("{w} × {h}"),
                    Rect::new(
                        b.x + 40 + (i as u32 % columns * 150) as i32,
                        b.y + 245 + (i as u32 / columns * 24) as i32,
                        140,
                        24,
                    ),
                    TEXT,
                );
            }
        }
        Page::TextSize => {
            heading(
                font,
                f,
                b,
                strings::MAKE_IT_EASIER_TO_READ_WHAT_S_ON_YOUR_SCREEN,
            );
            t(
                f,
                strings::RETURN_TO_SCREEN_RESOLUTION,
                return_link(b),
                BLUE,
            );
            t(
                f,
                strings::YOU_CAN_CHANGE_THE_SIZE_OF_TEXT_AND_OTHER_ITEMS_ON_YOUR_SCREEN,
                Rect::new(b.x + 30, b.y + 105, b.width.saturating_sub(60), 24),
                TEXT,
            );
            for (i, value) in [
                strings::SMALLER_100_DEFAULT,
                strings::MEDIUM_125,
                strings::LARGER_150,
            ]
            .iter()
            .enumerate()
            {
                t(
                    f,
                    value,
                    Rect::new(b.x + 40, b.y + 155 + i as i32 * 42, 350, 30),
                    if i == 0 { TEXT } else { 0xFF888888 },
                );
            }
            t(
                f,
                strings::THE_DESKTOP_USES_96_DPI_OTHER_SCALING_LEVELS_ARE_NOT_AVAILABLE,
                Rect::new(b.x + 30, b.y + 310, b.width.saturating_sub(60), 28),
                0xFF666666,
            );
        }
        Page::ProgramsAndFeatures
        | Page::ActionCenter
        | Page::Firewall
        | Page::CredentialManager => {}
        Page::ResolutionHelp => {
            heading(font, f, b, strings::WHAT_DISPLAY_SETTINGS_SHOULD_I_CHOOSE);
            t(
                f,
                strings::RETURN_TO_SCREEN_RESOLUTION,
                return_link(b),
                BLUE,
            );
            for (i, value) in [
                strings::RESOLUTION_DETERMINES_THE_NUMBER_OF_PIXELS_ON_YOUR_SCREEN,
                strings::CHOOSE_A_RESOLUTION_SUPPORTED_BY_THE_DISPLAY_DRIVER,
                strings::CLICK_APPLY_TO_SWITCH_TO_THE_SELECTED_RESOLUTION,
                strings::CONFIRM_WITHIN_15_SECONDS_TO_KEEP_YOUR_CHANGES,
                strings::IF_THE_SCREEN_IS_UNREADABLE_WAIT_FOR_THE_SETTINGS_TO_REVERT,
                strings::CANCEL_DISCARDS_CHANGES_THAT_HAVE_NOT_BEEN_APPLIED,
            ]
            .iter()
            .enumerate()
            {
                t(
                    f,
                    value,
                    Rect::new(
                        b.x + 35,
                        b.y + 115 + i as i32 * 38,
                        b.width.saturating_sub(70),
                        28,
                    ),
                    TEXT,
                );
            }
        }
        Page::DevicesAndPrinters => {
            heading(font, f, b, "Devices and Printers");
            t(f, "Devices", Rect::new(b.x + 24, b.y + 62, 260, 20), BLUE);
            theme::large_icon(f, "Computer", Rect::new(b.x + 26, b.y + 84, 22, 22));
            t(f, "Computer", Rect::new(b.x + 58, b.y + 86, 260, 20), TEXT);
            t(f, "Device Manager", devices_manager_link(b), BLUE);
            t(f, "Printers and Faxes", Rect::new(b.x + 24, b.y + 154, 260, 20), BLUE);
            t(f, "No printers are installed.", Rect::new(b.x + 24, b.y + 178, 260, 20), TEXT);
        }
        Page::Unavailable(title) => {
            heading(font, f, b, title);
            t(f, "This setting is unavailable in NT61.",
                Rect::new(b.x + 24, b.y + 65, b.width.saturating_sub(48), 24), TEXT);
        }
        Page::ManageAccounts | Page::AccountPicture | Page::AccountPassword | Page::DesktopBackground => {}
        Page::AllItems | Page::FirewallRules => {}
    }
}
