use super::{
    paint::{button, label, wrapped_label},
    strings,
};
use crate::{
    applications::{explorer::theme, AppId},
    graphics::{font::FontLib, Rect, Surface},
    platform::services,
    shell::{ShellModel, WindowKind},
};
use alloc::{string::String, vec::Vec};
use nt61_abi::session_bridge::{FIREWALL_SETTINGS, UAC_SETTINGS};

const BLUE: u32 = 0xff0066cc;
const TEXT: u32 = 0xff151515;
const SIDEBAR: u32 = 196;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) enum Data {
    #[default]
    None,
    Programs(Result<Vec<(String, String)>, u32>),
    ActionCenter {
        uac: Option<u8>,
        firewall: Option<bool>,
        restore_point: Result<Option<String>, String>,
    },
    Firewall(Option<bool>),
    Credentials(super::credentials::Credentials),
    FirewallRules(super::firewall_rules::Rules),
}

impl Data {
    pub(super) fn read(kind: WindowKind) -> Self {
        match kind {
            WindowKind::ControlPage(super::Page::ProgramsAndFeatures) => {
                Self::Programs(crate::applications::administration::installed_programs())
            }
            WindowKind::ControlPage(super::Page::ActionCenter) => {
                let level = services::transfer(UAC_SETTINGS, "get", &[])
                    .ok()
                    .and_then(|data| match data.as_slice() {
                        [level @ 0..=3] => Some(*level),
                        _ => None,
                    });
                Self::ActionCenter {
                    uac: level,
                    firewall: firewall_enabled(),
                    restore_point: crate::applications::administration::latest_restore_point(),
                }
            }
            WindowKind::ControlPage(super::Page::Firewall) => Self::Firewall(firewall_enabled()),
            WindowKind::ControlPage(super::Page::FirewallRules) => {
                Self::FirewallRules(super::firewall_rules::Rules::read())
            }
            WindowKind::ControlPage(super::Page::CredentialManager) => {
                Self::Credentials(super::credentials::Credentials::read())
            }
            _ => Self::None,
        }
    }

    pub(super) fn height(&self) -> u32 {
        match self {
            Self::Programs(Ok(programs)) => (197 + 23 * programs.len() as u32).max(450),
            Self::ActionCenter { .. } => 545,
            Self::Credentials(credentials) => credentials.height(),
            Self::FirewallRules(rules) => rules.height(),
            _ => 450,
        }
    }
}

fn firewall_enabled() -> Option<bool> {
    match services::transfer(FIREWALL_SETTINGS, "get", &[])
        .ok()?
        .as_slice()
    {
        [0] => Some(false),
        [1] => Some(true),
        _ => None,
    }
}

pub(super) fn set_firewall(enabled: bool) -> Result<(), u32> {
    services::transfer(FIREWALL_SETTINGS, if enabled { "on" } else { "off" }, &[])?;
    Ok(())
}

pub(super) fn click(kind: super::Page, page: Rect, x: i32, y: i32) -> Option<WindowKind> {
    if sidebar_link(page, 0).contains(x, y) {
        return Some(WindowKind::ControlPanel);
    }
    if kind == super::Page::ActionCenter {
        let body = body(page);
        if firewall_link(body).contains(x, y) {
            return Some(WindowKind::ControlPage(super::Page::Firewall));
        }
        if restore_link(body).contains(x, y) {
            return Some(WindowKind::Application(AppId::SystemRestore));
        }
    }
    if !sidebar_link(page, 1).contains(x, y) {
        return None;
    }
    match kind {
        super::Page::ProgramsAndFeatures => Some(WindowKind::Application(AppId::WindowsFeatures)),
        super::Page::ActionCenter => Some(WindowKind::Application(AppId::UacSettings)),
        super::Page::Firewall => Some(WindowKind::ControlPage(super::Page::FirewallRules)),
        super::Page::FirewallRules => Some(WindowKind::ControlPage(super::Page::Firewall)),
        _ => None,
    }
}

pub(super) fn draw(
    data: &Data,
    message: &str,
    model: &ShellModel,
    f: &mut Surface,
    b: Rect,
    font: &FontLib,
) {
    let side = Rect::new(b.x, b.y, SIDEBAR, b.height);
    f.fill_rect(side.x, side.y, side.width, side.height, 0xffe5eff9);
    label(
        font,
        f,
        "Control Panel Home",
        Rect::new(b.x + 23, b.y + 15, SIDEBAR - 26, 19),
        0xff003399,
        12,
    );
    let link = sidebar_link(b, 1);
    let body = body(b);
    match data {
        Data::Programs(programs) => {
            theme::icon(f, "Shield", Rect::new(link.x + 5, link.y + 1, 16, 16));
            wrapped_label(
                font,
                f,
                "Turn Windows features on or off",
                Rect::new(link.x + 25, link.y, link.width.saturating_sub(28), 34),
                BLUE,
                12,
                15,
            );
            draw_programs(programs, f, body, font);
        }
        Data::ActionCenter {
            uac,
            firewall,
            restore_point,
        } => {
            theme::icon(f, "Shield", Rect::new(link.x + 5, link.y + 1, 16, 16));
            wrapped_label(
                font,
                f,
                "Change User Account Control settings",
                Rect::new(link.x + 25, link.y, link.width.saturating_sub(28), 34),
                BLUE,
                12,
                15,
            );
            draw_action_center(*uac, *firewall, restore_point, model, f, body, font);
        }
        Data::Firewall(enabled) => {
            label(
                font,
                f,
                "Advanced firewall rules",
                Rect::new(link.x + 21, link.y, link.width - 24, 24),
                BLUE,
                12,
            );
            draw_firewall(*enabled, message, f, b, font);
        }
        Data::FirewallRules(rules) => {
            label(
                font,
                f,
                strings::WINDOWS_FIREWALL,
                Rect::new(link.x + 21, link.y, link.width - 24, 24),
                BLUE,
                12,
            );
            rules.draw(message, f, body, font);
        }
        Data::Credentials(credentials) => credentials.draw(message, f, body, font),
        Data::None => {}
    }
}

pub(super) fn body(page: Rect) -> Rect {
    Rect::new(
        page.x + SIDEBAR as i32,
        page.y,
        page.width.saturating_sub(SIDEBAR),
        page.height,
    )
}

fn firewall_link(b: Rect) -> Rect {
    Rect::new(b.x + 30, b.y + 211, b.width.saturating_sub(60).min(128), 21)
}

pub(super) fn restore_link(b: Rect) -> Rect {
    Rect::new(b.x + 30, b.y + 320, b.width.saturating_sub(60).min(128), 21)
}

pub(super) fn firewall_toggle(page: Rect) -> Rect {
    let b = body(page);
    Rect::new(b.x + 24, b.y + 116, b.width.saturating_sub(48).min(180), 27)
}

pub(super) fn firewall_refresh(page: Rect) -> Rect {
    let b = body(page);
    Rect::new(b.x + 24, b.y + 157, b.width.saturating_sub(48).min(100), 27)
}

fn firewall_status(enabled: Option<bool>) -> &'static str {
    match enabled {
        Some(true) => "IPv4 rule filtering is on.",
        Some(false) => "IPv4 rule filtering is off.",
        None => "Windows could not read the firewall state.",
    }
}

fn draw_firewall(
    enabled: Option<bool>,
    message: &str,
    f: &mut Surface,
    page: Rect,
    font: &FontLib,
) {
    let b = body(page);
    let x = b.x + 24;
    let width = b.width.saturating_sub(48);
    label(
        font,
        f,
        strings::WINDOWS_FIREWALL,
        Rect::new(x, b.y + 20, width, 22),
        BLUE,
        16,
    );
    wrapped_label(
        font,
        f,
        firewall_status(enabled),
        Rect::new(x, b.y + 57, width, 40),
        TEXT,
        13,
        16,
    );
    let text = if enabled == Some(true) {
        "Turn firewall off"
    } else {
        "Turn firewall on"
    };
    button(f, firewall_toggle(page), text, enabled.is_some(), font);
    button(f, firewall_refresh(page), "Refresh", true, font);
    wrapped_label(
        font,
        f,
        message,
        Rect::new(x, b.y + 202, width, 48),
        0xffa42d20,
        12,
        16,
    );
}

fn sidebar_link(b: Rect, index: usize) -> Rect {
    Rect::new(
        b.x + 2,
        b.y + [14, 70][index],
        SIDEBAR - 5,
        if index == 0 { 21 } else { 34 },
    )
}

fn draw_programs(
    programs: &Result<Vec<(String, String)>, u32>,
    f: &mut Surface,
    b: Rect,
    font: &FontLib,
) {
    let x = b.x + 30;
    label(
        font,
        f,
        "Uninstall or change a program",
        Rect::new(x, b.y + 19, b.width.saturating_sub(40), 22),
        0xff003399,
        16,
    );
    label(
        font,
        f,
        "Programs registered on this computer",
        Rect::new(x, b.y + 52, b.width.saturating_sub(40), 18),
        TEXT,
        12,
    );
    let top = b.y + 95;
    let column = b.width * 3 / 5;
    f.fill_rect(b.x, top, b.width, 22, 0xffe6f1f9);
    f.fill_rect(
        b.x + column as i32,
        top,
        1,
        b.height.saturating_sub(113),
        0xffd8e5f0,
    );
    label(
        font,
        f,
        "Name",
        Rect::new(b.x + 5, top + 3, column.saturating_sub(5), 16),
        TEXT,
        12,
    );
    label(
        font,
        f,
        "Publisher",
        Rect::new(
            b.x + column as i32 + 5,
            top + 3,
            b.width.saturating_sub(column + 5),
            16,
        ),
        TEXT,
        12,
    );
    let programs = match programs {
        Ok(programs) if !programs.is_empty() => programs,
        result => {
            let message = if result.is_ok() {
                "No programs are installed on this computer."
            } else {
                "Windows could not read the installed programs."
            };
            font.draw_centered_line(f, message, Rect::new(b.x, top + 25, b.width, 22), 12, TEXT);
            return;
        }
    };
    for (i, (name, publisher)) in programs.iter().enumerate() {
        let y = top + 26 + i as i32 * 23;
        label(
            font,
            f,
            name,
            Rect::new(b.x + 5, y, column.saturating_sub(8), 19),
            TEXT,
            12,
        );
        label(
            font,
            f,
            publisher,
            Rect::new(
                b.x + column as i32 + 5,
                y,
                b.width.saturating_sub(column + 8),
                19,
            ),
            TEXT,
            12,
        );
    }
}

fn draw_action_center(
    level: Option<u8>,
    firewall: Option<bool>,
    restore_point: &Result<Option<String>, String>,
    model: &ShellModel,
    f: &mut Surface,
    b: Rect,
    font: &FontLib,
) {
    let x = b.x + 24;
    let width = b.width.saturating_sub(48);
    label(
        font,
        f,
        "Review recent messages and resolve problems",
        Rect::new(x, b.y + 19, width, 23),
        0xff003399,
        16,
    );
    for (title, y) in [("Security", 82), ("Maintenance", 286)] {
        f.fill_rect(x, b.y + y, width, 1, 0xffd3d3d3);
        label(
            font,
            f,
            title,
            Rect::new(x + 11, b.y + y + 9, width.saturating_sub(20), 23),
            BLUE,
            15,
        );
    }
    let card = Rect::new(x, b.y + 120, width, 72);
    f.stroke_rounded_rect(card, 0, 1, 0xffc7c7c7);
    f.fill_rect(
        card.x,
        card.y,
        18,
        card.height,
        match level {
            Some(3) => 0xffffc72c,
            Some(_) => 0xff9dc897,
            None => 0xffc7c7c7,
        },
    );
    label(
        font,
        f,
        "User Account Control",
        Rect::new(x + 30, card.y + 10, width.saturating_sub(42), 18),
        TEXT,
        13,
    );
    let settings = match level {
        Some(0) => "Configured to always notify.",
        Some(1) => "Configured to notify when programs try to make changes (default).",
        Some(2) => "Configured to notify without dimming the desktop.",
        Some(3) => "Configured to never notify.",
        _ => "Windows could not read the current notification setting.",
    };
    wrapped_label(
        font,
        f,
        settings,
        Rect::new(x + 30, card.y + 32, width.saturating_sub(42), 39),
        TEXT,
        12,
        16,
    );
    label(
        font,
        f,
        strings::WINDOWS_FIREWALL,
        firewall_link(b),
        BLUE,
        13,
    );
    wrapped_label(
        font,
        f,
        firewall_status(firewall),
        Rect::new(x + 6, b.y + 238, width.saturating_sub(12), 40),
        if firewall == Some(false) {
            0xffa42d20
        } else {
            TEXT
        },
        12,
        16,
    );
    label(font, f, "System Restore", restore_link(b), BLUE, 13);
    let status = match restore_point {
        Ok(Some(date)) => alloc::format!("Latest registry restore point created {date}."),
        Ok(None) => "No registry restore points have been created.".into(),
        Err(_) => "Windows could not read the restore point status.".into(),
    };
    wrapped_label(
        font,
        f,
        &status,
        Rect::new(x + 6, b.y + 343, width.saturating_sub(12), 38),
        TEXT,
        12,
        16,
    );
    if model.taskbar.notifications.is_empty() {
        label(
            font,
            f,
            "No recent desktop messages.",
            Rect::new(x + 12, b.y + 382, width.saturating_sub(18), 19),
            TEXT,
            12,
        );
    }
    for (index, notification) in model.taskbar.notifications.iter().rev().take(5).enumerate() {
        let y = b.y + 380 + index as i32 * 32;
        let rect = Rect::new(x + 11, y, width.saturating_sub(21), 32);
        wrapped_label(font, f, &notification.text, rect, TEXT, 12, 15);
    }
}
