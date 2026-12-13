use super::{explorer::input, AppAction};
use crate::{
    control_browser::paint,
    graphics::{font::FontLib, Rect, Surface},
    platform::services,
};
use alloc::{format, string::String};

pub(super) const SIZE: (i32, i32) = (630, 366);
const UNIX_EPOCH_FILETIME: u64 = 116_444_736_000_000_000;
const MAX_INVITATION: usize = 64 * 1024;

pub(super) fn check_size(bytes: u64) -> Result<(), &'static str> {
    if bytes > MAX_INVITATION as u64 {
        return Err("The invitation file exceeds 64 KiB.");
    }
    Ok(())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wizard {
    page: Page,
    focused: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
enum Page {
    #[default]
    Welcome,
    Invite,
    Invitation(Invitation, &'static str),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Invitation {
    name: String,
    start: u64,
    expires: u64,
    version: u8,
    password: bool,
}

impl Invitation {
    // Invitation file structure and UTC timestamps follow [MS-RAI], section 6.
    fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        check_size(bytes.len() as u64)?;
        let text = super::document::decode_text(bytes)
            .map_err(|_| "The invitation encoding is invalid.")?;
        let xml = roxmltree::Document::parse_with_options(
            &text,
            roxmltree::ParsingOptions {
                allow_dtd: false,
                nodes_limit: 8,
                ..Default::default()
            },
        )
        .map_err(|_| "The invitation must contain valid XML.")?;
        let root = xml.root_element();
        if !root.has_tag_name("UPLOADINFO") || root.attribute("TYPE") != Some("Escalated") {
            return Err("This file is not a Remote Assistance invitation.");
        }
        let mut children = root.children().filter(roxmltree::Node::is_element);
        let data = children
            .next()
            .filter(|node| node.has_tag_name("UPLOADDATA"))
            .ok_or("The invitation data is missing.")?;
        if children.next().is_some() || data.children().any(|node| node.is_element()) {
            return Err("The invitation has an unexpected structure.");
        }
        let name = data
            .attribute("USERNAME")
            .filter(|name| {
                !name.trim().is_empty()
                    && name.chars().count() <= 256
                    && !name.chars().any(char::is_control)
            })
            .ok_or("The invitation name is missing or invalid.")?;
        data.attribute("RCTICKET")
            .filter(|ticket| !ticket.trim().is_empty())
            .ok_or("The Remote Assistance ticket is missing.")?;
        let password = match data.attribute("RCTICKETENCRYPTED") {
            Some("0") => false,
            Some("1")
                if data
                    .attribute("PassStub")
                    .is_some_and(|stub| !stub.is_empty()) =>
            {
                true
            }
            _ => return Err("The invitation password information is invalid."),
        };
        let version = match data.attribute("LHTICKET") {
            None => 1,
            Some(ticket)
                if !ticket.is_empty()
                    && ticket.len() % 2 == 0
                    && ticket.bytes().all(|b| b.is_ascii_hexdigit()) =>
            {
                2
            }
            Some(_) => return Err("The version 2 invitation ticket is invalid."),
        };
        let number = |field| {
            data.attribute(field)
                .and_then(|value| value.parse::<u32>().ok())
                .map(u64::from)
        };
        let start = number("DtStart").ok_or("The invitation start time is invalid.")?;
        let duration = number("DtLength")
            .filter(|minutes| *minutes != 0)
            .ok_or("The invitation duration is invalid.")?;
        Ok(Self {
            name: name.into(),
            start,
            expires: start + duration * 60,
            version,
            password,
        })
    }

    fn timing(&self, now: Option<u64>) -> &'static str {
        match now {
            Some(now) if now >= self.expires => "This invitation has expired.",
            Some(now) if now < self.start => "This invitation is not valid yet.",
            Some(_) => "The invitation is within its validity period.",
            None => "The system clock is unavailable.",
        }
    }
}

fn unix_clock() -> Option<u64> {
    let bytes = services::transfer(nt61_abi::session_bridge::EVENT_LOG, "clock", &[]).ok()?;
    let filetime = u64::from_le_bytes(bytes.as_slice().try_into().ok()?);
    Some(filetime.checked_sub(UNIX_EPOCH_FILETIME)? / 10_000_000)
}

impl Wizard {
    pub(super) fn open(&mut self, bytes: &[u8]) -> Result<(), &'static str> {
        let invitation = Invitation::parse(bytes)?;
        let timing = invitation.timing(unix_clock());
        self.page = Page::Invitation(invitation, timing);
        self.focused = 0;
        Ok(())
    }

    fn activate(&mut self, index: usize) -> AppAction {
        match (&self.page, index) {
            (Page::Welcome, 0) => self.page = Page::Invite,
            (Page::Welcome, 1) | (Page::Invitation(..), 0) => return AppAction::Open,
            (Page::Welcome, 2) => return AppAction::Close,
            (Page::Invitation(..), 1) | (Page::Invite, 0) => self.page = Page::Welcome,
            _ => return AppAction::None,
        }
        self.focused = 0;
        AppAction::None
    }

    pub(super) fn key(&mut self, key: u8) -> AppAction {
        let count = match self.page {
            Page::Welcome => 3,
            Page::Invite => 1,
            Page::Invitation(..) => 2,
        };
        match key {
            9 | input::DOWN => self.focused = (self.focused + 1) % count,
            input::SHIFT_TAB | input::UP => self.focused = (self.focused + count - 1) % count,
            13 | 32 => return self.activate(self.focused),
            27 if self.page == Page::Welcome => return AppAction::Close,
            27 => {
                self.page = Page::Welcome;
                self.focused = 0;
            }
            _ => {}
        }
        AppAction::None
    }

    fn buttons(body: Rect) -> [Rect; 3] {
        let wide = body.width.saturating_sub(48);
        [
            Rect::new(body.x + 24, body.y + 91, wide, 38),
            Rect::new(body.x + 24, body.y + 137, wide, 38),
            Rect::new(
                body.x + body.width as i32 - 110,
                body.y + body.height as i32 - 48,
                86,
                26,
            ),
        ]
    }

    pub(super) fn click(&mut self, body: Rect, x: i32, y: i32) -> AppAction {
        let index = Self::buttons(body).iter().position(|r| r.contains(x, y));
        match (&self.page, index) {
            (Page::Invite, Some(2)) => self.activate(0),
            (Page::Invitation(..), Some(index @ 1..=2)) => self.activate(index - 1),
            (Page::Welcome, Some(index)) => self.activate(index),
            _ => AppAction::None,
        }
    }

    pub(super) fn draw(&self, frame: &mut Surface, body: Rect, font: &FontLib, status: &str) {
        frame.fill_rect(body.x, body.y, body.width, body.height, 0xfffafbfd);
        let area = |y, height| {
            Rect::new(
                body.x + 24,
                body.y + y,
                body.width.saturating_sub(48),
                height,
            )
        };
        let title = match &self.page {
            Page::Welcome => "How do you want to use Remote Assistance?",
            Page::Invite => "Invite someone to help you",
            Page::Invitation(..) => "Remote Assistance invitation",
        };
        paint::label(font, frame, title, area(17, 32), 0xff1d4871, 19);
        let buttons = Self::buttons(body);
        let mut button = |index: usize, title, focus: bool| {
            paint::button(frame, buttons[index], title, true, font);
            if focus {
                frame.stroke_rounded_rect(buttons[index], 3, 1, 0xff2479b1);
            }
        };
        match &self.page {
            Page::Welcome => {
                button(0, "Invite someone to help you", self.focused == 0);
                button(
                    1,
                    "Open an invitation from someone who needs help...",
                    self.focused == 1,
                );
                button(2, "Close", self.focused == 2);
                if !status.is_empty() {
                    paint::wrapped_label(font, frame, status, area(192, 70), 0xffa12622, 14, 20);
                }
            }
            Page::Invite => {
                button(2, "Back", true);
                paint::wrapped_label(font, frame, "Remote Assistance requires a Remote Desktop Services session to issue an invitation. That service is unavailable on this system.", area(71, 80), 0xff263849, 14, 20);
            }
            Page::Invitation(invitation, timing) => {
                button(1, "Open another invitation...", self.focused == 0);
                button(2, "Back", self.focused == 1);
                let access = if invitation.password {
                    "Encrypted ticket"
                } else {
                    "Unencrypted ticket"
                };
                paint::label(
                    font,
                    frame,
                    &format!("Requested by {}", invitation.name),
                    area(60, 24),
                    0xff263849,
                    14,
                );
                paint::label(
                    font,
                    frame,
                    &format!(
                        "Remote Assistance version {}   |   {access}",
                        invitation.version
                    ),
                    area(88, 24),
                    0xff263849,
                    14,
                );
                paint::label(font, frame, timing, area(108, 25), 0xff263849, 14);
                paint::wrapped_label(font, frame, "Remote Desktop Services is unavailable. The invitation can be inspected on this system.", area(192, 70), 0xff263849, 14, 20);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    const INVITATION: &str = r#"<?xml version="1.0" encoding="Unicode"?>
        <UPLOADINFO TYPE="Escalated"><UPLOADDATA USERNAME="NT61 &amp; Guest"
        RCTICKET="test-ticket" RCTICKETENCRYPTED="1" DtStart="1797147600"
        DtLength="60" PassStub="test-password-stub" LHTICKET="10A4"/></UPLOADINFO>"#;

    #[test]
    fn unicode_version_two_invitation_and_validity_boundaries() {
        let bytes: Vec<u8> = core::iter::once(0xfeff)
            .chain(INVITATION.encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect();
        let invitation = Invitation::parse(&bytes).unwrap();
        assert_eq!(invitation.name, "NT61 & Guest");
        assert_eq!(invitation.version, 2);
        assert!(invitation.password);
        assert_eq!(
            invitation.timing(Some(invitation.start - 1)),
            "This invitation is not valid yet."
        );
        assert_eq!(
            invitation.timing(Some(invitation.start)),
            "The invitation is within its validity period."
        );
        assert_eq!(
            invitation.timing(Some(invitation.expires - 1)),
            "The invitation is within its validity period."
        );
        assert_eq!(
            invitation.timing(Some(invitation.expires)),
            "This invitation has expired."
        );
    }

    #[test]
    fn invalid_invitations_are_rejected() {
        assert!(Invitation::parse(b"<UPLOADINFO>").is_err());
        assert!(Invitation::parse(b"<!DOCTYPE UPLOADINFO><UPLOADINFO/>").is_err());
        assert!(Invitation::parse(INVITATION.replace("10A4", "ZZ").as_bytes()).is_err());
        assert!(Invitation::parse(INVITATION.replace("60\"", "0\"").as_bytes()).is_err());
        assert_eq!(
            check_size(MAX_INVITATION as u64 + 1),
            Err("The invitation file exceeds 64 KiB.")
        );
    }
}
