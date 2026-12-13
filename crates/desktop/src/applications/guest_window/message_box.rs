use crate::{
    graphics::{blit::blit_rgba, font::FontLib, surface::lerp_color, Rect, Surface},
    shell::TASKBAR_HEIGHT,
    shell_resources::{decode_icon, decode_icon_frame, IconImage},
};
use alloc::{string::String, vec::Vec};
use nt61_abi::dialog_bridge as wire;

const TEXT_SIZE: u32 = 12;
const MARGIN: u32 = 12;
const BUTTON_WIDTH: u32 = 75;
const BUTTON_HEIGHT: u32 = 23;
const BUTTON_GAP: u32 = 8;
const FOOTER: u32 = 44;
const ICON: u32 = 32;
const TOP: u32 = 16;
const FRAME_WIDTH: u32 = 12;
const FRAME_HEIGHT: u32 = 36;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct MessageBox {
    width: u32,
    height: u32,
    icon: Option<IconImage>,
    buttons: u32,
    button_width: u32,
    text: String,
    lines: Vec<String>,
    line_height: u32,
    visible_lines: usize,
    first_line: usize,
}

impl MessageBox {
    pub(super) fn new(
        font: &FontLib,
        packet: &wire::Packet,
        viewport: (u32, u32),
        staged_text: Option<String>,
        staged_icon: Option<&[u8]>,
    ) -> Option<Self> {
        let buttons = packet.values[wire::MESSAGE_BOX_BUTTONS];
        if !(1..=3).contains(&buttons) {
            return None;
        }
        let icon = match (packet.values[wire::MESSAGE_BOX_ICON], staged_icon) {
            (0, None) => None,
            (0x10, None) => Some(decode_icon(
                include_bytes!("../../../assets/windows7/icons/imageres/ICON98_1.ico"),
                ICON,
            )?),
            (0x20, None) => Some(decode_icon(
                include_bytes!("../../../assets/windows7/icons/imageres/ICON99_1.ico"),
                ICON,
            )?),
            (0x30, None) => Some(decode_icon(
                include_bytes!("../../../assets/windows7/icons/imageres/ICON84_1.ico"),
                ICON,
            )?),
            (0x40, None) => Some(decode_icon(
                include_bytes!("../../../assets/windows7/icons/imageres/ICON81_1.ico"),
                ICON,
            )?),
            (0x80, Some(bytes)) => Some(decode_icon_frame(bytes, ICON)?),
            _ => return None,
        };
        let text = match staged_text {
            Some(text) => text,
            None => {
                let mut text = String::new();
                for index in 1..packet.text.len() {
                    text.push_str(packet.string(index)?);
                }
                text
            }
        };
        let text = text.replace("\r\n", "\n").replace('\r', "\n");
        let display_text = text.replace('\t', "    ");
        let limit = viewport.0.saturating_sub(FRAME_WIDTH).min(600);
        let max_height = viewport.1.saturating_sub(TASKBAR_HEIGHT + FRAME_HEIGHT);
        let button_spacing = 2 * MARGIN + (buttons - 1) * BUTTON_GAP;
        let button_width = (limit.saturating_sub(button_spacing) / buttons).min(BUTTON_WIDTH);
        let columns = 2 * MARGIN + if icon.is_some() { ICON + 14 } else { 0 };
        let line_height = font.line_metrics(TEXT_SIZE)?.line_height.max(1);
        let visible_lines =
            (max_height.saturating_sub(FOOTER + TOP + MARGIN) / line_height) as usize;
        if button_width < 36
            || limit < columns + TEXT_SIZE
            || visible_lines == 0
            || max_height < FOOTER + TOP + ICON + MARGIN
        {
            return None;
        }
        let natural_width = font
            .measure(&display_text, TEXT_SIZE)?
            .width
            .saturating_add(columns);
        let width = natural_width
            .min((viewport.0 * 3 / 5).min(520))
            .max(button_spacing + buttons * button_width)
            .max(220)
            .min(limit);
        let text_width = width - columns;
        let mut lines = Vec::new();
        for paragraph in display_text.split('\n') {
            let first = lines.len();
            let mut remaining = paragraph;
            while !remaining.is_empty() {
                let fit = font.fitting_prefix(remaining, TEXT_SIZE, text_width)?;
                if fit.len() == remaining.len() {
                    lines.push(fit.into());
                    break;
                }
                let end = if fit.is_empty() {
                    remaining.chars().next().unwrap().len_utf8()
                } else if remaining[fit.len()..].starts_with(char::is_whitespace) {
                    fit.len()
                } else {
                    fit.rfind(char::is_whitespace)
                        .filter(|&index| index != 0)
                        .unwrap_or(fit.len())
                };
                lines.push(remaining[..end].trim_end().into());
                remaining = remaining[end..].trim_start();
            }
            if lines.len() == first {
                lines.push(String::new());
            }
        }
        let block = (lines.len().min(visible_lines) as u32 * line_height).max(ICON);
        Some(Self {
            width,
            height: TOP + block + MARGIN + FOOTER,
            icon,
            buttons,
            button_width,
            text,
            lines,
            line_height,
            visible_lines,
            first_line: 0,
        })
    }

    pub(super) fn clipboard_text<'a>(
        &self,
        title: &str,
        buttons: impl Iterator<Item = &'a str>,
    ) -> String {
        const DIVIDER: &str = "---------------------------\r\n";
        let mut result = alloc::format!("{DIVIDER}{title}\r\n{DIVIDER}");
        result.push_str(&self.text.replace('\n', "\r\n"));
        result.push_str("\r\n");
        result.push_str(DIVIDER);
        for button in buttons {
            result.push_str(button);
            result.push_str("   ");
        }
        result.push_str("\r\n");
        result.push_str(DIVIDER);
        result
    }

    pub(super) fn position(&self, viewport: (u32, u32), owner: Option<Rect>) -> Rect {
        let width = self.width + FRAME_WIDTH;
        let height = self.height + FRAME_HEIGHT;
        let work_height = viewport.1.saturating_sub(TASKBAR_HEIGHT);
        let work = Rect::new(0, 0, viewport.0, work_height);
        let anchor = owner
            .filter(|bounds| bounds.intersection(&work).is_some())
            .unwrap_or(work);
        let x = anchor
            .x
            .saturating_add((anchor.width as i32 - width as i32) / 2);
        let y = anchor
            .y
            .saturating_add((anchor.height as i32 - height as i32) / 2);
        Rect::new(
            x.clamp(0, viewport.0.saturating_sub(width) as i32),
            y.clamp(0, work_height.saturating_sub(height) as i32),
            width,
            height,
        )
    }

    pub(super) fn button(&self, index: usize) -> Option<Rect> {
        let remaining = self
            .buttons
            .checked_sub(u32::try_from(index).ok()?)?
            .checked_sub(1)?;
        let x =
            self.width - MARGIN - self.button_width - remaining * (self.button_width + BUTTON_GAP);
        Some(Rect::new(
            x as i32,
            (self.height - FOOTER + (FOOTER - BUTTON_HEIGHT) / 2) as i32,
            self.button_width,
            BUTTON_HEIGHT,
        ))
    }

    pub(super) fn scroll(&mut self, delta: isize) -> bool {
        let previous = self.first_line;
        self.first_line = previous
            .saturating_add_signed(delta)
            .min(self.lines.len().saturating_sub(self.visible_lines));
        previous != self.first_line
    }

    pub(super) fn draw(&self, frame: &mut Surface, body: Rect, font: &FontLib) {
        let message_height = self.height - FOOTER;
        let footer_top = body.y + message_height as i32;
        frame.fill_rect(body.x, body.y, body.width, message_height, 0xffffffff);
        frame.fill_rect(body.x, footer_top, body.width, FOOTER, 0xfff0f0f0);
        frame.fill_rect(body.x, footer_top, body.width, 1, 0xffdfdfdf);
        if let Some(icon) = &self.icon {
            blit_rgba(
                frame,
                &icon.pixels,
                icon.stride(),
                Rect::new(body.x + MARGIN as i32, body.y + TOP as i32, ICON, ICON),
            );
        }
        let x = body.x + (MARGIN + if self.icon.is_some() { ICON + 14 } else { 0 }) as i32;
        let count = self.lines.len().min(self.visible_lines) as u32;
        let line_block = count * self.line_height;
        let y = body.y
            + (TOP
                + if self.icon.is_some() {
                    ICON.saturating_sub(line_block) / 2
                } else {
                    0
                }) as i32;
        let previous = frame.drawing_bounds();
        if let Some(clip) = previous.intersection(&Rect::new(
            x,
            y,
            body.width.saturating_sub((x - body.x) as u32 + MARGIN),
            line_block,
        )) {
            frame.set_draw_clip(Some(clip));
            for (row, line) in self
                .lines
                .iter()
                .skip(self.first_line)
                .take(self.visible_lines)
                .enumerate()
            {
                let _ = font.draw_text(
                    frame,
                    line,
                    x,
                    y + row as i32 * self.line_height as i32,
                    TEXT_SIZE,
                    0xff000000,
                );
            }
            frame.set_draw_clip(Some(previous));
        }
        let overflow = self.lines.len().saturating_sub(self.visible_lines);
        if overflow != 0 {
            let track = line_block.max(8);
            let thumb = (track * count / self.lines.len() as u32).clamp(8, track);
            let offset = (track - thumb) * self.first_line as u32 / overflow as u32;
            let track_x = body.x + body.width as i32 - 8;
            frame.fill_rect(track_x, y, 3, track, 0xffededed);
            frame.fill_rect(track_x, y + offset as i32, 3, thumb, 0xff858585);
        }
    }
}

pub(in crate::applications) fn draw_button(
    frame: &mut Surface,
    bounds: Rect,
    font: &FontLib,
    label: &str,
    enabled: bool,
    focused: bool,
    pressed: bool,
    hovered: bool,
    pixels: u32,
) {
    if bounds.width < 5 || bounds.height < 7 {
        return;
    }
    let (edge, inner, top, upper, lower, bottom) = if !enabled {
        (
            0xffadadad, 0xfff5f5f5, 0xfff4f4f4, 0xffeeeeee, 0xffe9e9e9, 0xffe4e4e4,
        )
    } else if pressed {
        (
            0xff2c628b, 0xff97c4df, 0xffc2e4f7, 0xffabdbf5, 0xff79c3ee, 0xff9dd5f3,
        )
    } else if hovered {
        (
            0xff3c7fb1, 0xffdef4ff, 0xfff2fbff, 0xffe1f3fc, 0xffcef0fc, 0xffa7d9f5,
        )
    } else if focused {
        (
            0xff3c7fb1, 0xffb2dcf6, 0xfff8fcff, 0xffeaf2f8, 0xffdeeaf4, 0xffd6e6f3,
        )
    } else {
        (
            0xff707070, 0xfffcfcfc, 0xfff2f2f2, 0xffebebeb, 0xffdddddd, 0xffcfcfcf,
        )
    };
    frame.rounded_rect(bounds, 3, edge);
    frame.rounded_rect(
        Rect::new(
            bounds.x + 1,
            bounds.y + 1,
            bounds.width - 2,
            bounds.height - 2,
        ),
        2,
        inner,
    );
    let height = bounds.height - 4;
    let half = height / 2;
    for row in 0..height {
        let color = if row < half {
            lerp_color(top, upper, row * 255 / half)
        } else {
            lerp_color(lower, bottom, (row - half) * 255 / (height - half - 1))
        };
        frame.fill_rect(
            bounds.x + 2,
            bounds.y + 2 + row as i32,
            bounds.width - 4,
            1,
            color,
        );
    }
    font.draw_centered_line(
        frame,
        label,
        bounds,
        pixels,
        if enabled { 0xff000000 } else { 0xff777777 },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graphics::font::{FontLibrary, UI_FONT};

    #[test]
    fn long_body_wraps_in_pixels_and_preserves_paragraphs_inside_work_area() {
        let font = FontLibrary::default().get(UI_FONT).unwrap();
        let mut packet = wire::EMPTY;
        packet.values[wire::MESSAGE_BOX_BUTTONS] = 3;
        packet.values[wire::MESSAGE_BOX_ICON] = 0x40;
        assert!(packet.set_string(
            1,
            &alloc::format!(
                "First paragraph\r\n\r\n{}",
                "Keep these words together. ".repeat(20)
            )
        ));
        let size = (330, 240);
        let mut layout = MessageBox::new(&font, &packet, size, None, None).unwrap();
        assert_eq!(&layout.lines[..2], ["First paragraph", ""]);
        assert!(layout
            .lines
            .iter()
            .all(|line| font.measure(line, TEXT_SIZE).unwrap().width <= layout.width - 70));
        let bounds = layout.position(size, Some(Rect::new(220, 140, 400, 300)));
        assert_eq!(bounds.x + bounds.width as i32, 330);
        assert_eq!(bounds.y + bounds.height as i32, 240 - TASKBAR_HEIGHT as i32);
        let first = layout.button(0).unwrap();
        let second = layout.button(1).unwrap();
        let last = layout.button(2).unwrap();
        assert_eq!((first.width, first.height), (75, 23));
        assert_eq!(second.x - first.x, 83);
        assert_eq!(last.x + last.width as i32 + 12, layout.width as i32);
        assert!(layout.button(3).is_none());
        assert!(layout.scroll(1000));
        assert_eq!(layout.first_line, layout.lines.len() - layout.visible_lines);
        assert!(!layout.scroll(1));
        assert!(layout.scroll(-1000));
        assert_eq!(layout.first_line, 0);
    }

    #[test]
    fn message_icons_and_footer_are_drawn_for_every_standard_type() {
        let font = FontLibrary::default().get(UI_FONT).unwrap();
        let mut packet = wire::EMPTY;
        packet.values[wire::MESSAGE_BOX_BUTTONS] = 1;
        assert!(packet.set_string(1, "Message"));
        let mut icons = Vec::new();
        for icon in [0, 0x10, 0x20, 0x30, 0x40] {
            packet.values[wire::MESSAGE_BOX_ICON] = icon;
            let layout = MessageBox::new(&font, &packet, (800, 600), None, None).unwrap();
            let mut frame = Surface::new(layout.width, layout.height);
            layout.draw(
                &mut frame,
                Rect::new(0, 0, layout.width, layout.height),
                &font,
            );
            assert_eq!(frame.pixel(0, 10), Some(0xffffffff));
            assert_eq!(frame.pixel(0, layout.height - FOOTER), Some(0xffdfdfdf));
            assert_eq!(frame.pixel(0, layout.height - 1), Some(0xfff0f0f0));
            let pixels: Vec<_> = (0..ICON)
                .flat_map(|row| {
                    let frame = &frame;
                    (0..ICON).map(move |column| frame.pixel(MARGIN + column, TOP + row).unwrap())
                })
                .collect();
            assert!(!icons.contains(&pixels));
            icons.push(pixels);
        }
    }

    #[test]
    fn application_icon_is_scaled_and_painted_from_a_core_bitmap() {
        let font = FontLibrary::default().get(UI_FONT).unwrap();
        let mut packet = wire::EMPTY;
        packet.values[wire::MESSAGE_BOX_BUTTONS] = 1;
        packet.values[wire::MESSAGE_BOX_ICON] = 0x80;
        assert!(packet.set_string(1, "Message"));
        let dib = [
            12,
            0,
            0,
            0,
            2,
            0,
            2,
            0,
            1,
            0,
            1,
            0, // 2 x 1 icon, XOR and AND rows.
            0x56,
            0x34,
            0x12,
            0xef,
            0xcd,
            0xab, // BGR palette entries.
            0b0100_0000,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        let layout = MessageBox::new(&font, &packet, (800, 600), None, Some(&dib)).unwrap();
        let mut frame = Surface::new(layout.width, layout.height);
        layout.draw(
            &mut frame,
            Rect::new(0, 0, layout.width, layout.height),
            &font,
        );
        assert_eq!(frame.pixel(MARGIN, TOP), Some(0xff123456));
        assert_eq!(
            frame.pixel(MARGIN + ICON / 2, TOP + ICON - 1),
            Some(0xffabcdef)
        );
        assert!(MessageBox::new(&font, &packet, (800, 600), None, None).is_none());
        assert!(MessageBox::new(&font, &packet, (800, 600), None, Some(&dib[..21])).is_none());
    }

    #[test]
    fn painted_button_labels_are_centered_in_both_axes() {
        let font = FontLibrary::default().get(UI_FONT).unwrap();
        let bounds = Rect::new(0, 0, BUTTON_WIDTH, BUTTON_HEIGHT);
        for label in ["OK", "Cancel", "Ignore", "Try Again", "Continue"] {
            for (enabled, focus, pressed, hover) in [
                (true, false, false, false),
                (true, true, false, false),
                (true, true, true, false),
                (true, false, false, true),
                (false, false, false, false),
            ] {
                let mut blank = Surface::new(bounds.width, bounds.height);
                let mut labeled = blank.clone();
                draw_button(
                    &mut blank, bounds, &font, "", enabled, focus, pressed, hover, TEXT_SIZE,
                );
                draw_button(
                    &mut labeled,
                    bounds,
                    &font,
                    label,
                    enabled,
                    focus,
                    pressed,
                    hover,
                    TEXT_SIZE,
                );
                let mut extent = None::<(u32, u32, u32, u32)>;
                for row in 0..bounds.height {
                    for column in 0..bounds.width {
                        let background = blank.pixel(column, row).unwrap() & 0xff;
                        let painted = labeled.pixel(column, row).unwrap() & 0xff;
                        let foreground = if enabled { 0 } else { 0x77 };
                        if background == painted
                            || background.saturating_sub(painted) * 2
                                < background.saturating_sub(foreground)
                        {
                            continue;
                        }
                        {
                            extent = Some(extent.map_or(
                                (column, row, column, row),
                                |(left, top, right, bottom)| {
                                    (
                                        left.min(column),
                                        top.min(row),
                                        right.max(column),
                                        bottom.max(row),
                                    )
                                },
                            ));
                        }
                    }
                }
                let (left, top, right, bottom) = extent.unwrap();
                assert!(
                    (left + right).abs_diff(bounds.width - 1) <= 1,
                    "horizontal: {label}, visible columns {left} to {right}"
                );
                assert!(
                    (top + bottom).abs_diff(bounds.height - 1) <= 1,
                    "vertical: {label}, visible rows {top} to {bottom}"
                );
            }
        }
    }
}
