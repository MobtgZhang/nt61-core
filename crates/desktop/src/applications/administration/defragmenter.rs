use super::at;
use crate::{
    applications::system_icons::{self, Glyph},
    control_browser::paint,
    graphics::{font::FontLib, Rect, Surface},
};
use alloc::format;

pub const SIZE: (i32, i32) = (644, 556);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Analysis {
    files: u64,
    streams: u64,
    fragmented: u64,
    skipped: u64,
}

impl Analysis {
    pub(super) fn decode(bytes: &[u8]) -> Result<Self, u32> {
        if bytes.len() != 56 {
            return Err(nt61_abi::desktop_bridge::STATUS_INVALID_PARAMETER);
        }
        let count = |index: usize| {
            let offset = index * 8;
            u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
        };
        let result = Self {
            files: count(2),
            streams: count(3),
            fragmented: count(4),
            skipped: count(5),
        };
        if result.fragmented > result.streams {
            return Err(nt61_abi::desktop_bridge::STATUS_INVALID_PARAMETER);
        }
        Ok(result)
    }
}

fn configure(body: Rect) -> Rect {
    at(body, body.width as i32 - 190, 101, 156, 28)
}

pub(super) fn analyze(body: Rect) -> Rect {
    at(
        body,
        body.width as i32 - 339,
        body.height as i32 - 70,
        156,
        28,
    )
}

fn defragment(body: Rect) -> Rect {
    at(
        body,
        body.width as i32 - 168,
        body.height as i32 - 70,
        156,
        28,
    )
}

pub(super) fn close(body: Rect) -> Rect {
    at(
        body,
        body.width as i32 - 98,
        body.height as i32 - 30,
        86,
        24,
    )
}

pub(super) fn draw(
    frame: &mut Surface,
    body: Rect,
    font: &FontLib,
    volume: bool,
    data: Option<Analysis>,
    status: &str,
) {
    let width = body.width.saturating_sub(24);
    let footer = body.height as i32 - 41;
    let list_bottom = footer - 98;
    let text = |frame: &mut Surface, value: &str, bounds: Rect| {
        paint::label(font, frame, value, bounds, 0xff000000, 12);
    };
    frame.fill_rect(body.x, body.y, body.width, body.height, 0xffffffff);
    system_icons::draw(frame, at(body, 16, 16, 32, 32), Glyph::Disk);
    paint::wrapped_label(
        font,
        frame,
        "Disk Defragmenter consolidates fragmented files on your computer's hard disk to improve file system performance.",
        at(body, 59, 17, body.width.saturating_sub(72), 36),
        0xff000000,
        12,
        17,
    );
    for (label, y, rule_left) in [("Schedule:", 77, 62), ("Current status:", 188, 142)] {
        text(frame, label, at(body, 12, y, 131, 20));
        let line = at(
            body,
            rule_left,
            y + 7,
            body.width.saturating_sub(rule_left as u32 + 12),
            1,
        );
        frame.fill_rect(line.x, line.y, line.width, line.height, 0xffc5c5c5);
    }
    text(
        frame,
        "Scheduled defragmentation is turned off",
        at(body, 32, 107, 355, 19),
    );
    paint::button(frame, configure(body), "Configure schedule...", false, font);

    let list = at(body, 12, 215, width, (list_bottom - 215).max(47) as u32);
    frame.stroke_rounded_rect(list, 0, 1, 0xff828790);
    let columns = [0, width * 3 / 10, width * 7 / 10, width - 2];
    for (x, label) in columns.windows(2).zip(["Disk", "Last Run", "Progress"]) {
        let header = at(list, x[0] as i32 + 1, 1, x[1] - x[0], 23);
        paint::button(frame, header, "", true, font);
        text(
            frame,
            label,
            at(header, 6, 5, header.width.saturating_sub(10), 16),
        );
    }
    if volume {
        let fill = at(list, 1, 25, width.saturating_sub(2), 22);
        frame.fill_rect(fill.x, fill.y, fill.width, fill.height, 0xffeaf3fc);
        system_icons::draw(frame, at(list, 5, 27, 16, 16), Glyph::Disk);
        text(
            frame,
            "Local Disk (C:)",
            at(list, 24, 28, columns[1] - 26, 19),
        );
        let last_run = data.map_or_else(
            || "Never run".into(),
            |result| {
                format!(
                    "Analyzed ({}% fragmented)",
                    result
                        .fragmented
                        .saturating_mul(100)
                        .checked_div(result.streams)
                        .unwrap_or(0)
                )
            },
        );
        text(
            frame,
            &last_run,
            at(
                list,
                columns[1] as i32 + 6,
                28,
                columns[2] - columns[1] - 10,
                19,
            ),
        );
    }
    let summary = data.map(|result| {
        format!(
            "Analysis complete. {} of {} data streams fragmented in {} files. {} records skipped.",
            result.fragmented, result.streams, result.files, result.skipped
        )
    });
    for (n, value) in [
        if status.is_empty() { "Only disks that can be defragmented are shown." } else { status },
        summary.as_deref().unwrap_or("To best determine if your disks need defragmenting right now, you need to first analyze your disks."),
    ].into_iter().enumerate() {
        text(frame, value, at(body, 12, list_bottom + 9 + n as i32 * 17, width, 17));
    }
    paint::button(frame, analyze(body), "Analyze disk", volume, font);
    paint::button(frame, defragment(body), "Defragment disk", false, font);
    frame.fill_rect(body.x, body.y + footer, body.width, 41, 0xfff0f0f0);
    frame.fill_rect(body.x, body.y + footer, body.width, 1, 0xffdfdfdf);
    paint::button(frame, close(body), "Close", true, font);
}
