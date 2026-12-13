//! The local channel filter and its Windows 7 property sheet.
use super::{
    at, box_fill, button, fill, input, label, wrapped_label, Event, LEVELS, SELECTED, TEXT,
};
use crate::graphics::{font::FontLib, Rect, Surface};
use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;

const PERIODS: [&str; 7] = [
    "Any time",
    "Last hour",
    "Last 12 hours",
    "Last 24 hours",
    "Last 7 days",
    "Last 30 days",
    "Custom range...",
];
const HOURS: [u64; 6] = [0, 1, 12, 24, 168, 720];
const LEVEL_ORDER: [usize; 5] = [1, 3, 5, 2, 4];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Filter {
    pub period: usize,
    levels: u8,
    values: [String; 5],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IdRange {
    exclude: bool,
    first: u16,
    last: u16,
}

impl Filter {
    pub fn active(&self) -> bool {
        self.period != 0
            || self.levels != 0
            || self.values.iter().any(|value| !value.trim().is_empty())
    }

    fn ids(&self) -> Option<Vec<IdRange>> {
        let value = self.values[1].trim();
        if value.is_empty() {
            return Some(Vec::new());
        }
        value
            .split(',')
            .map(|part| {
                let part = part.trim();
                let (exclude, part) = part
                    .strip_prefix('-')
                    .map_or((false, part), |part| (true, part));
                let (first, last) = part.split_once('-').unwrap_or((part, part));
                let first = first.trim().parse().ok()?;
                let last = last.trim().parse().ok()?;
                (first <= last).then_some(IdRange {
                    exclude,
                    first,
                    last,
                })
            })
            .collect()
    }

    fn valid(&self) -> bool {
        let task = self.values[2].trim();
        self.ids().is_some()
            && (task.is_empty() || task.parse::<u32>().is_ok())
            && [0, 3, 4].into_iter().all(|index| {
                let text = &self.values[index];
                !(text.contains('\'') && text.contains('"'))
            })
    }

    pub fn apply(&self, events: &mut Vec<Event>, now: u64) {
        let Some(ids) = self.ids() else { return };
        let included = ids.iter().any(|range| !range.exclude);
        let age = HOURS[self.period].saturating_mul(36_000_000_000);
        let [source, _, task, user, computer] = self.values.each_ref().map(|value| value.trim());
        let task = task.parse::<u32>().ok();
        events.retain(|event| {
            let id_matches = |range: &IdRange| {
                (u32::from(range.first)..=u32::from(range.last)).contains(&event.event_id)
            };
            (self.period == 0 || (now.saturating_sub(age)..=now).contains(&event.time))
                && (self.levels == 0 || self.levels & (1 << event.level) != 0)
                && (!included || ids.iter().any(|range| !range.exclude && id_matches(range)))
                && !ids.iter().any(|range| range.exclude && id_matches(range))
                && (source.is_empty() || event.source.eq_ignore_ascii_case(source))
                && task.is_none_or(|task| task == event.task)
                && (user.is_empty() || event.user.eq_ignore_ascii_case(user))
                && (computer.is_empty() || event.computer.eq_ignore_ascii_case(computer))
        });
    }

    fn xml(&self, channel: &str) -> String {
        let mut clauses = Vec::new();
        if self.period != 0 {
            clauses.push(format!(
                "TimeCreated[timediff(@SystemTime) &lt;= {}]",
                HOURS[self.period] * 3_600_000
            ));
        }
        if self.levels != 0 {
            let levels = (1..LEVELS.len())
                .filter(|level| self.levels & (1 << level) != 0)
                .map(|level| format!("Level={level}"))
                .collect::<Vec<_>>()
                .join(" or ");
            clauses.push(format!("({levels})"));
        }
        if let Some(ids) = self.ids() {
            for exclude in [false, true] {
                let ranges = ids
                    .iter()
                    .filter(|range| range.exclude == exclude)
                    .map(|range| {
                        if range.first == range.last {
                            format!("EventID={}", range.first)
                        } else {
                            format!(
                                "(EventID&gt;={} and EventID&lt;={})",
                                range.first, range.last
                            )
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(" or ");
                if !ranges.is_empty() {
                    clauses.push(if exclude {
                        format!("not({ranges})")
                    } else {
                        format!("({ranges})")
                    });
                }
            }
        }
        if let Ok(task) = self.values[2].trim().parse::<u32>() {
            clauses.push(format!("Task={task}"));
        }
        for (index, field) in [
            (0, "Provider[@Name={} ]"),
            (3, "Security[@UserID={} ]"),
            (4, "Computer={}"),
        ] {
            let value = self.values[index].trim();
            if !value.is_empty() {
                let quote = if value.contains('\'') { '"' } else { '\'' };
                let value = value
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;");
                clauses.push(field.replace("{}", &format!("{quote}{value}{quote}")));
            }
        }
        let mut xml = format!(
            "<QueryList>\n  <Query Id=\"0\" Path=\"{channel}\">\n    <Select Path=\"{channel}\">*"
        );
        if !clauses.is_empty() {
            let _ = write!(xml, "[System[{}]]", clauses.join(" and "));
        }
        xml.push_str("</Select>\n  </Query>\n</QueryList>");
        xml
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control {
    Tab(bool),
    Period,
    ChoosePeriod(usize),
    Level(usize),
    Edit(usize),
    Clear,
    Accept,
    Cancel,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Dialog {
    pub draft: Filter,
    focus: Control,
    periods_open: bool,
    xml: bool,
    invalid: bool,
}

impl Dialog {
    pub fn new(draft: Filter) -> Self {
        Self {
            draft,
            focus: Control::Period,
            periods_open: false,
            xml: false,
            invalid: false,
        }
    }

    pub fn press(&mut self, command: Control) -> Option<Filter> {
        let periods_open = core::mem::take(&mut self.periods_open);
        self.focus = command;
        match command {
            Control::Tab(xml) => self.xml = xml,
            Control::Period => self.periods_open = !periods_open,
            Control::ChoosePeriod(period) => {
                self.draft.period = period;
                self.focus = Control::Period;
            }
            Control::Level(level) => self.draft.levels ^= 1 << level,
            Control::Edit(_) | Control::Cancel => {}
            Control::Clear => {
                self.draft = Filter::default();
                self.invalid = false;
            }
            Control::Accept if self.draft.valid() => return Some(self.draft.clone()),
            Control::Accept => {
                self.invalid = true;
                self.focus = Control::Edit(1);
                self.xml = false;
            }
        }
        None
    }

    pub fn key(&mut self, key: u8) -> Option<Control> {
        match key {
            27 if self.periods_open => self.periods_open = false,
            27 => return Some(Control::Cancel),
            9 | input::SHIFT_TAB => {
                let mut order = alloc::vec![Control::Tab(self.xml)];
                if !self.xml {
                    order.push(Control::Period);
                    order.extend(LEVEL_ORDER.map(Control::Level));
                    order.extend((0..5).map(Control::Edit));
                    order.push(Control::Clear);
                }
                order.extend([Control::Accept, Control::Cancel]);
                let index = order.iter().position(|&c| c == self.focus).unwrap_or(0);
                let step = if key == 9 { 1 } else { order.len() - 1 };
                self.focus = order[(index + step) % order.len()];
                self.periods_open = false;
            }
            input::LEFT | input::RIGHT if matches!(self.focus, Control::Tab(_)) => {
                return Some(Control::Tab(!self.xml));
            }
            input::DOWN | input::UP if self.focus == Control::Period => {
                let step = if key == input::DOWN { 1 } else { -1 };
                self.draft.period = self
                    .draft
                    .period
                    .saturating_add_signed(step)
                    .min(HOURS.len() - 1);
            }
            b'\r' | b'\n' if self.periods_open => self.periods_open = false,
            b'\r' | b'\n' => {
                return Some(match self.focus {
                    Control::Level(_) | Control::Clear | Control::Cancel => self.focus,
                    _ => Control::Accept,
                })
            }
            b' ' if matches!(
                self.focus,
                Control::Level(_)
                    | Control::Period
                    | Control::Clear
                    | Control::Accept
                    | Control::Cancel
            ) =>
            {
                return Some(self.focus);
            }
            _ => {
                if let Control::Edit(index) = self.focus {
                    let value = &mut self.draft.values[index];
                    match key {
                        8 => {
                            value.pop();
                        }
                        input::DELETE => value.clear(),
                        0x20..=0x7e if value.len() < 256 => value.push(key as char),
                        _ => return None,
                    }
                    self.invalid = false;
                }
            }
        }
        None
    }

    fn bounds(body: Rect) -> Rect {
        let width = body.width.min(556);
        let height = body.height.min(552);
        at(
            body,
            ((body.width - width) / 2) as i32,
            ((body.height - height) / 2) as i32,
            width,
            height,
        )
    }

    fn form_y(panel: Rect, y: i32) -> i32 {
        y - panel.height.min(434).abs_diff(434) as i32 * (y - 150).max(0) / 211
    }

    fn edit_rect(panel: Rect, index: usize) -> Rect {
        let margin = if index == 0 { 183 } else { 102 };
        at(
            panel,
            margin,
            Self::form_y(panel, [137, 228, 259, 332, 361][index]),
            panel.width.saturating_sub(margin as u32 + 32),
            23,
        )
    }

    fn panel(dialog: Rect) -> Rect {
        at(
            dialog,
            13,
            59,
            dialog.width.saturating_sub(37),
            dialog.height.saturating_sub(118),
        )
    }

    pub fn controls(&self, body: Rect, mut add: impl FnMut(Rect, &str, Control)) {
        let dialog = Self::bounds(body);
        let panel = Self::panel(dialog);
        let edge = dialog.width as i32;
        let bottom = dialog.height as i32;
        add(at(dialog, 14, 35, 51, 24), "Filter", Control::Tab(false));
        add(at(dialog, 65, 35, 45, 24), "XML", Control::Tab(true));
        add(at(dialog, edge - 41, 8, 30, 18), "×", Control::Cancel);
        add(
            at(dialog, edge - 179, bottom - 39, 73, 25),
            "OK",
            Control::Accept,
        );
        add(
            at(dialog, edge - 98, bottom - 39, 73, 25),
            "Cancel",
            Control::Cancel,
        );
        if !self.xml {
            for (column, level) in LEVEL_ORDER.into_iter().enumerate() {
                add(
                    at(
                        panel,
                        102 + (column % 3) as i32 * 75,
                        45 + (column / 3) as i32 * 29,
                        73,
                        23,
                    ),
                    LEVELS[level],
                    Control::Level(level),
                );
            }
            for index in 0..5 {
                add(Self::edit_rect(panel, index), "", Control::Edit(index));
            }
            add(
                at(
                    panel,
                    panel.width as i32 - 94,
                    panel.height as i32 - 36,
                    73,
                    22,
                ),
                "Clear",
                Control::Clear,
            );
            let width = panel.width.saturating_sub(134);
            add(
                at(panel, 102, 14, width, 24),
                PERIODS[self.draft.period],
                Control::Period,
            );
            if self.periods_open {
                for (index, period) in PERIODS.iter().enumerate().take(HOURS.len()) {
                    add(
                        at(panel, 102, 38 + index as i32 * 17, width, 17),
                        period,
                        Control::ChoosePeriod(index),
                    );
                }
            }
        }
    }

    pub fn draw(
        &self,
        frame: &mut Surface,
        body: Rect,
        font: &FontLib,
        channel: &str,
        native_channel: &str,
        hot: Option<Rect>,
    ) {
        let dialog = Self::bounds(body);
        let panel = Self::panel(dialog);
        let Some(clip) = dialog.intersection(&frame.drawing_bounds()) else {
            return;
        };
        let previous_clip = frame.drawing_bounds();
        frame.set_draw_clip(Some(clip));
        box_fill(frame, dialog, 0xfff0f0f0);
        let title = at(dialog, 1, 1, dialog.width.saturating_sub(2), 28);
        fill(frame, title, 0xffb8cde4);
        label(
            font,
            frame,
            "Filter Current Log",
            at(title, 9, 3, 180, 21),
            TEXT,
            12,
        );
        box_fill(frame, panel, 0xfff0f0f0);
        let line = |frame: &mut Surface, text, x, y, width, color| {
            label(font, frame, text, at(panel, x, y, width, 19), color, 12);
        };
        if self.xml {
            line(
                frame,
                "To provide an event filter in XPath format, click the Edit query manually check box below.",
                16,
                11,
                panel.width.saturating_sub(32),
                TEXT,
            );
            let paper = at(
                panel,
                16,
                40,
                panel.width.saturating_sub(28),
                panel.height.saturating_sub(109),
            );
            box_fill(frame, paper, 0xffededed);
            for (index, xml) in self.draft.xml(native_channel).lines().enumerate() {
                wrapped_label(
                    font,
                    frame,
                    xml,
                    at(
                        paper,
                        4,
                        5 + index as i32 * 31,
                        paper.width.saturating_sub(9),
                        31,
                    ),
                    TEXT,
                    12,
                    15,
                );
            }
            line(
                frame,
                "□ Edit query manually",
                16,
                panel.height as i32 - 56,
                160,
                0xff777777,
            );
        } else {
            for (text, x, y) in [
                ("Logged:", 15, 15),
                ("Event level:", 15, 45),
                ("Event logs:", 102, 106),
                ("Event sources:", 102, 137),
                ("Task category:", 15, 259),
                ("Keywords:", 15, 291),
                ("User:", 15, 332),
                ("Computer(s):", 15, 361),
            ] {
                line(frame, text, x, Self::form_y(panel, y), 100, TEXT);
            }
            line(frame, "◉ By log", 15, 106, 85, 0xff777777);
            line(frame, "○ By source", 15, 137, 85, 0xff777777);
            let log = at(panel, 183, 104, panel.width.saturating_sub(250), 22);
            box_fill(frame, log, 0xffeeeeee);
            label(
                font,
                frame,
                channel,
                at(log, 4, 1, log.width.saturating_sub(8), 19),
                0xff777777,
                12,
            );
            let keywords = at(
                panel,
                102,
                Self::form_y(panel, 291),
                panel.width.saturating_sub(134),
                22,
            );
            box_fill(frame, keywords, 0xffeeeeee);
            wrapped_label(font, frame, "Includes/Excludes Event IDs: Enter ID numbers and/or ID ranges separated by commas. Prefix excluded IDs with a minus sign. For example, 1,3,5-99,-76",
                at(panel, 15, Self::form_y(panel, 177), panel.width.saturating_sub(29), 46), TEXT, 12, 18);
            if self.invalid {
                line(
                    frame,
                    "The filter criteria are invalid.",
                    15,
                    panel.height as i32 - 35,
                    280,
                    0xffa00000,
                );
            }
        }
        self.controls(body, |rect, text, control| match control {
            Control::Edit(index) => {
                let value = &self.draft.values[index];
                let placeholders = ["", "<All Event IDs>", "", "<All Users>", "<All Computers>"];
                box_fill(frame, rect, 0xffffffff);
                if self.focus == control {
                    fill(
                        frame,
                        at(
                            rect,
                            1,
                            rect.height as i32 - 2,
                            rect.width.saturating_sub(2),
                            1,
                        ),
                        0xff2575ba,
                    );
                }
                label(
                    font,
                    frame,
                    if value.is_empty() && self.focus != control {
                        placeholders[index]
                    } else {
                        value
                    },
                    at(rect, 4, 1, rect.width.saturating_sub(8), 20),
                    TEXT,
                    12,
                );
            }
            Control::Period | Control::ChoosePeriod(_) => {
                box_fill(
                    frame,
                    rect,
                    if hot == Some(rect) || control == Control::ChoosePeriod(self.draft.period) {
                        SELECTED
                    } else {
                        0xffffffff
                    },
                );
                label(
                    font,
                    frame,
                    text,
                    at(rect, 4, 0, rect.width.saturating_sub(8), rect.height),
                    TEXT,
                    12,
                );
                if control == Control::Period {
                    label(
                        font,
                        frame,
                        "▾",
                        at(rect, rect.width as i32 - 17, 0, 15, 20),
                        TEXT,
                        12,
                    );
                }
            }
            Control::Level(level) => {
                let mark = at(rect, 0, 5, 13, 13);
                box_fill(frame, mark, 0xffffffff);
                if self.draft.levels & (1 << level) != 0 {
                    label(font, frame, "✓", at(mark, 0, -2, 13, 16), TEXT, 11);
                }
                let action = ["", "Critical", "Error", "Warning", "Information", "Verbose"][level];
                label(font, frame, action, at(rect, 17, 0, 56, 21), TEXT, 12);
            }
            Control::Tab(xml) => {
                box_fill(
                    frame,
                    rect,
                    if self.xml == xml {
                        0xffffffff
                    } else {
                        0xffe6e6e6
                    },
                );
                font.draw_centered_line(frame, text, rect, 12, TEXT);
            }
            _ => button(frame, rect, text, true, font),
        });
        if self.periods_open {
            let option = at(
                panel,
                102,
                38 + HOURS.len() as i32 * 17,
                panel.width.saturating_sub(134),
                17,
            );
            box_fill(frame, option, 0xffffffff);
            label(
                font,
                frame,
                PERIODS[6],
                at(option, 4, 0, option.width.saturating_sub(8), 17),
                0xff777777,
                12,
            );
        }
        frame.set_draw_clip(Some(previous_clip));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_filter_applies_id_exclusion_level_and_time_together() {
        let now = 10 * 36_000_000_000;
        let mut filter = Filter {
            period: 1,
            levels: 1 << 4,
            ..Filter::default()
        };
        filter.values[1] = "7030-7040,-7035,7050".into();
        let mut events = [
            (7036, 4, now),
            (7035, 4, now),
            (7040, 3, now),
            (7050, 4, now - 36_000_000_001),
            (7050, 4, now),
        ]
        .into_iter()
        .map(|(event_id, level, time)| Event {
            event_id,
            level,
            time,
            record_id: 0,
            task: 0,
            source: String::new(),
            user: String::new(),
            computer: String::new(),
            data: String::new(),
        })
        .collect();
        filter.apply(&mut events, now);
        assert_eq!(
            events
                .iter()
                .map(|event| event.event_id)
                .collect::<Vec<_>>(),
            [7036, 7050]
        );
        filter.values[1] = "1,40-30".into();
        assert!(!filter.valid());
    }
}
