use super::button;
use crate::{
    applications::{common_dialogs, explorer::input},
    control_browser::paint::label,
    graphics::{font::FontLib, Rect, Surface},
};
use common_dialogs::ColorDialog;
use nt61_abi::session_bridge::SYSTEM_COLOR_COUNT;
use nt61_win32_metrics::colorref_to_argb;

struct Item {
    name: &'static str,
    fields: [Option<usize>; 3],
}

const ITEMS: &[Item] = &[
    Item {
        name: "Desktop",
        fields: [Some(1), None, None],
    },
    Item {
        name: "Active Title Bar",
        fields: [Some(2), Some(27), Some(9)],
    },
    Item {
        name: "Active Window Border",
        fields: [Some(10), None, None],
    },
    Item {
        name: "Application Background",
        fields: [Some(12), None, None],
    },
    Item {
        name: "Inactive Title Bar",
        fields: [Some(3), Some(28), Some(19)],
    },
    Item {
        name: "Inactive Window Border",
        fields: [Some(11), None, None],
    },
    Item {
        name: "Menu",
        fields: [Some(4), None, Some(7)],
    },
    Item {
        name: "Message Box",
        fields: [None, None, Some(18)],
    },
    Item {
        name: "Scrollbar",
        fields: [Some(0), None, None],
    },
    Item {
        name: "Selected Items",
        fields: [Some(13), None, Some(14)],
    },
    Item {
        name: "3D Objects",
        fields: [Some(15), None, Some(18)],
    },
    Item {
        name: "ToolTip",
        fields: [Some(24), None, Some(23)],
    },
    Item {
        name: "Window",
        fields: [Some(5), None, Some(8)],
    },
];

const INK: u32 = 0xFF151515;
const GRAY: u32 = 0xFF808080;

#[derive(Clone, Copy)]
struct Layout {
    panel: Rect,
}

impl Layout {
    fn new(body: Rect) -> Self {
        let width = body.width.saturating_sub(20).min(540);
        Self {
            panel: Rect::new(
                body.x + (body.width - width) as i32 / 2,
                body.y + 7,
                width,
                body.height.saturating_sub(14),
            ),
        }
    }

    fn preview(self) -> Rect {
        Rect::new(
            self.panel.x + 12,
            self.panel.y + 33,
            self.panel.width.saturating_sub(24),
            212.min(self.panel.height.saturating_sub(220)),
        )
    }

    fn item(self) -> Rect {
        Rect::new(
            self.panel.x + 12,
            self.preview().y + self.preview().height as i32 + 76,
            self.panel.width.saturating_sub(215),
            24,
        )
    }

    fn option(self, index: usize) -> Rect {
        let item = self.item();
        Rect::new(
            item.x + (index / 7) as i32 * (item.width / 2) as i32,
            item.y - 168 + (index % 7) as i32 * 24,
            item.width / 2,
            24,
        )
    }

    fn swatch(self, index: usize) -> Rect {
        Rect::new(
            self.item().x + self.item().width as i32 + 12 + index as i32 * 61,
            self.item().y,
            53,
            24,
        )
    }

    fn command(self, index: usize) -> Rect {
        Rect::new(
            self.panel.x + self.panel.width as i32 - 248 + index as i32 * 79,
            self.panel.y + self.panel.height as i32 - 33,
            72,
            24,
        )
    }

    fn picker(self) -> Rect {
        Rect::new(
            self.panel.x + (self.panel.width as i32 - 540) / 2,
            self.panel.y + 24,
            540,
            398,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Editor {
    pub colors: [u32; SYSTEM_COLOR_COUNT],
    item: usize,
    item_open: bool,
    focus: usize,
    picker: Option<(usize, ColorDialog)>,
    custom: [u32; 16],
}

pub(super) enum Action {
    None,
    Close,
    Apply(bool),
}

impl Editor {
    pub fn new(colors: [u32; SYSTEM_COLOR_COUNT]) -> Self {
        Self {
            colors,
            item: 0,
            item_open: false,
            focus: 0,
            picker: None,
            custom: [0xFFFFFFFF; 16],
        }
    }

    fn open_picker(&mut self, index: usize) {
        if let Some(color) = ITEMS[self.item].fields[index] {
            self.picker = Some((
                color,
                ColorDialog::new(colorref_to_argb(self.colors[color]), self.custom),
            ));
        }
    }

    fn finish_picker(&mut self, accept: bool) {
        if let Some((index, picker)) = self.picker.take() {
            self.custom = picker.custom;
            if accept {
                self.colors[index] = colorref_to_argb(picker.color) & 0xFFFFFF;
            }
        }
    }

    pub fn key(&mut self, key: u8) -> Action {
        if let Some((_, picker)) = &mut self.picker {
            if key == 27 {
                self.finish_picker(false);
            } else if picker.key(key) {
                self.finish_picker(true);
            }
            return Action::None;
        }
        match key {
            27 if self.item_open => self.item_open = false,
            27 => return Action::Close,
            9 => {
                self.item_open = false;
                self.focus = (self.focus + 1) % 7;
            }
            input::UP | input::DOWN if self.focus == 0 => {
                if key == input::UP {
                    self.item = self.item.saturating_sub(1);
                } else {
                    self.item = (self.item + 1).min(ITEMS.len() - 1);
                }
            }
            13 | b' ' => match self.focus {
                0 if self.item_open || key == b' ' => self.item_open = !self.item_open,
                1..=3 => self.open_picker(self.focus - 1),
                5 => return Action::Close,
                6 => return Action::Apply(false),
                _ => return Action::Apply(true),
            },
            _ => {}
        }
        Action::None
    }

    pub fn click(&mut self, body: Rect, x: i32, y: i32) -> Action {
        let layout = Layout::new(body);
        if let Some((_, picker)) = &mut self.picker {
            let bounds = layout.picker();
            if common_dialogs::color_cancel(bounds).contains(x, y) {
                self.finish_picker(false);
            } else if common_dialogs::color_ok(bounds).contains(x, y) {
                if picker.key(13) {
                    self.finish_picker(true);
                }
            } else if bounds.contains(x, y) {
                picker.pointer(x - bounds.x, y - bounds.y);
            }
            return Action::None;
        }
        if self.item_open {
            if let Some(i) = (0..ITEMS.len()).find(|&i| layout.option(i).contains(x, y)) {
                self.item = i;
            }
            self.item_open = false;
            return Action::None;
        }
        if layout.item().contains(x, y) {
            self.focus = 0;
            self.item_open = true;
        } else if let Some(i) = (0..3).find(|&i| layout.swatch(i).contains(x, y)) {
            self.focus = i + 1;
            self.open_picker(i);
        } else if layout.command(0).contains(x, y) {
            return Action::Apply(true);
        } else if layout.command(1).contains(x, y) {
            return Action::Close;
        } else if layout.command(2).contains(x, y) {
            self.focus = 6;
            return Action::Apply(false);
        }
        Action::None
    }

    pub fn dragging(&self) -> bool {
        self.picker
            .as_ref()
            .is_some_and(|(_, picker)| picker.dragging())
    }

    pub fn pointer(&mut self, body: Rect, x: i32, y: i32, held: bool) -> bool {
        let bounds = Layout::new(body).picker();
        self.picker
            .as_mut()
            .is_some_and(|(_, picker)| picker.drag_to(x - bounds.x, y - bounds.y, held))
    }

    pub fn draw(
        &self,
        frame: &mut Surface,
        body: Rect,
        font: &FontLib,
        applied: &[u32; SYSTEM_COLOR_COUNT],
        message: &str,
    ) {
        let layout = Layout::new(body);
        let panel = layout.panel;
        fill(frame, panel, 0xFFF4F5F7);
        frame.stroke_rounded_rect(panel, 2, 1, 0xFFB1BCC6);
        label(
            font,
            frame,
            "Window Color and Appearance",
            Rect::new(
                panel.x + 12,
                panel.y + 7,
                panel.width.saturating_sub(24),
                22,
            ),
            INK,
            14,
        );
        self.preview(frame, layout.preview(), font);

        let item = layout.item();
        label(
            font,
            frame,
            "Choose a desktop item to change its colors.",
            Rect::new(item.x, item.y - 51, panel.width.saturating_sub(24), 20),
            INK,
            12,
        );
        label(
            font,
            frame,
            "Item",
            Rect::new(item.x, item.y - 21, item.width, 20),
            INK,
            12,
        );
        button(frame, item);
        label(
            font,
            frame,
            ITEMS[self.item].name,
            Rect::new(item.x + 6, item.y + 3, item.width.saturating_sub(26), 18),
            INK,
            12,
        );
        self.arrow(frame, item, INK);
        for (index, name) in ["Color 1", "Color 2", "Text color"].into_iter().enumerate() {
            let r = layout.swatch(index);
            let palette = ITEMS[self.item].fields[index];
            let text = if palette.is_some() { INK } else { GRAY };
            label(
                font,
                frame,
                name,
                Rect::new(r.x, r.y - 21, r.width + 8, 20),
                text,
                12,
            );
            button(frame, r);
            if let Some(index) = palette {
                frame.fill_rect(
                    r.x + 5,
                    r.y + 5,
                    26,
                    r.height - 10,
                    colorref_to_argb(self.colors[index]),
                );
            }
            self.arrow(frame, r, text);
        }

        for (index, text) in ["OK", "Cancel", "Apply"].into_iter().enumerate() {
            let r = layout.command(index);
            button(frame, r);
            font.draw_centered_line(
                frame,
                text,
                r,
                12,
                if index == 2 && applied == &self.colors {
                    GRAY
                } else {
                    INK
                },
            );
        }
        if self.focus > 0 || self.item_open {
            let focus = match self.focus {
                0 => item,
                1..=3 => layout.swatch(self.focus - 1),
                _ => layout.command(self.focus - 4),
            };
            frame.stroke_rounded_rect(focus, 1, 1, 0xFF1764A0);
        }
        if !message.is_empty() {
            label(
                font,
                frame,
                message,
                Rect::new(item.x, item.y + 28, panel.width.saturating_sub(24), 20),
                0xFF990000,
                12,
            );
        }
        if self.item_open {
            for (i, item) in ITEMS.iter().enumerate() {
                let r = layout.option(i);
                let selected = i == self.item;
                fill(frame, r, if selected { 0xFFCCE5FF } else { 0xFFFFFFFF });
                frame.stroke_rounded_rect(r, 0, 1, 0xFFD3D9DE);
                label(
                    font,
                    frame,
                    item.name,
                    Rect::new(r.x + 3, r.y + 2, r.width.saturating_sub(6), 20),
                    INK,
                    11,
                );
            }
        }
        if let Some((_, picker)) = &self.picker {
            common_dialogs::draw_color_dialog(picker, frame, layout.picker(), font);
        }
    }

    fn arrow(&self, frame: &mut Surface, r: Rect, color: u32) {
        for row in 0..4 {
            frame.fill_rect(
                r.x + r.width as i32 - 14 + row,
                r.y + 10 + row,
                7 - row as u32 * 2,
                1,
                color,
            );
        }
    }

    fn preview(&self, frame: &mut Surface, r: Rect, font: &FontLib) {
        let color = |index: usize| colorref_to_argb(self.colors[index]);
        fill(frame, r, color(1));
        frame.stroke_rounded_rect(r, 0, 1, 0xFF9AA2AA);
        if r.width < 120 || r.height < 80 {
            return;
        }
        let active = Rect::new(r.x + 46, r.y + 37, r.width - 64, r.height - 57);
        let inactive = Rect::new(r.x + 16, r.y + 14, active.width, active.height);
        for (bounds, title, border, caption, fade, ink) in [
            (inactive, "Inactive Window", 11, 3, 28, 19),
            (active, "Active Window", 10, 2, 27, 9),
        ] {
            fill(frame, bounds, color(border));
            frame.stroke_rounded_rect(bounds, 0, 1, color(6));
            let titlebar = Rect::new(bounds.x + 3, bounds.y + 3, bounds.width - 6, 19);
            for x in 0..titlebar.width {
                let mixed = crate::graphics::lerp_color(
                    color(caption),
                    color(fade),
                    x * 255 / titlebar.width,
                );
                frame.fill_rect(titlebar.x + x as i32, titlebar.y, 1, titlebar.height, mixed);
            }
            label(
                font,
                frame,
                title,
                Rect::new(titlebar.x + 4, titlebar.y, titlebar.width - 24, 19),
                color(ink),
                12,
            );
            frame.fill_rect(
                bounds.x + 3,
                bounds.y + 22,
                bounds.width - 6,
                bounds.height - 25,
                color(5),
            );
        }
        frame.fill_rect(active.x + 3, active.y + 22, active.width - 6, 21, color(4));
        label(
            font,
            frame,
            "Normal",
            Rect::new(active.x + 9, active.y + 23, 54, 18),
            color(7),
            12,
        );
        label(
            font,
            frame,
            "Disabled",
            Rect::new(active.x + 65, active.y + 23, 55, 18),
            color(17),
            12,
        );
        let selected = Rect::new(active.x + 126, active.y + 24, 68, 17);
        if active.width > 203 {
            fill(frame, selected, color(13));
            font.draw_centered_line(frame, "Selected", selected, 12, color(14));
        }
        label(
            font,
            frame,
            "Window Text",
            Rect::new(active.x + 8, active.y + 47, active.width - 16, 20),
            color(8),
            12,
        );
        if r.height > 145 {
            let message = Rect::new(
                r.x + 60,
                r.y + r.height as i32 - 71,
                (r.width / 2).max(110),
                64,
            );
            fill(frame, message, color(15));
            frame.stroke_rounded_rect(message, 0, 1, color(6));
            let caption = Rect::new(message.x + 2, message.y + 2, message.width - 4, 19);
            fill(frame, caption, color(2));
            label(font, frame, "Message Box", caption, color(9), 12);
            label(
                font,
                frame,
                "Message Text",
                Rect::new(message.x + 6, message.y + 25, message.width - 12, 22),
                color(18),
                12,
            );
        }
    }
}

fn fill(frame: &mut Surface, r: Rect, color: u32) {
    frame.fill_rect(r.x, r.y, r.width, r.height, color);
}

#[cfg(test)]
mod tests {
    use super::*;
    use nt61_win32_metrics::BASIC_96_COLORS;

    #[test]
    fn palette_draft_targets_the_selected_caption_field() {
        let mut editor = Editor::new(BASIC_96_COLORS);
        let bounds = Rect::new(10, 10, 680, 520);
        let layout = Layout::new(bounds);
        let click = |editor: &mut Editor, r: Rect| editor.click(bounds, r.x + 3, r.y + 3);
        click(&mut editor, layout.item());
        click(&mut editor, layout.option(1));
        click(&mut editor, layout.swatch(1));
        assert!(matches!(editor.picker, Some((27, _))));

        let picker = layout.picker();
        let swatch = Rect::new(picker.x + 14 + 29, picker.y + 58, 25, 22);
        click(&mut editor, swatch);
        assert!(matches!(editor.key(27), Action::None));
        assert_eq!(editor.colors, BASIC_96_COLORS);

        click(&mut editor, layout.swatch(1));
        click(&mut editor, swatch);
        assert!(matches!(editor.key(13), Action::None));
        let mut expected = BASIC_96_COLORS;
        expected[27] = 0x80FFFF;
        assert_eq!(editor.colors, expected);
        assert!(matches!(
            click(&mut editor, layout.command(2)),
            Action::Apply(false)
        ));
        assert!(matches!(
            click(&mut editor, layout.command(0)),
            Action::Apply(true)
        ));
    }
}
