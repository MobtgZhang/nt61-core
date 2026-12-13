//! Performance Monitor's local console and live counter display.
mod counters;
use self::counters::{Counter, Series, HISTORY_SECONDS};
use super::{
    explorer::input,
    system_monitor::Sample,
    view::{Button, Command as ViewCommand},
    AppAction, AppId,
};
use crate::{
    control_browser::paint::{label, wrapped_label},
    graphics::{blit::blit_rgba, font::FontLib, Rect, Surface},
};
use alloc::{format, vec, vec::Vec};

pub const ICON: &[u8] = include_bytes!("resources/icon-16.rgba");
pub const FONT: &[u8] = crate::graphics::font::UI_FONT;
const CHART_TOOLBAR: &[u8] = include_bytes!("resources/chart-toolbar.rgba");
const FACE: u32 = 0xfff0f0f0;
const PAPER: u32 = 0xffffffff;
const INK: u32 = 0xff000000;
const BORDER: u32 = 0xff828282;
const SELECTED: u32 = 0xffdceaf9;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Overview,
    Graph,
    ToggleTree,
    OpenResourceMonitor,
    Pause(bool),
    Select(usize),
    ShowCounter(usize),
    RemoveCounter,
    AddCounters,
    ChooseCounter(usize),
    StageCounter,
    SelectPending(usize),
    RemovePending,
    AcceptCounters,
    CancelCounters,
    Description,
    Help,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct AddCounters {
    available: usize,
    pending: Vec<usize>,
    selected: usize,
    description: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Console {
    graph: bool,
    tree: bool,
    paused: bool,
    selected: usize,
    previous: Option<Sample>,
    series: Vec<Series>,
    add: Option<AddCounters>,
}

impl Default for Console {
    fn default() -> Self {
        Self {
            graph: false,
            tree: true,
            paused: false,
            selected: 0,
            previous: None,
            series: vec![Series::new(0)],
            add: None,
        }
    }
}

fn at(b: Rect, x: i32, y: i32, width: u32, height: u32) -> Rect {
    Rect::new(b.x + x, b.y + y, width, height)
}

fn text(frame: &mut Surface, font: &FontLib, value: &str, b: Rect) {
    label(font, frame, value, b, INK, 12);
}

fn panel(frame: &mut Surface, b: Rect, color: u32) {
    frame.blend_rect(b, color);
    frame.stroke_rounded_rect(b, 0, 1, BORDER);
}

fn checkbox(frame: &mut Surface, bounds: Rect, checked: bool) {
    panel(frame, bounds, PAPER);
    if checked {
        for (x, y, height) in [
            (2, 4, 2),
            (3, 5, 2),
            (4, 6, 2),
            (5, 5, 2),
            (6, 4, 2),
            (7, 3, 2),
            (8, 2, 2),
        ] {
            frame.fill_rect(bounds.x + x, bounds.y + y, 1, height, INK);
        }
    }
}

fn dialog_layout(body: Rect) -> (Rect, Rect, Rect) {
    let width = body.width.saturating_sub(16).min(720);
    let height = body.height.saturating_sub(10).min(498);
    let dialog = at(
        body,
        ((body.width - width) / 2) as i32,
        ((body.height - height) / 2) as i32,
        width,
        height,
    );
    let column_width = width.saturating_sub(52) / 2;
    let left = at(dialog, 17, 43, column_width, height.saturating_sub(91));
    let right = at(left, column_width as i32 + 16, 0, column_width, left.height);
    (dialog, left, right)
}

impl Console {
    pub fn observe(&mut self, sample: &Sample) {
        if !self.graph || self.paused || self.series.is_empty() {
            return;
        }
        let second = sample.uptime / 1000;
        if let Some(previous) = &self.previous {
            if sample.uptime < previous.uptime || sample.ticks < previous.ticks {
                for series in &mut self.series {
                    series.clear();
                }
            } else if second == previous.uptime / 1000 {
                return;
            }
        }
        for series in &mut self.series {
            series.observe(sample, self.previous.as_ref());
        }
        self.previous = Some(sample.clone());
    }

    pub fn execute(&mut self, command: Command) -> AppAction {
        if let Some(dialog) = &mut self.add {
            match command {
                Command::ChooseCounter(index) => dialog.available = index,
                Command::StageCounter => {
                    if !dialog.pending.contains(&dialog.available)
                        && !self
                            .series
                            .iter()
                            .any(|series| series.counter == dialog.available)
                    {
                        dialog.pending.push(dialog.available);
                        dialog.selected = dialog.pending.len() - 1;
                    }
                }
                Command::SelectPending(index) => dialog.selected = index,
                Command::RemovePending if dialog.selected < dialog.pending.len() => {
                    dialog.pending.remove(dialog.selected);
                    dialog.selected = dialog.selected.min(dialog.pending.len().saturating_sub(1));
                }
                Command::AcceptCounters if !dialog.pending.is_empty() => {
                    for &counter in &dialog.pending {
                        if !self.series.iter().any(|series| series.counter == counter) {
                            self.series.push(Series::new(counter));
                        }
                    }
                    self.add = None;
                }
                Command::CancelCounters => self.add = None,
                Command::Description => dialog.description = !dialog.description,
                Command::Help => return AppAction::Launch(AppId::Help),
                _ => {}
            }
            return AppAction::None;
        }
        match command {
            Command::Overview | Command::Graph => {
                self.graph = command == Command::Graph;
                self.previous = None;
            }
            Command::ToggleTree => self.tree = !self.tree,
            Command::Pause(paused) if self.paused != paused => {
                self.paused = paused;
                self.previous = None;
            }
            Command::Select(index) => self.selected = index,
            Command::ShowCounter(index) => {
                if let Some(series) = self.series.get_mut(index) {
                    series.visible = !series.visible;
                    self.selected = index;
                }
            }
            Command::RemoveCounter if self.selected < self.series.len() => {
                self.series.remove(self.selected);
                self.selected = self.selected.min(self.series.len().saturating_sub(1));
            }
            Command::AddCounters => self.add = Some(AddCounters::default()),
            Command::OpenResourceMonitor => return AppAction::Launch(AppId::ResourceMonitor),
            Command::Help => return AppAction::Launch(AppId::Help),
            _ => {}
        }
        AppAction::None
    }

    pub fn key(&mut self, key: u8) -> AppAction {
        let command = if let Some(dialog) = &self.add {
            match key {
                27 => Command::CancelCounters,
                13 if !dialog.pending.is_empty() => Command::AcceptCounters,
                13 | b'a' | b'A' => Command::StageCounter,
                input::UP => Command::ChooseCounter(dialog.available.saturating_sub(1)),
                input::DOWN => {
                    Command::ChooseCounter((dialog.available + 1).min(Counter::ALL.len() - 1))
                }
                input::DELETE => Command::RemovePending,
                input::HELP => Command::Help,
                _ => return AppAction::None,
            }
        } else {
            match key {
                input::UP => Command::Overview,
                input::DOWN => Command::Graph,
                input::HELP => Command::Help,
                b' ' if self.graph => Command::Pause(!self.paused),
                b'+' if self.graph => Command::AddCounters,
                input::DELETE if self.graph => Command::RemoveCounter,
                _ => return AppAction::None,
            }
        };
        self.execute(command)
    }

    fn layout(&self, body: Rect) -> (Rect, Rect) {
        let tree_width = if self.tree {
            (body.width / 3).min(188)
        } else {
            0
        };
        let height = body.height.saturating_sub(69);
        (
            at(body, 1, 48, tree_width, height),
            at(
                body,
                tree_width as i32 + 4,
                48,
                body.width.saturating_sub(tree_width + 5),
                height,
            ),
        )
    }

    fn legend(content: Rect) -> Rect {
        at(
            content,
            11,
            content.height as i32 - 75,
            content.width.saturating_sub(22),
            64,
        )
    }

    pub fn buttons(&self, body: Rect) -> Vec<Button> {
        let (tree, content) = self.layout(body);
        let mut buttons = Vec::new();
        let mut add = |bounds: Rect, label: &str, command| {
            if bounds.width != 0 && bounds.height != 0 && bounds.intersection(&body) == Some(bounds)
            {
                buttons.push(Button {
                    bounds,
                    label: label.into(),
                    command: ViewCommand::Performance(command),
                });
            }
        };
        if let Some(state) = &self.add {
            let (dialog, left, right) = dialog_layout(body);
            let bottom = dialog.height as i32 - 30;
            let controls = dialog.width as i32 - 253;
            add(
                at(dialog, dialog.width as i32 - 32, 7, 26, 20),
                "Close",
                Command::CancelCounters,
            );
            for (index, counter) in Counter::ALL.iter().enumerate() {
                add(
                    at(
                        left,
                        12,
                        65 + index as i32 * 20,
                        left.width.saturating_sub(24),
                        20,
                    ),
                    counter.name,
                    Command::ChooseCounter(index),
                );
            }
            for (index, &counter) in state.pending.iter().enumerate() {
                add(
                    at(
                        right,
                        15,
                        44 + index as i32 * 19,
                        right.width.saturating_sub(31),
                        19,
                    ),
                    Counter::ALL[counter].name,
                    Command::SelectPending(index),
                );
            }
            add(
                at(
                    left,
                    left.width as i32 - 86,
                    left.height as i32 - 28,
                    73,
                    20,
                ),
                "Add >>",
                Command::StageCounter,
            );
            add(
                at(right, 15, right.height as i32 - 28, 78, 20),
                "Remove <<",
                Command::RemovePending,
            );
            add(
                at(dialog, 18, bottom, 140, 20),
                "Show description",
                Command::Description,
            );
            add(at(dialog, controls, bottom, 75, 20), "Help", Command::Help);
            add(
                at(dialog, controls + 81, bottom, 75, 20),
                "OK",
                Command::AcceptCounters,
            );
            add(
                at(dialog, controls + 162, bottom, 75, 20),
                "Cancel",
                Command::CancelCounters,
            );
            return buttons;
        }
        add(
            at(body, 54, 23, 24, 23),
            "Console Tree",
            Command::ToggleTree,
        );
        add(at(body, 82, 23, 24, 23), "Help", Command::Help);
        if self.tree {
            add(
                at(tree, 1, 1, tree.width.saturating_sub(2), 19),
                "Performance",
                Command::Overview,
            );
            add(
                at(tree, 33, 40, tree.width.saturating_sub(34), 19),
                "Performance Monitor",
                Command::Graph,
            );
        }
        if self.graph {
            add(
                at(content, 94, 1, 23, 24),
                "Add Counters",
                Command::AddCounters,
            );
            add(
                at(content, 117, 1, 23, 24),
                "Delete",
                Command::RemoveCounter,
            );
            add(
                at(content, 272, 1, 23, 24),
                "Freeze Display",
                Command::Pause(true),
            );
            add(
                at(content, 295, 1, 23, 24),
                "Update Display",
                Command::Pause(false),
            );
            let legend = Self::legend(content);
            for (index, series) in self.series.iter().take(3).enumerate() {
                let y = 22 + index as i32 * 13;
                add(
                    at(legend, 1, y, legend.width.saturating_sub(2), 13),
                    Counter::ALL[series.counter].name,
                    Command::Select(index),
                );
                add(
                    at(legend, 4, y, 15, 13),
                    "Show",
                    Command::ShowCounter(index),
                );
            }
        } else {
            add(
                at(content, 65, 231, content.width.saturating_sub(82), 21),
                "Open Resource Monitor",
                Command::OpenResourceMonitor,
            );
        }
        buttons
    }

    pub fn draw(&self, frame: &mut Surface, body: Rect, font: &FontLib) {
        let (tree, content) = self.layout(body);
        frame.blend_rect(body, FACE);
        frame.blend_rect(at(body, 0, 0, body.width, 45), 0xffe5ebf6);
        for (name, x) in [
            ("File", 7),
            ("Action", 52),
            ("View", 101),
            ("Window", 146),
            ("Help", 209),
        ] {
            text(frame, font, name, at(body, x, 2, 60, 19));
        }
        super::icons::draw(frame, AppId::PerformanceMonitor, at(body, 58, 26, 16, 16));
        text(frame, font, "?", at(body, 90, 26, 17, 19));
        text(
            frame,
            font,
            "Ready",
            at(body, 3, body.height as i32 - 19, 100, 16),
        );
        if self.tree {
            panel(frame, tree, PAPER);
            super::icons::draw(frame, AppId::PerformanceMonitor, at(tree, 5, 3, 16, 16));
            for (row, (x, title, selected)) in [
                (25, "Performance", !self.graph),
                (26, "Monitoring Tools", false),
                (39, "Performance Monitor", self.graph),
                (26, "Data Collector Sets", false),
                (26, "Reports", false),
            ]
            .into_iter()
            .enumerate()
            {
                let bounds = at(
                    tree,
                    x,
                    3 + row as i32 * 20,
                    tree.width.saturating_sub(x as u32 + 1),
                    19,
                );
                if selected {
                    frame.blend_rect(bounds, SELECTED);
                }
                text(frame, font, title, bounds);
            }
        }
        panel(frame, content, if self.graph { FACE } else { PAPER });
        if self.graph {
            self.draw_graph(frame, content, font);
        } else {
            self.draw_overview(frame, content, font);
        }
        if let Some(dialog) = &self.add {
            self.draw_add(frame, body, font, dialog);
        }
    }

    fn draw_overview(&self, frame: &mut Surface, content: Rect, font: &FontLib) {
        let heading = at(content, 11, 11, content.width.saturating_sub(39), 24);
        let section = at(heading, 0, 24, heading.width, 223);
        panel(frame, heading, PAPER);
        frame.blend_rect(section, FACE);
        text(
            frame,
            font,
            "Performance Monitor Overview",
            at(heading, 5, 3, heading.width.saturating_sub(10), 20),
        );
        super::icons::draw(
            frame,
            AppId::PerformanceMonitor,
            at(section, 10, 10, 32, 32),
        );
        let instructions = [
            (13, "Use Performance Monitor to view performance data in real time or from a log file. Create Data Collector Sets to configure and schedule performance counter, event trace, and configuration data collection so that you can analyze results and view reports."),
            (77, "To get started, expand Monitoring Tools and click Performance Monitor, or expand Data Collector Sets or Reports."),
            (125, "Use Resource Monitor to view detailed real-time information about the CPU, disk, network, and memory resources used by the operating system, services, and running applications."),
        ];
        let width = section.width.saturating_sub(62);
        for (y, paragraph) in instructions {
            wrapped_label(
                font,
                frame,
                paragraph,
                at(section, 54, y, width, 58),
                INK,
                12,
                15,
            );
        }
        label(
            font,
            frame,
            "Open Resource Monitor",
            at(content, 65, 234, width, 20),
            0xff0000ee,
            12,
        );
        let summary = at(content, 11, 268, heading.width, 24);
        panel(frame, summary, PAPER);
        text(
            frame,
            font,
            "System Summary",
            at(summary, 5, 3, heading.width.saturating_sub(10), 20),
        );
        frame.blend_rect(
            at(
                summary,
                11,
                35,
                summary.width.saturating_sub(22),
                content.height.saturating_sub(309),
            ),
            FACE,
        );
    }

    fn draw_graph(&self, frame: &mut Surface, content: Rect, font: &FontLib) {
        let toolbar = at(content, 1, 1, content.width.saturating_sub(2), 28);
        panel(frame, toolbar, FACE);
        let previous_clip = frame.drawing_bounds();
        if let Some(clip) = previous_clip.intersection(&toolbar) {
            frame.set_draw_clip(Some(clip));
            blit_rgba(frame, CHART_TOOLBAR, 347 * 4, at(toolbar, 2, 3, 347, 20));
            frame.set_draw_clip(Some(previous_clip));
        }
        if content.width < 180 || content.height < 215 {
            return;
        }
        let plot = at(content, 47, 51, content.width - 87, content.height - 212);
        if plot.height < 3 {
            return;
        }
        panel(frame, plot, PAPER);
        for value in (0..=100).step_by(20) {
            let y = (100 - value) * (plot.height - 1) / 100;
            let x = match value {
                100 => -24,
                0 => -10,
                _ => -17,
            };
            text(
                frame,
                font,
                &format!("{value}"),
                at(plot, x, y as i32 - 7, 25, 16),
            );
        }
        let first = self
            .series
            .iter()
            .filter_map(|series| series.history.front())
            .map(|sample| sample.0)
            .min()
            .unwrap_or(0);
        let last = self
            .series
            .iter()
            .filter_map(|series| series.history.back())
            .map(|sample| sample.0)
            .max()
            .unwrap_or(0);
        let start = first.max(last.saturating_sub(HISTORY_SECONDS - 1));
        for series in self.series.iter().filter(|series| series.visible) {
            series.draw(frame, plot, start);
        }
        let stats = at(
            content,
            135,
            content.height as i32 - 128,
            content.width.saturating_sub(147),
            41,
        );
        let summary = self.series.get(self.selected).and_then(Series::summary);
        let width = stats.width / 3;
        for (index, name) in ["Last", "Average", "Minimum", "Maximum", "Duration"]
            .into_iter()
            .enumerate()
        {
            let column = if index < 3 { index } else { index - 2 };
            let x = (column as u32 * width) as i32;
            let y = if index < 3 { 0 } else { 21 };
            let caption = 58;
            text(
                frame,
                font,
                name,
                at(stats, x, y + 2, width.min(caption), 18),
            );
            if width > caption + 4 {
                let field = at(stats, x + caption as i32, y, width - caption - 4, 19);
                panel(frame, field, FACE);
                let value = if index == 4 {
                    format!("{}:{:02}", HISTORY_SECONDS / 60, HISTORY_SECONDS % 60)
                } else {
                    summary
                        .map(|values| format!("{:.3}", values[index]))
                        .unwrap_or_default()
                };
                text(
                    frame,
                    font,
                    &value,
                    at(field, 4, 1, field.width.saturating_sub(8), 17),
                );
            }
        }
        let table = Self::legend(content);
        panel(frame, table, PAPER);
        let columns = [
            ("Show", 46),
            ("Color", 45),
            ("Scale", 45),
            ("Counter", 114),
            ("Instance", 57),
            ("Parent", 56),
            ("Object", 127),
            ("Computer", 91),
        ];
        let mut x = 1;
        for (index, (heading, width)) in columns.into_iter().enumerate() {
            let width = width.min(table.width.saturating_sub(x as u32 + 1));
            if width == 0 {
                break;
            }
            panel(frame, at(table, x, 1, width, 21), FACE);
            text(
                frame,
                font,
                heading,
                at(table, x + 4, 4, width.saturating_sub(5), 16),
            );
            for (row, series) in self.series.iter().take(3).enumerate() {
                let counter = &Counter::ALL[series.counter];
                let y = 22 + row as i32 * 13;
                if self.selected == row {
                    frame.blend_rect(at(table, x, y, width, 13), SELECTED);
                }
                match index {
                    0 if width >= 13 => {
                        checkbox(frame, at(table, x + 4, y + 1, 11, 11), series.visible)
                    }
                    1 => frame.fill_rect(
                        table.x + x + 5,
                        table.y + y + 6,
                        width.saturating_sub(11),
                        1,
                        counter.color,
                    ),
                    2..=7 => {
                        let value = [
                            "1.0",
                            counter.name,
                            counter.instance,
                            "---",
                            counter.object,
                            "\\\\NT61",
                        ][index - 2];
                        text(
                            frame,
                            font,
                            value,
                            at(table, x + 4, y, width.saturating_sub(5), 13),
                        );
                    }
                    _ => {}
                }
            }
            x += width as i32;
        }
    }

    fn draw_add(&self, frame: &mut Surface, body: Rect, font: &FontLib, state: &AddCounters) {
        let (dialog, left, right) = dialog_layout(body);
        frame.shadow_rect(dialog, 4);
        panel(frame, dialog, 0xffb0c8e0);
        frame.blend_rect(
            at(
                dialog,
                6,
                28,
                dialog.width.saturating_sub(12),
                dialog.height.saturating_sub(34),
            ),
            FACE,
        );
        text(frame, font, "Add Counters", at(dialog, 11, 9, 200, 20));
        for (group, heading) in [(left, "Available counters"), (right, "Added counters")] {
            frame.stroke_rounded_rect(group, 2, 1, 0xffc4cbd0);
            let heading_width = if group == left { 112 } else { 96 };
            let caption = at(group, 9, -7, heading_width, 16);
            frame.blend_rect(caption, FACE);
            text(frame, font, heading, caption);
        }
        let list_width = left.width.saturating_sub(24);
        text(
            frame,
            font,
            "Select counters from computer:",
            at(left, 12, 13, list_width, 18),
        );
        let computer = at(left, 12, 31, list_width, 20);
        panel(frame, computer, PAPER);
        text(
            frame,
            font,
            "<Local computer>",
            at(computer, 4, 2, list_width.saturating_sub(8), 16),
        );
        let available = at(left, 12, 57, list_width, 148);
        panel(frame, available, PAPER);
        for (index, counter) in Counter::ALL.iter().enumerate() {
            let row = at(
                left,
                13,
                65 + index as i32 * 20,
                list_width.saturating_sub(2),
                20,
            );
            if state.available == index {
                frame.blend_rect(row, SELECTED);
            }
            text(
                frame,
                font,
                &format!("{}\\{}", counter.object, counter.name),
                at(row, 5, 2, row.width.saturating_sub(10), 17),
            );
        }
        text(
            frame,
            font,
            "Instances of selected object:",
            at(left, 12, 211, list_width, 18),
        );
        let instances = at(left, 12, 229, list_width, 83);
        panel(frame, instances, PAPER);
        let counter = &Counter::ALL[state.available];
        if counter.instance != "---" {
            let row = at(instances, 1, 1, list_width.saturating_sub(2), 17);
            frame.blend_rect(row, SELECTED);
            text(
                frame,
                font,
                counter.instance,
                at(row, 4, 1, row.width.saturating_sub(8), 16),
            );
        }
        if state.description {
            wrapped_label(
                font,
                frame,
                counter.description,
                at(left, 13, 317, list_width, 41),
                INK,
                12,
                14,
            );
        }
        let added = at(
            right,
            14,
            24,
            right.width.saturating_sub(28),
            right.height.saturating_sub(61),
        );
        panel(frame, added, PAPER);
        frame.blend_rect(at(added, 1, 1, added.width.saturating_sub(2), 19), FACE);
        text(
            frame,
            font,
            "Counter              Parent     Instance    Computer",
            at(added, 5, 3, added.width.saturating_sub(10), 17),
        );
        for (index, &counter) in state.pending.iter().enumerate() {
            let row = at(
                right,
                15,
                44 + index as i32 * 19,
                added.width.saturating_sub(2),
                19,
            );
            if state.selected == index {
                frame.blend_rect(row, SELECTED);
            }
            let counter = &Counter::ALL[counter];
            text(frame, font, counter.name, at(row, 5, 2, 136, 16));
            text(frame, font, "---", at(row, 143, 2, 39, 16));
            text(frame, font, counter.instance, at(row, 184, 2, 64, 16));
            text(
                frame,
                font,
                "NT61",
                at(row, 249, 2, row.width.saturating_sub(253), 16),
            );
        }
        for button in self.buttons(body) {
            let bounds = button.bounds;
            let ViewCommand::Performance(command) = button.command else {
                continue;
            };
            let disabled = match command {
                Command::AcceptCounters | Command::RemovePending => state.pending.is_empty(),
                Command::StageCounter => {
                    state.pending.contains(&state.available)
                        || self
                            .series
                            .iter()
                            .any(|series| series.counter == state.available)
                }
                Command::Description => {
                    checkbox(frame, at(bounds, 0, 2, 12, 12), state.description);
                    text(frame, font, &button.label, at(bounds, 17, 1, 120, 19));
                    continue;
                }
                Command::ChooseCounter(_) | Command::SelectPending(_) => continue,
                _ => false,
            };
            let close = command == Command::CancelCounters && button.label == "Close";
            panel(frame, bounds, if close { 0xffc9573b } else { 0xffe9e9e9 });
            let title = if close { "×" } else { &button.label };
            let text_width = font.measure(title, 12).map_or(0, |layout| layout.width);
            let inset = bounds.width.saturating_sub(text_width) / 2;
            label(
                font,
                frame,
                title,
                at(
                    bounds,
                    inset as i32,
                    2,
                    bounds.width.saturating_sub(inset),
                    16,
                ),
                if close {
                    PAPER
                } else if disabled {
                    0xff777777
                } else {
                    INK
                },
                12,
            );
        }
    }
}
