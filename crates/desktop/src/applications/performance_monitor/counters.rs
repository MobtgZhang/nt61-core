use super::{at, Sample};
use crate::graphics::{Rect, Surface};
use alloc::collections::VecDeque;

pub(super) const HISTORY_SECONDS: u64 = 100;

pub(super) struct Counter {
    pub object: &'static str,
    pub name: &'static str,
    pub instance: &'static str,
    pub description: &'static str,
    pub color: u32,
    read: fn(&Sample, Option<&Sample>) -> Option<u32>,
}

impl Counter {
    pub const ALL: [Self; 3] = [
        Self {
            object: "Processor Information",
            name: "% Processor Time",
            instance: "_Total",
            description: "The percentage of elapsed time that the processor spends executing a non-idle thread.",
            color: 0xffff0000,
            read: |sample, previous| {
                let previous = previous?;
                let total = sample.ticks.checked_sub(previous.ticks)?;
                let idle = sample.idle.checked_sub(previous.idle)?;
                let busy = total.checked_sub(idle)?;
                (total != 0).then(|| (busy as u128 * 100_000 / total as u128) as u32)
            },
        },
        Self {
            object: "Processor Information",
            name: "% Idle Time",
            instance: "_Total",
            description: "The percentage of time the processor is idle during the sample interval.",
            color: 0xff00a900,
            read: |sample, previous| {
                let previous = previous?;
                let total = sample.ticks.checked_sub(previous.ticks)?;
                let idle = sample.idle.checked_sub(previous.idle)?;
                (total != 0 && idle <= total).then(|| (idle as u128 * 100_000 / total as u128) as u32)
            },
        },
        Self {
            object: "Memory",
            name: "Available MBytes",
            instance: "---",
            description: "The amount of physical memory, in megabytes, available for allocation.",
            color: 0xff0000e0,
            read: |sample, _| Some((sample.available / (1024 * 1024)).saturating_mul(1000).min(u32::MAX as u64) as u32),
        },
    ];
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Series {
    pub counter: usize,
    pub visible: bool,
    pub history: VecDeque<(u64, u32)>,
}

impl Series {
    pub fn new(counter: usize) -> Self {
        Self {
            counter,
            visible: true,
            history: VecDeque::new(),
        }
    }

    pub fn clear(&mut self) {
        self.history.clear();
    }

    pub fn observe(&mut self, sample: &Sample, previous: Option<&Sample>) {
        let second = sample.uptime / 1000;
        if let Some(value) = (Counter::ALL[self.counter].read)(sample, previous) {
            self.history.push_back((second, value));
        }
        while self
            .history
            .front()
            .is_some_and(|(time, _)| second.saturating_sub(*time) >= HISTORY_SECONDS)
        {
            self.history.pop_front();
        }
    }

    pub fn summary(&self) -> Option<[f64; 4]> {
        let &(_, last) = self.history.back()?;
        let mut minimum = last;
        let mut maximum = last;
        let mut sum = 0;
        for &(_, value) in &self.history {
            minimum = minimum.min(value);
            maximum = maximum.max(value);
            sum += u64::from(value);
        }
        Some([
            last as f64 / 1000.0,
            sum as f64 / (self.history.len() as f64 * 1000.0),
            minimum as f64 / 1000.0,
            maximum as f64 / 1000.0,
        ])
    }

    pub fn draw(&self, frame: &mut Surface, plot: Rect, start: u64) {
        let plot = at(plot, 1, 1, plot.width - 2, plot.height - 2);
        let color = Counter::ALL[self.counter].color;
        let mut previous: Option<(i32, i32)> = None;
        for &(time, value) in &self.history {
            let column = time.saturating_sub(start).min(HISTORY_SECONDS - 1) as u32;
            let x = plot.x + (column * (plot.width - 1) / (HISTORY_SECONDS as u32 - 1)) as i32;
            let y = plot.y + ((100_000 - value.min(100_000)) * (plot.height - 1) / 100_000) as i32;
            if let Some((old_x, old_y)) = previous {
                let width = (x - old_x).max(1);
                for dx in 0..width {
                    let start_y = old_y + (y - old_y) * dx / width;
                    let end_y = old_y + (y - old_y) * (dx + 1) / width;
                    frame.fill_rect(
                        old_x + dx,
                        start_y.min(end_y),
                        1,
                        start_y.abs_diff(end_y) + 1,
                        color,
                    );
                }
            }
            frame.fill_rect(x, y, 1, 1, color);
            previous = Some((x, y));
        }
    }
}
