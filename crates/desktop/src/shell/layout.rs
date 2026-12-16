//! Shared geometry for shell painting, pointer routing and popup dismissal.
use super::{Flyout, START_BUTTON_WIDTH};
use crate::graphics::Rect;

include!(concat!(env!("OUT_DIR"), "/shell_metrics.rs"));
pub const NOTIFICATION_AREA_WIDTH: u32 = TRAY_WIDTH + CLOCK_WIDTH + SHOW_DESKTOP_WIDTH;
pub const TRAY_SLOT_WIDTH: u32 = 24;
pub const PINNED_WIDTH: u32 = 56;

#[derive(Clone, Copy, Debug)]
pub struct ShellLayout {
    pub width: u32,
    pub height: u32,
}

impl ShellLayout {
    pub fn new(width: u32, height: u32) -> Self {
        Self { width, height }
    }
    pub fn taskbar_top(self) -> i32 {
        self.height.saturating_sub(TASKBAR_HEIGHT) as i32
    }
    pub fn start_orb(self) -> Rect {
        // The asset includes transparent glow around the disc. Center the whole
        // canvas so the solid disc fits the taskbar without clipping its bottom.
        let size = START_ORB_SIZE + 2 * START_ORB_GLOW_RADIUS;
        Rect::new(
            (START_BUTTON_WIDTH as i32 - size as i32) / 2,
            self.taskbar_top() + (TASKBAR_HEIGHT as i32 - size as i32) / 2,
            size,
            size,
        )
    }
    pub fn tray_left(self) -> i32 {
        self.width.saturating_sub(NOTIFICATION_AREA_WIDTH) as i32
    }
    // Overflow, Action Center, network, volume, then the separate clock/peek strip.
    pub fn tray(self, index: u32) -> Rect {
        Rect::new(
            self.tray_left() + 10 + index as i32 * TRAY_SLOT_WIDTH as i32,
            self.taskbar_top() + 2,
            TRAY_SLOT_WIDTH,
            TASKBAR_HEIGHT - 3,
        )
    }
    pub fn clock(self) -> Rect {
        Rect::new(
            self.width.saturating_sub(SHOW_DESKTOP_WIDTH + CLOCK_WIDTH) as i32,
            self.taskbar_top() + 1,
            CLOCK_WIDTH,
            TASKBAR_HEIGHT - 1,
        )
    }
    pub fn peek(self) -> Rect {
        Rect::new(
            self.width.saturating_sub(SHOW_DESKTOP_WIDTH) as i32,
            self.taskbar_top(),
            SHOW_DESKTOP_WIDTH,
            TASKBAR_HEIGHT,
        )
    }
    pub fn pinned(self) -> Rect {
        Rect::new(
            START_BUTTON_WIDTH as i32 + 4,
            self.taskbar_top() + 1,
            PINNED_WIDTH - 4,
            TASKBAR_HEIGHT - 2,
        )
    }
    pub fn window_button(self, index: usize, count: usize) -> Rect {
        let left = super::taskbar_program_x(0);
        let available = self.width.saturating_sub(NOTIFICATION_AREA_WIDTH + left);
        let step =
            (available / count.max(1) as u32).min(PROGRAM_BUTTON_WIDTH + super::PROGRAM_BUTTON_GAP);
        Rect::new(
            (left + index as u32 * step) as i32,
            self.taskbar_top() + 1,
            step.saturating_sub(super::PROGRAM_BUTTON_GAP).max(1),
            TASKBAR_HEIGHT - 2,
        )
    }
    pub fn start(self) -> Rect {
        let width = START_MENU_WIDTH.min(self.width.saturating_sub(4));
        let height = START_MENU_HEIGHT.min(self.height.saturating_sub(TASKBAR_HEIGHT + 12));
        Rect::new(0, self.taskbar_top() - height as i32, width, height)
    }
    pub fn left_width(self) -> u32 {
        START_LEFT_WIDTH.min(self.start().width * START_LEFT_WIDTH / START_MENU_WIDTH)
    }
    pub fn program_pane(self) -> Rect {
        let s = self.start();
        Rect::new(
            8,
            s.y + 8,
            self.left_width().saturating_sub(7),
            s.height.saturating_sub(16),
        )
    }
    pub fn start_bounds(self, task_list: bool) -> Rect {
        let mut bounds = self.start();
        if task_list {
            bounds.width = (bounds.width + 80).min(self.width.saturating_sub(4));
        }
        bounds
    }
    pub fn start_task(self, index: usize) -> Rect {
        let bounds = self.start_bounds(true);
        Rect::new(
            self.left_width() as i32 + 13, bounds.y + 34 + index as i32 * 22,
            bounds.width.saturating_sub(self.left_width() + 23), 22,
        )
    }
    pub fn program_rows(self, compact: bool) -> usize {
        if compact {
            (self.start().height.saturating_sub(103) / 19).max(1) as usize
        } else {
            9
        }
    }
    pub fn program(self, index: usize, compact: bool) -> Rect {
        let s = self.start();
        let row = if compact { 19 } else { START_ITEM_HEIGHT.min(s.height.saturating_sub(93) / 9) };
        Rect::new(
            s.x + 10,
            s.y + 9 + index as i32 * row as i32,
            self.left_width().saturating_sub(16),
            row,
        )
    }
    pub fn link(self, index: usize) -> Rect {
        let s = self.start();
        let top = s.height.min(485) * 74 / 485;
        let row = 35.min(s.height.saturating_sub(top + 61) / 10);
        Rect::new(
            s.x + self.left_width() as i32 + 8,
            s.y + top as i32 + index as i32 * row as i32 + if index >= 6 { 6 } else if index >= 4 { 3 } else { 0 },
            s.width.saturating_sub(self.left_width() + 16),
            row,
        )
    }
    pub fn program_scrollbar(self) -> Rect {
        let pane = self.program_pane();
        Rect::new(
            pane.x + pane.width as i32 - 17,
            pane.y + 2,
            15,
            self.program_rows(true) as u32 * 19,
        )
    }
    pub fn program_scroll_arrow(self, next: bool) -> Rect {
        let track = self.program_scrollbar();
        Rect::new(track.x, track.y + if next { track.height as i32 - 15 } else { 0 }, track.width, 15)
    }
    pub fn program_scroll_track(self) -> Rect {
        let bar = self.program_scrollbar();
        Rect::new(bar.x, bar.y + 15, bar.width, bar.height.saturating_sub(30))
    }
    pub fn program_scroll_thumb(self, rows: usize, count: usize, offset: usize) -> Rect {
        let track = self.program_scroll_track();
        let height = (track.height * rows as u32 / count.max(1) as u32).clamp(16.min(track.height), track.height);
        let travel = (track.height - height) as usize;
        let y = track.y + (travel * offset / count.saturating_sub(rows).max(1)) as i32;
        Rect::new(track.x + 1, y, track.width - 2, height)
    }
    pub fn all_programs(self) -> Rect {
        let s = self.start();
        Rect::new(
            s.x + 10,
            self.taskbar_top() - START_ALL_PROGRAMS_BOTTOM_OFFSET as i32,
            self.left_width().saturating_sub(16),
            30,
        )
    }
    pub fn search(self) -> Rect {
        let s = self.start();
        Rect::new(
            s.x + 21,
            self.taskbar_top() - START_POWER_BOTTOM_OFFSET as i32,
            self.left_width().saturating_sub(37),
            SEARCH_HEIGHT,
        )
    }
    pub fn shutdown(self) -> Rect {
        let s = self.start();
        Rect::new(
            s.x + self.left_width() as i32 + 8,
            self.taskbar_top() - START_POWER_BOTTOM_OFFSET as i32,
            POWER_BUTTON_WIDTH.min(
                s.width
                    .saturating_sub(self.left_width() + 16 + POWER_ARROW_WIDTH),
            ),
            POWER_BUTTON_HEIGHT,
        )
    }
    pub fn power_arrow(self) -> Rect {
        let b = self.shutdown();
        Rect::new(b.x + b.width as i32, b.y, POWER_ARROW_WIDTH, b.height)
    }
    pub fn flyout(self, kind: Flyout) -> Rect {
        let (width, height, anchor) = match kind {
            Flyout::Overflow => (220, 148, self.tray(0)),
            Flyout::ActionCenter => (320, 208, self.tray(1)),
            Flyout::Network => (300, 208, self.tray(2)),
            Flyout::Volume => (160, 264, self.tray(3)),
            Flyout::Clock => (310, 316, self.clock()),
            Flyout::Power => (112, 136, self.power_arrow()),
        };
        let width = width.min(self.width);
        let height = height.min(self.height.saturating_sub(TASKBAR_HEIGHT + 4));
        let x = if kind == Flyout::Power {
            anchor.x + anchor.width as i32
        } else {
            anchor.x + anchor.width as i32 / 2 - width as i32 / 2
        };
        let y = if kind == Flyout::Power {
            anchor.y + anchor.height as i32 - height as i32
        } else {
            self.taskbar_top() - height as i32 - 4
        };
        Rect::new(
            x.clamp(0, self.width.saturating_sub(width) as i32),
            y.clamp(
                0,
                self.height.saturating_sub(height + TASKBAR_HEIGHT) as i32,
            ),
            width,
            height,
        )
    }
    pub fn start_power_row(self, index: usize) -> Rect {
        let bounds = self.flyout(Flyout::Power);
        Rect::new(bounds.x + 3, bounds.y + 1 + index as i32 * 20
            + if index >= 4 { 14 } else if index >= 3 { 7 } else { 0 },
            bounds.width.saturating_sub(6), 20)
    }
    pub fn volume_track(self) -> Rect {
        let b = self.flyout(Flyout::Volume);
        Rect::new(
            b.x + b.width as i32 / 2 - 10,
            b.y + 50,
            20,
            b.height.saturating_sub(124),
        )
    }
    pub fn flyout_footer(self, kind: Flyout) -> Rect {
        let b = self.flyout(kind);
        Rect::new(
            b.x + 8,
            b.y + b.height as i32 - 34,
            b.width.saturating_sub(16),
            26,
        )
    }
}
