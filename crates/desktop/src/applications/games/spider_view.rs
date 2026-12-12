use super::{
    cards::{Card, Patience, Place, Position},
    spider::{Flight, Motion, Step},
    spider_art::{card, felt},
    view::Text,
    Board, Game,
};
use crate::graphics::{Rect, Surface};
use alloc::format;

const MENU_HEIGHT: u32 = 23;
const STATUS_HEIGHT: u32 = 23;
const INK: u32 = 0xff172a36;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Menu {
    Game,
    Help,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Dialog {
    Options,
    Help,
    EmptyColumn,
    NoMoves,
    Won,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Drag {
    from: Place,
    origin: (i32, i32),
    offset: (i32, i32),
    returning: Option<u64>,
    initial_offset: (i32, i32),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Interaction {
    pub animations: bool,
    drag: Option<Drag>,
    menu: Option<Menu>,
    dialog: Option<Dialog>,
    hint: Option<((Place, Place), u64)>,
    now: u64,
    undo_queued: bool,
}

impl Default for Interaction {
    fn default() -> Self {
        Self {
            animations: true,
            drag: None,
            menu: None,
            dialog: None,
            hint: None,
            now: 0,
            undo_queued: false,
        }
    }
}

impl Interaction {
    pub fn clear(&mut self) {
        self.drag = None;
        self.menu = None;
        self.dialog = None;
        self.hint = None;
        self.undo_queued = false;
    }

    pub fn captures_pointer(&self) -> bool {
        self.drag.is_some_and(|drag| drag.returning.is_none())
    }
}

#[derive(Clone, Copy)]
enum Command {
    New,
    Restart,
    Undo,
    Hint,
    Options,
    Help,
}

const GAME_MENU: [(&str, &str, Command); 5] = [
    ("New Game", "F2", Command::New),
    ("Restart Game", "", Command::Restart),
    ("Undo", "Ctrl+Z", Command::Undo),
    ("Hint", "H", Command::Hint),
    ("Options", "", Command::Options),
];
const HELP_MENU: [(&str, &str, Command); 1] = [("View Help", "", Command::Help)];

fn menu_items(menu: Menu) -> &'static [(&'static str, &'static str, Command)] {
    match menu {
        Menu::Game => &GAME_MENU,
        Menu::Help => &HELP_MENU,
    }
}

fn patience(board: &mut Board) -> &mut Patience {
    let Board::Patience(p) = board else {
        unreachable!()
    };
    p
}

pub(super) fn tick(game: &mut Game, now: u64) -> bool {
    let ui = &mut game.spider;
    ui.now = now;
    let p = patience(&mut game.board);
    let mut changed = false;
    if let Some(motion) = &mut p.motion {
        changed |= motion.tick(now);
        if motion.frame().is_none() {
            p.motion = None;
            if core::mem::take(&mut ui.undo_queued) {
                p.undo();
                if let Some(motion) = &mut p.motion {
                    motion.tick(now);
                }
            } else if p.won() {
                ui.dialog = Some(Dialog::Won);
            }
        }
    }
    if let Some(drag) = &mut ui.drag {
        if let Some(start) = drag.returning {
            let elapsed = now.saturating_sub(start).min(155);
            let offset = (
                interpolate(drag.initial_offset.0, 0, elapsed, 155),
                interpolate(drag.initial_offset.1, 0, elapsed, 155),
            );
            changed |= offset != drag.offset;
            drag.offset = offset;
            if elapsed == 155 {
                ui.drag = None;
                changed = true;
            }
        }
    }
    if ui.hint.is_some_and(|(_, until)| now >= until) {
        ui.hint = None;
        changed = true;
    }
    changed
}

fn command(game: &mut Game, action: Command) {
    let p = patience(&mut game.board);
    game.spider.menu = None;
    game.spider.drag = None;
    game.spider.hint = None;
    match action {
        Command::New => game.redeal(false),
        Command::Restart => game.redeal(true),
        Command::Undo if p.can_undo() => {
            game.spider.dialog = None;
            if p.motion.is_some() {
                game.spider.undo_queued = true;
            } else {
                p.undo();
                finish_action(p, &mut game.spider);
            }
        }
        Command::Hint if p.motion.is_none() => {
            if let Some(pair) = p.spider_hint() {
                game.spider.hint = Some((pair, game.spider.now.saturating_add(1800)));
            } else if !p.position.stock.is_empty()
                && p.position
                    .columns
                    .iter()
                    .all(|column| !column.cards.is_empty())
            {
                game.spider.hint = Some((
                    (Place::Stock, Place::Stock),
                    game.spider.now.saturating_add(1800),
                ));
            } else {
                game.spider.dialog = Some(Dialog::NoMoves);
            }
        }
        Command::Options => game.spider.dialog = Some(Dialog::Options),
        Command::Help => game.spider.dialog = Some(Dialog::Help),
        _ => {}
    }
}

fn finish_action(p: &mut Patience, ui: &mut Interaction) {
    if !ui.animations {
        p.motion = None;
        if core::mem::take(&mut ui.undo_queued) {
            p.undo();
            p.motion = None;
        }
    }
    if p.motion.is_none() && p.won() {
        ui.dialog = Some(Dialog::Won);
    }
}

pub(super) fn key(game: &mut Game, key: u8) {
    if key == 27 {
        game.spider.clear();
        patience(&mut game.board).selected = None;
        return;
    }
    if game.spider.dialog.is_some() && !matches!(key, 26 | b'n' | b'N') {
        if matches!(key, 10 | 13) {
            game.spider.dialog = None;
        }
        return;
    }
    match key {
        b'n' | b'N' | 14 | super::super::explorer::input::RENAME => command(game, Command::New),
        b'h' | b'H' | super::super::explorer::input::FIND_NEXT => command(game, Command::Hint),
        super::super::explorer::input::HELP => command(game, Command::Help),
        26 => command(game, Command::Undo),
        _ => {}
    }
}

#[derive(Clone, Copy)]
struct Layout {
    field: Rect,
    x: i32,
    step: u32,
    w: u32,
    h: u32,
}

impl Layout {
    fn new(body: Rect) -> Self {
        let field = Rect::new(
            body.x,
            body.y + MENU_HEIGHT as i32,
            body.width,
            body.height.saturating_sub(MENU_HEIGHT + STATUS_HEIGHT),
        );
        let step = (field.width.saturating_sub(26) / 10)
            .min(118)
            .min((field.height / 3) * 5 / 7 + 8);
        let w = step.saturating_sub((step / 9).max(4));
        let h = w * 7 / 5;
        let x = field.x + field.width.saturating_sub(step * 9 + w) as i32 / 2;
        Self {
            field,
            x,
            step,
            w,
            h,
        }
    }

    fn bottom(self) -> i32 {
        self.field.y + self.field.height.saturating_sub(self.h + 12) as i32
    }

    fn slot(self, place: Place, position: &Position) -> Rect {
        let (x, y) = match place {
            Place::Column(i, at) => {
                let pile = &position.columns[i];
                let down = (self.h * 12 / 100).max(3);
                let up = (self.h * 27 / 100).max(6);
                let available = self.field.height.saturating_sub(self.h * 2 + 36);
                let covered = pile.cards.len().saturating_sub(1);
                let hidden = covered.min(pile.hidden);
                let total = hidden as u32 * down + (covered - hidden) as u32 * up;
                let face_down = at.min(pile.hidden) as u32;
                let desired = face_down * down + (at as u32 - face_down) * up;
                let y = desired * available.min(total) / total.max(1);
                (
                    self.x + (i as u32 * self.step) as i32,
                    self.field.y + 12 + y as i32,
                )
            }
            Place::Stock => (self.x + (9 * self.step) as i32, self.bottom()),
            Place::Foundation(i) => (
                self.x + (i as u32 * (self.w / 4).max(2)) as i32,
                self.bottom(),
            ),
            _ => unreachable!(),
        };
        Rect::new(x, y, self.w, self.h)
    }

    fn stock(self, position: &Position) -> Rect {
        let card = self.slot(Place::Stock, position);
        let fan = (self.w / 5) * (position.stock.len() as u32 / 10).saturating_sub(1).min(4);
        Rect::new(card.x - fan as i32, card.y, card.width + fan, card.height)
    }

    fn hit(self, p: &Patience, x: i32, y: i32) -> Option<Place> {
        if self.stock(&p.position).contains(x, y) && !p.position.stock.is_empty() {
            return Some(Place::Stock);
        }
        for (i, pile) in p.position.columns.iter().enumerate() {
            for j in (0..pile.cards.len().max(1)).rev() {
                let place = Place::Column(i, j);
                if self.slot(place, &p.position).contains(x, y) {
                    return Some(place);
                }
            }
        }
        None
    }
}

fn menu_button(b: Rect, menu: Menu) -> Rect {
    Rect::new(
        b.x + if menu == Menu::Game { 2 } else { 48 },
        b.y + 1,
        45,
        20,
    )
}

fn popup(b: Rect, menu: Menu) -> Rect {
    Rect::new(
        menu_button(b, menu).x,
        b.y + MENU_HEIGHT as i32 - 1,
        b.width.min(190),
        menu_items(menu).len() as u32 * 24 + 4,
    )
}

fn dialog_bounds(b: Rect) -> Rect {
    let width = b.width.saturating_sub(12).min(342);
    let height = b.height.saturating_sub(12).min(208);
    Rect::new(
        b.x + (b.width - width) as i32 / 2,
        b.y + (b.height - height) as i32 / 2,
        width,
        height,
    )
}

fn dialog_row(b: Rect, index: u32) -> Rect {
    Rect::new(
        b.x + 15,
        b.y + 43 + (index * 27) as i32,
        b.width.saturating_sub(30),
        25,
    )
}

fn dialog_button(b: Rect) -> Rect {
    Rect::new(
        b.x + b.width.saturating_sub(90) as i32,
        b.y + b.height.saturating_sub(36) as i32,
        74,
        24,
    )
}

pub(super) fn pointer(
    game: &mut Game,
    body: Rect,
    x: i32,
    y: i32,
    down: bool,
    held: bool,
    right: bool,
) -> bool {
    let (p, ui) = (patience(&mut game.board), &mut game.spider);
    let layout = Layout::new(body);
    if !down {
        let Some(mut drag) = ui.drag.filter(|drag| drag.returning.is_none()) else {
            return false;
        };
        let offset = (
            x.saturating_sub(drag.origin.0),
            y.saturating_sub(drag.origin.1),
        );
        if held {
            if offset == drag.offset {
                return false;
            }
            drag.offset = offset;
            ui.drag = Some(drag);
            return true;
        }
        ui.drag = None;
        let moved = offset.0.unsigned_abs().max(offset.1.unsigned_abs()) >= 4;
        if !moved {
            p.click(drag.from, false);
        } else if let Some(to @ Place::Column(_, _)) = layout.hit(p, x, y).or_else(|| {
            let card = shifted(layout.slot(drag.from, &p.position), offset);
            layout.hit(
                p,
                card.x + card.width as i32 / 2,
                card.y + card.height as i32 / 2,
            )
        }) {
            if p.move_to(drag.from, to) {
                if let Some(motion) = &mut p.motion {
                    motion.drag_offset = offset;
                }
                p.selected = None;
                finish_action(p, ui);
                return true;
            }
        }
        if moved && ui.animations {
            drag.offset = offset;
            drag.initial_offset = offset;
            drag.returning = Some(ui.now);
            ui.drag = Some(drag);
        }
        finish_action(p, ui);
        return true;
    }
    if let Some(dialog) = ui.dialog {
        if right {
            return false;
        }
        let b = dialog_bounds(body);
        if dialog == Dialog::Options {
            if let Some(i) = (0..3).find(|&i| dialog_row(b, i).contains(x, y)) {
                if game.option != i as u8 {
                    game.option = i as u8;
                    game.redeal(false);
                }
                return true;
            }
            if dialog_row(b, 3).contains(x, y) {
                ui.animations = !ui.animations;
                finish_action(p, ui);
                return true;
            }
        }
        if dialog_button(b).contains(x, y) {
            ui.dialog = None;
            if dialog == Dialog::Won {
                command(game, Command::New);
            }
            return true;
        }
        return false;
    }
    if !right {
        for menu in [Menu::Game, Menu::Help] {
            if menu_button(body, menu).contains(x, y) {
                ui.menu = (ui.menu != Some(menu)).then_some(menu);
                return true;
            }
        }
    }
    if let Some(menu) = ui.menu.take() {
        let b = popup(body, menu);
        if !right && b.contains(x, y) {
            if let Some(&(_, _, action)) =
                menu_items(menu).get(((y - b.y - 2).max(0) / 24) as usize)
            {
                command(game, action);
            }
        }
        return true;
    }
    if p.motion.is_some() || p.won() || !layout.field.contains(x, y) {
        return false;
    }
    ui.drag = None;
    ui.hint = None;
    match layout.hit(p, x, y) {
        Some(Place::Stock) if !right => {
            if p.position.columns.iter().any(|pile| pile.cards.is_empty()) {
                ui.dialog = Some(Dialog::EmptyColumn);
            } else {
                p.click(Place::Stock, false);
            }
        }
        Some(to @ Place::Column(_, _)) if !right => {
            if p.selected.is_some() && p.selected != Some(to) {
                p.click(to, false);
            } else if p.can_drag(to) {
                ui.drag = Some(Drag {
                    from: to,
                    origin: (x, y),
                    offset: (0, 0),
                    returning: None,
                    initial_offset: (0, 0),
                });
            }
        }
        _ => p.selected = None,
    }
    finish_action(p, ui);
    true
}

fn shifted(b: Rect, offset: (i32, i32)) -> Rect {
    Rect::new(
        b.x.saturating_add(offset.0),
        b.y.saturating_add(offset.1),
        b.width,
        b.height,
    )
}

fn interpolate(a: i32, b: i32, t: u64, duration: u64) -> i32 {
    let t = (t.min(duration) * 1024 / duration) as i32;
    let eased = t * t * (3072 - 2 * t) / (1024 * 1024);
    (i64::from(a) + (i64::from(b) - i64::from(a)) * i64::from(eased) / 1024) as i32
}

fn fill(frame: &mut Surface, b: Rect, color: u32) {
    frame.fill_rect(b.x, b.y, b.width, b.height, color);
}

fn label(frame: &mut Surface, value: &str, b: Rect, color: u32, text: &Text<'_>) {
    text(
        frame,
        value,
        Rect::new(
            b.x + 6,
            b.y + 3,
            b.width.saturating_sub(9),
            b.height.saturating_sub(3),
        ),
        color,
    );
}

fn is_back(p: &Position, place: Place) -> bool {
    match place {
        Place::Stock => true,
        Place::Column(i, at) => at < p.columns[i].hidden,
        _ => false,
    }
}

fn tween(a: Rect, b: Rect, elapsed: u64, duration: u64) -> Rect {
    Rect::new(
        interpolate(a.x, b.x, elapsed, duration),
        interpolate(a.y, b.y, elapsed, duration),
        b.width,
        b.height,
    )
}

fn flight_card(
    frame: &mut Surface,
    layout: Layout,
    before: &Position,
    step: &Step,
    flight: Flight,
    time: u64,
    offset: (i32, i32),
) {
    let elapsed = time.saturating_sub(flight.delay);
    if time < flight.delay && flight.from == Place::Stock || elapsed >= step.duration {
        return;
    }
    let source = shifted(layout.slot(flight.from, before), offset);
    let dest = layout.slot(flight.to, &step.after);
    let mut bounds = tween(source, dest, elapsed, step.duration);
    let from_back = is_back(before, flight.from);
    let to_back = is_back(&step.after, flight.to);
    if from_back != to_back {
        let phase = elapsed * 2;
        let width =
            (u64::from(bounds.width) * phase.abs_diff(step.duration) / step.duration) as u32;
        bounds = Rect::new(
            bounds.x + (bounds.width - width) as i32 / 2,
            bounds.y,
            width,
            bounds.height,
        );
    }
    card(
        frame,
        bounds,
        flight.card,
        if elapsed * 2 < step.duration {
            from_back
        } else {
            to_back
        },
        false,
    );
}

fn tableau(frame: &mut Surface, layout: Layout, p: &Patience, ui: &Interaction) {
    let current = p.motion.as_ref().and_then(Motion::frame);
    let pos = current.map_or(&p.position, |(_, step, _, _)| &step.after);
    let drag_start = ui.drag.map(|drag| drag.from);
    let (stock, completed) = current.map_or(
        (pos.stock.len(), pos.completed.len()),
        |(before, step, t, _)| {
            let dealt = step
                .flights
                .iter()
                .filter(|c| c.from == Place::Stock && t >= c.delay)
                .count();
            let returned = step
                .flights
                .iter()
                .filter(|c| c.to == Place::Stock && t >= c.delay + step.duration)
                .count();
            let stock = before.stock.len() + returned - dealt;
            let completed = before.completed.len().min(pos.completed.len());
            (stock, completed)
        },
    );
    let stock_slot = layout.slot(Place::Stock, pos);
    for i in (0..stock.div_ceil(10).min(5)).rev() {
        let slot = shifted(stock_slot, (-(i as i32) * (layout.w / 5) as i32, 0));
        card(
            frame,
            slot,
            Card(51),
            true,
            ui.hint.is_some_and(|((a, _), _)| a == Place::Stock),
        );
    }
    for i in 0..completed {
        card(
            frame,
            layout.slot(Place::Foundation(i), pos),
            pos.completed[i],
            false,
            false,
        );
    }
    for (i, pile) in pos.columns.iter().enumerate() {
        let destination_hint = ui
            .hint
            .is_some_and(|((_, to), _)| matches!(to, Place::Column(c, _) if c == i));
        if pile.cards.is_empty() {
            let slot = layout.slot(Place::Column(i, 0), pos);
            frame.stroke_rounded_rect(
                slot,
                6,
                1,
                if destination_hint {
                    0xffffe791
                } else {
                    0x46a8e6c9
                },
            );
        }
        for (at, &value) in pile.cards.iter().enumerate() {
            let place = Place::Column(i, at);
            let mut slot = layout.slot(place, pos);
            if matches!(drag_start, Some(Place::Column(c, j)) if c == i && at >= j) {
                continue;
            }
            if let Some((before, step, t, _)) = current {
                if step
                    .flights
                    .iter()
                    .any(|flight| flight.to == place && t < flight.delay + step.duration)
                {
                    continue;
                }
                if before.columns[i].cards.get(at) == Some(&value) {
                    slot = tween(layout.slot(place, before), slot, t, step.duration);
                }
            }
            let highlighted = matches!(p.selected, Some(Place::Column(c, j)) if c == i && at >= j)
                || ui.hint.is_some_and(|((from, _), _)| from == place)
                || destination_hint && at + 1 == pile.cards.len();
            card(frame, slot, value, at < pile.hidden, highlighted);
        }
    }
    if let Some((before, step, elapsed, offset)) = current {
        for &flight in &step.flights {
            flight_card(frame, layout, before, step, flight, elapsed, offset);
        }
    }
    if let Some(Drag {
        from: Place::Column(i, at),
        offset,
        ..
    }) = ui.drag
    {
        for (j, &value) in pos.columns[i].cards.iter().enumerate().skip(at) {
            card(
                frame,
                shifted(layout.slot(Place::Column(i, j), pos), offset),
                value,
                false,
                false,
            );
        }
    }
}

pub(super) fn draw(game: &Game, frame: &mut Surface, body: Rect, text: &Text<'_>) {
    let Board::Patience(p) = &game.board else {
        unreachable!()
    };
    let ui = &game.spider;
    let layout = Layout::new(body);
    let clip = frame.drawing_bounds();
    let Some(field_clip) = clip.intersection(&layout.field) else {
        draw_chrome(game, p, frame, body, text);
        return;
    };
    frame.set_draw_clip(Some(field_clip));
    felt(frame, layout.field);
    tableau(frame, layout, p, ui);
    frame.set_draw_clip(Some(clip));
    draw_chrome(game, p, frame, body, text);
}

fn draw_chrome(game: &Game, p: &Patience, frame: &mut Surface, body: Rect, text: &Text<'_>) {
    let ui = &game.spider;
    fill(
        frame,
        Rect::new(body.x, body.y, body.width, body.height.min(MENU_HEIGHT)),
        0xffedf3fa,
    );
    for (menu, title) in [(Menu::Game, "Game"), (Menu::Help, "Help")] {
        let bounds = menu_button(body, menu);
        if ui.menu == Some(menu) {
            frame.rounded_rect(bounds, 3, 0xffcae4fc);
            frame.stroke_rounded_rect(bounds, 3, 1, 0xff83afd8);
        }
        label(frame, title, bounds, INK, text);
    }
    let status = Rect::new(
        body.x,
        body.y + body.height.saturating_sub(STATUS_HEIGHT) as i32,
        body.width,
        body.height.min(STATUS_HEIGHT),
    );
    fill(frame, status, 0xffe6edf5);
    let pos = p
        .motion
        .as_ref()
        .and_then(Motion::frame)
        .map_or(&p.position, |(before, _, _, _)| before);
    label(
        frame,
        &format!(
            "Score: {}       Moves: {}",
            500i64 - i64::from(pos.moves) + 100 * pos.completed.len() as i64,
            pos.moves
        ),
        status,
        INK,
        text,
    );
    if let Some(menu) = ui.menu {
        let b = popup(body, menu);
        frame.shadow_rect(b, 4);
        fill(frame, b, 0xfff8f9fa);
        frame.stroke_rounded_rect(b, 0, 1, 0xffa1a8ae);
        for (index, &(title, shortcut, action)) in menu_items(menu).iter().enumerate() {
            let y = b.y + 2 + index as i32 * 24;
            let color = if matches!(action, Command::Undo) && !p.can_undo() {
                0xff878f96
            } else {
                INK
            };
            label(
                frame,
                title,
                Rect::new(b.x + 18, y, b.width.saturating_sub(78), 22),
                color,
                text,
            );
            label(
                frame,
                shortcut,
                Rect::new(b.x + b.width.saturating_sub(61) as i32, y, 60, 22),
                color,
                text,
            );
        }
    }
    if let Some(dialog) = ui.dialog {
        let b = dialog_bounds(body);
        frame.shadow_rect(b, 6);
        frame.rounded_rect(b, 6, 0xfff5f7fa);
        frame.stroke_rounded_rect(b, 6, 1, 0xff688cab);
        fill(
            frame,
            Rect::new(b.x + 1, b.y + 3, b.width.saturating_sub(2), 28),
            0xffd9e8f7,
        );
        label(
            frame,
            if dialog == Dialog::Options {
                "Spider Solitaire Options"
            } else {
                "Spider Solitaire"
            },
            Rect::new(b.x + 7, b.y + 5, b.width.saturating_sub(14), 23),
            INK,
            text,
        );
        if dialog == Dialog::Options {
            for (i, title) in [
                "Beginner (one suit)",
                "Intermediate (two suits)",
                "Advanced (four suits)",
                "Show animations",
            ]
            .into_iter()
            .enumerate()
            {
                let row = dialog_row(b, i as u32);
                let mark = Rect::new(row.x + 3, row.y + 6, 13, 13);
                let round = if i == 3 { 2 } else { 7 };
                frame.stroke_rounded_rect(mark, round, 1, 0xff597c9e);
                if (i == 3 && ui.animations) || i == game.option as usize {
                    frame.rounded_rect(
                        Rect::new(mark.x + 3, mark.y + 3, 7, 7),
                        round.min(4),
                        0xff2e73bb,
                    );
                }
                label(
                    frame,
                    title,
                    Rect::new(row.x + 19, row.y, row.width.saturating_sub(19), row.height),
                    INK,
                    text,
                );
            }
        } else {
            let lines: &[&str] = match dialog {
                Dialog::EmptyColumn => &[
                    "You cannot deal new cards while there",
                    "are empty columns.",
                ],
                Dialog::NoMoves => &["No more moves are available."],
                Dialog::Won => &["You won!"],
                Dialog::Help => &[
                    "Build same-suit sequences from king to ace.",
                    "Move a card or a same-suit sequence onto",
                    "the next higher rank or an empty column.",
                    "Fill every column before dealing again.",
                ],
                Dialog::Options => unreachable!(),
            };
            for (i, line) in lines.iter().enumerate() {
                label(frame, line, dialog_row(b, i as u32), INK, text);
            }
        }
        let button = dialog_button(b);
        frame.rounded_rect(button, 3, 0xffe8f3ff);
        frame.stroke_rounded_rect(button, 3, 1, 0xff5d91c1);
        label(
            frame,
            if dialog == Dialog::Won {
                "Play again"
            } else {
                "OK"
            },
            shifted(button, (12, 0)),
            INK,
            text,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::applications::AppId;

    const BODY: Rect = Rect {
        x: 0,
        y: 0,
        width: 790,
        height: 535,
    };

    fn new_game() -> Game {
        Game::new(AppId::SpiderSolitaire, 7919)
    }

    fn render(game: &Game) -> Surface {
        let mut surface = Surface::new(BODY.width, BODY.height);
        draw(game, &mut surface, BODY, &|_, _, _, _| {});
        surface
    }

    #[test]
    fn opening_stock_deal_and_undo_change_several_frames_and_restore_the_tableau() {
        let mut game = new_game();
        assert!(!game.tick(0));
        let first = render(&game);
        assert!(game.tick(229));
        assert_ne!(first, render(&game));
        assert!(game.tick(1200));
        let before = render(&game);
        let pos = patience(&mut game.board).position.clone();
        let stock = Layout::new(BODY).slot(Place::Stock, &pos);
        assert!(pointer(
            &mut game,
            BODY,
            stock.x + 8,
            stock.y + 8,
            true,
            true,
            false
        ));
        game.tick(1216);
        assert!(game.tick(1450));
        let during_deal = render(&game);
        assert_ne!(before, during_deal);
        assert!(game.tick(1850));
        let dealt = render(&game);
        assert_ne!(during_deal, dealt);
        assert_eq!(patience(&mut game.board).position.stock.len(), 40);

        key(&mut game, 26);
        game.tick(1866);
        assert!(game.tick(2100));
        let during_undo = render(&game);
        assert_ne!(dealt, during_undo);
        assert_ne!(before, during_undo);
        assert!(game.tick(2500));
        assert_eq!(patience(&mut game.board).position, pos);
        assert_eq!(before, render(&game));
    }

    #[test]
    fn dragged_cards_follow_pointer_and_return_on_illegal_drop() {
        let mut game = new_game();
        patience(&mut game.board).motion = None;
        let pos = patience(&mut game.board).position.clone();
        let slot = Layout::new(BODY).slot(Place::Column(0, 5), &pos);
        let (x, y) = (slot.x + 12, slot.y + 12);
        let before = render(&game);
        assert!(pointer(&mut game, BODY, x, y, true, true, false));
        assert!(game.captures_pointer());
        assert!(pointer(
            &mut game,
            BODY,
            x + 56,
            y + 168,
            false,
            true,
            false
        ));
        let in_hand = render(&game);
        assert_ne!(before, in_hand);
        assert!(pointer(
            &mut game,
            BODY,
            x + 56,
            y + 168,
            false,
            false,
            false
        ));
        assert!(!game.captures_pointer());
        assert_eq!(patience(&mut game.board).position, pos);
        assert_eq!(in_hand, render(&game));
        assert!(game.tick(80));
        assert_ne!(in_hand, render(&game));
        assert!(game.tick(160));
        assert_eq!(before, render(&game));
    }

    #[test]
    fn undo_pressed_during_a_deal_waits_for_the_cards_to_land() {
        let mut game = new_game();
        let initial = patience(&mut game.board).position.clone();
        let stock = Layout::new(BODY).slot(Place::Stock, &initial);
        game.tick(0);
        game.tick(1200);
        pointer(&mut game, BODY, stock.x + 8, stock.y + 8, true, true, false);
        game.tick(1216);
        game.tick(1300);
        key(&mut game, 26);
        assert_eq!(patience(&mut game.board).position.stock.len(), 40);
        assert!(game.tick(1800));
        let p = patience(&mut game.board);
        assert_eq!(p.position, initial);
        let (_, step, _, _) = p.motion.as_ref().unwrap().frame().unwrap();
        assert_eq!(step.flights[0].to, Place::Stock);
        assert!(game.tick(2400));
        assert!(patience(&mut game.board).motion.is_none());
    }

    #[test]
    fn completing_a_suit_undoes_collection_flip_and_transfer_in_reverse_order() {
        let mut game = new_game();
        let p = patience(&mut game.board);
        p.position.columns[0].cards = alloc::vec![Card(50), Card(39)];
        p.position.columns[0].hidden = 1;
        p.position.columns[1].cards = (40..=51).rev().map(Card).collect();
        p.position.columns[1].hidden = 0;
        let initial = p.position.clone();
        assert!(p.move_to(Place::Column(0, 1), Place::Column(1, 11)));
        assert_eq!(p.position.completed, [Card(51)]);
        assert_eq!(p.position.columns[0].hidden, 0);
        p.undo();
        let motion = p.motion.as_mut().unwrap();
        let (_, step, _, _) = motion.frame().unwrap();
        assert_eq!(step.flights.len(), 13);
        assert_eq!(step.flights[0].from, Place::Foundation(0));
        let time = step.length();
        motion.tick(0);
        motion.tick(time);
        let (_, step, _, _) = motion.frame().unwrap();
        assert_eq!(step.flights[0].from, step.flights[0].to);
        assert_eq!(step.after.columns[0].hidden, 1);
        let time = time + step.length();
        motion.tick(time);
        let (_, step, _, _) = motion.frame().unwrap();
        assert_eq!(step.flights[0].to, Place::Column(0, 1));
        assert_eq!(step.after, initial);
    }
}
