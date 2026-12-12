use super::{
    cards::{Card, Patience, Place, Variant},
    chess::{Chess, Color, GameStatus, Piece, Square},
    hearts::Hearts,
    mahjong::Mahjong,
    Board, Game,
};
use crate::graphics::{Rect, Surface};
use alloc::{format, string::String, vec::Vec};

const MENU: u32 = 25;
const STATUS: u32 = 25;
const BLACK: u32 = 0xff172124;
const WHITE: u32 = 0xfff7f9f3;
const GOLD: u32 = 0xffffd453;

#[derive(Clone, Copy)]
enum Target {
    New,
    Restart,
    Undo,
    Option,
    Hint,
    HeartsNext,
    Card(Place),
    Play(Card),
    Square(Square),
    Promote(Piece),
    Tile(usize),
}

#[derive(Clone, Copy)]
enum Visual {
    Label(&'static str),
    Card(Option<Card>, bool, bool),
    Square(Option<(Piece, Color)>, bool, bool),
    Tile(u8, bool, bool),
}

type Item = (Rect, Target, Visual);

fn menu(game: &Game) -> Vec<(&'static str, Target)> {
    let mut items = alloc::vec![("New Game", Target::New)];
    if !matches!(game.board, Board::Hearts(_)) {
        items.extend([("Restart", Target::Restart), ("Undo", Target::Undo)]);
    }
    match &game.board {
        Board::Patience(p) => match p.variant {
            Variant::Klondike { draw: 1 } => items.push(("Draw One", Target::Option)),
            Variant::Klondike { .. } => items.push(("Draw Three", Target::Option)),
            Variant::Spider { suits: 1 } => items.push(("One Suit", Target::Option)),
            Variant::Spider { suits: 2 } => items.push(("Two Suits", Target::Option)),
            Variant::Spider { .. } => items.push(("Four Suits", Target::Option)),
            _ => {}
        },
        Board::Chess(c) => items.push((
            if c.computer {
                "Computer"
            } else {
                "Two Players"
            },
            Target::Option,
        )),
        Board::Mahjong(_) => items.push(("Hint", Target::Hint)),
        Board::Hearts(h) => {
            if h.passing() {
                items.push(("Pass Cards", Target::HeartsNext));
            } else if h.finished && !h.match_over {
                items.push(("Next Hand", Target::HeartsNext));
            } else if h.ready_for_trick {
                items.push(("Next Trick", Target::HeartsNext));
            }
        }
    }
    items
}

fn layout(game: &Game, b: Rect) -> Vec<Item> {
    let mut items = Vec::new();
    let mut push = |bounds, target, visual| items.push((bounds, target, visual));
    let mut x = b.x + 6;
    for (label, target) in menu(game) {
        let width = label.len() as u32 * 8 + 18;
        push(
            Rect::new(x, b.y + 3, width, MENU - 6),
            target,
            Visual::Label(label),
        );
        x += width as i32 + 2;
    }
    let field = Rect::new(
        b.x,
        b.y + MENU as i32,
        b.width,
        b.height.saturating_sub(MENU + STATUS),
    );
    match &game.board {
        Board::Patience(p) => patience_layout(p, field, &mut push),
        Board::Hearts(h) => hearts_layout(h, field, &mut push),
        Board::Chess(c) => chess_layout(c, field, &mut push),
        Board::Mahjong(m) => mahjong_layout(m, field, &mut push),
    }
    items
}

fn patience_layout(p: &Patience, b: Rect, push: &mut impl FnMut(Rect, Target, Visual)) {
    let pos = &p.position;
    let count = pos.columns.len() as u32;
    let step = (b.width.saturating_sub(24) / count).min(91);
    let width = step.saturating_sub(8);
    let height = width * 7 / 5;
    let start = b.x + (b.width - step * count) as i32 / 2 + 4;
    let bounds = |slot: usize, y| Rect::new(start + step as i32 * slot as i32, y, width, height);
    let top = b.y + 12;
    let mut card = |rect, place, face, hidden| {
        push(
            rect,
            Target::Card(place),
            Visual::Card(face, hidden, p.selected == Some(place)),
        )
    };
    match p.variant {
        Variant::Klondike { .. } => {
            card(bounds(0, top), Place::Stock, None, !pos.stock.is_empty());
            card(
                bounds(1, top),
                Place::Waste,
                pos.waste.last().copied(),
                false,
            );
            for (i, pile) in pos.foundations.iter().enumerate() {
                card(
                    bounds(i + 3, top),
                    Place::Foundation(i),
                    pile.last().copied(),
                    false,
                );
            }
        }
        Variant::FreeCell => {
            for (i, cell) in pos.cells.iter().enumerate() {
                card(bounds(i, top), Place::Cell(i), *cell, false);
                card(
                    bounds(i + 4, top),
                    Place::Foundation(i),
                    pos.foundations[i].last().copied(),
                    false,
                );
            }
        }
        Variant::Spider { .. } => {
            for i in 0..8 {
                card(
                    bounds(i, top),
                    Place::Foundation(i),
                    pos.completed.get(i).copied(),
                    false,
                );
            }
            card(bounds(9, top), Place::Stock, None, !pos.stock.is_empty());
        }
    }
    let tableau = top + height as i32 + 15;
    for (i, column) in pos.columns.iter().enumerate() {
        if column.cards.is_empty() {
            card(bounds(i, tableau), Place::Column(i, 0), None, false);
        }
        let vertical = b
            .height
            .saturating_sub(height * 2 + 32)
            .checked_div(column.cards.len().saturating_sub(1) as u32)
            .unwrap_or(23);
        let mut y = tableau;
        for (j, &face) in column.cards.iter().enumerate() {
            let hidden = j < column.hidden;
            card(bounds(i, y), Place::Column(i, j), Some(face), hidden);
            y += vertical.min(if hidden { 12 } else { 24 }) as i32;
        }
    }
}

fn hearts_layout(h: &Hearts, b: Rect, push: &mut impl FnMut(Rect, Target, Visual)) {
    let w = (b.width / 9).min(75);
    let ht = (w * 7 / 5).min(b.height / 3);
    let step = (b.width.saturating_sub(w + 24) / 12).min(w * 2 / 3);
    let n = h.hands[0].len().saturating_sub(1) as u32;
    let start = b.x + b.width.saturating_sub(w + n * step) as i32 / 2;
    let hand_y = b.y + b.height.saturating_sub(ht + 9) as i32;
    let center_x = b.x + b.width as i32 / 2 - w as i32 / 2;
    let center_y = b.y + b.height as i32 / 2 - ht as i32 / 2;
    for (seat, card) in &h.trick {
        let (dx, dy) = [(0, 29), (-62, 0), (0, -29), (62, 0)][*seat];
        push(
            Rect::new(center_x + dx, center_y + dy, w, ht),
            Target::HeartsNext,
            Visual::Card(Some(*card), false, false),
        );
    }
    for (i, &card) in h.hands[0].iter().enumerate() {
        let selected = h.pass.contains(&card);
        push(
            Rect::new(
                start + (i as u32 * step) as i32,
                hand_y - i32::from(selected) * 7,
                w,
                ht,
            ),
            Target::Play(card),
            Visual::Card(Some(card), false, selected),
        );
    }
}

fn chess_layout(c: &Chess, b: Rect, push: &mut impl FnMut(Rect, Target, Visual)) {
    let step = b.width.min(b.height).saturating_sub(22) / 8;
    let x = b.x + (b.width - step * 8) as i32 / 2;
    let y = b.y + (b.height - step * 8) as i32 / 2;
    let bounds = |file, row| Rect::new(x + step as i32 * file, y + step as i32 * row, step, step);
    for square in Square::ALL {
        let file = square.file() as i32;
        let row = 7 - square.rank() as i32;
        let piece = c.board.piece_on(square).zip(c.board.color_on(square));
        push(
            bounds(file, row),
            Target::Square(square),
            Visual::Square(piece, (file + row) % 2 != 0, c.selected == Some(square)),
        );
    }
    if c.promotion.is_some() {
        for (i, piece) in [Piece::Queen, Piece::Rook, Piece::Bishop, Piece::Knight]
            .into_iter()
            .enumerate()
        {
            push(
                bounds(2 + i as i32, 3),
                Target::Promote(piece),
                Visual::Square(Some((piece, c.board.side_to_move())), false, true),
            );
        }
    }
}

fn mahjong_layout(m: &Mahjong, b: Rect, push: &mut impl FnMut(Rect, Target, Visual)) {
    let w = (b.width.saturating_sub(36) / 15).min(44);
    let h = (b.height.saturating_sub(36) / 8).min(w * 7 / 5);
    let x = b.x + (b.width - w * 15) as i32 / 2;
    let y = b.y + (b.height - h * 8) as i32 / 2 + 6;
    for (i, tile) in m.tiles.iter().enumerate().filter(|(_, tile)| !tile.removed) {
        let dx = i32::from(tile.level) * 4;
        let bounds = Rect::new(
            x + (tile.x + 2) * w as i32 / 2 + dx,
            y + tile.y * h as i32 / 2 - dx,
            w,
            h,
        );
        let selected = m.selected == Some(i) || m.hint.is_some_and(|(a, b)| a == i || b == i);
        push(
            bounds,
            Target::Tile(i),
            Visual::Tile(tile.face, m.open(i), selected),
        );
    }
}

fn hit(game: &Game, body: Rect, x: i32, y: i32) -> Option<Target> {
    if !body.contains(x, y) {
        return None;
    }
    layout(game, body)
        .into_iter()
        .rev()
        .find_map(|(bounds, target, _)| {
            (bounds.intersection(&body) == Some(bounds) && bounds.contains(x, y)).then_some(target)
        })
}

pub fn pointer(
    game: &mut Game,
    b: Rect,
    x: i32,
    y: i32,
    down: bool,
    held: bool,
    right: bool,
) -> bool {
    if game.id == super::AppId::SpiderSolitaire {
        return super::spider_view::pointer(game, b, x, y, down, held, right);
    }
    if down {
        if !right {
            if let (Some(Target::Card(place)), Board::Patience(p)) =
                (hit(game, b, x, y), &game.board)
            {
                if p.can_drag(place) {
                    game.pressed = Some(place);
                    return false;
                }
            }
        }
        click(game, b, x, y, right);
        return true;
    }
    if held {
        return false;
    }
    if let Some(from) = game.pressed.take() {
        let target = hit(game, b, x, y);
        if let (Some(Target::Card(to)), Board::Patience(p)) = (target, &mut game.board) {
            if from == to {
                p.click(to, false);
            } else if p.move_to(from, to) {
                p.selected = None;
            }
        }
        return true;
    }
    false
}

pub fn click(game: &mut Game, b: Rect, x: i32, y: i32, right: bool) {
    if game.id == super::AppId::SpiderSolitaire {
        super::spider_view::pointer(game, b, x, y, true, true, right);
        super::spider_view::pointer(game, b, x, y, false, false, right);
        return;
    }
    let Some(target) = hit(game, b, x, y) else {
        if right || !b.contains(x, y) {
            return;
        }
        game.key(27);
        return;
    };
    if right && !matches!(target, Target::Card(_)) {
        return;
    }
    match target {
        Target::New => game.redeal(false),
        Target::Restart => game.redeal(true),
        Target::Undo => game.key(26),
        Target::Option => game.option(),
        Target::Hint => game.key(b'h'),
        Target::HeartsNext => game.key(13),
        Target::Card(place) => {
            if let Board::Patience(p) = &mut game.board {
                p.click(place, right);
            }
        }
        Target::Play(card) => {
            if let Board::Hearts(h) = &mut game.board {
                h.card(card);
            }
        }
        Target::Square(square) => {
            if let Board::Chess(c) = &mut game.board {
                c.click(square);
            }
        }
        Target::Promote(piece) => {
            if let Board::Chess(c) = &mut game.board {
                c.promote(piece);
            }
        }
        Target::Tile(index) => {
            if let Board::Mahjong(m) = &mut game.board {
                m.click(index);
            }
        }
    }
}

pub(super) type Text<'a> = dyn Fn(&mut Surface, &str, Rect, u32) + 'a;

fn fill(frame: &mut Surface, b: Rect, color: u32) {
    frame.fill_rect(b.x, b.y, b.width, b.height, color);
}

fn label(frame: &mut Surface, t: &str, b: Rect, color: u32, text: &Text<'_>) {
    text(
        frame,
        t,
        Rect::new(
            b.x + 5,
            b.y + 2,
            b.width.saturating_sub(7),
            b.height.saturating_sub(2),
        ),
        color,
    );
}

fn card(
    frame: &mut Surface,
    b: Rect,
    face: Option<Card>,
    back: bool,
    selected: bool,
    text: &Text<'_>,
) {
    if b.width < 10 || b.height < 10 {
        return;
    }
    if face.is_none() && !back {
        frame.stroke_rounded_rect(b, 5, 1, 0x779cdeb9);
        return;
    }
    frame.rounded_rect(b, 5, if selected { GOLD } else { 0xff26332d });
    let inner = Rect::new(b.x + 2, b.y + 2, b.width - 4, b.height - 4);
    frame.rounded_rect(inner, 4, WHITE);
    if back {
        let back = Rect::new(b.x + 5, b.y + 5, b.width - 10, b.height - 10);
        frame.rounded_rect(back, 2, 0xff184f85);
        for y in (2..back.height.saturating_sub(2)).step_by(5) {
            for x in (2..back.width.saturating_sub(2)).step_by(5) {
                frame.fill_rect(back.x + x as i32, back.y + y as i32, 2, 2, 0xff80b6dc);
            }
        }
    } else if let Some(card) = face {
        let rank = [
            "A", "2", "3", "4", "5", "6", "7", "8", "9", "10", "J", "Q", "K",
        ][(card.rank() - 1) as usize];
        let suit = ["♣", "♦", "♥", "♠"][card.suit() as usize];
        let color = if card.red() { 0xffb0142e } else { BLACK };
        label(frame, &format!("{rank}{suit}"), inner, color, text);
        text(
            frame,
            suit,
            Rect::new(
                b.x + b.width as i32 / 2 - 5,
                b.y + b.height as i32 / 2 - 6,
                16.min(b.width),
                19,
            ),
            color,
        );
    }
}

fn field_status(game: &Game) -> String {
    match &game.board {
        Board::Patience(p) if p.won() => "You won!".into(),
        Board::Patience(p) => match p.variant {
            Variant::Spider { .. } => format!(
                "Moves: {}    Completed: {} / 8    Deals left: {}",
                p.position.moves,
                p.position.completed.len(),
                p.position.stock.len() / 10
            ),
            _ => format!("Moves: {}", p.position.moves),
        },
        Board::Hearts(h) if h.match_over => format!(
            "Game over    Scores: {} / {} / {} / {}",
            h.scores[0], h.scores[1], h.scores[2], h.scores[3]
        ),
        Board::Hearts(h) if h.passing() => format!(
            "Pass {}    {} / 3",
            ["left", "right", "across"][h.hand as usize % 4],
            h.pass.len()
        ),
        Board::Hearts(h) => format!(
            "Hand {}    Scores: {} / {} / {} / {}",
            h.hand + 1,
            h.scores[0],
            h.scores[1],
            h.scores[2],
            h.scores[3]
        ),
        Board::Chess(c) if c.promotion.is_some() => "Pawn promotion".into(),
        Board::Chess(c) => {
            let (turn, winner) = if c.board.side_to_move() == Color::White {
                ("White", "Black")
            } else {
                ("Black", "White")
            };
            match c.status() {
                GameStatus::Won => format!("{winner} wins by checkmate"),
                GameStatus::Drawn => "Draw".into(),
                GameStatus::Ongoing if !c.board.checkers().is_empty() => format!("{turn} in check"),
                GameStatus::Ongoing => format!("{turn} to move"),
            }
        }
        Board::Mahjong(m) => {
            let left = m.tiles.iter().filter(|tile| !tile.removed).count();
            if left == 0 {
                "You won!".into()
            } else if m.matching_pair().is_none() {
                format!("No moves available    Tiles: {left}")
            } else {
                format!("Tiles: {left}")
            }
        }
    }
}

pub fn draw(game: &Game, frame: &mut Surface, body: Rect, text: &Text<'_>) {
    if game.id == super::AppId::SpiderSolitaire {
        super::spider_view::draw(game, frame, body, text);
        return;
    }
    let background = match game.board {
        Board::Chess(_) => 0xff35464b,
        Board::Mahjong(_) => 0xff164d51,
        _ => 0xff115032,
    };
    fill(frame, body, background);
    fill(
        frame,
        Rect::new(body.x, body.y, body.width, body.height.min(MENU)),
        0xfff0f0f0,
    );
    for (bounds, _, visual) in layout(game, body) {
        if bounds.intersection(&body) != Some(bounds) {
            continue;
        }
        match visual {
            Visual::Label(t) => label(frame, t, bounds, BLACK, text),
            Visual::Card(face, back, selected) => card(frame, bounds, face, back, selected, text),
            Visual::Square(piece, dark, selected) => {
                fill(
                    frame,
                    bounds,
                    if selected {
                        GOLD
                    } else if dark {
                        0xff8b5b3a
                    } else {
                        0xffe9c697
                    },
                );
                if let Some((piece, color)) = piece {
                    let glyph = ["♟", "♞", "♝", "♜", "♛", "♚"][piece as usize];
                    let x = bounds.x + bounds.width.saturating_sub(16) as i32 / 2;
                    let y = bounds.y + bounds.height.saturating_sub(16) as i32 / 2;
                    let r = Rect::new(x, y, bounds.width.min(16), bounds.height.min(16));
                    if color == Color::White {
                        text(
                            frame,
                            glyph,
                            Rect::new(x + 1, y + 1, r.width, r.height),
                            BLACK,
                        );
                    }
                    text(
                        frame,
                        glyph,
                        r,
                        if color == Color::White { WHITE } else { BLACK },
                    );
                }
            }
            Visual::Tile(face, open, selected) => {
                const FACES: [&str; 36] = [
                    "1●", "2●", "3●", "4●", "5●", "6●", "7●", "8●", "9●", "1│", "2│", "3│", "4│",
                    "5│", "6│", "7│", "8│", "9│", "一", "二", "三", "四", "五", "六", "七", "八",
                    "九", "東", "南", "西", "北", "中", "發", "白", "花", "季",
                ];
                frame.rounded_rect(bounds, 3, 0xff4b6d44);
                let face_bounds = Rect::new(
                    bounds.x,
                    bounds.y,
                    bounds.width.saturating_sub(3),
                    bounds.height.saturating_sub(3),
                );
                frame.rounded_rect(
                    face_bounds,
                    3,
                    if selected {
                        GOLD
                    } else if open {
                        0xfff9f0d6
                    } else {
                        0xffd4c9ae
                    },
                );
                label(
                    frame,
                    FACES[face as usize],
                    Rect::new(
                        face_bounds.x,
                        face_bounds.y + face_bounds.height.saturating_sub(16) as i32 / 2,
                        face_bounds.width,
                        face_bounds.height.min(16),
                    ),
                    0xff183c33,
                    text,
                );
            }
        }
    }
    let status = Rect::new(
        body.x,
        body.y + body.height.saturating_sub(STATUS) as i32,
        body.width,
        body.height.min(STATUS),
    );
    fill(frame, status, 0xff20342e);
    label(frame, &field_status(game), status, WHITE, text);
}
