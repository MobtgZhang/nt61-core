//! Native Windows 7 game applications.
mod cards;
mod chess;
mod hearts;
mod mahjong;
mod spider;
mod spider_art;
mod spider_view;
#[cfg(test)]
mod tests;
mod view;

use super::AppId;
use cards::{Patience, Variant};
use chess::Chess;
use hearts::Hearts;
use mahjong::Mahjong;
pub use view::{click, draw, pointer};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Board {
    Patience(Patience),
    Hearts(Hearts),
    Chess(Chess),
    Mahjong(Mahjong),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Game {
    pub board: Board,
    id: AppId,
    seed: u64,
    option: u8,
    pressed: Option<cards::Place>,
    spider: spider_view::Interaction,
}

impl Game {
    pub fn new(id: AppId, seed: u64) -> Self {
        let mut game = Self {
            board: Self::deal(id, seed, 0),
            id,
            seed,
            option: 0,
            pressed: None,
            spider: Default::default(),
        };
        game.opening();
        game
    }

    fn deal(id: AppId, seed: u64, option: u8) -> Board {
        match id {
            AppId::Hearts => Board::Hearts(Hearts::new(seed)),
            AppId::Chess => Board::Chess(Chess::new(option == 0)),
            AppId::Mahjong => Board::Mahjong(Mahjong::new(seed)),
            _ => Board::Patience(Patience::new(
                match id {
                    AppId::FreeCell => Variant::FreeCell,
                    AppId::SpiderSolitaire => Variant::Spider {
                        suits: [1, 2, 4][option as usize],
                    },
                    _ => Variant::Klondike {
                        draw: if option == 0 { 1 } else { 3 },
                    },
                },
                seed,
            )),
        }
    }

    fn redeal(&mut self, same: bool) {
        if !same {
            self.seed = Random::new(self.seed).next();
        }
        self.board = Self::deal(self.id, self.seed, self.option);
        self.pressed = None;
        self.opening();
    }

    fn opening(&mut self) {
        self.spider.clear();
        if let Board::Patience(p) = &mut self.board {
            if matches!(p.variant, Variant::Spider { .. }) && self.spider.animations {
                p.motion = Some(spider::Motion::opening(&p.position));
            }
        }
    }

    pub fn tick(&mut self, now: u64) -> bool {
        self.id == AppId::SpiderSolitaire && spider_view::tick(self, now)
    }

    pub fn captures_pointer(&self) -> bool {
        self.pressed.is_some() || self.spider.captures_pointer()
    }

    pub fn key(&mut self, key: u8) {
        if self.id == AppId::SpiderSolitaire {
            spider_view::key(self, key);
            return;
        }
        match key {
            b'n' | b'N' => self.redeal(false),
            26 => match &mut self.board {
                Board::Patience(patience) => patience.undo(),
                Board::Chess(chess) => chess.undo(),
                Board::Mahjong(mahjong) => mahjong.undo(),
                Board::Hearts(_) => {}
            },
            27 => match &mut self.board {
                Board::Patience(patience) => patience.selected = None,
                Board::Chess(chess) => {
                    chess.selected = None;
                    chess.promotion = None;
                }
                Board::Mahjong(mahjong) => mahjong.selected = None,
                Board::Hearts(_) => {}
            },
            b'h' | b'H' => {
                if let Board::Mahjong(mahjong) = &mut self.board {
                    mahjong.hint = mahjong.matching_pair();
                }
            }
            13 => {
                if let Board::Hearts(hearts) = &mut self.board {
                    if hearts.passing() {
                        hearts.pass_cards();
                    } else {
                        hearts.next();
                    }
                }
            }
            _ => {}
        }
    }

    fn option(&mut self) {
        let count = match self.id {
            AppId::Chess | AppId::Solitaire => 2,
            _ => return,
        };
        self.option = (self.option + 1) % count;
        self.redeal(true);
    }
}

struct Random(u64);

impl Random {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for index in (1..items.len()).rev() {
            items.swap(index, (self.next() % (index as u64 + 1)) as usize);
        }
    }
}
