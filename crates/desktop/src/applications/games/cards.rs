use super::Random;
use alloc::vec::Vec;

use super::spider::{Motion, Step};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Card(pub u8);

impl Card {
    pub fn rank(self) -> u8 {
        self.0 % 13 + 1
    }
    pub fn suit(self) -> u8 {
        self.0 / 13
    }
    pub fn red(self) -> bool {
        matches!(self.suit(), 1 | 2)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Variant {
    Klondike { draw: u8 },
    FreeCell,
    Spider { suits: u8 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Place {
    Stock,
    Waste,
    Cell(usize),
    Foundation(usize),
    Column(usize, usize),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Column {
    pub cards: Vec<Card>,
    pub hidden: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Position {
    pub stock: Vec<Card>,
    pub waste: Vec<Card>,
    pub columns: Vec<Column>,
    pub foundations: [Vec<Card>; 4],
    pub cells: [Option<Card>; 4],
    pub completed: Vec<Card>,
    pub moves: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Patience {
    pub variant: Variant,
    pub position: Position,
    pub selected: Option<Place>,
    pub deal: u64,
    undo: Vec<(Position, Vec<Step>)>,
    pub(super) motion: Option<Motion>,
}

impl Patience {
    pub fn new(variant: Variant, deal: u64) -> Self {
        let mut stock: Vec<Card> = match variant {
            Variant::Spider { suits } => (0..104)
                .map(|i| {
                    let suit = match suits {
                        1 => 3,
                        2 => [3, 2][(i % 2) as usize],
                        _ => i % 4,
                    };
                    Card(suit * 13 + i / suits % 13)
                })
                .collect(),
            _ => (0..52).map(Card).collect(),
        };
        Random::new(deal).shuffle(&mut stock);
        let count = match variant {
            Variant::Klondike { .. } => 7,
            Variant::FreeCell => 8,
            Variant::Spider { .. } => 10,
        };
        let size = |index| match variant {
            Variant::Klondike { .. } => index + 1,
            Variant::FreeCell => 6 + usize::from(index < 4),
            Variant::Spider { .. } => 5 + usize::from(index < 4),
        };
        let mut columns: Vec<_> = (0..count)
            .map(|index| {
                let size = size(index);
                Column {
                    cards: Vec::with_capacity(size),
                    hidden: if variant == Variant::FreeCell {
                        0
                    } else {
                        size - 1
                    },
                }
            })
            .collect();
        let rows = (0..count).map(size).max().unwrap_or(0);
        // Deal across the board, preserving each column's face-down count.
        for row in 0..rows {
            for (index, column) in columns.iter_mut().enumerate() {
                if row < size(index) {
                    column.cards.push(stock.pop().unwrap());
                }
            }
        }
        Self {
            variant,
            position: Position {
                stock,
                columns,
                waste: Vec::new(),
                completed: Vec::new(),
                moves: 0,
                foundations: Default::default(),
                cells: [None; 4],
            },
            selected: None,
            deal,
            undo: Vec::new(),
            motion: None,
        }
    }

    pub fn won(&self) -> bool {
        self.position.completed.len() == 8
            || self
                .position
                .foundations
                .iter()
                .all(|pile| pile.len() == 13)
    }

    fn remember(&mut self) {
        if self.undo.len() == 128 {
            self.undo.remove(0);
        }
        self.undo.push((self.position.clone(), Vec::new()));
        self.position.moves += 1;
    }

    pub fn undo(&mut self) {
        if let Some((previous, steps)) = self.undo.pop() {
            self.motion = Motion::reverse(&previous, &steps);
            self.position = previous;
            self.selected = None;
        }
    }

    pub(super) fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }

    pub(super) fn draw(&mut self) {
        let p = &self.position;
        match self.variant {
            Variant::FreeCell => {}
            Variant::Klondike { draw } => {
                if p.stock.is_empty() && p.waste.is_empty() {
                    return;
                }
                self.remember();
                let p = &mut self.position;
                if p.stock.is_empty() {
                    p.stock.extend(p.waste.drain(..).rev());
                } else {
                    for _ in 0..draw {
                        if let Some(card) = p.stock.pop() {
                            p.waste.push(card);
                        }
                    }
                }
            }
            Variant::Spider { .. } => {
                if p.stock.len() < p.columns.len() || p.columns.iter().any(|c| c.cards.is_empty()) {
                    return;
                }
                self.remember();
                let p = &mut self.position;
                for column in &mut p.columns {
                    column.cards.push(p.stock.pop().unwrap());
                }
                let mut steps = alloc::vec![Step::deal(&self.position, false)];
                self.collect_spider(&mut steps);
                self.animate_spider(steps);
            }
        }
    }

    fn sequence(&self, from: Place) -> Option<&[Card]> {
        let p = &self.position;
        let cards = match from {
            Place::Column(i, at) if at >= p.columns[i].hidden => p.columns[i].cards.get(at..)?,
            Place::Waste => core::slice::from_ref(p.waste.last()?),
            Place::Cell(i) => core::slice::from_ref(p.cells[i].as_ref()?),
            Place::Foundation(i) if matches!(self.variant, Variant::Klondike { .. }) => {
                core::slice::from_ref(p.foundations[i].last()?)
            }
            _ => return None,
        };
        if cards.is_empty()
            || !cards.windows(2).all(|pair| {
                pair[0].rank() == pair[1].rank() + 1
                    && match self.variant {
                        Variant::Spider { .. } => pair[0].suit() == pair[1].suit(),
                        _ => pair[0].red() != pair[1].red(),
                    }
            })
        {
            return None;
        }
        Some(cards)
    }

    fn fits(&self, from: Place, to: Place, cards: &[Card]) -> bool {
        let p = &self.position;
        let first = cards[0];
        match to {
            Place::Cell(i) => {
                self.variant == Variant::FreeCell && cards.len() == 1 && p.cells[i].is_none()
            }
            Place::Foundation(i) => {
                !matches!(self.variant, Variant::Spider { .. })
                    && cards.len() == 1
                    && p.foundations[i].last().map_or(first.rank() == 1, |top| {
                        first.suit() == top.suit() && first.rank() == top.rank() + 1
                    })
            }
            Place::Column(i, _) => {
                if matches!(from, Place::Column(source, _) if source == i) {
                    return false;
                }
                let dest = &p.columns[i].cards;
                if self.variant == Variant::FreeCell {
                    let cells = p.cells.iter().filter(|cell| cell.is_none()).count();
                    let columns = p.columns.iter().filter(|c| c.cards.is_empty()).count();
                    let capacity = (cells + 1) << (columns - usize::from(dest.is_empty()));
                    if cards.len() > capacity {
                        return false;
                    }
                }
                dest.last().map_or(
                    !matches!(self.variant, Variant::Klondike { .. }) || first.rank() == 13,
                    |top| {
                        top.rank() == first.rank() + 1
                            && (matches!(self.variant, Variant::Spider { .. })
                                || top.red() != first.red())
                    },
                )
            }
            _ => false,
        }
    }

    pub(super) fn move_to(&mut self, from: Place, to: Place) -> bool {
        if from == to {
            return false;
        }
        let Some(cards) = self.sequence(from) else {
            return false;
        };
        if !self.fits(from, to, cards) {
            return false;
        }
        let cards = cards.to_vec();
        self.remember();
        let spider = matches!(self.variant, Variant::Spider { .. });
        let p = &mut self.position;
        let mut steps = Vec::new();
        match from {
            Place::Column(i, at) => {
                p.columns[i].cards.truncate(at);
                if !spider {
                    Self::turn_last(&mut p.columns[i]);
                }
            }
            Place::Cell(i) => p.cells[i] = None,
            Place::Waste => {
                p.waste.pop();
            }
            Place::Foundation(i) => {
                p.foundations[i].pop();
            }
            Place::Stock => unreachable!(),
        }
        let dest_at = match to {
            Place::Column(i, _) => p.columns[i].cards.len(),
            _ => 0,
        };
        match to {
            Place::Column(i, _) => p.columns[i].cards.extend(cards),
            Place::Cell(i) => p.cells[i] = Some(cards[0]),
            Place::Foundation(i) => p.foundations[i].push(cards[0]),
            _ => unreachable!(),
        }
        if let (true, Place::Column(source, at), Place::Column(dest, _)) = (spider, from, to) {
            steps.push(Step::transfer(p, source, at, dest, dest_at));
            self.flip_spider(source, &mut steps);
            self.collect_spider(&mut steps);
            self.animate_spider(steps);
        }
        true
    }

    fn turn_last(column: &mut Column) {
        column.hidden = column.hidden.min(column.cards.len().saturating_sub(1));
    }

    fn animate_spider(&mut self, steps: Vec<Step>) {
        let (before, history) = self.undo.last_mut().unwrap();
        self.motion = Motion::forward(before, &steps);
        *history = steps;
    }

    fn flip_spider(&mut self, index: usize, steps: &mut Vec<Step>) {
        let column = &mut self.position.columns[index];
        let hidden = column.hidden;
        Self::turn_last(column);
        if column.hidden != hidden {
            steps.push(Step::flip(&self.position, index));
        }
    }

    fn collect_spider(&mut self, steps: &mut Vec<Step>) {
        for index in 0..self.position.columns.len() {
            loop {
                let column = &mut self.position.columns[index];
                let end = column.cards.len();
                if end < column.hidden + 13 {
                    break;
                }
                let run = &column.cards[end - 13..];
                if !run
                    .iter()
                    .enumerate()
                    .all(|(i, card)| card.rank() as usize == 13 - i && card.suit() == run[0].suit())
                {
                    break;
                }
                self.position.completed.push(run[0]);
                column.cards.truncate(end - 13);
                steps.push(Step::collect(&self.position, index, end - 13));
                self.flip_spider(index, steps);
            }
        }
    }

    pub(super) fn spider_hint(&self) -> Option<(Place, Place)> {
        (0..3).find_map(|priority| {
            self.position
                .columns
                .iter()
                .enumerate()
                .find_map(|(source, pile)| {
                    (pile.hidden..pile.cards.len()).find_map(|at| {
                        let from = Place::Column(source, at);
                        let cards = self.sequence(from)?;
                        self.position
                            .columns
                            .iter()
                            .enumerate()
                            .find_map(|(dest, target)| {
                                let to = Place::Column(dest, 0);
                                let useful = match target.cards.last() {
                                    Some(top) if top.suit() == cards[0].suit() => priority == 0,
                                    Some(_) => priority == 1,
                                    None => priority == 2 && at != 0,
                                };
                                (useful && self.fits(from, to, cards)).then_some((from, to))
                            })
                    })
                })
        })
    }

    pub fn click(&mut self, place: Place, secondary: bool) {
        if self.won() {
            return;
        }
        if place == Place::Stock {
            if !secondary {
                self.draw();
            }
            self.selected = None;
        } else if secondary {
            (0..4).any(|i| self.move_to(place, Place::Foundation(i)));
            self.selected = None;
        } else if let Some(from) = self.selected.take() {
            if !self.move_to(from, place) && from != place && self.sequence(place).is_some() {
                self.selected = Some(place);
            }
        } else if self.sequence(place).is_some() {
            self.selected = Some(place);
        }
    }

    pub(super) fn can_drag(&self, place: Place) -> bool {
        !self.won() && self.sequence(place).is_some()
    }
}
