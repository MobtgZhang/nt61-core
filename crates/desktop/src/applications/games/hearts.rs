use super::{cards::Card, Random};
use alloc::vec::Vec;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hearts {
    pub hands: [Vec<Card>; 4],
    pub trick: Vec<(usize, Card)>,
    pub scores: [u16; 4],
    pub points: [u16; 4],
    pub pass: Vec<Card>,
    pub hand: u32,
    pub finished: bool,
    pub match_over: bool,
    pub ready_for_trick: bool,
    pub turn: usize,
    broken: bool,
    tricks: u8,
    seed: u64,
}

impl Hearts {
    pub fn new(seed: u64) -> Self {
        let mut game = Self {
            hands: Default::default(),
            trick: Vec::new(),
            pass: Vec::new(),
            scores: [0; 4],
            points: [0; 4],
            hand: 0,
            finished: false,
            match_over: false,
            ready_for_trick: false,
            turn: 4,
            broken: false,
            tricks: 0,
            seed,
        };
        game.deal();
        game
    }

    fn deal(&mut self) {
        let mut random = Random::new(self.seed);
        let mut deck: Vec<_> = (0..52).map(Card).collect();
        random.shuffle(&mut deck);
        self.seed = random.next();
        self.points = [0; 4];
        self.trick.clear();
        self.finished = false;
        self.broken = false;
        self.tricks = 0;
        for (seat, hand) in self.hands.iter_mut().enumerate() {
            *hand = deck[seat * 13..][..13].to_vec();
            hand.sort_by_key(|card| (card.suit(), Self::power(*card)));
        }
        if !self.passing() {
            self.open_hand();
        }
    }

    pub fn passing(&self) -> bool {
        self.hand % 4 < 3 && self.turn == 4
    }

    pub fn next(&mut self) {
        if self.finished && !self.match_over {
            self.hand += 1;
            self.turn = 4;
            self.deal();
        } else if self.ready_for_trick {
            self.ready_for_trick = false;
            self.trick.clear();
            self.play_opponents();
        }
    }

    pub fn card(&mut self, card: Card) {
        if self.passing() {
            if let Some(at) = self.pass.iter().position(|&c| c == card) {
                self.pass.remove(at);
            } else if self.pass.len() < 3 {
                self.pass.push(card);
            }
        } else if !self.finished && !self.ready_for_trick && self.turn == 0 && self.legal(0, card) {
            self.play(card);
            self.play_opponents();
        }
    }

    pub fn pass_cards(&mut self) {
        if !self.passing() || self.pass.len() != 3 {
            return;
        }
        let mut outgoing: [Vec<Card>; 4] = Default::default();
        outgoing[0].append(&mut self.pass);
        for (seat, cards) in outgoing.iter_mut().enumerate().skip(1) {
            *cards = self.hands[seat].clone();
            cards.sort_by_key(|card| (Self::penalty(*card), Self::power(*card)));
            cards.drain(..10);
        }
        for (hand, cards) in self.hands.iter_mut().zip(&outgoing) {
            hand.retain(|card| !cards.contains(card));
        }
        let offset = [1, 3, 2][self.hand as usize % 4];
        for (seat, cards) in outgoing.into_iter().enumerate() {
            let hand = &mut self.hands[(seat + offset) % 4];
            hand.extend(cards);
            hand.sort_by_key(|card| (card.suit(), Self::power(*card)));
        }
        self.open_hand();
    }

    fn open_hand(&mut self) {
        self.turn = self
            .hands
            .iter()
            .position(|hand| hand.contains(&Card(1)))
            .unwrap();
        self.play_opponents();
    }

    fn penalty(card: Card) -> u16 {
        match (card.suit(), card.rank()) {
            (3, 12) => 13,
            (2, _) => 1,
            _ => 0,
        }
    }

    fn power(card: Card) -> u8 {
        if card.rank() == 1 {
            14
        } else {
            card.rank()
        }
    }

    pub fn legal(&self, seat: usize, card: Card) -> bool {
        let hand = &self.hands[seat];
        if !hand.contains(&card) {
            return false;
        }
        let Some((_, lead)) = self.trick.first() else {
            if self.tricks == 0 {
                return card == Card(1);
            }
            return self.broken || card.suit() != 2 || hand.iter().all(|c| c.suit() == 2);
        };
        if card.suit() == lead.suit() {
            return true;
        }
        if hand.iter().any(|c| c.suit() == lead.suit()) {
            return false;
        }
        self.tricks != 0 || Self::penalty(card) == 0 || hand.iter().all(|&c| Self::penalty(c) != 0)
    }

    fn play_opponents(&mut self) {
        while self.turn != 0 && !self.ready_for_trick && !self.finished {
            let mut cards = self.hands[self.turn]
                .iter()
                .copied()
                .filter(|&c| self.legal(self.turn, c));
            let first = cards.next().unwrap();
            let lead = self.trick.first().map(|(_, card)| card.suit());
            let card = if lead.is_some_and(|suit| suit != first.suit()) {
                cards.fold(first, |a, b| {
                    if (Self::penalty(a), Self::power(a)) < (Self::penalty(b), Self::power(b)) {
                        b
                    } else {
                        a
                    }
                })
            } else {
                cards.fold(first, |a, b| {
                    if Self::power(a) > Self::power(b) {
                        b
                    } else {
                        a
                    }
                })
            };
            self.play(card);
        }
    }

    fn play(&mut self, card: Card) {
        let seat = self.turn;
        self.hands[seat].retain(|&c| c != card);
        self.broken |= card.suit() == 2;
        self.trick.push((seat, card));
        self.turn = (seat + 1) % 4;
        if self.trick.len() == 4 {
            let suit = self.trick[0].1.suit();
            self.turn = self
                .trick
                .iter()
                .filter(|(_, c)| c.suit() == suit)
                .max_by_key(|(_, c)| Self::power(*c))
                .unwrap()
                .0;
            self.points[self.turn] += self
                .trick
                .iter()
                .map(|(_, c)| Self::penalty(*c))
                .sum::<u16>();
            self.tricks += 1;
            if self.tricks == 13 {
                let moon = self.points.iter().position(|&points| points == 26);
                for (seat, score) in self.scores.iter_mut().enumerate() {
                    *score += match moon {
                        Some(shooter) => {
                            if shooter == seat {
                                0
                            } else {
                                26
                            }
                        }
                        None => self.points[seat],
                    };
                }
                self.finished = true;
                self.match_over = self.scores.iter().any(|&score| score >= 100);
            } else {
                self.ready_for_trick = true;
            }
        }
    }
}
