use super::cards::{Card, Place, Position};
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Flight {
    pub card: Card,
    pub from: Place,
    pub to: Place,
    pub delay: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Step {
    pub after: Position,
    pub flights: Vec<Flight>,
    pub duration: u64,
    pub stagger: u64,
}

impl Step {
    pub fn deal(position: &Position, opening: bool) -> Self {
        let stagger = if opening { 15 } else { 34 };
        let duration = if opening { 190 } else { 235 };
        let mut flights = Vec::new();
        let rows = if opening { 6 } else { 1 };
        for row in 0..rows {
            for (i, pile) in position.columns.iter().enumerate() {
                let at = if opening { row } else { pile.cards.len() - 1 };
                if let Some(&card) = pile.cards.get(at) {
                    flights.push(Flight {
                        card,
                        from: Place::Stock,
                        to: Place::Column(i, at),
                        delay: flights.len() as u64 * stagger,
                    });
                }
            }
        }
        Self {
            after: position.clone(),
            flights,
            duration,
            stagger,
        }
    }

    pub fn transfer(
        position: &Position,
        source: usize,
        at: usize,
        dest: usize,
        dest_at: usize,
    ) -> Self {
        let flights = position.columns[dest].cards[dest_at..]
            .iter()
            .enumerate()
            .map(|(i, &card)| Flight {
                card,
                from: Place::Column(source, at + i),
                to: Place::Column(dest, dest_at + i),
                delay: 0,
            })
            .collect();
        Self {
            after: position.clone(),
            flights,
            duration: 165,
            stagger: 0,
        }
    }

    pub fn flip(position: &Position, column: usize) -> Self {
        let pile = &position.columns[column];
        let mut flights = Vec::new();
        if let Some(&card) = pile.cards.last() {
            let place = Place::Column(column, pile.cards.len() - 1);
            flights.push(Flight {
                card,
                from: place,
                to: place,
                delay: 0,
            });
        }
        Self {
            after: position.clone(),
            flights,
            duration: 150,
            stagger: 0,
        }
    }

    pub fn collect(position: &Position, column: usize, at: usize) -> Self {
        let index = position.completed.len() - 1;
        let king = position.completed[index];
        let stagger = 13;
        let flights = (0..13)
            .rev()
            .enumerate()
            .map(|(i, j)| Flight {
                card: Card(king.0 - j as u8),
                from: Place::Column(column, at + j),
                to: Place::Foundation(index),
                delay: i as u64 * stagger,
            })
            .collect();
        Self {
            after: position.clone(),
            flights,
            duration: 235,
            stagger,
        }
    }

    pub fn length(&self) -> u64 {
        self.duration + self.flights.last().map_or(0, |card| card.delay)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Motion {
    start: Position,
    steps: Vec<Step>,
    elapsed: u64,
    started: Option<u64>,
    pub drag_offset: (i32, i32),
}

impl Motion {
    pub fn opening(target: &Position) -> Self {
        let mut start = target.clone();
        for column in &mut start.columns {
            start.stock.append(&mut column.cards);
            column.hidden = 0;
        }
        Self::forward(&start, &[Step::deal(target, true)]).unwrap()
    }

    pub fn forward(start: &Position, steps: &[Step]) -> Option<Self> {
        (!steps.is_empty()).then(|| Self {
            start: start.clone(),
            steps: steps.to_vec(),
            elapsed: 0,
            started: None,
            drag_offset: (0, 0),
        })
    }

    pub fn reverse(start: &Position, steps: &[Step]) -> Option<Self> {
        let end = &steps.last()?.after;
        let reversed = steps
            .iter()
            .enumerate()
            .rev()
            .map(|(i, step)| {
                let after = if i == 0 { start } else { &steps[i - 1].after };
                let mut flights = step
                    .flights
                    .iter()
                    .map(|flight| Flight {
                        from: flight.to,
                        to: flight.from,
                        delay: step.length() - step.duration - flight.delay,
                        card: flight.card,
                    })
                    .collect::<Vec<_>>();
                if step.stagger != 0 {
                    flights.reverse();
                }
                Step {
                    after: after.clone(),
                    flights,
                    duration: step.duration,
                    stagger: step.stagger,
                }
            })
            .collect::<Vec<_>>();
        Self::forward(end, &reversed)
    }

    pub fn tick(&mut self, now: u64) -> bool {
        let start = *self.started.get_or_insert(now);
        let elapsed = now.saturating_sub(start);
        if elapsed < self.elapsed + 16 {
            return false;
        }
        self.elapsed = elapsed;
        true
    }

    pub fn frame(&self) -> Option<(&Position, &Step, u64, (i32, i32))> {
        let mut elapsed = self.elapsed;
        let mut before = &self.start;
        for (i, step) in self.steps.iter().enumerate() {
            if elapsed < step.length() {
                let offset = if i == 0 { self.drag_offset } else { (0, 0) };
                return Some((before, step, elapsed, offset));
            }
            elapsed -= step.length();
            before = &step.after;
        }
        None
    }
}
