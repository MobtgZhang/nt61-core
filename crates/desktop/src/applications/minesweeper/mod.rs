use alloc::{vec, vec::Vec};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Playing,
    Won,
    Lost,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Difficulty {
    Beginner,
    Intermediate,
    Advanced,
}

impl Difficulty {
    pub const ALL: [Self; 3] = [Self::Beginner, Self::Intermediate, Self::Advanced];

    pub fn label(self) -> &'static str {
        match self {
            Self::Beginner => "Beginner",
            Self::Intermediate => "Intermediate",
            Self::Advanced => "Advanced",
        }
    }

    fn dimensions(self) -> (usize, usize, usize) {
        match self {
            Self::Beginner => (9, 9, 10),
            Self::Intermediate => (16, 16, 40),
            Self::Advanced => (30, 16, 99),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Minesweeper {
    pub mines: Vec<bool>,
    pub revealed: Vec<bool>,
    pub flags: Vec<bool>,
    pub outcome: Outcome,
    pub width: usize,
    pub height: usize,
    pub mine_count: usize,
    pub difficulty: Difficulty,
    pub elapsed: u64,
    started: Option<u64>,
    placed: bool,
    seed: u64,
}
impl Minesweeper {
    pub fn new(seed: u64) -> Self {
        Self::at_difficulty(seed, Difficulty::Beginner)
    }

    pub fn at_difficulty(seed: u64, difficulty: Difficulty) -> Self {
        let (width, height, mine_count) = difficulty.dimensions();
        Self {
            mines: vec![false; width * height],
            revealed: vec![false; width * height],
            flags: vec![false; width * height],
            outcome: Outcome::Playing,
            width,
            height,
            mine_count,
            difficulty,
            elapsed: 0,
            started: None,
            placed: false,
            seed: seed.max(1),
        }
    }

    pub fn reset(&mut self, difficulty: Difficulty) {
        *self = Self::at_difficulty(self.seed.wrapping_add(0x9e3779b97f4a7c15), difficulty);
    }

    pub fn tick(&mut self, now: u64) -> bool {
        let Some(started) = self.started else {
            return false;
        };
        if self.outcome != Outcome::Playing {
            return false;
        }
        let elapsed = now.saturating_sub(started) / 1000;
        if self.elapsed == elapsed {
            return false;
        }
        self.elapsed = elapsed;
        true
    }

    fn neighbors(&self, i: usize) -> impl Iterator<Item = usize> + use<> {
        let (x, y) = ((i % self.width) as i32, (i / self.width) as i32);
        let (width, height) = (self.width as i32, self.height as i32);
        (-1..=1).flat_map(move |dy| {
            (-1..=1).filter_map(move |dx| {
                let (nx, ny) = (x + dx, y + dy);
                ((dx != 0 || dy != 0) && (0..width).contains(&nx) && (0..height).contains(&ny))
                    .then_some((ny * width + nx) as usize)
            })
        })
    }

    pub fn click(&mut self, index: usize, now: u64) {
        self.tick(now);
        if self.revealed.get(index) == Some(&true) {
            self.chord(index);
        } else {
            self.reveal(index);
            if self.placed && self.started.is_none() {
                self.started = Some(now);
            }
        }
    }

    pub fn adjacent(&self, i: usize) -> usize {
        self.neighbors(i).filter(|&j| self.mines[j]).count()
    }
    pub fn flag(&mut self, i: usize) {
        if i < self.mines.len() && !self.revealed[i] && self.outcome == Outcome::Playing {
            self.flags[i] = !self.flags[i];
        }
    }
    fn chord(&mut self, i: usize) {
        let count = self.adjacent(i);
        if self.outcome == Outcome::Playing
            && count != 0
            && self.neighbors(i).filter(|&j| self.flags[j]).count() == count
        {
            for j in self.neighbors(i) {
                if !self.revealed[j] {
                    self.reveal(j);
                }
            }
        }
    }
    pub fn reveal(&mut self, i: usize) {
        if i >= self.mines.len()
            || self.flags[i]
            || self.revealed[i]
            || self.outcome != Outcome::Playing
        {
            return;
        }
        if !self.placed {
            let mut count = 0;
            while count < self.mine_count {
                self.seed ^= self.seed << 13;
                self.seed ^= self.seed >> 7;
                self.seed ^= self.seed << 17;
                let j = (self.seed % self.mines.len() as u64) as usize;
                if j != i && !self.neighbors(i).any(|neighbor| neighbor == j) && !self.mines[j] {
                    self.mines[j] = true;
                    count += 1;
                }
            }
            self.placed = true;
        }
        if self.mines[i] {
            self.revealed[i] = true;
            self.outcome = Outcome::Lost;
            return;
        }
        let mut stack = vec![i];
        while let Some(j) = stack.pop() {
            if self.revealed[j] || self.flags[j] {
                continue;
            }
            self.revealed[j] = true;
            if self.adjacent(j) == 0 {
                for k in self.neighbors(j) {
                    if !self.mines[k] && !self.revealed[k] {
                        stack.push(k);
                    }
                }
            }
        }
        if self
            .mines
            .iter()
            .zip(&self.revealed)
            .all(|(mine, open)| *mine || *open)
        {
            self.outcome = Outcome::Won;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn first_click_is_safe_and_game_can_be_won() {
        let mut g = Minesweeper::new(42);
        g.reveal(40);
        assert_eq!(g.adjacent(40), 0);
        assert_eq!(g.mines.iter().filter(|m| **m).count(), 10);
        for i in 0..81 {
            if !g.mines[i] {
                g.reveal(i);
            }
        }
        assert_eq!(g.outcome, Outcome::Won);
    }
    #[test]
    fn flagged_cells_cannot_be_opened_and_mines_lose() {
        let mut g = Minesweeper::new(1);
        g.flag(0);
        g.reveal(0);
        assert!(!g.revealed[0]);
        g.flag(0);
        g.reveal(0);
        let i = g.mines.iter().position(|m| *m).unwrap();
        g.reveal(i);
        assert_eq!(g.outcome, Outcome::Lost);
    }
    #[test]
    fn advanced_board_uses_all_rows_and_timer_stops_when_lost() {
        let mut game = Minesweeper::at_difficulty(42, Difficulty::Advanced);
        let corner = game.width * game.height - 1;
        game.click(corner, 350);
        assert_eq!(game.adjacent(corner), 0);
        assert_eq!(game.mines.iter().filter(|&&mine| mine).count(), 99);
        assert!(game.tick(2350));
        assert_eq!(game.elapsed, 2);
        let mine = game.mines.iter().position(|&mine| mine).unwrap();
        game.click(mine, 3400);
        assert_eq!(game.outcome, Outcome::Lost);
        assert!(!game.tick(8500));
        assert_eq!(game.elapsed, 3);
    }
}
