use super::Random;
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tile {
    pub x: i32,
    pub y: i32,
    pub level: u8,
    pub face: u8,
    pub removed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Mahjong {
    pub tiles: Vec<Tile>,
    pub selected: Option<usize>,
    pub hint: Option<(usize, usize)>,
    history: Vec<(usize, usize)>,
}

impl Mahjong {
    pub fn new(seed: u64) -> Self {
        let mut tiles = Vec::with_capacity(144);
        let mut add = |x, y, level| {
            tiles.push(Tile {
                x,
                y,
                level,
                face: 0,
                removed: false,
            })
        };
        for (row, width) in [12, 8, 10, 12, 12, 10, 8, 12].into_iter().enumerate() {
            for x in 0..width {
                add(12 - width + 2 * x, 2 * row as i32, 0);
            }
        }
        for x in [-2, 24, 26] {
            add(x, 7, 0);
        }
        for level in 1..=3 {
            let width = 8 - 2 * level as i32;
            for row in 0..width {
                for x in 0..width {
                    add(12 - width + 2 * x, 8 - width + 2 * row, level);
                }
            }
        }
        add(11, 7, 4);
        let mut game = Self {
            tiles,
            selected: None,
            hint: None,
            history: Vec::new(),
        };
        let mut random = Random::new(seed);
        // Assign matching faces in a legal removal order, guaranteeing a solution at deal time.
        let mut faces: Vec<_> = (0..72).map(|n| n / 2).collect();
        loop {
            for tile in &mut game.tiles {
                tile.removed = false;
            }
            random.shuffle(&mut faces);
            let solved = faces.iter().all(|&face| {
                let mut open: Vec<_> = (0..144).filter(|&i| game.open(i)).collect();
                if open.len() < 2 {
                    return false;
                }
                random.shuffle(&mut open);
                for i in [open[0], open[1]] {
                    game.tiles[i].removed = true;
                    game.tiles[i].face = face;
                }
                true
            });
            if solved {
                break;
            }
        }
        for tile in &mut game.tiles {
            tile.removed = false;
        }
        game
    }

    pub fn open(&self, index: usize) -> bool {
        let tile = self.tiles[index];
        if tile.removed {
            return false;
        }
        let mut left = false;
        let mut right = false;
        for other in self
            .tiles
            .iter()
            .filter(|other| !other.removed && (tile.y - other.y).abs() < 2)
        {
            let dx = other.x - tile.x;
            if other.level > tile.level && dx.abs() < 2 {
                return false;
            }
            if other.level == tile.level {
                left |= dx == -2;
                right |= dx == 2;
            }
        }
        !left || !right
    }

    pub fn click(&mut self, index: usize) {
        if !self.open(index) {
            return;
        }
        self.hint = None;
        if let Some(first) = self.selected.take() {
            if first == index {
                return;
            }
            if self.tiles[first].face == self.tiles[index].face {
                self.tiles[first].removed = true;
                self.tiles[index].removed = true;
                self.history.push((first, index));
                return;
            }
        }
        self.selected = Some(index);
    }

    pub fn undo(&mut self) {
        if let Some((a, b)) = self.history.pop() {
            self.tiles[a].removed = false;
            self.tiles[b].removed = false;
            self.selected = None;
            self.hint = None;
        }
    }

    pub fn matching_pair(&self) -> Option<(usize, usize)> {
        let mut seen = [None; 36];
        for (i, tile) in self.tiles.iter().enumerate().filter(|(i, _)| self.open(*i)) {
            let face = &mut seen[tile.face as usize];
            if let Some(j) = face.replace(i) {
                return Some((j, i));
            }
        }
        None
    }
}
