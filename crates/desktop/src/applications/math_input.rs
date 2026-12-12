use crate::graphics::{Rect, Surface};
use alloc::{string::String, vec::Vec};

type Point = (i32, i32);
type Grid = [bool; 256];

// Handwritten glyphs represented as ordered pen paths. Separate paths permit
// multi-stroke symbols. Raster matching is independent of stroke order.
const GLYPHS: &[(char, &[&[Point]])] = &[
    (
        '0',
        &[&[
            (5, 0),
            (2, 1),
            (0, 5),
            (0, 10),
            (2, 14),
            (6, 15),
            (9, 12),
            (10, 6),
            (9, 2),
            (5, 0),
        ]],
    ),
    ('1', &[&[(0, 4), (5, 0), (5, 15)]]),
    ('1', &[&[(5, 0), (5, 15)]]),
    (
        '2',
        &[&[(0, 3), (2, 0), (7, 0), (10, 3), (9, 6), (0, 15), (10, 15)]],
    ),
    (
        '3',
        &[&[
            (0, 1),
            (6, 0),
            (10, 3),
            (7, 7),
            (3, 7),
            (8, 7),
            (10, 10),
            (9, 13),
            (6, 15),
            (0, 14),
        ]],
    ),
    ('4', &[&[(7, 0), (0, 10), (10, 10)], &[(7, 0), (7, 15)]]),
    (
        '5',
        &[&[
            (10, 0),
            (1, 0),
            (0, 7),
            (6, 6),
            (10, 8),
            (10, 12),
            (7, 15),
            (1, 15),
        ]],
    ),
    (
        '6',
        &[&[
            (9, 0),
            (5, 0),
            (1, 4),
            (0, 9),
            (1, 13),
            (4, 15),
            (8, 14),
            (10, 11),
            (9, 8),
            (5, 7),
            (0, 9),
        ]],
    ),
    ('7', &[&[(0, 0), (10, 0), (3, 15)]]),
    (
        '8',
        &[&[
            (5, 7),
            (1, 5),
            (1, 2),
            (4, 0),
            (7, 0),
            (10, 2),
            (9, 5),
            (5, 7),
            (1, 9),
            (0, 12),
            (3, 15),
            (7, 15),
            (10, 12),
            (9, 9),
            (5, 7),
        ]],
    ),
    (
        '9',
        &[&[
            (10, 6),
            (7, 8),
            (3, 8),
            (0, 6),
            (0, 3),
            (3, 0),
            (7, 0),
            (10, 3),
            (10, 9),
            (8, 13),
            (4, 15),
        ]],
    ),
    ('+', &[&[(0, 5), (10, 5)], &[(5, 0), (5, 10)]]),
    ('−', &[&[(0, 5), (10, 5)]]),
    ('=', &[&[(0, 2), (10, 2)], &[(0, 6), (10, 6)]]),
    ('×', &[&[(0, 0), (10, 10)], &[(10, 0), (0, 10)]]),
    ('/', &[&[(9, 0), (0, 15)]]),
    ('(', &[&[(5, 0), (2, 4), (1, 8), (2, 12), (5, 15)]]),
    (')', &[&[(1, 0), (4, 4), (5, 8), (4, 12), (1, 15)]]),
    ('x', &[&[(0, 0), (10, 13)], &[(10, 0), (0, 13)]]),
    ('y', &[&[(0, 0), (5, 8)], &[(9, 0), (5, 8), (2, 15)]]),
    ('√', &[&[(0, 8), (3, 8), (6, 15), (10, 0), (15, 0)]]),
    (
        'π',
        &[
            &[(0, 0), (12, 0)],
            &[(4, 0), (3, 8), (1, 12)],
            &[(9, 0), (9, 11), (11, 12)],
        ],
    ),
    ('^', &[&[(0, 8), (5, 0), (10, 8)]]),
    ('.', &[&[(0, 0)]]),
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Panel {
    strokes: Vec<Vec<Point>>,
    pub active: bool,
    pub expression: String,
    pub candidates: Vec<String>,
}

pub fn pad(body: Rect) -> Rect {
    Rect::new(
        body.x + 12,
        body.y + 86,
        body.width.saturating_sub(24),
        body.height.saturating_sub(151),
    )
}

impl Panel {
    pub fn pointer(&mut self, bounds: Rect, point: Point, down: bool, held: bool) -> bool {
        if down && bounds.contains(point.0, point.1) && self.strokes.len() < 24 {
            self.strokes.push(Vec::new());
            self.candidates.clear();
            self.active = true;
        }
        if !self.active {
            return false;
        }
        if !held {
            self.active = false;
            self.recognize();
            return true;
        }
        if !bounds.contains(point.0, point.1) {
            return false;
        }
        let position = (point.0 - bounds.x, point.1 - bounds.y);
        let stroke = self.strokes.last_mut().unwrap();
        if stroke.last() == Some(&position) || stroke.len() >= 1024 {
            return false;
        }
        stroke.push(position);
        true
    }

    pub fn clear_ink(&mut self) {
        self.active = false;
        self.strokes.clear();
        self.candidates.clear();
    }

    pub fn accept(&mut self, index: usize) {
        if let Some(candidate) = self
            .candidates
            .get(index)
            .filter(|candidate| self.expression.len() + candidate.len() <= 256)
        {
            self.expression.push_str(candidate);
            self.clear_ink();
        }
    }

    fn recognize(&mut self) {
        let strokes: Vec<_> = self
            .strokes
            .iter()
            .filter(|stroke| !stroke.is_empty())
            .map(Vec::as_slice)
            .collect();
        if let Some((above, below)) = fraction(&strokes) {
            let numerators = recognize_row(&above);
            let denominators = recognize_row(&below);
            self.candidates = alloc::vec![
                alloc::format!("({})/({})", numerators[0], denominators[0]),
                alloc::format!("({})/({})", numerators[1], denominators[0]),
                alloc::format!("({})/({})", numerators[0], denominators[1]),
            ];
        } else {
            self.candidates = recognize_row(&strokes);
        }
    }

    pub fn draw_ink(&self, frame: &mut Surface, bounds: Rect) {
        frame.fill_rect(bounds.x, bounds.y, bounds.width, bounds.height, 0xFFFFFFFF);
        for stroke in &self.strokes {
            if let Some(&first) = stroke.first() {
                let mut mark = |(x, y): Point| {
                    if bounds.contains(bounds.x + x, bounds.y + y) {
                        frame.fill_rect(bounds.x + x, bounds.y + y, 2, 2, 0xFF24334B);
                    }
                };
                mark(first);
                for segment in stroke.windows(2) {
                    line(segment[0], segment[1], &mut mark);
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
struct InkBounds {
    left: i32,
    right: i32,
    top: i32,
    bottom: i32,
}

impl InkBounds {
    fn of(stroke: &[Point]) -> Self {
        let (x, y) = stroke[0];
        stroke.iter().fold(
            Self {
                left: x,
                right: x,
                top: y,
                bottom: y,
            },
            |bounds, &(x, y)| Self {
                left: bounds.left.min(x),
                right: bounds.right.max(x),
                top: bounds.top.min(y),
                bottom: bounds.bottom.max(y),
            },
        )
    }

    fn height(self) -> i32 {
        self.bottom - self.top
    }

    fn union(self, other: Self) -> Self {
        Self {
            left: self.left.min(other.left),
            right: self.right.max(other.right),
            top: self.top.min(other.top),
            bottom: self.bottom.max(other.bottom),
        }
    }
}

fn fraction<'a>(strokes: &[&'a [Point]]) -> Option<(Vec<&'a [Point]>, Vec<&'a [Point]>)> {
    for (index, bar) in strokes.iter().enumerate() {
        let bar = InkBounds::of(bar);
        let width = bar.right - bar.left;
        if width < 24 || bar.height() * 8 > width {
            continue;
        }
        let mut above = Vec::new();
        let mut below = Vec::new();
        for (i, &stroke) in strokes.iter().enumerate() {
            if index == i {
                continue;
            }
            let bounds = InkBounds::of(stroke);
            if bounds.left < bar.left - 4 || bounds.right > bar.right + 4 {
                break;
            }
            if bounds.bottom < bar.top - 2 {
                above.push(stroke);
            } else if bounds.top > bar.bottom + 2 {
                below.push(stroke);
            } else {
                break;
            }
        }
        if !above.is_empty() && !below.is_empty() && above.len() + below.len() + 1 == strokes.len()
        {
            return Some((above, below));
        }
    }
    None
}

fn recognize_row(strokes: &[&[Point]]) -> Vec<String> {
    let mut ordered: Vec<_> = strokes
        .iter()
        .map(|&stroke| (InkBounds::of(stroke), stroke))
        .collect();
    ordered.sort_by_key(|(bounds, _)| bounds.left);
    let mut groups: Vec<(InkBounds, Vec<&[Point]>)> = Vec::new();
    for (bounds, stroke) in ordered {
        if let Some((group, paths)) = groups
            .last_mut()
            .filter(|(group, _)| bounds.left <= group.right)
        {
            *group = group.union(bounds);
            paths.push(stroke);
        } else {
            groups.push((bounds, alloc::vec![stroke]));
        }
    }
    let glyphs: Vec<_> = groups.iter().map(|(_, paths)| rank_glyphs(paths)).collect();
    let Some(uncertain) = glyphs
        .iter()
        .enumerate()
        .min_by_key(|(_, choices)| choices[1].0 - choices[0].0)
        .map(|(i, _)| i)
    else {
        return Vec::new();
    };

    (0..3)
        .map(|choice| {
            let mut text = String::new();
            let mut baseline: Option<InkBounds> = None;
            for (index, ((bounds, _), choices)) in groups.iter().zip(&glyphs).enumerate() {
                let glyph = choices[if index == uncertain { choice } else { 0 }].1;
                let elevated = baseline.is_some_and(|base| {
                    base.height() >= 16
                        && bounds.height() * 4 <= base.height() * 3
                        && bounds.bottom < base.top + base.height() / 2
                        && bounds.left - base.right < base.height()
                });
                if elevated {
                    let superscript = "⁰¹²³⁴⁵⁶⁷⁸⁹"
                        .chars()
                        .nth(glyph.to_digit(10).unwrap_or(10) as usize);
                    if let Some(digit) = superscript {
                        text.push(digit);
                    } else {
                        text.push('^');
                        text.push(glyph);
                    }
                } else {
                    text.push(glyph);
                    baseline = Some(*bounds);
                }
            }
            text
        })
        .collect()
}

fn rank_glyphs(path: &[&[Point]]) -> Vec<(u32, char)> {
    let observed = raster(path);
    let mut ranked: Vec<_> = GLYPHS
        .iter()
        .map(|&(glyph, template)| {
            let example = raster(template);
            let stroke_difference = template.len().abs_diff(path.len()) as u32;
            (
                distance(&observed, &example)
                    + distance(&example, &observed)
                    + 32 * stroke_difference,
                glyph,
            )
        })
        .collect();
    ranked.sort_unstable();
    let mut choices = Vec::<(u32, char)>::new();
    for entry in ranked {
        if !choices.iter().any(|choice| choice.1 == entry.1) {
            choices.push(entry);
        }
        if choices.len() == 3 {
            break;
        }
    }
    choices
}

fn line((x, y): Point, (end_x, end_y): Point, mut mark: impl FnMut(Point)) {
    let steps = x.abs_diff(end_x).max(y.abs_diff(end_y)).max(1) as i32;
    for i in 0..=steps {
        mark((x + (end_x - x) * i / steps, y + (end_y - y) * i / steps));
    }
}

fn raster(strokes: &[&[Point]]) -> Grid {
    let mut grid = [false; 256];
    let (mut left, mut top, mut right, mut bottom) = (i32::MAX, i32::MAX, i32::MIN, i32::MIN);
    for &(x, y) in strokes.iter().flat_map(|stroke| stroke.iter()) {
        left = left.min(x);
        right = right.max(x);
        top = top.min(y);
        bottom = bottom.max(y);
    }
    if left > right {
        return grid;
    }
    let width = right - left;
    let height = bottom - top;
    let size = width.max(height).max(1);
    let scale = |(x, y): Point| {
        (
            (15 - width * 15 / size) / 2 + (x - left) * 15 / size,
            (15 - height * 15 / size) / 2 + (y - top) * 15 / size,
        )
    };
    let mut mark = |(x, y): Point| grid[(y * 16 + x) as usize] = true;
    for stroke in strokes {
        if let Some(&first) = stroke.first() {
            mark(scale(first));
        }
        for segment in stroke.windows(2) {
            line(scale(segment[0]), scale(segment[1]), &mut mark);
        }
    }
    grid
}

fn distance(source: &Grid, target: &Grid) -> u32 {
    let points: Vec<_> = target
        .iter()
        .enumerate()
        .filter(|(_, on)| **on)
        .map(|(i, _)| (i % 16, i / 16))
        .collect();
    let (mut sum, mut count) = (0, 0);
    for i in (0..256).filter(|&i| source[i]) {
        sum += points
            .iter()
            .map(|&(x, y)| {
                let dx = x.abs_diff(i % 16);
                let dy = y.abs_diff(i / 16);
                (dx * dx + dy * dy) as u32
            })
            .min()
            .unwrap_or(450);
        count += 1;
    }
    sum * 16 / count.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_translated_multi_stroke_plus_and_appends_to_expression() {
        let mut panel = Panel::default();
        let bounds = Rect::new(0, 0, 200, 200);
        for (start, end) in [((70, 20), (70, 120)), ((20, 70), (120, 70))] {
            assert!(panel.pointer(bounds, start, true, true));
            assert!(panel.pointer(bounds, end, false, true));
            assert!(panel.pointer(bounds, end, false, false));
        }
        assert_eq!(panel.candidates[0], "+");
        panel.accept(0);
        assert_eq!(panel.expression, "+");
        assert!(panel.strokes.is_empty());
    }

    #[test]
    fn recognizes_a_row_fraction_and_exponent() {
        let one: &[Point] = &[(10, 40), (10, 100)];
        let plus_h: &[Point] = &[(22, 70), (52, 70)];
        let plus_v: &[Point] = &[(37, 55), (37, 85)];
        let two: &[Point] = &[
            (64, 52),
            (72, 40),
            (92, 40),
            (104, 52),
            (100, 64),
            (64, 100),
            (104, 100),
        ];
        assert_eq!(recognize_row(&[two, plus_v, one, plus_h])[0], "1+2");

        let bar: &[Point] = &[(0, 110), (114, 110)];
        let lower_one: &[Point] = &[(52, 120), (52, 180)];
        let mut panel = Panel {
            strokes: [two, bar, lower_one]
                .iter()
                .map(|path| path.to_vec())
                .collect(),
            ..Panel::default()
        };
        panel.recognize();
        assert_eq!(panel.candidates[0], "(2)/(1)");

        let upper_two: Vec<_> = two
            .iter()
            .map(|&(x, y)| ((x - 64) / 2 + 16, y / 2))
            .collect();
        assert_eq!(recognize_row(&[one, &upper_two])[0], "1²");
    }
}
