use super::cards::Card;
use crate::graphics::{surface::lerp_color, Rect, Surface};

fn inset(b: Rect, n: u32) -> Rect {
    Rect::new(
        b.x + n as i32,
        b.y + n as i32,
        b.width.saturating_sub(2 * n),
        b.height.saturating_sub(2 * n),
    )
}

fn offset(b: Rect, x: i32, y: i32) -> Rect {
    Rect::new(b.x + x, b.y + y, b.width, b.height)
}

fn paint(frame: &mut Surface, b: Rect, mut pixel: impl FnMut(u32, u32) -> u32) {
    let Some(clip) = frame.drawing_bounds().intersection(&b) else {
        return;
    };
    for y in clip.y..clip.y + clip.height as i32 {
        for x in clip.x..clip.x + clip.width as i32 {
            frame.blend_pixel(
                x as u32,
                y as u32,
                pixel((x - b.x) as u32, (y - b.y) as u32),
            );
        }
    }
}

pub(super) fn felt(frame: &mut Surface, b: Rect) {
    paint(frame, b, |x, y| {
        let u = (x as i32 * 256 / b.width as i32 - 128).abs();
        let v = y as i32 * 256 / b.height as i32;
        let light = (255 - u * u / 96 - v * v / 310).clamp(0, 255) as u32;
        let weave = ((x ^ y) & 1) + ((x.wrapping_mul(67) ^ y.wrapping_mul(101)) >> 5 & 3);
        let shade = lerp_color(0xff00341f, 0xff2d8654, light);
        let red = ((shade >> 16) & 0xff).saturating_sub(weave);
        let green = ((shade >> 8) & 0xff).saturating_sub(weave);
        let blue = (shade & 0xff).saturating_sub(weave);
        0xff00_0000 | red << 16 | green << 8 | blue
    });
}

fn circle(x: f32, y: f32, cx: f32, cy: f32, r: f32) -> bool {
    let (x, y) = (x - cx, y - cy);
    x * x + y * y < r * r
}

fn suit_contains(suit: u8, x: f32, y: f32) -> bool {
    let x = x.abs();
    let stem = (-0.02..=0.84).contains(&y) && x < 0.11 + y * y * 0.29;
    match suit {
        0 => stem || circle(x, y, 0.0, -0.44, 0.38) || circle(x, y, 0.45, 0.08, 0.38),
        1 => x + 0.79 * y.abs() < 0.72,
        2 | 3 => {
            let tip = if suit == 2 { y } else { -y };
            circle(x, tip, 0.40, -0.28, 0.46)
                || (-0.28..0.87).contains(&tip) && x < (0.87 - tip) * (0.55 + tip * 0.23)
                || suit == 3 && stem
        }
        _ => false,
    }
}

fn pip(frame: &mut Surface, x: i32, y: i32, size: u32, suit: u8, ink: u32, rotated: bool) {
    if size == 0 {
        return;
    }
    let bounds = Rect::new(x - size as i32 / 2, y - size as i32 / 2, size, size);
    let scale = 2.0 / (size * 4) as f32;
    paint(frame, bounds, |x, y| {
        let mut covered = 0;
        for sy in [0.5, 1.5, 2.5, 3.5] {
            let at = ((y * 4) as f32 + sy) * scale - 1.0;
            let v = if rotated { -at } else { at };
            for sx in [0.5, 1.5, 2.5, 3.5] {
                let u = ((x * 4) as f32 + sx) * scale - 1.0;
                covered += u32::from(suit_contains(suit, u, v));
            }
        }
        covered * 255 / 16 << 24 | ink & 0x00ff_ffff
    });
}

// Small angled serif figures, drawn twice with a half-turn around the card center.
const RANKS: [[u8; 9]; 13] = [
    [12, 12, 18, 18, 18, 30, 33, 33, 51], // A
    [14, 17, 17, 2, 4, 8, 16, 17, 31],
    [14, 17, 1, 2, 6, 1, 1, 17, 14],
    [6, 6, 10, 10, 18, 31, 2, 2, 7],
    [31, 16, 16, 30, 1, 1, 1, 17, 14],
    [6, 8, 16, 16, 30, 17, 17, 17, 14],
    [31, 17, 1, 2, 4, 4, 8, 8, 8],
    [14, 17, 17, 17, 14, 17, 17, 17, 14],
    [14, 17, 17, 17, 15, 1, 1, 2, 12],
    [151, 213, 149, 149, 149, 149, 149, 149, 247],
    [15, 2, 2, 2, 2, 2, 18, 18, 12], // J
    [14, 17, 17, 17, 17, 17, 21, 18, 13],
    [59, 18, 20, 24, 24, 20, 18, 18, 59],
];

fn indices(frame: &mut Surface, b: Rect, card: Card, ink: u32) {
    let mask = RANKS[usize::from(card.rank() - 1)];
    let columns = match card.rank() {
        10 => 8,
        1 | 13 => 6,
        _ => 5,
    };
    let height = (b.height / 7).clamp(7, 20);
    let width = (height * columns / 9).max(4);
    let symbol = (b.width / 6).clamp(5, 15);
    let margin = (b.width / 18).max(2) as i32;
    let left = b.x + margin;
    let top = b.y + margin;
    let right = b.x + b.width as i32 - margin;
    let bottom = b.y + b.height as i32 - margin;
    let center = (width.max(symbol) / 2) as i32;
    for (x, y, rotated) in [
        (left, top, false),
        (right - width as i32, bottom - height as i32, true),
    ] {
        paint(frame, Rect::new(x, y, width, height), |mut x, mut y| {
            if rotated {
                x = width - 1 - x;
                y = height - 1 - y;
            }
            let i = y * 9 / height;
            let j = columns - 1 - x * columns / width;
            if mask[i as usize] & (1 << j) != 0 {
                ink
            } else {
                0
            }
        });
        let vertical = (height + symbol.div_ceil(2) + 1) as i32;
        let (cx, cy) = if rotated {
            (right - center, bottom - vertical)
        } else {
            (left + center, top + vertical)
        };
        pip(frame, cx, cy, symbol, card.suit(), ink, rotated);
    }
}

fn polygon(frame: &mut Surface, b: Rect, points: &[(i32, i32)], color: u32, rotated: bool) {
    let vertices: alloc::vec::Vec<_> = points
        .iter()
        .map(|&(x, y)| {
            let (x, y) = if rotated { (100 - x, 100 - y) } else { (x, y) };
            (
                b.x * 2 + x * b.width as i32 / 50,
                b.y * 2 + y * b.height as i32 / 50,
            )
        })
        .collect();
    let Some(clip) = frame.drawing_bounds().intersection(&b) else {
        return;
    };
    let first_y = (vertices.iter().map(|v| v.1).min().unwrap() / 2).max(clip.y);
    let last_y = (vertices.iter().map(|v| v.1).max().unwrap() / 2).min(clip.y + clip.height as i32);
    for y in first_y..last_y {
        let scan = y * 2 + 1;
        let mut edges = [0i32; 16];
        let mut count = 0;
        for (&(a, ay), &(c, cy)) in vertices.iter().zip(vertices.iter().cycle().skip(1)) {
            if (ay > scan) != (cy > scan) {
                edges[count] = a + (c - a) * (scan - ay) / (cy - ay);
                count += 1;
            }
        }
        edges[..count].sort_unstable();
        for row in edges[..count].chunks_exact(2) {
            let (start, end) = ((row[0] + 1) / 2, (row[1] + 1) / 2);
            frame.fill_rect(start, y, (end - start) as u32, 1, color);
        }
    }
}

fn court(frame: &mut Surface, b: Rect, rank: u8) {
    frame.fill_rect(b.x, b.y, b.width, b.height, 0xff253046);
    let gold = 0xffedb844;
    let ivory = 0xffffda9f;
    let shadow = 0xffa95132;
    let robe = if rank == 12 { 0xffa7264b } else { 0xffa93026 };
    for turned in [false, true] {
        let mut draw = |points: &[(i32, i32)], color| polygon(frame, b, points, color, turned);
        draw(
            &[
                (3, 49),
                (12, 33),
                (35, 30),
                (53, 33),
                (72, 27),
                (90, 35),
                (98, 50),
            ],
            robe,
        );
        draw(
            &[
                (13, 33),
                (24, 31),
                (66, 47),
                (89, 36),
                (97, 43),
                (72, 50),
                (49, 50),
            ],
            gold,
        );
        draw(&[(17, 49), (27, 37), (41, 41), (36, 49)], 0xff304c7a);
        draw(
            &[
                (49, 46),
                (53, 48),
                (61, 46),
                (68, 49),
                (75, 46),
                (85, 50),
                (48, 50),
            ],
            0xff621b2c,
        );
        draw(
            &[
                (31, 29),
                (30, 12),
                (39, 5),
                (61, 4),
                (74, 10),
                (78, 28),
                (67, 32),
                (61, 39),
                (39, 34),
            ],
            0xff3b231d,
        );
        draw(
            &[
                (39, 15),
                (59, 12),
                (69, 18),
                (70, 22),
                (77, 25),
                (69, 27),
                (68, 32),
                (58, 35),
                (45, 29),
            ],
            ivory,
        );
        draw(
            &[
                (42, 19),
                (48, 20),
                (46, 28),
                (55, 33),
                (63, 34),
                (58, 36),
                (45, 32),
            ],
            shadow,
        );
        draw(&[(58, 20), (66, 20), (64, 23), (60, 22)], 0xff302521);
        match rank {
            11 => {
                draw(
                    &[
                        (29, 13),
                        (25, 10),
                        (44, 4),
                        (61, 5),
                        (72, 11),
                        (61, 15),
                        (47, 12),
                    ],
                    0xff43709e,
                );
                draw(
                    &[(25, 13), (36, 9), (67, 11), (74, 15), (57, 14), (46, 16)],
                    gold,
                );
                draw(
                    &[(16, 49), (15, 33), (12, 18), (15, 14), (20, 33), (21, 49)],
                    gold,
                );
                draw(&[(10, 29), (22, 28), (23, 31), (10, 32)], ivory);
            }
            12 => {
                draw(
                    &[(28, 11), (32, 29), (39, 33), (34, 39), (27, 32), (23, 17)],
                    gold,
                );
                draw(
                    &[
                        (29, 13),
                        (28, 5),
                        (39, 10),
                        (48, 4),
                        (57, 9),
                        (65, 5),
                        (70, 14),
                        (50, 13),
                    ],
                    gold,
                );
                draw(&[(75, 48), (82, 22), (85, 20), (79, 48)], 0xff76a259);
                draw(
                    &[
                        (83, 25),
                        (74, 20),
                        (78, 15),
                        (84, 16),
                        (88, 13),
                        (93, 18),
                        (88, 24),
                    ],
                    0xffdb5a50,
                );
                draw(&[(83, 18), (88, 17), (89, 20), (84, 22)], gold);
            }
            _ => {
                draw(
                    &[
                        (30, 13),
                        (26, 5),
                        (36, 8),
                        (39, 2),
                        (48, 8),
                        (57, 2),
                        (63, 8),
                        (73, 4),
                        (69, 13),
                    ],
                    gold,
                );
                draw(
                    &[
                        (35, 10),
                        (38, 9),
                        (41, 11),
                        (37, 12),
                        (44, 10),
                        (51, 9),
                        (54, 11),
                        (49, 12),
                        (57, 10),
                        (63, 9),
                        (66, 11),
                    ],
                    0xffb63529,
                );
                draw(
                    &[(52, 26), (60, 27), (70, 25), (67, 33), (63, 38), (54, 33)],
                    0xff523124,
                );
                draw(
                    &[(14, 31), (16, 12), (20, 8), (22, 13), (20, 31)],
                    0xfff4e7ce,
                );
                draw(
                    &[
                        (11, 31),
                        (26, 29),
                        (27, 33),
                        (12, 35),
                        (19, 35),
                        (19, 46),
                        (16, 47),
                        (15, 35),
                    ],
                    gold,
                );
            }
        }
        draw(&[(23, 47), (32, 43), (36, 45), (28, 48)], gold);
        draw(&[(70, 42), (74, 38), (80, 39), (83, 42), (76, 44)], ivory);
    }
    frame.stroke_rounded_rect(b, 0, 1, 0xff98773f);
}

fn back(frame: &mut Surface, b: Rect) {
    paint(frame, b, |x, y| {
        let bevel = x.min(b.width - 1 - x).min(y.min(b.height - 1 - y));
        if bevel == 0 {
            return 0xff234269;
        }
        if bevel == 1 {
            return 0xffa3c9e5;
        }
        let u = x.min(b.width - 1 - x);
        let v = y.min(b.height - 1 - y);
        let lattice = (u + v) % 8 == 0 || (u + 8 - v % 8) % 8 == 0;
        let knot = (u ^ v) & 7 == 4 && (u + v) & 3 == 0;
        let glow = (v * 380 / b.height + (b.width / 2 - u) * 70 / b.width).min(255);
        if bevel == 2 || knot {
            lerp_color(0xff406e9d, 0xffaacde1, glow)
        } else if lattice {
            lerp_color(0xff335d89, 0xff6898c7, glow)
        } else {
            lerp_color(0xff10274e, 0xff416d9e, glow)
        }
    });
    let cx = b.x + b.width as i32 / 2;
    let cy = b.y + b.height as i32 / 2;
    let span = b.width / 2;
    let crest = Rect::new(cx - span as i32 / 2, cy - span as i32 / 2, span, span);
    frame.rounded_rect(crest, span / 2, 0xff94b8d4);
    frame.rounded_rect(inset(crest, 1), span / 2, 0xff2b527f);
    frame.stroke_rounded_rect(inset(crest, 3), span / 2, 1, 0xff648db6);
    pip(frame, cx, cy, b.width / 3, 3, 0xffdaedf5, false);
}

pub(super) fn card(frame: &mut Surface, b: Rect, face: Card, face_down: bool, highlight: bool) {
    if b.width <= 2 || b.height <= 6 {
        return;
    }
    let radius = (b.width / 13).clamp(2, 7);
    frame.blend_rounded_rect(offset(b, 2, 4), radius + 1, 0x43001411);
    frame.blend_rounded_rect(offset(b, 1, 2), radius, 0x5900130e);
    frame.blend_rounded_rect(b, radius, if highlight { 0xffffc438 } else { 0xff42564c });
    let inner = inset(b, 1);
    frame.rounded_rect(inner, radius.saturating_sub(1), 0xfffdfdfb);
    paint(frame, inset(b, 2), |_, y| {
        let scale = y * 255 / b.height;
        lerp_color(0xfffffff9, 0xffeef2f2, scale)
    });
    if b.width < 18 {
        return;
    }
    if face_down {
        back(frame, inset(b, 4));
        return;
    }
    let ink = if face.red() { 0xffb21928 } else { 0xff19212a };
    indices(frame, b, face, ink);
    if b.width < 34 {
        return;
    }
    let mark = |frame: &mut Surface, x: i32, y: i32, size| {
        pip(
            frame,
            b.x + x * b.width as i32 / 100,
            b.y + y * b.height as i32 / 100,
            size,
            face.suit(),
            ink,
            y > 50,
        );
    };
    let size = (b.width / 5).min(24);
    match face.rank() {
        1 => mark(frame, 50, 50, b.width * 43 / 100),
        2 | 3 => {
            mark(frame, 50, 22, size);
            mark(frame, 50, 78, size);
            if face.rank() == 3 {
                mark(frame, 50, 50, size);
            }
        }
        4..=10 => {
            for x in [32, 68] {
                for &y in match face.rank() {
                    4 | 5 => &[19, 81][..],
                    6..=8 => &[19, 50, 81],
                    _ => &[17, 39, 61, 83],
                } {
                    mark(frame, x, y, size);
                }
            }
            for &y in match face.rank() {
                5 | 9 => &[50][..],
                7 => &[35],
                8 => &[35, 65],
                10 => &[28, 72],
                _ => &[],
            } {
                mark(frame, 50, y, size);
            }
        }
        rank => court(
            frame,
            Rect::new(
                b.x + (b.width * 22 / 100) as i32,
                b.y + (b.height * 18 / 100) as i32,
                b.width * 56 / 100,
                b.height * 64 / 100,
            ),
            rank,
        ),
    }
}
