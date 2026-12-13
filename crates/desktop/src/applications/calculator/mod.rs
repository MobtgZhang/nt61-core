//! Calculator modes and arithmetic.
use alloc::vec::Vec;
use alloc::{format, string::String};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Standard,
    Scientific,
    Programmer,
    Statistics,
}

pub const MODES: [(Mode, &str); 4] = [
    (Mode::Standard, "Standard"),
    (Mode::Scientific, "Scientific"),
    (Mode::Programmer, "Programmer"),
    (Mode::Statistics, "Statistics"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Function {
    Mode(Mode),
    Scientific(u8),
    Radians,
    Base(u32),
    WordSize,
    AddSample,
    RemoveSample,
    ClearSamples,
    Statistic(u8),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Calculator {
    pub display: String,
    pub mode: Mode,
    pub radians: bool,
    pub base: u32,
    pub bits: u32,
    pub samples: Vec<f64>,
    integer: u64,
    operand: Option<(u64, u8)>,
    integer_memory: u64,
    accumulator: f64,
    pending: Option<u8>,
    repeat: Option<(u8, f64)>,
    fresh: bool,
    pub memory: f64,
    pub error: bool,
}
impl Default for Calculator {
    fn default() -> Self {
        Self {
            display: "0".into(),
            mode: Mode::Standard,
            radians: false,
            base: 10,
            bits: 64,
            samples: Vec::new(),
            integer: 0,
            operand: None,
            integer_memory: 0,
            accumulator: 0.0,
            pending: None,
            repeat: None,
            fresh: true,
            memory: 0.0,
            error: false,
        }
    }
}
impl Calculator {
    fn value(&self) -> f64 {
        self.display.parse().unwrap_or(0.0)
    }
    fn show(&mut self, value: f64) {
        if !value.is_finite() {
            self.display = "Cannot divide by zero / overflow".into();
            self.error = true;
        } else {
            if value != 0.0 && !(1e-9..1e16).contains(&value.abs()) {
                self.display = format!("{value:.10e}");
                return;
            }
            self.display = format!("{value:.10}");
            while self.display.ends_with('0') {
                self.display.pop();
            }
            if self.display.ends_with('.') {
                self.display.pop();
            }
            if self.display == "-0" {
                self.display = "0".into();
            }
        }
    }
    fn apply(&mut self, op: u8, rhs: f64) {
        let v = match op {
            b'+' => self.accumulator + rhs,
            b'-' => self.accumulator - rhs,
            b'*' => self.accumulator * rhs,
            b'/' => self.accumulator / rhs,
            b'^' => libm::pow(self.accumulator, rhs),
            _ => rhs,
        };
        self.show(v);
        self.accumulator = v;
    }
    pub fn press(&mut self, key: u8) {
        if self.mode == Mode::Programmer {
            self.programmer(key);
            return;
        }
        if matches!(key, b'c' | b'C' | 27) {
            self.clear();
            return;
        }
        if self.error {
            return;
        }
        match key {
            b'0'..=b'9' | b'.' => {
                if self.fresh {
                    self.display = "0".into();
                    self.fresh = false;
                }
                if key == b'.' {
                    if !self.display.contains('.') {
                        self.display.push('.');
                    }
                } else if self.display.len() < 16 {
                    if self.display == "0" {
                        self.display.clear();
                    }
                    self.display.push(key as char);
                }
            }
            8 => {
                if !self.fresh {
                    self.display.pop();
                    if self.display.is_empty() || self.display == "-" {
                        self.display = "0".into();
                    }
                }
            }
            b'+' | b'-' | b'*' | b'/' | b'^' => {
                if !self.fresh {
                    if let Some(op) = self.pending {
                        self.apply(op, self.value());
                    } else {
                        self.accumulator = self.value();
                    }
                } else if self.pending.is_none() {
                    self.accumulator = self.value();
                }
                self.pending = Some(key);
                self.fresh = true;
                self.repeat = None;
            }
            b'=' | 13 | 10 => {
                if let Some(op) = self.pending.take() {
                    let rhs = self.value();
                    self.apply(op, rhs);
                    self.repeat = Some((op, rhs));
                } else if let Some((op, rhs)) = self.repeat {
                    self.accumulator = self.value();
                    self.apply(op, rhs);
                }
                self.fresh = true;
            }
            b'%' => self.show(self.accumulator * self.value() / 100.0),
            b'n' => self.show(-self.value()),
            b'r' => self.show(1.0 / self.value()),
            b's' => self.show(libm::sqrt(self.value())),
            b'm' => self.memory = self.value(),
            b'a' => self.memory += self.value(),
            b'p' => {
                self.show(self.memory);
                self.fresh = true;
            }
            b'x' => self.memory = 0.0,
            b'e' => {
                self.display = "0".into();
                self.fresh = true;
            }
            _ => {}
        }
    }

    fn clear(&mut self) {
        self.display = "0".into();
        self.accumulator = 0.0;
        self.pending = None;
        self.repeat = None;
        self.integer = 0;
        self.operand = None;
        self.fresh = true;
        self.error = false;
    }

    pub fn function(&mut self, function: Function) {
        match function {
            Function::Mode(mode) if self.mode != mode => {
                self.clear();
                self.mode = mode;
            }
            Function::Mode(_) => {}
            Function::Radians => self.radians = !self.radians,
            Function::Base(base @ (2 | 8 | 10 | 16)) => {
                self.base = base;
                self.render_integer();
            }
            Function::Base(_) => {}
            Function::WordSize => {
                self.bits = if self.bits == 8 { 64 } else { self.bits / 2 };
                self.integer &= self.mask();
                self.render_integer();
            }
            Function::Scientific(op) if !self.error => {
                let value = self.value();
                let angle = if self.radians {
                    value
                } else {
                    value.to_radians()
                };
                let result = match op {
                    b's' => libm::sin(angle),
                    b'c' => libm::cos(angle),
                    b't' => libm::tan(angle),
                    b'l' => libm::log10(value),
                    b'n' => libm::log(value),
                    b'q' => value * value,
                    b'!' if (0.0..=170.0).contains(&value) && libm::floor(value) == value => {
                        (1..=value as u32).fold(1.0, |product, n| product * f64::from(n))
                    }
                    b'!' => f64::NAN,
                    b'p' => core::f64::consts::PI,
                    _ => return,
                };
                self.show(result);
                self.fresh = false;
            }
            Function::Scientific(_) => {}
            Function::AddSample if !self.error => {
                self.samples.push(self.value());
                self.fresh = true;
            }
            Function::AddSample => {}
            Function::RemoveSample => {
                self.samples.pop();
            }
            Function::ClearSamples => self.samples.clear(),
            Function::Statistic(op) if !self.samples.is_empty() => {
                let count = self.samples.len() as f64;
                let sum: f64 = self.samples.iter().sum();
                let average = sum / count;
                let value = match op {
                    b's' => sum,
                    b'a' => average,
                    b'q' => self.samples.iter().map(|&n| n * n).sum(),
                    b'd' if count > 1.0 => libm::sqrt(
                        self.samples
                            .iter()
                            .map(|&n| (n - average) * (n - average))
                            .sum::<f64>()
                            / (count - 1.0),
                    ),
                    b'd' => f64::NAN,
                    _ => return,
                };
                self.show(value);
                self.fresh = true;
            }
            Function::Statistic(_) => {}
        }
    }

    fn mask(&self) -> u64 {
        u64::MAX >> (64 - self.bits)
    }

    fn signed(&self, value: u64) -> i64 {
        ((value << (64 - self.bits)) as i64) >> (64 - self.bits)
    }

    fn render_integer(&mut self) {
        if self.error {
            return;
        }
        let value = self.integer;
        self.display = match self.base {
            2 => format!("{value:b}"),
            8 => format!("{value:o}"),
            16 => format!("{value:X}"),
            _ => format!("{}", self.signed(value)),
        };
    }

    pub fn has_memory(&self) -> bool {
        if self.mode == Mode::Programmer {
            self.integer_memory != 0
        } else {
            self.memory != 0.0
        }
    }

    fn integer_operation(&mut self) {
        let Some((left, op)) = self.operand.take() else {
            return;
        };
        let right = self.integer;
        self.integer = match op {
            b'+' => left.wrapping_add(right),
            b'-' => left.wrapping_sub(right),
            b'*' => left.wrapping_mul(right),
            b'/' if right != 0 => self.signed(left).wrapping_div(self.signed(right)) as u64,
            b'&' => left & right,
            b'|' => left | right,
            b'^' => left ^ right,
            b'<' => left.checked_shl(right.min(64) as u32).unwrap_or(0),
            b'>' => left.checked_shr(right.min(64) as u32).unwrap_or(0),
            _ => {
                self.display = "Cannot divide by zero".into();
                self.error = true;
                return;
            }
        } & self.mask();
    }

    fn programmer(&mut self, key: u8) {
        if matches!(key, b'c' | 27) {
            self.clear();
            return;
        }
        if self.error {
            return;
        }
        if let Some(digit) = char::from(key).to_digit(self.base) {
            let current = if self.fresh { 0 } else { self.integer };
            if let Some(next) = current
                .checked_mul(u64::from(self.base))
                .and_then(|n| n.checked_add(u64::from(digit)))
                .filter(|&n| n <= self.mask())
            {
                self.integer = next;
                self.fresh = false;
            }
        } else {
            match key {
                8 if !self.fresh => self.integer /= u64::from(self.base),
                b'k' => {
                    self.integer = 0;
                    self.fresh = false;
                }
                b'~' => {
                    self.integer = !self.integer & self.mask();
                    self.fresh = false;
                }
                b'n' => {
                    self.integer = self.integer.wrapping_neg() & self.mask();
                    self.fresh = false;
                }
                b'm' => self.integer_memory = self.integer,
                b'a' => {
                    self.integer_memory =
                        self.integer_memory.wrapping_add(self.integer) & self.mask()
                }
                b'p' => {
                    self.integer = self.integer_memory & self.mask();
                    self.fresh = false;
                }
                b'x' => self.integer_memory = 0,
                b'+' | b'-' | b'*' | b'/' | b'&' | b'|' | b'^' | b'<' | b'>' => {
                    if !self.fresh {
                        self.integer_operation();
                    }
                    self.operand = Some((self.integer, key));
                    self.fresh = true;
                }
                b'=' | 13 | 10 => {
                    self.integer_operation();
                    self.fresh = true;
                }
                _ => {}
            }
        }
        self.render_integer();
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn arithmetic_repeated_equals_and_memory() {
        let mut c = Calculator::default();
        for k in b"12.5+7.5==" {
            c.press(*k);
        }
        assert_eq!(c.display, "27.5");
        c.press(b'm');
        c.press(b'c');
        c.press(b'p');
        assert_eq!(c.display, "27.5");
        for k in b"c8/0=" {
            c.press(*k);
        }
        assert!(c.error);
        c.press(b'c');
        assert_eq!(c.display, "0");
    }
    #[test]
    fn operator_replacement_and_decimal_editing() {
        let mut c = Calculator::default();
        for k in b"5+-2=" {
            c.press(*k);
        }
        assert_eq!(c.display, "3");
        for k in b"c1..2" {
            c.press(*k);
        }
        assert_eq!(c.display, "1.2");
    }

    #[test]
    fn scientific_statistics_and_programmer_modes_keep_their_arithmetic() {
        let mut calc = Calculator::default();
        calc.function(Function::Mode(Mode::Scientific));
        for key in b"30" {
            calc.press(*key);
        }
        calc.function(Function::Scientific(b's'));
        assert_eq!(calc.display, "0.5");

        calc.function(Function::Mode(Mode::Statistics));
        for key in [b'2', b'4'] {
            calc.press(key);
            calc.function(Function::AddSample);
        }
        calc.function(Function::Statistic(b'a'));
        assert_eq!(calc.display, "3");
        calc.function(Function::Statistic(b'd'));
        assert!((calc.value() - core::f64::consts::SQRT_2).abs() < 1e-9);

        calc.function(Function::Mode(Mode::Programmer));
        calc.function(Function::Base(16));
        for _ in 0..3 {
            calc.function(Function::WordSize);
        }
        for key in b"FF&7F=" {
            calc.press(*key);
        }
        assert_eq!(calc.display, "7F");
        calc.function(Function::Base(2));
        assert_eq!(calc.display, "1111111");
        calc.press(b'~');
        calc.function(Function::Base(10));
        assert_eq!(calc.display, "-128");
    }
}
