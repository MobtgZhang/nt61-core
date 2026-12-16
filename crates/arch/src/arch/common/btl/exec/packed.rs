use super::{PackedIntegerOp, PackedShift};

fn read(bytes: &[u8]) -> u64 {
    let mut lane = [0; 8];
    lane[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(lane)
}

fn signed(value: u64, lane: usize) -> i64 {
    let shift = 64 - lane * 8;
    ((value << shift) as i64) >> shift
}

fn active_value(value: u64, lane: usize, is_signed: bool) -> i64 {
    if is_signed {
        signed(value, lane)
    } else {
        value as i64
    }
}

fn clamp(value: i64, lane: usize, is_signed: bool) -> u64 {
    if is_signed {
        let limit = 1i64 << (lane * 8 - 1);
        value.clamp(-limit, limit - 1) as u64
    } else {
        value.clamp(0, (1i64 << (lane * 8)) - 1) as u64
    }
}

pub(super) fn unpack(left: [u8; 16], right: [u8; 16], lane: usize, high: bool) -> [u8; 16] {
    let start = if high { 8 } else { 0 };
    let mut result = [0; 16];
    for (index, pair) in result.chunks_exact_mut(lane * 2).enumerate() {
        let offset = start + index * lane;
        pair[..lane].copy_from_slice(&left[offset..offset + lane]);
        pair[lane..].copy_from_slice(&right[offset..offset + lane]);
    }
    result
}

pub(super) fn shift(mut value: [u8; 16], lane: usize, count: u64, shift: PackedShift) -> [u8; 16] {
    let bits = (lane * 8) as u64;
    for bytes in value.chunks_exact_mut(lane) {
        let input = read(bytes);
        let output = match shift {
            PackedShift::ArithmeticRight => (signed(input, lane) >> count.min(bits - 1)) as u64,
            _ if count >= bits => 0,
            PackedShift::Left => input << count,
            PackedShift::LogicalRight => input >> count,
        };
        bytes.copy_from_slice(&output.to_le_bytes()[..lane]);
    }
    value
}

pub(super) fn arithmetic(operation: PackedIntegerOp, left: &mut [u8], right: &[u8]) {
    use PackedIntegerOp::*;
    let lane = match operation {
        Pack {
            lane,
            signed: is_signed,
        } => {
            let mut result = [0; 16];
            let inputs = left.chunks_exact(lane).chain(right.chunks_exact(lane));
            for (dest, input) in result[..left.len()].chunks_exact_mut(lane / 2).zip(inputs) {
                let result = clamp(signed(read(input), lane), lane / 2, is_signed);
                dest.copy_from_slice(&result.to_le_bytes()[..lane / 2]);
            }
            left.copy_from_slice(&result[..left.len()]);
            return;
        }
        Add(lane)
        | Subtract(lane)
        | Equal(lane)
        | Greater(lane)
        | Average(lane)
        | SaturatingAdd { lane, .. }
        | SaturatingSubtract { lane, .. } => lane,
        Min { signed } | Max { signed } => {
            if signed {
                2
            } else {
                1
            }
        }
        MultiplyLowWords | MultiplyHighWords { .. } => 2,
        MultiplyAddWords => 4,
        MultiplyEvenDwords | SumAbsoluteDifferences => 8,
    };
    for (dest, source) in left.chunks_exact_mut(lane).zip(right.chunks_exact(lane)) {
        let a = read(dest);
        let b = read(source);
        let value = match operation {
            Add(_) => a.wrapping_add(b),
            Subtract(_) => a.wrapping_sub(b),
            Equal(_) => 0u64.wrapping_sub(u64::from(a == b)),
            Greater(_) => 0u64.wrapping_sub(u64::from(signed(a, lane) > signed(b, lane))),
            Average(_) => (a + b).div_ceil(2),
            Min { signed } => {
                active_value(a, lane, signed).min(active_value(b, lane, signed)) as u64
            }
            Max { signed } => {
                active_value(a, lane, signed).max(active_value(b, lane, signed)) as u64
            }
            SaturatingAdd { signed, .. } => clamp(
                active_value(a, lane, signed) + active_value(b, lane, signed),
                lane,
                signed,
            ),
            SaturatingSubtract { signed, .. } => clamp(
                active_value(a, lane, signed) - active_value(b, lane, signed),
                lane,
                signed,
            ),
            MultiplyLowWords => a * b,
            MultiplyHighWords { signed } => {
                ((active_value(a, lane, signed) * active_value(b, lane, signed)) >> 16) as u64
            }
            MultiplyEvenDwords => u64::from(a as u32) * u64::from(b as u32),
            MultiplyAddWords => {
                let low = signed(a, 2) * signed(b, 2);
                let high = signed(a >> 16, 2) * signed(b >> 16, 2);
                (low + high) as u64
            }
            SumAbsoluteDifferences => dest
                .iter()
                .zip(source)
                .map(|(a, b)| u64::from(a.abs_diff(*b)))
                .sum(),
            Pack { .. } => unreachable!(),
        };
        dest.copy_from_slice(&value.to_le_bytes()[..lane]);
    }
}
