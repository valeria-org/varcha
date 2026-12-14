//! Original scalar data processing examples for the x86-64 decoder comparison.
//! Only the object file's code sections are used. There is no entry point.
#![no_std]

/// Parse a non-empty decimal field, rejecting overflow and invalid digits.
#[inline(never)]
pub fn decimal(field: &[u8]) -> Option<u64> {
    let mut value = 0u64;
    for &byte in field {
        let digit = byte.wrapping_sub(b'0');
        if digit > 9 {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(digit))?;
    }
    (!field.is_empty()).then_some(value)
}

/// Read a variable-length unsigned integer and the number of bytes consumed.
#[inline(never)]
pub fn varint(input: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0;
    for (n, &byte) in input.iter().take(10).enumerate() {
        if n == 9 && byte > 1 {
            return None;
        }
        value |= u64::from(byte & 0x7f) << (7 * n);
        if byte < 128 {
            return Some((value, n + 1));
        }
    }
    None
}

/// Read the day of the week for a Gregorian date with year in 1..=9999.
/// March is the first month of the year in this version of Zeller's formula.
#[inline(never)]
pub fn weekday(year: u32, month: u32, day: u32) -> u32 {
    let y = if month < 3 { year - 1 } else { year };
    let m = if month < 3 { month + 12 } else { month };
    let century = y / 100;
    let low = y % 100;
    (day + 13 * (m + 1) / 5 + low + low / 4 + century / 4 + 5 * century) % 7
}

/// Insert one sample into a sorted buffer with an empty slot at the end.
#[inline(never)]
pub fn insert(sorted: &mut [i32], sample: i32) {
    let Some(mut slot) = sorted.len().checked_sub(1) else {
        return;
    };
    while slot > 0 && sorted[slot - 1] > sample {
        sorted[slot] = sorted[slot - 1];
        slot -= 1;
    }
    sorted[slot] = sample;
}

/// Find the first key at or above the requested threshold.
#[inline(never)]
pub fn lower_bound(keys: &[u64], needle: u64) -> usize {
    let (mut lo, mut hi) = (0, keys.len());
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if keys[mid] < needle {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    lo
}

/// Accumulate a byte histogram, saturating each bin independently.
#[inline(never)]
pub fn frequencies(bins: &mut [u32; 256], data: &[u8]) {
    for &value in data {
        let bin = &mut bins[usize::from(value)];
        *bin = bin.saturating_add(1);
    }
}

/// Convert fixed-point samples to signed 16-bit PCM after applying a gain.
#[inline(never)]
pub fn scale(samples: &mut [i16], gain_q8: i16) {
    for sample in samples {
        let value = (i32::from(*sample) * i32::from(gain_q8) + 128) >> 8;
        *sample = value.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
    }
}

/// Reduce a fraction by Euclid's algorithm, rejecting a zero denominator.
#[inline(never)]
pub fn reduce(num: u64, den: u64) -> Option<(u64, u64)> {
    if den == 0 {
        return None;
    }
    let (mut a, mut b) = (num, den);
    while b != 0 {
        (a, b) = (b, a % b);
    }
    Some((num / a, den / a))
}

/// Expand runs of set bits to their absolute positions.
#[inline(never)]
pub fn positions(words: &[u64], out: &mut [usize]) -> usize {
    let mut used = 0;
    for (index, &word) in words.iter().enumerate() {
        let mut bits = word;
        while bits != 0 {
            if used == out.len() {
                return used;
            }
            out[used] = index * 64 + bits.trailing_zeros() as usize;
            used += 1;
            bits &= bits - 1;
        }
    }
    used
}

/// Delta-decode network-order counters and return the final cumulative value.
#[inline(never)]
pub fn counters(words: &mut [u32], mut start: u32) -> u32 {
    for word in words {
        start = start.wrapping_add(u32::from_be(*word));
        *word = start;
    }
    start
}
