use super::{Input, check_offset};
#[cfg(feature = "encode")]
use super::{Output, write_table};
use varcha_core::{Error, Result};

/// Coordinates returned by co_positions(). A line can have missing columns.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourcePosition {
    /// Starting 1-based line number (or `0` when absent).
    pub line: u32,
    /// Ending 1-based line number.
    pub end_line: u32,
    /// Starting 0-based UTF-8 byte column offset, when recorded.
    pub column: Option<u32>,
    /// Ending 0-based UTF-8 byte column offset, when recorded.
    pub end_column: Option<u32>,
}

/// Half-open byte range and its source coordinates. None marks artificial instructions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Location {
    /// Inclusive range start offset in bytes.
    pub start: u64,
    /// Exclusive range end offset in bytes.
    pub end: u64,
    /// Source coordinates, or `None` for artificial instructions.
    pub position: Option<SourcePosition>,
}

fn line_number(value: i64) -> Result<u32> {
    if !(0..=i32::MAX as i64).contains(&value) {
        return Err(Error::Range);
    }
    Ok(value as u32)
}

impl SourcePosition {
    fn check(&self) -> Result<()> {
        if self.end_line < self.line
            || self.end_line > i32::MAX as u32
            || self.column.is_some_and(|c| c >= i32::MAX as u32)
            || self.end_column.is_some_and(|c| c >= i32::MAX as u32)
        {
            return Err(Error::Range);
        }
        Ok(())
    }
}

impl Input<'_> {
    fn location_uint(&mut self) -> Result<u32> {
        let mut value = 0u64;
        for shift in (0..32).step_by(6) {
            let b = self.take(false)?;
            value |= u64::from(b & 63) << shift;
            if b & 64 == 0 {
                if shift != 0 && b == 0 {
                    return Err(Error::Invalid);
                }
                return value.try_into().map_err(|_| Error::Range);
            }
        }
        Err(Error::Range)
    }

    fn location(&mut self, start: u64, previous: u32) -> Result<Location> {
        let header = self.take(true)?;
        let end = start + 2 * u64::from(1 + (header & 7));
        let code = header >> 3;
        let (line, end_line, column, end_column) = match code {
            0..=9 => {
                let b = self.take(false)?;
                let column = u32::from(code * 8 + (b >> 4));
                (
                    previous,
                    previous,
                    Some(column),
                    Some(column + u32::from(b & 15)),
                )
            }
            10..=12 => {
                let line = line_number(i64::from(previous) + i64::from(code - 10))?;
                (
                    line,
                    line,
                    Some(u32::from(self.take(false)?)),
                    Some(u32::from(self.take(false)?)),
                )
            }
            13 | 14 => {
                let encoded = self.location_uint()?;
                if encoded == 1 {
                    return Err(Error::Invalid); // negative zero
                }
                let magnitude = i64::from(encoded >> 1);
                let delta = if encoded & 1 == 0 {
                    magnitude
                } else {
                    -magnitude
                };
                let line = line_number(i64::from(previous) + delta)?;
                if code == 13 {
                    (line, line, None, None)
                } else {
                    let end_line = line_number(i64::from(line) + i64::from(self.location_uint()?))?;
                    let column = self.location_uint()?.checked_sub(1);
                    let end_column = self.location_uint()?.checked_sub(1);
                    (line, end_line, column, end_column)
                }
            }
            _ => {
                return Ok(Location {
                    start,
                    end,
                    position: None,
                });
            }
        };
        let position = SourcePosition {
            line,
            end_line,
            column,
            end_column,
        };
        position.check()?;
        Ok(Location {
            start,
            end,
            position: Some(position),
        })
    }
}

/// Parse co_linetable with co_firstlineno. A nonempty table must cover exactly code_len bytes.
/// Entries are physical runs of one to eight two-byte units and can divide an inline cache.
pub fn locations(
    table: Option<&[u8]>,
    code_len: u64,
    first_line: u32,
) -> Result<impl Iterator<Item = Result<Location>> + Clone + '_> {
    check_offset(code_len)?;
    let mut previous = line_number(first_line.into())?;
    let mut input = Input(table.ok_or(Error::Context)?);
    let mut start = 0;
    Ok(core::iter::from_fn(move || {
        if input.0.is_empty() {
            return None;
        }
        let result = input.location(start, previous).and_then(|entry| {
            if entry.end > code_len {
                return Err(Error::Range);
            }
            if input.0.is_empty() && entry.end < code_len {
                return Err(Error::Truncated);
            }
            start = entry.end;
            if let Some(p) = entry.position {
                previous = p.line;
            }
            Ok(entry)
        });
        if result.is_err() {
            input.0 = &[];
        }
        Some(result)
    }))
}

#[cfg(feature = "encode")]
impl Output<'_> {
    fn location_uint(&mut self, mut value: u32) -> Result<()> {
        while value >= 64 {
            self.put(64 | (value as u8 & 63))?;
            value >>= 6;
        }
        self.put(value as u8)
    }

    fn location(
        &mut self,
        words: u8,
        position: Option<SourcePosition>,
        previous: &mut u32,
    ) -> Result<()> {
        let header = 0x80 | (words - 1);
        let Some(p) = position else {
            return self.put(header | (15 << 3));
        };
        let delta = p.line as i32 - *previous as i32;
        *previous = p.line;
        if p.line == p.end_line {
            match (p.column, p.end_column) {
                (Some(c), Some(e)) if delta == 0 && c < 80 && e >= c && e - c < 16 => {
                    self.put(header | ((c as u8) & !7))?;
                    return self.put(((c as u8 & 7) << 4) | (e - c) as u8);
                }
                (Some(c), Some(e)) if (0..=2).contains(&delta) && c < 128 && e < 128 => {
                    self.put(header | ((10 + delta as u8) << 3))?;
                    self.put(c as u8)?;
                    return self.put(e as u8);
                }
                _ => {}
            }
        }
        let signed = (delta.unsigned_abs() << 1) | u32::from(delta < 0);
        if p.line == p.end_line && p.column.is_none() && p.end_column.is_none() {
            self.put(header | (13 << 3))?;
            return self.location_uint(signed);
        }
        self.put(header | (14 << 3))?;
        self.location_uint(signed)?;
        self.location_uint(p.end_line - p.line)?;
        self.location_uint(p.column.map_or(0, |v| v + 1))?;
        self.location_uint(p.end_column.map_or(0, |v| v + 1))
    }

    fn run(
        &mut self,
        mut words: u64,
        position: Option<SourcePosition>,
        line: &mut u32,
    ) -> Result<()> {
        // Only the first chunk carries a line delta. Size repeated full chunks in constant time.
        if words > 8 {
            self.location(8, position, line)?;
            words -= 8;
            let groups = words / 8;
            if groups != 0 && self.bytes.is_empty() {
                let before = self.size;
                self.location(8, position, line)?;
                let count = usize::try_from(groups).map_err(|_| Error::Overflow)?;
                let size = (self.size - before)
                    .checked_mul(count)
                    .ok_or(Error::Overflow)?;
                self.size = before.checked_add(size).ok_or(Error::Overflow)?;
            } else {
                for _ in 0..groups {
                    self.location(8, position, line)?;
                }
            }
            words %= 8;
        }
        if words != 0 {
            self.location(words as u8, position, line)?;
        }
        Ok(())
    }
}

#[cfg(feature = "encode")]
pub(super) fn write_locations(
    entries: impl Iterator<Item = Result<Location>> + Clone,
    code_len: u64,
    first_line: u32,
    remapping: bool,
    out: &mut [u8],
) -> Result<usize> {
    check_offset(code_len)?;
    line_number(first_line.into())?;
    write_table(out, |w| {
        let mut line = first_line;
        let mut end = 0;
        let mut saw_entry = false;
        for entry in entries.clone() {
            let e = entry?;
            saw_entry = true;
            check_offset(e.start)?;
            check_offset(e.end)?;
            if e.start != end || e.end < e.start || e.end > code_len {
                return Err(Error::Range);
            }
            if e.start == e.end {
                // A shrinking instruction can remove an entire physical
                // position run. It emits no bytes and does not change the
                // previous line used for the next surviving delta.
                if remapping {
                    continue;
                }
                return Err(Error::Range);
            }
            if let Some(p) = e.position {
                p.check()?;
            }
            w.run((e.end - e.start) / 2, e.position, &mut line)?;
            end = e.end;
        }
        if saw_entry && end != code_len {
            return Err(Error::Range);
        }
        Ok(())
    })
}

/// Write contiguous location ranges, splitting long runs into at most eight words per entry.
#[cfg(feature = "encode")]
pub fn encode_locations(
    entries: &[Location],
    code_len: u64,
    first_line: u32,
    out: &mut [u8],
) -> Result<usize> {
    write_locations(
        entries.iter().copied().map(Ok),
        code_len,
        first_line,
        false,
        out,
    )
}

/// Preserve co_firstlineno and coordinates while mapping physical run boundaries.
/// The deterministic map must cover all boundaries, including zero and the exclusive end.
/// Runs whose entire byte range was deleted are omitted from the new table.
#[cfg(feature = "relocate")]
pub fn remap_locations(
    table: Option<&[u8]>,
    old_len: u64,
    new_len: u64,
    first_line: u32,
    map: impl Fn(u64) -> Option<u64>,
    out: &mut [u8],
) -> Result<usize> {
    let entries = locations(table, old_len, first_line)?.map(|entry| {
        let e = entry?;
        Ok(Location {
            start: map(e.start).ok_or(Error::Context)?,
            end: map(e.end).ok_or(Error::Context)?,
            ..e
        })
    });
    write_locations(entries, new_len, first_line, true, out)
}
