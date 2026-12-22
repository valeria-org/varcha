//! CPython 3.11 and 3.12 code-object side tables. Offsets are relative to co_code, in bytes.
//! Read all entries to validate the entire table. None means unavailable metadata.
//! Use validate_code_object to check logical boundaries against an entire co_code stream.
use varcha_core::{Error, Profile, Result};

mod locations;
pub use locations::*;
#[cfg(feature = "relocate")]
mod splice;
#[cfg(feature = "relocate")]
pub use splice::*;
mod stack;
pub use stack::*;

// Physical opcodes matter here. CPython 3.12.10 stores the inlined SEND
// continuation in the frame's uint16_t return_offset. FOR_ITER_GEN also
// uses the frame field, but its specializer requires oparg <= SHRT_MAX.
// The ordinary FOR_ITER and the list/tuple/range paths permit larger jumps.
fn check_frame_offset(profile: Profile, opcode: u8, words: u32) -> Result<()> {
    let limit = match (profile.mode, opcode) {
        (312, 123 | 168) => u16::MAX,
        (312, 65) => i16::MAX as u16,
        _ => return Ok(()),
    };
    if words > u32::from(limit) {
        return Err(Error::Range);
    }
    Ok(())
}

// 3.12 FOR_ITER and SEND name a particular cleanup instruction.
fn check_cleanup(profile: Profile, code: u8, raw: u8) -> Result<()> {
    let expected = match (profile.mode, super::baseline_opcode(profile, code)) {
        (312, Some(93)) => 4,
        (312, Some(123)) => 5,
        _ => return Ok(()),
    };
    if super::baseline_opcode(profile, raw)
        .ok_or_else(|| super::adaptive::unresolved(profile, raw))?
        != expected
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

/// Check the logical instruction stream, jumps and both side tables. Returns
/// the number of logical instructions. Provide ceil(code.len()/8) scratch
/// bytes. A jump or exception handler must land at the first EXTENDED_ARG
/// of a prefixed instruction. In 3.12 a FOR_ITER or SEND must name its
/// cleanup word. SEND and SEND_GEN offsets must fit the 3.12 frame.
/// FOR_ITER_GEN offsets must fit the specialization guard. A fused
/// snapshot must retain its companion word.
/// Source positions can split long cache runs.
///
/// This checks structure, not the contents of name pools or stack validity.
/// Pass Some(&[]) for a known empty table. None means unavailable context.
pub fn validate_code_object(
    profile: Profile,
    code: &[u8],
    exception_table: Option<&[u8]>,
    line_table: Option<&[u8]>,
    first_line: u32,
    scratch: &mut [u8],
) -> Result<usize> {
    super::check(profile)?;
    let len = code.len() as u64;
    let exceptions = exceptions(exception_table, len)?;
    let locations = locations(line_table, len, first_line)?;
    // Two bits per two-byte unit. The low bit marks an instruction start,
    // the high bit a required boundary. Forward edges need no second decode.
    let required = code.len().div_ceil(8);
    let bits = scratch
        .get_mut(..required)
        .ok_or(Error::Scratch(required))?;
    bits.fill(0);
    let mut mark = |ip: u64, flag: u8| {
        if ip >= len {
            return Err(Error::Range);
        }
        bits[ip as usize / 8] |= flag << (ip % 8);
        Ok(())
    };
    let mut ip = 0;
    let mut count = 0;
    while ip < len {
        let i = super::parse(profile, &code[ip as usize..], ip, true)?;
        let opcode = code[ip as usize + i.offset];
        mark(ip, 1)?;
        if let Some(t) = i.target {
            mark(t, 2)?;
            check_frame_offset(profile, opcode, i.arg)?;
            // CPython 3.12's compiler targets the cleanup opcode itself.
            // The FOR_ITER fast path skips over END_FOR on exhaustion.
            // In 3.11 neither instruction has a separate cleanup opcode.
            check_cleanup(profile, opcode, code[t as usize])?;
        }
        ip += i.end as u64;
        if profile.options & super::ADAPTIVE != 0 {
            super::adaptive::check_companion(profile, opcode, &code[ip as usize..])?;
        }
        count += 1;
    }
    for entry in exceptions {
        let e = entry?;
        mark(e.start, 2)?;
        mark(e.target, 2)?;
        if e.end < len {
            mark(e.end, 2)?;
        }
    }
    if bits.iter().any(|b| (b >> 1) & !b & 0x55 != 0) {
        return Err(Error::Invalid);
    }
    for run in locations {
        run?;
    }
    Ok(count)
}

/// Half-open protected byte range. Unwind to depth, optionally push lasti, then push the exception.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExceptionEntry {
    /// Inclusive protected start offset in bytes.
    pub start: u64,
    /// Exclusive protected end offset in bytes.
    pub end: u64,
    /// Handler entry offset in bytes.
    pub target: u64,
    /// Stack depth to unwind to before pushing optional `lasti` and exception.
    pub depth: u32,
    /// Whether the faulting instruction offset is pushed before the exception.
    pub lasti: bool,
}

fn check_offset(offset: u64) -> Result<()> {
    if offset & 1 != 0 {
        return Err(Error::Alignment);
    }
    if offset > i32::MAX as u64 {
        return Err(Error::Range);
    }
    Ok(())
}

impl ExceptionEntry {
    fn check(&self, previous_end: u64, code_len: u64) -> Result<()> {
        check_offset(self.start)?;
        check_offset(self.end)?;
        check_offset(self.target)?;
        if self.start >= self.end
            || self.end > code_len
            || self.target >= code_len
            || self.depth >= 1 << 29
        {
            return Err(Error::Range);
        }
        if self.start < previous_end {
            return Err(Error::Overlap);
        }
        Ok(())
    }
}

#[derive(Clone)]
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn take(&mut self, marker: bool) -> Result<u8> {
        let (&b, tail) = self.0.split_first().ok_or(Error::Truncated)?;
        if (b & 0x80 != 0) != marker {
            return Err(Error::Invalid);
        }
        self.0 = tail;
        Ok(b & 0x7f)
    }

    // Exception integers use the most significant group first, unlike location integers.
    fn exception_uint(&mut self, marker: bool) -> Result<u32> {
        let mut b = self.take(marker)?;
        if b == 0x40 {
            return Err(Error::Invalid);
        }
        let mut value = u32::from(b & 63);
        while b & 64 != 0 {
            if value >= 1 << 24 {
                return Err(Error::Range);
            }
            b = self.take(false)?;
            value = (value << 6) | u32::from(b & 63);
        }
        Ok(value)
    }

    fn exception(&mut self) -> Result<ExceptionEntry> {
        let start = u64::from(self.exception_uint(true)?) * 2;
        let end = start + u64::from(self.exception_uint(false)?) * 2;
        let target = u64::from(self.exception_uint(false)?) * 2;
        let dl = self.exception_uint(false)?;
        Ok(ExceptionEntry {
            start,
            end,
            target,
            depth: dl >> 1,
            lasti: dl & 1 != 0,
        })
    }
}

/// Parse co_exceptiontable, rejecting malformed markers, truncated entries and overlapping ranges.
/// An empty slice is a known empty table. None returns Error::Context.
pub fn exceptions(
    table: Option<&[u8]>,
    code_len: u64,
) -> Result<impl Iterator<Item = Result<ExceptionEntry>> + Clone + '_> {
    check_offset(code_len)?;
    let mut input = Input(table.ok_or(Error::Context)?);
    let mut end = 0;
    Ok(core::iter::from_fn(move || {
        if input.0.is_empty() {
            return None;
        }
        let result = input.exception().and_then(|entry| {
            entry.check(end, code_len)?;
            end = entry.end;
            Ok(entry)
        });
        if result.is_err() {
            input.0 = &[];
        }
        Some(result)
    }))
}

#[cfg(feature = "encode")]
struct Output<'a> {
    bytes: &'a mut [u8],
    size: usize,
}

#[cfg(feature = "encode")]
impl Output<'_> {
    fn put(&mut self, byte: u8) -> Result<()> {
        if let Some(slot) = self.bytes.get_mut(self.size) {
            *slot = byte;
        }
        self.size = self.size.checked_add(1).ok_or(Error::Overflow)?;
        Ok(())
    }

    fn exception_uint(&mut self, value: u32, mut marker: u8) -> Result<()> {
        let mut shift = 24;
        while shift > 0 && value >> shift == 0 {
            shift -= 6;
        }
        while shift > 0 {
            self.put(marker | 64 | ((value >> shift) as u8 & 63))?;
            marker = 0;
            shift -= 6;
        }
        self.put(marker | (value as u8 & 63))
    }
}

// Validate and measure before touching caller storage. Relocation callbacks must be deterministic.
#[cfg(feature = "encode")]
fn write_table(bytes: &mut [u8], emit: impl Fn(&mut Output<'_>) -> Result<()>) -> Result<usize> {
    let mut sizing = Output {
        bytes: &mut [],
        size: 0,
    };
    emit(&mut sizing)?;
    if sizing.size > bytes.len() {
        return Err(Error::Capacity(sizing.size));
    }
    let mut output = Output { bytes, size: 0 };
    emit(&mut output)?;
    if output.size != sizing.size {
        return Err(Error::Context);
    }
    Ok(output.size)
}

#[cfg(feature = "encode")]
fn write_exceptions(
    entries: impl Iterator<Item = Result<ExceptionEntry>> + Clone,
    code_len: u64,
    out: &mut [u8],
) -> Result<usize> {
    check_offset(code_len)?;
    write_table(out, |w| {
        let mut end = 0;
        for entry in entries.clone() {
            let e = entry?;
            e.check(end, code_len)?;
            w.exception_uint((e.start / 2) as u32, 0x80)?;
            w.exception_uint(((e.end - e.start) / 2) as u32, 0)?;
            w.exception_uint((e.target / 2) as u32, 0)?;
            w.exception_uint((e.depth << 1) | u32::from(e.lasti), 0)?;
            end = e.end;
        }
        Ok(())
    })
}

/// Write a sorted slice of exception handlers into co_exceptiontable.
#[cfg(feature = "encode")]
pub fn encode_exceptions(
    entries: &[ExceptionEntry],
    code_len: u64,
    out: &mut [u8],
) -> Result<usize> {
    write_exceptions(entries.iter().copied().map(Ok), code_len, out)
}

/// Translate every old start, exclusive end and handler target through a deterministic byte-offset map.
/// Return None from the map for unresolved boundaries. The map is called in both passes.
#[cfg(feature = "relocate")]
pub fn remap_exceptions(
    table: Option<&[u8]>,
    old_len: u64,
    new_len: u64,
    map: impl Fn(u64) -> Option<u64>,
    out: &mut [u8],
) -> Result<usize> {
    let entries = exceptions(table, old_len)?.map(|entry| {
        let e = entry?;
        Ok(ExceptionEntry {
            start: map(e.start).ok_or(Error::Context)?,
            end: map(e.end).ok_or(Error::Context)?,
            target: map(e.target).ok_or(Error::Context)?,
            ..e
        })
    });
    write_exceptions(entries, new_len, out)
}
