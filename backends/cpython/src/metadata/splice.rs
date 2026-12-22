//! Whole logical-group edits in baseline CPython code objects.
use super::{
    ExceptionEntry, Location, check_cleanup, check_frame_offset, check_offset, exceptions,
    locations, locations::write_locations, validate_code_object, write_exceptions,
};
use crate::{Parsed, back, editable, encode, parse, prefix_count};
use core::ops::Range;
use varcha_core::{Error, Operand, Profile, Result, State};

/// A borrowed code object. Both tables must be known, even if empty.
#[derive(Clone, Copy, Debug)]
pub struct CodeObject<'a> {
    /// Baseline CPython profile (`PY311` or `PY312`).
    pub profile: Profile,
    /// Raw bytecode bytes (`co_code`).
    pub code: &'a [u8],
    /// Compact exception table bytes (`co_exceptiontable`), or `None` if unavailable.
    pub exceptions: Option<&'a [u8]>,
    /// Source location table bytes (`co_linetable`), or `None` if unavailable.
    pub locations: Option<&'a [u8]>,
    /// First source line number (`co_firstlineno`).
    pub first_line: u32,
}

/// Exact byte counts for all three outputs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpliceSizes {
    /// Output bytecode length in bytes.
    pub code: usize,
    /// Output exception table length in bytes.
    pub exceptions: usize,
    /// Output location table length in bytes.
    pub locations: usize,
}

#[derive(Debug)]
struct Edit<'a> {
    source: CodeObject<'a>,
    cut: Range<usize>,
    replacement: &'a [u8],
}

// Store a 30-bit destination word index plus a 2-bit prefix count. The
// native byte order is private to the scratch buffer. No alignment needed.
type Map = [[u8; 4]];

fn at(map: &Map, old: usize) -> usize {
    (u32::from_ne_bytes(map[old / 2]) >> 2) as usize * 2
}

fn prefixes(map: &Map, old: usize) -> usize {
    (u32::from_ne_bytes(map[old / 2]) & 3) as usize
}

fn set(map: &mut Map, old: usize, new: usize, n: usize) {
    map[old / 2] = (((new as u32) << 1) | n as u32).to_ne_bytes();
}

/// A validated baseline edit borrowing its inputs and placement map.
/// Use [Self::sizes] to provision three buffers before [Self::write].
#[derive(Debug)]
pub struct Splice<'a> {
    edit: Edit<'a>,
    map: &'a Map,
    sizes: SpliceSizes,
}

impl<'a> CodeObject<'a> {
    /// Required scratch bytes, one u32 per original physical boundary,
    /// reused as a validation bitmap for both streams.
    pub fn splice_scratch(&self, replacement_len: usize) -> Result<usize> {
        editable(self.profile)?;
        check_offset(self.code.len() as u64)?;
        check_offset(replacement_len as u64)?;
        let bytes = (self.code.len() / 2 + 1)
            .checked_mul(4)
            .ok_or(Error::Overflow)?;
        Ok(bytes.max(replacement_len.div_ceil(8)))
    }

    /// Replace complete baseline instructions in a half-open byte range.
    /// The replacement is self-contained, including any branch targets.
    /// Retained branches and handler targets follow their original group.
    /// Replacing a targeted first group redirects its incoming edges to the
    /// first replacement group. Deleting a target or losing an interior
    /// exception boundary returns Error::Context. Insertions at protected
    /// endpoints stay outside. New words have no source coordinates.
    pub fn splice(
        self,
        cut: Range<usize>,
        replacement: &'a [u8],
        scratch: &'a mut [u8],
    ) -> Result<Splice<'a>> {
        let needed = self.splice_scratch(replacement.len())?;
        if cut.start > cut.end || cut.end > self.code.len() {
            return Err(Error::Range);
        }
        let scratch = scratch.get_mut(..needed).ok_or(Error::Scratch(needed))?;
        validate_code_object(
            self.profile,
            self.code,
            self.exceptions,
            self.locations,
            self.first_line,
            scratch,
        )?;
        for p in [cut.start, cut.end] {
            check_offset(p as u64)?;
            // validate_code_object leaves an instruction-start bit for each group.
            if p < self.code.len() && scratch[p / 8] & (1 << (p % 8)) == 0 {
                return Err(Error::Context);
            }
        }
        validate_code_object(self.profile, replacement, Some(&[]), Some(&[]), 0, scratch)?;
        let edit = Edit {
            source: self,
            cut,
            replacement,
        };
        let map = &mut scratch.as_chunks_mut::<4>().0[..self.code.len() / 2 + 1];
        let code = edit.layout(map)?;
        let mut plan = Splice {
            edit,
            map,
            sizes: SpliceSizes {
                code,
                ..Default::default()
            },
        };
        plan.sizes.exceptions = measure(plan.handlers(&mut []))?;
        plan.sizes.locations = measure(plan.positions(&mut []))?;
        Ok(plan)
    }
}

fn measure(result: Result<usize>) -> Result<usize> {
    match result {
        Err(Error::Capacity(n)) => Ok(n),
        other => other,
    }
}

impl Edit<'_> {
    fn retained(
        &self,
        range: Range<usize>,
        mut visit: impl FnMut(usize, Parsed) -> Result<()>,
    ) -> Result<()> {
        let mut old = range.start;
        while old < range.end {
            let item = parse(
                self.source.profile,
                &self.source.code[old..],
                old as u64,
                true,
            )?;
            let len = item.end;
            visit(old, item)?;
            old += len;
        }
        Ok(())
    }

    fn target(&self, map: &Map, old: usize) -> Result<usize> {
        if self.cut.contains(&old) && (old != self.cut.start || self.replacement.is_empty()) {
            return Err(Error::Context);
        }
        Ok(at(map, old))
    }

    fn layout(&self, map: &mut Map) -> Result<usize> {
        let before = 0..self.cut.start;
        let after = self.cut.end..self.source.code.len();
        let mut first = true;
        loop {
            let mut cursor = 0usize;
            for (right, range) in [(false, before.clone()), (true, after.clone())] {
                if right {
                    if !self.cut.is_empty() {
                        set(map, self.cut.start, cursor, 0);
                    }
                    cursor = cursor
                        .checked_add(self.replacement.len())
                        .ok_or(Error::Overflow)?;
                    check_offset(cursor as u64)?;
                }
                self.retained(range, |old, item| {
                    let original = item.offset / 2;
                    let count = if !first {
                        prefixes(map, old)
                    } else if item.target.is_some()
                        && original == prefix_count(item.arg)
                        && self.cut.len() > self.replacement.len()
                    {
                        // Compact on shrinks. Explicit extra prefixes remain a floor.
                        0
                    } else {
                        original
                    };
                    let start = cursor;
                    cursor += item.end - item.offset + count * 2;
                    check_offset(cursor as u64)?;
                    set(map, old, start, count);
                    // Right-align old opcode/cache positions. Newly prepended
                    // words inherit the first word's position. Removed leading
                    // prefixes map to an empty run.
                    for k in (2..item.end).step_by(2) {
                        let p = start + (k + count * 2).saturating_sub(item.offset);
                        set(map, old + k, p, 0);
                    }
                    Ok(())
                })?;
            }
            set(map, self.source.code.len(), cursor, 0);
            let mut changed = false;
            for range in [before.clone(), after.clone()] {
                self.retained(range, |old, item| {
                    let Some(t) = item.target else { return Ok(()) };
                    let target = self.target(map, t as usize)?;
                    if self.cut.contains(&(t as usize)) {
                        check_cleanup(self.source.profile, item.code, self.replacement[0])?;
                    }
                    let n = prefixes(map, old);
                    let ip = at(map, old);
                    let next = ip + item.end - item.offset + n * 2;
                    let distance = if back(item.code) {
                        next.checked_sub(target)
                    } else {
                        target.checked_sub(next)
                    }
                    .ok_or(Error::Range)?;
                    let words = (distance / 2) as u32;
                    // Across a forward SEND every widening inside the span
                    // can only increase the offset. Recheck on each pass.
                    check_frame_offset(self.source.profile, item.code, words)?;
                    let required = prefix_count(words);
                    if required > n {
                        set(map, old, ip, required);
                        changed = true;
                    }
                    Ok(())
                })?;
            }
            // Widening can only increase distances across the widened
            // instruction. Each surviving jump can grow at most three times.
            if !changed {
                return Ok(cursor);
            }
            first = false;
        }
    }
}

impl Splice<'_> {
    /// Return the exact output buffer sizes required by [`Self::write`].
    pub fn sizes(&self) -> SpliceSizes {
        self.sizes
    }

    // Only insertion has two distinct destinations for one boundary.
    // Exclusive range ends and the last position on the left stay before it.
    fn left(&self, old: usize) -> usize {
        let ip = at(self.map, old);
        if self.edit.cut.is_empty() && old == self.edit.cut.start {
            ip - self.edit.replacement.len()
        } else {
            ip
        }
    }

    fn handlers(&self, out: &mut [u8]) -> Result<usize> {
        let src = self.edit.source;
        let cut = &self.edit.cut;
        let entries = exceptions(src.exceptions, src.code.len() as u64)?.map(|entry| {
            let e = entry?;
            let start = e.start as usize;
            let end = e.end as usize;
            for p in [start, end] {
                if cut.start < p && p < cut.end {
                    return Err(Error::Context);
                }
            }
            Ok(ExceptionEntry {
                start: at(self.map, start) as u64,
                end: self.left(end) as u64,
                target: self.edit.target(self.map, e.target as usize)? as u64,
                ..e
            })
        });
        write_exceptions(entries, self.sizes.code as u64, out)
    }

    fn positions(&self, out: &mut [u8]) -> Result<usize> {
        let src = self.edit.source;
        let cut = &self.edit.cut;
        if cut.is_empty() && self.edit.replacement.is_empty() {
            let raw = src.locations.ok_or(Error::Context)?;
            let dst = out.get_mut(..raw.len()).ok_or(Error::Capacity(raw.len()))?;
            dst.copy_from_slice(raw);
            return Ok(raw.len());
        }
        if src.locations == Some(&[]) {
            return Ok(0);
        }
        let old = locations(src.locations, src.code.len() as u64, src.first_line)?;
        let before = old.clone().filter_map(|run| match run {
            Ok(p) if p.start >= cut.start as u64 => None,
            entry => Some(entry.map(|p| Location {
                start: at(self.map, p.start as usize) as u64,
                end: self.left(cut.start.min(p.end as usize)) as u64,
                ..p
            })),
        });
        let inserted = Location {
            start: self.left(cut.start) as u64,
            end: at(self.map, cut.end) as u64,
            position: None,
        };
        let after = old.filter_map(|run| match run {
            Ok(p) if p.end <= cut.end as u64 => None,
            entry => Some(entry.map(|p| Location {
                start: at(self.map, cut.end.max(p.start as usize)) as u64,
                end: at(self.map, p.end as usize) as u64,
                ..p
            })),
        });
        let runs = before.chain([Ok(inserted)]).chain(after);
        write_locations(runs, self.sizes.code as u64, src.first_line, true, out)
    }

    /// Write all three buffers after checking each capacity. On undersize
    /// Error::Capacity reports the first insufficient buffer's required size
    /// in argument order. Use sizes() for all three.
    pub fn write(
        &self,
        code: &mut [u8],
        exceptions: &mut [u8],
        locations: &mut [u8],
    ) -> Result<()> {
        for (need, capacity) in [
            (self.sizes.code, code.len()),
            (self.sizes.exceptions, exceptions.len()),
            (self.sizes.locations, locations.len()),
        ] {
            if need > capacity {
                return Err(Error::Capacity(need));
            }
        }
        let cut = &self.edit.cut;
        let src = self.edit.source;
        code[self.left(cut.start)..at(self.map, cut.end)].copy_from_slice(self.edit.replacement);
        for range in [0..cut.start, cut.end..src.code.len()] {
            self.edit.retained(range, |old, item| {
                let new = at(self.map, old);
                let bytes = &src.code[old..old + item.end];
                if let Some(t) = item.target {
                    let (mut i, _) =
                        crate::decode(src.profile, bytes, old as u64, State::default(), true)?;
                    i.operands[0] = Operand::Target(self.edit.target(self.map, t as usize)? as u64);
                    i.modifiers = prefixes(self.map, old) as u64;
                    encode(&i, new as u64, &mut code[new..])?;
                } else {
                    code[new..new + bytes.len()].copy_from_slice(bytes);
                }
                Ok(())
            })?;
        }
        self.handlers(exceptions)?;
        self.positions(locations)?;
        Ok(())
    }
}
