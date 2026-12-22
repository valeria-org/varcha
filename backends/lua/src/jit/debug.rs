//! Write LuaJIT v2 records from checked code and immutable metadata.
use super::{
    Chunk, DebugLocal, Error, Prototype, Result, STRIP,
    read::{FOR_NAMES, line_width},
    uleb,
};
use crate::BIG_ENDIAN;

/// Complete packed debug replacement. A LuaJIT record with debug enabled
/// always includes a location per stored word and a name per upvalue.
/// The function's definition interval is first_line..=first_line+line_span.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DebugInfo<'a> {
    /// First source line of the prototype definition.
    pub first_line: usize,
    /// Span covered by encoded line deltas (`first_line..=first_line+line_span`).
    pub line_span: usize,
    /// Absolute source line number for each stored instruction word.
    pub lines: &'a [usize],
    /// NUL-free debug names, one per upvalue.
    pub upvalue_names: &'a [&'a [u8]],
    /// Local lifetime records sorted by ascending `start_pc`.
    pub locals: &'a [DebugLocal<'a>],
}

#[derive(Default)]
struct Writer<'a> {
    out: Option<&'a mut [u8]>,
    pos: usize,
}

impl Writer<'_> {
    fn bytes(&mut self, data: &[u8]) -> Result<()> {
        let end = self.pos.checked_add(data.len()).ok_or(Error::Overflow)?;
        if let Some(out) = self.out.as_deref_mut() {
            out.get_mut(self.pos..end)
                .ok_or(Error::Overflow)?
                .copy_from_slice(data);
        }
        self.pos = end;
        Ok(())
    }

    fn count(&mut self, value: usize) -> Result<()> {
        self.bytes(uleb(value, &mut [0; 5])?)
    }

    fn string(&mut self, name: &[u8]) -> Result<()> {
        if name.contains(&0) {
            return Err(Error::Operand);
        }
        self.bytes(name)?;
        self.bytes(&[0])
    }

    fn line(&mut self, line: usize, first: usize, span: usize, big: bool) -> Result<()> {
        let delta = line
            .checked_sub(first)
            .filter(|&n| n <= span)
            .ok_or(Error::Range)? as u32;
        let width = line_width(span);
        if big {
            self.bytes(&delta.to_be_bytes()[4 - width..])
        } else {
            self.bytes(&delta.to_le_bytes()[..width])
        }
    }

    fn locals<'a>(
        &mut self,
        words: usize,
        records: impl Iterator<Item = Result<DebugLocal<'a>>>,
    ) -> Result<()> {
        let mut prev = 0;
        for item in records {
            let local = item?;
            if local.start_pc < prev || local.end_pc < local.start_pc || local.end_pc > words + 1 {
                return Err(Error::Range);
            }
            if local.special {
                let tag = FOR_NAMES
                    .iter()
                    .position(|&n| n == local.name)
                    .ok_or(Error::Operand)?;
                self.bytes(&[tag as u8 + 1])?;
            } else {
                // Zero terminates the entire local table. 1..6 name the
                // implicit loop registers without a trailing NUL byte.
                if local.name.first().is_none_or(|&b| b <= 6) {
                    return Err(Error::Operand);
                }
                self.string(local.name)?;
            }
            self.count(local.start_pc - prev)?;
            self.count(local.end_pc - local.start_pc)?;
            prev = local.start_pc;
        }
        self.bytes(&[0])
    }
}

impl Prototype<'_> {
    // Measure the packed debug section, then the prototype, before writing
    // anything. All three size fields can independently cross ULEB boundaries.
    fn write(
        &self,
        code: &[u8],
        first: usize,
        span: usize,
        debug: impl Fn(&mut Writer<'_>) -> Result<()>,
        out: &mut [u8],
    ) -> Result<usize> {
        if first
            .checked_add(span)
            .is_none_or(|n| n > i32::MAX as usize)
        {
            return Err(Error::Range);
        }
        let [start, body, count_pos, debug_start, end] = self.wire;
        let bytes = self.chunk.bytes;
        let mut measured = Writer::default();
        debug(&mut measured)?;
        let packed = measured.pos;
        let header_code_pools = |w: &mut Writer<'_>| {
            w.bytes(&bytes[body..count_pos])?;
            w.count(code.len() / 4)?;
            if self.chunk.flags & STRIP == 0 {
                w.count(packed)?;
                if packed != 0 {
                    w.count(first)?;
                    w.count(span)?;
                }
            } else if packed != 0 {
                return Err(Error::Context);
            }
            w.bytes(code)?;
            w.bytes(&bytes[self.code_offset + self.code.len()..debug_start])
        };
        header_code_pools(&mut measured)?;
        let mut length = [0; 5];
        let prefix = uleb(measured.pos, &mut length)?;
        let needed = (bytes.len() - (end - start))
            .checked_add(prefix.len())
            .and_then(|x| x.checked_add(measured.pos))
            .ok_or(Error::Overflow)?;
        if out.len() < needed {
            return Err(Error::Capacity(needed));
        }
        let mut w = Writer {
            out: Some(out),
            pos: 0,
        };
        w.bytes(&bytes[..start])?;
        w.bytes(prefix)?;
        header_code_pools(&mut w)?;
        debug(&mut w)?;
        w.bytes(&bytes[end..])?;
        Ok(w.pos)
    }

    pub(super) fn write_original_debug(
        &self,
        code: &[u8],
        drop: bool,
        out: &mut [u8],
    ) -> Result<usize> {
        let debug = if drop {
            &[][..]
        } else {
            &self.chunk.bytes[self.wire[3]..self.wire[4]]
        };
        self.write(
            code,
            self.first_line,
            self.line_span,
            |w| w.bytes(debug),
            out,
        )
    }
}

impl Chunk<'_> {
    /// Write linked code and all packed records for one prototype. The original
    /// dump must permit debug data. For a globally stripped dump use rewrite
    /// with DebugPolicy::Preserve. Capacity reports the exact full dump size.
    pub fn rewrite_with_debug(
        &self,
        index: usize,
        code: &[u8],
        info: DebugInfo<'_>,
        out: &mut [u8],
    ) -> Result<usize> {
        let p = self.prototype(index)?;
        p.check_code(code, &[])?;
        if self.flags & STRIP != 0
            || info.lines.len() != code.len() / 4
            || info.upvalue_names.len() != p.upvalue_count
        {
            return Err(Error::Context);
        }
        let big = self.profile.options & BIG_ENDIAN != 0;
        p.write(
            code,
            info.first_line,
            info.line_span,
            |w| {
                for &line in info.lines {
                    w.line(line, info.first_line, info.line_span, big)?;
                }
                for &name in info.upvalue_names {
                    w.string(name)?;
                }
                w.locals(code.len() / 4, info.locals.iter().copied().map(Ok))
            },
            out,
        )
    }

    /// Splice a code byte range and retain the definition interval, upvalue
    /// names and mapped local scopes. Supply one absolute source line per new
    /// word if line information exists, otherwise supply an empty slice.
    /// Endpoints at the cut stay fixed except for a scope spanning exactly a
    /// loop body, whose end follows the step. An endpoint removed strictly
    /// inside the range requires an explicit rewrite_with_debug instead.
    /// Scratch may change on failure. The complete dump output is atomic.
    #[cfg(feature = "relocate")]
    pub fn splice_with_debug(
        &self,
        index: usize,
        range: core::ops::Range<usize>,
        replacement: &[u8],
        lines: &[usize],
        scratch: &mut [u8],
        out: &mut [u8],
    ) -> Result<usize> {
        let p = self.prototype(index)?;
        let code = p.splice(range.clone(), replacement, scratch)?;
        if !p.has_debug() {
            if !lines.is_empty() {
                return Err(Error::Context);
            }
            return p.write_original_debug(code, false, out);
        }
        let added = replacement.len() / 4;
        if lines.len() != added {
            return Err(Error::Context);
        }
        let big = self.profile.options & BIG_ENDIAN != 0;
        let width = line_width(p.line_span);
        // Variable PCs include the implicit header. The line table does not.
        let start = range.start / 4 + 1;
        let end = range.end / 4 + 1;
        let map = |pc: usize| {
            if pc <= start {
                Ok(pc)
            } else if pc >= end {
                Ok(pc - (end - start) + added)
            } else {
                Err(Error::Context)
            }
        };
        let body = if range.is_empty() && added != 0 {
            p.for_loop(range.start)
                .ok()
                .filter(|l| l.step == range.start)
                .map(|l| l.body / 4 + 1)
        } else {
            None
        };
        p.write(
            code,
            p.first_line,
            p.line_span,
            |w| {
                w.bytes(&p.lines[..(start - 1) * width])?;
                for &line in lines {
                    w.line(line, p.first_line, p.line_span, big)?;
                }
                w.bytes(&p.lines[(end - 1) * width..])?;
                w.bytes(p.names)?;
                w.locals(
                    code.len() / 4,
                    p.debug_locals().map(|local| {
                        let mut local = local?;
                        local.end_pc = if body == Some(local.start_pc) && local.end_pc == start {
                            local.end_pc + added
                        } else {
                            map(local.end_pc)?
                        };
                        local.start_pc = map(local.start_pc)?;
                        Ok(local)
                    }),
                )
            },
            out,
        )
    }
}
