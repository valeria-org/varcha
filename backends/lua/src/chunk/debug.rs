//! Rebuild the selected function without moving or decoding unrelated metadata.
use super::{BIG_ENDIAN, Chunk, DebugPolicy, Dialect, Error, Format, Local, Prototype, Result};

struct Writer<'a> {
    format: Format,
    output: Option<&'a mut [u8]>,
    pos: usize,
}

impl Writer<'_> {
    fn bytes(&mut self, data: &[u8]) -> Result<()> {
        let end = self.pos.checked_add(data.len()).ok_or(Error::Overflow)?;
        if let Some(output) = self.output.as_mut() {
            output
                .get_mut(self.pos..end)
                .ok_or(Error::Overflow)?
                .copy_from_slice(data);
        }
        self.pos = end;
        Ok(())
    }

    fn unsigned(&mut self, mut value: usize, limit: usize) -> Result<()> {
        // Lua 5.4 loadUnsigned checks the prefix *before* consuming the low
        // seven bits. The highest 128 values therefore cannot be serialized.
        if value >> 7 >= limit >> 7 {
            return Err(Error::Range);
        }
        let mut bytes = [0; (usize::BITS as usize).div_ceil(7)];
        let mut at = bytes.len() - 1;
        bytes[at] = (value as u8 & 127) | 128;
        while value >= 128 {
            value >>= 7;
            at -= 1;
            bytes[at] = value as u8 & 127;
        }
        self.bytes(&bytes[at..])
    }

    fn count(&mut self, n: usize) -> Result<()> {
        if self.format.dialect == Dialect::Lua54 {
            return self.unsigned(n, i32::MAX as usize);
        }
        let n = i32::try_from(n).map_err(|_| Error::Range)?;
        self.bytes(&crate::pack(self.format.profile, n as u32))
    }

    fn name(&mut self, name: &[u8]) -> Result<()> {
        let dialect = self.format.dialect;
        let n = name.len().checked_add(1).ok_or(Error::Overflow)?;
        match dialect {
            Dialect::Lua54 => self.unsigned(n, usize::MAX)?,
            Dialect::Lua53 if n < 255 => self.bytes(&[n as u8])?,
            _ => {
                if dialect == Dialect::Lua53 {
                    self.bytes(&[255])?;
                }
                if self.format.size_t == 4 {
                    let n = u32::try_from(n).map_err(|_| Error::Range)?;
                    self.bytes(&crate::pack(self.format.profile, n))?;
                } else if self.format.profile.options & BIG_ENDIAN != 0 {
                    self.bytes(&(n as u64).to_be_bytes())?;
                } else {
                    self.bytes(&(n as u64).to_le_bytes())?;
                }
            }
        }
        self.bytes(name)?;
        if matches!(dialect, Dialect::Lua51 | Dialect::Lua52) {
            self.bytes(&[0])?;
        }
        Ok(())
    }

    fn locals<'a>(
        &mut self,
        code_len: usize,
        count: usize,
        locals: impl Iterator<Item = Result<Local<'a>>>,
    ) -> Result<()> {
        self.count(count)?;
        let mut previous = 0;
        let mut written = 0;
        for item in locals {
            let local = item?;
            if (local.start | local.end) & 3 != 0 {
                return Err(Error::Alignment);
            }
            // luaF_getlocalname stops when it encounters a future lifetime.
            if local.start < previous || local.start > local.end || local.end > code_len {
                return Err(Error::Range);
            }
            self.name(local.name.ok_or(Error::Context)?)?;
            self.count(local.start / 4)?;
            self.count(local.end / 4)?;
            previous = local.start;
            written += 1;
        }
        if written != count {
            return Err(Error::Context);
        }
        Ok(())
    }

    fn lines<I: Iterator<Item = Result<usize>>>(
        &mut self,
        first: usize,
        count: usize,
        lines: impl Fn() -> I,
    ) -> Result<()> {
        self.count(count)?;
        if self.format.dialect != Dialect::Lua54 {
            for line in lines() {
                self.count(line?)?;
            }
            return Ok(());
        }
        // Stock Lua 5.4 savelineinfo starts from linedefined and forces
        // another absolute record after 128 words, even for flat regions.
        // Replay the line iterator for the trailing table without buffering it.
        let deltas = || {
            let mut previous = first;
            let mut anchor = 0;
            lines().enumerate().map(move |(pc, line)| {
                let line = line?;
                if line > i32::MAX as usize {
                    return Err(Error::Range);
                }
                let delta = if pc - anchor >= 128 || line.abs_diff(previous) >= 128 {
                    anchor = pc;
                    0x80
                } else {
                    (line as i32 - previous as i32) as u8
                };
                previous = line;
                Ok((pc, line, delta))
            })
        };
        let mut anchors = 0;
        for item in deltas() {
            let (_, _, delta) = item?;
            self.bytes(&[delta])?;
            anchors += usize::from(delta == 0x80);
        }
        self.count(anchors)?;
        if anchors != 0 {
            for item in deltas() {
                let (pc, line, delta) = item?;
                if delta == 0x80 {
                    self.count(pc)?;
                    self.count(line)?;
                }
            }
        }
        Ok(())
    }
}

impl Prototype<'_> {
    // Both passes consume only validated, immutable inputs. Complete the
    // size and validity pass before touching even the output's first byte.
    fn write(
        &self,
        code: &[u8],
        debug: impl Fn(&mut Writer<'_>) -> Result<()>,
        out: &mut [u8],
    ) -> Result<usize> {
        let emit = |output: Option<&mut [u8]>| {
            let mut w = Writer {
                format: self.format,
                output,
                pos: 0,
            };
            w.bytes(&self.file[..self.count_at])?;
            w.count(code.len() / 4)?;
            w.bytes(code)?;
            w.bytes(&self.file[self.code_offset + self.code.len()..self.debug_start])?;
            debug(&mut w)?;
            w.bytes(&self.file[self.debug_end..])?;
            Ok(w.pos)
        };
        let size = emit(None)?;
        if out.len() < size {
            return Err(Error::Capacity(size));
        }
        emit(Some(out))
    }

    pub(super) fn write_original_debug(
        &self,
        code: &[u8],
        policy: DebugPolicy,
        out: &mut [u8],
    ) -> Result<usize> {
        let records = match policy {
            DebugPolicy::Preserve => &self.file[self.debug_start..self.debug_end],
            DebugPolicy::DropLocations if self.format.dialect == Dialect::Lua54 => &[0x80; 3][..],
            DebugPolicy::DropLocations => &[0; 8][..],
        };
        self.write(code, |w| w.bytes(records), out)
    }
}

impl Chunk<'_> {
    /// Replace the selected prototype's code and complete location tables.
    /// Provide one source line per physical word or an empty slice to omit
    /// the table. Locals need names and sorted, word-aligned half-open byte
    /// ranges. An empty slice omits all locals. Code must already be linked.
    /// The caller owns lexical correctness. Source, function definition lines,
    /// upvalue names, nested prototypes and other metadata are retained.
    ///
    /// All failures leave output untouched. Capacity reports the exact size.
    pub fn rewrite_with_debug(
        &self,
        index: usize,
        code: &[u8],
        lines: &[usize],
        locals: &[Local<'_>],
        out: &mut [u8],
    ) -> Result<usize> {
        let p = self.prototype(index)?;
        p.check_code(code)?;
        if !lines.is_empty() && lines.len() != code.len() / 4 {
            return Err(Error::Context);
        }
        p.write(
            code,
            |w| {
                w.lines(p.first_line, lines.len(), || lines.iter().copied().map(Ok))?;
                w.locals(code.len(), locals.len(), locals.iter().copied().map(Ok))
            },
            out,
        )
    }

    /// Splice complete instruction groups and rebuild location records.
    /// If this prototype has line information, provide one absolute source
    /// line per replacement word, including payloads. Otherwise pass &[].
    ///
    /// Local endpoints through range.start stay fixed. Endpoints at or
    /// after range.end move by the byte length change. At a pure insertion,
    /// an endpoint exactly at the cut stays fixed except that a scope
    /// spanning exactly a loop body follows its step, even for empty
    /// loops. Removing an interior endpoint is ambiguous and returns
    /// Context. For changes to lexical
    /// scope, use Prototype::splice followed by Chunk::rewrite_with_debug.
    ///
    /// Scratch holds the entire new code and can change on failure. Output
    /// holds the complete chunk and remains untouched until validation and
    /// sizing have succeeded.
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
        let has_lines = !p.lines.is_empty();
        let expected = if has_lines { replacement.len() / 4 } else { 0 };
        if lines.len() != expected {
            return Err(Error::Context);
        }
        let words = if has_lines { code.len() / 4 } else { 0 };
        let from = range.start / 4;
        let after = from + lines.len();
        let mapped_lines = || {
            let mut old = p.word_lines();
            (0..words).map(move |pc| {
                if (from..after).contains(&pc) {
                    return Ok(lines[pc - from]);
                }
                let skip = if pc == after {
                    (range.end - range.start) / 4
                } else {
                    0
                };
                old.nth(skip).ok_or(Error::Context)??.ok_or(Error::Context)
            })
        };
        let map = |at: usize| {
            if at <= range.start {
                Ok(at)
            } else if at >= range.end {
                Ok(at - range.len() + replacement.len())
            } else {
                Err(Error::Context)
            }
        };
        // The variables introduced by a for statement cover [body, step).
        // Appending a word just before the step extends those lifetimes,
        // including the zero-width records of a previously empty loop.
        let body_start = if range.is_empty() && !replacement.is_empty() && p.local_count != 0 {
            p.for_loop(range.start)
                .ok()
                .filter(|info| info.step == range.start)
                .map(|info| info.body)
        } else {
            None
        };
        p.write(
            code,
            |w| {
                w.lines(p.first_line, words, mapped_lines)?;
                w.locals(
                    code.len(),
                    p.local_count,
                    p.locals().map(|local| {
                        Ok(Local {
                            start: map(local.start)?,
                            end: if Some(local.start) == body_start && local.end == range.start {
                                local.end + replacement.len()
                            } else {
                                map(local.end)?
                            },
                            ..local
                        })
                    }),
                )
            },
            out,
        )
    }
}
