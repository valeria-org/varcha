use super::snapshot::{self, TraceStart};
use super::{FR2, GcConstant, MAX_BC, Number, P_BITOP, P_VARARG, Prototype};
use crate::{Dialect, Kind, decode, unpack};
use varcha_core::{Error, Instruction, Profile, Result};

/// Classification of a matched LuaJIT loop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForKind {
    /// Numeric `for` loop (`FORI` / `FORL`).
    Numeric,
    /// An ISNEXT setup selects ITERN. Ordinary iterators use JMP and ITERC.
    Generic {
        /// Number of results requested by the iterator call.
        results: u8,
        /// `true` for `ISNEXT` + `ITERN`, `false` for `JMP` + `ITERC`.
        specialized: bool,
    },
}

/// Matched compiler loop. Anchors are byte offsets from the first stored
/// word. The iterator step includes both the call and the ITERL branch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForLoop {
    /// Numeric or generic loop form.
    pub kind: ForKind,
    /// First of the three internal control registers.
    pub base: u8,
    /// Byte offset of the setup instruction.
    pub prep: usize,
    /// Byte offset of the first instruction of the loop body.
    pub body: usize,
    /// Byte offset of the loop step (`FORL`, `ITERC`, or `ITERN`).
    pub step: usize,
    /// Byte offset immediately after the loop step instruction(s).
    pub exit: usize,
    /// Whether the enclosing dump uses two-slot `FR2` frames.
    pub fr2: bool,
}

impl ForLoop {
    /// Loop registers including iterator call scratch and the FR2 frame gap.
    pub fn registers(self) -> core::ops::Range<u16> {
        let start = u16::from(self.base);
        let slots = match self.kind {
            ForKind::Numeric => 4,
            ForKind::Generic { results, .. } => 3 + u16::from(results).max(3 + u16::from(self.fr2)),
        };
        start..start + slots
    }
}

// PCs in the checker count serialized words, without the loader's header.
#[derive(Clone, Copy)]
pub(super) struct Body<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) profile: Profile,
    pub(super) fr2: usize,
    // Dump bodies have no patches. For a runtime body, PC 0 has already
    // been checked and discarded, so body index n has trace PC n + 1.
    pub(super) traces: Option<&'a [TraceStart]>,
}

#[derive(Clone, Copy)]
pub(super) struct Frame<'a> {
    pub(super) stack: u8,
    pub(super) vararg: bool,
    pub(super) prototype: Option<&'a Prototype<'a>>,
}

#[derive(Clone, Copy)]
struct Word {
    op: u8,
    a: usize,
    b: usize,
    c: usize,
    d: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pool {
    String,
    Cdata,
    Table,
    Child,
}

impl Word {
    fn new(raw: u32) -> Self {
        Self {
            op: raw as u8,
            a: (raw >> 8) as u8 as usize,
            b: (raw >> 24) as usize,
            c: (raw >> 16) as u8 as usize,
            d: (raw >> 16) as usize,
        }
    }

    fn gc(self) -> Option<(usize, Pool)> {
        Some(match self.op {
            6 | 7 | 39 | 47 | 54 | 55 => (self.d, Pool::String),
            57 | 61 => (self.c, Pool::String),
            40 => (self.d, Pool::Cdata),
            51 => (self.d, Pool::Child),
            53 => (self.d, Pool::Table),
            _ => return None,
        })
    }

    fn open(self) -> bool {
        matches!(self.op, 65 | 66 | 71) && self.b == 0
    }

    // The base of a dynamic result list, after any fixed arguments/results.
    fn consume(self, fr2: usize) -> Option<usize> {
        Some(match self.op {
            63 => self.a,                    // TSETM
            65 => self.a + 1 + fr2 + self.c, // CALLM
            67 => self.a + 1 + fr2 + self.d, // CALLMT
            73 => self.a + self.d,           // RETM
            _ => return None,
        })
    }

    fn jump(self, pc: usize) -> Result<usize> {
        (pc + 1 + self.d).checked_sub(32768).ok_or(Error::Range)
    }
}

impl Body<'_> {
    fn for_loop(self, pc: usize) -> Result<ForLoop> {
        let first = self.at(pc)?;
        let prep = match first.op {
            72 | 77 | 88 => pc,
            79 | 82 => first.jump(pc)?.checked_sub(1).ok_or(Error::Context)?,
            69 | 70 => self
                .at(pc + 1)?
                .jump(pc + 1)?
                .checked_sub(1)
                .ok_or(Error::Context)?,
            _ => return Err(Error::Operand),
        };
        let setup = self.at(prep)?;
        let dest = setup.jump(prep)?;
        let (step, end, base, kind) = match setup.op {
            77 => {
                let step = dest.checked_sub(1).ok_or(Error::Context)?;
                if self.at(step)?.op != 79 {
                    return Err(Error::Context);
                }
                (step, step, setup.a, ForKind::Numeric)
            }
            72 | 88 => {
                let call = self.at(dest)?;
                let specialized = setup.op == 72;
                let expected = if specialized { 70 } else { 69 };
                if call.op != expected
                    || call.a != setup.a
                    || call.b < 2
                    || self.at(dest + 1)?.op != 82
                    || self.is_linked(prep)
                {
                    return Err(Error::Context);
                }
                let base = setup.a.checked_sub(3).ok_or(Error::Context)?;
                let kind = ForKind::Generic {
                    results: (call.b - 1) as u8,
                    specialized,
                };
                (dest, dest + 1, base, kind)
            }
            _ => return Err(Error::Context),
        };
        let tail = self.at(end)?;
        if step <= prep
            || ![prep, step, end].contains(&pc)
            || tail.a != setup.a
            || tail.jump(end)? != prep + 1
        {
            return Err(Error::Context);
        }
        Ok(ForLoop {
            kind,
            base: base as u8,
            prep: 4 * prep,
            body: 4 * (prep + 1),
            step: 4 * step,
            exit: 4 * (end + 1),
            fr2: self.fr2 != 0,
        })
    }

    fn physical(self, pc: usize) -> Result<u32> {
        let start = pc.checked_mul(4).ok_or(Error::Overflow)?;
        let b = self
            .bytes
            .get(start..)
            .and_then(|b| b.get(..4))
            .ok_or(Error::Range)?;
        Ok(unpack(self.profile, b))
    }

    pub(super) fn raw(self, pc: usize) -> Result<u32> {
        let word = self.physical(pc)?;
        match self.traces {
            None => Ok(word),
            Some(traces) => snapshot::original(self.profile, word, pc + 1, traces),
        }
    }

    fn at(self, pc: usize) -> Result<Word> {
        self.raw(pc).map(Word::new)
    }

    fn prev(self, pc: usize) -> Option<Word> {
        self.at(pc.checked_sub(1)?).ok()
    }

    fn open_before(self, pc: usize) -> bool {
        self.prev(pc).is_some_and(Word::open)
    }

    // A prior return can be moved to the end of the function when a later
    // declaration needs upvalue closing. Its UCLO preserves the open list.
    fn incoming(self, pc: usize, w: Word) -> Result<()> {
        if self.open_before(pc) {
            return Ok(());
        }
        // A remote return must not also be reachable by ordinary fallthrough.
        if matches!(w.op, 67 | 73)
            && self.prev(pc).is_some_and(|prev| {
                matches!(prev.op, 50 | 67 | 68 | 73..=76)
                    || prev.op == 88 && !self.prev(pc - 1).is_some_and(|test| test.op < 16)
            })
        {
            for j in (1..pc).rev() {
                let u = self.at(j)?;
                if u.op == 50 && u.jump(j)? == pc && self.open_before(j) {
                    return Ok(());
                }
            }
        }
        Err(Error::Context)
    }

    fn is_linked(self, pc: usize) -> bool {
        self.prev(pc).is_some_and(|p| {
            matches!(p.op, 0..=15 | 69 | 70)
                || p.open()
                || (p.op == 50 && p.d == 32768 && self.open_before(pc - 1))
        })
    }

    fn target(self, pc: usize, source: Word) -> Result<(usize, Word)> {
        let dest = source.jump(pc)?;
        let w = self.at(dest)?;
        let via_close = source.op == 50 && self.open_before(pc);
        if via_close {
            if !matches!(w.op, 67 | 73) || dest <= pc {
                return Err(Error::Context);
            }
        } else if w.consume(self.fr2).is_some() || self.is_linked(dest) {
            return Err(Error::Context);
        }
        Ok((dest, w))
    }

    fn control(self, pc: usize, w: Word, cuts: &[usize]) -> Result<()> {
        if w.open() {
            let next = self.at(pc + 1)?;
            let consumer = if next.op == 50 {
                self.target(pc + 1, next)?.1
            } else {
                next
            };
            if consumer.consume(self.fr2) != Some(w.a) {
                return Err(Error::Context);
            }
        }
        if w.consume(self.fr2).is_some() {
            self.incoming(pc, w)?;
        }
        if cuts.contains(&(pc * 4)) && self.is_linked(pc) {
            return Err(Error::Context);
        }
        match w.op {
            0..=15 => {
                if self.at(pc + 1)?.op != 88 {
                    return Err(Error::Context);
                }
                self.at(pc + 2)?;
            }
            50 | 85 | 88 => {
                self.target(pc, w)?;
            }
            69 | 70 => {
                let next = self.at(pc + 1)?;
                if next.op != 82 || next.a != w.a {
                    return Err(Error::Context);
                }
                // ITERN reads the displacement directly from ITERL rather
                // than dispatching it. lj_record.c requires ordinary ITERL
                // here. In particular JITERL would replace D with a trace.
                if self.traces.is_some() && w.op == 70 && self.physical(pc + 1)? as u8 != 82 {
                    return Err(Error::Context);
                }
            }
            72 | 77 | 79 | 82 => {
                self.target(pc, w)?;
                let info = self.for_loop(pc)?;
                if self.traces.is_some() && w.op == 77 {
                    // A numeric root trace patches both endpoints.
                    if (self.physical(pc)? as u8 == 78)
                        != (self.physical(info.step / 4)? as u8 == 81)
                    {
                        return Err(Error::Context);
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

impl<'a> Prototype<'a> {
    /// Resolve a numeric or generic loop at its setup or either step word.
    pub fn for_loop(&self, offset: usize) -> Result<ForLoop> {
        if offset & 3 != 0 {
            return Err(Error::Alignment);
        }
        Body {
            bytes: self.code,
            profile: self.profile,
            fr2: usize::from(self.chunk.flags & FR2 != 0),
            traces: None,
        }
        .for_loop(offset / 4)
    }

    /// Decode the instruction at byte offset `offset` within this prototype.
    pub fn instruction(&self, offset: usize) -> Result<Instruction<'a>> {
        if offset & 3 != 0 {
            return Err(Error::Alignment);
        }
        let bytes = self
            .code
            .get(offset..)
            .filter(|b| b.len() >= 4)
            .ok_or(Error::Range)?;
        Ok(decode(self.profile, bytes, offset as u64, Default::default(), true)?.0)
    }

    /// Iterate over every stored instruction word in byte order.
    pub fn instructions(&self) -> impl ExactSizeIterator<Item = Result<Instruction<'a>>> + '_ {
        (0..self.code.len() / 4).map(|pc| self.instruction(pc * 4))
    }

    fn check_gc(&self, body: Body<'_>) -> Result<()> {
        // Check the type of every GC reference, not just its bound. Page the
        // tags so a small function doesn't need space for all 65,536 indices.
        const PAGE: usize = 1024;
        let mut tags = [Pool::String; PAGE];
        let mut pool = self.gc_constants();
        let mut hi = self.num_gc;
        while hi != 0 {
            let lo = hi.saturating_sub(PAGE);
            for item in pool.by_ref().take(hi - lo) {
                let (k, value) = item?;
                tags[k - lo] = match value {
                    GcConstant::Child => Pool::Child,
                    GcConstant::Table(_) => Pool::Table,
                    GcConstant::String(_) => Pool::String,
                    _ => Pool::Cdata,
                };
            }
            for pc in 0..body.bytes.len() / 4 {
                if let Some((k, need)) = body.at(pc)?.gc()
                    && (lo..hi).contains(&k)
                    && tags[k - lo] != need
                {
                    return Err(Error::Context);
                }
            }
            hi = lo;
        }
        Ok(())
    }

    pub(super) fn check_code(&self, code: &[u8], cuts: &[usize]) -> Result<()> {
        Body {
            bytes: code,
            profile: self.profile,
            fr2: usize::from(self.chunk.flags & FR2 != 0),
            traces: None,
        }
        .check(
            Frame {
                stack: self.max_stack,
                vararg: self.flags & P_VARARG != 0,
                prototype: Some(self),
            },
            cuts,
        )
    }
}

impl Frame<'_> {
    fn frame(self, w: Word, fr2: usize) -> Result<()> {
        let n = usize::from(self.stack);
        let Word { op, a, b, c, d } = w;
        let outside = match op {
            10 | 11 | 43 | 49 => d > 2, // nil, false, true
            38 => b >= c,
            44 => d <= a, // KNIL writes at least two slots
            52 => d >> 11 > 26,
            63 => {
                // TSETM uses the low word of a biased integer in the number pool.
                if let Some(p) = self.prototype {
                    let number = p.numbers().nth(d).ok_or(Error::Range)??;
                    a == 0
                        || !matches!(number, Number::Float(v)
                        if v.to_bits() >> 32 == 0x4330_0000 && v.to_bits() as u32 != 0)
                } else {
                    a == 0
                }
            }
            65 | 66 => a + b > n + 1 || a + c + fr2 > n || op == 66 && c == 0,
            67 | 68 => a + d + fr2 > n || op == 68 && d == 0,
            69 | 70 => {
                a < 3 || a + 3 + fr2 > n || a + b > n + 1 || b < 2 || op == 70 && b > 3 || c != 3
            }
            71 => {
                !self.vararg
                    || c > n
                    || self
                        .prototype
                        .is_some_and(|p| c != usize::from(p.num_params))
                    || a + b > n + 1
            }
            72 | 82 => a < 3,
            74 => d < 1 || a + d > n + 1,
            75 => d != 1,
            76 => d != 2,
            77 | 79 => a + 4 > n,
            _ => false,
        };
        if outside {
            return Err(Error::Range);
        }
        Ok(())
    }
}

impl Body<'_> {
    pub(super) fn check(self, frame: Frame<'_>, cuts: &[usize]) -> Result<()> {
        if self.bytes.len() & 3 != 0 {
            return Err(Error::Alignment);
        }
        let len = self.bytes.len() / 4;
        if !(1..MAX_BC).contains(&len) {
            return Err(Error::Range);
        }
        let dialect = match crate::dialect(self.profile)? {
            d @ (Dialect::Jit21 | Dialect::Jit21BitOps) => d,
            _ => return Err(Error::Profile),
        };
        for pc in 0..len {
            let raw = self.raw(pc)?;
            let w = Word::new(raw);
            let op = w.op;
            let f = dialect.form(op).ok_or(Error::Invalid)?;
            // Prologues are synthesized on load. The writer unpatches JIT
            // traces, and ISTYPE/ISNUM are internal library checks.
            if matches!(op, 16 | 17 | 78 | 80 | 81 | 83 | 84 | 86 | 87)
                || op >= 89
                    && (op > 95
                        || dialect != Dialect::Jit21BitOps
                        || frame.prototype.is_some_and(|p| p.flags & P_BITOP == 0))
            {
                return Err(Error::Context);
            }
            for (field, kind) in crate::layout(dialect, f.shape).into_iter().zip(f.fields) {
                let index = field.get(raw) as usize;
                let bound = match kind {
                    Kind::Register | Kind::InOut | Kind::Destination => {
                        usize::from(frame.stack) + usize::from(matches!(op, 50 | 75 | 85 | 88))
                    }
                    Kind::Upvalue | Kind::SetUpvalue => {
                        frame.prototype.map_or(60, |p| p.upvalue_count)
                    }
                    Kind::Prototype | Kind::Constant if w.gc().is_some() => {
                        frame.prototype.map_or(65536, |p| p.num_gc)
                    }
                    Kind::Constant => frame.prototype.map_or(65536, |p| p.num_numbers),
                    _ => continue,
                };
                if index >= bound {
                    return Err(Error::Range);
                }
            }
            frame.frame(w, self.fr2)?;
            self.control(pc, w, cuts)?;
        }
        if !matches!(self.at(len - 1)?.op, 67 | 68 | 73..=76) {
            return Err(Error::Context);
        }
        if let Some(p) = frame.prototype {
            p.check_gc(self)?;
        }
        Ok(())
    }
}

#[cfg(feature = "relocate")]
impl Prototype<'_> {
    /// Relocate surviving direct references, including UCLO, LOOP and
    /// iterator control fields. New code already uses its final byte offsets.
    pub fn splice<'s>(
        &self,
        range: core::ops::Range<usize>,
        replacement: &[u8],
        scratch: &'s mut [u8],
    ) -> Result<&'s [u8]> {
        if range.start > range.end || range.end > self.code.len() {
            return Err(Error::Range);
        }
        if (range.start | range.end | replacement.len()) & 3 != 0 {
            return Err(Error::Alignment);
        }
        self.check_code(self.code, &[range.start, range.end])?;
        let size = (self.code.len() - range.len())
            .checked_add(replacement.len())
            .ok_or(Error::Overflow)?;
        let out = scratch.get_mut(..size).ok_or(Error::Scratch(size))?;
        let after = range.start + replacement.len();
        out[..range.start].copy_from_slice(&self.code[..range.start]);
        out[range.start..after].copy_from_slice(replacement);
        out[after..].copy_from_slice(&self.code[range.end..]);
        let map = |old: usize| {
            if old < range.start {
                Ok(old)
            } else if old >= range.end {
                Ok(after + (old - range.end))
            } else if old == range.start && !replacement.is_empty() {
                Ok(old)
            } else {
                Err(Error::Context)
            }
        };
        for item in self.instructions() {
            let mut i = item?;
            if !range.contains(&(i.ip as usize))
                && let varcha_core::Operand::Target(ip) = i.operands[1]
            {
                let at = map(i.ip as usize)?;
                // FORI exits immediately after FORL. FORL and ITERL
                // re-enter immediately after their setup, even for an
                // empty body or a new first/last word at that boundary.
                let target = if matches!(i.mnemonic, "FORI" | "FORL" | "ITERL") {
                    map((ip as usize).checked_sub(4).ok_or(Error::Context)?)? + 4
                } else {
                    map(ip as usize)?
                };
                i.operands[1] = varcha_core::Operand::Target(target as u64);
                crate::encode(&i, at as u64, &mut out[at..])?;
            }
        }
        self.check_code(out, &[range.start, after])?;
        Ok(out)
    }
}
