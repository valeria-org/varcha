//! PUC Lua instruction relationships that extend beyond a single word.

use super::{
    Dialect, Error, Prototype, Result,
    frame::{Tag, Tags, Tags54},
};
use crate::arithmetic::Arithmetic;

/// Classification of a matched PUC Lua loop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForKind {
    /// Numeric `for` loop (`FORPREP` / `FORLOOP`).
    Numeric,
    /// Generic `for` loop carrying the number of results requested from the generator.
    Generic {
        /// Result count requested by `TFORCALL` / `TFORLOOP`.
        results: u8,
    },
}

/// Matched loop in a compiler-produced function. All addresses are
/// byte offsets relative to the prototype. An empty body has body == step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForLoop {
    /// Lua dialect of the enclosing prototype.
    pub dialect: Dialect,
    /// Numeric or generic loop form.
    pub kind: ForKind,
    /// First register slot used by the loop control variables.
    pub base: u8,
    /// FORPREP, TFORPREP or the initial generic-loop JMP in 5.1–5.3.
    pub prep: usize,
    /// Byte offset of the first instruction in the loop body.
    pub body: usize,
    /// FORLOOP for numeric loops. Generic loops end in TFORLOOP + JMP on
    /// 5.1 and TFORCALL + TFORLOOP thereafter. Step is the first of the pair.
    pub step: usize,
    /// Byte offset immediately following the loop step instruction(s).
    pub exit: usize,
}

impl ForLoop {
    /// Frame slots required by the loop machinery itself, excluding any
    /// additional locals in the body. The iterator uses three scratch slots.
    pub fn registers(self) -> core::ops::Range<u16> {
        let start = u16::from(self.base);
        let slots = match self.kind {
            ForKind::Numeric => 4,
            ForKind::Generic { results } => {
                let control = if self.dialect == Dialect::Lua54 { 4 } else { 3 };
                control + u16::from(results.max(3))
            }
        };
        start..start + slots
    }
}

impl Prototype<'_> {
    /// Resolve a source-order expression at the first word of a 5.4 pair.
    pub fn arithmetic(&self, offset: usize) -> Result<Arithmetic> {
        if self.format.dialect != Dialect::Lua54 {
            return Err(Error::Profile);
        }
        self.check_boundary(self.code, offset)?;
        Arithmetic::decode(self.profile(), &self.code[offset..], true)
    }

    pub(super) fn check_arithmetic(
        &self,
        code: &[u8],
        offset: usize,
        tags: &mut Tags,
    ) -> Result<()> {
        Arithmetic::decode(self.profile(), &code[offset..], true)?;
        let word = self.word(code, offset)?;
        let op = word & 127;
        if (22..=31).contains(&op) {
            let kind = tags.get(self, (word >> 24) as usize)?;
            // ADDK through IDIVK require a number, BANDK through BXORK an integer.
            if !(kind == Tag::Integer || op < 29 && kind == Tag::Float) {
                return Err(Error::Context);
            }
        }
        Ok(())
    }

    #[inline]
    pub(super) fn check_arithmetic_54(
        &self,
        code: &[u8],
        offset: usize,
        fast: u32,
        be: bool,
        tags: &mut Tags54,
    ) -> Result<()> {
        let slow_bytes = code.get(offset + 4..offset + 8).ok_or(Error::Truncated)?;
        let raw = [slow_bytes[0], slow_bytes[1], slow_bytes[2], slow_bytes[3]];
        let slow = if be {
            u32::from_be_bytes(raw)
        } else {
            u32::from_le_bytes(raw)
        };
        Arithmetic::check_words_54(fast, slow)?;
        let op = fast & 127;
        if (22..=31).contains(&op) {
            let kind = tags.get(self, (fast >> 24) as usize)?;
            // ADDK through IDIVK require a number, BANDK through BXORK an integer.
            if !(kind == Tag::Integer || op < 29 && kind == Tag::Float) {
                return Err(Error::Context);
            }
        }
        Ok(())
    }

    /// Resolve any word of the loop machinery, including an entry or return
    /// JMP in older generic loops. An arbitrary JMP need not be a loop.
    pub fn for_loop(&self, offset: usize) -> Result<ForLoop> {
        self.check_boundary(self.code, offset)?;
        self.check_loop(self.code, offset)
    }

    // The setup points at the step (5.4 numeric execution skips one word
    // further), and the last word of the step returns to setup + 4.
    pub(super) fn check_loop(&self, code: &[u8], offset: usize) -> Result<ForLoop> {
        use Dialect::*;
        let dialect = self.format.dialect;
        // FORPREP, FORLOOP, generic setup, iterator call, iterator back edge.
        let (prepare, numeric, setup, invoke, repeat) = match dialect {
            Lua51 => (32, 31, 22, 33, 22),
            Lua52 => (33, 32, 23, 34, 35),
            Lua53 => (40, 39, 30, 41, 42),
            Lua54 => (74, 73, 75, 76, 77),
            _ => return Err(Error::Profile),
        };
        let bits = dialect.opcode_bits();
        let opcode = |w: u32| w & ((1 << bits) - 1);
        let a = |w: u32| (w >> bits) as u8;
        let bx = |w: u32| (w >> (bits + 8)) as usize;
        let bias: usize = if dialect == Lua54 { 0 } else { 131071 };
        let back = |w| {
            if dialect == Lua54 {
                Ok(bx(w))
            } else {
                bias.checked_sub(bx(w)).ok_or(Error::Context)
            }
        };
        let first = self.word(code, offset)?;
        let op = opcode(first);
        let generic = op != prepare && op != numeric;
        let (entry, tail) = if generic {
            (setup, repeat)
        } else {
            (prepare, numeric)
        };
        // In 5.1 both generic endpoints are JMP. Their directions differ.
        let prep = if op == entry && (entry != tail || bx(first) >= bias) {
            offset
        } else if op == tail || op == invoke {
            let end = offset + usize::from(op == invoke) * 4;
            let distance = back(self.word(code, end)?)?;
            end.checked_sub(distance * 4).ok_or(Error::Context)?
        } else {
            return Err(Error::Operand);
        };
        if self.check_boundary(code, prep)? as u32 != entry {
            return Err(Error::Context);
        }
        let start = self.word(code, prep)?;
        let body = prep + 4;
        let step = body + bx(start).checked_sub(bias).ok_or(Error::Context)? * 4;
        let end = step + usize::from(generic) * 4;
        let update = self.word(code, end)?;
        if opcode(update) != tail
            || back(update)? != (end - prep) / 4
            || ![prep, step, end].contains(&offset)
        {
            return Err(Error::Context);
        }
        let (base, kind) = if generic {
            let call = self.word(code, step)?;
            let base = a(call);
            let count = if dialect == Lua54 {
                call >> 24
            } else {
                (call >> 14) & 511
            };
            let results = u8::try_from(count).map_err(|_| Error::Range)?;
            let matching_base = match dialect {
                Lua51 => true, // both jumps carry only the relative offset
                Lua52 | Lua53 => base.checked_add(2) == Some(a(update)),
                _ => a(start) == base && a(update) == base,
            };
            if opcode(call) != invoke || !matching_base || results == 0 {
                return Err(Error::Context);
            }
            (base, ForKind::Generic { results })
        } else {
            if a(start) != a(update) {
                return Err(Error::Context);
            }
            (a(start), ForKind::Numeric)
        };
        let loop_info = ForLoop {
            dialect,
            kind,
            base,
            prep,
            body,
            step,
            exit: end + 4,
        };
        if loop_info.registers().end > u16::from(self.stack_size) {
            return Err(Error::Range);
        }
        Ok(loop_info)
    }
}
