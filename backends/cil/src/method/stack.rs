//! Height-only worklist over structurally checked grouped instructions.
use super::{Handler, Header, MethodBody, dword, word};
use crate::{Signature, Token, effects_with, metadata};
use varcha_core::{Error, Flow, Instruction, Operand, Profile, Result, State};

// One bit distinguishes unreachable bytes from a valid u16::MAX depth.
// Each cell stores the first observed height and a u32 worklist link.
const CELL: usize = 6;
const END: u32 = u32::MAX;

/// Incoming evaluation-stack heights for reachable grouped instructions.
#[derive(Debug)]
pub struct StackMap<'a> {
    /// Largest observed stack height, including seeded exception edges.
    pub maximum: u16,
    /// Number of reachable grouped instructions.
    pub reachable: usize,
    seen: &'a [u8],
    cells: &'a [u8],
}

impl StackMap<'_> {
    /// Height *before* a reachable instruction. None for other byte offsets.
    pub fn height(&self, offset: u32) -> Option<u16> {
        let at = offset as usize;
        if at >= self.cells.len() / CELL || self.seen[at / 8] & (1 << (at % 8)) == 0 {
            return None;
        }
        Some(word(self.cells, at * CELL))
    }
}

struct Pending<'a> {
    head: u32,
    seen: &'a mut [u8],
    cells: &'a mut [u8],
    limit: u16,
    peak: u16,
    count: usize,
}

impl Pending<'_> {
    // All non-fallthrough edges were checked by MethodBody::validate.
    fn push(&mut self, offset: u32, height: u16) -> Result<()> {
        let at = offset as usize;
        if at >= self.cells.len() / CELL || height > self.limit {
            return Err(Error::Range);
        }
        let bit = 1 << (at % 8);
        let cell = &mut self.cells[at * CELL..][..CELL];
        if self.seen[at / 8] & bit != 0 {
            if word(cell, 0) != height {
                return Err(Error::Invalid);
            }
            return Ok(());
        }
        self.seen[at / 8] |= bit;
        cell[..2].copy_from_slice(&height.to_le_bytes());
        cell[2..].copy_from_slice(&self.head.to_le_bytes());
        self.head = offset;
        self.peak = self.peak.max(height);
        self.count += 1;
        Ok(())
    }

    fn pop(&mut self) -> Option<(u32, u16)> {
        let at = self.head;
        if at == END {
            return None;
        }
        let cell = &self.cells[at as usize * CELL..];
        self.head = dword(cell, 2);
        Some((at, word(cell, 0)))
    }
}

fn tail(i: &Instruction<'_>) -> Result<bool> {
    let mut prefixes = metadata::prefixes(i)?;
    while !prefixes.is_empty() {
        let (op, n) = crate::header(i.profile, prefixes, true)?;
        if op == 0xfe14 {
            return Ok(true);
        }
        prefixes = &prefixes[n..];
    }
    Ok(false)
}

fn argument(i: &Instruction<'_>) -> Option<u32> {
    match (i.code, i.operands[0]) {
        (0x02..=0x05, _) => Some(i.code - 2),
        (0x0e..=0x10 | 0xfe09..=0xfe0b, Operand::Index(n)) => Some(n),
        _ => None,
    }
}

fn local(i: &Instruction<'_>) -> Option<u32> {
    match (i.code, i.operands[0]) {
        (0x06..=0x09, _) => Some(i.code - 6),
        (0x0a..=0x0d, _) => Some(i.code - 0x0a),
        (0x11..=0x13 | 0xfe0c..=0xfe0e, Operand::Index(n)) => Some(n),
        _ => None,
    }
}

impl MethodBody<'_> {
    /// Scratch bytes for analyze_stack. Reuse the boundary bitset for the
    /// visited set. The per-byte links bound memory even for cyclic methods.
    pub fn stack_scratch(self) -> Result<usize> {
        let n = self.code.len();
        n.checked_mul(CELL)
            .and_then(|bytes| bytes.checked_add(n.div_ceil(8)))
            .ok_or(Error::Overflow)
    }

    /// Check stack heights on reachable normal edges, with separate handler
    /// and filter entry seeds. Call-site signatures determine arities.
    /// Supports grouped CIL and Mono profiles (without `RAW_PREFIXES`).
    /// This does not compare argument types, verify EH nesting or follow the
    /// runtime's unwinder. It is not a full CIL verifier.
    pub fn analyze_stack<'s>(
        self,
        p: Profile,
        owner: Signature,
        resolve: impl FnMut(Token) -> Result<Option<Signature>>,
        scratch: &'s mut [u8],
    ) -> Result<StackMap<'s>> {
        self.analyze_stack_with_locals(p, owner, None, resolve, scratch)
    }

    /// Like [`Self::analyze_stack`], also enforcing declared local-slot bounds.
    ///
    /// Tiny headers and fat headers with `local_signature == 0` always enforce
    /// a limit of zero locals (and reject `Some(n)` with `n != 0` as
    /// [`Error::Invalid`]). Fat headers with a nonzero `local_signature` enforce
    /// `locals` when provided.
    pub fn analyze_stack_with_locals<'s>(
        self,
        p: Profile,
        owner: Signature,
        locals: Option<u16>,
        mut resolve: impl FnMut(Token) -> Result<Option<Signature>>,
        scratch: &'s mut [u8],
    ) -> Result<StackMap<'s>> {
        crate::check(p)?;
        if p.options & crate::RAW_PREFIXES != 0 {
            return Err(Error::Profile);
        }
        owner.check()?;
        if owner.explicit_this {
            return Err(Error::Invalid);
        }
        let effective_locals = match self.header {
            Header::Tiny
            | Header::Fat {
                local_signature: 0, ..
            } => {
                if locals.is_some_and(|n| n != 0) {
                    return Err(Error::Invalid);
                }
                Some(0u32)
            }
            Header::Fat { .. } => locals.map(u32::from),
        };
        let args = u32::from(owner.parameters) + u32::from(owner.has_this);
        let n = self.stack_scratch()?;
        let scratch = scratch.get_mut(..n).ok_or(Error::Scratch(n))?;
        self.validate(p, scratch)?;
        self.visit_tokens(p, |_| Ok(()))?;
        let (seen, cells) = scratch.split_at_mut(self.code.len().div_ceil(8));
        seen.fill(0);
        let mut work = Pending {
            seen,
            cells,
            head: END,
            count: 0,
            peak: 0,
            limit: match self.header {
                Header::Tiny => 8,
                Header::Fat { max_stack, .. } => max_stack,
            },
        };
        work.push(0, 0)?;
        for clause in self.clauses() {
            let entry = match clause.kind {
                Handler::Filter(at) => {
                    work.push(at, 1)?;
                    1
                }
                Handler::Catch(_) => 1,
                Handler::Finally | Handler::Fault => 0,
            };
            work.push(clause.handler.start, entry)?;
        }

        while let Some((at, height)) = work.pop() {
            let (i, _) = crate::decode(
                p,
                &self.code[at as usize..],
                at.into(),
                State::default(),
                true,
            )?;
            let next = at + i.bytes.len() as u32;
            if argument(&i).is_some_and(|index| index >= args) {
                return Err(Error::Range);
            }
            if effective_locals.is_some_and(|limit| local(&i).is_some_and(|index| index >= limit)) {
                return Err(Error::Range);
            }
            let e = effects_with(&i, Some(owner), Some(height), &mut resolve)?;
            let remain = height
                .checked_sub(e.pop.ok_or(Error::Context)?)
                .ok_or(Error::Invalid)?;
            if (matches!(i.code, 0x27 | 0x2a | 0xfe11) && remain != 0)
                || (i.opcode_offset != 0
                    && tail(&i)?
                    && (remain != 0 || self.code.get(next as usize) != Some(&0x2a)))
            {
                return Err(Error::Invalid);
            }
            let after = remain
                .checked_add(e.push.ok_or(Error::Context)?)
                .ok_or(Error::Overflow)?;
            if let Operand::Target(t) = i.operands[0] {
                work.push(t as u32, after)?;
            }
            if i.code == 0x45 {
                for target in crate::switch_targets(&i)? {
                    work.push(target as u32, after)?;
                }
            }
            if matches!(i.flow, Flow::Next | Flow::Call | Flow::Conditional) {
                work.push(next, after)?;
            }
        }
        Ok(StackMap {
            maximum: work.peak,
            reachable: work.count,
            seen: work.seen,
            cells: work.cells,
        })
    }
}
