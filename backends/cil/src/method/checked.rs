//! Grouped instruction boundaries for CIL and the supported Mono dialects.
use super::{Handler, MethodBody};
use varcha_core::{Error, Instruction, Operand, Profile, Result, State};

fn walk(
    code: &[u8],
    p: Profile,
    mut visit: impl FnMut(&Instruction<'_>) -> Result<()>,
) -> Result<usize> {
    let mut at = 0;
    let mut count = 0;
    while at < code.len() {
        let (i, _) = crate::decode(p, &code[at..], at as u64, State::default(), true)?;
        visit(&i)?;
        at += i.bytes.len();
        count += 1;
    }
    Ok(count)
}

fn mark(bits: &mut [u8], at: usize) {
    bits[at / 8] |= 1 << (at % 8);
}

fn marked(bits: &[u8], at: usize) -> bool {
    bits.get(at / 8).is_some_and(|b| b & (1 << (at % 8)) != 0)
}

fn index(p: Profile, code: &[u8], bits: &mut [u8]) -> Result<usize> {
    crate::check(p)?;
    if p.options & crate::RAW_PREFIXES != 0 {
        return Err(Error::Profile);
    }
    if code.len() > u32::MAX as usize {
        return Err(Error::Overflow);
    }
    if code.is_empty() {
        return Err(Error::Invalid);
    }
    let n = code.len().div_ceil(8);
    let slice = bits.get_mut(..n).ok_or(Error::Scratch(n))?;
    slice.fill(0);
    walk(code, p, |i| {
        mark(slice, i.ip as usize);
        Ok(())
    })
}

fn boundary(bits: &[u8], len: usize, at: u64, allow_end: bool) -> Result<()> {
    if at == len as u64 && allow_end {
        return Ok(());
    }
    if at >= len as u64 {
        return Err(Error::Range);
    }
    if !marked(bits, at as usize) {
        return Err(Error::Alignment);
    }
    Ok(())
}

fn transfers(p: Profile, code: &[u8], bits: &[u8], patched: &[u8]) -> Result<()> {
    let check = |at| boundary(bits, code.len(), at, false);
    walk(code, p, |i| {
        if marked(patched, i.ip as usize) {
            return Ok(());
        }
        if let Operand::Target(t) = i.operands[0] {
            check(t)?;
        }
        if i.code == 0x45 {
            for target in crate::switch_targets(i)? {
                check(target)?;
            }
        }
        Ok(())
    })?;
    Ok(())
}

impl MethodBody<'_> {
    /// Validate metadata tag/RID shapes and visit the optional local signature,
    /// catch types and ECMA instruction references (including unreachable code),
    /// in that order. Return the number of references. The visitor can reject
    /// unknown rows, wrong MemberRef kinds and other module-level mismatches.
    pub fn visit_tokens(
        self,
        p: Profile,
        mut visit: impl FnMut(crate::Token) -> Result<()>,
    ) -> Result<usize> {
        self.visit_token_sites(p, |site| visit(site.token))
    }

    /// Like [Self::visit_tokens], with offsets from the method header. The
    /// traversal order is local signature, catch entries, then code references.
    pub fn visit_token_sites(
        self,
        p: Profile,
        mut visit: impl FnMut(crate::TokenSite) -> Result<()>,
    ) -> Result<usize> {
        use crate::{Token, TokenKind, TokenSite};
        crate::check(p)?;
        let mut count = 0usize;
        let mut reference = |token| {
            visit(token)?;
            count = count.checked_add(1).ok_or(Error::Overflow)?;
            Ok(())
        };
        if let super::Header::Fat {
            local_signature, ..
        } = self.header
            && local_signature != 0
        {
            reference(TokenSite {
                offset: 8,
                token: Token::new(TokenKind::LocalSignature, local_signature)?,
            })?;
        }
        let mut at = self.bytes.len() - self.tables.len();
        for section in self.sections() {
            at += 4;
            let size = if section.is_fat() { 24 } else { 12 };
            for clause in section.clauses() {
                at += size;
                if let Handler::Catch(value) = clause.kind {
                    reference(TokenSite {
                        offset: at - 4,
                        token: Token::new(TokenKind::Type, value)?,
                    })?;
                }
            }
        }
        let start = if self.header == super::Header::Tiny {
            1
        } else {
            12
        };
        walk(self.code, p, |i| {
            for mut site in crate::token_sites(i)? {
                site.offset += start + i.ip as usize;
                reference(site)?;
            }
            Ok(())
        })?;
        Ok(count)
    }

    /// Replace all metadata occurrences in [Self::visit_tokens] order.
    /// This preserves header flags, branch distances, padding and section
    /// layout. Check grouped boundaries and both old and new token shapes
    /// before writing. Scratch needs one bit per code byte. The caller
    /// resolves new metadata and rechecks stack signatures when required.
    #[cfg(feature = "encode")]
    pub fn replace_tokens(
        self,
        p: Profile,
        values: &[u32],
        scratch: &mut [u8],
        out: &mut [u8],
    ) -> Result<usize> {
        self.validate(p, scratch)?;
        let mut replacements = values.iter();
        self.visit_tokens(p, |token| {
            crate::Token::new(token.kind, *replacements.next().ok_or(Error::Operand)?)?;
            Ok(())
        })?;
        if replacements.next().is_some() {
            return Err(Error::Operand);
        }
        let len = self.bytes.len();
        let dst = out.get_mut(..len).ok_or(Error::Capacity(len))?;
        dst.copy_from_slice(self.bytes);
        let mut replacements = values.iter();
        self.visit_token_sites(p, |site| {
            let value = replacements.next().ok_or(Error::Operand)?;
            dst[site.offset..site.offset + 4].copy_from_slice(&value.to_le_bytes());
            Ok(())
        })?;
        Ok(len)
    }

    /// Check direct branch and switch targets, exception ranges and filters
    /// against grouped instruction starts. Returns the instruction count.
    /// Provide one scratch bit per code byte. This does not resolve metadata,
    /// verify types or check control-flow legality across protected regions.
    pub fn validate(self, p: Profile, scratch: &mut [u8]) -> Result<usize> {
        let count = index(p, self.code, scratch)?;
        transfers(p, self.code, scratch, &[])?;
        for c in self.clauses() {
            for range in [c.protected, c.handler] {
                boundary(scratch, self.code.len(), range.start.into(), false)?;
                boundary(scratch, self.code.len(), range.end.into(), true)?;
            }
            if let Handler::Filter(at) = c.kind {
                boundary(scratch, self.code.len(), at.into(), false)?;
            }
        }
        Ok(count)
    }
}

/// A code-relative byte boundary in the original and new method.
#[cfg(feature = "encode")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Offset {
    /// Byte offset relative to the start of the original method's code.
    pub old: u32,
    /// Byte offset relative to the start of the replacement method's code.
    pub new: u32,
}

/// How to interpret displacement operands in the replacement.
#[cfg(feature = "encode")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BranchHandling {
    /// Copy an already assembled body. Only exception metadata needs a map.
    Placed,
    /// Repair each original jump and switch, including short-to-long changes.
    /// Extra branches in the replacement must already have final displacements.
    Remap,
}

#[cfg(feature = "encode")]
impl MethodBody<'_> {
    /// Scratch bytes for [Self::replace_checked]. Independent of map size.
    pub fn replacement_scratch(self, len: usize, mode: BranchHandling) -> Result<usize> {
        if len > u32::MAX as usize {
            return Err(Error::Overflow);
        }
        let vectors = if mode == BranchHandling::Remap { 2 } else { 1 };
        Ok(self.code.len().div_ceil(8).max(len.div_ceil(8) * vectors))
    }

    /// Check both streams before copying any output. Supply a strictly
    /// increasing list of old boundaries with nondecreasing new positions.
    /// Include each original EH endpoint and filter start. For Remap, also
    /// include every original transfer site and destination. Use Placed
    /// to remove a transfer. Tables and headers grow as needed. The
    /// input stack limit is preserved.
    pub fn replace_checked(
        self,
        p: Profile,
        code: &[u8],
        offsets: &[Offset],
        mode: BranchHandling,
        scratch: &mut [u8],
        out: &mut [u8],
    ) -> Result<usize> {
        let n = self.replacement_scratch(code.len(), mode)?;
        let scratch = scratch.get_mut(..n).ok_or(Error::Scratch(n))?;
        self.validate(p, scratch)?;
        if offsets
            .windows(2)
            .any(|w| w[0].old >= w[1].old || w[0].new > w[1].new)
        {
            return Err(Error::Overlap);
        }
        for x in offsets {
            boundary(scratch, self.code.len(), x.old.into(), true)?;
        }
        let get = |old| {
            offsets
                .binary_search_by_key(&old, |x| x.old)
                .map(|n| offsets[n].new)
                .map_err(|_| Error::Context)
        };
        let (starts, extra) = scratch.split_at_mut(code.len().div_ceil(8));
        index(p, code, starts)?;
        for x in offsets {
            boundary(starts, code.len(), x.new.into(), true)?;
        }
        match mode {
            BranchHandling::Placed => {
                transfers(p, code, starts, &[])?;
                self.replace_code(code, get, out)
            }
            BranchHandling::Remap => {
                // Only displacement bytes of actual relocated transfers
                // can be placeholders. All other jumps must validate now.
                let patched = &mut extra[..starts.len()];
                patched.fill(0);
                walk(self.code, p, |i| {
                    if i.code == 0x45 || matches!(i.operands[0], Operand::Target(_)) {
                        let new = get(i.ip as u32)? as usize;
                        if new >= code.len() {
                            return Err(Error::Range);
                        }
                        if marked(patched, new) {
                            return Err(Error::Overlap);
                        }
                        mark(patched, new);
                    }
                    Ok(())
                })?;
                transfers(p, code, starts, patched)?;
                self.rewrite_in(p, code, get, out)
            }
        }
    }
}
