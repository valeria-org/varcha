//! Core 3.0 exception instructions. Catch labels name enclosing frames,
//! before the try_table's own label enters scope.
use super::*;

/// Abstract heap-type byte for `exnref` (`0x69`).
pub const EXNREF: u8 = 0x69;
/// Abstract heap-type byte for `nullexnref` (`0x74`).
pub const NULLEXNREF: u8 = 0x74;
// Internal stack tags only. Never accept these as standalone wire types.
pub(super) const EXN: u8 = 0x65;
pub(super) const NOEXN: u8 = 0x66;

/// One catch clause in a `try_table` instruction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Catch {
    /// `catch tag depth`.
    Tag {
        /// Exception tag index.
        tag: u32,
        /// Enclosing label depth.
        depth: u32,
    },
    /// `catch_ref tag depth` (also passes the caught exception reference).
    TagRef {
        /// Exception tag index.
        tag: u32,
        /// Enclosing label depth.
        depth: u32,
    },
    /// `catch_all depth`.
    All {
        /// Enclosing label depth.
        depth: u32,
    },
    /// `catch_all_ref depth` (also passes the caught exception reference).
    AllRef {
        /// Enclosing label depth.
        depth: u32,
    },
}
impl Catch {
    /// Return the exception tag index for `catch` or `catch_ref`.
    pub fn tag(self) -> Option<u32> {
        match self {
            Self::Tag { tag, .. } | Self::TagRef { tag, .. } => Some(tag),
            _ => None,
        }
    }

    /// Return the target enclosing label depth.
    pub fn depth(self) -> u32 {
        match self {
            Self::Tag { depth, .. }
            | Self::TagRef { depth, .. }
            | Self::All { depth }
            | Self::AllRef { depth } => depth,
        }
    }

    /// Return whether this clause forwards the caught exception reference.
    pub fn has_ref(self) -> bool {
        matches!(self, Self::TagRef { .. } | Self::AllRef { .. })
    }

    pub(super) fn read(r: &mut Read<'_>) -> Result<Self> {
        let kind = r.byte()?;
        Ok(match kind {
            0 => Self::Tag {
                tag: r.index()?,
                depth: r.index()?,
            },
            1 => Self::TagRef {
                tag: r.index()?,
                depth: r.index()?,
            },
            2 => Self::All { depth: r.index()? },
            3 => Self::AllRef { depth: r.index()? },
            _ => return Err(Error::Invalid),
        })
    }

    #[cfg(any(feature = "asm", feature = "relocate"))]
    fn emit(self, bytes: &mut [u8; 11]) -> usize {
        fn leb(mut v: u32, b: &mut [u8]) -> usize {
            let mut n = 0;
            while v >= 128 {
                b[n] = v as u8 | 128;
                n += 1;
                v >>= 7;
            }
            b[n] = v as u8;
            n + 1
        }
        let mut n = 1;
        bytes[0] = u8::from(self.has_ref());
        if let Some(tag) = self.tag() {
            n += leb(tag, &mut bytes[n..]);
        } else {
            bytes[0] |= 2;
        }
        n + leb(self.depth(), &mut bytes[n..])
    }
}

/// Checked view of the clauses, in source order. The borrowed bytes do not
/// include the vector count. A malformed edited operand fails before iteration.
pub fn catches<'a>(
    i: &Instruction<'a>,
) -> Result<impl ExactSizeIterator<Item = Catch> + Clone + 'a> {
    let [_, Operand::Bytes(b)] = i.operands() else {
        return Err(Error::Operand);
    };
    if i.profile.target != Target::Wasm || i.code != 0x1f {
        return Err(Error::Operand);
    }
    let mut r = Read {
        b,
        pos: 0,
        last: true,
    };
    let mut n = 0u32;
    while r.pos < b.len() {
        Catch::read(&mut r)?;
        n = n.checked_add(1).ok_or(Error::Overflow)?;
    }
    r.pos = 0;
    Ok((0..n).map(move |_| Catch::read(&mut r).expect("validated immutable catch vector")))
}

#[cfg(any(feature = "asm", feature = "relocate"))]
pub(super) fn payload(
    clauses: impl Iterator<Item = Result<Catch>> + Clone,
    storage: &mut [u8],
) -> Result<&[u8]> {
    let mut tmp = [0; 11];
    let mut n = 0usize;
    for c in clauses.clone() {
        n = n.checked_add(c?.emit(&mut tmp)).ok_or(Error::Overflow)?;
    }
    let dst = storage.get_mut(..n).ok_or(Error::Capacity(n))?;
    let mut offset = 0;
    for c in clauses {
        let size = c?.emit(&mut tmp);
        let chunk = dst[offset..].get_mut(..size).ok_or(Error::Context)?;
        chunk.copy_from_slice(&tmp[..size]);
        offset += size;
    }
    if offset != n {
        return Err(Error::Context);
    }
    Ok(dst)
}

#[cfg(feature = "asm")]
fn finish(mut i: Instruction<'_>) -> Result<Instruction<'_>> {
    match encode(&i, 0, &mut []) {
        Err(Error::Capacity(n)) => {
            i.advance = n as u64;
            Ok(i)
        }
        Err(e) => Err(e),
        Ok(_) => Err(Error::Invalid),
    }
}

/// Assemble a `throw` instruction naming exception tag index `tag`.
#[cfg(feature = "asm")]
pub fn throw(p: Profile, tag: u32) -> Result<Instruction<'static>> {
    finish(instruction(p, 8, &[Operand::Index(tag)])?)
}

/// Assemble a `throw_ref` instruction.
#[cfg(feature = "asm")]
pub fn throw_ref(p: Profile) -> Result<Instruction<'static>> {
    finish(instruction(p, 10, &[])?)
}

/// A signed block type has the same representation as block/loop/if. An
/// explicit reference type is supplied as Operand::Bytes.
/// Storage holds only the clause payload. Empty lists require no storage.
#[cfg(feature = "asm")]
pub fn try_table<'a>(
    p: Profile,
    block: Operand<'a>,
    clauses: &[Catch],
    storage: &'a mut [u8],
) -> Result<Instruction<'a>> {
    check(p)?;
    if p.options & EXCEPTIONS == 0 {
        return Err(Error::Profile);
    }
    check_block(block, p)?;
    u32::try_from(clauses.len()).map_err(|_| Error::Overflow)?;
    let bytes = payload(clauses.iter().copied().map(Ok), storage)?;
    finish(instruction(p, 0x1f, &[block, Operand::Bytes(bytes)])?)
}

pub(super) fn check_block(block: Operand<'_>, p: Profile) -> Result<()> {
    match block {
        Operand::Signed(v) if block_type(v, p) => Ok(()),
        Operand::Bytes(bytes) if matches!(bytes.first(), Some(0x63 | 0x64)) => {
            reference::RefType::parse(p, bytes).map(|_| ())
        }
        _ => Err(Error::Operand),
    }
}

#[cfg(feature = "format")]
pub(super) fn format_catches(
    i: &Instruction<'_>,
    out: &mut varcha_core::printing::Printer<'_, '_>,
) -> core::fmt::Result {
    use core::fmt::Write;
    use varcha_core::printing::Role;
    for c in catches(i).map_err(|_| core::fmt::Error)? {
        out.write_str(" (")?;
        out.tag(
            Role::Keyword,
            match c {
                Catch::Tag { .. } => "catch",
                Catch::TagRef { .. } => "catch_ref",
                Catch::All { .. } => "catch_all",
                Catch::AllRef { .. } => "catch_all_ref",
            },
        )?;
        if let Some(tag) = c.tag() {
            out.write_char(' ')?;
            out.tag(Role::Index, tag)?;
        }
        out.write_char(' ')?;
        out.tag(Role::Depth, c.depth())?;
        out.write_char(')')?;
    }
    Ok(())
}
