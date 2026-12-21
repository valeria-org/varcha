//! Borrowed [ECMA-335 II.25.4](https://carlwa.com/ecma-335/#ii.25.4-common-intermediate-language-physical-layout)
//! method bodies. Input begins at the method header. All offsets are measured
//! from the first byte of CIL, including the exclusive ends of protected ranges.
//!
//! The caller locates the method and ensures a four-byte aligned address for
//! fat bodies. Parsing never loads metadata or verifies types. Token and stack
//! checks are separate. Extended fat headers and non-EH sections are unsupported.
use core::ops::Range;
use varcha_core::{Error, Result, require};
mod checked;
#[cfg(feature = "encode")]
pub use checked::{BranchHandling, Offset};
#[cfg(feature = "info")]
mod stack;
#[cfg(feature = "info")]
pub use stack::StackMap;
#[cfg(feature = "info")]
mod verify;
#[cfg(feature = "info")]
pub use verify::VerifyMode;
#[cfg(feature = "info")]
pub(crate) use verify::{CallSite, FieldSite, ReceiverKind, StackType, VerifyEnv, verify_body};

/// Header fields, excluding lengths and section flags derived from the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Header {
    /// Implicit maximum stack of eight, no locals and no exception tables.
    Tiny,
    /// Explicit twelve-byte ECMA-335 fat method header.
    Fat {
        /// Declared maximum evaluation-stack depth.
        max_stack: u16,
        /// Whether locals are zero-initialized on entry (`CorILMethod_InitLocals`).
        init_locals: bool,
        /// `StandAloneSig` metadata token for locals, or zero if none.
        local_signature: u32,
    },
}

/// Exception-handler clause kind from ECMA-335 II.25.4.6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handler {
    /// Metadata token of the caught type.
    Catch(u32),
    /// Offset to the first filter instruction.
    Filter(u32),
    /// Cleanup handler executed on normal exit or unwind.
    Finally,
    /// Cleanup handler executed only on abnormal unwind.
    Fault,
}

/// Decoded small or fat exception clause. Both ranges are half-open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clause {
    /// Code-relative half-open byte range of the protected `try` block.
    pub protected: Range<u32>,
    /// Code-relative half-open byte range of the handler block.
    pub handler: Range<u32>,
    /// Exception-clause kind and type token or filter offset.
    pub kind: Handler,
}

/// One validated exception table, retaining its original width and order.
#[derive(Debug, Clone, Copy)]
pub struct Section<'a>(&'a [u8]);

/// An exact view of one method in a possibly larger input.
#[derive(Debug, Clone, Copy)]
pub struct MethodBody<'a> {
    bytes: &'a [u8],
    code: &'a [u8],
    tables: &'a [u8],
    header: Header,
}

// Each caller checks its enclosing fixed-size record first.
fn word(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn dword(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}
fn align(n: usize) -> Result<usize> {
    n.checked_add(3).map(|v| v & !3).ok_or(Error::Overflow)
}

fn region(start: u32, length: u32, limit: u32) -> Result<Range<u32>> {
    let end = start.checked_add(length).ok_or(Error::Range)?;
    if start >= end || end > limit {
        return Err(Error::Range);
    }
    Ok(start..end)
}

fn clause(b: &[u8], limit: u32) -> Result<Clause> {
    let (flags, protected, handler, data) = if b.len() == 12 {
        (
            word(b, 0) as u32,
            region(word(b, 2) as u32, b[4] as u32, limit)?,
            region(word(b, 5) as u32, b[7] as u32, limit)?,
            dword(b, 8),
        )
    } else {
        (
            dword(b, 0),
            region(dword(b, 4), dword(b, 8), limit)?,
            region(dword(b, 12), dword(b, 16), limit)?,
            dword(b, 20),
        )
    };
    let kind = match flags {
        0 => Handler::Catch(data),
        1 if data < handler.start => Handler::Filter(data),
        1 => return Err(Error::Range),
        2 => Handler::Finally,
        4 => Handler::Fault,
        _ => return Err(Error::Invalid),
    };
    Ok(Clause {
        protected,
        handler,
        kind,
    })
}

impl<'a> Section<'a> {
    fn read(b: &'a [u8]) -> Result<Self> {
        require(b, 4, true)?;
        if b[0] & 0x3f != 1 {
            return Err(Error::Unsupported);
        }
        let fat = b[0] & 0x40 != 0;
        if !fat && word(b, 2) != 0 {
            return Err(Error::Invalid);
        }
        let size = (dword(b, 0) >> 8) as usize;
        if size < 4 || !(size - 4).is_multiple_of(if fat { 24 } else { 12 }) {
            return Err(Error::Invalid);
        }
        require(b, size, true)?;
        Ok(Self(&b[..size]))
    }
    /// Raw bytes of this exception-table section, including its header.
    pub fn bytes(self) -> &'a [u8] {
        self.0
    }
    /// Whether this section uses 24-byte fat clause records rather than 12-byte small records.
    pub fn is_fat(self) -> bool {
        self.0[0] & 0x40 != 0
    }
    fn records(self) -> core::slice::ChunksExact<'a, u8> {
        self.0[4..].chunks_exact(if self.is_fat() { 24 } else { 12 })
    }
    /// Iterate over decoded exception clauses in wire order.
    pub fn clauses(self) -> impl ExactSizeIterator<Item = Clause> + 'a {
        self.records()
            .map(|b| clause(b, u32::MAX).expect("validated exception clause"))
    }
}

impl<'a> MethodBody<'a> {
    /// Read the header, code span, alignment padding and all chained tables.
    /// Checks range bounds and table structure, leaving instruction decoding
    /// and semantic checks such as handler nesting to the caller.
    pub fn parse(b: &'a [u8]) -> Result<Self> {
        require(b, 1, true)?;
        let (header, start, size, more) = match b[0] & 3 {
            2 => (Header::Tiny, 1usize, (b[0] >> 2) as u32, false),
            3 => {
                require(b, 12, true)?;
                let flags = word(b, 0);
                if flags >> 12 < 3 {
                    return Err(Error::Invalid);
                }
                if flags & !0x18 != 0x3003 {
                    return Err(Error::Unsupported);
                }
                (
                    Header::Fat {
                        max_stack: word(b, 2),
                        init_locals: flags & 0x10 != 0,
                        local_signature: dword(b, 8),
                    },
                    12,
                    dword(b, 4),
                    flags & 8 != 0,
                )
            }
            _ => return Err(Error::Invalid),
        };
        let mut end = start.checked_add(size as usize).ok_or(Error::Overflow)?;
        require(b, end, true)?;
        let code = &b[start..end];
        let tables = if more {
            end = align(end)?;
            require(b, end, true)?;
            let first = end;
            loop {
                let section = Section::read(&b[end..])?;
                for record in section.records() {
                    clause(record, size)?;
                }
                // Both clause formats are multiples of four bytes.
                end += section.0.len();
                if section.0[0] & 0x80 == 0 {
                    break;
                }
            }
            &b[first..end]
        } else {
            &[]
        };
        Ok(Self {
            bytes: &b[..end],
            code,
            tables,
            header,
        })
    }
    /// Parsed tiny or fat header fields.
    pub fn header(self) -> Header {
        self.header
    }
    /// Raw CIL instruction bytes, excluding header, padding and exception tables.
    pub fn code(self) -> &'a [u8] {
        self.code
    }
    /// The original bytes including any padding before the first section.
    pub fn bytes(self) -> &'a [u8] {
        self.bytes
    }
    /// Iterate over chained exception-table sections in wire order.
    pub fn sections(self) -> impl Iterator<Item = Section<'a>> + 'a {
        let mut rest = self.tables;
        core::iter::from_fn(move || {
            if rest.is_empty() {
                return None;
            }
            let section = Section::read(rest).expect("validated exception table");
            rest = &rest[section.0.len()..];
            Some(section)
        })
    }
    /// Iterate over all exception clauses across every section in wire order.
    pub fn clauses(self) -> impl Iterator<Item = Clause> + 'a {
        self.sections().flat_map(Section::clauses)
    }
}

#[cfg(feature = "encode")]
mod write {
    use super::*;
    use varcha_core::{Operand, State};

    impl Clause {
        fn remap(mut self, map: &impl Fn(u32) -> Result<u32>, limit: u32) -> Result<Self> {
            for range in [&mut self.protected, &mut self.handler] {
                *range = map(range.start)?..map(range.end)?;
                if range.start >= range.end || range.end > limit {
                    return Err(Error::Range);
                }
            }
            if let Handler::Filter(ref mut offset) = self.kind {
                *offset = map(*offset)?;
                if *offset >= self.handler.start {
                    return Err(Error::Range);
                }
            }
            Ok(self)
        }
        fn needs_fat(&self) -> bool {
            [&self.protected, &self.handler]
                .iter()
                .any(|r| r.start > u16::MAX as u32 || r.end - r.start > u8::MAX as u32)
        }
        fn emit(self, dst: &mut [u8]) -> Result<()> {
            if dst.len() == 12 && self.needs_fat() {
                return Err(Error::Range);
            }
            let (flags, data) = match self.kind {
                Handler::Catch(token) => (0u32, token),
                Handler::Filter(offset) => (1, offset),
                Handler::Finally => (2, 0),
                Handler::Fault => (4, 0),
            };
            let a = self.protected;
            let b = self.handler;
            if dst.len() == 12 {
                dst[..2].copy_from_slice(&(flags as u16).to_le_bytes());
                dst[2..4].copy_from_slice(&(a.start as u16).to_le_bytes());
                dst[4] = (a.end - a.start) as u8;
                dst[5..7].copy_from_slice(&(b.start as u16).to_le_bytes());
                dst[7] = (b.end - b.start) as u8;
                dst[8..].copy_from_slice(&data.to_le_bytes());
            } else {
                let fields = [
                    flags,
                    a.start,
                    a.end - a.start,
                    b.start,
                    b.end - b.start,
                    data,
                ];
                for (field, bytes) in fields.into_iter().zip(dst.as_chunks_mut::<4>().0) {
                    bytes.copy_from_slice(&field.to_le_bytes());
                }
            }
            Ok(())
        }
    }

    impl Section<'_> {
        fn layout(self, map: &impl Fn(u32) -> Result<u32>, limit: u32) -> Result<(usize, usize)> {
            let mut fat = self.is_fat();
            for c in self.clauses() {
                fat |= c.remap(map, limit)?.needs_fat();
            }
            let width = if fat { 24 } else { 12 };
            // An input table is at most 24 bits long. Only small tables grow.
            Ok((width, 4 + width * self.records().len()))
        }
    }

    impl MethodBody<'_> {
        /// Emit a replacement method, recalculating retained branch, leave
        /// and switch displacements as well as exception metadata.
        ///
        /// Supply the desired instruction layout in `new_code`. Each old branch
        /// must still occur at its mapped offset, in order, with equivalent
        /// opcode and switch arity. Choose short or long widths explicitly.
        /// A displacement that does not fit returns [Error::Range]. Newly
        /// inserted branches must already be encoded for their destination.
        /// The map must give valid instruction boundaries in the new code.
        /// Only standard ECMA-335 opcodes are decoded here.
        ///
        /// See [Self::replace_code] for header and map requirements.
        ///
        /// Insert a `nop` just before the return in a tiny method.
        ///
        /// ```
        /// use varcha_cil::method::MethodBody;
        /// # fn main() -> varcha_core::Result<()> {
        /// let old = MethodBody::parse(&[0x0e, 0x2b, 0, 0x2a])?;
        /// let code = [0x2b, 0, 0, 0x2a];
        /// let mut out = [0; 5];
        /// let n = old.rewrite(&code, |at| Ok(if at >= 2 { at + 1 } else { at }), &mut out)?;
        /// assert_eq!(&out[..n], &[0x12, 0x2b, 1, 0, 0x2a]);
        /// # Ok(())
        /// # }
        /// ```
        pub fn rewrite(
            self,
            new_code: &[u8],
            map: impl Fn(u32) -> Result<u32>,
            out: &mut [u8],
        ) -> Result<usize> {
            self.rewrite_in(crate::DEFAULT, new_code, map, out)
        }

        pub(super) fn rewrite_in(
            self,
            profile: varcha_core::Profile,
            new_code: &[u8],
            map: impl Fn(u32) -> Result<u32>,
            out: &mut [u8],
        ) -> Result<usize> {
            self.branches(profile, new_code, &map, None)?;
            let size = self.replace_code(new_code, &map, out)?;
            let start = self.header_size(new_code.len());
            self.branches(
                profile,
                new_code,
                &map,
                Some(&mut out[start..start + new_code.len()]),
            )?;
            Ok(size)
        }

        fn header_size(self, size: usize) -> usize {
            if self.header == Header::Tiny && size < 64 {
                1
            } else {
                12
            }
        }

        /// Wrap already assembled CIL. The code is copied verbatim, including
        /// branches. Remap both ends of each protected and handler range and
        /// every filter start. The callback may run repeatedly for an offset
        /// and must be deterministic. Offset `code().len()` can be a range end.
        ///
        /// Preserves maximum stack, local signature, init flag and section
        /// order. Callers must ensure the edits stay within that stack limit.
        /// Grows tiny headers and small tables as needed and zeroes padding.
        /// An empty output buffer returns [Error::Capacity] with the exact size.
        pub fn replace_code(
            self,
            new_code: &[u8],
            map: impl Fn(u32) -> Result<u32>,
            out: &mut [u8],
        ) -> Result<usize> {
            let limit = u32::try_from(new_code.len()).map_err(|_| Error::Overflow)?;
            let start = self.header_size(new_code.len());
            let end = start.checked_add(new_code.len()).ok_or(Error::Overflow)?;
            let mut pos = if self.tables.is_empty() {
                end
            } else {
                align(end)?
            };
            let mut size = pos;
            for section in self.sections() {
                size = size
                    .checked_add(section.layout(&map, limit)?.1)
                    .ok_or(Error::Overflow)?;
            }
            if out.len() < size {
                return Err(Error::Capacity(size));
            }
            if start == 1 {
                out[0] = (limit as u8) << 2 | 2;
            } else {
                match self.header {
                    Header::Tiny => {
                        out[..12].copy_from_slice(&[3, 0x30, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                    }
                    Header::Fat { .. } => out[..12].copy_from_slice(&self.bytes[..12]),
                }
                out[4..8].copy_from_slice(&limit.to_le_bytes());
            }
            out[start..end].copy_from_slice(new_code);
            out[end..pos].fill(0);
            for section in self.sections() {
                let (width, len) = section.layout(&map, limit)?;
                let dst = out[pos..size].get_mut(..len).ok_or(Error::Context)?;
                dst[..4].copy_from_slice(&((len as u32) << 8).to_le_bytes());
                dst[0] = section.0[0] | if width == 24 { 0x40 } else { 0 };
                for (c, slot) in section.clauses().zip(dst[4..].chunks_exact_mut(width)) {
                    c.remap(&map, limit)?.emit(slot)?;
                }
                pos += len;
            }
            Ok(pos)
        }

        fn branches(
            self,
            profile: varcha_core::Profile,
            new: &[u8],
            map: &impl Fn(u32) -> Result<u32>,
            mut out: Option<&mut [u8]>,
        ) -> Result<()> {
            let resolve = |target: u64| {
                if target >= self.code.len() as u64 {
                    return Err(Error::Range);
                }
                let mapped = map(target as u32)? as u64;
                if mapped >= new.len() as u64 {
                    return Err(Error::Range);
                }
                Ok(mapped)
            };
            let mut old = 0;
            let mut cursor = 0;
            while old < self.code.len() {
                let (mut i, _) = crate::decode(
                    profile,
                    &self.code[old..],
                    old as u64,
                    State::default(),
                    true,
                )?;
                old += i.bytes.len();
                if let Operand::Target(t) = i.operands[0] {
                    i.operands[0] = Operand::Target(resolve(t)?);
                } else if i.code != 0x45 {
                    continue;
                }
                let at = map(i.ip as u32)? as usize;
                if at >= new.len() {
                    return Err(Error::Range);
                }
                let placed = loop {
                    if cursor > at {
                        return Err(Error::Context);
                    }
                    let (ins, _) = crate::decode(
                        profile,
                        &new[cursor..],
                        cursor as u64,
                        State::default(),
                        true,
                    )?;
                    cursor += ins.bytes.len();
                    if ins.ip == at as u64 {
                        break ins;
                    }
                };
                let mut a = i;
                let mut b = placed;
                crate::promote(&mut a);
                crate::promote(&mut b);
                if a.code != b.code || (a.code == 0x45 && i.bytes.len() != placed.bytes.len()) {
                    return Err(Error::Context);
                }
                i.code = placed.code;
                let slot = match out.as_deref_mut() {
                    Some(buf) => &mut buf[at..cursor],
                    None => &mut [][..],
                };
                match crate::encode_mapped(&i, at as u64, slot, resolve) {
                    Err(Error::Capacity(n)) if slot.is_empty() && n == placed.bytes.len() => (),
                    Ok(n) if n == placed.bytes.len() => (),
                    Ok(_) => return Err(Error::Context),
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        }
    }
}
