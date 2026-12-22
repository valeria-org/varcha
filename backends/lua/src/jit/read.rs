use super::{BITOP, Chunk, FFI, FR2, MAX_BC, P_BITOP, P_CHILD, P_FFI, Prototype, STRIP};
use crate::{
    BIG_ENDIAN, Dialect,
    chunk::{Constant, Local},
};
use varcha_core::{Error, Result};

/// Entry in a LuaJIT prototype's numeric constant pool.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Number {
    /// Signed 32-bit integer constant.
    Integer(i32),
    /// IEEE binary64 floating-point constant.
    Float(f64),
}

/// Entry in a LuaJIT prototype's GC constant pool.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum GcConstant<'a> {
    /// Resolve the corresponding FNEW index with Prototype::resolve_child.
    Child,
    /// Template table constant.
    Table(Table<'a>),
    /// Signed 64-bit FFI integer constant.
    Signed(i64),
    /// Unsigned 64-bit FFI integer constant.
    Unsigned(u64),
    /// Complex double FFI constant `(real, imag)`.
    Complex(f64, f64),
    /// Borrowed byte string constant.
    String(&'a [u8]),
}

/// The array is serialized from slot zero. Hash entries are key-value pairs.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Table<'a> {
    /// Number of array slots starting at index zero.
    pub array_count: usize,
    /// Number of hash key-value pairs.
    pub hash_count: usize,
    array_bytes: &'a [u8],
    hash_bytes: &'a [u8],
}

impl<'a> Table<'a> {
    /// Iterate over serialized array elements starting at slot zero.
    pub fn array(&self) -> impl ExactSizeIterator<Item = Result<Constant<'a>>> + use<'a> {
        let mut r = Reader::new(self.array_bytes);
        (0..self.array_count).map(move |_| r.value())
    }

    /// Iterate over serialized hash key-value pairs in stored order.
    pub fn hash(
        &self,
    ) -> impl ExactSizeIterator<Item = Result<(Constant<'a>, Constant<'a>)>> + use<'a> {
        let mut r = Reader::new(self.hash_bytes);
        (0..self.hash_count).map(move |_| Ok((r.value()?, r.value()?)))
    }
}

/// Capture descriptor for one upvalue slot in a LuaJIT prototype.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Upvalue<'a> {
    /// `true` if capturing a local register of the parent frame.
    pub in_stack: bool,
    /// `true` if the captured local is immutable.
    pub immutable: bool,
    /// Parent register slot or parent upvalue index.
    pub index: u8,
    /// Debug name bytes, if debug information is present.
    pub name: Option<&'a [u8]>,
}

pub(super) const FOR_NAMES: [&[u8]; 6] = [
    b"(for index)",
    b"(for limit)",
    b"(for step)",
    b"(for generator)",
    b"(for state)",
    b"(for control)",
];

/// Exact LuaJIT debug entry. Unlike byte offsets, the native PCs distinguish
/// parameters at the synthesized header (0) from the first stored word (1).
/// The half-open end can be one past the last stored word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DebugLocal<'a> {
    /// Variable name bytes (without trailing NUL).
    pub name: &'a [u8],
    /// Inclusive starting word PC (`0` for header, `1` for first stored word).
    pub start_pc: usize,
    /// Exclusive ending word PC.
    pub end_pc: usize,
    /// True for one of the six compact internal loop names.
    pub special: bool,
}

impl<'a> DebugLocal<'a> {
    /// Project to the same byte offsets used by instruction and splice APIs.
    pub fn location(self) -> Result<Local<'a>> {
        let offset = |pc: usize| pc.saturating_sub(1).checked_mul(4).ok_or(Error::Overflow);
        Ok(Local {
            name: Some(self.name),
            start: offset(self.start_pc)?,
            end: offset(self.end_pc)?,
        })
    }
}

pub(super) struct Reader<'a> {
    bytes: &'a [u8],
    pub pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::Overflow)?;
        let slice = self.bytes.get(self.pos..end).ok_or(Error::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    fn consumed(&self, from: usize) -> &'a [u8] {
        &self.bytes[from..self.pos]
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    // Only the tagged numeric low word has a 33rd bit. Do not lose that bit
    // on negative integers or on doubles with bit 31 of the mantissa set.
    fn uleb(&mut self, bits: u32) -> Result<u64> {
        let mut v = 0;
        for shift in [0, 7, 14, 21, 28] {
            let b = self.byte()?;
            v |= u64::from(b & 127) << shift;
            if b < 128 {
                if v >> bits != 0 {
                    return Err(Error::Overflow);
                }
                if b == 0 && shift > 0 {
                    return Err(Error::Invalid);
                }
                return Ok(v);
            }
        }
        Err(Error::Overflow)
    }

    fn count(&mut self) -> Result<usize> {
        Ok(self.uleb(32)? as usize)
    }

    fn string(&mut self) -> Result<&'a [u8]> {
        let n = self.bytes[self.pos..]
            .iter()
            .position(|&b| b == 0)
            .ok_or(Error::Truncated)?;
        Ok(&self.take(n + 1)?[..n])
    }

    fn bits(&mut self) -> Result<u64> {
        Ok(self.uleb(32)? | (self.uleb(32)? << 32))
    }

    fn number(&mut self) -> Result<Number> {
        let tagged = self.uleb(33)?;
        let lo = tagged >> 1;
        if tagged & 1 == 0 {
            Ok(Number::Integer(lo as i32))
        } else {
            Ok(Number::Float(f64::from_bits(lo | (self.uleb(32)? << 32))))
        }
    }

    fn value(&mut self) -> Result<Constant<'a>> {
        Ok(match self.count()? {
            0 => Constant::Nil,
            1 => Constant::Boolean(false),
            2 => Constant::Boolean(true),
            3 => Constant::Integer(self.count()? as i32 as i64),
            4 => Constant::Number(f64::from_bits(self.bits()?)),
            n => Constant::String(self.take(n - 5)?),
        })
    }

    fn table(&mut self) -> Result<Table<'a>> {
        let array_count = self.count()?;
        let hash_count = self.count()?;
        if array_count > (1 << 27) + 1 || hash_count > 1 << 26 {
            return Err(Error::Range);
        }
        let start = self.pos;
        for _ in 0..array_count {
            self.value()?;
        }
        let array_bytes = self.consumed(start);
        let start = self.pos;
        for _ in 0..hash_count {
            match self.value()? {
                Constant::Nil => return Err(Error::Invalid),
                Constant::Number(v) if v.is_nan() => return Err(Error::Invalid),
                _ => {}
            }
            self.value()?;
        }
        Ok(Table {
            array_count,
            hash_count,
            array_bytes,
            hash_bytes: self.consumed(start),
        })
    }

    fn gc(&mut self) -> Result<GcConstant<'a>> {
        Ok(match self.count()? {
            0 => GcConstant::Child,
            1 => GcConstant::Table(self.table()?),
            2 => GcConstant::Signed(self.bits()? as i64),
            3 => GcConstant::Unsigned(self.bits()?),
            4 => GcConstant::Complex(f64::from_bits(self.bits()?), f64::from_bits(self.bits()?)),
            n => GcConstant::String(self.take(n - 5)?),
        })
    }

    fn local(&mut self, last_pc: &mut usize) -> Result<Option<DebugLocal<'a>>> {
        let tag = self.byte()?;
        let name: &[u8] = match tag {
            0 => return Ok(None),
            1..=6 => FOR_NAMES[tag as usize - 1],
            _ => {
                self.pos -= 1;
                self.string()?
            }
        };
        *last_pc = last_pc.checked_add(self.count()?).ok_or(Error::Overflow)?;
        let end = last_pc.checked_add(self.count()?).ok_or(Error::Overflow)?;
        Ok(Some(DebugLocal {
            name,
            start_pc: *last_pc,
            end_pc: end,
            special: tag <= 6,
        }))
    }

    pub fn header(&mut self) -> Result<Chunk<'a>> {
        if self.take(3)? != b"\x1bLJ" {
            return Err(Error::Invalid);
        }
        if self.byte()? != 2 {
            return Err(Error::Profile);
        }
        let flags = u8::try_from(self.count()?).map_err(|_| Error::Profile)?;
        if flags & !(1 | STRIP | FFI | FR2 | BITOP) != 0 {
            return Err(Error::Profile);
        }
        let name = if flags & STRIP == 0 {
            let n = self.count()?;
            Some(self.take(n)?)
        } else {
            None
        };
        let d = if flags & BITOP != 0 {
            Dialect::Jit21BitOps
        } else {
            Dialect::Jit21
        };
        let profile = d.profile().with_options(u64::from(flags & 1) * BIG_ENDIAN);
        Ok(Chunk {
            bytes: self.bytes,
            first: self.pos,
            profile,
            flags,
            name,
            prototype_count: 0,
        })
    }

    pub fn record(&mut self, chunk: Chunk<'a>, index: usize) -> Result<Option<Prototype<'a>>> {
        let start = self.pos;
        let size = self.count()?;
        if size == 0 {
            if self.pos != self.bytes.len() {
                return Err(Error::Invalid);
            }
            return Ok(None);
        }
        let body = self.pos;
        let mut r = Reader::new(self.take(size)?);
        let flags = r.byte()?;
        let num_params = r.byte()?;
        let max_stack = r.byte()?;
        let upvalue_count = r.byte()? as usize;
        let num_gc = r.count()?;
        let num_numbers = r.count()?;
        let count_pos = body + r.pos;
        let words = r.count()?;
        let debug_size = if chunk.flags & STRIP == 0 {
            r.count()?
        } else {
            0
        };
        let (first_line, line_span) = if debug_size != 0 {
            (r.count()?, r.count()?)
        } else {
            (0, 0)
        };
        if flags & !(P_CHILD | 2 | P_FFI | P_BITOP) != 0
            || flags & P_FFI != 0 && chunk.flags & FFI == 0
            || flags & P_BITOP != 0 && chunk.flags & BITOP == 0
        {
            return Err(Error::Profile);
        }
        if !(1..250).contains(&max_stack)
            || num_params > max_stack
            || upvalue_count > 60
            || num_gc > 65536
            || num_numbers > 65536
            || !(1..MAX_BC).contains(&words)
            || first_line as u64 + line_span as u64 > i32::MAX as u64
        {
            return Err(Error::Range);
        }
        let code_offset = body + r.pos;
        let code = r.take(words * 4)?;
        let uv = r.take(upvalue_count * 2)?;
        let mut child_count = 0;
        let from = r.pos;
        for _ in 0..num_gc {
            match r.gc()? {
                GcConstant::Child => child_count += 1,
                GcConstant::Signed(_) | GcConstant::Unsigned(_) | GcConstant::Complex(_, _)
                    if flags & P_FFI == 0 =>
                {
                    return Err(Error::Context);
                }
                _ => {}
            }
        }
        if (flags & P_CHILD != 0) != (child_count != 0) {
            return Err(Error::Context);
        }
        let gc = r.consumed(from);
        let from = r.pos;
        for _ in 0..num_numbers {
            r.number()?;
        }
        let numbers = r.consumed(from);
        let debug_start = body + r.pos;
        let mut d = Reader::new(r.take(debug_size)?);
        if r.pos != size {
            return Err(Error::Invalid);
        }
        let mut lines = &[][..];
        let mut names = &[][..];
        let mut locals = &[][..];
        let mut local_count = 0;
        if debug_size != 0 {
            let width = line_width(line_span);
            lines = d.take(words * width)?;
            let from = d.pos;
            for _ in 0..upvalue_count {
                d.string()?;
            }
            names = d.consumed(from);
            let from = d.pos;
            let mut last_pc = 0;
            while let Some(local) = d.local(&mut last_pc)? {
                if local.end_pc > words + 1 {
                    return Err(Error::Range);
                }
                local_count += 1;
            }
            locals = d.consumed(from);
            if d.pos != debug_size {
                return Err(Error::Invalid);
            }
        }
        Ok(Some(Prototype {
            chunk,
            index,
            base: 0,
            profile: chunk.profile,
            flags,
            num_params,
            max_stack,
            upvalue_count,
            num_gc,
            num_numbers,
            child_count,
            code_offset,
            code,
            first_line,
            line_span,
            local_count,
            uv,
            gc,
            numbers,
            lines,
            names,
            locals,
            wire: [start, body, count_pos, debug_start, self.pos],
        }))
    }
}

pub(super) fn line_width(span: usize) -> usize {
    if span < 256 {
        1
    } else if span < 65536 {
        2
    } else {
        4
    }
}

impl<'a> Prototype<'a> {
    /// Iterate over entries in the numeric constant pool in ascending index order.
    pub fn numbers(&self) -> impl ExactSizeIterator<Item = Result<Number>> + use<'a> {
        let mut r = Reader::new(self.numbers);
        (0..self.num_numbers).map(move |_| r.number())
    }

    /// The GC pool runs backwards. Each yielded index is the one encoded
    /// in KSTR, FNEW, TDUP or another GC-using instruction.
    pub fn gc_constants(
        &self,
    ) -> impl ExactSizeIterator<Item = Result<(usize, GcConstant<'a>)>> + use<'a> {
        let mut r = Reader::new(self.gc);
        (0..self.num_gc).rev().map(move |i| Ok((i, r.gc()?)))
    }

    /// Iterate over debug local-variable records retaining exact LuaJIT word PCs.
    pub fn debug_locals(&self) -> impl ExactSizeIterator<Item = Result<DebugLocal<'a>>> + use<'a> {
        let mut r = Reader::new(self.locals);
        let mut last_pc = 0;
        (0..self.local_count).map(move |_| r.local(&mut last_pc)?.ok_or(Error::Invalid))
    }

    /// Iterate over debug local-variable records projected to byte offsets.
    pub fn locals(&self) -> impl ExactSizeIterator<Item = Result<Local<'a>>> + use<'a> {
        self.debug_locals().map(|local| local?.location())
    }

    /// Iterate over upvalue capture descriptors and optional debug names.
    pub fn upvalues(&self) -> impl ExactSizeIterator<Item = Result<Upvalue<'a>>> + use<'a> {
        let mut r = Reader::new(self.names);
        let be = self.profile.options & BIG_ENDIAN != 0;
        let named = self.has_debug();
        self.uv.as_chunks::<2>().0.iter().map(move |&b| {
            let raw = if be {
                u16::from_be_bytes(b)
            } else {
                u16::from_le_bytes(b)
            };
            let in_stack = raw & 0x8000 != 0;
            let immutable = raw & 0x4000 != 0;
            let index = u8::try_from(raw & 0x3fff).map_err(|_| Error::Range)?;
            if in_stack && index >= 249 || !in_stack && (immutable || index >= 60) {
                return Err(Error::Range);
            }
            let name = if named { Some(r.string()?) } else { None };
            Ok(Upvalue {
                in_stack,
                immutable,
                index,
                name,
            })
        })
    }

    /// Return whether this prototype carries packed debug records.
    pub fn has_debug(&self) -> bool {
        !self.lines.is_empty()
    }

    /// Look up the source line for the stored instruction at byte offset `offset`.
    pub fn line(&self, offset: usize) -> Result<Option<usize>> {
        if offset & 3 != 0 {
            return Err(Error::Alignment);
        }
        if offset >= self.code.len() {
            return Err(Error::Range);
        }
        if self.lines.is_empty() {
            return Ok(None);
        }
        let width = line_width(self.line_span);
        let at = offset / 4 * width;
        let mut b = [0; 4];
        let src = self.lines.get(at..at + width).ok_or(Error::Range)?;
        let raw = if self.profile.options & BIG_ENDIAN != 0 {
            b[4 - width..].copy_from_slice(src);
            u32::from_be_bytes(b)
        } else {
            b[..width].copy_from_slice(src);
            u32::from_le_bytes(b)
        };
        if raw as usize > self.line_span {
            return Err(Error::Range);
        }
        self.first_line
            .checked_add(raw as usize)
            .map(Some)
            .ok_or(Error::Overflow)
    }

    /// Iterate over source line numbers, one per stored instruction word.
    pub fn word_lines(&self) -> impl ExactSizeIterator<Item = Result<Option<usize>>> + '_ {
        (0..self.code.len() / 4).map(|pc| self.line(pc * 4))
    }
}
