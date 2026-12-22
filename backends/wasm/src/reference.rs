//! Function references and typed heap immediates (Core 3.0).
use super::*;

/// A concrete index is a signed 33-bit LEB on the wire. The abstract
/// heap types each use one reserved byte.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeapType {
    /// Abstract heap type `any` (`0x6e`).
    Any,
    /// Abstract heap type `eq` (`0x6d`).
    Eq,
    /// Abstract heap type `i31` (`0x6c`).
    I31,
    /// Abstract heap type `struct` (`0x6b`).
    Struct,
    /// Abstract heap type `array` (`0x6a`).
    Array,
    /// Abstract heap type `none` (`0x71`).
    None,
    /// Abstract heap type `func` (`0x70`).
    Func,
    /// Abstract heap type `nofunc` (`0x73`).
    NoFunc,
    /// Abstract heap type `extern` (`0x6f`).
    Extern,
    /// Abstract heap type `noextern` (`0x72`).
    NoExtern,
    /// Abstract heap type `exn` (`0x69`).
    Exn,
    /// Abstract heap type `noexn` (`0x74`).
    NoExn,
    /// Concrete defined type index.
    Type(u32),
}

impl HeapType {
    pub(super) fn read(r: &mut Read<'_>) -> Result<Self> {
        let start = r.pos;
        let v = r.leb(33, true)? as i64;
        if v >= 0 {
            return Ok(Self::Type(v as u32));
        }
        if r.pos - start != 1 {
            return Err(Error::Invalid);
        }
        Self::abstract_type(r.b[start])
    }
    pub(super) fn abstract_type(v: u8) -> Result<Self> {
        Ok(match v {
            0x6e => Self::Any,
            0x6d => Self::Eq,
            0x6c => Self::I31,
            0x6b => Self::Struct,
            0x6a => Self::Array,
            0x71 => Self::None,
            0x70 => Self::Func,
            0x73 => Self::NoFunc,
            0x6f => Self::Extern,
            0x72 => Self::NoExtern,
            0x69 => Self::Exn,
            0x74 => Self::NoExn,
            _ => return Err(Error::Invalid),
        })
    }
    fn byte(self) -> Option<u8> {
        Some(match self {
            Self::Any => 0x6e,
            Self::Eq => 0x6d,
            Self::I31 => 0x6c,
            Self::Struct => 0x6b,
            Self::Array => 0x6a,
            Self::None => 0x71,
            Self::Func => 0x70,
            Self::NoFunc => 0x73,
            Self::Extern => 0x6f,
            Self::NoExtern => 0x72,
            Self::Exn => 0x69,
            Self::NoExn => 0x74,
            Self::Type(_) => return None,
        })
    }
    pub(super) fn operand(self) -> Operand<'static> {
        match self {
            Self::Type(n) => Operand::Index(n),
            _ => Operand::Imm(u64::from(self.byte().unwrap())),
        }
    }
    pub(super) fn enabled(self, p: Profile) -> bool {
        match self {
            Self::Any | Self::Eq | Self::I31 | Self::Struct | Self::Array | Self::None => {
                p.options & GC != 0
            }
            Self::Exn | Self::NoExn => p.options & EXCEPTIONS != 0,
            Self::Func | Self::Extern => p.mode > 1,
            _ => p.options & FUNCTION_REFERENCES != 0,
        }
    }
    #[cfg(feature = "encode")]
    pub(super) fn put(self, buf: &mut [u8; 6], mut n: usize) -> usize {
        if let Some(b) = self.byte() {
            buf[n] = b;
            return n + 1;
        }
        let Self::Type(mut index) = self else {
            unreachable!()
        };
        while index >= 64 {
            buf[n] = (index as u8) | 128;
            n += 1;
            index >>= 7;
        }
        buf[n] = index as u8;
        n + 1
    }
}

impl core::fmt::Display for HeapType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Any => "any",
            Self::Eq => "eq",
            Self::I31 => "i31",
            Self::Struct => "struct",
            Self::Array => "array",
            Self::None => "none",
            Self::Func => "func",
            Self::NoFunc => "nofunc",
            Self::Extern => "extern",
            Self::NoExtern => "noextern",
            Self::Exn => "exn",
            Self::NoExn => "noexn",
            Self::Type(index) => return index.fmt(f),
        })
    }
}

/// A WebAssembly reference value type (`ref [null] heap`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RefType {
    /// Whether `null` is a member of this reference type.
    pub nullable: bool,
    /// Underlying abstract or concrete heap type.
    pub heap: HeapType,
}

impl RefType {
    pub(super) fn tag(self) -> Ty {
        if let HeapType::Type(n) = self.heap {
            return indexed(n, self.nullable);
        }
        if self.nullable {
            return self.heap.byte().unwrap().into();
        }
        match self.heap {
            HeapType::Any => ANY,
            HeapType::Eq => EQ,
            HeapType::I31 => I31,
            HeapType::Struct => STRUCT,
            HeapType::Array => ARRAY,
            HeapType::None => NONE,
            HeapType::Func => FUNC,
            HeapType::NoFunc => NOFUNC,
            HeapType::Extern => EXTERN,
            HeapType::NoExtern => NOEXTERN,
            HeapType::Exn => exception::EXN.into(),
            HeapType::NoExn => exception::NOEXN.into(),
            _ => unreachable!(),
        }
    }
    pub(super) fn read(r: &mut Read<'_>, p: Profile) -> Result<Self> {
        let kind = r.byte()?;
        let explicit = matches!(kind, 0x63 | 0x64);
        let heap = if explicit {
            HeapType::read(r)?
        } else {
            HeapType::abstract_type(kind)?
        };
        if !heap.enabled(p)
            || explicit
                && p.options & FUNCTION_REFERENCES == 0
                && !matches!(heap, HeapType::Exn | HeapType::NoExn)
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            heap,
            nullable: kind != 0x64,
        })
    }
    /// Parse one value type, including the nullable abbreviations.
    pub fn parse(p: Profile, bytes: &[u8]) -> Result<Self> {
        check(p)?;
        let mut r = Read {
            b: bytes,
            pos: 0,
            last: true,
        };
        let ty = Self::read(&mut r, p)?;
        if r.pos != bytes.len() {
            return Err(Error::Invalid);
        }
        Ok(ty)
    }
    /// Canonical explicit representation for a block or typed select.
    #[cfg(feature = "encode")]
    pub fn operand(self, p: Profile, out: &mut [u8]) -> Result<Operand<'_>> {
        check(p)?;
        if !self.heap.enabled(p)
            || p.options & FUNCTION_REFERENCES == 0
                && !matches!(self.heap, HeapType::Exn | HeapType::NoExn)
        {
            return Err(Error::Profile);
        }
        let mut b = [0; 6];
        b[0] = if self.nullable { 0x63 } else { 0x64 };
        let n = self.heap.put(&mut b, 1);
        emit(out, &b[..n])?;
        Ok(Operand::Bytes(&out[..n]))
    }
}

// The low byte stays available for abstract tags, nullability and
// table/global flags. Numeric type indices occupy the upper bytes.
pub(super) const FUNC: Ty = 0x50;
pub(super) const NOFUNC: Ty = 0x51;
pub(super) const EXTERN: Ty = 0x52;
pub(super) const NOEXTERN: Ty = 0x53;
pub(super) const ANY: Ty = 0x54;
pub(super) const EQ: Ty = 0x55;
pub(super) const I31: Ty = 0x56;
pub(super) const STRUCT: Ty = 0x57;
pub(super) const ARRAY: Ty = 0x58;
pub(super) const NONE: Ty = 0x59;
pub(super) fn indexed(n: u32, nullable: bool) -> Ty {
    ((u64::from(n) + 1) << 8) | u64::from(!nullable)
}
pub(super) fn index(ty: Ty) -> Option<u32> {
    (ty >> 8).checked_sub(1).map(|n| n as u32)
}

impl core::fmt::Display for RefType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "(ref {}{})",
            if self.nullable { "null " } else { "" },
            self.heap
        )
    }
}

/// A reference operator. Calls name a type, ref.func a function, and
/// the conditional branches a relative label depth.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operator {
    /// `ref.null` with the given heap type.
    Null(HeapType),
    /// `ref.is_null`.
    IsNull,
    /// `ref.eq`.
    Eq,
    /// `ref.func` naming a function index.
    Func(u32),
    /// `ref.as_non_null`.
    AsNonNull,
    /// `call_ref` naming a type index.
    Call(u32),
    /// `return_call_ref` naming a type index.
    ReturnCall(u32),
    /// `br_on_null` naming a relative label depth.
    BrOnNull(u32),
    /// `br_on_non_null` naming a relative label depth.
    BrOnNonNull(u32),
}

/// Assemble a reference operator under profile `p`.
#[cfg(feature = "asm")]
pub fn assemble(p: Profile, op: Operator) -> Result<Instruction<'static>> {
    use self::Operator::*;
    let (id, operand) = match op {
        Null(t) => (0xd0, t.operand()),
        IsNull => (0xd1, Operand::None),
        Eq => (0xd3, Operand::None),
        Func(index) => (0xd2, Operand::Index(index)),
        AsNonNull => (0xd4, Operand::None),
        Call(index) => (0x14, Operand::Index(index)),
        ReturnCall(index) => (0x15, Operand::Index(index)),
        BrOnNull(depth) => (0xd5, Operand::Depth(depth)),
        BrOnNonNull(depth) => (0xd6, Operand::Depth(depth)),
    };
    let mut i = instruction(p, id, &[operand])?;
    match encode(&i, 0, &mut []) {
        Err(Error::Capacity(n)) => {
            i.advance = n as u64;
            Ok(i)
        }
        Err(e) => Err(e),
        Ok(_) => Err(Error::Invalid),
    }
}

// One pass validates and measures a type vector. The optional second
// pass writes canonical s33 encodings for any referenced type indices.
#[cfg(feature = "encode")]
pub(super) fn translate(
    p: Profile,
    b: &[u8],
    mut map: impl FnMut(u32) -> Result<u32>,
    mut out: Option<&mut [u8]>,
) -> Result<(u32, usize)> {
    let mut r = Read {
        b,
        pos: 0,
        last: true,
    };
    let mut count = 0u32;
    let mut size = 0usize;
    while r.pos < b.len() {
        let start = r.pos;
        let mut buf = [0; 6];
        let n = if matches!(b[start], 0x63 | 0x64) {
            let mut ty = RefType::read(&mut r, p)?;
            if let HeapType::Type(id) = ty.heap {
                ty.heap = HeapType::Type(map(id)?)
            }
            buf[0] = b[start];
            ty.heap.put(&mut buf, 1)
        } else {
            r.value(p)?;
            buf[0] = b[start];
            1
        };
        let end = size.checked_add(n).ok_or(Error::Overflow)?;
        if let Some(dst) = out.as_mut() {
            dst.get_mut(size..end)
                .ok_or(Error::Context)?
                .copy_from_slice(&buf[..n]);
        }
        size = end;
        count = count.checked_add(1).ok_or(Error::Overflow)?;
    }
    Ok((count, size))
}
