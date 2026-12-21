//! ECMA-335 II.23.2 method signatures. These are blob *contents* supplied by
//! the owner of the metadata. They are separate from physical method headers.
use varcha_core::{Error, Result};

/// Stack-relevant projection of a method signature. An implicit receiver is
/// additional to parameters. An explicit receiver is already counted in them.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Signature {
    /// Declared parameter count, including an explicit receiver when `explicit_this` is true.
    pub parameters: u16,
    /// Whether the calling convention sets `HASTHIS` (0x20).
    pub has_this: bool,
    /// Whether the calling convention sets `EXPLICITTHIS` (0x40).
    pub explicit_this: bool,
    /// Whether the return type is non-`void`.
    pub returns_value: bool,
}

/// Projection of an ECMA-335 II.23.2.6 `LOCAL_SIG` blob.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct LocalSignature {
    /// Number of declared local variables.
    pub count: u16,
}

impl LocalSignature {
    /// Parse a `LOCAL_SIG` (`0x07`) blob without the `#Blob` heap size prefix.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader(bytes);
        if reader.byte()? != 0x07 {
            return Err(Error::Invalid);
        }
        let count = u16::try_from(reader.count()?).map_err(|_| Error::Overflow)?;
        for _ in 0..count {
            let mut pinned = false;
            loop {
                if reader.eat(0x1f) || reader.eat(0x20) {
                    reader.coded_type()?;
                } else if reader.eat(0x45) {
                    if pinned {
                        return Err(Error::Invalid);
                    }
                    pinned = true;
                } else {
                    break;
                }
            }
            if reader.eat(0x16) {
                continue;
            }
            reader.eat(0x10);
            reader.ty(0)?;
        }
        if !reader.0.is_empty() {
            return Err(Error::Invalid);
        }
        Ok(Self { count })
    }
}

/// Validate an ECMA-335 II.23.2.4 `FIELD` (`0x06`) signature blob.
pub fn validate_field_signature(bytes: &[u8]) -> Result<()> {
    let mut reader = Reader(bytes);
    if reader.byte()? != 0x06 {
        return Err(Error::Invalid);
    }
    reader.modifiers()?;
    // .NET permits ref fields via BYREF followed by optional modifiers.
    reader.eat(0x10);
    reader.ty(0)?;
    if !reader.0.is_empty() {
        return Err(Error::Invalid);
    }
    Ok(())
}

/// Validate an ECMA-335 II.23.2.14 `TypeSpec` blob.
pub fn validate_type_spec(bytes: &[u8]) -> Result<()> {
    let mut reader = Reader(bytes);
    reader.ty(0)?;
    if !reader.0.is_empty() {
        return Err(Error::Invalid);
    }
    Ok(())
}

/// Parse an ECMA-335 II.23.2.15 `MethodSpec` (`GENERICINST`) blob and return
/// its nonzero generic argument count.
pub fn parse_method_spec_arity(bytes: &[u8]) -> Result<u16> {
    let mut reader = Reader(bytes);
    if reader.byte()? != 0x0a {
        return Err(Error::Invalid);
    }
    let count = reader.count()?;
    if count == 0 {
        return Err(Error::Invalid);
    }
    let count = u16::try_from(count).map_err(|_| Error::Overflow)?;
    for _ in 0..count {
        reader.ty(0)?;
    }
    if !reader.0.is_empty() {
        return Err(Error::Invalid);
    }
    Ok(count)
}

pub(crate) fn method_generic_arity(bytes: &[u8]) -> Result<u16> {
    let mut reader = Reader(bytes);
    let (_, arity) = reader.method_with_arity(0)?;
    if !reader.0.is_empty() {
        return Err(Error::Invalid);
    }
    Ok(arity)
}

/// Stack-relevant type decoded from an ECMA-335 signature blob without heap allocation.
#[cfg(feature = "info")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TypeSig {
    Void,
    Int32,
    Int64,
    NativeInt,
    Float,
    Ptr,
    ByRef,
    ObjRef,
    TypedByRef,
    /// `ELEMENT_TYPE_VALUETYPE` or `GENERICINST 0x11` normalized to its
    /// decoded metadata token (`0x01`, `0x02`, or `0x1b`).
    ValueType(u32),
    /// `ELEMENT_TYPE_VAR(n)`.
    Var(u16),
    /// `ELEMENT_TYPE_MVAR(m)`.
    MVar(u16),
}

/// Zero-allocation cursor over the return type and parameters of a method signature.
#[cfg(feature = "info")]
#[derive(Clone, Copy, Debug)]
pub(crate) struct MethodSigCursor<'a> {
    pub(crate) sig: Signature,
    return_type: TypeSig,
    remaining_params: u16,
    convention: u8,
    sentinel: bool,
    rest: &'a [u8],
}

#[cfg(feature = "info")]
impl<'a> MethodSigCursor<'a> {
    pub(crate) fn parse(bytes: &'a [u8]) -> Result<Self> {
        let mut reader = Reader(bytes);
        let flags = reader.byte()?;
        let convention = flags & 0xf;
        if flags & 0x80 != 0 || !matches!(convention, 0..=5 | 9) {
            return Err(Error::Invalid);
        }
        if flags & 0x10 != 0 {
            if convention != 0 {
                return Err(Error::Invalid);
            }
            let n = reader.count()?;
            if n == 0 {
                return Err(Error::Invalid);
            }
            let _ = u16::try_from(n).map_err(|_| Error::Overflow)?;
        }
        let parameters = u16::try_from(reader.count()?).map_err(|_| Error::Overflow)?;
        let return_type = reader.param_sig(0, true)?;
        let sig = Signature {
            parameters,
            has_this: flags & 0x20 != 0,
            explicit_this: flags & 0x40 != 0,
            returns_value: return_type != TypeSig::Void,
        };
        sig.check()?;
        Ok(Self {
            sig,
            return_type,
            remaining_params: parameters,
            convention,
            sentinel: false,
            rest: reader.0,
        })
    }

    pub(crate) fn return_type(&self) -> TypeSig {
        self.return_type
    }

    pub(crate) fn next_param(&mut self) -> Result<Option<TypeSig>> {
        if self.remaining_params == 0 {
            if !self.rest.is_empty() {
                return Err(Error::Invalid);
            }
            return Ok(None);
        }
        let mut reader = Reader(self.rest);
        if reader.eat(0x41) {
            if self.sentinel || !matches!(self.convention, 1 | 5) {
                return Err(Error::Invalid);
            }
            self.sentinel = true;
        }
        let ty = reader.param_sig(0, false)?;
        self.remaining_params -= 1;
        self.rest = reader.0;
        if self.remaining_params == 0 && !self.rest.is_empty() {
            return Err(Error::Invalid);
        }
        Ok(Some(ty))
    }
}

#[cfg(feature = "info")]
pub(crate) fn local_type(bytes: &[u8], index: u16) -> Result<TypeSig> {
    let mut reader = Reader(bytes);
    if reader.byte()? != 0x07 {
        return Err(Error::Invalid);
    }
    let count = u16::try_from(reader.count()?).map_err(|_| Error::Overflow)?;
    if index >= count {
        return Err(Error::Range);
    }
    for i in 0..=index {
        let mut pinned = false;
        loop {
            if reader.eat(0x1f) || reader.eat(0x20) {
                reader.coded_type()?;
            } else if reader.eat(0x45) {
                if pinned {
                    return Err(Error::Invalid);
                }
                pinned = true;
            } else {
                break;
            }
        }
        if reader.eat(0x16) {
            if i == index {
                return Ok(TypeSig::TypedByRef);
            }
            continue;
        }
        let byref = reader.eat(0x10);
        let ty = reader.ty_sig(0)?;
        if i == index {
            return Ok(if byref { TypeSig::ByRef } else { ty });
        }
    }
    Err(Error::Range)
}

#[cfg(feature = "info")]
pub(crate) fn field_type(bytes: &[u8]) -> Result<TypeSig> {
    let mut reader = Reader(bytes);
    if reader.byte()? != 0x06 {
        return Err(Error::Invalid);
    }
    reader.modifiers()?;
    let byref = reader.eat(0x10);
    let ty = reader.ty_sig(0)?;
    if !reader.0.is_empty() {
        return Err(Error::Invalid);
    }
    Ok(if byref { TypeSig::ByRef } else { ty })
}

#[cfg(feature = "info")]
pub(crate) fn type_spec_type(bytes: &[u8]) -> Result<TypeSig> {
    let mut reader = Reader(bytes);
    let ty = reader.ty_sig(0)?;
    if !reader.0.is_empty() {
        return Err(Error::Invalid);
    }
    Ok(ty)
}

#[cfg(feature = "info")]
pub(crate) fn type_arg_sig(bytes: &[u8]) -> Result<TypeSig> {
    type_spec_type(bytes)
}

/// Return the `index`-th generic type argument subslice from a `TypeSpec`
/// (`GENERICINST` `0x15`) blob, or `Ok(None)` if not a generic instantiation
/// or `index` is out of bounds.
#[cfg(feature = "info")]
pub(crate) fn generic_type_arg(type_spec_blob: &[u8], index: u16) -> Result<Option<&[u8]>> {
    let mut reader = Reader(type_spec_blob);
    reader.modifiers()?;
    if !reader.eat(0x15) {
        return Ok(None);
    }
    if !matches!(reader.byte()?, 0x11 | 0x12) {
        return Err(Error::Invalid);
    }
    reader.coded_type()?;
    let count = reader.count()?;
    if count == 0 {
        return Err(Error::Invalid);
    }
    if u32::from(index) >= count {
        return Ok(None);
    }
    reader.nth_type_slice(index, count)
}

/// Return the `index`-th generic method argument subslice from a `MethodSpec`
/// (`GENERICINST` `0x0a`) blob, or `Ok(None)` if `index` is out of bounds.
#[cfg(feature = "info")]
pub(crate) fn method_spec_arg(method_spec_blob: &[u8], index: u16) -> Result<Option<&[u8]>> {
    let mut reader = Reader(method_spec_blob);
    if reader.byte()? != 0x0a {
        return Err(Error::Invalid);
    }
    let count = reader.count()?;
    if count == 0 {
        return Err(Error::Invalid);
    }
    if u32::from(index) >= count {
        return Ok(None);
    }
    reader.nth_type_slice(index, count)
}

impl Signature {
    /// Read one MethodDefSig, MethodRefSig or StandAloneMethodSig shape.
    /// Include optional call-site arguments. Exclude the heap size prefix.
    /// Depth and count limits reflect this library's stack model. This checks
    /// grammar, without loading types, generic arguments or custom modifiers.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader(bytes);
        let sig = reader.method(0)?;
        if !reader.0.is_empty() {
            return Err(Error::Invalid);
        }
        Ok(sig)
    }

    /// Parse a `LOCAL_SIG` (`0x07`) blob and return its declared local count.
    pub fn parse_local_count(bytes: &[u8]) -> Result<u16> {
        Ok(LocalSignature::parse(bytes)?.count)
    }

    pub(crate) fn check(self) -> Result<()> {
        if self.explicit_this && (!self.has_this || self.parameters == 0) {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    #[cfg(feature = "info")]
    fn nth_type_slice(&mut self, index: u16, count: u32) -> Result<Option<&'a [u8]>> {
        let mut selected = None;
        for i in 0..count {
            let start = self.0;
            self.ty(0)?;
            if i == u32::from(index) {
                selected = Some(&start[..start.len() - self.0.len()]);
            }
        }
        if !self.0.is_empty() {
            return Err(Error::Invalid);
        }
        Ok(selected)
    }

    fn byte(&mut self) -> Result<u8> {
        let (&first, rest) = self.0.split_first().ok_or(Error::Truncated)?;
        self.0 = rest;
        Ok(first)
    }

    fn eat(&mut self, b: u8) -> bool {
        if self.0.first() != Some(&b) {
            return false;
        }
        self.0 = &self.0[1..];
        true
    }

    // II.23.2 uses one, two or four bytes in big-endian order. Signed
    // lower bounds rotate the sign into bit zero, then use those same widths.
    fn compressed(&mut self, signed: bool) -> Result<u32> {
        let b = self.byte()?;
        let (value, bits) = match b {
            0..=0x7f => return Ok(u32::from(b)),
            0x80..=0xbf => (u32::from(u16::from_be_bytes([b & 0x3f, self.byte()?])), 14),
            0xc0..=0xdf => (
                u32::from_be_bytes([b & 0x1f, self.byte()?, self.byte()?, self.byte()?]),
                29,
            ),
            _ => return Err(Error::Invalid),
        };
        let smaller = if bits == 14 { 7 } else { 14 };
        let too_wide = if signed && value & 1 != 0 {
            value >= (1 << bits) - (1 << smaller)
        } else {
            value < 1 << smaller
        };
        if too_wide {
            return Err(Error::Invalid);
        }
        Ok(value)
    }

    fn count(&mut self) -> Result<u32> {
        self.compressed(false)
    }

    fn coded_type(&mut self) -> Result<()> {
        let index = self.count()?;
        if index & 3 == 3 || !(1..=0x00ff_ffff).contains(&(index >> 2)) {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    #[cfg(feature = "info")]
    fn coded_type_token(&mut self) -> Result<u32> {
        let index = self.count()?;
        let table = match index & 3 {
            0 => 0x02u32,
            1 => 0x01u32,
            2 => 0x1bu32,
            _ => return Err(Error::Invalid),
        };
        let rid = index >> 2;
        if !(1..=0x00ff_ffff).contains(&rid) {
            return Err(Error::Invalid);
        }
        Ok((table << 24) | rid)
    }

    #[cfg(feature = "info")]
    fn param_sig(&mut self, depth: u8, returns: bool) -> Result<TypeSig> {
        self.modifiers()?;
        if returns && self.eat(0x01) {
            return Ok(TypeSig::Void);
        }
        let byref = self.eat(0x10);
        let ty = self.ty_sig(depth)?;
        Ok(if byref { TypeSig::ByRef } else { ty })
    }

    #[cfg(feature = "info")]
    fn ty_sig(&mut self, depth: u8) -> Result<TypeSig> {
        if depth >= 64 {
            return Err(Error::Unsupported);
        }
        let nested = depth + 1;
        self.modifiers()?;
        match self.byte()? {
            0x02..=0x09 => Ok(TypeSig::Int32),
            0x0a | 0x0b => Ok(TypeSig::Int64),
            0x0c | 0x0d => Ok(TypeSig::Float),
            0x0e | 0x1c => Ok(TypeSig::ObjRef),
            0x0f => {
                self.modifiers()?;
                if !self.eat(1) {
                    self.ty(nested)?;
                }
                Ok(TypeSig::Ptr)
            }
            0x11 => Ok(TypeSig::ValueType(self.coded_type_token()?)),
            0x12 => {
                self.coded_type()?;
                Ok(TypeSig::ObjRef)
            }
            0x13 => Ok(TypeSig::Var(
                u16::try_from(self.count()?).map_err(|_| Error::Overflow)?,
            )),
            0x14 => {
                self.ty(nested)?;
                let rank = self.count()?;
                if rank == 0 {
                    return Err(Error::Invalid);
                }
                for signed in [false, true] {
                    let len = self.count()?;
                    if len > rank {
                        return Err(Error::Invalid);
                    }
                    for _ in 0..len {
                        self.compressed(signed)?;
                    }
                }
                Ok(TypeSig::ObjRef)
            }
            0x15 => {
                let kind = self.byte()?;
                if !matches!(kind, 0x11 | 0x12) {
                    return Err(Error::Invalid);
                }
                let token = self.coded_type_token()?;
                let count = self.count()?;
                if count == 0 {
                    return Err(Error::Invalid);
                }
                for _ in 0..count {
                    self.ty(nested)?;
                }
                if kind == 0x11 {
                    Ok(TypeSig::ValueType(token))
                } else {
                    Ok(TypeSig::ObjRef)
                }
            }
            0x16 => Ok(TypeSig::TypedByRef),
            0x18 | 0x19 => Ok(TypeSig::NativeInt),
            0x1b => {
                self.method(nested)?;
                Ok(TypeSig::Ptr)
            }
            0x1d => {
                self.ty(nested)?;
                Ok(TypeSig::ObjRef)
            }
            0x1e => Ok(TypeSig::MVar(
                u16::try_from(self.count()?).map_err(|_| Error::Overflow)?,
            )),
            _ => Err(Error::Invalid),
        }
    }

    fn modifiers(&mut self) -> Result<()> {
        while self.eat(0x1f) || self.eat(0x20) {
            self.coded_type()?;
        }
        Ok(())
    }

    fn method(&mut self, depth: u8) -> Result<Signature> {
        Ok(self.method_with_arity(depth)?.0)
    }

    fn method_with_arity(&mut self, depth: u8) -> Result<(Signature, u16)> {
        let flags = self.byte()?;
        let convention = flags & 0xf;
        // DEFAULT, C, STDCALL, THISCALL, FASTCALL, VARARG and the .NET
        // unmanaged calling convention with optional custom modifiers.
        if flags & 0x80 != 0 || !matches!(convention, 0..=5 | 9) {
            return Err(Error::Invalid);
        }
        let gen_arity = if flags & 0x10 != 0 {
            if convention != 0 {
                return Err(Error::Invalid);
            }
            let n = self.count()?;
            if n == 0 {
                return Err(Error::Invalid);
            }
            u16::try_from(n).map_err(|_| Error::Overflow)?
        } else {
            0
        };
        let parameters = u16::try_from(self.count()?).map_err(|_| Error::Overflow)?;
        let sig = Signature {
            parameters,
            has_this: flags & 0x20 != 0,
            explicit_this: flags & 0x40 != 0,
            returns_value: self.param(depth, true)?,
        };
        sig.check()?;
        let mut sentinel = false;
        for _ in 0..parameters {
            if self.eat(0x41) {
                if sentinel || !matches!(convention, 1 | 5) {
                    return Err(Error::Invalid);
                }
                sentinel = true;
            }
            self.param(depth, false)?;
        }
        Ok((sig, gen_arity))
    }

    fn param(&mut self, depth: u8, returns: bool) -> Result<bool> {
        self.modifiers()?;
        if returns && self.eat(0x01) {
            return Ok(false);
        }
        self.eat(0x10);
        self.ty(depth)?;
        Ok(true)
    }

    fn ty(&mut self, depth: u8) -> Result<()> {
        if depth >= 64 {
            return Err(Error::Unsupported);
        }
        let nested = depth + 1;
        // .NET's ECMA-335 augmentations allow custom modifiers after BYREF
        // and treat TYPEDBYREF as a type, including under PTR.
        self.modifiers()?;
        match self.byte()? {
            0x02..=0x0e | 0x16 | 0x18 | 0x19 | 0x1c => {}
            0x0f => {
                self.modifiers()?;
                if !self.eat(1) {
                    self.ty(nested)?;
                }
            }
            0x11 | 0x12 => self.coded_type()?,
            0x13 | 0x1e => {
                self.count()?;
            }
            0x14 => {
                self.ty(nested)?;
                let rank = self.count()?;
                if rank == 0 {
                    return Err(Error::Invalid);
                }
                for signed in [false, true] {
                    let len = self.count()?;
                    if len > rank {
                        return Err(Error::Invalid);
                    }
                    for _ in 0..len {
                        self.compressed(signed)?;
                    }
                }
            }
            0x15 => {
                if !matches!(self.byte()?, 0x11 | 0x12) {
                    return Err(Error::Invalid);
                }
                self.coded_type()?;
                let count = self.count()?;
                if count == 0 {
                    return Err(Error::Invalid);
                }
                for _ in 0..count {
                    self.ty(nested)?;
                }
            }
            0x1b => {
                self.method(nested)?;
            }
            0x1d => {
                self.ty(nested)?;
            }
            _ => return Err(Error::Invalid),
        }
        Ok(())
    }
}
