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

    pub(crate) fn check(self) -> Result<()> {
        if self.explicit_this && (!self.has_this || self.parameters == 0) {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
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

    fn modifiers(&mut self) -> Result<()> {
        while self.eat(0x1f) || self.eat(0x20) {
            self.coded_type()?;
        }
        Ok(())
    }

    fn method(&mut self, depth: u8) -> Result<Signature> {
        let flags = self.byte()?;
        let convention = flags & 0xf;
        // DEFAULT, C, STDCALL, THISCALL, FASTCALL, VARARG and the .NET
        // unmanaged calling convention with optional custom modifiers.
        if flags & 0x80 != 0 || !matches!(convention, 0..=5 | 9) {
            return Err(Error::Invalid);
        }
        if flags & 0x10 != 0 && (convention != 0 || self.count()? == 0) {
            return Err(Error::Invalid);
        }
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
        Ok(sig)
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
