//! PUC Lua 5.4 binary arithmetic and the adjacent metamethod dispatch.
//! The two words remain individually visible in normal instruction streams.

use super::{Dialect, Profile, dialect, unpack};
use varcha_core::{Error, Result, require};

/// Discriminants are the Lua 5.4 TMS event numbers in the fallback C field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Operation {
    Add = 6,
    Sub,
    Mul,
    Mod,
    Pow,
    Div,
    IDiv,
    Band,
    Bor,
    Bxor,
    Shl,
    Shr,
}

use Operation::*;
impl Operation {
    pub const ALL: [Self; 12] = [
        Add, Sub, Mul, Mod, Pow, Div, IDiv, Band, Bor, Bxor, Shl, Shr,
    ];

    pub fn from_event(event: u8) -> Option<Self> {
        Self::ALL.get(usize::from(event.checked_sub(6)?)).copied()
    }

    pub const fn metamethod(self) -> &'static str {
        match self {
            Add => "__add",
            Sub => "__sub",
            Mul => "__mul",
            Mod => "__mod",
            Pow => "__pow",
            Div => "__div",
            IDiv => "__idiv",
            Band => "__band",
            Bor => "__bor",
            Bxor => "__bxor",
            Shl => "__shl",
            Shr => "__shr",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Input {
    Register(u8),
    Constant(u8),
    /// The signed 8-bit Lua field represents -127 through +128.
    Immediate(i16),
}

use Input::*;

/// A checked pair in source order. The fast path skips the fallback on success.
/// Both paths write the destination in the first word. The fallback can call
/// arbitrary Lua code, so these explicit registers do not describe all effects.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Arithmetic {
    pub operation: Operation,
    pub destination: u8,
    pub left: Input,
    pub right: Input,
}

fn check(profile: Profile) -> Result<()> {
    if dialect(profile)? != Dialect::Lua54 {
        return Err(Error::Profile);
    }
    Ok(())
}

const K: u32 = 1 << 15;

impl Arithmetic {
    /// Read one complete pair. Validate the operand relationship and event
    /// without requiring a constant pool. Prototype::check_code also checks
    /// constant kinds and frame bounds.
    pub fn decode(profile: Profile, bytes: &[u8], final_input: bool) -> Result<Self> {
        check(profile)?;
        require(bytes, 4, final_input)?;
        let fast = unpack(profile, bytes);
        if !matches!(fast & 127, 21..=45) {
            return Err(Error::Operand);
        }
        require(bytes, 8, final_input)?;
        let slow = unpack(profile, &bytes[4..]);
        let operation = Operation::from_event((slow >> 24) as u8).ok_or(Error::Context)?;
        let register = Register((slow >> 7) as u8);
        let b = (slow >> 16) as u8;
        let argument = match slow & 127 {
            46 => Register(b),
            47 => Immediate(i16::from(b) - 127),
            48 => Constant(b),
            _ => return Err(Error::Context),
        };
        // MMBIN always has two registers and ignores k.
        let flip = slow & 127 != 46 && slow & K != 0;
        let (left, right) = if flip {
            (argument, register)
        } else {
            (register, argument)
        };
        let pair = Self {
            operation,
            destination: (fast >> 7) as u8,
            left,
            right,
        };
        let slow = if slow & 127 == 46 { slow & !K } else { slow };
        if pair.words().map_err(|_| Error::Context)? != [fast & !K, slow] {
            return Err(Error::Context);
        }
        Ok(pair)
    }

    // Reconstruct from the logical inputs rather than trusting either word
    // in isolation. Register-register operations never reorder operands.
    fn words(self) -> Result<[u32; 2]> {
        let (reg, other, flip) = match (self.left, self.right) {
            (Register(r), other) => (r, other, false),
            (other, Register(r)) => (r, other, true),
            _ => return Err(Error::Operand),
        };
        let event = self.operation as u8;
        let (op, fallback, c, b) = match other {
            Register(r) => (34 + event - 6, 46u32, r, r),
            Constant(k) => {
                if matches!(self.operation, Shl | Shr)
                    || flip && !matches!(self.operation, Add | Mul | Band | Bor | Bxor)
                {
                    return Err(Error::Operand);
                }
                (22 + event - 6, 48, k, k)
            }
            Immediate(n) => {
                let n = i32::from(n);
                let (op, immediate) = match (self.operation, flip) {
                    (Add, _) => (21, n),
                    (Sub, false) => (21, -n),
                    (Shr, false) => (32, n),
                    (Shl, false) => (32, -n),
                    (Shl, true) => (33, n),
                    _ => return Err(Error::Operand),
                };
                // SUB and register-first SHL negate the fast operand only.
                let c = u8::try_from(immediate + 127).map_err(|_| Error::Range)?;
                let b = u8::try_from(n + 127).map_err(|_| Error::Range)?;
                (op, 47, c, b)
            }
        };
        let fast = u32::from(op)
            | u32::from(self.destination) << 7
            | u32::from(reg) << 16
            | u32::from(c) << 24;
        let slow = fallback
            | u32::from(reg) << 7
            | u32::from(flip) << 15
            | u32::from(b) << 16
            | u32::from(event) << 24;
        Ok([fast, slow])
    }

    /// Emit both words atomically in the selected byte order. This canonical
    /// encoding zeros ignored k bits. Use the original records to keep them.
    #[cfg(feature = "encode")]
    pub fn encode(self, profile: Profile, out: &mut [u8]) -> Result<usize> {
        check(profile)?;
        let [fast, slow] = self.words()?;
        let pair = out.get_mut(..8).ok_or(Error::Capacity(8))?;
        pair[..4].copy_from_slice(&super::pack(profile, fast));
        pair[4..].copy_from_slice(&super::pack(profile, slow));
        Ok(8)
    }

    /// Two owned instruction records for a block assembler. Keep the records
    /// adjacent. Branches may target the first word only.
    #[cfg(feature = "asm")]
    pub fn instructions(
        self,
        profile: Profile,
        ip: u64,
    ) -> Result<[varcha_core::Instruction<'static>; 2]> {
        check(profile)?;
        let [fast, slow] = self.words()?;
        let d = Dialect::Lua54;
        let build = |at, w| -> Result<_> {
            let opcode = (w & 127) as u8;
            let f = d.form(opcode).ok_or(Error::Invalid)?;
            let mut i = varcha_core::Instruction::new(profile, at, &[], d.form_id(opcode), f.name);
            i.advance = 4;
            super::unpack_fields(&mut i, d, f, w);
            super::annotate(&mut i, d, f);
            Ok(i)
        };
        Ok([build(ip, fast)?, build(ip.wrapping_add(4), slow)?])
    }
}
