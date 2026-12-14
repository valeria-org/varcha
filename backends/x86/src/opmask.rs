//! VEX.0F mask-register arithmetic, unpacking and flag tests.
//! These are independent of APX promotion. KMOV uses compatible W/pp
//! fields, but it can also address memory and general-purpose registers.
use super::*;
use forms::{Form, Slot};

/// An operation on k0..k7. Width is the result width in bits for
/// `Unpack`, and the tested mask width for `Test` and `OrTest`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MaskOp {
    /// KAND (VEX.0F 41): bitwise AND of two masks.
    And = 0x41,
    /// KANDN (VEX.0F 42): bitwise AND of the inverted first source with the second.
    AndNot = 0x42,
    /// KNOT (VEX.0F 44): bitwise NOT of a mask.
    Not = 0x44,
    /// KOR (VEX.0F 45): bitwise OR of two masks.
    Or = 0x45,
    /// KXNOR (VEX.0F 46): bitwise XNOR of two masks.
    Xnor = 0x46,
    /// KXOR (VEX.0F 47): bitwise XOR of two masks.
    Xor = 0x47,
    /// KADD (VEX.0F 4A): add two masks.
    Add = 0x4a,
    /// KUNPCK (VEX.0F 4B): concatenate the low halves of two masks. There is no 8-bit
    /// form.
    Unpack = 0x4b,
    /// KORTEST (VEX.0F 98): OR two masks and set ZF and CF from the result.
    OrTest = 0x98,
    /// KTEST (VEX.0F 99): AND and AND-NOT tests of two masks, setting ZF and CF.
    Test = 0x99,
}

impl MaskOp {
    /// Every operation, in declaration order.
    pub const ALL: [Self; 10] = [
        Self::And,
        Self::AndNot,
        Self::Not,
        Self::Or,
        Self::Xnor,
        Self::Xor,
        Self::Add,
        Self::Unpack,
        Self::OrTest,
        Self::Test,
    ];

    pub(super) fn from_key(key: u16) -> Option<Self> {
        Some(match key {
            0x541 => Self::And,
            0x542 => Self::AndNot,
            0x544 => Self::Not,
            0x545 => Self::Or,
            0x546 => Self::Xnor,
            0x547 => Self::Xor,
            0x54a => Self::Add,
            0x54b => Self::Unpack,
            0x598 => Self::OrTest,
            0x599 => Self::Test,
            _ => return None,
        })
    }

    pub(super) const fn key(self) -> u16 {
        0x500 | self as u16
    }

    pub(super) fn three(self) -> bool {
        !matches!(self, Self::Not | Self::OrTest | Self::Test)
    }

    /// The architectural spelling, or None for a nonexistent width.
    pub fn mnemonic(self, bits: u8) -> Option<&'static str> {
        let index = match bits {
            8 if self != Self::Unpack => 0,
            16 => 1,
            32 => 2,
            64 => 3,
            _ => return None,
        };
        let names = match self {
            Self::And => ["kandb", "kandw", "kandd", "kandq"],
            Self::AndNot => ["kandnb", "kandnw", "kandnd", "kandnq"],
            Self::Not => ["knotb", "knotw", "knotd", "knotq"],
            Self::Or => ["korb", "korw", "kord", "korq"],
            Self::Xnor => ["kxnorb", "kxnorw", "kxnord", "kxnorq"],
            Self::Xor => ["kxorb", "kxorw", "kxord", "kxorq"],
            Self::Add => ["kaddb", "kaddw", "kaddd", "kaddq"],
            Self::Unpack => ["", "kunpckbw", "kunpckwd", "kunpckdq"],
            Self::OrTest => ["kortestb", "kortestw", "kortestd", "kortestq"],
            Self::Test => ["ktestb", "ktestw", "ktestd", "ktestq"],
        };
        Some(names[index])
    }

    pub(super) fn form(self, g: u8, size: u8, mods: u64) -> Result<Form> {
        use Slot::*;
        if g != 0 || mods & APX_BITS != 0 {
            return Err(Error::Invalid);
        }
        let name = self
            .mnemonic(size.checked_mul(8).ok_or(Error::Operand)?)
            .ok_or(Error::Operand)?;
        let slots = if self.three() {
            [Mask, VMask, RmMask]
        } else {
            [Mask, RmMask, Empty]
        };
        Ok(Form {
            op: self.key(),
            g,
            size,
            name,
            slots,
            subop: 0,
        })
    }

    /// Build a mask operation with explicit registers in Intel order.
    /// KNOT, KTEST and KORTEST require `third = None`.
    #[cfg(feature = "encode")]
    pub fn build(
        self,
        p: Profile,
        bits: u8,
        first: Register,
        second: Register,
        third: Option<Register>,
    ) -> Result<Instruction<'static>> {
        let args = [
            first.operand(),
            second.operand(),
            third.map_or(Operand::None, Register::operand),
        ];
        self.select(p, bits, &args[..2 + usize::from(third.is_some())])
    }

    #[cfg(feature = "encode")]
    pub(super) fn select(
        self,
        p: Profile,
        bits: u8,
        args: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        self.mnemonic(bits).ok_or(Error::Operand)?;
        construct::make(p, self.key(), 0, bits / 8, 0, args)
    }
}
