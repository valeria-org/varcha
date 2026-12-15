//! Scalar operand layouts shared by form reconstruction and the compact
//! reader. The shape specifies both wire fields and expanded operand order.
//! Conditional prefixes, APX, far transfers and reserved groups remain
//! under their own validation in the general reader.
use super::{ALU, CMOV, JCC, SET, SHIFT, Slot};
use crate::{PPX, Register, ZU};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum Layout {
    Empty,
    Embedded,
    EmbeddedImm,
    AccImm,
    Immediate,
    SignedByte,
    UnsignedWord,
    Relative,
    // These and only these have ModRM.
    Rm,
    RmReg,
    RegRm,
    RegRmByte,
    RegRmWord,
    RegRmDword,
    RegRmImm,
    RegRmSigned,
    RmImm,
    RmSigned,
    RmByte,
    RmOne,
    RmCl,
}

impl Layout {
    #[inline(always)]
    pub(crate) const fn modrm(self) -> bool {
        self as u8 >= Self::Rm as u8
    }

    /// Whether the first operand is the ModRM r/m field, as in `slots`.
    #[inline(always)]
    pub(crate) const fn rm_first(self) -> bool {
        use Layout::*;
        matches!(self, Rm | RmReg | RmImm | RmSigned | RmByte | RmOne | RmCl)
    }

    /// All immediates follow the address, if any. The only 8-byte one
    /// here is MOV to a register with the opcode-embedded register field.
    #[inline(always)]
    pub(crate) const fn tail(self, size: u8) -> u8 {
        use Layout::*;
        match self {
            EmbeddedImm | Relative => size,
            AccImm | Immediate | RegRmImm | RmImm => {
                if size > 4 {
                    4
                } else {
                    size
                }
            }
            SignedByte | RegRmSigned | RmSigned | RmByte => 1,
            UnsignedWord => 2,
            _ => 0,
        }
    }

    #[inline]
    pub(crate) fn slots(self, size: u8) -> [Slot; 3] {
        use Layout::*;
        use Slot::{Fixed, One, Reg, Signed, Unsigned};
        let rm = Slot::Rm(size);
        let reg = Reg(size);
        let x = Slot::Empty;
        let imm = if size == 8 { Signed(4) } else { Unsigned(size) };
        match self {
            Empty => [x; 3],
            Embedded => [Slot::Embedded, x, x],
            EmbeddedImm => [Slot::Embedded, Unsigned(size), x],
            AccImm => [Fixed(Register::field(0, size, false)), imm, x],
            Immediate => [imm, x, x],
            SignedByte => [Signed(1), x, x],
            UnsignedWord => [Unsigned(2), x, x],
            Relative => [Slot::Relative(size), x, x],
            Rm => [rm, x, x],
            RmReg => [rm, reg, x],
            RegRm => [reg, rm, x],
            RegRmByte => [reg, Slot::Rm(1), x],
            RegRmWord => [reg, Slot::Rm(2), x],
            RegRmDword => [reg, Slot::Rm(size.min(4)), x],
            RegRmImm => [reg, rm, imm],
            RegRmSigned => [reg, rm, Signed(1)],
            RmImm => [rm, imm, x],
            RmSigned => [rm, Signed(1), x],
            RmByte => [rm, Unsigned(1), x],
            RmOne => [rm, One, x],
            RmCl => [rm, Fixed(Register::CL), x],
        }
    }
}

pub(crate) const WIDE_NOP: (&str, Layout) = ("nop", Layout::Rm);

/// Callers supply a normalized opcode and a validated group field.
#[inline(always)]
pub(crate) const fn recipe(op: u16, g: u8, mods: u64) -> Option<(&'static str, Layout)> {
    use Layout::*;
    let cc = (op & 15) as usize;
    Some(match op {
        0..=0x3d if op & 7 < 6 => (
            ALU[(op >> 3) as usize],
            match op & 7 {
                0 | 1 => RmReg,
                2 | 3 => RegRm,
                _ => AccImm,
            },
        ),
        0x50 => (if mods & PPX != 0 { "pushp" } else { "push" }, Embedded),
        0x58 => (if mods & PPX != 0 { "popp" } else { "pop" }, Embedded),
        0x63 => ("movsxd", RegRmDword),
        0x68 => ("push", Immediate),
        0x6a => ("push", SignedByte),
        0x69 | 0x6b => (
            if mods & ZU != 0 { "imulzu" } else { "imul" },
            if op == 0x6b { RegRmSigned } else { RegRmImm },
        ),
        0x70..=0x7f | 0x180..=0x18f => (JCC[cc], Relative),
        0x80..=0x83 => (ALU[g as usize], if op == 0x83 { RmSigned } else { RmImm }),
        0x84 | 0x85 => ("test", RmReg),
        0x86 | 0x87 => ("xchg", RmReg),
        0x88 | 0x89 => ("mov", RmReg),
        0x8a | 0x8b => ("mov", RegRm),
        0x8d => ("lea", RegRm),
        0x90 => ("nop", Empty),
        0xa8 | 0xa9 => ("test", AccImm),
        0xb0 | 0xb8 => ("mov", EmbeddedImm),
        0xc0 | 0xc1 | 0xd0..=0xd3 => (
            SHIFT[g as usize],
            match op {
                0xc0 | 0xc1 => RmByte,
                0xd0 | 0xd1 => RmOne,
                _ => RmCl,
            },
        ),
        0xc2 => ("ret", UnsignedWord),
        0xc3 => ("ret", Empty),
        0xc6 | 0xc7 if g == 0 => ("mov", RmImm),
        0xc9 => ("leave", Empty),
        0xcc => ("int3", Empty),
        0xe0..=0xe2 => (["loopne", "loope", "loop"][(op & 3) as usize], Relative),
        // The name of E3 depends on the address size. Readers name it
        // with `forms::form`.
        0xe3 => ("jrcxz", Relative),
        0xe8 => ("call", Relative),
        0xe9 | 0xeb => ("jmp", Relative),
        0xf6 | 0xf7 if g <= 1 => ("test", RmImm),
        0xf6 | 0xf7 => (
            ["not", "neg", "mul", "imul", "div", "idiv"][g as usize - 2],
            Rm,
        ),
        0xfe | 0xff if g < 2 => (["inc", "dec"][g as usize], Rm),
        0xff if g == 2 => ("call", Rm),
        0xff if g == 4 => ("jmp", Rm),
        0xff if g == 6 => ("push", Rm),
        0x10b => (crate::system::SystemOp::Ud2.mnemonic(), Empty),
        0x11f if g == 0 => WIDE_NOP,
        0x1ba if g >= 4 => (["bt", "bts", "btr", "btc"][g as usize - 4], RmByte),
        0x140..=0x14f => (CMOV[cc], RegRm),
        0x190..=0x19f => (SET[cc], Rm),
        0x1bc => ("bsf", RegRm),
        0x1bd => ("bsr", RegRm),
        0x1c8 => ("bswap", Embedded),
        0x1af => ("imul", RegRm),
        0x1b6 => ("movzx", RegRmByte),
        0x1b7 => ("movzx", RegRmWord),
        0x1be => ("movsx", RegRmByte),
        0x1bf => ("movsx", RegRmWord),
        0x1a3 | 0x1ab | 0x1b3 | 0x1bb => {
            (["bt", "bts", "btr", "btc"][((op >> 3) & 3) as usize], RmReg)
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rm_first_matches_the_slots() {
        use Layout::*;
        for layout in [
            Empty,
            Embedded,
            EmbeddedImm,
            AccImm,
            Immediate,
            SignedByte,
            UnsignedWord,
            Relative,
            Rm,
            RmReg,
            RegRm,
            RegRmByte,
            RegRmWord,
            RegRmDword,
            RegRmImm,
            RegRmSigned,
            RmImm,
            RmSigned,
            RmByte,
            RmOne,
            RmCl,
        ] {
            for size in [1, 2, 4, 8] {
                assert_eq!(
                    layout.rm_first(),
                    matches!(layout.slots(size)[0], Slot::Rm(_)),
                    "{layout:?}"
                );
            }
        }
    }
}
