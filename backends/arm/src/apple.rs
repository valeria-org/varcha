//! Apple M1 Max A64 vendor extensions. See the Arm guide for the scope of
//! the public observations. No hardware access or execution is involved.
//!
//! AMX uses an independent matrix register file. A single X register holds
//! the packed descriptor for most instructions. Only the identity of this
//! register is in the instruction. Use [AmxOp::effects] for implicit banks
//! and [AmxOp::transfer] with a supplied value to inspect memory operands.
use super::*;
mod registers;
pub(crate) use registers::name;
pub use registers::{M1_MRS_REGISTERS, M1_REGISTERS, register};

const BASE: u32 = 0x0020_1000;
pub(crate) const fn matches(w: u32) -> bool {
    w & !0x3ff == BASE
}

/// Apple matrix coprocessor operation. The discriminant equals the five-bit
/// selector except for Clr, which shares selector 17 with Set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum AmxOp {
    /// AMXLDX: load the X bank from memory.
    Ldx = 0,
    /// AMXLDY: load the Y bank from memory.
    Ldy = 1,
    /// AMXSTX: store the X bank to memory.
    Stx = 2,
    /// AMXSTY: store the Y bank to memory.
    Sty = 3,
    /// AMXLDZ: load a Z bank row from memory.
    Ldz = 4,
    /// AMXSTZ: store a Z bank row to memory.
    Stz = 5,
    /// AMXLDZI: load one half of an interleaved Z row pair.
    Ldzi = 6,
    /// AMXSTZI: store one half of an interleaved Z row pair.
    Stzi = 7,
    /// AMXEXTRX: move data from Y or Z into X or Y.
    Extrx = 8,
    /// AMXEXTRY: move data from X or Z into X or Y.
    Extry = 9,
    /// AMXFMA64: 64-bit floating-point multiply-add into Z.
    Fma64 = 10,
    /// AMXFMS64: 64-bit floating-point multiply-subtract into Z.
    Fms64 = 11,
    /// AMXFMA32: 32-bit floating-point multiply-add into Z.
    Fma32 = 12,
    /// AMXFMS32: 32-bit floating-point multiply-subtract into Z.
    Fms32 = 13,
    /// AMXMAC16: 16-bit integer multiply-accumulate into Z.
    Mac16 = 14,
    /// AMXFMA16: 16-bit floating-point multiply-add into Z.
    Fma16 = 15,
    /// AMXFMS16: 16-bit floating-point multiply-subtract into Z.
    Fms16 = 16,
    /// AMXSET: immediate 0 of selector 17. Initializes all three banks. Has no register operand.
    Set = 17,
    /// AMXVECINT: integer vector multiply-accumulate into Z.
    VecInt = 18,
    /// AMXVECFP: floating-point vector multiply-accumulate into Z.
    VecFp = 19,
    /// AMXMATINT: integer matrix (outer product) accumulate into Z.
    MatInt = 20,
    /// AMXMATFP: floating-point matrix (outer product) accumulate into Z.
    MatFp = 21,
    /// AMXGENLUT: table lookup or index generation over X and Y.
    GenLut = 22,
    /// AMXCLR: immediate 1 of selector 17. Invalidates all three banks. Has no register operand.
    Clr = 23,
}
use AmxOp::*;

// The final entry represents immediate 1 of selector 17. Selector 23
// itself is outside the observed opcode space.
const FORMS: [(AmxOp, &str); 24] = [
    (Ldx, "amxldx"),
    (Ldy, "amxldy"),
    (Stx, "amxstx"),
    (Sty, "amxsty"),
    (Ldz, "amxldz"),
    (Stz, "amxstz"),
    (Ldzi, "amxldzi"),
    (Stzi, "amxstzi"),
    (Extrx, "amxextrx"),
    (Extry, "amxextry"),
    (Fma64, "amxfma64"),
    (Fms64, "amxfms64"),
    (Fma32, "amxfma32"),
    (Fms32, "amxfms32"),
    (Mac16, "amxmac16"),
    (Fma16, "amxfma16"),
    (Fms16, "amxfms16"),
    (Set, "amxset"),
    (VecInt, "amxvecint"),
    (VecFp, "amxvecfp"),
    (MatInt, "amxmatint"),
    (MatFp, "amxmatfp"),
    (GenLut, "amxgenlut"),
    (Clr, "amxclr"),
];

fn from_word(word: u32) -> Option<AmxOp> {
    if !matches(word) {
        return None;
    }
    let slot = (word >> 5 & 31) as usize;
    match slot {
        17 => match word & 31 {
            0 => Some(Set),
            1 => Some(Clr),
            _ => None,
        },
        0..=22 => Some(FORMS[slot].0),
        _ => None,
    }
}

/// Matrix bank masks, distinct from A64 X registers and NZCV.
pub const BANK_X: u8 = 1;
/// The Y bank bit in [`AmxEffects`] masks and [`Transfer::bank`].
pub const BANK_Y: u8 = 2;
/// The Z bank bit in [`AmxEffects`] masks and [`Transfer::bank`].
pub const BANK_Z: u8 = 4;

/// Direction of a memory transfer from the coprocessor's perspective.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    /// The coprocessor reads memory into a bank.
    Load,
    /// The coprocessor writes a bank to memory.
    Store,
}

/// Possible AMX bank and memory effects before resolving a descriptor.
/// Reads indicate input data. A partial write need not consume the old row.
/// Set initializes all three banks and Clr invalidates them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AmxEffects {
    /// Banks that supply input data, as a mask of [`BANK_X`], [`BANK_Y`] and [`BANK_Z`].
    pub reads: u8,
    /// Banks that may be written, as a bank mask.
    pub writes: u8,
    /// Banks whose contents become undefined, as a bank mask. Only Clr sets this.
    pub undefined: u8,
    /// The memory direction of the eight load and store forms, or None.
    pub memory: Option<Access>,
}

/// A packed M1 AMX memory descriptor, decoded without accessing memory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Transfer {
    /// Direction of the transfer.
    pub access: Access,
    /// Byte address: the low 56 bits of the descriptor, preserved even when misaligned.
    pub address: u64,
    /// Transfer size in bytes: 64, or 128 for a non-interleaved pair (descriptor bit 62).
    pub bytes: u8,
    /// The single bank mask accessed by the transfer.
    pub bank: u8,
    /// First row, or the even row of an interleaved Z pair.
    pub first: u8,
    /// Adjacent row with wrapping within the selected bank.
    pub second: Option<u8>,
    /// Interleaved Z half selection, 0 for left and 1 for right.
    pub half: Option<u8>,
}

impl AmxOp {
    /// Canonical backend form ID. Only the register index is variable.
    pub const fn code(self) -> u32 {
        if matches!(self, Clr) {
            BASE | (Set as u32) << 5 | 1
        } else {
            BASE | (self as u32) << 5
        }
    }

    /// Lowercase vendor mnemonic, for example `"amxldx"`.
    pub const fn mnemonic(self) -> &'static str {
        FORMS[self as usize].1
    }

    /// The operation with a case-insensitive vendor mnemonic, or None.
    pub fn named(name: &str) -> Option<Self> {
        FORMS
            .iter()
            .find(|(_, n)| n.eq_ignore_ascii_case(name))
            .map(|&(op, _)| op)
    }

    /// Whether the form carries an X register operand. False only for Set and Clr.
    pub const fn has_register(self) -> bool {
        !matches!(self, Set | Clr)
    }

    /// The possible data dependencies of this opcode, independent of the GPR
    /// value. Extract direction and destination can be overridden at runtime.
    pub const fn effects(self) -> AmxEffects {
        use Access::*;
        const ALL: u8 = BANK_X | BANK_Y | BANK_Z;
        let (reads, writes, undefined, memory) = match self {
            Set => (0, ALL, 0, None),
            Clr => (0, 0, ALL, None),
            Ldx => (0, BANK_X, 0, Some(Load)),
            Ldy => (0, BANK_Y, 0, Some(Load)),
            Ldz | Ldzi => (0, BANK_Z, 0, Some(Load)),
            Stx => (BANK_X, 0, 0, Some(Store)),
            Sty => (BANK_Y, 0, 0, Some(Store)),
            Stz | Stzi => (BANK_Z, 0, 0, Some(Store)),
            Extrx => (BANK_Y | BANK_Z, BANK_X | BANK_Y, 0, None),
            Extry => (BANK_X | BANK_Z, BANK_X | BANK_Y, 0, None),
            GenLut => (BANK_X | BANK_Y, ALL, 0, None),
            Fma64 | Fms64 | Fma32 | Fms32 | Mac16 | Fma16 | Fms16 | VecInt | VecFp | MatInt
            | MatFp => (ALL, BANK_Z, 0, None),
        };
        AmxEffects {
            reads,
            writes,
            undefined,
            memory,
        }
    }

    /// Interpret a caller-supplied descriptor for the eight memory operations.
    /// Preserves unaligned addresses. On M1 the 128-byte pair forms require
    /// 128-byte alignment. No M2/M3 multiple-load extensions are assumed.
    pub fn transfer(self, value: u64) -> Option<Transfer> {
        let effects = self.effects();
        let access = effects.memory?;
        let bank = effects.reads | effects.writes;
        let mask = if bank == BANK_Z { 63 } else { 7 };
        let row = (value >> 56) as u8 & mask;
        let interleaved = matches!(self, Ldzi | Stzi);
        let pair = !interleaved && value & (1 << 62) != 0;
        let first = if interleaved { row & !1 } else { row };
        Some(Transfer {
            access,
            address: value & 0x00ff_ffff_ffff_ffff,
            bytes: if pair { 128 } else { 64 },
            bank,
            first,
            second: (pair || interleaved).then_some((first + 1) & mask),
            half: interleaved.then_some(row & 1),
        })
    }
}

/// Identify a structural AMX form, including forms unavailable in the profile.
pub fn operation(i: &Instruction<'_>) -> Option<AmxOp> {
    if i.profile.target != Target::Arm || i.profile.mode != 64 {
        return None;
    }
    from_word(i.code).filter(|op| op.code() == i.code)
}

/// Interpret a load or store with the runtime value of its Xt operand.
/// The architectural zero register always supplies zero.
pub fn transfer(i: &Instruction<'_>, xt_value: u64) -> Option<Transfer> {
    let value = match i.operands[0] {
        Reg(XZR) => 0,
        Reg(32..=62) => xt_value,
        _ => return None,
    };
    operation(i)?.transfer(value)
}

pub(crate) fn decode(i: &mut Instruction<'_>, word: u32) -> Result<()> {
    let op = from_word(word).ok_or(Error::Unsupported)?;
    // This range is UNALLOCATED in base A64. It cannot shadow another
    // architectural instruction, so retain the known vendor structure.
    i.available = i.profile.options & APPLE_AMX != 0;
    if op.has_register() {
        let xt = Reg(32 + (word & 31) as u16);
        set(i, op.code(), op.mnemonic(), &[xt], 1, 0);
    } else {
        set(i, op.code(), op.mnemonic(), &[], 0, 0);
    }
    Ok(())
}

#[cfg(feature = "encode")]
pub(crate) fn encode(i: &Instruction<'_>) -> Result<u32> {
    if !i.available || i.profile.options & APPLE_AMX == 0 {
        return Err(Error::Profile);
    }
    let op = operation(i).ok_or(Error::Unsupported)?;
    match (op.has_register(), i.operands[0]) {
        (true, Reg(r @ 32..=XZR)) => Ok(op.code() | u32::from(r - 32)),
        (false, Operand::None) => Ok(op.code()),
        _ => Err(Error::Operand),
    }
}

/// Construct AMX with an architectural X number (31 denotes XZR).
/// Set and Clr require None. No padding or surrounding instructions are added.
#[cfg(feature = "asm")]
pub fn assemble(p: Profile, ip: u64, op: AmxOp, xt: Option<u8>) -> Result<Instruction<'static>> {
    validate(p, ip)?;
    if p.mode != 64 || p.options & APPLE_AMX == 0 {
        return Err(Error::Profile);
    }
    if op.has_register() != xt.is_some() || xt.is_some_and(|n| n > 31) {
        return Err(Error::Operand);
    }
    let mut i = Instruction::new(p, ip, &[], 0, "");
    decode(&mut i, op.code() | u32::from(xt.unwrap_or(0)))?;
    i.advance = 4;
    Ok(i)
}
