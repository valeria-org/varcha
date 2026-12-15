//! Predicated transfers of two or four Z registers. Consecutive groups
//! support either SME2 or SVE2.1. Strided groups require streaming SME2.
//! The stride describes registers. Both layouts transfer contiguous memory.
use super::{Arg, Instruction, Op, bits, fields};
#[cfg(feature = "encode")]
use super::{Error, Mem, Memory};
#[cfg(feature = "asm")]
use super::{Profile, sve};
use varcha_core::Result;

/// The index is scaled by the element width. The immediate is scaled
/// by the vector length in bytes, using the active execution mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Address {
    /// `[Xn|SP, Xm, LSL #s]`: a scalar index scaled by the element size.
    Index,
    /// `[Xn|SP{, #imm, MUL VL}]`: a signed multiple of the vector length.
    Scaled,
}

/// A normalized group transfer, with the register and offset fields clear.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Transfer {
    op: Op,
    name: &'static str,
    count: u8,
    stride: u8,
    size: u8,
    address: Address,
}

/// All 128 checked group-transfer forms. Use [Transfer::code] for identity.
pub fn forms() -> impl Iterator<Item = Transfer> {
    [2, 4].into_iter().flat_map(|count| {
        [1, 16 / count].into_iter().flat_map(move |stride| {
            [Address::Index, Address::Scaled]
                .into_iter()
                .flat_map(move |address| variants(count, stride, address))
        })
    })
}

// Enumerate only the element size, load/store bit and non-temporal bit.
// Their names and the layout of each operand come from the decoder recipe.
fn variants(count: u8, stride: u8, address: Address) -> impl Iterator<Item = Transfer> {
    let strided = stride != 1;
    let base = 0xa000_0000
        | u32::from(strided) << 24
        | u32::from(address == Address::Scaled) << 22
        | u32::from(count == 4) << 15;
    let hint = if strided { 8 } else { 1 };
    (0u32..16).filter_map(move |n| {
        let size = (n & 3) << 13;
        let store = (n >> 3) << 21;
        let nt = if n & 4 == 0 { 0 } else { hint };
        Transfer::from_code(base | size | store | nt)
    })
}

impl Transfer {
    /// Select by case-insensitive mnemonic and exact arrangement. Count is
    /// 2 or 4. Register stride is 1, 8 for a pair or 4 for a group of four.
    pub fn select(name: &str, count: u8, stride: u8, address: Address) -> Option<Self> {
        if !matches!((count, stride), (2, 1 | 8) | (4, 1 | 4)) {
            return None;
        }
        variants(count, stride, address).find(|f| f.name.eq_ignore_ascii_case(name))
    }

    /// Reject unrelated encodings, reserved layouts and nonzero operand fields.
    pub fn from_code(code: u32) -> Option<Self> {
        if code & 0xfe80_0000 != 0xa000_0000 {
            return None;
        }
        let op = Op::from_code(code);
        let form = op.form()?;
        let [
            Arg::Vect {
                size,
                count,
                stride,
                ..
            },
            Arg::P(..),
            Arg::Address(addr),
            Arg::End,
            Arg::End,
        ] = form.args
        else {
            return None;
        };
        let address = match addr {
            fields::Address::Index(..) => Address::Index,
            fields::Address::Scaled(..) => Address::Scaled,
            _ => return None,
        };
        Some(Self {
            op,
            name: form.name,
            count,
            stride,
            size,
            address,
        })
    }

    /// Recover the form of a decoded or assembled transfer, even if disabled.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        Self::from_code(Op::of(i)?.code())
    }

    /// The SME identity of this form.
    pub const fn op(self) -> Op {
        self.op
    }
    /// The form ID: the instruction word with every operand field clear.
    pub const fn code(self) -> u32 {
        self.op.code()
    }
    /// Canonical lowercase mnemonic, for example `"ld1b"` or `"stnt1d"`.
    pub const fn mnemonic(self) -> &'static str {
        self.name
    }
    /// Number of Z registers transferred, 2 or 4.
    pub const fn count(self) -> u8 {
        self.count
    }
    /// Register-number distance between group members: 1 for consecutive
    /// registers, 8 for a strided pair or 4 for a strided group of four.
    pub const fn stride(self) -> u8 {
        self.stride
    }
    /// Element size in bits: 8, 16, 32 or 64.
    pub fn element_bits(self) -> u16 {
        bits(self.size)
    }
    /// Address form.
    pub const fn address(self) -> Address {
        self.address
    }
    /// True for ST1 and STNT1, false for loads.
    pub fn store(self) -> bool {
        self.name.starts_with("st")
    }
    /// True for the non-temporal LDNT1 and STNT1.
    pub fn non_temporal(self) -> bool {
        self.name.starts_with("ldnt") || self.name.starts_with("stnt")
    }

    /// A valid template under SME2 with Z0, PN8 and X0 as base.
    pub fn example(self) -> Result<Instruction<'static>> {
        self.op.template()
    }

    /// Register IDs for the X or SP base and optional X or XZR index.
    /// For [Address::Scaled], supply no index and the signed MUL VL
    /// multiplier, a multiple of the register count. For [Address::Index],
    /// supply an index and zero displacement.
    #[cfg(feature = "encode")]
    pub fn memory(self, base: u16, index: Option<u16>, displacement: i64) -> Result<Memory> {
        if index.is_some() != (self.address == Address::Index) {
            return Err(Error::Operand);
        }
        let arg = self.op.form().ok_or(Error::Unsupported)?.args[2];
        let Mem(mut m) = arg.get(self.code()) else {
            return Err(Error::Operand);
        };
        m.base = base;
        m.index = index.unwrap_or(0);
        m.displacement = displacement;
        let field = arg.put(Mem(m))?;
        if arg.get(field) != Mem(m) {
            return Err(Error::Operand);
        }
        Ok(m)
    }

    /// Supply the first Z number (0–31) and PN number (8–15).
    /// The group's alignment, predicate and address must fit this form.
    #[cfg(feature = "asm")]
    pub fn build(
        self,
        p: Profile,
        ip: u64,
        first: u8,
        pn: u8,
        m: Memory,
    ) -> Result<Instruction<'static>> {
        super::assemble(p, ip, self.op, &[sve::z(first)?, sve::p(pn)?, Mem(m)])
    }
}
