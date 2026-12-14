//! SVE memory forms with canonical offsets and register classes.
//!
//! [forms] enumerates all supported SVE loads, stores and prefetches.
//! [Transfer::example] supplies a valid template with the minimum masks.
//! Existing [Element::gather], [Element::scatter] and [Element::contiguous]
//! select the original single-register operations.

use super::*;

/// A checked transfer identity. Register lists may wrap from Z31 to Z0.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Transfer(Op);

/// Addressing for PRFB, PRFH, PRFW and PRFD.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PrefetchAddress {
    /// Scalar base plus a signed six-bit multiplier of VL.
    Scaled,
    /// Scalar base plus a scalar register scaled by the element size.
    Scalar,
    /// Scalar base plus a vector index. S lanes always use UXTW or SXTW.
    Offset {
        /// Lane size of the vector index, S or D.
        lanes: Element,
        /// Extension of each index. [`Extend::None`] selects 64-bit indices
        /// and needs D lanes.
        extend: Extend,
    },
    /// Vector base and unsigned displacement in units of the element.
    VectorBase(Element),
}

/// Fields that disambiguate a transfer mnemonic. The element size refers
/// to the destination or source register, zero for PRF and whole registers.
/// For indexed addresses scale is the multiplier in bytes. Use zero for
/// immediate addresses. Set predicate only for a whole P transfer.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Shape {
    /// Element width in bits of the destination or source register, zero for
    /// prefetches and whole-register transfers.
    pub element_bits: u16,
    /// Address class, as in [`super::Info::address`].
    pub address: Address,
    /// Lane width of a vector address, 32 or 64, zero for a scalar base.
    pub address_bits: u8,
    /// Extension of a vector index.
    pub extend: Extend,
    /// Index multiplier in bytes for an indexed address, zero for an
    /// immediate or `MUL VL` address.
    pub scale: u8,
    /// True for LDR or STR of a whole P register.
    pub predicate: bool,
}

impl Shape {
    /// The shape of a decoded or assembled SVE transfer, or None for other
    /// instructions.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        let detail = super::info(i)?;
        let Mem(m) = *i.operands().last()? else {
            return None;
        };
        Some(Self {
            element_bits: detail.element_bits[0],
            address: detail.address,
            address_bits: detail.address_bits,
            extend: detail.extend,
            scale: m.scale,
            predicate: matches!(i.operands[0], Reg(128..=143)),
        })
    }
}

/// Stable form IDs. Each ID omits every writable operand bit.
pub fn forms() -> impl Iterator<Item = Transfer> {
    // All form-selecting bits are in the high twelve and bits 15:13.
    [0x84, 0x85, 0xa4, 0xa5, 0xc4, 0xc5, 0xe4, 0xe5]
        .into_iter()
        .flat_map(|top| {
            (0..128).filter_map(move |k| {
                Transfer::from_code(top << 24 | (k >> 3) << 20 | (k & 7) << 13)
            })
        })
}

impl Transfer {
    /// Case-insensitive mnemonic and exact addressing shape.
    pub fn named(name: &str, shape: Shape) -> Option<Self> {
        forms().find(|f| {
            f.0.form()
                .is_some_and(|form| form.name.eq_ignore_ascii_case(name))
                && f.example().ok().and_then(|i| Shape::of(&i)) == Some(shape)
        })
    }

    /// Resolve an exact form ID returned by [`Transfer::code`]: an SVE load,
    /// store or prefetch with every operand field clear. Returns None for
    /// other words.
    pub fn from_code(code: u32) -> Option<Self> {
        if code >> 31 == 0 || !matches(code) {
            return None;
        }
        let op = Op(code);
        op.form()?
            .args
            .iter()
            .any(|a| matches!(a, Addressing(_) | Indirect(_)))
            .then_some(Self(op))
    }
    /// The form of a decoded or assembled transfer, including an unavailable
    /// one, or None for other instructions.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        Self::from_code(Op::of(i)?.code())
    }
    /// The general SVE identity of this form.
    pub const fn op(self) -> Op {
        self.0
    }
    /// The form ID: the instruction word with every operand field clear.
    pub const fn code(self) -> u32 {
        self.0.code()
    }
    /// Single element, zero- or sign-extended and repeated across the vector.
    pub fn replicate(lane: Element, memory: Element, signed: bool) -> Result<Self> {
        let (e, m) = (lane as u32, memory as u32);
        if m > e || signed && m == e {
            return Err(Error::Operand);
        }
        let (hi, lo) = if signed { (3 - m, 3 - e) } else { (m, e) };
        Ok(Self(Op(0x8440_8000 | hi << 23 | lo << 13)))
    }
    /// LD1RQ or LD1RO. The block is 16 or 32 bytes respectively.
    pub fn replicate_block(element: Element, octaword: bool, scalar_index: bool) -> Self {
        Self(Op(0xa400_0000
            | (element as u32) << 23
            | u32::from(octaword) << 21
            | u32::from(!scalar_index) << 13))
    }
    /// A contiguous LD1W/D or ST1W/D with .Q lanes.
    pub fn quad_lanes(memory: Element, store: bool, scalar_index: bool) -> Result<Self> {
        let base = match (store, scalar_index, memory) {
            (false, false, Element::S) => 0xa510_2000,
            (false, false, Element::D) => 0xa590_2000,
            (false, true, Element::S) => 0xa500_8000,
            (false, true, Element::D) => 0xa580_8000,
            (true, false, Element::S) => 0xe500_e000,
            (true, false, Element::D) => 0xe5c0_e000,
            (true, true, Element::S) => 0xe500_4000,
            (true, true, Element::D) => 0xe5c0_4000,
            _ => return Err(Error::Operand),
        };
        Ok(Self(Op(base)))
    }
    /// An interleaved LD2/3/4Q or ST2/3/4Q.
    pub fn quad_list(count: u8, store: bool, scalar_index: bool) -> Result<Self> {
        if !(2..=4).contains(&count) {
            return Err(Error::Operand);
        }
        let (base, shift) = match (store, scalar_index) {
            (false, false) => (0xa410_e000, 23),
            (false, true) => (0xa420_8000, 23),
            (true, false) => (0xe400_0000, 22),
            (true, true) => (0xe420_0000, 22),
        };
        Ok(Self(Op(base | u32::from(count - 1) << shift)))
    }
    /// LD1Q or ST1Q, using even D lanes as bases and a scalar byte offset.
    pub fn quad_vector(store: bool) -> Self {
        Self(Op(if store { 0xe420_2000 } else { 0xc400_a000 }))
    }
    /// PRFB, PRFH, PRFW or PRFD for a `memory` element of B, H, S or D.
    /// Returns [`Error::Operand`] for a vector address with B or H lanes and
    /// for S-lane offsets without UXTW or SXTW.
    pub fn prefetch(memory: Element, address: PrefetchAddress) -> Result<Self> {
        use PrefetchAddress::*;
        let m = memory as u32;
        let code = match address {
            Scaled => 0x85c0_0000 | m << 13,
            Scalar => 0x8400_c000 | m << 23,
            VectorBase(Element::S) => 0x8400_e000 | m << 23,
            VectorBase(Element::D) => 0xc400_e000 | m << 23,
            Offset {
                lanes: Element::D,
                extend: Extend::None,
            } => 0xc460_8000 | m << 13,
            Offset {
                lanes: l @ (Element::S | Element::D),
                extend: e @ (Extend::Sxtw | Extend::Uxtw),
            } => {
                0x8420_0000
                    | u32::from(l == Element::D) << 30
                    | u32::from(e == Extend::Sxtw) << 22
                    | m << 13
            }
            _ => return Err(Error::Operand),
        };
        Ok(Self(Op(code)))
    }

    /// Editable template with zero-valued register fields and displacement.
    pub fn example(self) -> Result<Instruction<'static>> {
        let f = self.0.form().ok_or(Error::Unsupported)?;
        let p = A64.with_options(f.feature).with_extensions(f.extensions);
        let mut i = Instruction::new(p, 0, &[], 0, "");
        super::decode(&mut i, self.code())?;
        i.advance = 4;
        Ok(i)
    }

    /// Construct a checked address using register IDs. Pass None for an
    /// absent index and Some(XZR) for the optional zero offset register.
    /// Use printed MUL VL multipliers or byte displacements as applicable.
    #[cfg(feature = "encode")]
    pub fn memory(self, base: u16, index: Option<u16>, displacement: i64) -> Result<Memory> {
        let f = self.0.form().ok_or(Error::Unsupported)?;
        let arg = f
            .args
            .into_iter()
            .find(|a| matches!(a, Addressing(_) | Indirect(_)))
            .ok_or(Error::Unsupported)?;
        let Mem(mut m) = arg.get(self.code()) else {
            return Err(Error::Operand);
        };
        if (m.index != 0) != index.is_some() {
            return Err(Error::Operand);
        }
        m.base = base;
        m.index = index.unwrap_or(0);
        m.displacement = displacement;
        arg.put(Mem(m), &[])?;
        Ok(m)
    }

    /// Build a complete transfer, inserting any fixed register count.
    /// Supply the first Z number, a whole P number or the four-bit prefetch
    /// hint in first. Only LDR and STR omit the governing predicate.
    #[cfg(feature = "asm")]
    pub fn build(
        self,
        p: Profile,
        ip: u64,
        first: u8,
        predicate: Option<u8>,
        m: Memory,
    ) -> Result<Instruction<'static>> {
        let f = self.0.form().ok_or(Error::Unsupported)?;
        let mut args = [Operand::None; 5];
        let mut n = 0;
        let mut pg = predicate;
        for a in f.args {
            args[n] = match a {
                VecReg(..) => super::z(first)?,
                PredReg(..) => super::p(first)?,
                Prefetch => Imm(first.into()),
                List(k) => Imm(k.into()),
                Pg(..) => super::p(pg.take().ok_or(Error::Operand)?)?,
                Addressing(_) | Indirect(_) => Mem(m),
                End => break,
                _ => return Err(Error::Operand),
            };
            n += 1;
        }
        if pg.is_some() {
            return Err(Error::Operand);
        }
        assemble(p, ip, self.0, &args[..n])
    }
}
