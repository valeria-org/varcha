//! A64 ZA outer products. The catalog distinguishes tile and input widths,
//! grouping on each side and the encoding of any predicates or controls.
//! Group operands always name the first register.
use super::{Form as Recipe, *};
use fields::{Bank, group, vec};

/// Operand layout of an outer product. See `MOP4.md`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// Two merging predicates followed by the two input vectors.
    Predicated,
    /// Unpredicated quarter-tile products with one or two vectors on each side.
    Quarter,
    /// A pair, a single vector, and an indexed control register.
    Sparse,
}

/// A single normalized SME encoding. The profile requirements have the same
/// meaning as [Info::feature] and [Info::extensions].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Form {
    /// The form ID, with every register, predicate, tile and index field
    /// clear.
    pub op: Op,
    /// Canonical lowercase mnemonic, for example `"fmop4a"`.
    pub mnemonic: &'static str,
    /// Operand layout.
    pub layout: Layout,
    /// Element width of the ZA tile in bits.
    pub tile_bits: u16,
    /// Element width of the input vectors in bits.
    pub source_bits: u16,
    /// Number of Z registers in the first input, 1 or 2.
    pub left_count: u8,
    /// Number of Z registers in the second input, 1 or 2.
    pub right_count: u8,
    /// Minimum `Profile::options` bits.
    pub feature: u64,
    /// Minimum `Profile::extensions` bits.
    pub extensions: u64,
}

/// Additional register indices and immediate required for assembly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control {
    /// The two merging predicates of [`Layout::Predicated`].
    Predicated {
        /// Predicate number for the first input, P0–P7.
        pn: u8,
        /// Predicate number for the second input, P0–P7.
        pm: u8,
    },
    /// No additional operands, for [`Layout::Quarter`].
    Quarter,
    /// The sparsity control of [`Layout::Sparse`].
    Sparse {
        /// Control Z register number: Z20–Z23 or Z28–Z31.
        zk: u8,
        /// Immediate index applied to the control register, 0–3.
        index: u8,
    },
}

impl Form {
    /// Query one catalog ID with all variable operand bits clear.
    pub fn from_code(code: u32) -> Option<Self> {
        let f = recipe(code)?;
        if code & f.mask() != 0 {
            return None;
        }
        let [Tile(_, d), a, b, c, e] = f.args else {
            return None;
        };
        let (layout, left, right) = match a {
            P(..) => (Layout::Predicated, c, e),
            _ if matches!(e, End) => (Layout::Quarter, a, b),
            _ => (Layout::Sparse, a, b),
        };
        let Vect {
            size,
            count: left_count,
            ..
        } = left
        else {
            return None;
        };
        let Vect {
            count: right_count, ..
        } = right
        else {
            return None;
        };
        Some(Self {
            op: Op(code),
            mnemonic: f.name,
            layout,
            tile_bits: bits(d),
            source_bits: bits(size),
            left_count,
            right_count,
            feature: f.feature,
            extensions: f.extensions,
        })
    }

    /// The form of a decoded or assembled instruction, including an
    /// unavailable one, or None when it is not an outer product.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        Self::from_code(Op::of(i)?.code())
    }

    /// Assemble from register numbers. Checks the complete descriptor,
    /// group boundaries, tile limits, control fields and profile.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        za: u8,
        zn: u8,
        zm: u8,
        control: Control,
    ) -> Result<Instruction<'static>> {
        if Self::from_code(self.op.code()) != Some(self) {
            return Err(Error::Operand);
        }
        let (d, n, m) = (tile(za)?, sve::z(zn)?, sve::z(zm)?);
        match (self.layout, control) {
            (Layout::Predicated, Control::Predicated { pn, pm }) => {
                super::assemble(p, ip, self.op, &[d, sve::p(pn)?, sve::p(pm)?, n, m])
            }
            (Layout::Quarter, Control::Quarter) => super::assemble(p, ip, self.op, &[d, n, m]),
            (Layout::Sparse, Control::Sparse { zk, index }) => super::assemble(
                p,
                ip,
                self.op,
                &[d, n, m, sve::z(zk)?, Imm(u64::from(index))],
            ),
            _ => Err(Error::Operand),
        }
    }
}

/// Enumerate fixed selector fields only. Validity, grouping and feature
/// dependencies come from the same recipes as decoding.
pub fn forms() -> impl Iterator<Item = Form> {
    (0u32..1024).filter_map(|x| {
        // Top byte, op[23:21], integer class, element variant, subtract,
        // left pair and right pair. In other layouts the last two are
        // variable fields, so only their zero values yield form IDs.
        let top = [0x80, 0x81, 0xa0, 0xa1][(x >> 8) as usize];
        let op = (x >> 5) & 7;
        let class = [0, 8, 0x8000, 0x8008][((x >> 3) & 3) as usize];
        let sub = (x & 4) << 2;
        let left = (x & 2) << 8;
        let right = (x & 1) << 20;
        Form::from_code(top << 24 | op << 21 | class | sub | left | right)
    })
}

pub(super) fn recipe(w: u32) -> Option<Recipe> {
    match (w >> 24, (w >> 22) & 3) {
        (0x80 | 0x81, 0) => quarter(w),
        (0x80 | 0x81, 1) => sparse(w),
        // The 64-bit tile class uses the previously unallocated
        // high half of the 64-bit predicated outer-product space.
        (0x80 | 0x81 | 0xa0 | 0xa1, 3) if w & 8 != 0 => quarter(w),
        (0x80 | 0x81 | 0xa0 | 0xa1, 2 | 3) => matrix::predicated(w),
        _ => None,
    }
}

fn quarter(w: u32) -> Option<Recipe> {
    // All non-operand bits are fixed. In particular bits 16, 14:10
    // and 5 are reserved, even when both input lists are singletons.
    let (add, sub, d, s, option, extra) = match w & 0xffe1_fc28 {
        0x8000_0000 => ("fmop4a", "fmop4s", S, S, 0, 0),
        0x8020_0000 if w & 16 == 0 => ("fmop4a", "fmop4a", S, B, 0, ext::SME_F8F32),
        0x8100_0000 => ("bfmop4a", "bfmop4s", S, H, 0, 0),
        0x8120_0000 => ("fmop4a", "fmop4s", S, H, 0, 0),
        0x8000_8000 => ("smop4a", "smop4s", S, B, 0, 0),
        0x8020_8000 => ("sumop4a", "sumop4s", S, B, 0, 0),
        0x8100_8000 => ("usmop4a", "usmop4s", S, B, 0, 0),
        0x8120_8000 => ("umop4a", "umop4s", S, B, 0, 0),
        0x8020_0008 if w & 16 == 0 => ("fmop4a", "fmop4a", H, B, 0, ext::SME_F8F16),
        0x8100_0008 => ("fmop4a", "fmop4s", H, H, SME_F16F16, 0),
        0x8120_0008 => ("bfmop4a", "bfmop4s", H, H, SME_B16B16, 0),
        0x8000_8008 => ("smop4a", "smop4s", S, H, 0, 0),
        0x8100_8008 => ("umop4a", "umop4s", S, H, 0, 0),
        0x80c0_0008 => ("fmop4a", "fmop4s", D, D, SME_F64F64, 0),
        0xa0c0_0008 => ("smop4a", "smop4s", D, H, SME_I16I64, 0),
        0xa0e0_0008 => ("sumop4a", "sumop4s", D, H, SME_I16I64, 0),
        0xa1c0_0008 => ("usmop4a", "usmop4s", D, H, SME_I16I64, 0),
        0xa1e0_0008 => ("umop4a", "umop4s", D, H, SME_I16I64, 0),
        _ => return None,
    };
    if w & 7 >= 1 << d {
        return None;
    }
    let left = group(s, 5, 1 + ((w >> 9) & 1) as u8, 14);
    let right = Vect {
        size: s,
        at: 16,
        mask: 14,
        count: 1 + ((w >> 20) & 1) as u8,
        bank: Bank::Upper,
        stride: 1,
    };
    let mut f = form(
        if w & 16 == 0 { add } else { sub },
        SME2 | option,
        [Tile(0, d), left, right, End, End],
        7,
        1,
    )
    .shape(Kind::Tile, BOTH);
    f.extensions = ext::SME_MOP4 | extra;
    Some(f)
}

fn sparse(w: u32) -> Option<Recipe> {
    let (name, d, s, option, extra) = match w & 0xffe0_e008 {
        0x8040_0000 => ("ftmopa", S, S, 0, 0),
        0x8060_0000 => ("ftmopa", S, B, 0, ext::SME_F8F32),
        0x8140_0000 => ("bftmopa", S, H, 0, 0),
        0x8160_0000 => ("ftmopa", S, H, 0, 0),
        0x8040_8000 => ("stmopa", S, B, 0, 0),
        0x8060_8000 => ("sutmopa", S, B, 0, 0),
        0x8140_8000 => ("ustmopa", S, B, 0, 0),
        0x8160_8000 => ("utmopa", S, B, 0, 0),
        0x8060_0008 => ("ftmopa", H, B, 0, ext::SME_F8F16),
        0x8140_0008 => ("ftmopa", H, H, SME_F16F16, 0),
        0x8160_0008 => ("bftmopa", H, H, SME_B16B16, 0),
        0x8040_8008 => ("stmopa", S, H, 0, 0),
        0x8140_8008 => ("utmopa", S, H, 0, 0),
        _ => return None,
    };
    if w & 7 >= 1 << d {
        return None;
    }
    let control = Vect {
        size: WHOLE,
        at: 10,
        mask: 7,
        count: 1,
        bank: Bank::Control,
        stride: 1,
    };
    let mut f = form(
        name,
        SME2 | option,
        [
            Tile(0, d),
            group(s, 5, 2, 30),
            vec(s, 16),
            control,
            Number(Field(0x30), 1),
        ],
        15,
        1,
    )
    .shape(Kind::Tile, BOTH);
    f.extensions = ext::SME_TMOP | extra;
    Some(f)
}
