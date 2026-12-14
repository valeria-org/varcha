//! AArch64 scalable vectors. Register IDs are independent of VL and
//! element width. [info] resolves the operand views and address units.
use super::*;
use Arg::*;
use Operand::Signed;
pub mod extra;
mod float;
pub mod fp;
pub(crate) mod fpstatus;
pub use fpstatus::fp_controls;
mod gather;
pub use gather::VectorAddress;
mod integer;
pub mod intx;
pub mod mem;
#[cfg(feature = "encode")]
pub mod movprfx;
pub mod perm;
pub use float::fp_constant;
pub(crate) use float::fp_immediate;
mod predicate;
pub mod predicated;
#[cfg(feature = "format")]
mod text;
mod transfer;
pub mod unary;
#[cfg(feature = "format")]
pub(super) use text::{listing, render};

/// Policy for inactive lanes under the governing predicate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Policy {
    /// No governing predicate. This is also the [`Info::policy`] of an
    /// unpredicated form.
    #[default]
    None,
    /// Merge inactive lanes from the old destination.
    Merge,
    /// Set inactive lanes to zero.
    Zero,
    /// Choose an explicit second source.
    Select,
    /// Filter active elements for a reduction, store or predicate operation.
    Filter,
}

/// A scalar-index address includes the index and its byte scale in Memory.
/// A VL-scaled address retains the printed multiplier in Memory.displacement.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Address {
    /// No SVE memory operand.
    #[default]
    None,
    /// Xn/SP plus a scalar index register. [`Memory`] holds the index and its
    /// byte scale, the in-memory element size in bytes.
    Scalar,
    /// Xn/SP plus a signed multiple of the vector length (`MUL VL`).
    /// [`Memory`] holds the printed multiplier as its displacement. Use
    /// [`Info::byte_offset`] for the offset in bytes.
    Scaled,
    /// Xn/SP plus one byte offset or scaled index per Zm element.
    VectorOffset,
    /// Zn bases plus a uniform unsigned byte displacement.
    VectorBase,
    /// Zn bases plus a uniform 64-bit scalar byte offset (SVE2).
    VectorScalar,
    /// Xn/SP and a fixed byte offset, independent of VL.
    Immediate,
}

/// Extension applied to a vector index before scaling. Independent of
/// sign extension of loaded data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Extend {
    /// The index is used unchanged: 64-bit offsets, or no vector index.
    #[default]
    None,
    /// Zero-extend the low 32 bits of each index (UXTW).
    Uxtw,
    /// Sign-extend the low 32 bits of each index (SXTW).
    Sxtw,
}
impl Address {
    /// Each active lane may address a different and possibly overlapping location.
    pub fn noncontiguous(self) -> bool {
        matches!(
            self,
            Self::VectorOffset | Self::VectorBase | Self::VectorScalar
        )
    }
}

/// Static information for a supported instruction. Z masks include the
/// backing Z register for scalar FP views and every member of a wrapping list.
/// GPR masks use bit 31 for SP and omit zero registers. FFR is separate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Info {
    /// Minimum feature mask. SVE2 satisfies SVE. Some SVE forms additionally
    /// require BF16, FP8 products or matrix options. See [Info::streaming_feature]
    /// for the alternative SME route on shared instructions. For the six
    /// quadword permutations see [perm::Perm::alternative_extensions].
    pub feature: u64,
    /// Additional minimum mask in Profile::extensions. SVE2.3 and
    /// SVE2.2 also satisfy SVE2.1.
    pub extensions: u64,
    /// Alternative SME or SME2 gate for this form, zero if absent. This
    /// may include a secondary option such as BF16, FAMINMAX or FP8.
    /// This describes instruction availability, not current streaming state.
    pub streaming_feature: u64,
    /// Minimum extension bits on the alternative SME path.
    pub streaming_extensions: u64,
    /// Element widths for vector, predicate and scalar FP operands.
    /// Unsuffixed predicates and whole-register transfers use zero. When an
    /// instruction has a fifth operand it is always a rotation immediate
    /// with no element view.
    pub element_bits: [u16; 4],
    /// Left shift applied to the encoded arithmetic or DUP immediate.
    /// For ADR, the shift applied to the extended vector index.
    pub immediate_shift: u8,
    /// Inactive-lane policy of the governing predicate, [`Policy::None`]
    /// when the form has none.
    pub policy: Policy,
    /// Z registers read, bit n for Zn, including vector address operands.
    pub vector_read: u32,
    /// Z registers written, bit n for Zn.
    pub vector_written: u32,
    /// P registers read, bit n for Pn, including the governing predicate.
    pub predicate_read: u16,
    /// P registers written, bit n for Pn.
    pub predicate_written: u16,
    /// General-purpose registers read, bit n for Xn or Wn and bit 31 for SP,
    /// including address bases and indices.
    pub gpr_read: u32,
    /// General-purpose registers written, with the same bit layout as
    /// [`Self::gpr_read`].
    pub gpr_written: u32,
    /// Reads the first-fault register FFR.
    pub ffr_read: bool,
    /// Writes the first-fault register FFR.
    pub ffr_written: bool,
    /// First-fault load. A non-fault load also accesses FFR but leaves
    /// this field clear.
    pub first_fault: bool,
    /// Class of the memory address, [`Address::None`] without a memory
    /// operand. ADR reports its index extension in [`Self::extend`] and
    /// [`Self::address_bits`] but has no memory operand.
    pub address: Address,
    /// Z address lane width, 32 or 64 bits. Zero for contiguous transfers.
    /// An unpacked UXTW/SXTW offset has 64-bit lanes with 32-bit indices.
    pub address_bits: u8,
    /// Extension of the vector index of a gather, scatter, vector prefetch
    /// or ADR.
    pub extend: Extend,
    /// The load sign-extends each element from [`Self::memory_bits`] to the
    /// element size.
    pub signed_load: bool,
    /// Non-temporal access: LDNT1 or STNT1, or a prefetch with a streaming
    /// (STRM) operation.
    pub non_temporal: bool,
    /// Raw four-bit PRF operation, including the unnamed hints.
    pub prefetch: Option<u8>,
    /// Source block size for a replicating load, zero otherwise.
    pub replicate_bytes: u8,
    /// Required effective vector length in bits. Profile availability does
    /// not imply that the current VL or SVL reaches this minimum.
    pub minimum_vl: u16,
    /// Number of Z or P registers transferred by a memory operation.
    pub registers: u8,
    /// In-memory element size in bits. Zero for whole-register transfers.
    pub memory_bits: u16,
    /// Divide the current VL in bytes by this value to obtain the size
    /// of the data transferred for one register, including extending and narrowing transfers.
    /// Zero for fixed-size replication and outside memory operations.
    pub divisor: u8,
}
impl Info {
    /// Maximum contiguous footprint in bytes before predication and faults.
    /// Gather and scatter have no static contiguous span and return None.
    pub fn footprint(self, vl_bits: u16) -> Option<u32> {
        if self.address.noncontiguous() || self.prefetch.is_some() {
            return None;
        }
        self.transfer_bytes(vl_bits)
    }
    /// Sum of transferred lane sizes before predication and faults.
    /// Prefetch has no data transfer. LD1RO requires VL >= 256 bits.
    /// For contiguous memory this equals the footprint. Gather/scatter
    /// counts repeated lane addresses separately and does not include
    /// intervening gaps. VL must be a multiple of 128 in 128..=2048 bits.
    pub fn transfer_bytes(self, vl_bits: u16) -> Option<u32> {
        if self.replicate_bytes != 0 || self.prefetch.is_some() {
            if !(128..=2048).contains(&vl_bits)
                || !vl_bits.is_multiple_of(128)
                || vl_bits / 8 < u16::from(self.replicate_bytes)
            {
                return None;
            }
            return Some(u32::from(self.replicate_bytes));
        }
        Some(self.unit(vl_bits)? * u32::from(self.registers))
    }
    /// Byte offset of a VL-scaled address for a given vector length.
    /// Interleaving is already included in the printed multiplier.
    pub fn byte_offset(self, vl_bits: u16, multiplier: i64) -> Option<i64> {
        if self.address != Address::Scaled {
            return None;
        }
        multiplier.checked_mul(self.unit(vl_bits)?.into())
    }
    fn unit(self, vl_bits: u16) -> Option<u32> {
        if !(128..=2048).contains(&vl_bits) || !vl_bits.is_multiple_of(128) {
            return None;
        }
        (u32::from(vl_bits) / 8).checked_div(self.divisor.into())
    }
}

/// Checked scalable vector register operand.
pub fn z(index: u8) -> Result<Operand<'static>> {
    if index < 32 {
        Ok(Reg(96 + u16::from(index)))
    } else {
        Err(Error::Operand)
    }
}
/// Checked predicate register operand. Assembly verifies whether the
/// particular field accepts all sixteen registers or only P0 to P7.
pub fn p(index: u8) -> Result<Operand<'static>> {
    if index < 16 {
        Ok(Reg(128 + u16::from(index)))
    } else {
        Err(Error::Operand)
    }
}
/// Return the Z register index for an Arm register ID.
pub fn z_index(id: u16) -> Option<u8> {
    (96..128).contains(&id).then(|| (id - 96) as u8)
}
/// Return the P register index for an Arm register ID.
pub fn p_index(id: u16) -> Option<u8> {
    (128..144).contains(&id).then(|| (id - 128) as u8)
}

/// A form identity includes its element arrangement and addressing class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Op(u32);
impl Op {
    /// Create a candidate identity. Assembly checks fixed bits and operands.
    pub const fn from_code(code: u32) -> Self {
        Self(code)
    }
    /// The form ID: the instruction word with every operand field clear.
    pub const fn code(self) -> u32 {
        self.0
    }
    /// The form of a decoded or assembled SVE instruction, including an
    /// unavailable one, or None for other targets, modes and forms.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        Self::instruction_form(i)?;
        Some(Self(i.code))
    }
    /// BRKA Pd.B, Pg/M or Pg/Z, Pn.B. Only the merging form reads Pd.
    pub fn brka(policy: Policy) -> Result<Self> {
        Self::partition_break(0x2510_4000, policy)
    }
    /// BRKB Pd.B, Pg/M or Pg/Z, Pn.B. Only the merging form reads Pd.
    pub fn brkb(policy: Policy) -> Result<Self> {
        Self::partition_break(0x2590_4000, policy)
    }
    fn partition_break(base: u32, policy: Policy) -> Result<Self> {
        match policy {
            Policy::Zero => Ok(Self(base)),
            Policy::Merge => Ok(Self(base | 0x10)),
            _ => Err(Error::Operand),
        }
    }
    /// A zero-field template with the operation's primary feature mask.
    /// The decoded immediate can be nonzero for biased and split fields.
    pub fn example(self) -> Result<Instruction<'static>> {
        let f = self.form().ok_or(Error::Unsupported)?;
        let p = A64.with_options(f.feature).with_extensions(f.extensions);
        let mut i = Instruction::new(p, 0, &[], 0, "");
        decode(&mut i, self.0)?;
        i.advance = 4;
        Ok(i)
    }
    fn instruction_form(i: &Instruction<'_>) -> Option<Form> {
        if i.profile.target != Target::Arm || i.profile.mode != 64 || i.modifiers & SCALABLE == 0 {
            return None;
        }
        Self(i.code).form()
    }
    fn form(self) -> Option<Form> {
        let form = recipe(self.0)?;
        (self.0 & form.mask() == 0).then_some(form)
    }
}

/// Size of one vector element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Element {
    /// 8-bit bytes.
    B,
    /// 16-bit halfwords.
    H,
    /// 32-bit words.
    S,
    /// 64-bit doublewords.
    D,
}

impl Element {
    fn op(self, base: u32) -> Op {
        Op(base | (self as u32) << 22)
    }
    /// PTRUE Pd.T{, pattern}: set the elements selected by the pattern to
    /// true and the rest to false.
    pub fn ptrue(self) -> Op {
        self.op(0x2518_e000)
    }
    /// WHILELO Pd.T, Rn, Rm: set each element while the incrementing
    /// unsigned counter Rn is lower than Rm. Sets NZCV. `x` selects X rather
    /// than W operands.
    pub fn whilelo(self, x: bool) -> Op {
        self.op(0x2520_0c00 | u32::from(x) << 12)
    }
    /// INDEX Zd.T, #imm, #imm: an index vector from an immediate start and
    /// step.
    pub fn index_immediate(self) -> Op {
        self.op(0x0420_4000)
    }
    /// CNTB, CNTH, CNTW or CNTD Xd{, pattern{, MUL #imm}} for B, H, S or D:
    /// the element count of the pattern times the multiplier.
    pub fn count(self) -> Op {
        self.op(0x0420_e000)
    }
    /// INCB, INCH, INCW or INCD Xdn{, pattern{, MUL #imm}} for B, H, S or D:
    /// add the element count of the pattern times the multiplier to Xdn.
    pub fn increment(self) -> Op {
        self.op(0x0430_e000)
    }
    /// Unpredicated ADD Zd.T, Zn.T, Zm.T.
    pub fn add(self) -> Op {
        self.op(0x0420_0000)
    }
    /// ADD Zdn.T, Pg/M, Zdn.T, Zm.T under a merging predicate.
    pub fn add_merge(self) -> Op {
        self.op(0x0400_0000)
    }
    /// SEL Zd.T, Pg, Zn.T, Zm.T: active elements from Zn, inactive ones from
    /// Zm. Printed as MOV when Zm is Zd.
    pub fn sel(self) -> Op {
        self.op(0x0520_c000)
    }
    /// Floating-point exponential accelerator, H/S/D. Requires SVE or
    /// SME2 with [ext::SSVE_FEXPA].
    pub fn fexpa(self) -> Result<Op> {
        if self == Element::B {
            return Err(Error::Operand);
        }
        Ok(self.op(0x0420_b800))
    }
    /// Broadcast a signed eight-bit integer. Assemblers use this encoding
    /// for the predicated FMOV alias with an immediate of positive zero.
    pub fn cpy_immediate(self, merge: bool, shifted: bool) -> Result<Op> {
        if shifted && self == Element::B {
            return Err(Error::Operand);
        }
        Ok(self.op(0x0510_0000 | u32::from(merge) << 14 | u32::from(shifted) << 13))
    }
    /// SVE2 widening signed add. The chosen size denotes the result.
    pub fn saddl(self, top: bool) -> Op {
        self.op(0x4500_0000 | u32::from(top) << 10)
    }
    /// Load or store a single vector with the same memory and lane sizes.
    pub fn contiguous(self, store: bool, scalar_index: bool) -> Op {
        let base = match (store, scalar_index) {
            (false, false) => 0xa400_a000,
            (true, false) => 0xe400_e000,
            (false, true) => 0xa400_4000,
            (true, true) => 0xe400_4000,
        };
        Op(base | ((self as u32) * 5) << 21)
    }
}

/// Construct from explicit operands, including repeated tied registers and
/// default immediates. [Op::of] preserves the arrangement of a decoded form.
#[cfg(feature = "asm")]
pub fn assemble(
    profile: Profile,
    ip: u64,
    op: Op,
    operands: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    validate(profile, ip)?;
    if profile.mode != 64 {
        return Err(Error::Profile);
    }
    if operands.len() > 5 || operands.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    let mut request = Instruction::new(profile, ip, &[], op.0, "");
    request.operands[..operands.len()].copy_from_slice(operands);
    request.modifiers = op.form().ok_or(Error::Unsupported)?.modifiers();
    let w = encode(&request)?;
    let mut i = Instruction::new(profile, ip, &[], 0, "");
    decode(&mut i, w)?;
    if i.code != op.0 || i.operands != request.operands || i.modifiers != request.modifiers {
        return Err(Error::Operand);
    }
    i.advance = 4;
    Ok(i)
}

const QUAD: u8 = 4;
const WHOLE: u8 = 5;
const fn bits(size: u8) -> u16 {
    if size == WHOLE { 0 } else { 8 << size }
}
#[derive(Clone, Copy)]
enum Arg {
    End,
    Pair(u8),       // even-numbered Z source and its successor
    VecReg(u8, u8), // size, field position
    PredReg(u8, u8),
    Pg(Policy, u8, u8), // policy, position, width
    Scalar(u8, u8),
    Vector128(u8),
    Block(u8, u8), // aligned destination, count
    Table(u8, u8), // wrapping table source, count
    Part(extra::Segment),
    Gpr(bool, bool, u8), // X, SP, field position
    SImm(u8, u8),        // position, width
    UImm(u8, u8),
    Shift(u8, u8, bool), // size, low field position, left
    Rotation,
    OddRotation,
    Float(u8, float::Constant),
    Indexed(u8, float::Lane),
    Index(float::Lane),
    PermImm(perm::Immediate),
    ComplexRotation(bool), // FCADD accepts only 90 and 270
    Pattern,
    Prefetch,
    Multiplier,
    List(u8),
    Addressing(transfer::Access),
    Indirect(gather::Access),
}
impl Arg {
    #[inline(always)]
    fn field(self) -> (u8, u8) {
        match self {
            VecReg(_, pos) | Scalar(_, pos) | Gpr(_, _, pos) => (pos, 5),
            PredReg(_, pos) => (pos, 4),
            Vector128(_) | Block(..) => (0, 5),
            Table(..) => (5, 5),
            Part(_) => (0, 0),
            Pg(_, pos, width) | SImm(pos, width) | UImm(pos, width) => (pos, width),
            Pattern => (5, 5),
            Prefetch => (0, 4),
            Multiplier => (16, 4),
            Rotation => (10, 2),
            OddRotation => (10, 1),
            Pair(_) => (5, 5),
            ComplexRotation(true) => (16, 1),
            ComplexRotation(false) => (13, 2),
            Float(_, kind) => (5, kind.width()),
            Indexed(_, lane) => (16, lane.reg_width()),
            End | List(_) | Addressing(_) | Indirect(_) | Shift(..) | Index(_) | PermImm(_) => {
                (0, 0)
            }
        }
    }
    #[inline(always)]
    fn indexed(self) -> bool {
        match self {
            Addressing(addr) => addr.indexed(),
            Indirect(addr) => addr.indexed(),
            _ => false,
        }
    }
    #[inline(always)]
    fn mask(self) -> u32 {
        if let Part(segment) = self {
            return segment.mask();
        }
        if let Block(_, count) = self {
            return 32 - u32::from(count);
        }
        if let PermImm(kind) = self {
            return kind.mask();
        }
        if let Index(lane) = self {
            return lane.mask();
        }
        if let Addressing(a) = self {
            return a.mask();
        }
        if let Indirect(_) = self {
            return 0x001f_03e0;
        }
        if let Shift(s, pos, _) = self {
            let mask = u32::from(bits(s)) - 1;
            return (mask & 31) << pos | (mask >> 5) << 22;
        }
        let (pos, width) = self.field();
        ((1 << width) - 1) << pos
    }
    fn get(self, w: u32) -> Operand<'static> {
        self.value(w)
    }
    /// [`Self::get`] written to `out`. The printer writes each operand in
    /// place: a value returned through a temporary would be read back in
    /// wide pieces that do not forward from the callee's stores.
    /// The registers inline, as [`Self::value`] computes them.
    #[cfg(feature = "format")]
    #[inline(always)]
    fn write(self, w: u32, out: &mut Operand<'_>) {
        *out = match self {
            VecReg(_, pos) => Reg(96 + (w >> pos & 31) as u16),
            PredReg(_, pos) => Reg(128 + (w >> pos & 15) as u16),
            Gpr(x, sp, pos) => Reg(a64::gp(w >> pos & 31, x, sp)),
            _ => return self.write_value(w, out),
        };
    }
    #[cfg(feature = "format")]
    #[inline(never)]
    fn write_value(self, w: u32, out: &mut Operand<'_>) {
        *out = self.value(w);
    }
    #[inline(always)]
    fn value(self, w: u32) -> Operand<'static> {
        let (pos, width) = self.field();
        let k = (w & self.mask()) >> pos;
        match self {
            End => Operand::None,
            Pair(_) | VecReg(..) | Indexed(..) => Reg(96 + k as u16),
            Index(lane) => Imm(lane.decode(w).into()),
            Block(..) | Table(..) => Reg(96 + k as u16),
            Part(segment) => Imm(segment.decode(w)),
            PermImm(kind) => Imm(kind.get(w)),
            Float(size, kind) => Imm(kind.bits(size, k)),
            ComplexRotation(true) | OddRotation => Imm(u64::from(k) * 180 + 90),
            ComplexRotation(false) => Imm(u64::from(k) * 90),
            PredReg(..) | Pg(..) => Reg(128 + k as u16),
            Scalar(s, _) => FpView::scalar(s.into()).op(k),
            Vector128(s) => {
                [FpView::V16B, FpView::V8H, FpView::V4S, FpView::V2D][usize::from(s)].op(k)
            }
            Gpr(x, sp, _) => Reg(a64::gp(k, x, sp)),
            SImm(..) => Signed(sign(k, width.into())),
            UImm(..) | Pattern | Prefetch => Imm(k.into()),
            Rotation => Imm(u64::from(k) * 90),
            Shift(s, pos, left) => {
                let raw = ((k >> pos) & 31) | ((k >> 22) << 5);
                Imm(if left { raw } else { u32::from(bits(s)) - raw }.into())
            }
            Multiplier => Imm((k + 1).into()),
            List(n) => Imm(n.into()),
            Addressing(a) => Mem(a.get(w)),
            Indirect(a) => Mem(a.get(w)),
        }
    }
    #[cfg(feature = "encode")]
    fn put(self, o: Operand<'_>, raw: &[u8]) -> Result<u32> {
        let (pos, width) = self.field();
        let k = match (self, o) {
            (End, Operand::None) => 0,
            (List(n), Imm(v)) if v == u64::from(n) => 0,
            (
                VecReg(..) | PredReg(..) | Pg(..) | Scalar(..) | Vector128(_) | Gpr(..)
                | Indexed(..),
                Reg(_),
            ) => r(o)?,
            (Float(size, kind), Imm(v)) => kind.encode(size, v)?,
            (Index(lane), Imm(v)) => return lane.encode(v),
            (PermImm(kind), Imm(v)) => return kind.put(v, raw),
            (Block(..) | Table(..), Reg(_)) => r(o)?,
            (Part(segment), Imm(v)) => return segment.encode(v),
            (Pair(_), Reg(id)) if id & 1 == 0 => r(o)?,
            (ComplexRotation(true) | OddRotation, Imm(90)) => 0,
            (ComplexRotation(true) | OddRotation, Imm(270)) => 1,
            (SImm(..), Signed(v)) => offset(v, 0, width.into())?,
            (Pattern | Prefetch | UImm(..), Imm(_)) => imm(o)?,
            (Rotation | ComplexRotation(false), Imm(v)) if v % 90 == 0 && v <= 270 => {
                (v / 90) as u32
            }
            (Shift(s, pos, left), Imm(_)) => {
                let size = u32::from(bits(s));
                let v = imm(o)?;
                let raw = if left {
                    v
                } else {
                    size.checked_sub(v).ok_or(Error::Range)?
                };
                if raw >= size {
                    return Err(Error::Range);
                }
                return Ok((raw & 31) << pos | (raw >> 5) << 22);
            }
            (Multiplier, Imm(v @ 1..=16)) => v as u32 - 1,
            (Addressing(a), Mem(m)) => return a.put(m),
            (Indirect(a), Mem(m)) => return a.put(m),
            _ => return Err(Error::Operand),
        };
        if k >= 1 << width {
            return Err(Error::Range);
        }
        let value = k << pos;
        if self.get(value) != o {
            return Err(Error::Operand);
        }
        Ok(value)
    }
}

#[derive(Clone, Copy)]
struct Form {
    name: &'static str,
    args: [Arg; 5],
    reads: u8,
    writes: u8,
    flags: bool,
    feature: u64,
    extensions: u64,
    streaming_feature: u64,
    streaming_extensions: u64,
    alternate_sve: u64,
    ffr_read: bool,
    ffr_written: bool,
    // Union of the operand fields and whether an address has an index.
    // Computed where the arguments are built, so that constant arguments fold.
    mask: u32,
    indexed: bool,
}
#[inline(always)]
fn field_mask(args: &[Arg; 5]) -> u32 {
    args[0].mask() | args[1].mask() | args[2].mask() | args[3].mask() | args[4].mask()
}
#[inline(always)]
fn indexed(args: &[Arg; 5]) -> bool {
    args[0].indexed()
        | args[1].indexed()
        | args[2].indexed()
        | args[3].indexed()
        | args[4].indexed()
}
#[inline(always)]
fn form(name: &'static str, args: [Arg; 4], reads: u8) -> Form {
    let [a, b, c, d] = args;
    let args = [a, b, c, d, End];
    Form {
        name,
        mask: field_mask(&args),
        indexed: indexed(&args),
        args,
        reads,
        writes: 1,
        flags: false,
        feature: SVE,
        extensions: 0,
        streaming_feature: 0,
        streaming_extensions: 0,
        alternate_sve: 0,
        ffr_read: false,
        ffr_written: false,
    }
}
// The base SME alternative is per encoding. Keep forms such as ADR,
// FFR operations and those with a later SME gate on explicit routes.
#[inline(always)]
fn shared(name: &'static str, args: [Arg; 4], reads: u8) -> Form {
    form(name, args, reads).streaming(SME, 0)
}
impl Form {
    fn flags(mut self, set: bool) -> Self {
        self.flags = set;
        self
    }
    fn sve2(mut self) -> Self {
        self.feature = SVE2;
        self
    }
    fn requires(mut self, extra: u64) -> Self {
        self.feature |= extra;
        self
    }
    fn requires_ext(mut self, bits: u64) -> Self {
        self.extensions |= bits;
        self
    }
    fn streaming(mut self, option: u64, extensions: u64) -> Self {
        self.streaming_feature = option;
        self.streaming_extensions = extensions;
        self
    }
    #[inline(always)]
    fn rotation(self, arg: Arg) -> Self {
        self.with_arg(4, arg)
    }
    #[inline(always)]
    fn with_arg(mut self, n: usize, arg: Arg) -> Self {
        self.args[n] = arg;
        self.mask = field_mask(&self.args);
        self.indexed = indexed(&self.args);
        self
    }
    fn writes(mut self, mask: u8) -> Self {
        self.writes = mask;
        self
    }
    fn ffr(mut self, read: bool, write: bool) -> Self {
        self.ffr_read = read;
        self.ffr_written = write;
        self
    }
    fn mask(&self) -> u32 {
        self.mask
    }
    fn modifiers(&self) -> u64 {
        SCALABLE | if self.indexed { INDEXED } else { 0 }
    }
    fn enabled(&self, p: &Profile) -> bool {
        // The implications below only add options and extensions. A form
        // that the stated profile enables needs none of them, and this
        // test does not depend on the form beyond its primary gate.
        if p.options & self.feature == self.feature
            && p.extensions & self.extensions == self.extensions
        {
            return true;
        }
        let mut enabled = p.options;
        if enabled & SVE2 != 0 {
            enabled |= SVE;
        }
        if enabled & SME2 != 0 {
            enabled |= SME;
        }
        let mut ext = p.extensions;
        if ext & ext::SVE2P3 != 0 {
            ext |= ext::SVE2P2;
        }
        if ext & ext::SVE2P2 != 0 {
            ext |= ext::SVE2P1;
        }
        if ext & ext::SME2P3 != 0 {
            ext |= ext::SME2P2;
        }
        if ext & ext::SVE_AES2 != 0 {
            ext |= ext::SVE_PMULL128;
        }
        if ext & ext::SVE_PMULL128 != 0 {
            ext |= ext::SVE_AES;
        }
        if ext & ext::SSVE_BITPERM != 0 {
            ext |= ext::SVE_BITPERM;
        }
        if ext & (ext::SME2P2 | ext::SSVE_BITPERM | ext::SSVE_AES) != 0 {
            ext |= ext::SME2P1;
        }
        fp::implications(&mut enabled, &mut ext);
        let has = |opt: u64, x: u64| enabled & opt == opt && ext & x == x;
        has(self.feature, self.extensions)
            || self.alternate_sve != 0 && has(SVE, self.alternate_sve)
            || self.streaming_feature != 0 && has(self.streaming_feature, self.streaming_extensions)
    }
    fn read_mask(self, operands: &[Operand<'_>]) -> u8 {
        // PMOV inserts into Zd for nonzero indices and zeroes the rest
        // of Zd for index zero. Edits can change this dependency.
        if matches!(
            self.args,
            [
                VecReg(..),
                PredReg(..),
                PermImm(perm::Immediate::Portion(_)),
                ..
            ]
        ) && operands[2] != Imm(0)
        {
            self.reads | 1
        } else {
            self.reads
        }
    }
}

pub(super) fn matches(w: u32) -> bool {
    w & 0x1e00_0000 == 0x0400_0000
}

/// The variable-field mask of the recipe for a word, for the selection
/// catalog walk. A form ID is a word whose mask bits are all clear.
#[cfg(feature = "asm")]
pub(crate) fn form_mask(w: u32) -> Option<u32> {
    recipe(w).map(|f| f.mask())
}
/// The canonical name of a form ID.
#[cfg(feature = "asm")]
pub(crate) fn form_name(code: u32) -> Option<&'static str> {
    Op::from_code(code).form().map(|f| f.name)
}
/// The number of consecutive Z registers each operand names: a block,
/// a table, a pair or a register followed by a list length.
#[cfg(feature = "asm")]
pub(crate) fn form_registers(code: u32) -> [u8; 5] {
    let mut out = [0; 5];
    if let Some(f) = Op::from_code(code).form() {
        for (n, a) in f.args.iter().enumerate() {
            out[n] = match *a {
                Block(_, len) | Table(_, len) => len,
                Pair(_) => 2,
                VecReg(..) | Indexed(..) => match f.args.get(n + 1) {
                    Some(List(count)) => *count,
                    _ => 1,
                },
                _ => 0,
            };
        }
    }
    out
}

/// The compact reader's selection, with the same checks and errors as
/// [decode] but without operands.
pub(crate) fn brief(p: &Profile, w: u32) -> Result<a64::base::Head> {
    if perm::is_mask(w) {
        perm::expanded(w)?;
    }
    // Read the fields in place. Moving the form out of the option copies
    // it in vector-sized pieces that do not forward from its field stores.
    let found = recipe(w);
    let Some(f) = &found else {
        return Err(Error::Unsupported);
    };
    Ok(a64::base::Head::of(
        a64::base::Kind::Scalable,
        w & !f.mask(),
        f.modifiers(),
        Flow::Next,
        f.enabled(p),
    ))
}

#[inline(never)]
pub(crate) fn name(w: u32) -> &'static str {
    recipe(w).expect("validated SVE form").name
}

#[inline(never)]
pub(crate) fn write_operands(w: u32, out: &mut [Operand<'_>; 5]) {
    *out = recipe(w)
        .expect("validated SVE form")
        .args
        .map(|a| a.get(w));
}

fn recipe(w: u32) -> Option<Form> {
    let s = (w >> 22 & 3) as u8;
    if perm::candidate(w)
        && let Some(f) = perm::lookup(w, s)
    {
        return Some(f);
    }
    let k = (w >> 10 & 63) as u8;
    let m = (w >> 16 & 31) as u8;
    if unary::candidate(w)
        && let Some(f) = unary::lookup(w, s, m)
    {
        return Some(f);
    }
    match w >> 24 {
        0x04 if w & !0x3ff == 0x0420_bc00 => Some(
            form("movprfx", [VecReg(WHOLE, 0), VecReg(WHOLE, 5), End, End], 2).streaming(SME, 0),
        ),
        0x04 if w & !0xc11fff == 0x0410_2000 => {
            let merge = w & 0x10000 != 0;
            let policy = if merge { Policy::Merge } else { Policy::Zero };
            Some(
                form(
                    "movprfx",
                    [VecReg(s, 0), Pg(policy, 10, 3), VecReg(s, 5), End],
                    6 | u8::from(merge),
                )
                .streaming(SME, 0),
            )
        }
        0x05 if w & 0x0030_8000 == 0x0010_0000 && (s > 0 || w & 0x2000 == 0) => {
            let merge = w & 0x4000 != 0;
            let policy = if merge { Policy::Merge } else { Policy::Zero };
            Some(shared(
                "cpy",
                [VecReg(s, 0), Pg(policy, 16, 4), SImm(5, 8), End],
                2 | u8::from(merge),
            ))
        }
        // Each lookup writes the result in place. A fallback through
        // Option::or_else copies the form between the two results.
        0x64 | 0x65 => fp::lookup(w, s, k, m),
        0x04 | 0x05 => match float::extra(w, s) {
            None => integer::lookup(w, s, k, m),
            found => found,
        },
        0x44 | 0x45 if intx::contains(w) => intx::lookup(w, s, k, m),
        0x45 if w & 0x0020_0000 != 0 && matches!(k, 41..=47 | 56..=63) => extra::lookup(w, s, k, m),
        0x44 | 0x45 => integer::lookup(w, s, k, m),
        0x24 => predicate::lookup(w, s, k, m),
        0x25 => match float::extra(w, s) {
            None => predicate::lookup(w, s, k, m),
            found => found,
        },
        0x84 | 0x85 | 0xc4 | 0xc5 | 0xe4 | 0xe5 => match transfer::lookup(w) {
            None => gather::lookup(w),
            found => found,
        },
        0xa4 | 0xa5 => transfer::lookup(w),
        _ => None,
    }
}
pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    if perm::is_mask(w) {
        perm::expanded(w)?;
    }
    let f = recipe(w).ok_or(Error::Unsupported)?;
    i.available = f.enabled(&i.profile);
    i.modifiers = f.modifiers();
    let args = f.args.map(|a| a.get(w));
    set(
        i,
        w & !f.mask(),
        f.name,
        &args,
        f.read_mask(&args),
        f.writes,
    );
    if f.flags {
        i.effects.written = NF | ZF | CF;
        i.effects.cleared = VF
    } else if matches!(f.name, "ctermeq" | "ctermne") {
        i.effects.read = CF;
        i.effects.written = NF | VF;
    }
    Ok(())
}
#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>) -> Result<u32> {
    let f = Op(i.code).form().ok_or(Error::Unsupported)?;
    if !i.available || !f.enabled(&i.profile) {
        return Err(Error::Profile);
    }
    if i.modifiers != f.modifiers() {
        return Err(Error::Operand);
    }
    let mut w = i.code;
    for (a, o) in f.args.iter().zip(i.operands) {
        w |= a.put(o, i.bytes)?;
    }
    // Tied registers share physical bits. Check the original values too.
    if f.args.map(|a| a.get(w)) != i.operands {
        return Err(Error::Operand);
    }
    Ok(w)
}

fn immediate_shift(code: u32) -> u8 {
    if code & 0xff20_e000 == 0x2520_e000 || code & 0xff30_a000 == 0x0510_2000 {
        8
    } else {
        0
    }
}

/// Recover the element arrangement, governing policy and backing register masks
/// for a decoded or assembled form. Disabled instructions retain this metadata.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    let f = Op::instruction_form(i)?;
    let mut out = Info {
        feature: f.feature,
        extensions: f.extensions,
        streaming_feature: f.streaming_feature,
        streaming_extensions: f.streaming_extensions,
        immediate_shift: immediate_shift(i.code),
        ffr_read: f.ffr_read,
        ffr_written: f.ffr_written,
        ..Info::default()
    };
    if perm::is_adr(i.code) {
        let Imm(shift @ 0..=3) = i.operands[3] else {
            return None;
        };
        out.extend = perm::extend(i.code);
        out.address_bits = if i.code >> 22 & 3 == 2 { 32 } else { 64 };
        out.immediate_shift = shift as u8;
    }
    let reads = f.read_mask(&i.operands);
    for (n, (a, o)) in f.args.iter().zip(i.operands).enumerate() {
        let read = reads & (1 << n) != 0;
        let write = f.writes & (1 << n) != 0;
        let mut vector = 0;
        let mut pred = 0;
        let mut gpr = 0;
        match (*a, o) {
            (Block(s, len) | Table(s, len), Reg(k @ 96..=127)) => {
                if matches!(a, Block(..)) && k % u16::from(len) != 0 {
                    return None;
                }
                out.element_bits[n] = bits(s);
                vector = ((1u32 << len) - 1).rotate_left((k - 96).into());
            }
            (Part(_), Imm(_)) => (),
            (Pair(s), Reg(k @ 96..=126)) if k & 1 == 0 => {
                out.element_bits[n] = bits(s);
                vector = 3 << (k - 96);
            }
            (VecReg(s, _) | Indexed(s, _), Reg(k @ 96..=127)) => {
                out.element_bits[n] = bits(s);
                let count = match f.args.get(n + 1) {
                    Some(List(count)) => *count,
                    _ => 1,
                };
                vector = ((1u32 << count) - 1).rotate_left((k - 96).into());
            }
            (Scalar(s, _) | Vector128(s), Reg(k)) => {
                out.element_bits[n] = bits(s);
                vector = 1u32 << fp_register(k)?.1;
            }
            (PredReg(s, _), Reg(k @ 128..=143)) => {
                out.element_bits[n] = bits(s);
                pred = 1u16 << (k - 128);
            }
            (Pg(policy, ..), Reg(k @ 128..=143)) => {
                out.policy = policy;
                pred = 1u16 << (k - 128);
            }
            (Gpr(..), Reg(k)) => gpr = gpr_mask(k)?,
            (Prefetch, Imm(hint @ 0..=15)) => {
                out.prefetch = Some(hint as u8);
                out.non_temporal = hint & 1 != 0 && hint & 6 != 6;
            }
            (Indirect(addr), Mem(m)) => addr.describe(&mut out, m)?,
            (Addressing(addr), Mem(m)) => {
                addr.describe(&mut out);
                out.gpr_read |= gpr_mask(m.base)?;
                if addr.indexed() {
                    out.gpr_read |= gpr_mask(m.index)?
                }
            }
            (End, Operand::None)
            | (SImm(..), Signed(_))
            | (
                UImm(..) | List(_) | Pattern | Multiplier | Shift(..) | Rotation | OddRotation
                | ComplexRotation(_) | Float(..) | Index(_) | PermImm(_),
                Imm(_),
            ) => (),
            _ => return None,
        }
        if read {
            out.vector_read |= vector;
            out.predicate_read |= pred;
            out.gpr_read |= gpr;
        }
        if write {
            out.vector_written |= vector;
            out.predicate_written |= pred;
            out.gpr_written |= gpr;
        }
    }
    out.minimum_vl = if f.alternate_sve & ext::SVE_PERM256 != 0 {
        256
    } else {
        extra::minimum_vl(i.code).max(u16::from(out.replicate_bytes) * 8)
    };
    Some(out)
}
fn gpr_mask(r: u16) -> Option<u32> {
    Some(match r {
        0..=30 | 32..=62 => 1 << (r & 31),
        SP | WSP => 1 << 31,
        XZR | WZR => 0,
        _ => return None,
    })
}
