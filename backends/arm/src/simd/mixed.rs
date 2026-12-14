//! A64 scalar register conversions, packed lookups, absolute extrema,
//! scaling, and mixed-precision FP8 and FP16 operations.
//!
//! Use [forms] for discovery and [Form::select] to choose by operation,
//! destination and first source view. As in the rest of [super], a register
//! number is in 0..=31. Indexed operands use the complete backing vector.
//! This module does not interpret FP8 data, FPCR, FPMR or dynamic traps.
use super::*;
use FpView::*;
use Operation::*;
mod forms;
pub use forms::forms;
pub(crate) use forms::{scalar, vector};

pub(super) fn lookup(code: u32) -> bool {
    matches!(code, 0x4e40_1000 | 0x4e40_2000 | 0x4e80_1000 | 0x4ec0_0000)
}

/// Operation, including significant upper-half and source-selection suffixes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Operation {
    /// FCVTNS: floating-point to signed integer in a SIMD&FP register of
    /// another width, rounding to nearest with ties to even (FEAT_FPRCVT).
    Fcvtns,
    /// FCVTNU: as FCVTNS, to an unsigned integer.
    Fcvtnu,
    /// FCVTPS: floating-point to signed integer in a SIMD&FP register of
    /// another width, rounding toward plus infinity (FEAT_FPRCVT).
    Fcvtps,
    /// FCVTPU: as FCVTPS, to an unsigned integer.
    Fcvtpu,
    /// FCVTMS: floating-point to signed integer in a SIMD&FP register of
    /// another width, rounding toward minus infinity (FEAT_FPRCVT).
    Fcvtms,
    /// FCVTMU: as FCVTMS, to an unsigned integer.
    Fcvtmu,
    /// FCVTZS: floating-point to signed integer in a SIMD&FP register of
    /// another width, rounding toward zero (FEAT_FPRCVT).
    Fcvtzs,
    /// FCVTZU: as FCVTZS, to an unsigned integer.
    Fcvtzu,
    /// FCVTAS: floating-point to signed integer in a SIMD&FP register of
    /// another width, rounding to nearest with ties away from zero
    /// (FEAT_FPRCVT).
    Fcvtas,
    /// FCVTAU: as FCVTAS, to an unsigned integer.
    Fcvtau,
    /// SCVTF: signed integer in a SIMD&FP register to floating point of
    /// another width, rounding as FPCR selects (FEAT_FPRCVT).
    Scvtf,
    /// UCVTF: as SCVTF, from an unsigned integer.
    Ucvtf,
    /// LUTI2: table lookup with packed 2-bit indices (FEAT_LUT).
    Luti2,
    /// LUTI4: table lookup with packed 4-bit indices (FEAT_LUT).
    Luti4,
    /// FAMAX: maximum of absolute values, per element (FEAT_FAMINMAX).
    Famax,
    /// FAMIN: minimum of absolute values, per element (FEAT_FAMINMAX).
    Famin,
    /// FSCALE: multiply each element by two raised to the signed integer in
    /// the same element of the second source (FEAT_FP8).
    Fscale,
    /// FCVTN: convert the half- or single-precision elements of Vn and Vm
    /// to FP8 in the format FPMR.F8D selects (FEAT_FP8).
    Fcvtn,
    /// FCVTN2: as FCVTN from single precision, writing the upper 64 bits of
    /// the destination and keeping the lower 64.
    Fcvtn2,
    /// F1CVTL: widen the FP8 elements in the lower half of Vn to half
    /// precision, in the format FPMR.F8S1 selects (FEAT_FP8).
    F1cvtl,
    /// F1CVTL2: as F1CVTL, from the upper half of Vn.
    F1cvtl2,
    /// F2CVTL: widen the FP8 elements in the lower half of Vn to half
    /// precision, in the format FPMR.F8S2 selects (FEAT_FP8).
    F2cvtl,
    /// F2CVTL2: as F2CVTL, from the upper half of Vn.
    F2cvtl2,
    /// BF1CVTL: widen the FP8 elements in the lower half of Vn to BF16, in
    /// the format FPMR.F8S1 selects (FEAT_FP8).
    Bf1cvtl,
    /// BF1CVTL2: as BF1CVTL, from the upper half of Vn.
    Bf1cvtl2,
    /// BF2CVTL: widen the FP8 elements in the lower half of Vn to BF16, in
    /// the format FPMR.F8S2 selects (FEAT_FP8).
    Bf2cvtl,
    /// BF2CVTL2: as BF2CVTL, from the upper half of Vn.
    Bf2cvtl2,
    /// FDOT: dot product of FP8 pairs into half precision (FEAT_FP8DOT2),
    /// of FP8 groups of four into single precision (FEAT_FP8DOT4), or of
    /// half-precision pairs into single precision ([`ext::F16F32DOT`]).
    Fdot,
    /// FMLALB: multiply the even-numbered FP8 elements and add to
    /// half-precision accumulators (FEAT_FP8FMA).
    Fmlalb,
    /// FMLALT: multiply the odd-numbered FP8 elements and add to
    /// half-precision accumulators (FEAT_FP8FMA).
    Fmlalt,
    /// FMLALLBB: multiply the first FP8 element of each group of four and
    /// add to single-precision accumulators (FEAT_FP8FMA).
    Fmlallbb,
    /// FMLALLBT: as FMLALLBB, with the second element of each group.
    Fmlallbt,
    /// FMLALLTB: as FMLALLBB, with the third element of each group.
    Fmlalltb,
    /// FMLALLTT: as FMLALLBB, with the fourth element of each group.
    Fmlalltt,
    /// FMMLA: matrix multiply-accumulate of FP8 into half precision
    /// (FEAT_F8F16MM) or single precision (FEAT_F8F32MM), or of half
    /// precision into half ([`ext::F16MM`]) or single precision
    /// ([`ext::F16F32MM`]).
    Fmmla,
}

impl Operation {
    /// Lowercase mnemonic, for example `"fcvtn2"` or `"luti4"`.
    pub const fn mnemonic(self) -> &'static str {
        match self {
            Fcvtns => "fcvtns",
            Fcvtnu => "fcvtnu",
            Fcvtps => "fcvtps",
            Fcvtpu => "fcvtpu",
            Fcvtms => "fcvtms",
            Fcvtmu => "fcvtmu",
            Fcvtzs => "fcvtzs",
            Fcvtzu => "fcvtzu",
            Fcvtas => "fcvtas",
            Fcvtau => "fcvtau",
            Scvtf => "scvtf",
            Ucvtf => "ucvtf",
            Luti2 => "luti2",
            Luti4 => "luti4",
            Famax => "famax",
            Famin => "famin",
            Fscale => "fscale",
            Fcvtn => "fcvtn",
            Fcvtn2 => "fcvtn2",
            F1cvtl => "f1cvtl",
            F1cvtl2 => "f1cvtl2",
            F2cvtl => "f2cvtl",
            F2cvtl2 => "f2cvtl2",
            Bf1cvtl => "bf1cvtl",
            Bf1cvtl2 => "bf1cvtl2",
            Bf2cvtl => "bf2cvtl",
            Bf2cvtl2 => "bf2cvtl2",
            Fdot => "fdot",
            Fmlalb => "fmlalb",
            Fmlalt => "fmlalt",
            Fmlallbb => "fmlallbb",
            Fmlallbt => "fmlallbt",
            Fmlalltb => "fmlalltb",
            Fmlalltt => "fmlalltt",
            Fmmla => "fmmla",
        }
    }
}

/// Shape of the explicit operands. Source M uses the same view as N in
/// Three, V8H for indexed FP16, V16B for indexed FP8, and the untyped 128-bit Q view in Lookup.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shape {
    /// Two registers, Rd and Rn.
    Pair,
    /// Three registers, Rd, Rn and Rm.
    Three,
    /// Rd, Rn, Rm and the lane immediate of a by-element form.
    Indexed {
        /// Number of bytes per selected element or dot-product group: 1, 2
        /// or 4. Rm is limited to V0-V7, V0-V15 or V0-V31 and the lane to
        /// 0-15, 0-7 or 0-3, respectively.
        bytes: u8,
    },
    /// Rd, the first table register Rn, the table register count, the
    /// index register Rm and the segment immediate. Consecutive V registers
    /// wrap from V31 to V0.
    Lookup {
        /// Number of consecutive table registers, 1 or 2.
        count: u8,
        /// Number of index segments in Rm, 2, 4 or 8. The segment operand
        /// is below this value.
        segments: u8,
    },
}

/// How the old destination contributes to an instruction result.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Destination {
    /// The result replaces the destination, which is not read.
    Replace,
    /// The destination is an addend: dot products, FMLAL* and FMMLA.
    Accumulate,
    /// FCVTN2 writes the upper 64 bits and keeps the lower 64.
    PreserveLow64,
    /// Upper bits survive if the current FPCR selects merging semantics.
    MergeIfEnabled,
}

/// One fixed-bit identity with operand fields cleared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Form {
    code: u32,
    op: Operation,
    feature: u64,
    shape: Shape,
    dst: FpView,
    src: FpView,
}

impl Form {
    /// Form ID: the fixed bits with the operand fields cleared.
    pub const fn code(self) -> u32 {
        self.code
    }
    /// The operation, which distinguishes high-half and element-selecting
    /// variants.
    pub const fn operation(self) -> Operation {
        self.op
    }
    /// Lowercase mnemonic, the [`Operation::mnemonic`] of [`Form::operation`].
    pub const fn mnemonic(self) -> &'static str {
        self.op.mnemonic()
    }
    /// Required bit in Profile.options, zero for extension-only forms.
    pub const fn options(self) -> u64 {
        self.feature
    }
    /// Required bit in Profile.extensions.
    pub const fn extensions(self) -> u64 {
        match self.code {
            0x0e80_fc00 | 0x4e80_fc00 | 0x0f40_9000 | 0x4f40_9000 => ext::F16F32DOT,
            0x4ec0_ec00 => ext::F16MM,
            0x4e40_ec00 => ext::F16F32MM,
            _ => 0,
        }
    }
    pub(crate) fn enabled(self, p: Profile) -> bool {
        p.options & self.feature == self.feature
            && p.extensions & self.extensions() == self.extensions()
    }
    fn indexed_view(self) -> FpView {
        if self.extensions() == ext::F16F32DOT {
            V8H
        } else {
            V16B
        }
    }
    /// Layout of the explicit operands.
    pub const fn shape(self) -> Shape {
        self.shape
    }
    /// Views of Rd and Rn, respectively.
    pub const fn views(self) -> (FpView, FpView) {
        (self.dst, self.src)
    }
    /// How the old destination contributes to the result.
    pub const fn destination(self) -> Destination {
        match self.op {
            Fdot | Fmlalb | Fmlalt | Fmlallbb | Fmlallbt | Fmlalltb | Fmlalltt | Fmmla => {
                Destination::Accumulate
            }
            Fcvtn2 => Destination::PreserveLow64,
            _ if self.feature == FPRCVT => Destination::MergeIfEnabled,
            _ => Destination::Replace,
        }
    }
    /// Whether the arithmetic or merging behavior consults FPCR.
    pub const fn uses_fpcr(self) -> bool {
        self.feature != LUT
    }
    /// Whether execution consults the FP8 floating-point mode register.
    pub const fn uses_fpmr(self) -> bool {
        self.fpmr_read() != 0
    }

    /// Mask of [fpmr] fields consulted by this operation. Scaling field
    /// widths vary with source and result precision.
    pub const fn fpmr_read(self) -> u64 {
        use fpmr::*;
        match self.op {
            F1cvtl | F1cvtl2 => F8S1 | (15 << 16),
            F2cvtl | F2cvtl2 => F8S2 | (15 << 32),
            Bf1cvtl | Bf1cvtl2 => F8S1 | (63 << 16),
            Bf2cvtl | Bf2cvtl2 => F8S2 | LSCALE2,
            Fcvtn | Fcvtn2 => {
                let scale = if matches!(self.src, V4H | V8H) {
                    31 << 24
                } else {
                    NSCALE
                };
                F8D | OSC | scale
            }
            Fdot | Fmmla if self.extensions() != 0 => 0,
            Fdot | Fmmla | Fmlalb | Fmlalt | Fmlallbb | Fmlallbt | Fmlalltb | Fmlalltt => {
                let scale = if matches!(self.dst, V4H | V8H) {
                    15 << 16
                } else {
                    LSCALE
                };
                F8S1 | F8S2 | OSM | scale
            }
            _ => 0,
        }
    }
    /// Resolve an exact form ID returned by [`Form::code`], or None.
    pub fn from_code(code: u32) -> Option<Self> {
        scalar(code)
            .or_else(|| vector(code))
            .filter(|f| f.code == code)
    }
    /// The form of a decoded or constructed A64 instruction, or None for
    /// other targets, modes and forms.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm || i.profile.mode != 64 {
            return None;
        }
        Self::from_code(i.code)
    }
    /// Select a form by view. By-element FDOT and FMLAL* use indexed=true.
    /// The segment of a lookup is part of the table syntax, so use false.
    pub fn select(op: Operation, dst: FpView, src: FpView, indexed: bool) -> Result<Self> {
        forms()
            .find(|f| {
                f.op == op
                    && f.dst == dst
                    && f.src == src
                    && matches!(f.shape, Shape::Indexed { .. }) == indexed
            })
            .ok_or(Error::Operand)
    }

    pub(crate) fn decode(self, i: &mut Instruction<'_>, w: u32) -> Result<()> {
        i.available = self.enabled(i.profile);
        let d = self.dst.op(w);
        let n = self.src.op(w >> 5);
        let m = w >> 16 & 31;
        let old = u8::from(self.destination() != Destination::Replace);
        let name = self.mnemonic();
        match self.shape {
            Shape::Pair => set(i, self.code, name, &[d, n], 2 | old, 1),
            Shape::Three => set(i, self.code, name, &[d, n, self.src.op(m)], 6 | old, 1),
            Shape::Indexed { bytes } => {
                // H:L:M:Rm[3] selects a byte. A group of two or four
                // releases the low one or two lane bits to the register.
                let packed = (w >> 11 & 1) << 6 | (w >> 16 & 63);
                let limit = 8 * u32::from(bytes);
                let lane = packed / limit;
                set(
                    i,
                    self.code,
                    name,
                    &[
                        d,
                        n,
                        self.indexed_view().op(packed % limit),
                        Imm(lane.into()),
                    ],
                    7,
                    1,
                );
            }
            Shape::Lookup { count, segments } => {
                let part = (w >> 12 & 7) * u32::from(segments) / 8;
                set(
                    i,
                    self.code,
                    name,
                    &[d, n, Imm(count.into()), Q.op(m), Imm(part.into())],
                    10,
                    1,
                );
            }
        }
        Ok(())
    }

    #[cfg(feature = "encode")]
    pub(crate) fn encode(self, i: &Instruction<'_>) -> Result<u32> {
        if !self.enabled(i.profile) || !i.available {
            return Err(Error::Profile);
        }
        let [a, b, c, d, e] = i.operands;
        let word = self.code | r(a)? | r(b)? << 5;
        Ok(word
            | match self.shape {
                Shape::Pair => 0,
                Shape::Three => r(c)? << 16,
                Shape::Indexed { bytes } => {
                    let (m, k) = (r(c)?, imm(d)?);
                    let limit = 8 * u32::from(bytes);
                    if m >= limit {
                        return Err(Error::Operand);
                    }
                    if k >= 128 / limit {
                        return Err(Error::Range);
                    }
                    let packed = (k * limit) | m;
                    (packed & 63) << 16 | (packed >> 6) << 11
                }
                Shape::Lookup { count, segments } => {
                    if c != Imm(count.into()) {
                        return Err(Error::Operand);
                    }
                    let part = imm(e)?;
                    if part >= u32::from(segments) {
                        return Err(Error::Range);
                    }
                    r(d)? << 16 | (part * 8 / u32::from(segments)) << 12
                }
            })
    }
}

/// Typed register numbers for `Form::assemble`. For a lookup the number of
/// table registers is fixed by the selected form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Registers {
    /// Registers of a [`Shape::Pair`] form.
    Pair {
        /// Destination register number, 0-31.
        d: u8,
        /// Source register number, 0-31.
        n: u8,
    },
    /// Registers of a [`Shape::Three`] form.
    Three {
        /// Destination register number, 0-31.
        d: u8,
        /// First source register number, 0-31.
        n: u8,
        /// Second source register number, 0-31.
        m: u8,
    },
    /// Registers and lane of a [`Shape::Indexed`] form.
    Indexed {
        /// Destination register number, 0-31.
        d: u8,
        /// First source register number, 0-31.
        n: u8,
        /// Indexed source register number, limited as
        /// [`Shape::Indexed`] describes.
        m: u8,
        /// Element or group selected in Rm.
        lane: u8,
    },
    /// Registers and segment of a [`Shape::Lookup`] form.
    Lookup {
        /// Destination register number, 0-31.
        d: u8,
        /// First table register number, 0-31.
        first: u8,
        /// Register number holding the packed indices, 0-31.
        indices: u8,
        /// Segment of the index register to use, below
        /// `Shape::Lookup::segments`.
        segment: u8,
    },
}

#[cfg(feature = "asm")]
impl Form {
    /// Build a checked instruction without source bytes.
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        registers: Registers,
    ) -> Result<Instruction<'static>> {
        let op = Op::from_code(self.code);
        let dr = |d| reg(self.dst, d);
        let nr = |n| reg(self.src, n);
        match (self.shape, registers) {
            (Shape::Pair, Registers::Pair { d, n }) => assemble(p, ip, op, &[dr(d)?, nr(n)?]),
            (Shape::Three, Registers::Three { d, n, m }) => {
                assemble(p, ip, op, &[dr(d)?, nr(n)?, nr(m)?])
            }
            (Shape::Indexed { .. }, Registers::Indexed { d, n, m, lane }) => assemble(
                p,
                ip,
                op,
                &[
                    dr(d)?,
                    nr(n)?,
                    reg(self.indexed_view(), m)?,
                    Imm(lane.into()),
                ],
            ),
            (
                Shape::Lookup { count, .. },
                Registers::Lookup {
                    d,
                    first,
                    indices,
                    segment,
                },
            ) => assemble(
                p,
                ip,
                op,
                &[
                    dr(d)?,
                    nr(first)?,
                    Imm(count.into()),
                    reg(Q, indices)?,
                    Imm(segment.into()),
                ],
            ),
            _ => Err(Error::Operand),
        }
    }
}
