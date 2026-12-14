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
    Fcvtns,
    Fcvtnu,
    Fcvtps,
    Fcvtpu,
    Fcvtms,
    Fcvtmu,
    Fcvtzs,
    Fcvtzu,
    Fcvtas,
    Fcvtau,
    Scvtf,
    Ucvtf,
    Luti2,
    Luti4,
    Famax,
    Famin,
    Fscale,
    Fcvtn,
    Fcvtn2,
    F1cvtl,
    F1cvtl2,
    F2cvtl,
    F2cvtl2,
    Bf1cvtl,
    Bf1cvtl2,
    Bf2cvtl,
    Bf2cvtl2,
    Fdot,
    Fmlalb,
    Fmlalt,
    Fmlallbb,
    Fmlallbt,
    Fmlalltb,
    Fmlalltt,
    Fmmla,
}

impl Operation {
    pub const fn name(self) -> &'static str {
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
    Pair,
    Three,
    /// Number of bytes per selected element or dot-product group.
    Indexed {
        bytes: u8,
    },
    /// Consecutive V registers wrap from V31 to V0.
    Lookup {
        count: u8,
        segments: u8,
    },
}

/// How the old destination contributes to an instruction result.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Destination {
    Replace,
    Accumulate,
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
    pub const fn code(self) -> u32 {
        self.code
    }
    pub const fn operation(self) -> Operation {
        self.op
    }
    pub const fn name(self) -> &'static str {
        self.op.name()
    }
    /// Required bit in Profile.options, zero for extension-only forms.
    pub const fn feature(self) -> u64 {
        self.feature
    }
    /// Required bit in Profile.extensions.
    pub const fn extension(self) -> u64 {
        match self.code {
            0x0e80_fc00 | 0x4e80_fc00 | 0x0f40_9000 | 0x4f40_9000 => ext::F16F32DOT,
            0x4ec0_ec00 => ext::F16MM,
            0x4e40_ec00 => ext::F16F32MM,
            _ => 0,
        }
    }
    pub(crate) fn enabled(self, p: Profile) -> bool {
        p.options & self.feature == self.feature
            && p.extensions & self.extension() == self.extension()
    }
    fn indexed_view(self) -> FpView {
        if self.extension() == ext::F16F32DOT {
            V8H
        } else {
            V16B
        }
    }
    pub const fn shape(self) -> Shape {
        self.shape
    }
    /// Views of Rd and Rn, respectively.
    pub const fn views(self) -> (FpView, FpView) {
        (self.dst, self.src)
    }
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
            Fdot | Fmmla if self.extension() != 0 => 0,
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
    pub fn from_code(code: u32) -> Option<Self> {
        scalar(code)
            .or_else(|| vector(code))
            .filter(|f| f.code == code)
    }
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
        let name = self.name();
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
    Pair {
        d: u8,
        n: u8,
    },
    Three {
        d: u8,
        n: u8,
        m: u8,
    },
    Indexed {
        d: u8,
        n: u8,
        m: u8,
        lane: u8,
    },
    Lookup {
        d: u8,
        first: u8,
        indices: u8,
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
