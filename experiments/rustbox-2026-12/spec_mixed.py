REP = [
("""pub enum Operation {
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
""", """pub enum Operation {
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
"""),
("""impl Operation {
    pub const fn name(self) -> &'static str {""", """impl Operation {
    /// Lowercase mnemonic, for example `"fcvtn2"` or `"luti4"`.
    pub const fn name(self) -> &'static str {"""),
("""pub enum Shape {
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
}""", """pub enum Shape {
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
}"""),
("""pub enum Destination {
    Replace,
    Accumulate,
    PreserveLow64,""", """pub enum Destination {
    /// The result replaces the destination, which is not read.
    Replace,
    /// The destination is an addend: dot products, FMLAL* and FMMLA.
    Accumulate,
    /// FCVTN2 writes the upper 64 bits and keeps the lower 64.
    PreserveLow64,"""),
("""impl Form {
    pub const fn code(self) -> u32 {
        self.code
    }
    pub const fn operation(self) -> Operation {
        self.op
    }
    pub const fn name(self) -> &'static str {
        self.op.name()
    }""", """impl Form {
    /// Form ID: the fixed bits with the operand fields cleared.
    pub const fn code(self) -> u32 {
        self.code
    }
    /// The operation, which distinguishes high-half and element-selecting
    /// variants.
    pub const fn operation(self) -> Operation {
        self.op
    }
    /// Lowercase mnemonic, the [`Operation::name`] of [`Form::operation`].
    pub const fn name(self) -> &'static str {
        self.op.name()
    }"""),
("""    pub const fn shape(self) -> Shape {
        self.shape
    }""", """    /// Layout of the explicit operands.
    pub const fn shape(self) -> Shape {
        self.shape
    }"""),
("""    pub const fn destination(self) -> Destination {""", """    /// How the old destination contributes to the result.
    pub const fn destination(self) -> Destination {"""),
("""    pub fn from_code(code: u32) -> Option<Self> {
        scalar(code)""", """    /// Resolve an exact form ID returned by [`Form::code`], or None.
    pub fn from_code(code: u32) -> Option<Self> {
        scalar(code)"""),
("""    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm || i.profile.mode != 64 {
            return None;
        }
        Self::from_code(i.code)""", """    /// The form of a decoded or constructed A64 instruction, or None for
    /// other targets, modes and forms.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm || i.profile.mode != 64 {
            return None;
        }
        Self::from_code(i.code)"""),
("""pub enum Registers {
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
}""", """pub enum Registers {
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
}"""),
]
