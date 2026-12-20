//! A64 scalar FP and Advanced SIMD operands, construction and backing
//! register masks.
use super::*;
mod arithmetic;
mod controls;
mod conversion;
pub mod mixed;
mod products;
mod qc;
pub mod scalar;
pub use arithmetic::{FpArithmetic, FpLayout, fp_arithmetic};
pub use controls::{FpControls, fp_controls, fp_controls_with_nzcv, fpmr};
pub use conversion::{FpConversion, FpRounding, fp_conversion};
pub use products::{Bf16Op, FpBf16, FpComplex, FpLaneInputs, fp_bf16, fp_complex};
pub use qc::{FPSR_QC, Saturation, saturation};

/// Bit n names Vn. GPR masks use bit 31 for SP and omit reads and writes
/// to the zero registers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Effects {
    /// V registers read, bit n for Vn.
    pub vector_read: u32,
    /// V registers written, bit n for Vn.
    pub vector_written: u32,
    /// General-purpose registers read, bit n for Xn or Wn and bit 31 for
    /// SP, including memory base and index registers.
    pub gpr_read: u32,
    /// General-purpose registers written, bit n for Xn or Wn and bit 31 for
    /// SP, including a base register updated by writeback.
    pub gpr_written: u32,
}
fn list_position(i: &Instruction<'_>) -> Option<(usize, usize)> {
    #[cfg(feature = "wip-arm32")]
    if i.profile.mode != 64 {
        return neon::table(i).then_some((1, 2));
    }
    if i.code & 0xbe00_0000 == 0x0c00_0000 {
        Some((0, 1))
    } else if i.code & 0xbfe0_8c00 == 0x0e00_0000 || mixed::lookup(i.code) {
        Some((1, 2))
    } else {
        None
    }
}

fn index(id: u16) -> Option<u32> {
    match id {
        SP | WSP => Some(31),
        0..=30 | 32..=62 => Some(u32::from(id & 31)),
        _ => None,
    }
}

/// Resolve read and write masks, including wrapping vector lists, address
/// registers and writeback. Lane-level partial writes mark the register as
/// both read and written. Returns None for unrelated instructions.
pub fn effects(i: &Instruction<'_>) -> Option<Effects> {
    #[cfg(feature = "wip-arm32")]
    {
        if let Some(e) = mstate::effects(i) {
            return Some(e);
        }
        if let Some(info) = cde::info(i) {
            return info.vector_effects();
        }
        if structure::matches(i.profile, i.code) {
            return structure::effects(i);
        }
        if i.profile.mode != 64
            && let Some(e) = vfp::effects(i)
        {
            return Some(e);
        }
    }
    // A scalar SVE reduction also accesses scalable and predicate registers.
    // Return its complete effects from sve::info instead.
    if i.modifiers & SCALABLE != 0 {
        return None;
    }
    if i.profile.target != Target::Arm || (!cfg!(feature = "wip-arm32") && i.profile.mode != 64) {
        return None;
    }
    #[cfg(feature = "wip-arm32")]
    if i.profile.mode != 64 && crypto::operation(i).is_none() && neon::Op::of(i).is_none() {
        return None;
    }
    let mut e = Effects::default();
    let mut found = false;
    for (n, &arg) in i.operands().iter().enumerate() {
        let read = i.effects.reads & 1 << n != 0;
        let write = i.effects.writes & 1 << n != 0;
        match arg {
            Reg(r) if r >= 160 => {
                let mask = if i.profile.mode != 64 && (160..=175).contains(&r) {
                    3 << ((r - 160) * 2)
                } else {
                    let (view, mut k) = fp_register(r)?;
                    if i.profile.mode != 64 && view == FpView::S {
                        k /= 2;
                    }
                    let mut count = 1;
                    if let Some((first, num)) = list_position(i)
                        && first == n
                    {
                        let Imm(c @ 1..=4) = i.operands[num] else {
                            return None;
                        };
                        count = c;
                    }
                    ((1u32 << count) - 1).rotate_left(k.into())
                };
                found = true;
                if read {
                    e.vector_read |= mask
                }
                if write {
                    e.vector_written |= mask
                }
            }
            Reg(r) => {
                if let Some(k) = index(r) {
                    if read {
                        e.gpr_read |= 1 << k
                    }
                    if write {
                        e.gpr_written |= 1 << k
                    }
                }
            }
            Mem(m) => {
                if let Some(k) = index(m.base) {
                    e.gpr_read |= 1 << k;
                    if i.modifiers & WRITEBACK != 0 {
                        e.gpr_written |= 1 << k
                    }
                }
                if i.modifiers & INDEXED != 0
                    && let Some(k) = index(m.index)
                {
                    e.gpr_read |= 1 << k
                }
            }
            _ => {}
        }
    }
    found.then_some(e)
}

/// Legality of a fixed-width SIMD&FP instruction in Streaming SVE mode.
/// Independent of the current PSTATE.SM and of profile availability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Streaming {
    /// Legal in Streaming SVE mode (`AArch64_CheckFPEnabled()`). Scalar
    /// floating point (including FEAT_FPRCVT cross-width conversions), single
    /// or pair SIMD&FP loads and stores (including FEAT_LSUI unprivileged
    /// pairs), FEAT_LSFE floating-point atomics, SMOV and UMOV from lane 0,
    /// scalar FMULX, FRECPS and FRSQRTS, and scalar FRECPE, FRSQRTE and
    /// FRECPX.
    Legal,
    /// Advanced SIMD (`AArch64_CheckFPAdvSIMDEnabled()`). Illegal in
    /// Streaming SVE mode unless FEAT_SME_FA64 is implemented and enabled.
    /// Includes FJCVTZS and the FEAT_LRCPC3 SIMD&FP ordered transfers
    /// (LDAPUR, STLUR, LDAP1 and STL1).
    RequiresFa64,
    /// Retained for 0.1 API and C ABI v6 stability. Previously returned for
    /// scalar Advanced SIMD SCVTF, UCVTF, FCVTZS and FCVTZU based on LLVM
    /// 21's draft SME2p2 streaming predicate. Arm's published 2025-12 and
    /// 2026-03 ASL gates all 36 single-width scalar Advanced SIMD
    /// integer/FP conversions (including FCVTAS..FCVTPU) on FEAT_SME_FA64
    /// or FEAT_FPRCVT, not FEAT_SME2p2, so [`streaming`] now returns `None`
    /// for those 36 forms until 0.2 adds a FEAT_FPRCVT-gated variant.
    RequiresFa64OrSme2p2,
}

/// Classify an A64 scalar FP or fixed-width SIMD instruction for Streaming
/// SVE mode from Arm's 2026-03 A64 ISA XML (`AArch64_CheckFPEnabled()` vs
/// `AArch64_CheckFPAdvSIMDEnabled()`). SMOV and UMOV are legal from lane 0
/// only. Returns `None` for other instructions and for the 36 single-width
/// scalar Advanced SIMD integer/FP conversions (SCVTF, UCVTF, FCVTZS,
/// FCVTZU, FCVTAS, FCVTAU, FCVTMS, FCVTMU, FCVTNS, FCVTNU, FCVTPS and
/// FCVTPU), whose published ASL gates Streaming SVE execution on
/// FEAT_SME_FA64 or FEAT_FPRCVT; [`Streaming`] cannot represent that gate
/// within the frozen 0.1 enum.
pub fn streaming(i: &Instruction<'_>) -> Option<Streaming> {
    if i.profile.target != Target::Arm || i.profile.mode != 64 {
        return None;
    }
    effects(i)?;
    // fjcvtzs.xml calls AArch64_CheckFPAdvSIMDEnabled(), matching QEMU 10.2.
    if i.code == FJCVTZS {
        return Some(Streaming::RequiresFa64);
    }
    // FEAT_FPRCVT cross-width conversions (*_sisd.xml) and ordinary scalar FP
    // and single/pair transfers call AArch64_CheckFPEnabled().
    if scalar::info(i).is_some() || a64::fp_transfer(i) && !a64::fp_structure(i.code) {
        return Some(Streaming::Legal);
    }
    // FEAT_LSFE floating-point atomics and FEAT_LSUI unprivileged SIMD&FP
    // pairs call AArch64_CheckFPEnabled().
    if fpatomic::Form::of(i).is_some() || lsui::Form::of(i).is_some() {
        return Some(Streaming::Legal);
    }
    // FEAT_LRCPC3 SIMD&FP ordered transfers (LDAPUR, STLUR, LDAP1, STL1) call
    // AArch64_CheckFPAdvSIMDEnabled().
    if ordered::Form::of(i).is_some() {
        return Some(Streaming::RequiresFa64);
    }
    if matches!(i.mnemonic, "smov" | "umov") {
        return Some(if i.operands[2] == Imm(0) {
            Streaming::Legal
        } else {
            Streaming::RequiresFa64
        });
    }
    // Scalar three-same and two-register miscellaneous classes. The by-element
    // and shift-by-immediate classes, including FMULX by element and the
    // fixed-point conversions, call AArch64_CheckFPAdvSIMDEnabled()
    // unconditionally.
    if matches!(i.code >> 24, 0x5e | 0x7e) {
        match i.mnemonic {
            "fmulx" | "frecps" | "frsqrts" | "frecpe" | "frsqrte" | "frecpx" => {
                return Some(Streaming::Legal);
            }
            // Arm 2025-12/2026-03 ASL gates all 36 single-width forms on
            // `elements == 1 && IsFeatureImplemented(FEAT_FPRCVT)` rather than
            // FEAT_SME2p2. Return None until 0.2 adds that Streaming variant.
            "scvtf" | "ucvtf" | "fcvtzs" | "fcvtzu" | "fcvtas" | "fcvtau" | "fcvtms" | "fcvtmu"
            | "fcvtns" | "fcvtnu" | "fcvtps" | "fcvtpu" => return None,
            _ => {}
        }
    }
    Some(Streaming::RequiresFa64)
}

/// FJCVTZS Wd, Dn.
const FJCVTZS: u32 = 0x1e7e_0000;

/// A checked FP register operand.
pub fn reg(view: FpView, n: u8) -> Result<Operand<'static>> {
    Ok(Reg(view.reg(n)?))
}

/// A selected A64 operation. Each arrangement has a separate form code.
/// Use [Op::of] with a decoded operation to preserve predicate and copy bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Op {
    code: u32,
    bits: u64,
}

impl Op {
    // Canonical IDs in the saturation and conversion families select valid
    // words with all register fields zero, even when a feature is disabled.
    fn canonical(code: u32) -> Option<Self> {
        let bytes = code.to_le_bytes();
        let (template, _) = decode(A64, &bytes, 0, State::default(), true).ok()?;
        (template.code == code).then_some(Self::from_code(code))
    }

    /// Create a candidate form from the fixed bits. Assembly verifies the
    /// code, feature gates, arrangement and operand shape together.
    pub const fn from_code(code: u32) -> Self {
        Self { code, bits: 0 }
    }
    /// Form ID of the selected operation.
    pub const fn code(self) -> u32 {
        self.code
    }
    /// The operation of a decoded instruction that [`effects`] covers,
    /// keeping the condition of FCSEL or FCCMP and the ignored DUP or INS
    /// bits ([`COPY_UNUSED`]) so that assembly reproduces the same word.
    /// Returns `None` outside 64-bit mode and for other instructions.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.mode != 64 {
            return None;
        }
        effects(i)?;
        Some(Self {
            code: i.code,
            bits: i.modifiers & (PRED | 15 | COPY_UNUSED),
        })
    }
}
/// `SDOT Vd.4S, Vn.16B, Vm.16B`: signed 8-bit dot product into 32-bit lanes.
/// Needs [`DOTPROD`].
pub const SDOT4S: Op = Op::from_code(0x4e80_9400);
/// `UDOT Vd.4S, Vn.16B, Vm.16B`: unsigned 8-bit dot product into 32-bit
/// lanes. Needs [`DOTPROD`].
pub const UDOT4S: Op = Op::from_code(0x6e80_9400);
/// `BFDOT Vd.4S, Vn.8H, Vm.8H`: BF16 pair dot product into single precision.
/// Needs [`BF16`].
pub const BFDOT4S: Op = Op::from_code(0x6e40_fc00);
/// `BFMMLA Vd.4S, Vn.8H, Vm.8H`: BF16 matrix multiply-accumulate into single
/// precision. Needs [`BF16`].
pub const BFMMLA: Op = Op::from_code(0x6e40_ec00);
/// `SMMLA Vd.4S, Vn.16B, Vm.16B`: signed 8-bit matrix multiply-accumulate
/// into 32-bit lanes. Needs [`I8MM`].
pub const SMMLA: Op = Op::from_code(0x4e80_a400);
/// `FMLA Vd.4S, Vn.4S, Vm.S[lane]`: single-precision fused multiply-add by
/// element. Operands are the three registers and the lane number.
pub const FMLA_ELEMENT4S: Op = Op::from_code(0x4f80_1000);
/// `FCMLA Vd.4S, Vn.4S, Vm.S[lane], #rotation`: complex multiply-add by
/// element. Operands are the three registers, the lane number and the
/// rotation in degrees. Needs [`FCMA`].
pub const FCMLA_ELEMENT4S: Op = Op::from_code(0x6f80_1000);
/// `SQDMLAL Sd, Hn, Hm`: scalar signed saturating doubling multiply-add long.
pub const SQDMLAL_H: Op = Op::from_code(0x5e60_9000);
/// `TBL Vd.16B, {Vn.16B, ...}, Vm.16B`: table lookup from one to four
/// consecutive registers, given as the first register and a count.
pub const TBL16B: Op = Op::from_code(0x4e00_0000);
/// `TBX Vd.16B, {Vn.16B, ...}, Vm.16B`: table lookup that keeps destination
/// bytes whose index is out of range. The list is given as for [`TBL16B`].
pub const TBX16B: Op = Op::from_code(0x4e00_1000);
/// `LD1 {Vt.16B}, [Xn|SP]`: load one full register without writeback.
pub const LD1_16B: Op = Op::from_code(0x4c40_7000);
/// `ST1 {Vt.16B}, [Xn|SP]`: store one full register without writeback.
pub const ST1_16B: Op = Op::from_code(0x4c00_7000);

/// Build a checked A64 scalar FP, Advanced SIMD or FP register transfer.
/// Lists are a first register and an immediate count. By-element operations
/// append the lane number and, for FCMLA, a rotation in degrees.
#[cfg(feature = "asm")]
pub fn assemble(
    p: Profile,
    ip: u64,
    op: Op,
    operands: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    validate(p, ip)?;
    if p.mode != 64 {
        return Err(Error::Profile);
    }
    if operands.len() > 5 || operands.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    if let Some(form) = lsui::Form::from_code(op.code)
        && form.vector()
    {
        return form.assemble(p, ip, operands);
    }
    let mut request = Instruction::new(p, ip, &[], op.code, "");
    request.operands[..operands.len()].copy_from_slice(operands);
    request.modifiers = op.bits;
    if matches!(request.operands[2], Mem(Memory { scale: 1, .. })) {
        request.modifiers |= INDEXED
    }
    let w = a64::encode(&request, ip)?;
    let mut i = Instruction::new(p, ip, &[], 0, "");
    a64::decode(&mut i, w)?;
    if i.code != op.code || i.operands != request.operands || effects(&i).is_none() {
        return Err(Error::Operand);
    }
    if !i.available {
        return Err(Error::Profile);
    }
    i.advance = 4;
    Ok(i)
}
