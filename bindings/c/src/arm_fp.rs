//! A64 scalar FP, Advanced SIMD arithmetic, conversions and saturation.
use super::*;
use e::arm::simd::{self, scalar};

#[repr(C)]
pub struct Info {
    registers: detail::ArmVector,
    effects: Effects,
    condition: u8,
    condition_known: u8,
    condition_passed: u8,
    reserved: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_fp_constant(view: u8, value: f64, out: *mut Operand) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let op = scalar::constant(arm_mixed::fp(view)?, value)?;
        unsafe { out.write(op.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_fp_assemble(
    profile: Profile,
    ip: u64,
    name: Name,
    condition: i32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    if out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (name.len != 0 && name.data.is_null())
        || (count != 0 && args.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        let cc = match condition {
            -1 => None,
            0..=15 => Some(condition as u8),
            _ => return Err(e::Error::Operand),
        };
        let mut ops = [e::Operand::None; 5];
        if count > ops.len() {
            return Err(e::Error::Operand);
        }
        let name =
            std::str::from_utf8(input(name.data, name.len)?).map_err(|_| e::Error::Operand)?;
        for (src, dst) in input(args, count)?.iter().zip(&mut ops) {
            if !matches!(src.kind, 1 | 2) {
                return Err(e::Error::Operand);
            }
            *dst = src.import()?;
        }
        let i = scalar::assemble(profile.try_into()?, ip, name, &ops[..count], cc)?;
        out.write(arm_mixed::export(i)?);
        Ok(0)
    })
}

unsafe fn query<T>(
    view: *const Instruction,
    nzcv: i32,
    out: *mut T,
    inspect: impl FnOnce(&e::Instruction<'_>, Option<u8>) -> Option<T>,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        if !(-1..=15).contains(&nzcv) {
            return Err(e::Error::Range);
        }
        let v = &*view;
        if v.profile.target != e::Target::Arm as u16 || v.profile.mode != 64 {
            return Err(e::Error::Unsupported);
        }
        let i = v.original()?;
        let result = inspect(&i, u8::try_from(nzcv).ok()).ok_or(e::Error::Unsupported)?;
        out.write(result);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_fp_query(
    view: *const Instruction,
    nzcv: i32,
    out: *mut Info,
) -> i32 {
    unsafe {
        query(view, nzcv, out, |i, flags| {
            let f = match flags {
                Some(n) => scalar::info_with_nzcv(i, n),
                None => scalar::info(i),
            }?;
            Some(Info {
                registers: f.registers.into(),
                effects: f.effects.into(),
                condition: e::arm::condition(i).unwrap_or(u8::MAX),
                condition_known: f.condition_passed.is_some().into(),
                condition_passed: f.condition_passed.unwrap_or(false).into(),
                reserved: 0,
            })
        })
    }
}

#[repr(C)]
pub struct Saturation {
    options: u64,
    registers: detail::ArmVector,
    fpsr_may_set: u32,
    source_bits: u8,
    result_bits: u8,
    lanes: u8,
    source_start: u8,
    result_start: u8,
    indexed_lane: u8,
    accumulator: u8,
    available: u8,
    reserved: u32,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_saturation_query(
    view: *const Instruction,
    out: *mut Saturation,
) -> i32 {
    unsafe {
        query(view, -1, out, |i, _| {
            let s = simd::saturation(i)?;
            Some(Saturation {
                options: s.options,
                registers: s.registers.into(),
                fpsr_may_set: s.fpsr_may_set,
                source_bits: s.source_bits,
                result_bits: s.result_bits,
                lanes: s.lanes,
                source_start: s.source_start,
                result_start: s.result_start,
                indexed_lane: s.indexed_lane.unwrap_or(u8::MAX),
                accumulator: s.accumulator.into(),
                available: s.available.into(),
                reserved: 0,
            })
        })
    }
}

#[repr(C)]
pub struct Status {
    options: u64,
    available: u8,
    fpcr_read: u8,
    fpsr_may_set: u8,
    merge_operand: u8,
    reserved: [u8; 4],
}

impl From<scalar::Status> for Status {
    fn from(s: scalar::Status) -> Self {
        Self {
            options: s.options,
            available: s.available.into(),
            fpcr_read: s.fpcr_read as u8,
            fpsr_may_set: s.fpsr_may_set,
            merge_operand: s.merge_operand.unwrap_or(u8::MAX),
            reserved: [0; 4],
        }
    }
}

#[repr(C)]
pub struct FpLaneInputs {
    vd: u8,
    vn: u8,
    vm: u8,
}

impl From<simd::FpLaneInputs> for FpLaneInputs {
    fn from(value: simd::FpLaneInputs) -> Self {
        Self {
            vd: value.vd,
            vn: value.vn,
            vm: value.vm,
        }
    }
}

#[repr(C)]
pub struct FpBf16 {
    status: Status,
    registers: detail::ArmVector,
    operation: u8,
    result_lanes: u8,
    indexed_lane: u8,
    reserved: u8,
    inputs: [FpLaneInputs; 4],
}

#[repr(C)]
pub struct FpComplex {
    status: Status,
    registers: detail::ArmVector,
    rotation: u16,
    element_bits: u8,
    result_lanes: u8,
    indexed_lane: u8,
    accumulator: u8,
    reserved: [u8; 2],
    inputs: [FpLaneInputs; 8],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_fp_bf16_query(view: *const Instruction, out: *mut FpBf16) -> i32 {
    unsafe {
        query(view, -1, out, |i, _| {
            let f = simd::fp_bf16(i)?;
            Some(FpBf16 {
                status: f.status.into(),
                registers: f.registers.into(),
                operation: f.operation as u8,
                result_lanes: f.result_lanes,
                indexed_lane: f.indexed_lane.unwrap_or(u8::MAX),
                reserved: 0,
                inputs: f.inputs.map(Into::into),
            })
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_fp_complex_query(
    view: *const Instruction,
    out: *mut FpComplex,
) -> i32 {
    unsafe {
        query(view, -1, out, |i, _| {
            let f = simd::fp_complex(i)?;
            Some(FpComplex {
                status: f.status.into(),
                registers: f.registers.into(),
                rotation: f.rotation,
                element_bits: f.element_bits,
                result_lanes: f.result_lanes,
                indexed_lane: f.indexed_lane.unwrap_or(u8::MAX),
                accumulator: f.accumulator.into(),
                reserved: [0; 2],
                inputs: f.inputs.map(Into::into),
            })
        })
    }
}

#[repr(C)]
pub struct FpArithmetic {
    status: Status,
    registers: detail::ArmVector,
    layout: u8,
    element_bits: u8,
    source_lanes: u8,
    result_lanes: u8,
    indexed_lane: u8,
    accumulator: u8,
    compare_zero: u8,
    reserved: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_fp_arithmetic_query(
    view: *const Instruction,
    out: *mut FpArithmetic,
) -> i32 {
    unsafe {
        query(view, -1, out, |i, _| {
            let f = simd::fp_arithmetic(i)?;
            Some(FpArithmetic {
                status: f.status.into(),
                registers: f.registers.into(),
                layout: f.layout as u8,
                element_bits: f.element_bits,
                source_lanes: f.source_lanes,
                result_lanes: f.result_lanes,
                indexed_lane: f.indexed_lane.unwrap_or(u8::MAX),
                accumulator: f.accumulator.into(),
                compare_zero: f.compare_zero.into(),
                reserved: 0,
            })
        })
    }
}

#[repr(C)]
pub struct FpConversion {
    status: Status,
    registers: detail::ArmVector,
    rounding: u8,
    source_bits: u8,
    result_bits: u8,
    lanes: u8,
    source_start: u8,
    result_start: u8,
    indexed_lane: u8,
    accumulator: u8,
    scale: u8,
    integer_limit: u8,
    reserved: [u8; 6],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_fp_conversion_query(
    view: *const Instruction,
    out: *mut FpConversion,
) -> i32 {
    unsafe {
        query(view, -1, out, |i, _| {
            let f = simd::fp_conversion(i)?;
            Some(FpConversion {
                status: f.status.into(),
                registers: f.registers.into(),
                rounding: f.rounding as u8,
                source_bits: f.source_bits,
                result_bits: f.result_bits,
                lanes: f.lanes,
                source_start: f.source_start,
                result_start: f.result_start,
                indexed_lane: f.indexed_lane.unwrap_or(u8::MAX),
                accumulator: f.accumulator.into(),
                scale: f.scale,
                integer_limit: f.integer_limit,
                reserved: [0; 6],
            })
        })
    }
}

#[repr(C)]
pub struct FpControls {
    options: u64,
    extensions: u64,
    fpmr_read: u64,
    available: u8,
    fpcr_read: u8,
    fpsr_known: u8,
    fpsr_may_set: u8,
    merge_operand: u8,
    reserved: [u8; 3],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_fp_controls_query(
    view: *const Instruction,
    nzcv: i32,
    out: *mut FpControls,
) -> i32 {
    unsafe {
        query(view, nzcv, out, |i, flags| {
            let c = match flags {
                Some(n) => simd::fp_controls_with_nzcv(i, n),
                None => simd::fp_controls(i),
            }?;
            Some(c.into())
        })
    }
}

impl From<simd::FpControls> for FpControls {
    fn from(c: simd::FpControls) -> Self {
        Self {
            options: c.options,
            extensions: c.extensions,
            fpmr_read: c.fpmr_read,
            available: c.available.into(),
            fpcr_read: c.fpcr_read as u8,
            fpsr_known: c.fpsr_may_set.is_some().into(),
            fpsr_may_set: c.fpsr_may_set.unwrap_or(0),
            merge_operand: c.merge_operand.unwrap_or(u8::MAX),
            reserved: [0; 3],
        }
    }
}

/// FPCR, FPMR and FPSR use of an SVE floating-point form, with the
/// per-element rules of the scalar and Advanced SIMD operations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_fp_controls_query(
    view: *const Instruction,
    out: *mut FpControls,
) -> i32 {
    unsafe {
        query(view, -1, out, |i, _| {
            Some(e::arm::sve::fp_controls(i)?.into())
        })
    }
}

/// The same for SME floating-point forms. A ZA destination uses the
/// accumulator element width.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_fp_controls_query(
    view: *const Instruction,
    out: *mut FpControls,
) -> i32 {
    unsafe {
        query(view, -1, out, |i, _| {
            Some(e::arm::sme::fp_controls(i)?.into())
        })
    }
}

/// Streaming SVE mode legality of a fixed-width SIMD&FP form: 1 legal,
/// 2 requires FEAT_SME_FA64, 3 requires FEAT_SME_FA64 or FEAT_SME2p2.
/// Unsupported for other and unresolved forms.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_streaming_query(view: *const Instruction, out: *mut u32) -> i32 {
    unsafe {
        query(view, -1, out, |i, _| {
            Some(match simd::streaming(i)? {
                simd::Streaming::Legal => 1,
                simd::Streaming::RequiresFa64 => 2,
                simd::Streaming::RequiresFa64OrSme2p2 => 3,
            })
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_fp_status_query(
    view: *const Instruction,
    nzcv: i32,
    out: *mut Status,
) -> i32 {
    unsafe {
        query(view, nzcv, out, |i, flags| {
            let s = match flags {
                Some(n) => scalar::status_with_nzcv(i, n),
                None => scalar::status(i),
            }?;
            Some(s.into())
        })
    }
}
