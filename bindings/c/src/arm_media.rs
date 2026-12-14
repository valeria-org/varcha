//! A32 and wide Thumb data processing and vector transfers.
//! Keep incoming IT state with the record.
use super::*;
use e::arm::{self, media::Op, neon, vfp};
mod cde;
mod control;
mod loops;
mod mcp;
mod mstate;
mod mve;
mod predication;
mod status;
mod structure;
mod thumb_mem;

#[repr(C)]
pub struct Form {
    name: Name,
    a32_code: u32,
    t32_code: u32,
    requires_dsp: u8,
    reserved: [u8; 3],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_media_at(index: usize, out: *mut Form) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let Some(op) = Op::all().nth(index) else {
            return Ok(16);
        };
        unsafe {
            out.write(Form {
                name: op.name().into(),
                a32_code: op.code(arm::A32).unwrap_or_default(),
                t32_code: op.code(arm::THUMB).ok_or(e::Error::Unsupported)?,
                requires_dsp: op.requires_dsp() as u8,
                reserved: [0; 3],
            })
        };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_coprocessor_at(
    mode: u32,
    index: usize,
    out: *mut Instruction,
) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let p = match mode {
            16 => arm::THUMB,
            32 => arm::A32,
            _ => return Err(e::Error::Profile),
        };
        let Some(op) = arm::coprocessor::Op::ALL.get(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(op.example(p)?, Cursor::default())?) };
        Ok(0)
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_coprocessor_make(
    profile: Profile,
    origin: Cursor,
    code: u32,
    condition: u8,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        make(
            Family::Coprocessor,
            profile,
            origin,
            code,
            condition,
            args,
            count,
            out,
        )
    }
}

#[repr(C)]
pub struct VfpInfo {
    feature: u64,
    immediate: f64,
    writeback: i16,
    predicable: u8,
    has_immediate: u8,
    has_list: u8,
    reserved: [u8; 3],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_vfp_at(mode: u32, index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let p = match mode {
            16 => arm::THUMB,
            32 => arm::A32,
            _ => return Err(e::Error::Profile),
        }
        .with_options(arm::FP16 | arm::JSCVT | arm::BF16);
        let Some(op) = vfp::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(op.example(p)?, Cursor::default())?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_vfp_register(bits: u8, index: u8, out: *mut Operand) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let precision = match bits {
            16 => vfp::Precision::F16,
            32 => vfp::Precision::F32,
            64 => vfp::Precision::F64,
            _ => return Err(e::Error::Operand),
        };
        unsafe { out.write(e::Operand::Reg(precision.reg(index)?).into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_vfp_query(view: *const Instruction, out: *mut VfpInfo) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let op = vfp::Op::of(&i).ok_or(e::Error::Unsupported)?;
        let value = arm::fp_immediate(&i);
        let delta = vfp::writeback(&i);
        out.write(VfpInfo {
            feature: op.feature(),
            immediate: value.unwrap_or_default(),
            writeback: delta.unwrap_or_default(),
            predicable: op.predicable() as u8,
            has_immediate: value.is_some() as u8,
            has_list: delta.is_some() as u8,
            reserved: [0; 3],
        });
        Ok(0)
    })
}

#[repr(C)]
pub struct NeonInfo {
    suffix: Name,
    feature: u64,
    immediate: f64,
    a32_code: u32,
    t32_code: u32,
    undefined_registers: u32,
    allows_it: u8,
    has_immediate: u8,
    reserved: [u8; 2],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_neon_at(mode: u32, index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let p = match mode {
            16 => arm::THUMB,
            32 => arm::A32,
            _ => return Err(e::Error::Profile),
        }
        .with_options(
            arm::FP16 | arm::BF16 | arm::RDM | arm::DOTPROD | arm::FCMA | arm::I8MM | arm::FHM,
        );
        let Some(op) = neon::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(op.example(p)?, Cursor::default())?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_neon_register(bits: u8, index: u8, out: *mut Operand) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let view = match bits {
            32 => neon::View::S,
            64 => neon::View::D,
            128 => neon::View::Q,
            _ => return Err(e::Error::Operand),
        };
        unsafe { out.write(e::Operand::Reg(view.reg(index)?).into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_neon_query(view: *const Instruction, out: *mut NeonInfo) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let op = neon::Op::of(&i).ok_or(e::Error::Unsupported)?;
        let value = arm::fp_immediate(&i);
        out.write(NeonInfo {
            suffix: op.spelling().1.into(),
            feature: op.feature(),
            immediate: value.unwrap_or_default(),
            a32_code: op.code(arm::A32),
            t32_code: op.code(arm::THUMB),
            undefined_registers: neon::undefined_registers(&i).ok_or(e::Error::Operand)?,
            allows_it: op.allows_it() as u8,
            has_immediate: value.is_some() as u8,
            reserved: [0; 2],
        });
        Ok(0)
    })
}

#[derive(Clone, Copy)]
enum Family {
    Branch32,
    Thumb16,
    Loop,
    Mstate,
    Cde,
    Mcp,
    Mve,
    Coprocessor,
    Control32,
    Media,
    Vfp,
    Neon,
    Structure,
    ThumbImm,
    ThumbShift,
    Status,
}

fn build(
    family: Family,
    p: e::Profile,
    origin: Cursor,
    code: u32,
    condition: u8,
    args: &[e::Operand<'_>],
) -> e::Result<e::Instruction<'static>> {
    if p.target != e::Target::Arm || !matches!(p.mode, 16 | 32) {
        return Err(e::Error::Profile);
    }
    let state = e::State {
        a: origin.a,
        b: origin.b,
    };
    if matches!(family, Family::Branch32) {
        let [arg] = args else {
            return Err(e::Error::Operand);
        };
        let op = arm::branch32::Op::from_code(p, code).ok_or(e::Error::Unsupported)?;
        return op
            .assemble(p, origin.ip, condition.try_into()?, state, *arg)
            .map(|pair| pair.0);
    }
    if matches!(family, Family::Thumb16) {
        let op = arm::thumb16::Op::from_code(code).ok_or(e::Error::Unsupported)?;
        return op
            .assemble(p, origin.ip, condition.try_into()?, state, args)
            .map(|pair| pair.0);
    }
    if matches!(family, Family::Mstate) {
        let op = arm::mstate::Op::from_code(code).ok_or(e::Error::Unsupported)?;
        return op.assemble(p, origin.ip, state, args).map(|pair| pair.0);
    }
    if matches!(family, Family::Cde) {
        let op = arm::cde::Op::from_code(code).ok_or(e::Error::Unsupported)?;
        return op.assemble(p, origin.ip, state, args).map(|pair| pair.0);
    }
    if matches!(family, Family::Mcp) {
        let op = arm::mcp::Op::from_code(code).ok_or(e::Error::Unsupported)?;
        return op.assemble(p, origin.ip, state, args).map(|pair| pair.0);
    }
    if matches!(family, Family::Mve) {
        let op = arm::mve::Op::from_code(code).ok_or(e::Error::Unsupported)?;
        return op.assemble(p, origin.ip, state, args).map(|pair| pair.0);
    }
    if matches!(family, Family::Loop) {
        let op = arm::loops::Op::from_code(code).ok_or(e::Error::Unsupported)?;
        return op.assemble(p, origin.ip, state, args).map(|pair| pair.0);
    }
    if matches!(family, Family::Control32) {
        arm::check_profile(p)?;
        let op = arm::control32::Op::from_code(p, code).ok_or(e::Error::Unsupported)?;
        return arm::control32::assemble(p, origin.ip, condition.try_into()?, state, op, args);
    }
    if matches!(family, Family::ThumbShift) {
        let op = arm::thumb_shift::Op::from_code(code).ok_or(e::Error::Unsupported)?;
        return arm::thumb_shift::assemble(p, origin.ip, state, op, args);
    }
    if matches!(family, Family::ThumbImm) {
        if p.mode != 16 {
            return Err(e::Error::Profile);
        }
        let op = arm::thumb_imm::Op::from_code(code).ok_or(e::Error::Unsupported)?;
        return arm::thumb_imm::assemble(p, origin.ip, state, op, args);
    }
    if matches!(family, Family::Status) {
        let op = arm::status::Op::from_code(p, code).ok_or(e::Error::Unsupported)?;
        return arm::status::assemble(p, origin.ip, condition.try_into()?, state, op, args);
    }
    if matches!(family, Family::Structure) {
        let op = arm::structure::Op::from_code(code)
            .filter(|f| f.code(p) == code)
            .ok_or(e::Error::Unsupported)?;
        if p.mode == 16 {
            return arm::structure::assemble_thumb(p, origin.ip, state, op, args);
        }
        if state != e::State::default() || condition != 14 {
            return Err(e::Error::Context);
        }
        return arm::structure::assemble(p, origin.ip, op, args);
    }
    if matches!(family, Family::Neon) {
        let op = neon::Op::from_code(code)
            .filter(|f| f.code(p) == code)
            .ok_or(e::Error::Unsupported)?;
        if p.mode == 16 {
            return neon::assemble_thumb(p, origin.ip, state, op, args);
        }
        if state != e::State::default() || condition != 14 {
            return Err(e::Error::Context);
        }
        return neon::assemble(p, origin.ip, op, args);
    }
    if matches!(family, Family::Coprocessor) {
        let op = arm::coprocessor::Op::from_code(p, code).ok_or(e::Error::Unsupported)?;
        return arm::coprocessor::assemble(p, origin.ip, condition.try_into()?, state, op, args);
    }
    if matches!(family, Family::Vfp) {
        let op = vfp::Op::from_code(code)
            .filter(|f| f.code(p) == code)
            .ok_or(e::Error::Unsupported)?;
        if p.mode == 16 {
            if condition != 14 {
                return Err(e::Error::Operand);
            }
            return vfp::assemble_thumb(p, origin.ip, state, op, args);
        }
        if state != e::State::default() {
            return Err(e::Error::Context);
        }
        return vfp::assemble(p, origin.ip, condition.try_into()?, op, args);
    }
    Op::all()
        .find(|f| f.code(p) == Some(code))
        .ok_or(e::Error::Unsupported)?
        .from_operands(p, origin.ip, condition, state, args)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_media_make(
    profile: Profile,
    origin: Cursor,
    code: u32,
    condition: u8,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        make(
            Family::Media,
            profile,
            origin,
            code,
            condition,
            args,
            count,
            out,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_vfp_make(
    profile: Profile,
    origin: Cursor,
    code: u32,
    condition: u8,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        make(
            Family::Vfp,
            profile,
            origin,
            code,
            condition,
            args,
            count,
            out,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_neon_make(
    profile: Profile,
    origin: Cursor,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(Family::Neon, profile, origin, code, 14, args, count, out) }
}

#[repr(C)]
pub struct ThumbImmForm {
    name: Name,
    code: u32,
    reserved: u32,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_thumb_imm_at(index: usize, out: *mut ThumbImmForm) -> i32 {
    if out.is_null() {
        return 15;
    }
    let Some(&(op, name)) = arm::thumb_imm::FORMS.get(index) else {
        return 16;
    };
    unsafe {
        out.write(ThumbImmForm {
            name: name.into(),
            code: op.code(),
            reserved: 0,
        })
    };
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_thumb_imm_make(
    profile: Profile,
    origin: Cursor,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        make(
            Family::ThumbImm,
            profile,
            origin,
            code,
            14,
            args,
            count,
            out,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_thumb_shift_at(index: usize, out: *mut ThumbImmForm) -> i32 {
    if out.is_null() {
        return 15;
    }
    let Some(&(op, name)) = arm::thumb_shift::FORMS.get(index) else {
        return 16;
    };
    unsafe {
        out.write(ThumbImmForm {
            name: name.into(),
            code: op.code(),
            reserved: 0,
        })
    };
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_thumb_shift_make(
    profile: Profile,
    origin: Cursor,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        make(
            Family::ThumbShift,
            profile,
            origin,
            code,
            14,
            args,
            count,
            out,
        )
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn make(
    family: Family,
    profile: Profile,
    origin: Cursor,
    code: u32,
    condition: u8,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    if out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (count != 0 && args.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        let mut operands = [e::Operand::None; 5];
        if count > operands.len() {
            return Err(e::Error::Operand);
        }
        for (slot, arg) in operands.iter_mut().zip(input(args, count)?) {
            let valid = match family {
                Family::Branch32 => matches!(arg.kind, 1 | 4),
                Family::Thumb16 => matches!(arg.kind, 1 | 2 | 4 | 5),
                Family::Cde => matches!(arg.kind, 1 | 2 | 7),
                Family::Control32 | Family::ThumbShift => matches!(arg.kind, 1 | 2),
                Family::Status => matches!(arg.kind, 1 | 2),
                Family::ThumbImm | Family::Loop => matches!(arg.kind, 1 | 2 | 4),
                Family::Structure | Family::Mve => matches!(arg.kind, 1 | 2 | 5),
                _ => matches!(arg.kind, 1 | 2 | 5 | 7),
            };
            if !valid {
                return Err(e::Error::Operand);
            }
            *slot = arg.import()?;
        }
        let i = build(
            family,
            profile.try_into()?,
            origin,
            code,
            condition,
            &operands[..count],
        )?;
        out.write(Instruction::export(i, origin)?);
        Ok(0)
    })
}

pub(super) fn checked(
    i: &e::Instruction<'_>,
    origin: Cursor,
) -> e::Result<e::Instruction<'static>> {
    if !i.available {
        return Err(e::Error::Profile);
    }
    let cc = if i.profile.mode == 32
        || i.code == arm::thumb16::Op::BCond.code()
        || i.code == arm::branch32::Op::BCondWide as u32
    {
        arm::condition(i).unwrap_or(14)
    } else {
        14
    };
    if arm::thumb_mem::Kind::of(i).is_some() {
        if arm::predicate_state(i)
            != (e::State {
                a: origin.a,
                b: origin.b,
            })
        {
            return Err(e::Error::Context);
        }
        return arm::thumb_mem::rebuild(i);
    }
    if let Some(built) = control::checked_address(i, origin, cc) {
        return built;
    }
    let family = if arm::branch32::Op::of(i).is_some() {
        Family::Branch32
    } else if arm::thumb16::Op::of(i).is_some() {
        Family::Thumb16
    } else if arm::mstate::Op::of(i).is_some() {
        Family::Mstate
    } else if arm::cde::Op::of(i).is_some() {
        Family::Cde
    } else if arm::mcp::Op::of(i).is_some() {
        Family::Mcp
    } else if arm::mve::Op::of(i).is_some() {
        Family::Mve
    } else if arm::loops::Op::of(i).is_some() {
        Family::Loop
    } else if arm::control32::Op::of(i).is_some() {
        Family::Control32
    } else if arm::structure::Op::of(i).is_some() {
        Family::Structure
    } else if arm::status::Op::of(i).is_some() {
        Family::Status
    } else if arm::thumb_shift::Op::of(i).is_some() {
        Family::ThumbShift
    } else if arm::thumb_imm::Op::of(i).is_some() {
        Family::ThumbImm
    } else if neon::Op::of(i).is_some() {
        Family::Neon
    } else if arm::coprocessor::Op::of(i).is_some() {
        Family::Coprocessor
    } else if vfp::Op::of(i).is_some() {
        Family::Vfp
    } else {
        Family::Media
    };
    let built = build(family, i.profile, origin, i.code, cc, i.operands())?;
    if built.operands != i.operands || built.modifiers != i.modifiers {
        return Err(e::Error::Operand);
    }
    Ok(built)
}
