//! M-profile vector register effects and typed construction.
use super::*;

#[repr(C)]
pub struct MveInfo {
    gpr_read: u16,
    gpr_written: u16,
    q_read: u8,
    q_written: u8,
    p0_read: u8,
    p0_written: u8,
    may_set_qc: u8,
    floating_point: u8,
    mask_before: u8,
    mask_after: u8,
    constrained: u8,
    element_bits: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mve_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(op) = arm::mve::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(op.example()?, Cursor::default())?) };
        Ok(0)
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mve_make(
    profile: Profile,
    origin: Cursor,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(Family::Mve, profile, origin, code, 14, args, count, out) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mve_query(view: *const Instruction, out: *mut MveInfo) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let op = arm::mve::Op::of(&i).ok_or(e::Error::Unsupported)?;
        let m = arm::mve::info(&i).ok_or(e::Error::Operand)?;
        out.write(MveInfo {
            gpr_read: m.gpr_read,
            gpr_written: m.gpr_written,
            q_read: m.q_read,
            q_written: m.q_written,
            p0_read: m.p0_read.into(),
            p0_written: m.p0_written.into(),
            may_set_qc: m.may_set_qc.into(),
            floating_point: m.floating_point.into(),
            mask_before: m.mask_before,
            mask_after: m.mask_after,
            constrained: m.constrained.into(),
            element_bits: op.element_bits(),
        });
        Ok(0)
    })
}
