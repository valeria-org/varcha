//! A64 scalar effects for the original bytes or a checked byte-free template.
use super::*;
use e::arm::scalar64;

#[repr(C)]
pub struct ArmScalar64Info {
    link: u64,
    effects: Effects,
    w_read: u32,
    x_read: u32,
    w_written: u32,
    x_written: u32,
    implicit_x_written: u32,
    gpr_read: u32,
    gpr_written: u32,
    flow: u8,
    has_link: u8,
    pc_relative: u8,
    pc_read: u8,
    condition_known: u8,
    condition_passed: u8,
    reserved: [u8; 2],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_scalar64_query(
    view: *const Instruction,
    nzcv: i32,
    out: *mut ArmScalar64Info,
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
        let f = if nzcv == -1 {
            scalar64::info(&i)
        } else {
            scalar64::info_with_nzcv(&i, nzcv as u8)
        }
        .ok_or(e::Error::Unsupported)?;
        out.write(ArmScalar64Info {
            link: f.link.unwrap_or(0),
            effects: f.effects.into(),
            w_read: f.w_read,
            x_read: f.x_read,
            w_written: f.w_written,
            x_written: f.x_written,
            implicit_x_written: f.implicit_x_written(),
            gpr_read: f.gpr_read(),
            gpr_written: f.gpr_written(),
            flow: f.flow as u8,
            has_link: f.link.is_some().into(),
            pc_relative: f.pc_relative.into(),
            pc_read: f.pc_read().into(),
            condition_known: f.condition_passed.is_some().into(),
            condition_passed: f.condition_passed.unwrap_or(false).into(),
            reserved: [0; 2],
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_condition_holds(condition: u32, nzcv: u32, out: *mut u8) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let condition = u8::try_from(condition).map_err(|_| e::Error::Range)?;
        let nzcv = u8::try_from(nzcv).map_err(|_| e::Error::Range)?;
        let value = scalar64::condition_holds(condition, nzcv).ok_or(e::Error::Range)?;
        unsafe { out.write(value.into()) };
        Ok(0)
    })
}

/// Condition field 0..15 of a conditional A64 instruction such as B.cond,
/// CSEL, CCMP or FCSEL. Unsupported for unconditional forms.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_condition(view: *const Instruction, out: *mut u32) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let v = &*view;
        if v.profile.target != e::Target::Arm as u16 || v.profile.mode != 64 {
            return Err(e::Error::Unsupported);
        }
        let cc = e::arm::condition(&v.original()?).ok_or(e::Error::Unsupported)?;
        out.write(cc.into());
        Ok(0)
    })
}
