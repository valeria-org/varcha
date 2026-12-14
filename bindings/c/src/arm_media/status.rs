//! A32 and T32 special register forms. Pass the execution profile with each key.
use super::*;
use arm::status::{self, Action, Register};

#[repr(C)]
pub struct StatusForm {
    name: Name,
    code: u32,
    register_id: u16,
    action: u8,
    bank: u8,
    selector: u8,
    mask: u8,
    requires_dsp: u8,
    requires_security: u8,
    requires_pacbti: u8,
    reserved: [u8; 3],
}

fn describe(p: e::Profile, op: status::Op) -> e::Result<StatusForm> {
    let (bank, selector) = match op.register() {
        Register::Current => (0, 0),
        Register::Saved => (1, 0),
        Register::Banked(n) => (2, n),
        Register::Mainline(n) => (3, n),
    };
    Ok(StatusForm {
        name: op.name().into(),
        code: op.code(p).ok_or(e::Error::Profile)?,
        register_id: op.id(),
        action: match op.action() {
            Action::Read => 0,
            Action::Write => 1,
            Action::Immediate => 2,
        },
        bank,
        selector,
        mask: op.mask(),
        requires_dsp: u8::from(op.requires_dsp()),
        requires_security: op.requires_security().into(),
        requires_pacbti: op.requires_pacbti().into(),
        reserved: [0; 3],
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_status_at(
    profile: Profile,
    index: usize,
    out: *mut StatusForm,
) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let p: e::Profile = profile.try_into()?;
        arm::check_profile(p)?;
        if p.mode == 64 {
            return Err(e::Error::Profile);
        }
        let Some(op) = status::forms(p).nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(describe(p, op)?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_status_query(
    view: *const Instruction,
    out: *mut StatusForm,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let op = status::Op::of(&i).ok_or(e::Error::Unsupported)?;
        out.write(describe(i.profile, op)?);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_status_make(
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
            Family::Status,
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
