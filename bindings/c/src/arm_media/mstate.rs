//! Thumb M-profile status and context forms.
use super::*;

#[repr(C)]
pub struct MstateInfo {
    s_read: u32,
    s_written: u32,
    fpscr_read: u32,
    fpscr_written: u32,
    vpr_read: u32,
    vpr_written: u32,
    gpr_read: u16,
    gpr_written: u16,
    memory_bytes: u16,
    selector: u8,
    sfpa_read: u8,
    sfpa_written: u8,
    fpdscr_ns_read: u8,
    memory_read: u8,
    memory_written: u8,
    secure_only: u8,
    privileged: u8,
    requires_v81: u8,
    context_dependent: u8,
    inactive_nop: u8,
    constrained: u8,
    reserved: [u8; 2],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mstate_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(op) = arm::mstate::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(op.example()?, Cursor::default())?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mstate_make(
    profile: Profile,
    origin: Cursor,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(Family::Mstate, profile, origin, code, 14, args, count, out) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mstate_query(
    view: *const Instruction,
    out: *mut MstateInfo,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let x = arm::mstate::info(&i).ok_or(e::Error::Unsupported)?;
        out.write(MstateInfo {
            s_read: x.s_read,
            s_written: x.s_written,
            fpscr_read: x.fpscr_read,
            fpscr_written: x.fpscr_written,
            vpr_read: x.vpr_read,
            vpr_written: x.vpr_written,
            gpr_read: x.gpr_read,
            gpr_written: x.gpr_written,
            memory_bytes: x.memory_bytes,
            selector: x.register.map_or(0, |r| r as u8),
            sfpa_read: x.sfpa_read.into(),
            sfpa_written: x.sfpa_written.into(),
            fpdscr_ns_read: x.fpdscr_ns_read.into(),
            memory_read: x.memory_read.into(),
            memory_written: x.memory_written.into(),
            secure_only: x.secure_only.into(),
            privileged: x.privileged.into(),
            requires_v81: x.requires_v81.into(),
            context_dependent: x.context_dependent.into(),
            inactive_nop: x.inactive_nop.into(),
            constrained: x.constrained.into(),
            reserved: [0; 2],
        });
        Ok(0)
    })
}
