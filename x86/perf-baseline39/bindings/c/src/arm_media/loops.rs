//! Armv8.1-M Low Overhead Branch construction and deferred effects.
use super::*;

#[repr(C)]
pub struct LoopInfo {
    gpr_read: u16,
    gpr_written: u16,
    conditional_gpr_write: u16,
    cache: u8,
    cache_read: u8,
    ltpsize_read: u8,
    ltpsize_write: u8,
    conditional_ltpsize_write: u8,
    link_bytes: u8,
    set_bti: u8,
    constrained: u8,
    element_bits: u8,
    needs_mve: u8,
    allows_it: u8,
    reserved: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_loop_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(&op) = arm::loops::forms().get(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(op.example()?, Cursor::default())?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_loop_make(
    profile: Profile,
    origin: Cursor,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(Family::Loop, profile, origin, code, 14, args, count, out) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_loop_query(view: *const Instruction, out: *mut LoopInfo) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).import()?;
        let op = arm::loops::Op::of(&i).ok_or(e::Error::Unsupported)?;
        if i.available {
            checked(&i, (*view).origin)?;
        } else {
            // Structural cases have no checked construction. Accept only the
            // original assignment, without losing the constraint diagnostic.
            let decoded = (*view).original()?;
            if decoded.available
                || decoded.code != i.code
                || decoded.modifiers != i.modifiers
                || decoded.operands != i.operands
                || decoded.bytes.len() != i.bytes.len()
            {
                return Err(e::Error::Operand);
            }
        }
        let m = arm::loops::info(&i).ok_or(e::Error::Operand)?;
        out.write(LoopInfo {
            gpr_read: m.gpr_read,
            gpr_written: m.gpr_written,
            conditional_gpr_write: m.conditional_gpr_write,
            cache: m.cache as u8,
            cache_read: m.cache_read.into(),
            ltpsize_read: m.ltpsize_read.into(),
            ltpsize_write: m.ltpsize_write.unwrap_or(255),
            conditional_ltpsize_write: m.conditional_ltpsize_write.into(),
            link_bytes: m.link_bytes,
            set_bti: m.set_bti.into(),
            constrained: m.constrained.into(),
            element_bits: op.element_bits(),
            needs_mve: op.needs_mve().into(),
            allows_it: op.predicable().into(),
            reserved: 0,
        });
        Ok(0)
    })
}
