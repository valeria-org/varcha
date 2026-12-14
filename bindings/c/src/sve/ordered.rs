//! Ordered A64 transfers introduced with FEAT_LRCPC3 and FEAT_LSCP.
use super::*;
use e::arm::ordered;

#[repr(C)]
pub struct Info {
    gpr_read: u32,
    gpr_written: u32,
    vector_read: u32,
    vector_written: u32,
    order: u8,
    effective_order: u8,
    element_bits: u8,
    elements: u8,
    writeback: u8,
    constrained: u8,
    tagchecked: u8,
    reserved: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_ordered_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(form) = ordered::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(form.example(), Cursor::default())?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_ordered_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(profile, ip, code, args, count, out, Family::Ordered) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_ordered_query(view: *const Instruction, out: *mut Info) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let m = ordered::info(&i).ok_or(e::Error::Unsupported)?;
        out.write(Info {
            gpr_read: m.gpr_read,
            gpr_written: m.gpr_written,
            vector_read: m.vector_read,
            vector_written: m.vector_written,
            order: m.order as u8,
            effective_order: m.effective_order as u8,
            element_bits: m.element_bits,
            elements: m.elements,
            writeback: m.writeback.into(),
            constrained: m.constrained.into(),
            tagchecked: m.tagchecked.into(),
            reserved: 0,
        });
        Ok(0)
    })
}
