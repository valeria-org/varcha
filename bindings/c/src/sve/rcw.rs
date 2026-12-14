//! A64 Read-Check-Write transfers. Share the public operation and order
//! numbering with va_arm_atomic_info.
use super::*;
use e::arm::{atomic, rcw};

#[repr(C)]
pub struct Info {
    extensions: u64,
    gpr_read: u32,
    gpr_written: u32,
    operation: u8,
    order: u8,
    effective_order: u8,
    element_bits: u8,
    elements: u8,
    conditional_write: u8,
    constrained: u8,
    tagchecked: u8,
    soft: u8,
    reserved: [u8; 7],
}

impl From<rcw::Info> for Info {
    fn from(m: rcw::Info) -> Self {
        let operation = match m.form.operation {
            rcw::Operation::CompareSwap => atomic::Operation::CompareSwap,
            rcw::Operation::Swap => atomic::Operation::Swap,
            rcw::Operation::Set => atomic::Operation::Set,
            rcw::Operation::Clear => atomic::Operation::Clear,
        };
        Self {
            extensions: m.extensions,
            gpr_read: m.gpr_read,
            gpr_written: m.gpr_written,
            operation: operation as u8,
            order: m.form.order as u8,
            effective_order: m.effective_order as u8,
            element_bits: m.element_bits,
            elements: m.elements,
            conditional_write: m.conditional_write.into(),
            constrained: m.constrained.into(),
            tagchecked: m.tagchecked.into(),
            soft: m.form.soft.into(),
            reserved: [0; 7],
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_rcw_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(form) = rcw::forms().nth(index) else {
            return Ok(16);
        };
        let p = e::arm::A64.with_extensions(form.extensions());
        let i = form.assemble(p, 0, 0, 2, 4)?;
        unsafe { out.write(Instruction::export(i, Cursor::default())?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_rcw_registers(
    profile: Profile,
    ip: u64,
    code: u32,
    first: u8,
    second: u8,
    base: u8,
    out: *mut Instruction,
) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let form = rcw::Form::from_code(code).ok_or(e::Error::Unsupported)?;
        let i = form.assemble(profile.try_into()?, ip, first, second, base)?;
        unsafe {
            out.write(Instruction::export(
                i,
                Cursor {
                    ip,
                    ..Cursor::default()
                },
            )?)
        };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_rcw_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(profile, ip, code, args, count, out, Family::Rcw) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_rcw_query(view: *const Instruction, out: *mut Info) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let info = rcw::info(&i).ok_or(e::Error::Unsupported)?;
        out.write(info.into());
        Ok(0)
    })
}
