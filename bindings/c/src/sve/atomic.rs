//! A64 integer atomics, ordered and exclusive transfers.
use super::*;
use e::arm::atomic;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_atomic_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(form) = atomic::forms().nth(index) else {
            return Ok(16);
        };
        let i = Instruction::export(form.example()?, Cursor::default())?;
        unsafe { out.write(i) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_atomic_select(
    operation: u8,
    order: u8,
    element_bits: u8,
    elements: u8,
    code: *mut u32,
) -> i32 {
    if code.is_null() {
        return 15;
    }
    guard(|| {
        let form = atomic::forms()
            .find(|f| {
                f.operation as u8 == operation
                    && f.order as u8 == order
                    && f.element_bits() == element_bits
                    && f.elements() == elements
            })
            .ok_or(e::Error::Operand)?;
        let value = form.code()?;
        unsafe { code.write(value) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_atomic_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(profile, ip, code, args, count, out, Family::Atomic) }
}
