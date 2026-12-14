//! Explicit x86 forms whose options are not ordinary mnemonic modifiers.
use super::*;

unsafe fn checked(
    profile: Profile,
    out: *mut Instruction,
    make: impl FnOnce(e::Profile) -> e::Result<e::Instruction<'static>>,
) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let i = make(profile.try_into()?)?;
        let result = Instruction::export(i, Cursor::default())?;
        unsafe { out.write(result) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_push_flags(p: Profile, bits: u8, out: *mut Instruction) -> i32 {
    unsafe { checked(p, out, |p| e::x86::push_flags(p, bits)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_pop_flags(p: Profile, bits: u8, out: *mut Instruction) -> i32 {
    unsafe { checked(p, out, |p| e::x86::pop_flags(p, bits)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_retf(
    p: Profile,
    bits: u8,
    release: *const u16,
    out: *mut Instruction,
) -> i32 {
    unsafe { checked(p, out, |p| e::x86::retf(p, bits, release.as_ref().copied())) }
}

fn reg_or_mem(v: &Operand) -> e::Result<e::Operand<'_>> {
    if !(v.kind == 1 || v.kind == 5 && v.has_target <= 1) {
        return Err(e::Error::Operand);
    }
    // No byte spans are accepted, so import cannot read an operand buffer.
    unsafe { v.import() }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_mov_moffs(
    p: Profile,
    address_bits: u8,
    dst: *const Operand,
    src: *const Operand,
    out: *mut Instruction,
) -> i32 {
    if dst.is_null() || src.is_null() {
        return 15;
    }
    unsafe {
        checked(p, out, |p| {
            e::x86::mov_moffs(p, reg_or_mem(&*dst)?, reg_or_mem(&*src)?, address_bits)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_reserved_nop(
    p: Profile,
    byte: u8,
    dst: *const Operand,
    src: *const Operand,
    out: *mut Instruction,
) -> i32 {
    if dst.is_null() || src.is_null() {
        return 15;
    }
    unsafe {
        checked(p, out, |p| {
            let e::Operand::Reg(id) = reg_or_mem(&*src)? else {
                return Err(e::Error::Operand);
            };
            e::x86::reserved_nop(p, byte, reg_or_mem(&*dst)?, e::x86::Register::from_id(id)?)
        })
    }
}
