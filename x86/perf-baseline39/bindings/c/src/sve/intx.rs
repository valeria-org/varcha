//! Operand-complete integer forms for use with va_arm_sve_make.
use super::*;
use sve::intx;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_intx_select(
    name: Name,
    destination_bits: u16,
    source_bits: u16,
    indexed: u8,
    code: *mut u32,
) -> i32 {
    if code.is_null() || (name.len != 0 && name.data.is_null()) {
        return 15;
    }
    guard(|| {
        if indexed > 1 {
            return Err(e::Error::Operand);
        }
        let name = std::str::from_utf8(unsafe { input(name.data, name.len)? })
            .map_err(|_| e::Error::Operand)?;
        let form = intx::Integer::named(name, destination_bits, source_bits, indexed != 0)
            .ok_or(e::Error::Unsupported)?;
        unsafe { code.write(form.code()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_intx_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(form) = intx::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(form.example()?, Cursor::default())?) };
        Ok(0)
    })
}
