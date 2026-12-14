//! Exact SVE predicated arithmetic form selection. All operands and
//! availability are validated by the same SVE assembly entry point.
use super::*;
use sve::predicated::{self, Arithmetic, Shape};

#[repr(C)]
pub struct ArithmeticInfo {
    element_bits: u16,
    shape: u8,
    policy: u8,
    tied: u8,
    reserved: [u8; 3],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_arithmetic_info(code: u32, out: *mut ArithmeticInfo) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let form = Arithmetic::from_code(code).ok_or(e::Error::Unsupported)?;
        let shape = match form.shape() {
            Shape::Tied => 0,
            Shape::Wide => 1,
            Shape::Immediate => 2,
            Shape::Multiply => 3,
            Shape::Independent => 4,
        };
        let info = ArithmeticInfo {
            element_bits: form.element_bits(),
            shape,
            policy: form.policy() as u8,
            tied: u8::from(form.tied()),
            reserved: [0; 3],
        };
        unsafe { out.write(info) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_arithmetic_select(
    name: Name,
    element_bits: u16,
    shape: u8,
    code: *mut u32,
) -> i32 {
    if code.is_null() || (name.len != 0 && name.data.is_null()) {
        return 15;
    }
    guard(|| {
        let name = std::str::from_utf8(unsafe { input(name.data, name.len)? })
            .map_err(|_| e::Error::Operand)?;
        let shape = match shape {
            0 => Shape::Tied,
            1 => Shape::Wide,
            2 => Shape::Immediate,
            3 => Shape::Multiply,
            4 => Shape::Independent,
            _ => return Err(e::Error::Operand),
        };
        let form = Arithmetic::select(name, element_bits, shape).ok_or(e::Error::Unsupported)?;
        unsafe { code.write(form.code()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_arithmetic_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(form) = predicated::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(form.example()?, Cursor::default())?) };
        Ok(0)
    })
}
