//! Exact SVE permutation / mask operand grammar. Use va_arm_sve_make
//! to build from a selected code and explicit operands.
use super::*;
use sve::perm::{self, Perm, Shape};

#[repr(C)]
pub struct PermInfo {
    alternative_extensions: u64,
    element_bits: u16,
    minimum_vl_bits: u16,
    shape: u8,
    reserved: [u8; 3],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_perm_info(code: u32, out: *mut PermInfo) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let f = Perm::from_code(code).ok_or(e::Error::Unsupported)?;
        unsafe {
            out.write(PermInfo {
                alternative_extensions: f.alternative_extensions(),
                element_bits: f.element_bits(),
                minimum_vl_bits: f.minimum_vl_bits(),
                shape: f.shape() as u8,
                reserved: [0; 3],
            })
        };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_perm_select(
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
            0 => Shape::Plain,
            1 => Shape::Sxtw,
            2 => Shape::Uxtw,
            3 => Shape::Destructive,
            4 => Shape::Constructive,
            5 => Shape::TablePair,
            6 => Shape::ToPredicate,
            7 => Shape::ToVector,
            _ => return Err(e::Error::Operand),
        };
        let f = Perm::select(name, element_bits, shape).ok_or(e::Error::Unsupported)?;
        unsafe { code.write(f.code()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_perm_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(f) = perm::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(f.example()?, Cursor::default())?) };
        Ok(0)
    })
}
