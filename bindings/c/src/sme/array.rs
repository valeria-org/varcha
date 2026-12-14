//! Discovery of A64 grouped ZA arithmetic. Construction uses va_arm_sme_make.
use super::*;
use sme::array::{self as backend, Arithmetic, Shape};

#[repr(C)]
pub struct Form {
    name: Name,
    code: u32,
    za_bits: u16,
    source_bits: u16,
    vgx: u8,
    shape: u8,
    slices: u8,
    left_count: u8,
    right_count: u8,
    lanes: u8,
    left_aligned: u8,
    reserved: u8,
}

impl From<Arithmetic> for Form {
    fn from(f: Arithmetic) -> Self {
        Self {
            name: f.mnemonic().into(),
            code: f.code(),
            za_bits: f.za_bits(),
            source_bits: f.source_bits(),
            vgx: f.vgx(),
            shape: match f.shape() {
                Shape::Unary => 0,
                Shape::Vector => 1,
                Shape::Group => 2,
                Shape::Indexed => 3,
            },
            slices: f.slices(),
            left_count: f.left_count(),
            right_count: f.right_count(),
            lanes: f.lanes(),
            left_aligned: f.left_aligned().into(),
            reserved: 0,
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_array_at(index: usize, out: *mut Form) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let Some(f) = backend::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(f.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_array_from_code(code: u32, out: *mut Form) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let f = Arithmetic::from_code(code).ok_or(e::Error::Unsupported)?;
        unsafe { out.write(f.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_array_query(view: *const Instruction, out: *mut Form) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let f = Arithmetic::of(&i).ok_or(e::Error::Unsupported)?;
        out.write(f.into());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_array_select(
    name: Name,
    za_bits: u16,
    source_bits: u16,
    vgx: u8,
    shape: u8,
    out: *mut Form,
) -> i32 {
    if out.is_null() || (name.len != 0 && name.data.is_null()) {
        return 15;
    }
    guard(|| {
        let mnemonic = std::str::from_utf8(unsafe { input(name.data, name.len)? })
            .map_err(|_| e::Error::Operand)?;
        let shape = match shape {
            0 => Shape::Unary,
            1 => Shape::Vector,
            2 => Shape::Group,
            3 => Shape::Indexed,
            _ => return Err(e::Error::Operand),
        };
        let f = Arithmetic::select(mnemonic, za_bits, source_bits, vgx, shape)
            .ok_or(e::Error::Unsupported)?;
        unsafe { out.write(f.into()) };
        Ok(0)
    })
}
