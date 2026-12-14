//! ZA tile arithmetic, moves and transfers. Construction uses va_arm_sme_make.
use super::*;
use sme::{
    Orientation,
    tiles::{self as backend, Shape},
};

#[repr(C)]
pub struct Form {
    name: Name,
    code: u32,
    za_bits: u16,
    orientation: u8,
    count: u8,
    shape: u8,
    reserved: [u8; 7],
}

impl From<backend::Form> for Form {
    fn from(f: backend::Form) -> Self {
        Self {
            name: f.mnemonic().into(),
            code: f.code(),
            za_bits: f.za_bits(),
            orientation: match f.orientation() {
                Orientation::None => 0,
                Orientation::Horizontal => 1,
                Orientation::Vertical => 2,
            },
            count: f.count(),
            shape: match f.shape() {
                Shape::Add => 0,
                Shape::Load => 1,
                Shape::Store => 2,
                Shape::ToZa => 3,
                Shape::FromZa => 4,
            },
            reserved: [0; 7],
        }
    }
}

fn lookup(code: u32) -> e::Result<backend::Form> {
    backend::Form::from_code(code).ok_or(e::Error::Unsupported)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_tile_at(index: usize, out: *mut Form) -> i32 {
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
pub unsafe extern "C" fn va_arm_sme_tile_from_code(code: u32, out: *mut Form) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        unsafe { out.write(lookup(code)?.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_tile_query(view: *const Instruction, out: *mut Form) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let f = backend::Form::of(&i).ok_or(e::Error::Unsupported)?;
        out.write(f.into());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_tile_select(
    name: Name,
    za_bits: u16,
    orientation: u8,
    count: u8,
    shape: u8,
    out: *mut Form,
) -> i32 {
    if out.is_null() || (name.len != 0 && name.data.is_null()) {
        return 15;
    }
    guard(|| {
        let mnemonic = std::str::from_utf8(unsafe { input(name.data, name.len)? })
            .map_err(|_| e::Error::Operand)?;
        let orientation = match orientation {
            0 => Orientation::None,
            1 => Orientation::Horizontal,
            2 => Orientation::Vertical,
            _ => return Err(e::Error::Operand),
        };
        let shape = match shape {
            0 => Shape::Add,
            1 => Shape::Load,
            2 => Shape::Store,
            3 => Shape::ToZa,
            4 => Shape::FromZa,
            _ => return Err(e::Error::Operand),
        };
        let f = backend::Form::select(mnemonic, za_bits, orientation, count, shape)
            .ok_or(e::Error::Unsupported)?;
        unsafe { out.write(f.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_tile_example(code: u32, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let example = lookup(code)?.example()?;
        unsafe { out.write(Instruction::export(example, Cursor::default())?) };
        Ok(0)
    })
}
