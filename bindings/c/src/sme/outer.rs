//! A64 ZA outer products. Register operands are indices within their banks.
use super::*;
use sme::outer as backend;

#[repr(C)]
pub struct Form {
    name: Name,
    options: u64,
    extensions: u64,
    code: u32,
    tile_bits: u16,
    source_bits: u16,
    layout: u8,
    left_count: u8,
    right_count: u8,
    reserved: [u8; 5],
}
impl From<backend::Form> for Form {
    fn from(f: backend::Form) -> Self {
        Self {
            name: f.mnemonic.into(),
            options: f.options,
            extensions: f.extensions,
            code: f.op.code(),
            tile_bits: f.tile_bits,
            source_bits: f.source_bits,
            layout: f.layout as u8,
            left_count: f.left_count,
            right_count: f.right_count,
            reserved: [0; 5],
        }
    }
}

#[repr(C)]
pub struct Args {
    layout: u8,
    za: u8,
    zn: u8,
    zm: u8,
    pn: u8,
    pm: u8,
    zk: u8,
    index: u8,
}
impl Args {
    fn control(&self, layout: backend::Layout) -> e::Result<backend::Control> {
        use backend::{Control, Layout};
        if self.layout != layout as u8 {
            return Err(e::Error::Operand);
        }
        let no_predicates = self.pn == 0 && self.pm == 0;
        let no_control = self.zk == 0 && self.index == 0;
        match layout {
            Layout::Predicated if no_control => Ok(Control::Predicated {
                pn: self.pn,
                pm: self.pm,
            }),
            Layout::Quarter if no_predicates && no_control => Ok(Control::Quarter),
            Layout::Sparse if no_predicates => Ok(Control::Sparse {
                zk: self.zk,
                index: self.index,
            }),
            _ => Err(e::Error::Operand),
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_outer_at(index: usize, out: *mut Form) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let Some(form) = backend::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(form.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_outer_from_code(code: u32, out: *mut Form) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let f = backend::Form::from_code(code).ok_or(e::Error::Unsupported)?;
        unsafe { out.write(f.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_outer_query(view: *const Instruction, out: *mut Form) -> i32 {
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
pub unsafe extern "C" fn va_arm_sme_outer_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: Args,
    out: *mut Instruction,
) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let f = backend::Form::from_code(code).ok_or(e::Error::Unsupported)?;
        let i = f.assemble(
            profile.try_into()?,
            ip,
            args.za,
            args.zn,
            args.zm,
            args.control(f.layout)?,
        )?;
        let origin = Cursor {
            ip,
            ..Cursor::default()
        };
        unsafe { out.write(Instruction::export(i, origin)?) };
        Ok(0)
    })
}
