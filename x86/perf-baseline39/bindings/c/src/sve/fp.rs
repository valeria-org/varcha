//! SVE floating-point form discovery and numeric fields.
use super::*;
use sve::fp as backend;

#[repr(C)]
pub struct Form {
    name: Name,
    feature: u64,
    extensions: u64,
    streaming_feature: u64,
    streaming_extensions: u64,
    code: u32,
    element_bits: [u16; 5],
    fields: [u8; 5],
    policy: u8,
    reads: u8,
    writes: u8,
    lanes: u8,
    reads_fpmr: u8,
}
impl From<backend::Form> for Form {
    fn from(f: backend::Form) -> Self {
        let d = f.describe();
        Self {
            name: d.mnemonic.into(),
            feature: d.feature,
            extensions: d.extensions,
            streaming_feature: d.streaming_feature,
            streaming_extensions: d.streaming_extensions,
            code: f.code(),
            element_bits: d.element_bits,
            fields: d.fields.map(|a| a as u8),
            policy: d.policy as u8,
            reads: d.reads,
            writes: d.writes,
            lanes: d.lanes,
            reads_fpmr: d.reads_fpmr as u8,
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_fp_at(index: usize, out: *mut Form) -> i32 {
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
pub unsafe extern "C" fn va_arm_sve_fp_from_code(code: u32, out: *mut Form) -> i32 {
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
pub unsafe extern "C" fn va_arm_sve_fp_query(view: *const Instruction, out: *mut Form) -> i32 {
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
pub unsafe extern "C" fn va_arm_sve_fp_make(
    profile: Profile,
    ip: u64,
    code: u32,
    values: *const u64,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    if out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (count != 0 && values.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        if count > 5 {
            return Err(e::Error::Operand);
        }
        let f = backend::Form::from_code(code).ok_or(e::Error::Unsupported)?;
        let i = f.assemble(profile.try_into()?, ip, input(values, count)?)?;
        out.write(Instruction::export(
            i,
            Cursor {
                ip,
                ..Cursor::default()
            },
        )?);
        Ok(0)
    })
}
