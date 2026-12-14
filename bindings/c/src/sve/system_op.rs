//! Named A64 system operations share the existing generic instruction layout.
use super::*;
use e::arm::system::{Operation, operations};

#[repr(C)]
pub struct Form {
    name: Name,
    option: Name,
    code: u32,
    arguments: u8,
    nxs: u8,
    reserved: u16,
}
impl From<Operation> for Form {
    fn from(op: Operation) -> Self {
        Self {
            name: op.mnemonic().into(),
            option: op.option().into(),
            code: op.code(),
            arguments: op.arguments() as u8,
            nxs: op.nxs().into(),
            reserved: 0,
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_system_op_at(index: usize, out: *mut Form) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let Some(op) = operations().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(op.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_system_op_query(view: *const Instruction, out: *mut Form) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let original = (*view).original()?;
        let op = Operation::of(&original).ok_or(e::Error::Unsupported)?;
        out.write(op.into());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_system_op_make(
    profile: Profile,
    ip: u64,
    code: u32,
    rt: u8,
    out: *mut Instruction,
) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let op = Operation::from_code(code).ok_or(e::Error::Unsupported)?;
        let i = op.assemble(profile.try_into()?, ip, rt)?;
        let origin = Cursor {
            ip,
            ..Cursor::default()
        };
        unsafe { out.write(Instruction::export(i, origin)?) };
        Ok(0)
    })
}
