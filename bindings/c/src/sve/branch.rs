//! A64 branch catalog and typed comparison aliases.
use super::*;
use e::arm::branch64;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_select(
    profile: Profile,
    ip: u64,
    name: Name,
    condition: i32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    if out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (name.len != 0 && name.data.is_null())
        || (count != 0 && args.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        let cc = match condition {
            -1 => None,
            0..=15 => Some(condition as u8),
            _ => return Err(e::Error::Operand),
        };
        let mut operands = [e::Operand::None; 5];
        if count > operands.len() {
            return Err(e::Error::Operand);
        }
        let text =
            std::str::from_utf8(input(name.data, name.len)?).map_err(|_| e::Error::Operand)?;
        for (slot, arg) in operands.iter_mut().zip(input(args, count)?) {
            if !matches!(arg.kind, 1..=5 | 7) {
                return Err(e::Error::Operand);
            }
            *slot = arg.import()?;
        }
        let i = e::arm::select(profile.try_into()?, ip, text, &operands[..count], cc)?;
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

#[repr(C)]
pub struct Form {
    name: Name,
    feature: u64,
    code: u32,
    uses_condition: u8,
    compare_bits: u8,
    reserved: [u8; 2],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_branch64_at(index: usize, out: *mut Form) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let Some(form) = branch64::forms().nth(index) else {
            return Ok(16);
        };
        unsafe {
            out.write(Form {
                name: form.name().into(),
                feature: form.feature(),
                code: form.code(),
                uses_condition: form.uses_condition() as u8,
                compare_bits: form.compare_bits().unwrap_or_default(),
                reserved: [0; 2],
            })
        };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_branch64_make(
    profile: Profile,
    ip: u64,
    code: u32,
    condition: i32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    let cc = match condition {
        -1 => None,
        0..=15 => Some(condition as u8),
        _ => return status(e::Error::Operand),
    };
    unsafe { make(profile, ip, code, args, count, out, Family::Branch(cc)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_compare_branch(
    profile: Profile,
    ip: u64,
    name: Name,
    lhs: u16,
    rhs: Operand,
    target: u64,
    out: *mut Instruction,
) -> i32 {
    if out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (name.len != 0 && name.data.is_null())
    {
        return 15;
    }
    guard(|| {
        if !matches!(rhs.kind, 1..=3) {
            return Err(e::Error::Operand);
        }
        let text = std::str::from_utf8(unsafe { input(name.data, name.len)? })
            .map_err(|_| e::Error::Operand)?;
        let i = branch64::compare(
            profile.try_into()?,
            ip,
            text,
            lhs,
            unsafe { rhs.import()? },
            target,
        )?;
        unsafe {
            out.write(Instruction::export(
                i,
                Cursor {
                    ip,
                    ..Cursor::default()
                },
            )?)
        };
        Ok(0)
    })
}
