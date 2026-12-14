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
    unsafe {
        select(
            profile,
            ip,
            name,
            condition,
            args,
            count,
            Ok(e::arm::Addressing::Plain),
            out,
        )
    }
}

/// Base update and index choice for `va_arm_select_with`.
#[repr(C)]
pub struct Addressing {
    kind: u8,
    extend: u8,
    shifted: u8,
    reserved: u8,
}

impl TryFrom<Addressing> for e::arm::Addressing {
    type Error = e::Error;
    fn try_from(a: Addressing) -> e::Result<Self> {
        use e::arm::load::Extend;
        Ok(match (a.kind, a.extend, a.shifted, a.reserved) {
            (0, 0, 0, 0) => Self::Plain,
            (1, 0, 0, 0) => Self::PreIndex,
            (2, 0, 0, 0) => Self::PostIndex,
            (3, extend, shifted @ 0..=1, 0) => Self::Index(
                match extend {
                    2 => Extend::Uxtw,
                    3 => Extend::Lsl,
                    6 => Extend::Sxtw,
                    7 => Extend::Sxtx,
                    _ => return Err(e::Error::Operand),
                },
                shifted != 0,
            ),
            _ => return Err(e::Error::Operand),
        })
    }
}

/// Select like `va_arm_select` with explicit writeback or index addressing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_select_with(
    profile: Profile,
    ip: u64,
    name: Name,
    condition: i32,
    args: *const Operand,
    count: usize,
    addressing: Addressing,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        select(
            profile,
            ip,
            name,
            condition,
            args,
            count,
            addressing.try_into(),
            out,
        )
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn select(
    profile: Profile,
    ip: u64,
    name: Name,
    condition: i32,
    args: *const Operand,
    count: usize,
    addressing: e::Result<e::arm::Addressing>,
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
        let i = e::arm::select_with(
            profile.try_into()?,
            ip,
            text,
            &operands[..count],
            cc,
            addressing?,
        )?;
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
    options: u64,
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
        unsafe { out.write(form.into()) };
        Ok(0)
    })
}

impl From<branch64::Form> for Form {
    fn from(form: branch64::Form) -> Self {
        Self {
            name: form.mnemonic().into(),
            options: form.options(),
            code: form.code(),
            uses_condition: form.uses_condition() as u8,
            compare_bits: form.compare_bits().unwrap_or_default(),
            reserved: [0; 2],
        }
    }
}

/// Catalog entry of a branch form ID, as `branch64::Form::of` reports it
/// for a decoded A64 instruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_branch64_from_code(code: u32, out: *mut Form) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let form = branch64::Form::from_code(code).ok_or(e::Error::Unsupported)?;
        unsafe { out.write(form.into()) };
        Ok(0)
    })
}

/// An editable example of a branch form at IP zero, with the form's feature.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_branch64_example(code: u32, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| unsafe {
        let form = branch64::Form::from_code(code).ok_or(e::Error::Unsupported)?;
        out.write(arm_mixed::export(form.example()?)?);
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
