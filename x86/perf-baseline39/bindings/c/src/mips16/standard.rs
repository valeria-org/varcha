//! Standard and microMIPS. Share the ABI operand boundary with MIPS16e.
use super::*;
use mips::standard::{Bank, PcRelative, register};

pub(crate) unsafe fn checked(view: &Instruction) -> e::Result<e::Instruction<'static>> {
    if view.origin.a != 0 || view.origin.b != 0 {
        return Err(e::Error::Context);
    }
    let n = view
        .operands
        .iter()
        .position(|op| op.kind == 0)
        .unwrap_or(view.operands.len());
    if view.available != 1 || view.operands[n..].iter().any(|op| op.kind != 0) {
        return Err(e::Error::Operand);
    }
    let mut ops = [e::Operand::None; 4];
    let profile: e::Profile = view.profile.try_into()?;
    let make = if profile.options & mips::MICROMIPS != 0 {
        mips::micro::from_code
    } else {
        mips::standard_from_code
    };
    let i = make(profile, view.origin.ip, view.code, unsafe {
        args(view.operands.as_ptr(), n, &mut ops)?
    })?;
    if i.modifiers != view.modifiers {
        return Err(e::Error::Operand);
    }
    Ok(i)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_standard_make(
    profile: Profile,
    ip: u64,
    code: u32,
    operands: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    if count != 0 && operands.is_null() {
        return 15;
    }
    unsafe {
        build(out, || {
            mips::standard_from_code(
                profile.try_into()?,
                ip,
                code,
                args(operands, count, &mut [e::Operand::None; 4])?,
            )
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_pc_relative(
    profile: Profile,
    ip: u64,
    code: u32,
    rt: u8,
    target: u64,
    out: *mut Instruction,
) -> i32 {
    use PcRelative::*;
    unsafe {
        build(out, || {
            let form = [Addiupc, Lwpc, Lwupc, Ldpc, Auipc, Aluipc]
                .into_iter()
                .find(|f| *f as u32 == code)
                .ok_or(e::Error::Operand)?;
            form.build(profile.try_into()?, ip, rt, target)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_bank_id(bank: u16, index: u8, out: *mut u16) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let (b, 0) = register(bank).ok_or(e::Error::Operand)? else {
            return Err(e::Error::Operand);
        };
        let id = Bank::id(b, index)?;
        unsafe { out.write(id) };
        Ok(0)
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_bank_register(id: u16, bank: *mut u16, index: *mut u8) -> i32 {
    if bank.is_null() || index.is_null() {
        return 15;
    }
    guard(|| {
        let (b, r) = register(id).ok_or(e::Error::Operand)?;
        unsafe {
            bank.write(b as u16);
            index.write(r);
        }
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_micro_make(
    profile: Profile,
    ip: u64,
    code: u32,
    operands: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    if count != 0 && operands.is_null() {
        return 15;
    }
    unsafe {
        build(out, || {
            mips::micro::from_code(
                profile.try_into()?,
                ip,
                code,
                args(operands, count, &mut [e::Operand::None; 4])?,
            )
        })
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_micro_multiple(
    profile: Profile,
    ip: u64,
    code: u32,
    mask: u32,
    base: u8,
    displacement: i16,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        build(out, || {
            mips::micro::multiple(profile.try_into()?, ip, code, mask, base, displacement)
        })
    }
}

#[repr(C)]
pub struct MicroAccess {
    gpr_read: u32,
    gpr_written: u32,
    register_mask: u32,
    memory_bits: u16,
    element_bits: u16,
    count: u8,
    memory_read: u8,
    memory_written: u8,
    partial: u8,
    unpredictable: u8,
    reserved: [u8; 3],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_micro_effects(
    view: *const Instruction,
    out: *mut MicroAccess,
) -> i32 {
    unsafe { access(view, out, true) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_standard_effects(
    view: *const Instruction,
    out: *mut MicroAccess,
) -> i32 {
    unsafe { access(view, out, false) }
}

unsafe fn access(view: *const Instruction, out: *mut MicroAccess, micro: bool) -> i32 {
    if !unsafe { valid(view) } || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let v = &*view;
        let p: e::Profile = v.profile.try_into()?;
        if p.target != e::Target::Mips
            || p.options & mips::MIPS16 != 0
            || (p.options & mips::MICROMIPS != 0) != micro
        {
            return Err(e::Error::Unsupported);
        }
        let mut i = v.original()?;
        let edited = v.import()?;
        if i.code != edited.code
            || i.modifiers != edited.modifiers
            || i.available != edited.available
        {
            return Err(e::Error::Operand);
        }
        if i.operands != edited.operands {
            i.operands = edited.operands;
            let mut buf = [0; 4];
            mips::encode(&i, i.ip, &mut buf)?;
        }
        let a = if micro {
            mips::micro::effects(&i)
        } else {
            mips::standard::effects(&i)
        }
        .ok_or(e::Error::Unsupported)?;
        out.write(MicroAccess {
            gpr_read: a.gpr_read,
            gpr_written: a.gpr_written,
            register_mask: a.register_mask,
            memory_bits: a.memory_bits,
            element_bits: a.element_bits,
            count: a.count,
            memory_read: a.memory_read as u8,
            memory_written: a.memory_written as u8,
            partial: a.partial as u8,
            unpredictable: a.unpredictable as u8,
            reserved: [0; 3],
        });
        Ok(0)
    })
}
