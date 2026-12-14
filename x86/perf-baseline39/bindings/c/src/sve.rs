//! Checked A64 construction for integer and scalable forms.
use super::*;
mod branch;
mod fp;
mod fpatomic;
mod lsui;
mod ordered;
mod pauth;
mod rcw;
mod system_op;
use e::arm::sme;
use e::arm::sve::{self, Element, Op};
mod intx;
mod memory;
mod mops;
mod mte;
mod perm;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_register(index: u8, predicate: u8, out: *mut Operand) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let reg = match predicate {
            0 => sve::z(index)?,
            1 => sve::p(index)?,
            _ => return Err(e::Error::Operand),
        };
        unsafe { out.write(reg.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_form(kind: u8, element_bits: u16, code: *mut u32) -> i32 {
    if code.is_null() {
        return 15;
    }
    guard(|| {
        let lane = match element_bits {
            8 => Element::B,
            16 => Element::H,
            32 => Element::S,
            64 => Element::D,
            _ => return Err(e::Error::Operand),
        };
        let op = match kind {
            0 => lane.ptrue(),
            1 => lane.whilelo(false),
            2 => lane.whilelo(true),
            3 => lane.index_immediate(),
            4 => lane.count(),
            5 => lane.increment(),
            6 => lane.add(),
            7 => lane.add_merge(),
            8 => lane.sel(),
            9 | 10 if element_bits != 8 => lane.saddl(kind == 10),
            11..=14 => lane.contiguous(kind >= 13, kind.is_multiple_of(2)),
            _ => return Err(e::Error::Operand),
        };
        unsafe { code.write(op.code()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_extra_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(f) = sve::extra::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(f.example()?, Cursor::default())?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_unary_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(f) = sve::unary::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(f.example()?, Cursor::default())?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_unary_select(
    name: Name,
    dst: u16,
    src: u16,
    policy: u8,
    out: *mut u32,
) -> i32 {
    if out.is_null() || (name.len != 0 && name.data.is_null()) {
        return 15;
    }
    guard(|| {
        let name = std::str::from_utf8(unsafe { input(name.data, name.len)? })
            .map_err(|_| e::Error::Operand)?;
        let policy = match policy {
            1 => sve::Policy::Merge,
            2 => sve::Policy::Zero,
            4 => sve::Policy::Filter,
            _ => return Err(e::Error::Operand),
        };
        let f = sve::unary::Unary::select(name, dst, src, policy).ok_or(e::Error::Unsupported)?;
        unsafe { out.write(f.code()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(profile, ip, code, args, count, out, Family::Sve) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(profile, ip, code, args, count, out, Family::Sme) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_hint_make(
    profile: Profile,
    ip: u64,
    selector: u8,
    out: *mut Instruction,
) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let hint = e::arm::system::Hint::from_immediate(selector).ok_or(e::Error::Range)?;
        let i = hint.assemble(profile.try_into()?, ip)?;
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

enum Family {
    System,
    Branch(Option<u8>),
    Hint(e::arm::system::Hint),
    PAuth,
    FpAtomic,
    Rcw,
    Lsui,
    Ordered,
    Sve,
    Sme,
    Load,
    Mte,
    Mops,
    Integer(Option<u8>),
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_system64_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(form) = e::arm::system::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(form.example()?, Cursor::default())?) };
        Ok(0)
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_system64_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(profile, ip, code, args, count, out, Family::System) }
}

#[repr(C)]
pub struct LoadInfo {
    gpr_read: u32,
    gpr_written: u32,
    read_bytes: u8,
    written_bytes: u8,
    prefetch: u8,
    constrained: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_load_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(form) = e::arm::load::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(form.example()?, Cursor::default())?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_load_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(profile, ip, code, args, count, out, Family::Load) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_load_query(view: *const Instruction, out: *mut LoadInfo) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let m = e::arm::load::effects(&i).ok_or(e::Error::Unsupported)?;
        out.write(LoadInfo {
            gpr_read: m.gpr_read,
            gpr_written: m.gpr_written,
            read_bytes: m.read_bytes,
            written_bytes: m.written_bytes,
            prefetch: m.prefetch as u8,
            constrained: m.constrained as u8,
        });
        Ok(0)
    })
}

#[repr(C)]
pub struct IntegerForm {
    name: Name,
    feature: u64,
    code: u32,
    conditional: u8,
    reserved: [u8; 3],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_integer_at(index: usize, out: *mut IntegerForm) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let Some(f) = e::arm::integer::forms().nth(index) else {
            return Ok(16);
        };
        unsafe {
            out.write(IntegerForm {
                name: f.name().into(),
                feature: f.feature(),
                code: f.code(),
                conditional: f.conditional() as u8,
                reserved: [0; 3],
            })
        };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_integer_make(
    profile: Profile,
    ip: u64,
    code: u32,
    cond: i32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    let condition = match cond {
        -1 => None,
        0..=15 => Some(cond as u8),
        _ => return status(e::Error::Operand),
    };
    unsafe {
        make(
            profile,
            ip,
            code,
            args,
            count,
            out,
            Family::Integer(condition),
        )
    }
}

fn assemble(
    profile: e::Profile,
    ip: u64,
    code: u32,
    operands: &[e::Operand<'_>],
    family: Family,
) -> e::Result<e::Instruction<'static>> {
    match family {
        Family::Branch(cond) => e::arm::branch64::Form::from_code(code)
            .ok_or(e::Error::Unsupported)?
            .assemble(profile, ip, operands, cond),
        Family::Hint(hint) => hint.assemble(profile, ip),
        Family::FpAtomic => e::arm::fpatomic::assemble(
            profile,
            ip,
            e::arm::fpatomic::Form::from_code(code).ok_or(e::Error::Unsupported)?,
            operands,
        ),
        Family::Lsui => e::arm::lsui::Form::from_code(code)
            .ok_or(e::Error::Unsupported)?
            .assemble(profile, ip, operands),
        Family::Ordered => e::arm::ordered::Form::from_code(code)
            .ok_or(e::Error::Unsupported)?
            .assemble(profile, ip, operands),
        Family::Rcw => e::arm::rcw::assemble(
            profile,
            ip,
            e::arm::rcw::Form::from_code(code).ok_or(e::Error::Unsupported)?,
            operands,
        ),
        Family::PAuth => e::arm::pauth::Form::from_code(code)
            .ok_or(e::Error::Unsupported)?
            .assemble(profile, ip, operands),
        Family::Sme => sme::assemble(profile, ip, sme::Op::from_code(code), operands),
        Family::Sve => sve::assemble(profile, ip, Op::from_code(code), operands),
        Family::System => e::arm::system::Form::from_code(code)
            .ok_or(e::Error::Unsupported)?
            .assemble(profile, ip, operands),
        Family::Mops => e::arm::mops::Form::from_code(code)
            .ok_or(e::Error::Unsupported)?
            .assemble(profile, ip, operands),
        Family::Mte => e::arm::mte::Op::from_code(code)
            .ok_or(e::Error::Unsupported)?
            .assemble(profile, ip, operands),
        Family::Load => e::arm::load::Op::from_code(code)
            .ok_or(e::Error::Unsupported)?
            .assemble(profile, ip, operands),
        Family::Integer(cond) => e::arm::integer::Form::from_code(code)
            .ok_or(e::Error::Unsupported)?
            .assemble(profile, ip, operands, cond),
    }
}

unsafe fn make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
    family: Family,
) -> i32 {
    if out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (count != 0 && args.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        let mut operands = [e::Operand::None; 5];
        if count > operands.len() {
            return Err(e::Error::Operand);
        }
        for (slot, arg) in operands.iter_mut().zip(input(args, count)?) {
            if !(matches!(arg.kind, 1..=3 | 5)
                || arg.kind == 4 && matches!(family, Family::Branch(_) | Family::PAuth)
                || arg.kind == 7 && matches!(family, Family::System))
                || arg.kind == 5 && arg.has_target != 0 && !matches!(family, Family::Load)
            {
                return Err(e::Error::Operand);
            }
            *slot = arg.import()?;
        }
        let i = assemble(profile.try_into()?, ip, code, &operands[..count], family)?;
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

pub(super) fn checked(i: &e::Instruction<'_>) -> e::Result<e::Instruction<'static>> {
    if !i.available {
        return Err(e::Error::Profile);
    }
    let built = assemble(
        i.profile,
        i.ip,
        i.code,
        i.operands(),
        if i.modifiers & e::arm::MATRIX != 0 {
            Family::Sme
        } else if i.modifiers & e::arm::SCALABLE != 0 {
            Family::Sve
        } else if e::arm::system::Form::of(i).is_some() {
            Family::System
        } else if e::arm::branch64::Form::of(i).is_some() {
            Family::Branch(e::arm::condition(i))
        } else if let Some(hint) = e::arm::system::Hint::of(i) {
            Family::Hint(hint)
        } else if e::arm::pauth::Form::of(i).is_some() {
            Family::PAuth
        } else if e::arm::fpatomic::Form::of(i).is_some() {
            Family::FpAtomic
        } else if e::arm::lsui::Form::of(i).is_some() {
            Family::Lsui
        } else if e::arm::ordered::Form::of(i).is_some() {
            Family::Ordered
        } else if e::arm::rcw::Form::of(i).is_some() {
            Family::Rcw
        } else if e::arm::load::Op::of(i).is_some() {
            Family::Load
        } else if e::arm::mops::Form::of(i).is_some() {
            Family::Mops
        } else if e::arm::mte::Op::of(i).is_some() {
            Family::Mte
        } else {
            Family::Integer(e::arm::condition(i))
        },
    )?;
    if built.operands != i.operands || built.modifiers != i.modifiers {
        return Err(e::Error::Operand);
    }
    Ok(built)
}
