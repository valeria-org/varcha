//! AArch32 control forms, prefetch address recipes and ADR.
use super::*;
use arm::{
    Shift32, control32,
    prefetch::{self, Address, Hint},
};

#[repr(C)]
pub struct Form {
    name: Name,
    code: u32,
    arity: u8,
    allows_predicate: u8,
    available: u8,
    no_effect: u8,
}

fn profile32(profile: Profile) -> e::Result<e::Profile> {
    let p = profile.try_into()?;
    arm::check_profile(p)?;
    if !matches!(p.mode, 16 | 32) {
        return Err(e::Error::Profile);
    }
    Ok(p)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_thumb16_at(
    profile: Profile,
    index: usize,
    out: *mut Instruction,
) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let p = profile32(profile)?;
        if p.mode != 16 {
            return Err(e::Error::Profile);
        }
        let Some(op) = arm::thumb16::forms(p).nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(op.example(p)?, Cursor::default())?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_thumb16_make(
    profile: Profile,
    origin: Cursor,
    code: u32,
    condition: u8,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        make(
            Family::Thumb16,
            profile,
            origin,
            code,
            condition,
            args,
            count,
            out,
        )
    }
}

fn form(p: e::Profile, op: control32::Op) -> e::Result<Form> {
    Ok(Form {
        name: op.name().into(),
        code: op.code(p).ok_or(e::Error::Unsupported)?,
        arity: op.arity() as u8,
        allows_predicate: op.allows_predicate() as u8,
        available: op.available(p).into(),
        no_effect: op.no_effect(p).into(),
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_control32_at(
    profile: Profile,
    index: usize,
    out: *mut Form,
) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let p = profile32(profile)?;
        let Some(op) = control32::Op::all(p).nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(form(p, op)?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_control32_from_code(
    profile: Profile,
    code: u32,
    out: *mut Form,
) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let p = profile32(profile)?;
        let op = control32::Op::from_code(p, code).ok_or(e::Error::Unsupported)?;
        unsafe { out.write(form(p, op)?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_control32_named(
    profile: Profile,
    name: Name,
    arity: usize,
    out: *mut Form,
) -> i32 {
    if out.is_null() || (name.len != 0 && name.data.is_null()) {
        return 15;
    }
    guard(|| {
        let p = profile32(profile)?;
        let name = std::str::from_utf8(unsafe { input(name.data, name.len)? })
            .map_err(|_| e::Error::Operand)?;
        let op = control32::Op::named(p, name, arity).ok_or(e::Error::Unsupported)?;
        unsafe { out.write(form(p, op)?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_control32_query(view: *const Instruction, out: *mut Form) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let op = control32::Op::of(&i).ok_or(e::Error::Unsupported)?;
        out.write(form(i.profile, op)?);
        Ok(0)
    })
}

#[repr(C)]
pub struct RBarrier {
    kind: u8,
    option: u8,
    reserved_option: u8,
    optional: u8,
    domain: u8,
    access: u8,
    scope: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_r_barrier_query(
    view: *const Instruction,
    el: u8,
    hcr_bsu: u8,
    implemented: u8,
    out: *mut RBarrier,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        if implemented > 1 {
            return Err(e::Error::Operand);
        }
        let i = (*view).original()?;
        let b = arm::r_profile::barrier(&i, el, hcr_bsu, implemented != 0)?;
        out.write(RBarrier {
            kind: b.kind as u8,
            option: b.option,
            reserved_option: b.reserved.into(),
            optional: b.optional.into(),
            domain: b.domain as u8,
            access: b.access as u8,
            scope: b.scope as u8,
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_control32_make(
    profile: Profile,
    origin: Cursor,
    code: u32,
    condition: u8,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        make(
            Family::Control32,
            profile,
            origin,
            code,
            condition,
            args,
            count,
            out,
        )
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Prefetch {
    hint: u8,
    address: u8,
    base: u8,
    index: u8,
    subtract: u8,
    shift: u8,
    amount: u8,
    reserved: u8,
    displacement: i32,
    target: u32,
}

#[repr(C)]
pub struct Info {
    op: Prefetch,
    gpr_read: u16,
    negative_zero: u8,
    reserved: u8,
}

impl From<prefetch::Op> for Prefetch {
    fn from(op: prefetch::Op) -> Self {
        let hint = op.hint as u8;
        match op.address {
            Address::Immediate { base, displacement } => Self {
                hint,
                base,
                displacement: displacement.into(),
                ..Self::default()
            },
            Address::Literal { target } => Self {
                hint,
                address: 1,
                target,
                ..Self::default()
            },
            Address::Register {
                base,
                index,
                subtract,
                shift,
                amount,
            } => Self {
                hint,
                address: 2,
                base,
                index,
                subtract: subtract as u8,
                shift: shift as u8,
                amount,
                ..Self::default()
            },
        }
    }
}

impl Prefetch {
    fn op(&self) -> e::Result<prefetch::Op> {
        let hint = match self.hint {
            0 => Hint::Pld,
            1 => Hint::Pldw,
            2 => Hint::Pli,
            _ => return Err(e::Error::Operand),
        };
        let address = match self.address {
            0 => Address::Immediate {
                base: self.base,
                displacement: self.displacement.try_into().map_err(|_| e::Error::Range)?,
            },
            1 => Address::Literal {
                target: self.target,
            },
            2 => Address::Register {
                base: self.base,
                index: self.index,
                subtract: self.subtract != 0,
                shift: match self.shift {
                    0 => Shift32::Lsl,
                    1 => Shift32::Lsr,
                    2 => Shift32::Asr,
                    3 => Shift32::Ror,
                    _ => return Err(e::Error::Operand),
                },
                amount: self.amount,
            },
            _ => return Err(e::Error::Operand),
        };
        let op = prefetch::Op { hint, address };
        // Reject stale union fields, invalid booleans and nonzero reserved bytes.
        if Self::from(op) != *self {
            return Err(e::Error::Operand);
        }
        Ok(op)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_prefetch_select(
    profile: Profile,
    op: *const Prefetch,
    code: *mut u32,
) -> i32 {
    if op.is_null() || code.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let p = profile32(profile)?;
        let op = (*op).op()?;
        // A literal has no distance until an origin is supplied.
        let key = if matches!(op.address, Address::Literal { .. }) {
            op.code(p).ok_or(e::Error::Operand)?
        } else {
            op.assemble(p, 0)?.code
        };
        code.write(key);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_prefetch_query(view: *const Instruction, out: *mut Info) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let info = prefetch::info(&i).ok_or(e::Error::Unsupported)?;
        out.write(Info {
            op: info.op.into(),
            gpr_read: info.gpr_read,
            negative_zero: info.negative_zero as u8,
            reserved: 0,
        });
        Ok(0)
    })
}

fn build_address(
    p: e::Profile,
    origin: Cursor,
    op: prefetch::Op,
) -> e::Result<e::Instruction<'static>> {
    if p.mode == 16 {
        return op.assemble_thumb(
            p,
            origin.ip,
            e::State {
                a: origin.a,
                b: origin.b,
            },
        );
    }
    if origin.a | origin.b != 0 {
        return Err(e::Error::Context);
    }
    op.assemble(p, origin.ip)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_prefetch_make(
    profile: Profile,
    origin: Cursor,
    op: *const Prefetch,
    out: *mut Instruction,
) -> i32 {
    if op.is_null() || out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = build_address(profile32(profile)?, origin, (*op).op()?)?;
        out.write(Instruction::export(i, origin)?);
        Ok(0)
    })
}

fn adr(
    p: e::Profile,
    origin: Cursor,
    cc: u8,
    rd: u8,
    target: u32,
) -> e::Result<e::Instruction<'static>> {
    if p.mode != 32 {
        return Err(e::Error::Profile);
    }
    if origin.a | origin.b != 0 {
        return Err(e::Error::Context);
    }
    arm::adr32(p, origin.ip, cc.try_into()?, rd, target)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_adr32(
    profile: Profile,
    origin: Cursor,
    condition: u8,
    rd: u8,
    target: u32,
    out: *mut Instruction,
) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| unsafe {
        let i = adr(profile32(profile)?, origin, condition, rd, target)?;
        out.write(Instruction::export(i, origin)?);
        Ok(0)
    })
}

// Source-free views must recover typed semantics rather than trusting a
// supplied mnemonic, effect or predicate. A32 ADR has one key for both signs.
pub(super) fn checked_address(
    i: &e::Instruction<'_>,
    origin: Cursor,
    cc: u8,
) -> Option<e::Result<e::Instruction<'static>>> {
    let result = if i.profile.mode == 32 && i.code == 0x028f_0000 {
        match i.operands {
            [e::Operand::Reg(rd @ 0..=14), e::Operand::Target(target), ..]
                if target <= u32::MAX.into() =>
            {
                adr(i.profile, origin, cc, rd as u8, target as u32)
            }
            _ => Err(e::Error::Operand),
        }
    } else {
        build_address(i.profile, origin, prefetch::Op::of(i)?)
    };
    Some(result.and_then(|built| {
        if (built.code, built.operands, built.modifiers) != (i.code, i.operands, i.modifiers) {
            return Err(e::Error::Operand);
        }
        Ok(built)
    }))
}
