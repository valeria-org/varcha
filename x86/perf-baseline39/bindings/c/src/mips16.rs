//! MIPS16e typed construction. No operand borrows storage from the caller.
use super::*;
mod e2;
pub(super) mod standard;
use e::mips::{
    self,
    mips16::{self as isa, Branch, Form, Frame},
};

#[repr(C)]
pub struct FormInfo {
    name: Name,
    code: u32,
    extended_code: u32,
    size: u8,
    reserved: [u8; 3],
}
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct FrameInfo {
    arguments: u32,
    registers: u32,
    bytes: u16,
    reserved: u16,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Transfer {
    offset: i16,
    reg: u8,
    reserved: u8,
}
#[repr(C)]
#[derive(Default)]
pub struct Access {
    gpr_read: u32,
    gpr_written: u32,
    link: u32,
    slot_origin: u32,
    stack_adjustment: i16,
    hi_read: u8,
    lo_read: u8,
    hi_written: u8,
    lo_written: u8,
    memory_read: u8,
    memory_written: u8,
    reads_pc: u8,
    exchange: u8,
    mode_from_register: u8,
    has_link: u8,
    has_slot_origin: u8,
    has_stack_adjustment: u8,
    has_frame: u8,
    transfer_count: u8,
    frame: FrameInfo,
    transfers: [Transfer; 14],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips16_form_at(index: usize, out: *mut FormInfo) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let Some(form) = Form::ALL.get(index) else {
            return Ok(16);
        };
        unsafe {
            out.write(FormInfo {
                name: form.name().into(),
                code: form.code(false)?,
                extended_code: form.code(true).unwrap_or_default(),
                size: if matches!(form, Form::Jal | Form::Jalx) {
                    4
                } else {
                    2
                },
                reserved: [0; 3],
            })
        };
        Ok(0)
    })
}

fn flag(value: u8) -> e::Result<bool> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(e::Error::Operand),
    }
}

fn valid_arg(o: &Operand) -> bool {
    matches!(o.kind, 1..=4 | 7) || o.kind == 5 && o.has_target <= 1
}

unsafe fn args<'a>(
    input_args: *const Operand,
    n: usize,
    ops: &'a mut [e::Operand<'static>; 4],
) -> e::Result<&'a [e::Operand<'static>]> {
    if n > ops.len() {
        return Err(e::Error::Operand);
    }
    for (slot, arg) in ops.iter_mut().zip(unsafe { input(input_args, n)? }) {
        if !valid_arg(arg) {
            return Err(e::Error::Operand);
        }
        // Avoid retaining a borrowed operand across the call.
        *slot = match unsafe { arg.import()? } {
            e::Operand::Reg(r) => e::Operand::Reg(r),
            e::Operand::Imm(v) => e::Operand::Imm(v),
            e::Operand::Signed(v) => e::Operand::Signed(v),
            e::Operand::Target(v) => e::Operand::Target(v),
            e::Operand::Mem(m) => e::Operand::Mem(m),
            e::Operand::Index(n) => e::Operand::Index(n),
            _ => return Err(e::Error::Operand),
        };
    }
    Ok(&ops[..n])
}

unsafe fn valid(i: *const Instruction) -> bool {
    !i.is_null() && unsafe { (*i).size } as usize == size_of::<Instruction>()
}

pub(super) unsafe fn checked(view: &Instruction) -> e::Result<(e::Instruction<'static>, e::State)> {
    if view.profile.target != e::Target::Mips as u16 || view.profile.options & mips::MIPS16 == 0 {
        return Err(e::Error::Profile);
    }
    if view.available != 1 || view.operands.iter().any(|o| o.kind != 0 && !valid_arg(o)) {
        return Err(e::Error::Operand);
    }
    isa::checked(
        &unsafe { view.import()? },
        e::State {
            a: view.origin.a,
            b: view.origin.b,
        },
    )
}

unsafe fn build(
    out: *mut Instruction,
    make: impl FnOnce() -> e::Result<e::Instruction<'static>>,
) -> i32 {
    if !unsafe { valid(out) } {
        return 15;
    }
    guard(|| {
        let i = make()?;
        unsafe {
            out.write(Instruction::export(
                i,
                Cursor {
                    ip: i.ip,
                    ..Default::default()
                },
            )?)
        };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips16_make(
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
            isa::from_code(
                profile.try_into()?,
                ip,
                code,
                args(operands, count, &mut [e::Operand::None; 4])?,
            )
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips16_branch(
    profile: Profile,
    ip: u64,
    target: u64,
    test: u8,
    reg: u8,
    extended: u8,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        build(out, || {
            let op = match (test, reg) {
                (0, 0) => Branch::Always,
                (1, r) => Branch::Zero(r),
                (2, r) => Branch::Nonzero(r),
                (3, 0) => Branch::TZero,
                (4, 0) => Branch::TNonzero,
                _ => return Err(e::Error::Operand),
            };
            isa::branch(profile.try_into()?, ip, op, target, flag(extended)?)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips16_jump(
    profile: Profile,
    ip: u64,
    target: u64,
    exchange: u8,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        build(out, || {
            isa::jump(profile.try_into()?, ip, target, flag(exchange)?)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips16_register_jump(
    profile: Profile,
    ip: u64,
    source: u8,
    link: u8,
    no_delay: u8,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        build(out, || {
            isa::register_jump(
                profile.try_into()?,
                ip,
                source,
                flag(link)?,
                flag(no_delay)?,
            )
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips16_stack(
    profile: Profile,
    ip: u64,
    frame: FrameInfo,
    restore: u8,
    extended: u8,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        build(out, || {
            if frame.reserved != 0 {
                return Err(e::Error::Operand);
            }
            isa::stack(
                profile.try_into()?,
                ip,
                Frame {
                    arguments: frame.arguments,
                    registers: frame.registers,
                    bytes: frame.bytes,
                },
                flag(restore)?,
                flag(extended)?,
            )
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips16_with_slot(
    jump: *const Instruction,
    code: u32,
    operands: *const Operand,
    count: usize,
    out_jump: *mut Instruction,
    out_slot: *mut Instruction,
) -> i32 {
    if !unsafe { valid(jump) && valid(out_jump) && valid(out_slot) }
        || out_jump == out_slot
        || count != 0 && operands.is_null()
    {
        return 15;
    }
    guard(|| unsafe {
        let (source, next) = checked(&*jump)?;
        if isa::e2::Form::from_code(code).is_some() {
            return Err(e::Error::Context);
        }
        let (form, false) = Form::from_code(code)? else {
            return Err(e::Error::Context);
        };
        let [a, b] = isa::with_slot(
            &source,
            form,
            args(operands, count, &mut [e::Operand::None; 4])?,
        )?;
        let head = Instruction::export(
            a,
            Cursor {
                ip: a.ip,
                ..Default::default()
            },
        )?;
        let slot = Instruction::export(
            b,
            Cursor {
                ip: b.ip,
                a: next.a,
                b: next.b,
                position: 0,
            },
        )?;
        out_jump.write(head);
        out_slot.write(slot);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips16_effects(view: *const Instruction, out: *mut Access) -> i32 {
    if !unsafe { valid(view) } || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let p: e::Profile = (*view).profile.try_into()?;
        if p.target != e::Target::Mips || p.options & mips::MIPS16 == 0 {
            return Err(e::Error::Unsupported);
        }
        let (i, _) = checked(&*view)?;
        let a = isa::access(&i)?;
        let slot = mips::delay_slot(&i);
        let mut detail = Access {
            gpr_read: a.gpr_read,
            gpr_written: a.gpr_written,
            link: a.link.unwrap_or_default(),
            slot_origin: slot.map_or(0, |s| s.origin as u32),
            stack_adjustment: a.stack_adjustment.unwrap_or_default(),
            hi_read: a.hi_read as u8,
            lo_read: a.lo_read as u8,
            hi_written: a.hi_written as u8,
            lo_written: a.lo_written as u8,
            memory_read: a.memory_read,
            memory_written: a.memory_written,
            reads_pc: a.reads_pc as u8,
            exchange: a.exchange as u8,
            mode_from_register: a.mode_from_register as u8,
            has_link: a.link.is_some() as u8,
            has_slot_origin: slot.is_some() as u8,
            has_stack_adjustment: a.stack_adjustment.is_some() as u8,
            ..Default::default()
        };
        if let Ok((form @ (Form::Save | Form::Restore), _)) = Form::from_code(i.code) {
            let f = Frame::from_instruction(&i)?;
            detail.has_frame = 1;
            detail.frame = FrameInfo {
                arguments: f.arguments,
                registers: f.registers,
                bytes: f.bytes,
                reserved: 0,
            };
            for (reg, offset) in f.transfers(form == Form::Restore)? {
                // At most ten saved registers and four argument registers.
                let t = detail
                    .transfers
                    .get_mut(usize::from(detail.transfer_count))
                    .ok_or(e::Error::Overflow)?;
                *t = Transfer {
                    offset,
                    reg,
                    reserved: 0,
                };
                detail.transfer_count += 1;
            }
        }
        out.write(detail);
        Ok(0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn profile() -> Profile {
        mips::MIPS32.with_options(mips::MIPS16).into()
    }
    fn example() -> Instruction {
        let i = isa::jump(mips::MIPS32.with_options(mips::MIPS16), 0, 0, false).unwrap();
        Instruction::export(i, Cursor::default()).unwrap()
    }
    #[test]
    fn rejects_bad_arrays_flags_and_reserved_bits_without_mutating_outputs() {
        let mut i = example();
        let p = profile();
        let code = Form::Li as u32;
        let mut args = [
            Operand::from(e::Operand::Reg(2)),
            Operand::from(e::Operand::Imm(0)),
        ];
        unsafe {
            assert_eq!(va_mips16_make(p, 0, code, ptr::null(), 2, &mut i), 15);
            assert_eq!(
                va_mips16_make(p, 0, code, args.as_ptr(), usize::MAX, &mut i),
                6
            );
            args[1].kind = 6;
            assert_eq!(va_mips16_make(p, 0, code, args.as_ptr(), 2, &mut i), 6);
            assert_eq!(va_mips16_register_jump(p, 0, 2, 2, 0, &mut i), 6);
            assert_eq!(va_mips16_branch(p, 0, 0, 0, 0, 2, &mut i), 6);
            assert_eq!(
                va_mips16_stack(
                    p,
                    0,
                    FrameInfo {
                        reserved: 1,
                        ..Default::default()
                    },
                    0,
                    1,
                    &mut i
                ),
                6
            );
            assert_eq!(
                va_mips16_jump(Profile { reserved: 1, ..p }, 0, 0, 0, &mut i),
                5
            );
            assert_eq!(va_mips16_jump(mips::MIPS32.into(), 0, 0, 0, &mut i), 5);
            i.size = 0;
            assert_eq!(va_mips16_jump(p, 0, 0, 1, &mut i), 15);
        }
        assert_eq!(i.code, Form::Jal as u32);
    }
    #[test]
    fn checked_delay_group_and_transactional_queries() {
        let mut head = example();
        let mut slot = example();
        let mut detail = Access::default();
        let jump = example();
        let args = [
            Operand::from(e::Operand::Reg(2)),
            Operand::from(e::Operand::Target(8)),
        ];
        let pc = Form::AddiuPc as u32;
        unsafe {
            assert_eq!(
                va_mips16_with_slot(&jump, pc, args.as_ptr(), args.len(), &mut head, &mut slot),
                0
            );
            assert_eq!(va_mips16_effects(&slot, &mut detail), 0);
            assert_eq!(
                (
                    detail.has_slot_origin,
                    detail.slot_origin,
                    detail.gpr_written
                ),
                (1, 0, 4)
            );
            let out = &raw mut head;
            assert_eq!(
                va_mips16_with_slot(&jump, pc, args.as_ptr(), 2, out, out),
                15
            );
            assert_eq!(
                va_mips16_with_slot(&jump, pc, args.as_ptr(), 1, &mut head, &mut slot),
                6
            );
            assert_eq!(slot.code, pc);
            assert_eq!(head.code, jump.code);
            slot.operands[0].value = 3;
            assert_eq!(va_mips16_effects(&slot, &mut detail), 0);
            assert_eq!(detail.gpr_written, 8);
            slot.origin.a = 0;
            assert_eq!(va_mips16_effects(&slot, &mut detail), 10);
            assert_eq!(detail.gpr_written, 8);
            slot.size = 0;
            assert_eq!(va_mips16_effects(&slot, &mut detail), 15);
        }
    }
}
