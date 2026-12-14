//! CIL value builders and caller-owned payloads. Validate against the
//! effective fields, then publish a complete view after the size check.
use super::*;
use asm::{Branch, BranchWidth, Constant, Prefix, Variable};
use e::cil::{self, asm};

#[repr(C)]
pub struct Operator {
    name: Name,
    code: u32,
    argument: u8,
    width: u8,
    token: u8,
    prefix: u8,
    standalone: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_operators(
    p: Profile,
    dest: *mut Operator,
    cap: usize,
    count: *mut usize,
) -> i32 {
    if invalid(dest, cap) || count.is_null() {
        return 15;
    }
    guard(|| unsafe {
        count.write(0);
        let all = cil::operators(p.try_into()?)?;
        let n = all.clone().count();
        count.write(n);
        if n > cap {
            return Ok(8);
        }
        for (index, op) in all.enumerate() {
            dest.add(index).write(Operator {
                name: op.mnemonic.into(),
                code: op.code,
                argument: op.argument as u8,
                width: op.width,
                token: op.token.map_or(0, |t| t as u8),
                prefix: op.prefix.into(),
                standalone: op.standalone.into(),
            });
        }
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_select(
    p: Profile,
    name: Name,
    ip: u64,
    operands: *const Operand,
    count: usize,
    storage: *mut u8,
    cap: usize,
    needed: *mut usize,
    out: *mut Instruction,
) -> i32 {
    if invalid(name.data, name.len)
        || invalid(operands, count)
        || invalid(storage, cap)
        || needed.is_null()
        || unsafe { bad(out) }
    {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let p = p.try_into()?;
        let mnemonic =
            std::str::from_utf8(input(name.data, name.len)?).map_err(|_| e::Error::Operand)?;
        let args = input(operands, count)?;
        let mut single = [e::Operand::None];
        let mut many;
        let args = match args {
            [] => &[][..],
            [a] => {
                single[0] = a.import()?;
                &single[..]
            }
            _ => {
                if mnemonic != "switch" {
                    return Err(e::Error::Operand);
                }
                u32::try_from(count).map_err(|_| e::Error::Overflow)?;
                many = slots(count)?;
                for arg in args {
                    many.push(arg.import()?);
                }
                &many[..]
            }
        };
        let origin = Cursor {
            ip,
            ..Cursor::default()
        };
        match asm::select(p, mnemonic, ip, args, &mut []) {
            Ok(i) => out.write(Instruction::export(i, origin)?),
            Err(e::Error::Capacity(n)) => {
                needed.write(n);
                if n > cap {
                    return Ok(8);
                }
                let i = asm::select(p, mnemonic, ip, args, output(storage, n)?)?;
                out.write(Instruction::export(i, origin)?);
            }
            Err(err) => return Err(err),
        }
        Ok(0)
    })
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PrefixArg {
    code: u32,
    value: u32,
}

impl TryFrom<PrefixArg> for Prefix {
    type Error = e::Error;

    fn try_from(x: PrefixArg) -> e::Result<Self> {
        let byte = || u8::try_from(x.value).map_err(|_| e::Error::Range);
        Ok(match x.code {
            0xfe12 => Self::Unaligned(byte()?),
            0xfe13 if x.value == 0 => Self::Volatile,
            0xfe14 if x.value == 0 => Self::Tail,
            0xfe16 => Self::Constrained(x.value),
            0xfe19 => Self::No(byte()?),
            0xfe1e if x.value == 0 => Self::Readonly,
            _ => return Err(e::Error::Operand),
        })
    }
}
impl From<Prefix> for PrefixArg {
    fn from(x: Prefix) -> Self {
        let (code, value) = match x {
            Prefix::Unaligned(v) => (0xfe12, v.into()),
            Prefix::Volatile => (0xfe13, 0),
            Prefix::Tail => (0xfe14, 0),
            Prefix::Constrained(v) => (0xfe16, v),
            Prefix::No(v) => (0xfe19, v.into()),
            Prefix::Readonly => (0xfe1e, 0),
        };
        Self { code, value }
    }
}

unsafe fn bad(view: *const Instruction) -> bool {
    view.is_null() || unsafe { (*view).size } as usize != size_of::<Instruction>()
}

unsafe fn build(
    p: Profile,
    out: *mut Instruction,
    make: impl FnOnce(e::Profile) -> e::Result<e::Instruction<'static>>,
) -> i32 {
    if unsafe { bad(out) } {
        return 15;
    }
    guard(|| unsafe {
        out.write(Instruction::export(
            make(p.try_into()?)?,
            Cursor::default(),
        )?);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_simple(p: Profile, code: u32, out: *mut Instruction) -> i32 {
    unsafe { build(p, out, |p| asm::simple_code(p, code)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_constant(
    p: Profile,
    kind: u32,
    bits: u64,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        build(p, out, |p| {
            let value = match kind {
                0 => Constant::I4(i32::try_from(bits as i64).map_err(|_| e::Error::Range)?),
                1 => Constant::I8(bits as i64),
                2 => Constant::R4(u32::try_from(bits).map_err(|_| e::Error::Range)?),
                3 => Constant::R8(bits),
                _ => return Err(e::Error::Operand),
            };
            asm::constant(p, value)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_variable(
    p: Profile,
    op: u32,
    slot: u32,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        build(p, out, |p| {
            let op = match op {
                0 => Variable::Ldarg,
                1 => Variable::Ldarga,
                2 => Variable::Starg,
                3 => Variable::Ldloc,
                4 => Variable::Ldloca,
                5 => Variable::Stloc,
                _ => return Err(e::Error::Operand),
            };
            asm::variable(p, op, u16::try_from(slot).map_err(|_| e::Error::Range)?)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_branch(
    p: Profile,
    op: u32,
    width: u32,
    target: u64,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        build(p, out, |p| {
            let op = match op {
                0x2b => Branch::Br,
                0x2c => Branch::Brfalse,
                0x2d => Branch::Brtrue,
                0x2e => Branch::Beq,
                0x2f => Branch::Bge,
                0x30 => Branch::Bgt,
                0x31 => Branch::Ble,
                0x32 => Branch::Blt,
                0x33 => Branch::BneUn,
                0x34 => Branch::BgeUn,
                0x35 => Branch::BgtUn,
                0x36 => Branch::BleUn,
                0x37 => Branch::BltUn,
                0xde => Branch::Leave,
                _ => return Err(e::Error::Operand),
            };
            let size = match width {
                0 => BranchWidth::Short,
                1 => BranchWidth::Long,
                _ => return Err(e::Error::Operand),
            };
            asm::branch(p, op, size, target)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_reference(
    p: Profile,
    code: u32,
    token: u32,
    out: *mut Instruction,
) -> i32 {
    unsafe { build(p, out, |p| asm::token_code(p, code, token)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_raw_prefix(
    p: Profile,
    prefix: PrefixArg,
    out: *mut Instruction,
) -> i32 {
    unsafe { build(p, out, |p| asm::prefix(p, prefix.try_into()?)) }
}

unsafe fn emit_list<T>(
    list: impl ExactSizeIterator<Item = T>,
    dest: *mut T,
    cap: usize,
    count: *mut usize,
) -> e::Result<i32> {
    unsafe { count.write(list.len()) };
    if list.len() > cap {
        return Ok(8);
    }
    for (at, value) in list.take(cap).enumerate() {
        unsafe { dest.add(at).write(value) };
    }
    Ok(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_prefixes(
    view: *const Instruction,
    dest: *mut PrefixArg,
    cap: usize,
    count: *mut usize,
) -> i32 {
    if unsafe { bad(view) } || invalid(dest, cap) || count.is_null() {
        return 15;
    }
    guard(|| unsafe {
        count.write(0);
        let i = (*view).import()?;
        emit_list(asm::prefixes(&i)?.map(PrefixArg::from), dest, cap, count)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_switch_targets(
    view: *const Instruction,
    dest: *mut u64,
    cap: usize,
    count: *mut usize,
) -> i32 {
    if unsafe { bad(view) } || invalid(dest, cap) || count.is_null() {
        return 15;
    }
    guard(|| unsafe {
        count.write(0);
        let i = asm::checked(&(*view).import()?)?;
        emit_list(cil::switch_targets(&i)?, dest, cap, count)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_with_prefixes(
    view: *const Instruction,
    prefixes: *const PrefixArg,
    count: usize,
    storage: *mut u8,
    cap: usize,
    needed: *mut usize,
    out: *mut Instruction,
) -> i32 {
    if unsafe { bad(view) || bad(out) }
        || invalid(prefixes, count)
        || invalid(storage, cap)
        || needed.is_null()
    {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let mut args = [Prefix::Tail; 6];
        let args = args.get_mut(..count).ok_or(e::Error::Invalid)?;
        for (prefix, argument) in args.iter_mut().zip(input(prefixes, count)?) {
            *prefix = (*argument).try_into()?;
        }
        let base = (*view).import()?;
        let mut tmp = [0; 20];
        let i = asm::with_prefixes(&base, args, &mut tmp)?;
        Payload {
            storage,
            cap,
            needed,
            out,
        }
        .group(i, (*view).origin)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_with_tokens(
    view: *const Instruction,
    values: *const u32,
    count: usize,
    storage: *mut u8,
    cap: usize,
    needed: *mut usize,
    out: *mut Instruction,
) -> i32 {
    if unsafe { bad(view) || bad(out) }
        || invalid(values, count)
        || invalid(storage, cap)
        || needed.is_null()
    {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let base = (*view).import()?;
        let mut tmp = [0; 20];
        let i = asm::with_tokens(&base, input(values, count)?, &mut tmp)?;
        Payload {
            storage,
            cap,
            needed,
            out,
        }
        .group(i, (*view).origin)
    })
}

struct Payload {
    storage: *mut u8,
    cap: usize,
    needed: *mut usize,
    out: *mut Instruction,
}

impl Payload {
    unsafe fn group(&self, i: e::Instruction<'_>, origin: Cursor) -> e::Result<i32> {
        let n = i.opcode_offset;
        unsafe {
            self.needed.write(n);
        }
        if n > self.cap {
            return Ok(8);
        }
        let mut staged = Instruction::export(i, origin)?;
        if n != 0 {
            let operand = staged
                .operands
                .iter_mut()
                .find(|op| op.kind == 6 && op.len == n)
                .ok_or(e::Error::Context)?;
            unsafe {
                ptr::copy_nonoverlapping(operand.data, self.storage, n);
            }
            operand.data = self.storage;
        }
        unsafe {
            self.out.write(staged);
        }
        Ok(0)
    }

    unsafe fn switch(
        &self,
        source: Option<*const Instruction>,
        profile: Profile,
        ip: u64,
        targets: *const u64,
        count: usize,
    ) -> i32 {
        if unsafe { bad(self.out) }
            || invalid(targets, count)
            || invalid(self.storage, self.cap)
            || self.needed.is_null()
        {
            return 15;
        }
        guard(|| unsafe {
            self.needed.write(0);
            let p = profile.try_into()?;
            u32::try_from(count).map_err(|_| e::Error::Overflow)?;
            let targets = input(targets, count)?;
            let (origin, base) = if let Some(view) = source {
                ((*view).origin, Some((*view).import()?))
            } else {
                (
                    Cursor {
                        ip,
                        ..Cursor::default()
                    },
                    None,
                )
            };
            // The first pass checks every displacement before touching output.
            let write = |bytes| {
                if let Some(i) = &base {
                    asm::with_switch_targets(i, targets, bytes)
                } else {
                    asm::switch(p, ip, targets, bytes)
                }
            };
            let n = match write(&mut []) {
                Ok(_) => 0,
                Err(e::Error::Capacity(n)) => n,
                Err(error) => return Err(error),
            };
            self.needed.write(n);
            if n > self.cap {
                return Ok(8);
            }
            let i = write(output(self.storage, n)?)?;
            self.out.write(Instruction::export(i, origin)?);
            Ok(0)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_switch(
    p: Profile,
    ip: u64,
    targets: *const u64,
    count: usize,
    storage: *mut u8,
    cap: usize,
    needed: *mut usize,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        Payload {
            storage,
            cap,
            needed,
            out,
        }
        .switch(None, p, ip, targets, count)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_with_switch_targets(
    view: *const Instruction,
    targets: *const u64,
    count: usize,
    storage: *mut u8,
    cap: usize,
    needed: *mut usize,
    out: *mut Instruction,
) -> i32 {
    if unsafe { bad(view) } {
        return 15;
    }
    unsafe {
        Payload {
            storage,
            cap,
            needed,
            out,
        }
        .switch(
            Some(view),
            (*view).profile,
            (*view).origin.ip,
            targets,
            count,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nop() -> Instruction {
        Instruction::export(
            asm::simple_code(cil::DEFAULT, 0).unwrap(),
            Cursor::default(),
        )
        .unwrap()
    }

    #[test]
    fn switch_probes_and_bad_operands_preserve_destinations() {
        let mut out = nop();
        let p = out.profile;
        let targets = [0x100, 0x10d];
        let mut n = 0;
        let mut bytes = [0xa5; 8];
        let mut list = [0x42; 2];
        unsafe {
            assert_eq!(
                va_cil_switch(
                    p,
                    0x100,
                    targets.as_ptr(),
                    2,
                    bytes.as_mut_ptr(),
                    7,
                    &mut n,
                    &mut out
                ),
                8
            );
            assert_eq!((out.code, n, bytes), (0, 8, [0xa5; 8]));
            assert_eq!(
                va_cil_switch(
                    p,
                    0x100,
                    ptr::null(),
                    2,
                    bytes.as_mut_ptr(),
                    8,
                    &mut n,
                    &mut out
                ),
                15
            );
            assert_eq!(
                va_cil_switch(
                    p,
                    0x100,
                    targets.as_ptr(),
                    2,
                    bytes.as_mut_ptr(),
                    8,
                    &mut n,
                    &mut out
                ),
                0
            );
            assert_eq!(va_cil_switch_targets(&out, list.as_mut_ptr(), 1, &mut n), 8);
            assert_eq!((n, list), (2, [0x42; 2]));
            assert_eq!(va_cil_switch_targets(&out, list.as_mut_ptr(), 2, &mut n), 0);
            assert_eq!(list, targets);
            out.operands[0].len -= 1;
            assert_ne!(va_cil_switch_targets(&out, list.as_mut_ptr(), 2, &mut n), 0);
            assert_eq!((n, list), (0, targets));
        }
    }

    #[test]
    fn prefix_probes_reject_unknown_codes_and_unexpected_arguments() {
        let mut call = nop();
        let mut out = nop();
        let mut n = 0;
        let mut bytes = [0xa5; 8];
        let tail = PrefixArg {
            code: 0xfe14,
            value: 0,
        };
        let args = [
            tail,
            PrefixArg {
                code: 0xfe16,
                value: 0x02000001,
            },
        ];
        unsafe {
            assert_eq!(
                va_cil_reference(call.profile, 0x6f, 0x06000001, &mut call),
                0
            );
            for arg in [
                PrefixArg {
                    code: 0xfe15,
                    value: 0,
                },
                PrefixArg { value: 1, ..tail },
            ] {
                assert_ne!(
                    va_cil_with_prefixes(&call, &arg, 1, bytes.as_mut_ptr(), 8, &mut n, &mut out),
                    0
                );
                assert_eq!((out.code, n, bytes), (0, 0, [0xa5; 8]));
            }
            assert_eq!(
                va_cil_with_prefixes(
                    &call,
                    args.as_ptr(),
                    2,
                    bytes.as_mut_ptr(),
                    7,
                    &mut n,
                    &mut out
                ),
                8
            );
            assert_eq!((out.code, n, bytes), (0, 8, [0xa5; 8]));
            assert_eq!(
                va_cil_with_prefixes(
                    &call,
                    args.as_ptr(),
                    2,
                    bytes.as_mut_ptr(),
                    8,
                    &mut n,
                    &mut out
                ),
                0
            );
            let mut first = PrefixArg { code: 0, value: 5 };
            assert_eq!(va_cil_prefixes(&out, &mut first, 1, &mut n), 8);
            assert_eq!((n, first.code, first.value), (2, 0, 5));
            out.size = 0;
            assert_eq!(va_cil_prefixes(&out, ptr::null_mut(), 0, &mut n), 15);
        }
    }
}
