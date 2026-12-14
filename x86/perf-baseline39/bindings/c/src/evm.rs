use super::*;
use e::evm;

#[repr(C)]
pub struct Op {
    name: Name,
    introduced: u32,
    available: u8,
    depth: u8,
    pop: u8,
    push: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_opcode(profile: Profile, opcode: u8, out: *mut Op) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let version = evm::fork(profile.try_into()?)?;
        let op = evm::opcode(opcode, version).ok_or(e::Error::Unsupported)?;
        out.write(Op {
            name: op.name.into(),
            introduced: op.introduced as u32,
            available: u8::from(version >= op.introduced),
            depth: op.depth,
            pop: op.pop,
            push: op.push,
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_make(
    profile: Profile,
    kind: u32,
    value: u64,
    width: u8,
    out: *mut Instruction,
) -> i32 {
    if out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || kind > 4
        || (kind < 3 && width != 0)
    {
        return 15;
    }
    guard(|| unsafe {
        let fork = evm::fork(profile.try_into()?)?;
        let byte = || u8::try_from(value).map_err(|_| e::Error::Range);
        let i = match kind {
            0 => evm::simple(fork, byte()?)?,
            1 => evm::dup(fork, byte()?)?,
            2 => evm::swap(fork, byte()?)?,
            4 => evm::jump_address(fork, value, width)?,
            _ if width == 0 => evm::push_address(fork, value),
            _ => evm::push_target(fork, width, value)?,
        };
        out.write(Instruction::export(i, Cursor::default())?);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_dependency(view: *const Instruction, out: *mut u8) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let dep = evm::dependency(&(*view).import()?)?;
        out.write(dep.map_or(0, |d| d as u8));
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_declare_jump(
    view: *const Instruction,
    automatic: u8,
    out: *mut Instruction,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || automatic > 1
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let declared = evm::declare_jump(&(*view).import()?, automatic != 0)?;
        let staged = Instruction::export(declared, (*view).origin)?;
        out.write(staged);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_push(
    profile: Profile,
    data: *const u8,
    len: usize,
    minimal: u8,
    out: *mut Instruction,
) -> i32 {
    if out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (len != 0 && data.is_null())
        || minimal > 1
    {
        return 15;
    }
    guard(|| unsafe {
        let fork = evm::fork(profile.try_into()?)?;
        if len > 32 {
            return Err(e::Error::Range);
        }
        let payload = input(data, len)?;
        let i = if minimal == 1 {
            evm::push_minimal(fork, payload)?
        } else {
            evm::push(fork, payload)?
        };
        out.write(Instruction::export(i, Cursor::default())?);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_value(view: *const Instruction, out: *mut u8) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let value = evm::push_value(&(*view).import()?)?;
        ptr::copy_nonoverlapping(value.as_ptr(), out, value.len());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_is_jumpdest(
    data: *const u8,
    len: usize,
    offset: usize,
    out: *mut u8,
) -> i32 {
    if out.is_null() || len != 0 && data.is_null() {
        return 15;
    }
    guard(|| unsafe {
        out.write(u8::from(evm::is_jumpdest(input(data, len)?, offset)));
        Ok(0)
    })
}
