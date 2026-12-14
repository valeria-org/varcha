//! A64 allocation-tag operations. The C catalog returns editable templates.
use super::*;
use e::arm::mte::{self, Op};

#[repr(C)]
pub struct Form {
    name: Name,
    options: u64,
    code: u32,
    operation: u8,
    address: u8,
    reserved: [u8; 2],
}

fn operation(op: Op) -> u8 {
    match op {
        Op::Addg => 1,
        Op::Subg => 2,
        Op::Subp => 3,
        Op::Subps => 4,
        Op::Irg => 5,
        Op::Gmi => 6,
        Op::Ldg => 7,
        Op::Stg(_) => 8,
        Op::Stzg(_) => 9,
        Op::St2g(_) => 10,
        Op::Stz2g(_) => 11,
        Op::Stgp(_) => 12,
        Op::Ldgm => 13,
        Op::Stgm => 14,
        Op::Stzgm => 15,
    }
}

fn address(op: Op) -> u8 {
    op.address().map_or(0, |a| a as u8)
}

impl From<Op> for Form {
    fn from(op: Op) -> Self {
        Self {
            name: op.mnemonic().into(),
            options: op.options(),
            code: op.code(),
            operation: operation(op),
            address: address(op),
            reserved: [0; 2],
        }
    }
}

#[repr(C)]
pub struct Info {
    form: Form,
    gpr_read: u32,
    gpr_written: u32,
    tags: u8,
    block: u8,
    data_write: u8,
    reads_exclude: u8,
    privileged: u8,
    constrained: u8,
    granules: u8,
    written_bytes: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mte_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(op) = mte::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(op.example(), Cursor::default())?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mte_select(kind: u8, mode: u8, out: *mut Form) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let op = mte::forms()
            .find(|&op| operation(op) == kind && address(op) == mode)
            .ok_or(e::Error::Operand)?;
        unsafe { out.write(op.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mte_from_code(code: u32, out: *mut Form) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let op = Op::from_code(code).ok_or(e::Error::Unsupported)?;
        unsafe { out.write(op.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mte_memory(
    code: u32,
    base: u16,
    displacement: i64,
    out: *mut Operand,
) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let op = Op::from_code(code).ok_or(e::Error::Unsupported)?;
        let mem = op.memory(base, displacement)?;
        unsafe { out.write(e::Operand::Mem(mem).into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mte_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(profile, ip, code, args, count, out, Family::Mte) }
}

#[repr(C)]
pub struct ResolvedAddress {
    address: u64,
    writeback: u64,
    writeback_reg: u16,
    written_bytes: u16,
    granules: u8,
    reserved: [u8; 3],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mte_resolve(
    view: *const Instruction,
    base: u64,
    bs: *const u8,
    out: *mut ResolvedAddress,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let a = mte::resolve_address(&i, base, bs.as_ref().copied())?;
        let (writeback_reg, writeback) = a.writeback.unwrap_or_default();
        out.write(ResolvedAddress {
            address: a.address,
            writeback,
            writeback_reg,
            written_bytes: a.written_bytes,
            granules: a.granules,
            reserved: [0; 3],
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mte_query(view: *const Instruction, out: *mut Info) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let info = mte::info(&i).ok_or(e::Error::Unsupported)?;
        out.write(Info {
            form: info.op.into(),
            gpr_read: info.gpr_read,
            gpr_written: info.gpr_written,
            tags: info.tags as u8,
            block: info.block as u8,
            data_write: info.data_write as u8,
            reads_exclude: info.reads_exclude as u8,
            privileged: info.privileged as u8,
            constrained: info.constrained as u8,
            granules: info.granules().unwrap_or(u8::MAX),
            written_bytes: info.written_bytes().unwrap_or(u8::MAX),
        });
        Ok(0)
    })
}
