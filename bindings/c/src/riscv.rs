//! RISC-V selection, pseudo-instruction pairs, name queries, and effects.
use super::*;
use e::riscv;

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct RiscvEffect {
    gpr_read: u32,
    gpr_write: u32,
    fpr_read: u32,
    fpr_write: u32,
    mem_bits: u16,
    mem_read: u8,
    mem_write: u8,
    atomic: u8,
    ordering: u8,
    csr_id: u16,
    has_csr: u8,
    csr_read: u8,
    csr_write: u8,
    reads_fcsr: u8,
    writes_fcsr: u8,
    fence: u8,
    rv_flow: u8,
}

impl From<riscv::Effect> for RiscvEffect {
    fn from(f: riscv::Effect) -> Self {
        Self {
            gpr_read: f.gpr_read,
            gpr_write: f.gpr_write,
            fpr_read: f.fpr_read,
            fpr_write: f.fpr_write,
            mem_bits: f.mem_bits,
            mem_read: u8::from(f.mem_read),
            mem_write: u8::from(f.mem_write),
            atomic: u8::from(f.atomic),
            ordering: f.ordering,
            csr_id: f.csr.unwrap_or(0),
            has_csr: u8::from(f.csr.is_some()),
            csr_read: u8::from(f.csr_read),
            csr_write: u8::from(f.csr_write),
            reads_fcsr: u8::from(f.reads_fcsr),
            writes_fcsr: u8::from(f.writes_fcsr),
            fence: u8::from(f.fence),
            rv_flow: f.flow as u8,
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_riscv_select(
    profile: Profile,
    ip: u64,
    mnemonic: Name,
    operands: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    if out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (mnemonic.len != 0 && mnemonic.data.is_null())
        || (count != 0 && operands.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        if count > 5 {
            return Err(e::Error::Operand);
        }
        let name = std::str::from_utf8(input(mnemonic.data, mnemonic.len)?)
            .map_err(|_| e::Error::Operand)?;
        let mut args = [e::Operand::None; 5];
        for (slot, op) in args.iter_mut().zip(input(operands, count)?) {
            *slot = op.import()?;
        }
        let i = riscv::select(profile.try_into()?, ip, name, &args[..count])?;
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_riscv_auipc_addi(
    profile: Profile,
    ip: u64,
    rd: u16,
    target: u64,
    out0: *mut Instruction,
    out1: *mut Instruction,
) -> i32 {
    if out0.is_null()
        || out1.is_null()
        || out0.addr().abs_diff(out1.addr()) < size_of::<Instruction>()
        || unsafe { (*out0).size } as usize != size_of::<Instruction>()
        || unsafe { (*out1).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let p = profile.try_into()?;
        let [head, tail] = riscv::auipc_addi(p, ip, rd, target)?;
        let h = Instruction::export(
            head,
            Cursor {
                ip: head.ip,
                ..Cursor::default()
            },
        )?;
        let t = Instruction::export(
            tail,
            Cursor {
                ip: tail.ip,
                ..Cursor::default()
            },
        )?;
        out0.write(h);
        out1.write(t);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_riscv_auipc_jalr(
    profile: Profile,
    ip: u64,
    rd: u16,
    temp: u16,
    target: u64,
    out0: *mut Instruction,
    out1: *mut Instruction,
) -> i32 {
    if out0.is_null()
        || out1.is_null()
        || out0.addr().abs_diff(out1.addr()) < size_of::<Instruction>()
        || unsafe { (*out0).size } as usize != size_of::<Instruction>()
        || unsafe { (*out1).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let p = profile.try_into()?;
        let [head, tail] = riscv::auipc_jalr(p, ip, rd, temp, target)?;
        let h = Instruction::export(
            head,
            Cursor {
                ip: head.ip,
                ..Cursor::default()
            },
        )?;
        let t = Instruction::export(
            tail,
            Cursor {
                ip: tail.ip,
                ..Cursor::default()
            },
        )?;
        out0.write(h);
        out1.write(t);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_riscv_reg_name(reg: u16, abi: u8, out: *mut Name) -> i32 {
    if out.is_null() || abi > 1 {
        return 15;
    }
    guard(|| unsafe {
        let name = riscv::reg_name(reg, abi != 0).ok_or(e::Error::Operand)?;
        out.write(name.into());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_riscv_csr_name(csr: u32, out: *mut Name) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let name = riscv::csr_name(csr).ok_or(e::Error::Unsupported)?;
        out.write(name.into());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_riscv_effects(view: *const Instruction, out: *mut RiscvEffect) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        if i.profile.target != e::Target::Riscv {
            return Err(e::Error::Unsupported);
        }
        out.write(riscv::effects(&i)?.into());
        Ok(0)
    })
}
