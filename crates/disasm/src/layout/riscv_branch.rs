//! RISC-V compressed branch/jump widening and direct conditional expansion.
use super::*;
use crate::riscv::Form;

/// Widen compressed `c.j`, `c.jal`, `c.beqz`, and `c.bnez` to their 32-bit
/// counterparts `jal`, `beq`, and `bne`.
///
/// The caller must bind any [`Statement::Reference`] targeting the original
/// compressed operand slot before calling `promote`, because widening inserts
/// `x0` or `ra` ahead of the target operand.
pub(super) fn promote(i: &mut Instruction<'_>) -> bool {
    if i.profile.target != Target::Riscv {
        return false;
    }
    match Form::from_code(i.code) {
        Some(Form::CJ) => {
            let target = i.operands[0];
            i.code = Form::Jal as u32;
            i.mnemonic = Form::Jal.mnemonic();
            i.advance = 4;
            i.modifiers &= !riscv::MOD_COMPRESSED;
            i.operands = [
                Operand::Reg(riscv::REG_ZERO),
                target,
                Operand::None,
                Operand::None,
                Operand::None,
            ];
            true
        }
        Some(Form::CJal) => {
            let target = i.operands[0];
            i.code = Form::Jal as u32;
            i.mnemonic = Form::Jal.mnemonic();
            i.advance = 4;
            i.modifiers &= !riscv::MOD_COMPRESSED;
            i.operands = [
                Operand::Reg(riscv::REG_RA),
                target,
                Operand::None,
                Operand::None,
                Operand::None,
            ];
            true
        }
        Some(Form::CBeqz) => {
            let rs1 = i.operands[0];
            let target = i.operands[1];
            i.code = Form::Beq as u32;
            i.mnemonic = Form::Beq.mnemonic();
            i.advance = 4;
            i.modifiers &= !riscv::MOD_COMPRESSED;
            i.operands = [
                rs1,
                Operand::Reg(riscv::REG_ZERO),
                target,
                Operand::None,
                Operand::None,
            ];
            true
        }
        Some(Form::CBnez) => {
            let rs1 = i.operands[0];
            let target = i.operands[1];
            i.code = Form::Bne as u32;
            i.mnemonic = Form::Bne.mnemonic();
            i.advance = 4;
            i.modifiers &= !riscv::MOD_COMPRESSED;
            i.operands = [
                rs1,
                Operand::Reg(riscv::REG_ZERO),
                target,
                Operand::None,
                Operand::None,
            ];
            true
        }
        _ => false,
    }
}

fn invert_branch(form: Form) -> Option<Form> {
    Some(match form {
        Form::Beq => Form::Bne,
        Form::Bne => Form::Beq,
        Form::Blt => Form::Bge,
        Form::Bge => Form::Blt,
        Form::Bltu => Form::Bgeu,
        Form::Bgeu => Form::Bltu,
        _ => return None,
    })
}

pub(super) fn select(
    i: &Instruction<'_>,
    previous: Expansion,
    policy: BranchPolicy,
) -> Option<Expansion> {
    if previous != Expansion::None
        || !matches!(policy, BranchPolicy::Direct | BranchPolicy::Indirect)
    {
        return None;
    }
    let form = Form::from_code(i.code)?;
    invert_branch(form)?;
    Some(Expansion::ConditionalDirect)
}

pub(super) fn encode(i: &Instruction<'_>, ip: u64, out: &mut [u8]) -> Result<usize> {
    let form = Form::from_code(i.code).ok_or(Error::Operand)?;
    let inverted = invert_branch(form).ok_or(Error::Operand)?;
    let Operand::Target(target) = i.operands[2] else {
        return Err(Error::Operand);
    };
    let mut buffer = [0u8; 8];
    let skip_ip = i.profile.next_ip(ip, 8);
    let mut guard = Instruction::new(i.profile, ip, &[], inverted as u32, inverted.mnemonic());
    guard.advance = 4;
    guard.flow = Flow::Conditional;
    guard.operands = [
        i.operands[0],
        i.operands[1],
        Operand::Target(skip_ip),
        Operand::None,
        Operand::None,
    ];
    let first = riscv::encode(&guard, ip, &mut buffer[..4])?;
    if first != 4 {
        return Err(Error::Context);
    }
    let jump_ip = i.profile.next_ip(ip, 4);
    let mut jump = Instruction::new(
        i.profile,
        jump_ip,
        &[],
        Form::Jal as u32,
        Form::Jal.mnemonic(),
    );
    jump.advance = 4;
    jump.flow = Flow::Branch;
    jump.operands = [
        Operand::Reg(riscv::REG_ZERO),
        Operand::Target(target),
        Operand::None,
        Operand::None,
        Operand::None,
    ];
    let second = riscv::encode(&jump, jump_ip, &mut buffer[4..])?;
    if second != 4 {
        return Err(Error::Context);
    }
    emit(out, &buffer)
}

/// Split a PC-relative offset `target - ip` into `(hi20, lo12)` matching
/// `riscv::auipc_addi` / `riscv::auipc_jalr`.
pub(super) fn split_pcrel(profile: Profile, ip: u64, target: u64) -> Result<(u32, i64)> {
    if profile.mode == 32 {
        let delta = (target as u32).wrapping_sub(ip as u32);
        let hi20 = delta.wrapping_add(0x800) >> 12;
        let lo12 = delta.wrapping_sub(hi20 << 12) as i32 as i64;
        Ok((hi20 & 0xfffff, lo12))
    } else {
        let delta = target.wrapping_sub(ip) as i64;
        let adj = delta.checked_add(0x800).ok_or(Error::Range)?;
        let hi = adj >> 12;
        if !(-0x80000..=0x7ffff).contains(&hi) {
            return Err(Error::Range);
        }
        let lo = delta - (hi << 12);
        Ok(((hi as u32) & 0xfffff, lo))
    }
}

/// Encode `auipc` with a bound [`Operand::Target`] in slot 1, or `addi`/`jalr`
/// with a bound [`Operand::Target`] in slot 2 (assuming the paired `auipc` is
/// four bytes earlier).
pub(super) fn encode_pcrel(i: &Instruction<'_>, ip: u64, out: &mut [u8]) -> Option<Result<usize>> {
    if i.profile.target != Target::Riscv {
        return None;
    }
    match Form::from_code(i.code) {
        Some(Form::Auipc) => {
            let Operand::Target(target) = i.operands[1] else {
                return None;
            };
            let mut concrete = *i;
            let (hi20, _) = match split_pcrel(i.profile, ip, target) {
                Ok(pair) => pair,
                Err(e) => return Some(Err(e)),
            };
            concrete.operands[1] = Operand::Imm(u64::from(hi20));
            Some(riscv::encode(&concrete, ip, out))
        }
        Some(Form::Addi | Form::Jalr) => {
            let Operand::Target(target) = i.operands[2] else {
                return None;
            };
            let auipc_ip = i.profile.next_ip(ip, (-4i64) as u64);
            let (_, lo12) = match split_pcrel(i.profile, auipc_ip, target) {
                Ok(pair) => pair,
                Err(e) => return Some(Err(e)),
            };
            let mut concrete = *i;
            concrete.operands[2] = Operand::Signed(lo12);
            Some(riscv::encode(&concrete, ip, out))
        }
        _ => None,
    }
}

pub(super) fn is_pcrel_lo(i: &Instruction<'_>) -> bool {
    i.profile.target == Target::Riscv
        && matches!(Form::from_code(i.code), Some(Form::Addi | Form::Jalr))
        && matches!(i.operands[2], Operand::Target(_))
}

pub(super) fn validate(blocks: &[Block<'_>], map: &[Mapping]) -> Outcome<()> {
    for (n, m) in map.iter().enumerate() {
        let s = blocks[m.block].statements[m.index];
        let Some(i) = s.instruction() else {
            continue;
        };
        if i.profile.target != Target::Riscv {
            return Ok(());
        }
        let fail = |reason| Failure {
            statement: n,
            reason,
        };
        if i.code == Form::Auipc as u32
            && !matches!(s, Statement::Reference(_, 1, _))
            && let Some((old_ip, _)) = m.source
            && old_ip != m.ip
        {
            return Err(fail(Error::Context));
        }
        if is_pcrel_lo(&i) {
            let prev = map[..n].iter().rev().find(|prev| {
                !matches!(
                    blocks[prev.block].statements[prev.index],
                    Statement::Bind(_)
                )
            });
            let Some(prev) = prev else {
                return Err(fail(Error::Context));
            };
            if prev.block != m.block || i.profile.next_ip(prev.ip, 4) != m.ip {
                return Err(fail(Error::Context));
            }
            let Some(head) = blocks[prev.block].statements[prev.index].instruction() else {
                return Err(fail(Error::Context));
            };
            if head.code != Form::Auipc as u32 || head.operands[0] != i.operands[1] {
                return Err(fail(Error::Context));
            }
            if let (Statement::Reference(_, 1, head_label), Statement::Reference(_, 2, tail_label)) =
                (blocks[prev.block].statements[prev.index], s)
                && head_label != tail_label
            {
                return Err(fail(Error::Context));
            }
        }
    }
    Ok(())
}
