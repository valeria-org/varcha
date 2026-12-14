//! Power VLE widening and classic conditional transfers.
use super::*;

pub(super) fn promote(i: &mut Instruction<'_>) -> bool {
    if i.profile.options & power::VLE == 0 {
        return false;
    }
    let (code, name) = match i.code {
        power::vle::SE_BC
            if matches!(i.operands[0], Operand::Imm(0..=1))
                && matches!(i.operands[1], Operand::Imm(0..=3)) =>
        {
            (power::vle::E_BC, "e_bc")
        }
        power::vle::SE_B => (power::vle::E_B, "e_b"),
        power::vle::SE_BL => (power::vle::E_BL, "e_bl"),
        _ => return false,
    };
    i.code = code;
    i.mnemonic = name;
    i.advance = 4;
    true
}

pub(super) fn select(
    i: &Instruction<'_>,
    previous: Expansion,
    policy: BranchPolicy,
) -> Option<Expansion> {
    (previous == Expansion::None
        && matches!(policy, BranchPolicy::Direct | BranchPolicy::Indirect)
        && if i.profile.options & power::VLE != 0 {
            i.code == power::vle::E_BC
        } else {
            matches!(i.code, 0x4000_0000 | 0x4000_0002)
                && matches!(i.operands[0], Operand::Imm(bo) if bo & 20 != 20)
        })
    .then_some(Expansion::CountedDirect)
}

pub(super) fn encode(i: &Instruction<'_>, ip: u64, out: &mut [u8]) -> Result<usize> {
    let Operand::Target(target) = i.operands[2] else {
        return Err(Error::Operand);
    };
    let p = i.profile;
    let absolute = i.code & 2 != 0;
    let mut bytes = [0; 12];
    let mut guard = *i;
    if absolute {
        // Validate BCA before changing its AA bit for the local edge.
        guard.operands[2] = Operand::Target(0);
        power::encode(&guard, ip, &mut bytes)?;
        guard.code = 0x4000_0000;
        guard.modifiers &= !power::ABSOLUTE;
    }
    // Preserve BO and BI. A condition can test both CR and CTR, decrementing
    // CTR exactly once. Its complement need not be expressible as a single BC.
    let transfer = ip.checked_add(8).ok_or(Error::Overflow)?;
    guard.operands[2] = Operand::Target(transfer);
    power::encode(&guard, ip, &mut bytes)?;
    let skip = ip + 4;
    let (code, name) = if p.options & power::VLE == 0 {
        (0x4800_0000, "b")
    } else {
        (power::vle::E_B, "e_b")
    };
    let mut jump = Instruction::new(p, skip, &[], code, name);
    jump.operands[0] = Operand::Target(p.next_ip(ip, 12));
    jump.flow = Flow::Branch;
    power::encode(&jump, skip, &mut bytes[4..])?;
    if absolute {
        jump.code |= 2;
        jump.modifiers = power::ABSOLUTE;
    }
    jump.operands[0] = Operand::Target(target);
    power::encode(&jump, transfer, &mut bytes[8..])?;
    emit(out, &bytes)
}
