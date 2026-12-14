//! T32 branch widening and direct A64/T32 conditional transfers.
use super::*;

#[cfg(feature = "wip-arm32")]
pub(super) fn promote(i: &mut Instruction<'_>) -> bool {
    if i.profile.mode != 16 || i.modifiers & (arm::IN_IT | arm::IN_VPT) != 0 {
        return false;
    }
    if i.code == 0xa000 {
        i.code = arm::thumb_imm::Op::Adr.code();
        i.mnemonic = "adr.w";
        i.advance = 4;
        return true;
    }
    i.code = match i.code {
        0xd000 => 0xf000_8000,
        0xe000 => 0xf000_9000,
        _ => return false,
    };
    i.mnemonic = "b.w";
    i.advance = 4;
    true
}

#[derive(Clone, Copy)]
enum Predicate {
    Flags,
    Compare,
    CompareBranch,
    Bit,
    ThumbCompare,
}

fn predicate(i: &Instruction<'_>) -> Option<Predicate> {
    match (i.profile.mode, i.code) {
        (64, 0x5400_0000 | 0x5400_0010) | (16, 0xf000_8000) if arm::condition(i)? < 14 => {
            Some(Predicate::Flags)
        }
        (64, 0x3400_0000 | 0xb400_0000 | 0x3500_0000 | 0xb500_0000) => Some(Predicate::Compare),
        (64, 0x3600_0000 | 0xb600_0000 | 0x3700_0000 | 0xb700_0000) => Some(Predicate::Bit),
        (64, _) if arm::branch64::Form::of(i)?.feature() == arm::CMPBR => {
            Some(Predicate::CompareBranch)
        }
        (16, 0xb100 | 0xb900) => Some(Predicate::ThumbCompare),
        _ => None,
    }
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
    Some(
        if matches!(predicate(i)?, Predicate::CompareBranch) && needs_skip(i) {
            Expansion::CountedDirect
        } else {
            Expansion::ConditionalDirect
        },
    )
}

// The inverse of x > 63 needs x < 64 and the inverse of x < 0 needs
// x > -1. Neither constant fits the unsigned six-bit compare field.
fn needs_skip(i: &Instruction<'_>) -> bool {
    matches!(
        (i.code >> 21 & 7, i.operands[1]),
        (0 | 2, Operand::Imm(63)) | (1 | 3, Operand::Imm(0))
    )
}

fn invert_cmp(guard: &mut Instruction<'_>) -> Result<()> {
    let order = guard.code >> 21 & 7;
    guard.code ^= 1 << 21;
    if order < 4 {
        if let Operand::Imm(v) = guard.operands[1] {
            let value = if order & 1 == 0 {
                v.checked_add(1)
            } else {
                v.checked_sub(1)
            };
            guard.operands[1] = Operand::Imm(value.ok_or(Error::Range)?);
        } else {
            guard.operands.swap(0, 1);
        }
    }
    Ok(())
}

pub(super) fn guard_count(i: &Instruction<'_>) -> Option<u8> {
    Some(
        if matches!(predicate(i)?, Predicate::CompareBranch) && needs_skip(i) {
            2
        } else {
            1
        },
    )
}

// The same guard protects a direct branch and an indirect address sequence.
// In either case the false path skips the complete transfer.
pub(super) fn guard(
    i: &Instruction<'_>,
    ip: u64,
    body_len: u64,
    buffer: &mut [u8],
) -> Result<(usize, u64)> {
    let pred = predicate(i).ok_or(Error::Operand)?;
    let (index, len) = match pred {
        Predicate::Flags => (0, 4),
        Predicate::Compare => (1, 4),
        Predicate::Bit | Predicate::CompareBranch => (2, 4),
        Predicate::ThumbCompare => (1, 2),
    };
    let Operand::Target(target) = i.operands[index] else {
        return Err(Error::Operand);
    };
    let mut guard = *i;
    let skip = matches!(pred, Predicate::CompareBranch) && needs_skip(i);
    let distance = if skip { 8 } else { len + body_len };
    guard.operands[index] = Operand::Target(i.profile.next_ip(ip, distance));
    // Check the edited instruction with an in-range target before inversion.
    // Re-encoding validates all classes, widths and modifiers in both modes.
    arm::encode(&guard, ip, buffer)?;
    match pred {
        Predicate::CompareBranch if skip => {
            let transfer = ip.checked_add(8).ok_or(Error::Overflow)?;
            let mut jump = Instruction::new(i.profile, transfer - 4, &[], 0x1400_0000, "b");
            jump.flow = Flow::Branch;
            jump.operands[0] = Operand::Target(i.profile.next_ip(transfer, body_len));
            arm::encode(&jump, transfer - 4, &mut buffer[4..])?;
            return Ok((8, target));
        }
        Predicate::CompareBranch => invert_cmp(&mut guard)?,
        Predicate::Flags => guard.modifiers ^= 1,
        Predicate::Compare | Predicate::Bit => guard.code ^= 1 << 24,
        Predicate::ThumbCompare => guard.code ^= 1 << 11,
    }
    Ok((arm::encode(&guard, ip, buffer)?, target))
}

pub(super) fn encode(i: &Instruction<'_>, ip: u64, out: &mut [u8]) -> Result<usize> {
    let mut buffer = [0; 12];
    let (n, target) = guard(i, ip, 4, &mut buffer)?;
    let next = ip.checked_add(n as u64).ok_or(Error::Overflow)?;
    let (code, name) = if i.profile.mode == 64 {
        (0x1400_0000, "b")
    } else {
        (0xf000_9000, "b.w")
    };
    let mut jump = Instruction::new(i.profile, next, &[], code, name);
    jump.operands[0] = Operand::Target(target);
    jump.flow = Flow::Branch;
    let used = n + arm::encode(&jump, next, &mut buffer[n..])?;
    emit(out, &buffer[..used])
}
