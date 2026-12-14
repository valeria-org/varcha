//! Explicit x86 range extensions. No scratch registers or flag writes.
//! The indirect policy also permits an inline pointer load and an indirect edge.
use super::*;

pub(super) fn select(
    i: &Instruction<'_>,
    previous: Expansion,
    policy: BranchPolicy,
) -> Option<Expansion> {
    if i.profile.target != Target::X86
        || !matches!(policy, BranchPolicy::Direct | BranchPolicy::Indirect)
    {
        return None;
    }
    if let Some(k) = x86::knc_form(i) {
        return (i.profile.mode == 64
            && policy == BranchPolicy::Indirect
            && previous == Expansion::None
            && !k.is_mvex()
            && matches!(k.opcode(), 0x84 | 0x85)
            && i.modifiers == 0
            && matches!(i.operands(), [Operand::Reg(_), Operand::Target(_)]))
        .then_some(Expansion::ConditionalIndirect);
    }
    if !matches!(i.operands(), [Operand::Target(_)]) {
        return None;
    }
    let op = i.code & 0x3ff;
    // A long-mode AMD rel16 transfer truncates IP and a near CALL
    // also pushes a 16-bit return address. A 64-bit stub changes both.
    if i.profile.mode == 64 && x86::width(i) == 16 {
        return None;
    }
    if matches!(op, 0xe0..=0xe3)
        && i.modifiers & !(x86::ADDR_OVERRIDE | x86::HINT_F2 | x86::HINT_F3) == 0
    {
        return match previous {
            Expansion::None => Some(Expansion::CountedDirect),
            Expansion::CountedDirect
                if i.profile.mode == 64 && policy == BranchPolicy::Indirect =>
            {
                Some(Expansion::CountedIndirect)
            }
            _ => None,
        };
    }
    if i.profile.mode != 64
        || policy != BranchPolicy::Indirect
        || previous != Expansion::None
        || i.modifiers != 0
    {
        return None;
    }
    match op {
        0xe9 => Some(Expansion::JumpIndirect),
        0xe8 => Some(Expansion::CallIndirect),
        0x180..=0x18f => Some(Expansion::ConditionalIndirect),
        _ => None,
    }
}

pub(super) fn encode(
    i: &Instruction<'_>,
    ip: u64,
    kind: Expansion,
    out: &mut [u8],
) -> Result<usize> {
    let mask_branch = x86::knc_form(i).is_some();
    let target_index = usize::from(mask_branch);
    let Operand::Target(target) = i.operands[target_index] else {
        return Err(Error::Operand);
    };
    // Validate the actual source form against an in-range target before using
    // the selected expansion. An invalid edit must never turn into a transfer.
    let mut probe = *i;
    let local = |ip| i.profile.next_ip(ip, 0);
    probe.operands[target_index] = Operand::Target(local(ip));
    let mut bytes = [0u8; 32];
    let len = x86::encode(&probe, ip, &mut bytes)?;
    let start = match kind {
        Expansion::CountedDirect | Expansion::CountedIndirect => {
            // Keep the original count size and predicate. On fallthrough,
            // the new short jump skips the transfer and any literal.
            probe.operands[0] = Operand::Target(local(ip.wrapping_add(len as u64 + 2)));
            x86::encode(&probe, ip, &mut bytes)?;
            bytes[len] = 0xeb;
            if kind == Expansion::CountedDirect {
                let mut jump = x86::jump(i.profile, target)?;
                if !x86::promote(&mut jump) {
                    return Err(Error::Unsupported);
                }
                let n = x86::encode(
                    &jump,
                    ip.wrapping_add(len as u64 + 2),
                    &mut bytes[len + 2..],
                )?;
                bytes[len + 1] = n as u8;
                return emit(out, &bytes[..len + 2 + n]);
            }
            bytes[len + 1] = 14;
            len + 2
        }
        Expansion::ConditionalIndirect if mask_branch => {
            // Invert the mask predicate and skip both the indirect JMP
            // and its literal. JKZD and JKNZD leave all flags untouched.
            // The language bindings supply a form ID and omit the display
            // mnemonic. Recover the predicate from the checked form itself.
            let inverse = match x86::knc_form(i).ok_or(Error::Invalid)?.mnemonic() {
                "jkzd" => "jknzd",
                "jknzd" => "jkzd",
                _ => return Err(Error::Invalid),
            };
            let short = x86::KncForm::named(inverse)
                .find(|f| f.opcode_map() == 0)
                .ok_or(Error::Unsupported)?;
            let branch = short.build(
                i.profile,
                &[i.operands[0], Operand::Target(ip.wrapping_add(5 + 14))],
                x86::MvexOptions::default(),
            )?;
            x86::encode(&branch, ip, &mut bytes)?
        }
        Expansion::ConditionalIndirect => {
            let cc = x86::condition(i).ok_or(Error::Invalid)?;
            bytes[0] = 0x70 | cc.inverse() as u8;
            bytes[1] = 14;
            2
        }
        Expansion::JumpIndirect => 0,
        Expansion::CallIndirect => {
            // The pushed return address points at a short jump over the pointer.
            bytes[..8].copy_from_slice(&[0xff, 0x15, 2, 0, 0, 0, 0xeb, 8]);
            bytes[8..16].copy_from_slice(&target.to_le_bytes());
            return emit(out, &bytes[..16]);
        }
        _ => return Err(Error::Invalid),
    };
    bytes[start..start + 6].copy_from_slice(&[0xff, 0x25, 0, 0, 0, 0]);
    bytes[start + 6..start + 14].copy_from_slice(&target.to_le_bytes());
    emit(out, &bytes[..start + 14])
}
