use super::*;
pub use crate::access::Access;

/// Expand lists, implicit pairs and register addresses for a valid instruction.
/// On unpredictable inputs, the masks describe the encoded register fields,
/// including any colliding fields. There is no wrap from register 31 to 0.
pub fn effects(i: &Instruction<'_>) -> Option<Access> {
    if i.profile.target != Target::Mips || i.profile.options & MICROMIPS == 0 {
        return None;
    }
    let explicit_link = matches!(i.code, 0x0f3c | 0x1f3c | 0x4f3c | 0x5f3c);
    let mut a = crate::access::explicit(i, explicit_link);
    let bit = |r: u16| 1u32.checked_shl(r.into()).unwrap_or_default();
    match (i.code, i.operands()) {
        (
            0x45000000 | 0x45400000 | 0x44020000 | 0x440a0000 | 0x20005000 | 0x2000d000
            | 0x20007000 | 0x2000f000,
            [Imm(list), Mem(_)],
        ) => {
            a.register_mask = *list as u32;
            a.count = a.register_mask.count_ones() as u8;
        }
        (0x20001000 | 0x20009000 | 0x20004000 | 0x2000c000, [Reg(first), Mem(_)]) => {
            a.register_mask = bit(*first) | bit(first.saturating_add(1));
            a.count = 2;
        }
        (0x4c010000 | 0x47000000 | 0x44130000, _) => {
            a.gpr_read |= 1 << 29;
            a.gpr_written |= 1 << 29;
            if i.code != 0x4c010000 {
                a.gpr_read |= 1 << 31;
            }
        }
        (0x6c010000, _) => a.gpr_read |= 1 << 29,
        _ => {}
    }
    if a.memory_read {
        a.gpr_written |= a.register_mask;
    }
    if a.memory_written {
        a.gpr_read |= a.register_mask;
    }
    Some(crate::access::finish(a))
}
