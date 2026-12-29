use super::*;

/// Bit n names architectural register rn. Variable string counts use a
/// conservative union of possible accesses. Undefined writes are included
/// in gpr_written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Effects {
    /// Bitmask of potentially read GPRs (`r0..r31`).
    pub gpr_read: u32,
    /// Bitmask of potentially written GPRs (`r0..r31`).
    pub gpr_written: u32,
    /// Bitmask of GPRs left undefined.
    pub gpr_undefined: u32,
    /// True for `lswx`/`stswx` whose byte count comes from `XER`.
    pub byte_count_from_xer: bool,
}

/// Inspect GPR accesses of classic integer instructions, VLE and prefixed
/// GPR transfers. Vector and floating-point forms have distinct semantics.
pub fn effects(i: &Instruction<'_>) -> Option<Effects> {
    let vle = i.profile.options & VLE != 0;
    if i.profile.target != Target::Power
        || (!vle
            && (i.profile.options & VMX128 != 0
                && i.code != 0x7c20_07ec
                && crate::vmx128::Op::of(i).is_some()
                || vector::recipe(i.code).is_some()
                || fp::effects(i).is_some()
                || matches!(i.code >> 26, 59 | 63) && extended::lookup(i.code).is_some()))
    {
        return None;
    }
    let mut e = Effects::default();
    if vle {
        // e200z7 volatile GPR transfers have no explicit register operand.
        match i.code {
            0x1800_1000 => e.gpr_written = 0x1ff9,
            0x1800_1100 => e.gpr_read = 0x1ff9,
            _ => {}
        }
    }
    if i.modifiers & ATOMIC_MEMORY != 0 {
        if !i.available {
            return Some(e);
        }
        e.gpr_read = atomic_info(i)?.implicit_read;
    }
    for (n, &op) in i.operands().iter().enumerate() {
        match op {
            Reg(k @ 0..=31) => {
                let mut mask = 1u32 << k;
                if n == 0 {
                    if i.modifiers & GPR_PAIR != 0 {
                        mask |= mask << 1
                    }
                    if vle && matches!(i.code, 0x1800_0800 | 0x1800_0900) {
                        mask = u32::MAX << k;
                    }
                    if !vle && let Some(f) = form(i.code) {
                        match f.kind {
                            FromCr if matches!(i.operands[1], Imm(fxm) if !fxm.is_power_of_two()) =>
                            {
                                e.gpr_undefined = mask;
                            }
                            Multiple(_) => mask = u32::MAX << k,
                            String(load) => {
                                let Mem(m) = i.operands[1] else { return None };
                                if m.scale == 1 {
                                    e.byte_count_from_xer = true;
                                    mask = u32::MAX;
                                    if load {
                                        // A transfer reaching either address
                                        // register is architecturally invalid.
                                        let distance = |r: u16| u32::from(r.wrapping_sub(k) & 31);
                                        let count = distance(m.base).min(distance(m.index));
                                        if count == 0 {
                                            return None;
                                        }
                                        mask = range(k.into(), count);
                                        e.gpr_undefined = 1u32 << k;
                                    }
                                } else {
                                    let n = u32::from(m.width).div_ceil(32);
                                    if !(1..=8).contains(&n) {
                                        return None;
                                    }
                                    mask = range(k.into(), n);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                if i.effects.reads & (1 << n) != 0 {
                    e.gpr_read |= mask;
                }
                if i.effects.writes & (1 << n) != 0 {
                    e.gpr_written |= mask;
                }
            }
            Mem(m) => {
                if m.base < 32 && i.modifiers & ZERO_BASE == 0 {
                    e.gpr_read |= 1u32 << m.base;
                    if i.modifiers & WRITEBACK != 0 {
                        e.gpr_written |= 1u32 << m.base
                    }
                }
                if m.scale == 1 && m.index < 32 {
                    e.gpr_read |= 1u32 << m.index
                }
            }
            _ => {}
        }
    }
    Some(e)
}
