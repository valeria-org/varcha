use super::*;
use crate::print::reg;
use core::fmt::{self, Write};
use varcha_core::printing::{Printer, ReferenceKind, Role};

pub(crate) fn render(
    i: &Instruction<'_>,
    o: &mut Printer<'_, '_>,
    conditions: [&str; 16],
) -> Option<fmt::Result> {
    let f = descriptor(i)?;
    Some(format_vfp(i, o, f, conditions))
}

fn format_vfp(
    i: &Instruction<'_>,
    o: &mut Printer<'_, '_>,
    f: Form,
    conditions: [&str; 16],
) -> fmt::Result {
    let mut name = f.name;
    let wb = i.modifiers & WRITEBACK != 0;
    let stack = f.shape == List
        && !o.options.no_aliases
        && wb
        && matches!(i.operands[0], Mem(Memory { base: 13, .. }))
        && matches!(name, "vldmia" | "vstmdb");
    if stack {
        name = if name == "vldmia" { "vpop" } else { "vpush" };
    }
    o.group(Role::Mnemonic, |o| {
        o.write_str(name)?;
        if let Some(cc) = condition(i) {
            o.write_str(conditions[cc as usize])?;
        }
        for suffix in f.suffix {
            if !suffix.is_empty() {
                write!(o, ".{suffix}")?;
            }
        }
        Ok(())
    })?;
    if f.shape == List {
        let [Mem(m), Reg(first), Imm(count @ 1..=32), ..] = i.operands else {
            return Err(fmt::Error);
        };
        if first > 319 {
            return Err(fmt::Error);
        }
        if !stack {
            o.separator(true)?;
            o.operand(0);
            reg(o, m.base, false)?;
            if wb {
                o.write_char('!')?;
            }
        }
        o.separator(stack)?;
        o.operand(1);
        o.write_char('{')?;
        for n in 0..count {
            if n > 0 {
                o.write_str(", ")?;
                o.operand(2);
            }
            reg(o, first + n as u16, false)?;
        }
        return o.write_char('}');
    }
    for (slot, op) in i.operands().iter().enumerate() {
        if slot == 2 && matches!(f.shape, Lane(_)) {
            break;
        }
        o.separator(slot == 0)?;
        o.operand(slot);
        match *op {
            Reg(r) => {
                reg(o, r, false)?;
                if r >= 160 && matches!(f.shape, Lane(_)) {
                    let Imm(index) = i.operands[2] else {
                        return Err(fmt::Error);
                    };
                    o.operand(2);
                    o.write_char('[')?;
                    o.unsigned(index)?;
                    o.write_char(']')?;
                }
            }
            Operand::Index(n) => {
                let id = u8::try_from(n).map_err(|_| fmt::Error)?;
                o.tag(
                    Role::Register,
                    System::from_selector(id).ok_or(fmt::Error)?.name(),
                )?;
            }
            Imm(n) => {
                o.write_char('#')?;
                if f.shape == Immediate {
                    let value = immediate(i).ok_or(fmt::Error)?;
                    o.tag(Role::Immediate, format_args!("{value:?}"))?;
                } else {
                    o.unsigned(n)?;
                }
            }
            Mem(m) => {
                let off = if let Some(address) = m.target {
                    if let Some(s) = o.resolve(ReferenceKind::Memory, address, None) {
                        o.symbol(s)?;
                        continue;
                    }
                    i64::from((address as u32).wrapping_sub(transfer::pc(i.profile, i.ip)) as i32)
                } else {
                    m.displacement
                };
                o.write_char('[')?;
                reg(o, m.base, false)?;
                if off != 0 || transfer::negative_zero(i) {
                    o.write_str(", #")?;
                    if off == 0 {
                        o.write_char('-')?;
                    }
                    o.signed(Role::Displacement, off, false)?;
                }
                o.write_char(']')?;
            }
            _ => return Err(fmt::Error),
        }
    }
    Ok(())
}
