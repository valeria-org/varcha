use super::*;
use crate::print::reg;
use core::fmt::{self, Write};
use varcha_core::printing::{Printer, Role};

pub(crate) fn render(
    i: &Instruction<'_>,
    o: &mut Printer<'_, '_>,
    conditions: [&str; 16],
) -> Option<fmt::Result> {
    Some(vector(i, o, descriptor(i)?, conditions))
}
fn vector(
    i: &Instruction<'_>,
    o: &mut Printer<'_, '_>,
    f: Form,
    conditions: [&str; 16],
) -> fmt::Result {
    let mov = !o.options.no_aliases
        && f.shape == Three
        && f.name == "vorr"
        && i.operands[1] == i.operands[2];
    o.group(Role::Mnemonic, |o| {
        o.write_str(if mov { "vmov" } else { f.name })?;
        if let Some(cc) = condition(i) {
            o.write_str(conditions[cc as usize])?
        }
        if !f.suffix.is_empty() {
            write!(o, ".{}", f.suffix)?
        }
        Ok(())
    })?;
    let lane = match f.shape {
        Duplicate(_) => Some(2),
        By(_) | Complex(_) => Some(3),
        _ => None,
    };
    for (slot, &op) in i.operands().iter().enumerate() {
        if slot == 2 && (mov || f.shape == Table) {
            continue;
        }
        if lane == Some(slot) {
            o.operand(slot);
            let Imm(index) = op else {
                return Err(fmt::Error);
            };
            o.write_char('[')?;
            o.unsigned(index)?;
            o.write_char(']')?;
            continue;
        }
        o.separator(slot == 0)?;
        o.operand(slot);
        match op {
            Reg(r @ 288..=319) if slot == 1 && f.shape == Table => {
                let Imm(count @ 1..=4) = i.operands[2] else {
                    return Err(fmt::Error);
                };
                o.write_char('{')?;
                for n in 0..count {
                    if n != 0 {
                        o.write_str(", ")?;
                        o.operand(2);
                    }
                    reg(o, r + n as u16, false)?;
                }
                o.write_char('}')?;
            }
            Reg(r) => reg(o, r, false)?,
            Imm(n) => {
                o.write_char('#')?;
                if f.shape == Modified {
                    if f.suffix == "f32" {
                        let value = immediate(i).ok_or(fmt::Error)?;
                        o.tag(Role::Immediate, format_args!("{value:?}"))?;
                    } else {
                        o.hex(n)?;
                    }
                } else {
                    o.unsigned(n)?;
                }
            }
            _ => return Err(fmt::Error),
        }
    }
    Ok(())
}
