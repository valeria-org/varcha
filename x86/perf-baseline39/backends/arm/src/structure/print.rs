use super::*;
use crate::print::reg;
use core::fmt::{self, Write};
use varcha_core::printing::{Printer, Role};

pub(crate) fn render(
    i: &Instruction<'_>,
    o: &mut Printer<'_, '_>,
    conditions: [&str; 16],
) -> fmt::Result {
    let meta = info(i).ok_or(fmt::Error)?;
    let [Reg(first), _, Mem(m), lane, _] = i.operands else {
        return Err(fmt::Error);
    };
    o.group(Role::Mnemonic, |o| {
        o.write_str(meta.mnemonic())?;
        if let Some(cc) = condition(i) {
            o.write_str(conditions[cc as usize])?
        }
        write!(o, ".{}", meta.element_bits)
    })?;
    o.separator(true)?;
    o.operand(0);
    o.write_char('{')?;
    for n in 0..meta.registers {
        if n > 0 {
            o.write_str(", ")?;
        }
        o.operand(usize::from(n != 0));
        reg(o, first + u16::from(n * meta.stride), false)?;
        if meta.kind != Kind::Multiple {
            o.write_char('[')?;
            if let Imm(index) = lane {
                o.operand(3);
                o.tag(Role::Index, index)?;
            }
            o.write_char(']')?;
        }
    }
    o.write_char('}')?;
    o.separator(false)?;
    o.operand(2);
    o.write_char('[')?;
    reg(o, m.base, false)?;
    if meta.alignment_bits != 0 {
        o.write_char(':')?;
        o.unsigned(meta.alignment_bits.into())?;
    }
    o.write_char(']')?;
    match meta.update {
        Update::None => Ok(()),
        Update::Immediate => o.write_char('!'),
        Update::Register => {
            o.separator(false)?;
            o.operand(2);
            reg(o, m.index, false)
        }
    }
}
