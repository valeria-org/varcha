//! Aliases that need a different printed operand layout. Stay on the
//! original instruction so register and symbol tokens keep their source slots.
use super::*;

pub(super) fn render(i: &Instruction<'_>, o: &mut Printer<'_, '_>) -> Option<Fmt> {
    let [Reg(rt), second, third, ..] = i.operands else {
        return None;
    };
    if i.profile.mode == 32
        && !o.options.no_aliases
        && let Mem(m) = second
    {
        if m.base != 13 || m.width != 32 || m.target.is_some() || i.modifiers & INDEXED != 0 {
            return None;
        }
        let name = match (i.code, m.displacement) {
            (0x0520_0000, -4) => "push",
            (0x0410_0000, 4) => "pop",
            _ => return None,
        };
        return Some((|| {
            o.group(Role::Mnemonic, |o| {
                o.write_str(name)?;
                if let Some(cc) = condition(i) {
                    o.write_str(COND[cc as usize])?;
                }
                Ok(())
            })?;
            o.separator(true)?;
            o.operand(0);
            o.write_char('{')?;
            reg(o, rt, false)?;
            o.write_char('}')
        })());
    }
    if i.profile.mode != 16 || !o.options.no_aliases {
        return None;
    }
    // Thumb MOV (immediate shift) T2 and MOV (register shift) T1/T2
    // are stored as the individual shifts. T1's read/write Rdm occurs twice.
    let Reg(rm) = second else { return None };
    let (shift, repeat, wide) = match i.code {
        0 | 0x0800 | 0x1000 if matches!(third, Imm(_)) => (i.code >> 11, false, false),
        0x4080 => (0, true, false),
        0x40c0 => (1, true, false),
        0x4100 => (2, true, false),
        0x41c0 => (3, true, false),
        code if code & !0x0070_0000 == 0xfa00_f000 => (code >> 21 & 3, false, true),
        _ => return None,
    };
    let flags = if wide {
        i.code & 0x0010_0000 != 0
    } else {
        i.modifiers & IN_IT == 0
    };
    Some((|| {
        o.group(Role::Mnemonic, |o| {
            o.write_str(if flags { "movs" } else { "mov" })?;
            if let Some(cc) = condition(i).filter(|&cc| cc != 14) {
                o.write_str(COND[cc as usize])?;
            }
            if wide {
                o.write_str(".w")?;
            }
            Ok(())
        })?;
        o.separator(true)?;
        o.operand(0);
        reg(o, rt, false)?;
        o.separator(false)?;
        o.operand(usize::from(!repeat));
        reg(o, if repeat { rt } else { rm }, false)?;
        o.separator(false)?;
        out::text(
            o,
            Role::Decorator,
            ["lsl", "lsr", "asr", "ror"][shift as usize],
        )?;
        o.write_char(' ')?;
        o.operand(if repeat { 1 } else { 2 });
        match if repeat { second } else { third } {
            Imm(n) => {
                o.write_char('#')?;
                out::unsigned(o, n)
            }
            Reg(r) => reg(o, r, false),
            _ => Err(core::fmt::Error),
        }
    })())
}

pub(super) fn literal(i: &Instruction<'_>, target: u64, o: &mut Printer<'_, '_>) -> Fmt {
    if let Some(s) = o.resolve(ReferenceKind::Memory, target, None) {
        return o.symbol(s);
    }
    let base = vfp::transfer::pc(i.profile, i.ip);
    let offset = u32::try_from(target)
        .map_err(|_| core::fmt::Error)?
        .wrapping_sub(base) as i32;
    o.write_char('[')?;
    reg(o, 15, false)?;
    o.write_str(", #")?;
    // Match the source sign preserved by the respective integer encoders.
    // T1 LDR has no sign field.
    let negative_zero = if i.profile.mode == 16 {
        thumb_mem::negative_zero(i)
    } else {
        i.bytes.len() == 4 && vfp::transfer::negative_zero(i)
    };
    if offset == 0 && negative_zero {
        out::text(o, Role::Operator, "-")?;
    }
    out::signed(o, Role::Displacement, offset.into(), false)?;
    o.write_char(']')
}
