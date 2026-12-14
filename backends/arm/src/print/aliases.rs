//! A64 preferred spellings which change the printed operand list.
use super::*;

/// Preferred scalar aliases which omit one zero register. Keep operand
/// indices in the base instruction so symbolic tokens can refer to it.
pub(super) fn omit_zero(i: &Instruction<'_>) -> Option<(&'static str, usize)> {
    let [Reg(d), Reg(n), _, kind, shift] = i.operands else {
        return None;
    };
    let zero = if i.code >> 31 == 0 { WZR } else { XZR };
    let shifted = i.code & 0x1f20_0000 == 0x0b00_0000;
    let add_sub =
        shifted || i.code & 0x1fe0_0000 == 0x0b20_0000 || i.code & 0x1f80_0000 == 0x1100_0000;
    let logical = i.code & 0x1f00_0000 == 0x0a00_0000;
    let carry = i.code & 0x1fe0_fc00 == 0x1a00_0000;
    Some(match i.mnemonic {
        "adds" if add_sub && d == zero => ("cmn", 0),
        "subs" if add_sub && d == zero => ("cmp", 0),
        "ands" if logical && d == zero => ("tst", 0),
        "sub" if shifted && n == zero => ("neg", 1),
        "subs" if shifted && n == zero => ("negs", 1),
        "sbc" if carry && n == zero => ("ngc", 1),
        "sbcs" if carry && n == zero => ("ngcs", 1),
        "orn" if logical && n == zero => ("mvn", 1),
        "orr" if logical && n == zero && (kind, shift) == (Imm(0), Imm(0)) => ("mov", 1),
        _ => return None,
    })
}

pub(super) fn render<O: Out>(i: &Instruction<'_>, group: Group, o: &mut O) -> Option<Fmt> {
    let [a, b, c, d, _] = i.operands;
    if group.system && i.mnemonic == "hint" {
        let (name, suffix) = system::Hint::of(i)?.spelling()?;
        return Some(hint(o, name, suffix));
    }
    let Reg(rd) = a else { return None };
    // AdvSIMD SSHLL/USHLL satisfy immb == 000 and BitCount(immh) == 1
    // precisely at shift zero. Preserve Q in the upper-half mnemonic.
    if i.code & 0x9f80_fc00 == 0x0f00_a400
        && let (Reg(rn), Imm(0)) = (b, c)
    {
        let name = match i.mnemonic {
            "sshll" => "sxtl",
            "sshll2" => "sxtl2",
            "ushll" => "uxtl",
            "ushll2" => "uxtl2",
            _ => return None,
        };
        return Some(two_registers(o, name, 0, [rd, rn]));
    }
    if i.code & 0x7f80_0000 == 0x1100_0000
        && (c, d) == (Imm(0), Imm(0))
        && let Reg(rn) = b
        && (matches!(rn, SP | WSP) || matches!(rd, SP | WSP))
    {
        return Some(two_registers(o, "mov", 0, [rd, rn]));
    }
    if group.immediate && matches!(i.mnemonic, "movn" | "movz") {
        let (Imm(value @ 0..=65535), Imm(shift @ (0 | 16 | 32 | 48))) = (b, c) else {
            return None;
        };
        let narrow = i.code >> 31 == 0;
        let inverted = i.mnemonic == "movn";
        // With a nonzero shift the immediate zero loses the shift field.
        // On W registers MOVN #65535 would become MOVZ of the other half.
        if value == 0 && shift != 0 || narrow && (shift > 16 || inverted && value == 65535) {
            return None;
        }
        let bits = value << shift;
        let bits = if inverted { !bits } else { bits };
        let constant = if narrow {
            (bits as i32) as i64
        } else {
            bits as i64
        };
        return Some(move_constant(o, rd, constant));
    }
    // The remaining aliases are data processing with registers.
    let (true, Reg(rn), Reg(rm)) = (group.register, b, c) else {
        return None;
    };
    if i.mnemonic == "subps" && rd == XZR {
        return Some(two_registers(o, "cmpp", 1, [rn, rm]));
    }
    if i.mnemonic == "irg" && rm == XZR {
        return Some(two_registers(o, "irg", 0, [rd, rn]));
    }
    if matches!(i.mnemonic, "csinc" | "csinv" | "csneg") && rn == rm {
        let cc = condition(i)?;
        if cc >= 14 {
            return None;
        }
        let zero = matches!(rn, WZR | XZR);
        let (name, src) = match i.mnemonic {
            "csinc" if zero => ("cset", None),
            "csinv" if zero => ("csetm", None),
            "csinc" => ("cinc", Some(rn)),
            "csinv" => ("cinv", Some(rn)),
            _ => ("cneg", Some(rn)),
        };
        return Some(conditional(o, name, rd, src, cc ^ 1));
    }
    if matches!(d, Reg(XZR | WZR)) {
        let name = match i.mnemonic {
            "madd" => "mul",
            "msub" => "mneg",
            "smaddl" => "smull",
            "smsubl" => "smnegl",
            "umaddl" => "umull",
            "umsubl" => "umnegl",
            _ => return None,
        };
        return Some(product(o, name, [rd, rn, rm]));
    }
    None
}

fn hint<O: Out>(o: &mut O, name: &str, suffix: &str) -> Fmt {
    out::text(o, Role::Mnemonic, name)?;
    if !suffix.is_empty() {
        o.separator(true)?;
        o.operand(0);
        out::text(
            o,
            if suffix == "x16" {
                Role::Register
            } else {
                Role::Decorator
            },
            suffix,
        )?;
    }
    Ok(())
}

fn move_constant<O: Out>(o: &mut O, rd: u16, constant: i64) -> Fmt {
    out::text(o, Role::Mnemonic, "mov")?;
    o.separator(true)?;
    o.operand(0);
    reg(o, rd, true)?;
    o.separator(false)?;
    o.operand(1);
    o.write_char('#')?;
    out::integer(o, constant)
}

fn conditional<O: Out>(o: &mut O, name: &str, rd: u16, src: Option<u16>, cc: u8) -> Fmt {
    out::text(o, Role::Mnemonic, name)?;
    o.separator(true)?;
    o.operand(0);
    reg(o, rd, true)?;
    if let Some(rn) = src {
        o.separator(false)?;
        o.operand(1);
        reg(o, rn, true)?;
    }
    o.separator(false)?;
    o.clear_operand();
    out::text(o, Role::Decorator, COND[cc as usize])
}

fn two_registers<O: Out>(o: &mut O, name: &str, first: usize, args: [u16; 2]) -> Fmt {
    out::text(o, Role::Mnemonic, name)?;
    for (n, r) in args.into_iter().enumerate() {
        o.separator(n == 0)?;
        o.operand(first + n);
        reg(o, r, true)?;
    }
    Ok(())
}

fn product<O: Out>(o: &mut O, name: &str, args: [u16; 3]) -> Fmt {
    out::text(o, Role::Mnemonic, name)?;
    for (n, r) in args.into_iter().enumerate() {
        o.separator(n == 0)?;
        o.operand(n);
        reg(o, r, true)?;
    }
    Ok(())
}
