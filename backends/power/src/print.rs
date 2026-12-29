use super::*;
use core::fmt::{Result as Fmt, Write};
use varcha_core::{
    Syntax,
    printing::{Printer, ReferenceKind, Role},
};

/// Format `i` into `out` using `syntax` with default alias substitution enabled.
pub fn format(i: &Instruction<'_>, syntax: Syntax, out: &mut dyn Write) -> Fmt {
    let mut buf = crate::inst::StackBuf::new();
    match render(i, &mut Printer::plain(&mut buf, syntax)) {
        Ok(()) => out.write_str(buf.as_str()),
        Err(_) if buf.overflow => render(i, &mut Printer::plain(out, syntax)),
        Err(e) => Err(e),
    }
}
/// Format `i` into `out`, controlling whether architectural aliases are used.
pub fn format_aliases(i: &Instruction<'_>, aliases: bool, out: &mut dyn Write) -> Fmt {
    let mut p = Printer::plain(out, Syntax::Default);
    p.options.no_aliases = !aliases;
    render(i, &mut p)
}
fn branch_alias(mnemonic: &'static str, bo: u64, bi: u64) -> (&'static str, u8) {
    let names = match mnemonic {
        "se_bc" if bi < 4 => [
            "se_bge", "se_ble", "se_bne", "se_bns", "se_blt", "se_bgt", "se_beq", "se_bso",
        ],
        "e_bc" => [
            "e_bge", "e_ble", "e_bne", "e_bns", "e_blt", "e_bgt", "e_beq", "e_bso",
        ],
        "e_bcl" => [
            "e_bgel", "e_blel", "e_bnel", "e_bnsl", "e_bltl", "e_bgtl", "e_beql", "e_bsol",
        ],
        _ => return (mnemonic, 7),
    };
    if bo < 2 && bi < 16 {
        return (
            names[(bo * 4 + bi % 4) as usize],
            if bi < 4 { 4 } else { 6 },
        );
    }
    // Keep an ignored nonzero BI visible so assembly can preserve it.
    match (mnemonic, bo, bi) {
        ("e_bc", 2, 0) => ("e_bdnz", 4),
        ("e_bc", 3, 0) => ("e_bdz", 4),
        ("e_bcl", 2, 0) => ("e_bdnzl", 4),
        ("e_bcl", 3, 0) => ("e_bdzl", 4),
        _ => (mnemonic, 7),
    }
}
/// Render `i` into a structured [`Printer`].
pub fn render(i: &Instruction<'_>, out: &mut Printer<'_, '_>) -> Fmt {
    out.begin(i.profile.target);
    let aliases = !out.options.no_aliases;
    let [a, b, c, ..] = i.operands;
    // Alias expansion keeps the original operand indexes. A mask selects
    // displayed operand slots without constructing a synthetic instruction.
    let (name, mask): (&str, u8) = if aliases {
        match (i.mnemonic, a, b, c) {
            ("addi", Reg(_), Reg(0), Signed(_)) => ("li", 5),
            ("sc", Imm(0), _, _) | ("rfebb", Imm(1), _, _) => (i.mnemonic, 0),
            ("tw", Imm(31), Reg(0), Reg(0)) => ("trap", 0),
            ("addis", Reg(_), Reg(0), Signed(_)) => ("lis", 5),
            ("addpcis", Reg(_), To(t), _) if t == i.ip.wrapping_add(4) => ("lnia", 1),
            ("ori", Reg(0), Reg(0), Imm(0)) => ("nop", 0),
            ("se_or", Reg(0), Reg(0), _) => ("se_nop", 0),
            ("se_bc" | "e_bc" | "e_bcl", Imm(bo), Imm(bi), _) => branch_alias(i.mnemonic, bo, bi),
            ("e_sc", Imm(0), _, _) => ("e_sc", 0),
            ("e_cror", _, Imm(s), Imm(t)) if s == t => ("e_crmove", 3),
            ("e_crnor", _, Imm(s), Imm(t)) if s == t => ("e_crnot", 3),
            ("e_crxor", Imm(d), Imm(s), Imm(t)) if d == s && s == t => ("e_crclr", 1),
            ("e_creqv", Imm(d), Imm(s), Imm(t)) if d == s && s == t => ("e_crset", 1),
            ("e_rlwinm", _, _, _) if i.operands[3..] == [Imm(0), Imm(31)] => ("e_rotlwi", 7),
            ("e_rlwinm", _, _, Imm(0)) if i.operands[4] == Imm(31) => ("e_clrlwi", 11),
            ("e_rlwinm", _, _, Imm(0)) if i.operands[3] == Imm(0) => ("e_clrrwi", 19),
            ("or", Reg(_), Reg(s), Reg(t)) if s == t => ("mr", 3),
            ("rldicl", _, _, Imm(0)) => ("clrldi", 11),
            ("rldicl.", _, _, Imm(0)) => ("clrldi.", 11),
            ("rldicl", _, _, _) if i.operands[3] == Imm(0) => ("rotldi", 7),
            ("rldicl.", _, _, _) if i.operands[3] == Imm(0) => ("rotldi.", 7),
            ("rldcl", _, _, _) if i.operands[3] == Imm(0) => ("rotld", 7),
            ("rldcl.", _, _, _) if i.operands[3] == Imm(0) => ("rotld.", 7),
            ("rldicr", _, _, Imm(s)) if s <= 63 && i.operands[3] == Imm(63 - s) => ("sldi", 7),
            ("rldicr.", _, _, Imm(s)) if s <= 63 && i.operands[3] == Imm(63 - s) => ("sldi.", 7),
            ("cror", _, Imm(s), Imm(t)) if s == t => ("crmove", 3),
            ("crnor", _, Imm(s), Imm(t)) if s == t => ("crnot", 3),
            ("crxor", Imm(d), Imm(s), Imm(t)) if d == s && s == t => ("crclr", 1),
            ("creqv", Imm(d), Imm(s), Imm(t)) if d == s && s == t => ("crset", 1),
            ("cmp", _, Imm(0), _) => ("cmpw", 13),
            ("cmp", _, Imm(1), _) => ("cmpd", 13),
            ("cmpl", _, Imm(0), _) => ("cmplw", 13),
            ("cmpl", _, Imm(1), _) => ("cmpld", 13),
            ("mtcrf", Imm(255), _, _) => ("mtcr", 2),
            ("sync", Imm(1), Imm(0), _) => ("lwsync", 0),
            ("sync", Imm(2), Imm(0), _) => ("ptesync", 0),
            ("sync", Imm(4), Imm(0), _) => ("phwsync", 0),
            ("sync", Imm(5), Imm(0), _) => ("plwsync", 0),
            ("sync", Imm(1), Imm(1), _) => ("stncisync", 0),
            ("sync", Imm(0), Imm(2), _) => ("stcisync", 0),
            ("sync", Imm(0), Imm(3), _) => ("stsync", 0),
            ("lwarx" | "ldarx" | "lharx" | "lbarx" | "lqarx", _, _, Imm(0)) => (i.mnemonic, 3),
            ("paste.", Mem(_), Imm(1), _)
            | ("dcbf" | "dcbt" | "dcbtst", Mem(_), Imm(0), _)
            | ("mtmsr" | "mtmsrd" | "slbiag", Reg(_), Imm(0), _) => (i.mnemonic, 1),
            ("dcbf", Mem(_), Imm(1), _) => ("dcbfl", 1),
            ("dcbf", Mem(_), Imm(3), _) => ("dcbflp", 1),
            ("dcbf", Mem(_), Imm(4), _) => ("dcbfps", 1),
            ("dcbf", Mem(_), Imm(6), _) => ("dcbstps", 1),
            ("dcbt", Mem(_), Imm(16), _) => ("dcbtt", 1),
            ("dcbt", Mem(_), Imm(17), _) => ("dcbna", 1),
            ("dcbtst", Mem(_), Imm(16), _) => ("dcbtstt", 1),
            ("wait", Imm(1), Imm(0), _) => ("waitrsv", 0),
            ("wait", Imm(0), Imm(0), _) | ("slbia", Imm(0), _, _) => (i.mnemonic, 0),
            ("wait", _, Imm(0), _) => ("wait", 1),
            ("slbmfev" | "slbmfee", _, _, Imm(0)) => (i.mnemonic, 3),
            ("tlbiel", _, Reg(0), Imm(0)) if i.operands[3..] == [Imm(0), Imm(0)] => ("tlbiel", 1),
            ("tlbie", _, _, Imm(0)) if i.operands[3..] == [Imm(0), Imm(0)] => ("tlbie", 3),
            ("vor", Reg(d), Reg(s), Reg(t))
                if s == t && (VR..VR + 32).contains(&d) && (VR..VR + 32).contains(&s) =>
            {
                ("vmr", 3)
            }
            ("vnor", Reg(d), Reg(s), Reg(t))
                if s == t && (VR..VR + 32).contains(&d) && (VR..VR + 32).contains(&s) =>
            {
                ("vnot", 3)
            }
            ("xxlor", Reg(d), Reg(s), Reg(t))
                if s == t && (VSR..VSR + 64).contains(&d) && (VSR..VSR + 64).contains(&s) =>
            {
                ("xxmr", 3)
            }
            ("xxlnor", Reg(d), Reg(s), Reg(t))
                if s == t && (VSR..VSR + 64).contains(&d) && (VSR..VSR + 64).contains(&s) =>
            {
                ("xxlnot", 3)
            }
            ("bclr", Imm(20), Imm(0), Imm(0)) => ("blr", 0),
            ("bcctr", Imm(20), Imm(0), Imm(0)) => ("bctr", 0),
            ("bc", Imm(16), Imm(0), To(_)) => ("bdnz", 4),
            _ => (i.mnemonic, 0xff),
        }
    } else {
        (i.mnemonic, 0xff)
    };
    let spr = match (aliases, name, a, b) {
        (true, "mfspr", Reg(_), Imm(n)) => Some((n, false)),
        (true, "mtspr", Imm(n), Reg(_)) => Some((n, true)),
        _ => None,
    };
    let mask = if let Some((n, write)) = spr
        && let Ok(n) = u16::try_from(n)
        && let Some(s) = system::Spr::from_number(n)
        && s.has_alias(write)
    {
        let prefix = if write { "mt" } else { "mf" };
        // Table 5.1 spells the HDSISR alias with one fewer 's'.
        let stem = if n == 306 { "hdisr" } else { s.name };
        out.tag(Role::Mnemonic, format_args!("{prefix}{stem}"))?;
        if write { 2 } else { 1 }
    } else {
        out.tag(Role::Mnemonic, name)?;
        mask
    };
    let ops = match (aliases, i.mnemonic, i.operands()) {
        (_, "pnop", _) => &[][..],
        (true, "mtfsf" | "mtfsf.", ops @ [_, _, Imm(0), Imm(0)])
        | (true, "mtfsfi" | "mtfsfi.", ops @ [_, _, Imm(0)]) => &ops[..2],
        (_, _, ops) => ops,
    };
    for (k, n) in (0..ops.len()).filter(|n| mask & 1 << n != 0).enumerate() {
        let op = &ops[n];
        out.separator(k == 0)?;
        out.operand(n);
        match op {
            Reg(r) if *r == 0 && n == 1 && i.modifiers & (ZERO_BASE | PC_RELATIVE) != 0 => {
                out.tag(Role::Immediate, 0)?
            }
            Reg(r) if (FPR..FPR + 32).contains(r) => {
                out.tag(Role::Register, format_args!("f{}", r - FPR))?
            }
            Reg(r) if (VR..VR + 32).contains(r) => {
                out.tag(Role::Register, format_args!("v{}", r - VR))?
            }
            Reg(r) if (VR_HIGH..VR_HIGH + 96).contains(r) => {
                out.tag(Role::Register, format_args!("v{}", r - VR_HIGH + 32))?
            }
            Reg(r) if (VSR..VSR + 64).contains(r) => {
                out.tag(Role::Register, format_args!("vs{}", r - VSR))?
            }
            Reg(r) if (ACC..ACC + 8).contains(r) => {
                out.tag(Role::Register, format_args!("acc{}", r - ACC))?
            }
            Reg(r) => out.tag(Role::Register, format_args!("r{r}"))?,
            Signed(v) => out.integer(*v)?,
            Imm(v) if n == 1 && mask == 6 && matches!(i.mnemonic, "e_bc" | "e_bcl") => {
                out.tag(Role::Register, format_args!("cr{}", v / 4))?
            }
            Imm(v) if name == "e_clrrwi" && *v < 32 => out.unsigned(31 - v)?,
            Imm(v)
                if i.mnemonic == "e_mcrf"
                    || n == 0
                        && matches!(i.mnemonic, "e_cmpi" | "e_cmpli" | "e_cmph" | "e_cmphl") =>
            {
                out.tag(Role::Register, format_args!("cr{v}"))?
            }
            Imm(v) if i.mnemonic.starts_with("e_cr") => {
                let bit = ["lt", "gt", "eq", "so"][(v & 3) as usize];
                if *v >= 4 {
                    out.tag(Role::Immediate, 4)?;
                    out.write_char('*')?;
                    out.tag(Role::Register, format_args!("cr{}", v / 4))?;
                    out.write_char('+')?;
                }
                out.tag(Role::Register, bit)?
            }
            Imm(v) if n == 3 && mma::packed_xy(i.code) => {
                out.unsigned(*v >> 4)?;
                out.write_str(", ")?;
                out.unsigned(*v & 15)?
            }
            Imm(v) => out.unsigned(*v)?,
            To(t) if i.code == integer::alu::ADDPCIS && i.profile.options & VLE == 0 => {
                let d = integer::alu::high_delta(i.ip, *t).map_err(|_| core::fmt::Error)?;
                out.integer(d.into())?
            }
            To(t) => out.address(*t, ReferenceKind::Target)?,
            Mem(m) => {
                if i.modifiers & ATOMIC_MEMORY != 0
                    || matches!(
                        i.mnemonic,
                        "lxvl" | "lxvll" | "stxvl" | "stxvll" | "lswi" | "stswi"
                    )
                {
                    if m.base == 0 {
                        out.tag(Role::Immediate, 0)?
                    } else {
                        out.tag(Role::Register, format_args!("r{}", m.base))?
                    }
                } else if m.scale == 1 {
                    if i.modifiers & ZERO_BASE != 0 {
                        out.tag(Role::Immediate, 0)?;
                        out.write_str(", ")?;
                        out.tag(Role::Register, format_args!("r{}", m.index))?
                    } else {
                        out.tag(Role::Register, format_args!("r{}", m.base))?;
                        out.write_str(", ")?;
                        out.tag(Role::Register, format_args!("r{}", m.index))?
                    }
                } else if let Some(t) = m.target {
                    out.address(t, ReferenceKind::Memory)?;
                    out.write_char('(')?;
                    out.tag(Role::Register, "pc")?;
                    out.write_char(')')?
                } else if i.modifiers & ZERO_BASE != 0 {
                    out.signed(Role::Displacement, m.displacement, false)?;
                    out.write_char('(')?;
                    out.tag(Role::Immediate, 0)?;
                    out.write_char(')')?
                } else {
                    out.signed(Role::Displacement, m.displacement, false)?;
                    out.write_char('(')?;
                    out.tag(Role::Register, format_args!("r{}", m.base))?;
                    out.write_char(')')?
                }
            }
            _ => return Err(core::fmt::Error),
        }
    }
    if i.modifiers & PREFIXED != 0 && i.code >> 24 == 4 {
        out.separator(false)?;
        out.tag(Role::Decorator, u8::from(i.modifiers & PC_RELATIVE != 0))?
    }
    Ok(())
}
