use super::*;

pub(super) fn format<O: Out>(i: &Instruction<'_>, group: Group, o: &mut O) -> Option<Fmt> {
    if (group.system || i.profile.mode != 64)
        && matches!(i.mnemonic, "dsb" | "dmb" | "isb" | "clrex")
    {
        return Some(barrier(i, o));
    }
    if i.profile.mode != 64 {
        return None;
    }
    if group.system
        && matches!(
            i.mnemonic,
            "sys"
                | "sysl"
                | "mrs"
                | "msr"
                | "msrr"
                | "mrrs"
                | "sysp"
                | "tenter"
                | "texit"
                | "tchangef"
                | "tchangeb"
        )
    {
        return Some(system_op(i, o));
    }
    if i.code & 0xbe00_0000 == 0x0c00_0000 {
        return Some(structure(i, o));
    }
    if i.code & 0x3b20_0c00 == 0x3820_0800 && i.code != load::Op::RPRFM.code() {
        return Some(offset_register(i.code, i.mnemonic, &i.operands, o));
    }
    if group.vector && matches!(i.mnemonic, "tbl" | "tbx" | "luti2" | "luti4") {
        return Some(table(i, o));
    }
    if matches!(i.code >> 24, 0x0f | 0x2f | 0x4f | 0x6f | 0x5f | 0x7f) && i.code & 1024 == 0
        || i.code & 0xffe0_f000 == 0xce40_8000
    {
        return Some(indexed(i, o));
    }
    None
}
fn barrier<O: Out>(i: &Instruction<'_>, o: &mut O) -> Fmt {
    if i.code == system::DSB_NXS {
        let name = match i.operands[0] {
            Imm(2) => "oshnxs",
            Imm(6) => "nshnxs",
            Imm(10) => "ishnxs",
            Imm(14) => "synxs",
            _ => return Err(core::fmt::Error),
        };
        out::text(o, Role::Mnemonic, "dsb")?;
        o.separator(true)?;
        o.operand(0);
        return out::text(o, Role::Keyword, name);
    }
    let suffix = condition(i).map_or("", |cond| COND[cond as usize]);
    if !o.options().no_aliases && i.mnemonic == "dsb" && i.profile.extensions_1 & R_PROFILE != 0 {
        if i.operands[0] == Imm(12) {
            return o.tag(Role::Mnemonic, format_args!("dfb{suffix}"));
        }
    } else if !o.options().no_aliases && i.mnemonic == "dsb" && suffix.is_empty() {
        match i.operands[0] {
            Imm(0) => return out::text(o, Role::Mnemonic, "ssbb"),
            Imm(4) => return out::text(o, Role::Mnemonic, "pssbb"),
            _ => {}
        }
    }
    o.group(Role::Mnemonic, |o| {
        o.write_str(i.mnemonic)?;
        o.write_str(suffix)
    })?;
    let Imm(v) = i.operands[0] else { return Ok(()) };
    let full = matches!(i.mnemonic, "isb" | "clrex");
    if full && v == 15 && !o.options().no_aliases {
        return Ok(());
    }
    o.separator(true)?;
    o.operand(0);
    // M-profile has no narrower shareability domains. Keep reserved
    // options numeric instead of borrowing the A-profile domain names.
    let numeric = i.profile.options & M_PROFILE != 0 && i.profile.mode == 16 && v != 15;
    let name = if full || numeric || o.options().no_aliases {
        ""
    } else {
        [
            "", "oshld", "oshst", "osh", "", "nshld", "nshst", "nsh", "", "ishld", "ishst", "ish",
            "", "ld", "st", "sy",
        ]
        .get(v as usize)
        .copied()
        .ok_or(core::fmt::Error)?
    };
    if name.is_empty() {
        o.write_char('#')?;
        out::unsigned(o, v)
    } else {
        out::text(o, Role::Keyword, name)
    }
}

fn system_op<O: Out>(i: &Instruction<'_>, o: &mut O) -> Fmt {
    if !o.options().no_aliases
        && let Some(alias) = system::Operation::of(i)
    {
        use system::Arguments::*;
        out::text(o, Role::Mnemonic, alias.mnemonic())?;
        // GICR takes a destination before the operation keyword.
        if alias.arguments() == Destination {
            let Reg(r) = i.operands[0] else {
                return Err(core::fmt::Error);
            };
            if alias.mnemonic() == "gcspopm" && r == XZR {
                return Ok(());
            }
            o.separator(true)?;
            o.operand(0);
            reg(o, r, true)?;
            if alias.option().is_empty() {
                return Ok(());
            }
            o.separator(false)?;
            o.operand(1);
            return out::text(o, Role::Keyword, alias.option());
        }
        let has_option = !alias.option().is_empty();
        if has_option {
            o.separator(true)?;
            o.operand(0);
            o.group(Role::Keyword, |o| {
                o.write_str(alias.option())?;
                o.write_str(if alias.nxs() { "nxs" } else { "" })
            })?;
        }
        let start = match alias.arguments() {
            Source => 4,
            Pair => 3,
            _ => return Ok(()),
        };
        for (index, &operand) in i.operands.iter().enumerate().skip(start) {
            let Reg(r) = operand else {
                return Err(core::fmt::Error);
            };
            o.separator(!has_option && index == start)?;
            o.operand(index);
            reg(o, r, true)?;
        }
        return Ok(());
    }
    out::text(o, Role::Mnemonic, i.mnemonic)?;
    if i.code == system::UNALLOCATED_PSTATE {
        // Arm has no <pstatefield> spelling. Use the generic selector syntax.
        let [
            Imm(op1 @ 0..=7),
            Imm(crm @ 0..=15),
            Imm(op2 @ 0..=7),
            Reg(XZR),
            _,
        ] = i.operands
        else {
            return Err(core::fmt::Error);
        };
        o.separator(true)?;
        o.operand(0);
        o.tag(Role::Register, format_args!("s0_{op1}_c4_c{crm}_{op2}"))?;
        o.separator(false)?;
        o.operand(3);
        return reg(o, XZR, true);
    }
    let sysl = i.mnemonic == "sysl";
    let nb = system::Form::of(i).and_then(system::Form::nb_index);
    for (n, &arg) in i.operands().iter().enumerate() {
        if nb == Some(n) {
            match arg {
                Imm(0) => break,
                Imm(1) => {
                    o.separator(n == 0)?;
                    o.operand(n);
                    return out::text(o, Role::Keyword, "nb");
                }
                _ => return Err(core::fmt::Error),
            }
        }
        if i.mnemonic == "sysp" && n == 3 && arg == Reg(XZR) {
            break;
        }
        o.separator(n == 0)?;
        o.operand(n);
        match arg {
            Reg(id @ 0x8000..=0xffff) => {
                let sys = system::Register::from_id(id).ok_or(core::fmt::Error)?;
                let name = match i.mnemonic {
                    _ if o.options().no_aliases => None,
                    "msrr" | "mrrs" => sys.pair_name(),
                    _ => sys.name_for(i.profile, i.mnemonic == "mrs"),
                };
                if let Some(name) = name {
                    out::text(o, Role::Register, name)?;
                } else {
                    let [op0, op1, crn, crm, op2] = sys.fields();
                    o.tag(
                        Role::Register,
                        format_args!("s{op0}_{op1}_c{crn}_c{crm}_{op2}"),
                    )?;
                }
            }
            Reg(r) => reg(o, r, true)?,
            Imm(id) if i.mnemonic == "msr" && n == 0 => {
                let form = system::Form::of(i).ok_or(core::fmt::Error)?;
                if form.field().map(u64::from) != Some(id) {
                    return Err(core::fmt::Error);
                }
                out::text(
                    o,
                    Role::Register,
                    form.field_name().ok_or(core::fmt::Error)?,
                )?;
            }
            Operand::Index(pair @ 0..=255) if i.mnemonic == "sysp" && n == 1 => {
                numbered(o, 'c', u64::from(pair >> 4))?;
                o.separator(false)?;
                numbered(o, 'c', u64::from(pair & 15))?;
            }
            Imm(v)
                if matches!(i.mnemonic, "sys" | "sysl")
                    && (1..=2).contains(&n.saturating_sub(usize::from(sysl))) =>
            {
                numbered(o, 'c', v)?;
            }
            Imm(v) => {
                o.write_char('#')?;
                out::unsigned(o, v)?
            }
            _ => return Err(core::fmt::Error),
        }
    }
    Ok(())
}
fn structure<O: Out>(i: &Instruction<'_>, o: &mut O) -> Fmt {
    let [Reg(first), Imm(count), Mem(m), lane, _] = i.operands else {
        return Err(core::fmt::Error);
    };
    out::text(o, Role::Mnemonic, i.mnemonic)?;
    o.separator(true)?;
    o.operand(0);
    list(o, first, count, matches!(lane, Imm(_)))?;
    if let Imm(n) = lane {
        o.operand(3);
        o.write_char('[')?;
        out::index(o, Role::Index, n)?;
        o.write_char(']')?;
    }
    o.separator(false)?;
    o.operand(2);
    o.write_char('[')?;
    reg(o, m.base, true)?;
    o.write_char(']')?;
    if i.modifiers & POST_INDEX != 0 {
        o.write_str(", ")?;
        if i.modifiers & INDEXED != 0 {
            reg(o, m.index, true)?
        } else {
            o.write_char('#')?;
            out::signed(o, Role::Displacement, m.displacement, false)?;
        }
    }
    Ok(())
}
pub(super) fn prefetch<O: Out>(o: &mut O, hint: u64) -> Fmt {
    // Keep implementation-specific and optional system-cache hints numeric.
    let names = [
        "pldl1keep",
        "pldl1strm",
        "pldl2keep",
        "pldl2strm",
        "pldl3keep",
        "pldl3strm",
        "",
        "",
        "plil1keep",
        "plil1strm",
        "plil2keep",
        "plil2strm",
        "plil3keep",
        "plil3strm",
        "",
        "",
        "pstl1keep",
        "pstl1strm",
        "pstl2keep",
        "pstl2strm",
        "pstl3keep",
        "pstl3strm",
    ];
    if !o.options().no_aliases && hint < names.len() as u64 && !names[hint as usize].is_empty() {
        out::text(o, Role::Keyword, names[hint as usize])
    } else {
        o.write_char('#')?;
        out::unsigned(o, hint)
    }
}

// Register-offset transfers from the form ID, mnemonic and operands, which
// the layout printer passes without a record.
pub(super) fn offset_register<O: Out>(
    code: u32,
    mnemonic: &str,
    ops: &[Operand<'_>; 5],
    o: &mut O,
) -> Fmt {
    let [d, Mem(m), ..] = *ops else {
        return Err(core::fmt::Error);
    };
    out::text(o, Role::Mnemonic, mnemonic)?;
    o.separator(true)?;
    o.operand(0);
    match d {
        Reg(r) => reg(o, r, true)?,
        Imm(hint) if mnemonic == "prfm" => prefetch(o, hint)?,
        _ => return Err(core::fmt::Error),
    }
    o.separator(false)?;
    o.operand(1);
    o.write_char('[')?;
    reg(o, m.base, true)?;
    o.write_str(", ")?;
    reg(o, m.index, true)?;
    let extend = match code >> 13 & 7 {
        2 => "uxtw",
        3 => "lsl",
        6 => "sxtw",
        7 => "sxtx",
        _ => return Err(core::fmt::Error),
    };
    let shift = code & 1 << 12 != 0;
    if shift || extend != "lsl" {
        o.write_str(", ")?;
        out::text(o, Role::Keyword, extend)?;
        if shift {
            o.write_str(" #")?;
            out::index(
                o,
                Role::Scale,
                m.scale.checked_ilog2().ok_or(core::fmt::Error)?,
            )?;
        }
    }
    o.write_char(']')
}

fn table<O: Out>(i: &Instruction<'_>, o: &mut O) -> Fmt {
    let [Reg(d), Reg(first), Imm(count), Reg(m), part] = i.operands else {
        return Err(core::fmt::Error);
    };
    out::text(o, Role::Mnemonic, i.mnemonic)?;
    o.separator(true)?;
    o.operand(0);
    reg(o, d, true)?;
    o.separator(false)?;
    o.operand(1);
    list(o, first, count, false)?;
    o.separator(false)?;
    o.operand(3);
    if matches!(i.mnemonic, "luti2" | "luti4") {
        let Imm(segment) = part else {
            return Err(core::fmt::Error);
        };
        let (_, number) = fp_register(m).ok_or(core::fmt::Error)?;
        numbered(o, 'v', number.into())?;
        o.write_char('[')?;
        o.operand(4);
        out::index(o, Role::Index, segment)?;
        return o.write_char(']');
    }
    reg(o, m, true)
}

fn list<O: Out>(o: &mut O, first: u16, count: u64, single: bool) -> Fmt {
    let (view, n) = fp_register(first).ok_or(core::fmt::Error)?;
    if !(1..=4).contains(&count) {
        return Err(core::fmt::Error);
    }
    o.write_char('{')?;
    for k in 0..count as u8 {
        if k != 0 {
            o.write_str(", ")?
        }
        let index = (n + k) % 32;
        if single {
            let size = match view.element_bits() {
                8 => "b",
                16 => "h",
                32 => "s",
                64 => "d",
                _ => return Err(core::fmt::Error),
            };
            o.group(Role::Register, |o| {
                o.write_char('v')?;
                o.digits(index.into())?;
                o.write_char('.')?;
                o.write_str(size)
            })?;
        } else {
            reg(o, view.reg(index).map_err(|_| core::fmt::Error)?, true)?
        }
    }
    o.write_char('}')
}

fn indexed<O: Out>(i: &Instruction<'_>, o: &mut O) -> Fmt {
    let [Reg(d), Reg(n), Reg(m), Imm(k), angle] = i.operands else {
        return Err(core::fmt::Error);
    };
    out::text(o, Role::Mnemonic, i.mnemonic)?;
    for (pos, id) in [d, n].into_iter().enumerate() {
        o.separator(pos == 0)?;
        o.operand(pos);
        reg(o, id, true)?;
    }
    o.separator(false)?;
    o.operand(2);
    let (view, index) = fp_register(m).ok_or(core::fmt::Error)?;
    let shape = match i.mnemonic {
        "sdot" | "udot" | "usdot" | "sudot" => "4b",
        "bfdot" => "2h",
        "fdot" if view.element_bits() == 16 => "2h",
        "fdot" if i.code & (1 << 22) != 0 => "2b",
        "fdot" => "4b",
        "fmlalb" | "fmlalt" | "fmlallbb" | "fmlallbt" | "fmlalltb" | "fmlalltt" => "b",
        _ => match view.element_bits() {
            16 => "h",
            32 => "s",
            64 => "d",
            _ => return Err(core::fmt::Error),
        },
    };
    o.group(Role::Register, |o| {
        o.write_char('v')?;
        o.digits(index.into())?;
        o.write_char('.')?;
        o.write_str(shape)
    })?;
    o.write_char('[')?;
    o.operand(3);
    out::index(o, Role::Index, k)?;
    o.write_char(']')?;
    if let Imm(v) = angle {
        o.separator(false)?;
        o.operand(4);
        o.write_char('#')?;
        out::unsigned(o, v)?;
    }
    Ok(())
}

// A register spelled as a letter and a decimal number.
fn numbered<O: Out>(o: &mut O, bank: char, n: u64) -> Fmt {
    o.group(Role::Register, |o| {
        o.write_char(bank)?;
        o.digits(n)
    })
}
