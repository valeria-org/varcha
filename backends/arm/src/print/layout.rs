//! Text of the common A64 layouts, written from the word, its address and
//! modifiers without the general record. Each layout gives the text that
//! the general printer gives the expansion with the default options: the
//! same names, aliases, omitted operands and suffixes. The equality oracle
//! of gate C5 compares the two for every decoded case.
use super::*;
use crate::a64::base::Kind;
use out::Text;

/// The text of a word of a common layout, or `None` for the layouts that
/// the general printer handles.
#[inline]
pub(super) fn common(kind: Kind, w: u32, ip: u64, modifiers: u64, o: &mut Text<'_>) -> Option<Fmt> {
    if matches!(
        kind,
        Kind::Integer
            | Kind::FpScalar
            | Kind::Simd
            | Kind::Extended
            | Kind::Scalable
            | Kind::Matrix
    ) {
        return None;
    }
    let mut ops = [Operand::None; 5];
    if kind == Kind::Transfer {
        load::write_operands(w, ip, &mut ops);
    } else {
        kind.write_operands(w, ip, &mut ops);
    }
    let name = kind.name(w);
    Some(match kind {
        Kind::Branch | Kind::Address | Kind::Compare | Kind::Test | Kind::Indirect => {
            plain(name, w, &ops, o)
        }
        Kind::Cond => cond(name, w, &ops, o),
        Kind::Add => add(name, w, &ops, o),
        Kind::Shift => shift(name, w, &ops, o),
        Kind::Mask => logical(w & 0xff80_0000, name, &ops, o),
        Kind::Bitfield => bitfield(w & 0xffc0_0000, &ops, o),
        Kind::Extract => extract(&ops, o),
        Kind::Move => wide(name, w, &ops, o),
        Kind::Triple => triple(name, w, &ops, o),
        Kind::Select => select(name, w, &ops, o),
        Kind::FlagCompare => flags(name, w, &ops, o),
        Kind::Multiply => multiply(name, &ops, o),
        _ => transfer(name, w, modifiers, &ops, o),
    })
}

fn zero(x: bool) -> u16 {
    if x { XZR } else { WZR }
}

// One register, immediate or target operand after a separator.
#[inline]
fn operand(o: &mut Text<'_>, op: Operand<'_>) -> Fmt {
    match op {
        Reg(r) => reg(o, r, true),
        Imm(v) => {
            o.write_char('#')?;
            out::unsigned(o, v)
        }
        To(t) => out::address(o, t, ReferenceKind::Target),
        _ => Err(core::fmt::Error),
    }
}

// The mnemonic and every operand, comma separated.
fn plain(name: &str, w: u32, ops: &[Operand<'_>; 5], o: &mut Text<'_>) -> Fmt {
    // RET names X30 only by default.
    if w & 0xffff_fc1f == 0xd65f_0000 && ops[0] == Reg(62) {
        return o.write_str(name);
    }
    o.write_str(name)?;
    for (n, op) in ops
        .iter()
        .take_while(|op| **op != Operand::None)
        .enumerate()
    {
        o.separator(n == 0)?;
        operand(o, *op)?;
    }
    Ok(())
}

// B.cond and BC.cond: the condition joins the mnemonic.
fn cond(name: &str, w: u32, ops: &[Operand<'_>; 5], o: &mut Text<'_>) -> Fmt {
    o.write_str(name)?;
    o.write_char('.')?;
    o.write_str(COND[(w & 15) as usize])?;
    o.separator(true)?;
    operand(o, ops[0])
}

// Registers, then an optional ", <shift> #<amount>".
fn registers(name: &str, regs: &[u16], o: &mut Text<'_>) -> Fmt {
    o.write_str(name)?;
    for (n, r) in regs.iter().enumerate() {
        o.separator(n == 0)?;
        reg(o, *r, true)?;
    }
    Ok(())
}

fn add(name: &str, w: u32, ops: &[Operand<'_>; 5], o: &mut Text<'_>) -> Fmt {
    let [Reg(d), Reg(n), Imm(imm), Imm(shift), _] = *ops else {
        return Err(core::fmt::Error);
    };
    let op = w >> 29 & 3;
    if op == 0 && imm == 0 && shift == 0 && (matches!(n, SP | WSP) || matches!(d, SP | WSP)) {
        return registers("mov", &[d, n], o);
    }
    // ADDS and SUBS to the zero register compare.
    if op & 1 != 0 && d == zero(w >> 31 != 0) {
        registers(if op == 1 { "cmn" } else { "cmp" }, &[n], o)?;
    } else {
        registers(name, &[d, n], o)?;
    }
    o.write_str(", #")?;
    out::unsigned(o, imm)?;
    if shift != 0 {
        o.write_str(", lsl #")?;
        out::unsigned(o, shift)?;
    }
    Ok(())
}

fn shift(name: &str, w: u32, ops: &[Operand<'_>; 5], o: &mut Text<'_>) -> Fmt {
    let [Reg(d), Reg(n), Reg(m), Imm(kind), Imm(amount)] = *ops else {
        return Err(core::fmt::Error);
    };
    let z = zero(w >> 31 != 0);
    let op = w >> 29 & 3;
    if w & (1 << 24) == 0 {
        // AND, BIC, ORR, ORN, EOR, EON, ANDS, BICS by op and N.
        match op << 1 | w >> 21 & 1 {
            6 if d == z => registers("tst", &[n, m], o)?,
            3 if n == z => registers("mvn", &[d, m], o)?,
            2 if n == z && kind == 0 && amount == 0 => registers("mov", &[d, m], o)?,
            _ => registers(name, &[d, n, m], o)?,
        }
    } else {
        match op {
            1 if d == z => registers("cmn", &[n, m], o)?,
            3 if d == z => registers("cmp", &[n, m], o)?,
            2 if n == z => registers("neg", &[d, m], o)?,
            3 if n == z => registers("negs", &[d, m], o)?,
            _ => registers(name, &[d, n, m], o)?,
        }
    }
    if kind != 0 || amount != 0 {
        o.write_str(", ")?;
        o.write_str(["lsl", "lsr", "asr", "ror"][(kind & 3) as usize])?;
        o.write_str(" #")?;
        out::unsigned(o, amount)?;
    }
    Ok(())
}

fn extract(ops: &[Operand<'_>; 5], o: &mut Text<'_>) -> Fmt {
    let [Reg(d), Reg(n), Reg(m), Imm(lsb), _] = *ops else {
        return Err(core::fmt::Error);
    };
    if n == m {
        registers("ror", &[d, n], o)?;
    } else {
        registers("extr", &[d, n, m], o)?;
    }
    o.write_str(", #")?;
    out::unsigned(o, lsb)
}

// MOVN, MOVZ and MOVK.
fn wide(name: &str, w: u32, ops: &[Operand<'_>; 5], o: &mut Text<'_>) -> Fmt {
    let [Reg(d), Imm(value), Imm(shift), ..] = *ops else {
        return Err(core::fmt::Error);
    };
    let op = w >> 29 & 3;
    let narrow = w >> 31 == 0;
    let inverted = op == 0;
    // With a nonzero shift the immediate zero loses the shift field. On W
    // registers MOVN #65535 would become MOVZ of the other half.
    if op != 3
        && value <= 65535
        && matches!(shift, 0 | 16 | 32 | 48)
        && !(value == 0 && shift != 0 || narrow && (shift > 16 || inverted && value == 65535))
    {
        let bits = value << shift;
        let bits = if inverted { !bits } else { bits };
        let constant = if narrow {
            (bits as i32) as i64
        } else {
            bits as i64
        };
        registers("mov", &[d], o)?;
        o.write_str(", #")?;
        return out::integer(o, constant);
    }
    registers(name, &[d], o)?;
    o.write_str(", #")?;
    out::unsigned(o, value)?;
    if shift != 0 {
        o.write_str(", lsl #")?;
        out::unsigned(o, shift)?;
    }
    Ok(())
}

// ADC, ADCS, SBC, SBCS and the two-source integer operations.
fn triple(name: &str, w: u32, ops: &[Operand<'_>; 5], o: &mut Text<'_>) -> Fmt {
    let [Reg(d), Reg(n), Reg(m), ..] = *ops else {
        return Err(core::fmt::Error);
    };
    if w >> 21 & 7 == 0 {
        let op = w >> 29 & 3;
        if op >= 2 && n == zero(w >> 31 != 0) {
            return registers(if op == 2 { "ngc" } else { "ngcs" }, &[d, m], o);
        }
        return registers(name, &[d, n, m], o);
    }
    let name = match name {
        "lslv" => "lsl",
        "lsrv" => "lsr",
        "asrv" => "asr",
        "rorv" => "ror",
        _ => name,
    };
    registers(name, &[d, n, m], o)
}

// CSEL, CSINC, CSINV and CSNEG, with the condition last.
fn select(name: &str, w: u32, ops: &[Operand<'_>; 5], o: &mut Text<'_>) -> Fmt {
    let [Reg(d), Reg(n), Reg(m), ..] = *ops else {
        return Err(core::fmt::Error);
    };
    let cc = (w >> 12 & 15) as usize;
    let op = (w >> 29 & 2) | (w >> 10 & 1);
    if op != 0 && n == m && cc < 14 {
        let zero = matches!(n, WZR | XZR);
        match op {
            1 if zero => registers("cset", &[d], o)?,
            2 if zero => registers("csetm", &[d], o)?,
            1 => registers("cinc", &[d, n], o)?,
            2 => registers("cinv", &[d, n], o)?,
            _ => registers("cneg", &[d, n], o)?,
        }
        o.write_str(", ")?;
        return o.write_str(COND[cc ^ 1]);
    }
    registers(name, &[d, n, m], o)?;
    o.write_str(", ")?;
    o.write_str(COND[cc])
}

// CCMN and CCMP.
fn flags(name: &str, w: u32, ops: &[Operand<'_>; 5], o: &mut Text<'_>) -> Fmt {
    o.write_str(name)?;
    for (n, op) in ops[..3].iter().enumerate() {
        o.separator(n == 0)?;
        operand(o, *op)?;
    }
    o.write_str(", ")?;
    o.write_str(COND[(w >> 12 & 15) as usize])
}

// MADD and MSUB, MUL and MNEG with the zero addend.
fn multiply(name: &str, ops: &[Operand<'_>; 5], o: &mut Text<'_>) -> Fmt {
    let [Reg(d), Reg(n), Reg(m), Reg(a), _] = *ops else {
        return Err(core::fmt::Error);
    };
    if matches!(a, XZR | WZR) {
        return registers(if name == "madd" { "mul" } else { "mneg" }, &[d, n, m], o);
    }
    registers(name, &[d, n, m, a], o)
}

// Integer and FP loads, stores, pairs, literals and prefetches.
fn transfer(name: &str, w: u32, modifiers: u64, ops: &[Operand<'_>; 5], o: &mut Text<'_>) -> Fmt {
    if w & 0x3b20_0c00 == 0x3820_0800 {
        return specialized::offset_register(w & 0xffe0_fc00, name, ops, o);
    }
    o.write_str(name)?;
    for (n, op) in ops
        .iter()
        .take_while(|op| **op != Operand::None)
        .enumerate()
    {
        o.separator(n == 0)?;
        match *op {
            Reg(r) => reg(o, r, true)?,
            Imm(hint) => specialized::prefetch(o, hint)?,
            Mem(m) => {
                if let Some(t) = m.target {
                    out::address(o, t, ReferenceKind::Memory)?;
                    continue;
                }
                o.write_char('[')?;
                reg(o, m.base, true)?;
                let post = modifiers & POST_INDEX != 0;
                let back = modifiers & WRITEBACK != 0;
                if post || m.displacement != 0 || back {
                    o.write_str(if post { "], #" } else { ", #" })?;
                    out::signed(o, Role::Displacement, m.displacement, false)?;
                }
                if !post {
                    o.write_char(']')?;
                    if back {
                        o.write_char('!')?
                    }
                }
            }
            _ => return Err(core::fmt::Error),
        }
    }
    Ok(())
}

/// Scalar FP and Advanced SIMD forms that the general printer spells as
/// their mnemonic and operands: registers, and immediates in decimal.
/// `None` for structure transfers and for the classes and mnemonics with
/// their own spelling there: lengthening shifts by zero, elements by index, vector ORR, modified
/// immediates, the 64-bit MOVI mask, table lookups, lane copies and FMOV,
/// NOT, conditional selects and compares, compares with zero and trailing
/// shifts.
pub(super) fn vector(i: &Instruction<'_>, o: &mut Text<'_>) -> Option<Fmt> {
    let code = i.code;
    // Structure loads and stores, with a memory operand, first.
    if code & 0xbe00_0000 == 0x0c00_0000
        || code & 0x9f80_fc00 == 0x0f00_a400
        || matches!(code >> 24, 0x0f | 0x2f | 0x4f | 0x6f | 0x5f | 0x7f) && code & 1024 == 0
        || code & 0xffe0_f000 == 0xce40_8000
        || code & 0xbfe0_fc00 == 0x0ea0_1c00
        || code & 0x9ff8_0400 == 0x0f00_0400
        || code & 0xbff8_fc00 == 0x2f00_e400
        || i.modifiers & (PRED | MATRIX | EXCEPTION_RETURN | BANKED_SP) != 0
    {
        return None;
    }
    if matches!(
        i.mnemonic,
        "tbl"
            | "tbx"
            | "luti2"
            | "luti4"
            | "ins"
            | "dup"
            | "smov"
            | "umov"
            | "fmov"
            | "not"
            | "fcsel"
            | "fccmp"
            | "fccmpe"
            | "fcmp"
            | "fcmpe"
            | "fcmeq"
            | "fcmgt"
            | "fcmge"
            | "fcmlt"
            | "fcmle"
    ) {
        return None;
    }
    let ops = i.operands();
    if matches!(i.operands[3..], [Imm(_), Imm(_)])
        || !ops
            .iter()
            .all(|op| matches!(op, Reg(_) | Imm(_) | Operand::Signed(_)))
    {
        return None;
    }
    Some((|| {
        o.write_str(i.mnemonic)?;
        for (n, op) in ops.iter().enumerate() {
            o.separator(n == 0)?;
            match *op {
                Reg(r) => reg(o, r, true)?,
                Imm(v) => {
                    o.write_char('#')?;
                    out::unsigned(o, v)?
                }
                Operand::Signed(v) => {
                    o.write_char('#')?;
                    out::signed(o, Role::Immediate, v, false)?
                }
                _ => return Err(core::fmt::Error),
            }
        }
        Ok(())
    })())
}
