use super::*;
use crate::print::{out, out::Out, out::Piece, reg};
use core::fmt::{self, Write};
use varcha_core::printing::Role;

fn register<O: Out>(o: &mut O, id: u16, s: u8) -> fmt::Result {
    if s == WHOLE {
        return reg(o, id, true);
    }
    let (bank, n) = match id {
        96..=127 => ('z', id - 96),
        128..=143 => ('p', id - 128),
        _ => return Err(fmt::Error),
    };
    let suffix = (&["b", "h", "s", "d", "q"])[usize::from(s)];
    let dotted = (&[".b", ".h", ".s", ".d", ".q"])[usize::from(s)];
    if let Some(r) = o.register_with(id, dotted) {
        return r;
    }
    o.group(Role::Register, |o| {
        o.write_char(bank)?;
        o.digits(n.into())?;
        o.write_char('.')?;
        o.write_str(suffix)
    })
}

fn list<O: Out>(o: &mut O, id: u16, s: u8, n: u8) -> fmt::Result {
    if !(96..128).contains(&id) {
        return Err(fmt::Error);
    }
    o.write_char('{')?;
    register(o, id, s)?;
    if n >= 3 && id + u16::from(n) <= 128 {
        o.write_str(" - ")?;
        register(o, id + u16::from(n) - 1, s)?;
    } else {
        for j in 1..n {
            o.write_str(", ")?;
            register(o, 96 + ((id - 96 + u16::from(j)) & 31), s)?;
        }
    }
    o.write_char('}')
}

fn address<O: Out>(o: &mut O, m: Memory, addr: transfer::Access) -> fmt::Result {
    o.write_char('[')?;
    reg(o, m.base, true)?;
    if addr.indexed() && m.index != XZR {
        o.write_str(", ")?;
        reg(o, m.index, true)?;
        if m.scale > 1 {
            o.write_str(", lsl #")?;
            out::unsigned(o, m.scale.trailing_zeros().into())?;
        }
    } else if m.displacement != 0 {
        o.write_str(", #")?;
        out::signed(o, Role::Displacement, m.displacement, false)?;
        if addr.vl_scaled() {
            o.write_str(", mul vl")?;
        }
    }
    o.write_char(']')
}

fn vector_address<O: Out>(o: &mut O, m: Memory, addr: gather::Access) -> fmt::Result {
    o.write_char('[')?;
    match addr.address {
        VectorAddress::Offset { extend, scaled } => {
            reg(o, m.base, true)?;
            o.write_str(", ")?;
            register(o, m.index, addr.elem)?;
            match extend {
                Extend::Uxtw => o.write_str(", uxtw")?,
                Extend::Sxtw => o.write_str(", sxtw")?,
                Extend::None if scaled => o.write_str(", lsl")?,
                _ => (),
            }
            if scaled {
                o.write_str(" #")?;
                out::unsigned(o, m.scale.trailing_zeros().into())?;
            }
        }
        VectorAddress::Immediate => {
            register(o, m.base, addr.elem)?;
            if m.displacement != 0 {
                o.write_str(", #")?;
                out::signed(o, Role::Displacement, m.displacement, false)?;
            }
        }
        VectorAddress::Scalar => {
            register(o, m.base, addr.elem)?;
            if m.index != XZR {
                o.write_str(", ")?;
                reg(o, m.index, true)?;
            }
        }
    }
    o.write_char(']')
}

fn pattern<O: Out>(o: &mut O, n: u64) -> fmt::Result {
    match n {
        0 => o.write_str("pow2"),
        1..=8 => {
            o.write_str("vl")?;
            o.digits(n)
        }
        9..=13 => {
            o.write_str("vl")?;
            o.digits(1 << (n - 5))
        }
        29 => o.write_str("mul4"),
        30 => o.write_str("mul3"),
        31 => o.write_str("all"),
        _ => {
            o.write_char('#')?;
            out::unsigned(o, n)
        }
    }
}

fn adr<O: Out>(code: u32, ops: &[Operand<'_>; 5], o: &mut O) -> fmt::Result {
    let size = if code >> 22 & 3 == 2 { 2 } else { 3 };
    let [Reg(d), Reg(n), Reg(m), Imm(shift @ 0..=3), Operand::None] = *ops else {
        return Err(fmt::Error);
    };
    o.separator(true)?;
    o.operand(0);
    register(o, d, size)?;
    o.separator(false)?;
    o.operand(1);
    o.write_char('[')?;
    register(o, n, size)?;
    o.separator(false)?;
    o.operand(2);
    register(o, m, size)?;
    match perm::extend(code) {
        Extend::Sxtw => o.write_str(", sxtw")?,
        Extend::Uxtw => o.write_str(", uxtw")?,
        Extend::None if shift != 0 => o.write_str(", lsl")?,
        _ => (),
    }
    if shift != 0 {
        o.operand(3);
        o.write_str(" #")?;
        out::unsigned(o, shift)?;
    }
    o.write_char(']')
}

// SVEMoveMaskPreferred excludes constants expressible using a signed
// byte, optionally shifted by eight. Those use DUP for the MOV spelling.
fn move_mask(size: u8, value: u64) -> bool {
    let shift = 64 - bits(size);
    let signed = ((value << shift) as i64) >> shift;
    !(i8::try_from(signed).is_ok() || signed & 255 == 0 && i8::try_from(signed >> 8).is_ok())
}

pub(crate) fn render<O: Out>(i: &Instruction<'_>, o: &mut O) -> fmt::Result {
    let f = Op(i.code).form().ok_or(fmt::Error)?;
    form_text(&f, i.code, &i.operands, o)
}

/// The text of an SVE word that a reader selected, from one recipe and
/// without the effects of the expansion. Equals [render] of the
/// expansion.
pub(crate) fn listing<O: Out>(w: u32, o: &mut O) -> fmt::Result {
    // Read the form where the recipe wrote it. Moving it out of the
    // option copies it in pieces that do not forward from its stores.
    let found = recipe(w);
    let Some(f) = &found else {
        return Err(fmt::Error);
    };
    // Each operand is written in place and read by reference: a copy of
    // the array would read the fields back in wide pieces that do not
    // forward from their stores.
    let mut ops = [Operand::None; 5];
    for (slot, a) in ops.iter_mut().zip(&f.args) {
        // An absent argument is Operand::None already.
        if !matches!(a, End) {
            a.write(w, slot);
        }
    }
    form_text(f, w & !f.mask(), &ops, o)
}

// The text of a form ID with its operands.
fn form_text<O: Out>(f: &Form, code: u32, ops: &[Operand<'_>; 5], o: &mut O) -> fmt::Result {
    let (a, b, c, d) = (&ops[0], &ops[1], &ops[2], &ops[3]);
    let aliases = !o.options().no_aliases;
    let mut name = f.name;
    let mut skip = 0;
    let mut merge = false;
    if aliases {
        let mov = if f.flags { "movs" } else { "mov" };
        match name {
            "dup" | "cpy" => name = mov,
            "dupm" if matches!((f.args[1], b), (PermImm(perm::Immediate::Mask(s)), &Imm(v)) if move_mask(s, v)) => {
                name = mov
            }
            "fdup" | "fcpy" => name = "fmov",
            "sel" if a == d => {
                name = mov;
                skip = 8;
                merge = true
            }
            "orr" if b == c && *d == Operand::None => {
                name = mov;
                skip = 4
            }
            "and" | "ands" if matches!(f.args[0], PredReg(..)) && c == d => {
                name = mov;
                skip = 8
            }
            "orr" | "orrs" if matches!(f.args[0], PredReg(..)) && b == c && c == d => {
                name = mov;
                skip = 10
            }
            "eor" | "eors" if matches!(f.args[0], PredReg(..)) && b == d => {
                name = if f.flags { "nots" } else { "not" };
                skip = 8
            }
            _ => (),
        }
    }
    out::text(o, Role::Mnemonic, name)?;
    if perm::is_adr(code) {
        return adr(code, ops, o);
    }
    let mut first = true;
    let shifted = immediate_shift(code) != 0;
    for (n, (arg, value)) in f.args.iter().zip(ops).enumerate() {
        if skip & 1 << n != 0 {
            continue;
        }
        // One dispatch on the argument for the operands that print no
        // separator: omitted ones and a segment index.
        match *arg {
            List(_)
            | End
            | Index(_)
            | PermImm(perm::Immediate::Lane(..) | perm::Immediate::Portion(_)) => continue,
            Multiplier if aliases && *value == Imm(1) => continue,
            Pattern
                if aliases && *value == Imm(31) && matches!(ops[n + 1], Operand::None | Imm(1)) =>
            {
                continue;
            }
            Part(_) => {
                if let &Imm(index) = value {
                    o.operand(n);
                    o.write_char('[')?;
                    out::unsigned(o, index)?;
                    o.write_char(']')?;
                    continue;
                }
            }
            _ => (),
        }
        o.separator(first)?;
        first = false;
        o.operand(n);
        match (*arg, value) {
            (Block(s, len) | Table(s, len), &Reg(id)) => list(o, id, s, len)?,
            (Pair(s), &Reg(id @ 96..=126)) if id & 1 == 0 => list(o, id, s, 2)?,
            (VecReg(s, _), &Reg(id))
                if matches!(f.args.get(n + 1), Some(List(_))) || s != WHOLE && code >> 31 != 0 =>
            {
                let count = match f.args.get(n + 1) {
                    Some(List(count)) => *count,
                    _ => 1,
                };
                list(o, id, s, count)?;
            }
            (VecReg(s, _), &Reg(id))
                if n == 1 && matches!(f.args[2], PermImm(perm::Immediate::Lane(..)))
                    || s == WHOLE && matches!(f.args[2], PermImm(perm::Immediate::Portion(_))) =>
            {
                let &Imm(index) = c else {
                    return Err(fmt::Error);
                };
                if f.name == "dup" && aliases && index == 0 {
                    let lane = z_index(id).ok_or(fmt::Error)?;
                    reg(
                        o,
                        FpView::scalar(s.into()).reg(lane).map_err(|_| fmt::Error)?,
                        true,
                    )?;
                } else {
                    register(o, id, s)?;
                    if !matches!(f.args[2], PermImm(perm::Immediate::Portion(0))) {
                        o.operand(2);
                        o.write_char('[')?;
                        out::unsigned(o, index)?;
                        o.write_char(']')?;
                    }
                }
            }
            (VecReg(s, _) | PredReg(s, _), &Reg(id)) => register(o, id, s)?,
            (Indexed(s, _), &Reg(id)) => {
                register(o, id, s)?;
                let Some(&Imm(lane)) = ops.get(n + 1) else {
                    return Err(fmt::Error);
                };
                o.operand(n + 1);
                o.write_char('[')?;
                out::unsigned(o, lane)?;
                o.write_char(']')?;
            }
            (Float(_, kind), &Imm(_)) => {
                let value = float::value(f, ops).ok_or(fmt::Error)?;
                o.write_char('#')?;
                if matches!(kind, float::Constant::Move) {
                    o.tag(Role::Immediate, format_args!("{value:.8}"))?;
                } else {
                    o.tag(Role::Immediate, format_args!("{value:.1}"))?;
                }
            }
            (Gpr(..) | Scalar(..) | Vector128(_), &Reg(id)) => reg(o, id, true)?,
            (Pg(policy, ..), &Reg(id)) => {
                reg(o, id, true)?;
                match policy {
                    _ if merge => o.write_str("/m")?,
                    Policy::Merge => o.write_str("/m")?,
                    Policy::Zero => o.write_str("/z")?,
                    _ => (),
                }
            }
            (Addressing(addr), &Mem(m)) => address(o, m, addr)?,
            (Prefetch, &Imm(k @ 0..=15)) => {
                let name = (&[
                    "pldl1keep",
                    "pldl1strm",
                    "pldl2keep",
                    "pldl2strm",
                    "pldl3keep",
                    "pldl3strm",
                    "",
                    "",
                    "pstl1keep",
                    "pstl1strm",
                    "pstl2keep",
                    "pstl2strm",
                    "pstl3keep",
                    "pstl3strm",
                    "",
                    "",
                ])[k as usize];
                if aliases && !name.is_empty() {
                    out::text(o, Role::Keyword, name)?;
                } else {
                    o.write_char('#')?;
                    out::unsigned(o, k)?;
                }
            }
            (Indirect(addr), &Mem(m)) => vector_address(o, m, addr)?,
            (Pattern, &Imm(k)) => pattern(o, k)?,
            (Multiplier, &Imm(k)) => {
                o.write_str("mul #")?;
                out::unsigned(o, k)?;
            }
            (PermImm(perm::Immediate::Mask(_)), &Imm(v)) => {
                o.write_char('#')?;
                out::hex(o, v)?;
            }
            (
                UImm(..)
                | Shift(..)
                | Rotation
                | OddRotation
                | ComplexRotation(_)
                | PermImm(perm::Immediate::Extract),
                Imm(_),
            )
            | (SImm(..), &Signed(_)) => {
                let k = match *value {
                    Imm(k) => k as i64,
                    Signed(k) => k,
                    _ => return Err(fmt::Error),
                };
                let fold = shifted && aliases && k != 0;
                o.write_char('#')?;
                out::integer(
                    o,
                    if fold {
                        k.checked_mul(256).ok_or(fmt::Error)?
                    } else {
                        k
                    },
                )?;
                if shifted && !fold {
                    o.write_str(", lsl #")?;
                    out::unsigned(o, 8)?;
                }
            }
            _ => return Err(fmt::Error),
        }
    }
    Ok(())
}
