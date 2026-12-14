use super::*;
use crate::print::{out, out::Out, out::Piece, reg};
use core::fmt::{self, Write};
use fields::{Address as Addr, Pred};
use varcha_core::printing::Role;

fn suffix(size: u8) -> &'static str {
    (&[".b", ".h", ".s", ".d", ".q", ""])[size as usize]
}
fn predicate<O: Out>(o: &mut O, bank: &str, n: u16, suffix: &str) -> fmt::Result {
    if bank == "p"
        && n < 16
        && let Some(r) = o.register_with(128 + n, suffix)
    {
        return r;
    }
    o.group(Role::Register, |o| {
        o.write_str(bank)?;
        o.digits(n.into())?;
        o.write_str(suffix)
    })
}
fn tile<O: Out>(o: &mut O, id: u16, size: u8, orient: &str) -> fmt::Result {
    let n = tile_index(id).ok_or(fmt::Error)?;
    o.group(Role::Register, |o| {
        o.write_str("za")?;
        o.digits(n.into())?;
        o.write_str(orient)?;
        o.write_str(suffix(size))
    })
}
fn zero<O: Out>(o: &mut O, a: Operand<'_>) -> fmt::Result {
    o.write_char('{')?;
    match a {
        Reg(ZT0) => out::text(o, Role::Register, "zt0")?,
        Imm(255) => out::text(o, Role::Register, "za")?,
        Imm(mask @ 0..=254) => {
            let s = if mask == 0x55 || mask == 0xaa {
                H
            } else if mask >> 4 == mask & 15 {
                S
            } else {
                D
            };
            let mut first = true;
            for k in 0..(1 << s) {
                if mask & (1 << k) != 0 {
                    if !first {
                        o.write_str(", ")?
                    }
                    tile(o, FIRST_TILE + k, s, "")?;
                    first = false;
                }
            }
        }
        _ => return Err(fmt::Error),
    }
    o.write_char('}')
}

fn list<O: Out>(o: &mut O, id: u16, size: u8, count: u8, stride: u8) -> fmt::Result {
    if !(96..128).contains(&id) {
        return Err(fmt::Error);
    }
    let start = id as u8 - 96;
    let z = |o: &mut O, k: u8| {
        let n = (start + k * stride) & 31;
        o.group(Role::Register, |o| {
            o.write_char('z')?;
            o.digits(n.into())?;
            o.write_str(suffix(size))
        })
    };
    if count == 1 {
        return z(o, 0);
    }
    o.write_char('{')?;
    z(o, 0)?;
    if count >= 3 && stride == 1 && start <= 32 - count {
        o.write_str(" - ")?;
        z(o, count - 1)?;
    } else {
        for k in 1..count {
            o.write_str(", ")?;
            z(o, k)?;
        }
    }
    o.write_char('}')
}

fn address<O: Out>(o: &mut O, m: Memory, addr: Addr) -> fmt::Result {
    o.write_char('[')?;
    reg(o, m.base, true)?;
    if let Addr::Index(s, count) = addr {
        if m.index != XZR || count != 1 {
            o.write_str(", ")?;
            reg(o, m.index, true)?;
            if s != 0 {
                o.write_str(", lsl #")?;
                out::unsigned(o, s.into())?;
            }
        }
    } else if m.displacement != 0 {
        o.write_str(", #")?;
        out::signed(o, Role::Displacement, m.displacement, false)?;
        o.write_str(", mul vl")?;
    }
    o.write_char(']')
}

fn slice<O: Out>(o: &mut O, ops: &[Operand<'_>; 5], at: usize, count: u8, vgx: u8) -> fmt::Result {
    let (&Reg(w), &Imm(k)) = (&ops[at], &ops[at + 1]) else {
        return Err(fmt::Error);
    };
    o.write_char('[')?;
    o.operand(at);
    reg(o, w, true)?;
    o.write_str(", ")?;
    o.operand(at + 1);
    out::unsigned(o, k)?;
    if count > 1 {
        o.write_char(':')?;
        out::unsigned(o, k.checked_add(u64::from(count) - 1).ok_or(fmt::Error)?)?;
    }
    if vgx != 0 {
        o.write_str(", vgx")?;
        o.digits(vgx.into())?
    }
    o.write_char(']')
}

pub(crate) fn render<O: Out>(i: &Instruction<'_>, o: &mut O) -> fmt::Result {
    let f = Op(i.code).form().ok_or(fmt::Error)?;
    form_text(&f, &i.operands, o)
}

/// The text of an SME word that a reader selected, from one recipe and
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
    form_text(f, &ops, o)
}

// The text of a form with its operands.
fn form_text<O: Out>(f: &Form, ops: &[Operand<'_>; 5], o: &mut O) -> fmt::Result {
    let name = if o.options().no_aliases {
        match f.kind {
            Kind::State(_) => "msr",
            _ if f.name == "mov" => "mova",
            _ => f.name,
        }
    } else {
        f.name
    };
    out::text(o, Role::Mnemonic, name)?;
    let mut n = 0;
    while n < 5 && !matches!(f.args[n], End) {
        if let Kind::State(start) = f.kind {
            let Imm(mask @ 1..=3) = ops[0] else {
                return Err(fmt::Error);
            };
            if o.options().no_aliases {
                o.separator(true)?;
                o.operand(n);
                let r = (&["svcrsm", "svcrza", "svcrsmza"])[mask as usize - 1];
                out::text(o, Role::Register, r)?;
                o.write_str(", #")?;
                return out::unsigned(o, start.into());
            }
            if mask != 3 {
                o.separator(true)?;
                o.operand(n);
                o.write_str(if mask == 1 { "sm" } else { "za" })?;
            }
            return Ok(());
        }
        o.separator(n == 0)?;
        o.operand(n);
        if f.kind == Kind::Zero {
            return zero(o, ops[n]);
        }
        if let Kind::Array {
            at,
            size,
            count,
            vgx,
            ..
        } = f.kind
            && n == at as usize
        {
            o.group(Role::Register, |o| {
                o.write_str("za")?;
                o.write_str(suffix(size))
            })?;
            slice(o, ops, n, count, vgx)?;
            n += 2;
            continue;
        }
        match (f.args[n], &ops[n]) {
            (Fixed(ZA), &Reg(ZA)) => {
                out::text(o, Role::Register, "za")?;
                slice(o, ops, n + 1, 1, 0)?;
                n += 2;
            }
            (Fixed(ZT0), &Reg(ZT0)) => out::text(o, Role::Register, "zt0")?,
            (X(..) | W(..), &Reg(r)) => reg(o, r, true)?,
            (P(_, Pred::Pair(s) | Pred::WrappingPair(s)), &Reg(r @ 128..=143)) => {
                o.write_char('{')?;
                predicate(o, "p", r - 128, suffix(s))?;
                o.write_str(", ")?;
                predicate(o, "p", (r - 127) & 15, suffix(s))?;
                o.write_char('}')?;
            }
            (P(_, p), &Reg(r @ 128..=143)) => {
                let counter = matches!(
                    p,
                    Pred::Counter | Pred::CounterZero | Pred::CounterSized(..)
                );
                let name = if counter { "pn" } else { "p" };
                let s = if let Pred::Typed(s) | Pred::CounterSized(s, _) = p {
                    suffix(s)
                } else {
                    ""
                };
                predicate(o, name, r - 128, s)?;
                match p {
                    Pred::Merge => o.write_str("/m")?,
                    Pred::Zero | Pred::CounterZero => o.write_str("/z")?,
                    Pred::Typed(_) if f.kind == Kind::SelectPredicate => {
                        slice(o, ops, n + 1, 1, 0)?;
                        n += 2;
                    }
                    _ => {}
                }
            }
            (Tile(_, s), &Reg(id)) => {
                if let Kind::Slice {
                    vertical, count, ..
                } = f.kind
                {
                    let memory = !matches!(f.name, "mov" | "movaz");
                    if memory {
                        o.write_char('{')?
                    }
                    tile(o, id, s, if vertical { "v" } else { "h" })?;
                    slice(o, ops, n + 1, count, 0)?;
                    if memory {
                        o.write_char('}')?
                    }
                    n += 2;
                } else {
                    tile(o, id, s, "")?
                }
            }
            (
                Vect {
                    size,
                    count,
                    stride,
                    ..
                },
                &Reg(id),
            ) => list(o, id, size, count, stride)?,
            (Address(addr), &Mem(m)) => address(o, m, addr)?,
            (Signed6, &Signed(v)) => {
                o.write_char('#')?;
                out::signed(o, Role::Immediate, v, false)?
            }
            (Shift(..), &Imm(v)) => {
                o.write_char('#')?;
                out::unsigned(o, v)?
            }
            (Length(_), &Imm(v)) => {
                o.write_str("vlx")?;
                out::unsigned(o, v)?
            }
            _ => return Err(fmt::Error),
        }
        n += 1;
        if n < 5 && matches!(f.args[n], Number(..)) {
            let Imm(v) = ops[n] else {
                return Err(fmt::Error);
            };
            if f.kind != Kind::MoveTableVector || v != 0 {
                o.operand(n);
                o.write_char('[')?;
                out::unsigned(o, v)?;
                if f.kind == Kind::MoveTableVector {
                    o.write_str(", mul vl")?;
                }
                o.write_char(']')?;
            }
            n += 1;
        }
    }
    Ok(())
}
