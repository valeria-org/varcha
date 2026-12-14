use crate::Input;
use api::arm::{
    Assembler,
    Gpr::{Sp, W, Wsp, X},
};
use api::{Operand::Reg, Outcome};

#[inline(always)]
fn registers(a: &mut Assembler, (r, _, _, _): Input) -> Outcome<()> {
    let (b, c) = (r + 1, r + 2);
    a.add(X(r), X(b), X(c))?;
    a.adds(W(c), W(r), W(b))?;
    a.sub(W(b), W(c), W(r))?;
    a.subs(X(c), X(r), X(b))?;
    a.cmp(W(r), W(b))?;
    a.cmp(X(c), X(r))
}

#[inline(always)]
fn immediates(a: &mut Assembler, (r, imm, hi, _): Input) -> Outcome<()> {
    let shifted = hi << 12;
    a.add(X(r), Sp, imm)?;
    a.adds(W(r + 2), Wsp, shifted)?;
    a.sub(Sp, Sp, shifted)?;
    a.subs(X(r + 2), X(r + 1), imm)?;
    a.cmp(W(r), shifted)?;
    a.cmp(X(r + 2), imm)
}

#[inline(always)]
fn branches(a: &mut Assembler, (r, _, _, bit): Input) -> Outcome<()> {
    let start = a.label()?;
    let end = a.label()?;
    a.bind(start)?;
    a.tbz(W(r), bit, end)?;
    a.tbnz(X(r + 1), 63 - bit, start)?;
    a.tbz(X(r + 2), 32 + bit, end)?;
    a.tbnz(W(r), 31 - bit, start)?;
    a.bind(end)
}

#[inline(always)]
fn mixed(a: &mut Assembler, input: Input) -> Outcome<()> {
    registers(a, input)?;
    immediates(a, input)?;
    branches(a, input)
}

// Same six instructions as registers(), with CMP spelled as SUBS to ZR.
#[inline(always)]
fn generic(a: &mut Assembler, (r, _, _, _): Input) -> Outcome<()> {
    let w = u16::from(r);
    let x = w + 32;
    a.emit("add", 0, &[Reg(x), Reg(x + 1), Reg(x + 2)], None)?;
    a.emit("adds", 0, &[Reg(w + 2), Reg(w), Reg(w + 1)], None)?;
    a.emit("sub", 0, &[Reg(w + 1), Reg(w + 2), Reg(w)], None)?;
    a.emit("subs", 0, &[Reg(x + 2), Reg(x), Reg(x + 1)], None)?;
    a.emit("subs", 0, &[Reg(31), Reg(w), Reg(w + 1)], None)?;
    a.emit("subs", 0, &[Reg(63), Reg(x + 2), Reg(x)], None)
}
