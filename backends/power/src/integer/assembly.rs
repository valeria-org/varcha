use super::*;

/// Indexed transfers. The discriminant is the ten-bit XO selector. The
/// mandatory record bit of conditional stores is supplied automatically.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum IndexedOp {
    Lbzx = 87,
    Lbzux = 119,
    Lhzx = 279,
    Lhzux = 311,
    Lhax = 343,
    Lhaux = 375,
    Lwzx = 23,
    Lwzux = 55,
    Lwax = 341,
    Lwaux = 373,
    Ldx = 21,
    Ldux = 53,
    Stbx = 215,
    Stbux = 247,
    Sthx = 407,
    Sthux = 439,
    Stwx = 151,
    Stwux = 183,
    Stdx = 149,
    Stdux = 181,
    Lhbrx = 790,
    Lwbrx = 534,
    Ldbrx = 532,
    Sthbrx = 918,
    Stwbrx = 662,
    Stdbrx = 660,
    Lbzcix = 853,
    Lhzcix = 821,
    Lwzcix = 789,
    Ldcix = 885,
    Stbcix = 981,
    Sthcix = 949,
    Stwcix = 917,
    Stdcix = 1013,
    Lbarx = 52,
    Lharx = 116,
    Lwarx = 20,
    Ldarx = 84,
    Lqarx = 276,
    Stbcx = 694,
    Sthcx = 726,
    Stwcx = 150,
    Stdcx = 214,
    Stqcx = 182,
    Lswx = 533,
    Stswx = 661,
}

/// The payload is an immediate shift except on RLDCL and RLDCR,
/// where it is the number of the shift-count GPR.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RotateOp {
    Rldicl(u8),
    Rldicr(u8),
    Rldic(u8),
    Rldimi(u8),
    Rldcl(u8),
    Rldcr(u8),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum LogicOp {
    Crnor = 33,
    Crandc = 129,
    Crxor = 193,
    Crnand = 225,
    Crand = 257,
    Creqv = 289,
    Crorc = 417,
    Cror = 449,
}

/// The optional EH bit is meaningful only on reserve loads.
pub fn indexed(
    p: Profile,
    ip: u64,
    op: IndexedOp,
    rt: u8,
    ra: u8,
    rb: u8,
    eh: bool,
) -> Result<Instruction<'static>> {
    use IndexedOp::*;
    if eh && !matches!(op, Lbarx | Lharx | Lwarx | Ldarx | Lqarx) {
        return Err(Error::Operand);
    }
    if rt >= 32 || ra >= 32 || rb >= 32 {
        return Err(Error::Operand);
    }
    let bit = eh || matches!(op, Stbcx | Sthcx | Stwcx | Stdcx | Stqcx);
    check(p, ip)?;
    if p.options & VLE != 0 {
        return Err(Error::Profile);
    }
    let w = 31 << 26
        | u32::from(rt) << 21
        | u32::from(ra) << 16
        | u32::from(rb) << 11
        | (op as u32) << 1
        | u32::from(bit);
    let mut i = Instruction::new(p, ip, &[], 0, "");
    classic(&mut i, w)?;
    i.advance = 4;
    Ok(i)
}

/// Rotate a doubleword and select a six-bit mask endpoint.
pub fn rotate(
    p: Profile,
    ip: u64,
    op: RotateOp,
    ra: u8,
    rs: u8,
    mask: u8,
    record: bool,
) -> Result<Instruction<'static>> {
    use RotateOp::*;
    let (selector, shift) = match op {
        Rldicl(s) => (0, Imm(s.into())),
        Rldicr(s) => (4, Imm(s.into())),
        Rldic(s) => (8, Imm(s.into())),
        Rldimi(s) => (12, Imm(s.into())),
        Rldcl(r) => (16, Reg(r.into())),
        Rldcr(r) => (18, Reg(r.into())),
    };
    from_code(
        p,
        ip,
        30 << 26 | selector | u32::from(record),
        &[Reg(ra.into()), Reg(rs.into()), shift, Imm(mask.into())],
    )
}

/// Boolean operations on architectural CR bit numbers 0 through 31.
pub fn cr_logic(
    p: Profile,
    ip: u64,
    op: LogicOp,
    bt: u8,
    ba: u8,
    bb: u8,
) -> Result<Instruction<'static>> {
    from_code(
        p,
        ip,
        19 << 26 | (op as u32) << 1,
        &[Imm(bt.into()), Imm(ba.into()), Imm(bb.into())],
    )
}

/// Reconstruct a classic or prefixed integer form from its public ID.
pub fn from_code(
    p: Profile,
    ip: u64,
    code: u32,
    args: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    let i = encoder::assemble_fields(p, ip, code, args)?;
    effects(&i).ok_or(Error::Operand)?;
    Ok(i)
}
