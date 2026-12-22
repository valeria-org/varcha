use super::*;

/// Indexed transfers. The discriminant is the ten-bit XO selector. The
/// mandatory record bit of conditional stores is supplied automatically.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum IndexedOp {
    /// Indexed load byte and zero (`lbzx`).
    Lbzx = 87,
    /// Indexed load byte and zero with update (`lbzux`).
    Lbzux = 119,
    /// Indexed load halfword and zero (`lhzx`).
    Lhzx = 279,
    /// Indexed load halfword and zero with update (`lhzux`).
    Lhzux = 311,
    /// Indexed load halfword algebraic (`lhax`).
    Lhax = 343,
    /// Indexed load halfword algebraic with update (`lhaux`).
    Lhaux = 375,
    /// Indexed load word and zero (`lwzx`).
    Lwzx = 23,
    /// Indexed load word and zero with update (`lwzux`).
    Lwzux = 55,
    /// Indexed load word algebraic (`lwax`).
    Lwax = 341,
    /// Indexed load word algebraic with update (`lwaux`).
    Lwaux = 373,
    /// Indexed load doubleword (`ldx`).
    Ldx = 21,
    /// Indexed load doubleword with update (`ldux`).
    Ldux = 53,
    /// Indexed store byte (`stbx`).
    Stbx = 215,
    /// Indexed store byte with update (`stbux`).
    Stbux = 247,
    /// Indexed store halfword (`sthx`).
    Sthx = 407,
    /// Indexed store halfword with update (`sthux`).
    Sthux = 439,
    /// Indexed store word (`stwx`).
    Stwx = 151,
    /// Indexed store word with update (`stwux`).
    Stwux = 183,
    /// Indexed store doubleword (`stdx`).
    Stdx = 149,
    /// Indexed store doubleword with update (`stdux`).
    Stdux = 181,
    /// Indexed load halfword byte-reversed (`lhbrx`).
    Lhbrx = 790,
    /// Indexed load word byte-reversed (`lwbrx`).
    Lwbrx = 534,
    /// Indexed load doubleword byte-reversed (`ldbrx`).
    Ldbrx = 532,
    /// Indexed store halfword byte-reversed (`sthbrx`).
    Sthbrx = 918,
    /// Indexed store word byte-reversed (`stwbrx`).
    Stwbrx = 662,
    /// Indexed store doubleword byte-reversed (`stdbrx`).
    Stdbrx = 660,
    /// Caching-inhibited indexed load byte (`lbzcix`).
    Lbzcix = 853,
    /// Caching-inhibited indexed load halfword (`lhzcix`).
    Lhzcix = 821,
    /// Caching-inhibited indexed load word (`lwzcix`).
    Lwzcix = 789,
    /// Caching-inhibited indexed load doubleword (`ldcix`).
    Ldcix = 885,
    /// Caching-inhibited indexed store byte (`stbcix`).
    Stbcix = 981,
    /// Caching-inhibited indexed store halfword (`sthcix`).
    Sthcix = 949,
    /// Caching-inhibited indexed store word (`stwcix`).
    Stwcix = 917,
    /// Caching-inhibited indexed store doubleword (`stdcix`).
    Stdcix = 1013,
    /// Load byte and reserve indexed (`lbarx`).
    Lbarx = 52,
    /// Load halfword and reserve indexed (`lharx`).
    Lharx = 116,
    /// Load word and reserve indexed (`lwarx`).
    Lwarx = 20,
    /// Load doubleword and reserve indexed (`ldarx`).
    Ldarx = 84,
    /// Load quadword and reserve indexed (`lqarx`).
    Lqarx = 276,
    /// Store byte conditional indexed (`stbcx.`).
    Stbcx = 694,
    /// Store halfword conditional indexed (`sthcx.`).
    Sthcx = 726,
    /// Store word conditional indexed (`stwcx.`).
    Stwcx = 150,
    /// Store doubleword conditional indexed (`stdcx.`).
    Stdcx = 214,
    /// Store quadword conditional indexed (`stqcx.`).
    Stqcx = 182,
    /// Load string word indexed (`lswx`).
    Lswx = 533,
    /// Store string word indexed (`stswx`).
    Stswx = 661,
}

/// The payload is an immediate shift except on RLDCL and RLDCR,
/// where it is the number of the shift-count GPR.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RotateOp {
    /// Rotate left doubleword then clear left (`rldicl`).
    Rldicl(u8),
    /// Rotate left doubleword then clear right (`rldicr`).
    Rldicr(u8),
    /// Rotate left doubleword then clear (`rldic`).
    Rldic(u8),
    /// Rotate left doubleword then mask insert (`rldimi`).
    Rldimi(u8),
    /// Rotate left doubleword then clear left by register (`rldcl`).
    Rldcl(u8),
    /// Rotate left doubleword then clear right by register (`rldcr`).
    Rldcr(u8),
}

/// Condition-register logical operation selector (10-bit XL-form XO).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum LogicOp {
    /// Condition Register NOR (`crnor`).
    Crnor = 33,
    /// Condition Register AND with complement (`crandc`).
    Crandc = 129,
    /// Condition Register XOR (`crxor`).
    Crxor = 193,
    /// Condition Register NAND (`crnand`).
    Crnand = 225,
    /// Condition Register AND (`crand`).
    Crand = 257,
    /// Condition Register equivalent (`creqv`).
    Creqv = 289,
    /// Condition Register OR with complement (`crorc`).
    Crorc = 417,
    /// Condition Register OR (`cror`).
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
