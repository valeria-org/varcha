use super::*;

/// Construct a detached standard instruction using an existing form ID and
/// typed operands. The profile, address, operand shapes and encoded form
/// must all agree. Decoding the emitted bytes supplies any delay state.
pub fn standard_from_code(
    p: Profile,
    ip: u64,
    code: u32,
    args: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    check(p, ip)?;
    if p.options & (MICROMIPS | MIPS16) != 0 {
        return Err(Error::Profile);
    }
    let mut request = Instruction::new(p, ip, &[], code, "");
    if args.len() > request.operands.len() || args.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    request.operands[..args.len()].copy_from_slice(args);
    let word = encoder::standard(&request, ip)?;
    let mut i = standard_instruction(Instruction::new(p, ip, &[], 0, ""), word)?;
    atomic::check_encoding(&i)?;
    if i.code != code || i.operands != request.operands {
        return Err(Error::Operand);
    }
    i.advance = 4;
    Ok(i)
}

/// Standard Release 6 compact direct branches. Each discriminant is a form
/// ID, including any register-constraint tag in the low three bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum CompactBranch {
    /// Release 6 compact branch `bc`.
    Bc = 50 << 26,
    /// Release 6 compact branch `balc`.
    Balc = 58 << 26,
    /// Release 6 compact branch `beqzc`.
    Beqzc = 54 << 26,
    /// Release 6 compact branch `bnezc`.
    Bnezc = 62 << 26,
    /// Release 6 compact branch `blezc`.
    Blezc = 22 << 26 | ZERO,
    /// Release 6 compact branch `bgezc`.
    Bgezc = 22 << 26 | EQUAL,
    /// Release 6 compact branch `bgtzc`.
    Bgtzc = 23 << 26 | ZERO,
    /// Release 6 compact branch `bltzc`.
    Bltzc = 23 << 26 | EQUAL,
    /// Release 6 compact branch `blezalc`.
    Blezalc = 6 << 26 | ZERO,
    /// Release 6 compact branch `bgezalc`.
    Bgezalc = 6 << 26 | EQUAL,
    /// Release 6 compact branch `bgtzalc`.
    Bgtzalc = 7 << 26 | ZERO,
    /// Release 6 compact branch `bltzalc`.
    Bltzalc = 7 << 26 | EQUAL,
    /// Release 6 compact branch `beqzalc`.
    Beqzalc = 8 << 26 | ZERO,
    /// Release 6 compact branch `bnezalc`.
    Bnezalc = 24 << 26 | ZERO,
    /// Release 6 compact branch `beqc`.
    Beqc = 8 << 26 | DISTINCT,
    /// Release 6 compact branch `bnec`.
    Bnec = 24 << 26 | DISTINCT,
    /// Release 6 compact branch `bgeuc`.
    Bgeuc = 6 << 26 | DISTINCT,
    /// Release 6 compact branch `bltuc`.
    Bltuc = 7 << 26 | DISTINCT,
    /// Release 6 compact branch `bgec`.
    Bgec = 22 << 26 | DISTINCT,
    /// Release 6 compact branch `bltc`.
    Bltc = 23 << 26 | DISTINCT,
    /// Release 6 compact branch `bovc`.
    Bovc = 8 << 26 | OVERFLOW,
    /// Release 6 compact branch `bnvc`.
    Bnvc = 24 << 26 | OVERFLOW,
}

/// Construct a compact branch to an absolute address. Supply zero, one
/// or two source GPR indices in encoded order. BEQC/BNEC require rs < rt
/// and BOVC/BNVC require rs >= rt. No automatic register swapping.
pub fn compact_branch(
    p: Profile,
    ip: u64,
    branch: CompactBranch,
    sources: &[u8],
    target: u64,
) -> Result<Instruction<'static>> {
    if p.options & R6 == 0 {
        return Err(Error::Unsupported);
    }
    let mut args = [Operand::None; 3];
    let len = sources.len();
    if len > 2 {
        return Err(Error::Operand);
    }
    for (arg, &n) in args.iter_mut().zip(sources) {
        *arg = Reg(n.into());
    }
    args[len] = To(target);
    standard_from_code(p, ip, branch as u32, &args[..=len])
}

/// Construct a Release 6 JIC or JIALC. The signed displacement is in bytes.
pub fn jump_indexed(
    p: Profile,
    ip: u64,
    rt: u8,
    offset: i16,
    link: bool,
) -> Result<Instruction<'static>> {
    if p.options & R6 == 0 {
        return Err(Error::Unsupported);
    }
    let major = if link { 62 } else { 54 };
    standard_from_code(
        p,
        ip,
        major << 26 | INDEXED,
        &[Reg(rt.into()), Signed(offset.into())],
    )
}

/// Word or doubleword bitfield extract or insert operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BitField {
    /// Bitfield operation `ext`.
    Ext,
    /// Bitfield operation `ins`.
    Ins,
    /// Bitfield operation `dext`.
    Dext,
    /// Bitfield operation `dins`.
    Dins,
}

/// Construct a MIPS16e2 word or a standard word or doubleword extract or insert. Automatically
/// select the middle or upper doubleword form from position and size.
pub fn bit_field(
    p: Profile,
    ip: u64,
    op: BitField,
    rt: u8,
    rs: u8,
    position: u8,
    size: u8,
) -> Result<Instruction<'static>> {
    if p.options & MIPS16E2 != 0 {
        use crate::mips16::e2::{self, Form};
        let form = match op {
            BitField::Ext => Form::Ext,
            BitField::Ins if rs == 0 => Form::InsZero,
            BitField::Ins => Form::Ins,
            _ => return Err(Error::Unsupported),
        };
        return e2::assemble(
            p,
            ip,
            form,
            &[
                Reg(rt.into()),
                Reg(rs.into()),
                Imm(position.into()),
                Imm(size.into()),
            ],
        );
    }
    let function = match op {
        BitField::Ext => 0,
        BitField::Ins => 4,
        BitField::Dext if position >= 32 => 2,
        BitField::Dext if size > 32 => 1,
        BitField::Dext => 3,
        BitField::Dins if position >= 32 => 6,
        BitField::Dins if u16::from(position) + u16::from(size) > 32 => 5,
        BitField::Dins => 7,
    };
    standard_from_code(
        p,
        ip,
        SPECIAL3 | function,
        &[
            Reg(rt.into()),
            Reg(rs.into()),
            Imm(position.into()),
            Imm(size.into()),
        ],
    )
}
