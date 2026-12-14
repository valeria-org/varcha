use super::*;

/// A checked vector operation whose code is its fixed instruction bits.
/// The record form is a separate operation. Use [Op::from_code] with a
/// decoded instruction ID to reconstruct any supported form.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Op(u32);
impl Op {
    /// Validate the exact opcode identity independently of target settings.
    pub fn from_code(code: u32) -> Result<Self> {
        let d = recipe(code).ok_or(Error::Unsupported)?;
        if d.code != code {
            return Err(Error::Invalid);
        }
        Ok(Self(code))
    }
    pub const fn code(self) -> u32 {
        self.0
    }
}

pub const VADDUBM: Op = Op(0x1000_0000);
pub const VADDUHM: Op = Op(0x1000_0040);
pub const VADDUWM: Op = Op(0x1000_0080);
pub const VADDUDM: Op = Op(0x1000_00c0);
pub const VADDUQM: Op = Op(0x1000_0100);
pub const VAND: Op = Op(0x1000_0404);
pub const VOR: Op = Op(0x1000_0484);
pub const VXOR: Op = Op(0x1000_04c4);
pub const VSEL: Op = Op(0x1000_002a);
pub const VPERM: Op = Op(0x1000_002b);
pub const VSLDOI: Op = Op(0x1000_002c);
pub const VABSDUB: Op = Op(0x1000_0403);
pub const VCLZDM: Op = Op(0x1000_0784);
pub const MFVSCR: Op = Op(0x1000_0604);
pub const MTVSCR: Op = Op(0x1000_0644);
pub const MTVSRBMI: Op = Op(0x1000_0014);
pub const LVX: Op = Op(0x7c00_00ce);
pub const STVX: Op = Op(0x7c00_01ce);
pub const LXV: Op = Op(0xf400_0001);
pub const STXV: Op = Op(0xf400_0005);
pub const LXVP: Op = Op(0x1800_0000);
pub const STXVP: Op = Op(0x1800_0001);
pub const LXVPX: Op = Op(0x7c00_029a);
pub const STXVPX: Op = Op(0x7c00_039a);
pub const XSADDDP: Op = Op(0xf000_0100);
pub const XVADDSP: Op = Op(0xf000_0200);
pub const XVADDDP: Op = Op(0xf000_0300);
pub const XVMADDADP: Op = Op(0xf000_0308);
pub const XVTSTDCDP: Op = Op(0xf000_07a8);
pub const XXSEL: Op = Op(0xf000_0030);
pub const XXPERMDI: Op = Op(0xf000_0050);
pub const XXLOR: Op = Op(0xf000_0490);
pub const XXLXOR: Op = Op(0xf000_04d0);
pub const XXSPLTIB: Op = Op(0xf000_02d0);
pub const PLXSD: Op = Op(prefix::storage(42));
pub const PLXSSP: Op = Op(prefix::storage(43));
pub const PSTXSD: Op = Op(prefix::storage(46));
pub const PSTXSSP: Op = Op(prefix::storage(47));
pub const PLXV: Op = Op(prefix::storage(50));
pub const PSTXV: Op = Op(prefix::storage(54));
pub const PLXVP: Op = Op(prefix::storage(58));
pub const PSTXVP: Op = Op(prefix::storage(62));
pub const XXSPLTI32DX: Op = Op(prefix::rr(32, 0));
pub const XXSPLTIDP: Op = Op(prefix::rr(32, 2));
pub const XXSPLTIW: Op = Op(prefix::rr(32, 3));
pub const XXBLENDVB: Op = Op(prefix::rr(33, 0));
pub const XXBLENDVH: Op = Op(prefix::rr(33, 1));
pub const XXBLENDVW: Op = Op(prefix::rr(33, 2));
pub const XXBLENDVD: Op = Op(prefix::rr(33, 3));
pub const XXPERMX: Op = Op(prefix::rr(34, 0));
pub const XXEVAL: Op = Op(prefix::rr(34, 1));

/// Validate operands and derive the instruction's effects and modifiers.
/// Use [vr] or [vsr] for vector operands and [Operand::Reg] for GPRs.
/// Indexed addresses are [Memory] with scale one, even for an index of r0.
pub fn assemble(
    p: Profile,
    ip: u64,
    op: Op,
    operands: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    check(p, ip)?;
    if p.options & VLE != 0 {
        return Err(Error::Profile);
    }
    let mut d = recipe(op.0).ok_or(Error::Unsupported)?;
    if operands.len() != d.fields.len() || operands.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    if op.0 >> 24 == 4
        && matches!(
            operands[1],
            Mem(Memory {
                target: Some(_),
                ..
            })
        )
    {
        d.code |= 1
    }
    let mut request = Instruction::new(p, ip, &[], d.code, "");
    request.operands[..operands.len()].copy_from_slice(operands);
    let mut i = Instruction::new(p, ip, &[], 0, "");
    if op.0 >> 26 == 1 {
        let (pfx, w) = prefix::encode(&request, ip, d)?;
        prefixed(&mut i, pfx, w)?;
        i.advance = 8;
    } else {
        classic(&mut i, encode(&request, d)?)?;
        i.advance = 4;
    }
    if i.code != d.code || i.operands != request.operands {
        return Err(Error::Operand);
    }
    Ok(i)
}

/// Construct any three-register VMX or VSX operation accepting the same
/// register class in every position. Numbers are relative to that class.
pub fn binary(p: Profile, ip: u64, op: Op, t: u8, a: u8, b: u8) -> Result<Instruction<'static>> {
    let d = recipe(op.0).ok_or(Error::Unsupported)?;
    let reg = if d.fields == X3 {
        vsr
    } else if d.fields == V3 {
        vr
    } else {
        return Err(Error::Operand);
    };
    assemble(p, ip, op, &[reg(t)?, reg(a)?, reg(b)?])
}

/// Width of the integer lanes for VMX comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lane {
    Byte,
    Halfword,
    Word,
    Doubleword,
    Quadword,
}

/// Compare for equality, optionally recording the result summary in CR6.
pub fn equal(
    p: Profile,
    ip: u64,
    lane: Lane,
    registers: [u8; 3],
    record: bool,
) -> Result<Instruction<'static>> {
    let selector = match lane {
        Lane::Byte => 6,
        Lane::Halfword => 0x46,
        Lane::Word => 0x86,
        Lane::Doubleword => 0xc7,
        Lane::Quadword => 0x1c7,
    };
    let op = Op(4 << 26 | selector | u32::from(record) << 10);
    let [t, a, b] = registers;
    binary(p, ip, op, t, a, b)
}
