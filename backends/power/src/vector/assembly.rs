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
    /// Return the numeric form ID matching [`Instruction::code`].
    pub const fn code(self) -> u32 {
        self.0
    }
}

/// Vector operation `vaddubm`.
pub const VADDUBM: Op = Op(0x1000_0000);
/// Vector operation `vadduhm`.
pub const VADDUHM: Op = Op(0x1000_0040);
/// Vector operation `vadduwm`.
pub const VADDUWM: Op = Op(0x1000_0080);
/// Vector operation `vaddudm`.
pub const VADDUDM: Op = Op(0x1000_00c0);
/// Vector operation `vadduqm`.
pub const VADDUQM: Op = Op(0x1000_0100);
/// Vector operation `vand`.
pub const VAND: Op = Op(0x1000_0404);
/// Vector operation `vor`.
pub const VOR: Op = Op(0x1000_0484);
/// Vector operation `vxor`.
pub const VXOR: Op = Op(0x1000_04c4);
/// Vector operation `vsel`.
pub const VSEL: Op = Op(0x1000_002a);
/// Vector operation `vperm`.
pub const VPERM: Op = Op(0x1000_002b);
/// Vector operation `vsldoi`.
pub const VSLDOI: Op = Op(0x1000_002c);
/// Vector operation `vabsdub`.
pub const VABSDUB: Op = Op(0x1000_0403);
/// Vector operation `vclzdm`.
pub const VCLZDM: Op = Op(0x1000_0784);
/// Vector operation `mfvscr`.
pub const MFVSCR: Op = Op(0x1000_0604);
/// Vector operation `mtvscr`.
pub const MTVSCR: Op = Op(0x1000_0644);
/// Vector operation `mtvsrbmi`.
pub const MTVSRBMI: Op = Op(0x1000_0014);
/// Vector operation `lvx`.
pub const LVX: Op = Op(0x7c00_00ce);
/// Vector operation `stvx`.
pub const STVX: Op = Op(0x7c00_01ce);
/// Vector operation `lxv`.
pub const LXV: Op = Op(0xf400_0001);
/// Vector operation `stxv`.
pub const STXV: Op = Op(0xf400_0005);
/// Vector operation `lxvp`.
pub const LXVP: Op = Op(0x1800_0000);
/// Vector operation `stxvp`.
pub const STXVP: Op = Op(0x1800_0001);
/// Vector operation `lxvpx`.
pub const LXVPX: Op = Op(0x7c00_029a);
/// Vector operation `stxvpx`.
pub const STXVPX: Op = Op(0x7c00_039a);
/// Vector operation `xsadddp`.
pub const XSADDDP: Op = Op(0xf000_0100);
/// Vector operation `xvaddsp`.
pub const XVADDSP: Op = Op(0xf000_0200);
/// Vector operation `xvadddp`.
pub const XVADDDP: Op = Op(0xf000_0300);
/// Vector operation `xvmaddadp`.
pub const XVMADDADP: Op = Op(0xf000_0308);
/// Vector operation `xvtstdcdp`.
pub const XVTSTDCDP: Op = Op(0xf000_07a8);
/// Vector operation `xxsel`.
pub const XXSEL: Op = Op(0xf000_0030);
/// Vector operation `xxpermdi`.
pub const XXPERMDI: Op = Op(0xf000_0050);
/// Vector operation `xxlor`.
pub const XXLOR: Op = Op(0xf000_0490);
/// Vector operation `xxlxor`.
pub const XXLXOR: Op = Op(0xf000_04d0);
/// Vector operation `xxspltib`.
pub const XXSPLTIB: Op = Op(0xf000_02d0);
/// Prefixed vector operation `plxsd`.
pub const PLXSD: Op = Op(prefix::storage(42));
/// Prefixed vector operation `plxssp`.
pub const PLXSSP: Op = Op(prefix::storage(43));
/// Prefixed vector operation `pstxsd`.
pub const PSTXSD: Op = Op(prefix::storage(46));
/// Prefixed vector operation `pstxssp`.
pub const PSTXSSP: Op = Op(prefix::storage(47));
/// Prefixed vector operation `plxv`.
pub const PLXV: Op = Op(prefix::storage(50));
/// Prefixed vector operation `pstxv`.
pub const PSTXV: Op = Op(prefix::storage(54));
/// Prefixed vector operation `plxvp`.
pub const PLXVP: Op = Op(prefix::storage(58));
/// Prefixed vector operation `pstxvp`.
pub const PSTXVP: Op = Op(prefix::storage(62));
/// Prefixed vector operation `xxsplti32dx`.
pub const XXSPLTI32DX: Op = Op(prefix::rr(32, 0));
/// Prefixed vector operation `xxspltidp`.
pub const XXSPLTIDP: Op = Op(prefix::rr(32, 2));
/// Prefixed vector operation `xxspltiw`.
pub const XXSPLTIW: Op = Op(prefix::rr(32, 3));
/// Prefixed vector operation `xxblendvb`.
pub const XXBLENDVB: Op = Op(prefix::rr(33, 0));
/// Prefixed vector operation `xxblendvh`.
pub const XXBLENDVH: Op = Op(prefix::rr(33, 1));
/// Prefixed vector operation `xxblendvw`.
pub const XXBLENDVW: Op = Op(prefix::rr(33, 2));
/// Prefixed vector operation `xxblendvd`.
pub const XXBLENDVD: Op = Op(prefix::rr(33, 3));
/// Prefixed vector operation `xxpermx`.
pub const XXPERMX: Op = Op(prefix::rr(34, 0));
/// Prefixed vector operation `xxeval`.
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
    /// 8-bit lanes.
    Byte,
    /// 16-bit lanes.
    Halfword,
    /// 32-bit lanes.
    Word,
    /// 64-bit lanes.
    Doubleword,
    /// 128-bit lane.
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
