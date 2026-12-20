//! AArch32 A-profile system transfers. The fields identify the system
//! operation. Access and side effects depend on the execution environment.
use super::*;
use Operand::Index;
#[cfg(any(feature = "format", feature = "encode"))]
use vfp::transfer::negative_zero;
use vfp::transfer::pc;

/// Short transfer selectors use `Index(CRn << 4 | CRm)` in operand 3.
/// For a pair transfer, operand 3 holds the second GPR and operand 4 is CRm.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Op {
    /// `Mcr` coprocessor transfer form.
    Mcr = 0x0e00_0e10,
    /// `Mrc` coprocessor transfer form.
    Mrc = 0x0e10_0e10,
    /// `Mcrr` coprocessor transfer form.
    Mcrr = 0x0c40_0e00,
    /// `Mrrc` coprocessor transfer form.
    Mrrc = 0x0c50_0e00,
    /// `LdcLiteral` coprocessor transfer form.
    LdcLiteral = 0x0d1f_5e00,
    /// `LdcOffset` coprocessor transfer form.
    LdcOffset = 0x0d10_5e00,
    /// `LdcPre` coprocessor transfer form.
    LdcPre = 0x0d30_5e00,
    /// `LdcPost` coprocessor transfer form.
    LdcPost = 0x0c30_5e00,
    /// `LdcOption` coprocessor transfer form.
    LdcOption = 0x0c90_5e00,
    /// `StcOffset` coprocessor transfer form.
    StcOffset = 0x0d00_5e00,
    /// `StcPre` coprocessor transfer form.
    StcPre = 0x0d20_5e00,
    /// `StcPost` coprocessor transfer form.
    StcPost = 0x0c20_5e00,
    /// `StcOption` coprocessor transfer form.
    StcOption = 0x0c80_5e00,
}
use Op::*;

impl Op {
    /// All supported A32/T32 CP14 and CP15 transfer forms.
    pub const ALL: [Self; 13] = [
        Mcr, Mrc, Mcrr, Mrrc, LdcLiteral, LdcOffset, LdcPre, LdcPost, LdcOption, StcOffset, StcPre,
        StcPost, StcOption,
    ];
    /// Return the canonical form ID for `p`, if supported.
    pub fn code(self, p: Profile) -> Option<u32> {
        if p.target != Target::Arm || p.options & M_PROFILE != 0 {
            return Option::None;
        }
        match p.mode {
            32 => Some(self as u32),
            16 => Some(0xe000_0000 | self as u32),
            _ => Option::None,
        }
    }
    /// Recover the coprocessor transfer form of `i`.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        Self::from_code(i.profile, i.code)
    }
    /// Resolve a form key for `p`.
    pub fn from_code(p: Profile, code: u32) -> Option<Self> {
        if code & 0x0c00_0e00 != 0x0c00_0e00 {
            return Option::None;
        }
        Self::ALL.into_iter().find(|f| f.code(p) == Some(code))
    }
    /// A valid operand set for editing, assembled at address zero.
    #[cfg(feature = "asm")]
    pub fn example(self, p: Profile) -> Result<Instruction<'static>> {
        let cp = Index(14);
        let mut m = memory(2, 0, 32);
        if self == LdcLiteral {
            m.base = 15;
            m.target = Some(u64::from(pc(p, 0)));
        }
        let args = match self {
            Mcr | Mrc => [cp, Imm(2), Reg(3), Index(0x45), Imm(6)],
            Mcrr | Mrrc => [cp, Imm(4), Reg(1), Reg(2), Index(3)],
            _ => [cp, Index(5), Mem(m), Imm(0), Operand::None],
        };
        assemble(
            p,
            0,
            Condition32::Al,
            State::default(),
            self,
            &args[..self.arity()],
        )
    }
    /// Base assembler mnemonic.
    pub const fn name(self) -> &'static str {
        match self {
            Mcr => "mcr",
            Mrc => "mrc",
            Mcrr => "mcrr",
            Mrrc => "mrrc",
            LdcLiteral | LdcOffset | LdcPre | LdcPost | LdcOption => "ldc",
            _ => "stc",
        }
    }
    /// Number of explicit operands.
    pub const fn arity(self) -> usize {
        match self {
            Mcr | Mrc | Mcrr | Mrrc => 5,
            LdcOption | StcOption => 4,
            _ => 3,
        }
    }
    /// True for MRC, MRRC and STC, which transfer from a system register.
    pub const fn system_read(self) -> bool {
        matches!(self, Mrc | Mrrc | StcOffset | StcPre | StcPost | StcOption)
    }
    /// Whether this transfer updates its base register.
    pub const fn writeback(self) -> bool {
        matches!(self, StcPre | LdcPre | StcPost | LdcPost)
    }
}

// Shared by A-profile system instructions and M-profile generic
// coprocessors. Callers establish the group and CP number first.
pub(super) fn transfer_shape(w: u32) -> Option<Op> {
    let load = w & 0x10_0000 != 0;
    if w & 0x0f00_0010 == 0x0e00_0010 {
        return Some(if load { Mrc } else { Mcr });
    }
    if w & 0x0fe0_0000 == 0x0c40_0000 {
        return Some(if load { Mrrc } else { Mcrr });
    }
    if w & 0x0e00_0000 != 0x0c00_0000 {
        return Option::None;
    }
    // P:U:W select addressing independent of the D bit.
    Some(match (w >> 21 & 13, load) {
        (4, true) => LdcOption,
        (4, false) => StcOption,
        (1 | 5, true) => LdcPost,
        (1 | 5, false) => StcPost,
        (9 | 13, true) => LdcPre,
        (9 | 13, false) => StcPre,
        (8 | 12, true) if w >> 16 & 15 == 15 => LdcLiteral,
        (8 | 12, true) => LdcOffset,
        (8 | 12, false) => StcOffset,
        _ => return Option::None,
    })
}

pub(crate) fn decode(i: &mut Instruction<'_>, w: u32) -> Option<Result<()>> {
    if w >> 28 == 15 || (i.profile.mode == 16 && w >> 28 != 14) {
        return Option::None;
    }
    if w & 0x0c00_0e00 != 0x0c00_0e00 {
        return Option::None;
    }
    let op = transfer_shape(w)?;
    if op.arity() != 5 && w & 0x0040_ff00 != 0x0000_5e00 {
        return Option::None;
    }
    let key = op.code(i.profile)?;
    if w >> 28 < 14 {
        pred(i, w >> 28);
    }
    Some(unpack(i, w, key, op))
}

pub(super) fn unpack(i: &mut Instruction<'_>, w: u32, key: u32, op: Op) -> Result<()> {
    // M-profile retains constrained fields for inspection. Its caller
    // classifies them before reporting availability.
    let generic = i.profile.options & M_PROFILE != 0;
    let rt = (w >> 12 & 15) as u16;
    let rn = (w >> 16 & 15) as u16;
    let cp = Index(w >> 8 & 15);
    let crm = w & 15;
    let (mut reads, mut writes) = if op.system_read() { (1, 4) } else { (4, 1) };
    match op {
        Mcr | Mrc => {
            let gpr = match (rt, op) {
                (15, Mcr) if !generic => return Err(Error::Invalid),
                (15, Mrc) => {
                    i.effects.written = NZCV;
                    Reg(vfp::APSR_NZCV)
                }
                _ => Reg(rt),
            };
            let args = [
                cp,
                Imm((w >> 21 & 7).into()),
                gpr,
                Index(u32::from(rn) << 4 | crm),
                Imm((w >> 5 & 7).into()),
            ];
            set(i, key, op.name(), &args, reads, writes);
        }
        Mcrr | Mrrc => {
            if !generic && (rt == 15 || rn == 15 || (op == Mrrc && rt == rn)) {
                return Err(Error::Invalid);
            }
            if op == Mrrc {
                writes |= 8;
            } else {
                reads |= 8;
            }
            set(
                i,
                key,
                op.name(),
                &[cp, Imm((w >> 4 & 15).into()), Reg(rt), Reg(rn), Index(crm)],
                reads,
                writes,
            );
        }
        _ => {
            // CP14 debug transfers have CRd=5. Generic coprocessors
            // transfer one or more words, with the count chosen by the CP.
            let unindexed = matches!(op, StcOption | LdcOption);
            let mut m = memory(rn, 0, 32);
            let mut off = ((w & 255) * 4) as i32;
            if unindexed {
                off = 0;
            } else if w & (1 << 23) == 0 {
                off = -off;
            }
            if rn == 15 && (!generic || op == LdcLiteral) {
                if op != LdcLiteral && !(op == LdcOption && i.profile.mode == 32) {
                    return Err(Error::Invalid);
                }
                m.target = Some(pc(i.profile, i.ip).wrapping_add_signed(off).into());
            } else {
                m.displacement = off.into();
            }
            if op.writeback() {
                i.modifiers |= WRITEBACK;
            }
            if matches!(op, StcPost | LdcPost) {
                i.modifiers |= POST_INDEX;
            }
            let mut args = [cp, Index(rt.into()), Mem(m), Operand::None];
            if unindexed {
                args[3] = Imm((w & 255).into());
            }
            // Operand 1 is CRd and operand 2 the memory transfer.
            set(
                i,
                key,
                op.name(),
                &args,
                if op.system_read() { 2 } else { 4 },
                if op.system_read() { 4 } else { 2 },
            );
        }
    }
    Ok(())
}

pub(crate) fn fixed_pc(i: &Instruction<'_>) -> bool {
    matches!(i.operands[2], Mem(Memory { base: 15, .. })) && Op::of(i) == Some(LdcOption)
}

#[cfg(any(feature = "format", feature = "encode"))]
fn offset_of(p: Profile, ip: u64, m: Memory) -> Result<i64> {
    if m.base != 15 {
        return Ok(m.displacement);
    }
    let target = u32::try_from(m.target.ok_or(Error::Operand)?).map_err(|_| Error::Range)?;
    Ok(i64::from(target.wrapping_sub(pc(p, ip)) as i32))
}

#[cfg(feature = "encode")]
fn word(i: &Instruction<'_>, ip: u64, op: Op) -> Result<u32> {
    let Index(cp @ 14..=15) = i.operands[0] else {
        return Err(Error::Operand);
    };
    let mut w = i.code | cp << 8;
    if i.profile.mode == 32 {
        w |= u32::from(condition(i).unwrap_or(14)) << 28;
    }
    w |= fields(i, ip, op)?;
    Ok(w)
}

#[cfg(feature = "encode")]
pub(super) fn fields(i: &Instruction<'_>, ip: u64, op: Op) -> Result<u32> {
    let [a, b, c, d, e] = i.operands;
    let field = |o, max| match imm(o)? {
        v if v <= max => Ok(v),
        _ => Err(Error::Range),
    };
    Ok(match op {
        Mcr | Mrc => {
            let rt = match (op, c) {
                (Mrc, Reg(vfp::APSR_NZCV)) => 15,
                (_, Reg(r @ 0..=14)) => u32::from(r),
                _ => return Err(Error::Operand),
            };
            let Index(sel @ 0..=255) = d else {
                return Err(Error::Operand);
            };
            field(b, 7)? << 21 | (sel >> 4) << 16 | rt << 12 | field(e, 7)? << 5 | sel & 15
        }
        Mcrr | Mrrc => {
            let (Reg(rt @ 0..=14), Reg(rt2 @ 0..=14), Index(m @ 0..=15)) = (c, d, e) else {
                return Err(Error::Operand);
            };
            u32::from(rt2) << 16 | u32::from(rt) << 12 | field(b, 15)? << 4 | m
        }
        _ => {
            let (Index(cp), Index(crd @ 0..=15), Mem(m)) = (a, b, c) else {
                return Err(Error::Operand);
            };
            if m.base > 15 || i.profile.options & M_PROFILE == 0 && (cp != 14 || crd != 5) {
                return Err(Error::Operand);
            }
            let off = offset_of(i.profile, ip, m)?;
            let payload = if matches!(op, LdcOption | StcOption) {
                if off != 0 {
                    return Err(Error::Operand);
                }
                field(d, 255)?
            } else {
                if off & 3 != 0 {
                    return Err(Error::Alignment);
                }
                if off.unsigned_abs() > 1020 {
                    return Err(Error::Range);
                }
                let up = off > 0 || off == 0 && !negative_zero(i);
                (u32::from(up) << 23) | (off.unsigned_abs() as u32 >> 2)
            };
            u32::from(m.base) << 16 | crd << 12 | payload
        }
    })
}
#[cfg(feature = "encode")]
pub(crate) fn encode(i: &Instruction<'_>, ip: u64) -> Option<Result<u32>> {
    Some(word(i, ip, Op::of(i)?))
}

/// Use [Condition32::Al] in Thumb state and provide the IT state separately.
#[cfg(feature = "asm")]
pub fn assemble(
    p: Profile,
    ip: u64,
    cc: Condition32,
    state: State,
    op: Op,
    args: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    validate(p, ip)?;
    let key = op.code(p).ok_or(Error::Profile)?;
    if args.len() != op.arity() || args.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    let mut request = Instruction::new(p, ip, &[], key, op.name());
    request.operands[..args.len()].copy_from_slice(args);
    if p.mode == 32 {
        if cc != Condition32::Al {
            pred(&mut request, cc as u32);
        }
    } else if cc != Condition32::Al {
        return Err(Error::Context);
    }
    let w = word(&request, ip, op)?;
    let mut out = Instruction::new(p, ip, &[], 0, "");
    if p.mode == 32 {
        if state != State::default() {
            return Err(Error::Context);
        }
        arm32::arm(&mut out, w)?;
    } else {
        arm32::thumb(&mut out, w, state)?;
    }
    if out.code != key || out.operands != request.operands {
        return Err(Error::Operand);
    }
    out.advance = 4;
    Ok(out)
}

#[cfg(feature = "format")]
pub(crate) fn render(
    i: &Instruction<'_>,
    op: Op,
    o: &mut varcha_core::printing::Printer<'_, '_>,
) -> core::fmt::Result {
    render_fields(i, op.arity(), op.writeback(), op == LdcLiteral, o)
}

#[cfg(feature = "format")]
pub(super) fn render_fields(
    i: &Instruction<'_>,
    arity: usize,
    writeback: bool,
    literal: bool,
    o: &mut varcha_core::printing::Printer<'_, '_>,
) -> core::fmt::Result {
    use core::fmt::{Error as Fmt, Write};
    use varcha_core::printing::{ReferenceKind, Role};
    let [Index(cp), b, c, d, e] = i.operands else {
        return Err(Fmt);
    };
    let sep = |o: &mut varcha_core::printing::Printer<'_, '_>, n| {
        o.separator(n == 0)?;
        o.operand(n);
        Ok(())
    };
    sep(o, 0)?;
    o.tag(Role::Register, format_args!("p{cp}"))?;
    sep(o, 1)?;
    if arity == 5 {
        let Imm(opc1) = b else {
            return Err(Fmt);
        };
        o.write_char('#')?;
        o.unsigned(opc1)?;
        sep(o, 2)?;
        match c {
            Reg(rt) => print::reg(o, rt, false)?,
            Index(crd) => o.tag(Role::Register, format_args!("c{crd}"))?,
            _ => return Err(Fmt),
        }
        sep(o, 3)?;
        match (d, e) {
            (Index(n), Imm(opc2)) => {
                o.tag(Role::Register, format_args!("c{}", n >> 4))?;
                sep(o, 3)?;
                o.tag(Role::Register, format_args!("c{}", n & 15))?;
                sep(o, 4)?;
                o.write_char('#')?;
                o.unsigned(opc2)
            }
            (Reg(rt2), Index(m)) => {
                print::reg(o, rt2, false)?;
                sep(o, 4)?;
                o.tag(Role::Register, format_args!("c{m}"))
            }
            _ => Err(Fmt),
        }
    } else {
        let (Index(crd), Mem(m)) = (b, c) else {
            return Err(Fmt);
        };
        o.tag(Role::Register, format_args!("c{crd}"))?;
        sep(o, 2)?;
        if literal
            && let Some(address) = m.target
            && let Some(s) = o.resolve(ReferenceKind::Memory, address, None)
        {
            return o.symbol(s);
        }
        let off = if i.profile.options & M_PROFILE != 0 && !literal {
            m.displacement
        } else {
            offset_of(i.profile, i.ip, m).map_err(|_| Fmt)?
        };
        let post = i.modifiers & POST_INDEX != 0;
        o.write_char('[')?;
        print::reg(o, m.base, false)?;
        if post {
            o.write_char(']')?;
        }
        if arity != 4 && (off != 0 || writeback || negative_zero(i)) {
            o.write_str(", #")?;
            if off == 0 && negative_zero(i) {
                o.write_char('-')?;
            }
            o.signed(Role::Displacement, off, false)?;
        }
        if !post {
            o.write_char(']')?;
            if writeback {
                o.write_char('!')?;
            }
        }
        if let Imm(v) = d {
            sep(o, 3)?;
            o.write_char('{')?;
            o.unsigned(v)?;
            o.write_char('}')?;
        }
        Ok(())
    }
}
