//! A32 and T32 MRS and MSR. Profile and form key together determine
//! whether the selectors address A-profile registers or Mainline SYSm.
//! Privilege, exception level and the active register bank are runtime state.
use super::*;
mod selector;

/// M-profile Security Extension, in Profile::extensions_hi.
pub const SECURITY: u64 = 1 << 2;
/// Armv8.1-M PACBTI Extension, in Profile::extensions_hi.
pub const PACBTI: u64 = 1 << 3;
pub use selector::{Action, Op, Register, forms, register_name};
#[cfg(feature = "format")]
pub(crate) use selector::{FIRST, LAST};

fn identify(p: Profile, w: u32) -> Option<Result<Op>> {
    use Action::*;
    use Register::*;
    if p.target != Target::Arm {
        return None;
    }
    let bits = |shift: u32| ((w >> shift) & 15) as u8;
    let (a, r, m) = match p.mode {
        32 if w >> 28 != 15 && p.options & M_PROFILE == 0 => {
            let saved = (w >> 22 & 1) as u8;
            let psr = if saved == 0 { Current } else { Saved };
            let bank = Banked((saved << 5) | (w >> 4 & 16) as u8 | bits(16));
            if w & 0x0fbf_0fff == 0x010f_0000 {
                (Read, psr, 0)
            } else if w & 0x0fb0_0eff == 0x0100_0200 {
                (Read, bank, 0)
            } else if w & 0x0fb0_fff0 == 0x0120_f000 {
                (Write, psr, bits(16))
            } else if w & 0x0fb0_fef0 == 0x0120_f200 {
                (Write, bank, 0)
            } else if w & 0x0fb0_f000 == 0x0320_f000 && (saved != 0 || bits(16) != 0) {
                // A zero mask and R=0 selects the separate hint space.
                (Immediate, psr, bits(16))
            } else {
                return None;
            }
        }
        16 if p.options & M_PROFILE != 0 => {
            let sys = w as u8;
            let (action, mask) = if w & 0xffff_f000 == 0xf3ef_8000 {
                (Read, 0)
            } else if w & 0xfff0_f300 == 0xf380_8000 {
                (Write, (w >> 10 & 3) as u8)
            } else {
                return None;
            };
            (action, Mainline(sys), mask)
        }
        16 => {
            let saved = (w >> 20 & 1) as u8;
            let psr = if saved == 0 { Current } else { Saved };
            let bank = |low| Banked((saved << 5) | (w & 16) as u8 | low);
            if w & 0xffef_f0ff == 0xf3ef_8000 {
                (Read, psr, 0)
            } else if w & 0xffe0_f0ef == 0xf3e0_8020 {
                (Read, bank(bits(16)), 0)
            } else if w & 0xffe0_f0ff == 0xf380_8000 {
                (Write, psr, bits(8))
            } else if w & 0xffe0_f0ef == 0xf380_8020 {
                (Write, bank(bits(8)), 0)
            } else {
                return None;
            }
        }
        _ => return None,
    };
    Some(Op::new(a, r, m).map_err(|_| Error::Invalid))
}

fn expand(w: u32) -> u32 {
    (w & 255).rotate_right((w >> 8 & 15) * 2)
}

fn dsp(p: Profile) -> bool {
    p.options & (DSP | MVE) != 0
}

impl Op {
    fn shift(self, p: Profile) -> u32 {
        match (p.mode, self.action) {
            (16, Action::Read) => 8,
            (16, _) => 16,
            (_, Action::Read) => 12,
            _ => 0,
        }
    }
    fn valid_gp(self, n: u16) -> bool {
        n < 15 && !(n == 13 && matches!(self.register, Register::Mainline(_)))
    }

    fn operands(self, value: Operand<'_>) -> [Operand<'_>; 2] {
        let reg = Reg(self.id());
        if self.action == Action::Read {
            [value, reg]
        } else {
            [reg, value]
        }
    }

    fn flags(self, i: &mut Instruction<'_>, w: u32) {
        use Register::*;
        const NZCVQ: u32 = NZCV | media::Q;
        let mainline = match self.register {
            Current => false,
            Mainline(0..=3) => true,
            _ => return,
        };
        if self.action == Action::Read {
            i.effects.read |= NZCVQ;
            if !mainline || dsp(i.profile) {
                i.effects.read |= media::GE;
            }
            return;
        }
        let fields = if mainline { self.mask } else { self.mask >> 2 };
        let mut affected = 0;
        if fields & 1 != 0 {
            affected |= media::GE;
        }
        if fields & 2 != 0 {
            affected |= NZCVQ;
        }
        if self.action == Action::Immediate {
            let v = expand(w);
            let flags = (v >> 28) | ((v >> 27 & 1) << 4) | ((v >> 16 & 15) << 5);
            i.effects.set = affected & flags;
            i.effects.cleared = affected & !flags;
        } else {
            i.effects.written = affected;
        }
    }
}

pub(crate) fn decode(i: &mut Instruction<'_>, w: u32) -> Option<Result<()>> {
    Some(identify(i.profile, w)?.and_then(|op| {
        let key = op.code(i.profile).ok_or(Error::Invalid)?;
        let value = if op.action == Action::Immediate {
            Imm(expand(w).into())
        } else {
            let n = (w >> op.shift(i.profile) & 15) as u16;
            if !op.valid_gp(n) {
                return Err(Error::Invalid);
            }
            Reg(n)
        };
        if i.profile.mode == 32 && w >> 28 < 14 {
            pred(i, w >> 28);
        }
        let (reads, writes) = match (op.action, op.register) {
            (Action::Immediate, _) => (0, 1),
            // EPSR reads as zero. Non-APSR xPSR writes have no effect.
            (Action::Read, Register::Mainline(6)) => (0, 1),
            (Action::Write, Register::Mainline(5..=7)) => (0, 0),
            // BASEPRI_MAX keeps the previous priority on a weaker update.
            (Action::Write, Register::Mainline(18)) => (3, 1),
            _ => (2, 1),
        };
        set(i, key, op.mnemonic(), &op.operands(value), reads, writes);
        op.flags(i, w);
        i.available = op.available(i.profile);
        Ok(())
    }))
}

#[cfg(feature = "encode")]
fn word(i: &Instruction<'_>, op: Op) -> Result<u32> {
    if !op.available(i.profile) {
        return Err(Error::Profile);
    }
    let mut w = op.code(i.profile).ok_or(Error::Profile)?;
    if i.profile.mode == 32 {
        w |= u32::from(condition(i).unwrap_or(14)) << 28;
    }
    let value = i.operands[usize::from(op.action != Action::Read)];
    if op.operands(value) != i.operands[..2] {
        return Err(Error::Operand);
    }
    if op.action == Action::Immediate {
        let v = imm(value)?;
        // A32 has redundant rotations. Keep this instruction's spelling
        // whenever it still represents the operand after an edit.
        if let Ok(bytes) = <[u8; 4]>::try_from(i.bytes) {
            let old = if i.profile.options & BIG_ENDIAN != 0 {
                u32::from_be_bytes(bytes)
            } else {
                u32::from_le_bytes(bytes)
            };
            if expand(old) == v {
                return Ok(w | (old & 4095));
            }
        }
        Ok(w | arm32::rotated(v).ok_or(Error::Range)?)
    } else {
        let Reg(n) = value else {
            return Err(Error::Operand);
        };
        if !op.valid_gp(n) {
            return Err(Error::Operand);
        }
        Ok(w | u32::from(n) << op.shift(i.profile))
    }
}

#[cfg(feature = "encode")]
pub(crate) fn encode(i: &Instruction<'_>) -> Option<Result<u32>> {
    Some(word(i, Op::of(i)?))
}

#[cfg(feature = "asm")]
impl Op {
    /// Supply the GPR or expanded immediate. The fixed status-register
    /// operand is inserted in its architectural position.
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        cc: Condition32,
        state: State,
        value: Operand<'_>,
    ) -> Result<Instruction<'static>> {
        assemble(p, ip, cc, state, self, &self.operands(value))
    }
}

/// Construct from both operands in assembly order. A32 takes a condition,
/// T32 takes the incoming IT state with [Condition32::Al].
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
    if args.len() != 2 {
        return Err(Error::Operand);
    }
    let mut request = Instruction::new(p, ip, &[], key, op.mnemonic());
    request.operands[..2].copy_from_slice(args);
    if cc != Condition32::Al {
        pred(&mut request, cc as u32);
    }
    let w = word(&request, op)?;
    let mut i = Instruction::new(p, ip, &[], 0, "");
    if p.mode == 16 {
        if cc != Condition32::Al {
            return Err(Error::Context);
        }
        arm32::thumb(&mut i, w, state)?;
    } else {
        if state != State::default() {
            return Err(Error::Context);
        }
        arm32::arm(&mut i, w)?;
    }
    if i.code != key || i.operands != request.operands {
        return Err(Error::Operand);
    }
    i.advance = 4;
    Ok(i)
}
