//! A64 pointer authentication, including link-register forms.
//!
//! The four immediate forms carry a backward PC-relative modifier as
//! [Operand::Target]. A return still transfers to an implicit register.
//! Ordinary HINT identities remain under [system::Hint].
use super::*;
mod effects;
mod forms;
pub use effects::{Info, info};
use forms::Shape::*;
pub use forms::{Form, forms, hints};

fn enabled(p: Profile, feature: u64) -> bool {
    p.options & feature != 0 || feature == PAUTH && p.options & PAUTH_LR != 0
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Option<Result<()>> {
    // The Z form requires Rn == 31. Other reserved one-source
    // subgroups stay unclaimed, including possible future allocations.
    if w & 0xffff_e000 == 0xdac1_2000 && w >> 5 & 31 != 31 {
        return Some(Err(Error::Invalid));
    }
    forms::identify(w).map(|form| form.apply(i, w))
}

/// The form ID, modifiers, flow and availability of [decode], without
/// operands.
pub(super) fn brief(p: &Profile, w: u32) -> Option<Result<a64::base::Head>> {
    if w & 0xffff_e000 == 0xdac1_2000 && w >> 5 & 31 != 31 {
        return Some(Err(Error::Invalid));
    }
    Some(Ok(forms::identify(w)?.head(p, w)))
}

impl Form {
    pub(super) fn overlap(self, dest: Operand<'_>, base: u16) -> bool {
        // With field value 31 the operands denote different registers (XZR and SP).
        self.writeback() && dest == Reg(base)
    }

    fn head(self, p: &Profile, w: u32) -> a64::base::Head {
        let mut available = enabled(*p, self.options());
        let (modifiers, flow) = match self.shape {
            ReturnLabel | Return | ReturnReg | Exception => (0, Flow::Return),
            BranchZero | Branch if w & (1 << 21) != 0 => (LINK, Flow::Call),
            BranchZero | Branch => (0, Flow::Indirect),
            Load => {
                let rd = Reg(a64::gp(w & 31, true, false));
                available &= !self.overlap(rd, a64::gp(w >> 5 & 31, true, true));
                (if self.writeback() { WRITEBACK } else { 0 }, Flow::Next)
            }
            _ => (0, Flow::Next),
        };
        a64::base::Head::extended(self.code, modifiers, available).with_flow(flow)
    }

    fn apply(self, i: &mut Instruction<'_>, w: u32) -> Result<()> {
        let reg = |shift: u32, sp| Reg(a64::gp(w >> shift & 31, true, sp));
        let rd = reg(0, false);
        let rn = reg(5, false);
        let code = self.code;
        let name = self.name;
        let head = self.head(&i.profile, w);
        i.available = head.available();
        i.modifiers |= head.modifiers;
        i.flow = head.flow();
        match self.shape {
            Pointer => set(i, code, name, &[rd, reg(5, true)], 3, 1),
            Unary => set(i, code, name, &[rd], 1, 1),
            Generic => set(i, code, name, &[rd, rn, reg(16, true)], 6, 1),
            Triple | SignPc => set(i, code, name, &[], 0, 0),
            AuthReg => set(i, code, name, &[rn], 1, 0),
            AuthLabel | ReturnLabel => {
                let delta = u64::from(w >> 5 & 0xffff) * 4;
                set(i, code, name, &[To(i.ip.wrapping_sub(delta))], 0, 0);
            }
            BranchZero => set(i, code, name, &[rn], 1, 0),
            Branch => set(i, code, name, &[rn, reg(0, true)], 3, 0),
            Return | ReturnReg | Exception => {
                if self.shape == ReturnReg {
                    set(i, code, name, &[rd], 1, 0);
                } else {
                    set(i, code, name, &[], 0, 0);
                }
                if self.shape == Exception {
                    i.effects.written = NZCV;
                }
            }
            Load => {
                let base = a64::gp(w >> 5 & 31, true, true);
                let scaled = (w >> 12 & 511) | (w >> 13 & 512);
                let m = memory(base, sign(scaled, 10) * 8, 64);
                set(i, code, name, &[rd, Mem(m)], 2, 1);
            }
        }
        Ok(())
    }

    #[cfg(feature = "encode")]
    pub(super) fn word(self, i: &Instruction<'_>, ip: u64) -> Result<u32> {
        if !i.available || !enabled(i.profile, self.options()) {
            return Err(Error::Profile);
        }
        let reg = |arg, sp| match arg {
            Reg(n @ 32..=62) => Ok(u32::from(n - 32)),
            Reg(SP) if sp => Ok(31),
            Reg(XZR) if !sp => Ok(31),
            _ => Err(Error::Operand),
        };
        let [a, b, c, ..] = i.operands;
        let fields = match self.shape {
            Pointer => reg(a, false)? | reg(b, true)? << 5,
            Unary => reg(a, false)?,
            Generic => reg(a, false)? | reg(b, false)? << 5 | reg(c, true)? << 16,
            SignPc | Triple | Return | Exception => 0,
            AuthReg | BranchZero => reg(a, false)? << 5,
            Branch => reg(a, false)? << 5 | reg(b, true)?,
            ReturnReg => {
                if a == Reg(XZR) {
                    return Err(Error::Operand);
                }
                reg(a, false)?
            }
            AuthLabel | ReturnLabel => {
                let delta = ip.wrapping_sub(to(a)?);
                if delta & 3 != 0 {
                    return Err(Error::Alignment);
                }
                u32::from(u16::try_from(delta >> 2).map_err(|_| Error::Range)?) << 5
            }
            Load => {
                let Mem(m) = b else {
                    return Err(Error::Operand);
                };
                if m != memory(m.base, m.displacement, 64) || self.overlap(a, m.base) {
                    return Err(Error::Operand);
                }
                let imm = offset(m.displacement, 3, 10)?;
                reg(a, false)?
                    | reg(Reg(m.base), true)? << 5
                    | (imm & 511) << 12
                    | (imm & 512) << 13
            }
        };
        Ok(self.code | fields)
    }

    /// Build a checked form using X-register IDs 32 through 62, [XZR]
    /// and [SP]. Use a 64-bit memory operand for either load.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        args: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        validate(p, ip)?;
        if p.mode != 64 {
            return Err(Error::Profile);
        }
        if args.len() != self.arity() || args.contains(&Operand::None) {
            return Err(Error::Operand);
        }
        let mut req = Instruction::new(p, ip, &[], self.code, self.name);
        req.operands[..args.len()].copy_from_slice(args);
        let w = self.word(&req, ip)?;
        let mut i = Instruction::new(p, ip, &[], 0, "");
        a64::decode(&mut i, w)?;
        if i.code != self.code || i.operands != req.operands {
            return Err(Error::Operand);
        }
        i.advance = 4;
        Ok(i)
    }

    /// A valid editable example with the required profile option.
    #[cfg(feature = "asm")]
    pub fn example(self) -> Result<Instruction<'static>> {
        let p = A64.with_options(self.options());
        let ip = 0x1000;
        let args = match self.shape {
            Pointer | Branch => [Reg(35), Reg(SP), Operand::None],
            Unary | BranchZero | ReturnReg | AuthReg => [Reg(33), Operand::None, Operand::None],
            Generic => [Reg(32), Reg(33), Reg(34)],
            ReturnLabel | AuthLabel => [To(ip - 16), Operand::None, Operand::None],
            Load => [Reg(32), Mem(memory(33, -16, 64)), Operand::None],
            SignPc | Triple | Return | Exception => [Operand::None; 3],
        };
        self.assemble(p, ip, &args[..self.arity()])
    }
}
