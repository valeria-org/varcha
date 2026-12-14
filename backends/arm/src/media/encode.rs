use super::*;

pub(super) fn bits(f: Op, i: &Instruction<'_>) -> Result<u32> {
    if !f.enabled(i.profile) {
        return Err(Error::Unsupported);
    }
    let [a, b, c, d, e] = i.operands;
    let t = i.profile.mode == 16;
    let r = |op| match op {
        Reg(n @ 0..=14) => Ok(u32::from(n)),
        _ => Err(Error::Operand),
    };
    let dest = |op| r(op).map(|v| v << if t { 8 } else { 12 });
    let source = |op| r(op).map(|v| v << if t { 16 } else { 0 });
    let shift = |amt: u32| {
        if t {
            (amt & 28) << 10 | (amt & 3) << 6
        } else {
            (amt & 31) << 7
        }
    };
    let field = |bits: u32| if t { bits } else { bits << 16 };
    let data = match f.shape {
        Parallel | Ge | Select | Shift => dest(a)? | r(b)? << 16 | r(c)?,
        Qadd => dest(a)? | r(b)? | r(c)? << 16,
        Unary => dest(a)? | r(b)? | if t { r(b)? << 16 } else { 0 },
        Acc | AccQ | Product | ProductQ | Long | LongAcc => {
            let (dst, x, y, extra) = match f.shape {
                Long | LongAcc => (b, c, d, r(a)?),
                Acc | AccQ => (a, b, c, r(d)?),
                _ => (a, b, c, 0),
            };
            let regs = if t {
                r(dst)? << 8 | r(x)? << 16 | r(y)?
            } else {
                r(dst)? << 16 | r(x)? | r(y)? << 8
            };
            regs | extra << 12
        }
        Extend | ExtendAdd => {
            let (regs, rot) = if f.shape == Extend {
                (r(b)?, imm(c)?)
            } else {
                (r(b)? << 16 | r(c)?, imm(d)?)
            };
            if rot > 24 || rot & 7 != 0 {
                return Err(Error::Range);
            }
            dest(a)? | regs | (rot / 8) << if t { 4 } else { 10 }
        }
        Pack => {
            let amount = imm(d)?;
            if !(if f.name == "pkhtb" {
                (1..=32).contains(&amount)
            } else {
                amount <= 31
            }) {
                return Err(Error::Range);
            }
            dest(a)? | r(b)? << 16 | r(c)? | shift(amount)
        }
        Sat | Sat16 => {
            let sat = imm(b)?
                .checked_sub(u32::from(f.arm & 0x0040_0000 == 0))
                .ok_or(Error::Range)?;
            if sat > 31 || f.shape == Sat16 && sat > 15 {
                return Err(Error::Range);
            }
            let mut word = dest(a)? | source(c)? | field(sat);
            if f.shape == Sat {
                let amount = imm(e)?;
                match imm(d)? {
                    0 if amount < 32 => {}
                    2 if (1..=if t { 31 } else { 32 }).contains(&amount) => {
                        word |= if t { 1 << 21 } else { 1 << 6 }
                    }
                    0 | 2 => return Err(Error::Range),
                    _ => return Err(Error::Operand),
                }
                word |= shift(amount);
            }
            word
        }
        Extract | Insert | Clear => {
            let (src, lsb, width) = if f.shape == Clear {
                (0, imm(b)?, imm(c)?)
            } else {
                (source(b)?, imm(c)?, imm(d)?)
            };
            if lsb > 31 || width == 0 || width > 32 - lsb {
                return Err(Error::Range);
            }
            dest(a)?
                | src
                | shift(lsb)
                | field(if f.shape == Extract {
                    width - 1
                } else {
                    lsb + width - 1
                })
        }
        Trap => {
            let value = imm(a)?;
            if value > 65535 {
                return Err(Error::Range);
            }
            if t {
                (value & 0xf000) << 4 | value & 4095
            } else {
                (value & 0xfff0) << 4 | value & 15
            }
        }
    };
    Ok(i.code
        | data
        | if t {
            0
        } else {
            u32::from(condition(i).unwrap_or(14)) << 28
        })
}

#[cfg(feature = "asm")]
impl Op {
    /// Construct a checked instruction. Use AL for Thumb outside IT. A
    /// Thumb predicate here constructs a member of a single-slot IT group.
    /// Use [Self::in_it] to supply an exact incoming predicate state.
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        cc: Condition32,
        args: Args,
    ) -> Result<Instruction<'static>> {
        let state = if p.mode == 16 && cc != Condition32::Al {
            State {
                a: (cc as u64) << 4 | 8,
                b: 0,
            }
        } else {
            State::default()
        };
        self.build(p, ip, cc, state, args)
    }

    /// Build a wide Thumb operation with the incoming IT state.
    pub fn in_it(
        self,
        p: Profile,
        ip: u64,
        state: State,
        args: Args,
    ) -> Result<Instruction<'static>> {
        if p.mode != 16 || state.a == 0 || state.b != 0 {
            return Err(Error::Context);
        }
        self.build(p, ip, Condition32::Al, state, args)
    }

    fn build(
        self,
        p: Profile,
        ip: u64,
        cc: Condition32,
        state: State,
        args: Args,
    ) -> Result<Instruction<'static>> {
        validate(p, ip)?;
        let code = self.code(p).ok_or(Error::Profile)?;
        let mut i = Instruction::new(p, ip, &[], code, self.name);
        let g = |n: u8| Reg(u16::from(n));
        let v = |n: u8| Imm(u64::from(n));
        let no = Operand::None;
        i.operands = match (self.shape, args) {
            (Unary, Args::Unary(d, m)) => [g(d), g(m), no, no, no],
            (Ge | Parallel | Select | Shift | Qadd | Product | ProductQ, Args::Binary(d, n, m)) => {
                [g(d), g(n), g(m), no, no]
            }
            (Acc | AccQ, Args::Accumulate(d, n, m, a)) => [g(d), g(n), g(m), g(a), no],
            (Long | LongAcc, Args::Long(lo, hi, n, m)) => [g(lo), g(hi), g(n), g(m), no],
            (Pack, Args::Pack(d, n, m, amt)) => [g(d), g(n), g(m), v(amt), no],
            (Sat, Args::Saturate(d, bits, n, k, amt)) => [g(d), v(bits), g(n), v(k as u8), v(amt)],
            (Sat16, Args::Saturate16(d, bits, n)) => [g(d), v(bits), g(n), no, no],
            (Extend, Args::Extend(d, None, m, rot)) => [g(d), g(m), v(rot), no, no],
            (ExtendAdd, Args::Extend(d, Some(n), m, rot)) => [g(d), g(n), g(m), v(rot), no],
            (Clear, Args::Bitfield(d, None, lsb, width)) => [g(d), v(lsb), v(width), no, no],
            (Insert | Extract, Args::Bitfield(d, Some(n), lsb, width)) => {
                [g(d), g(n), v(lsb), v(width), no]
            }
            (Trap, Args::Undefined(imm)) => [Imm(u64::from(imm)), no, no, no, no],
            _ => return Err(Error::Operand),
        };
        self.finish(i, if p.mode == 32 { cc as u8 } else { 14 }, state)
    }

    /// Build from a decoded operand list, using the incoming Thumb IT state
    /// or the A32 condition field. Pass AL (14) for the condition in Thumb.
    pub fn from_operands(
        self,
        p: Profile,
        ip: u64,
        condition: u8,
        state: State,
        args: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        validate(p, ip)?;
        let code = self.code(p).ok_or(Error::Profile)?;
        let mut i = Instruction::new(p, ip, &[], code, self.name);
        if args.len() > i.operands.len() || args.iter().any(|a| !matches!(a, Reg(_) | Imm(_))) {
            return Err(Error::Operand);
        }
        i.operands[..args.len()].copy_from_slice(args);
        self.finish(i, condition, state)
    }

    fn finish(self, mut i: Instruction<'_>, cc: u8, state: State) -> Result<Instruction<'static>> {
        let p = i.profile;
        if cc > 14 || (p.mode == 16 && cc != 14) {
            return Err(Error::Operand);
        }
        if p.mode == 32 && state != State::default() {
            return Err(Error::Context);
        }
        if cc != 14 {
            pred(&mut i, u32::from(cc));
        }
        let w = bits(self, &i)?;
        let mut checked = Instruction::new(p, i.ip, &[], 0, "");
        checked.advance = 4;
        if p.mode == 32 {
            arm32::arm(&mut checked, w)?;
        } else {
            arm32::thumb(&mut checked, w, state)?;
        }
        if checked.code != i.code || checked.operands != i.operands {
            return Err(Error::Operand);
        }
        if !checked.available {
            return Err(Error::Unsupported);
        }
        Ok(checked)
    }
}
