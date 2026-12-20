//! A32 branches and wide Thumb branches. Form IDs are the fixed encoding
//! bits. Narrow branches are also available through thumb16::Op.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
/// A32 and wide Thumb branch form key.
pub enum Op {
    /// `B` branch form.
    B = 0x0a00_0000,
    /// `Bl` branch form.
    Bl = 0x0b00_0000,
    /// `BlxImmediate` branch form.
    BlxImmediate = 0xfa00_0000,
    /// `Bx` branch form.
    Bx = 0x012f_ff10,
    /// `Blx` branch form.
    Blx = 0x012f_ff30,
    /// `Bxj` branch form.
    Bxj = 0x012f_ff20,
    /// `BCondWide` branch form.
    BCondWide = 0xf000_8000,
    /// `BWide` branch form.
    BWide = 0xf000_9000,
    /// `BlThumb` branch form.
    BlThumb = 0xf000_d000,
    /// `BlxThumb` branch form.
    BlxThumb = 0xf000_c000,
    /// `BxjThumb` branch form.
    BxjThumb = 0xf3c0_8f00,
}
use Op::*;

impl Op {
    /// All A32 branch form keys.
    pub const A32_FORMS: [Self; 6] = [B, Bl, BlxImmediate, Bx, Blx, Bxj];
    /// All wide Thumb branch form keys.
    pub const THUMB_FORMS: [Self; 5] = [BCondWide, BWide, BlThumb, BlxThumb, BxjThumb];

    /// Resolve a form key for `p`'s execution state.
    pub fn from_code(p: Profile, code: u32) -> Option<Self> {
        if p.target != Target::Arm {
            return None;
        }
        let forms: &[_] = match p.mode {
            32 => &Self::A32_FORMS,
            16 => &Self::THUMB_FORMS,
            _ => return None,
        };
        forms.iter().copied().find(|&op| op as u32 == code)
    }
    /// Recover the branch form of a decoded instruction.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        Self::from_code(i.profile, i.code)
    }
    /// Build a relative branch with an absolute Target, or a register
    /// branch with a Reg. A32 BLX immediate is unconditional. In Thumb,
    /// supply Eq through Le for BCondWide outside IT and Al otherwise.
    /// The last IT slot inherits the group's predicate.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        cc: Condition32,
        state: State,
        operand: Operand<'_>,
    ) -> Result<(Instruction<'static>, State)> {
        validate(p, ip)?;
        if Self::from_code(p, self as u32) != Some(self)
            || p.options & M_PROFILE != 0 && matches!(self, BlxThumb | BxjThumb)
            || thumb16::baseline(p) && !matches!(self, BWide | BlThumb)
        {
            return Err(Error::Profile);
        }
        let arg = match (self, operand) {
            (Bx, Reg(r @ 0..=15)) | (Blx | Bxj | BxjThumb, Reg(r @ 0..=14)) => Reg(r),
            (B | Bl | BlxImmediate | BCondWide | BWide | BlThumb | BlxThumb, To(t)) => To(t),
            _ => return Err(Error::Operand),
        };
        let mut request = Instruction::new(p, ip, &[], self as u32, "");
        request.operands[0] = arg;
        let mut built = Instruction::new(p, ip, &[], 0, "");
        let next = if p.mode == 32 {
            if state != State::default() {
                return Err(Error::Context);
            }
            if cc != Condition32::Al {
                if self == BlxImmediate {
                    return Err(Error::Operand);
                }
                pred(&mut request, cc as u32);
            }
            arm32::arm(&mut built, arm32::encode_arm(&request, ip)?)?;
            State::default()
        } else {
            if (self == BCondWide) == (cc == Condition32::Al) {
                return Err(Error::Operand);
            }
            if self == BCondWide {
                pred(&mut request, cc as u32);
            }
            let (word, _) = arm32::encode_thumb(&request, ip)?;
            arm32::thumb(&mut built, word, state)?
        };
        if !built.available {
            return Err(Error::Profile);
        }
        if built.code != request.code || built.operands != request.operands {
            return Err(Error::Operand);
        }
        built.advance = 4;
        Ok((built, next))
    }
}
