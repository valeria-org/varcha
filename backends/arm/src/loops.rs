//! Armv8.1-M Low Overhead Branch extension (DDI0553B.v C2.3.4.4).
//! All direct addresses are even absolute Thumb addresses. Branch Future
//! records a deferred request, so execution at the instruction itself falls
//! through. See [info] for effects outside the explicit operand masks.
use super::*;

/// A reserved should-be-zero bit was set. Preserve the source for replay.
/// Checked assembly and encoding only expose canonical assignments.
pub const SBZ: u64 = 1 << 47;

/// Distinct forms. LE with a counter reads and conditionally updates LR.
/// LE without a counter repeats unconditionally. Codes use the minimum
/// nonzero fallback displacement for the Branch Future space.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Op {
    /// `Wls` low-overhead loop or branch-future form.
    Wls = 0xf040_c001,
    /// `Dls` low-overhead loop or branch-future form.
    Dls = 0xf040_e001,
    /// `Le` low-overhead loop or branch-future form.
    Le = 0xf00f_c001,
    /// `LeForever` low-overhead loop or branch-future form.
    LeForever = 0xf02f_c001,
    /// `Wlstp8` low-overhead loop or branch-future form.
    Wlstp8 = 0xf000_c001,
    /// `Wlstp16` low-overhead loop or branch-future form.
    Wlstp16 = 0xf010_c001,
    /// `Wlstp32` low-overhead loop or branch-future form.
    Wlstp32 = 0xf020_c001,
    /// `Wlstp64` low-overhead loop or branch-future form.
    Wlstp64 = 0xf030_c001,
    /// `Dlstp8` low-overhead loop or branch-future form.
    Dlstp8 = 0xf000_e001,
    /// `Dlstp16` low-overhead loop or branch-future form.
    Dlstp16 = 0xf010_e001,
    /// `Dlstp32` low-overhead loop or branch-future form.
    Dlstp32 = 0xf020_e001,
    /// `Dlstp64` low-overhead loop or branch-future form.
    Dlstp64 = 0xf030_e001,
    /// `Letp` low-overhead loop or branch-future form.
    Letp = 0xf01f_c001,
    /// `Lctp` low-overhead loop or branch-future form.
    Lctp = 0xf00f_e001,
    /// `Bf` low-overhead loop or branch-future form.
    Bf = 0xf0c0_e001,
    /// `Bfx` low-overhead loop or branch-future form.
    Bfx = 0xf0e0_e001,
    /// `Bfl` low-overhead loop or branch-future form.
    Bfl = 0xf080_c001,
    /// `Bflx` low-overhead loop or branch-future form.
    Bflx = 0xf0f0_e001,
    /// `Bfcsel` low-overhead loop or branch-future form.
    Bfcsel = 0xf080_e001,
}
use Op::*;
const WHILE: [Op; 4] = [Wlstp8, Wlstp16, Wlstp32, Wlstp64];
const DO: [Op; 4] = [Dlstp8, Dlstp16, Dlstp32, Dlstp64];
const LR: Operand<'static> = Reg(14);
const BOFF: u32 = 15 << 23;
const LO: u32 = 0x0ffe;
const SIZE: u32 = 3 << 20;
const RN: u32 = 15 << 16;

/// Return all 19 Armv8.1-M low-overhead loop and branch-future forms.
pub const fn forms() -> [Op; 19] {
    [
        Wls, Dls, Le, LeForever, Wlstp8, Wlstp16, Wlstp32, Wlstp64, Dlstp8, Dlstp16, Dlstp32,
        Dlstp64, Letp, Lctp, Bf, Bfx, Bfl, Bflx, Bfcsel,
    ]
}

#[inline]
pub(super) fn identify(w: u32) -> Option<Op> {
    if w & 0xf800_d001 != 0xf000_c001 {
        return None;
    }
    let top = w >> 20 & 7;
    let second = w & 0x2000 != 0;
    Some(if w & BOFF != 0 {
        match (second, top) {
            (false, _) => Bfl,
            (true, 0..=3) => Bfcsel,
            (true, 4 | 5) => Bf,
            (true, 6) => Bfx,
            _ => Bflx,
        }
    } else if top >= 4 {
        if second { Dls } else { Wls }
    } else if w & RN == RN {
        match (second, top) {
            (true, _) => Lctp,
            (false, 0) => Le,
            (false, 1) => Letp,
            _ => LeForever,
        }
    } else if !second {
        WHILE[top as usize]
    } else if w & 0x800 == 0 {
        DO[top as usize]
    } else {
        return None; // adjacent VCTP space
    })
}

impl Op {
    /// Resolve a canonical form ID.
    pub fn from_code(code: u32) -> Option<Self> {
        identify(code).filter(|op| op.code() == code)
    }
    /// Return the canonical form ID.
    pub const fn code(self) -> u32 {
        self as u32
    }
    /// Recover the loop or branch-future form of `i`.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm
            || i.profile.mode != 16
            || i.profile.options & M_PROFILE == 0
        {
            return None;
        }
        Self::from_code(i.code)
    }
    /// Base assembler mnemonic.
    pub const fn name(self) -> &'static str {
        match self {
            Wls => "wls",
            Dls => "dls",
            Le | LeForever => "le",
            Wlstp8 => "wlstp.8",
            Wlstp16 => "wlstp.16",
            Wlstp32 => "wlstp.32",
            Wlstp64 => "wlstp.64",
            Dlstp8 => "dlstp.8",
            Dlstp16 => "dlstp.16",
            Dlstp32 => "dlstp.32",
            Dlstp64 => "dlstp.64",
            Letp => "letp",
            Lctp => "lctp",
            Bf => "bf",
            Bfx => "bfx",
            Bfl => "bfl",
            Bflx => "bflx",
            Bfcsel => "bfcsel",
        }
    }
    /// The start instruction's lane size. LETP consults runtime LTPSIZE.
    pub const fn element_bits(self) -> u8 {
        match self {
            Wlstp8 | Dlstp8 => 8,
            Wlstp16 | Dlstp16 => 16,
            Wlstp32 | Dlstp32 => 32,
            Wlstp64 | Dlstp64 => 64,
            _ => 0,
        }
    }
    /// Whether this form requires [`MVE`].
    pub const fn needs_mve(self) -> bool {
        self.element_bits() != 0 || matches!(self, Letp | Lctp)
    }
    /// Whether Thumb IT predication is permitted.
    pub const fn predicable(self) -> bool {
        matches!(self, Bf | Bfx | Bfl | Bflx | Lctp)
    }
    fn supported(self, p: Profile) -> bool {
        p.mode == 16
            && p.options & M_PROFILE != 0
            && (p.options & MVE != 0 || !self.needs_mve() && p.extensions_1 & mve::MAIN != 0)
    }
    const fn while_loop(self) -> bool {
        matches!(self, Wls | Wlstp8 | Wlstp16 | Wlstp32 | Wlstp64)
    }
    const fn sbz(self) -> u32 {
        match self {
            Wls => SIZE,
            Dls | Lctp => SIZE | LO,
            Dlstp8 | Dlstp16 | Dlstp32 | Dlstp64 => 0x07fe,
            LeForever => 1 << 20,
            Bfx | Bflx => LO,
            _ => 0,
        }
    }
    fn constrained(self, i: &Instruction<'_>) -> bool {
        i.modifiers & SBZ != 0
            || matches!(i.operands[1], Reg(13 | 15))
            || self == Bfcsel && !matches!(i.operands[3], Imm(0..=13))
    }
    pub(super) fn unpack(self, i: &mut Instruction<'_>, w: u32) -> Result<()> {
        if !self.predicable() && i.modifiers & IN_IT != 0 {
            return Err(Error::Context);
        }
        let pc = (i.ip as u32).wrapping_add(4);
        let rn = Reg(((w >> 16) & 15) as u16);
        let distance = ((w & 0x7fe) << 1) | ((w >> 10) & 2);
        let end = pc.wrapping_add((w & BOFF) >> 22);
        let point = To(end.into());
        let signed = |bits| {
            let extended = sign((w >> 16) << 12 | distance, bits);
            To(pc.wrapping_add(extended as u32).into())
        };
        let code = self.code();
        let name = self.name();
        match self {
            Le | Letp | LeForever => {
                let target = To(pc.wrapping_sub(distance).into());
                if self == LeForever {
                    set(i, code, name, &[target], 0, 0);
                    i.flow = Flow::Branch;
                } else {
                    set(i, code, name, &[LR, target], 1, 1);
                    i.flow = Flow::Conditional;
                }
            }
            Lctp => set(i, code, name, &[], 0, 0),
            Bfx | Bflx => set(i, code, name, &[point, rn], 2, 0),
            Bf | Bfl => set(
                i,
                code,
                name,
                &[point, signed(if self == Bf { 17 } else { 19 })],
                0,
                0,
            ),
            Bfcsel => {
                let cc = (w >> 18) & 15;
                let alternate = To(end
                    .wrapping_add(if w & (1 << 17) != 0 { 4 } else { 2 })
                    .into());
                set(
                    i,
                    code,
                    name,
                    &[point, signed(13), alternate, Imm(cc.into())],
                    0,
                    0,
                );
                // bcond chooses a cache entry. It does not predicate BFCSEL itself.
                i.effects.read |=
                    [ZF, CF, NF, VF, CF | ZF, NF | VF, NF | VF | ZF, 0][(cc >> 1) as usize];
            }
            _ if self.while_loop() => {
                set(
                    i,
                    code,
                    name,
                    &[LR, rn, To(pc.wrapping_add(distance).into())],
                    2,
                    1,
                );
                i.flow = Flow::Conditional;
            }
            _ => set(i, code, name, &[LR, rn], 2, 1),
        }
        if w & self.sbz() != 0 {
            i.modifiers |= SBZ;
        }
        i.available = self.supported(i.profile) && !self.constrained(i);
        Ok(())
    }

    #[cfg(feature = "encode")]
    pub(super) fn pack(self, i: &Instruction<'_>, ip: u64) -> Result<u32> {
        if !self.supported(i.profile) {
            return Err(Error::Profile);
        }
        if self.constrained(i) {
            return Err(Error::Operand);
        }
        let pc = (ip as u32).wrapping_add(4);
        let [a, b, c, d, _] = i.operands;
        let rn = || match b {
            Reg(n @ (0..=12 | 14)) => Ok(u32::from(n) << 16),
            _ => Err(Error::Operand),
        };
        let end = || -> Result<u32> {
            let delta = arm32::delta(a, pc)?;
            if delta & 1 != 0 {
                return Err(Error::Alignment);
            }
            if !(2..=30).contains(&delta) {
                return Err(Error::Range);
            }
            Ok((delta as u32) << 22)
        };
        let low = |distance: u32| (distance << 10 & 0x800) | (distance >> 1 & 0x7fe);
        let signed = |bits: u32| -> Result<u32> {
            let displacement = offset(arm32::delta(b, pc)?, 1, bits - 1)? << 1;
            Ok((displacement >> 12) << 16 | low(displacement))
        };
        let distance = |arg, forward| -> Result<u32> {
            let delta = arm32::delta(arg, pc)?;
            if delta & 1 != 0 {
                return Err(Error::Alignment);
            }
            let value = if forward { delta } else { -delta };
            if !(0..=4094).contains(&value) {
                return Err(Error::Range);
            }
            Ok(low(value as u32))
        };
        let fields = match self {
            Le | Letp => distance(b, false)?,
            LeForever => distance(a, false)?,
            Lctp => 0,
            Bfx | Bflx => end()? | rn()?,
            Bf | Bfl => end()? | signed(if self == Bf { 17 } else { 19 })?,
            Bfcsel => {
                let Imm(cc @ 0..=13) = d else {
                    return Err(Error::Operand);
                };
                let point = end()?;
                let alternate = match arm32::delta(c, pc.wrapping_add(point >> 22))? {
                    2 => 0,
                    4 => 1 << 17,
                    other if other & 1 != 0 => return Err(Error::Alignment),
                    _ => return Err(Error::Range),
                };
                point | signed(13)? | alternate | (cc as u32) << 18
            }
            _ if self.while_loop() => rn()? | distance(c, true)?,
            _ => rn()?,
        };
        Ok((self.code() & !BOFF) | fields)
    }

    /// Build in Thumb operand order. Register 14 denotes LR. Use even Target
    /// operands for labels and a final Imm(0..=13) condition for BFCSEL.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        state: State,
        args: &[Operand<'_>],
    ) -> Result<(Instruction<'static>, State)> {
        validate(p, ip)?;
        if !self.supported(p) {
            return Err(Error::Profile);
        }
        if args.len() > 4 || args.contains(&Operand::None) {
            return Err(Error::Operand);
        }
        let mut request = Instruction::new(p, ip, &[], self.code(), self.name());
        request.operands[..args.len()].copy_from_slice(args);
        let mut i = Instruction::new(p, ip, &[], 0, "");
        let next = arm32::thumb(&mut i, self.pack(&request, ip)?, state)?;
        if !i.available || i.code != request.code || i.operands != request.operands {
            return Err(Error::Operand);
        }
        i.advance = 4;
        Ok((i, next))
    }

    /// One available example at zero, using an MVE profile.
    #[cfg(feature = "asm")]
    pub fn example(self) -> Result<Instruction<'static>> {
        let p = THUMB.with_options(M_PROFILE | MVE);
        let args: &[Operand<'_>] = match self {
            Le | Letp => &[LR, To(0)],
            LeForever => &[To(0)],
            Lctp => &[],
            Bf | Bfl => &[To(8), To(20)],
            Bfx | Bflx => &[To(8), Reg(2)],
            Bfcsel => &[To(8), To(20), To(10), Imm(0)],
            _ if self.while_loop() => &[LR, Reg(2), To(20)],
            _ => &[LR, Reg(2)],
        };
        self.assemble(p, 0, State::default(), args)
            .map(|pair| pair.0)
    }
}

/// Potential change to LO_BRANCH_INFO. Caching depends on CCR.LOB, the
/// implementation, current branch state and the dynamically chosen path.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum Cache {
    #[default]
    /// No loop or branch cache interaction.
    None,
    /// Counted low-overhead loop cache entry.
    Counted,
    /// Unbounded low-overhead loop cache entry.
    Forever,
    /// Invalidate a loop entry only, preserving a pending Branch Future.
    ClearLoop,
    /// Branch-future cache entry.
    Future,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
/// Metadata extracted from a low-overhead loop or branch-future instruction.
pub struct Info {
    /// Bitmask of general-purpose registers read.
    pub gpr_read: u16,
    /// Potential writes at this instruction, excluding deferred links.
    pub gpr_written: u16,
    /// Bitmask of general-purpose registers conditionally written.
    pub conditional_gpr_write: u16,
    /// Loop/branch cache entry kind affected.
    pub cache: Cache,
    /// Whether the loop/branch cache state is read.
    pub cache_read: bool,
    /// Whether `LTPSIZE` is read.
    pub ltpsize_read: bool,
    /// Element-size value written to `LTPSIZE`, if any.
    pub ltpsize_write: Option<u8>,
    /// Whether `LTPSIZE` is conditionally updated.
    pub conditional_ltpsize_write: bool,
    /// A later branch can set LR to the fallback point plus this byte count
    /// and the Thumb bit. Zero means no deferred link.
    pub link_bytes: u8,
    /// Request BTI on a future exchange when supported and enabled.
    pub set_bti: bool,
    /// Whether the encoding has constrained register operands.
    pub constrained: bool,
}

/// Static instruction effects. Runtime LR, the branch cache, exception
/// handling and FPSCR state are not part of the linear predicate cursor.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    let op = Op::of(i)?;
    let mut x = Info {
        constrained: op.constrained(i),
        ..Info::default()
    };
    let source = || match i.operands[1] {
        Reg(r @ 0..=15) => Some(1u16 << r),
        _ => None,
    };
    let lr = 1 << 14;
    match op {
        Le | LeForever | Letp => {
            x.ltpsize_read = true;
            if op == LeForever {
                x.cache = Cache::Forever;
            } else {
                x.cache = Cache::Counted;
                x.gpr_read = lr;
                x.gpr_written = lr;
                x.conditional_gpr_write = lr;
            }
            if op == Letp {
                x.ltpsize_write = Some(4);
                x.conditional_ltpsize_write = true;
            }
        }
        Lctp => {
            x.cache_read = true;
            x.cache = Cache::ClearLoop;
            x.ltpsize_write = Some(4);
            x.conditional_ltpsize_write = condition(i).is_some();
        }
        Bf | Bfl | Bfx | Bflx | Bfcsel => {
            x.cache = Cache::Future;
            x.cache_read = op == Bfcsel;
            x.link_bytes = match op {
                Bfl => 4,
                Bflx => 2,
                _ => 0,
            };
            if matches!(op, Bfx | Bflx) {
                x.gpr_read = source()?;
                x.set_bti = op == Bflx || x.gpr_read != lr;
            }
        }
        _ => {
            x.gpr_read = source()?;
            x.gpr_written = lr;
            if op.while_loop() {
                x.conditional_gpr_write = lr;
            }
            if op.needs_mve() {
                x.ltpsize_write = Some((op.code() >> 20 & 3) as u8);
                x.conditional_ltpsize_write = op.while_loop();
            }
        }
    }
    Some(x)
}
