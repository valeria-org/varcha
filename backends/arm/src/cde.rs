//! Armv8-M Custom Datapath Extension v1. The coprocessor number selects
//! the dialect. A machine profile says nothing about which custom functions
//! the implementation assigns, their results or dynamic access checks.
use super::*;
use Operand::Index;

/// Coprocessors 0 through 7 in Profile::extensions_1.
pub const MASK: u64 = 0xff00;
/// Zero for numbers outside the CDE range.
pub const fn extension(cp: u8) -> u64 {
    if cp < 8 { 1 << (cp + 8) } else { 0 }
}

/// The pair bank changes only the destination. Sources remain single RF
/// registers, including the condition flags at index 15.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Bank {
    /// Single core general-purpose register.
    Core,
    /// Even/odd pair of core destination registers.
    Pair,
    /// Single-precision floating-point register (`S0`–`S31`).
    S,
    /// Double-precision floating-point register (`D0`–`D15`).
    D,
    /// 128-bit vector register (`Q0`–`Q7`).
    Q,
}
use Bank::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Custom Datapath Extension operation descriptor.
pub struct Op {
    bank: Bank,
    class: u8,
    acc: bool,
}
/// All 30 encoding classes. The coprocessor and selector are operands.
pub fn forms() -> impl Iterator<Item = Op> {
    [Core, Pair, S, D, Q].into_iter().flat_map(|bank| {
        (1..=3).flat_map(move |class| [false, true].map(|acc| Op { bank, class, acc }))
    })
}

impl Op {
    /// Class is one plus the number of source registers apart from the accumulator.
    pub const fn new(bank: Bank, class: u8, accumulate: bool) -> Option<Self> {
        if class == 0 || class > 3 {
            return None;
        }
        Some(Self {
            bank,
            class,
            acc: accumulate,
        })
    }
    /// CDE instruction class (1, 2 or 3).
    pub const fn class(self) -> u8 {
        self.class
    }
    /// Target register bank.
    pub const fn bank(self) -> Bank {
        self.bank
    }
    /// Whether the destination register is also read and accumulated.
    pub const fn accumulate(self) -> bool {
        self.acc
    }
    /// Number of explicit operands.
    pub const fn arity(self) -> usize {
        self.class as usize + 2
    }
    /// Whether this form is permitted inside a Thumb IT block.
    pub const fn allows_it(self) -> bool {
        self.core() && self.acc
    }
    /// Whether this form is permitted inside an MVE VPT block.
    pub const fn allows_vpt(self) -> bool {
        matches!(self.bank, Q)
    }
    const fn core(self) -> bool {
        matches!(self.bank, Core | Pair)
    }
    /// Base assembler mnemonic.
    pub const fn name(self) -> &'static str {
        let names = match self.bank {
            Core => [["cx1", "cx1a"], ["cx2", "cx2a"], ["cx3", "cx3a"]],
            Pair => [["cx1d", "cx1da"], ["cx2d", "cx2da"], ["cx3d", "cx3da"]],
            S | D | Q => [["vcx1", "vcx1a"], ["vcx2", "vcx2a"], ["vcx3", "vcx3a"]],
        };
        names[self.class as usize - 1][self.acc as usize]
    }
    /// The fixed bits of the two Thumb halfwords, first halfword high.
    pub const fn code(self) -> u32 {
        let field = if self.core() {
            match self.class {
                1 => 0xee00_0000,
                2 => 0xee40_0000,
                _ => 0xee80_0000,
            }
        } else {
            match self.class {
                1 => 0xec20_0000,
                2 => 0xec30_0000,
                _ => 0xec80_0000,
            }
        };
        let bank = match self.bank {
            Core | S => 0,
            Pair | Q => 64,
            D => 1 << 24,
        };
        field | bank | (self.acc as u32) << 28
    }
    /// Resolve a canonical CDE form ID.
    pub fn from_code(code: u32) -> Option<Self> {
        Self::select(code).filter(|x| x.code() == code)
    }
    /// Recover the CDE operation from a decoded instruction.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm
            || i.profile.mode != 16
            || i.profile.options & M_PROFILE == 0
        {
            return None;
        }
        let Index(cp @ 0..=7) = i.operands[0] else {
            return None;
        };
        if i.profile.extensions_1 & extension(cp as u8) == 0 {
            return None;
        }
        Self::from_code(i.code)
    }

    fn select(w: u32) -> Option<Self> {
        let (class, bank) = match w & 0xef00_0800 {
            0xee00_0000 => {
                let class = if w & (1 << 23) != 0 {
                    3
                } else if w & (1 << 22) != 0 {
                    2
                } else {
                    1
                };
                (class, if w & 64 == 0 { Core } else { Pair })
            }
            0xec00_0000 | 0xed00_0000 => {
                let class = if w & (1 << 23) != 0 {
                    3
                } else {
                    match w >> 20 & 3 {
                        2 => 1,
                        3 => 2,
                        _ => return None,
                    }
                };
                let bank = if w & 64 != 0 {
                    Q
                } else if w & (1 << 24) != 0 {
                    D
                } else {
                    S
                };
                (class, bank)
            }
            _ => return None,
        };
        Some(Self {
            bank,
            class,
            acc: w & (1 << 28) != 0,
        })
    }

    // DDI0553B.v E2.1.41 permits the D bank with single-precision FP or
    // integer MVE. The instruction transfers bits without FP arithmetic.
    fn enabled(self, p: Profile) -> bool {
        match self.bank {
            Core | Pair => true,
            S | D => p.options & (MVE | M_FP | M_FP64) != 0,
            Q => p.options & MVE != 0,
        }
    }

    // Each fragment is (shift, length) from least to most significant.
    // Bit 24 is the VCX vector opcode's high bit, or the scalar size.
    const fn fragments(self) -> [(u8, u8); 4] {
        let q = matches!(self.bank, Q) as u8;
        match (self.core(), self.class) {
            (true, 1) => [(0, 6), (7, 1), (16, 6), (0, 0)],
            (true, 2) => [(0, 6), (7, 1), (20, 2), (0, 0)],
            (true, _) => [(4, 2), (7, 1), (20, 3), (0, 0)],
            (false, 1) => [(0, 6), (7, 1), (16, 4), (24, q)],
            (false, 2) => [(4, 1), (7, 1), (16, 4), (24, q)],
            (false, _) => [(4, 1), (20, 2), (24, q), (0, 0)],
        }
    }
    /// Bit width of the encoded custom immediate selector.
    pub const fn immediate_bits(self) -> u8 {
        let [a, b, c, d] = self.fragments();
        a.1 + b.1 + c.1 + d.1
    }
    fn immediate(self, w: u32) -> u16 {
        let mut imm = 0;
        for (shift, len) in self.fragments().into_iter().rev() {
            imm = (imm << len) | ((w >> shift) & ((1 << len) - 1)) as u16;
        }
        imm
    }
    // Position of the four-bit field and (only for VCX) the fifth bit.
    fn field(self, slot: usize) -> (u8, u8) {
        if self.core() {
            return (
                match (slot, self.class) {
                    (1, 3) => 0,
                    (2, _) => 16,
                    _ => 12,
                },
                0,
            );
        }
        match (slot, self.class) {
            (1, _) => (12, 22),
            (2, 3) => (16, 7),
            _ => (0, 5),
        }
    }
    fn register(self, w: u32, slot: usize) -> Result<Operand<'static>> {
        let (shift, top) = self.field(slot);
        let low = (w >> shift & 15) as u16;
        let high = (w >> top & 1) as u16;
        let r = match self.bank {
            Pair if slot == 1 => low,
            Core | Pair if low == 15 => vfp::APSR_NZCV,
            Core | Pair => low,
            S => 256 + 2 * low + high,
            D if high == 0 => 288 + low,
            Q if high == 0 && low & 1 == 0 => 160 + low / 2,
            D | Q => return Err(Error::Invalid),
        };
        Ok(Reg(r))
    }
    fn constrained(self, args: &[Operand<'_>]) -> bool {
        self.core()
            && (args.contains(&Reg(13))
                || self.bank == Pair && !matches!(args.get(1),Some(Reg(n)) if *n<=10 && n&1==0))
    }
    fn access(self, predicated: bool) -> (u8, u8) {
        // Operand 0 is the coprocessor. Only the registers are data.
        let sources = match self.class {
            1 => 0,
            2 => 4,
            _ => 12,
        };
        let old = self.acc || predicated && self.bank == Q;
        (sources | if old { 2 } else { 0 }, 2)
    }
    fn unpack(self, i: &mut Instruction<'_>, w: u32) -> Result<()> {
        let vpt = vector_then(i).is_some();
        if vpt && !self.allows_vpt() || i.modifiers & IN_IT != 0 && !self.allows_it() {
            return Err(Error::Context);
        }
        let mut args = [Operand::None; 5];
        args[0] = Index(w >> 8 & 7);
        let (reads, writes) = self.access(vpt);
        for (k, o) in args.iter_mut().enumerate().take(self.arity() - 1).skip(1) {
            *o = self.register(w, k)?;
            if *o == Reg(vfp::APSR_NZCV) {
                if reads >> k & 1 != 0 {
                    i.effects.read |= NZCV;
                }
                if writes >> k & 1 != 0 {
                    i.effects.written |= NZCV;
                }
            }
        }
        args[self.arity() - 1] = Imm(self.immediate(w).into());
        i.available = self.enabled(i.profile) && !self.constrained(&args);
        set(
            i,
            self.code(),
            self.name(),
            &args[..self.arity()],
            reads,
            writes,
        );
        Ok(())
    }

    #[cfg(feature = "encode")]
    pub(super) fn pack(self, i: &Instruction<'_>) -> Result<u32> {
        let Index(cp @ 0..=7) = i.operands[0] else {
            return Err(Error::Operand);
        };
        if i.profile.extensions_1 & extension(cp as u8) == 0 || !self.enabled(i.profile) {
            return Err(Error::Profile);
        }
        let args = i.operands();
        if args.len() != self.arity() || self.constrained(args) {
            return Err(Error::Operand);
        }
        let mut w = self.code() | cp << 8;
        for (k, &arg) in args.iter().enumerate().take(self.arity() - 1).skip(1) {
            let (shift, top) = self.field(k);
            let (low, high) = match (self.bank, arg) {
                (Core | Pair, Reg(r @ 0..=12 | r @ 14)) => (r, 0),
                (Core | Pair, Reg(vfp::APSR_NZCV)) => (15, 0),
                (S, Reg(r @ 256..=287)) => ((r - 256) / 2, r & 1),
                (D, Reg(r @ 288..=303)) => (r - 288, 0),
                (Q, Reg(r @ 160..=167)) => ((r - 160) * 2, 0),
                _ => return Err(Error::Operand),
            };
            w |= u32::from(low) << shift | u32::from(high) << top;
        }
        let Imm(mut imm) = args[self.arity() - 1] else {
            return Err(Error::Operand);
        };
        for (shift, len) in self.fragments() {
            w |= (imm as u32 & ((1 << len) - 1)) << shift;
            imm >>= len;
        }
        if imm != 0 {
            return Err(Error::Range);
        }
        Ok(w)
    }

    /// The destination is one operand for all forms. On CXnD it names
    /// the even, low register. The next register is implied.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        state: State,
        args: &[Operand<'_>],
    ) -> Result<(Instruction<'static>, State)> {
        validate(p, ip)?;
        if p.mode != 16 || p.options & M_PROFILE == 0 {
            return Err(Error::Profile);
        }
        if args.len() != self.arity() || args.contains(&Operand::None) {
            return Err(Error::Operand);
        }
        let mut request = Instruction::new(p, ip, &[], self.code(), self.name());
        request.operands[..args.len()].copy_from_slice(args);
        let w = self.pack(&request)?;
        let mut i = Instruction::new(p, ip, &[], 0, "");
        let next = arm32::thumb(&mut i, w, state)?;
        if i.code != self.code() || i.operands != request.operands {
            return Err(Error::Operand);
        }
        if !i.available {
            return Err(Error::Profile);
        }
        i.advance = 4;
        Ok((i, next))
    }
    /// Example in coprocessor 0, at address 0 and outside a predicate block.
    #[cfg(feature = "asm")]
    pub fn example(self) -> Result<Instruction<'static>> {
        let (base, extra) = match self.bank {
            Core | Pair => (0, 0),
            S => (256, M_FP),
            D => (288, M_FP),
            Q => (160, MVE),
        };
        let p = THUMB
            .with_options(M_PROFILE | extra)
            .with_extensions_1(extension(0));
        let mut args = [
            Index(0),
            Reg(base),
            Reg(base + 2),
            Reg(base + 3),
            Operand::None,
        ];
        args[self.arity() - 1] = Imm((1 << self.immediate_bits()) - 1);
        Ok(self
            .assemble(p, 0, State::default(), &args[..self.arity()])?
            .0)
    }
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<bool> {
    // Unselected coprocessors keep the original architectural decode.
    if w & 0xec00_0800 != 0xec00_0000
        || w >> 24 & 3 == 3
        || i.profile.extensions_1 & extension((w >> 8 & 7) as u8) == 0
    {
        return Ok(false);
    }
    let op = Op::select(w).ok_or(Error::Invalid)?;
    op.unpack(i, w)?;
    Ok(true)
}

/// Physical register effects independent of the custom operation's value.
/// Bit n of each S mask denotes Sn, so Dn occupies bits 2n and 2n+1,
/// and Qn occupies four bits beginning at 4n. Flags use Instruction::effects.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Info {
    /// CDE operation descriptor.
    pub op: Op,
    /// Target coprocessor number (0..=7).
    pub coprocessor: u8,
    /// Encoded custom opcode selector immediate.
    pub immediate: u16,
    /// Bitmask of general-purpose registers read.
    pub gpr_read: u16,
    /// Bitmask of general-purpose registers written.
    pub gpr_written: u16,
    /// Bitmask of S-view registers read.
    pub s_read: u32,
    /// Bitmask of S-view registers written.
    pub s_written: u32,
    /// Incoming VPT predicate mask before this instruction.
    pub mask_before: u8,
    /// Outgoing VPT predicate mask after this instruction.
    pub mask_after: u8,
    /// Whether the MVE `P0` predicate mask is read.
    pub p0_read: bool,
    /// Whether the encoding has a constrained register assignment.
    pub constrained: bool,
}

/// Extract CDE operand and predicate metadata from `i`.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    let op = Op::of(i)?;
    let args = i.operands();
    if args.len() != op.arity() {
        return None;
    }
    let Index(cp) = args[0] else { return None };
    let Imm(imm) = args[op.arity() - 1] else {
        return None;
    };
    if imm >= 1 << op.immediate_bits() {
        return None;
    }
    let before = predicate_state(i).b as u8;
    let mut x = Info {
        op,
        coprocessor: cp as u8,
        immediate: imm as u16,
        gpr_read: 0,
        gpr_written: 0,
        s_read: 0,
        s_written: 0,
        mask_before: before,
        mask_after: arm32::advance_vpt(before.into()) as u8,
        p0_read: before != 0,
        constrained: op.constrained(args),
    };
    let (reads, writes) = op.access(before != 0);
    for (k, &arg) in args.iter().enumerate().take(op.arity() - 1).skip(1) {
        let (g, s) = match (op.bank, arg) {
            (Pair, Reg(r @ 0..=15)) if k == 1 => {
                (if r <= 10 && r & 1 == 0 { 3 << r } else { 0 }, 0)
            }
            (Core | Pair, Reg(vfp::APSR_NZCV)) => (0, 0),
            (Core | Pair, Reg(r @ 0..=14)) => (1 << r, 0),
            (S, Reg(r @ 256..=287)) => (0, 1 << (r - 256)),
            (D, Reg(r @ 288..=303)) => (0, 3 << ((r - 288) * 2)),
            (Q, Reg(r @ 160..=167)) => (0, 15 << ((r - 160) * 4)),
            _ => return None,
        };
        if reads >> k & 1 != 0 {
            x.gpr_read |= g;
            x.s_read |= s;
        }
        if writes >> k & 1 != 0 {
            x.gpr_written |= g;
            x.s_written |= s;
        }
    }
    Some(x)
}

impl Info {
    pub(super) fn vector_effects(self) -> Option<simd::Effects> {
        if self.op.core() {
            return None;
        }
        let mut result = simd::Effects::default();
        let mut touched = self.s_read | self.s_written;
        while touched != 0 {
            let d = touched.trailing_zeros() / 2;
            let bits = 3 << (2 * d);
            if self.s_written & bits != 0 {
                result.vector_written |= 1 << d;
            }
            if self.s_read & bits != 0 || self.s_written & bits != bits {
                result.vector_read |= 1 << d;
            }
            touched &= !bits;
        }
        Some(result)
    }
}

#[cfg(feature = "format")]
impl Op {
    pub(super) fn render(
        self,
        i: &Instruction<'_>,
        o: &mut varcha_core::printing::Printer<'_, '_>,
        conditions: [&str; 16],
    ) -> core::fmt::Result {
        use core::fmt::{Error as E, Write};
        use varcha_core::printing::Role;
        o.group(Role::Mnemonic, |o| {
            o.write_str(self.name())?;
            if let Some(cc) = condition(i) {
                o.write_str(conditions[cc as usize])?;
            }
            if let Some(then) = vector_then(i) {
                o.write_char(if then { 't' } else { 'e' })?;
            }
            Ok(())
        })?;
        for (k, &a) in i.operands().iter().enumerate() {
            o.separator(k == 0)?;
            o.operand(k);
            match a {
                Index(cp @ 0..=7) if k == 0 => o.tag(Role::Register, format_args!("p{cp}"))?,
                Reg(r) => {
                    print::reg(o, r, false)?;
                    if k == 1 && self.bank == Pair {
                        o.separator(false)?;
                        if r < 15 {
                            print::reg(o, r + 1, false)?;
                        } else {
                            o.tag(Role::Keyword, "<invalid>")?;
                        }
                    }
                }
                Imm(n) => {
                    o.write_char('#')?;
                    o.unsigned(n)?;
                }
                _ => return Err(E),
            }
        }
        Ok(())
    }
}
