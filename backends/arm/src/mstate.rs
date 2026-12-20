//! Thumb M-profile status and floating-point context transfers.
//!
//! The opcode key includes the special-register selector and address mode.
//! See [forms] for the complete catalog. Predicated transfers use Thumb IT
//! state, never VPT. Runtime controls do not select a different decoder.
use super::*;
use Operand::Index;

/// Armv8-M Security Extension, in Profile::extensions_1. This describes
/// implementation of the extension, not the current security state.
pub use crate::status::SECURITY;
const LOAD: u32 = 1 << 20;
const WB: u32 = 1 << 21;
const ADD: u32 = 1 << 23;
const PRE: u32 = 1 << 24;
const RN: u32 = 15 << 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
/// M-profile floating-point status or context special register.
pub enum Register {
    /// Floating-point Status and Control Register (`FPSCR`).
    Fpscr = 1,
    /// `FPSCR_nzcvqc` condition and saturation view.
    FpscrNzcvqc = 2,
    /// MVE Vector Predication Register (`VPR`).
    Vpr = 12,
    /// MVE `P0` predicate mask view of `VPR`.
    P0 = 13,
    /// Non-secure FP context (`FPCXT_NS`).
    FpcxtNs = 14,
    /// Secure FP context (`FPCXT_S`).
    FpcxtS = 15,
}
use Register::*;
impl Register {
    /// All supported M-profile FP status/context register selectors.
    pub const ALL: [Self; 6] = [Fpscr, FpscrNzcvqc, Vpr, P0, FpcxtNs, FpcxtS];
    /// Resolve a register from its encoded 4-bit selector.
    pub fn from_selector(selector: u8) -> Option<Self> {
        Some(match selector {
            1 => Fpscr,
            2 => FpscrNzcvqc,
            12 => Vpr,
            13 => P0,
            14 => FpcxtNs,
            15 => FpcxtS,
            _ => return None,
        })
    }
    /// Architectural register name.
    pub const fn name(self) -> &'static str {
        match self {
            Fpscr => "fpscr",
            FpscrNzcvqc => "fpscr_nzcvqc",
            Vpr => "vpr",
            P0 => "p0",
            FpcxtNs => "fpcxtns",
            FpcxtS => "fpcxts",
        }
    }
    /// Operand representation of this register.
    pub const fn operand(self) -> Operand<'static> {
        Index(self as u32)
    }
    /// VMRS if to_core, otherwise VMSR. FPSCR shares its VFP form key.
    pub const fn transfer(self, to_core: bool) -> Op {
        Op(0xeee0_0a10 | (self as u32) << 16 | (to_core as u32) << 20)
    }
    /// VLDR or VSTR. The memory displacement is signed and in bytes. Use
    /// subtract to retain a negative zero or to select a negative displacement.
    pub const fn memory(self, load: bool, mode: Address, subtract: bool) -> Op {
        let reg = self as u32;
        Op(0xec00_0f80
            | ((reg & 8) << 19)
            | ((reg & 7) << 13)
            | ((load as u32) << 20)
            | ((!subtract as u32) << 23)
            | mode as u32)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
/// Addressing mode for system `VLDR`/`VSTR` context transfers.
pub enum Address {
    /// Immediate offset without writeback.
    Offset = PRE,
    /// Pre-indexed addressing with writeback.
    Pre = PRE | WB,
    /// Post-indexed addressing with writeback.
    Post = WB,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// M-profile FP status or context instruction form key.
pub struct Op(u32);

fn m_profile(p: Profile) -> bool {
    p.target == Target::Arm && p.mode == 16 && p.options & M_PROFILE != 0
}
fn has_bank(p: Profile) -> bool {
    p.options & (MVE | M_FP | M_FP64) != 0
}
fn identify(w: u32) -> Option<Op> {
    if w & 0xffe0_0fff == 0xeee0_0a10 {
        return Some(Register::from_selector((w >> 16 & 15) as u8)?.transfer(w & LOAD != 0));
    }
    if w & 0xfe00_1f80 == 0xec00_0f80 && w & (WB | PRE) != 0 {
        Register::from_selector(((w >> 19 & 8) | (w >> 13 & 7)) as u8)?;
        return Some(Op(w & !(RN | 127)));
    }
    if w & 0xffe0_ff7f == 0xec20_0a00 {
        return Some(Op(w & !RN));
    }
    match w & 0xffbf_0f00 {
        0xec9f_0a00 => Some(Op::CLEAR_S),
        0xec9f_0b00 if w & 1 == 0 => Some(Op::CLEAR_D),
        _ => None,
    }
}

/// All 90 keys including both signs of zero and the two existing FPSCR keys.
pub fn forms() -> impl Iterator<Item = Op> {
    let registers = Register::ALL.into_iter().flat_map(|r| {
        [false, true].into_iter().flat_map(move |load| {
            let memory = [Address::Offset, Address::Pre, Address::Post]
                .into_iter()
                .flat_map(move |mode| [r.memory(load, mode, false), r.memory(load, mode, true)]);
            core::iter::once(r.transfer(load)).chain(memory)
        })
    });
    registers.chain([
        Op::lazy(false, false),
        Op::lazy(true, false),
        Op::lazy(false, true),
        Op::lazy(true, true),
        Op::CLEAR_S,
        Op::CLEAR_D,
    ])
}

impl Op {
    /// VSCCLRM. The count is in 32-bit slots even when the tail of the
    /// list crosses S31 and must be printed as D16 and higher.
    pub const CLEAR_S: Self = Self(0xec9f_0a00);
    /// VSCCLRM. First register and count in D units.
    pub const CLEAR_D: Self = Self(0xec9f_0b00);
    /// VLLDM or VLSTM. The encoded list is D0-D15 or D0-D31.
    pub const fn lazy(load: bool, extended: bool) -> Self {
        Self(0xec20_0a00 | (load as u32) << 20 | (extended as u32) << 7)
    }
    /// Resolve a canonical form ID.
    pub fn from_code(code: u32) -> Option<Self> {
        identify(code).filter(|x| x.0 == code)
    }
    /// Recover the status/context form of `i`.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if !m_profile(i.profile) {
            return None;
        }
        Self::from_code(i.code)
    }
    /// Return the canonical form ID.
    pub const fn code(self) -> u32 {
        self.0
    }
    fn core(self) -> bool {
        self.0 >> 24 == 0xee
    }
    fn memory(self) -> bool {
        self.0 & 0x0f00 == 0xf00
    }
    fn clear(self) -> bool {
        matches!(self, Self::CLEAR_S | Self::CLEAR_D)
    }
    fn load(self) -> bool {
        self.0 & LOAD != 0
    }
    /// Target status/context register, if applicable.
    pub fn register(self) -> Option<Register> {
        if self.core() {
            Register::from_selector((self.0 >> 16 & 15) as u8)
        } else if self.memory() {
            Register::from_selector(((self.0 >> 19 & 8) | (self.0 >> 13 & 7)) as u8)
        } else {
            None
        }
    }
    /// Architectural register name.
    pub fn name(self) -> &'static str {
        match (self.core(), self.memory(), self.load()) {
            (true, _, true) => "vmrs",
            (true, _, false) => "vmsr",
            (_, true, true) => "vldr",
            (_, true, false) => "vstr",
            _ if self.clear() => "vscclrm",
            (_, _, true) => "vlldm",
            _ => "vlstm",
        }
    }
    /// Whether Armv8.1-M is required.
    pub fn requires_v81(self) -> bool {
        self.memory()
            || self.clear()
            || if self.core() {
                self.register() != Some(Fpscr)
            } else {
                self.0 & 128 != 0
            }
    }
    /// Whether this operation is restricted to Secure state.
    pub fn secure_only(self) -> bool {
        matches!(self.register(), None | Some(FpcxtNs | FpcxtS))
    }
    fn enabled(self, p: Profile) -> bool {
        if !m_profile(p)
            || self.requires_v81() && p.options & MVE == 0 && p.extensions_1 & mve::MAIN == 0
            || self.secure_only() && p.extensions_1 & SECURITY == 0
        {
            return false;
        }
        match self.register() {
            Some(Vpr | P0) => p.options & MVE != 0,
            None => true,
            Some(FpcxtNs) if self.core() => true,
            _ => has_bank(p),
        }
    }
    #[cfg(feature = "asm")]
    /// Return an available representative instruction at address zero.
    pub fn example(self) -> Result<Instruction<'static>> {
        let p = THUMB
            .with_options(M_PROFILE | MVE)
            .with_extensions_1(SECURITY);
        let sample = if self.memory() {
            self.0 | 2 << 16 | 1
        } else if self.clear() {
            self.0 | 4
        } else {
            self.0
        };
        let mut i = Instruction::new(p, 0, &[], self.0, self.name());
        self.unpack(&mut i, sample)?;
        i.advance = 4;
        Ok(i)
    }
    fn unpack(self, i: &mut Instruction<'_>, w: u32) -> Result<()> {
        let n = (w >> 16 & 15) as u16;
        let load = self.load();
        if let Some(reg) = self.register() {
            let spec = reg.operand();
            if self.core() {
                let t = (w >> 12 & 15) as u16;
                let dst = if t == 15 && reg == Fpscr && load {
                    Reg(vfp::APSR_NZCV)
                } else {
                    Reg(t)
                };
                let args = if load { [dst, spec] } else { [spec, dst] };
                set(i, self.0, self.name(), &args, 2, 1);
            } else {
                let delta = i64::from(w & 127) * 4;
                let m = memory(n, if w & ADD == 0 { -delta } else { delta }, 32);
                if w & WB != 0 {
                    i.modifiers |= WRITEBACK;
                    if w & PRE == 0 {
                        i.modifiers |= POST_INDEX;
                    }
                }
                let (read, write) = if load { (2, 1) } else { (1, 2) };
                set(i, self.0, self.name(), &[spec, Mem(m)], read, write);
            }
        } else if self.clear() {
            let hi = w >> 22 & 1;
            let lo = w >> 12 & 15;
            let (r, count) = if self == Self::CLEAR_S {
                (256 + (lo << 1 | hi), w & 255)
            } else {
                (288 + (hi << 4 | lo), (w & 255) >> 1)
            };
            let args = [Reg(r as u16), Imm(count.into()), Vpr.operand()];
            self.clear_mask(&args).ok_or(Error::Invalid)?;
            set(
                i,
                self.0,
                self.name(),
                &args,
                0,
                if count == 0 { 4 } else { 5 },
            );
        } else {
            // Lazy context records are sparse. Memory width zero leaves
            // the effective access size to Info and the runtime controls.
            let args = [
                Mem(memory(n, 0, 0)),
                Reg(288),
                Imm(if w & 128 == 0 { 16 } else { 32 }),
            ];
            let (read, write) = if load { (1, 2) } else { (2, 3) };
            set(i, self.0, self.name(), &args, read, write);
        }
        let x = self.details(i).ok_or(Error::Operand)?;
        i.available = self.enabled(i.profile) && !x.constrained;
        if x.inactive_nop {
            i.effects.reads = 0;
            i.effects.writes = 0;
        }
        i.effects.read |= flags(x.fpscr_read, i.profile);
        i.effects.written |= flags(x.fpscr_written, i.profile);
        if i.operands[0] == Reg(vfp::APSR_NZCV) {
            i.effects.written |= NZCV;
        }
        Ok(())
    }

    fn clear_mask(self, args: &[Operand<'_>]) -> Option<u32> {
        let [Reg(r), Imm(c), Index(12)] = *args else {
            return None;
        };
        let count = u32::try_from(c).ok()?;
        let (first, size) = match (self, r) {
            (Self::CLEAR_S, 256..=287) => (u32::from(r - 256), count),
            (Self::CLEAR_D, 288..=319) => (u32::from(r - 288) * 2, count.checked_mul(2)?),
            _ => return None,
        };
        let end = first.checked_add(size)?;
        if end > 64 || end > 32 && end % 2 != 0 {
            return None;
        }
        // The modeled Armv8.1-M register file has S0..S31. D16..D31
        // are legal list entries but ignored by a small register bank.
        Some(((1u64 << end.min(32)) - (1u64 << first.min(32))) as u32)
    }
}
pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Option<Result<()>> {
    if !m_profile(i.profile) {
        return None;
    }
    Some(identify(w)?.unpack(i, w))
}

/// Masks for a possible successful access. FPSCR and VPR use architectural
/// bit positions (the selected fields, including any implementation-defined
/// or reserved bits). Single-register masks refer to physical S0..S31.
/// A lazy frame size is an upper bound, not a contiguous transfer length.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
pub struct Info {
    /// Target status/context register, if applicable.
    pub register: Option<Register>,
    /// Bitmask of general-purpose registers read.
    pub gpr_read: u16,
    /// Bitmask of general-purpose registers written.
    pub gpr_written: u16,
    /// Bitmask of S-view registers read.
    pub s_read: u32,
    /// Bitmask of S-view registers written.
    pub s_written: u32,
    /// Bitmask of `FPSCR` bits read.
    pub fpscr_read: u32,
    /// Bitmask of `FPSCR` bits written.
    pub fpscr_written: u32,
    /// Bitmask of `VPR` bits read.
    pub vpr_read: u32,
    /// Bitmask of `VPR` bits written.
    pub vpr_written: u32,
    /// Whether `FPCCR.SFPA` is read.
    pub sfpa_read: bool,
    /// Whether `FPCCR.SFPA` is written.
    pub sfpa_written: bool,
    /// Whether `FPDSCR_NS` is read.
    pub fpdscr_ns_read: bool,
    /// Whether memory is read.
    pub memory_read: bool,
    /// Whether memory is written.
    pub memory_written: bool,
    /// Memory transfer size (or upper bound for lazy frames) in bytes.
    pub memory_bytes: u16,
    /// Whether this operation is restricted to Secure state.
    pub secure_only: bool,
    /// Whether execution requires privileged mode.
    pub privileged: bool,
    /// Whether Armv8.1-M is required.
    pub requires_v81: bool,
    /// Whether behavior depends on security/FP context state.
    pub context_dependent: bool,
    /// Available secure operation with no FP or MVE register bank.
    pub inactive_nop: bool,
    /// Whether the encoding has constrained register operands.
    pub constrained: bool,
}

fn flags(bits: u32, p: Profile) -> u32 {
    let mut group = 0;
    if bits & 0xf000_0000 != 0 {
        group |= vfp::FPSCR_NZCV;
    }
    if bits & 0x0800_0000 != 0 && p.options & MVE != 0 {
        group |= neon::FPSCR_QC;
    }
    if bits & 0x07ff_ffff != 0 {
        group |= vfp::FPSCR_CONTROL | vfp::FPSCR_EXCEPTIONS;
    }
    group
}
impl Op {
    fn details(self, i: &Instruction<'_>) -> Option<Info> {
        let mut x = Info {
            register: self.register(),
            secure_only: self.secure_only(),
            requires_v81: self.requires_v81(),
            privileged: self.register() == Some(Vpr),
            context_dependent: self.secure_only(),
            inactive_nop: self.enabled(i.profile) && !has_bank(i.profile),
            ..Info::default()
        };
        let load = self.load();
        if self.clear() {
            x.s_written = self.clear_mask(i.operands())?;
            x.vpr_written = u32::MAX;
            x.sfpa_read = true;
        } else if let Some(reg) = x.register {
            let from_system = if self.core() {
                let [a, b] = *i.operands() else { return None };
                let (rt, sys) = if load { (a, b) } else { (b, a) };
                if sys != reg.operand() {
                    return None;
                }
                match rt {
                    Reg(t @ 0..=15) => {
                        x.constrained = t == 13 || t == 15;
                        if load {
                            x.gpr_written = 1 << t;
                        } else {
                            x.gpr_read = 1 << t;
                        }
                    }
                    Reg(vfp::APSR_NZCV) if load && reg == Fpscr => {}
                    _ => return None,
                }
                load
            } else {
                let [sys, Mem(m)] = *i.operands() else {
                    return None;
                };
                if sys != reg.operand() || m.base > 15 {
                    return None;
                }
                x.constrained = m.base == 15;
                x.gpr_read = 1 << m.base;
                if self.0 & WB != 0 {
                    x.gpr_written = 1 << m.base;
                }
                x.memory_read = load;
                x.memory_written = !load;
                x.memory_bytes = 4;
                !load
            };
            let mask = match reg {
                Fpscr if i.operands[0] == Reg(vfp::APSR_NZCV) => 0xf000_0000,
                Fpscr | Vpr => u32::MAX,
                FpscrNzcvqc => 0xf800_0000,
                P0 => 0xffff,
                FpcxtNs | FpcxtS => 0x0fff_ffff,
            };
            match (reg, from_system) {
                (P0 | Vpr, true) => x.vpr_read = mask,
                (P0 | Vpr, false) => x.vpr_written = mask,
                (FpcxtNs | FpcxtS, true) => {
                    x.fpscr_read = mask;
                    x.sfpa_read = true;
                    x.sfpa_written = reg == FpcxtS;
                    x.fpdscr_ns_read = true;
                    x.fpscr_written = u32::MAX;
                }
                (FpcxtNs | FpcxtS, false) => {
                    x.sfpa_written = true;
                    x.fpscr_written = u32::MAX;
                }
                (_, true) => x.fpscr_read = mask,
                (_, false) => x.fpscr_written = mask,
            }
        } else {
            let [Mem(m), Reg(288), Imm(c)] = *i.operands() else {
                return None;
            };
            if m.base > 15 || c != if self.0 & 128 != 0 { 32 } else { 16 } {
                return None;
            }
            x.constrained = m.base == 15;
            x.gpr_read = 1 << m.base;
            x.memory_read = load;
            x.memory_written = !load;
            x.memory_bytes = if c == 16 { 136 } else { 264 };
            x.sfpa_read = true;
            // VLSTM can invalidate the saved state. Lazy preservation
            // may defer some or all of these effects to a later access.
            x.s_written = u32::MAX;
            x.fpscr_written = u32::MAX;
            if i.profile.options & MVE != 0 {
                x.vpr_written = u32::MAX;
            }
            if !load {
                x.s_read = u32::MAX;
                x.fpscr_read = u32::MAX;
                x.vpr_read = x.vpr_written;
            }
        }
        if x.inactive_nop {
            return Some(Info {
                register: x.register,
                secure_only: true,
                requires_v81: x.requires_v81,
                inactive_nop: true,
                context_dependent: true,
                constrained: x.constrained,
                ..Info::default()
            });
        }
        Some(x)
    }
}

/// Includes ordinary VMRS/VMSR FPSCR in Thumb M-profile. The original
/// [vfp::Op::of] remains available for these two forms on all profiles.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    Op::of(i)?.details(i)
}

pub(super) fn effects(i: &Instruction<'_>) -> Option<simd::Effects> {
    let x = info(i)?;
    let mut e = simd::Effects {
        gpr_read: x.gpr_read.into(),
        gpr_written: x.gpr_written.into(),
        ..Default::default()
    };
    for n in 0..16 {
        let mask = 3 << (2 * n);
        if x.s_written & mask != 0 {
            e.vector_written |= 1 << n;
            if x.s_written & mask != mask {
                e.vector_read |= 1 << n;
            }
        }
        if x.s_read & mask != 0 {
            e.vector_read |= 1 << n;
        }
    }
    Some(e)
}

#[cfg(feature = "encode")]
impl Op {
    pub(super) fn pack(self, i: &Instruction<'_>) -> Result<u32> {
        if !self.enabled(i.profile) {
            return Err(Error::Profile);
        }
        let info = self.details(i).ok_or(Error::Operand)?;
        if info.constrained {
            return Err(Error::Operand);
        }
        let fields = if self.core() {
            let Reg(t) = i.operands[usize::from(!self.load())] else {
                return Err(Error::Operand);
            };
            u32::from(if t == vfp::APSR_NZCV { 15 } else { t }) << 12
        } else if self.memory() {
            let Mem(m) = i.operands[1] else {
                return Err(Error::Operand);
            };
            let n = m.displacement;
            if n % 4 != 0 {
                return Err(Error::Alignment);
            }
            if n.unsigned_abs() > 508 || n != 0 && (n < 0) != (self.0 & ADD == 0) {
                return Err(Error::Range);
            }
            u32::from(m.base) << 16 | n.unsigned_abs() as u32 >> 2
        } else if self.clear() {
            let [Reg(r), Imm(c), ..] = i.operands else {
                return Err(Error::Operand);
            };
            if self == Self::CLEAR_S {
                let n = u32::from(r - 256);
                (n & 1) << 22 | (n >> 1) << 12 | c as u32
            } else {
                let n = u32::from(r - 288);
                (n >> 4) << 22 | (n & 15) << 12 | (c as u32) << 1
            }
        } else {
            let Mem(m) = i.operands[0] else {
                return Err(Error::Operand);
            };
            u32::from(m.base) << 16
        };
        Ok(self.0 | fields)
    }

    /// Build and validate an instruction and its next IT state.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        state: State,
        args: &[Operand<'_>],
    ) -> Result<(Instruction<'static>, State)> {
        validate(p, ip)?;
        if args.len() > 5 || args.contains(&Operand::None) {
            return Err(Error::Operand);
        }
        let mut request = Instruction::new(p, ip, &[], self.0, self.name());
        request.operands[..args.len()].copy_from_slice(args);
        let mut i = Instruction::new(p, ip, &[], 0, "");
        let next = arm32::thumb(&mut i, self.pack(&request)?, state)?;
        if i.code != self.0 || i.operands != request.operands {
            return Err(Error::Operand);
        }
        i.advance = 4;
        Ok((i, next))
    }
}

#[cfg(feature = "format")]
pub(super) fn render(
    i: &Instruction<'_>,
    op: Op,
    o: &mut varcha_core::printing::Printer<'_, '_>,
    conditions: [&str; 16],
) -> core::fmt::Result {
    use crate::print::reg;
    use core::fmt::{Error as E, Write};
    use varcha_core::printing::Role;
    o.group(Role::Mnemonic, |o| {
        o.write_str(op.name())?;
        if let Some(cc) = condition(i) {
            o.write_str(conditions[cc as usize])?;
        }
        Ok(())
    })?;
    if op.clear() {
        op.clear_mask(i.operands()).ok_or(E)?;
        let [Reg(first), Imm(count), ..] = i.operands else {
            return Err(E);
        };
        o.separator(true)?;
        o.operand(0);
        o.write_char('{')?;
        let mut j = 0;
        while j < count as u16 {
            if j != 0 {
                o.write_str(", ")?;
                o.operand(1);
            }
            let next = first + j;
            if op == Op::CLEAR_S && next >= 288 {
                reg(o, 304 + (next - 288) / 2, false)?;
                j += 2;
            } else {
                reg(o, next, false)?;
                j += 1;
            }
        }
        if j != 0 {
            o.write_str(", ")?;
        }
        o.operand(2);
        o.tag(Role::Register, Vpr.name())?;
        return o.write_char('}');
    }
    if op.register().is_none() {
        let [Mem(m), Reg(288), Imm(c @ (16 | 32)), ..] = i.operands else {
            return Err(E);
        };
        o.separator(true)?;
        o.operand(0);
        reg(o, m.base, false)?;
        o.separator(false)?;
        o.operand(1);
        o.write_char('{')?;
        reg(o, 288, false)?;
        o.write_str(" - ")?;
        o.operand(2);
        reg(o, 287 + c as u16, false)?;
        return o.write_char('}');
    }
    for (slot, arg) in i.operands().iter().enumerate() {
        o.separator(slot == 0)?;
        o.operand(slot);
        match *arg {
            Reg(r) => reg(o, r, false)?,
            Index(r) if r < 16 => o.tag(
                Role::Register,
                Register::from_selector(r as u8).ok_or(E)?.name(),
            )?,
            Mem(m) => {
                let post = op.0 & PRE == 0;
                o.write_char('[')?;
                reg(o, m.base, false)?;
                if post {
                    o.write_char(']')?;
                }
                if op.0 & WB != 0 || m.displacement != 0 || op.0 & ADD == 0 {
                    o.write_str(", #")?;
                    if m.displacement == 0 && op.0 & ADD == 0 {
                        o.write_char('-')?;
                    }
                    o.integer(m.displacement)?;
                }
                if !post {
                    o.write_char(']')?;
                    if op.0 & WB != 0 {
                        o.write_char('!')?;
                    }
                }
            }
            _ => return Err(E),
        }
    }
    Ok(())
}
