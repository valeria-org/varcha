//! Armv8.1-M vector predication and register operations.
use super::*;
mod access;
mod complex;
mod core32;
mod reduce;
mod register;
mod unary;
mod vector;

/// Bit in Profile::extensions_1, independent of scalar FP.
/// Select with M_PROFILE, MVE, FP16 and either M_FP or M_FP64.
pub const FLOAT: u64 = 1;
/// Armv8.1-M Mainline selects and shift space, also implied by MVE.
pub const MAIN: u64 = 2;
/// A VDUP or single-lane VMOV has nonzero should-be-zero bits.
pub const TRANSFER_SBZ: u64 = 1 << 46;
/// M-profile zero register in scalar compare operands. It never reads PC.
pub const ZR: u16 = 31;
pub(crate) const VPST: u32 = 0xfe31_0f4d;
// The all-zero mask has a distinct identity. Preserve the existing VPST key.
const VPNOT: u32 = 0xfe71_0f4d;
const MASK: u32 = 0x40_e000;
const VCTP: u32 = 0xf000_e801;
const COND: [u8; 8] = [0, 1, 2, 8, 10, 11, 12, 13];
#[cfg(feature = "format")]
const CS: [&str; 8] = ["eq", "ne", "cs", "hi", "ge", "lt", "gt", "le"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Form {
    Complex(complex::Kind),
    Memory(access::Kind),
    Core(core32::Kind),
    Unary(unary::Kind),
    Reduce(reduce::Kind),
    Start,
    Invert,
    Count,
    Compare { scalar: bool, group: bool },
    Vector { swap: bool, accumulate: bool },
    Scalar { accumulate: bool },
    Shift,
}
/// Fixed instruction identity. A comparison's type class is part of the code.
/// Its condition and optional VPT mask are editable operands.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Op {
    code: u32,
    name: &'static str,
    form: Form,
    bits: u8,
    fp: bool,
}
fn op(code: u32, name: &'static str, form: Form, bits: u8, fp: bool) -> Op {
    Op {
        code,
        name,
        form,
        bits,
        fp,
    }
}

fn value(w: u32) -> u32 {
    w >> 19 & 8 | w >> 13 & 7
}
#[cfg(feature = "encode")]
fn mask_bits(o: Operand<'_>) -> Result<u32> {
    match o {
        Imm(n @ 1..=15) => Ok((n as u32 & 8) << 19 | (n as u32 & 7) << 13),
        _ => Err(Error::Operand),
    }
}
fn fc(w: u32, scalar: bool) -> usize {
    ((w >> 10 & 4) | (if scalar { w >> 4 & 2 } else { (w & 1) << 1 }) | (w >> 7 & 1)) as usize
}
fn q(w: u32) -> Operand<'static> {
    Reg(160 + (w & 7) as u16)
}
#[cfg(feature = "encode")]
fn qbits(o: Operand<'_>) -> Result<u32> {
    match o {
        Reg(n @ 160..=167) => Ok((n - 160).into()),
        _ => Err(Error::Operand),
    }
}
#[cfg(feature = "encode")]
fn gpr(o: Operand<'_>, zero: bool) -> Result<u32> {
    match o {
        Reg(n @ (0..=12 | 14)) => Ok(n.into()),
        Reg(ZR) if zero => Ok(15),
        _ => Err(Error::Operand),
    }
}
fn count(size: u32) -> Op {
    op(
        VCTP | size << 20,
        ["vctp.8", "vctp.16", "vctp.32", "vctp.64"][size as usize],
        Form::Count,
        8 << size,
        false,
    )
}
fn compare(w: u32) -> Option<Op> {
    let size = (w >> 20 & 3) as usize;
    let scalar = w & 64 != 0;
    let group = w & MASK != 0;
    let cond = fc(w, scalar);
    let half = w >> 28 == 15;
    let fp = size == 3;
    if !scalar && w & 32 != 0
        || !fp && !half
        || fp && (matches!(cond, 2 | 3) || scalar && w & 15 == 13)
    {
        return None;
    }
    let id = if fp {
        9 + usize::from(!half)
    } else {
        size + match cond {
            0 | 1 => 0,
            2 | 3 => 3,
            _ => 6,
        }
    };
    let name = if group {
        [
            "vpt.i8", "vpt.i16", "vpt.i32", "vpt.u8", "vpt.u16", "vpt.u32", "vpt.s8", "vpt.s16",
            "vpt.s32", "vpt.f16", "vpt.f32",
        ]
    } else {
        [
            "vcmp.i8", "vcmp.i16", "vcmp.i32", "vcmp.u8", "vcmp.u16", "vcmp.u32", "vcmp.s8",
            "vcmp.s16", "vcmp.s32", "vcmp.f16", "vcmp.f32",
        ]
    }[id];
    let mut code = w & 0xffb1_0f50;
    if group {
        code |= 1 << 22
    }
    if !fp {
        code |= match cond {
            0 | 1 => 0,
            2 | 3 if scalar => 32,
            2 | 3 => 1,
            _ => 0x1000,
        };
    }
    Some(op(
        code,
        name,
        Form::Compare { scalar, group },
        if fp {
            if half { 16 } else { 32 }
        } else {
            8 << size
        },
        fp,
    ))
}
pub(super) fn identify(w: u32) -> Option<Op> {
    if let Some(op) = complex::identify(w) {
        return Some(op);
    }
    if let Some(x) = reduce::identify(w) {
        return Some(x);
    }
    if w & 0xee00_0000 == 0xec00_0000 {
        return access::identify(w);
    }
    if w >> 20 == 0xea5 {
        return core32::identify(w);
    }
    if w & !MASK == VPST {
        return Some(if w == VPST {
            op(VPNOT, "vpnot", Form::Invert, 8, false)
        } else {
            op(VPST, "vpst", Form::Start, 0, false)
        });
    }
    if w & 0xffc0_f801 == VCTP && w >> 16 & 15 != 15 {
        return Some(count(w >> 20 & 3));
    }
    if w & 0xef81_0f10 == 0xee01_0f00
        && let Some(x) = compare(w)
    {
        return Some(x);
    }
    vector::three(w)
        .or_else(|| register::more(w))
        .or_else(|| unary::identify(w))
}
pub(crate) fn immediate(i: &Instruction<'_>) -> Option<f64> {
    if i.code != 0xef80_0f50 || !matches!(Op::of(i)?.form, Form::Unary(unary::Kind::Constant)) {
        return None;
    }
    let Imm(bits) = i.operands[1] else {
        return None;
    };
    Some(f64::from_bits(a64::float::expand(
        a64::float::compress(bits, 0).ok()?,
        1,
    )))
}
/// Whether `i` opens an MVE `VPT`/`VPST` predication block.
pub fn starts_group(i: &Instruction<'_>) -> bool {
    Op::of(i).is_some_and(Op::starts_group)
}
/// All supported MVE identities. Use the fixed code as a key across versions.
pub fn forms() -> impl Iterator<Item = Op> {
    let v = (0..2).flat_map(|u| {
        (0..4).flat_map(move |s| {
            (0..32).filter_map(move |x| {
                let code = 0xef00_0040 | u << 28 | s << 20 | (x >> 1) << 8 | (x & 1) << 4;
                vector::three(code)
            })
        })
    });
    let c = [
        0xfe01_0f00,
        0xfe11_0f00,
        0xfe21_0f00,
        0xee31_0f00,
        0xfe31_0f00,
    ]
    .into_iter()
    .flat_map(|base| {
        (0..2).flat_map(move |start| {
            (0..2).flat_map(move |gpr| {
                let code = base | start << 22 | gpr << 6;
                [0, if gpr == 1 { 32 } else { 1 }, 0x1000]
                    .into_iter()
                    .filter_map(move |cond| {
                        let w = code | cond;
                        compare(w).filter(|op| op.code == w)
                    })
            })
        })
    });
    [VPST, VPNOT, 0xfe31_0f01]
        .into_iter()
        .filter_map(Op::from_code)
        .chain((0..4).map(count))
        .chain(c)
        .chain(v)
        .chain(register::forms())
        .chain(unary::forms())
        .chain(core32::forms())
        .chain(access::forms())
        .chain(complex::forms())
        .chain(reduce::forms())
}
impl Op {
    /// A valid typed instance with no incoming predicate.
    #[cfg(feature = "asm")]
    pub fn example(self) -> Result<Instruction<'static>> {
        let p = if self.fp {
            THUMB
                .with_options(M_PROFILE | MVE | M_FP | FP16)
                .with_extensions_1(FLOAT)
        } else {
            THUMB.with_options(M_PROFILE | MVE)
        };
        let mut i = Instruction::new(p, 0, &[], self.code, self.name);
        self.unpack(
            &mut i,
            if let Form::Memory(k) = self.form {
                k.sample(self.code)
            } else if let Form::Core(k) = self.form {
                k.sample(self.code)
            } else if let Form::Reduce(k) = self.form {
                k.sample(self.code)
            } else {
                match self.code {
                    VPNOT => VPST,
                    VPST => VPNOT,

                    w if matches!(self.form, Form::Complex(_)) => w | (1 << 13),
                    w if self.distinct_dest() => w | (1 << 13),
                    w => w,
                }
            },
        )?;
        i.advance = 4;
        Ok(i)
    }
    /// Resolve a canonical MVE form ID.
    pub fn from_code(code: u32) -> Option<Self> {
        let w = match code {
            VPNOT => VPST,
            VPST => VPNOT,
            _ => code,
        };
        identify(w).filter(|x| x.code == code)
    }
    /// Recover the MVE form of `i`.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm
            || i.profile.mode != 16
            || i.profile.options & M_PROFILE == 0
        {
            return None;
        }
        Self::from_code(i.code).filter(|x| x.supports(i.profile))
    }
    pub(super) fn supports(self, p: Profile) -> bool {
        p.options & MVE != 0 || p.extensions_1 & MAIN != 0 && matches!(self.form, Form::Core(_))
    }
    /// Return the canonical form ID.
    pub const fn code(self) -> u32 {
        self.code
    }
    /// Base assembler mnemonic.
    pub const fn name(self) -> &'static str {
        self.name
    }
    /// Active vector element width in bits.
    pub const fn element_bits(self) -> u8 {
        self.bits
    }
    /// Whether this form requires the MVE floating-point extension.
    pub const fn floating_point(self) -> bool {
        self.fp
    }
    /// Whether `i` opens an MVE `VPT`/`VPST` predication block.
    pub const fn starts_group(self) -> bool {
        matches!(self.form, Form::Start | Form::Compare { group: true, .. })
    }
    fn distinct_dest(self) -> bool {
        // DDI0553B.v C2.4.410 and C2.4.440. The 64-bit results span beats.
        // VREV64 exchanges values across beats (C2.4.453).
        matches!(self.form, Form::Unary(unary::Kind::Reverse64))
            || self.bits == 32
                && (self.name.starts_with("vmull") || self.name.starts_with("vqdmull"))
    }
    fn overlap(self, args: &[Operand<'_>; 5]) -> bool {
        if let Form::Complex(k) = self.form {
            return k.conflicts(self.bits, args);
        }
        self.distinct_dest()
            && (args[0] == args[1]
                || matches!(self.form, Form::Vector { .. }) && args[0] == args[2])
    }
    pub(super) fn unpack(self, i: &mut Instruction<'_>, w: u32) -> Result<u8> {
        let slot = vector_then(i).is_some();
        let lane = matches!(self.form, Form::Reduce(k) if k.it_only());
        if !matches!(self.form, Form::Core(_)) && !lane && i.modifiers & IN_IT != 0
            || slot && (self.starts_group() || lane)
        {
            return Err(Error::Context);
        }
        let next = if self.starts_group() {
            value(w) as u8
        } else {
            arm32::advance_vpt(predicate_state(i).b as u32) as u8
        };
        i.available = !self.fp || i.profile.extensions_1 & FLOAT != 0;
        match self.form {
            Form::Complex(k) => k.unpack(i, w, self, slot),
            Form::Memory(k) => k.unpack(i, w, self)?,
            Form::Core(k) => return k.unpack(i, w, self),
            Form::Unary(kind) => kind.unpack(i, w, self, slot),
            Form::Reduce(k) => k.unpack(i, w, self)?,
            Form::Start => set(i, self.code, self.name, &[Imm(next.into())], 0, 0),
            Form::Invert => set(i, self.code, self.name, &[], 0, 0),
            Form::Count => {
                let n = w >> 16 & 15;
                if w & 0x7fe != 0 {
                    i.modifiers |= loops::SBZ;
                    i.available = false;
                }
                i.available &= n != 13;
                set(i, self.code, self.name, &[Reg(n as u16)], 1, 0);
            }
            Form::Compare { scalar, group } => {
                let c = COND[fc(w, scalar)];
                let m = if scalar {
                    match (w & 15) as u16 {
                        15 => Reg(ZR),
                        13 => {
                            i.available = false;
                            Reg(13)
                        }
                        r => Reg(r),
                    }
                } else {
                    q(w >> 1)
                };
                let ops = [Imm(c.into()), q(w >> 17), m, Imm(next.into())];
                set(
                    i,
                    self.code,
                    self.name,
                    &ops[..if group { 4 } else { 3 }],
                    if m == Reg(ZR) { 2 } else { 6 },
                    0,
                );
            }
            Form::Scalar { accumulate } => {
                let r = (w & 15) as u16;
                i.available &= !matches!(r, 13 | 15);
                set(
                    i,
                    self.code,
                    self.name,
                    &[q(w >> 13), q(w >> 17), Reg(r)],
                    if slot || accumulate { 7 } else { 6 },
                    1,
                )
            }
            Form::Shift => {
                let r = (w & 15) as u16;
                i.available &= !matches!(r, 13 | 15);
                set(i, self.code, self.name, &[q(w >> 13), Reg(r)], 3, 1)
            }
            Form::Vector { swap, accumulate } => {
                let (d, n, m) = (q(w >> 13), q(w >> 17), q(w >> 1));
                let ops = if swap { [d, m, n] } else { [d, n, m] };
                set(
                    i,
                    self.code,
                    self.name,
                    &ops,
                    if slot || accumulate { 7 } else { 6 },
                    1,
                );
            }
        }
        // Operand-level effects stay visible for recognized forms even
        // when the profile lacks vector floating point. VABS and VNEG
        // only manipulate sign bits. Saturation is sticky in FPSCR.QC.
        if self.fp && !self.name.starts_with("vabs.") && !self.name.starts_with("vneg.") {
            i.effects.read |= vfp::FPSCR_CONTROL | vfp::FPSCR_EXCEPTIONS;
            i.effects.written |= vfp::FPSCR_EXCEPTIONS;
        }
        if self.name.starts_with("vq") {
            i.effects.read |= neon::FPSCR_QC;
            i.effects.written |= neon::FPSCR_QC;
        }
        i.available &= !self.overlap(&i.operands);
        Ok(next)
    }
    #[cfg(feature = "encode")]
    pub(super) fn pack(self, i: &Instruction<'_>) -> Result<u32> {
        if self.fp && i.profile.extensions_1 & FLOAT == 0 {
            return Err(Error::Profile);
        }
        if self.overlap(&i.operands)
            || i.modifiers & TRANSFER_SBZ != 0
            || matches!(self.form, Form::Count) && i.modifiers & loops::SBZ != 0
        {
            return Err(Error::Operand);
        }
        let [a, b, c, d, ..] = i.operands;
        match self.form {
            Form::Complex(k) => k.pack(i, self.code),
            Form::Memory(k) => k.pack(i, self.code),
            Form::Core(k) => k.pack(i, self.code),
            Form::Unary(kind) => kind.pack(i, self),
            Form::Reduce(k) => k.pack(i, self.code),
            Form::Start => Ok(VPST | mask_bits(a)?),
            Form::Invert => Ok(VPST),
            Form::Count => Ok(self.code | gpr(a, false)? << 16),
            Form::Compare { scalar, group } => {
                let cc = COND
                    .iter()
                    .position(|x| a == Imm((*x).into()))
                    .ok_or(Error::Operand)? as u32;
                let rhs = if scalar {
                    gpr(c, true)? | (cc & 2) << 4
                } else {
                    qbits(c)? << 1 | cc >> 1 & 1
                };
                let mask = if group { mask_bits(d)? } else { 0 };
                let word = (self.code & 0xffb1_0f50)
                    | mask
                    | (cc & 4) << 10
                    | (cc & 1) << 7
                    | qbits(b)? << 17
                    | rhs;
                if identify(word) != Some(self) {
                    return Err(Error::Operand);
                }
                Ok(word)
            }
            Form::Scalar { .. } => {
                Ok(self.code | qbits(a)? << 13 | qbits(b)? << 17 | gpr(c, false)?)
            }
            Form::Shift => Ok(self.code | qbits(a)? << 13 | gpr(b, false)?),
            Form::Vector { swap, .. } => {
                let (n, m) = if swap { (c, b) } else { (b, c) };
                Ok(self.code | qbits(a)? << 13 | qbits(n)? << 17 | qbits(m)? << 1)
            }
        }
    }
    /// Assemble in the incoming Thumb vector-predication state.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        state: State,
        args: &[Operand<'_>],
    ) -> Result<(Instruction<'static>, State)> {
        validate(p, ip)?;
        if p.mode != 16 || !self.supports(p) {
            return Err(Error::Profile);
        }
        if args.len() > 5 || args.contains(&Operand::None) {
            return Err(Error::Operand);
        }
        let mut request = Instruction::new(p, ip, &[], self.code, self.name);
        request.operands[..args.len()].copy_from_slice(args);
        let mut i = Instruction::new(p, ip, &[], 0, "");
        let next = arm32::thumb(&mut i, self.pack(&request)?, state)?;
        if i.code != self.code || i.operands != request.operands {
            return Err(Error::Operand);
        }
        if !i.available {
            return Err(Error::Profile);
        }
        i.advance = 4;
        Ok((i, next))
    }
}

/// Physical Q and R masks include address generation and writeback. A
/// merging predicate reads its destination. A predicated load zeros inactive lanes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
pub struct Info {
    /// Bitmask of Q registers read.
    pub q_read: u8,
    /// Bitmask of Q registers written.
    pub q_written: u8,
    /// Bitmask of general-purpose registers read.
    pub gpr_read: u16,
    /// Bitmask of general-purpose registers written.
    pub gpr_written: u16,
    /// Whether `P0` is read.
    pub p0_read: bool,
    /// Whether `P0` is written.
    pub p0_written: bool,
    /// Whether execution may set `FPSCR.QC`.
    pub may_set_qc: bool,
    /// Whether this form requires the MVE floating-point extension.
    pub floating_point: bool,
    /// Incoming `VPTSTATE` predicate mask.
    pub mask_before: u8,
    /// Outgoing `VPTSTATE` predicate mask.
    pub mask_after: u8,
    /// Whether the encoding has constrained register operands.
    pub constrained: bool,
}
/// Extract MVE register and predicate metadata from `i`.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    let f = Op::of(i)?;
    let before = predicate_state(i).b as u8;
    let mut x = Info {
        p0_read: before != 0 || matches!(f.form, Form::Invert) || f.name == "vpsel",
        p0_written: matches!(f.form, Form::Count | Form::Compare { .. } | Form::Invert)
            || predication::invert_p0(before),
        may_set_qc: f.name.starts_with("vq"),
        floating_point: f.fp,
        constrained: i.modifiers & TRANSFER_SBZ != 0
            || f.overlap(&i.operands)
            || matches!(f.form, Form::Count)
                && (i.operands[0] == Reg(13) || i.modifiers & loops::SBZ != 0)
            || matches!(f.form, Form::Core(k) if k.constrained(&i.operands))
            || matches!(f.form, Form::Reduce(k) if k.constrained(&i.operands)),
        mask_before: before,
        mask_after: if f.starts_group() {
            match i.operands[if f.form == Form::Start { 0 } else { 3 }] {
                Imm(n @ 1..=15) => n as u8,
                _ => return None,
            }
        } else {
            arm32::advance_vpt(before.into()) as u8
        },
        ..Info::default()
    };
    if let Form::Memory(k) = f.form {
        k.address(i, &mut x)?
    }
    for (n, operand) in i.operands().iter().enumerate() {
        match *operand {
            Reg(k @ 160..=167) => {
                if i.effects.reads >> n & 1 != 0 {
                    x.q_read |= 1 << (k - 160)
                }
                if i.effects.writes >> n & 1 != 0 {
                    x.q_written |= 1 << (k - 160)
                }
            }
            Reg(k @ 0..=15) => {
                if i.effects.reads >> n & 1 != 0 {
                    x.gpr_read |= 1 << k
                }
                if i.effects.writes >> n & 1 != 0 {
                    x.gpr_written |= 1 << k
                }
                x.constrained |= matches!(k, 13 | 15)
            }
            Mem(_) | Reg(168..=170) if matches!(f.form, Form::Memory(_)) => (),
            Reg(ZR) | Imm(_) => (),
            _ => return None,
        }
    }
    Some(x)
}

#[cfg(feature = "format")]
pub(super) fn render(
    i: &Instruction<'_>,
    op: Op,
    o: &mut varcha_core::printing::Printer<'_, '_>,
) -> core::fmt::Result {
    use core::fmt::{Error as E, Write};
    use varcha_core::printing::Role;
    if matches!(op.form, Form::Core(_)) {
        return core32::render(i, op, o);
    }
    if let Form::Reduce(k) = op.form
        && k.it_only()
    {
        return k.render_move(i, o);
    }
    let mask = if op.starts_group() {
        Some(if op.form == Form::Start { 0 } else { 3 })
    } else {
        None
    };
    let (name, suffix) = op.name.split_once('.').unwrap_or((op.name, ""));
    let alias = !o.options.no_aliases && name == "vorr" && i.operands[1] == i.operands[2];
    o.group(Role::Mnemonic, |o| {
        o.write_str(if alias { "vmov" } else { name })?;
        if let Some(idx) = mask {
            let Imm(bits @ 1..=15) = i.operands[idx] else {
                return Err(E);
            };
            let mut s = arm32::advance_vpt(bits as u32);
            while s != 0 {
                o.write_char(if s & 16 == 0 { 't' } else { 'e' })?;
                s = arm32::advance_vpt(s);
            }
        } else if let Some(then) = vector_then(i) {
            o.write_char(if then { 't' } else { 'e' })?
        }
        if !suffix.is_empty() {
            write!(o, ".{suffix}")?
        }
        Ok(())
    })?;
    if let Form::Memory(k) = op.form {
        return k.render(i, o);
    }
    for (j, a) in i.operands().iter().enumerate() {
        if mask == Some(j) || alias && j == 2 {
            continue;
        }
        o.separator(j == 0)?;
        o.operand(j);
        match *a {
            Reg(ZR) => o.tag(Role::Register, "zr")?,
            Reg(n) => print::reg(o, n, false)?,
            Imm(n) if matches!(op.form, Form::Complex(_)) => {
                o.tag(Role::Operator, "#")?;
                o.unsigned(n)?;
            }
            Imm(n) if let Form::Unary(kind) = op.form => kind.render(i, o, n)?,
            Imm(n) if matches!(op.form, Form::Reduce(_)) => {
                o.write_char('#')?;
                o.unsigned(n)?;
            }
            Imm(n) if j == 0 => {
                let idx = COND.iter().position(|k| u64::from(*k) == n).ok_or(E)?;
                o.tag(Role::Keyword, CS[idx])?;
            }
            _ => return Err(E),
        }
    }
    Ok(())
}
