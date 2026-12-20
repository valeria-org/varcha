//! AArch32 hints, execution state changes and exception transfers.
//! Forms describe the instruction encoding. Privilege, exception levels,
//! debug state and the effect of optional architectural hints are external.
use super::*;
pub(crate) mod mainline;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fields {
    Mainline,
    Fixed,
    Hint,
    Barrier,
    FullBarrier,
    Dbg,
    Hlt,
    Hvc,
    Smc,
    Bxj,
    Return,
    ReturnOffset,
    ChangeMode,
    Interrupt,
    InterruptMode,
    Endian,
    Pan,
}
use Fields::*;

/// A checked form. Use [Op::named] for a particular spelling, including
/// the width suffix for Thumb when both short and long encodings exist.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Op {
    name: &'static str,
    arm: u32,
    thumb: u32,
    fields: Fields,
}
const fn op(name: &'static str, arm: u32, thumb: u32, fields: Fields) -> Op {
    Op {
        name,
        arm,
        thumb,
        fields,
    }
}
// Keys retain the fixed encoding fields. 06 distinguishes an unassigned
// hint from NOP. The low bit in the SUBS key distinguishes it from ERET.
const OPS: &[Op] = &[
    op("nop", 0x0320f000, 0xbf00, Fixed),
    op("yield", 0x0320f001, 0xbf10, Fixed),
    op("wfe", 0x0320f002, 0xbf20, Fixed),
    op("wfi", 0x0320f003, 0xbf30, Fixed),
    op("sev", 0x0320f004, 0xbf40, Fixed),
    op("sevl", 0x0320f005, 0xbf50, Fixed),
    op("nop.w", 0, 0xf3af8000, Fixed),
    op("yield.w", 0, 0xf3af8001, Fixed),
    op("wfe.w", 0, 0xf3af8002, Fixed),
    op("wfi.w", 0, 0xf3af8003, Fixed),
    op("sev.w", 0, 0xf3af8004, Fixed),
    op("sevl.w", 0, 0xf3af8005, Fixed),
    op("esb", 0x0320f010, 0xf3af8010, Fixed),
    op("tsb", 0x0320f012, 0xf3af8012, Fixed),
    op("csdb", 0x0320f014, 0xf3af8014, Fixed),
    op("clrbhb", 0x0320f016, 0xf3af8016, Fixed),
    op("dbg", 0x0320f0f0, 0xf3af80f0, Dbg),
    op("hint", 0x0320f006, 0, Hint),
    op("hint.w", 0, 0xf3af8006, Hint),
    op("sb", 0xf57ff070, 0xf3bf8f70, Fixed),
    op("setend", 0xf1010000, 0xb650, Endian),
    op("setpan", 0xf1100000, 0xb610, Pan),
    op("cps", 0xf1020000, 0xf3af8100, ChangeMode),
    op("cpsie", 0xf1080000, 0xb660, Interrupt),
    op("cpsid", 0xf10c0000, 0xb670, Interrupt),
    op("cpsie.w", 0, 0xf3af8400, Interrupt),
    op("cpsid.w", 0, 0xf3af8600, Interrupt),
    op("cpsie", 0xf10a0000, 0xf3af8500, InterruptMode),
    op("cpsid", 0xf10e0000, 0xf3af8700, InterruptMode),
    op("bxj", 0x012fff20, 0xf3c08f00, Bxj),
    op("eret", 0x0160006e, 0xf3de8f00, Return),
    op("subs", 0, 0xf3de8f01, ReturnOffset),
    op("hlt", 0x01000070, 0xba80, Hlt),
    op("hvc", 0x01400070, 0xf7e08000, Hvc),
    op("smc", 0x01600070, 0xf7f08000, Smc),
    op("dcps1", 0, 0xf78f8001, Fixed),
    op("dcps2", 0, 0xf78f8002, Fixed),
    op("dcps3", 0, 0xf78f8003, Fixed),
    // A32 uses the unconditional space. Thumb accepts IT predicates
    // except on SSBB and PSSBB in the DSB option space.
    op("clrex", 0xf57ff01f, 0, Fixed),
    op("clrex", 0, 0xf3bf8f2f, Fixed),
    op("dsb", 0xf57ff040, 0, Barrier),
    op("dsb", 0, 0xf3bf8f40, Barrier),
    // DFB is a construction alias. Decode keeps the DSB option editable.
    op("dfb", 0xf57ff04c, 0, FullBarrier),
    op("dfb", 0, 0xf3bf8f4c, FullBarrier),
    op("dmb", 0xf57ff050, 0, Barrier),
    op("dmb", 0, 0xf3bf8f50, Barrier),
    op("isb", 0xf57ff060, 0, Barrier),
    op("isb", 0, 0xf3bf8f60, Barrier),
];

fn hint_key(selector: u32) -> u32 {
    match selector {
        0..=5 | 16 | 18 | 20 | 22 => selector,
        240..=255 => 240,
        _ => 6,
    }
}
fn identify(t: bool, w: u32) -> Option<u32> {
    if t {
        match w {
            0xbf00
            | 0xbf10
            | 0xbf20
            | 0xbf30
            | 0xbf40
            | 0xbf50
            | 0xf3bf8f70
            | 0xf78f8001..=0xf78f8003 => Some(w),
            0xb610 | 0xb618 | 0xb650 | 0xb658 => Some(w & !8),
            0xb660..=0xb667 | 0xb670..=0xb677 => Some(w & !7),
            0xba80..=0xbabf => Some(0xba80),
            0xf3af8000..=0xf3af80ff => Some(0xf3af8000 | hint_key(w & 255)),
            0xf3af8100..=0xf3af87ff => Some(w & !255),
            0xf3de8f00 => Some(w),
            0xf3de8f01..=0xf3de8fff => Some(0xf3de8f01),
            _ if w & 0xfff0ffff == 0xf3c08f00 => Some(0xf3c08f00),
            _ if w & 0xfff0f000 == 0xf7e08000 => Some(0xf7e08000),
            _ if w & 0xfff0ffff == 0xf7f08000 => Some(0xf7f08000),
            _ => Option::None,
        }
    } else if w >> 28 == 15 {
        match w {
            0xf57ff070 => Some(w),
            0xf1010000 | 0xf1010200 | 0xf1100000 | 0xf1100200 => Some(w & !512),
            _ if w & 0xfff1fe20 == 0xf1000000 => Some(w & !0x1df),
            _ => Option::None,
        }
    } else {
        let w = w & 0x0fff_ffff;
        match w {
            0x0320f000..=0x0320f0ff => Some(0x0320f000 | hint_key(w & 255)),
            0x012fff20..=0x012fff2f | 0x01600070..=0x0160007f => Some(w & !15),
            0x0160006e => Some(w),
            _ if matches!(w & 0x0ff000f0, 0x01000070 | 0x01400070) => Some(w & 0x0ff000f0),
            _ => Option::None,
        }
    }
}

impl Op {
    /// Iterate over control form keys supported by `p`.
    pub fn all(p: Profile) -> impl Iterator<Item = Self> {
        OPS.iter()
            .chain(mainline::FORMS)
            .copied()
            .filter(move |f| f.code(p).is_some())
    }
    /// Return the canonical form ID for `p`, if supported.
    pub fn code(self, p: Profile) -> Option<u32> {
        if p.target != Target::Arm || self.fields == FullBarrier && p.extensions_1 & R_PROFILE == 0
        {
            return Option::None;
        }
        let key = match p.mode {
            32 => self.arm,
            16 => self.thumb,
            _ => 0,
        };
        if thumb16::baseline(p) && key > 0xffff && !thumb16::baseline_wide(key) {
            return Option::None;
        }
        if self.fields == Mainline {
            return (p.mode == 16 && p.options & M_PROFILE != 0).then_some(key);
        }
        if key == 0
            || p.options & M_PROFILE != 0
                && !matches!(
                    key,
                    0xbf00 | 0xbf10 | 0xbf20 | 0xbf30 | 0xbf40 | 0xf3af8000
                        ..=0xf3af8004
                            | 0xf3af8006
                            | 0xf3af8014
                            | 0xf3af80f0
                            | 0xb660
                            | 0xb670
                            | 0xf3bf8f2f
                            | 0xf3bf8f40
                            | 0xf3bf8f50
                            | 0xf3bf8f60
                )
        {
            Option::None
        } else {
            Some(key)
        }
    }
    /// Base assembler mnemonic.
    pub fn name(self) -> &'static str {
        self.name
    }
    /// Choose the interrupt form with or without a mode operand by arity.
    pub fn named(p: Profile, name: &str, arity: usize) -> Option<Self> {
        Self::all(p).find(|f| f.name.eq_ignore_ascii_case(name) && f.arity() == arity)
    }
    /// Number of explicit operands.
    pub fn arity(self) -> usize {
        match self.fields {
            Mainline => mainline::arity(self.thumb),
            Fixed | Return | FullBarrier => 0,
            InterruptMode => 2,
            ReturnOffset => 3,
            _ => 1,
        }
    }
    /// Resolve a form key for `p`.
    pub fn from_code(p: Profile, key: u32) -> Option<Self> {
        OPS.iter()
            .chain(mainline::FORMS)
            .copied()
            .find(|f| f.code(p) == Some(key))
    }
    /// Recover the control form of a decoded instruction.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        Self::from_code(i.profile, i.code)
    }
    /// Whether this opcode is enabled under static profile options.
    /// Individual register choices can impose further restrictions.
    pub fn available(self, p: Profile) -> bool {
        self.code(p).is_some()
            && (self.fields != Mainline || mainline::enabled(p, self.thumb))
            && !(p.extensions_1 & R_PROFILE != 0
                && matches!(
                    self.name,
                    "smc" | "dcps3" | "setpan" | "sb" | "esb" | "tsb" | "csdb" | "clrbhb"
                ))
    }
    /// A valid NOP-compatible instruction with the selected extension absent.
    pub fn no_effect(self, p: Profile) -> bool {
        self.code(p).is_some()
            && (p.options & M_PROFILE != 0 || p.extensions_1 & R_PROFILE != 0)
            && (self.fields == Hint
                || self.fields == Mainline && mainline::no_effect(p, self.thumb))
    }
    /// Whether A32 condition codes or Thumb IT are allowed.
    pub fn allows_predicate(self) -> bool {
        if matches!(self.fields, Barrier | FullBarrier) || self.name == "clrex" {
            return self.thumb != 0;
        }
        if self.fields == Mainline {
            return mainline::conditional(self.thumb);
        }
        !matches!(
            self.fields,
            Endian | Pan | ChangeMode | Interrupt | InterruptMode | Hvc | Hlt
        ) && !matches!(
            self.name,
            "sb" | "esb" | "tsb" | "csdb" | "dcps1" | "dcps2" | "dcps3"
        )
    }
}

pub(crate) fn decode(i: &mut Instruction<'_>, w: u32) -> Option<Result<()>> {
    let t = i.profile.mode == 16;
    if t && i.profile.options & M_PROFILE != 0
        && let Some(key) = mainline::key(w)
    {
        return Some(mainline::unpack(i, w, Op::from_code(i.profile, key)?));
    }
    let key = if t
        && i.profile.options & M_PROFILE != 0
        && matches!(w, 0xf3af8005 | 0xf3af8012 | 0xf3af8016)
    {
        // The A-profile SEVL, TSB CSYNC and CLRBHB slots are reserved
        // NOP-compatible hints in DDI0553B.v C2.3.4.1.
        0xf3af8006
    } else {
        identify(t, w)?
    };
    let key = if i.profile.extensions_1 & R_PROFILE != 0
        && matches!(
            key,
            0x0320f010
                | 0x0320f012
                | 0x0320f014
                | 0x0320f016
                | 0xf3af8010
                | 0xf3af8012
                | 0xf3af8014
                | 0xf3af8016
        ) {
        // Post-v8.0 features in the NOP-compatible hint space.
        (key & !255) | 6
    } else {
        key
    };
    let op = Op::from_code(i.profile, key)?;
    Some(unpack(i, w, key, op, t))
}
fn unpack(i: &mut Instruction<'_>, w: u32, key: u32, op: Op, t: bool) -> Result<()> {
    if !t && w >> 28 < 14 {
        pred(i, w >> 28);
    }
    if !op.allows_predicate() && condition(i).is_some() {
        return Err(if t { Error::Context } else { Error::Invalid });
    }
    let val = |v: u32| Imm(u64::from(v));
    let name = op.name;
    let single = match op.fields {
        Mainline | Barrier => return Err(Error::Invalid),
        Fixed | Return | FullBarrier => Operand::None,
        Hint => val(w & 255),
        Dbg => val(w & 15),
        Pan | Endian => val(w >> if t { 3 } else { 9 } & 1),
        Hlt if t => val(w & 63),
        Hvc if t => val(w >> 4 & 0xf000 | w & 4095),
        Hlt | Hvc => val(w >> 4 & 0xfff0 | w & 15),
        Smc => val(w >> if t { 16 } else { 0 } & 15),
        Bxj => {
            let r = w >> if t { 16 } else { 0 } & 15;
            if r == 15 {
                return Err(Error::Invalid);
            }
            i.modifiers |= INTERWORK;
            i.flow = Flow::Indirect;
            Reg(r as u16)
        }
        ReturnOffset => {
            set(i, key, name, &[Reg(15), Reg(14), val(w & 255)], 2, 1);
            restore(i);
            return Ok(());
        }
        ChangeMode | Interrupt | InterruptMode => {
            let short = w <= 0xffff;
            let mask = if short {
                w & 7
            } else {
                w >> if t { 5 } else { 6 } & 7
            };
            if (mask == 0) != (op.fields == ChangeMode)
                || op.fields == Interrupt && !short && w & 31 != 0
                || i.profile.options & M_PROFILE != 0 && mask & 4 != 0
                || thumb16::baseline(i.profile) && mask != 2
            {
                return Err(Error::Invalid);
            }
            if op.fields == InterruptMode {
                set(i, key, name, &[val(mask), val(w & 31)], 0, 0);
                i.available = mode_allowed(i.profile, w & 31);
                return Ok(());
            }
            val(if op.fields == ChangeMode {
                w & 31
            } else {
                mask
            })
        }
    };
    set(i, key, name, &[single], u8::from(op.fields == Bxj), 0);
    i.available =
        op.available(i.profile) && (op.fields != ChangeMode || mode_allowed(i.profile, w & 31));
    match op.fields {
        Hlt | Hvc | Smc => i.flow = Flow::Trap,
        Return => restore(i),
        _ => {}
    }
    Ok(())
}
fn mode_allowed(p: Profile, mode: u32) -> bool {
    p.extensions_1 & R_PROFILE == 0 || matches!(mode, 16..=19 | 23 | 26 | 27 | 31)
}
fn restore(i: &mut Instruction<'_>) {
    i.modifiers |= EXCEPTION_RETURN | INTERWORK;
    i.flow = Flow::Return;
    i.effects.written = NZCV | media::Q | media::GE;
}

#[cfg(feature = "encode")]
fn word(i: &Instruction<'_>, op: Op) -> Result<u32> {
    let t = i.profile.mode == 16;
    let mut key = i.code;
    let [a, b, c, ..] = i.operands;
    let field = |o, max| match imm(o)? {
        v if v <= max => Ok(v),
        _ => Err(Error::Range),
    };
    if op.fields != Mainline && !op.available(i.profile) {
        return Err(Error::Profile);
    }
    let mode = |value| {
        let v = field(value, 31)?;
        if mode_allowed(i.profile, v) {
            Ok(v)
        } else {
            Err(Error::Profile)
        }
    };
    let bits = match op.fields {
        Mainline => return mainline::word(i, op),
        Fixed | Return | FullBarrier => 0,
        Hint => {
            key &= !255;
            field(a, 255)?
        }
        Dbg | Barrier => field(a, 15)?,
        Pan | Endian => field(a, 1)? << if t { 3 } else { 9 },
        Hlt if t => field(a, 63)?,
        Hvc if t => {
            let v = field(a, 65535)?;
            (v & 0xf000) << 4 | v & 4095
        }
        Hlt | Hvc => {
            let v = field(a, 65535)?;
            (v & 0xfff0) << 4 | v & 15
        }
        Smc => field(a, 15)? << if t { 16 } else { 0 },
        Bxj => match a {
            Reg(r @ 0..=14) => u32::from(r) << if t { 16 } else { 0 },
            _ => return Err(Error::Operand),
        },
        ReturnOffset => {
            key &= !255;
            field(c, 255)?
        }
        ChangeMode => mode(a)?,
        Interrupt | InterruptMode => {
            let shift = if key <= 0xffff {
                0
            } else if t {
                5
            } else {
                6
            };
            field(a, 7)? << shift
                | if op.fields == InterruptMode {
                    mode(b)?
                } else {
                    0
                }
        }
    };
    if !t && key >> 28 == 0 {
        key |= u32::from(condition(i).unwrap_or(14)) << 28;
    }
    Ok(key | bits)
}
#[cfg(feature = "encode")]
pub(crate) fn encode(i: &Instruction<'_>) -> Option<Result<u32>> {
    if i.profile.mode == 16
        && i.profile.options & M_PROFILE != 0
        && mainline::key(i.code) == Some(i.code)
    {
        return Some(mainline::word(i, Op::of(i)?));
    }
    if identify(i.profile.mode == 16, i.code) != Some(i.code) {
        return Option::None;
    }
    Some(word(i, Op::of(i)?))
}

/// A32 uses a condition and no stream state. Thumb takes its condition
/// from the incoming IT state and requires [Condition32::Al] here.
/// On Armv8-R, assembling the zero-operand DFB alias produces the underlying
/// DSB instruction with an editable option value of 12.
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
    let mut request = Instruction::new(p, ip, &[], key, op.name);
    request.operands[..args.len()].copy_from_slice(args);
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
        if condition(&i) != condition(&request) {
            return Err(Error::Operand);
        }
    }
    if op.fields == FullBarrier {
        if i.code != key & !15 || i.operands() != [Imm(12)] {
            return Err(Error::Operand);
        }
    } else if i.code != key || i.operands != request.operands {
        return Err(Error::Operand);
    }
    i.advance = if w <= 65535 { 2 } else { 4 };
    Ok(i)
}
