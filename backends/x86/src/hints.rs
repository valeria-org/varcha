//! Scalar cache hints and multi-byte NOPs. Preserve the ModRM fields
//! without implying any load, store or arithmetic-flag update.
use super::*;
use forms::{Form, Slot};

/// Encoded F2, including redundant prefixes, REPNE, BND and XACQUIRE.
pub const HINT_F2: u64 = 1 << 36;
/// Encoded F3, including redundant prefixes, REP, REPE and XRELEASE.
/// ENDBR and RDSSP already imply F3.
pub const HINT_F3: u64 = 1 << 37;
/// Effective 66 when the canonical operand size alone would omit it.
pub const HINT_66: u64 = 1 << 38;
pub(super) const PREFIXES: u64 = HINT_F2 | HINT_F3 | HINT_66;
pub(super) const RESERVED: u8 = 8;
pub(super) const FORCED: u8 = 2;

pub(super) const fn bnd_form(op: u16, g: u8) -> bool {
    // Intel SDM Vol. 1, Appendix E, Table E-4. Short JMP (EB) and
    // far transfers never initialize bounds registers.
    matches!(op,0x70..=0x7f | 0x180..=0x18f | 0xc2 | 0xc3 | 0xe8 | 0xe9)
        || op == 0xff && matches!(g, 2 | 4)
}

/// Scalar forms which retain a redundant F2/F3. Match both the encoded
/// opcode and its normalized form (embedded registers, ARPL). The reader
/// runs mandatory selectors, historical aliases, strings and LOOPcc first.
/// Never interpret escape bytes, PAUSE, RTM or a mandatory 0F selector
/// through this fallback. The same allowlist guards numeric edits.
pub(super) fn scalar_repeat(op: u16) -> bool {
    matches!(
        op,
        0x00..=0x0e | 0x10..=0x8f | forms::ARPL
        | 0x98..=0xbf | 0xc4 | 0xc5 | 0xc8..=0xcf | 0xd4..=0xdf
        | 0xe4..=0xef | 0xf1 | 0xf4..=0xff
        | 0x102..=0x103 | 0x105..=0x108 | 0x10b
        | 0x130..=0x135 | 0x140..=0x14f
        | 0x180..=0x1a5 | 0x1a8..=0x1ad | 0x1af
        | 0x1b2 | 0x1b4..=0x1b7 | 0x1b9 | 0x1ba | 0x1be | 0x1bf
        | 0x1c8..=0x1cf | 0x1ff
    )
}

/// F2 on an MPX-compatible near transfer. Does not imply MPX is enabled.
pub fn has_bnd_prefix(i: &Instruction<'_>) -> bool {
    i.profile.target == Target::X86
        && i.modifiers & HINT_F2 != 0
        && bnd_form(forms::key(i.code), ((i.code >> 10) & 15) as u8)
}
/// Effective hardware lock elision hint on a memory destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Hle {
    /// XACQUIRE: an F2 prefix starting a lock elision region.
    Xacquire,
    /// XRELEASE: an F3 prefix ending a lock elision region.
    Xrelease,
}

pub(super) const fn hle_opcode(op: u16) -> bool {
    op <= 0x31 && op & 7 <= 1
        || matches!(
            op,
            0x80..=0x83 | 0x86
                ..=0x89
                    | 0xc6
                    | 0xc7
                    | 0xf6
                    | 0xf7
                    | 0xfe
                    | 0xff
                    | 0x1ab
                    | 0x1b0
                    | 0x1b1
                    | 0x1b3
                    | 0x1ba
                    | 0x1bb
                    | 0x1c0
                    | 0x1c1
                    | 0x1c7
        )
}
fn hle_group(op: u16, g: u8) -> bool {
    match op {
        0x80..=0x83 => g < 7,
        0x1c7 => g == 1,
        0xc6 | 0xc7 => g == 0,
        0xf6 | 0xf7 => matches!(g, 2 | 3),
        0xfe | 0xff => g <= 1,
        0x1ba => matches!(g, 5..=7),
        _ => hle_opcode(op),
    }
}
/// Test actual operands and LOCK, since ordinary F2/F3 do not imply
/// transactional execution. XCHG is implicitly locked on memory.
pub fn hle(i: &Instruction<'_>) -> Option<Hle> {
    let m = i.modifiers;
    if i.profile.target != Target::X86
        || i.profile.extensions_2 & EARLY_LOCK != 0
        || m & (INVALID_LOCK | INVALID_ENCODING | EVEX) != 0
        || !matches!(i.operands[0], Operand::Mem(_))
    {
        return None;
    }
    let op = forms::key(i.code);
    // Intel's XACQUIRE/XRELEASE allowlist includes CMPXCHG8B only.
    if !hle_group(op, ((i.code >> 10) & 15) as u8) || op == 0x1c7 && width(i) != 64 {
        return None;
    }
    let kind = match m & (HINT_F2 | HINT_F3) {
        HINT_F2 => Hle::Xacquire,
        HINT_F3 => Hle::Xrelease,
        _ => return None,
    };
    match op {
        0x86 | 0x87 => Some(kind),
        0x88 | 0x89 | 0xc6 | 0xc7 => (kind == Hle::Xrelease && m & LOCK == 0).then_some(kind),
        _ => (m & LOCK != 0).then_some(kind),
    }
}

/// Structural status of scalar hint-space instructions. This does not
/// predict cache behavior, privilege checks or a specific processor fault.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HintStatus {
    /// Assigned encoding. The profile may lack an instruction feature.
    Defined,
    /// Reserved slot or historical alias. Execution is not assumed.
    Reserved,
    /// A register appears in a memory-only PREFETCH encoding.
    InvalidOperand,
    /// The architecture documents a NOP fallback in this profile or form.
    Inactive,
}

/// Classify 0F 0D and 0F 18–1F, including their overlapping instructions.
/// A missing execution-state input, such as CR4.CET, is never inferred.
pub fn hint_status(i: &Instruction<'_>) -> Option<HintStatus> {
    if i.profile.target != Target::X86 {
        return None;
    }
    let op = forms::key(i.code);
    let g = ((i.code >> 10) & 15) as u8;
    let opt = i.profile.options;
    Some(match (op, g) {
        (0x10d, RESERVED) if (i.code >> 27) & 7 == u32::from(FORCED) => HintStatus::Reserved,
        (0x10d, 8..=15) => HintStatus::InvalidOperand,
        (0x10d, 3..=7) if opt & AMD_PREFETCH == 0 => HintStatus::Reserved,
        (0x11a | 0x11b, RESERVED) if mpx::active(i.profile, op, i.modifiers) => {
            HintStatus::Inactive
        }
        (0x118..=0x11f, RESERVED) => HintStatus::Reserved,
        (0x11a | 0x11b, _) => return None,
        (0x118, 6 | 7)
            if opt & PREFETCHI == 0
                || i.profile.mode != 64
                || i.modifiers & ADDR_OVERRIDE != 0
                || !matches!(i.operands[0],Operand::Mem(m) if m.target.is_some()) =>
        {
            HintStatus::Inactive
        }
        (0x11c, 0) if opt & CLDEMOTE == 0 => HintStatus::Inactive,
        (0x11e, 1) if opt & CET_SS == 0 => HintStatus::Inactive,
        (0x10d, _) | (0x118..=0x11f, _) | (forms::ENDBR32 | forms::ENDBR64, _) => {
            HintStatus::Defined
        }
        _ => return None,
    })
}

pub(super) fn opcode(op: u16) -> bool {
    matches!(op, 0x10d | 0x118..=0x11f)
}
fn classify(p: Profile, op: u16, mr: u8, os: bool, w: bool, rep: u8) -> (u16, u8) {
    let g = (mr >> 3) & 7;
    match (op, g, mr >= 0xc0) {
        (0x10d, _, reg) => (op, g + if reg { 8 } else { 0 }),
        (0x118, 0..=3 | 6 | 7, false) | (0x11f, 0, _) => (op, g),
        (0x118, 4, false) if p.options & MOVRS != 0 => (op, g),
        (0x11e, 7, true)
            if mr == 0xf8 && w && rep == 0xf3 && p.mode == 64 && p.extensions_hi & IBHF != 0 =>
        {
            (op, g)
        }
        (0x11c, 0, false) if !os && rep == 0 => (op, g),
        (0x11e, 1, true) if rep == 0xf3 => (op, g),
        (0x11e, 7, true) if rep == 0xf3 && matches!(mr, 0xfa | 0xfb) => (
            if mr == 0xfa {
                forms::ENDBR64
            } else {
                forms::ENDBR32
            },
            forms::NONE,
        ),
        _ => (op, RESERVED),
    }
}
pub(super) fn decode(p: Profile, op: u16, mr: u8, os: bool, w: bool, rep: u8) -> (u16, u8, u64) {
    let (key, g) = if p.extensions_hi & FORCE_RESERVED_NOP != 0 {
        (op, RESERVED)
    } else {
        classify(p, op, mr, os, w, rep)
    };
    let mut mods = match rep {
        0xf2 => HINT_F2,
        0xf3 if !mandatory(key, g) => HINT_F3,
        _ => 0,
    };
    if os && (w || fixed_size(key, g, w).is_some() || mandatory(key, g)) {
        mods |= HINT_66;
    }
    (key, g, mods)
}
fn mandatory(op: u16, g: u8) -> bool {
    matches!(op, forms::ENDBR32 | forms::ENDBR64) || op == 0x11e && matches!(g, 1 | 7)
}
pub(super) fn fixed_size(op: u16, g: u8, w: bool) -> Option<u8> {
    match (op, g) {
        (0x10d | 0x118, 0..=7) | (0x11c, 0) => Some(1),
        (0x11e, 1) => Some(if w { 8 } else { 4 }),
        _ => None,
    }
}
pub(super) fn form(op: u16, g: u8, size: u8, subop: u8) -> Result<Form> {
    use Slot::*;
    let rm = Rm(size);
    let one = [rm, Empty, Empty];
    if subop == FORCED && g == RESERVED && matches!(size, 2 | 4 | 8) {
        return Ok(Form {
            op,
            g,
            size,
            name: "reservednop",
            slots: [rm, Reg(size), Empty],
            subop,
        });
    }
    if subop != 0 && !(op == 0x10d && (2..=7).contains(&g) && subop == 1) {
        return Err(Error::Operand);
    }
    let (name, slots) = match (op, g, size) {
        (0x10d, 2..=7, 1) if subop == 1 => ("prefetch", one),
        (0x10d, 0..=7, 1) | (0x10d, 8..=15, 2 | 4 | 8) => {
            let name = match g & 7 {
                1 | 3 => "prefetchw",
                2 => "prefetchwt1",
                _ => "prefetch",
            };
            (name, one)
        }
        (0x118, 0..=4 | 6 | 7, 1) => (
            [
                "prefetchnta",
                "prefetcht0",
                "prefetcht1",
                "prefetcht2",
                "prefetchrst2",
                "",
                "prefetchit1",
                "prefetchit0",
            ][usize::from(g)],
            one,
        ),
        (0x11c, 0, 1) => ("cldemote", one),
        (0x11e, 1, 4 | 8) => (if size == 8 { "rdsspq" } else { "rdsspd" }, one),
        (0x11e, 7, 8) => ("ibhf", [Empty; 3]),
        (0x11f, 0, 2 | 4 | 8) => {
            let (name, layout) = forms::plain::WIDE_NOP;
            (name, layout.slots(size))
        }
        (0x118..=0x11f, RESERVED, 2 | 4 | 8) => ("reservednop", [rm, Reg(size), Empty]),
        _ => return Err(Error::Operand),
    };
    Ok(Form {
        op,
        g,
        size,
        name,
        slots,
        subop,
    })
}
pub(super) fn validate(f: Form, p: Profile, mods: u64) -> Result<()> {
    let prefix = mods & PREFIXES;
    if f.op == 0x11e && f.g == 7 && (p.mode != 64 || p.extensions_hi & IBHF == 0)
        || f.op == 0x118 && f.g == 4 && p.options & MOVRS == 0
    {
        return Err(Error::Profile);
    }
    if opcode(f.op) && (f.subop == FORCED) != (p.extensions_hi & FORCE_RESERVED_NOP != 0) {
        return Err(Error::Profile);
    }
    if matches!(prefix, HINT_F2 | HINT_F3) {
        match f.op {
            0x90 if prefix == HINT_F2 || mods & REX2 == 0 && p.extensions_hi & NO_PAUSE != 0 => {
                return Ok(());
            }
            forms::XCHG_ACC | 0xc0 | 0xc1 | 0xd0..=0xd3 | 0xe2 | 0xe3 => return Ok(()),
            0xe0 | 0xe1 => {
                if p.extensions_hi & P5_REP != 0 && (f.op == 0xe0) != (prefix == HINT_F2) {
                    return Err(Error::Operand);
                }
                return Ok(());
            }
            _ => {}
        }
    }
    if rtm::forbidden_prefix(f.op, mods) || apx::movbe_rep(f.op, mods) && prefix == HINT_F3 {
        return if p.options & STRICT_ENCODING != 0 {
            Err(Error::Invalid)
        } else {
            Ok(())
        };
    }
    if prefix == HINT_F3 && matches!(f.op, 0x1bc | 0x1bd) {
        let alias = if f.op == 0x1bc { BMI1 } else { LZCNT };
        return if p.options & alias == 0 {
            Ok(())
        } else {
            Err(Error::Profile)
        };
    }
    if prefix == HINT_F2 && (bnd_form(f.op, f.g) || matches!(f.op, 0x1bc | 0x1bd))
        || prefix == HINT_F3 && matches!(f.op, 0xc2 | 0xc3)
    {
        return Ok(());
    }
    if strings::opcode(f.op) {
        return if matches!(prefix, HINT_F2 | HINT_F3) {
            Ok(())
        } else {
            Err(Error::Operand)
        };
    }
    // A group opcode may have both HLE and ordinary forms (such as
    // FF /0 INC and FF /6 PUSH). Only hle_group qualifies a transaction.
    if matches!(prefix, HINT_F2 | HINT_F3) && mods & EVEX == 0 && scalar_repeat(f.op) {
        return Ok(());
    }
    if hle_opcode(f.op) {
        if !matches!(prefix, HINT_F2 | HINT_F3) || mods & EVEX != 0 || !hle_group(f.op, f.g) {
            return Err(Error::Unsupported);
        }
        return Ok(());
    }
    if f.op == 0x10d && (2..=7).contains(&f.g) && (f.subop == 1) != (p.options & AMD_PREFETCH != 0)
    {
        return Err(Error::Profile);
    }
    if prefix != 0
        && (!(opcode(f.op) || mandatory(f.op, f.g))
            || prefix & HINT_F2 != 0 && prefix & HINT_F3 != 0
            || mandatory(f.op, f.g) && prefix & !HINT_66 != 0
            || prefix & HINT_66 != 0
                && f.size != 8
                && fixed_size(f.op, f.g, false).is_none()
                && !mandatory(f.op, f.g))
    {
        return Err(Error::Operand);
    }
    if p.options & STRICT_ENCODING != 0
        && f.subop == 0
        && !mpx::active(p, f.op, mods)
        && matches!((f.op, f.g), (0x10d, 3..=15) | (0x118..=0x11f, RESERVED))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
#[cfg(feature = "encode")]
pub(super) fn validate_edit(f: Form, i: &Instruction<'_>) -> Result<()> {
    if f.subop == FORCED {
        return Ok(());
    }
    // Reject edits which would silently select a different assigned hint,
    // a CET instruction or a register form of a memory-only operation.
    let g = if f.g == RESERVED {
        let Operand::Reg(id) = i.operands[1] else {
            return Err(Error::Operand);
        };
        Register::from_id(id)?.index() & 7
    } else {
        f.g & 7
    };
    let reg = if f.op == 0x11e && f.g == 7 {
        0xc0
    } else if let Operand::Reg(id) = i.operands[0] {
        0xc0 | (Register::from_id(id)?.index() & 7)
    } else {
        0
    };
    let m = i.modifiers;
    let rep = if m & HINT_F3 != 0 || mandatory(f.op, f.g) {
        0xf3
    } else if m & HINT_F2 != 0 {
        0xf2
    } else {
        0
    };
    let os = m & HINT_66 != 0
        || if i.profile.mode == 16 {
            f.size == 4
        } else {
            f.size == 2
        };
    if mpx::active(i.profile, f.op, m) && mpx::selector(f.op, reg, os, rep).is_some()
        || classify(i.profile, f.op, reg | g << 3, os, f.size == 8, rep) != (f.op, f.g)
    {
        return Err(Error::Operand);
    }
    Ok(())
}
