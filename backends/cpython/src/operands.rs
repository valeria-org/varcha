//! Logical operands and explicitly checked assembly. Numeric assembly and
//! replay remain available independently of compiler selector conventions.
use super::*;

/// Meaning of the first operand, before any packed low-bit flags.
/// Constant, Name, Local and Free use Operand::Index. Free includes cells.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum OperandKind {
    /// No logical operand (opcodes `< 90`).
    None,
    /// Raw immediate or selector value.
    Immediate,
    /// Index into `co_consts`.
    Constant,
    /// Index into `co_names`.
    Name,
    /// Index into fast locals (`co_varnames` / `co_localsplusnames`).
    Local,
    /// Index into cell or free variable slots.
    Free,
    /// Absolute byte destination of a relative jump.
    Target,
}

/// Operand shape metadata for one logical CPython opcode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperandSpec {
    /// Semantic kind of the primary operand.
    pub kind: OperandKind,
    /// Number of one-bit immediates following a name index, low bit first.
    pub flags: u8,
    /// The second immediate of 3.12 COMPARE_OP is a four-bit mask.
    pub comparison_mask: bool,
}

// Called only after checking opcode ownership for the release or mapping
// the physical slot to its baseline family.
pub(super) const fn kind(p: Profile, code: u8) -> OperandKind {
    use OperandKind::*;
    if jump(p, code) {
        return Target;
    }
    match code {
        0..=89 => None,
        100 | 121 | 172 => Constant,
        90 | 91 | 95..=98 | 101 | 106 | 108 | 109 | 116 | 141 | 160 | 175 => Name,
        124..=127 | 143 => Local,
        135..=139 | 148 | 176 => Free,
        _ => Immediate,
    }
}

/// Describe a complete logical operation. Physical-only markers return
/// Invalid and unresolved monitoring wrappers require Context.
pub fn operand_spec(profile: Profile, code: u8) -> Result<OperandSpec> {
    check(profile)?;
    let base = baseline_opcode(profile, code).ok_or_else(|| adaptive::unresolved(profile, code))?;
    if matches!(base, 0 | 144) || profile.mode == 312 && base == 17 {
        return Err(Error::Invalid);
    }
    Ok(OperandSpec {
        kind: kind(profile, base),
        flags: name_flags(profile, base) as u8,
        comparison_mask: profile.mode == 312 && base == 107,
    })
}

/// CPython 3.12 compiler stack input/output counts, including retained
/// operands in the bytecode definition. This is the baseline family view,
/// including for adaptive and instrumented instructions. It is not a stack
/// safety proof. For example, MAP_ADD also indexes a deeper mapping.
/// CPython 3.11 has no equivalent public per-side compiler metadata.
pub fn compiler_window(profile: Profile, code: u8, arg: u32) -> Result<(u32, u32)> {
    check(profile)?;
    if profile.mode != 312 {
        return Err(Error::Unsupported);
    }
    if arg > i32::MAX as u32 {
        return Err(Error::Range);
    }
    let base = baseline_opcode(profile, code).ok_or_else(|| adaptive::unresolved(profile, code))?;
    // The usual stack transport omits items forwarded unchanged. Also
    // evaluate all unbounded sides at full width rather than casting to u16.
    let pair = match base {
        30..=32 | 51 | 93 | 109 => (1, 2),
        33 => (2, 3),
        36 | 123 => (2, 2),
        49 => (4, 5),
        92 => (1, arg),
        94 => (1, (arg & 255) + (arg >> 8) + 1),
        99 => (arg, arg),
        102..=104 | 157 => (arg, 1),
        105 => (arg * 2, 1),
        119 | 145 | 146 | 162 | 163 => (arg + 1, arg),
        120 => (arg, arg + 1),
        130 => (arg, 0),
        156 => (arg + 1, 1),
        171 => (arg + 2, 1),
        _ => {
            let (pop, push) = transport(PY312, base, arg, None).ok_or(Error::Context)?;
            (u32::from(pop), u32::from(push))
        }
    };
    Ok(pair)
}

#[cfg(feature = "encode")]
pub(super) const MASKS: [u32; 6] = [2, 10, 8, 7, 4, 12];

/// Validate release-specific selector and flag domains that need no pool,
/// frame, placement or control-flow context. See the backend guide.
#[cfg(feature = "encode")]
fn validate(p: Profile, op: u8, arg: u32) -> Result<()> {
    let ok = match op {
        99 if p == PY312 => arg >= 2, // SWAP
        99 | 120 | 145..=147 | 162..=165 => arg != 0,
        107 if p == PY312 => MASKS.get((arg >> 4) as usize) == Some(&(arg & 15)),
        107 => arg < 6,
        117 | 118 | 142 => arg <= 1,
        122 => arg < 26,
        130 | 131 => arg <= 2,
        132 => arg <= 15,
        133 => matches!(arg, 2 | 3),
        151 => arg <= 3,
        155 => arg <= 7,
        173 | 174 if p == PY312 => arg != 0 && intrinsic_name(op, arg).is_some(),
        _ => true,
    };
    if ok { Ok(()) } else { Err(Error::Operand) }
}

/// Validate an edited baseline form and return a detached instruction with
/// minimum prefix width and zeroed unused argument bytes. Targets are still
/// absolute. Encoding at the final address recomputes the jump width.
#[cfg(feature = "encode")]
pub fn canonical(i: &Instruction<'_>) -> Result<Instruction<'static>> {
    editable(i.profile)?;
    let code = u8::try_from(i.code).map_err(|_| Error::Invalid)?;
    logical_name(i.profile, code)?;
    let (arg, _) = arguments(i, None, code)?;
    validate(i.profile, code, arg)?;
    let mut min = *i;
    min.modifiers = 0;
    checked(&min)
}

/// Assemble a logical operation by ASCII mnemonic and split operands. For
/// 3.12 COMPARE_OP a lone predicate is expanded to the matching compiler mask.
/// An explicitly supplied mask must match. Structural markers are not logical
/// operations. Specialized and instrumented snapshots require deoptimization.
#[cfg(feature = "asm")]
pub fn select(
    profile: Profile,
    ip: u64,
    mnemonic: &str,
    operands: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    editable(profile)?;
    let code = (0..=u8::MAX)
        .find(|&code| name_for(profile, code).is_some_and(|s| s.eq_ignore_ascii_case(mnemonic)))
        .ok_or(Error::Unsupported)?;
    let name = logical_name(profile, code)?;
    if operands.len() > 3 || operands.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    let mut i = Instruction::new(profile, ip, &[], code.into(), name);
    i.operands[..operands.len()].copy_from_slice(operands);
    if profile == PY312
        && code == 107
        && let [Operand::Imm(p @ 0..=5)] = operands
    {
        i.operands[1] = Operand::Imm(u64::from(MASKS[*p as usize]));
    }
    canonical(&i)
}
