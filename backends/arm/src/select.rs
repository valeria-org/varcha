//! Explicit A64 mnemonic selection rules. Family constructors validate
//! register roles, extensions, reserved fields and displacement ranges.
use super::*;
use branch64::TestBit;
use integer::AddSub;
mod alias;
mod arm32;
mod arranged;
pub use arranged::{Arrangement, ScalableIndex, ScalableIndexStorage, select_arranged};
mod catalog;
mod scalable;
mod transfers;
mod vector;

fn width(reg: Operand<'_>) -> Result<u32> {
    match reg {
        Reg(0..=31 | WSP) => Ok(0),
        Reg(32..=63 | SP) => Ok(1 << 31),
        _ => Err(Error::Operand),
    }
}

pub(super) fn arithmetic(
    p: Profile,
    ip: u64,
    op: AddSub,
    dst: Operand<'_>,
    lhs: Operand<'_>,
    rhs: Operand<'_>,
) -> Result<Instruction<'static>> {
    let high = width(dst)?
        | match op {
            AddSub::Add => 0,
            AddSub::Adds => 0x2000_0000,
            AddSub::Sub => 0x4000_0000,
            AddSub::Subs => 0x6000_0000,
        };
    let (code, operands, count) = match rhs {
        Reg(_) => (0x0b00_0000, [dst, lhs, rhs, Imm(0), Imm(0)], 5),
        Imm(value) => {
            let shift = if value <= 4095 {
                0
            } else if value & 4095 == 0 && value <= 0xfff000 {
                12
            } else {
                return Err(Error::Range);
            };
            (
                0x1100_0000,
                [dst, lhs, Imm(value >> shift), Imm(shift), Operand::None],
                4,
            )
        }
        _ => return Err(Error::Operand),
    };
    integer::Form::from_code(code | high)
        .ok_or(Error::Unsupported)?
        .assemble(p, ip, &operands[..count], None)
}

pub(super) fn check(p: Profile, ip: u64, args: &[Operand<'_>], cc: Option<u8>) -> Result<()> {
    validate(p, ip)?;
    if p.mode != 64 {
        return Err(Error::Profile);
    }
    if args.len() > 5 || args.contains(&Operand::None) || cc.is_some_and(|c| c > 15) {
        return Err(Error::Operand);
    }
    Ok(())
}

pub(super) fn test_bit(
    p: Profile,
    ip: u64,
    op: TestBit,
    reg: Operand<'_>,
    bit: u64,
    target: Operand<'_>,
    cc: Option<u8>,
) -> Result<Instruction<'static>> {
    let wide = width(reg)? != 0;
    if bit >= if wide { 64 } else { 32 } {
        return Err(Error::Range);
    }
    let r = match reg {
        Reg(n @ 32..=63) if bit < 32 => Reg(n - 32),
        _ => reg,
    };
    let base = match op {
        TestBit::Tbz => 0x3600_0000,
        TestBit::Tbnz => 0x3700_0000,
    };
    branch(p, ip, base | width(r)?, &[r, Imm(bit), target], cc)
}

fn branch(
    p: Profile,
    ip: u64,
    code: u32,
    args: &[Operand<'_>],
    cc: Option<u8>,
) -> Result<Instruction<'static>> {
    branch64::Form::from_code(code)
        .ok_or(Error::Unsupported)?
        .assemble(p, ip, args, cc)
}

/// Select an Arm instruction by ASCII mnemonic name with no explicit condition code override.
pub fn select_named(
    p: Profile,
    ip: u64,
    name: &str,
    args: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    select(p, ip, name, args, None)
}

/// Select a checked A64 instruction by case-insensitive ASCII mnemonic.
/// Use the canonical operands for the chosen family. FP operands use
/// the same views and constants as [simd::scalar::assemble]. Scalable counts
/// infer the lane width from the mnemonic suffix. Use explicit SVE or SME
/// forms for other arrangements requiring caller-supplied sizes. Supplying
/// a MOPS stage does not waive the layout requirements of its group.
/// Fixed-width SIMD uses explicit register views. Lane indexes follow the
/// register operands. Unshifted GPR logical operations accept three registers.
/// Use canonical register IDs and absolute destinations. Pass a condition
/// separately for conditional compares, selects, B.cond and BC.cond.
/// Register and immediate MOV aliases produce one instruction. Integer
/// constants must fit the destination width as the specified signed or
/// unsigned type. Conditional aliases such as CSET accept conditions 0..=13.
/// ADD, ADDS, SUB, SUBS, CMP and CMN also accept a register or unshifted
/// immediate value as the last operand. RET with no operands selects X30.
/// A [Memory] operand uses the element width in bits. Nonzero scale
/// selects a W (UXTW) or X (LSL) index. For a literal LDR, LDRSW or
/// PRFM use a PC-relative memory operand or an absolute target.
/// For writeback, signed indexes or explicit forms use the checked
/// family constructor directly.
/// In particular, a five-operand 32-bit add or subtract can match both
/// shifted and extended register forms. Such requests return `Error::Context`.
///
/// # Examples
///
/// ```
/// use varcha_arm::{A64, encode, select};
/// use varcha_core::Operand::{Imm, Reg};
///
/// // ADD X0, X1, #16. X registers have IDs 32 to 62.
/// let add = select(A64, 0x1000, "add", &[Reg(32), Reg(33), Imm(16)], None)?;
/// let mut out = [0u8; 4];
/// encode(&add, 0x1000, &mut out)?;
/// assert_eq!(out, [0x20, 0x40, 0x00, 0x91]);
/// # Ok::<(), varcha_core::Error>(())
/// ```
pub fn select(
    p: Profile,
    ip: u64,
    name: &str,
    args: &[Operand<'_>],
    cc: Option<u8>,
) -> Result<Instruction<'static>> {
    if p.target == Target::Arm && matches!(p.mode, 16 | 32) {
        return arm32::select_with(p, ip, name, args, cc, Addressing::Plain);
    }
    check(p, ip, args, cc)?;
    if let Some(result) = scalable::select(p, ip, name, args, cc) {
        return result;
    }
    if let Some(i) = vector::select(p, ip, name, args, cc)? {
        return Ok(i);
    }
    if let Some(i) = alias::select(p, ip, name, args, cc)? {
        return Ok(i);
    }
    match canonical(p, ip, name, args, cc) {
        Err(Error::Unsupported) if vector::known(name) => Err(Error::Operand),
        result => result,
    }
}

/// Base update and index variant requested from [select_with].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Addressing {
    /// The forms [select] chooses: no writeback, and UXTW or LSL indexes.
    Plain,
    /// Pre-indexed: add the displacement to the base, access, write back.
    PreIndex,
    /// Post-indexed: access at the base, then add the immediate or index
    /// register to the base. Structure transfers use a [Memory] index with
    /// scale 1 for a register increment.
    PostIndex,
    /// Register index with an explicit extend and shift choice. This covers
    /// SXTW and SXTX indexes and an explicit zero shift on byte transfers.
    Index(load::Extend, bool),
}

/// Select by mnemonic like [select], with explicit addressing for transfers.
/// [Addressing::Plain] is identical to [select]. The other variants consider
/// integer and SIMD&FP single and pair transfers, SIMD&FP structures and the
/// ordered, LSUI, pointer authentication and memory tagging transfers that
/// update their base. A request that matches two forms returns
/// `Error::Context`. The addressing never comes from the operands, so a
/// plain mnemonic cannot silently gain writeback.
pub fn select_with(
    p: Profile,
    ip: u64,
    name: &str,
    args: &[Operand<'_>],
    cc: Option<u8>,
    addressing: Addressing,
) -> Result<Instruction<'static>> {
    if addressing == Addressing::Plain {
        return select(p, ip, name, args, cc);
    }
    if p.target == Target::Arm && matches!(p.mode, 16 | 32) {
        return arm32::select_with(p, ip, name, args, cc, addressing);
    }
    check(p, ip, args, cc)?;
    let is = |s: &str| name.eq_ignore_ascii_case(s);
    let mut matched = None;
    let mut error = Error::Unsupported;
    let mut consider = |candidate: Result<Instruction<'static>>| -> Result<()> {
        match candidate {
            Ok(i) => {
                if matched.replace(i).is_some() {
                    return Err(Error::Context);
                }
            }
            Err(Error::Profile) => error = Error::Profile,
            Err(e @ (Error::Range | Error::Alignment)) if error != Error::Profile => error = e,
            Err(_) if error == Error::Unsupported => error = Error::Operand,
            Err(_) => {}
        }
        Ok(())
    };
    if let Some(result) = load::by_name_with(p, ip, name, args, cc, addressing) {
        consider(result)?;
    }
    let (Addressing::PreIndex | Addressing::PostIndex) = addressing else {
        return matched.ok_or(error);
    };
    let post = addressing == Addressing::PostIndex;
    // Every candidate must update its base in the requested order.
    let keep = |result: Result<Instruction<'static>>| {
        result.and_then(|i| {
            if i.modifiers & WRITEBACK != 0 && (i.modifiers & POST_INDEX != 0) == post {
                Ok(i)
            } else {
                Err(Error::Operand)
            }
        })
    };
    if cc.is_some() {
        return Err(Error::Operand);
    }
    if post && let Some(code) = vector::structure(name, args) {
        let result = simd::assemble(p, ip, simd::Op::from_code(code | 1 << 23), args);
        consider(keep(result.and_then(|i| {
            if is(i.mnemonic) {
                Ok(i)
            } else {
                Err(Error::Operand)
            }
        })))?;
    }
    for f in ordered::forms().filter(|f| f.writeback() && is(f.mnemonic())) {
        consider(keep(f.assemble(p, ip, args)))?;
    }
    for f in lsui::forms().filter(|f| f.writeback() && is(f.mnemonic())) {
        consider(keep(f.assemble(p, ip, args)))?;
    }
    for f in pauth::forms().filter(|f| f.writeback() && is(f.mnemonic())) {
        consider(keep(f.assemble(p, ip, args)))?;
    }
    for op in mte::forms().filter(|op| is(op.mnemonic())) {
        consider(keep(op.assemble(p, ip, args)))?;
    }
    matched.ok_or(error)
}

fn canonical(
    p: Profile,
    ip: u64,
    name: &str,
    args: &[Operand<'_>],
    cc: Option<u8>,
) -> Result<Instruction<'static>> {
    let is = |s: &str| name.eq_ignore_ascii_case(s);
    if is("nop") {
        if cc.is_some() || !args.is_empty() {
            return Err(Error::Operand);
        }
        return system::Hint::from_immediate(0)
            .ok_or(Error::Unsupported)?
            .assemble(p, ip);
    }
    if is("ret") && args.is_empty() {
        return branch(p, ip, 0xd65f_0000, &[Reg(62)], cc);
    }
    if let [dst, lhs, rhs] = args
        && let Some((_, op)) = [
            ("add", AddSub::Add),
            ("adds", AddSub::Adds),
            ("sub", AddSub::Sub),
            ("subs", AddSub::Subs),
        ]
        .into_iter()
        .find(|(s, _)| is(s))
    {
        if cc.is_some() {
            return Err(Error::Operand);
        }
        return arithmetic(p, ip, op, *dst, *lhs, *rhs);
    }
    if (is("tbz") || is("tbnz"))
        && let [reg, Imm(bit), target] = args
    {
        let op = if is("tbz") {
            TestBit::Tbz
        } else {
            TestBit::Tbnz
        };
        return test_bit(p, ip, op, *reg, *bit, *target, cc);
    }

    if let Some(result) = load::by_name(p, ip, name, args, cc) {
        return result;
    }

    // Only the canonical operand tuple may select a form. Keep ambiguity
    // explicit so inserting another form cannot silently change a selection.
    let mut matched = None;
    let mut error = Error::Unsupported;
    let mut consider = |candidate: Result<Instruction<'static>>| -> Result<()> {
        match candidate {
            Ok(i) => {
                if matched.replace(i).is_some() {
                    return Err(Error::Context);
                }
            }
            Err(Error::Profile) => error = Error::Profile,
            Err(e @ (Error::Range | Error::Alignment)) if error != Error::Profile => error = e,
            Err(_) if error == Error::Unsupported => error = Error::Operand,
            Err(_) => {}
        }
        Ok(())
    };
    for form in branch64::forms().filter(|f| is(f.mnemonic())) {
        consider(form.assemble(p, ip, args, cc))?;
    }
    for form in integer::forms().filter(|f| is(f.mnemonic())) {
        consider(form.assemble(p, ip, args, cc))?;
    }
    if simd::scalar::recognizes(name) {
        consider(simd::scalar::assemble(p, ip, name, args, cc))?;
    }
    catalog::candidates(p, ip, name, args, cc, &mut consider)?;
    transfers::candidates(p, ip, name, args, cc, consider)?;
    if matched.is_none() && error == Error::Unsupported {
        return catalog::hint(p, ip, name, args, cc);
    }
    matched.ok_or(error)
}
