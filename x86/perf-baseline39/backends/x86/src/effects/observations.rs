//! Explicit model-specific refinements for successful execution. No host detection.
use super::*;

const SHIFT_SOURCE: &str = "https://github.com/valeria-org/architectura/blob/a89a10c2ad9cbc7877f8fcbb0df2f8b7b671590b/architectura/semantics/x86/scalar_shifts_bitops.asem#L26-L32";
const PRODUCT_SOURCE: &str = "https://github.com/valeria-org/architectura/blob/a89a10c2ad9cbc7877f8fcbb0df2f8b7b671590b/architectura/semantics/x86/integer_arithmetic.asem#L21-L27";
const LOGIC_SOURCE: &str = "https://github.com/valeria-org/architectura/blob/a89a10c2ad9cbc7877f8fcbb0df2f8b7b671590b/architectura/semantics/x86/scalar_alu.asem#L83-L86";
const LIBLISA: &str = "backends/x86/FLAGS.md";

/// Model-specific observations, never a vendor or family default. The five
/// libLISA profiles refer to its QEMU/KVM observer, with no stepping or
/// microcode guarantee. See backends/x86/FLAGS.md for the evidence limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CpuProfile {
    Architectural,
    Intel13900P,
    Ryzen7700X,
    Intel13900E,
    Ryzen3900X,
    XeonSilver4110,
    /// Local 000906EC measurement with CPUID hypervisor bit set. Only the
    /// eight operand selections in coverage/x86-9600kf.md are modeled.
    Intel9600KFHypervisor,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Guard {
    Always,
    NonzeroCl { mask: u8 },
}

/// Optional concrete values. Missing inputs retain the corresponding symbolic rule.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FlagInputs {
    pub cl: Option<u8>,
    /// Incoming RFLAGS at architectural bit positions.
    pub prior: Option<u32>,
    /// Low half of the product. Bits above the operand width are ignored.
    pub product: Option<u64>,
}

/// The XOR of the selected bits of operand zero before execution, incoming
/// carry when requested, and a constant. For a high byte, supply AH itself,
/// not the value of AX. The mask is relative to that byte.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OverflowXor {
    pub operand_mask: u64,
    pub carry: bool,
    pub invert: bool,
}

/// Each observed bit belongs to exactly one mask or to the OF expression.
/// These apply only under the guard. Other unspecified bits remain unknown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Refinement {
    pub profile: CpuProfile,
    pub guard: Guard,
    pub set: u32,
    pub cleared: u32,
    /// Use the corresponding incoming flag.
    pub from_prior: u32,
    /// SF from sign, ZF from zero, PF from even low-byte parity.
    pub from_product: u32,
    /// PF from even parity of the destination's low byte. Resolve with
    /// [`Refinement::with_result`] after the operation's result is known.
    pub from_result: u32,
    /// Symbolic OF for measured register rotates. Supply operand zero with
    /// `with_operand` and the incoming CF with `with_carry` if needed.
    pub overflow: Option<OverflowXor>,
    pub width: u8,
    /// URL or path within the source archive describing the observation.
    pub source: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProfiledFlags {
    pub architectural: FlagInfo,
    pub observation: Option<Refinement>,
}

impl Refinement {
    /// Supply the operation's destination value. This does not resolve a
    /// product or a dependency on prior flags. Only observed PF is affected.
    pub fn with_result(mut self, result: u64) -> Self {
        let parity = if (result as u8).count_ones().is_multiple_of(2) {
            PF
        } else {
            0
        };
        let mask = self.from_result & PF;
        self.resolve(mask, parity);
        self.from_result &= !mask;
        self
    }

    /// Substitute the original value of operand zero in a rotate observation.
    pub fn with_operand(mut self, operand: u64) -> Self {
        if let Some(mut xor) = self.overflow {
            xor.invert ^= (xor.operand_mask & operand).count_ones() & 1 != 0;
            xor.operand_mask = 0;
            self.overflow_xor(xor);
        }
        self
    }

    /// Substitute the incoming CF in a rotate observation.
    pub fn with_carry(mut self, carry: bool) -> Self {
        if let Some(mut xor) = self.overflow {
            xor.invert ^= xor.carry && carry;
            xor.carry = false;
            self.overflow_xor(xor);
        }
        self
    }

    fn overflow_xor(&mut self, xor: OverflowXor) {
        if xor.carry || xor.operand_mask != 0 {
            self.overflow = Some(xor);
        } else {
            self.overflow = None;
            self.resolve(OF, if xor.invert { OF } else { 0 });
        }
    }

    fn resolve(&mut self, mask: u32, values: u32) {
        self.set |= mask & values;
        self.cleared |= mask & !values;
    }

    fn preserve(&mut self, mask: u32, inputs: FlagInputs) {
        if let Some(prior) = inputs.prior {
            self.resolve(mask, prior);
        } else {
            self.from_prior = mask;
        }
    }

    fn product(&mut self, inputs: FlagInputs) {
        self.source = PRODUCT_SOURCE;
        match self.profile {
            CpuProfile::Ryzen3900X | CpuProfile::Ryzen7700X => {
                self.preserve(SF | ZF | AF | PF, inputs);
            }
            CpuProfile::Intel13900P
            | CpuProfile::Intel13900E
            | CpuProfile::XeonSilver4110
            | CpuProfile::Intel9600KFHypervisor => {
                let derived = SF
                    | PF
                    | if self.profile == CpuProfile::Intel13900E {
                        ZF
                    } else {
                        0
                    };
                self.cleared = (AF | ZF) & !derived;
                if let Some(product) = inputs.product {
                    let low = product & (u64::MAX >> (64 - self.width));
                    let mut flags = 0;
                    if low >> (self.width - 1) != 0 {
                        flags |= SF;
                    }
                    if low == 0 {
                        flags |= ZF;
                    }
                    if (low as u8).count_ones() & 1 == 0 {
                        flags |= PF;
                    }
                    self.resolve(derived, flags);
                } else {
                    self.from_product = derived;
                }
            }
            CpuProfile::Architectural => (),
        }
    }
}

fn rm(op: &Operand<'_>, width: u8) -> bool {
    match op {
        Operand::Reg(_) => register_with_high_byte(*op, width).is_some(),
        Operand::Mem(m) => m.width == u16::from(width),
        _ => false,
    }
}

// Keep the local measurements narrower than the external multi-model study.
// Check the effective operands as well as the opcode so edits cannot inherit
// a rule from stale source bytes.
fn local_sample(i: &Instruction<'_>) -> bool {
    if i.modifiers != 0 {
        return false;
    }
    let w = width(i);
    let reg = |n| Register::gpr(n, w).map(Register::operand).ok();
    match (forms::key(i.code), i.mnemonic, i.operands()) {
        (0xf6, "mul", [r]) => w == 8 && Some(*r) == reg(2),
        (0x1af, "imul", [a, b]) => {
            matches!(w, 16 | 32 | 64) && Some(*a) == reg(1) && Some(*b) == reg(2)
        }
        (0xd3, "shl", [dst, count]) if *count == Register::CL.operand() => {
            matches!(w, 16 | 32 | 64) && Some(*dst) == reg(2)
                || w == 16
                    && Register::gpr(8, 64).is_ok_and(|r| *dst == Operand::Mem(r.memory(0, 16)))
        }
        _ => false,
    }
}

// Only low-byte GPRs and 32/64-bit GPRs unless a rule also covers AH..BH.
fn register(op: Operand<'_>, width: u8) -> Option<u8> {
    if matches!(op, Operand::Reg(129..=132)) {
        return None;
    }
    register_with_high_byte(op, width)
}

// AH..BH share indices 0..3 with AL..BL. Both are unprefixed and both
// index-zero registers overlap the AX dividend of a byte division.
fn register_with_high_byte(op: Operand<'_>, width: u8) -> Option<u8> {
    let Operand::Reg(id) = op else { return None };
    let r = Register::from_id(id).ok()?;
    (id <= 132 && r.index() < 16 && r.bits() == u16::from(width)).then_some(r.index())
}

// For decoded legacy forms require the measured canonical prefix. Excludes
// for example F3 BSF/BSR aliases decoded under a feature-restricted profile.
// Constructed instructions carry only the effective opcode and operands.
fn canonical(i: &Instruction<'_>, dst: u8, src: u8) -> bool {
    let w = width(i);
    let rex = 0x40 | u8::from(w == 64) << 3 | (src >> 3) << 2 | dst >> 3;
    let prefixed = rex != 0x40 || (w == 8 && (dst >= 4 || src >= 4));
    let mut raw = i.bytes;
    if raw.is_empty() {
        return true;
    }
    if prefixed {
        let Some(rest) = raw.strip_prefix(&[rex]) else {
            return false;
        };
        raw = rest;
    }
    let key = forms::key(i.code);
    if key >= 256 {
        raw.starts_with(&[0x0f, key as u8])
    } else {
        raw.starts_with(&[key as u8])
    }
}

// libLISA covered these BMI forms with VEX.L=0. APX promotions and memory
// operands are outside this dataset. The Ryzen BEXTR parity expressions
// have additional terms. Do not extrapolate the simple result rule to them.
fn bmi(i: &Instruction<'_>, rule: &mut Refinement, ryzen: bool) -> Option<()> {
    let op = forms::key(i.code);
    let group = (i.code >> 10) & 15;
    let n = match (op, group, i.mnemonic) {
        (0x5f2, 0, "andn") | (0x5f5, 0, "bzhi") | (0x5f7, 0, "bextr") => 3,
        (0x5f3, 1, "blsr") | (0x5f3, 2, "blsmsk") | (0x5f3, 3, "blsi") => 2,
        _ => return None,
    };
    if rule.width == 8 || i.operands().len() != n {
        return None;
    }
    for &operand in i.operands() {
        register(operand, rule.width)?;
    }
    if !i.bytes.is_empty() {
        let [0xc4, map, fields, opcode, rm] = i.bytes else {
            return None;
        };
        if map & 0x5f != 0x42
            || (op == 0x5f3 && map & 0x80 == 0)
            || fields & 0x87 != u8::from(rule.width == 64) << 7
            || *opcode != op as u8
            || rm & 0xc0 != 0xc0
        {
            return None;
        }
    }
    if op == 0x5f7 {
        rule.cleared = SF;
        if ryzen {
            rule.set = AF;
        }
    }
    if !ryzen {
        rule.cleared |= AF | PF;
    } else if op != 0x5f7 {
        rule.cleared = AF;
        rule.from_result = PF;
    }
    Some(())
}

// The memory comparison covers just canonical [base] without a SIB or
// displacement. The base is a 64-bit register even for byte operations.
// Check the original ModRM for decoded records, since zero displacements
// and redundant SIB bytes disappear from the effective memory operand.
fn direct_memory(
    i: &Instruction<'_>,
    m: Memory,
    reg: Operand<'_>,
    group: u8,
    field: u8,
) -> Option<()> {
    let w = width(i);
    let base = register(Operand::Reg(m.base), 64)?;
    if matches!(base & 7, 4 | 5)
        || m.index != 0
        || m.scale > 1
        || m.target.is_some()
        || m.displacement != 0
        || m.width != w
    {
        return None;
    }
    let high = group == forms::NONE && matches!(reg, Operand::Reg(129..=132));
    let rex = 0x40 | u8::from(w == 64) << 3 | (field >> 3) << 2 | base >> 3;
    let need = rex != 0x40 || w == 8 && field >= 4;
    if high && need {
        return None;
    }
    if i.bytes.is_empty() {
        return Some(());
    }
    let mut raw = i.bytes;
    if need {
        raw = raw.strip_prefix(&[rex])?;
    }
    let op = forms::key(i.code);
    if op >= 0x100 {
        raw = raw.strip_prefix(&[0x0f])?;
    }
    let selector = if group != forms::NONE {
        group
    } else if high {
        field + 4
    } else {
        field & 7
    };
    raw = raw.strip_prefix(&[op as u8, selector << 3 | base & 7])?;
    let tail = i.operands().last()?;
    match tail {
        Operand::Imm(1) if matches!(op, 0xd0 | 0xd1) && raw.is_empty() => Some(()),
        Operand::Signed(v) if raw == [*v as u8] => Some(()),
        Operand::Imm(v) if raw == [*v as u8] => Some(()),
        Operand::Reg(_) | Operand::Mem(_) if raw.is_empty() => Some(()),
        _ => None,
    }
}

/// Canonical encodings cross-checked against complete model-specific
/// flag outputs in the pinned libLISA archive. A missing output is preserved,
/// a present output with a missing computation cannot establish a constant.
fn archive(i: &Instruction<'_>, inputs: FlagInputs, rule: &mut Refinement) -> Option<()> {
    if i.modifiers != 0 {
        return None;
    }
    let ryzen = match rule.profile {
        CpuProfile::Ryzen3900X | CpuProfile::Ryzen7700X => true,
        CpuProfile::Intel13900P | CpuProfile::Intel13900E | CpuProfile::XeonSilver4110 => false,
        _ => return None,
    };
    let w = rule.width;
    let op = forms::key(i.code);
    let group = ((i.code >> 10) & 15) as u8;
    rule.source = LIBLISA;
    if matches!(op, 0x5f2 | 0x5f3 | 0x5f5 | 0x5f7) {
        return bmi(i, rule, ryzen);
    }
    let key = (op, group, i.mnemonic);
    let operands = i.operands();
    // Bit scans and the register-destination ALU forms reverse the
    // register and r/m fields. Group extensions are fixed opcode bits.
    let reverse = matches!(op, 0x1bc | 0x1bd | 0x0a | 0x0b | 0x22 | 0x23 | 0x32 | 0x33);
    let rm = i.operands[usize::from(reverse)];
    let reg = i.operands[usize::from(!reverse)];
    let accumulator = matches!(op, 0x0c | 0x24 | 0x34 | 0xa8);
    let field = if group == forms::NONE && !accumulator {
        register_with_high_byte(reg, w)?
    } else {
        0
    };
    let memory = if let Operand::Mem(m) = rm {
        if accumulator {
            return None;
        }
        direct_memory(i, m, reg, group, field)?;
        true
    } else {
        let dst = if matches!(op, 0xf6 | 0x80) {
            register_with_high_byte(rm, w)?
        } else {
            register(rm, w)?
        };
        if !canonical(i, dst, field) {
            return None;
        }
        false
    };
    match (key, operands) {
        (
            (0x1a3, forms::NONE, "bt")
            | (0x1ab, forms::NONE, "bts")
            | (0x1b3, forms::NONE, "btr")
            | (0x1bb, forms::NONE, "btc"),
            [_, _],
        ) if w != 8 => {
            rule.preserve(OF | SF | AF | PF, inputs);
        }
        (
            (0x1ba, 4, "bt") | (0x1ba, 5, "bts") | (0x1ba, 6, "btr") | (0x1ba, 7, "btc"),
            [_, Operand::Imm(0..=255)],
        ) if w != 8 => {
            rule.preserve(OF | SF | AF | PF, inputs);
        }
        ((0x1bc, forms::NONE, "bsf") | (0x1bd, forms::NONE, "bsr"), [_, _])
            if w != 8 && rule.profile == CpuProfile::Ryzen3900X =>
        {
            rule.preserve(STATUS & !ZF, inputs);
        }
        (
            (0x1a4, forms::NONE, "shld") | (0x1ac, forms::NONE, "shrd"),
            [_, _, Operand::Imm(0..=255)],
        ) if w != 8 => {
            let count = shift_count(i, None)?;
            if count == 0 {
                return None;
            }
            if memory
                && op == 0x1ac
                && matches!(
                    rule.profile,
                    CpuProfile::Ryzen3900X | CpuProfile::XeonSilver4110
                )
                && count > 48
            {
                // These two SHRD m64 rows have no AF computation.
                return None;
            }
            if ryzen {
                rule.set = AF;
            } else {
                rule.cleared = AF;
            }
        }
        ((0xf6 | 0xf7, 6, "div") | (0xf6 | 0xf7, 7, "idiv"), [_]) => {
            // Only independent divisors. Ryzen 7700X DIV r64 has an
            // error marker. DIV m64 and IDIV r64 have separate clean rows.
            if (op == 0xf6) != (w == 8) {
                return None;
            }
            if !memory {
                let dst = register_with_high_byte(rm, w)?;
                if dst == 0
                    || w != 8 && dst == 2
                    || rule.profile == CpuProfile::Ryzen7700X && w == 64 && group == 6
                {
                    return None;
                }
            }
            if ryzen {
                rule.set = AF;
                rule.cleared = PF | ZF | SF;
                rule.preserve(CF | OF, inputs);
            } else {
                rule.preserve(STATUS, inputs);
            }
        }
        (
            (0x0c, forms::NONE, "or")
            | (0x24, forms::NONE, "and")
            | (0x34, forms::NONE, "xor")
            | (0xa8, forms::NONE, "test"),
            [_, Operand::Imm(0..=255)],
        ) if w == 8 && rm == Register::AL.operand() => rule.cleared = AF,
        (
            (0x80, 1, "or") | (0x80, 4, "and") | (0x80, 6, "xor") | (0xf6, 0, "test"),
            [_, Operand::Imm(0..=255)],
        ) if w == 8 => rule.cleared = AF,
        (
            (0x83, 1, "or") | (0x83, 4, "and") | (0x83, 6, "xor"),
            [_, Operand::Signed(-128..=127)],
        ) if w != 8 => rule.cleared = AF,
        (
            (0x08..=0x0b, forms::NONE, "or")
            | (0x20..=0x23, forms::NONE, "and")
            | (0x30..=0x33, forms::NONE, "xor")
            | (0x84 | 0x85, forms::NONE, "test"),
            [_, _],
        ) if memory && (op & 1 == 0) == (w == 8) => {
            if rule.profile == CpuProfile::Ryzen7700X && w == 64 && op == 0x09 {
                return None;
            }
            rule.cleared = AF;
        }
        _ => return None,
    }
    Some(())
}

// D0/D1 (one) and D2/D3 (CL) have their own rows. Restrict the /6
// alias to canonical evidence. A failed CL synthesis must not pick up a
// constant from the general shift rule, even with a redundant prefix.
fn register_shift(i: &Instruction<'_>, group: u32, rule: &mut Refinement) -> Option<()> {
    let w = rule.width;
    let dst = register_with_high_byte(i.operands[0], w)?;
    let op = forms::key(i.code);
    if (op & 1 == 0) != (w == 8) {
        return None;
    }
    if op <= 0xd1 {
        if i.operands[1] != Operand::Imm(1) {
            return None;
        }
    } else {
        if i.operands[1] != Register::CL.operand() {
            return None;
        }
        let gap = match rule.profile {
            CpuProfile::Ryzen7700X => match w {
                32 => group == 5 && dst == 1 || group == 7 && dst >= 8,
                64 => group == 7 || dst == 1,
                _ => false,
            },
            CpuProfile::XeonSilver4110 => match w {
                // AL..BL lack a computation for SHL and its alias.
                // The separate high-byte rows do have one.
                8 => matches!(group, 4 | 6) && matches!(i.operands[0], Operand::Reg(1..=4)),
                32 => dst != 1 && (matches!(group, 4 | 6) || group == 5 && dst < 8),
                64 => group == 5 && dst != 1 || matches!(group, 4 | 6) && dst == 1,
                _ => false,
            },
            _ => false,
        };
        if gap {
            return None;
        }
    }
    if i.modifiers == 0 && canonical(i, dst, 0) {
        rule.source = LIBLISA;
    } else if group == 6 {
        return None;
    }
    Some(())
}

// The direct memory subset has its own CL rows. Keep missing computations
// separate from register rows and from the constant-count instructions.
fn memory_shift(i: &Instruction<'_>, m: Memory, group: u32, rule: &mut Refinement) -> Option<()> {
    let op = forms::key(i.code);
    let count = i.operands[1];
    let direct = direct_memory(i, m, count, group as u8, 0).is_some();
    match (op, count) {
        (0xd0 | 0xd1, Operand::Imm(1)) => (),
        (0xd2 | 0xd3, cl) if cl == Register::CL.operand() => {
            if direct {
                let extended = register(Operand::Reg(m.base), 64)? >= 8;
                let gap = match rule.profile {
                    CpuProfile::Ryzen7700X => match rule.width {
                        8 => group == 7 && !extended || group == 5 && extended,
                        64 => matches!(group, 4 | 6),
                        _ => false,
                    },
                    CpuProfile::XeonSilver4110 => match rule.width {
                        8 => group != 7 && extended,
                        32 => {
                            matches!(group, 4 | 6)
                                || group == 7 && !extended
                                || group == 5 && extended
                        }
                        64 => group != 5,
                        _ => false,
                    },
                    _ => false,
                };
                if gap {
                    return None;
                }
            }
        }
        _ => return None,
    }
    if i.modifiers == 0 && direct {
        rule.source = LIBLISA;
    } else if group == 6 {
        return None;
    }
    Some(())
}

// The archive covers every nonzero masked immediate for C0/C1
// shifts, including the /6 alias. Return the extra cleared bits beyond AF,
// or None for a form outside the comparison.
fn immediate_shift(i: &Instruction<'_>, group: u32, rule: &Refinement) -> Option<u32> {
    if i.modifiers != 0
        || !matches!(
            (forms::key(i.code), rule.width),
            (0xc0, 8) | (0xc1, 32 | 64)
        )
    {
        return None;
    }
    match i.operands[0] {
        Operand::Mem(m) => direct_memory(i, m, i.operands[1], group as u8, 0)?,
        dst if canonical(i, register_with_high_byte(dst, rule.width)?, 0) => (),
        _ => return None,
    }
    let count = shift_count(i, None)?;
    let extra = matches!(
        rule.profile,
        CpuProfile::Ryzen3900X | CpuProfile::Ryzen7700X | CpuProfile::Intel13900E
    );
    Some(match group {
        7 if count > 1 => OF,
        // At exactly eight shifts the archive has no constant carry.
        4..=6 if extra && count > rule.width => CF | OF,
        5 if extra && count > 1 => OF,
        _ => 0,
    })
}

// The archive covers canonical byte, dword and qword registers with
// immediate or CL counts. Constructed instructions can retain overrides
// even when there are no source bytes to check in canonical().
fn register_rotate(
    i: &Instruction<'_>,
    group: u32,
    rule: &mut Refinement,
    inputs: FlagInputs,
) -> Option<()> {
    let w = rule.width;
    let dst = register_with_high_byte(i.operands[0], w)?;
    if i.modifiers != 0
        || !canonical(i, dst, 0)
        || rule.profile == CpuProfile::Intel9600KFHypervisor
    {
        return None;
    }
    let variable = i.operands[1] == Register::CL.operand();
    let count = shift_count(i, inputs.cl)?;
    if count <= 1 {
        return None;
    }
    let low = register(i.operands[0], w);
    if variable {
        // Missing RCX rows and the incomplete RCR r64,CL row on the
        // 7700X must remain distinct. RCR RCX,CL has a complete row.
        if rule.profile == CpuProfile::Ryzen7700X && w == 64 && (dst == 1) != (group == 3)
            || rule.profile == CpuProfile::Intel13900E
                && group == 3
                && w == 8
                && matches!(low, Some(0..=3))
        {
            return None;
        }
    }
    rule.source = LIBLISA;
    let through_carry = group >= 2;
    let first = matches!(
        rule.profile,
        CpuProfile::Intel13900P | CpuProfile::XeonSilver4110
    );
    if first && !through_carry && !variable {
        // These synthesis rows leave the incoming OF untouched.
        rule.preserve(OF, inputs);
        return Some(());
    }

    // CF follows the sign bit in the RCL/RCR ring. Left rotations sample
    // the new sign and carry, right rotations the two most significant bits.
    // Two models sample the first step for CL counts and carry rotations.
    let len = w + u8::from(through_carry);
    let steps = if first { 1 } else { count % len };
    let left = group & 1 == 0;
    let offset = if left { len - steps } else { steps };
    let high = (w - 1 + offset) % len;
    let other = (if left { w } else { w - 2 } + offset) % len;
    let mask = |bit| if bit < w { 1u64 << bit } else { 0 };
    let mut operand_mask = mask(high) | mask(other);
    let mut invert = false;
    if variable && low == Some(1) {
        // CL, ECX and RCX share the count byte. CH does not.
        invert = ((operand_mask as u8 & inputs.cl?).count_ones() & 1) != 0;
        operand_mask &= !0xff;
    }
    rule.overflow_xor(OverflowXor {
        operand_mask,
        carry: high == w || other == w,
        invert,
    });
    if let Some(prior) = inputs.prior {
        *rule = rule.with_carry(prior & CF != 0);
    }
    Some(())
}

fn observation(
    i: &Instruction<'_>,
    profile: CpuProfile,
    inputs: FlagInputs,
    undefined: u32,
) -> Option<Refinement> {
    if profile == CpuProfile::Architectural
        || !i.available
        || i.profile.target != Target::X86
        || i.profile.mode != 64
        || i.modifiers & !(ADDR_OVERRIDE | SEGMENT_MASK) != 0
        || undefined == 0
    {
        return None;
    }
    let local = profile == CpuProfile::Intel9600KFHypervisor;
    let covered = if local {
        local_sample(i)
    } else {
        matches!(width(i), 8 | 32 | 64)
    };
    if !covered {
        return None;
    }
    let mut rule = Refinement {
        profile,
        guard: Guard::Always,
        width: width(i) as u8,
        set: 0,
        cleared: 0,
        from_prior: 0,
        from_product: 0,
        from_result: 0,
        overflow: None,
        source: SHIFT_SOURCE,
    };
    let w = rule.width;
    let group = (i.code >> 10) & 15;
    match (forms::key(i.code), i.mnemonic, i.operands()) {
        (op, name, [Operand::Reg(_), count])
            if (matches!((op, w), (0xc0, 8) | (0xc1, 32 | 64))
                && matches!(count, Operand::Imm(0..=255))
                || matches!((op, w), (0xd2, 8) | (0xd3, 32 | 64))
                    && *count == Register::CL.operand())
                && matches!(
                    (group, name),
                    (0, "rol") | (1, "ror") | (2, "rcl") | (3, "rcr")
                ) =>
        {
            register_rotate(i, group, &mut rule, inputs)?;
        }
        (0xc0 | 0xc1 | 0xd0..=0xd3, name, [dst, count])
            if matches!(
                (group, name),
                (4, "shl") | (5, "shr") | (6, "sal") | (7, "sar")
            ) && rm(dst, w)
                && (matches!(count, Operand::Imm(0..=255)) || *count == Register::CL.operand()) =>
        {
            if shift_count(i, inputs.cl).is_none() {
                rule.guard = Guard::NonzeroCl {
                    mask: if w == 64 { 63 } else { 31 },
                };
            }
            if matches!(profile, CpuProfile::Ryzen3900X | CpuProfile::Ryzen7700X) {
                rule.set = AF;
            } else {
                rule.cleared = AF;
            }
            if let Some(extra) = immediate_shift(i, group, &rule) {
                rule.source = LIBLISA;
                rule.cleared |= extra;
            } else if matches!(forms::key(i.code), 0xd0..=0xd3) {
                match *dst {
                    Operand::Reg(_) => register_shift(i, group, &mut rule)?,
                    Operand::Mem(m) => memory_shift(i, m, group, &mut rule)?,
                    _ => return None,
                }
            } else if group == 6 {
                return None;
            }
        }
        (0xf6 | 0xf7, "mul" | "imul", [src]) if matches!(group, 4 | 5) && rm(src, w) => {
            rule.product(inputs)
        }
        (0x1af, "imul", [dst @ Operand::Reg(_), src]) if w != 8 && rm(dst, w) && rm(src, w) => {
            rule.product(inputs)
        }
        (
            0x69 | 0x6b,
            "imul",
            [
                dst @ Operand::Reg(_),
                src,
                Operand::Signed(_) | Operand::Imm(_),
            ],
        ) if w != 8 && rm(dst, w) && rm(src, w) => rule.product(inputs),
        (
            op @ (0x08..=0x0b | 0x20..=0x23 | 0x30..=0x33 | 0x84 | 0x85),
            "and" | "or" | "xor" | "test",
            [a @ Operand::Reg(_), b @ Operand::Reg(_)],
        ) if rm(a, w) && rm(b, w) => {
            if profile == CpuProfile::Ryzen7700X && w == 64 && op == 0x0b {
                return None;
            }
            let (rm, reg) = if matches!(op, 0x0a | 0x0b | 0x22 | 0x23 | 0x32 | 0x33) {
                (*b, *a)
            } else {
                (*a, *b)
            };
            rule.source = if i.modifiers == 0
                && canonical(
                    i,
                    register_with_high_byte(rm, w)?,
                    register_with_high_byte(reg, w)?,
                ) {
                LIBLISA
            } else {
                LOGIC_SOURCE
            };
            rule.cleared = AF;
        }
        _ => archive(i, inputs, &mut rule)?,
    }
    if local {
        rule.source = "coverage/x86-9600kf.md";
    }
    let observed = rule.set
        | rule.cleared
        | rule.from_prior
        | rule.from_product
        | rule.from_result
        | if rule.overflow.is_some() { OF } else { 0 };
    (observed != 0 && observed & !undefined == 0).then_some(rule)
}

/// Return the architecture and, separately, any measured rule for this model
/// and form. Concrete inputs never change the architectural undefined mask.
pub fn flags_with(i: &Instruction<'_>, profile: CpuProfile, inputs: FlagInputs) -> ProfiledFlags {
    let architectural = flags(i, inputs.cl);
    ProfiledFlags {
        architectural,
        observation: observation(i, profile, inputs, architectural.effects.undefined),
    }
}

/// A missing CL keeps the shift guard. A masked zero count has no observation.
pub fn flags_for(i: &Instruction<'_>, profile: CpuProfile, cl: Option<u8>) -> ProfiledFlags {
    flags_with(
        i,
        profile,
        FlagInputs {
            cl,
            ..Default::default()
        },
    )
}
