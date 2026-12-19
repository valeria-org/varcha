//! Masks use architectural RFLAGS bit positions. Explicit operand accesses use index bits.
use super::*;

/// Carry flag, RFLAGS bit 0.
pub const CF: u32 = 1;
/// Parity flag, RFLAGS bit 2.
pub const PF: u32 = 1 << 2;
/// Auxiliary carry flag, RFLAGS bit 4.
pub const AF: u32 = 1 << 4;
/// Zero flag, RFLAGS bit 6.
pub const ZF: u32 = 1 << 6;
/// Sign flag, RFLAGS bit 7.
pub const SF: u32 = 1 << 7;
/// Interrupt enable flag, RFLAGS bit 9.
pub const IF: u32 = 1 << 9;
/// Direction flag, RFLAGS bit 10.
pub const DF: u32 = 1 << 10;
/// Overflow flag, RFLAGS bit 11.
pub const OF: u32 = 1 << 11;
/// Alignment check flag, RFLAGS bit 18.
pub const AC: u32 = 1 << 18;
/// The six status flags: CF, PF, AF, ZF, SF and OF.
pub const STATUS: u32 = CF | PF | AF | ZF | SF | OF;

/// The status flags read by condition code `cc`, the low four bits of a Jcc,
/// SETcc or CMOVcc opcode. Higher bits are ignored.
pub fn condition_reads(cc: u8) -> u32 {
    [OF, CF, ZF, CF | ZF, SF, PF, SF | OF, SF | OF | ZF][((cc & 15) / 2) as usize]
}
pub(super) fn shift_count(i: &Instruction<'_>, cl: Option<u8>) -> Option<u8> {
    count_of(i.code, i.operands().last().copied(), cl)
}
/// [shift_count] for form `code` whose last explicit operand is `last`.
pub(crate) fn count_of(code: u32, last: Option<Operand<'_>>, cl: Option<u8>) -> Option<u8> {
    let bits = width_of(code);
    let count = match last? {
        Operand::Reg(_) => cl?,
        Operand::Imm(n) => n as u8,
        _ => return None,
    } & if bits == 64 { 63 } else { 31 };
    // On RCL/RCR an entire carry ring leaves the flags unchanged. For
    // nonzero rotations Intel tests the masked count, before the ring
    // modulus, to determine whether OF is defined (e.g. RCL AL,10).
    if matches!((code >> 10) & 15, 2 | 3)
        && matches!(bits, 8 | 16)
        && count.is_multiple_of(bits as u8 + 1)
    {
        return Some(0);
    }
    Some(count)
}
/// Operand width in bits of the instruction's form, as encoded in its form ID.
pub fn width(i: &Instruction<'_>) -> u16 {
    width_of(i.code)
}
/// Operand width in bits of form `code`, as [width].
#[inline(always)]
pub(crate) const fn width_of(code: u32) -> u16 {
    const BITS: [u16; 16] = {
        let mut t = [0u16; 16];
        let mut tag = 0;
        while tag < 16 {
            t[tag] = forms::from_size_tag(tag as u8) as u16 * 8;
            tag += 1;
        }
        t
    };
    BITS[((code >> 14) & 15) as usize]
}

/// The effects describe possible updates. Count, privilege and system
/// controls can leave some of those flags untouched on successful execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FlagInfo {
    /// The flag and operand effects, as [analyze] returns them.
    pub effects: Effects,
    /// Flags with both a possible update and a path retaining the old value.
    pub may_preserve: u32,
    /// Possible changes excluding the modeled preservation paths.
    pub definitely_overwritten: u32,
}

/// The flag effects of `i` with the flags that a modeled path can leave unchanged.
/// `cl` is the CL value when known. Without it, shifts by CL count every changed
/// flag as possibly preserved. Repeated string comparisons, POPF, IRET, CLI, STI,
/// software interrupts and 64-bit SYSCALL also have preserving paths.
pub fn flags(i: &Instruction<'_>, cl: Option<u8>) -> FlagInfo {
    let effects = analyze(i, cl);
    let changed = effects.written | effects.set | effects.cleared | effects.undefined;
    let op = forms::key(i.code);
    let may_preserve = match op {
        0xd2 | 0xd3 | 0x1a5 | 0x1ad | 0x4a5 | 0x4ad if cl.is_none() => changed,
        _ if strings::comparing(op) && i.modifiers & (HINT_F2 | HINT_F3) != 0 => changed,
        // POPF and IRET can leave IF unchanged according to CPL and IOPL.
        // CLI and STI can update VIF instead of IF under PVI or VME.
        0x9d | 0xcf | 0xfa | 0xfb => IF,
        // A trap gate keeps IF, protected-mode delivery keeps AC and INTO
        // traps only with OF set.
        0xcc..=0xce | 0xf1 => changed,
        // SYSCALL in 64-bit mode clears just the tracked flags selected by
        // IA32_FMASK / SFMASK. A zero mask preserves every tracked flag.
        0x105 if i.profile.mode == 64 => changed,
        _ => 0,
    };
    FlagInfo {
        effects,
        may_preserve,
        definitely_overwritten: changed & !may_preserve,
    }
}

fn equal_registers(i: &Instruction<'_>, first: usize) -> bool {
    matches!((&i.operands[first], &i.operands[first + 1]),
             (Operand::Reg(a), Operand::Reg(b)) if a == b)
}

// For the primary ALU opcodes bits 5:3 have the same meaning as ModRM.reg
// in group 1. TEST shares the logical flag behavior but never writes data.
fn alu(i: &Instruction<'_>, e: &mut Effects, group: u8, test: bool) {
    if test || group == 7 {
        e.writes = 0;
    }
    let first = usize::from(i.modifiers & NDD != 0);
    match group {
        1 | 4 | 6 => {
            // OR, AND, XOR
            e.cleared = CF | OF;
            e.undefined = AF;
            if group == 6 && equal_registers(i, first) {
                e.reads = 0;
                e.cleared |= SF;
                e.set = ZF | PF;
            } else {
                e.written = SF | ZF | PF;
            }
        }
        5 | 7 if equal_registers(i, first) => {
            // SUB, CMP
            if group == 5 {
                e.reads = 0;
            }
            e.cleared = SF | OF | AF | CF;
            e.set = PF | ZF;
        }
        _ => {
            if matches!(group, 2 | 3) {
                // ADC, SBB
                e.read = CF;
            }
            e.written = STATUS;
        }
    }
}

// MUL, IMUL and IMULZU. One operand implies the accumulator.
fn product(e: &mut Effects, n: usize) {
    if n == 1 {
        e.writes = 0
    }
    if n == 3 {
        e.reads = 6
    }
    e.written = CF | OF;
    e.undefined = STATUS & !(CF | OF)
}

// Group 2 has rotates in /0–3, shifts in /4–7, and SAR at /7.
fn shift(i: &Instruction<'_>, cl: Option<u8>, g: u8, e: &mut Effects) {
    shift_by(shift_count(i, cl), width(i), g, e)
}

/// [shift] with the count of [shift_count] and the operand width in bits.
pub(crate) fn shift_by(count: Option<u8>, bits: u16, g: u8, e: &mut Effects) {
    if count != Some(0) {
        if matches!(g, 2 | 3) {
            e.read = CF
        }
        if g >= 4 {
            e.written = PF | ZF | SF;
            e.undefined = AF
        }
        if matches!(g, 4..=6) && count.map_or_else(|| bits < 32, |c| u16::from(c) >= bits) {
            e.undefined |= CF
        }
        if matches!(count, Some(1) | None) {
            if g == 7 {
                e.cleared |= OF
            } else {
                e.written |= OF
            }
        }
        if count != Some(1) {
            e.undefined |= OF
        }
        if e.undefined & CF == 0 || count.is_none() {
            e.written |= CF
        }
    }
}

/// Recompute explicit accesses and flag summaries after editing operands.
/// The normalized opcode and group select the operation. Operand-dependent
/// facts (including zero idioms and shift counts) use the current operands.
pub fn analyze(i: &Instruction<'_>, cl: Option<u8>) -> Effects {
    match fast::analyze(i, cl) {
        Some(e) => e,
        None => general(i, cl),
    }
}

/// The complete rules. [fast::analyze] repeats them for common forms.
pub(super) fn general(i: &Instruction<'_>, cl: Option<u8>) -> Effects {
    let op = forms::key(i.code);
    if strings::opcode(op) {
        return strings::effects(op);
    }
    let g = ((i.code >> 10) & 15) as u8;
    if op >= 0x100 {
        if op == historical::KEY {
            return historical::effects(i);
        }
        if knc::contains(op) {
            return knc::effects(i);
        }
        if let Some(kind) = descriptor_op(i) {
            return descriptor::effects(kind);
        }
        if system::contains(op) {
            return system::effects(op, i.profile.mode);
        }
        if op == cyrix::OP {
            return cyrix::effects(i);
        }
        if op == d3now::ESCAPE {
            return d3now::effects(i);
        }
        if op == d3now::FEMMS || padlock::opcode(op) {
            return Effects::default();
        }
        if ace::lookup(op, g).is_some() {
            return ace::effects(i, op, g);
        }
        if state::contains(op, g) {
            return state::effects(i);
        }
        if fixed01::contains(op, g) {
            return fixed01::effects(i);
        }
        if simd0f::contains(op, g, ((i.code >> 14) & 15) as u8) {
            return simd0f::effects(i, op, g);
        }
        if mmx::contains(op, g, ((i.code >> 14) & 15) as u8) {
            return mmx::effects(i, op, g);
        }
        if op >= 0x300 {
            if amx::contains(op) {
                return amx::effects(i, op, g);
            }
            if xop::contains(op) {
                return xop::effects(i, op, g);
            }
            if map1::contains(op) {
                return map1::effects(i);
            }
            if map2::contains(op, g) {
                return map2::effects(i);
            }
            if matches!((op, g), (0x32e | 0x32f, 10 | 15) | (0xe2e | 0xe2f, 2)) {
                return avx10::comparison();
            }
            if map56::contains(op) {
                return map56::effects(i);
            }
            if map3a::contains(op) {
                return map3a::effects(i);
            }
            if map38::contains(op) {
                if let Some(kind) = key_locker_op(i) {
                    return keylocker::effects(kind);
                }
                return map38::effects(i);
            }
        }
    }
    if x87::is_opcode(op) {
        return x87::effects(i);
    }
    if i.modifiers & EVEX != 0
        && let Some((cc, dfv)) = conditional_compare(i)
    {
        return conditional::effects(i, cc, dfv, None);
    }
    let n = i.operands().len();
    let all = (1u8 << n) - 1;
    let mut e = Effects {
        reads: all & !u8::from(i.modifiers & NDD != 0),
        writes: all & 1,
        ..Effects::default()
    };
    match (op, g) {
        (0xc6 | 0xc7, 7) => e.writes = 0,
        (0x101, 2) if (i.code >> 27) & 7 == 6 => {
            e.written = ZF;
            e.cleared = STATUS & !ZF;
        }
        (0x27 | 0x2f, _) => {
            e.read = AF | CF;
            e.written = STATUS & !OF;
            e.undefined = OF;
        }
        (0x37 | 0x3f, _) => {
            e.read = AF;
            e.written = AF | CF;
            e.undefined = STATUS & !(AF | CF);
        }
        (0x8c | 0x8e, _) => e.reads = 2,
        (0x06 | 0x0e | 0x16 | 0x1e | 0x1a0 | 0x1a8, _) => e.writes = 0,
        (0x07 | 0x0f | 0x17 | 0x1f | 0x1a1 | 0x1a9, _) => e.reads = 0,
        (0..=0x3d, _) => alu(i, &mut e, (op >> 3) as u8, false),
        (0xe4 | 0xe5 | 0xec | 0xed, _) => e.reads = 2,
        (0xcc..=0xce | 0xf1, _) => {
            // INT3, INT n, INTO and INT1 push the flags image. Delivery
            // through an interrupt gate clears IF, and in real-address
            // mode also AC (SDM INT n). TF, NT, RF and VM, which these
            // masks do not track, are cleared as well. INTO reads OF.
            e.writes = 0;
            e.read = STATUS | IF | DF | AC;
            e.cleared = IF | if i.profile.mode == 16 { AC } else { 0 };
        }
        (0x9c, _) => e.read = STATUS | IF | DF | if width(i) > 16 { AC } else { 0 },
        (0x9d | 0xcf, _) => e.written = STATUS | IF | DF | if width(i) > 16 { AC } else { 0 },
        (0x80..=0x83, _) => alu(i, &mut e, g, false),
        (0x84 | 0x85 | 0xa8 | 0xa9, _) | (0xf6 | 0xf7, 0 | 1) => alu(i, &mut e, 4, true),
        (0x440..=0x44f, _) => {
            e.read = condition_reads(op as u8);
            e.reads &= !1;
        }
        (0x466, 1 | 2) => {
            // ADCX, ADOX
            e.read = if g == 1 { CF } else { OF };
            e.written = e.read;
        }
        (0x4f0 | 0x4f1, 0) => {}             // CRC32
        (0x4fc, _) => {} // RAO-INT reads and writes memory without changing flags
        (0x541..=0x54b, _) => e.reads &= !1, // mask arithmetic, logic and unpack
        (0x590..=0x593, _) => e.reads = 2, // KMOV
        (0x598 | 0x599, _) => {
            // KORTEST and KTEST set CF and ZF from their two sources.
            e.writes = 0;
            e.written = CF | ZF;
            e.cleared = STATUS & !(CF | ZF);
        }
        (0x5e0..=0x5ef, _) => {
            // CMPccXADD
            e.writes = 3;
            e.written = STATUS;
        }
        (0x5f7, 0) => {
            // BEXTR
            e.reads = 6;
            e.written = ZF;
            e.cleared = CF | OF;
            e.undefined = SF | AF | PF;
        }
        (0x5f2 | 0x5f3, _) | (0x5f5, 0) => {
            // ANDN, BLS*, BZHI
            e.reads &= !1;
            e.written = SF;
            e.cleared = OF;
            e.undefined = AF | PF;
            if op == 0x5f2 {
                e.cleared |= CF;
            } else {
                e.written |= CF;
            }
            if op == 0x5f3 && g == 2 {
                e.cleared |= ZF;
            } else {
                e.written |= ZF;
            }
        }
        (0x5f6, _) => {
            // MULX
            e.reads = 4;
            e.writes = 3;
        }
        (0x5f0 | 0x5f5 | 0x5f7, _) => e.reads = 6, // RORX, PDEP, PEXT, variable shifts
        (0x460 | 0x461 | 0x465 | 0x466 | 0x48a | 0x48b | 0x4f9, _) => e.reads = 2, // MOV*, WRSS*, WRUSS*
        (0x4f8, 1) | (0x4f2, 2) => e.writes = 0, // MOVDIR64B, INVPCID
        (msr::REG | msr::USER | msr::SYSTEM, msr::READ) => e.reads = 2,
        (msr::REG | msr::USER | msr::SYSTEM, msr::WRITE) => e.writes = 0,
        (0x4f0 | 0x4f1, 2) => {
            // INVEPT, INVVPID
            e.writes = 0;
            e.written = CF | ZF;
            e.cleared = STATUS & !(CF | ZF);
        }
        (0x4f8, 2 | 3) => {
            // ENQCMD, ENQCMDS
            e.writes = 0;
            e.written = ZF;
            e.cleared = STATUS & !ZF;
        }
        (0x200..=0x3ff, pp) if vector::is_vector(op) => {
            if matches!(op as u8, 0x2e | 0x2f) {
                e.writes = 0;
                e.written = CF | PF | ZF;
                e.cleared = OF | SF | AF;
            } else if matches!(
                op as u8,
                0x57 | 0xd8 | 0xd9 | 0xe8 | 0xe9 | 0xef | 0xf8..=0xfb
            ) && equal_registers(i, usize::from(op >= 0x300))
            {
                // Equal integer subtract inputs (including saturated forms)
                // and equal XOR inputs produce zero. Only a merging mask
                // still depends on the old destination. Exclude FP SUB.
                e.reads = u8::from(i.modifiers & MASK != 0 && i.modifiers & ZEROING == 0);
            } else if matches!(op, 0x210 | 0x211)
                && pp >= 2
                && matches!(
                    (i.operands[0], i.operands[1]),
                    (Operand::Reg(_), Operand::Reg(_))
                )
            {
                // Legacy scalar register moves retain the old upper lanes.
            } else if op & 0x100 != 0
                || matches!(op as u8, 0x10 | 0x11 | 0x28 | 0x29 | 0x6f | 0x70 | 0x7f)
                || matches!(op as u8, 0x5b | 0xe6)
                || (matches!(op as u8, 0x51..=0x53 | 0x5a) && pp < 2)
            {
                e.reads &= !1;
                // A merging writemask preserves inactive destination lanes.
                // A masked store suppresses lanes without reading the memory.
                if i.modifiers & MASK != 0
                    && i.modifiers & ZEROING == 0
                    && !evex::mask_result(op as u8)
                    && matches!(i.operands[0], Operand::Reg(_))
                {
                    e.reads |= 1;
                }
            }
        }
        (forms::POP_COUNT | 0x488, _) => {
            e.reads = 2;
            e.written = ZF;
            e.cleared = STATUS & !ZF
        }
        (forms::TRAILING | forms::LEADING | 0x4f4 | 0x4f5, _) => {
            e.reads = 2;
            e.written = CF | ZF;
            e.undefined = STATUS & !(CF | ZF)
        }
        // LEA keeps its base and index in the address expression but
        // does not access the memory contents.
        (0x8d, _) => e.reads = 0,
        // MOV, sign/zero extension, LDS and LES
        (
            0x63
            | 0x88..=0x8b
            | 0xa0..=0xa3
            | 0xb0
            | 0xb8
            | 0xc4..=0xc7
            | 0x1b6
            | 0x1b7
            | 0x1be
            | 0x1bf,
            _,
        ) => e.reads &= !1,
        (0x58 | 0x8f, _) => {
            // POP, POPP, POP2, POP2P
            e.reads = 0;
            e.writes = all;
        }
        (forms::ARPL | 0x1c7, _) => e.written = ZF, // ARPL, CMPXCHG8B/16B
        (0x86 | 0x87 | forms::XCHG_ACC, _) => e.writes = 3,
        (0xd6, _) if i.code & (1 << 27) == 0 => e.read = CF, // SALC
        (0xf6 | 0xf7, 3) | (0x1b0 | 0x1b1, _) => e.written = STATUS, // NEG, CMPXCHG
        (0x1c0 | 0x1c1, _) => {
            // XADD
            e.writes = 3;
            e.written = STATUS;
        }
        (0x40 | 0x48, _) | (0xfe | 0xff, 0 | 1) => e.written = STATUS & !CF, // INC, DEC
        (0xf6 | 0xf7, 2) | (0x1c8, _) => {}                                  // NOT, BSWAP
        (0x69 | 0x6b | 0x1af | 0x4af, _) | (0xf6 | 0xf7, 4 | 5) => product(&mut e, n),
        (0xf6 | 0xf7, 6 | 7) => {
            // DIV, IDIV
            e.writes = 0;
            e.undefined = STATUS
        }
        (0x1bc | 0x1bd, _) => {
            // BSF, BSR
            e.reads = 2;
            e.written = ZF;
            e.undefined = STATUS & !ZF
        }
        (0x1a3 | 0x1ab | 0x1b3 | 0x1ba | 0x1bb, _) => {
            if op == 0x1a3 || op == 0x1ba && g == 4 {
                // BT
                e.writes = 0
            }
            e.written = CF;
            e.undefined = OF | SF | AF | PF;
        }
        (0x1a4 | 0x1a5 | 0x1ac | 0x1ad | 0x424 | 0x42c | 0x4a5 | 0x4ad, _) => {
            let count = shift_count(i, cl);
            if count != Some(0) {
                if count.is_some_and(|n| u16::from(n) > width(i)) {
                    e.undefined = STATUS;
                } else {
                    e.written = CF | PF | ZF | SF;
                    e.undefined = AF;
                    if count == Some(1) || count.is_none() {
                        e.written |= OF;
                    }
                    if count != Some(1) {
                        e.undefined |= OF;
                    }
                    if count.is_none() && width(i) == 16 {
                        e.undefined = STATUS;
                    }
                }
            }
            // A masked count of zero leaves the flags unchanged (SDM
            // SHLD/SHRD), but the destination is still written: on the Core
            // Ultra 7 265 a 32-bit register loses bits 63:32 in 64-bit mode
            // and a read-only memory destination faults, as for a count of
            // one (tools/check_shld_zero.rs, EFFECTS.md).
        }
        (0xc0 | 0xc1 | 0xd0..=0xd3, _) => shift(i, cl, g, &mut e),
        (0xd4 | 0xd5, _) => {
            // AAM, AAD
            e.writes = 0;
            e.written = PF | ZF | SF;
            e.undefined = OF | AF | CF
        }
        (0xf8, _) => e.cleared = CF,
        (0x9e, _) => e.written = STATUS & !OF,
        (0x9f, _) => e.read = STATUS & !OF,
        (0xf9, _) => e.set = CF,
        (0xf5, _) => {
            e.read = CF;
            e.written = CF
        }
        (0xfc, _) => e.cleared = DF,
        (0xfd, _) => e.set = DF,
        (0xfa, _) => e.cleared = IF,
        (0xfb, _) => e.set = IF,
        (0xe0 | 0xe1, _) => {
            // LOOPNE, LOOPE
            e.writes = 0;
            e.read = ZF
        }
        (0x11a | 0x11b, _) if let Some(k) = mpx::kind(op, g) => return mpx::effects(k, i),
        _ if hints::opcode(op) => {
            e.reads = 0;
            e.writes = u8::from(op == 0x11e && g == 1 && i.profile.options & CET_SS != 0);
        }
        (0x90, _) => {
            e.reads = 0;
            e.writes = 0
        }
        (0x70..=0x7f | 0x180..=0x18f | 0x140..=0x14f | 0x190..=0x19f, _) => {
            e.read = condition_reads(op as u8);
            if matches!(op, 0x190..=0x19f) {
                e.reads = 0
            }
            if i.flow == Flow::Conditional {
                e.writes = 0
            }
        }
        _ => e.writes = 0,
    }
    if i.modifiers & NF != 0 {
        e.written = 0;
        e.cleared = 0;
        e.set = 0;
        e.undefined = 0
    }
    e
}

impl Condition {
    /// Every condition in encoding order, so `ALL[cc]` is the condition with code `cc`.
    pub const ALL: [Condition; 16] = [
        Self::O,
        Self::No,
        Self::B,
        Self::Ae,
        Self::E,
        Self::Ne,
        Self::Be,
        Self::A,
        Self::S,
        Self::Ns,
        Self::P,
        Self::Np,
        Self::L,
        Self::Ge,
        Self::Le,
        Self::G,
    ];
    /// The opposite condition, which differs in the lowest code bit.
    pub fn inverse(self) -> Self {
        Self::ALL[(self as usize) ^ 1]
    }
    /// Evaluate only the required status flags. Count-register branches have no Condition.
    pub fn test(self, rflags: u32) -> bool {
        let sf = rflags & SF != 0;
        let of = rflags & OF != 0;
        let zf = rflags & ZF != 0;
        let positive = match (self as u8) >> 1 {
            0 => of,
            1 => rflags & CF != 0,
            2 => zf,
            3 => rflags & (CF | ZF) != 0,
            4 => sf,
            5 => rflags & PF != 0,
            6 => sf != of,
            _ => zf || sf != of,
        };
        positive ^ (self as u8 & 1 != 0)
    }
}
/// The condition of a conditional jump, SETcc, conditional move or CMPccXADD form,
/// taken from the low four bits of its form ID. `None` for other forms, including
/// the count-register branches.
pub fn condition(i: &Instruction<'_>) -> Option<Condition> {
    match forms::key(i.code) {
        0x70..=0x7f
        | 0x180..=0x18f
        | 0x140..=0x14f
        | 0x190..=0x19f
        | 0x440..=0x44f
        | 0x5e0..=0x5ef => Some(Condition::ALL[(i.code & 15) as usize]),
        _ => None,
    }
}
pub mod audit;
pub(super) mod fast;
mod mxcsr;
mod observations;
pub(super) mod packed;
mod x87state;
pub use mxcsr::*;
pub use observations::*;
pub use packed::analyze_inst;
pub use x87state::*;
