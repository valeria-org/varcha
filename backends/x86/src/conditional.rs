//! APX CCMP and CTEST reuse the integer ModRM and immediate recipes. Their
//! EVEX fields instead select a condition and the flags for the false path.
use super::*;

/// Source condition of an APX conditional comparison, in modifier bits 28–31.
pub const SCC: u64 = 15 << 28;
/// Default flag nibble (CF, ZF, SF, OF, low to high) in modifier bits 32–35.
pub const DFV: u64 = 15 << 32;

/// The source condition (SCC) of APX CCMP and CTEST. The discriminant is the four-bit
/// field. It follows [`Condition`] except that 10 and 11 replace the parity tests with
/// constant true and false.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceCondition {
    /// Overflow (OF = 1).
    O,
    /// No overflow (OF = 0).
    No,
    /// Below, unsigned (CF = 1).
    B,
    /// Above or equal, unsigned (CF = 0).
    Ae,
    /// Equal (ZF = 1).
    E,
    /// Not equal (ZF = 0).
    Ne,
    /// Below or equal, unsigned (CF = 1 or ZF = 1).
    Be,
    /// Above, unsigned (CF = 0 and ZF = 0).
    A,
    /// Sign (SF = 1).
    S,
    /// No sign (SF = 0).
    Ns,
    /// Always true, in place of the parity-even test.
    True,
    /// Always false, in place of the parity-odd test.
    False,
    /// Less, signed (SF ≠ OF).
    L,
    /// Greater or equal, signed (SF = OF).
    Ge,
    /// Less or equal, signed (ZF = 1 or SF ≠ OF).
    Le,
    /// Greater, signed (ZF = 0 and SF = OF).
    G,
}
impl SourceCondition {
    /// Every condition in discriminant order.
    pub const ALL: [Self; 16] = [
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
        Self::True,
        Self::False,
        Self::L,
        Self::Ge,
        Self::Le,
        Self::G,
    ];
    /// APX replaces the two parity tests with constant predicates.
    pub fn test(self, rflags: u32) -> bool {
        match self {
            Self::True => true,
            Self::False => false,
            _ => Condition::ALL[self as usize].test(rflags),
        }
    }
    /// RFLAGS bits the condition reads. [`True`](Self::True) and [`False`](Self::False)
    /// read none.
    pub fn reads(self) -> u32 {
        match self {
            Self::True | Self::False => 0,
            _ => condition_reads(self as u8),
        }
    }
    /// The opposite condition, which differs in the low bit. True and false swap.
    pub fn inverse(self) -> Self {
        Self::ALL[self as usize ^ 1]
    }
}

pub(super) fn applies(op: u16, g: u8, mods: u64) -> bool {
    mods & EVEX != 0
        && matches!(
            (op, g),
            (0x38..=0x3b | 0x84 | 0x85, forms::NONE)
                | (0x80 | 0x81 | 0x83, 7)
                | (0xf6 | 0xf7, 0 | 1)
        )
}

pub(super) fn name(op: u16, mods: u64) -> &'static str {
    const CCMP: [&str; 16] = [
        "ccmpo", "ccmpno", "ccmpb", "ccmpae", "ccmpe", "ccmpne", "ccmpbe", "ccmpa", "ccmps",
        "ccmpns", "ccmpt", "ccmpf", "ccmpl", "ccmpge", "ccmple", "ccmpg",
    ];
    const CTEST: [&str; 16] = [
        "ctesto", "ctestno", "ctestb", "ctestae", "cteste", "ctestne", "ctestbe", "ctesta",
        "ctests", "ctestns", "ctestt", "ctestf", "ctestl", "ctestge", "ctestle", "ctestg",
    ];
    let names = if op >= 0x84 { &CTEST } else { &CCMP };
    names[((mods & SCC) >> 28) as usize]
}

const FLAGS: [u32; 4] = [CF, ZF, SF, OF];

#[cfg(feature = "encode")]
pub(super) fn modifiers(scc: SourceCondition, default_flags: u32) -> Result<u64> {
    if default_flags & !(CF | ZF | SF | OF) != 0 {
        return Err(Error::Operand);
    }
    let mut mods = EVEX | ((scc as u64) << 28);
    for (n, flag) in FLAGS.iter().enumerate() {
        mods |= u64::from(default_flags & flag != 0) << (32 + n);
    }
    Ok(mods)
}

/// Return the SCC and the four encoded default flags at their RFLAGS bit positions.
/// The false path additionally copies CF to PF and clears AF.
pub fn conditional_compare(i: &Instruction<'_>) -> Option<(SourceCondition, u32)> {
    if !applies(forms::key(i.code), ((i.code >> 10) & 15) as u8, i.modifiers) {
        return None;
    }
    let cc = SourceCondition::ALL[((i.modifiers & SCC) >> 28) as usize];
    let mut default_flags = 0;
    for (n, flag) in FLAGS.iter().enumerate() {
        if i.modifiers & (1 << (32 + n)) != 0 {
            default_flags |= flag;
        }
    }
    Some((cc, default_flags))
}

/// Refine CCMP or CTEST effects with the source RFLAGS. An untaken operation
/// still accesses its memory operand, including any associated faults.
pub fn conditional_effects(i: &Instruction<'_>, rflags: u32) -> Option<Effects> {
    let (cc, dfv) = conditional_compare(i)?;
    Some(effects(i, cc, dfv, Some(rflags)))
}

pub(super) fn effects(
    i: &Instruction<'_>,
    cc: SourceCondition,
    dfv: u32,
    rflags: Option<u32>,
) -> Effects {
    let predicate = if cc.reads() == 0 {
        Some(cc.test(0))
    } else {
        rflags.map(|f| cc.test(f))
    };
    let default_set = dfv | if dfv & CF != 0 { PF } else { 0 };
    let mut e = Effects {
        read: cc.reads(),
        ..Effects::default()
    };
    if predicate == Some(false) {
        for (n, op) in i.operands().iter().enumerate() {
            if matches!(op, Operand::Mem(_)) {
                e.reads |= 1 << n;
            }
        }
        e.set = default_set;
        e.cleared = STATUS & !default_set;
        return e;
    }
    e.reads = 3;
    if i.code & 0x3ff >= 0x84 {
        e.cleared = CF | OF;
        e.undefined = AF;
    } else if matches!(i.operands[0], Operand::Reg(_)) && i.operands[0] == i.operands[1] {
        e.cleared = SF | OF | AF | CF;
        e.set = PF | ZF;
    }
    if predicate.is_none() {
        // Report constants only where both paths agree. AF can be undefined
        // for CTEST on the true path, regardless of its false-path value.
        e.set &= default_set;
        e.cleared &= !default_set;
    }
    e.written = STATUS & !(e.set | e.cleared | e.undefined);
    e
}
