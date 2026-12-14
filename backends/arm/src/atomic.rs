//! A64 exclusive and ordered transfers and integer atomic operations.
//!
//! The ordering describes the instruction. This module does not simulate monitors,
//! inter-core ordering, access faults or alignment of runtime addresses.
use super::*;
use Operation::*;
use Order::*;
#[cfg(feature = "wip-arm32")]
#[rustfmt::skip]
pub(crate) mod aarch32;

/// The transfer or read-modify-write operation of a [`Form`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Operation {
    /// Ordered load: LDAR, LDAPR or LDLAR, depending on the [`Order`].
    Load,
    /// Ordered store: STLR or STLLR, depending on the [`Order`].
    Store,
    /// Establishes the exclusive reservation.
    LoadExclusive,
    /// Checks the reservation and reports status in operand zero.
    StoreExclusive,
    /// CAS, or CASP for pairs. Requires FEAT_LSE.
    CompareSwap,
    /// SWP, or SWPP for a doubleword pair (FEAT_LSE128).
    Swap,
    /// LDADD: atomic add.
    Add,
    /// LDCLR: atomic bit clear, or LDCLRP for a doubleword pair (FEAT_LSE128).
    Clear,
    /// LDEOR: atomic exclusive OR.
    Xor,
    /// LDSET: atomic bit set, or LDSETP for a doubleword pair (FEAT_LSE128).
    Set,
    /// LDSMAX: atomic signed maximum.
    SignedMax,
    /// LDSMIN: atomic signed minimum.
    SignedMin,
    /// LDUMAX: atomic unsigned maximum.
    UnsignedMax,
    /// LDUMIN: atomic unsigned minimum.
    UnsignedMin,
    /// LDAPUR: RCpc load with an unscaled signed offset. Requires FEAT_LRCPC2.
    LoadUnscaled,
    /// STLUR: release store with an unscaled signed offset. Requires FEAT_LRCPC2.
    StoreUnscaled,
    /// An LDAPURSB or LDAPURSH sign-extending to a W register.
    LoadSignedWord,
    /// An LDAPURSB, LDAPURSH or LDAPURSW sign-extending to an X register.
    LoadSignedDouble,
}

/// Memory ordering encoded by a transfer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Order {
    /// No ordering.
    Relaxed,
    /// Acquire (RCsc), as in LDAR and the A forms of atomics.
    Acquire,
    /// Release, as in STLR and the L forms of atomics.
    Release,
    /// Acquire and release, as in the AL forms of atomics.
    AcqRel,
    /// RCpc acquire, as in LDAPR and LDAPUR. Requires FEAT_LRCPC or FEAT_LRCPC2.
    AcquirePc,
    /// LoadLOAcquire (LDLAR). Requires FEAT_LOR.
    LimitedAcquire,
    /// StoreLORelease (STLLR). Requires FEAT_LOR.
    LimitedRelease,
}

/// Memory element size and multiplicity. Pair registers still have individual
/// operands, including the implicit successors in CASP.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Size {
    /// One 8-bit element.
    Byte,
    /// One 16-bit element.
    Half,
    /// One 32-bit element.
    Word,
    /// One 64-bit element.
    Double,
    /// Two 32-bit elements.
    PairWord,
    /// Two 64-bit elements.
    PairDouble,
}

/// An exclusive, ordered or atomic A64 transfer: operation, ordering and size.
/// Use [`Form::code`] for its form ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Form {
    /// The operation.
    pub operation: Operation,
    /// The ordering encoded in the instruction.
    pub order: Order,
    /// The element size and multiplicity.
    pub size: Size,
}

/// Static properties of a recognized transfer, independent of availability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Info {
    /// The operation.
    pub operation: Operation,
    /// Ordering encoded in the instruction.
    pub order: Order,
    /// A discarded atomic update result can remove acquire ordering.
    /// Ordered loads and exclusive loads keep their encoded order.
    pub effective_order: Order,
    /// Memory width of each element in bits.
    pub element_bits: u8,
    /// Number of elements: 2 for pairs, otherwise 1.
    pub elements: u8,
    /// The new value depends on a successful exclusive check or comparison.
    /// On mismatch CAS can still write the old value back.
    pub conditional_write: bool,
    /// Constrained register choice, overlap or Should-Be-One violation.
    pub constrained: bool,
    /// Minimum profile option, or zero for a baseline transfer.
    pub feature: u64,
}

const RMW: [Operation; 9] = [
    Add,
    Clear,
    Xor,
    Set,
    SignedMax,
    SignedMin,
    UnsignedMax,
    UnsignedMin,
    Swap,
];

impl Size {
    fn pair(self) -> bool {
        matches!(self, Self::PairWord | Self::PairDouble)
    }
    fn scale(self) -> u32 {
        match self {
            Self::Byte => 0,
            Self::Half => 1,
            Self::Word | Self::PairWord => 2,
            Self::Double | Self::PairDouble => 3,
        }
    }
    fn bits(self) -> u8 {
        8 << self.scale()
    }
    fn single(w: u32) -> Self {
        [Self::Byte, Self::Half, Self::Word, Self::Double][(w >> 30) as usize]
    }
    fn paired(w: u32) -> Self {
        if w & (1 << 30) == 0 {
            Self::PairWord
        } else {
            Self::PairDouble
        }
    }
}

fn rmw_order(a: bool, r: bool) -> Order {
    match (a, r) {
        (false, false) => Relaxed,
        (true, false) => Acquire,
        (false, true) => Release,
        (true, true) => AcqRel,
    }
}

impl Form {
    /// Minimum extension required for this form, assuming its combination is legal.
    pub fn feature(self) -> u64 {
        match self.operation {
            LoadExclusive | StoreExclusive => 0,
            CompareSwap => LSE,
            Load | Store => match self.order {
                AcquirePc => LRCPC,
                LimitedAcquire | LimitedRelease => LOR,
                _ => 0,
            },
            LoadUnscaled | StoreUnscaled | LoadSignedWord | LoadSignedDouble => LRCPC2,
            _ if self.size.pair() => LSE128,
            _ => LSE,
        }
    }

    pub(super) fn enabled(self, p: Profile) -> bool {
        let options = match self.feature() {
            0 => return true,
            LSE => LSE | LSE128,
            LRCPC | LRCPC2 if p.extensions & ext::LRCPC3 != 0 => return true,
            LRCPC => LRCPC | LRCPC2,
            bit => bit,
        };
        p.options & options != 0
    }

    /// The fixed bits for the selected mode. Profile availability and operand
    /// constraints are checked separately during assembly.
    pub fn code_for(self, p: Profile) -> Result<u32> {
        check_profile(p)?;
        #[cfg(feature = "wip-arm32")]
        if p.mode != 64 {
            return aarch32::code(self, p.mode);
        }
        self.code()
    }

    /// Fixed bits of a canonical A64 encoding.
    pub fn code(self) -> Result<u32> {
        let size = self.size.scale() << 30;
        let pair = self.size.pair();
        let a = u32::from(matches!(self.order, Acquire | AcqRel));
        let r = u32::from(matches!(self.order, Release | AcqRel));
        let normal = matches!(self.order, Relaxed | Acquire | Release | AcqRel);
        let op = self.operation;
        let bits = match (op, self.order) {
            (LoadExclusive, Relaxed | Acquire) | (StoreExclusive, Relaxed | Release) => {
                let read = op == LoadExclusive;
                0x0800_0000
                    | size
                    | u32::from(pair) << 21
                    | (a | r) << 15
                    | if read { 0x005f_0000 } else { 0 }
                    | if pair { 0 } else { 0x7c00 }
            }
            (Load, Acquire | LimitedAcquire) | (Store, Release | LimitedRelease) if !pair => {
                0x089f_7c00 | size | u32::from(op == Load) << 22 | (a | r) << 15
            }
            (Load, AcquirePc) if !pair => 0x38bf_c000 | size,
            (StoreUnscaled, Release) if !pair => 0x1900_0000 | size,
            (LoadUnscaled, AcquirePc) if !pair => 0x1940_0000 | size,
            (LoadSignedDouble, AcquirePc) if !pair && self.size != Size::Double => {
                0x1980_0000 | size
            }
            (LoadSignedWord, AcquirePc) if matches!(self.size, Size::Byte | Size::Half) => {
                0x19c0_0000 | size
            }
            (CompareSwap, _) if normal => {
                let base = if pair {
                    0x0820_7c00 | (size & 0x4000_0000)
                } else {
                    0x08a0_7c00 | size
                };
                base | a << 22 | r << 15
            }
            _ if normal => {
                let index = RMW.iter().position(|&x| x == op).ok_or(Error::Operand)?;
                let base = match self.size {
                    Size::PairDouble if matches!(op, Swap | Clear | Set) => 0x1920_0000,
                    _ if !pair => 0x3820_0000 | size,
                    _ => return Err(Error::Operand),
                };
                base | a << 23 | r << 22 | (index as u32) << 12
            }
            _ => return Err(Error::Operand),
        };
        Ok(bits)
    }

    fn parse(w: u32) -> Option<Self> {
        let single = Size::single(w);
        let acquire = w & (1 << 23) != 0;
        let l = w & (1 << 22) != 0;
        let o0 = w & (1 << 15) != 0;
        let selector = ((w >> 12) & 15) as usize;
        let (operation, order, size) = if w & 0x3f00_0000 == 0x0800_0000 {
            let pair = w & (1 << 21) != 0;
            if pair && (acquire || w >> 31 == 0) {
                if w & 0x7c00 != 0x7c00 {
                    return None;
                }
                (
                    CompareSwap,
                    rmw_order(l, o0),
                    if acquire { single } else { Size::paired(w) },
                )
            } else if acquire {
                match (l, o0) {
                    (false, false) => (Store, LimitedRelease, single),
                    (false, true) => (Store, Release, single),
                    (true, false) => (Load, LimitedAcquire, single),
                    (true, true) => (Load, Acquire, single),
                }
            } else {
                let operation = if l { LoadExclusive } else { StoreExclusive };
                let order = rmw_order(l && o0, !l && o0);
                (
                    operation,
                    order,
                    if pair { Size::paired(w) } else { single },
                )
            }
        } else if w & 0x3f20_0c00 == 0x3820_0000 {
            if selector == 12 && acquire && !l {
                (Load, AcquirePc, single)
            } else {
                (*RMW.get(selector)?, rmw_order(acquire, l), single)
            }
        } else if w & 0xff20_0c00 == 0x1920_0000 && matches!(selector, 1 | 3 | 8) {
            (RMW[selector], rmw_order(acquire, l), Size::PairDouble)
        } else if w & 0x3f20_0c00 == 0x1900_0000 {
            match (w >> 22 & 3, w >> 30) {
                (0, _) => (StoreUnscaled, Release, single),
                (1, _) => (LoadUnscaled, AcquirePc, single),
                (2, 0..=2) => (LoadSignedDouble, AcquirePc, single),
                (3, 0..=1) => (LoadSignedWord, AcquirePc, single),
                _ => return None,
            }
        } else {
            return None;
        };
        Some(Self {
            operation,
            order,
            size,
        })
    }
}

impl Form {
    /// Recover a canonical A64 code. Register bits and displacements that
    /// belong to a concrete instruction are not part of its form code.
    pub fn from_code(code: u32) -> Option<Self> {
        let f = Self::parse(code)?;
        (f.code().ok()? == code).then_some(f)
    }

    /// Memory width per element, also for pairs and sign-extending loads.
    pub fn element_bits(self) -> u8 {
        self.size.bits()
    }

    /// Number of elements: 2 for pairs, otherwise 1.
    pub fn elements(self) -> u8 {
        if self.size.pair() { 2 } else { 1 }
    }

    /// A valid, editable A64 instruction using the minimum feature option
    /// and disjoint operands. Rejects invalid operation/order/size triples.
    #[cfg(feature = "asm")]
    pub fn example(self) -> Result<Instruction<'static>> {
        let mut i = Instruction::new(A64.with_options(self.feature()), 0, &[], 0, "");
        let mut word = self.code()? | (4 << 5); // base X4, Rt = 0
        if matches!(self.operation, CompareSwap | StoreExclusive) || RMW.contains(&self.operation) {
            word |= 2 << 16; // Rs = 2, also the first compare register for CASP
        }
        if self.size.pair() && matches!(self.operation, LoadExclusive | StoreExclusive) {
            word |= 1 << 10;
        }
        decode(&mut i, word)?;
        i.advance = 4;
        Ok(i)
    }
}

/// All valid A64 operation, order and size combinations in this family.
/// Use [Form::code] for identity. Catalog positions are local to the build.
#[cfg(feature = "asm")]
pub fn forms() -> impl Iterator<Item = Form> {
    use Size::*;
    const OPS: [Operation; 18] = [
        Load,
        Store,
        LoadExclusive,
        StoreExclusive,
        CompareSwap,
        Swap,
        Add,
        Clear,
        Xor,
        Set,
        SignedMax,
        SignedMin,
        UnsignedMax,
        UnsignedMin,
        LoadUnscaled,
        StoreUnscaled,
        LoadSignedWord,
        LoadSignedDouble,
    ];
    const ORDERS: [Order; 7] = [
        Relaxed,
        Acquire,
        Release,
        AcqRel,
        AcquirePc,
        LimitedAcquire,
        LimitedRelease,
    ];
    const SIZES: [Size; 6] = [Byte, Half, Word, Double, PairWord, PairDouble];
    OPS.into_iter().flat_map(|operation| {
        ORDERS.into_iter().flat_map(move |order| {
            SIZES.into_iter().filter_map(move |size| {
                let f = Form {
                    operation,
                    order,
                    size,
                };
                f.code().ok().map(|_| f)
            })
        })
    })
}

/// Identify a canonical form code, including when disabled.
pub fn form(i: &Instruction<'_>) -> Option<Form> {
    if i.profile.target != Target::Arm {
        return None;
    }
    #[cfg(feature = "wip-arm32")]
    if matches!(i.profile.mode, 16 | 32) {
        return aarch32::form(i);
    }
    if i.profile.mode != 64 {
        return None;
    }
    Form::from_code(i.code)
}

// Tables are indexed by the encoded arithmetic selector, order and size.
// Word and doubleword spellings share a suffix.
type Names = [[&'static str; 3]; 4];
const RMW_NAMES: [Names; 9] = [
    [
        ["ldaddb", "ldaddh", "ldadd"],
        ["ldaddab", "ldaddah", "ldadda"],
        ["ldaddlb", "ldaddlh", "ldaddl"],
        ["ldaddalb", "ldaddalh", "ldaddal"],
    ],
    [
        ["ldclrb", "ldclrh", "ldclr"],
        ["ldclrab", "ldclrah", "ldclra"],
        ["ldclrlb", "ldclrlh", "ldclrl"],
        ["ldclralb", "ldclralh", "ldclral"],
    ],
    [
        ["ldeorb", "ldeorh", "ldeor"],
        ["ldeorab", "ldeorah", "ldeora"],
        ["ldeorlb", "ldeorlh", "ldeorl"],
        ["ldeoralb", "ldeoralh", "ldeoral"],
    ],
    [
        ["ldsetb", "ldseth", "ldset"],
        ["ldsetab", "ldsetah", "ldseta"],
        ["ldsetlb", "ldsetlh", "ldsetl"],
        ["ldsetalb", "ldsetalh", "ldsetal"],
    ],
    [
        ["ldsmaxb", "ldsmaxh", "ldsmax"],
        ["ldsmaxab", "ldsmaxah", "ldsmaxa"],
        ["ldsmaxlb", "ldsmaxlh", "ldsmaxl"],
        ["ldsmaxalb", "ldsmaxalh", "ldsmaxal"],
    ],
    [
        ["ldsminb", "ldsminh", "ldsmin"],
        ["ldsminab", "ldsminah", "ldsmina"],
        ["ldsminlb", "ldsminlh", "ldsminl"],
        ["ldsminalb", "ldsminalh", "ldsminal"],
    ],
    [
        ["ldumaxb", "ldumaxh", "ldumax"],
        ["ldumaxab", "ldumaxah", "ldumaxa"],
        ["ldumaxlb", "ldumaxlh", "ldumaxl"],
        ["ldumaxalb", "ldumaxalh", "ldumaxal"],
    ],
    [
        ["lduminb", "lduminh", "ldumin"],
        ["lduminab", "lduminah", "ldumina"],
        ["lduminlb", "lduminlh", "lduminl"],
        ["lduminalb", "lduminalh", "lduminal"],
    ],
    [
        ["swpb", "swph", "swp"],
        ["swpab", "swpah", "swpa"],
        ["swplb", "swplh", "swpl"],
        ["swpalb", "swpalh", "swpal"],
    ],
];
const CAS_NAMES: Names = [
    ["casb", "cash", "cas"],
    ["casab", "casah", "casa"],
    ["caslb", "caslh", "casl"],
    ["casalb", "casalh", "casal"],
];

pub(super) fn mnemonic(f: Form, code: u32) -> &'static str {
    let n = f.size.scale().min(2) as usize;
    let pair = f.size.pair();
    let order = f.order as usize;
    match f.operation {
        Load => match f.order {
            AcquirePc => ["ldaprb", "ldaprh", "ldapr"][n],
            LimitedAcquire => ["ldlarb", "ldlarh", "ldlar"][n],
            _ => ["ldarb", "ldarh", "ldar"][n],
        },
        Store if f.order == LimitedRelease => ["stllrb", "stllrh", "stllr"][n],
        Store => ["stlrb", "stlrh", "stlr"][n],
        LoadExclusive if pair => {
            if f.order == Relaxed {
                "ldxp"
            } else {
                "ldaxp"
            }
        }
        LoadExclusive if f.order == Relaxed => ["ldxrb", "ldxrh", "ldxr"][n],
        LoadExclusive => ["ldaxrb", "ldaxrh", "ldaxr"][n],
        StoreExclusive if pair => {
            if f.order == Relaxed {
                "stxp"
            } else {
                "stlxp"
            }
        }
        StoreExclusive if f.order == Relaxed => ["stxrb", "stxrh", "stxr"][n],
        StoreExclusive => ["stlxrb", "stlxrh", "stlxr"][n],
        LoadUnscaled => ["ldapurb", "ldapurh", "ldapur"][n],
        StoreUnscaled => ["stlurb", "stlurh", "stlur"][n],
        LoadSignedWord | LoadSignedDouble => ["ldapursb", "ldapursh", "ldapursw"][n],
        CompareSwap if pair => ["casp", "caspa", "caspl", "caspal"][order],
        CompareSwap => CAS_NAMES[order][n],
        Swap if pair => ["swpp", "swppa", "swppl", "swppal"][order],
        Clear if pair => ["ldclrp", "ldclrpa", "ldclrpl", "ldclrpal"][order],
        Set if pair => ["ldsetp", "ldsetpa", "ldsetpl", "ldsetpal"][order],
        _ => RMW_NAMES[(code >> 12 & 15) as usize][order][n],
    }
}

#[cfg(feature = "format")]
pub(crate) fn store_alias(i: &Instruction<'_>) -> Option<&'static str> {
    if !matches!(i.operands[1], Reg(WZR | XZR)) {
        return None;
    }
    store_name(i.code)
}

#[cfg(any(feature = "format", feature = "asm"))]
pub(super) fn store_name(code: u32) -> Option<&'static str> {
    // The preferred spelling requires encoded A=0, not merely an ineffective
    // acquire. SWP has no ST alias.
    if code & 0x3fa0_8c00 != 0x3820_0000 {
        return None;
    }
    const NAMES: [[[&str; 3]; 2]; 8] = [
        [
            ["staddb", "staddh", "stadd"],
            ["staddlb", "staddlh", "staddl"],
        ],
        [
            ["stclrb", "stclrh", "stclr"],
            ["stclrlb", "stclrlh", "stclrl"],
        ],
        [
            ["steorb", "steorh", "steor"],
            ["steorlb", "steorlh", "steorl"],
        ],
        [
            ["stsetb", "stseth", "stset"],
            ["stsetlb", "stsetlh", "stsetl"],
        ],
        [
            ["stsmaxb", "stsmaxh", "stsmax"],
            ["stsmaxlb", "stsmaxlh", "stsmaxl"],
        ],
        [
            ["stsminb", "stsminh", "stsmin"],
            ["stsminlb", "stsminlh", "stsminl"],
        ],
        [
            ["stumaxb", "stumaxh", "stumax"],
            ["stumaxlb", "stumaxlh", "stumaxl"],
        ],
        [
            ["stuminb", "stuminh", "stumin"],
            ["stuminlb", "stuminlh", "stuminl"],
        ],
    ];
    Some(NAMES[(code >> 12 & 7) as usize][(code >> 22 & 1) as usize][(code >> 30).min(2) as usize])
}

pub(super) fn properties(f: Form, i: &Instruction<'_>) -> Info {
    let [a, b, c, d, _] = i.operands;
    let pair = f.size.pair();
    let zero = |op| matches!(op, Reg(WZR | XZR));
    // Arm 102105_M.a_03_en, C6.2.182-198 and C6.2.209-211. Only atomic
    // updates use XZR/WZR to suppress acquire. CAS returns through Rs,
    // the other single-register updates through Rt.
    let discarded =
        !pair && (f.operation == CompareSwap && zero(a) || RMW.contains(&f.operation) && zero(b));
    let effective_order = if discarded {
        match f.order {
            AcqRel => Release,
            Acquire => Relaxed,
            remaining => remaining,
        }
    } else {
        f.order
    };
    let constrained = match f.operation {
        StoreExclusive => {
            let aliases = |op| matches!((a, op), (Reg(rs), Reg(rt)) if rs == rt & 31);
            aliases(b)
                || pair && aliases(c)
                || matches!((a, if pair { d } else { c }), (Reg(rs), Mem(mem)) if mem.base != SP && rs == mem.base & 31)
        }
        LoadExclusive | Swap | Set | Clear if pair => a == b,
        _ => false,
    };
    Info {
        operation: f.operation,
        order: f.order,
        effective_order,
        element_bits: f.size.bits(),
        elements: if pair { 2 } else { 1 },
        conditional_write: matches!(f.operation, StoreExclusive | CompareSwap),
        constrained: constrained || i.modifiers & ATOMIC_SBO != 0,
        feature: f.feature(),
    }
}

/// Return static access information, including for unavailable decoded words.
/// After editing use the encoder for full validation of operand classes.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    let f = form(i)?;
    #[cfg(feature = "wip-arm32")]
    if i.profile.mode != 64 {
        return Some(Info {
            operation: f.operation,
            order: f.order,
            effective_order: f.order,
            element_bits: f.size.bits(),
            elements: if f.size.pair() { 2 } else { 1 },
            conditional_write: f.operation == StoreExclusive,
            constrained: aarch32::constrained(i, f),
            feature: 0,
        });
    }
    Some(properties(f, i))
}

// The tests combine without branches.
#[inline(always)]
pub(crate) fn matches(w: u32) -> bool {
    (w & 0x3f00_0000 == 0x0800_0000)
        | (w & 0x3f20_0c00 == 0x3820_0000)
        | (w & 0x3f20_0c00 == 0x1900_0000)
        | (w & 0xff20_0c00 == 0x1920_0000)
}

/// The form ID, modifiers and availability of [decode] for an A64 word
/// that [matches], without operands. The register conditions are those of
/// the decoded operands in [properties].
pub(crate) fn brief(p: &Profile, word: u32) -> Result<a64::base::Head> {
    // The single-register LSE class, the most common: its form ID follows
    // from the word without decoding and re-encoding the form. The
    // self-consistency sweep compares it with the general decoder's.
    if word & 0x3f20_0c00 == 0x3820_0000 {
        let selector = word >> 12 & 15;
        if selector <= 8 {
            // Every RMW operation, order and size: LSE.
            let available = p.options & (LSE | LSE128) != 0;
            return Ok(a64::base::Head::extended(word & 0xffe0_fc00, 0, available));
        }
        if selector == 12 && word & 0x00c0_0000 == 0x0080_0000 {
            // LDAPR with Rs fixed to ones: LRCPC.
            let code = 0x38bf_c000 | word & 0xc000_0000;
            let sbo = word & code != code;
            let enabled = p.extensions & ext::LRCPC3 != 0 || p.options & (LRCPC | LRCPC2) != 0;
            return Ok(a64::base::Head::extended(
                code,
                if sbo { ATOMIC_SBO } else { 0 },
                enabled && !sbo,
            ));
        }
        return Err(Error::Unsupported);
    }
    // The exclusive, ordered and compare-and-swap class.
    if word & 0x3f00_0000 == 0x0800_0000 {
        return exclusive_brief(p, word);
    }
    // The RCPC unscaled class: STLUR, LDAPUR and the sign-extending LDAPUR
    // forms, all LRCPC2.
    if word & 0x3f20_0c00 == 0x1900_0000 {
        let opc = word >> 22 & 3;
        let size = word >> 30;
        if opc == 2 && size == 3 || opc == 3 && size >= 2 {
            return Err(Error::Unsupported);
        }
        let enabled = p.extensions & ext::LRCPC3 != 0 || p.options & LRCPC2 != 0;
        return Ok(a64::base::Head::extended(word & 0xffc0_0000, 0, enabled));
    }
    let f = Form::parse(word).ok_or(Error::Unsupported)?;
    let code = f.code()?;
    let pair = f.size.pair();
    let rs = word >> 16 & 31;
    let rt = word & 31;
    let constrained = match f.operation {
        CompareSwap if pair && (rs | rt) & 1 != 0 => return Err(Error::Invalid),
        LoadExclusive if pair => rt == word >> 10 & 31,
        StoreExclusive => {
            let n = word >> 5 & 31;
            rs == rt || pair && rs == word >> 10 & 31 || n != 31 && rs == n
        }
        Load | Store | LoadExclusive | LoadUnscaled | StoreUnscaled | LoadSignedWord
        | LoadSignedDouble | CompareSwap => false,
        _ if pair && (rt == 31 || rs == 31) => return Err(Error::Invalid),
        Swap | Set | Clear if pair => rt == rs,
        _ => false,
    };
    let sbo = word & code != code;
    Ok(a64::base::Head::extended(
        code,
        if sbo { ATOMIC_SBO } else { 0 },
        f.enabled(*p) && !constrained && !sbo,
    ))
}

// [brief] for the class with bits 29:24 of 001000, as [Form::parse] and
// [Form::code] read it: compare and swap when bit 21 is set with bit 23 or
// without bit 31, the ordered loads and stores when bit 23 is set, and the
// exclusives otherwise.
fn exclusive_brief(p: &Profile, word: u32) -> Result<a64::base::Head> {
    let pair = word & (1 << 21) != 0;
    let acquire = word & (1 << 23) != 0;
    let load = word & (1 << 22) != 0;
    let rs = word >> 16 & 31;
    let rt = word & 31;
    let rt2 = word >> 10 & 31;
    let (code, enabled, constrained) = if pair && (acquire || word >> 31 == 0) {
        if rt2 != 31 {
            return Err(Error::Unsupported);
        }
        // CASP: the pair size comes from bit 30 alone.
        if !acquire && (rs | rt) & 1 != 0 {
            return Err(Error::Invalid);
        }
        (word & 0xffe0_fc00, p.options & (LSE | LSE128) != 0, false)
    } else if acquire {
        // LDAR, LDLAR, STLR and STLLR: the limited forms need LOR.
        let limited = word & (1 << 15) == 0;
        let code = 0x089f_7c00 | word & 0xc040_8000;
        (code, !limited || p.options & LOR != 0, false)
    } else {
        let code = 0x0800_0000
            | word & 0xc020_8000
            | if load { 0x005f_0000 } else { 0 }
            | if pair { 0 } else { 0x7c00 };
        let constrained = if load {
            pair && rt == rt2
        } else {
            let n = word >> 5 & 31;
            rs == rt || pair && rs == rt2 || n != 31 && rs == n
        };
        (code, true, constrained)
    };
    let sbo = word & code != code;
    Ok(a64::base::Head::extended(
        code,
        if sbo { ATOMIC_SBO } else { 0 },
        enabled && !constrained && !sbo,
    ))
}

pub(crate) fn decode(i: &mut Instruction<'_>, word: u32) -> Result<()> {
    let f = Form::parse(word).ok_or(Error::Unsupported)?;
    let code = f.code()?;
    let name = mnemonic(f, code);
    let pair = f.size.pair();
    let x = f.size.bits() == 64 || f.operation == LoadSignedDouble;
    let data = |r| Reg(a64::gp(r, x, false));
    let base = a64::gp(word >> 5 & 31, true, true);
    let rs = word >> 16 & 31;
    let rt = word & 31;
    let rt2 = word >> 10 & 31;
    let disp = if f.feature() == LRCPC2 {
        sign(word >> 12, 9)
    } else {
        0
    };
    let mem = Mem(memory(base, disp, u16::from(f.size.bits())));
    let status = Reg(rs as u16);
    match f.operation {
        LoadExclusive if pair => set(i, code, name, &[data(rt), data(rt2), mem], 4, 3),
        StoreExclusive if pair => set(i, code, name, &[status, data(rt), data(rt2), mem], 6, 9),
        Load | LoadExclusive | LoadUnscaled | LoadSignedWord | LoadSignedDouble => {
            set(i, code, name, &[data(rt), mem], 2, 1)
        }
        Store | StoreUnscaled => set(i, code, name, &[data(rt), mem], 1, 2),
        StoreExclusive => set(i, code, name, &[status, data(rt), mem], 2, 5),
        CompareSwap if pair => {
            if (rs | rt) & 1 != 0 {
                return Err(Error::Invalid);
            }
            set(
                i,
                code,
                name,
                &[data(rs), data(rs + 1), data(rt), data(rt + 1), mem],
                31,
                19,
            );
        }
        CompareSwap => set(i, code, name, &[data(rs), data(rt), mem], 7, 5),
        // LSE128 reads and replaces both registers. Unlike CASP the two
        // registers need not be consecutive and neither may be XZR.
        _ if pair => {
            if rt == 31 || rs == 31 {
                return Err(Error::Invalid);
            }
            set(i, code, name, &[data(rt), data(rs), mem], 7, 7);
        }
        _ => set(i, code, name, &[data(rs), data(rt), mem], 5, 6),
    }
    // The encoding diagrams distinguish (1) from fixed 1 bits. Only the
    // parenthesized Rs/Rt2 fields can differ after the selector checks.
    if word & code != code {
        i.modifiers |= ATOMIC_SBO;
    }
    i.available = f.enabled(i.profile) && !properties(f, i).constrained;
    Ok(())
}

#[cfg(feature = "encode")]
pub(crate) fn encode(i: &Instruction<'_>) -> Result<u32> {
    let f = form(i).ok_or(Error::Unsupported)?;
    if !f.enabled(i.profile) {
        return Err(Error::Profile);
    }
    if properties(f, i).constrained {
        return Err(Error::Operand);
    }
    let [a, b, c, d, e] = i.operands;
    let pair = f.size.pair();
    let (bits, mem) = match f.operation {
        LoadExclusive if pair => (r(a)? | r(b)? << 10, c),
        StoreExclusive if pair => (r(a)? << 16 | r(b)? | r(c)? << 10, d),
        Load | LoadExclusive | Store | LoadUnscaled | StoreUnscaled | LoadSignedWord
        | LoadSignedDouble => (r(a)?, b),
        CompareSwap if pair => (r(a)? << 16 | r(c)?, e),
        _ if pair => (r(a)? | r(b)? << 16, c),
        _ => (r(a)? << 16 | r(b)?, c),
    };
    let Mem(m) = mem else {
        return Err(Error::Operand);
    };
    let disp = if f.feature() == LRCPC2 {
        offset(m.displacement, 0, 9)? << 12
    } else {
        0
    };
    // The shared encode path re-decodes before emission, checking register
    // sizes, CASP successors, base class, address shape and all unused slots.
    Ok(i.code | bits | r(Reg(m.base))? << 5 | disp)
}

/// Build a transfer with explicit operands in canonical assembly order.
/// Memory width is per element. Supply the ZR destination for store aliases.
#[cfg(feature = "asm")]
pub fn assemble(
    p: Profile,
    ip: u64,
    f: Form,
    operands: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    build(p, ip, State::default(), f, operands).map(|(i, _)| i)
}

/// Assemble a Thumb transfer in a caller-supplied stream state. Returns the
/// correctly predicated instruction and the state for the next instruction.
#[cfg(all(feature = "asm", feature = "wip-arm32"))]
pub fn assemble_thumb(
    p: Profile,
    ip: u64,
    state: State,
    f: Form,
    operands: &[Operand<'_>],
) -> Result<(Instruction<'static>, State)> {
    if p.mode != 16 {
        return Err(Error::Profile);
    }
    build(p, ip, state, f, operands)
}

#[cfg(feature = "asm")]
fn build(
    p: Profile,
    ip: u64,
    state: State,
    f: Form,
    operands: &[Operand<'_>],
) -> Result<(Instruction<'static>, State)> {
    validate(p, ip)?;
    let mut trial = Instruction::new(p, ip, &[], f.code_for(p)?, "");
    if operands.len() > trial.operands.len() || operands.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    trial.operands[..operands.len()].copy_from_slice(operands);
    let mut bytes = [0; 4];
    crate::encode(&trial, ip, &mut bytes)?;
    let mut result = Instruction::new(p, ip, &[], 0, "");
    #[cfg(not(feature = "wip-arm32"))]
    let word = u32::from_le_bytes(bytes);
    #[cfg(feature = "wip-arm32")]
    let word = if p.options & BIG_ENDIAN != 0 {
        u32::from_be_bytes(bytes)
    } else if p.mode == 16 {
        u32::from_le_bytes(bytes).rotate_left(16)
    } else {
        u32::from_le_bytes(bytes)
    };
    result.advance = 4;
    match p.mode {
        #[cfg(feature = "wip-arm32")]
        32 => arm32::arm(&mut result, word)?,
        #[cfg(feature = "wip-arm32")]
        16 => {
            let next = arm32::thumb(&mut result, word, state)?;
            return Ok((result, next));
        }
        _ => decode(&mut result, word)?,
    }
    Ok((result, state))
}
