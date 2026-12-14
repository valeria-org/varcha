//! Allocation-free vector mnemonic lookup and checked emission.
//! The selector asks the existing form families for legal combinations.
//! It needs no parallel mnemonic table or generated instruction list.
use super::*;
mod alias;
mod knc;
pub use knc::select_knc;

/// Prefix family constraint for a SIMD mnemonic. Vex allows VEX2 and VEX3.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum VectorPrefix {
    /// Any prefix family that the operands and options allow. The default.
    #[default]
    Auto,
    /// Legacy encodings without a VEX, EVEX or XOP prefix.
    Legacy,
    /// VEX encodings.
    Vex,
    /// EVEX encodings.
    Evex,
    /// AMD XOP encodings.
    Xop,
}

/// Constraints on a single emission. Defaults infer everything from operands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VectorOptions {
    /// Prefix family to use.
    pub prefix: VectorPrefix,
    /// Vector or mask width in bits, or zero to infer. In particular a
    /// narrowing conversion with broadcast may need an explicit width.
    pub bits: u16,
    /// A nonempty decorator set implies EVEX, even under Auto.
    pub evex: EvexOptions,
    /// Optional ADDR_OVERRIDE and/or segment prefix bits for a memory operand.
    /// The builder also infers address size from the base and index.
    pub address: u64,
}

impl VectorOptions {
    /// Recover the encoded width, prefix family, EVEX decorators and address
    /// modifiers for this catalog operation. An unavailable instruction must
    /// be diagnosed before attempting a new encoding.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::X86 || !i.available {
            return None;
        }
        let c = VectorCandidate::from_code(i.code)?;
        Some(Self {
            bits: c.bits(),
            prefix: c.prefix(),
            evex: evex_options(i).unwrap_or_default(),
            address: if i.operands().iter().any(|o| matches!(o, Operand::Mem(_))) {
                i.modifiers & (SEGMENT_MASK | ADDR_OVERRIDE)
            } else {
                0
            },
        })
    }
}

/// A candidate independent of profile availability and of the actual
/// operands. Direction, prefix family and encoded width are significant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VectorCandidate {
    code: u32,
    name: &'static str,
}

// These ranges are a search envelope over existing form keys. In particular
// legacy 0F38 needs only g=0,1. Map 5 scalar memory moves use the high group
// bit. The recipes decide which keys actually exist.
const MAPS: [u16; 11] = [2, 3, 5, 6, 7, 8, 9, 10, 11, 14, 15];

fn groups(op: u16) -> u8 {
    match op >> 8 {
        2 | 10 => 8,
        5 if op == 0x590 => 2,
        5 if MaskOp::from_key(op).is_some() || (0x591..=0x593).contains(&op) => 1,
        5 => 0,
        6 | 8 | 9 => 2,
        14 | 15 if !matches!(op, 0xe10 | 0xe11) => 8,
        _ => 16,
    }
}

fn sizes(op: u16, g: u8) -> &'static [u8] {
    match op {
        ace::INIT if g == 7 => &[0],
        // Include MXCSR transfers. Exclude fences and GPR-only MOVNTI.
        0x2ae | 0x3ae => &[4],
        0x2c3 => &[],
        0x500..=0x5ff => &[1, 2, 4, 8],
        0xb30..=0xb33 if g < 8 => &[1, 2, 4, 8],
        0x200..=0x2ff | map3a::MMX_ALIGN => &[8, 16],
        0x600..=0x6ff if mmx::map38(op) && g == 0 => &[8],
        0x600..=0x6ff | 0xa00..=0xaff => &[16],
        0x800..=0x9ff => &[16, 32],
        _ => &[16, 32, 64],
    }
}

fn subops(op: u16, size: u8) -> u8 {
    match op {
        0x271..=0x273 | 0x371..=0x373 if size != 8 => 8,
        0x212 | 0x216 | 0x312 | 0x316 => 2,
        0x2ae | 0x3ae => 4,
        _ if map2::prefetch(op) => 8,
        _ => 1,
    }
}

impl VectorCandidate {
    fn lookup(op: u16, g: u8, size: u8, subop: u8, promoted: bool) -> Option<Self> {
        let f = forms::form(op, g, size, 64, 0, subop).ok()?;
        if (f.op, f.g, f.size, f.subop) != (op, g, size, subop) {
            return None;
        }
        let mods = if promoted || f.is_evex_vector() {
            EVEX
        } else {
            0
        };
        // A mask register is mandatory for EVEX VSIB forms. Do not lose
        // these forms when discovering candidates with no actual operands.
        let required = if mods == EVEX && map2::vsib(op) {
            1 << 16
        } else {
            0
        };
        f.validate(DEFAULT, mods | required).ok()?;
        Some(Self {
            code: f.id(mods),
            name: f.name,
        })
    }

    /// Enumerate canonical SIMD recipes, including MMX, XOP vectors, AVX10
    /// and ACE. Order is an implementation detail. IDs omit optional REX2.
    pub fn all() -> impl Iterator<Item = Self> {
        let base = MAPS.into_iter().flat_map(|map| {
            (0..256).flat_map(move |b| {
                let op = map << 8 | b;
                (0..groups(op)).flat_map(move |g| {
                    sizes(op, g).iter().flat_map(move |&s| {
                        (0..subops(op, s)).filter_map(move |sub| Self::lookup(op, g, s, sub, false))
                    })
                })
            })
        });
        // KMOV is also promoted by APX. Its VEX and EVEX form IDs
        // have the same decoded fields, differing only in the EVEX bit.
        let promoted = (0x590..=0x593).flat_map(|op| {
            (0..groups(op)).flat_map(move |g| {
                sizes(op, g)
                    .iter()
                    .filter_map(move |&s| Self::lookup(op, g, s, 0, true))
            })
        });
        base.chain(promoted)
    }

    /// Identify a catalog form, normalizing optional REX2 on legacy operands.
    pub fn from_code(code: u32) -> Option<Self> {
        let (op, g, size, subop) = fields(code);
        if !MAPS.contains(&(op >> 8))
            || g >= groups(op)
            || !sizes(op, g).contains(&size)
            || subop >= subops(op, size)
        {
            return None;
        }
        let promoted = matches!(op, 0x590..=0x593) && prefix(code) == VectorPrefix::Evex;
        let c = Self::lookup(op, g, size, subop, promoted)?;
        let rex2 = (REX2 as u32) << 18;
        (c.code == code || op >> 8 == 2 && c.code | rex2 == code).then_some(c)
    }
    /// Canonical form ID. Include EVEX in modifiers for EVEX forms when
    /// using this ID with from_code.
    pub const fn code(self) -> u32 {
        self.code
    }
    /// Mnemonic of the candidate.
    pub const fn mnemonic(self) -> &'static str {
        self.name
    }
    /// Prefix family of the candidate's form.
    pub fn prefix(self) -> VectorPrefix {
        prefix(self.code)
    }
    /// Encoded vector length, mask width, 32 for MXCSR or zero for BSRINIT.
    pub fn bits(self) -> u16 {
        u16::from(fields(self.code).2) * 8
    }
}

fn prefix(code: u32) -> VectorPrefix {
    if code & ((EVEX as u32) << 18) != 0 {
        return VectorPrefix::Evex;
    }
    match forms::key(code) >> 8 {
        8 | 9 => VectorPrefix::Xop,
        3 | 5 | 7 | 11 => VectorPrefix::Vex,
        _ => VectorPrefix::Legacy,
    }
}

fn fields(code: u32) -> (u16, u8, u8, u8) {
    (
        forms::key(code),
        ((code >> 10) & 15) as u8,
        forms::from_size_tag(((code >> 14) & 15) as u8),
        ((code >> 27) & 7) as u8,
    )
}

// The catalog test checks the bound over every name. A future increase
// beyond this limit reports overflow rather than dropping alternatives.
const MAX: usize = 12;

/// Self-contained, allocation-free storage for repeated mnemonic lookups.
/// Initialize in place, then share immutable [`VectorIndex`] views. The
/// table holds only profile-independent form IDs.
pub struct VectorIndexStorage {
    codes: [u32; Self::CAPACITY],
    len: usize,
}

impl VectorIndexStorage {
    /// One word per candidate in the current catalog.
    pub const CAPACITY: usize = 3614;

    /// Reserve storage without walking the catalog.
    pub const fn empty() -> Self {
        Self {
            codes: [0; Self::CAPACITY],
            len: 0,
        }
    }

    /// Borrow the sorted index once initialized.
    pub fn get(&self) -> Option<VectorIndex<'_>> {
        (self.len != 0).then_some(VectorIndex {
            codes: &self.codes[..self.len],
        })
    }

    /// Walk the handwritten recipes and sort the canonical IDs on first use.
    pub fn get_or_build(&mut self) -> Result<VectorIndex<'_>> {
        if self.len == 0 {
            self.len = VectorIndex::build(&mut self.codes)?.codes.len();
        }
        self.get().ok_or(Error::Unsupported)
    }
}

/// Optional caller-backed index for frequent lookups of distinct spellings.
/// The compact sorted IDs borrow storage only for the lifetime of this index.
pub struct VectorIndex<'a> {
    codes: &'a [u32],
}

impl<'a> VectorIndex<'a> {
    /// One u32 per candidate. Short buffers report the required entry count
    /// through Error::Scratch. Scratch contents are unspecified on failure.
    pub fn build(storage: &'a mut [u32]) -> Result<Self> {
        let mut count = 0;
        for candidate in VectorCandidate::all() {
            if let Some(slot) = storage.get_mut(count) {
                *slot = candidate.code;
            }
            count += 1;
        }
        let codes = storage.get_mut(..count).ok_or(Error::Scratch(count))?;
        codes.sort_unstable_by_key(|&code| (label(code), code));
        Ok(Self { codes })
    }

    /// Case-insensitive binary search over the same names as VectorMnemonic::named.
    pub fn named(&self, text: &str) -> Result<VectorMnemonic> {
        alias::named(text, |text| self.lookup(text))
    }
    fn lookup(&self, text: &str) -> Result<VectorMnemonic> {
        let start = self.codes.partition_point(|&code| {
            label(code)
                .bytes()
                .cmp(text.bytes().map(|b| b.to_ascii_lowercase()))
                .is_lt()
        });
        VectorMnemonic::collect(
            self.codes[start..]
                .iter()
                .map(|&code| VectorCandidate {
                    code,
                    name: label(code),
                })
                .take_while(|c| c.name.eq_ignore_ascii_case(text)),
        )
    }
}

fn label(code: u32) -> &'static str {
    let (op, g, size, subop) = fields(code);
    // The index contains only canonical form IDs returned by the recipes.
    forms::form(op, g, size, 64, 0, subop).unwrap().name
}

/// A reusable, allocation-free list of alternatives for one spelling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VectorMnemonic {
    name: &'static str,
    codes: [u32; MAX],
    count: u8,
    immediate: Option<u8>,
}

impl VectorMnemonic {
    /// Case-insensitive lookup of a canonical spelling or a selector alias. Retain the
    /// result to avoid repeating the catalog walk when emitting in a loop.
    pub fn named(text: &str) -> Result<Self> {
        alias::named(text, |text| {
            Self::collect(VectorCandidate::all().filter(|c| c.name.eq_ignore_ascii_case(text)))
        })
    }
    fn collect(forms: impl Iterator<Item = VectorCandidate>) -> Result<Self> {
        let mut m = Self {
            name: "",
            codes: [0; MAX],
            count: 0,
            immediate: None,
        };
        for c in forms {
            m.name = c.name;
            *m.codes
                .get_mut(usize::from(m.count))
                .ok_or(Error::Overflow)? = c.code;
            m.count += 1;
        }
        m.codes[..usize::from(m.count)].sort_unstable();
        if m.count == 0 {
            Err(Error::Unsupported)
        } else {
            Ok(m)
        }
    }
    /// Control byte supplied automatically by a compare or carry-less multiply alias.
    pub const fn implicit_immediate(self) -> Option<u8> {
        self.immediate
    }
    /// Canonical backend name, even for an alias.
    pub const fn name(self) -> &'static str {
        self.name
    }
    /// The forms that share this mnemonic, in ascending form ID order.
    pub fn candidates(&self) -> impl ExactSizeIterator<Item = VectorCandidate> {
        self.codes[..usize::from(self.count)]
            .iter()
            .map(|&code| VectorCandidate {
                code,
                name: self.name,
            })
    }
}

/// Assemble one vector instruction in Intel operand order. Require explicit
/// bits when the legal alternatives have different vector lengths
/// (Error::Context). Among equivalent forms prefer the shortest actual
/// encoding, then the earlier prefix family and the lower opcode.
/// Use from_code for an exact direction or opcode choice.
pub fn select_vector(
    p: Profile,
    op: VectorMnemonic,
    args: &[Operand<'_>],
    options: VectorOptions,
) -> Result<Instruction<'static>> {
    check(p)?;
    let mut expanded = [Operand::None; 5];
    // Explicit constants in this catalog are unsigned byte controls.
    // Normalize signed byte spellings before families with dedicated
    // encoders see them. Never truncate values outside i8.
    let args = if op.immediate.is_some() || args.iter().any(|a| matches!(a, Operand::Signed(_))) {
        let n = args.len() + usize::from(op.immediate.is_some());
        if n > expanded.len() {
            return Err(Error::Operand);
        }
        for (out, &arg) in expanded.iter_mut().zip(args) {
            *out = match arg {
                Operand::Signed(x) => {
                    Operand::Imm(u64::from(i8::try_from(x).map_err(|_| Error::Range)? as u8))
                }
                _ => arg,
            };
        }
        if let Some(imm) = op.immediate {
            expanded[args.len()] = Operand::Imm(u64::from(imm));
        }
        &expanded[..n]
    } else {
        args
    };
    // Intel syntax omits the DI/EDI/RDI destination for MASKMOV. Also
    // accept a decoded record's explicit memory operand for round trips.
    let implicit;
    let args = if let [a, b] = args
        && matches!(op.name(), "maskmovq" | "maskmovdqu" | "vmaskmovdqu")
    {
        let size = fields(op.codes[0]).2;
        implicit = [
            strings::memory(7, address_bits(p, options.address), size),
            *a,
            *b,
        ];
        &implicit[..]
    } else {
        args
    };
    if !matches!(options.bits, 0 | 8 | 16 | 32 | 64 | 128 | 256 | 512)
        || options.address & !(ADDR_OVERRIDE | SEGMENT_MASK) != 0
        || options.address != 0 && !args.iter().any(|a| matches!(a, Operand::Mem(_)))
    {
        return Err(Error::Operand);
    }
    let decorators = options.evex.modifiers()?;
    let result = choose(p, &op, args, options, decorators);
    // Checked encoding may reject a missing feature before seeing an
    // unrelated bad register class. Only diagnose that feature if some
    // candidate actually fits the operands in this execution mode.
    let enabled = Profile {
        mode: p.mode,
        ..DEFAULT
    };
    if matches!(result, Err(Error::Profile))
        && enabled != p
        && let Err(e @ (Error::Operand | Error::Range)) =
            choose(enabled, &op, args, options, decorators)
    {
        return Err(e);
    }
    result
}

fn choose(
    p: Profile,
    op: &VectorMnemonic,
    args: &[Operand<'_>],
    options: VectorOptions,
    decorators: u64,
) -> Result<Instruction<'static>> {
    let mut best = None;
    let mut failure = Error::Operand;
    for c in op.candidates() {
        let prefix = c.prefix();
        if options.prefix != VectorPrefix::Auto && options.prefix != prefix
            || options.bits != 0 && options.bits != c.bits()
            || decorators != EVEX && (prefix != VectorPrefix::Evex || forms::key(c.code) >> 8 == 5)
        {
            continue;
        }
        let mods = options.address
            | if prefix == VectorPrefix::Evex {
                decorators
            } else {
                0
            };
        let (key, g, size, sub) = fields(c.code);
        let built = construct::make_sized(p, key, g, size, mods, args, sub);
        let (i, n) = match built {
            Ok(valid) => valid,
            Err(e) => {
                if e == Error::Range || e == Error::Profile && failure != Error::Range {
                    failure = e;
                }
                continue;
            }
        };
        let score = (n, prefix as u8, key, g, sub);
        if let Some((prev_size, prev_score, _)) = best {
            if size != prev_size {
                return Err(Error::Context);
            }
            if score >= prev_score {
                continue;
            }
        }
        best = Some((size, score, i));
    }
    best.map(|(_, _, i)| i).ok_or(failure)
}
