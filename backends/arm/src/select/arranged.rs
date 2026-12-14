//! Name selection for SVE and SME forms with an explicit element
//! arrangement. A Z, P or ZA register ID carries no element size, so the
//! caller states the suffixes that assembly syntax writes after each
//! operand. The candidates are the scalable form IDs with the requested
//! name. Each candidate is built by its family constructor, and the
//! element widths it reports through `sve::info` or `sme::info` must match.
use super::*;

/// Element widths of a scalable request, in operand order, as written in
/// assembly: `z0.s, p0/m, z0.s, z1.s` is `[32, 0, 32, 32, 0]` with a
/// merging predicate. Use 8, 16, 32, 64 or 128 for a sized Z, P, ZA tile
/// or ZA array operand and zero for an operand without a suffix, such as
/// a general register, an immediate or a governing predicate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arrangement {
    element_bits: [u16; 5],
    uniform: bool,
    predicate: Option<sve::Policy>,
    shift: Option<u8>,
    lists: Option<([u8; 5], [u8; 5])>,
    group: Option<(u8, u8)>,
    za_bits: Option<u16>,
    orientation: Option<sme::Orientation>,
    extend: Option<(sve::Extend, u8)>,
}

impl Arrangement {
    const ANY: Self = Self {
        element_bits: [0; 5],
        uniform: false,
        predicate: None,
        shift: None,
        lists: None,
        group: None,
        za_bits: None,
        orientation: None,
        extend: None,
    };
    /// The exact width of every operand position. Zero means no suffix.
    pub const fn elements(element_bits: [u16; 5]) -> Self {
        Self {
            element_bits,
            uniform: false,
            ..Self::ANY
        }
    }
    /// One width for every sized operand, as in `add z0.s, z1.s, z2.s`.
    /// Widening, narrowing and conversion forms need [Self::elements].
    pub const fn uniform(bits: u16) -> Self {
        Self {
            element_bits: [bits; 5],
            uniform: true,
            ..Self::ANY
        }
    }
    /// Require a governing predicate qualifier: `Policy::Merge` for `/m`
    /// or `Policy::Zero` for `/z`. Without it either qualifier matches,
    /// and a request that both forms accept returns `Error::Context`.
    pub const fn with_predicate(self, policy: sve::Policy) -> Self {
        Self {
            predicate: Some(policy),
            ..self
        }
    }
    /// Require the left shift of an SVE arithmetic, CPY or DUP immediate,
    /// written `lsl #8` in assembly. The operand stays the value before
    /// the shift, so without this both encodings can fit.
    pub const fn with_shift(self, bits: u8) -> Self {
        Self {
            shift: Some(bits),
            ..self
        }
    }
    /// Require the number of Z registers each operand names, as in
    /// `{z0.s-z3.s}`, and the stride between them, as in `{z0.s, z8.s}`.
    /// Use one for a single register and zero for any other operand. A
    /// stride of one means consecutive registers. SVE forms take zero
    /// strides. An SME predicate destination counts its P registers, so a
    /// pair such as `{p0.b, p1.b}` is two.
    pub const fn with_registers(self, registers: [u8; 5], stride: [u8; 5]) -> Self {
        Self {
            lists: Some((registers, stride)),
            ..self
        }
    }
    /// Require a ZA array group (zero, `vgx2` or `vgx4`) and the number of
    /// slices in the index range: one for `w8, 0`, two for `w8, 0:1`.
    pub const fn with_group(self, vgx: u8, slices: u8) -> Self {
        Self {
            group: Some((vgx, slices)),
            ..self
        }
    }
    /// Require the element width of the ZA tile or array view, as in
    /// `za.s` or `za1.d`. Zero means an untyped array.
    pub const fn with_za(self, bits: u16) -> Self {
        Self {
            za_bits: Some(bits),
            ..self
        }
    }
    /// Require a horizontal or vertical ZA tile slice.
    pub const fn with_orientation(self, orientation: sme::Orientation) -> Self {
        Self {
            orientation: Some(orientation),
            ..self
        }
    }
    /// Require the extend and lane width of an SVE vector address, as in
    /// `[x0, z1.s, sxtw]`, or of the vector index of ADR.
    pub const fn with_extend(self, extend: sve::Extend, address_bits: u8) -> Self {
        Self {
            extend: Some((extend, address_bits)),
            ..self
        }
    }
    /// The arrangement of a decoded or assembled SVE or SME instruction,
    /// including every qualifier that distinguishes its form.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if let Some(info) = sve::info(i) {
            let [a, b, c, d] = info.element_bits;
            let out = Self::elements([a, b, c, d, 0])
                .with_shift(info.immediate_shift)
                .with_extend(info.extend, info.address_bits)
                .with_registers(sve::form_registers(i.code), [0; 5]);
            return Some(match info.policy {
                sve::Policy::Merge | sve::Policy::Zero => out.with_predicate(info.policy),
                _ => out,
            });
        }
        sme::info(i).map(|info| {
            // A predicate destination can be a pair, as in PEXT and WHILE.
            let mut registers = info.registers;
            if matches!(i.operands[0], Reg(128..=143)) && registers[0] == 0 {
                registers[0] = info.predicate_written.count_ones() as u8;
            }
            Self::elements(info.element_bits)
                .with_registers(registers, info.stride)
                .with_group(info.vgx, info.za_slices)
                .with_za(info.za_bits)
                .with_orientation(info.orientation)
        })
    }
    /// Requested widths in operand order. A uniform request repeats its width.
    pub const fn element_bits(self) -> [u16; 5] {
        self.element_bits
    }
    /// Governing predicate qualifier from [`Self::with_predicate`].
    pub const fn predicate(self) -> Option<sve::Policy> {
        self.predicate
    }
    /// Immediate left shift from [`Self::with_shift`].
    pub const fn shift(self) -> Option<u8> {
        self.shift
    }
    /// Whether [Self::uniform] built the request.
    pub const fn is_uniform(self) -> bool {
        self.uniform
    }
    /// Register counts and strides from [Self::with_registers].
    pub const fn registers(self) -> Option<([u8; 5], [u8; 5])> {
        self.lists
    }
    /// ZA array group and slice count from [Self::with_group].
    pub const fn group(self) -> Option<(u8, u8)> {
        self.group
    }
    /// ZA view width from [Self::with_za].
    pub const fn za_bits(self) -> Option<u16> {
        self.za_bits
    }
    /// ZA tile slice orientation from [`Self::with_orientation`].
    pub const fn orientation(self) -> Option<sme::Orientation> {
        self.orientation
    }
    /// Vector-address extend and lane width from [Self::with_extend].
    pub const fn extend(self) -> Option<(sve::Extend, u8)> {
        self.extend
    }
    fn accepts(self, i: &Instruction<'_>) -> bool {
        let Some(actual) = Self::of(i) else {
            return false;
        };
        let sizes = if self.uniform {
            let bits = self.element_bits[0];
            actual.element_bits.iter().any(|&b| b != 0)
                && actual.element_bits.iter().all(|&b| b == 0 || b == bits)
        } else {
            actual.element_bits == self.element_bits
        };
        fn open<T: PartialEq>(want: Option<T>, got: Option<T>) -> bool {
            want.is_none() || want == got
        }
        sizes
            && open(self.predicate, actual.predicate)
            && open(self.shift, actual.shift)
            && open(self.lists, actual.lists)
            && open(self.group, actual.group)
            && open(self.za_bits, actual.za_bits)
            && open(self.orientation, actual.orientation)
            && open(self.extend, actual.extend)
    }
}

// The encoding spaces of the two families: SVE (op0 = 0010) and the SME
// groups, including SME operations allocated in SVE space. SMSTART and
// SMSTOP are the MSR SVCR forms in system space.
const SVE_SPACE: (u32, u32) = (0x0400_0000, !0x1e00_0000);
const SME_BYTES: [u8; 12] = [
    0x80, 0x81, 0xa0, 0xa1, 0xc0, 0xc1, 0xe0, 0xe1, 0x04, 0x05, 0x25, 0x44,
];
const SVCR_SPACE: (u32, u32) = (0xd503_4000, 0x0000_0fff);
// In unallocated space the walk splits the low register fields only when
// a probe finds a recipe there. The catalog test checks the result
// against the exhaustive effects ledger.
const QUIET: u32 = 0x0000_03ff;

/// Visit the cube of words `base | x` for every subset x of `free`. A
/// decoded recipe fixes the bits outside its variable mask, so the walk
/// splits only on bits that can still change the form.
fn walk(
    base: u32,
    free: u32,
    quiet: u32,
    mask: &impl Fn(u32) -> Option<u32>,
    visit: &mut impl FnMut(u32) -> Result<()>,
) -> Result<()> {
    // The left half keeps this word, so report it at the end of that
    // spine, once its remaining free bits are all variable fields.
    let (rest, form) = match mask(base) {
        Some(m) => (free & !m, base & m == 0),
        None if free & !quiet != 0 || !lively(base, free & quiet, mask) => (free & !quiet, false),
        None => (free, false),
    };
    if rest == 0 {
        return if form { visit(base) } else { Ok(()) };
    }
    let bit = 1u32 << (31 - rest.leading_zeros());
    walk(base, free & !bit, quiet, mask, visit)?;
    walk(base | bit, free & !bit, quiet, mask, visit)
}

/// Once only register fields remain free in unallocated space, probe each
/// single bit and each whole field. A recipe there means a form fixes some
/// of those bits, so the walk splits them too.
fn lively(base: u32, quiet: u32, mask: &impl Fn(u32) -> Option<u32>) -> bool {
    let fields = [0x1f, 0x3e0, 0x1f_0000].map(|f| f & quiet);
    (0..32)
        .map(|b| 1u32 << b)
        .filter(|b| quiet & b != 0)
        .chain(fields.into_iter().filter(|f| f.count_ones() > 1))
        .any(|pattern| mask(base | pattern).is_some())
}

/// Visit every SVE and SME form ID in ascending order within each family.
/// The decoder tries SME first, so SVE excludes the words SME claims.
fn visit_forms(visit: &mut impl FnMut(u32) -> Result<()>) -> Result<()> {
    let sve_mask = |w: u32| {
        if sme::matches(w) {
            None
        } else {
            sve::form_mask(w)
        }
    };
    walk(SVE_SPACE.0, SVE_SPACE.1, QUIET, &sve_mask, visit)?;
    let sme_mask = |w: u32| {
        if sme::matches(w) {
            sme::form_mask(w)
        } else {
            None
        }
    };
    for byte in SME_BYTES {
        walk(u32::from(byte) << 24, 0x00ff_ffff, QUIET, &sme_mask, visit)?;
    }
    walk(SVCR_SPACE.0, SVCR_SPACE.1, 0, &sme_mask, visit)
}

fn name_of(code: u32) -> &'static str {
    if sme::matches(code) {
        sme::form_name(code)
    } else {
        sve::form_name(code)
    }
    .unwrap_or("")
}

fn build(p: Profile, ip: u64, code: u32, args: &[Operand<'_>]) -> Result<Instruction<'static>> {
    if sme::matches(code) {
        sme::assemble(p, ip, sme::Op::from_code(code), args)
    } else {
        sve::assemble(p, ip, sve::Op::from_code(code), args)
    }
}

/// Build each candidate and keep the one with the requested arrangement.
fn choose(
    p: Profile,
    ip: u64,
    args: &[Operand<'_>],
    arrangement: Arrangement,
    candidates: impl Iterator<Item = u32>,
) -> Result<Instruction<'static>> {
    let mut found: Option<Instruction<'static>> = None;
    let mut error = Error::Unsupported;
    for code in candidates {
        match build(p, ip, code, args) {
            Ok(i) if arrangement.accepts(&i) => {
                if found.as_ref().is_some_and(|f| f.code != i.code) {
                    return Err(Error::Context);
                }
                found = Some(i);
            }
            Ok(_) => {
                if error == Error::Unsupported {
                    error = Error::Operand;
                }
            }
            Err(Error::Profile) => error = Error::Profile,
            Err(e @ (Error::Range | Error::Alignment)) if error != Error::Profile => error = e,
            Err(_) if error == Error::Unsupported => error = Error::Operand,
            Err(_) => {}
        }
    }
    found.ok_or(error)
}

/// Select an SVE or SME form by case-insensitive canonical name, operands
/// and element arrangement. Exactly one form must match: a request that
/// several forms accept returns `Error::Context`, and a name without
/// scalable forms returns `Error::Unsupported`. This walks the scalable
/// encoding space on every call. Build a [ScalableIndex] once for
/// repeated selection.
pub fn select_arranged(
    p: Profile,
    ip: u64,
    name: &str,
    args: &[Operand<'_>],
    arrangement: Arrangement,
) -> Result<Instruction<'static>> {
    check(p, ip, args, None)?;
    let mut found: Option<Instruction<'static>> = None;
    let mut error = Error::Unsupported;
    let mut visit = |code: u32| -> Result<()> {
        if !name_of(code).eq_ignore_ascii_case(name) {
            return Ok(());
        }
        match choose(p, ip, args, arrangement, core::iter::once(code)) {
            Ok(i) => {
                if found.replace(i).is_some() {
                    return Err(Error::Context);
                }
            }
            Err(e @ Error::Profile) => error = e,
            Err(e @ (Error::Range | Error::Alignment)) if error != Error::Profile => error = e,
            Err(_) if error == Error::Unsupported => error = Error::Operand,
            Err(_) => {}
        }
        Ok(())
    };
    visit_forms(&mut visit)?;
    found.ok_or(error)
}

/// Caller-owned storage for a [ScalableIndex], usable without an allocator.
pub struct ScalableIndexStorage {
    codes: [u32; Self::CAPACITY],
    len: usize,
}

impl ScalableIndexStorage {
    /// Room for every scalable form ID with spare capacity.
    pub const CAPACITY: usize = 4608;
    /// Storage with no index built yet.
    pub const fn empty() -> Self {
        Self {
            codes: [0; Self::CAPACITY],
            len: 0,
        }
    }
    /// The index, or None before [`Self::get_or_build`] has run.
    pub fn get(&self) -> Option<ScalableIndex<'_>> {
        (self.len != 0).then(|| ScalableIndex {
            codes: &self.codes[..self.len],
        })
    }
    /// The index, building it into this storage on first use. Later calls reuse it. Building
    /// returns `Error::Scratch` if the storage were too small.
    pub fn get_or_build(&mut self) -> Result<ScalableIndex<'_>> {
        if self.len == 0 {
            self.len = ScalableIndex::build(&mut self.codes)?.codes.len();
        }
        Ok(ScalableIndex {
            codes: &self.codes[..self.len],
        })
    }
}

impl Default for ScalableIndexStorage {
    fn default() -> Self {
        Self::empty()
    }
}

/// Every SVE and SME form ID sorted by canonical name, then by ID.
#[derive(Clone, Copy, Debug)]
pub struct ScalableIndex<'a> {
    codes: &'a [u32],
}

impl<'a> ScalableIndex<'a> {
    /// Fill caller storage. A short buffer returns `Error::Scratch` with the
    /// required number of words.
    pub fn build(storage: &'a mut [u32]) -> Result<Self> {
        let mut len = 0;
        visit_forms(&mut |code| {
            if let Some(slot) = storage.get_mut(len) {
                *slot = code;
            }
            len += 1;
            Ok(())
        })?;
        if len > storage.len() {
            return Err(Error::Scratch(len));
        }
        let codes = &mut storage[..len];
        codes.sort_unstable_by(|&a, &b| name_of(a).cmp(name_of(b)).then(a.cmp(&b)));
        Ok(Self { codes })
    }
    /// All form IDs in the index.
    pub fn codes(&self) -> &'a [u32] {
        self.codes
    }
    /// Form IDs with a case-insensitive canonical name.
    pub fn named(&self, name: &str) -> impl Iterator<Item = u32> + 'a {
        let mut key = [0u8; 24];
        let len = name.len().min(key.len());
        key[..len].copy_from_slice(&name.as_bytes()[..len]);
        key[..len].make_ascii_lowercase();
        let valid = name.len() <= key.len();
        let lower = |n: &str| n.as_bytes() < &key[..len];
        let start = self.codes.partition_point(|&c| lower(name_of(c)));
        let codes = self.codes;
        codes[start..]
            .iter()
            .copied()
            .take_while(move |&c| valid && name_of(c).as_bytes() == &key[..len])
    }
    /// As [select_arranged], with a binary search for the candidates.
    pub fn select(
        &self,
        p: Profile,
        ip: u64,
        name: &str,
        args: &[Operand<'_>],
        arrangement: Arrangement,
    ) -> Result<Instruction<'static>> {
        check(p, ip, args, None)?;
        let mut candidates = self.named(name).peekable();
        if candidates.peek().is_none() {
            return Err(Error::Unsupported);
        }
        choose(p, ip, args, arrangement, candidates)
    }
}
