//! Scalable Matrix Extension. An instruction profile describes the available
//! encodings. Streaming mode and ZA are runtime properties of the executing
//! thread. Use [info] and [Info::transition] to reason about them separately.
use super::*;
use Operand::Signed;
pub mod array;
mod fields;
mod lookup;
mod matrix;
pub mod outer;
#[cfg(feature = "format")]
mod text;
pub mod tiles;
pub mod transfer;
mod vector;
use fields::{Arg, Arg::*, Field};
#[cfg(feature = "format")]
pub(super) use text::{listing, render};

/// Whole matrix storage. Numbered tile IDs are distinct from this ID.
pub const ZA: u16 = 688;
/// SME2 512-bit lookup table register.
pub const ZT0: u16 = 689;
/// SVCR.SM, the streaming-mode bit.
pub const SM: u8 = 1;
/// SVCR.ZA, the matrix-enable bit.
pub const ZA_ENABLED: u8 = 2;
const BOTH: u8 = SM | ZA_ENABLED;
const FIRST_TILE: u16 = 672;

/// The form determines the element view and limits the usable tile numbers.
pub fn tile(index: u8) -> Result<Operand<'static>> {
    if index >= 16 {
        return Err(Error::Operand);
    }
    Ok(Reg(FIRST_TILE + u16::from(index)))
}

/// The tile number, 0–15, of a numbered tile register ID from [`tile`], or
/// None for other IDs, including [`ZA`] and [`ZT0`].
pub fn tile_index(id: u16) -> Option<u8> {
    (FIRST_TILE..ZA)
        .contains(&id)
        .then(|| (id - FIRST_TILE) as u8)
}

/// Direction of the ZA tile slices that an instruction accesses.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Orientation {
    /// No tile-slice access.
    #[default]
    None,
    /// Horizontal slices (`ZAnH`), and whole ZA rows.
    Horizontal,
    /// Vertical slices (`ZAnV`).
    Vertical,
}

/// Register effects describe the operands of the current form. Conditional
/// register resets on a change of state are reported by [Info::transition].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Info {
    /// Minimum profile options for this form. SME2 satisfies SME and
    /// SME_B16B16 satisfies SVE_B16B16. ZA.H FADD and FSUB report
    /// SME2 with SME_F8F16 in [Self::extensions] when that route is
    /// active and SME_F16F16 is absent.
    pub options: u64,
    /// Additional requirements in Profile::extensions. SME_F8F16 also
    /// satisfies SME_F8F32. SME2P3 implies SME2P2 and SME2P2 implies
    /// SME2P1. None of these enables the SME2 option on its own.
    pub extensions: u64,
    /// Element width in bits of each operand that has one: tiles, Z register
    /// lists and typed predicates. Zero for other operands.
    pub element_bits: [u16; 5],
    /// Count of consecutive or strided Z registers at each operand.
    pub registers: [u8; 5],
    /// Register-number distance between the members of the Z register list
    /// at each operand: 1 for consecutive registers, 4 or 8 for strided
    /// groups, zero for other operands.
    pub stride: [u8; 5],
    /// Z registers read, bit n for Zn, including every member of a list.
    pub vector_read: u32,
    /// Z registers written, bit n for Zn.
    pub vector_written: u32,
    /// Bit 31 represents SP. The zero register has no backing bit.
    pub gpr_read: u32,
    /// General-purpose registers written, with the same bit layout as
    /// [`Self::gpr_read`].
    pub gpr_written: u32,
    /// PN8 through PN15 alias the corresponding P registers.
    pub predicate_read: u16,
    /// P registers written, bit n for Pn.
    pub predicate_written: u16,
    /// One bit per alias tile ZA0.Q through ZA15.Q. Access to an
    /// unknown slice may touch any part of the indicated tiles.
    pub za_read: u16,
    /// Tiles written, with the same bit layout as [`Self::za_read`].
    pub za_written: u16,
    /// Reads the SME2 lookup table [`ZT0`].
    pub zt0_read: bool,
    /// Writes [`ZT0`].
    pub zt0_written: bool,
    /// Required SVCR bits, checked separately from profile availability.
    pub state_required: u8,
    /// Bits assigned by an immediate SMSTART or SMSTOP.
    pub state_written: u8,
    /// Values assigned to the bits of [`Self::state_written`]: set by
    /// SMSTART and cleared by SMSTOP.
    pub state_value: u8,
    /// Direction of a tile-slice access, [`Orientation::None`] otherwise.
    pub orientation: Orientation,
    /// Element view of the tile or array, zero if untyped.
    pub za_bits: u16,
    /// Number of slices in the explicit index range, per group.
    pub za_slices: u8,
    /// Explicit VGx2 or VGx4 grouping of an array operand. Otherwise zero.
    pub vgx: u8,
    /// Transfer element size. Zero for untyped scalable rows, 512 for ZT0.
    pub memory_bits: u16,
    /// Number of vector-length units transferred, Z registers or ZA rows.
    /// Zero without a scalable memory transfer.
    pub memory_vectors: u8,
    /// The memory displacement is a multiplier of SVL in bytes.
    pub scaled: bool,
    /// Non-temporal LDNT1 or STNT1.
    pub non_temporal: bool,
}

/// Effects of a successful transition under a supplied incoming SVCR.
/// A change of SM zeroes Z, P and FFR and resets FP status. Enabling ZA zeroes matrix state,
/// disabling it leaves that state arbitrary. ZT0 participates on SME2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transition {
    /// SVCR bits [`SM`] and [`ZA_ENABLED`] after the instruction.
    pub state: u8,
    /// SM changes: Z, P and FFR are zeroed and FP status is reset. See
    /// [`Self::fpsr_reset`] and [`Self::fpmr_reset`].
    pub reset_sve: bool,
    /// ZA becomes enabled, which zeroes ZA, and ZT0 on SME2.
    pub zero_za: bool,
    /// ZA becomes disabled, which leaves ZA, and ZT0 on SME2, arbitrary.
    pub invalidate_za: bool,
}
impl Transition {
    /// FPSR replacement caused by changing SM. This sets QC and all six
    /// cumulative exception flags. None means no reset from this transition.
    pub const fn fpsr_reset(self) -> Option<u32> {
        if self.reset_sve {
            Some(0x0800_009f)
        } else {
            None
        }
    }

    /// FPMR replacement caused by changing SM on processors with FPMR.
    /// This does not imply the processor implements the register.
    pub const fn fpmr_reset(self) -> Option<u64> {
        if self.reset_sve { Some(0) } else { None }
    }
}

impl Info {
    /// Minimum streaming vector length for these operand shapes. In
    /// particular, a four-slice doubleword tile move needs at least 256
    /// bits. SVL is independent of the static profile and SVCR bits.
    pub fn minimum_svl(self) -> u16 {
        if self.orientation != Orientation::None && self.za_bits == 64 && self.za_slices == 4 {
            256
        } else {
            128
        }
    }

    /// Check the two modeled SVCR bits. Privilege, access traps, exceptions,
    /// data-dependent writes to SVCR and control flow are outside this helper.
    pub fn transition(self, incoming: u8) -> Result<Transition> {
        if incoming & !BOTH != 0 || incoming & self.state_required != self.state_required {
            return Err(Error::Context);
        }
        let state = (incoming & !self.state_written) | self.state_value;
        let changed = incoming ^ state;
        Ok(Transition {
            state,
            reset_sve: changed & SM != 0,
            zero_za: changed & state & ZA_ENABLED != 0,
            invalidate_za: changed & incoming & ZA_ENABLED != 0,
        })
    }
    /// An instruction with an active SVE2.1 path can also use ordinary
    /// vector lengths, including non-power-of-two multiples of 128 bits.
    pub fn accepts_length(self, bits: u16) -> bool {
        (128..=2048).contains(&bits)
            && if self.options == SVE2 {
                bits.is_multiple_of(128)
            } else {
                bits.is_power_of_two()
            }
    }
    fn length_bytes(self, bits: u16) -> Option<u32> {
        self.accepts_length(bits).then_some(u32::from(bits) / 8)
    }
    /// Maximum contiguous footprint in bytes before predicate filtering.
    /// ZT0 has fixed size. Scalable forms require a supported SVL in bits.
    pub fn transfer_bytes(self, svl_bits: u16) -> Option<u32> {
        if self.memory_bits == 512 {
            return Some(64);
        }
        if self.memory_vectors == 0 {
            return None;
        }
        Some(self.length_bytes(svl_bits)? * u32::from(self.memory_vectors))
    }
    /// Byte offset of a `MUL VL` address for an SVL in bits: the multiplier
    /// times SVL in bytes. None for an unscaled address, a length that
    /// [`Self::accepts_length`] rejects, or overflow.
    pub fn byte_offset(self, svl_bits: u16, multiplier: i64) -> Option<i64> {
        if !self.scaled {
            return None;
        }
        multiplier.checked_mul(i64::from(self.length_bytes(svl_bits)?))
    }
}

/// A fixed encoding with variable operands cleared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Op(u32);
impl Op {
    /// Wrap a word as a candidate form ID without checking it. Assembly and
    /// the catalogs reject a word that is not an SME form ID.
    pub const fn from_code(code: u32) -> Self {
        Self(code)
    }
    /// The form ID: the instruction word with every operand field clear.
    pub const fn code(self) -> u32 {
        self.0
    }
    /// SMSTART with its SVCR mask clear. The operand is the mask: [`SM`],
    /// [`ZA_ENABLED`] or both.
    pub const SMSTART: Self = Self(0xd503_417f);
    /// SMSTOP with its SVCR mask clear. The operand is the mask: [`SM`],
    /// [`ZA_ENABLED`] or both.
    pub const SMSTOP: Self = Self(0xd503_407f);
    /// ZERO { mask }: zero the ZA.D tiles selected by an eight-bit mask.
    pub const ZERO: Self = Self(0xc008_0000);
    /// ZERO { ZT0 }: zero the SME2 lookup table.
    pub const ZERO_ZT0: Self = Self(0xc048_0001);
    /// ADDSVL Xd|SP, Xn|SP, #imm: add a multiple of the streaming vector
    /// length in bytes.
    pub const ADDSVL: Self = Self(0x0420_5800);
    /// ADDSPL Xd|SP, Xn|SP, #imm: add a multiple of the streaming predicate
    /// length in bytes.
    pub const ADDSPL: Self = Self(0x0460_5800);
    /// RDSVL Xd, #imm: a multiple of the streaming vector length in bytes.
    pub const RDSVL: Self = Self(0x04bf_5800);
    fn form(self) -> Option<Form> {
        let f = recipe(self.0)?;
        (self.0 & f.mask() == 0).then_some(f)
    }
    // Catalogs with valid zero-field operands can expose a template
    // under the primary feature route. State changes need a nonzero mask.
    fn template(self) -> Result<Instruction<'static>> {
        let f = self.form().ok_or(Error::Unsupported)?;
        let p = A64.with_options(f.feature).with_extensions(f.extensions);
        let mut i = Instruction::new(p, 0, &[], 0, "");
        decode(&mut i, self.code())?;
        i.advance = 4;
        Ok(i)
    }
    /// The form of a decoded or assembled SME instruction, including an
    /// unavailable one, or None for other targets, modes and forms.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        Self::instruction_form(i)?;
        Some(Self(i.code))
    }
    fn instruction_form(i: &Instruction<'_>) -> Option<Form> {
        if i.profile.target != Target::Arm || i.profile.mode != 64 || i.modifiers & MATRIX == 0 {
            return None;
        }
        Self(i.code).form()
    }
}

/// Construct from explicit operands. A tile slice uses three operands
/// (tile, W register, first index). Array arithmetic uses an implicit ZA,
/// then W register, first index, source registers and an optional lane.
#[cfg(feature = "asm")]
pub fn assemble(
    p: Profile,
    ip: u64,
    op: Op,
    operands: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    validate(p, ip)?;
    if p.mode != 64 {
        return Err(Error::Profile);
    }
    if operands.len() > 5 || operands.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    let mut i = Instruction::new(p, ip, &[], op.0, "");
    i.operands[..operands.len()].copy_from_slice(operands);
    i.modifiers = op.form().ok_or(Error::Unsupported)?.modifiers();
    let w = encode(&i)?;
    let mut built = Instruction::new(p, ip, &[], 0, "");
    decode(&mut built, w)?;
    if i.code != built.code || i.operands != built.operands || i.modifiers != built.modifiers {
        return Err(Error::Operand);
    }
    built.advance = 4;
    Ok(built)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Simple,
    State(bool),
    Zero,
    Tile,
    Slice {
        vertical: bool,
        count: u8,
    },
    Row,
    MoveTable,
    MoveTableVector,
    Lookup,
    SelectPredicate,
    Array {
        at: u8,
        size: u8,
        count: u8,
        vgx: u8,
        read: bool,
        write: bool,
    },
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Alternative {
    None,
    Sve2p1,
    F8F16,
}

#[derive(Clone, Copy)]
struct Form {
    name: &'static str,
    feature: u64,
    extensions: u64,
    args: [Arg; 5],
    reads: u8,
    writes: u8,
    kind: Kind,
    state: u8,
    alternative: Alternative,
    indexed: bool,
    // Union of the operand fields, computed where the arguments are built
    // so that constant arguments fold.
    mask: u32,
}
#[inline(always)]
fn form(name: &'static str, feature: u64, args: [Arg; 5], reads: u8, writes: u8) -> Form {
    let indexed = matches!(args[0], Address(fields::Address::Index(..)))
        || matches!(args[1], Address(fields::Address::Index(..)))
        || matches!(args[2], Address(fields::Address::Index(..)))
        || matches!(args[3], Address(fields::Address::Index(..)))
        || matches!(args[4], Address(fields::Address::Index(..)));
    Form {
        name,
        feature,
        extensions: 0,
        mask: args[0].mask() | args[1].mask() | args[2].mask() | args[3].mask() | args[4].mask(),
        args,
        reads,
        writes,
        kind: Kind::Simple,
        state: SM,
        alternative: Alternative::None,
        indexed,
    }
}
impl Form {
    fn requiring(mut self, extensions: u64) -> Self {
        self.extensions = extensions;
        self
    }
    fn read_mask(&self, operands: &[Operand<'_>]) -> u8 {
        // MOVT ZT0[off, mul vl], Zn zero-fills on the initial update.
        // Later updates merge with the previous table for short SVLs.
        if self.kind == Kind::MoveTableVector && operands[1] != Imm(0) {
            self.reads | 1
        } else {
            self.reads
        }
    }
    fn shape(mut self, kind: Kind, state: u8) -> Self {
        self.kind = kind;
        self.state = state;
        self
    }
    fn mask(&self) -> u32 {
        self.mask
    }
    // Both checked writing and metadata queries can receive edited
    // instructions. Shared fields must name the same register, and an
    // offset or lane must fit its shape even if the form is disabled.
    fn checked_word(&self, i: &Instruction<'_>) -> Result<u32> {
        if i.modifiers != self.modifiers() {
            return Err(Error::Operand);
        }
        let mut w = i.code;
        for (a, o) in self.args.iter().zip(i.operands) {
            w |= a.put(o)?;
        }
        if self.args.map(|a| a.get(w)) != i.operands
            || matches!(self.kind, Kind::State(_)) && i.operands[0] == Imm(0)
        {
            return Err(Error::Operand);
        }
        Ok(w)
    }
    fn modifiers(&self) -> u64 {
        MATRIX | if self.indexed { INDEXED } else { 0 }
    }
    fn non_streaming(&self, p: Profile) -> bool {
        self.alternative == Alternative::Sve2p1
            && p.options & SVE2 != 0
            && p.extensions & (ext::SVE2P1 | ext::SVE2P2 | ext::SVE2P3) != 0
    }
    // Report the selected SME gate. Keep the primary gate when both
    // routes are present, or when neither route is available.
    fn requirements(&self, p: Profile) -> (u64, u64) {
        if self.alternative == Alternative::F8F16
            && p.options & (SME2 | SME_F16F16) == SME2
            && p.extensions & ext::SME_F8F16 != 0
        {
            (SME2, ext::SME_F8F16)
        } else {
            (self.feature, self.extensions)
        }
    }
    fn enabled(&self, p: Profile) -> bool {
        if self.non_streaming(p) {
            return true;
        }
        let enabled = p.options
            | if p.options & SME2 != 0 { SME } else { 0 }
            | if p.options & SME_B16B16 != 0 {
                SVE_B16B16
            } else {
                0
            };
        let extensions = p.extensions
            | if p.extensions & ext::SME2P3 != 0 {
                ext::SME2P2 | ext::SME2P1
            } else if p.extensions & (ext::SME2P2 | ext::SSVE_BITPERM | ext::SSVE_AES) != 0 {
                ext::SME2P1
            } else {
                0
            }
            | if p.extensions & ext::SME_F8F16 != 0 {
                ext::SME_F8F32
            } else {
                0
            };
        let (feature, required) = self.requirements(p);
        enabled & feature == feature && extensions & required == required
    }
}
const B: u8 = 0;
const H: u8 = 1;
const S: u8 = 2;
const D: u8 = 3;
const Q: u8 = 4;
const WHOLE: u8 = 5;
fn bits(size: u8) -> u16 {
    if size == WHOLE { 0 } else { 8 << size }
}

#[inline]
pub(super) fn matches(w: u32) -> bool {
    matches!(
        w >> 24,
        0x80 | 0x81 | 0xa0 | 0xa1 | 0xc0 | 0xc1 | 0xe0 | 0xe1
    ) || matrix::candidate(w) && matrix::extra(w).is_some()
}
/// [matches] for a word of the SVE encoding space (`sve::matches`),
/// decided without building the SME form.
#[inline(always)]
pub(crate) fn claims_scalable(w: u32) -> bool {
    matrix::claims_scalable(w)
}
fn recipe(w: u32) -> Option<Form> {
    // Each lookup returns directly in place, and sets Alternative::Sve2p1
    // itself when the form is shared with SVE2.1.
    match w >> 24 {
        0xa0 | 0xa1 if w & (1 << 23) == 0 => vector::memory(w),
        0x80 | 0x81 | 0xa0 | 0xa1 => outer::recipe(w),
        0xe0 | 0xe1 => matrix::transfer(w),
        0xc0 => matrix::movement(w),
        // In 0xc1, vector::lookup and array::lookup are disjoint on bits 21 and 15.
        0xc1 if w & 0x20_8000 == 0x20_8000 => vector::lookup(w),
        0xc1 => array::lookup(w),
        _ => matrix::extra(w),
    }
}
/// The variable-field mask of the recipe for a word, for the selection
/// catalog walk. A form ID is a word whose mask bits are all clear.
#[cfg(feature = "asm")]
pub(crate) fn form_mask(w: u32) -> Option<u32> {
    recipe(w).map(|f| f.mask())
}
/// The canonical name of a form ID.
#[cfg(feature = "asm")]
pub(crate) fn form_name(code: u32) -> Option<&'static str> {
    Op::from_code(code).form().map(|f| f.name)
}

/// The compact reader's selection, with the same checks and errors as
/// [decode] but without operands. None leaves the unallocated SVCR
/// selector to the general reader.
pub(crate) fn brief(p: &Profile, w: u32) -> Result<Option<a64::base::Head>> {
    // Read the fields in place, as for SVE.
    let found = recipe(w);
    let Some(f) = &found else {
        return Err(Error::Unsupported);
    };
    if matches!(f.kind, Kind::State(_)) && f.args[0].get(w) == Imm(0) {
        return Ok(None);
    }
    Ok(Some(a64::base::Head::of(
        a64::base::Kind::Matrix,
        w & !f.mask(),
        f.modifiers(),
        Flow::Next,
        f.enabled(*p),
    )))
}

#[inline(never)]
pub(crate) fn name(w: u32) -> &'static str {
    recipe(w).expect("validated SME form").name
}

#[inline(never)]
pub(crate) fn write_operands(w: u32, out: &mut [Operand<'_>; 5]) {
    *out = recipe(w)
        .expect("validated SME form")
        .args
        .map(|a| a.get(w));
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let f = recipe(w).ok_or(Error::Unsupported)?;
    let args = f.args.map(|a| a.get(w));
    if matches!(f.kind, Kind::State(_)) && args[0] == Imm(0) {
        // MSR SVCR with neither SM nor ZA selected names no PSTATE field.
        return system::unallocated_pstate(i, w);
    }
    i.available = f.enabled(i.profile);
    i.modifiers = f.modifiers();
    set(
        i,
        w & !f.mask(),
        f.name,
        &args,
        f.read_mask(&args),
        f.writes,
    );
    if f.name.starts_with("while") {
        i.effects.written = NF | ZF | CF;
        i.effects.cleared = VF;
    }
    Ok(())
}
#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>) -> Result<u32> {
    let f = Op(i.code).form().ok_or(Error::Unsupported)?;
    if !i.available || !f.enabled(i.profile) {
        return Err(Error::Profile);
    }
    f.checked_word(i)
}

fn gpr(r: u16) -> Option<u32> {
    Some(match r {
        0..=30 | 32..=62 => 1 << (r & 31),
        SP => 1 << 31,
        XZR => 0,
        _ => return None,
    })
}
/// FPCR, FPMR and FPSR use of an SME floating-point form, following the
/// same per-element rules as [sve::fp_controls]. None for other forms and
/// for the widening and non-widening BF16 outer products and BF16
/// arithmetic without widening, whose element semantics are unclassified.
pub fn fp_controls(i: &Instruction<'_>) -> Option<simd::FpControls> {
    sve::fpstatus::sme_controls(i, &info(i)?)
}

/// Recover scalable effects for SME forms even if disabled in this profile.
/// The masks describe potential accesses. They do not model inactive lanes,
/// FP status, traps or individual bytes. Array operations indexed by W8..W11
/// conservatively access the entire matrix. For partial writes, unchanged
/// bytes alone do not count as reads. MOVT with a nonzero vector offset
/// explicitly merges ZT0. Invalid operand edits yield no metadata.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    use fields::Address as Addr;
    let f = Op::instruction_form(i)?;
    f.checked_word(i).ok()?;
    let (feature, extensions, state_required) = if f.non_streaming(i.profile) {
        (SVE2, ext::SVE2P1, 0)
    } else {
        let (feature, extensions) = f.requirements(i.profile);
        (feature, extensions, f.state)
    };
    let mut out = Info {
        options: feature,
        extensions,
        state_required,
        ..Info::default()
    };
    match f.kind {
        Kind::State(start) => {
            let Imm(mask @ 1..=3) = i.operands[0] else {
                return None;
            };
            out.state_written = mask as u8;
            if start {
                out.state_value = mask as u8
            }
        }
        Kind::Zero => {
            if let Imm(mask @ 0..=255) = i.operands[0] {
                out.za_written = mask as u16 * 0x101
            }
        }
        Kind::Slice {
            vertical, count, ..
        } => {
            out.orientation = if vertical {
                Orientation::Vertical
            } else {
                Orientation::Horizontal
            };
            out.za_slices = count;
        }
        Kind::Row => {
            out.orientation = Orientation::Horizontal;
            out.za_slices = 1;
        }
        Kind::Array {
            size,
            count,
            vgx,
            read,
            write,
            ..
        } => {
            out.za_slices = count;
            out.za_bits = bits(size);
            out.vgx = vgx;
            if read {
                out.za_read = u16::MAX
            }
            if write {
                out.za_written = u16::MAX
            }
        }
        _ => {}
    }
    let reads = f.read_mask(&i.operands);
    for (n, (a, o)) in f.args.into_iter().zip(i.operands).enumerate() {
        let read = reads & (1 << n) != 0;
        let write = f.writes & (1 << n) != 0;
        let mut zm = 0u32;
        let mut pm = 0u16;
        let mut xm = 0u32;
        let mut za = 0u16;
        match (a, o) {
            (Fixed(ZA), Reg(ZA)) => za = u16::MAX,
            (Fixed(ZT0), Reg(ZT0)) => {
                out.zt0_read = read;
                out.zt0_written = write;
            }
            (Tile(_, s), Reg(id)) => {
                let t = tile_index(id)?;
                if t >= 1 << s {
                    return None;
                }
                za = [0xffff, 0x5555, 0x1111, 0x0101, 1][s as usize] << t;
                out.za_bits = bits(s);
                out.element_bits[n] = bits(s);
            }
            (
                Vect {
                    size,
                    count,
                    stride,
                    bank,
                    mask,
                    ..
                },
                Reg(r @ 96..=127),
            ) => {
                bank.pack((r - 96) as u8, mask)?;
                out.element_bits[n] = bits(size);
                out.registers[n] = count;
                out.stride[n] = stride;
                for k in 0..count {
                    zm |= 1u32 << ((r as u8 - 96 + stride * k) & 31);
                }
            }
            (P(_, kind), Reg(r @ 128..=143)) => {
                pm = 1 << (r - 128);
                use fields::Pred::*;
                if let Typed(s) | Pair(s) | WrappingPair(s) | CounterSized(s, _) = kind {
                    out.element_bits[n] = bits(s)
                }
                if matches!(kind, Pair(_) | WrappingPair(_)) {
                    pm |= pm.rotate_left(1)
                }
            }
            (X(..) | W(..), Reg(r)) => xm = gpr(r)?,
            (Address(addr), Mem(m)) => {
                out.gpr_read |= gpr(m.base)?;
                out.non_temporal = f.name.starts_with("ldnt") || f.name.starts_with("stnt");
                match addr {
                    Addr::Fixed => out.memory_bits = 512,
                    Addr::Row => {
                        out.memory_vectors = 1;
                        out.scaled = true;
                    }
                    Addr::Index(s, count) | Addr::Scaled(s, count) => {
                        out.memory_vectors = count;
                        out.memory_bits = bits(s);
                        out.scaled = matches!(addr, Addr::Scaled(..));
                        if !out.scaled {
                            out.gpr_read |= gpr(m.index)?;
                        }
                    }
                }
            }
            (End, Operand::None)
            | (Signed6, Signed(_))
            | (Shift(..) | Number(..) | Length(_), Imm(_)) => {}
            _ => return None,
        }
        if read {
            out.vector_read |= zm;
            out.predicate_read |= pm;
            out.gpr_read |= xm;
            out.za_read |= za;
        }
        if write {
            out.vector_written |= zm;
            out.predicate_written |= pm;
            out.gpr_written |= xm;
            out.za_written |= za;
        }
    }
    Some(out)
}
