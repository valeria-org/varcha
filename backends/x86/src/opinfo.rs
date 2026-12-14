//! OpCodeInfo-style metadata for each form ID. Everything here is derived
//! at query time from Varcha's own form recipes: the checked constructor
//! builds a representative, the encoder emits it and the decoder reports
//! which fields it ignores. Nothing is copied from another library.
use super::*;
use forms::Form;
mod derive;
mod sample;
#[cfg(test)]
mod tests;
mod text;
pub use sample::OperandShape;
pub use text::{InstructionString, OpCodeString};

// Modifier sets that are part of a form ID. Order matters: the scan only
// tries the APX variants after a plain, EVEX or REX2 recipe exists.
const CODE_MODS: [u64; 8] = [
    0,
    EVEX,
    REX2,
    REX2 | PPX,
    EVEX | NF,
    EVEX | NDD,
    EVEX | NF | NDD,
    EVEX | PPX,
];
const BASE_MODS: usize = 3;

/// Modifiers encoded in a form ID: APX selectors, PPX, the source condition
/// of CCMP and CTEST, and ZU, which the ID stores as its sub-operation.
pub(super) fn code_mods(code: u32) -> u64 {
    let mut mods = u64::from((code >> 18) & 15) | (u64::from((code >> 22) & 1) * PPX);
    mods |= u64::from((code >> 23) & 15) << 28;
    let op = forms::key(code);
    let g = ((code >> 10) & 15) as u8;
    if mods & EVEX != 0 && op != 0xd6 && (code >> 27) & 7 == 1 && apx::upper(op, g) {
        mods |= ZU;
    }
    mods
}

pub(super) fn split(code: u32) -> (u16, u8, u8, u8) {
    (
        forms::key(code),
        ((code >> 10) & 15) as u8,
        forms::from_size_tag(((code >> 14) & 15) as u8),
        ((code >> 27) & 7) as u8,
    )
}

// Only these recipes read the address size: fixed 0F 01 operations,
// PadLock, APX map 4 and JCXZ. Other recipes ignore the argument.
fn address_recipe(op: u16, g: u8) -> bool {
    fixed01::contains(op, g) || padlock::opcode(op) || apx::custom(op) || op == 0xe3
}

// The recipe for one candidate. Try the native address width first.
fn recipe(op: u16, g: u8, size: u8, subop: u8, mods: u64, mode: u8) -> Option<Form> {
    let alt = if mode == 32 { 16 } else { 32 };
    let f = match forms::form(op, g, size, mode, mods, subop) {
        Ok(f) => f,
        Err(_) if address_recipe(op, g) => forms::form(op, g, size, alt, mods, subop).ok()?,
        Err(_) => return None,
    };
    let (o, h, s, k) = split(f.id(mods));
    (o == op && h == g && s == size && k == subop).then_some(f)
}

// Validation can also depend on a writemask or on 67h. Neither is part
// of the ID.
fn recognized(f: Form, p: Profile, mods: u64) -> bool {
    [0, ADDR_OVERRIDE, 1 << 16, ADDR_OVERRIDE | 1 << 16]
        .iter()
        .any(|&x| f.validate(p, mods | x).is_ok())
}

/// Every CPU feature switch, without changing the decoding dialect.
/// Construction requires availability, while metadata describes a form
/// independently of whether the selected CPU implements it.
pub(super) fn enabled(p: Profile) -> Profile {
    p.with_options(p.options | ALL_FEATURES)
        .with_extensions(p.extensions | ALL_EXTENSIONS)
        .with_extensions_1(
            p.extensions_1
                | SYSTEM_EXTENSIONS
                | AVX10
                | AVX10_2
                | AVX10_3
                | AVX10_2_AUX
                | AVX10_1_AUX
                | AVX10_BMM
                | AVX10_BFLY
                | ACE1
                | AMX_AVX512
                | OLD_FPU
                | MOV_TR,
        )
        .with_extensions_2((p.extensions_2 | DEFAULT_EXTENSIONS_2) & !GENERATIONS)
}

pub(super) fn build(
    p: Profile,
    f: Form,
    mods: u64,
    shape: OperandShape,
) -> Option<Instruction<'static>> {
    sample::build(enabled(p), f, f.id(mods), mods, shape, false)
}

pub(super) fn encodable(p: Profile, f: Form, mods: u64) -> bool {
    build(p, f, mods, OperandShape::Register).is_some()
        || build(p, f, mods, OperandShape::Memory).is_some()
}

/// The checked recipe of a form ID under a profile.
pub(super) fn resolve(p: Profile, code: u32) -> Result<(Form, u64)> {
    check(p)?;
    let (op, g, size, subop) = split(code);
    let mods = code_mods(code);
    let f = recipe(op, g, size, subop, mods, p.mode as u8).ok_or(Error::Unsupported)?;
    if f.id(mods) != code || !recognized(f, p, mods) {
        return Err(Error::Unsupported);
    }
    Ok((f, mods))
}

/// Iterator over every form ID that the profile's rules recognize, in
/// ascending opcode key order. The walk visits each opcode key, group,
/// width, sub-operation and APX selector once. It allocates nothing but
/// performs millions of recipe lookups, so cache the result if needed.
#[derive(Clone, Debug)]
pub struct Forms {
    p: Profile,
    op: u16,
    g: u8,
    tag: u8,
    subop: u8,
    pending: [u32; 24],
    len: u8,
    next: u8,
}

/// Enumerate all form IDs recognized under `p` that the checked constructor
/// can build, independently of CPU features. Dialect switches such as MPX,
/// Knights Corner or the Cyrix extensions select additional or different
/// forms. Use `op_info` for the metadata of each one.
pub fn forms(p: Profile) -> Forms {
    let done = check(p).is_err();
    Forms {
        p,
        op: if done { 0x1000 } else { 0 },
        g: 0,
        tag: 0,
        subop: 0,
        pending: [0; 24],
        len: 0,
        next: 0,
    }
}

/// Every recipe at one point of the walk, before checking the profile.
/// Recipes depend on the mode through the address width and APX only.
pub(super) fn candidates(
    op: u16,
    g: u8,
    tag: u8,
    subop: u8,
    mode: u8,
    out: &mut impl FnMut(Form, u64),
) {
    let size = forms::from_size_tag(tag);
    let mut live = false;
    for (k, &base) in CODE_MODS.iter().enumerate() {
        if k >= BASE_MODS && !live {
            break;
        }
        if base & (REX2 | NF | NDD | PPX) != 0 && mode != 64 {
            continue;
        }
        let mut extra = [base; 17];
        let mut count = 1;
        if base & EVEX != 0 && base & PPX == 0 && apx::upper(op, g) {
            extra[count] = base | ZU;
            count += 1;
        }
        if base == EVEX && conditional::applies(op, g, base) {
            for c in 1..16 {
                extra[count] = base | (c << 28);
                count += 1;
            }
        }
        for &mods in &extra[..count] {
            if let Some(f) = recipe(op, g, size, subop, mods, mode) {
                live = true;
                out(f, mods);
            }
        }
    }
}

/// Whether a recipe is a form of the profile: its rules recognize it and
/// the checked constructor builds a representative.
pub(super) fn member(p: Profile, f: Form, mods: u64) -> bool {
    recognized(f, p, mods) && encodable(p, f, mods)
}

impl Forms {
    fn fill(&mut self) {
        let p = self.p;
        let (pending, len) = (&mut self.pending, &mut self.len);
        candidates(
            self.op,
            self.g,
            self.tag,
            self.subop,
            p.mode as u8,
            &mut |f, mods| {
                if member(p, f, mods) && usize::from(*len) < pending.len() {
                    pending[usize::from(*len)] = f.id(mods);
                    *len += 1;
                }
            },
        );
    }
    fn advance(&mut self) {
        self.subop += 1;
        if self.subop < 8 {
            return;
        }
        self.subop = 0;
        loop {
            self.tag += 1;
            if self.tag >= 16 {
                self.tag = 0;
                self.g += 1;
                if self.g >= 16 {
                    self.g = 0;
                    self.op += 1;
                }
            }
            if forms::size_tag(forms::from_size_tag(self.tag)) == self.tag {
                break;
            }
        }
    }
}

impl Iterator for Forms {
    type Item = u32;
    fn next(&mut self) -> Option<u32> {
        loop {
            if self.next < self.len {
                self.next += 1;
                return Some(self.pending[usize::from(self.next - 1)]);
            }
            if self.op >= 0x1000 {
                return None;
            }
            self.len = 0;
            self.next = 0;
            self.fill();
            self.advance();
        }
    }
}

/// Build a representative instruction of a form with the requested operand
/// shape. Registers use low numbers and memory uses BX, EBX or RBX with an
/// optional index, so the result encodes in every mode that has the form.
/// The result's profile is `p` with every CPU feature enabled. Dialect
/// switches are unchanged.
/// Fails with `Unsupported` if the profile does not recognize the ID and
/// with `Operand` if no representative of that shape passes `from_code`.
pub fn representative(p: Profile, code: u32, shape: OperandShape) -> Result<Instruction<'static>> {
    let (f, mods) = resolve(p, code)?;
    build(p, f, mods, shape).ok_or(Error::Operand)
}

/// Encoding space of a form.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum Encoding {
    /// Legacy and REX prefixes with the one-, two- or three-byte opcode maps.
    Legacy,
    /// APX REX2 prefix on a legacy map 0 or map 1 opcode.
    Rex2,
    /// VEX prefix (C4 or C5).
    Vex,
    /// EVEX vector forms and APX promoted forms in map 4.
    Evex,
    /// AMD XOP prefix (8F with map select 8, 9 or 0Ah).
    Xop,
    /// AMD 3DNow! with its trailing opcode byte.
    D3Now,
    /// Knights Corner MVEX.
    Mvex,
}

/// Opcode map, independent of how the prefix selects it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum OpcodeMap {
    /// One-byte legacy opcodes, and REX2 or EVEX map 0.
    Primary,
    /// Two-byte map 0F, or VEX, EVEX and REX2 map 1.
    Map0F,
    /// Three-byte map 0F 38, or VEX and EVEX map 2.
    Map0F38,
    /// Three-byte map 0F 3A, or VEX and EVEX map 3.
    Map0F3A,
    /// APX promoted legacy instructions.
    Map4,
    /// EVEX map 5.
    Map5,
    /// EVEX map 6.
    Map6,
    /// VEX or EVEX map 7.
    Map7,
    /// XOP map 8.
    Xop8,
    /// XOP map 9.
    Xop9,
    /// XOP map 0Ah.
    XopA,
    /// 3DNow! (0F 0F) with the opcode in the trailing byte.
    Map0F0F,
}

/// Prefix that selects the operation, as opposed to one modifying it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum MandatoryPrefix {
    /// The form does not distinguish prefixes, or only for operand size.
    None,
    /// No prefix. Adding 66, F2 or F3 selects another form or is invalid.
    Np,
    /// 66h, or `pp` = 1 in a VEX, EVEX or XOP prefix.
    P66,
    /// F3h, or `pp` = 2 in a VEX, EVEX or XOP prefix.
    PF3,
    /// F2h, or `pp` = 3 in a VEX, EVEX or XOP prefix.
    PF2,
}

/// The W bit in REX, REX2, VEX, EVEX, XOP or MVEX.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum WBit {
    /// The form requires W = 0.
    W0,
    /// The form requires W = 1.
    W1,
    /// Ignored in the selected mode.
    Ignored,
}

/// VEX.L, EVEX.L'L, XOP.L or MVEX vector length.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum VectorLength {
    /// 128-bit vectors (L = 0).
    L128,
    /// 256-bit vectors (L = 1).
    L256,
    /// 512-bit vectors (EVEX L'L = 2, or MVEX).
    L512,
    /// Ignored, as for most scalar operations.
    Ignored,
}

/// Register file of an operand.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum RegisterClass {
    /// 8-bit general registers, including AH, CH, DH and BH.
    Gpr8,
    /// 16-bit general registers.
    Gpr16,
    /// 32-bit general registers.
    Gpr32,
    /// 64-bit general registers.
    Gpr64,
    /// Segment registers.
    Segment,
    /// Control registers (CRn).
    Control,
    /// Debug registers (DRn).
    Debug,
    /// Legacy test registers TR0 through TR7.
    Test,
    /// x87 stack registers ST(0) through ST(7).
    St,
    /// MMX registers MM0 through MM7.
    Mmx,
    /// 128-bit XMM registers.
    Xmm,
    /// 256-bit YMM registers.
    Ymm,
    /// 512-bit ZMM registers.
    Zmm,
    /// AVX-512 opmask registers k0 through k7.
    Opmask,
    /// MPX bound registers (BNDn).
    Bound,
    /// AMX tile registers TMM0 through TMM7.
    Tile,
    /// The ACE block scale register BSR0.
    BlockScale,
}

impl RegisterClass {
    /// The class of a register value. None for unknown IDs.
    pub fn of(r: Register) -> Option<Self> {
        Some(if r.id() == Register::BSR0.id() {
            Self::BlockScale
        } else if r.is_bnd() {
            Self::Bound
        } else if r.is_tr() {
            Self::Test
        } else if r.is_cr() {
            Self::Control
        } else if r.is_dr() {
            Self::Debug
        } else if r.is_tmm() {
            Self::Tile
        } else if r.is_segment() {
            Self::Segment
        } else if r.is_st() {
            Self::St
        } else if r.is_mm() {
            Self::Mmx
        } else if r.is_opmask() {
            Self::Opmask
        } else {
            match (r.bits(), r.id() >= 133) {
                (512, _) => Self::Zmm,
                (256, _) => Self::Ymm,
                (128, true) => Self::Xmm,
                (8, false) => Self::Gpr8,
                (16, false) => Self::Gpr16,
                (32, false) => Self::Gpr32,
                (64, false) => Self::Gpr64,
                _ => return None,
            }
        })
    }
}

/// Encoding field that carries a register number.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Field {
    /// ModRM.reg, with REX, REX2, VEX or EVEX extensions.
    Reg,
    /// ModRM.rm.
    Rm,
    /// VEX, EVEX, XOP or MVEX vvvv, including the APX new data destination.
    Vvvv,
    /// Low three opcode bits.
    Opcode,
    /// Bits 7:4 of the trailing immediate byte.
    Is4,
}

/// What a form accepts at one operand position.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum OperandKind {
    /// A register of the class, numbered by the given encoding field.
    Register(RegisterClass, Field),
    /// ModRM.rm register or memory.
    RegisterOrMemory(RegisterClass),
    /// ModRM memory only.
    Memory,
    /// Vector SIB memory with the given index register class.
    VectorMemory(RegisterClass),
    /// Memory with a required base and index pair, as in BNDLDX and TILELOADD.
    IndexedMemory,
    /// Displacement-only moffs operand.
    Offset,
    /// A specific register, implied by the opcode.
    Fixed(Register),
    /// String or XLAT memory addressed through implicit registers.
    ImplicitMemory,
    /// Unsigned or bit-pattern immediate of the given width.
    Immediate(u8),
    /// Immediate of the given width, sign-extended to the operand size.
    SignExtended(u8),
    /// The constant 1 of the D0–D3 shift group.
    One,
    /// Branch displacement of the given width.
    Relative(u8),
    /// Direct far pointer with the given offset width.
    FarPointer(u8),
    /// 64-bit absolute branch target.
    Absolute,
}

/// Prefix, decorator and privilege properties, as bit flags.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct OpFlags(pub u32);
impl OpFlags {
    /// The memory form accepts a LOCK prefix.
    pub const LOCK: Self = Self(1);
    /// The memory form accepts the XACQUIRE hint (F2h), with or without LOCK.
    pub const XACQUIRE: Self = Self(1 << 1);
    /// The memory form accepts the XRELEASE hint (F3h), with or without LOCK.
    pub const XRELEASE: Self = Self(1 << 2);
    /// F3h repeats the string or PadLock operation as REP or REPE. Not set when F3h
    /// is the mandatory prefix of the form.
    pub const REP: Self = Self(1 << 3);
    /// F2h repeats the string operation as REPNE.
    pub const REPNE: Self = Self(1 << 4);
    /// The form accepts the MPX BND prefix (F2h).
    pub const BND: Self = Self(1 << 5);
    /// The memory form accepts EVEX or MVEX embedded broadcast.
    pub const BROADCAST: Self = Self(1 << 6);
    /// The register form accepts embedded rounding control.
    pub const ROUNDING: Self = Self(1 << 7);
    /// The register form accepts suppress-all-exceptions.
    pub const SAE: Self = Self(1 << 8);
    /// The form accepts a writemask.
    pub const MASK: Self = Self(1 << 9);
    /// A writemask other than k0 is mandatory.
    pub const MASK_REQUIRED: Self = Self(1 << 10);
    /// The form accepts zeroing-masking (`{z}`).
    pub const ZEROING: Self = Self(1 << 11);
    /// Requires CPL 0.
    pub const PRIVILEGED: Self = Self(1 << 12);
    /// APX new data destination, no-flags or zero-upper variant.
    pub const NDD: Self = Self(1 << 13);
    /// The form is an APX no-flags (NF) variant.
    pub const NF: Self = Self(1 << 14);
    /// The form is an APX zero-upper (ZU) variant.
    pub const ZU: Self = Self(1 << 15);
    /// Whether every bit of `flags` is set.
    pub const fn contains(self, flags: Self) -> bool {
        self.0 & flags.0 == flags.0
    }
}
impl core::ops::BitOr for OpFlags {
    type Output = Self;
    /// The union of both flag sets.
    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// OpCodeInfo-style description of one form in one mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpInfo {
    /// The form ID that was described.
    pub code: u32,
    /// Display mnemonic of the form.
    pub mnemonic: &'static str,
    /// Mode of the query: 16, 32 or 64.
    pub mode: u8,
    /// Encoding space of the form.
    pub encoding: Encoding,
    /// Opcode map of the form.
    pub map: OpcodeMap,
    /// Prefix that selects the operation.
    pub prefix: MandatoryPrefix,
    /// The opcode byte. For 3DNow! the trailing selector byte.
    pub opcode: u8,
    /// ModRM.reg opcode extension.
    pub group: Option<u8>,
    /// Fixed ModRM.rm of a register-only form, as in 0F 01 C8.
    pub rm_group: Option<u8>,
    /// The ModRM byte of a form with a completely fixed ModRM.
    pub modrm: Option<u8>,
    /// Operand size when it selects the form (o16, o32, o64).
    pub operand_size: Option<u8>,
    /// Address size when it selects the form (a16, a32, a64).
    pub address_size: Option<u8>,
    /// Requirement on the W bit. `None` for encodings without a W bit, and for REX
    /// and REX2 forms with W clear.
    pub w: Option<WBit>,
    /// Requirement on the vector length. `None` outside VEX, EVEX, XOP and MVEX.
    pub l: Option<VectorLength>,
    /// Operand kinds in instruction order. Only the first `operand_count` are used;
    /// [`OpInfo::operands`] returns that prefix.
    pub operands: [OperandKind; 5],
    /// Number of meaningful entries in `operands`.
    pub operand_count: u8,
    /// Memory access width in bits, zero without a memory operand.
    pub memory_bits: u16,
    /// Broadcast element width in bits, zero when broadcast is unavailable.
    pub broadcast_bits: u16,
    /// Bit 0 for 16-bit, bit 1 for 32-bit and bit 2 for 64-bit mode.
    pub modes: u8,
    /// Prefix, decorator and privilege properties.
    pub flags: OpFlags,
    /// Encoding of the representative, for CPUID and string queries.
    sample: Instruction<'static>,
}

impl OpInfo {
    /// Operand kinds in instruction order.
    pub fn operands(&self) -> &[OperandKind] {
        &self.operands[..usize::from(self.operand_count)]
    }
    /// Whether the form ID is recognized and encodable in 16-bit mode (bit 0 of `modes`).
    pub const fn mode16(&self) -> bool {
        self.modes & 1 != 0
    }
    /// Whether the form ID is recognized and encodable in 32-bit mode (bit 1 of `modes`).
    pub const fn mode32(&self) -> bool {
        self.modes & 2 != 0
    }
    /// Whether the form ID is recognized and encodable in 64-bit mode (bit 2 of `modes`).
    pub const fn mode64(&self) -> bool {
        self.modes & 4 != 0
    }
    /// The representative used to derive this record.
    pub const fn representative(&self) -> &Instruction<'static> {
        &self.sample
    }
    /// CPUID requirements of the form, as reported by `cpuid::requirements`.
    pub fn cpuid(&self) -> Option<cpuid::Requirements> {
        cpuid::requirements(&self.sample)
    }
    /// Opcode notation, for example `EVEX.512.66.0F38.W0 50 /r`.
    pub const fn op_code_string(&self) -> OpCodeString<'_> {
        OpCodeString(self)
    }
    /// Instruction notation, for example `VPDPBUSD zmm1 {k1}{z}, zmm2, zmm3/m512/m32bcst`.
    pub const fn instruction_string(&self) -> InstructionString<'_> {
        InstructionString(self)
    }
}

/// Describe a form ID under a profile. The address size is the native one,
/// unless the form itself fixes another. The representative prefers the
/// register shape, which can matter for CPUID, as for VBROADCASTSS.
pub fn op_info(p: Profile, code: u32) -> Result<OpInfo> {
    derive::info(p, code, 0, OperandShape::Register)
}

/// Describe the form of an instruction, including the address size that
/// its 67h modifier selects, the target width of a short branch and the
/// operand shape.
pub fn op_info_for(i: &Instruction<'_>) -> Result<OpInfo> {
    if i.profile.target != Target::X86 {
        return Err(Error::Profile);
    }
    let memory = i.operands().iter().any(|o| matches!(o, Operand::Mem(_)));
    derive::info(
        i.profile,
        i.code,
        i.modifiers & (ADDR_OVERRIDE | REL_IP_OVERRIDE),
        if memory {
            OperandShape::Memory
        } else {
            OperandShape::Register
        },
    )
}
