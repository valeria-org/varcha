//! A64 base integer loads and stores, pairs and prefetch hints.
//!
//! The form ID contains the fixed bits, including the register extension
//! and scale selector. Indexed byte forms preserve the distinction between
//! an omitted shift and an explicit shift by zero. The [Memory] width is
//! the size in bits of one memory element, including on sign-extending
//! loads. Prefetch has width zero and no architectural data transfer.
//! The base and index still contribute to [effects].
//!
//! Addressing follows Arm AARCHMRS 2026-03, A64 ldst classes loadlit,
//! ldstpair, ldstnapair, ldst_pos, ldst_unscaled, ldst_unpriv, ldst_immpre,
//! ldst_immpost and ldst_regoff. Constrained-unpredictable register overlap
//! retains its instruction shape and raw span. The assembler rejects it.

use super::*;
use a64::gp;
mod additional;
mod resolve;
mod special;
pub use resolve::{ResolvedAddress, resolve_address};

/// Data operation for a single transfer. The number denotes the destination
/// or source register width. The addressing mode selects the spelling
/// (for example LDRSB, LDURSB or LDTRSB).
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Single {
    /// Store the low byte of a W register (STRB, STURB, STTRB).
    Strb = 0,
    /// Load a byte, zero-extended into a W register (LDRB, LDURB, LDTRB).
    Ldrb = 1,
    /// Load a byte, sign-extended into an X register.
    Ldrsb64 = 2,
    /// Load a byte, sign-extended into a W register.
    Ldrsb32 = 3,
    /// Store the low halfword of a W register (STRH, STURH, STTRH).
    Strh = 4,
    /// Load a halfword, zero-extended into a W register.
    Ldrh = 5,
    /// Load a halfword, sign-extended into an X register.
    Ldrsh64 = 6,
    /// Load a halfword, sign-extended into a W register.
    Ldrsh32 = 7,
    /// Store a W register (32 bits).
    Str32 = 8,
    /// Load a W register (32 bits).
    Ldr32 = 9,
    /// Load a word, sign-extended into an X register (LDRSW, LDURSW, LDTRSW).
    Ldrsw = 10,
    /// Store an X register (64 bits).
    Str64 = 12,
    /// Load an X register (64 bits).
    Ldr64 = 13,
    /// Prefetch memory (PRFM, PRFUM). Only the unsigned, unscaled and register addressing
    /// modes exist.
    Prfm = 14,
}

/// Extension applied to an index before the optional left shift.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Extend {
    /// Zero-extend a W index.
    Uxtw = 2,
    /// Use an X index unchanged, spelled LSL.
    Lsl = 3,
    /// Sign-extend a W index.
    Sxtw = 6,
    /// Use an X index unchanged, spelled SXTX.
    Sxtx = 7,
}

/// Immediate displacements in [Memory] are always expressed in bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Address {
    /// Unsigned immediate offset scaled by the element size (LDR, STR, PRFM).
    Unsigned,
    /// Signed unscaled nine-bit offset (LDUR, STUR, PRFUM).
    Unscaled,
    /// Signed nine-bit offset with pre-index writeback.
    PreIndex,
    /// Signed nine-bit offset with post-index writeback.
    PostIndex,
    /// Unprivileged access with a signed nine-bit offset (LDTR, STTR).
    Unprivileged,
    /// Set `shifted` for the element-size shift (three for PRFM).
    Register {
        /// Extension applied to the index register.
        extend: Extend,
        /// Whether the index is shifted left by the element size.
        shifted: bool,
    },
}

/// Data operation for a pair transfer. The number is the register width in bits.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Pair {
    /// STP of two W registers.
    Stp32 = 0,
    /// LDP of two W registers.
    Ldp32 = 1,
    /// LDPSW: load two words, sign-extended into X registers. Has no non-temporal form.
    Ldpsw = 3,
    /// STP of two X registers.
    Stp64 = 4,
    /// LDP of two X registers.
    Ldp64 = 5,
}

/// Addressing mode of a pair transfer. The signed seven-bit offset is scaled by the
/// element size.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PairAddress {
    /// Non-temporal pair (LDNP, STNP) with a signed offset and no writeback.
    NonTemporal,
    /// Post-index writeback.
    PostIndex,
    /// Signed offset without writeback.
    Offset,
    /// Pre-index writeback.
    PreIndex,
}

/// Data operation for a PC-relative literal load.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Literal {
    /// LDR of a W register from a literal.
    Ldr32,
    /// LDR of an X register from a literal.
    Ldr64,
    /// LDRSW from a literal.
    Ldrsw,
    /// PRFM of a literal address.
    Prfm,
}

/// Form selector shared by decoding, typed assembly and checked edits.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Op(u32);

#[cfg(feature = "asm")]
mod selection;
#[cfg(feature = "asm")]
pub(crate) use selection::{by_name, by_name_with};

const SINGLES: [Single; 14] = {
    use Single::*;
    [
        Strb, Ldrb, Ldrsb64, Ldrsb32, Strh, Ldrh, Ldrsh64, Ldrsh32, Str32, Ldr32, Ldrsw, Str64,
        Ldr64, Prfm,
    ]
};

/// Enumerate single, paired and literal transfers. The operand widths and
/// index classes for each form can be inspected with [Op::example].
pub fn forms() -> impl Iterator<Item = Op> {
    use self::Extend::*;
    use Address::*;
    let pairs = [
        Pair::Stp32,
        Pair::Ldp32,
        Pair::Ldpsw,
        Pair::Stp64,
        Pair::Ldp64,
    ];
    let literals = [
        Literal::Ldr32,
        Literal::Ldr64,
        Literal::Ldrsw,
        Literal::Prfm,
    ];
    SINGLES
        .into_iter()
        .flat_map(|kind| {
            let immediate = [Unsigned, Unscaled, PreIndex, PostIndex, Unprivileged];
            let indexed = [Uxtw, Lsl, Sxtw, Sxtx].into_iter().flat_map(|extend| {
                [false, true]
                    .into_iter()
                    .map(move |shifted| Register { extend, shifted })
            });
            immediate
                .into_iter()
                .chain(indexed)
                .filter_map(move |a| Op::single(kind, a).ok())
        })
        .chain(pairs.into_iter().flat_map(|kind| {
            use PairAddress as A;
            [A::NonTemporal, A::PostIndex, A::Offset, A::PreIndex]
                .into_iter()
                .filter_map(move |a| Op::pair(kind, a).ok())
        }))
        .chain(literals.into_iter().map(Op::literal))
        .chain([
            Op::RPRFM,
            Op::LD64B,
            Op::ST64B,
            Op::ST64BV,
            Op::ST64BV0,
            Op::GCSSTR,
            Op::GCSSTTR,
        ])
}

impl Op {
    /// Range prefetch. The operands are an imm6 hint, an X register
    /// describing the range and a base-only, width-zero memory operand.
    /// The encoding remains legal as a no-op without [ext::RPRFM].
    pub const RPRFM: Self = Self(0xf8a0_4818);

    /// Validate fixed bits, including the extension selector and byte shift.
    pub fn from_code(code: u32) -> Option<Self> {
        if !matches(code) {
            return None;
        }
        let op = Self(code);
        (op.example().ok()?.code == code).then_some(op)
    }

    /// An editable example at IP zero with the required extensions. Separate
    /// transfer registers and SP avoid register overlap on writeback.
    pub fn example(self) -> Result<Instruction<'static>> {
        let fields = if self.0 & 0x3e00_0000 == 0x2800_0000 {
            1 << 10 | 31 << 5
        } else if self.0 & 0x3f00_0000 == 0x1800_0000 {
            0
        } else {
            31 << 5
        };
        let mut i = Instruction::new(A64.with_extensions(self.extensions()), 0, &[], 0, "");
        decode(&mut i, self.0 | fields)?;
        i.advance = 4;
        Ok(i)
    }

    /// The form of a single-register transfer. Returns `Error::Operand` for PRFM with
    /// pre-index, post-index or unprivileged addressing.
    pub fn single(kind: Single, address: Address) -> Result<Self> {
        use Address::*;
        let fixed = match address {
            Unsigned => 0x3900_0000,
            Unscaled => 0x3800_0000,
            Register { extend, shifted } => {
                0x3820_0800 | (extend as u32) << 13 | u32::from(shifted) << 12
            }
            _ if kind == Single::Prfm => return Err(Error::Operand),
            PostIndex => 0x3800_0400,
            Unprivileged => 0x3800_0800,
            PreIndex => 0x3800_0c00,
        };
        let k = kind as u32;
        Ok(Self(fixed | (k >> 2) << 30 | (k & 3) << 22))
    }

    /// The form of a pair transfer. Returns `Error::Operand` for a non-temporal LDPSW.
    pub fn pair(kind: Pair, address: PairAddress) -> Result<Self> {
        if kind == Pair::Ldpsw && address == PairAddress::NonTemporal {
            return Err(Error::Operand);
        }
        let k = kind as u32;
        Ok(Self(
            0x2800_0000 | (k >> 1) << 30 | (k & 1) << 22 | (address as u32) << 23,
        ))
    }

    /// The form of a literal load or prefetch.
    pub const fn literal(kind: Literal) -> Self {
        Self(0x1800_0000 | (kind as u32) << 30)
    }

    /// The form ID: the fixed encoding bits with register and offset fields cleared.
    pub const fn code(self) -> u32 {
        self.0
    }

    /// Retain the exact selected address mode of a decoded instruction.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm || i.profile.mode != 64 {
            return None;
        }
        Self::from_code(i.code)
    }

    /// Assemble register(s) followed by a memory operand. PRFM and PRFUM
    /// take an immediate hint in the first slot. Literal memory uses [PC]
    /// and an absolute target. Indexed memory includes an explicit scale.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        operands: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        validate(p, ip)?;
        if p.mode != 64 {
            return Err(Error::Profile);
        }
        if operands.len() > 3 || operands.contains(&Operand::None) {
            return Err(Error::Operand);
        }
        let mut request = Instruction::new(p, ip, &[], self.0, "");
        request.operands[..operands.len()].copy_from_slice(operands);
        let word = encode(&request, ip)?;
        let mut i = Instruction::new(p, ip, &[], 0, "");
        decode(&mut i, word)?;
        if i.code != self.0 || i.operands != request.operands {
            return Err(Error::Operand);
        }
        i.advance = 4;
        Ok(i)
    }
}

/// The masks leave the adjacent SIMD, pointer-authenticated and atomic
/// encoding spaces to their respective decoders.
pub(super) fn special(w: u32) -> bool {
    special::parse(w).is_some()
}

pub(super) fn matches(w: u32) -> bool {
    special(w)
        || matches!(w & 0x3f00_0000, 0x1800_0000 | 0x3900_0000)
        || w & 0x3e00_0000 == 0x2800_0000
        || w & 0x3f20_0000 == 0x3800_0000
        || w & 0x3f20_0c00 == 0x3820_0800
}

// For indexed prefetch, Rt<4:3> == 11 selects an RPRFM descriptor.
// Include the fixed option bit so reserved extensions remain invalid.
fn range_hint(w: u32) -> bool {
    w & 0xffe0_4c18 == Op::RPRFM.code()
}

// Share transfer names, unavailable overlap and writeback between
// recognition and expansion. Leave extension encodings (including STGP,
// LSUI, RPRFM and authenticated loads) to the ordered extension reader.
#[inline(always)]
pub(super) fn brief(w: u32) -> Result<Option<(u32, u64, bool)>> {
    if w & 0x7e00_0000 == 0x2800_0000 {
        return Ok(Some((
            w & 0xffc0_0000,
            writeback_bits(w >> 23 & 3),
            !overlap(w),
        )));
    }
    if w & 0x3f00_0000 == 0x1800_0000 {
        return Ok(Some((w & 0xff00_0000, 0, true)));
    }
    let scaled = w & 0x3f00_0000 == 0x3900_0000;
    if !scaled && w & 0x3f20_0000 != 0x3800_0000 {
        if w & 0x3f20_4c00 != 0x3820_4800 || range_hint(w) {
            return Ok(None);
        }
        check_single(w, 0)?;
        return Ok(Some((w & 0xffe0_fc00, INDEXED, true)));
    }
    let mode = if scaled { 0 } else { w >> 10 & 3 };
    check_single(w, mode)?;
    let modifiers = if mode == 2 {
        UNPRIVILEGED
    } else {
        writeback_bits(mode)
    };
    let code = w & if scaled { 0xffc0_0000 } else { 0xffe0_0c00 };
    Ok(Some((code, modifiers, !overlap(w))))
}

pub(super) fn brief_name(w: u32) -> &'static str {
    if w & 0x3e00_0000 == 0x2800_0000 {
        pair_name(w >> 30, w >> 23 & 3, w & (1 << 22) != 0).expect("validated pair")
    } else if w & 0x3f00_0000 == 0x1800_0000 {
        literal_name(w >> 30)
    } else {
        let normal = w & (1 << 24 | 1 << 21) != 0;
        single_name(single_key(w), if normal { 0 } else { w >> 10 & 3 }, normal)
    }
}

// For word or doubleword memory, opc 11 is unallocated. PRFM
// permits neither unprivileged addressing nor writeback. Validate
// these bits without loading the mnemonic table on the scan path.
fn check_single(w: u32, mode: u32) -> Result<()> {
    if w & 0x80c0_0000 == 0x80c0_0000 || mode != 0 && single_key(w) == Single::Prfm as usize {
        return Err(Error::Invalid);
    }
    Ok(())
}
// Columns select ordinary, unscaled and unprivileged spellings.
const SINGLE_NAMES: [[&str; 3]; 16] = [
    ["strb", "sturb", "sttrb"],
    ["ldrb", "ldurb", "ldtrb"],
    ["ldrsb", "ldursb", "ldtrsb"],
    ["ldrsb", "ldursb", "ldtrsb"],
    ["strh", "sturh", "sttrh"],
    ["ldrh", "ldurh", "ldtrh"],
    ["ldrsh", "ldursh", "ldtrsh"],
    ["ldrsh", "ldursh", "ldtrsh"],
    ["str", "stur", "sttr"],
    ["ldr", "ldur", "ldtr"],
    ["ldrsw", "ldursw", "ldtrsw"],
    ["", "", ""],
    ["str", "stur", "sttr"],
    ["ldr", "ldur", "ldtr"],
    ["prfm", "prfum", ""],
    ["", "", ""],
];

fn single_name(key: usize, mode: u32, normal: bool) -> &'static str {
    let column = if mode == 2 {
        2
    } else {
        usize::from(!normal && mode == 0)
    };
    let name = SINGLE_NAMES[key][column];
    debug_assert!(!name.is_empty());
    name
}
fn single_key(w: u32) -> usize {
    ((w >> 30) << 2 | (w >> 22 & 3)) as usize
}
fn literal_name(size: u32) -> &'static str {
    ["ldr", "ldr", "ldrsw", "prfm"][size as usize]
}
fn writeback_bits(mode: u32) -> u64 {
    match mode {
        1 => WRITEBACK | POST_INDEX,
        3 => WRITEBACK,
        _ => 0,
    }
}

// A writeback base cannot double as the data register. Register 31
// denotes SP for the base and ZR for the transfer. Duplicate pair load
// destinations are constrained even without writeback.
#[inline(always)]
fn overlap(w: u32) -> bool {
    overlap_fields(w, w >> 5 & 31, w & 31, w >> 10 & 31)
}

#[inline(always)]
fn overlap_fields(w: u32, n: u32, t: u32, t2: u32) -> bool {
    if w & 0x3e00_0000 == 0x2800_0000 {
        w & (1 << 22) != 0 && t == t2 || w & (1 << 23) != 0 && n != 31 && (n == t || n == t2)
    } else {
        w & 0x3f20_0400 == 0x3800_0400 && n != 31 && n == t
    }
}

fn pair_name(opc: u32, mode: u32, load: bool) -> Result<&'static str> {
    Ok(match (opc, mode, load) {
        (1, 0, _) => return Err(Error::Invalid),
        (1, _, true) => "ldpsw",
        // Optional STGP and unprivileged pair extensions.
        (1 | 3, _, _) => return Err(Error::Unsupported),
        (_, 0, false) => "stnp",
        (_, 0, true) => "ldnp",
        (_, _, false) => "stp",
        (_, _, true) => "ldp",
    })
}

// All direct transfer views and editable instructions use the same
// register, scale, displacement and address-width extraction. The caller
// initializes unused slots to None. RPRFM has a separate operand layout.
#[inline]
pub(super) fn write_operands(w: u32, ip: u64, out: &mut [Operand<'_>; 5]) -> (u8, u8) {
    let size = w >> 30;
    let t = w & 31;
    let base = gp(w >> 5 & 31, true, true);
    if w & 0x3e00_0000 == 0x2800_0000 {
        // LDPSW has two X destinations and the same scaling as LDP Wt, Wt2.
        let shift = if size == 2 { 3 } else { 2 };
        out[0] = Reg(gp(t, size != 0, false));
        out[1] = Reg(gp(w >> 10 & 31, size != 0, false));
        out[2] = Mem(memory(base, sign(w >> 15, 7) << shift, 8 << shift));
        return if w & 1 << 22 != 0 { (4, 3) } else { (3, 4) };
    }
    if w & 0x3f00_0000 == 0x1800_0000 {
        let hint = size == 3;
        let mut m = memory(PC, 0, [32, 64, 32, 0][size as usize]);
        m.target = Some(ip.wrapping_add_signed(sign(w >> 5, 19) * 4));
        out[0] = if hint {
            Imm(t.into())
        } else {
            Reg(gp(t, size != 0, false))
        };
        out[1] = Mem(m);
        return if hint { (0, 0) } else { (2, 1) };
    }
    let opc = w >> 22 & 3;
    let hint = single_key(w) == Single::Prfm as usize;
    let mut m = memory(base, 0, if hint { 0 } else { 8 << size });
    if w & (1 << 24) != 0 {
        m.displacement = ((w >> 10 & 4095) << size).into();
    } else if w & (1 << 21) != 0 {
        m.index = gp(w >> 16 & 31, w & (1 << 13) != 0, false);
        m.scale = if w & (1 << 12) != 0 { 1 << size } else { 1 };
    } else {
        m.displacement = sign(w >> 12, 9);
    }
    out[0] = if hint {
        Imm(t.into())
    } else {
        Reg(gp(t, size == 3 || opc == 2, false))
    };
    out[1] = Mem(m);
    if hint {
        (0, 0)
    } else if opc == 0 {
        (1, 2)
    } else {
        (2, 1)
    }
}

pub(super) fn fill(i: &mut Instruction<'_>, w: u32) {
    i.mnemonic = brief_name(w);
    (i.effects.reads, i.effects.writes) = write_operands(w, i.ip, &mut i.operands);
}

/// The form ID, modifiers and availability of [decode] for 64-byte and GCS
/// stores, which precede the atomic families.
pub(super) fn brief_special(p: &Profile, w: u32) -> Option<Result<a64::base::Head>> {
    Some(special::parse(w)?.special_head(p, w))
}

/// The form ID, modifiers and availability of [decode] for the transfers
/// that remain after the extension families, such as LDPSW and RPRFM.
pub(super) fn brief_remaining(p: &Profile, w: u32) -> Result<a64::base::Head> {
    use a64::base::Head;
    if let Some(op) = special::parse(w) {
        return op.special_head(p, w);
    }
    if w & 0x3e00_0000 == 0x2800_0000 {
        let mode = w >> 23 & 3;
        pair_name(w >> 30, mode, w & (1 << 22) != 0)?;
        return Ok(Head::extended(
            w & 0xffc0_0000,
            writeback_bits(mode),
            !overlap(w),
        ));
    }
    if range_hint(w) {
        return Ok(Head::extended(Op::RPRFM.code(), 0, true));
    }
    let (code, modifiers, available) = brief(w)?.ok_or(Error::Invalid)?;
    Ok(Head::extended(code, modifiers, available))
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    if let Some(op) = special::parse(w) {
        return op.special_decode(i, w);
    }
    if w & 0x3e00_0000 == 0x2800_0000 {
        // Includes LDPSW and non-base pairs after extension dispatch.
        let mode = w >> 23 & 3;
        pair_name(w >> 30, mode, w & (1 << 22) != 0)?;
        i.code = w & 0xffc0_0000;
        i.modifiers |= writeback_bits(mode);
        i.available = !overlap(w);
    } else if range_hint(w) {
        let operation = (w >> 10 & 32) | (w >> 9 & 24) | (w & 7);
        let meta = Reg(gp(w >> 16 & 31, true, false));
        let m = memory(gp(w >> 5 & 31, true, true), 0, 0);
        let reads = if i.profile.extensions & ext::RPRFM != 0 {
            2
        } else {
            0
        };
        set(
            i,
            Op::RPRFM.code(),
            "rprfm",
            &[Imm(operation.into()), meta, Mem(m)],
            reads,
            0,
        );
        return Ok(());
    } else {
        let (code, modifiers, available) = brief(w)?.ok_or(Error::Invalid)?;
        i.code = code;
        i.modifiers |= modifiers;
        i.available = available;
    }
    fill(i, w);
    Ok(())
}

#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>, ip: u64) -> Result<u32> {
    let op = i.code;
    let [a, b, c, ..] = i.operands;
    if let Some(form) = special::parse(op) {
        return form.special_encode(i);
    }
    if op == Op::RPRFM.code() {
        let Mem(m) = c else {
            return Err(Error::Operand);
        };
        let operation = imm(a)?;
        if operation > 63 {
            return Err(Error::Range);
        }
        return Ok(op
            | r(b)? << 16
            | r(Reg(m.base))? << 5
            | (operation & 32) << 10
            | (operation & 24) << 9
            | (operation & 7));
    }
    let hint =
        matches!(op, 0xd800_0000 | 0xf980_0000 | 0xf880_0000) || op & 0xffe0_0c00 == 0xf8a0_0800;
    let t = if hint {
        let value = imm(a)?;
        if value > 31 || value >= 24 && op & 0xffe0_0c00 == 0xf8a0_0800 {
            return Err(Error::Range);
        }
        value
    } else {
        r(a)?
    };
    if op & 0x3e00_0000 == 0x2800_0000 {
        let Mem(m) = c else {
            return Err(Error::Operand);
        };
        let scale = if op >> 30 == 2 { 3 } else { 2 };
        let word =
            op | t | r(b)? << 10 | r(Reg(m.base))? << 5 | offset(m.displacement, scale, 7)? << 15;
        if overlap(word) {
            return Err(Error::Invalid);
        }
        return Ok(word);
    }
    let Mem(m) = b else {
        return Err(Error::Operand);
    };
    if op & 0x3f00_0000 == 0x1800_0000 {
        let target = m.target.ok_or(Error::Operand)?;
        return Ok(op | t | offset(target.wrapping_sub(ip) as i64, 2, 19)? << 5);
    }
    let bits = if op & 0x3f20_0c00 == 0x3820_0800 {
        r(Reg(m.index))? << 16
    } else if op & (1 << 24) != 0 {
        let size = op >> 30;
        if !(0..=4095 << size).contains(&m.displacement) {
            return Err(Error::Range);
        }
        if m.displacement & ((1 << size) - 1) != 0 {
            return Err(Error::Alignment);
        }
        ((m.displacement as u32) >> size) << 10
    } else {
        offset(m.displacement, 0, 9)? << 12
    };
    let word = op | t | r(Reg(m.base))? << 5 | bits;
    if overlap(word) {
        return Err(Error::Invalid);
    }
    Ok(word)
}

/// Physical register masks. Bit 31 represents SP. Register reads of zero
/// and discarded writes to zero make no contribution. Memory sizes here
/// cover both elements of a pair.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Effects {
    /// General registers read: bit n for Xn or Wn and bit 31 for SP.
    pub gpr_read: u32,
    /// General registers written, in the same layout as `gpr_read`.
    pub gpr_written: u32,
    /// Bytes potentially read from memory.
    pub read_bytes: u8,
    /// Bytes potentially written to memory.
    pub written_bytes: u8,
    /// Whether the instruction is a prefetch hint.
    pub prefetch: bool,
    /// Current operands have a transfer constraint such as writeback
    /// overlap or duplicate load destinations, independent of availability.
    /// Returned masks describe nominal accesses only in this case.
    pub constrained: bool,
}

// The current operands can differ from both the original bytes and the
// availability recorded at decode time. Share the decoder's field rules.
fn integer_overlap(i: &Instruction<'_>) -> bool {
    let (t, t2, base) = match i.operands() {
        [Reg(t), Mem(m)] => (*t, 0, m.base),
        [Reg(t), Reg(t2), Mem(m)] => (*t, *t2, m.base),
        _ => return false,
    };
    let n = if base == SP { 31 } else { base & 31 };
    overlap_fields(i.code, u32::from(n), u32::from(t & 31), u32::from(t2 & 31))
}

fn fp_overlap(i: &Instruction<'_>) -> bool {
    a64::fp_pair(i.code) && i.code & (1 << 22) != 0 && i.operands[0] == i.operands[1]
}

/// Inspect A64 integer transfers, LDRAA/LDRAB, ordered and atomic transfers,
/// LSUI and fixed-width FP/SIMD transfers.
/// For the latter, [simd::effects] provides the vector register masks.
/// Structure transfers report the full contiguous span, including all lanes
/// transferred by a list. A replicate load reads one element per register.
/// Byte counts are the nominal spans that may be read and written. For
/// conditional updates and ordering use the instruction's specific catalog.
pub fn effects(i: &Instruction<'_>) -> Option<Effects> {
    let constrained = if Op::of(i).is_some() {
        integer_overlap(i)
    } else if a64::fp_transfer(i) {
        fp_overlap(i)
    } else if let Some(form) = pauth::Form::of(i).filter(|f| f.is_load()) {
        let Mem(m) = i.operands[1] else { return None };
        form.overlap(i.operands[0], m.base)
    } else {
        return additional::query(i).map(|a| a.effects);
    };
    if i.code == Op::RPRFM.code() && i.profile.extensions & ext::RPRFM == 0 {
        return Some(Effects::default());
    }
    nominal(i, constrained, None)
}

fn nominal(i: &Instruction<'_>, constrained: bool, atomic_bytes: Option<u8>) -> Option<Effects> {
    let bit = |id| match id {
        0..=30 | 32..=62 => 1u32 << (id & 31),
        SP => 1 << 31,
        _ => 0,
    };
    let mut e = Effects {
        constrained,
        ..Default::default()
    };
    let op = Op(i.code);
    for (slot, &arg) in i.operands().iter().enumerate() {
        let read = i.effects.reads & (1 << slot) != 0;
        let write = i.effects.writes & (1 << slot) != 0;
        match arg {
            Reg(r) => {
                let mask = if op.ls64() && slot == usize::from(op.status()) {
                    if !(32..=54).contains(&r) || r & 1 != 0 {
                        return None;
                    }
                    255u32 << (r - 32)
                } else {
                    bit(r)
                };
                if read {
                    e.gpr_read |= mask;
                }
                if write {
                    e.gpr_written |= mask;
                }
            }
            Mem(m) => {
                e.gpr_read |= bit(m.base);
                if i.modifiers & INDEXED != 0 {
                    e.gpr_read |= bit(m.index);
                }
                if i.modifiers & WRITEBACK != 0 {
                    e.gpr_written |= bit(m.base);
                }
                // Pairs carry one element's width. Structures and LS64
                // status forms also use slot 2 but carry the total width.
                let bytes = if let Some(bytes) = atomic_bytes {
                    bytes
                } else {
                    let pair = slot == 2 && !op.status() && !a64::fp_structure(i.code);
                    u8::try_from(m.width / if pair { 4 } else { 8 }).ok()?
                };
                if read {
                    e.read_bytes = bytes;
                }
                if write {
                    e.written_bytes = bytes;
                }
                e.prefetch = !read && !write;
            }
            _ => {}
        }
    }
    Some(e)
}
