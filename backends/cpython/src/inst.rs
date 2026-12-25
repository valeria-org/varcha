//! Owned 32-byte CPython instruction records.
//!
//! [`Inst`] packs every baseline CPython 3.11/3.12 instruction (including zero
//! inline caches of any width) and every adaptive or resolved monitored
//! instruction with up to six inline cache words (12 bytes) without borrowing
//! source bytes.
use crate::{
    ADAPTIVE, PY311_ADAPTIVE, Parsed, back, baseline_opcode, cache_words_for, check, flow, index,
    jump, name_flags, name_for, parse, profile_from_tag, profile_tag, record, transport,
};
#[cfg(feature = "encode")]
use varcha_core::EncodeRecord;
#[cfg(feature = "format")]
use varcha_core::Syntax;
use varcha_core::{
    Effects, Error, Flow, Instruction, Operand, PackedRecord, Profile, Result, Target,
};

const MAX_INLINE_CACHE_WORDS: usize = 6;
const MAX_INLINE_CACHE_BYTES: usize = MAX_INLINE_CACHE_WORDS * 2;
const META_PREFIX_MASK: u8 = 0x03;
const META_QUICK_SHIFT: u8 = 2;
const META_QUICK_MASK: u8 = 0x07;
const META_ATTACHED: u8 = 0x20;
const META_USED_MASK: u8 = 0x3f;

/// An owned 32-byte record for a CPython 3.11 or 3.12 logical instruction.
///
/// Baseline instructions with all-zero inline caches of any width fit without
/// truncation. Adaptive and resolved monitored instructions retain up to six
/// inline cache words (12 bytes) verbatim; wider adaptive caches return
/// [`Error::Unsupported`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inst {
    ip: u64,
    // For jumps: full absolute target address.
    // For non-jump opcodes >= 90: packed 31-bit oparg.
    // For opcodes < 90: unused argument byte (0..=255).
    operand: u64,
    cache: [u8; MAX_INLINE_CACHE_BYTES],
    code: u8,
    // Bits 0..2: EXTENDED_ARG prefix count (0..=3).
    // Bits 2..5: per-prefix EXTENDED_ARG_QUICK mask (PY311_ADAPTIVE only).
    // Bit 5: attached (1 when packed from concrete source bytes, 0 when detached).
    meta: u8,
    flow: Flow,
    // Bits 0..3: profile tag (0..=4).
    tag: u8,
}

const _: () = assert!(core::mem::size_of::<Inst>() == 32);

#[inline]
fn min_prefix_count(raw: u32) -> usize {
    match raw {
        0..=255 => 0,
        256..=65535 => 1,
        65536..=0x00ff_ffff => 2,
        _ => 3,
    }
}

fn quick_mask_of(profile: Profile, bytes: &[u8], offset: usize) -> u8 {
    if profile != PY311_ADAPTIVE {
        return 0;
    }
    let mut mask = 0u8;
    let mut p = 0usize;
    while p * 2 < offset {
        if bytes[p * 2] == 34 {
            mask |= 1 << p;
        }
        p += 1;
    }
    mask
}

pub(crate) fn pack_parsed(
    profile: Profile,
    ip: u64,
    bytes: &[u8],
    parsed: &Parsed,
) -> Result<Inst> {
    let raw_code = bytes[parsed.offset];
    let caches = cache_words_for(profile.with_options(0), parsed.code);
    let mut cache = [0u8; MAX_INLINE_CACHE_BYTES];
    if profile.options & ADAPTIVE != 0 {
        if caches > MAX_INLINE_CACHE_WORDS {
            return Err(Error::Unsupported);
        }
        let cache_bytes = &bytes[parsed.offset + 2..parsed.end];
        cache[..cache_bytes.len()].copy_from_slice(cache_bytes);
    }
    let prefix_count = (parsed.offset / 2) as u8;
    let quick_mask = quick_mask_of(profile, bytes, parsed.offset);
    let operand = parsed.target.unwrap_or(u64::from(parsed.arg));
    Ok(Inst {
        ip,
        operand,
        cache,
        code: raw_code,
        meta: prefix_count | (quick_mask << META_QUICK_SHIFT) | META_ATTACHED,
        flow: flow(profile.with_options(0), parsed.code),
        tag: profile_tag(profile),
    })
}

fn pack_operands(
    profile: Profile,
    code: u8,
    operands: &[Operand<'_>; 5],
    modifiers: u64,
) -> Result<(u64, u8)> {
    let baseline = profile.with_options(0);
    let flags = name_flags(baseline, code);
    let compare = baseline.mode == 312 && code == 107;
    let count = usize::from(code >= 90) + flags + usize::from(compare);
    if operands[count..].iter().any(|o| *o != Operand::None) {
        return Err(Error::Operand);
    }
    if count == 0 {
        if modifiers & !0xff00 != 0 {
            return Err(Error::Operand);
        }
        return Ok((modifiers >> 8, 0));
    }
    if modifiers > 3 {
        return Err(Error::Range);
    }
    let minimum = modifiers as usize;
    if jump(baseline, code) {
        let Operand::Target(target) = operands[0] else {
            return Err(Error::Operand);
        };
        if target & 1 != 0 {
            return Err(Error::Alignment);
        }
        return Ok((target, minimum as u8));
    }
    let raw = match operands[0] {
        Operand::Index(n) if index(baseline, code) => {
            let mut raw = u64::from(n) << flags;
            for k in 0..flags {
                let Operand::Imm(flag @ 0..=1) = operands[k + 1] else {
                    return Err(Error::Operand);
                };
                raw |= flag << k;
            }
            raw
        }
        Operand::Imm(n) if compare => {
            let Operand::Imm(mask @ 0..=15) = operands[1] else {
                return Err(Error::Operand);
            };
            n.checked_mul(16).ok_or(Error::Range)? | mask
        }
        Operand::Imm(n) if !index(baseline, code) => n,
        _ => return Err(Error::Operand),
    };
    if raw > i32::MAX as u64 {
        return Err(Error::Range);
    }
    Ok((raw, min_prefix_count(raw as u32).max(minimum) as u8))
}

fn decode_arg_for(profile: Profile, base: u8, ip: u64, advance: u64, operand: u64) -> Option<u32> {
    if !jump(profile.with_options(0), base) {
        return u32::try_from(operand).ok();
    }
    let next = ip.checked_add(advance)?;
    let bytes = if back(base) {
        next.checked_sub(operand)?
    } else {
        operand.checked_sub(next)?
    };
    if bytes & 1 != 0 {
        return None;
    }
    let words = bytes / 2;
    if words > i32::MAX as u64 {
        return None;
    }
    Some(words as u32)
}

impl Inst {
    /// Validate and pack an [`Instruction`] into an owned 32-byte record.
    ///
    /// Returns [`Error::Profile`] if `i.available` is `false` or the profile is
    /// invalid, [`Error::Context`] if an adaptive or monitored instruction's
    /// bytes do not match its fields, and [`Error::Unsupported`] if an adaptive
    /// or monitored instruction has more than six inline cache words. Works
    /// without the `encode` feature.
    pub fn from_instruction(i: &Instruction<'_>) -> Result<Self> {
        if !i.available {
            return Err(Error::Profile);
        }
        check(i.profile)?;
        if i.profile.options & ADAPTIVE != 0 {
            let parsed = parse(i.profile, i.bytes, i.ip, true)?;
            if parsed.end != i.bytes.len()
                || parsed.end as u64 != i.advance
                || parsed.offset != i.opcode_offset
                || u32::from(i.bytes[parsed.offset]) != i.code
            {
                return Err(Error::Context);
            }
            let expected = record(
                i.profile.with_options(0),
                i.ip,
                &[],
                parsed.code,
                parsed.mnemonic,
                parsed.arg,
                parsed.target,
            )?;
            let expected_mods = expected.modifiers | (parsed.offset / 2) as u64;
            if expected_mods != i.modifiers || expected.operands != i.operands {
                return Err(Error::Context);
            }
            return pack_parsed(i.profile, i.ip, i.bytes, &parsed);
        }
        let code = u8::try_from(i.code).map_err(|_| Error::Invalid)?;
        if matches!(code, 0 | 144) || i.profile.mode == 312 && code == 17 {
            return Err(Error::Invalid);
        }
        name_for(i.profile, code).ok_or(Error::Unsupported)?;
        let (operand, prefix_count) = pack_operands(i.profile, code, &i.operands, i.modifiers)?;
        let caches = cache_words_for(i.profile, code);
        let exact_len = (usize::from(prefix_count) + 1 + caches) * 2;
        let attached = !i.bytes.is_empty()
            && i.bytes.len() == i.advance as usize
            && i.bytes.len() == exact_len
            && parse(i.profile, i.bytes, i.ip, true).is_ok_and(|p| {
                p.end == exact_len
                    && p.offset == usize::from(prefix_count) * 2
                    && i.bytes[p.offset] == code
                    && p.target.unwrap_or(u64::from(p.arg)) == operand
            });
        Ok(Inst {
            ip: i.ip,
            operand,
            cache: [0; MAX_INLINE_CACHE_BYTES],
            code,
            meta: prefix_count | if attached { META_ATTACHED } else { 0 },
            flow: flow(i.profile, code),
            tag: profile_tag(i.profile),
        })
    }

    #[inline]
    const fn prefix_count(&self) -> usize {
        (self.meta & META_PREFIX_MASK) as usize
    }

    #[inline]
    const fn quick_mask(&self) -> u8 {
        (self.meta >> META_QUICK_SHIFT) & META_QUICK_MASK
    }

    #[inline]
    const fn is_attached(&self) -> bool {
        self.meta & META_ATTACHED != 0
    }

    /// Return the instruction address in bytes.
    #[inline]
    pub const fn ip(&self) -> u64 {
        self.ip
    }

    /// Return the original encoded byte length, or `0` for constructed or detached records.
    #[inline]
    pub const fn len(&self) -> usize {
        if self.is_attached() {
            self.advance() as usize
        } else {
            0
        }
    }

    /// Return whether [`Self::len`] is zero (constructed or detached record).
    #[inline]
    pub const fn is_empty(&self) -> bool {
        !self.is_attached()
    }

    /// Return the encoded byte length of this instruction (including prefixes and caches).
    #[inline]
    pub const fn advance(&self) -> u64 {
        let p = self.profile();
        let caches = cache_words_for(p, self.code);
        ((self.prefix_count() + 1 + caches) * 2) as u64
    }

    /// Return the address immediately following this instruction.
    #[inline]
    pub const fn next_ip(&self) -> u64 {
        self.ip.wrapping_add(self.advance())
    }

    /// Return the instruction's profile.
    #[inline]
    pub const fn profile(&self) -> Profile {
        profile_from_tag(self.tag)
    }

    /// Return the physical opcode ID.
    #[inline]
    pub const fn code(&self) -> u32 {
        self.code as u32
    }

    /// Return the baseline family opcode ID for this instruction.
    #[inline]
    pub const fn baseline_code(&self) -> u8 {
        match baseline_opcode(self.profile(), self.code) {
            Some(base) => base,
            None => self.code,
        }
    }

    /// Return the modifier mask matching [`crate::decode`].
    #[inline]
    pub const fn modifiers(&self) -> u64 {
        let base = self.baseline_code();
        if base < 90 {
            self.operand << 8
        } else {
            self.prefix_count() as u64
        }
    }

    /// Return the structural control-flow class.
    #[inline]
    pub const fn flow(&self) -> Flow {
        self.flow
    }

    /// Return whether this instruction is available under its profile (always `true`).
    #[inline]
    pub const fn is_available(&self) -> bool {
        true
    }

    /// Return the byte offset of the physical opcode past any `EXTENDED_ARG` prefixes.
    #[inline]
    pub const fn opcode_offset(&self) -> usize {
        self.prefix_count() * 2
    }

    /// Return the physical mnemonic for this instruction's profile and opcode.
    #[inline]
    pub fn mnemonic(&self) -> &'static str {
        name_for(self.profile(), self.code).unwrap_or("")
    }

    /// Return the number of explicit operands (`0..=3`).
    #[inline]
    pub const fn operand_count(&self) -> usize {
        let base = self.baseline_code();
        if base < 90 {
            return 0;
        }
        let p = self.profile();
        1 + name_flags(p, base) + (p.mode == 312 && base == 107) as usize
    }

    /// Return the absolute jump target if this instruction is a branch.
    #[inline]
    pub const fn target(&self) -> Option<u64> {
        let p = self.profile().with_options(0);
        if jump(p, self.baseline_code()) {
            Some(self.operand)
        } else {
            None
        }
    }

    /// Return the packed logical argument, or `None` for opcodes `< 90` or
    /// detached jumps whose displacement cannot be computed from [`Self::ip`].
    #[inline]
    pub fn arg(&self) -> Option<u32> {
        let base = self.baseline_code();
        if base < 90 {
            return None;
        }
        decode_arg_for(self.profile(), base, self.ip, self.advance(), self.operand)
    }

    /// Return the inline cache width in two-byte code units.
    #[inline]
    pub const fn cache_words(&self) -> usize {
        cache_words_for(self.profile(), self.code)
    }

    /// Return the stored inline cache bytes.
    ///
    /// Adaptive records store the exact inline cache slice (`0..=12` bytes).
    /// Baseline records implicitly carry all-zero caches and return at most 12
    /// zero bytes here; use [`Self::reconstruct_bytes`] for the full wire span.
    #[inline]
    pub fn cache_bytes(&self) -> &[u8] {
        let bytes = self.cache_words() * 2;
        &self.cache[..bytes.min(MAX_INLINE_CACHE_BYTES)]
    }

    /// Return operand slot `n` without borrowing source bytes.
    pub fn operand(&self, n: usize) -> Operand<'static> {
        self.operands().get(n).copied().unwrap_or(Operand::None)
    }

    /// Return the five-slot owned operand array.
    pub fn operands(&self) -> [Operand<'static>; 5] {
        let p = self.profile();
        let baseline = p.with_options(0);
        let base = self.baseline_code();
        let mut ops = [Operand::None; 5];
        if base < 90 {
            return ops;
        }
        if jump(baseline, base) {
            ops[0] = Operand::Target(self.operand);
            return ops;
        }
        let arg = self.operand as u32;
        ops[0] = if index(baseline, base) {
            let flags = name_flags(baseline, base);
            for k in 0..flags {
                ops[k + 1] = Operand::Imm(u64::from((arg >> k) & 1));
            }
            Operand::Index(arg >> flags)
        } else if baseline.mode == 312 && base == 107 {
            ops[1] = Operand::Imm(u64::from(arg & 15));
            Operand::Imm(u64::from(arg >> 4))
        } else {
            Operand::Imm(u64::from(arg))
        };
        ops
    }

    /// Return the stack and operand [`Effects`] matching [`crate::decode`].
    pub fn effects(&self) -> Effects {
        effects_inst(self)
    }

    /// Reconstruct the complete wire bytes of this instruction into `out`.
    ///
    /// Returns the number of bytes written (`2..=28`). For detached branches
    /// whose displacement cannot be represented against [`Self::ip`], the low
    /// argument byte is zeroed and [`Self::advance`] bytes are written.
    pub fn reconstruct_bytes(&self, out: &mut [u8; 28]) -> usize {
        let p = self.profile();
        let base = self.baseline_code();
        let n = self.prefix_count();
        let caches = self.cache_words();
        let total = (n + 1 + caches) * 2;
        let arg = if base < 90 {
            self.operand as u32
        } else {
            self.arg().unwrap_or(0)
        };
        let quick = self.quick_mask();
        for k in 0..n {
            out[2 * k] = if quick & (1 << k) != 0 { 34 } else { 144 };
            out[2 * k + 1] = (arg >> (8 * (n - k))) as u8;
        }
        out[2 * n] = self.code;
        out[2 * n + 1] = arg as u8;
        let cache_dst = &mut out[2 * n + 2..total];
        if p.options & ADAPTIVE != 0 {
            cache_dst.copy_from_slice(&self.cache[..caches * 2]);
        } else {
            cache_dst.fill(0);
        }
        total
    }

    /// Pack this record into four `u64` words for storage or FFI exchange.
    ///
    /// [`Self::from_bits`] validates every field and restores it.
    pub const fn to_bits(&self) -> [u64; 4] {
        let c0 = u64::from_le_bytes([
            self.cache[0],
            self.cache[1],
            self.cache[2],
            self.cache[3],
            self.cache[4],
            self.cache[5],
            self.cache[6],
            self.cache[7],
        ]);
        let c1 = u32::from_le_bytes([self.cache[8], self.cache[9], self.cache[10], self.cache[11]])
            as u64;
        [
            self.ip,
            self.operand,
            c0,
            c1 | (self.code as u64) << 32
                | (self.meta as u64) << 40
                | (self.flow as u64) << 48
                | (self.tag as u64) << 56,
        ]
    }

    /// Validate and restore a record produced by [`Self::to_bits`].
    ///
    /// Returns `None` if any unused bit is set or any field violates the
    /// CPython profile, opcode, prefix, cache, flow, or operand invariants.
    pub fn from_bits(words: [u64; 4]) -> Option<Self> {
        let ip = words[0];
        let operand = words[1];
        let c0 = words[2].to_le_bytes();
        let meta_word = words[3];
        let c1 = (meta_word as u32).to_le_bytes();
        let cache = [
            c0[0], c0[1], c0[2], c0[3], c0[4], c0[5], c0[6], c0[7], c1[0], c1[1], c1[2], c1[3],
        ];
        let code = (meta_word >> 32) as u8;
        let meta = (meta_word >> 40) as u8;
        let flow_byte = (meta_word >> 48) as u8;
        let tag = (meta_word >> 56) as u8;
        if tag > 4 || meta & !META_USED_MASK != 0 {
            return None;
        }
        let p = profile_from_tag(tag);
        check(p).ok()?;
        let baseline = p.with_options(0);
        let base = baseline_opcode(p, code)?;
        if matches!(base, 0 | 144) || baseline.mode == 312 && base == 17 {
            return None;
        }
        let expected_flow = flow(baseline, base);
        if expected_flow as u8 != flow_byte {
            return None;
        }
        let prefix_count = (meta & META_PREFIX_MASK) as usize;
        let quick_mask = (meta >> META_QUICK_SHIFT) & META_QUICK_MASK;
        let attached = meta & META_ATTACHED != 0;
        if quick_mask != 0 && (p != PY311_ADAPTIVE || (quick_mask >> prefix_count) != 0) {
            return None;
        }
        let caches = cache_words_for(baseline, base);
        if p.options & ADAPTIVE != 0 {
            if caches > MAX_INLINE_CACHE_WORDS || cache[caches * 2..].iter().any(|&b| b != 0) {
                return None;
            }
        } else if cache.iter().any(|&b| b != 0) {
            return None;
        }
        let advance = ((prefix_count + 1 + caches) * 2) as u64;
        if base < 90 {
            if prefix_count != 0 || quick_mask != 0 || operand > 255 {
                return None;
            }
            if attached && (ip & 1 != 0 || ip.checked_add(advance).is_none()) {
                return None;
            }
        } else if jump(baseline, base) {
            if operand & 1 != 0 {
                return None;
            }
            if attached {
                if ip & 1 != 0 {
                    return None;
                }
                let arg = decode_arg_for(p, base, ip, advance, operand)?;
                if min_prefix_count(arg) > prefix_count {
                    return None;
                }
            }
        } else {
            let arg = u32::try_from(operand).ok()?;
            if operand > i32::MAX as u64 || min_prefix_count(arg) > prefix_count {
                return None;
            }
            if attached && (ip & 1 != 0 || ip.checked_add(advance).is_none()) {
                return None;
            }
        }
        Some(Self {
            ip,
            operand,
            cache,
            code,
            meta,
            flow: expected_flow,
            tag,
        })
    }

    /// Expand this owned record into an [`Instruction`] with empty replay bytes.
    pub fn expand(&self) -> Instruction<'static> {
        self.to_instruction(self.profile(), &[])
    }

    /// Expand this owned record into an [`Instruction`] borrowing `source`.
    ///
    /// When this record is attached ([`Self::len`] is nonzero) and `source`
    /// covers [`Self::len`], `bytes` borrows `&source[..self.len()]`.
    pub fn to_instruction<'a>(&self, profile: Profile, source: &'a [u8]) -> Instruction<'a> {
        let baseline = profile.with_options(0);
        let base = baseline_opcode(profile, self.code).unwrap_or(self.code);
        let mnemonic = name_for(profile, self.code).unwrap_or("");
        let advance = self.advance();
        let bytes = if self.is_attached() && source.len() >= advance as usize {
            &source[..advance as usize]
        } else {
            &[]
        };
        let mut i = Instruction::new(profile, self.ip, bytes, u32::from(self.code), mnemonic);
        i.advance = advance;
        i.opcode_offset = self.opcode_offset();
        i.flow = self.flow;
        i.operands = self.operands();
        i.modifiers = self.modifiers();
        i.effects = effects_inst(self);
        if base >= 90 {
            let _ = baseline;
        }
        i
    }
}

impl PackedRecord for Inst {
    const TARGET: Target = Target::CPython;

    #[inline]
    fn from_instruction(inst: &Instruction<'_>) -> Result<Self> {
        Self::from_instruction(inst)
    }

    #[inline]
    fn ip(&self) -> u64 {
        self.ip()
    }

    #[inline]
    fn len(&self) -> usize {
        self.len()
    }

    #[inline]
    fn advance(&self) -> u64 {
        self.advance()
    }

    #[inline]
    fn opcode_offset(&self) -> usize {
        self.opcode_offset()
    }

    #[inline]
    fn next_ip(&self) -> u64 {
        self.next_ip()
    }

    #[inline]
    fn code(&self) -> u32 {
        self.code()
    }

    #[inline]
    fn modifiers(&self) -> u64 {
        self.modifiers()
    }

    #[inline]
    fn flow(&self) -> Flow {
        self.flow()
    }

    #[inline]
    fn is_available(&self) -> bool {
        self.is_available()
    }

    #[inline]
    fn mnemonic(&self) -> &'static str {
        self.mnemonic()
    }

    #[inline]
    fn operand_count(&self) -> usize {
        self.operand_count()
    }

    #[inline]
    fn operand(&self, index: usize) -> Operand<'_> {
        self.operand(index)
    }

    #[inline]
    fn operands(&self) -> [Operand<'_>; 5] {
        self.operands()
    }

    #[inline]
    fn to_instruction<'a>(&self, profile: Profile, source: &'a [u8]) -> Instruction<'a> {
        self.to_instruction(profile, source)
    }

    #[inline]
    fn effects(&self, profile: Profile) -> Result<Effects> {
        if profile != self.profile() {
            return Err(Error::Profile);
        }
        Ok(self.effects())
    }

    #[cfg(feature = "format")]
    #[inline]
    fn format_record(
        &self,
        profile: Profile,
        _source: &[u8],
        syntax: Syntax,
        out: &mut dyn core::fmt::Write,
    ) -> core::fmt::Result {
        if profile != self.profile() || syntax != Syntax::Default {
            return Err(core::fmt::Error);
        }
        format_inst(self, out)
    }
}

#[cfg(feature = "encode")]
impl EncodeRecord for Inst {
    #[inline]
    fn encode_record(&self, profile: Profile, ip: u64, out: &mut [u8]) -> Result<usize> {
        if profile != self.profile() || !self.is_available() {
            return Err(Error::Profile);
        }
        encode_inst(self, ip, out)
    }
}

/// Compute the stack and operand [`Effects`] of an owned [`Inst`].
pub fn effects_inst(inst: &Inst) -> Effects {
    let p = inst.profile();
    let baseline = p.with_options(0);
    let base = inst.baseline_code();
    let mut effects = Effects::default();
    let arg = inst.arg().unwrap_or(0);
    if let Some((pop, push)) = transport(baseline, base, arg, None) {
        effects.pop = Some(pop);
        effects.push = Some(push);
    } else {
        match base {
            92 | 94 => effects.pop = Some(1),
            111 | 112 | 130 | 166 => effects.push = Some(0),
            102..=105 | 123 | 156 | 157 | 171 => effects.push = Some(1),
            _ => {}
        }
    }
    if base >= 90 {
        effects.reads = (1 << inst.operand_count()) - 1;
    }
    effects
}

/// Format an owned [`Inst`] directly from its packed fields without source bytes.
#[cfg(feature = "format")]
pub fn format_inst(inst: &Inst, out: &mut dyn core::fmt::Write) -> core::fmt::Result {
    let expanded = inst.expand();
    crate::format(&expanded, Syntax::Default, out)
}

/// Encode an owned [`Inst`] at address `ip` directly from its packed fields.
///
/// Returns [`Error::Context`] for adaptive or monitored records,
/// [`Error::Capacity`] with the required byte count when `out` is too small,
/// and [`Error::Range`] when a target is unreachable from `ip`.
#[cfg(feature = "encode")]
pub fn encode_inst(inst: &Inst, ip: u64, out: &mut [u8]) -> Result<usize> {
    let expanded = inst.expand();
    crate::encode(&expanded, ip, out)
}
