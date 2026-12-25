//! Compact borrowed WebAssembly instruction views and streaming scanner.
//!
//! [`CompactDecoder`] validates opcodes, profiles, LEB128 bounds, alignments,
//! and payloads via [`crate::scan_wire_checked`] without allocating or copying
//! variable operands.
use crate::{check, decode, name, profile_from_tag, profile_tag, scan_wire_checked};
#[cfg(feature = "info")]
use varcha_core::Effects;
#[cfg(feature = "format")]
use varcha_core::Syntax;
use varcha_core::{
    CompactBackend, CompactRecordView, Flow, Instruction, Operand, Profile, Result, State, Summary,
    Target,
};

/// A reusable compact reader for one validated WebAssembly [`Profile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactDecoder {
    tag: u16,
}

const _: () = assert!(core::mem::size_of::<CompactDecoder>() <= 40);

/// A borrowed 32-byte view of one decoded WebAssembly instruction.
///
/// Supports all 566 assigned operators, including `br_table`, `try_table`,
/// multi-type `select`, SIMD, atomics, GC, and recognized operators that are
/// unavailable under the selected profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactInstruction<'a> {
    bytes: &'a [u8],
    ip: u64,
    code: u32,
    // Bit 0: mode (0 = MVP/1, 1 = DEFAULT/2).
    // Bits 1..=9: Profile::options (9 bits).
    // Bits 10..=15: zero.
    tag: u16,
    flow: Flow,
    available: bool,
}

const _: () = assert!(core::mem::size_of::<CompactInstruction<'_>>() == 32);

impl CompactDecoder {
    /// Create a compact decoder for `profile`.
    ///
    /// Returns [`varcha_core::Error::Unsupported`] for another target and
    /// [`varcha_core::Error::Profile`] if [`crate::check_profile`] rejects
    /// `profile`.
    #[inline]
    pub fn new(profile: Profile) -> Result<Self> {
        check(profile)?;
        Ok(Self {
            tag: profile_tag(profile),
        })
    }

    /// Return the profile configured on this decoder.
    #[inline]
    pub const fn profile(&self) -> Profile {
        profile_from_tag(self.tag)
    }

    /// Scan one instruction without allocating or returning an [`Instruction`].
    ///
    /// Boundary, LEB128, payload, and availability checks match [`crate::decode`].
    #[inline]
    pub fn scan(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        position: usize,
        final_input: bool,
    ) -> Result<(Summary, State)> {
        let (len, code, flow, available) = scan_wire_checked(self.profile(), bytes, final_input)?;
        Ok((
            Summary {
                position,
                ip,
                len,
                advance: len as u64,
                code,
                flow,
                available,
            },
            state,
        ))
    }

    /// Decode one instruction into a borrowed 32-byte [`CompactInstruction`].
    #[inline]
    pub fn read<'a>(
        &self,
        bytes: &'a [u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(CompactInstruction<'a>, State)> {
        let (len, code, flow, available) = scan_wire_checked(self.profile(), bytes, final_input)?;
        Ok((
            CompactInstruction {
                bytes: &bytes[..len],
                ip,
                code,
                tag: self.tag,
                flow,
                available,
            },
            state,
        ))
    }

    /// Decode one fixed-shape instruction directly into an owned 32-byte [`crate::Inst`].
    ///
    /// Returns [`varcha_core::Error::Unsupported`] for `br_table`, `try_table`,
    /// and `select` with other than one value type.
    #[inline]
    pub fn decode_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<crate::Inst> {
        crate::inst::decode_inst_checked(self.profile(), bytes, ip, final_input)
    }
}

#[cfg(feature = "format")]
#[inline]
fn push_reftype<const N: usize>(
    buf: &mut crate::StackBuf<'_, N>,
    nullable: bool,
    ht: crate::reference::HeapType,
) -> core::fmt::Result {
    buf.push_str(if nullable { "(ref null " } else { "(ref " })?;
    match ht {
        crate::reference::HeapType::Any => buf.push_str("any")?,
        crate::reference::HeapType::Eq => buf.push_str("eq")?,
        crate::reference::HeapType::I31 => buf.push_str("i31")?,
        crate::reference::HeapType::Struct => buf.push_str("struct")?,
        crate::reference::HeapType::Array => buf.push_str("array")?,
        crate::reference::HeapType::None => buf.push_str("none")?,
        crate::reference::HeapType::Func => buf.push_str("func")?,
        crate::reference::HeapType::NoFunc => buf.push_str("nofunc")?,
        crate::reference::HeapType::Extern => buf.push_str("extern")?,
        crate::reference::HeapType::NoExtern => buf.push_str("noextern")?,
        crate::reference::HeapType::Exn => buf.push_str("exn")?,
        crate::reference::HeapType::NoExn => buf.push_str("noexn")?,
        crate::reference::HeapType::Type(idx) => buf.push_u64_dec(u64::from(idx))?,
    }
    buf.push_byte(b')')
}

impl<'a> CompactInstruction<'a> {
    /// Return the profile used to decode this instruction.
    #[inline]
    pub const fn profile(&self) -> Profile {
        profile_from_tag(self.tag)
    }

    /// Return the borrowed wire bytes of this instruction.
    #[inline]
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Return the instruction address.
    #[inline]
    pub const fn ip(&self) -> u64 {
        self.ip
    }

    /// Return the encoded length in bytes.
    #[inline]
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Return whether the encoded slice is empty (always `false` for decoded records).
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Return the byte advance to the next instruction.
    #[inline]
    pub const fn advance(&self) -> u64 {
        self.bytes.len() as u64
    }

    /// Return the full instruction ID in reading order, including any prefix.
    #[inline]
    pub const fn code(&self) -> u32 {
        self.code
    }

    /// Return the structural control-flow class.
    #[inline]
    pub const fn flow(&self) -> Flow {
        self.flow
    }

    /// Return whether this instruction is available under its profile.
    #[inline]
    pub const fn is_available(&self) -> bool {
        self.available
    }

    /// Return the modifier mask (always `0` for WebAssembly).
    #[inline]
    pub const fn modifiers(&self) -> u64 {
        0
    }

    /// Return the opcode byte offset (always `0` for WebAssembly).
    #[inline]
    pub const fn opcode_offset(&self) -> usize {
        0
    }

    /// Return the mnemonic for this instruction's opcode.
    #[inline]
    pub fn mnemonic(&self) -> &'static str {
        name(self.code).unwrap_or("")
    }

    /// Return the [`Summary`] matching [`CompactDecoder::scan`] at `position`.
    #[inline]
    pub const fn summary(&self, position: usize) -> Summary {
        Summary {
            position,
            ip: self.ip,
            len: self.bytes.len(),
            advance: self.bytes.len() as u64,
            code: self.code,
            flow: self.flow,
            available: self.available,
        }
    }

    /// Return the number of explicit operands matching [`crate::decode`].
    pub fn operand_count(&self) -> usize {
        self.expand().operands().len()
    }

    /// Return operand slot `n`, or [`Operand::None`] when absent.
    pub fn operand(&self, n: usize) -> Operand<'a> {
        self.operands().get(n).copied().unwrap_or(Operand::None)
    }

    /// Rebuild the five-slot operand array matching [`crate::decode`].
    pub fn operands(&self) -> [Operand<'a>; 5] {
        self.expand().operands
    }

    /// Expand this compact view into a full [`Instruction`] matching [`crate::decode`].
    pub fn expand(&self) -> Instruction<'a> {
        decode(self.profile(), self.bytes, self.ip, State::default(), true)
            .expect("validated compact WebAssembly instruction")
            .0
    }

    /// Compute the stack and operand effects matching [`crate::decode`].
    #[cfg(feature = "info")]
    pub fn effects(&self) -> Effects {
        self.expand().effects
    }

    /// Format this compact view as text matching [`crate::format`].
    #[cfg(feature = "format")]
    #[inline]
    pub fn format(&self, syntax: Syntax, out: &mut dyn core::fmt::Write) -> core::fmt::Result {
        let code = self.code;
        let mnem = name(code).ok_or(core::fmt::Error)?;
        if code < 0x100 && self.bytes.len() == 1 {
            return out.write_str(mnem);
        }
        if (0xfc00..=0xfc07).contains(&code)
            || matches!(code, 0xfb0f | 0xfb1a..=0xfb1e)
            || (code >> 8 == 0xfd
                && !matches!(
                    code,
                    0xfd00..=0xfd0d | 0xfd15..=0xfd22 | 0xfd54..=0xfd5d
                ))
        {
            return out.write_str(mnem);
        }
        let mut buf = crate::StackBuf::<128>::new(out);
        if code < 0x100 {
            let mut r = crate::Read::new(self.bytes, 1, true);
            match code {
                0x02..=0x04 => {
                    let b0 = *self.bytes.get(1).ok_or(core::fmt::Error)?;
                    if !matches!(b0, 0x63 | 0x64) {
                        let t = r.leb(33, true).map_err(|_| core::fmt::Error)? as i64;
                        if !(self.profile().options & crate::FUNCTION_REFERENCES != 0
                            && matches!(t, -64..=-1)
                            && matches!(128 + t, 0x69..=0x74))
                        {
                            buf.push_str(mnem)?;
                            buf.push_byte(b' ')?;
                            buf.push_i64_dec(t)?;
                            return buf.finish();
                        }
                    }
                }
                0x08
                | 0x0c
                | 0x0d
                | 0x10
                | 0x12
                | 0x14
                | 0x15
                | 0x20..=0x26
                | 0xd2
                | 0xd5
                | 0xd6 => {
                    let v = r.index().map_err(|_| core::fmt::Error)?;
                    buf.push_str(mnem)?;
                    buf.push_byte(b' ')?;
                    buf.push_u64_dec(u64::from(v))?;
                    return buf.finish();
                }
                0x1f => {
                    let b0 = *self.bytes.get(1).ok_or(core::fmt::Error)?;
                    if !matches!(b0, 0x63 | 0x64) {
                        let t = r.leb(33, true).map_err(|_| core::fmt::Error)? as i64;
                        if !(self.profile().options & crate::FUNCTION_REFERENCES != 0
                            && matches!(t, -64..=-1)
                            && matches!(128 + t, 0x69..=0x74))
                        {
                            buf.push_str(mnem)?;
                            buf.push_byte(b' ')?;
                            buf.push_i64_dec(t)?;
                            let count = r.index().map_err(|_| core::fmt::Error)?;
                            for _ in 0..count {
                                let kind = r.byte().map_err(|_| core::fmt::Error)?;
                                match kind {
                                    0 | 1 => {
                                        let tag = r.index().map_err(|_| core::fmt::Error)?;
                                        let depth = r.index().map_err(|_| core::fmt::Error)?;
                                        buf.push_str(if kind == 0 {
                                            " (catch "
                                        } else {
                                            " (catch_ref "
                                        })?;
                                        buf.push_u64_dec(u64::from(tag))?;
                                        buf.push_byte(b' ')?;
                                        buf.push_u64_dec(u64::from(depth))?;
                                        buf.push_byte(b')')?;
                                    }
                                    2 | 3 => {
                                        let depth = r.index().map_err(|_| core::fmt::Error)?;
                                        buf.push_str(if kind == 2 {
                                            " (catch_all "
                                        } else {
                                            " (catch_all_ref "
                                        })?;
                                        buf.push_u64_dec(u64::from(depth))?;
                                        buf.push_byte(b')')?;
                                    }
                                    _ => return Err(core::fmt::Error),
                                }
                            }
                            return buf.finish();
                        }
                    }
                }
                0x3f | 0x40 => {
                    let v = r.index().map_err(|_| core::fmt::Error)?;
                    buf.push_str(mnem)?;
                    buf.push_byte(b' ')?;
                    buf.push_u64_dec(u64::from(v))?;
                    return buf.finish();
                }
                0x11 | 0x13 => {
                    let x = r.index().map_err(|_| core::fmt::Error)?;
                    let y = r.index().map_err(|_| core::fmt::Error)?;
                    buf.push_str(mnem)?;
                    buf.push_byte(b' ')?;
                    buf.push_u64_dec(u64::from(x))?;
                    buf.push_byte(b' ')?;
                    buf.push_u64_dec(u64::from(y))?;
                    return buf.finish();
                }
                0x0e => {
                    let count = r.index().map_err(|_| core::fmt::Error)?;
                    buf.push_str(mnem)?;
                    if count == 0 {
                        buf.push_byte(b' ')?;
                    } else {
                        for _ in 0..count {
                            let d = r.index().map_err(|_| core::fmt::Error)?;
                            buf.push_byte(b' ')?;
                            buf.push_u64_dec(u64::from(d))?;
                        }
                    }
                    let def = r.index().map_err(|_| core::fmt::Error)?;
                    buf.push_byte(b' ')?;
                    buf.push_u64_dec(u64::from(def))?;
                    return buf.finish();
                }
                0x28..=0x3e => {
                    let (align, memory, offset) = r
                        .memarg_raw(self.profile(), 63)
                        .map_err(|_| core::fmt::Error)?;
                    buf.push_str(mnem)?;
                    buf.push_byte(b' ')?;
                    buf.push_u64_hex(u64::from(align))?;
                    buf.push_byte(b' ')?;
                    buf.push_u64_dec(u64::from(memory))?;
                    buf.push_byte(b' ')?;
                    buf.push_u64_hex(offset)?;
                    return buf.finish();
                }
                0x41 | 0x42 => {
                    let bits = if code == 0x41 { 32 } else { 64 };
                    let v = r.leb(bits, true).map_err(|_| core::fmt::Error)? as i64;
                    buf.push_str(mnem)?;
                    buf.push_byte(b' ')?;
                    buf.push_i64_dec(v)?;
                    return buf.finish();
                }
                0x43 | 0x44 => {
                    let mut raw = [0u8; 8];
                    let n = if code == 0x43 { 4 } else { 8 };
                    let slice = self.bytes.get(1..1 + n).ok_or(core::fmt::Error)?;
                    raw[..n].copy_from_slice(slice);
                    buf.push_str(mnem)?;
                    buf.push_byte(b' ')?;
                    buf.push_u64_hex(u64::from_le_bytes(raw))?;
                    return buf.finish();
                }
                _ => {}
            }
        } else if code >> 8 == 0xfd {
            let mut r = crate::Read::new(self.bytes, 1, true);
            let _sub = r.index().map_err(|_| core::fmt::Error)?;
            match code {
                0xfd0c => {
                    let slice = self.bytes.get(r.pos..r.pos + 16).ok_or(core::fmt::Error)?;
                    buf.push_str(mnem)?;
                    buf.push_str(" i8x16")?;
                    for &b in slice {
                        buf.push_byte(b' ')?;
                        crate::push_u8_hex2(&mut buf, b)?;
                    }
                    return buf.finish();
                }
                0xfd0d => {
                    let slice = self.bytes.get(r.pos..r.pos + 16).ok_or(core::fmt::Error)?;
                    buf.push_str(mnem)?;
                    for &b in slice {
                        buf.push_byte(b' ')?;
                        buf.push_u64_dec(u64::from(b))?;
                    }
                    return buf.finish();
                }
                0xfd15..=0xfd22 => {
                    let lane = r.byte().map_err(|_| core::fmt::Error)?;
                    buf.push_str(mnem)?;
                    buf.push_byte(b' ')?;
                    buf.push_u64_dec(u64::from(lane))?;
                    return buf.finish();
                }
                0xfd00..=0xfd0b | 0xfd54..=0xfd5d => {
                    let (align, memory, offset) = r
                        .memarg_raw(self.profile(), 4)
                        .map_err(|_| core::fmt::Error)?;
                    buf.push_str(mnem)?;
                    crate::push_memarg(&mut buf, align, memory, offset)?;
                    if matches!(code, 0xfd54..=0xfd5b) {
                        let lane = r.byte().map_err(|_| core::fmt::Error)?;
                        buf.push_byte(b' ')?;
                        buf.push_u64_dec(u64::from(lane))?;
                    }
                    return buf.finish();
                }
                _ => {}
            }
        } else if code >> 8 == 0xfb {
            let mut r = crate::Read::new(self.bytes, 1, true);
            let _sub = r.index().map_err(|_| core::fmt::Error)?;
            match code {
                0xfb00 | 0xfb01 | 0xfb06 | 0xfb07 | 0xfb0b..=0xfb0e | 0xfb10 => {
                    let v = r.index().map_err(|_| core::fmt::Error)?;
                    buf.push_str(mnem)?;
                    buf.push_byte(b' ')?;
                    buf.push_u64_dec(u64::from(v))?;
                    return buf.finish();
                }
                0xfb02..=0xfb05 | 0xfb08..=0xfb0a | 0xfb11..=0xfb13 => {
                    let a = r.index().map_err(|_| core::fmt::Error)?;
                    let b = r.index().map_err(|_| core::fmt::Error)?;
                    buf.push_str(mnem)?;
                    buf.push_byte(b' ')?;
                    buf.push_u64_dec(u64::from(a))?;
                    buf.push_byte(b' ')?;
                    buf.push_u64_dec(u64::from(b))?;
                    return buf.finish();
                }
                0xfb14..=0xfb17 => {
                    let ht =
                        crate::reference::HeapType::read(&mut r).map_err(|_| core::fmt::Error)?;
                    buf.push_str(mnem)?;
                    buf.push_byte(b' ')?;
                    push_reftype(&mut buf, code & 1 != 0, ht)?;
                    return buf.finish();
                }
                0xfb18 | 0xfb19 => {
                    let flags = r.byte().map_err(|_| core::fmt::Error)?;
                    let depth = r.index().map_err(|_| core::fmt::Error)?;
                    let from =
                        crate::reference::HeapType::read(&mut r).map_err(|_| core::fmt::Error)?;
                    let to =
                        crate::reference::HeapType::read(&mut r).map_err(|_| core::fmt::Error)?;
                    buf.push_str(mnem)?;
                    buf.push_byte(b' ')?;
                    buf.push_u64_dec(u64::from(depth))?;
                    buf.push_byte(b' ')?;
                    push_reftype(&mut buf, flags & 1 != 0, from)?;
                    buf.push_byte(b' ')?;
                    push_reftype(&mut buf, flags & 2 != 0, to)?;
                    return buf.finish();
                }
                _ => {}
            }
        }
        crate::format(&self.expand(), syntax, out)
    }

    /// Pack this view into an owned 32-byte [`crate::Inst`].
    ///
    /// Returns [`varcha_core::Error::Unsupported`] for `br_table`, `try_table`,
    /// and `select` with other than one value type.
    pub fn try_inst(&self) -> Result<crate::Inst> {
        crate::Inst::from_instruction(&self.expand())
    }
}

impl<'a> CompactRecordView<'a> for CompactInstruction<'a> {
    type Record = crate::Inst;

    #[inline]
    fn profile(&self) -> Profile {
        self.profile()
    }

    #[inline]
    fn ip(&self) -> u64 {
        self.ip()
    }

    #[inline]
    fn bytes(&self) -> &'a [u8] {
        self.bytes()
    }

    #[inline]
    fn advance(&self) -> u64 {
        self.advance()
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
    fn operands(&self) -> [varcha_core::Operand<'a>; 5] {
        self.operands()
    }

    #[inline]
    fn operand_count(&self) -> usize {
        self.operand_count()
    }

    #[inline]
    fn operand(&self, index: usize) -> varcha_core::Operand<'a> {
        self.operand(index)
    }

    #[inline]
    fn expand(&self) -> Instruction<'a> {
        self.expand()
    }

    #[inline]
    fn try_record(&self) -> Result<Self::Record> {
        self.try_inst()
    }

    #[cfg(feature = "format")]
    #[inline]
    fn format_view(&self, syntax: Syntax, out: &mut dyn core::fmt::Write) -> core::fmt::Result {
        self.format(syntax, out)
    }
}

impl CompactBackend for CompactDecoder {
    const TARGET: Target = Target::Wasm;
    type View<'a> = CompactInstruction<'a>;
    type Record = crate::Inst;

    #[inline]
    fn new(profile: Profile) -> Result<Self> {
        Self::new(profile)
    }

    #[inline]
    fn profile(&self) -> Profile {
        self.profile()
    }

    #[inline]
    fn read_view<'a>(
        &'a self,
        bytes: &'a [u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(Self::View<'a>, State)> {
        self.read(bytes, ip, state, final_input)
    }

    #[inline]
    fn scan_summary(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        position: usize,
        final_input: bool,
    ) -> Result<(Summary, State)> {
        self.scan(bytes, ip, state, position, final_input)
    }

    #[inline]
    fn decode_record(
        &self,
        bytes: &[u8],
        ip: u64,
        state: State,
        final_input: bool,
    ) -> Result<(Self::Record, usize, u64, State)> {
        let inst = self.decode_inst(bytes, ip, final_input)?;
        let len = inst.len();
        Ok((inst, len, len as u64, state))
    }
}
