//! Owned 32-byte RISC-V instruction records.
//!
//! Every 16-bit and 32-bit RISC-V instruction packs losslessly into 32 bytes
//! together with its address, profile configuration, form ID, flow, and
//! availability flag without borrowing input bytes.

use crate::codec::{Decoded, decode_word, populate, recognize_word};
use crate::forms::Form;
use crate::{check_profile, ext, opt};
#[cfg(feature = "format")]
use varcha_core::Syntax;
use varcha_core::{Error, Flow, Instruction, Operand, Profile, Result, Target};

/// Owned 32-byte record for any 16-bit or 32-bit RISC-V instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inst {
    ip: u64,
    extensions: u64,
    word: u32,
    options: u32,
    code: u32,
    mode: u8,
    len: u8,
    flow: Flow,
    available: bool,
}

const _: () = assert!(core::mem::size_of::<Inst>() == 32);

#[allow(clippy::too_many_arguments)]
#[inline(always)]
pub(crate) const fn from_fields(
    ip: u64,
    extensions: u64,
    word: u32,
    options: u32,
    code: u32,
    mode: u8,
    len: u8,
    flow: Flow,
    available: bool,
) -> Inst {
    Inst {
        ip,
        extensions,
        word,
        options,
        code,
        mode,
        len,
        flow,
        available,
    }
}

#[inline(always)]
pub(crate) const fn from_head_code(
    profile: &Profile,
    ip: u64,
    word: u32,
    len: usize,
    code: u32,
    flow: Flow,
    available: bool,
) -> Inst {
    from_fields(
        ip,
        profile.extensions,
        word,
        profile.options as u32,
        code,
        profile.mode as u8,
        len as u8,
        flow,
        available,
    )
}

pub(crate) const fn from_decoded(profile: &Profile, ip: u64, dec: Decoded) -> Inst {
    from_head_code(
        profile,
        ip,
        dec.word,
        dec.len,
        dec.form as u32,
        dec.flow,
        dec.available,
    )
}

impl Inst {
    /// Validate and pack an [`Instruction`] into an owned 32-byte record.
    ///
    /// When `i.bytes` holds the encoded bytes, validates by decoding them; when
    /// `i.bytes` is empty (constructed or edited instruction), requires the
    /// `encode` feature to materialize the canonical word.
    pub fn from_instruction(i: &Instruction<'_>) -> Result<Self> {
        check_profile(i.profile)?;
        if !i.bytes.is_empty() {
            let (word, len) = crate::fetch_word(i.profile, i.bytes, i.ip, true)?;
            if len != i.bytes.len() {
                return Err(Error::Invalid);
            }
            let dec = decode_word(&i.profile, i.ip, word, len)?;
            if dec.form as u32 != i.code
                || dec.modifiers != i.modifiers
                || dec.operands != i.operands
            {
                return Err(Error::Operand);
            }
            if i.profile.options & opt::STRICT != 0 && !dec.available {
                return Err(Error::Profile);
            }
            return Ok(from_decoded(&i.profile, i.ip, dec));
        }

        #[cfg(feature = "encode")]
        {
            let (word, len) = crate::codec::encode_word(i, i.ip)?;
            let dec = decode_word(&i.profile, i.ip, word, len)?;
            if dec.form as u32 != i.code {
                return Err(Error::Operand);
            }
            if i.profile.options & opt::STRICT != 0 && !dec.available {
                return Err(Error::Profile);
            }
            let mut inst = from_decoded(&i.profile, i.ip, dec);
            inst.len = 0; // constructed/detached record has len() == 0
            Ok(inst)
        }

        #[cfg(not(feature = "encode"))]
        {
            Err(Error::Unsupported)
        }
    }

    /// Return the instruction address.
    #[inline]
    pub const fn ip(&self) -> u64 {
        self.ip
    }

    /// Return the raw 16-bit (zero-extended) or 32-bit instruction word.
    #[inline]
    pub const fn word(&self) -> u32 {
        self.word
    }

    /// Return `true` if this is a 16-bit compressed instruction.
    #[inline]
    pub const fn is_compressed(&self) -> bool {
        (self.word & 3) != 3
    }

    /// Return the original encoded byte length (`2` or `4`), or `0` for detached records.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Return whether [`Self::len`] is zero (detached/constructed record).
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Return the encoded byte length (`2` or `4`).
    #[inline]
    pub const fn advance(&self) -> u64 {
        if self.is_compressed() { 2 } else { 4 }
    }

    /// Return the address immediately following this instruction, masked to 32 bits on RV32.
    #[inline]
    pub fn next_ip(&self) -> u64 {
        self.profile().next_ip(self.ip, self.advance())
    }

    /// Return the form ID matching [`Instruction::code`].
    #[inline]
    pub const fn code(&self) -> u32 {
        self.code
    }

    /// Return the canonical [`Form`].
    #[inline]
    pub const fn form(&self) -> Option<Form> {
        Form::from_code(self.code)
    }

    /// Return the canonical mnemonic.
    #[inline]
    pub const fn mnemonic(&self) -> &'static str {
        match self.form() {
            Some(f) => f.mnemonic(),
            None => "",
        }
    }

    /// Return the profile stored in this record.
    #[inline]
    pub const fn profile(&self) -> Profile {
        Profile::new(Target::Riscv, self.mode as u32)
            .with_extensions(self.extensions)
            .with_options(self.options as u64)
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

    /// Return the opcode offset (always `0` for RISC-V).
    #[inline]
    pub const fn opcode_offset(&self) -> usize {
        0
    }

    /// Return the modifier mask matching [`Instruction::modifiers`].
    pub fn modifiers(&self) -> u64 {
        decode_word(&self.profile(), self.ip, self.word, self.advance() as usize)
            .map_or(0, |d| d.modifiers)
    }

    /// Return the number of explicit operands (`0..=4`).
    pub fn operand_count(&self) -> usize {
        let ops = self.operands();
        ops.iter()
            .position(|o| matches!(o, Operand::None))
            .unwrap_or(5)
    }

    /// Return operand slot `n` without borrowing source bytes.
    pub fn operand(&self, n: usize) -> Operand<'static> {
        if n >= 5 {
            return Operand::None;
        }
        self.operands()[n]
    }

    /// Return the five-slot owned operand array.
    pub fn operands(&self) -> [Operand<'static>; 5] {
        decode_word(&self.profile(), self.ip, self.word, self.advance() as usize)
            .map_or([Operand::None; 5], |d| d.operands)
    }

    /// Return the `rd` field (`bits [11:7]`) of a 32-bit instruction word, if applicable.
    pub fn rd(&self) -> Option<u16> {
        match self.operand(0) {
            Operand::Reg(r) => {
                let f = self.form()?;
                match f {
                    Form::Beq
                    | Form::Bne
                    | Form::Blt
                    | Form::Bge
                    | Form::Bltu
                    | Form::Bgeu
                    | Form::CBeqz
                    | Form::CBnez
                    | Form::Sb
                    | Form::Sh
                    | Form::Sw
                    | Form::Sd
                    | Form::CSb
                    | Form::CSh
                    | Form::CSw
                    | Form::CSd
                    | Form::CSwsp
                    | Form::CSdsp
                    | Form::Fsh
                    | Form::Fsw
                    | Form::Fsd
                    | Form::Fsq
                    | Form::CFsw
                    | Form::CFsd
                    | Form::CFswsp
                    | Form::CFsdsp
                    | Form::CJr
                    | Form::CJalr
                    | Form::SfenceVma
                    | Form::SinvalVma => None,
                    _ => Some(r),
                }
            }
            _ => None,
        }
    }

    /// Return the raw 32-bit `rs1` register field (`bits [19:15]`) for 32-bit instructions.
    #[inline]
    pub const fn raw_rs1(&self) -> Option<u8> {
        if self.is_compressed() {
            None
        } else {
            Some(((self.word >> 15) & 0x1f) as u8)
        }
    }

    /// Return the raw 32-bit `rs2` register field (`bits [24:20]`) for 32-bit instructions.
    #[inline]
    pub const fn raw_rs2(&self) -> Option<u8> {
        if self.is_compressed() {
            None
        } else {
            Some(((self.word >> 20) & 0x1f) as u8)
        }
    }

    /// Return the raw 32-bit `rs3` register field (`bits [31:27]`) for fused multiply-add instructions.
    #[inline]
    pub const fn raw_rs3(&self) -> Option<u8> {
        if !self.is_compressed() && matches!(self.word & 0x7f, 0x43 | 0x47 | 0x4b | 0x4f) {
            Some(((self.word >> 27) & 0x1f) as u8)
        } else {
            None
        }
    }

    /// Return the 12-bit CSR address for CSR instructions, or `None`.
    pub fn csr(&self) -> Option<u16> {
        match self.form()? {
            Form::Csrrw
            | Form::Csrrs
            | Form::Csrrc
            | Form::Csrrwi
            | Form::Csrrsi
            | Form::Csrrci => Some((self.word >> 20) as u16),
            _ => None,
        }
    }

    /// Return the primary signed or unsigned immediate operand, if any.
    pub fn imm(&self) -> Option<i64> {
        for op in self.operands() {
            match op {
                Operand::Signed(v) => return Some(v),
                Operand::Imm(v) => return Some(v as i64),
                Operand::Mem(m) => return Some(m.displacement),
                _ => {}
            }
        }
        None
    }

    /// Pack this record into four `u64` words for storage or FFI exchange.
    pub const fn to_bits(&self) -> [u64; 4] {
        [
            self.ip,
            self.extensions,
            (self.word as u64) | ((self.options as u64) << 32),
            (self.code as u64)
                | ((self.mode as u64) << 32)
                | ((self.len as u64) << 40)
                | ((self.flow as u64) << 48)
                | ((self.available as u64) << 56),
        ]
    }

    /// Validate and restore a record produced by [`Self::to_bits`].
    ///
    /// Returns `None` if any unused bit is set or any field violates profile,
    /// instruction word, form, length, flow, or availability invariants.
    pub fn from_bits(words: [u64; 4]) -> Option<Self> {
        let ip = words[0];
        let extensions = words[1];
        let word = words[2] as u32;
        let options = (words[2] >> 32) as u32;
        let meta = words[3];
        if meta >> 57 != 0 {
            return None;
        }
        let code = meta as u32;
        let mode = (meta >> 32) as u8;
        let len = (meta >> 40) as u8;
        let flow_byte = (meta >> 48) as u8;
        let avail_byte = (meta >> 56) as u8;
        if avail_byte > 1 || extensions & !ext::MASK != 0 || (options as u64) & !opt::MASK != 0 {
            return None;
        }
        if !matches!(mode, 32 | 64) {
            return None;
        }
        let profile = Profile::new(Target::Riscv, mode as u32)
            .with_extensions(extensions)
            .with_options(options as u64);
        check_profile(profile).ok()?;
        let is_c = (word & 3) != 3;
        if is_c && word > 0xffff {
            return None;
        }
        if !is_c && (word & 0x1c) == 0x1c {
            return None;
        }
        let exact_len = if is_c { 2usize } else { 4usize };
        if len != 0 && len as usize != exact_len {
            return None;
        }
        if mode == 32 && ip > u32::MAX as u64 {
            return None;
        }
        let (form, flow, available) = recognize_word(&profile, word, exact_len).ok()?;
        if form as u32 != code || flow as u8 != flow_byte || available != (avail_byte == 1) {
            return None;
        }
        Some(Self {
            ip,
            extensions,
            word,
            options,
            code,
            mode,
            len,
            flow,
            available,
        })
    }

    /// Expand this owned record into an [`Instruction`] borrowing `source`.
    ///
    /// When `source` covers [`Self::len`] and `len` is nonzero, `bytes` is attached.
    pub fn to_instruction<'a>(&self, profile: Profile, source: &'a [u8]) -> Instruction<'a> {
        let exact_len = self.advance() as usize;
        let bytes = if self.len != 0 && source.len() >= exact_len {
            &source[..exact_len]
        } else {
            &[]
        };
        let dec = decode_word(&profile, self.ip, self.word, exact_len).unwrap_or_else(|_| {
            decode_word(&self.profile(), self.ip, self.word, exact_len).expect("validated Inst")
        });
        populate(profile, self.ip, bytes, dec)
    }

    /// Compute ordinary instruction effects under the stored profile.
    #[inline]
    pub fn effects(&self) -> varcha_core::Effects {
        self.expand().effects
    }

    /// Compute detailed architectural side effects under the stored profile.
    #[cfg(feature = "info")]
    #[inline]
    pub fn effect(&self) -> crate::Effect {
        effect_inst(self)
    }

    /// Alias for [`Self::to_instruction`] with an empty source slice.
    pub fn expand(&self) -> Instruction<'static> {
        self.to_instruction(self.profile(), &[])
    }
}

impl varcha_core::PackedRecord for Inst {
    const TARGET: Target = Target::Riscv;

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
    fn effects(&self, profile: Profile) -> Result<varcha_core::Effects> {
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
        source: &[u8],
        syntax: Syntax,
        out: &mut dyn core::fmt::Write,
    ) -> core::fmt::Result {
        if syntax != Syntax::Default || profile != self.profile() {
            return Err(core::fmt::Error);
        }
        let _ = source;
        format_inst(self, out)
    }
}

#[cfg(feature = "encode")]
impl varcha_core::EncodeRecord for Inst {
    #[inline]
    fn encode_record(&self, profile: Profile, ip: u64, out: &mut [u8]) -> Result<usize> {
        if profile != self.profile() {
            return Err(Error::Profile);
        }
        encode_inst(self, ip, out)
    }
}

/// Compute ordinary [`varcha_core::Effects`] from an owned [`Inst`].
pub fn effects_inst(inst: &Inst) -> varcha_core::Effects {
    inst.effects()
}

/// Compute detailed architectural side effects directly from an owned [`Inst`].
#[cfg(feature = "info")]
pub fn effect_inst(inst: &Inst) -> crate::Effect {
    let dec = decode_word(&inst.profile(), inst.ip, inst.word, inst.advance() as usize)
        .expect("validated Inst");
    crate::info::compute_effect(dec.form, &dec.operands, dec.modifiers, dec.flow)
}

/// Format an owned [`Inst`] directly from its packed fields without source bytes.
#[cfg(feature = "format")]
pub fn format_inst(inst: &Inst, out: &mut dyn core::fmt::Write) -> core::fmt::Result {
    let mut buf = crate::format::StackBuf::new();
    if crate::format::format_word(
        inst.mode as u32,
        inst.options,
        inst.ip,
        inst.word,
        inst.code,
        &mut buf,
    )
    .is_some()
    {
        return out.write_str(buf.as_str());
    }
    buf.clear();
    let full = inst.expand();
    if crate::render(
        &full,
        &mut varcha_core::printing::Printer::plain(&mut buf, Syntax::Default),
    )
    .is_ok()
    {
        out.write_str(buf.as_str())
    } else {
        crate::render(
            &full,
            &mut varcha_core::printing::Printer::plain(out, Syntax::Default),
        )
    }
}

/// Encode an owned [`Inst`] at address `ip` into `out`, returning the byte count written.
#[cfg(feature = "encode")]
pub fn encode_inst(inst: &Inst, ip: u64, out: &mut [u8]) -> Result<usize> {
    if !inst.is_available() {
        return Err(Error::Profile);
    }
    crate::encode(&inst.expand(), ip, out)
}
