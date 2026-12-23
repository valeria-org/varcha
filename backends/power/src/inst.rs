//! Owned 32-byte Power instruction records.
//!
//! Every 2- or 4-byte VLE, 4-byte classic, and 8-byte POWER10 prefixed
//! instruction packs losslessly into 32 bytes together with its address,
//! profile configuration, form ID, length, flow, availability, and operand
//! count without borrowing input bytes.

use crate::{PowerHead, check, decode_words, fetch_words, opt, recognize_words};
#[cfg(feature = "format")]
use varcha_core::Syntax;
use varcha_core::{Effects, Error, Flow, Instruction, Operand, Profile, Result, State, Target};

const FLAG_MODE64: u32 = 1 << 0;
const OPT_SHIFT: u32 = 1;
const OPT_MASK: u32 = opt::MASK as u32;
const LEN_SHIFT: u32 = 8;
const LEN_MASK: u32 = 0b11;
const FLOW_SHIFT: u32 = 10;
const FLOW_MASK: u32 = 0b111;
const FLAG_AVAILABLE: u32 = 1 << 13;
const OPCOUNT_SHIFT: u32 = 14;
const OPCOUNT_MASK: u32 = 0b111;
const META_RESERVED_MASK: u32 = 0x7f << 17;
const TAG_SHIFT: u32 = 24;
const CANONICAL_TAG: u32 = 0x50; // 'P'

/// Owned 32-byte record for any decoded or assembled Power instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inst {
    ip: u64,
    w0: u32,
    w1: u32,
    code: u32,
    meta: u32,
    reserved: u64,
}

const _: () = assert!(core::mem::size_of::<Inst>() == 32);

#[inline]
const fn encode_len_code(len: usize) -> u32 {
    match len {
        2 => 0,
        4 => 1,
        _ => 2,
    }
}

#[inline]
const fn decode_len_code(code: u32) -> Option<usize> {
    match code {
        0 => Some(2),
        1 => Some(4),
        2 => Some(8),
        _ => None,
    }
}

#[inline]
const fn unpack_flow(bits: u32) -> Flow {
    match bits {
        0 => Flow::Next,
        1 => Flow::Branch,
        2 => Flow::Conditional,
        3 => Flow::Call,
        4 => Flow::Return,
        5 => Flow::Indirect,
        6 => Flow::Trap,
        _ => Flow::Stop,
    }
}

#[inline(always)]
pub(crate) fn from_head(
    profile: &Profile,
    ip: u64,
    w0: u32,
    w1: u32,
    len: usize,
    head: PowerHead,
) -> Inst {
    let mut meta = (profile.options as u32 & OPT_MASK) << OPT_SHIFT;
    if profile.mode == 64 {
        meta |= FLAG_MODE64;
    }
    meta |= encode_len_code(len) << LEN_SHIFT;
    meta |= (head.flow as u32 & FLOW_MASK) << FLOW_SHIFT;
    if head.available {
        meta |= FLAG_AVAILABLE;
    }
    meta |= (u32::from(head.op_count) & OPCOUNT_MASK) << OPCOUNT_SHIFT;
    meta |= CANONICAL_TAG << TAG_SHIFT;
    Inst {
        ip,
        w0,
        w1: if len <= 4 { 0 } else { w1 },
        code: head.code,
        meta,
        reserved: 0,
    }
}

#[inline]
pub(crate) fn from_decoded(dec: &Instruction<'_>, w0: u32, w1: u32, len: usize) -> Inst {
    from_head(
        &dec.profile,
        dec.ip,
        w0,
        w1,
        len,
        PowerHead {
            code: dec.code,
            flow: dec.flow,
            available: dec.available,
            op_count: dec.operands().len() as u8,
        },
    )
}

impl Inst {
    /// Validate and pack an [`Instruction`] into an owned 32-byte record.
    ///
    /// When `i.bytes` holds encoded bytes, validates by decoding them. When
    /// `i.bytes` is empty (assembled or synthetic record), requires the
    /// `encode` feature to materialize the canonical words.
    pub fn from_instruction(i: &Instruction<'_>) -> Result<Self> {
        check(i.profile, i.ip)?;
        if i.opcode_offset != 0 {
            return Err(Error::Operand);
        }
        if !i.bytes.is_empty() {
            let (w0, w1, len) = fetch_words(i.profile, i.bytes, i.ip, State::default(), true)?;
            if len != i.bytes.len() {
                return Err(Error::Invalid);
            }
            let dec = decode_words(i.profile, i.ip, w0, w1, len, i.bytes)?;
            if dec.code != i.code
                || dec.mnemonic != i.mnemonic
                || dec.operands != i.operands
                || dec.modifiers != i.modifiers
                || dec.available != i.available
                || dec.flow != i.flow
            {
                return Err(Error::Operand);
            }
            return Ok(from_decoded(&dec, w0, w1, len));
        }

        #[cfg(feature = "encode")]
        {
            let mut raw = [0u8; 8];
            let len = crate::encode(i, i.ip, &mut raw)?;
            let (w0, w1, flen) = fetch_words(i.profile, &raw[..len], i.ip, State::default(), true)?;
            debug_assert_eq!(len, flen);
            let dec = decode_words(i.profile, i.ip, w0, w1, len, &raw[..len])?;
            if dec.code != i.code
                || dec.mnemonic != i.mnemonic
                || dec.operands != i.operands
                || dec.modifiers != i.modifiers
                || dec.available != i.available
                || dec.flow != i.flow
            {
                return Err(Error::Operand);
            }
            Ok(from_decoded(&dec, w0, w1, len))
        }

        #[cfg(not(feature = "encode"))]
        {
            Err(Error::Unsupported)
        }
    }

    /// Expand this owned record into an [`Instruction<'static>`] with empty `bytes`.
    pub fn to_instruction(self) -> Instruction<'static> {
        decode_words(self.profile(), self.ip, self.w0, self.w1, self.len(), &[])
            .expect("validated Power Inst")
    }

    /// Alias for [`Self::to_instruction`].
    #[inline]
    pub fn expand(self) -> Instruction<'static> {
        self.to_instruction()
    }

    /// Pack this record into four `u64` words for storage or FFI exchange.
    #[inline]
    pub const fn to_bits(self) -> [u64; 4] {
        [
            self.ip,
            (self.w0 as u64) | ((self.w1 as u64) << 32),
            (self.code as u64) | ((self.meta as u64) << 32),
            self.reserved,
        ]
    }

    /// Validate and restore a record produced by [`Self::to_bits`].
    ///
    /// Returns [`Error::Invalid`] if the tag, reserved bits, length, profile
    /// combination, instruction words, form ID, flow, availability, or operand
    /// count fail canonical validation.
    pub fn from_bits(words: [u64; 4]) -> Result<Self> {
        if words[3] != 0 {
            return Err(Error::Invalid);
        }
        let ip = words[0];
        let w0 = words[1] as u32;
        let w1 = (words[1] >> 32) as u32;
        let code = words[2] as u32;
        let meta = (words[2] >> 32) as u32;
        if meta >> TAG_SHIFT != CANONICAL_TAG || meta & META_RESERVED_MASK != 0 {
            return Err(Error::Invalid);
        }
        let len = decode_len_code((meta >> LEN_SHIFT) & LEN_MASK).ok_or(Error::Invalid)?;
        let op_count = ((meta >> OPCOUNT_SHIFT) & OPCOUNT_MASK) as usize;
        if op_count > 5 {
            return Err(Error::Invalid);
        }
        let mode = if meta & FLAG_MODE64 != 0 { 64 } else { 32 };
        let options = ((meta >> OPT_SHIFT) & OPT_MASK) as u64;
        let profile = Profile::new(Target::Power, mode).with_options(options);
        check(profile, ip).map_err(|_| Error::Invalid)?;
        let vle = profile.options & opt::VLE != 0;
        if len <= 4 && w1 != 0 {
            return Err(Error::Invalid);
        }
        match len {
            2 if !vle || w0 > 0xffff || (w0 as u16) & 0x9000 == 0x1000 => {
                return Err(Error::Invalid);
            }
            4 if vle && ((w0 >> 16) as u16) & 0x9000 != 0x1000 => {
                return Err(Error::Invalid);
            }
            4 if !vle && w0 >> 26 == 1 => {
                return Err(Error::Invalid);
            }
            8 if vle || profile.options & opt::POWER10 == 0 || w0 >> 26 != 1 || ip & 63 == 60 => {
                return Err(Error::Invalid);
            }
            _ => {}
        }
        let head = recognize_words(&profile, ip, w0, w1, len).map_err(|_| Error::Invalid)?;
        let flow_bits = (meta >> FLOW_SHIFT) & FLOW_MASK;
        let available = meta & FLAG_AVAILABLE != 0;
        if head.code != code
            || head.flow as u32 != flow_bits
            || head.available != available
            || usize::from(head.op_count) != op_count
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            ip,
            w0,
            w1,
            code,
            meta,
            reserved: 0,
        })
    }

    /// Return the profile stored in this record.
    #[inline]
    pub const fn profile(self) -> Profile {
        let mode = if self.meta & FLAG_MODE64 != 0 { 64 } else { 32 };
        let options = ((self.meta >> OPT_SHIFT) & OPT_MASK) as u64;
        Profile::new(Target::Power, mode).with_options(options)
    }

    /// Return the instruction address.
    #[inline]
    pub const fn ip(self) -> u64 {
        self.ip
    }

    /// Return the encoded byte length (`2`, `4`, or `8`).
    #[inline]
    pub const fn len(self) -> usize {
        match (self.meta >> LEN_SHIFT) & LEN_MASK {
            0 => 2,
            1 => 4,
            _ => 8,
        }
    }

    /// Return whether [`Self::len`] is zero (always `false` for validated records).
    #[inline]
    pub const fn is_empty(self) -> bool {
        false
    }

    /// Return the address advance in bytes (`2`, `4`, or `8`).
    #[inline]
    pub const fn advance(self) -> u64 {
        self.len() as u64
    }

    /// Return the address of the following instruction, masked to 32 bits in 32-bit mode.
    #[inline]
    pub fn next_ip(self) -> u64 {
        self.profile().next_ip(self.ip, self.advance())
    }

    /// Return the form ID matching [`Instruction::code`].
    #[inline]
    pub const fn code(self) -> u32 {
        self.code
    }

    /// Return the canonical mnemonic.
    pub fn mnemonic(self) -> &'static str {
        self.to_instruction().mnemonic
    }

    /// Return the structural control-flow class.
    #[inline]
    pub const fn flow(self) -> Flow {
        unpack_flow((self.meta >> FLOW_SHIFT) & FLOW_MASK)
    }

    /// Return the modifier bitmask matching [`Instruction::modifiers`].
    pub fn modifiers(self) -> u64 {
        self.to_instruction().modifiers
    }

    /// Return whether this instruction is available under its profile.
    #[inline]
    pub const fn available(self) -> bool {
        self.meta & FLAG_AVAILABLE != 0
    }

    /// Alias for [`Self::available`].
    #[inline]
    pub const fn is_available(self) -> bool {
        self.available()
    }

    /// Return the number of explicit operands (`0..=5`).
    #[inline]
    pub const fn operand_count(self) -> usize {
        ((self.meta >> OPCOUNT_SHIFT) & OPCOUNT_MASK) as usize
    }

    /// Return the five-slot owned operand array.
    pub fn operands(self) -> [Operand<'static>; 5] {
        self.to_instruction().operands
    }

    /// Return the encoded wire bytes in a zero-padded buffer alongside their length (`2`, `4`, or `8`).
    pub const fn wire_bytes(self) -> ([u8; 8], usize) {
        let len = self.len();
        let le = (self.profile().options & opt::LITTLE_ENDIAN) != 0;
        let mut out = [0u8; 8];
        if len == 2 {
            let b = (self.w0 as u16).to_be_bytes();
            out[0] = b[0];
            out[1] = b[1];
        } else {
            let b0 = if le {
                self.w0.to_le_bytes()
            } else {
                self.w0.to_be_bytes()
            };
            out[0] = b0[0];
            out[1] = b0[1];
            out[2] = b0[2];
            out[3] = b0[3];
            if len == 8 {
                let b1 = if le {
                    self.w1.to_le_bytes()
                } else {
                    self.w1.to_be_bytes()
                };
                out[4] = b1[0];
                out[5] = b1[1];
                out[6] = b1[2];
                out[7] = b1[3];
            }
        }
        (out, len)
    }
}

/// Return the structural [`Effects`] record matching [`Instruction::effects`].
pub fn effects_inst(inst: &Inst) -> Effects {
    inst.expand().effects
}

#[cfg(feature = "format")]
pub(crate) struct StackBuf {
    bytes: [u8; 64],
    len: usize,
    pub(crate) overflow: bool,
}

#[cfg(feature = "format")]
impl StackBuf {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self {
            bytes: [0u8; 64],
            len: 0,
            overflow: false,
        }
    }

    #[inline]
    pub(crate) fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len]).unwrap_or("")
    }

    #[inline]
    fn push_str(&mut self, s: &str) -> bool {
        let Some(end) = self.len.checked_add(s.len()) else {
            self.overflow = true;
            return false;
        };
        if end > self.bytes.len() {
            self.overflow = true;
            return false;
        }
        self.bytes[self.len..end].copy_from_slice(s.as_bytes());
        self.len = end;
        true
    }

    #[inline]
    fn push_byte(&mut self, b: u8) -> bool {
        if self.len >= self.bytes.len() {
            self.overflow = true;
            return false;
        }
        self.bytes[self.len] = b;
        self.len += 1;
        true
    }

    #[inline]
    fn push_u64(&mut self, mut n: u64) -> bool {
        let mut tmp = [0u8; 20];
        let mut i = tmp.len();
        loop {
            i -= 1;
            tmp[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        let s = &tmp[i..];
        let Some(end) = self.len.checked_add(s.len()) else {
            self.overflow = true;
            return false;
        };
        if end > self.bytes.len() {
            self.overflow = true;
            return false;
        }
        self.bytes[self.len..end].copy_from_slice(s);
        self.len = end;
        true
    }

    #[inline]
    fn push_i64(&mut self, n: i64) -> bool {
        if n < 0 && !self.push_byte(b'-') {
            return false;
        }
        self.push_u64(n.unsigned_abs())
    }

    #[inline]
    fn push_hex(&mut self, mut n: u64) -> bool {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut tmp = [0u8; 18];
        let mut i = tmp.len();
        loop {
            i -= 1;
            tmp[i] = HEX[(n & 15) as usize];
            n >>= 4;
            if n == 0 {
                break;
            }
        }
        i -= 1;
        tmp[i] = b'x';
        i -= 1;
        tmp[i] = b'0';
        let s = &tmp[i..];
        let Some(end) = self.len.checked_add(s.len()) else {
            self.overflow = true;
            return false;
        };
        if end > self.bytes.len() {
            self.overflow = true;
            return false;
        }
        self.bytes[self.len..end].copy_from_slice(s);
        self.len = end;
        true
    }
}

#[cfg(feature = "format")]
impl core::fmt::Write for StackBuf {
    #[inline]
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        if self.push_str(s) {
            Ok(())
        } else {
            Err(core::fmt::Error)
        }
    }
}

#[cfg(feature = "format")]
const GPR_NAMES: [&str; 32] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27",
    "r28", "r29", "r30", "r31",
];

#[cfg(feature = "format")]
const FPR_NAMES: [&str; 32] = [
    "f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11", "f12", "f13", "f14",
    "f15", "f16", "f17", "f18", "f19", "f20", "f21", "f22", "f23", "f24", "f25", "f26", "f27",
    "f28", "f29", "f30", "f31",
];

#[cfg(feature = "format")]
const VR_NAMES: [&str; 32] = [
    "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12", "v13", "v14",
    "v15", "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26", "v27",
    "v28", "v29", "v30", "v31",
];

#[cfg(feature = "format")]
const VSR_NAMES: [&str; 64] = [
    "vs0", "vs1", "vs2", "vs3", "vs4", "vs5", "vs6", "vs7", "vs8", "vs9", "vs10", "vs11", "vs12",
    "vs13", "vs14", "vs15", "vs16", "vs17", "vs18", "vs19", "vs20", "vs21", "vs22", "vs23", "vs24",
    "vs25", "vs26", "vs27", "vs28", "vs29", "vs30", "vs31", "vs32", "vs33", "vs34", "vs35", "vs36",
    "vs37", "vs38", "vs39", "vs40", "vs41", "vs42", "vs43", "vs44", "vs45", "vs46", "vs47", "vs48",
    "vs49", "vs50", "vs51", "vs52", "vs53", "vs54", "vs55", "vs56", "vs57", "vs58", "vs59", "vs60",
    "vs61", "vs62", "vs63",
];

#[cfg(feature = "format")]
#[inline]
fn fmt_disp_mem(buf: &mut StackBuf, name: &str, reg: &str, disp: i64, a: usize) -> bool {
    buf.push_str(name)
        && buf.push_byte(b' ')
        && buf.push_str(reg)
        && buf.push_str(", ")
        && buf.push_i64(disp)
        && buf.push_byte(b'(')
        && buf.push_str(if a == 0 { "0" } else { GPR_NAMES[a] })
        && buf.push_byte(b')')
}

#[cfg(feature = "format")]
#[inline]
fn fmt_indexed_mem(buf: &mut StackBuf, name: &str, reg: &str, a: usize, b: usize) -> bool {
    buf.push_str(name)
        && buf.push_byte(b' ')
        && buf.push_str(reg)
        && buf.push_str(", ")
        && buf.push_str(if a == 0 { "0" } else { GPR_NAMES[a] })
        && buf.push_str(", ")
        && buf.push_str(GPR_NAMES[b])
}

#[cfg(feature = "format")]
fn format_op31_fast(code: u32, w: u32, t: usize, a: usize, b: usize, buf: &mut StackBuf) -> bool {
    const X: u32 = 31 << 26;
    let xo_rc = code & 0x07ff;
    if code & 0xfc00_0000 != X {
        return false;
    }
    if code == X | (444 << 1) {
        return if t == b {
            buf.push_str("mr ")
                && buf.push_str(GPR_NAMES[a])
                && buf.push_str(", ")
                && buf.push_str(GPR_NAMES[t])
        } else {
            buf.push_str("or ")
                && buf.push_str(GPR_NAMES[a])
                && buf.push_str(", ")
                && buf.push_str(GPR_NAMES[t])
                && buf.push_str(", ")
                && buf.push_str(GPR_NAMES[b])
        };
    }
    let logic3 = match xo_rc {
        x if x == (28 << 1) => Some("and"),
        x if x == (28 << 1 | 1) => Some("and."),
        x if x == (60 << 1) => Some("andc"),
        x if x == (60 << 1 | 1) => Some("andc."),
        x if x == (444 << 1 | 1) => Some("or."),
        x if x == (412 << 1) => Some("orc"),
        x if x == (412 << 1 | 1) => Some("orc."),
        x if x == (316 << 1) => Some("xor"),
        x if x == (316 << 1 | 1) => Some("xor."),
        x if x == (124 << 1) => Some("nor"),
        x if x == (124 << 1 | 1) => Some("nor."),
        x if x == (476 << 1) => Some("nand"),
        x if x == (476 << 1 | 1) => Some("nand."),
        x if x == (284 << 1) => Some("eqv"),
        x if x == (284 << 1 | 1) => Some("eqv."),
        x if x == (24 << 1) => Some("slw"),
        x if x == (24 << 1 | 1) => Some("slw."),
        x if x == (536 << 1) => Some("srw"),
        x if x == (536 << 1 | 1) => Some("srw."),
        x if x == (792 << 1) => Some("sraw"),
        x if x == (792 << 1 | 1) => Some("sraw."),
        x if x == (27 << 1) => Some("sld"),
        x if x == (27 << 1 | 1) => Some("sld."),
        x if x == (539 << 1) => Some("srd"),
        x if x == (539 << 1 | 1) => Some("srd."),
        x if x == (794 << 1) => Some("srad"),
        x if x == (794 << 1 | 1) => Some("srad."),
        _ => None,
    };
    if let Some(name) = logic3 {
        return buf.push_str(name)
            && buf.push_byte(b' ')
            && buf.push_str(GPR_NAMES[a])
            && buf.push_str(", ")
            && buf.push_str(GPR_NAMES[t])
            && buf.push_str(", ")
            && buf.push_str(GPR_NAMES[b]);
    }
    let arith3 = match xo_rc {
        x if x == (266 << 1) => Some("add"),
        x if x == (266 << 1 | 1) => Some("add."),
        x if x == ((266 | 512) << 1) => Some("addo"),
        x if x == ((266 | 512) << 1 | 1) => Some("addo."),
        x if x == (10 << 1) => Some("addc"),
        x if x == (10 << 1 | 1) => Some("addc."),
        x if x == (138 << 1) => Some("adde"),
        x if x == (138 << 1 | 1) => Some("adde."),
        x if x == (40 << 1) => Some("subf"),
        x if x == (40 << 1 | 1) => Some("subf."),
        x if x == (8 << 1) => Some("subfc"),
        x if x == (8 << 1 | 1) => Some("subfc."),
        x if x == (136 << 1) => Some("subfe"),
        x if x == (136 << 1 | 1) => Some("subfe."),
        x if x == (235 << 1) => Some("mullw"),
        x if x == (235 << 1 | 1) => Some("mullw."),
        x if x == (233 << 1) => Some("mulld"),
        x if x == (233 << 1 | 1) => Some("mulld."),
        x if x == (75 << 1) => Some("mulhw"),
        x if x == (75 << 1 | 1) => Some("mulhw."),
        x if x == (11 << 1) => Some("mulhwu"),
        x if x == (11 << 1 | 1) => Some("mulhwu."),
        x if x == (73 << 1) => Some("mulhd"),
        x if x == (73 << 1 | 1) => Some("mulhd."),
        x if x == (9 << 1) => Some("mulhdu"),
        x if x == (9 << 1 | 1) => Some("mulhdu."),
        x if x == (491 << 1) => Some("divw"),
        x if x == (491 << 1 | 1) => Some("divw."),
        x if x == (459 << 1) => Some("divwu"),
        x if x == (459 << 1 | 1) => Some("divwu."),
        x if x == (489 << 1) => Some("divd"),
        x if x == (489 << 1 | 1) => Some("divd."),
        x if x == (457 << 1) => Some("divdu"),
        x if x == (457 << 1 | 1) => Some("divdu."),
        _ => None,
    };
    if let Some(name) = arith3 {
        return buf.push_str(name)
            && buf.push_byte(b' ')
            && buf.push_str(GPR_NAMES[t])
            && buf.push_str(", ")
            && buf.push_str(GPR_NAMES[a])
            && buf.push_str(", ")
            && buf.push_str(GPR_NAMES[b]);
    }
    let arith2 = match xo_rc {
        x if x == (104 << 1) => Some("neg"),
        x if x == (104 << 1 | 1) => Some("neg."),
        x if x == (200 << 1) => Some("subfze"),
        x if x == (200 << 1 | 1) => Some("subfze."),
        x if x == (202 << 1) => Some("addze"),
        x if x == (202 << 1 | 1) => Some("addze."),
        x if x == (232 << 1) => Some("subfme"),
        x if x == (232 << 1 | 1) => Some("subfme."),
        x if x == (234 << 1) => Some("addme"),
        x if x == (234 << 1 | 1) => Some("addme."),
        _ => None,
    };
    if let Some(name) = arith2 {
        return buf.push_str(name)
            && buf.push_byte(b' ')
            && buf.push_str(GPR_NAMES[t])
            && buf.push_str(", ")
            && buf.push_str(GPR_NAMES[a]);
    }
    let ext2 = match xo_rc {
        x if x == (954 << 1) => Some("extsb"),
        x if x == (954 << 1 | 1) => Some("extsb."),
        x if x == (922 << 1) => Some("extsh"),
        x if x == (922 << 1 | 1) => Some("extsh."),
        x if x == (986 << 1) => Some("extsw"),
        x if x == (986 << 1 | 1) => Some("extsw."),
        x if x == (26 << 1) => Some("cntlzw"),
        x if x == (26 << 1 | 1) => Some("cntlzw."),
        x if x == (58 << 1) => Some("cntlzd"),
        x if x == (58 << 1 | 1) => Some("cntlzd."),
        x if x == (538 << 1) => Some("cnttzw"),
        x if x == (538 << 1 | 1) => Some("cnttzw."),
        x if x == (570 << 1) => Some("cnttzd"),
        x if x == (570 << 1 | 1) => Some("cnttzd."),
        _ => None,
    };
    if let Some(name) = ext2 {
        return buf.push_str(name)
            && buf.push_byte(b' ')
            && buf.push_str(GPR_NAMES[a])
            && buf.push_str(", ")
            && buf.push_str(GPR_NAMES[t]);
    }
    let idx = match xo_rc {
        x if x == (87 << 1) => Some("lbzx"),
        x if x == (119 << 1) => Some("lbzux"),
        x if x == (279 << 1) => Some("lhzx"),
        x if x == (311 << 1) => Some("lhzux"),
        x if x == (343 << 1) => Some("lhax"),
        x if x == (375 << 1) => Some("lhaux"),
        x if x == (23 << 1) => Some("lwzx"),
        x if x == (55 << 1) => Some("lwzux"),
        x if x == (341 << 1) => Some("lwax"),
        x if x == (373 << 1) => Some("lwaux"),
        x if x == (21 << 1) => Some("ldx"),
        x if x == (53 << 1) => Some("ldux"),
        x if x == (215 << 1) => Some("stbx"),
        x if x == (247 << 1) => Some("stbux"),
        x if x == (407 << 1) => Some("sthx"),
        x if x == (439 << 1) => Some("sthux"),
        x if x == (151 << 1) => Some("stwx"),
        x if x == (183 << 1) => Some("stwux"),
        x if x == (149 << 1) => Some("stdx"),
        x if x == (181 << 1) => Some("stdux"),
        _ => None,
    };
    if let Some(name) = idx {
        return fmt_indexed_mem(buf, name, GPR_NAMES[t], a, b);
    }
    match xo_rc {
        0x0ce => fmt_indexed_mem(buf, "lvx", VR_NAMES[t], a, b),
        0x1ce => fmt_indexed_mem(buf, "stvx", VR_NAMES[t], a, b),
        0x218 => fmt_indexed_mem(buf, "lxvx", VSR_NAMES[t | ((w & 1) as usize) << 5], a, b),
        0x318 => fmt_indexed_mem(buf, "stxvx", VSR_NAMES[t | ((w & 1) as usize) << 5], a, b),
        0x618 => fmt_indexed_mem(buf, "lxvw4x", VSR_NAMES[t | ((w & 1) as usize) << 5], a, b),
        0x698 => fmt_indexed_mem(buf, "lxvd2x", VSR_NAMES[t | ((w & 1) as usize) << 5], a, b),
        0x718 => fmt_indexed_mem(buf, "stxvw4x", VSR_NAMES[t | ((w & 1) as usize) << 5], a, b),
        0x798 => fmt_indexed_mem(buf, "stxvd2x", VSR_NAMES[t | ((w & 1) as usize) << 5], a, b),
        _ => false,
    }
}

#[cfg(feature = "format")]
fn format_inst_fast(inst: &Inst, buf: &mut StackBuf) -> bool {
    let w = inst.w0;
    let len = inst.len();
    if len == 8 {
        let w1 = inst.w1;
        let sop = w1 >> 26;
        let relative = (w >> 20) & 1 != 0;
        if inst.code != (0x0400_0000 | (sop << 1) | u32::from(relative)) {
            return false;
        }
        let Some((_, name, _, _)) = crate::classic::scalar_prefix(sop) else {
            return false;
        };
        let d = crate::sign((u64::from(w & 0x3_ffff) << 16) | u64::from(w1 & 0xffff), 34);
        let t1 = ((w1 >> 21) & 31) as usize;
        let a1 = ((w1 >> 16) & 31) as usize;
        if sop == 14 {
            return if relative {
                buf.push_str("paddi ")
                    && buf.push_str(GPR_NAMES[t1])
                    && buf.push_str(", 0, ")
                    && buf.push_hex(inst.ip.wrapping_add_signed(d))
                    && buf.push_str(", 1")
            } else {
                buf.push_str("paddi ")
                    && buf.push_str(GPR_NAMES[t1])
                    && buf.push_str(", ")
                    && buf.push_str(if a1 == 0 { "0" } else { GPR_NAMES[a1] })
                    && buf.push_str(", ")
                    && buf.push_i64(d)
                    && buf.push_str(", 0")
            };
        }
        let reg = if (48..=54).contains(&sop) {
            FPR_NAMES[t1]
        } else {
            GPR_NAMES[t1]
        };
        return if relative {
            buf.push_str(name)
                && buf.push_byte(b' ')
                && buf.push_str(reg)
                && buf.push_str(", ")
                && buf.push_hex(inst.ip.wrapping_add_signed(d))
                && buf.push_str("(pc), 1")
        } else {
            buf.push_str(name)
                && buf.push_byte(b' ')
                && buf.push_str(reg)
                && buf.push_str(", ")
                && buf.push_i64(d)
                && buf.push_byte(b'(')
                && buf.push_str(if a1 == 0 { "0" } else { GPR_NAMES[a1] })
                && buf.push_str("), 0")
        };
    }
    let op = w >> 26;
    let t = ((w >> 21) & 31) as usize;
    let a = ((w >> 16) & 31) as usize;
    let b = ((w >> 11) & 31) as usize;
    let s16 = crate::sign(u64::from(w), 16);
    match op {
        7 | 8 | 12 | 13 => {
            let name = match op {
                7 => "mulli",
                8 => "subfic",
                12 => "addic",
                _ => "addic.",
            };
            buf.push_str(name)
                && buf.push_byte(b' ')
                && buf.push_str(GPR_NAMES[t])
                && buf.push_str(", ")
                && buf.push_str(GPR_NAMES[a])
                && buf.push_str(", ")
                && buf.push_i64(s16)
        }
        10 | 11 => {
            let name = match (op, t & 1) {
                (10, 0) => "cmplwi",
                (10, 1) => "cmpldi",
                (11, 0) => "cmpwi",
                _ => "cmpdi",
            };
            buf.push_str(name)
                && buf.push_byte(b' ')
                && buf.push_u64((t >> 2) as u64)
                && buf.push_str(", ")
                && buf.push_str(GPR_NAMES[a])
                && buf.push_str(", ")
                && if op == 11 {
                    buf.push_i64(s16)
                } else {
                    buf.push_u64(u64::from(w & 0xffff))
                }
        }
        14 | 15 => {
            if a == 0 {
                let name = if op == 14 { "li " } else { "lis " };
                buf.push_str(name)
                    && buf.push_str(GPR_NAMES[t])
                    && buf.push_str(", ")
                    && buf.push_i64(s16)
            } else {
                let name = if op == 14 { "addi " } else { "addis " };
                buf.push_str(name)
                    && buf.push_str(GPR_NAMES[t])
                    && buf.push_str(", ")
                    && buf.push_str(GPR_NAMES[a])
                    && buf.push_str(", ")
                    && buf.push_i64(s16)
            }
        }
        16 => {
            let d = crate::sign(u64::from(w & !3), 16);
            let target = crate::address(
                inst.profile(),
                if w & 2 != 0 {
                    d as u64
                } else {
                    inst.ip.wrapping_add_signed(d)
                },
            );
            if w & 3 == 0 && t == 16 && a == 0 {
                buf.push_str("bdnz ") && buf.push_hex(target)
            } else {
                buf.push_str(["bc", "bcl", "bca", "bcla"][(w & 3) as usize])
                    && buf.push_byte(b' ')
                    && buf.push_u64(t as u64)
                    && buf.push_str(", ")
                    && buf.push_u64(a as u64)
                    && buf.push_str(", ")
                    && buf.push_hex(target)
            }
        }
        18 => {
            let d = crate::sign(u64::from(w & !3), 26);
            let target = crate::address(
                inst.profile(),
                if w & 2 != 0 {
                    d as u64
                } else {
                    inst.ip.wrapping_add_signed(d)
                },
            );
            buf.push_str(["b", "bl", "ba", "bla"][(w & 3) as usize])
                && buf.push_byte(b' ')
                && buf.push_hex(target)
        }
        19 => {
            if w == 0x4e80_0020 {
                buf.push_str("blr")
            } else if w == 0x4e80_0420 {
                buf.push_str("bctr")
            } else if w == 0x4c00_012c {
                buf.push_str("isync")
            } else if matches!(inst.code & !1, 0x4c00_0020 | 0x4c00_0420) {
                let name = match (inst.code & 0x400 != 0, inst.code & 1 != 0) {
                    (false, false) => "bclr",
                    (true, false) => "bcctr",
                    (false, true) => "bclrl",
                    (true, true) => "bcctrl",
                };
                buf.push_str(name)
                    && buf.push_byte(b' ')
                    && buf.push_u64(t as u64)
                    && buf.push_str(", ")
                    && buf.push_u64(a as u64)
                    && buf.push_str(", ")
                    && buf.push_u64((b & 3) as u64)
            } else {
                false
            }
        }
        20 | 21 | 23 => {
            let name = match (op, w & 1 != 0) {
                (20, false) => "rlwimi",
                (20, true) => "rlwimi.",
                (21, false) => "rlwinm",
                (21, true) => "rlwinm.",
                (23, false) => "rlwnm",
                _ => "rlwnm.",
            };
            buf.push_str(name)
                && buf.push_byte(b' ')
                && buf.push_str(GPR_NAMES[a])
                && buf.push_str(", ")
                && buf.push_str(GPR_NAMES[t])
                && buf.push_str(", ")
                && (if op == 23 {
                    buf.push_str(GPR_NAMES[b])
                } else {
                    buf.push_u64(b as u64)
                })
                && buf.push_str(", ")
                && buf.push_u64(u64::from((w >> 6) & 31))
                && buf.push_str(", ")
                && buf.push_u64(u64::from((w >> 1) & 31))
        }
        24..=29 => {
            if w == 0x6000_0000 {
                buf.push_str("nop")
            } else {
                let name = ["ori", "oris", "xori", "xoris", "andi.", "andis."][(op - 24) as usize];
                buf.push_str(name)
                    && buf.push_byte(b' ')
                    && buf.push_str(GPR_NAMES[a])
                    && buf.push_str(", ")
                    && buf.push_str(GPR_NAMES[t])
                    && buf.push_str(", ")
                    && buf.push_u64(u64::from(w & 0xffff))
            }
        }
        31 => format_op31_fast(inst.code, w, t, a, b, buf),
        32..=45 => {
            let name = [
                "lwz", "lwzu", "lbz", "lbzu", "stw", "stwu", "stb", "stbu", "lhz", "lhzu", "lha",
                "lhau", "sth", "sthu",
            ][(op - 32) as usize];
            fmt_disp_mem(buf, name, GPR_NAMES[t], s16, a)
        }
        48..=55 => {
            let name = [
                "lfs", "lfsu", "lfd", "lfdu", "stfs", "stfsu", "stfd", "stfdu",
            ][(op - 48) as usize];
            fmt_disp_mem(buf, name, FPR_NAMES[t], s16, a)
        }
        58 => {
            let name = match w & 3 {
                0 => "ld",
                1 => "ldu",
                _ => "lwa",
            };
            fmt_disp_mem(
                buf,
                name,
                GPR_NAMES[t],
                crate::sign(u64::from(w & !3), 16),
                a,
            )
        }
        62 if w & 3 < 2 => {
            let name = if w & 3 == 0 { "std" } else { "stdu" };
            fmt_disp_mem(
                buf,
                name,
                GPR_NAMES[t],
                crate::sign(u64::from(w & !3), 16),
                a,
            )
        }
        _ => false,
    }
}

/// Format an [`Inst`] into `out` using `syntax`.
#[cfg(feature = "format")]
pub fn format_inst(
    inst: &Inst,
    syntax: Syntax,
    out: &mut dyn core::fmt::Write,
) -> core::fmt::Result {
    if syntax == Syntax::Default && (inst.profile().options & opt::VLE) == 0 {
        let mut buf = StackBuf::new();
        if format_inst_fast(inst, &mut buf) {
            return out.write_str(buf.as_str());
        }
    }
    crate::format(&inst.expand(), syntax, out)
}

/// Encode an [`Inst`] at its stored address into `out`, returning the byte count written.
#[cfg(feature = "encode")]
pub fn encode_inst(inst: &Inst, out: &mut [u8]) -> Result<usize> {
    crate::encode(&inst.expand(), inst.ip(), out)
}
