//! Packed, editable x86 instruction record.
//!
//! `Inst` holds one decoded or constructed instruction without borrowing its
//! source or profile. Explicit operands are stored in packed fields and are
//! readable without decoding the bytes again. Effects are computed on request.
//!
//! Layout on every host:
//!
//! | Field | Contents |
//! |---|---|
//! | `ip` | Address of the first byte |
//! | `disp` | Memory displacement, or the absolute target of a branch or PC-relative operand |
//! | `imm` | First immediate. A second immediate occupies bits 32 through 39 |
//! | `modifiers` | Decoder modifiers, as in [`Instruction::modifiers`] |
//! | `regs` | Five 9-bit register slots, log2 scale at bit 45, memory width in bits at bit 48 |
//! | `code` | Form ID |
//! | `meta` | Operand kinds, length, opcode offset, flow, mode and status bits |
//!
//! The record occupies 48 bytes. The mnemonic is a function of the form ID,
//! modifiers and mode, and is computed on request.
//!
//! Register operands fill slots 0 to 3 in order. A memory operand keeps its
//! base in slot 3 and its index in slot 4. A second implicit string memory
//! operand takes the next free slot for its base.
use varcha_core::{Error, Flow, Instruction, Memory, Operand, Profile, Result};

const NONE: u32 = 0;
const REG: u32 = 1;
const IMM: u32 = 2;
const SIGNED: u32 = 3;
const TARGET: u32 = 4;
const MEM: u32 = 5;
const INDEX: u32 = 6;
const MEM2: u32 = 7;

/// Operand kinds and field positions for readers that assemble the packed
/// words directly. Operand `n` has its kind at bit `3 * n` of `meta`.
pub(crate) mod words {
    pub(crate) const REG: u32 = super::REG;
    pub(crate) const IMM: u32 = super::IMM;
    pub(crate) const SIGNED: u32 = super::SIGNED;
    pub(crate) const TARGET: u32 = super::TARGET;
    pub(crate) const MEM: u32 = super::MEM;
    pub(crate) const PCREL: u32 = super::PCREL;
    /// Shifts of the base, index, log2 scale and memory width in `regs`.
    pub(crate) const BASE: u32 = super::SLOT_BITS * super::BASE_SLOT;
    pub(crate) const INDEX: u32 = super::SLOT_BITS * super::INDEX_SLOT;
    pub(crate) const SCALE: u32 = super::SCALE_SHIFT;
    pub(crate) const WIDTH: u32 = super::WIDTH_SHIFT;
}

const KIND_MASK: u32 = 7;
const LEN_SHIFT: u32 = 15;
const OFFSET_SHIFT: u32 = 19;
const FLOW_SHIFT: u32 = 23;
const AVAILABLE: u32 = 1 << 26;
const PCREL: u32 = 1 << 27;
const IMM2: u32 = 1 << 28;
const MODE_SHIFT: u32 = 29;

const SLOT_BITS: u32 = 9;
const SLOT_MASK: u64 = (1 << SLOT_BITS) - 1;
const SCALE_SHIFT: u32 = 45;
const WIDTH_SHIFT: u32 = 48;
const BASE_SLOT: u32 = 3;
const INDEX_SLOT: u32 = 4;

/// A packed x86 instruction in 48 bytes: the address, displacement or
/// target, immediates, decoder modifiers, five 9-bit register slots with
/// the memory scale and width, the form ID, and a word of operand kinds,
/// length, opcode offset, flow, mode and status bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inst {
    ip: u64,
    disp: u64,
    imm: u64,
    modifiers: u64,
    regs: u64,
    code: u32,
    meta: u32,
}

const fn mode_bits(mode: u32) -> u32 {
    match mode {
        16 => 2,
        32 => 1,
        _ => 0,
    }
}

const fn flow_bits(f: Flow) -> u32 {
    f as u32
}

const fn flow_from(bits: u32) -> Flow {
    match bits & 7 {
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

const fn scale_bits(scale: u8) -> Option<u64> {
    match scale {
        1 => Some(0),
        2 => Some(1),
        4 => Some(2),
        8 => Some(3),
        _ => None,
    }
}

impl Inst {
    /// Pack an expanded instruction. Effects are not retained. Returns
    /// `Operand` when the instruction cannot be represented exactly, for
    /// example a register ID above 511, a second memory operand with its own
    /// index, or a mnemonic that its form ID does not reproduce.
    pub fn from_instruction(i: &Instruction<'_>) -> Result<Self> {
        let len = i.bytes.len();
        if len > 15
            || i.opcode_offset > 15
            || !matches!(i.profile.mode, 16 | 32 | 64)
            || form_name(i.profile, i.code, i.modifiers) != Some(i.mnemonic)
        {
            return Err(Error::Operand);
        }
        let mut out = Self {
            ip: i.ip,
            disp: 0,
            imm: 0,
            modifiers: i.modifiers,
            regs: 0,
            code: i.code,
            meta: (len as u32) << LEN_SHIFT
                | (i.opcode_offset as u32) << OFFSET_SHIFT
                | flow_bits(i.flow) << FLOW_SHIFT
                | mode_bits(i.profile.mode) << MODE_SHIFT
                | if i.available { AVAILABLE } else { 0 },
        };
        let operands = i.operands();
        let mut next_reg = 0;
        let mut first_mem: Option<Memory> = None;
        let mut immediates = 0;
        for (n, operand) in operands.iter().enumerate() {
            let kind = match *operand {
                Operand::Reg(r) => {
                    out.put_reg(next_reg, r)?;
                    next_reg += 1;
                    REG
                }
                Operand::Index(v) => {
                    out.put_reg(next_reg, u16::try_from(v).map_err(|_| Error::Operand)?)?;
                    next_reg += 1;
                    INDEX
                }
                Operand::Imm(v) => {
                    out.put_imm(&mut immediates, v)?;
                    IMM
                }
                Operand::Signed(v) => {
                    out.put_imm(&mut immediates, v as u64)?;
                    SIGNED
                }
                Operand::Target(t) => {
                    out.disp = t;
                    TARGET
                }
                Operand::Mem(m) => match first_mem {
                    None => {
                        out.put_mem(&m)?;
                        first_mem = Some(m);
                        MEM
                    }
                    Some(f) => {
                        if m.index != 0
                            || m.displacement != 0
                            || m.target.is_some()
                            || m.width != f.width
                            || m.scale != f.scale
                        {
                            return Err(Error::Operand);
                        }
                        out.put_reg(next_reg, m.base)?;
                        next_reg += 1;
                        MEM2
                    }
                },
                Operand::None | Operand::Bytes(_) | Operand::Depth(_) => {
                    return Err(Error::Operand);
                }
            };
            out.meta |= kind << (3 * n as u32);
        }
        if first_mem.is_some() && next_reg > BASE_SLOT {
            return Err(Error::Operand);
        }
        Ok(out)
    }

    fn put_reg(&mut self, slot: u32, r: u16) -> Result<()> {
        if slot > INDEX_SLOT || u64::from(r) > SLOT_MASK {
            return Err(Error::Operand);
        }
        self.regs |= u64::from(r) << (SLOT_BITS * slot);
        Ok(())
    }

    fn put_imm(&mut self, count: &mut u32, v: u64) -> Result<()> {
        match *count {
            0 => self.imm = v,
            1 if self.imm <= u64::from(u32::MAX) && v <= 0xff => {
                self.imm |= v << 32;
                self.meta |= IMM2;
            }
            _ => return Err(Error::Operand),
        }
        *count += 1;
        Ok(())
    }

    fn put_mem(&mut self, m: &Memory) -> Result<()> {
        self.put_reg(BASE_SLOT, m.base)?;
        self.put_reg(INDEX_SLOT, m.index)?;
        let scale = scale_bits(m.scale).ok_or(Error::Operand)?;
        self.regs |= scale << SCALE_SHIFT | u64::from(m.width) << WIDTH_SHIFT;
        match m.target {
            Some(t) => {
                self.disp = t;
                self.meta |= PCREL;
            }
            None => self.disp = m.displacement as u64,
        }
        Ok(())
    }

    #[inline(always)]
    const fn slot(&self, n: u32) -> u16 {
        ((self.regs >> (SLOT_BITS * n)) & SLOT_MASK) as u16
    }

    #[inline(always)]
    const fn kind(&self, n: usize) -> u32 {
        (self.meta >> (3 * n as u32)) & KIND_MASK
    }

    /// Address of the first byte.
    #[inline]
    pub const fn ip(&self) -> u64 {
        self.ip
    }
    /// Encoded length in bytes.
    #[inline]
    pub const fn len(&self) -> usize {
        ((self.meta >> LEN_SHIFT) & 15) as usize
    }
    /// True for a constructed instruction without source bytes.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Offset of the opcode byte within the encoding.
    #[inline]
    pub const fn opcode_offset(&self) -> usize {
        ((self.meta >> OFFSET_SHIFT) & 15) as usize
    }
    /// Form ID.
    #[inline]
    pub const fn code(&self) -> u32 {
        self.code
    }
    /// Decoder modifiers.
    #[inline]
    pub const fn modifiers(&self) -> u64 {
        self.modifiers
    }
    /// Structural control flow.
    #[inline]
    pub const fn flow(&self) -> Flow {
        flow_from(self.meta >> FLOW_SHIFT)
    }
    /// Whether the decoding profile supports this form.
    #[inline]
    pub const fn is_available(&self) -> bool {
        self.meta & AVAILABLE != 0
    }
    /// Decoding mode: 16, 32 or 64.
    #[inline]
    pub const fn mode(&self) -> u32 {
        match (self.meta >> MODE_SHIFT) & 3 {
            2 => 16,
            1 => 32,
            _ => 64,
        }
    }

    /// Mnemonic in lower case, reconstructed from the form.
    #[inline]
    pub fn mnemonic(&self) -> &'static str {
        form_name(
            Profile::new(varcha_core::Target::X86, self.mode()),
            self.code,
            self.modifiers,
        )
        .unwrap_or("")
    }

    /// Number of explicit operands.
    #[inline]
    pub const fn operand_count(&self) -> usize {
        let mut n = 0;
        while n < 5 && self.kind(n) != NONE {
            n += 1;
        }
        n
    }

    fn address(&self, next_ip: u64) -> Memory {
        let target = self.meta & PCREL != 0;
        Memory {
            base: self.slot(BASE_SLOT),
            index: self.slot(INDEX_SLOT),
            scale: 1 << ((self.regs >> SCALE_SHIFT) & 3),
            displacement: if target {
                // PC-relative displacements are always 32-bit fields.
                self.disp.wrapping_sub(next_ip) as i32 as i64
            } else {
                self.disp as i64
            },
            width: (self.regs >> WIDTH_SHIFT) as u16,
            target: if target { Some(self.disp) } else { None },
        }
    }

    /// Explicit operand `n`, or `Operand::None` past the last one. Reads
    /// only that operand's fields.
    #[inline]
    pub fn operand(&self, n: usize) -> Operand<'static> {
        if n >= 5 {
            return Operand::None;
        }
        // Registers fill slots in operand order, and a second immediate
        // follows the first.
        let mut regs = 0;
        let mut imms = 0;
        for k in 0..n {
            match self.kind(k) {
                REG | INDEX | MEM2 => regs += 1,
                IMM | SIGNED => imms += 1,
                _ => {}
            }
        }
        self.read(self.kind(n), regs, imms)
    }

    /// All explicit operands followed by `Operand::None`.
    #[inline]
    pub fn operands(&self) -> [Operand<'static>; 5] {
        let mut out = [Operand::None; 5];
        let next_ip = self.next_ip();
        let mut regs = 0;
        let mut imms = 0;
        for (n, o) in out.iter_mut().enumerate() {
            *o = match self.kind(n) {
                NONE => break,
                REG => {
                    regs += 1;
                    Operand::Reg(self.slot(regs - 1))
                }
                INDEX => {
                    regs += 1;
                    Operand::Index(u32::from(self.slot(regs - 1)))
                }
                kind @ (IMM | SIGNED) => {
                    imms += 1;
                    let v = if imms == 1 {
                        if self.meta & IMM2 != 0 {
                            self.imm & u64::from(u32::MAX)
                        } else {
                            self.imm
                        }
                    } else {
                        self.imm >> 32
                    };
                    if kind == IMM {
                        Operand::Imm(v)
                    } else {
                        Operand::Signed(v as i64)
                    }
                }
                TARGET => Operand::Target(self.disp),
                MEM => Operand::Mem(self.address(next_ip)),
                _ => {
                    regs += 1;
                    let mut m = self.address(next_ip);
                    m.base = self.slot(regs - 1);
                    m.index = 0;
                    m.displacement = 0;
                    m.target = None;
                    Operand::Mem(m)
                }
            };
        }
        out
    }

    /// The memory operand, if any. A string instruction's second memory
    /// operand is `operand(1)`.
    #[inline]
    pub fn memory(&self) -> Option<Memory> {
        (0..5)
            .map(|n| self.kind(n))
            .take_while(|k| *k != NONE)
            .any(|k| k == MEM)
            .then(|| self.address(self.next_ip()))
    }

    /// An operand of `kind`, after `regs` register slots and `imms`
    /// immediates of earlier operands.
    #[inline(always)]
    fn read(&self, kind: u32, regs: u32, imms: u32) -> Operand<'static> {
        match kind {
            NONE => Operand::None,
            REG => Operand::Reg(self.slot(regs)),
            INDEX => Operand::Index(u32::from(self.slot(regs))),
            IMM | SIGNED => {
                let v = if imms != 0 {
                    self.imm >> 32
                } else if self.meta & IMM2 != 0 {
                    self.imm & u64::from(u32::MAX)
                } else {
                    self.imm
                };
                if kind == IMM {
                    Operand::Imm(v)
                } else {
                    Operand::Signed(v as i64)
                }
            }
            TARGET => Operand::Target(self.disp),
            MEM => Operand::Mem(self.address(self.next_ip())),
            _ => {
                let mut m = self.address(self.next_ip());
                m.base = self.slot(regs);
                m.index = 0;
                m.displacement = 0;
                m.target = None;
                Operand::Mem(m)
            }
        }
    }

    /// Address following the encoding.
    #[inline]
    pub const fn next_ip(&self) -> u64 {
        self.ip.wrapping_add(self.len() as u64)
    }

    /// Expand into the generic editable record without computing effects.
    /// `source` supplies the encoded bytes for a decoded instruction and is
    /// truncated to the recorded length. Pass an empty slice for a
    /// constructed one.
    pub fn to_instruction<'a>(&self, profile: Profile, source: &'a [u8]) -> Instruction<'a> {
        let bytes = &source[..source.len().min(self.len())];
        let mut i = Instruction::new(profile, self.ip, bytes, self.code, self.mnemonic());
        i.advance = self.len() as u64;
        i.opcode_offset = self.opcode_offset();
        i.operands = self.operands();
        i.modifiers = self.modifiers;
        i.flow = self.flow();
        i.available = self.is_available();
        i
    }

    /// Replace explicit operand `n`. The other operands keep their values.
    /// Returns `Operand` if the result cannot be packed.
    pub fn set_operand(&mut self, n: usize, value: Operand<'_>) -> Result<()> {
        if n >= 5 {
            return Err(Error::Operand);
        }
        let mut ops = self.operands();
        ops[n] = match value {
            Operand::Bytes(_) | Operand::Depth(_) => return Err(Error::Operand),
            Operand::Reg(r) => Operand::Reg(r),
            Operand::Imm(v) => Operand::Imm(v),
            Operand::Signed(v) => Operand::Signed(v),
            Operand::Target(t) => Operand::Target(t),
            Operand::Mem(m) => Operand::Mem(m),
            Operand::Index(v) => Operand::Index(v),
            Operand::None => Operand::None,
        };
        if ops[..n].iter().any(|o| matches!(o, Operand::None)) {
            return Err(Error::Operand);
        }
        let mut probe = Instruction::new(
            Profile::new(varcha_core::Target::X86, self.mode()),
            self.ip,
            &[],
            self.code,
            self.mnemonic(),
        );
        probe.opcode_offset = self.opcode_offset();
        probe.operands = ops;
        probe.modifiers = self.modifiers;
        probe.flow = self.flow();
        probe.available = self.is_available();
        let mut packed = Self::from_instruction(&probe)?;
        packed.meta = (packed.meta & !(15 << LEN_SHIFT)) | (self.meta & (15 << LEN_SHIFT));
        *self = packed;
        Ok(())
    }

    /// Set the instruction address. PC-relative operands keep their absolute
    /// targets, so their displacements change when re-encoded.
    #[inline]
    pub fn set_ip(&mut self, ip: u64) {
        self.ip = ip;
    }

    /// Replace the decoder modifiers.
    #[inline]
    pub fn set_modifiers(&mut self, modifiers: u64) {
        self.modifiers = modifiers;
    }
}

/// Accumulates packed operands in decoding order. Used by the one-pass
/// readers, which validate the instruction before packing it.
pub(crate) struct Packer {
    regs: u64,
    meta: u32,
    disp: u64,
    imm: u64,
    n: u32,
    nreg: u32,
    nimm: u32,
}

impl Packer {
    #[inline(always)]
    pub(crate) const fn new() -> Self {
        Self {
            regs: 0,
            meta: 0,
            disp: 0,
            imm: 0,
            n: 0,
            nreg: 0,
            nimm: 0,
        }
    }

    /// A packer holding complete register, kind, displacement and
    /// immediate words.
    #[inline(always)]
    pub(crate) const fn words(regs: u64, meta: u32, disp: u64, imm: u64) -> Self {
        Self {
            regs,
            meta,
            disp,
            imm,
            n: 0,
            nreg: 0,
            nimm: 0,
        }
    }

    #[inline(always)]
    fn kind(&mut self, k: u32) {
        self.meta |= k << (3 * self.n);
        self.n += 1;
    }

    #[inline(always)]
    pub(crate) fn reg(&mut self, id: u16) {
        self.regs |= u64::from(id) << (SLOT_BITS * self.nreg);
        self.nreg += 1;
        self.kind(REG);
    }

    #[inline(always)]
    pub(crate) fn imm(&mut self, v: u64, signed: bool) {
        if self.nimm == 0 {
            self.imm = v;
        } else {
            self.imm |= v << 32;
            self.meta |= IMM2;
        }
        self.nimm += 1;
        self.kind(if signed { SIGNED } else { IMM });
    }

    /// A memory operand from its packed base, index, scale and width
    /// bits. `disp` is the displacement, or the absolute target when
    /// `pcrel` is set.
    #[inline(always)]
    pub(crate) fn mem_words(&mut self, mem: u64, disp: u64, pcrel: bool) {
        self.regs |= mem;
        self.disp = disp;
        if pcrel {
            self.meta |= PCREL;
        }
        self.kind(MEM);
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    pub(crate) const fn finish(
        self,
        ip: u64,
        code: u32,
        modifiers: u64,
        len: usize,
        offset: usize,
        flow: Flow,
        available: bool,
        mode: u32,
    ) -> Inst {
        Inst {
            ip,
            disp: self.disp,
            imm: self.imm,
            modifiers,
            regs: self.regs,
            code,
            meta: self.meta
                | (len as u32) << LEN_SHIFT
                | (offset as u32) << OFFSET_SHIFT
                | flow_bits(flow) << FLOW_SHIFT
                | mode_bits(mode) << MODE_SHIFT
                | if available { AVAILABLE } else { 0 },
        }
    }
}

/// Mnemonic of the form `code` with `modifiers` under `profile`'s mode.
/// Returns `None` when the ID does not name a form.
pub fn form_name(profile: Profile, code: u32, modifiers: u64) -> Option<&'static str> {
    crate::forms::form(
        crate::forms::key(code),
        ((code >> 10) & 15) as u8,
        crate::forms::from_size_tag(((code >> 14) & 15) as u8),
        crate::address_bits(profile, modifiers),
        modifiers,
        ((code >> 27) & 7) as u8,
    )
    .ok()
    .map(|f| f.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size() {
        assert_eq!(core::mem::size_of::<Inst>(), 48);
    }
}
