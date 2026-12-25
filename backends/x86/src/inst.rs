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
/// The low bit of each of the five operand kind fields in `meta`.
const KIND_LOW: u32 = 0o11111;

/// Kind of an explicit operand of a decoded [`Inst`], read without building
/// an [`Operand`]. Each kind names the accessor that reads its value. The
/// operand shapes of a form's encoding are a separate `OperandKind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum OpKind {
    /// No operand at this position.
    None = NONE as u8,
    /// A register: [`Inst::op_register`].
    Register = REG as u8,
    /// An unsigned immediate: [`Inst::op_immediate`].
    Immediate = IMM as u8,
    /// A sign-extended immediate: [`Inst::op_immediate`] holds its two's
    /// complement.
    SignedImmediate = SIGNED as u8,
    /// An absolute branch target: [`Inst::branch_target`].
    Target = TARGET as u8,
    /// The memory operand: [`Inst::memory_base`] and the other memory
    /// accessors.
    Memory = MEM as u8,
    /// A number held in a register field, as [`Operand::Index`]:
    /// [`Inst::op_register`] returns it.
    Index = INDEX as u8,
    /// The second memory operand of a string instruction. Only its base,
    /// [`Inst::op_register`], differs from the first.
    StringMemory = MEM2 as u8,
}

impl OpKind {
    #[inline(always)]
    const fn from_bits(bits: u32) -> Self {
        match bits & KIND_MASK {
            NONE => Self::None,
            REG => Self::Register,
            IMM => Self::Immediate,
            SIGNED => Self::SignedImmediate,
            TARGET => Self::Target,
            MEM => Self::Memory,
            INDEX => Self::Index,
            _ => Self::StringMemory,
        }
    }
}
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

/// Number of set kind fields in a mask of `KIND_LOW` bits. The bits are
/// three apart, so the product's field 4 sums all five without a carry.
/// Unlike `count_ones` this needs no POPCNT target feature.
#[inline(always)]
const fn fields(bits: u32) -> u32 {
    (bits.wrapping_mul(KIND_LOW) >> 12) & 7
}

const fn flow_bits(f: Flow) -> u32 {
    f as u32
}

pub(crate) const fn flow_from(bits: u32) -> Flow {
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
    /// Logical address advance in bytes.
    #[inline]
    pub const fn advance(&self) -> u64 {
        self.len() as u64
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

    /// Pack this record into six `u64` words for storage or FFI exchange.
    #[inline]
    pub const fn to_bits(&self) -> [u64; 6] {
        [
            self.ip,
            self.disp,
            self.imm,
            self.modifiers,
            self.regs,
            self.code as u64 | ((self.meta as u64) << 32),
        ]
    }

    /// Reconstruct a packed record from six `u64` words, rejecting invalid mode tags.
    #[inline]
    pub const fn from_bits(words: [u64; 6]) -> Option<Self> {
        let code = words[5] as u32;
        let meta = (words[5] >> 32) as u32;
        if (meta >> MODE_SHIFT) > 2 {
            return None;
        }
        Some(Self {
            ip: words[0],
            disp: words[1],
            imm: words[2],
            modifiers: words[3],
            regs: words[4],
            code,
            meta,
        })
    }

    /// Mnemonic in lower case, reconstructed from the form.
    #[inline]
    pub fn mnemonic(&self) -> &'static str {
        // Plain primary and 0F forms without variant bits take their name
        // straight from the recipe. Everything else rebuilds the form. Of
        // the recipes, only JCXZ is named by the address size.
        let op = crate::forms::key(self.code);
        if self.code >> 18 == 0
            && op < 0x200
            && !matches!(op, 0x40 | 0x48 | 0xe0..=0xe3)
            && self.modifiers & (crate::PPX | crate::ZU) == 0
            && let Some((name, _)) =
                crate::forms::plain::recipe(op, ((self.code >> 10) & 15) as u8, 0)
        {
            return name;
        }
        if let Some(name) = vector_name(self.code) {
            return name;
        }
        form_name(
            Profile::new(varcha_core::Target::X86, self.mode()),
            self.code,
            self.modifiers,
        )
        .unwrap_or("")
    }

    /// The five operand kind fields, three bits each from operand zero,
    /// which name one operand shape per value.
    #[cfg(feature = "format")]
    #[inline(always)]
    pub(crate) const fn kinds(&self) -> u32 {
        self.meta & 0x7fff
    }

    /// Register slot `n`, for a reader that knows the operand shape:
    /// register operands fill the slots in order.
    #[cfg(feature = "format")]
    #[inline(always)]
    pub(crate) const fn register_slot(&self, n: u32) -> u16 {
        self.slot(n)
    }

    /// The first immediate, for a reader that knows there is one.
    #[cfg(feature = "format")]
    #[inline(always)]
    pub(crate) const fn first_immediate(&self) -> u64 {
        self.immediate_at(0)
    }

    /// Number of explicit operands.
    #[inline]
    pub const fn operand_count(&self) -> usize {
        // Kinds are contiguous, so count the nonzero fields.
        let t = self.meta & 0x7fff;
        fields((t | t >> 1 | t >> 2) & KIND_LOW) as usize
    }

    /// Fields with a register slot (`REG`, `INDEX`, `MEM2`) and with an
    /// immediate (`IMM`, `SIGNED`), as the low bit of each kind field.
    #[inline(always)]
    const fn slot_fields(&self) -> (u32, u32) {
        let t = self.meta & 0x7fff;
        let (a, b, c) = (t >> 2, t >> 1, t);
        ((!a & !b & c | a & b) & KIND_LOW, !a & b & KIND_LOW)
    }

    /// Register slots and immediates taken by the operands before `n`.
    #[inline(always)]
    const fn before(&self, n: usize) -> (u32, u32) {
        let (regs, imms) = self.slot_fields();
        let below = (1 << (3 * n as u32)) - 1;
        (fields(regs & below), fields(imms & below))
    }

    /// Kind of explicit operand `n`, or `OpKind::None` past the last.
    ///
    /// ```
    /// use varcha_x86::{CompactDecoder, DEFAULT, OpKind};
    /// let d = CompactDecoder::new(DEFAULT).unwrap();
    /// // mov rax, [rsp + 0x20]
    /// let i = d.decode_inst(&[0x48, 0x8b, 0x44, 0x24, 0x20], 0x1000, true).unwrap();
    /// assert_eq!(i.op_kind(0), OpKind::Register);
    /// assert_eq!(i.op_kind(1), OpKind::Memory);
    /// assert_eq!(i.op_register(0), varcha_x86::Register::RAX.id());
    /// assert_eq!((i.memory_base(), i.memory_displacement()), (varcha_x86::Register::RSP.id(), 0x20));
    /// ```
    #[inline]
    pub const fn op_kind(&self, n: usize) -> OpKind {
        if n >= 5 {
            return OpKind::None;
        }
        OpKind::from_bits(self.kind(n))
    }

    /// Register ID of operand `n` for `Register`, `Index` and
    /// `StringMemory` kinds (the second memory operand's base), else zero.
    #[inline]
    pub const fn op_register(&self, n: usize) -> u16 {
        if n >= 5 || !matches!(self.kind(n), REG | INDEX | MEM2) {
            return 0;
        }
        self.slot(self.before(n).0)
    }

    /// Value of immediate operand `n`, sign-extended for
    /// `SignedImmediate`, else zero.
    #[inline]
    pub const fn op_immediate(&self, n: usize) -> u64 {
        if n >= 5 || !matches!(self.kind(n), IMM | SIGNED) {
            return 0;
        }
        self.immediate_at(self.before(n).1)
    }

    /// The first immediate, or zero.
    #[inline]
    pub const fn immediate(&self) -> u64 {
        if self.slot_fields().1 == 0 {
            0
        } else {
            self.immediate_at(0)
        }
    }

    #[inline(always)]
    const fn immediate_at(&self, k: u32) -> u64 {
        if k != 0 {
            self.imm >> 32
        } else if self.meta & IMM2 != 0 {
            self.imm & u32::MAX as u64
        } else {
            self.imm
        }
    }

    /// Absolute target of a relative branch operand.
    #[inline]
    pub const fn branch_target(&self) -> Option<u64> {
        let t = self.meta & 0x7fff;
        // A TARGET field reads 100.
        if (t >> 2 & !(t >> 1) & !t & KIND_LOW) != 0 {
            Some(self.disp)
        } else {
            None
        }
    }

    /// Whether an operand is the memory operand.
    #[inline]
    pub const fn has_memory(&self) -> bool {
        let t = self.meta & 0x7fff;
        // A MEM field reads 101.
        (t >> 2 & !(t >> 1) & t & KIND_LOW) != 0
    }

    /// Base register of the memory operand, or zero.
    #[inline]
    pub const fn memory_base(&self) -> u16 {
        self.slot(BASE_SLOT) * self.has_memory() as u16
    }

    /// Index register of the memory operand, or zero.
    #[inline]
    pub const fn memory_index(&self) -> u16 {
        self.slot(INDEX_SLOT) * self.has_memory() as u16
    }

    /// Scale of the memory index: 1, 2, 4 or 8.
    #[inline]
    pub const fn memory_scale(&self) -> u8 {
        1 << ((self.regs >> SCALE_SHIFT) & 3)
    }

    /// Width of the memory access in bits, or zero without memory.
    #[inline]
    pub const fn memory_width(&self) -> u16 {
        (self.regs >> WIDTH_SHIFT) as u16
    }

    /// Displacement of the memory operand as in [`Memory::displacement`].
    /// A PC-relative operand reports its distance from the next
    /// instruction; [`Inst::memory_target`] gives the address.
    #[inline(always)]
    pub const fn memory_displacement(&self) -> i64 {
        if !self.has_memory() {
            0
        } else if self.meta & PCREL != 0 {
            self.disp.wrapping_sub(self.next_ip()) as i32 as i64
        } else {
            self.disp as i64
        }
    }

    /// Absolute address of a PC-relative memory operand.
    #[inline]
    pub const fn memory_target(&self) -> Option<u64> {
        if self.meta & PCREL != 0 {
            Some(self.disp)
        } else {
            None
        }
    }

    /// Raw non-zero mode tag (`1..=3`) for cache keys without decoding to 16/32/64.
    #[cfg(feature = "format")]
    #[inline(always)]
    pub(crate) const fn raw_mode(&self) -> u32 {
        ((self.meta >> MODE_SHIFT) & 3) + 1
    }

    /// Packed operand-kind bits for slots 0 through 4 (`3 * n` bits each).
    #[inline(always)]
    pub(crate) const fn raw_kinds(&self) -> u32 {
        self.meta & 0x7fff
    }

    /// Raw register/index slot `slot` (0 through 4) without recomputing slot order.
    #[inline(always)]
    pub(crate) const fn raw_slot(&self, slot: u32) -> u16 {
        self.slot(slot)
    }

    /// Memory operand assuming the instruction has one (`OpKind::Memory`).
    #[inline(always)]
    pub(crate) fn raw_address(&self) -> Memory {
        let target = self.meta & PCREL != 0;
        let rel = self.disp.wrapping_sub(self.next_ip()) as i32 as i64;
        Memory {
            base: self.slot(BASE_SLOT),
            index: self.slot(INDEX_SLOT),
            scale: 1 << ((self.regs >> SCALE_SHIFT) & 3),
            displacement: if target { rel } else { self.disp as i64 },
            width: (self.regs >> WIDTH_SHIFT) as u16,
            target: if target { Some(self.disp) } else { None },
        }
    }

    /// First immediate assuming an immediate operand exists.
    #[inline(always)]
    pub(crate) const fn first_imm(&self) -> u64 {
        self.immediate_at(0)
    }

    /// Raw displacement or branch target word without checking operand kinds.
    #[cfg(feature = "format")]
    #[inline(always)]
    pub(crate) const fn raw_disp(&self) -> u64 {
        self.disp
    }

    /// Memory operand fields for Fast formatting without computing PC-relative
    /// displacement (Fast prints the absolute `target` when `PCREL` is set).
    #[cfg(feature = "format")]
    #[inline(always)]
    pub(crate) const fn raw_fast_memory(&self) -> Memory {
        let target = self.meta & PCREL != 0;
        Memory {
            base: self.slot(BASE_SLOT),
            index: self.slot(INDEX_SLOT),
            scale: 1 << ((self.regs >> SCALE_SHIFT) & 3),
            displacement: self.disp as i64,
            width: (self.regs >> WIDTH_SHIFT) as u16,
            target: if target { Some(self.disp) } else { None },
        }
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
        // follows the first. This loop measured faster here than the
        // arithmetic count of `op_register`.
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

    /// [`operand`](Self::operand), always inlined into the caller. The
    /// slots and immediates of the earlier operands are counted with
    /// arithmetic, as in [`op_register`](Self::op_register), so that for a
    /// constant `n` only that operand's fields are read and a caller that
    /// matches on the result need not build a whole [`Operand`]. For a
    /// varying `n`, `operand` measured faster: there, this accessor's
    /// inlined copies cost 4 to 6 ns more per record.
    ///
    /// ```
    /// use varcha_x86::{CompactDecoder, DEFAULT};
    /// let d = CompactDecoder::new(DEFAULT).unwrap();
    /// // add rax, 8
    /// let i = d.decode_inst(&[0x48, 0x83, 0xc0, 0x08], 0x1000, true).unwrap();
    /// for n in 0..5 {
    ///     assert_eq!(i.operand_inline(n), i.operand(n));
    /// }
    /// ```
    #[inline(always)]
    pub fn operand_inline(&self, n: usize) -> Operand<'static> {
        if n >= 5 {
            return Operand::None;
        }
        let (regs, imms) = self.before(n);
        self.read(self.kind(n), regs, imms)
    }

    /// All explicit operands followed by `Operand::None`.
    #[inline]
    pub fn operands(&self) -> [Operand<'static>; 5] {
        use Operand::{Imm, Mem, Reg, Signed, Target};
        const N: Operand<'static> = Operand::None;
        // Common shapes, all kind fields at once: registers, one memory
        // operand and at most one immediate. One dispatch replaces a
        // dispatch per operand.
        const R: u32 = REG;
        const M: u32 = MEM;
        const RR: u32 = REG | REG << 3;
        const RM: u32 = REG | MEM << 3;
        const MR: u32 = MEM | REG << 3;
        const RI: u32 = REG | IMM << 3;
        const RS: u32 = REG | SIGNED << 3;
        const MI: u32 = MEM | IMM << 3;
        const MS: u32 = MEM | SIGNED << 3;
        const RRR: u32 = REG | REG << 3 | REG << 6;
        const RRM: u32 = REG | REG << 3 | MEM << 6;
        const RRI: u32 = REG | REG << 3 | IMM << 6;
        const RMI: u32 = REG | MEM << 3 | IMM << 6;
        const RRS: u32 = REG | REG << 3 | SIGNED << 6;
        const RMS: u32 = REG | MEM << 3 | SIGNED << 6;
        const MRR: u32 = MEM | REG << 3 | REG << 6;
        const MRI: u32 = MEM | REG << 3 | IMM << 6;
        const MRS: u32 = MEM | REG << 3 | SIGNED << 6;
        const RRRR: u32 = REG | REG << 3 | REG << 6 | REG << 9;
        const RRRM: u32 = REG | REG << 3 | REG << 6 | MEM << 9;
        const RMRR: u32 = REG | MEM << 3 | REG << 6 | REG << 9;
        const RRRI: u32 = REG | REG << 3 | REG << 6 | IMM << 9;
        const RRMI: u32 = REG | REG << 3 | MEM << 6 | IMM << 9;
        let s = |n| self.slot(n);
        let m = || Mem(self.address(self.next_ip()));
        // With one immediate, `imm` holds it whole.
        let i = self.imm;
        match self.meta & 0x7fff {
            0 => [N; 5],
            R => [Reg(s(0)), N, N, N, N],
            M => [m(), N, N, N, N],
            TARGET => [Target(self.disp), N, N, N, N],
            IMM => [Imm(i), N, N, N, N],
            SIGNED => [Signed(i as i64), N, N, N, N],
            RR => [Reg(s(0)), Reg(s(1)), N, N, N],
            RM => [Reg(s(0)), m(), N, N, N],
            MR => [m(), Reg(s(0)), N, N, N],
            RI => [Reg(s(0)), Imm(i), N, N, N],
            RS => [Reg(s(0)), Signed(i as i64), N, N, N],
            MI => [m(), Imm(i), N, N, N],
            MS => [m(), Signed(i as i64), N, N, N],
            RRR => [Reg(s(0)), Reg(s(1)), Reg(s(2)), N, N],
            RRM => [Reg(s(0)), Reg(s(1)), m(), N, N],
            RRI => [Reg(s(0)), Reg(s(1)), Imm(i), N, N],
            RMI => [Reg(s(0)), m(), Imm(i), N, N],
            RRS => [Reg(s(0)), Reg(s(1)), Signed(i as i64), N, N],
            RMS => [Reg(s(0)), m(), Signed(i as i64), N, N],
            MRR => [m(), Reg(s(0)), Reg(s(1)), N, N],
            MRI => [m(), Reg(s(0)), Imm(i), N, N],
            MRS => [m(), Reg(s(0)), Signed(i as i64), N, N],
            RRRR => [Reg(s(0)), Reg(s(1)), Reg(s(2)), Reg(s(3)), N],
            RRRM => [Reg(s(0)), Reg(s(1)), Reg(s(2)), m(), N],
            RMRR => [Reg(s(0)), m(), Reg(s(1)), Reg(s(2)), N],
            RRRI => [Reg(s(0)), Reg(s(1)), Reg(s(2)), Imm(i), N],
            RRMI => [Reg(s(0)), Reg(s(1)), m(), Imm(i), N],
            _ => self.walk_operands(),
        }
    }

    /// `operands` for any shape, one kind field at a time.
    fn walk_operands(&self) -> [Operand<'static>; 5] {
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

    /// Expand a freshly decoded record into the generic editable record with
    /// its ordinary effects, avoiding the extra `effects::analyze` pass on
    /// fast integer and SSE forms.
    #[inline]
    pub(crate) fn into_analyzed<'a>(self, profile: Profile, source: &'a [u8]) -> Instruction<'a> {
        let len = self.len();
        let bytes = &source[..len];
        let code = self.code;
        let modifiers = self.modifiers;
        let kinds = self.raw_kinds();
        let fast = crate::effects::packed::select(code, modifiers);
        let fast_ok = fast != 0 && kinds < 512;
        let mut i = Instruction {
            profile,
            ip: self.ip,
            bytes,
            advance: len as u64,
            opcode_offset: self.opcode_offset(),
            code,
            mnemonic: self.mnemonic(),
            operands: self.operands(),
            modifiers,
            flow: self.flow(),
            effects: if fast_ok {
                let n = usize::from(kinds & 7 != 0)
                    + usize::from((kinds >> 3) & 7 != 0)
                    + usize::from(kinds >> 6 != 0);
                crate::effects::packed::effects_inst(fast, &self, n, profile.mode, None).0
            } else {
                varcha_core::Effects::default()
            },
            available: self.is_available(),
        };
        if !fast_ok {
            general_effects(&mut i);
        }
        i
    }

    /// Compute ordinary instruction effects under `profile`, leaving shift
    /// and rotate count `CL` unknown.
    #[inline]
    pub fn effects(&self, profile: Profile) -> Result<varcha_core::Effects> {
        crate::effects_inst(self, profile)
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

impl varcha_core::PackedRecord for Inst {
    const TARGET: varcha_core::Target = varcha_core::Target::X86;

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
    fn effects(&self, profile: Profile) -> Result<varcha_core::Effects> {
        crate::effects_inst(self, profile)
    }

    #[cfg(feature = "format")]
    #[inline]
    fn format_record(
        &self,
        profile: Profile,
        source: &[u8],
        syntax: varcha_core::Syntax,
        out: &mut dyn core::fmt::Write,
    ) -> core::fmt::Result {
        if profile.target != varcha_core::Target::X86 || profile.mode != self.mode() {
            return Err(core::fmt::Error);
        }
        crate::format_inst(self, source, syntax, out)
    }
}

#[cfg(feature = "encode")]
impl varcha_core::EncodeRecord for Inst {
    #[inline]
    fn encode_record(&self, profile: Profile, ip: u64, out: &mut [u8]) -> Result<usize> {
        crate::encode_inst(self, profile, ip, out)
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
        self.finish_header(
            ip,
            code,
            modifiers,
            Self::header(len, offset, flow, available, mode),
        )
    }

    /// The bits of the record's `meta` word that `finish` adds to the
    /// operand kinds: length, opcode offset, flow, availability and mode.
    /// A reader can compute them before it fills the operands, so that one
    /// value instead of five stays live across its layout dispatch.
    #[inline(always)]
    pub(crate) const fn header(
        len: usize,
        offset: usize,
        flow: Flow,
        available: bool,
        mode: u32,
    ) -> u32 {
        (len as u32) << LEN_SHIFT
            | (offset as u32) << OFFSET_SHIFT
            | flow_bits(flow) << FLOW_SHIFT
            | mode_bits(mode) << MODE_SHIFT
            | if available { AVAILABLE } else { 0 }
    }

    /// `finish` with the bits of `header`.
    #[inline(always)]
    pub(crate) const fn finish_header(
        self,
        ip: u64,
        code: u32,
        modifiers: u64,
        header: u32,
    ) -> Inst {
        Inst {
            ip,
            disp: self.disp,
            imm: self.imm,
            modifiers,
            regs: self.regs,
            code,
            meta: self.meta | header,
        }
    }

    /// `finish_header` with the form ID in the low half of `coded` and the
    /// header bits in its high half, as they lie in the record, so that a
    /// reader keeps one value for both across its layout dispatch.
    #[inline(always)]
    pub(crate) const fn finish_coded(self, ip: u64, modifiers: u64, coded: u64) -> Inst {
        let coded = coded | (self.meta as u64) << 32;
        Inst {
            ip,
            disp: self.disp,
            imm: self.imm,
            modifiers,
            regs: self.regs,
            code: coded as u32,
            meta: (coded >> 32) as u32,
        }
    }
}

/// The name of a map 0F, VEX/EVEX map 0F38, or VEX/EVEX map 0F3A vector
/// form ID straight from the shared recipe, as `forms::form` gives it,
/// without the general form selection.
#[inline]
fn vector_name(code: u32) -> Option<&'static str> {
    if code & 0x3fc0_0000 != 0 {
        return None;
    }
    let op = crate::forms::key(code);
    let g = ((code >> 10) & 15) as u8;
    let size = crate::forms::from_size_tag(((code >> 14) & 15) as u8);
    let f = match op {
        0x200..=0x3ff => {
            if crate::simd0f::contains(op, g, size) {
                crate::simd0f::form(op, g, size, 0).ok()
            } else if !crate::mmx::contains(op, g, size)
                && !crate::map1::contains(op)
                && crate::vector::opcode(op as u8)
            {
                crate::vector::form_0f(op, g, size, op >= 0x300).ok()
            } else {
                None
            }
        }
        0x700..=0x7ff => {
            if crate::ace::lookup(op, g).is_none() && !crate::map2::contains(op, g) {
                crate::map38::form(op, g, size).ok()
            } else {
                None
            }
        }
        0xb00..=0xbff => {
            if crate::ace::lookup(op, g).is_none() && !crate::map2::contains(op, g) {
                crate::map3a::form(op, g, size).ok()
            } else {
                None
            }
        }
        _ => None,
    };
    f.filter(|f| f.id(code_modifiers(code)) == code)
        .map(|f| f.name)
}

#[cold]
#[inline(never)]
fn general_effects(i: &mut Instruction<'_>) {
    i.effects = crate::effects::general(i, None);
}

/// The EVEX bit of a form ID as a modifier, for rebuilding the ID.
#[inline(always)]
const fn code_modifiers(code: u32) -> u64 {
    ((code >> 18) & 15) as u64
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

    // An address-size override names the same plain recipes, except JCXZ,
    // which `mnemonic` leaves to the form rules.
    #[test]
    fn plain_names_ignore_the_address_override() {
        let mut checked = 0;
        for op in 0..0x200u16 {
            let groups: &[u8] = if crate::forms::grouped(op) {
                &[0, 1, 2, 3, 4, 5, 6, 7]
            } else {
                &[crate::forms::NONE]
            };
            for &g in groups {
                let Some((name, _)) = crate::forms::plain::recipe(op, g, 0) else {
                    continue;
                };
                for size in [1, 2, 4, 8] {
                    for addr in [16, 32, 64] {
                        for mods in [crate::ADDR_OVERRIDE, crate::ADDR_OVERRIDE | crate::LOCK] {
                            let code = crate::forms::form_id(op, g, size, 0, mods);
                            let Ok(f) = crate::forms::form(op, g, size, addr, mods, 0) else {
                                continue;
                            };
                            if f.id(mods) != code {
                                continue;
                            }
                            assert!(f.name == name || op == 0xe3, "{op:03x} {g} {size} {addr}");
                            checked += 1;
                        }
                    }
                }
            }
        }
        assert!(checked > 5000, "{checked}");
    }

    // The vector shortcut names exactly the forms `forms::form` names.
    #[test]
    fn vector_names_match_the_forms() {
        let mut named = 0;
        for op in 0x200..=0xbffu16 {
            for g in 0..16 {
                for size in [1, 2, 4, 8, 16, 32, 64] {
                    for mods in [0, crate::EVEX, crate::REX2, crate::NF] {
                        for addr in [16, 32, 64] {
                            let f = crate::forms::form(op, g, size, addr, mods, 0);
                            let code = crate::forms::form_id(op, g, size, 0, mods);
                            let fast = vector_name(code);
                            match f {
                                Ok(f) if f.id(mods) == code => {
                                    if let Some(name) = fast {
                                        assert_eq!(name, f.name, "{op:03x} {g} {size}");
                                        named += 1;
                                    }
                                }
                                _ => assert_eq!(fast, None, "{op:03x} {g} {size} {mods}"),
                            }
                        }
                    }
                }
            }
        }
        assert!(named > 1000, "{named}");
    }

    // Every combination of up to five kinds, with distinct field values.
    #[test]
    fn scalar_accessors_match_operands() {
        for code in 0..8u32.pow(5) {
            let mut kinds = [0; 5];
            let mut c = code;
            for k in &mut kinds {
                *k = c & 7;
                c /= 8;
            }
            // Kinds are contiguous and hold at most one memory operand,
            // whose second string form follows it.
            let n = kinds.iter().position(|k| *k == NONE).unwrap_or(5);
            if kinds[n..].iter().any(|k| *k != NONE)
                || kinds.iter().filter(|k| **k == MEM).count() > 1
                || kinds.iter().filter(|k| matches!(**k, IMM | SIGNED)).count() > 2
                || kinds.iter().filter(|k| **k == TARGET).count() > 1
            {
                continue;
            }
            let mut meta = 7 << LEN_SHIFT;
            for (n, k) in kinds.iter().enumerate() {
                meta |= k << (3 * n);
            }
            let two = kinds.iter().filter(|k| matches!(**k, IMM | SIGNED)).count() == 2;
            if two {
                meta |= IMM2;
            }
            for pcrel in [false, true] {
                let i = Inst {
                    ip: 0x1000,
                    disp: 0xffff_fff0,
                    imm: if two {
                        0xab_8765_4321
                    } else {
                        0xfedc_ba98_7654_3210
                    },
                    modifiers: 0,
                    regs: 0o123_456_701_234_567 | 2 << SCALE_SHIFT | 64 << WIDTH_SHIFT,
                    code: 0,
                    meta: meta | if pcrel { PCREL } else { 0 },
                };
                let ops = i.operands();
                assert_eq!(i.operand_count(), n);
                for (k, op) in ops.into_iter().chain([Operand::None]).enumerate() {
                    assert_eq!(i.operand(k), op);
                    assert_eq!(i.operand_inline(k), op);
                    let kind = i.op_kind(k);
                    let (reg, imm) = match op {
                        Operand::Reg(r) => (r, 0),
                        Operand::Index(v) => (v as u16, 0),
                        Operand::Imm(v) => (0, v),
                        Operand::Signed(v) => (0, v as u64),
                        Operand::Mem(m) if kind == OpKind::StringMemory => (m.base, 0),
                        _ => (0, 0),
                    };
                    assert_eq!(
                        (i.op_register(k), i.op_immediate(k)),
                        (reg, imm),
                        "{kinds:?} {k}"
                    );
                    assert_eq!(kind == OpKind::None, matches!(op, Operand::None));
                }
                let mem = i.memory();
                assert_eq!(i.has_memory(), mem.is_some());
                let m = mem.unwrap_or_default();
                assert_eq!(
                    (i.memory_base(), i.memory_index(), i.memory_displacement()),
                    (m.base, m.index, m.displacement)
                );
                if let Some(m) = mem {
                    assert_eq!((i.memory_scale(), i.memory_width()), (m.scale, m.width));
                    assert_eq!(i.memory_target(), m.target);
                }
                let first = ops.iter().find_map(|o| match o {
                    Operand::Imm(v) => Some(*v),
                    Operand::Signed(v) => Some(*v as u64),
                    _ => None,
                });
                assert_eq!(i.immediate(), first.unwrap_or(0));
                let target = ops.iter().find_map(|o| match o {
                    Operand::Target(t) => Some(*t),
                    _ => None,
                });
                assert_eq!(i.branch_target(), target);
            }
        }
    }
}
