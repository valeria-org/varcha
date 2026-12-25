//! Allocation-free instruction dependencies. See USAGE.md for coverage and limits.
use super::*;
mod address;
pub use address::virtual_address;
mod fast;
mod implicit;
mod masked;
mod packed;
pub use masked::{MaskedMemoryUse, MvexMemoryContext, masked_memory_use, mvex_masked_memory_use};
pub use packed::{usage_inst, usage_inst_with_stack};
mod stack;
mod vendor;
use Access::*;
use Register as R;

fn mvex_stream_high(name: &str) -> Option<bool> {
    let half = name
        .strip_prefix("vloadunpack")
        .or_else(|| name.strip_prefix("vpackstore"))?;
    Some(half.starts_with('h'))
}

/// A value can be used conditionally on a predicate, count or active vector lanes.
/// Address denotes an expression with no memory data access.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    /// Always read.
    Read = 1,
    /// Always written.
    Write,
    /// Always read and written.
    ReadWrite,
    /// Read only on some paths.
    ConditionalRead,
    /// Written only on some paths.
    ConditionalWrite,
    /// Always read, and written only on some paths.
    ReadConditionalWrite,
    /// Read and written only on some paths.
    ConditionalReadWrite,
    /// An address expression without a data access, as for LEA or a multi-byte NOP.
    Address,
}

/// Why an instruction uses this location. Operand indices are zero-based.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UseRole {
    /// An explicit operand, or the memory location an explicit memory operand names.
    Operand = 0,
    /// The base register of a memory address.
    AddressBase,
    /// The index register of a memory address.
    AddressIndex,
    /// The segment register of a memory access. In 64-bit mode only FS and GS
    /// are reported as register uses.
    Segment,
    /// The EVEX or MVEX writemask register.
    Mask,
    /// A register or memory location the form uses without an operand slot.
    Implicit,
    /// The stack pointer, frame pointer or a stack memory slot.
    Stack,
    /// A register, count or element of a string operation.
    String,
}

/// One register used by an instruction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegisterUse {
    /// Register spelling/width used as input or as the low portion of the result.
    pub register: Register,
    /// How the register is accessed.
    pub access: Access,
    /// Why the instruction uses the register.
    pub role: UseRole,
    /// Zero-based index of the explicit operand that gives rise to this use, if any.
    pub operand: Option<u8>,
    /// Full architectural destination when this write clears upper bits.
    /// For a conditional write this applies only on the written path.
    pub zero_extends_to: Option<Register>,
}

/// One memory location or address expression used by an instruction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryUse {
    /// Before-instruction address expression, or a single element of a
    /// repeated operation. Width is in bits. Zero means no fixed width.
    pub memory: Memory,
    /// How the memory is accessed.
    pub access: Access,
    /// Why the instruction uses the memory.
    pub role: UseRole,
    /// Zero-based index of the explicit operand that gives rise to this use, if any.
    pub operand: Option<u8>,
    /// Segment register of the access, including the default segment. `None` where
    /// no segment applies, as for LEA, the MPX bound checks and inert NOP forms.
    pub segment: Option<Register>,
    /// Effective address width in bits (16, 32 or 64) at which the address wraps.
    pub address_bits: u8,
    /// Per-lane VSIB index width, or zero for an ordinary address.
    pub vsib_bits: u8,
}

/// One use reported by [usage] and the related queries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Usage {
    /// A register use.
    Register(RegisterUse),
    /// A memory use or address expression.
    Memory(MemoryUse),
}

/// Additional implicit register effects may exist.
pub const UNKNOWN_REGISTERS: u32 = 1;
/// Additional memory accesses or address adjustments may exist.
pub const UNKNOWN_MEMORY: u32 = 2;
/// Stack adjustment needs external state.
pub const UNKNOWN_STACK: u32 = 4;
/// The set or condition of possible accesses is only partially known.
pub const UNKNOWN_CONDITION: u32 = 8;
/// The accessed width depends on runtime state or is unspecified.
pub const UNKNOWN_WIDTH: u32 = 16;
/// This form is unavailable or structurally invalid. Uses are nominal.
pub const INVALID_USAGE: u32 = 32;

/// What a usage query returns after visiting every use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UsageSummary {
    /// Architectural flags and explicit operand masks, recomputed from the instruction.
    pub effects: Effects,
    /// Signed stack adjustment in bytes. Includes constant stack pointer
    /// arithmetic. Stack addresses use the width selected for this query.
    pub stack_delta: Option<i64>,
    /// Zero if all modeled uses are known. See the UNKNOWN_* and INVALID_USAGE bits.
    pub unknown: u32,
}

/// Visit uses in operand order followed by implicit effects. Distinct operands
/// can name the same register. No heap storage or external state is required.
pub fn usage(i: &Instruction<'_>, visit: impl FnMut(Usage)) -> Result<UsageSummary> {
    usage_with_stack(i, i.profile.mode, visit)
}

/// As [usage], with an explicit stack-address size in bits. In legacy and
/// compatibility modes SS.B selects 16 or 32 independently of CS.D and
/// the instruction's 66h and 67h prefixes. Long-mode code requires 64.
/// Use the ordinary [usage] query when the stack follows the code width.
///
/// Stack addresses and delta refer to the selected pointer before execution.
/// POP through ESP on a 16-bit stack marks [UNKNOWN_MEMORY] because the
/// nominal address does not account for a low-half wrap.
pub fn usage_with_stack(
    i: &Instruction<'_>,
    stack_bits: u32,
    mut visit: impl FnMut(Usage),
) -> Result<UsageSummary> {
    prologue(i, stack_bits)?;
    if let Some(summary) = fast::usage(i, stack_bits, &mut visit) {
        return summary;
    }
    visit_uses(i, stack_bits, None, true, &mut visit)
}

/// As [usage_with_stack], with a known initial REP count. Supply the raw
/// count register. String address size selects the low 16, 32 or 64 bits.
/// On normal completion, a nonzero count guarantees at least one iteration.
/// Each memory use still describes one element. See [string_info] for bounds.
///
/// A zero count skips the data and flag effects. With 32-bit addressing
/// in long mode, [UNKNOWN_CONDITION] marks possible upper-half clearing.
/// An unspecified F2, an invalid or unavailable instruction and other
/// operations keep their ordinary uses.
pub fn usage_with_repeat(
    i: &Instruction<'_>,
    stack_bits: u32,
    count: u64,
    mut visit: impl FnMut(Usage),
) -> Result<UsageSummary> {
    // The fast forms are not string operations, so the count is unused.
    prologue(i, stack_bits)?;
    if let Some(summary) = fast::usage(i, stack_bits, &mut visit) {
        return summary;
    }
    visit_uses(i, stack_bits, Some(count), true, &mut visit)
}

fn prologue(i: &Instruction<'_>, stack_bits: u32) -> Result<()> {
    if i.profile.target != Target::X86 {
        return Err(Error::Profile);
    }
    check(i.profile)?;
    if !matches!((i.profile.mode, stack_bits), (16 | 32, 16 | 32) | (64, 64)) {
        return Err(Error::Profile);
    }
    Ok(())
}

// Whether an explicit operand writes SPL, SP, ESP or RSP.
fn writes_stack_pointer(i: &Instruction<'_>, writes: u8) -> bool {
    i.operands()
        .iter()
        .enumerate()
        .any(|(n, o)| writes & (1 << n) != 0 && matches!(o, Operand::Reg(5 | 37 | 69 | 101)))
}

/// `allow_fast` selects the direct rules of `effects::fast` where they
/// apply. The tests compare both paths.
pub(crate) fn visit_uses(
    i: &Instruction<'_>,
    stack_bits: u32,
    repeat_count: Option<u64>,
    allow_fast: bool,
    visit: &mut dyn FnMut(Usage),
) -> Result<UsageSummary> {
    prologue(i, stack_bits)?;
    let op = forms::key(i.code);
    let g = ((i.code >> 10) & 15) as u8;
    let bits = address_bits(i.profile, i.modifiers);
    let recipe = || {
        forms::form(
            op,
            g,
            (width(i) / 8) as u8,
            bits,
            i.modifiers,
            ((i.code >> 27) & 7) as u8,
        )
    };
    let fast = if allow_fast {
        effects::fast::recipe(i)
    } else {
        effects::fast::Kind::None
    };
    // C bindings and callers rebuilding from a code may leave mnemonic
    // empty. Resolve it from the form, never from a cached display string.
    // The fast forms always have a recipe and no name the rules test,
    // except where an explicit stack pointer write needs the operation.
    let (name, effects) = if fast == effects::fast::Kind::None {
        (recipe()?.name, None)
    } else {
        let e = effects::fast::effects(i, fast, None);
        let name = if writes_stack_pointer(i, e.writes) {
            recipe()?.name
        } else {
            ""
        };
        (name, Some(e))
    };
    let mut resolved;
    let i = if i.mnemonic.is_empty() {
        resolved = *i;
        resolved.mnemonic = name;
        &resolved
    } else {
        i
    };
    let effects = effects.unwrap_or_else(|| analyze(i, None));
    let mut u = Uses {
        visit,
        i,
        op,
        g,
        name,
        fast: fast != effects::fast::Kind::None,
        bits,
        stack_bits: stack_bits as u16,
        summary: UsageSummary {
            effects,
            stack_delta: Some(0),
            unknown: if i.available && i.modifiers & (INVALID_LOCK | INVALID_ENCODING) == 0 {
                0
            } else {
                INVALID_USAGE
            },
        },
    };
    u.collect(repeat_count)?;
    Ok(u.summary)
}

struct Uses<'a> {
    visit: &'a mut dyn FnMut(Usage),
    i: &'a Instruction<'a>,
    op: u16,
    g: u8,
    name: &'static str,
    /// A form of `effects::fast`, which has no family-specific implicit uses.
    fast: bool,
    bits: u8,
    stack_bits: u16,
    summary: UsageSummary,
}

impl Access {
    fn conditional(self) -> Self {
        match self {
            Read => ConditionalRead,
            Write => ConditionalWrite,
            ReadWrite => ConditionalReadWrite,
            other => other,
        }
    }

    #[inline(always)]
    fn from_masks(read: bool, write: bool) -> Option<Self> {
        if !(read | write) {
            return None;
        }
        Some(if write {
            if read { ReadWrite } else { Write }
        } else {
            Read
        })
    }
}

impl Uses<'_> {
    fn collect(&mut self, repeat_count: Option<u64>) -> Result<()> {
        if strings::opcode(self.op) {
            return self.string(repeat_count);
        }
        for (index, operand) in self.i.operands().iter().enumerate() {
            let index = index as u8;
            let access = self.operand_access(index, *operand);
            match (*operand, access) {
                (Operand::Reg(id), Some(a)) => {
                    let r = R::from_id(id)?;
                    if index == 0 && a == ReadWrite && self.vex_gather() {
                        // Masked-off elements keep their old values, and
                        // the bits above the vector length are always
                        // cleared: a conditional read and a write.
                        self.reg(r, ConditionalRead, UseRole::Operand, Some(index));
                        self.reg(r, Write, UseRole::Operand, Some(index));
                        continue;
                    }
                    self.reg(self.narrow(r, index, a), a, UseRole::Operand, Some(index));
                }
                (Operand::Mem(m), a) => self.address(m, a.unwrap_or(Address), index)?,
                _ => {}
            }
        }
        let k = ((self.i.modifiers & MASK) >> 16) as u8;
        if k != 0
            && (self.i.modifiers & EVEX != 0 || knc::contains(self.op))
            && self.name != "undoc"
        {
            let write = matches!(self.op,0x790..=0x793|0x7a0..=0x7a3)
                || knc_form(self.i).is_some_and(KncForm::writes_mask);
            self.reg(
                R::opmask(k)?,
                if write { ReadWrite } else { Read },
                UseRole::Mask,
                None,
            );
        }
        self.stack()?;
        self.implicit()?;
        Ok(())
    }

    fn mode(&self) -> u16 {
        self.i.profile.mode as u16
    }
    /// VGATHERDPS, VGATHERQPS, VPGATHERDD and the other AVX2 gathers.
    fn vex_gather(&self) -> bool {
        matches!(self.op, 0x790..=0x793) && self.i.modifiers & EVEX == 0 && !knc::contains(self.op)
    }
    fn reg(&mut self, r: R, access: Access, role: UseRole, operand: Option<u8>) {
        let writes = !matches!(access, Read | ConditionalRead | Address);
        let zero_extends_to = if writes
            && self.mode() == 64
            && ((65..=96).contains(&r.id())
                || self.i.modifiers & ZU != 0 && operand == Some(0) && r.id() <= 64)
        {
            R::gpr(r.index(), 64).ok()
        } else if writes
            && (133..=196).contains(&r.id())
            && matches!(self.op,0x300..=0x3ff|0x700..=0x9ff|0xb00..=0xfff)
        {
            R::zmm(r.index()).ok()
        } else {
            None
        };
        if r.is_tmm() {
            self.summary.unknown |= UNKNOWN_WIDTH;
        }
        (self.visit)(Usage::Register(RegisterUse {
            register: r,
            access,
            role,
            operand,
            zero_extends_to,
        }));
    }

    fn implicit_reg(&mut self, r: R, access: Access) {
        self.reg(r, access, UseRole::Implicit, None);
    }

    fn segment(&self, default: R) -> Result<R> {
        match (self.i.modifiers & SEGMENT_MASK) >> 8 {
            0 => Ok(default),
            0x26 => Ok(R::ES),
            0x2e => Ok(R::CS),
            0x36 => Ok(R::SS),
            0x3e => Ok(R::DS),
            0x64 => Ok(R::FS),
            0x65 => Ok(R::GS),
            _ => Err(Error::Operand),
        }
    }

    fn segment_use(&mut self, reg: R, operand: Option<u8>, conditional: bool) {
        if self.mode() != 64 || matches!(reg, R::FS | R::GS) {
            self.reg(
                reg,
                if conditional { ConditionalRead } else { Read },
                UseRole::Segment,
                operand,
            );
        }
    }

    fn mem(&mut self, m: MemoryUse) {
        if m.memory.width == 0 && m.access != Address {
            self.summary.unknown |= UNKNOWN_WIDTH;
        }
        (self.visit)(Usage::Memory(m))
    }

    fn operand_access(&self, n: u8, operand: Operand<'_>) -> Option<Access> {
        let e = &self.summary.effects;
        let access = Access::from_masks(e.reads & (1 << n) != 0, e.writes & (1 << n) != 0)?;
        let wide32 = width(self.i) == 32 && self.mode() == 64;
        let memory = matches!(operand, Operand::Mem(_));
        Some(match (self.op, self.g, n) {
            // CMOV r32 clears the high half even on a failed condition.
            (0x140..=0x14f, _, 0) if !wide32 => ConditionalWrite,
            (0x440..=0x44f, 0 | 1, 0) if !wide32 || memory => ConditionalWrite,
            (0x440..=0x44f, 0 | 1 | 3, 1..=2) => ConditionalRead,
            (0x440..=0x44f, 2, 1..=2) if !memory => ConditionalRead,
            _ if !memory && conditional_compare(self.i).is_some_and(|(cc, _)| cc.reads() != 0) => {
                ConditionalRead
            }
            (0x102 | 0x103 | 0x1bc | 0x1bd, _, 0) => ConditionalWrite,
            (0x1b0 | 0x1b1, _, 0) | (0x1c7, 1, 0) => ReadConditionalWrite,
            (forms::ARPL, _, 0) if self.name == "arpl" => ReadConditionalWrite,
            (historical::KEY, _, 0) if self.name == "cmpxchg" => ReadConditionalWrite,
            (cyrix::OP, _, 0) if cyrix_effects(self.i).is_some_and(|e| e.conditional_write) => {
                ReadConditionalWrite
            }
            (0x5f5, 2 | 3, 1) => ConditionalRead, // PEXT/PDEP need no source if mask is zero
            // A merging writemask preserves inactive lanes. Below full
            // vector width the instruction still clears the upper lanes.
            (_, _, 0)
                if matches!(operand, Operand::Reg(197..=228))
                    && access == ReadWrite
                    && self.i.modifiers & ZEROING == 0
                    && self.i.modifiers & MASK != 0 =>
            {
                ReadConditionalWrite
            }
            (0xda | 0xdb, 8..=11, 0) => ConditionalWrite,
            (0xda | 0xdb, 8..=11, 1) => ConditionalRead,
            (0x812, 1, 1) => ConditionalRead,
            _ if memory
                && (self.i.modifiers & MASK != 0 || masked::vector_mask(self.name, self.op)) =>
            {
                access.conditional()
            }
            _ => access,
        })
    }

    fn narrow(&self, r: R, index: u8, access: Access) -> R {
        if r.id() > 128 {
            return r;
        }
        // A logical byte sub-register may be consumed even if there is
        // no 8-bit encoding of that register in the instruction's mode.
        if self.op == forms::ARPL {
            return R::gpr(r.index(), 8).unwrap_or(r);
        }
        if !matches!(access, Read | ConditionalRead) {
            return r;
        }
        let bits = match (self.name, index) {
            ("pinsrb" | "vpinsrb" | "vpbroadcastb" | "incsspd" | "incsspq", _)
            | ("shlx" | "shrx" | "sarx" | "bzhi", 2) => 8,
            ("lar" | "lsl", 1) => 16,
            ("mov", 1) if self.op == 0x8e => 16,
            ("bextr", 2)
            | (
                "lldt" | "ltr" | "verr" | "verw" | "lkgs" | "lmsw" | "pinsrw" | "vpinsrw"
                | "vpbroadcastw" | "vmovw",
                _,
            ) => 16,
            ("tpause" | "umwait", _) => 32,
            _ => return r,
        };
        R::gpr(r.index(), bits).unwrap_or(r)
    }

    fn address(&mut self, mut m: Memory, access: Access, n: u8) -> Result<()> {
        // A caller can supply scale zero for unit scale and reverse
        // a word addressing pair. Keep the operand intact, but report
        // the same base/index roles and unit scale as its encoded form.
        m.scale = m.scale.max(1);
        if self.bits == 16
            && m.index != 0
            && let Some((_, base, index)) = modrm16_pair(m.base, m.index)
        {
            (m.base, m.index) = (base, index);
        }
        let index = Some(n);
        let mut default = R::DS;
        // Keep the index width even when only the encoded address is
        // known, as for the Knights Corner undocumented VSIB forms.
        let vsib_bits = if !(133..=228).contains(&m.index) {
            0
        } else if self.op & 1 == 0 || knc::contains(self.op) {
            32
        } else {
            64
        };
        // A ModRM pattern on an inert or faulting instruction need not
        // generate an address. Preserve its syntax without register uses.
        if matches!(self.name, "nop" | "reservednop" | "ud0" | "ud1" | "undoc") {
            self.mem(MemoryUse {
                memory: m,
                access: Address,
                role: UseRole::Operand,
                operand: index,
                segment: None,
                address_bits: self.bits,
                vsib_bits,
            });
            return Ok(());
        }
        for (id, role) in [
            (m.base, UseRole::AddressBase),
            (m.index, UseRole::AddressIndex),
        ] {
            if id == 0 {
                continue;
            }
            let mut r = R::from_id(id)?;
            if role == UseRole::AddressBase && matches!(r.index(), 4 | 5) {
                default = R::SS;
                // POP computes its explicit memory destination after the
                // stack update. Describe it relative to the old pointer.
                if self.op == 0x8f && r.index() == 4 {
                    if self.stack_bits < r.bits() {
                        // Only SP is advanced, but the explicit address uses ESP.
                        // A carry out of bit 15 can change the destination.
                        self.summary.unknown |= UNKNOWN_MEMORY;
                    }
                    m.displacement = m.displacement.wrapping_add(i64::from(width(self.i) / 8));
                }
            }
            if self.op == 0x8d && width(self.i) < r.bits() {
                r = R::gpr(r.index(), width(self.i))?;
            }
            self.reg(r, Read, role, index);
        }
        if matches!(self.op, 0xc4a | 0xc4b) || amx::pair(self.op) {
            // TILELOAD[D] and TILESTORE[D] use SIB.index as a row
            // stride. Row zero starts at base+disp, independent of it.
            m.index = 0;
            m.scale = 1;
            self.summary.unknown |= UNKNOWN_WIDTH | UNKNOWN_MEMORY;
        }
        if matches!(self.name, "bndldx" | "bndstx") {
            // MIB holds the pointer value in SIB.index. It remains a
            // register use above. Only base + displacement form the
            // address used to look up the bounds table entry.
            m.index = 0;
            m.scale = 1;
        }
        // A register bit index can address a different word in the string.
        if matches!(self.op, 0x1a3 | 0x1ab | 0x1b3 | 0x1bb) {
            self.summary.unknown |= UNKNOWN_MEMORY;
        }
        if knc::contains(self.op)
            && let Some(high) = mvex_stream_high(self.name)
        {
            if high {
                // Intel 327364, VLOADUNPACKH* and VPACKSTOREH*.
                // This is the stream origin before crossing a line.
                if let Some(target) = m.target {
                    m.target = Some(wrap(target.wrapping_sub(64), self.bits));
                } else {
                    m.displacement = m.displacement.wrapping_sub(64);
                }
            }
            self.summary.unknown |= UNKNOWN_MEMORY | UNKNOWN_CONDITION;
        }
        let segment =
            if self.op == 0x8d || matches!(self.name, "bndcl" | "bndcu" | "bndmk" | "bndcn") {
                None
            } else {
                let s = self.segment(default)?;
                self.segment_use(s, index, false);
                Some(s)
            };
        self.mem(MemoryUse {
            memory: m,
            access,
            role: UseRole::Operand,
            operand: index,
            segment,
            address_bits: self.bits,
            vsib_bits,
        });
        Ok(())
    }

    fn string(&mut self, count: Option<u64>) -> Result<()> {
        let info = string_info(self.i).ok_or(Error::Operand)?;
        let bounds = count
            .filter(|_| self.summary.unknown & INVALID_USAGE == 0)
            .and_then(|n| info.iterations(n));
        let conditional = info.repeat != Repeat::Once && bounds.is_none();
        let skipped = bounds == Some((0, 0));
        // Some implementations clear high halves even with no iteration.
        // Preserve the possible ECX and MOVS/STOS index writes independently
        // of any data/segment read. See Linux KVM string_registers_quirk.
        let upper = skipped && self.mode() == 64 && info.address_bits == 32;
        if info.repeat == Repeat::UnspecifiedF2 {
            self.summary.unknown |= UNKNOWN_CONDITION | UNKNOWN_REGISTERS;
        }
        for (n, op) in self.i.operands().iter().enumerate() {
            let index = Some(n as u8);
            let mut access = self.operand_access(n as u8, *op).ok_or(Error::Operand)?;
            if conditional {
                access = access.conditional();
            }
            match *op {
                Operand::Reg(id) => {
                    let r = R::from_id(id)?;
                    if !skipped {
                        self.reg(r, access, UseRole::String, index);
                    }
                }
                Operand::Mem(memory) => {
                    let r = R::from_id(memory.base)?;
                    let seg = if Some(r) == info.source_index {
                        self.segment(R::DS)?
                    } else {
                        R::ES
                    };
                    if skipped {
                        if upper && matches!(info.operation, StringOp::Movs | StringOp::Stos) {
                            self.reg(r, ConditionalReadWrite, UseRole::String, index);
                        }
                        continue;
                    }
                    self.segment_use(seg, index, conditional);
                    self.reg(
                        r,
                        if conditional {
                            ConditionalReadWrite
                        } else {
                            ReadWrite
                        },
                        UseRole::String,
                        index,
                    );
                    self.mem(MemoryUse {
                        memory,
                        access,
                        role: UseRole::String,
                        operand: index,
                        segment: Some(seg),
                        address_bits: self.bits,
                        vsib_bits: 0,
                    });
                }
                _ => return Err(Error::Operand),
            }
        }
        if skipped {
            self.summary.effects = Effects::default();
            if upper {
                self.summary.unknown |= UNKNOWN_CONDITION;
            }
        }
        if let Some(counter) = info.counter {
            let access = if conditional || upper {
                ReadConditionalWrite
            } else if skipped {
                Read
            } else {
                ReadWrite
            };
            self.reg(counter, access, UseRole::String, None);
        }
        Ok(())
    }
}
