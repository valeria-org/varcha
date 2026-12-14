//! Allocation-free instruction dependencies. See USAGE.md for coverage and limits.
use super::*;
mod implicit;
mod stack;
mod vendor;
use Access::*;
use Register as R;

/// A value can be used conditionally on a predicate, count or active vector lanes.
/// Address denotes an expression with no memory data access.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    Read = 1,
    Write,
    ReadWrite,
    ConditionalRead,
    ConditionalWrite,
    ReadConditionalWrite,
    ConditionalReadWrite,
    Address,
}

/// Why an instruction uses this location. Operand indices are zero-based.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UseRole {
    Operand = 0,
    AddressBase,
    AddressIndex,
    Segment,
    Mask,
    Implicit,
    Stack,
    String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegisterUse {
    /// Register spelling/width used as input or as the low portion of the result.
    pub register: Register,
    pub access: Access,
    pub role: UseRole,
    pub operand: Option<u8>,
    /// Full architectural destination when this write clears upper bits.
    /// For a conditional write this applies only on the written path.
    pub zero_extends_to: Option<Register>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryUse {
    /// Before-instruction address expression, or a single element of a
    /// repeated operation. Width is in bits. Zero means no fixed width.
    pub memory: Memory,
    pub access: Access,
    pub role: UseRole,
    pub operand: Option<u8>,
    pub segment: Option<Register>,
    pub address_bits: u8,
    /// Per-lane VSIB index width, or zero for an ordinary address.
    pub vsib_bits: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Usage {
    Register(RegisterUse),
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UsageSummary {
    /// Architectural flags and explicit operand masks, recomputed from the instruction.
    pub effects: Effects,
    /// Signed stack adjustment in bytes. Includes constant stack pointer
    /// arithmetic. Assumes the profile's default stack width.
    pub stack_delta: Option<i64>,
    /// Zero if all modeled uses are known. See the UNKNOWN_* and INVALID_USAGE bits.
    pub unknown: u32,
}

/// Visit uses in operand order followed by implicit effects. Distinct operands
/// can name the same register. No heap storage or external state is required.
pub fn usage(i: &Instruction<'_>, mut visit: impl FnMut(Usage)) -> Result<UsageSummary> {
    check(i.profile)?;
    let op = forms::key(i.code);
    let g = ((i.code >> 10) & 15) as u8;
    let bits = address_bits(i.profile, i.modifiers);
    // C bindings and callers rebuilding from a code may leave mnemonic
    // empty. Resolve it from the form, never from a cached display string.
    let name = forms::form(
        op,
        g,
        (width(i) / 8) as u8,
        bits,
        i.modifiers,
        ((i.code >> 27) & 7) as u8,
    )?
    .name;
    let mut resolved;
    let i = if i.mnemonic.is_empty() {
        resolved = *i;
        resolved.mnemonic = name;
        &resolved
    } else {
        i
    };
    let effects = analyze(i, None);
    let mut u = Uses {
        visit: &mut visit,
        i,
        op,
        g,
        name,
        bits,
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
    u.collect()?;
    Ok(u.summary)
}

struct Uses<'a> {
    visit: &'a mut dyn FnMut(Usage),
    i: &'a Instruction<'a>,
    op: u16,
    g: u8,
    name: &'static str,
    bits: u8,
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

    fn from_masks(read: bool, write: bool) -> Option<Self> {
        match (read, write) {
            (true, true) => Some(ReadWrite),
            (true, false) => Some(Read),
            (false, true) => Some(Write),
            _ => None,
        }
    }
}

impl Uses<'_> {
    fn collect(&mut self) -> Result<()> {
        if strings::opcode(self.op) {
            return self.string();
        }
        for (index, operand) in self.i.operands().iter().enumerate() {
            let index = index as u8;
            let access = self.operand_access(index, *operand);
            match (*operand, access) {
                (Operand::Reg(id), Some(a)) => {
                    let r = R::from_id(id)?;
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
                && (self.i.modifiers & MASK != 0
                    || matches!(
                        self.name,
                        "maskmovq"
                            | "maskmovdqu"
                            | "vmaskmovdqu"
                            | "vmaskmovps"
                            | "vmaskmovpd"
                            | "vpmaskmovd"
                            | "vpmaskmovq"
                    )
                    || matches!(self.op, 0x790..=0x793)) =>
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
        let index = Some(n);
        let mut default = R::DS;
        let mut vsib_bits = 0;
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
                vsib_bits: 0,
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
                    m.displacement = m.displacement.wrapping_add(i64::from(width(self.i) / 8));
                }
            }
            if self.op == 0x8d && width(self.i) < r.bits() {
                r = R::gpr(r.index(), width(self.i))?;
            }
            if (133..=228).contains(&id) {
                vsib_bits = if self.op & 1 == 0 || knc::contains(self.op) {
                    32
                } else {
                    64
                };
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
        // A register bit index can address a different word in the string.
        if matches!(self.op, 0x1a3 | 0x1ab | 0x1b3 | 0x1bb) {
            self.summary.unknown |= UNKNOWN_MEMORY;
        }
        if knc::contains(self.op)
            && (self.name.starts_with("vloadunpack") || self.name.starts_with("vpackstore"))
        {
            if self.name.starts_with("vloadunpackh") || self.name.starts_with("vpackstoreh") {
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

    fn string(&mut self) -> Result<()> {
        let info = string_info(self.i).ok_or(Error::Operand)?;
        let repeat = info.repeat != Repeat::Once;
        if info.repeat == Repeat::UnspecifiedF2 {
            self.summary.unknown |= UNKNOWN_CONDITION | UNKNOWN_REGISTERS;
        }
        for (n, op) in self.i.operands().iter().enumerate() {
            let index = Some(n as u8);
            let mut access = self.operand_access(n as u8, *op).ok_or(Error::Operand)?;
            if repeat {
                access = access.conditional();
            }
            match *op {
                Operand::Reg(id) => self.reg(R::from_id(id)?, access, UseRole::String, index),
                Operand::Mem(memory) => {
                    let r = R::from_id(memory.base)?;
                    let seg = if Some(r) == info.source_index {
                        self.segment(R::DS)?
                    } else {
                        R::ES
                    };
                    self.segment_use(seg, index, repeat);
                    self.reg(
                        r,
                        if repeat {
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
        if let Some(counter) = info.counter {
            self.reg(counter, ReadConditionalWrite, UseRole::String, None);
        }
        Ok(())
    }
}
