//! A64 Read-Check-Write transfers (FEAT_THE and, for pairs, FEAT_D128).
//!
//! A profile describes implementations of features. Execution also requires
//! IsD128Enabled(PSTATE.EL) to match [Form::pair]. This module describes
//! normal completion, without evaluating translation tables, RCWMASK_EL1,
//! RCWSMASK_EL1, address alignment, traps, or the dynamic exception level.
use super::*;
use Operation::*;
use Order::*;

/// The Read-Check-Write operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Operation {
    /// RCWCAS: compare and swap.
    CompareSwap,
    /// RCWCLR: atomic bit clear.
    Clear,
    /// RCWSWP: atomic swap.
    Swap,
    /// RCWSET: atomic bit set.
    Set,
}

/// Memory ordering encoded by the A and R bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Order {
    /// No ordering (no suffix).
    Relaxed,
    /// Acquire (A suffix).
    Acquire,
    /// Release (L suffix).
    Release,
    /// Acquire and release (AL suffix).
    AcqRel,
}

/// One of the 64 Read-Check-Write forms. Use [`Form::code`] for its form ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Form {
    /// The operation.
    pub operation: Operation,
    /// As encoded. See [Info::effective_order] for XZR suppression.
    pub order: Order,
    /// Also perform the soft check (RCWS).
    pub soft: bool,
    /// Two 64-bit elements and a single atomic quadword access.
    pub pair: bool,
}

/// Static properties after validating the current operands. GPR masks use
/// X0..X30 as bits 0..30 and SP as bit 31. XZR has no backing register.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Info {
    /// The form.
    pub form: Form,
    /// Ordering after XZR suppression: a single-register form whose result is discarded
    /// loses acquire ordering.
    pub effective_order: Order,
    /// Memory width of each element in bits: always 64.
    pub element_bits: u8,
    /// Number of 64-bit elements: 2 for pairs, otherwise 1.
    pub elements: u8,
    /// A rejected update can still write the old value back.
    pub conditional_write: bool,
    /// Equal registers in a paired transfer other than compare-and-swap.
    pub constrained: bool,
    /// The access descriptor requests tag checking for non-SP bases.
    pub tagchecked: bool,
    /// Required bits of Profile::extensions.
    pub extensions: u64,
    /// X registers read, in the mask layout described above.
    pub gpr_read: u32,
    /// X registers written, in the mask layout described above.
    pub gpr_written: u32,
}

const ORDERS: [Order; 4] = [Relaxed, Acquire, Release, AcqRel];

/// Enumerate all mnemonic and width combinations, independent of profile.
pub fn forms() -> impl ExactSizeIterator<Item = Form> {
    (0..64).map(|id| Form {
        operation: [CompareSwap, Clear, Swap, Set][id >> 4],
        order: ORDERS[id & 3],
        soft: id & 4 != 0,
        pair: id & 8 != 0,
    })
}

const FIELDS: u32 = 0x001f_03ff;
const SOFT: u32 = 1 << 30;
const A: u32 = 1 << 23;
const R: u32 = 1 << 22;

/// A necessary condition for [parse]: the fixed bits 31, 29:23 and 21:16
/// of the two classes and the operation bits 15:10. The tests combine
/// without branches.
#[inline(always)]
fn candidate(word: u32) -> bool {
    // 0x0800, 0x0c00, 0x9000, 0xa000 and 0xb000.
    const OPERATIONS: u64 = 1 << 2 | 1 << 3 | 1 << 36 | 1 << 40 | 1 << 44;
    let class = (word & !(SOFT | A | R | FIELDS)) >> 16;
    ((class == 0x1920) | (class == 0x3820)) & (OPERATIONS >> (word >> 10 & 63) & 1 != 0)
}

pub(super) fn parse(word: u32) -> Option<Form> {
    if !candidate(word) {
        return None;
    }
    // Match before the overlapping broad LSE and LSE128 selectors.
    let (operation, pair) = match word & !(SOFT | A | R | FIELDS) {
        0x1920_0800 => (CompareSwap, false),
        0x1920_0c00 => (CompareSwap, true),
        0x3820_9000 => (Clear, false),
        0x3820_a000 => (Swap, false),
        0x3820_b000 => (Set, false),
        0x1920_9000 => (Clear, true),
        0x1920_a000 => (Swap, true),
        0x1920_b000 => (Set, true),
        _ => return None,
    };
    Some(Form {
        operation,
        pair,
        order: ORDERS[usize::from(word & A != 0) | (usize::from(word & R != 0) << 1)],
        soft: word & SOFT != 0,
    })
}

impl Form {
    /// Canonical selector with all register fields cleared.
    pub fn code(self) -> u32 {
        let base = match (self.operation, self.pair) {
            (CompareSwap, false) => 0x1920_0800,
            (CompareSwap, true) => 0x1920_0c00,
            (Clear, false) => 0x3820_9000,
            (Swap, false) => 0x3820_a000,
            (Set, false) => 0x3820_b000,
            (Clear, true) => 0x1920_9000,
            (Swap, true) => 0x1920_a000,
            (Set, true) => 0x1920_b000,
        };
        base | [0, A, R, A | R][self.order as usize] | if self.soft { SOFT } else { 0 }
    }

    /// Resolve a form ID returned by [`Form::code`]. Returns None if any register field is
    /// set.
    pub fn from_code(code: u32) -> Option<Self> {
        if code & FIELDS != 0 {
            return None;
        }
        parse(code)
    }

    /// Identify an instruction by target, mode and canonical code.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm || i.profile.mode != 64 {
            return None;
        }
        Self::from_code(i.code)
    }

    /// Lowercase mnemonic, for example `"rcwscaspal"`.
    pub fn mnemonic(self) -> &'static str {
        let names = match (self.operation, self.soft, self.pair) {
            (CompareSwap, false, false) => ["rcwcas", "rcwcasa", "rcwcasl", "rcwcasal"],
            (CompareSwap, false, true) => ["rcwcasp", "rcwcaspa", "rcwcaspl", "rcwcaspal"],
            (CompareSwap, true, false) => ["rcwscas", "rcwscasa", "rcwscasl", "rcwscasal"],
            (CompareSwap, true, true) => ["rcwscasp", "rcwscaspa", "rcwscaspl", "rcwscaspal"],
            (Clear, false, false) => ["rcwclr", "rcwclra", "rcwclrl", "rcwclral"],
            (Clear, false, true) => ["rcwclrp", "rcwclrpa", "rcwclrpl", "rcwclrpal"],
            (Clear, true, false) => ["rcwsclr", "rcwsclra", "rcwsclrl", "rcwsclral"],
            (Clear, true, true) => ["rcwsclrp", "rcwsclrpa", "rcwsclrpl", "rcwsclrpal"],
            (Swap, false, false) => ["rcwswp", "rcwswpa", "rcwswpl", "rcwswpal"],
            (Swap, false, true) => ["rcwswpp", "rcwswppa", "rcwswppl", "rcwswppal"],
            (Swap, true, false) => ["rcwsswp", "rcwsswpa", "rcwsswpl", "rcwsswpal"],
            (Swap, true, true) => ["rcwsswpp", "rcwsswppa", "rcwsswppl", "rcwsswppal"],
            (Set, false, false) => ["rcwset", "rcwseta", "rcwsetl", "rcwsetal"],
            (Set, false, true) => ["rcwsetp", "rcwsetpa", "rcwsetpl", "rcwsetpal"],
            (Set, true, false) => ["rcwsset", "rcwsseta", "rcwssetl", "rcwssetal"],
            (Set, true, true) => ["rcwssetp", "rcwssetpa", "rcwssetpl", "rcwssetpal"],
        };
        names[self.order as usize]
    }

    /// Required bits of `Profile::extensions`: [`ext::THE`], plus [`ext::D128`] for pairs.
    pub fn extensions(self) -> u64 {
        ext::THE | if self.pair { ext::D128 } else { 0 }
    }

    pub(super) fn enabled(self, p: Profile) -> bool {
        p.mode == 64 && p.extensions & self.extensions() == self.extensions()
    }

    fn cas(self) -> bool {
        self.operation == CompareSwap
    }

    fn reversed(self) -> bool {
        self.pair && !self.cas()
    }

    fn registers(self, word: u32) -> Result<Registers> {
        let lo = (word & 31) as u8;
        let hi = ((word >> 16) & 31) as u8;
        let (first, second) = if self.reversed() { (lo, hi) } else { (hi, lo) };
        let regs = Registers {
            first,
            second,
            base: ((word >> 5) & 31) as u8,
        };
        if !regs.valid(self) {
            return Err(Error::Invalid);
        }
        Ok(regs)
    }

    pub(super) fn decode(self, i: &mut Instruction<'_>, word: u32) -> Result<()> {
        self.populate(i, self.registers(word)?);
        Ok(())
    }

    /// The form ID and availability of [Form::decode], without operands.
    pub(super) fn head(self, p: &Profile, word: u32) -> Result<a64::base::Head> {
        let regs = self.registers(word)?;
        let available = self.enabled(*p) && !regs.constrained(self);
        Ok(a64::base::Head::extended(self.code(), 0, available))
    }

    fn populate(self, i: &mut Instruction<'_>, regs: Registers) {
        let (reads, writes) = match (self.cas(), self.pair) {
            (true, false) => (7, 5),
            (true, true) => (31, 19),
            (false, false) => (5, 6),
            (false, true) => (7, 7),
        };
        set(
            i,
            self.code(),
            self.mnemonic(),
            &regs.operands(self),
            reads,
            writes,
        );
        i.available = self.enabled(i.profile) && !regs.constrained(self);
        // MemAtomicRCW returns 1010 on a failed CAS. Otherwise RCWCheck
        // returns 0:hard_failure:!soft_failure:0.
        i.effects.written = ZF;
        i.effects.cleared = VF;
        if self.cas() {
            i.effects.written |= NF;
        } else {
            i.effects.cleared |= NF;
        }
        if self.soft {
            i.effects.written |= CF;
        } else {
            i.effects.set = CF;
        }
    }

    #[cfg(feature = "encode")]
    pub(super) fn encode(self, i: &Instruction<'_>) -> Result<u32> {
        if !self.enabled(i.profile) {
            return Err(Error::Profile);
        }
        let regs = Registers::from_operands(self, &i.operands).ok_or(Error::Operand)?;
        if regs.constrained(self) || i.modifiers != 0 {
            return Err(Error::Operand);
        }
        let (lo, hi) = if self.reversed() {
            (regs.first, regs.second)
        } else {
            (regs.second, regs.first)
        };
        Ok(self.code() | u32::from(lo) | u32::from(hi) << 16 | u32::from(regs.base) << 5)
    }

    /// Assemble using two data register numbers and an address register
    /// number in assembly order. Register 31 means XZR for data and SP
    /// for the base. For CASP pass the two even starts, omitting successors.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        first: u8,
        second: u8,
        base: u8,
    ) -> Result<Instruction<'static>> {
        validate(p, ip)?;
        if !self.enabled(p) {
            return Err(Error::Profile);
        }
        let regs = Registers {
            first,
            second,
            base,
        };
        if !regs.valid(self) || regs.constrained(self) {
            return Err(Error::Operand);
        }
        let mut i = Instruction::new(p, ip, &[], 0, "");
        i.advance = 4;
        self.populate(&mut i, regs);
        Ok(i)
    }
}

/// Assemble using explicit operands, including both successors for CASP.
/// Each memory operand describes a single 64-bit element at `[Xn|SP]`.
#[cfg(feature = "asm")]
pub fn assemble(
    p: Profile,
    ip: u64,
    form: Form,
    operands: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    let count = if form.pair && form.cas() { 5 } else { 3 };
    if operands.len() != count {
        return Err(Error::Operand);
    }
    let mut ops = [Operand::None; 5];
    ops[..count].copy_from_slice(operands);
    let r = Registers::from_operands(form, &ops).ok_or(Error::Operand)?;
    form.assemble(p, ip, r.first, r.second, r.base)
}

#[derive(Clone, Copy)]
struct Registers {
    first: u8,
    second: u8,
    base: u8,
}

impl Registers {
    fn valid(self, f: Form) -> bool {
        self.base <= 31
            && self.first <= 31
            && self.second <= 31
            && (!f.pair
                || if f.cas() {
                    (self.first | self.second) & 1 == 0
                } else {
                    self.first != 31 && self.second != 31
                })
    }

    fn constrained(self, f: Form) -> bool {
        f.reversed() && self.first == self.second
    }

    fn operands(self, f: Form) -> [Operand<'static>; 5] {
        let x = |n: u8| Reg(a64::gp(u32::from(n), true, false));
        let mem = Mem(memory(a64::gp(u32::from(self.base), true, true), 0, 64));
        if f.pair && f.cas() {
            [
                x(self.first),
                x(self.first + 1),
                x(self.second),
                x(self.second + 1),
                mem,
            ]
        } else {
            [
                x(self.first),
                x(self.second),
                mem,
                Operand::None,
                Operand::None,
            ]
        }
    }

    fn from_operands(f: Form, ops: &[Operand<'_>; 5]) -> Option<Self> {
        let last = if f.pair && f.cas() { 4 } else { 2 };
        let reg = |arg| match arg {
            Reg(n @ 32..=XZR) => Some((n - 32) as u8),
            _ => None,
        };
        let Mem(mem) = ops[last] else { return None };
        let base = match mem.base {
            SP => 31,
            n @ 32..=62 => (n - 32) as u8,
            _ => return None,
        };
        let regs = Self {
            first: reg(ops[0])?,
            second: reg(ops[last / 2])?,
            base,
        };
        // Check successor registers, address shape and all unused slots.
        (regs.valid(f) && regs.operands(f) == *ops).then_some(regs)
    }
}

/// Recompute metadata from the canonical selector and current operands.
/// Constrained pairs remain inspectable even though encoding is rejected.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    let f = Form::of(i)?;
    if i.modifiers != 0 {
        return None;
    }
    let regs = Registers::from_operands(f, &i.operands)?;
    let data = |n: u8| (1u32 << n) & 0x7fff_ffff;
    let first = data(regs.first);
    let second = data(regs.second);
    let pair = |n: u8| data(n) | data(n + 1);
    let (read, written) = match (f.cas(), f.pair) {
        (true, true) => (pair(regs.first) | pair(regs.second), pair(regs.first)),
        (true, false) => (first | second, first),
        (false, true) => (first | second, first | second),
        (false, false) => (first, second),
    };
    let effective_order = if !f.pair && written == 0 {
        match f.order {
            Acquire => Relaxed,
            AcqRel => Release,
            order => order,
        }
    } else {
        f.order
    };
    Some(Info {
        form: f,
        effective_order,
        element_bits: 64,
        elements: if f.pair { 2 } else { 1 },
        conditional_write: true,
        constrained: regs.constrained(f),
        tagchecked: regs.base != 31,
        extensions: f.extensions(),
        gpr_read: read | (1 << regs.base),
        gpr_written: written,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // The selection never reads bits 9:0.
    #[test]
    fn candidate_is_necessary() {
        for high in 0..1u32 << 22 {
            let w = high << 10;
            let full = matches!(
                w & !(SOFT | A | R | FIELDS),
                0x1920_0800
                    | 0x1920_0c00
                    | 0x3820_9000
                    | 0x3820_a000
                    | 0x3820_b000
                    | 0x1920_9000
                    | 0x1920_a000
                    | 0x1920_b000
            );
            assert_eq!(parse(w).is_some(), full, "{w:08x}");
            if full {
                assert!(candidate(w), "{w:08x}");
            }
        }
    }
}
