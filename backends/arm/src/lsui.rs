//! A64 unprivileged atomics, exclusives and pair transfers (FEAT_LSUI).
//! The instruction requests unprivileged access. Actual permissions depend on
//! the execution state, including the exception level and PSTATE.UAO.
use super::*;
use Operation::*;
use Order::*;
use a64::base::Head;
pub use atomic::{Operation, Order, Size};
pub use load::PairAddress;

/// A form ID has the register and displacement fields cleared. Exclusive
/// encodings keep the architectural Should-Be-One fields set.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Form {
    code: u32,
    operation: Operation,
}

/// Static physical register masks use bits 0..30 for Wn/Xn and bit 31 for SP.
/// Zero registers are omitted. The vector masks include Q31. Byte counts are
/// potential data traffic, independent of successful completion.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Info {
    /// The form.
    pub form: Form,
    /// Ordering encoded in the instruction.
    pub order: Order,
    /// Ordering after a discarded result: an atomic update or CAST whose result register
    /// is the zero register loses acquire ordering.
    pub effective_order: Order,
    /// Memory width of each element in bits: 32, 64, or 128 for Q register pairs.
    pub element_bits: u8,
    /// Number of elements: 2 for pairs and CASPT, otherwise 1.
    pub elements: u8,
    /// Bytes potentially read from memory. Zero for stores and exclusive stores.
    pub read_bytes: u8,
    /// Bytes potentially written to memory. Zero for loads and exclusive loads.
    pub written_bytes: u8,
    /// The new value depends on the comparison or exclusive monitor.
    /// A failed compare can still store the old value.
    pub conditional_write: bool,
    /// Pre-index or post-index pair transfer that writes the base back.
    pub writeback: bool,
    /// LDTNP or STTNP.
    pub non_temporal: bool,
    /// Tag checking requested by the access descriptor.
    pub tagchecked: bool,
    /// Constrained overlap or an exclusive Should-Be-One violation.
    pub constrained: bool,
    /// General registers read, in the mask layout described above.
    pub gpr_read: u32,
    /// General registers written, in the mask layout described above.
    pub gpr_written: u32,
    /// Q registers read, one bit per register.
    pub vector_read: u32,
    /// Q registers written, one bit per register.
    pub vector_written: u32,
}

const REGS: u32 = 0x001f_03ff;
const DOUBLE: u32 = 1 << 30;
const LOAD: u32 = 1 << 22;
const Q: u32 = 1 << 26;
const ORDERED: u32 = 1 << 15;
const RT2: u32 = 31 << 10;
const RS: u32 = 31 << 16;
const ORDERS: [Order; 4] = [Relaxed, Acquire, Release, AcqRel];
const PAIR_MODES: [PairAddress; 4] = [
    PairAddress::NonTemporal,
    PairAddress::PostIndex,
    PairAddress::Offset,
    PairAddress::PreIndex,
];

/// Enumerate all 64 form IDs, independently of profile.
pub fn forms() -> impl ExactSizeIterator<Item = Form> {
    (0..64).map(|id| {
        let sizes = [Size::Word, Size::Double];
        match id {
            0..=7 => Form::atomic(
                CompareSwap,
                ORDERS[id & 3],
                [Size::PairDouble, Size::Double][id >> 2],
            ),
            8..=15 => {
                let (op, order) = [
                    (StoreExclusive, Relaxed),
                    (StoreExclusive, Release),
                    (LoadExclusive, Relaxed),
                    (LoadExclusive, Acquire),
                ][id & 3];
                Form::atomic(op, order, sizes[(id - 8) >> 2])
            }
            16..=47 => Form::atomic(
                [Add, Clear, Set, Swap][id & 3],
                ORDERS[(id >> 2) & 3],
                sizes[(id - 16) >> 4],
            ),
            _ => return Form::pair(id & 1 != 0, id & 8 != 0, PAIR_MODES[(id >> 1) & 3]),
        }
        .expect("fixed LSUI encoding")
    })
}

fn select(word: u32) -> Option<Result<Form>> {
    let (operation, code) = if word & 0x7fa0_0000 == 0x4980_0000 {
        // CAST and CASPT fix bits 14:10 to 11111. Only the exclusive
        // encodings below have Should-Be-One annotations here.
        if word & RT2 != RT2 {
            return Some(Err(Error::Invalid));
        }
        (CompareSwap, word & !REGS)
    } else if word & 0xbfa0_0000 == 0x8900_0000 {
        if word & LOAD != 0 {
            (LoadExclusive, word & !REGS | RT2 | RS)
        } else {
            (StoreExclusive, word & !REGS | RT2)
        }
    } else if word & 0xbf20_0c00 == 0x1920_0400 {
        let op = match word >> 12 & 15 {
            0 => Add,
            1 => Clear,
            3 => Set,
            8 => Swap,
            _ => return Some(Err(Error::Invalid)),
        };
        (op, word & !REGS)
    } else if word & 0xfa00_0000 == 0xe800_0000 {
        (
            if word & LOAD != 0 { Load } else { Store },
            word & 0xffc0_0000,
        )
    } else {
        return None;
    };
    Some(Ok(Form { operation, code }))
}

pub(super) fn decode(i: &mut Instruction<'_>, word: u32) -> Option<Result<()>> {
    Some(select(word)?.and_then(|form| form.decode(i, word)))
}

/// The form ID, modifiers and availability of [decode], without operands.
pub(super) fn brief(p: &Profile, word: u32) -> Option<Result<Head>> {
    Some(select(word)?.and_then(|form| form.head(p, word)))
}

impl Form {
    /// Select a compare/swap, exclusive or atomic update by operation,
    /// ordering and size. CASPT uses PairDouble, CAST uses Double.
    pub const fn atomic(operation: Operation, order: Order, size: Size) -> Result<Self> {
        let (a, r) = match order {
            Relaxed => (0, 0),
            Acquire => (1, 0),
            Release => (0, 1),
            AcqRel => (1, 1),
            _ => return Err(Error::Operand),
        };
        let code = if matches!(operation, CompareSwap) {
            let fixed = match size {
                Size::PairDouble => 0x4980_7c00,
                Size::Double => 0xc980_7c00,
                _ => return Err(Error::Operand),
            };
            fixed | a << 22 | r << 15
        } else {
            let width = match size {
                Size::Word => 0,
                Size::Double => DOUBLE,
                _ => return Err(Error::Operand),
            };
            let fixed = match operation {
                LoadExclusive if r == 0 => 0x895f_7c00 | a << 15,
                StoreExclusive if a == 0 => 0x8900_7c00 | r << 15,
                op => {
                    let selector = match op {
                        Add => 0,
                        Clear => 1,
                        Set => 3,
                        Swap => 8,
                        _ => return Err(Error::Operand),
                    };
                    0x1920_0400 | selector << 12 | a << 23 | r << 22
                }
            };
            fixed | width
        };
        Ok(Self { operation, code })
    }

    /// Select two X registers or, when `vector` is set, two Q registers.
    pub const fn pair(load: bool, vector: bool, address: PairAddress) -> Self {
        Self {
            operation: if load { Load } else { Store },
            code: 0xe800_0000
                | (vector as u32) << 26
                | (address as u32) << 23
                | (load as u32) << 22,
        }
    }

    /// Resolve an exact form ID returned by [`Form::code`], or None.
    pub fn from_code(code: u32) -> Option<Self> {
        select(code)?.ok().filter(|form| form.code == code)
    }
    /// The form of a decoded or constructed A64 instruction, or None for other targets, modes
    /// and words.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm || i.profile.mode != 64 {
            return None;
        }
        Self::from_code(i.code)
    }
    /// The form ID: the encoding with register and displacement fields cleared.
    pub const fn code(self) -> u32 {
        self.code
    }
    /// The operation. Pair transfers report [`Operation::Load`] or [`Operation::Store`].
    pub const fn operation(self) -> Operation {
        self.operation
    }
    /// Whether a pair transfer uses Q registers instead of X registers.
    pub const fn vector(self) -> bool {
        self.code & Q != 0
    }
    /// The addressing mode of LDTP, LDTNP, STTP and STTNP, or None for other forms.
    pub const fn pair_address(self) -> Option<PairAddress> {
        if matches!(self.operation, Load | Store) {
            Some(PAIR_MODES[(self.code >> 23 & 3) as usize])
        } else {
            None
        }
    }
    /// The size of a compare/swap, exclusive or atomic update, or None for pair transfers.
    pub const fn atomic_size(self) -> Option<Size> {
        match self.operation {
            Load | Store => None,
            CompareSwap if self.code >> 31 == 0 => Some(Size::PairDouble),
            _ if self.code & DOUBLE != 0 => Some(Size::Double),
            _ => Some(Size::Word),
        }
    }
    /// The ordering encoded in the form. Pair transfers are relaxed.
    pub const fn order(self) -> Order {
        let w = self.code;
        match self.operation {
            Load | Store => Relaxed,
            LoadExclusive | StoreExclusive if w & ORDERED == 0 => Relaxed,
            LoadExclusive => Acquire,
            StoreExclusive => Release,
            CompareSwap => ORDERS[((w >> 22 & 1) | (w >> 14 & 2)) as usize],
            _ => ORDERS[((w >> 23 & 1) | (w >> 21 & 2)) as usize],
        }
    }
    /// Whether the form writes the base back (pre-index or post-index pairs).
    pub const fn writeback(self) -> bool {
        matches!(
            self.pair_address(),
            Some(PairAddress::PreIndex | PairAddress::PostIndex)
        )
    }
    /// Memory width of each element in bits: 128 for Q pairs, otherwise 64 or 32.
    pub const fn element_bits(self) -> u8 {
        if self.vector() {
            128
        } else if self.code & DOUBLE != 0 {
            64
        } else {
            32
        }
    }
    /// Number of elements: 2 for pairs and CASPT, otherwise 1.
    pub const fn elements(self) -> u8 {
        if self.pair_address().is_some() || matches!(self.atomic_size(), Some(Size::PairDouble)) {
            2
        } else {
            1
        }
    }
    /// Lowercase mnemonic, for example `"ldtaddal"` or `"caspt"`.
    pub const fn mnemonic(self) -> &'static str {
        let index = self.order() as usize;
        match self.operation {
            CompareSwap if self.elements() == 2 => ["caspt", "caspat", "casplt", "caspalt"][index],
            CompareSwap => ["cast", "casat", "caslt", "casalt"][index],
            LoadExclusive => {
                if self.code & ORDERED != 0 {
                    "ldatxr"
                } else {
                    "ldtxr"
                }
            }
            StoreExclusive => {
                if self.code & ORDERED != 0 {
                    "stltxr"
                } else {
                    "sttxr"
                }
            }
            Add => ["ldtadd", "ldtadda", "ldtaddl", "ldtaddal"][index],
            Clear => ["ldtclr", "ldtclra", "ldtclrl", "ldtclral"][index],
            Set => ["ldtset", "ldtseta", "ldtsetl", "ldtsetal"][index],
            Swap => ["swpt", "swpta", "swptl", "swptal"][index],
            Load => {
                if matches!(self.pair_address(), Some(PairAddress::NonTemporal)) {
                    "ldtnp"
                } else {
                    "ldtp"
                }
            }
            Store => {
                if matches!(self.pair_address(), Some(PairAddress::NonTemporal)) {
                    "sttnp"
                } else {
                    "sttp"
                }
            }
            _ => unreachable!(),
        }
    }
    pub(super) fn enabled(self, p: Profile) -> bool {
        p.mode == 64 && p.extensions & ext::LSUI != 0 && (!self.vector() || p.options & NO_FP == 0)
    }
    fn constrained(self, w: u32) -> bool {
        let n = w >> 5 & 31;
        let t = w & 31;
        let t2 = w >> 10 & 31;
        let s = w >> 16 & 31;
        match self.operation {
            LoadExclusive => t2 != 31 || s != 31,
            StoreExclusive => t2 != 31 || s == t || s == n && n != 31,
            Load | Store => {
                self.operation == Load && t == t2
                    || self.writeback() && !self.vector() && n != 31 && (n == t || n == t2)
            }
            _ => false,
        }
    }

    /// A valid, editable instruction on the minimal LSUI profile.
    pub fn example(self) -> Instruction<'static> {
        let mut i = Instruction::new(A64.with_extensions(ext::LSUI), 0, &[], 0, "");
        let fields = if self.pair_address().is_some() {
            1 << 10
        } else if self.operation == LoadExclusive {
            0
        } else {
            2 << 16
        };
        self.decode(&mut i, self.code | fields | 4 << 5)
            .expect("disjoint LSUI registers");
        i.advance = 4;
        i
    }

    // CASPT takes even register pairs.
    fn head(self, p: &Profile, w: u32) -> Result<Head> {
        if self.operation == CompareSwap && self.elements() == 2 && (w >> 16 | w) & 1 != 0 {
            return Err(Error::Invalid);
        }
        let mut modifiers = UNPRIVILEGED;
        if self.writeback() {
            modifiers |= WRITEBACK;
            if self.pair_address() == Some(PairAddress::PostIndex) {
                modifiers |= POST_INDEX;
            }
        }
        if matches!(self.operation, LoadExclusive | StoreExclusive) && w & self.code != self.code {
            modifiers |= ATOMIC_SBO;
        }
        let available = self.enabled(*p) && !self.constrained(w);
        Ok(Head::extended(self.code, modifiers, available))
    }

    fn decode(self, i: &mut Instruction<'_>, w: u32) -> Result<()> {
        let t = w & 31;
        let s = w >> 16 & 31;
        let base = a64::gp(w >> 5 & 31, true, true);
        let width = self.element_bits();
        let data = |reg| {
            if self.vector() {
                FpView::Q.op(reg)
            } else {
                Reg(a64::gp(reg, width == 64, false))
            }
        };
        let displacement = if self.pair_address().is_some() {
            sign(w >> 15, 7) * i64::from(width / 8)
        } else {
            0
        };
        let mem = Mem(memory(base, displacement, width.into()));
        let head = self.head(&i.profile, w)?;
        i.available = head.available();
        i.modifiers |= head.modifiers;
        let name = self.mnemonic();
        match self.operation {
            Load | Store => {
                let (reads, writes) = if self.operation == Load {
                    (4, 3)
                } else {
                    (3, 4)
                };
                set(
                    i,
                    self.code,
                    name,
                    &[data(t), data(w >> 10 & 31), mem],
                    reads,
                    writes,
                );
            }
            LoadExclusive => set(i, self.code, name, &[data(t), mem], 2, 1),
            StoreExclusive => set(
                i,
                self.code,
                name,
                &[Reg(a64::gp(s, false, false)), data(t), mem],
                2,
                5,
            ),
            CompareSwap if self.elements() == 2 => {
                set(
                    i,
                    self.code,
                    name,
                    &[data(s), data(s + 1), data(t), data(t + 1), mem],
                    31,
                    19,
                );
            }
            CompareSwap => set(i, self.code, name, &[data(s), data(t), mem], 7, 5),
            _ => set(i, self.code, name, &[data(s), data(t), mem], 5, 6),
        }
        Ok(())
    }

    /// Assemble in architectural operand order. CASPT needs both members of
    /// each pair. The memory width is per element and displacements are bytes.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        args: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        validate(p, ip)?;
        if !self.enabled(p) {
            return Err(Error::Profile);
        }
        if args.len() > 5 || args.contains(&Operand::None) {
            return Err(Error::Operand);
        }
        let mut ops = [Operand::None; 5];
        ops[..args.len()].copy_from_slice(args);
        let (_, i) = self.reconstruct(p, ip, &ops)?;
        if !i.available {
            return Err(Error::Operand);
        }
        Ok(i)
    }

    fn reconstruct(
        self,
        p: Profile,
        ip: u64,
        ops: &[Operand<'_>; 5],
    ) -> Result<(u32, Instruction<'static>)> {
        let [Reg(a), b, c, _, e] = *ops else {
            return Err(Error::Operand);
        };
        let mut word = self.code;
        let field = |op| match op {
            Reg(r) => Ok(u32::from(r & 31)),
            _ => Err(Error::Operand),
        };
        let first = u32::from(a & 31);
        let mem = match self.operation {
            Load | Store => {
                word |= first | field(b)? << 10;
                c
            }
            LoadExclusive => {
                word |= first;
                b
            }
            CompareSwap if self.elements() == 2 => {
                word |= first << 16 | field(c)?;
                e
            }
            _ => {
                word |= first << 16 | field(b)?;
                c
            }
        };
        let Mem(m) = mem else {
            return Err(Error::Operand);
        };
        let n = if m.base == SP { 31 } else { m.base & 31 };
        word |= u32::from(n) << 5;
        if self.pair_address().is_some() {
            word |= offset(m.displacement, if self.vector() { 4 } else { 3 }, 7)? << 15;
        }
        let mut i = Instruction::new(p, ip, &[], 0, "");
        self.decode(&mut i, word).map_err(|_| Error::Operand)?;
        if i.operands != *ops {
            return Err(Error::Operand);
        }
        i.advance = 4;
        Ok((word, i))
    }

    #[cfg(feature = "encode")]
    pub(super) fn encode(self, i: &Instruction<'_>) -> Result<u32> {
        if !self.enabled(i.profile) {
            return Err(Error::Profile);
        }
        let (word, check) = self.reconstruct(i.profile, i.ip, &i.operands)?;
        if !i.available || !check.available || i.modifiers != check.modifiers {
            return Err(Error::Operand);
        }
        Ok(word)
    }
}

/// Recompute ordering, potential traffic and register effects after edits.
/// Malformed operands or inconsistent modifiers have no metadata.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    let f = Form::of(i)?;
    let (w, checked) = f.reconstruct(i.profile, i.ip, &i.operands).ok()?;
    let sbo =
        matches!(f.operation, LoadExclusive | StoreExclusive) && i.modifiers & ATOMIC_SBO != 0;
    if i.modifiers != checked.modifiers | if sbo { ATOMIC_SBO } else { 0 } {
        return None;
    }
    let base = w >> 5 & 31;
    let mut gr = 1 << base;
    let mut gw = if f.writeback() { gr } else { 0 };
    let (mut vr, mut vw) = (0, 0);
    for (idx, op) in checked.operands.iter().enumerate() {
        let Reg(r) = op else { continue };
        let bit = 1 << (r & 31);
        let (read, written) = if f.vector() {
            (&mut vr, &mut vw)
        } else if r & 31 != 31 {
            (&mut gr, &mut gw)
        } else {
            continue;
        };
        if checked.effects.reads & (1 << idx) != 0 {
            *read |= bit;
        }
        if checked.effects.writes & (1 << idx) != 0 {
            *written |= bit;
        }
    }
    let order = f.order();
    let discarded = match f.operation {
        CompareSwap => w >> 16 & 31 == 31,
        Add | Clear | Set | Swap => w & 31 == 31,
        // LDATXR retains acquire even with a zero destination.
        _ => false,
    };
    let effective_order = match (order, discarded) {
        (Acquire, true) => Relaxed,
        (AcqRel, true) => Release,
        _ => order,
    };
    let bytes = f.element_bits() / 8 * f.elements();
    Some(Info {
        form: f,
        order,
        effective_order,
        element_bits: f.element_bits(),
        elements: f.elements(),
        read_bytes: if matches!(f.operation, Store | StoreExclusive) {
            0
        } else {
            bytes
        },
        written_bytes: if matches!(f.operation, Load | LoadExclusive) {
            0
        } else {
            bytes
        },
        conditional_write: matches!(f.operation, StoreExclusive | CompareSwap),
        writeback: f.writeback(),
        non_temporal: f.pair_address() == Some(PairAddress::NonTemporal),
        tagchecked: f.writeback() || base != 31,
        constrained: sbo || f.constrained(w),
        gpr_read: gr,
        gpr_written: gw,
        vector_read: vr,
        vector_written: vw,
    })
}

#[cfg(feature = "format")]
pub(super) fn store_alias(i: &Instruction<'_>) -> Option<&'static str> {
    if !matches!(i.operands[1], Reg(WZR | XZR)) {
        return None;
    }
    store_name(Form::of(i)?)
}

#[cfg(any(feature = "format", feature = "asm"))]
pub(super) fn store_name(form: Form) -> Option<&'static str> {
    if form.code & (1 << 23) != 0 {
        return None;
    }
    let variant = usize::from(form.code & (1 << 22) != 0);
    Some(match form.operation {
        Add => ["sttadd", "sttaddl"][variant],
        Clear => ["sttclr", "sttclrl"][variant],
        Set => ["sttset", "sttsetl"][variant],
        _ => return None,
    })
}
