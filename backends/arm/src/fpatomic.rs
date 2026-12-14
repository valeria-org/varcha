//! A64 scalar atomic floating-point memory operations (FEAT_LSFE).
//!
//! A load returns the old memory value in Ht, St or Dt, including register
//! number 31. Stores have their own encodings with no destination. Both
//! access classes perform one atomic read-modify-write.
use super::*;
use Access::*;
use Operation::*;
use Precision::*;
pub use atomic::Order;

/// The floating-point read-modify-write applied to memory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Operation {
    /// Addition: LDFADD and STFADD, or LDBFADD and STBFADD for BF16.
    Add,
    /// Maximum: LDFMAX and STFMAX families.
    Max,
    /// Minimum: LDFMIN and STFMIN families.
    Min,
    /// Maximum number (IEEE maxNum): LDFMAXNM and STFMAXNM families.
    MaxNum,
    /// Minimum number (IEEE minNum): LDFMINNM and STFMINNM families.
    MinNum,
}

/// The first two interpretations both use the H register view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Precision {
    /// BFloat16, using the H register view.
    Bf16,
    /// IEEE half precision, using the H register view.
    F16,
    /// Single precision, using the S register view.
    F32,
    /// Double precision, using the D register view.
    F64,
}

impl Precision {
    /// The scalar register view of the data register: H, S or D.
    pub const fn view(self) -> FpView {
        match self {
            Bf16 | F16 => FpView::H,
            F32 => FpView::S,
            F64 => FpView::D,
        }
    }

    /// Element width in bits: 16, 32 or 64.
    pub const fn bits(self) -> u16 {
        match self {
            Bf16 | F16 => 16,
            F32 => 32,
            F64 => 64,
        }
    }
}

/// All valid return-value and ordering choices.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Access {
    /// Returning load with no ordering (no suffix).
    Load,
    /// Returning load with acquire ordering (A suffix).
    LoadAcquire,
    /// Returning load with release ordering (L suffix).
    LoadRelease,
    /// Returning load with acquire and release ordering (AL suffix).
    LoadAcqRel,
    /// Non-returning store with no ordering. Encodes Rt as 31.
    Store,
    /// Non-returning store with release ordering (L suffix). Encodes Rt as 31.
    StoreRelease,
}

impl Access {
    /// The memory ordering of this access class.
    pub const fn order(self) -> Order {
        match self {
            Load | Store => Order::Relaxed,
            LoadAcquire => Order::Acquire,
            LoadRelease | StoreRelease => Order::Release,
            LoadAcqRel => Order::AcqRel,
        }
    }

    /// Whether the old memory value is returned in Vt. False for the two store classes.
    pub const fn returns_old(self) -> bool {
        !matches!(self, Store | StoreRelease)
    }
}

/// One of the 120 FEAT_LSFE forms. Use [`Form::code`] for its form ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Form {
    /// The arithmetic operation.
    pub operation: Operation,
    /// The element precision.
    pub precision: Precision,
    /// The return-value and ordering choice.
    pub access: Access,
}

/// Static properties of a well-formed instruction, even when unavailable.
/// The GPR mask uses bit 31 for SP. SIMD register masks include V31.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Info {
    /// The form.
    pub form: Form,
    /// Required bits of Profile::extensions.
    pub extensions: u64,
    /// Base register read, as a one-bit mask with SP in bit 31.
    pub gpr_read: u32,
    /// Vector register supplying the operand (Vs), as a one-bit mask.
    pub v_read: u32,
    /// The scalar write also clears the upper bits of Vt.
    pub v_written: u32,
    /// Memory element width in bits.
    pub element_bits: u16,
    /// Non-SP base requests tag checking, subject to runtime controls.
    pub tagchecked: bool,
    /// MemAtomicFP uses modified FPCR controls locally, without changing FPCR.
    pub reads_fpcr: bool,
    /// False for LSFE, including cumulative FP exception bits.
    pub writes_fpsr: bool,
}

const CLASS: u32 = 0x3c20_0000;
const A: u32 = 1 << 23;
const R: u32 = 1 << 22;
const NO_RETURN: u32 = 1 << 15;
const PRECISIONS: [Precision; 4] = [Bf16, F16, F32, F64];
const ACCESS: [Access; 6] = [
    Load,
    LoadAcquire,
    LoadRelease,
    LoadAcqRel,
    Store,
    StoreRelease,
];
const OPS: [Operation; 5] = [Add, Max, Min, MaxNum, MinNum];

/// Enumerate 80 returning and 40 non-returning forms.
pub fn forms() -> impl ExactSizeIterator<Item = Form> {
    (0..120).map(|id| Form {
        operation: OPS[id / 24],
        precision: PRECISIONS[(id / 6) % 4],
        access: ACCESS[id % 6],
    })
}

pub(super) fn matches(word: u32) -> bool {
    word & 0x3f20_0c00 == CLASS
}

fn parse(word: u32) -> Option<Form> {
    let operation = match word >> 12 & 7 {
        0 => Add,
        4 => Max,
        5 => Min,
        6 => MaxNum,
        7 => MinNum,
        _ => return None,
    };
    let access = match (word & NO_RETURN != 0, word & A != 0, word & R != 0) {
        (false, false, false) => Load,
        (false, true, false) => LoadAcquire,
        (false, false, true) => LoadRelease,
        (false, true, true) => LoadAcqRel,
        (true, false, false) if word & 31 == 31 => Store,
        (true, false, true) if word & 31 == 31 => StoreRelease,
        _ => return None,
    };
    Some(Form {
        operation,
        precision: PRECISIONS[(word >> 30) as usize],
        access,
    })
}

impl Form {
    /// Canonical selector. Only stores have a fixed Rt field.
    pub const fn code(self) -> u32 {
        let op = match self.operation {
            Add => 0,
            Max => 4,
            Min => 5,
            MaxNum => 6,
            MinNum => 7,
        };
        let access = match self.access {
            Load => 0,
            LoadAcquire => A,
            LoadRelease => R,
            LoadAcqRel => A | R,
            Store => NO_RETURN | 31,
            StoreRelease => NO_RETURN | R | 31,
        };
        CLASS | (self.precision as u32) << 30 | op << 12 | access
    }

    /// Resolve an exact form ID returned by [`Form::code`], or None.
    pub fn from_code(code: u32) -> Option<Self> {
        parse(code).filter(|form| form.code() == code)
    }

    /// The form of a decoded or constructed A64 instruction, or None for other targets, modes
    /// and words.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm || i.profile.mode != 64 {
            return None;
        }
        Self::from_code(i.code)
    }

    /// Lowercase mnemonic, for example `"ldfaddal"` or `"stbfmaxl"`.
    pub const fn mnemonic(self) -> &'static str {
        let names = match (self.operation, self.precision) {
            (Add, Bf16) => [
                "ldbfadd",
                "ldbfadda",
                "ldbfaddl",
                "ldbfaddal",
                "stbfadd",
                "stbfaddl",
            ],
            (Max, Bf16) => [
                "ldbfmax",
                "ldbfmaxa",
                "ldbfmaxl",
                "ldbfmaxal",
                "stbfmax",
                "stbfmaxl",
            ],
            (Min, Bf16) => [
                "ldbfmin",
                "ldbfmina",
                "ldbfminl",
                "ldbfminal",
                "stbfmin",
                "stbfminl",
            ],
            (MaxNum, Bf16) => [
                "ldbfmaxnm",
                "ldbfmaxnma",
                "ldbfmaxnml",
                "ldbfmaxnmal",
                "stbfmaxnm",
                "stbfmaxnml",
            ],
            (MinNum, Bf16) => [
                "ldbfminnm",
                "ldbfminnma",
                "ldbfminnml",
                "ldbfminnmal",
                "stbfminnm",
                "stbfminnml",
            ],
            (Add, _) => [
                "ldfadd", "ldfadda", "ldfaddl", "ldfaddal", "stfadd", "stfaddl",
            ],
            (Max, _) => [
                "ldfmax", "ldfmaxa", "ldfmaxl", "ldfmaxal", "stfmax", "stfmaxl",
            ],
            (Min, _) => [
                "ldfmin", "ldfmina", "ldfminl", "ldfminal", "stfmin", "stfminl",
            ],
            (MaxNum, _) => [
                "ldfmaxnm",
                "ldfmaxnma",
                "ldfmaxnml",
                "ldfmaxnmal",
                "stfmaxnm",
                "stfmaxnml",
            ],
            (MinNum, _) => [
                "ldfminnm",
                "ldfminnma",
                "ldfminnml",
                "ldfminnmal",
                "stfminnm",
                "stfminnml",
            ],
        };
        names[self.access as usize]
    }

    fn populate(self, i: &mut Instruction<'_>, regs: Registers) {
        let view = self.precision.view();
        let data = view.op(u32::from(regs.source));
        let base = a64::gp(u32::from(regs.base), true, true);
        let mem = Mem(memory(base, 0, self.precision.bits()));
        if let Some(t) = regs.destination {
            let dst = view.op(u32::from(t));
            set(i, self.code(), self.mnemonic(), &[data, dst, mem], 5, 6);
        } else {
            set(i, self.code(), self.mnemonic(), &[data, mem], 3, 2);
        }
        i.available = i.profile.extensions & ext::LSFE != 0;
    }

    /// Data registers are 0..=31, including V31. Base 31 denotes SP.
    /// Use Some(t) for a returning load and None for a store.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        source: u8,
        destination: Option<u8>,
        base: u8,
    ) -> Result<Instruction<'static>> {
        validate(p, ip)?;
        if p.mode != 64 || p.extensions & ext::LSFE == 0 {
            return Err(Error::Profile);
        }
        if source > 31
            || base > 31
            || destination.is_some_and(|t| t > 31)
            || destination.is_some() != self.access.returns_old()
        {
            return Err(Error::Operand);
        }
        let mut i = Instruction::new(p, ip, &[], 0, "");
        i.advance = 4;
        self.populate(
            &mut i,
            Registers {
                source,
                destination,
                base,
            },
        );
        Ok(i)
    }
}

#[derive(Clone, Copy)]
struct Registers {
    source: u8,
    destination: Option<u8>,
    base: u8,
}

impl Registers {
    fn from_operands(f: Form, operands: &[Operand<'_>]) -> Option<Self> {
        let view = f.precision.view();
        let data = |reg| fp_register(reg).filter(|(v, _)| *v == view).map(|(_, n)| n);
        let (source, destination, mem) = match operands {
            [Reg(s), Reg(t), Mem(m)] if f.access.returns_old() => (data(*s)?, Some(data(*t)?), m),
            [Reg(s), Mem(m)] if !f.access.returns_old() => (data(*s)?, None, m),
            _ => return None,
        };
        if *mem != memory(mem.base, 0, f.precision.bits()) {
            return None;
        }
        let base = match mem.base {
            SP => 31,
            n @ 32..=62 => (n - 32) as u8,
            _ => return None,
        };
        Some(Self {
            source,
            destination,
            base,
        })
    }

    fn of(f: Form, i: &Instruction<'_>) -> Option<Self> {
        let count = if f.access.returns_old() { 3 } else { 2 };
        if i.modifiers != 0 || i.operands[count..].iter().any(|o| *o != Operand::None) {
            return None;
        }
        Self::from_operands(f, &i.operands[..count])
    }
}

/// Recheck the register classes, memory shape and unused operands before
/// reporting hazards, including after operand edits.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    let form = Form::of(i)?;
    let regs = Registers::of(form, i)?;
    Some(Info {
        form,
        extensions: ext::LSFE,
        gpr_read: 1 << regs.base,
        v_read: 1 << regs.source,
        v_written: regs.destination.map_or(0, |t| 1 << t),
        element_bits: form.precision.bits(),
        tagchecked: regs.base != 31,
        reads_fpcr: true,
        writes_fpsr: false,
    })
}

/// The form ID and availability of [decode] for a word that [matches].
pub(super) fn brief(p: &Profile, word: u32) -> Result<a64::base::Head> {
    let f = parse(word).ok_or(Error::Invalid)?;
    let available = p.extensions & ext::LSFE != 0;
    Ok(a64::base::Head::extended(f.code(), 0, available))
}

pub(super) fn decode(i: &mut Instruction<'_>, word: u32) -> Result<()> {
    let f = parse(word).ok_or(Error::Invalid)?;
    f.populate(
        i,
        Registers {
            source: ((word >> 16) & 31) as u8,
            destination: f.access.returns_old().then_some((word & 31) as u8),
            base: ((word >> 5) & 31) as u8,
        },
    );
    Ok(())
}

#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>) -> Result<u32> {
    let f = Form::of(i).ok_or(Error::Operand)?;
    if i.profile.extensions & ext::LSFE == 0 {
        return Err(Error::Profile);
    }
    let regs = Registers::of(f, i).ok_or(Error::Operand)?;
    Ok(f.code()
        | u32::from(regs.source) << 16
        | u32::from(regs.base) << 5
        | u32::from(regs.destination.unwrap_or(0)))
}

/// Assemble explicit operands in canonical assembly order. The address
/// is a base-only X register or SP, with memory width equal to the precision.
#[cfg(feature = "asm")]
pub fn assemble(
    p: Profile,
    ip: u64,
    form: Form,
    operands: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    let regs = Registers::from_operands(form, operands).ok_or(Error::Operand)?;
    form.assemble(p, ip, regs.source, regs.destination, regs.base)
}
