//! Immediate comparisons, word rotations, branches, instruction synchronization,
//! displaced GPR transfers and the POWER10 scalar prefix/suffix pairs.
//!
//! Op is the same selector as Instruction::code. The low bit in a prefixed
//! selector denotes R. On a branch it denotes LK. Exact selection never
//! infers one of those choices from an address or a mnemonic alias.
use super::*;

/// Shared description of a single unprefixed word or a prefix and suffix.
pub use super::vector::Encoding;

const PREFIX: u32 = 1 << 26;
const ISYNC: u32 = 0x4c00_012c;
const BCLR: u32 = 0x4c00_0020;
const BCCTR: u32 = 0x4c00_0420;
const BCTAR: u32 = 0x4c00_0460;

pub(super) fn scalar_prefix(op: u32) -> Option<(u32, &'static str, u16, bool)> {
    let (name, width, load) = match op {
        14 => ("paddi", 0, false),
        32 => ("plwz", 32, true),
        34 => ("plbz", 8, true),
        36 => ("pstw", 32, false),
        38 => ("pstb", 8, false),
        40 => ("plhz", 16, true),
        41 => ("plwa", 32, true),
        42 => ("plha", 16, true),
        44 => ("psth", 16, false),
        48 => ("plfs", 32, true),
        50 => ("plfd", 64, true),
        52 => ("pstfs", 32, false),
        54 => ("pstfd", 64, false),
        56 => ("plq", 128, true),
        57 => ("pld", 64, true),
        60 => ("pstq", 128, false),
        61 => ("pstd", 64, false),
        _ => return None,
    };
    let pfx = if matches!(op, 41 | 56 | 57 | 60 | 61) {
        0x0400_0000
    } else {
        0x0600_0000
    };
    Some((pfx, name, width, load))
}

/// A catalog entry, including width, Rc, LK, AA and R choices where applicable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Op(u32);

impl Op {
    /// Validate a classic form ID and return its [`Op`] handle.
    pub fn from_code(code: u32) -> Option<Self> {
        let low = code & 0x03ff_ffff;
        let known = match code >> 26 {
            1 => low < 128 && scalar_prefix(low >> 1).is_some(),
            10 | 11 => matches!(low, 0 | 0x20_0000),
            16 | 18 => low < 4,
            19 => code == ISYNC || matches!(code & !1, BCLR | BCCTR),
            20 | 21 | 23 | 62 => low < 2,
            32..=45 => low == 0,
            58 => low < 3,
            _ => false,
        };
        known.then_some(Self(code))
    }
    /// Return the classic [`Op`] matching a decoded instruction, if any.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Power || i.profile.options & VLE != 0 {
            return None;
        }
        Self::from_code(i.code)
    }
    /// Return the numeric form ID matching [`Instruction::code`].
    pub const fn code(self) -> u32 {
        self.0
    }
    /// R bit, independent of relative branching.
    pub const fn prefix_relative(self) -> bool {
        self.0 >> 26 == 1 && self.0 & 1 != 0
    }
    /// Return the earliest profile supporting this classic form.
    pub fn minimum(self) -> Profile {
        match self.0 >> 26 {
            1 => PPC64.with_options(POWER10),
            10 | 11 if self.0 & (1 << 21) != 0 => PPC64,
            58 | 62 => PPC64,
            _ => PPC32,
        }
    }

    /// Suffix operand masks describe physical fields. RA remains represented
    /// even where the architecture constrains its value to zero for R=1.
    pub fn encoding(self) -> Encoding {
        let code = self.0;
        let mut fixed_bits = code;
        let mut prefix_fixed_bits = 0;
        let mut prefix_operand_masks = [0; 5];
        let t = 31 << 21;
        let a = 31 << 16;
        let b = 31 << 11;
        let operand_masks = match code >> 26 {
            1 => {
                let op = code >> 1 & 63;
                prefix_fixed_bits = scalar_prefix(op).unwrap().0 | (code & 1) << 20;
                fixed_bits = op << 26;
                prefix_operand_masks[if op == 14 { 2 } else { 1 }] = 0x3_ffff;
                if op == 14 {
                    [t, a, 65535, 0, 0]
                } else {
                    [t, a | 65535, 0, 0, 0]
                }
            }
            10 | 11 => [7 << 23, a, 65535, 0, 0],
            16 => [t, a, 0xfffc, 0, 0],
            18 => [0x03ff_fffc, 0, 0, 0, 0],
            19 if code == ISYNC => [0; 5],
            19 => [t, a, 3 << 11, 0, 0],
            20 | 21 | 23 => [a, t, b, 31 << 6, 31 << 1],
            58 | 62 => [t, a | 0xfffc, 0, 0, 0],
            _ => [t, a | 65535, 0, 0, 0],
        };
        Encoding {
            fixed_bits,
            fixed_mask: !operand_masks.iter().fold(0, |acc, v| acc | v),
            operand_masks,
            prefix_fixed_bits,
            prefix_fixed_mask: if prefix_fixed_bits != 0 { !0x3_ffff } else { 0 },
            prefix_operand_masks,
        }
    }
    /// A valid specimen at IP zero on the minimum preset, including a
    /// nonzero base on update forms and a legal BO for BCCTR.
    pub fn example(self) -> Result<Instruction<'static>> {
        let mut i = Instruction::new(self.minimum(), 0, &[], 0, "");
        let e = self.encoding();
        let fields = if self.0 & !1 == BCCTR {
            20 << 21
        } else if self.prefix_relative() {
            2 << 21
        } else {
            (2 << 21) | (1 << 16)
        };
        let w = e.fixed_bits | fields & !e.fixed_mask;
        if e.prefix_fixed_mask != 0 {
            prefixed(&mut i, e.prefix_fixed_bits, w)?;
            i.advance = 8;
        } else {
            super::classic(&mut i, w)?;
            i.advance = 4;
        }
        Ok(i)
    }
    /// The decoder supplies the spelling so aliases cannot change the ID.
    pub fn mnemonic(self) -> &'static str {
        self.example().expect("valid classic selector").mnemonic
    }
    /// Match exact base spellings including Rc and any LK / AA suffixes.
    /// Use prefix_relative=true only for a POWER10 R=1 scalar prefix.
    pub fn select(name: &str, prefix_relative: bool) -> Option<Self> {
        forms().find(|f| {
            f.prefix_relative() == prefix_relative && f.mnemonic().eq_ignore_ascii_case(name)
        })
    }
    /// Rebuild with the same access masks and all operand checks as decoding.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        args: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        check(p, ip)?;
        if p.options & VLE != 0 {
            return Err(Error::Profile);
        }
        if !fields::supports(p, self.minimum()) {
            return Err(Error::Unsupported);
        }
        encoder::assemble_fields(p, ip, self.0, args)
    }
}

/// All scalar prefix choices and the classic instructions in this catalog.
/// The other scalar catalogs (integer, fp, extended and system) remain separate.
pub fn forms() -> impl Iterator<Item = Op> {
    let two = |op: u32| [op << 26, op << 26 | 1];
    (10..=11)
        .flat_map(|op| [op << 26, op << 26 | 1 << 21])
        .chain(
            [16, 18]
                .into_iter()
                .flat_map(|op| (0..4).map(move |x| op << 26 | x)),
        )
        .chain([BCLR, BCLR | 1, BCCTR, BCCTR | 1, ISYNC])
        .chain([20, 21, 23].into_iter().flat_map(two))
        .chain((32..=45).map(|op| op << 26))
        .chain(two(58))
        .chain([58 << 26 | 2])
        .chain(two(62))
        .chain((0..128).map(|n| PREFIX | n))
        .filter_map(Op::from_code)
}

/// Branch address source. Relative targets are based at the instruction address.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Destination {
    /// PC-relative branch (`b`, `bl`, `bc`, `bcl`).
    Relative,
    /// Absolute branch (`ba`, `bla`, `bca`, `bcla`).
    Absolute,
    /// Indirect branch via `LR` (`bclr`, `bclrl`).
    LinkRegister,
    /// Indirect branch via `CTR` (`bcctr`, `bcctrl`).
    CountRegister,
    /// Indirect branch via `TAR` (`bctar`, `bctarl`).
    TargetRegister,
}

/// The "at" hint in Power ISA 3.1C Book I Figure 2.6. A "z" field is
/// ignored, even when nonzero.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Prediction {
    /// No branch prediction hint encoded.
    None,
    /// Reserved prediction hint encoding.
    Reserved,
    /// Branch is hinted as likely not taken.
    LikelyNotTaken,
    /// Branch is hinted as likely taken.
    LikelyTaken,
}

/// Branch semantics for I-, B- and XL-form branches including `BCTAR[L]`.
/// A conditional call remains Flow::Call. These fields retain its predicate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BranchInfo {
    /// Target address source for the branch.
    pub destination: Destination,
    /// Compare the BI-selected CR bit with this value when present.
    pub cr_set: Option<bool>,
    /// Decrement CTR and test zero (true) or nonzero (false) when present.
    pub ctr_zero: Option<bool>,
    /// Next instruction in the current address width, written even on fallthrough.
    pub link_address: Option<u64>,
    /// Encoded static prediction hint.
    pub prediction: Prediction,
    /// Branch-hint field (`BH`) for XL-form indirect branches.
    pub bh: Option<u8>,
    /// Whether the `at` or `BH` hint combination is architecturally reserved.
    pub reserved_hint: bool,
    /// BCLR without link and with BH=0, including conditional returns.
    pub return_hint: bool,
}

fn prediction(bo: u64) -> Prediction {
    let at = match bo & 20 {
        4 => bo & 3,
        16 => (bo >> 2 & 2) | (bo & 1),
        _ => 0,
    };
    match at {
        0 => Prediction::None,
        1 => Prediction::Reserved,
        2 => Prediction::LikelyNotTaken,
        _ => Prediction::LikelyTaken,
    }
}

/// Inspect decoded or checked classic branches. Includes `BCTAR[L]` from
/// the extended catalog. Does not read register values or evaluate taken.
pub fn branch_info(i: &Instruction<'_>) -> Option<BranchInfo> {
    use Destination::*;
    if !i.available || i.profile.options & VLE != 0 || check(i.profile, i.ip).is_err() {
        return None;
    }
    let destination = match i.code & !1 {
        BCLR => LinkRegister,
        BCCTR => CountRegister,
        BCTAR if i.profile.options & (POWER8 | POWER9 | POWER10) != 0 => TargetRegister,
        _ if Op::of(i).is_some() && matches!(i.code >> 26, 16 | 18) => {
            if i.code & 2 == 0 {
                Relative
            } else {
                Absolute
            }
        }
        _ => return None,
    };
    let (bo, bh) = match (destination, i.operands()) {
        (Relative | Absolute, [To(_)]) if i.code >> 26 == 18 => (20, None),
        (Relative | Absolute, [Imm(bo @ 0..=31), Imm(0..=31), To(_)]) if i.code >> 26 == 16 => {
            (*bo, None)
        }
        (
            LinkRegister | CountRegister | TargetRegister,
            [Imm(bo @ 0..=31), Imm(0..=31), Imm(bh @ 0..=3)],
        ) if destination != CountRegister || bo & 4 != 0 => (*bo, Some(*bh as u8)),
        _ => return None,
    };
    let prediction = prediction(bo);
    let link_address = (i.code & 1 != 0).then(|| i.profile.next_ip(i.ip, 4));
    Some(BranchInfo {
        destination,
        cr_set: (bo & 16 == 0).then_some(bo & 8 != 0),
        ctr_zero: (bo & 4 == 0).then_some(bo & 2 != 0),
        link_address,
        prediction,
        bh,
        reserved_hint: prediction == Prediction::Reserved
            || bh == Some(2)
            || (bh == Some(1) && destination != LinkRegister),
        return_hint: destination == LinkRegister && bh == Some(0) && link_address.is_none(),
    })
}

/// Figures 2.5–2.7 and Book III §11.5.1. BO controls both independent
/// conditions. BH=0 distinguishes a return from another transfer through LR.
pub(super) fn branch_flow(code: u32, w: u32) -> Flow {
    if w & 1 != 0 {
        return Flow::Call;
    }
    let bo = w >> 21 & 31;
    if bo & 20 != 20 {
        Flow::Conditional
    } else if w >> 26 == 16 {
        Flow::Branch
    } else if code & !1 == BCLR && w & 0x1800 == 0 {
        Flow::Return
    } else {
        Flow::Indirect
    }
}

pub(super) fn apply_branch(i: &mut Instruction<'_>, w: u32) {
    let bo = w >> 21 & 31;
    if bo & 16 == 0 {
        i.effects.read = 1 << (31 - (w >> 16 & 31));
    }
    if bo & 4 == 0 {
        i.modifiers |= READ_CTR | WRITE_CTR;
    }
    let target = i.code & !1;
    if target == BCCTR {
        i.modifiers |= READ_CTR;
    }
    if target == BCLR {
        i.modifiers |= READ_LR;
    }
    let flow = branch_flow(i.code, w & !1);
    link(i, w & 1 != 0, flow);
}
