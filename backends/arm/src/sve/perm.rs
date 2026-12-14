//! SVE indexed broadcasts, table lookups, concatenation, permutation,
//! predicate packing, vector address calculation and logical immediates.
//!
//! Use [forms] or [Perm::select] to choose a register arrangement. The
//! [Perm::example] includes list lengths, tied operands and zero indices.
use super::*;

#[derive(Clone, Copy)]
pub(super) enum Immediate {
    /// Logical immediate, interpreted in the smallest B/H/S/D view.
    Mask(u8),
    Extract,
    /// Size and whether selection is limited to one 128-bit segment.
    Lane(u8, bool),
    Portion(u8),
}

/// The groups in which [lookup] can find a form: ADR, the logical
/// immediates, EXT, the 256-bit permutations, SPLICE, the broadcasts and
/// table lookups, packed predicates and the quadword permutations.
/// Every mask includes the top byte, so the tests combine without branches.
#[inline]
pub(super) fn candidate(w: u32) -> bool {
    is_adr(w)
        | is_mask(w)
        | (w & 0xff20_c000 == 0x0520_0000)
        | (w & 0xff3e_e000 == 0x052c_8000)
        | (w & 0xff20_e000 == 0x4400_e000)
}

pub(super) fn is_mask(w: u32) -> bool {
    w & 0xff3c_0000 == 0x0500_0000
}

pub(super) fn expanded(w: u32) -> Result<u64> {
    // N:immr:imms sits five bits lower than in the scalar class.
    a64::expand_mask((w & 0x3_ffe0) << 5, true)
}

fn mask_size(w: u32) -> u8 {
    if w & (1 << 17) != 0 {
        3
    } else if w & (32 << 5) == 0 {
        2
    } else {
        u8::from(w & (16 << 5) == 0)
    }
}

fn low(size: u8) -> u64 {
    u64::MAX >> (64 - bits(size))
}

impl Immediate {
    #[inline]
    pub(super) fn mask(self) -> u32 {
        match self {
            Self::Mask(size) => (63 << 11) | ([15, 15, 31, 63][size as usize] << 5),
            Self::Extract => 0x001f_1c00,
            Self::Lane(s, quad) => {
                let top = if quad { 0 } else { 3 << 22 };
                top | ((31 & (31 << (s + 1))) << 16)
            }
            Self::Portion(s) => [0, 0x2_0000, 0x6_0000, 0x46_0000][s as usize],
        }
    }
    pub(super) fn get(self, w: u32) -> u64 {
        let v = w & self.mask();
        u64::from(match self {
            // The decoder validates the mask before extracting operands.
            Self::Mask(size) => return expanded(w).unwrap_or_default() & low(size),
            Self::Extract => (v >> 16) << 3 | (v >> 10 & 7),
            Self::Lane(s, _) => ((v >> 22) << 5 | (v >> 16 & 31)) >> (s + 1),
            Self::Portion(_) => (v >> 22) << 2 | (v >> 17 & 3),
        })
    }

    #[cfg(feature = "encode")]
    pub(super) fn put(self, value: u64, raw: &[u8]) -> Result<u32> {
        if let Self::Mask(s) = self {
            if value > low(s) {
                return Err(Error::Range);
            }
            let full = value * (u64::MAX / low(s));
            // Retain ignored high rotation bits only for the same mask.
            if let Ok(bytes) = <[u8; 4]>::try_from(raw) {
                let w = u32::from_le_bytes(bytes);
                if is_mask(w) && mask_size(w) == s && expanded(w) == Ok(full) {
                    return Ok(w & self.mask());
                }
            }
            let fields = a64::mask_fields(Imm(full), true, &[])? >> 5;
            if mask_size(fields) != s {
                return Err(Error::Range);
            }
            return Ok(fields & self.mask());
        }
        let v = u32::try_from(value).map_err(|_| Error::Range)?;
        let result = match self {
            Self::Extract if v < 256 => (v >> 3) << 16 | (v & 7) << 10,
            Self::Lane(s, quad) if v <= (if quad { 15 } else { 63 }) >> s => {
                let index = v << (s + 1);
                (index >> 5) << 22 | (index & 31) << 16
            }
            Self::Portion(s) if v < 1 << s => (v >> 2) << 22 | (v & 3) << 17,
            _ => return Err(Error::Range),
        };
        Ok(result)
    }
}

pub(super) fn is_adr(w: u32) -> bool {
    w & 0xff20_f000 == 0x0420_a000
}
pub(super) fn extend(w: u32) -> Extend {
    match w >> 22 & 3 {
        0 => Extend::Sxtw,
        1 => Extend::Uxtw,
        _ => Extend::None,
    }
}

fn v21(f: Form) -> Form {
    f.sve2()
        .requires_ext(ext::SVE2P1)
        .streaming(SME2, ext::SME2P1)
}

fn packed_predicate(w: u32, s: u8) -> Option<Form> {
    // P occupies four bits. The fifth register bit in this direction
    // must be zero. PMOV has a size-dependent split portion selector.
    let to_z = w & (1 << 16) != 0;
    if w & (if to_z { 1 << 9 } else { 1 << 4 }) != 0 {
        return None;
    }
    let size = match (s, w >> 17 & 3) {
        (0, 0) => return None,
        (0, 1) => 0,
        (0, _) => 1,
        (1, _) => 2,
        _ => 3,
    };
    let portion = PermImm(Immediate::Portion(size));
    let args = if to_z {
        [VecReg(WHOLE, 0), PredReg(size, 5), portion, End]
    } else {
        [PredReg(size, 0), VecReg(WHOLE, 5), portion, End]
    };
    Some(v21(form("pmov", args, 2)))
}

pub(super) fn lookup(w: u32, s: u8) -> Option<Form> {
    if is_adr(w) {
        let lane = if s == 2 { 2 } else { 3 };
        return Some(form(
            "adr",
            [
                VecReg(lane, 0),
                VecReg(lane, 5),
                VecReg(lane, 16),
                UImm(10, 2),
            ],
            6,
        ));
    }
    if is_mask(w) {
        let lane = mask_size(w);
        let z = VecReg(lane, 0);
        let mask = PermImm(Immediate::Mask(lane));
        let f = if s == 3 {
            form("dupm", [z, mask, End, End], 0)
        } else {
            form((&["orr", "eor", "and"])[s as usize], [z, z, mask, End], 2)
        };
        return Some(f.streaming(SME, 0));
    }
    let d = VecReg(s, 0);
    let n = VecReg(s, 5);
    let m = VecReg(s, 16);
    let triple = |name| form(name, [d, n, m, End], 6);
    let single = |size| [VecReg(size, 0), VecReg(size, 5), VecReg(size, 16), End];
    let db = VecReg(0, 0);
    let nb = VecReg(0, 5);
    let shift = PermImm(Immediate::Extract);
    match w & 0xffe0_e000 {
        0x0520_0000 => return Some(form("ext", [db, db, nb, shift], 6).streaming(SME, 0)),
        0x0560_0000 => {
            return Some(
                form("ext", [db, nb, List(2), shift], 2)
                    .sve2()
                    .streaming(SME, 0),
            );
        }
        0x05a0_0000 => {
            let name = match w >> 10 & 7 {
                0 => "zip1",
                1 => "zip2",
                2 => "uzp1",
                3 => "uzp2",
                6 => "trn1",
                7 => "trn2",
                _ => return None,
            };
            let mut f = form(name, single(QUAD), 6).requires(F64MM);
            f.alternate_sve = ext::SVE_PERM256;
            return Some(f);
        }
        _ => (),
    }
    if w & 0xff3e_e000 == 0x052c_8000 {
        let pg = Pg(Policy::Filter, 10, 3);
        let f = if w & (1 << 16) != 0 {
            form("splice", [d, pg, n, List(2)], 6).sve2()
        } else {
            form("splice", [d, pg, d, n], 14)
        };
        return Some(f.streaming(SME, 0));
    }
    match w & 0xff20_fc00 {
        k @ (0x0520_2000 | 0x0520_2400) if k == 0x0520_2000 || s == 0 => {
            let quad = k == 0x0520_2400;
            let size = ((w >> 16) & 31).trailing_zeros() as u8;
            if size > QUAD || quad && size == QUAD {
                return None;
            }
            let args = [
                VecReg(size, 0),
                VecReg(size, 5),
                PermImm(Immediate::Lane(size, quad)),
                End,
            ];
            Some(if quad {
                v21(form("dupq", args, 2))
            } else {
                form("dup", args, 2).streaming(SME, 0)
            })
        }
        0x0520_2400 if s == 1 && w & (1 << 20) == 0 => {
            Some(v21(form("extq", [db, db, nb, UImm(16, 4)], 6)))
        }
        0x0520_2800 => Some(form("tbl", [d, n, List(2), m], 10).sve2().streaming(SME, 0)),
        0x0520_2c00 => Some(form("tbx", [d, n, m, End], 7).sve2().streaming(SME, 0)),
        0x0520_3000 => Some(form("tbl", [d, n, List(1), m], 10).streaming(SME, 0)),
        0x0520_3400 => Some(v21(form("tbxq", [d, n, m, End], 7))),
        0x0520_3800 if w >> 19 & 3 == 1 => packed_predicate(w, s),
        0x4400_e000 => Some(v21(triple("zipq1"))),
        0x4400_e400 => Some(v21(triple("zipq2"))),
        0x4400_e800 => Some(v21(triple("uzpq1"))),
        0x4400_ec00 => Some(v21(triple("uzpq2"))),
        0x4400_f800 => Some(v21(form("tblq", [d, n, List(1), m], 10))),
        _ => None,
    }
}

/// Disambiguate identically named arrangements. Use Plain for a single
/// table, ordinary ADR with no index extension, and other unique forms.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Shape {
    /// The only arrangement of its mnemonic and width, a single-register TBL,
    /// or ADR with packed S or D offsets and no extension.
    Plain,
    /// ADR with sign-extended 32-bit offsets in D lanes,
    /// `[Zn.D, Zm.D, SXTW{ #amount}]`.
    Sxtw,
    /// ADR with zero-extended 32-bit offsets in D lanes,
    /// `[Zn.D, Zm.D, UXTW{ #amount}]`.
    Uxtw,
    /// EXT or SPLICE that overwrites its first source: `Zdn, Zdn, Zm` or
    /// `Zdn, Pg, Zdn, Zm`.
    Destructive,
    /// SVE2 EXT or SPLICE with a separate destination and a two-register
    /// source list `{Zn1, Zn2}`.
    Constructive,
    /// SVE2 TBL with a two-register table `{Zn1, Zn2}`.
    TablePair,
    /// PMOV from a portion of a vector into a predicate.
    ToPredicate,
    /// PMOV from a predicate into a portion of a vector.
    ToVector,
}

/// A validated form identity including element size and operand shape.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Perm(Op);

/// Every supported arrangement in this group, including destructive SPLICE.
pub fn forms() -> impl Iterator<Item = Perm> {
    let repeated = [
        0x0420_a000,
        0x0520_2800,
        0x0520_2c00,
        0x0520_3000,
        0x0520_3400,
        0x052c_8000,
        0x052d_8000,
        0x4400_e000,
        0x4400_e400,
        0x4400_e800,
        0x4400_ec00,
        0x4400_f800,
        0x0500_0000,
        0x0500_0400,
        0x0500_0600,
        0x0502_0000,
    ]
    .into_iter()
    .flat_map(|base| (0..4).map(move |s| base | s << 22));
    let broadcasts = (0..5)
        .map(|s| 0x0520_2000 | 1 << (16 + s))
        .chain((0..4).map(|s| 0x0520_2400 | 1 << (16 + s)));
    let packed = [0x052a_3800, 0x052c_3800, 0x0568_3800, 0x05a8_3800]
        .into_iter()
        .flat_map(|k| [k, k | 1 << 16]);
    repeated
        .chain(broadcasts)
        .chain(packed)
        .chain([
            0x0520_0000,
            0x0560_0000,
            0x0560_2400,
            0x05a0_0000,
            0x05a0_0400,
            0x05a0_0800,
            0x05a0_0c00,
            0x05a0_1800,
            0x05a0_1c00,
        ])
        .map(|k| Perm(Op(k)))
}

impl Perm {
    /// Resolve an exact form ID returned by [`Perm::code`]. Returns None for
    /// other words and for words with operand fields set.
    pub fn from_code(code: u32) -> Option<Self> {
        let f = lookup(code, (code >> 22 & 3) as u8)?;
        (code & f.mask() == 0).then_some(Self(Op(code)))
    }
    /// The form of a decoded or assembled instruction, including an
    /// unavailable one, or None when it is not in this group.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        Self::from_code(Op::of(i)?.code())
    }
    /// The general SVE identity of this form.
    pub const fn op(self) -> Op {
        self.0
    }
    /// The form ID: the instruction word with every operand field clear.
    pub const fn code(self) -> u32 {
        self.0.code()
    }
    fn form(self) -> Form {
        // Only validated identities can be constructed outside this module.
        self.op().form().expect("permutation selector")
    }
    /// Element width in bits of the arrangement: that of the first operand,
    /// or of the source predicate for PMOV into a vector.
    pub fn element_bits(self) -> u16 {
        match self.form().args {
            [VecReg(WHOLE, _), PredReg(s, _), ..] | [PredReg(s, _), ..] | [VecReg(s, _), ..] => {
                bits(s)
            }
            _ => unreachable!(),
        }
    }
    /// The arrangement that separates forms with the same mnemonic and
    /// element width.
    pub fn shape(self) -> Shape {
        let f = self.form();
        match f.name {
            "adr" => match extend(self.code()) {
                Extend::Uxtw => Shape::Uxtw,
                Extend::Sxtw => Shape::Sxtw,
                Extend::None => Shape::Plain,
            },
            "ext" | "splice" if f.args.iter().any(|a| matches!(a, List(_))) => Shape::Constructive,
            "ext" | "splice" => Shape::Destructive,
            "pmov" if matches!(f.args[0], PredReg(..)) => Shape::ToPredicate,
            "pmov" => Shape::ToVector,
            "tbl" if matches!(f.args[2], List(2)) => Shape::TablePair,
            _ => Shape::Plain,
        }
    }
    /// Alternative extension with SVE instead of the primary SVE+F64MM.
    /// Both paths require maximum implemented and effective VL >= 256.
    pub fn alternative_extensions(self) -> u64 {
        self.form().alternate_sve
    }
    /// The architecture imposes a minimum VL on quadword ZIP/UZP/TRN.
    pub fn minimum_vl_bits(self) -> u16 {
        if self.alternative_extensions() != 0 {
            256
        } else {
            128
        }
    }
    /// Use the canonical mnemonic, for example DUP rather than MOV.
    pub fn select(name: &str, element_bits: u16, shape: Shape) -> Option<Self> {
        forms().find(|f| {
            f.form().name.eq_ignore_ascii_case(name)
                && f.element_bits() == element_bits
                && f.shape() == shape
        })
    }
    /// Template with zero register indices and the primary minimum features.
    pub fn example(self) -> Result<Instruction<'static>> {
        self.op().example()
    }
    /// Construct from explicit operands, as [`super::assemble`] does. Supply
    /// tied registers, list lengths and immediates in the order that
    /// [`Perm::example`] shows.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        profile: Profile,
        ip: u64,
        operands: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        super::assemble(profile, ip, self.op(), operands)
    }
}
