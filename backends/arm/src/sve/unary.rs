//! Predicated integer and FP unary operations on Z registers.
//! Element widths and the inactive-lane policy are part of each identity.
use super::*;

const ZERO: Arg = Pg(Policy::Zero, 10, 3);
const MERGE: Arg = Pg(Policy::Merge, 10, 3);
const FILTER: Arg = Pg(Policy::Filter, 10, 3);

#[inline(always)]
fn newer(f: Form, policy: Arg) -> Form {
    let mut f = f.with_arg(1, policy);
    f.reads = if matches!(policy, Pg(Policy::Merge, ..)) {
        7
    } else {
        6
    };
    f.feature = SVE2;
    f.requires_ext(ext::SVE2P2).streaming(SME2, ext::SME2P2)
}

#[inline(always)]
fn round_int(selector: u8, policy: Arg) -> Form {
    let size = 2 + ((selector >> 1) & 1);
    let name = &["frint32z", "frint32x", "frint64z", "frint64x"]
        [usize::from((selector >> 1 & 2) | (selector & 1))];
    newer(
        form(name, [VecReg(size, 0), policy, VecReg(size, 5), End], 6),
        policy,
    )
}

/// The groups in which [lookup] can find a form.
/// The tests combine without branches.
#[inline]
pub(super) fn candidate(w: u32) -> bool {
    let v = w & 0xff20_e000;
    (v == 0x0400_a000)
        | (v == 0x0520_8000)
        | (v == 0x0520_a000)
        | (v == 0x4400_a000)
        | (v == 0x6500_a000)
        | (w & 0xff38_8000 == 0x6418_8000)
}

pub(super) fn lookup(w: u32, s: u8, m: u8) -> Option<Form> {
    let same = |name| form(name, [VecReg(s, 0), ZERO, VecReg(s, 5), End], 6);
    let f = match w & 0xff20_e000 {
        0x0400_a000 if m < 15 => integer::predicated(s, 5, m + 16)?,
        0x0520_8000 if m == 17 || (m == 1 && s < 2) => {
            return Some(newer(
                same(if m == 17 { "expand" } else { "compact" }),
                FILTER,
            ));
        }
        0x0520_a000 => match m {
            4..=7 if m == 7 || s > m - 4 => {
                same((&["revb", "revh", "revw", "rbit"])[usize::from(m - 4)])
            }
            14 if s == 0 => form("revd", [VecReg(QUAD, 0), ZERO, VecReg(QUAD, 5), End], 6),
            _ => return None,
        },
        0x4400_a000 if m <= 3 && s == 2 => {
            let f = same(if m & 1 == 0 { "urecpe" } else { "ursqrte" });
            if m < 2 {
                return Some(
                    form(f.name, [VecReg(s, 0), MERGE, VecReg(s, 5), End], 7)
                        .sve2()
                        .streaming(SME, 0),
                );
            }
            f
        }
        0x4400_a000 if matches!(m, 10 | 11) => same(if m == 10 { "sqabs" } else { "sqneg" }),
        0x6500_a000 if s == 0 && (16..24).contains(&m) => return Some(round_int(m, MERGE)),
        _ if w & 0xff38_8000 == 0x6418_8000 => {
            // The zeroing format splits the five-bit operation selector
            // between bits 18:16 and 14:13. FLOGB uses contiguous size bits.
            let mut op = (m & 7) << 2 | (w >> 13 & 3) as u8;
            if s == 0 {
                match op {
                    16..=23 => return Some(round_int(op, ZERO)),
                    25..=27 => op = 24 + 2 * (op - 24),
                    10 => (),
                    _ => return None,
                }
            }
            float::conversions(false, s, op)?
        }
        _ => return None,
    };
    Some(newer(f, ZERO))
}

/// One predicated Z-register unary or filter instruction.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Unary(Op);

/// Includes both policies where available and the COMPACT and EXPAND filters.
pub fn forms() -> impl Iterator<Item = Unary> {
    [
        0x0400_a000,
        0x0520_8000,
        0x0520_a000,
        0x4400_a000,
        0x6500_a000,
        0x6400_a000,
        0x6418_8000,
    ]
    .into_iter()
    .flat_map(|base| {
        (0..128).filter_map(move |k| {
            let m = k & 31;
            // Keep the 0x64 merging and zeroing ranges disjoint.
            if base == 0x6400_a000 && m >= 24 {
                return None;
            }
            let fields = if base == 0x6418_8000 {
                (m >> 2) << 16 | (m & 3) << 13
            } else {
                m << 16
            };
            Unary::from_code(base | (k >> 5) << 22 | fields)
        })
    })
}

impl Unary {
    /// Resolve an exact form ID returned by [`Unary::code`]. Returns None for
    /// other words and for words with operand fields set.
    pub fn from_code(code: u32) -> Option<Self> {
        let op = Op(code);
        let family = code & 0xff20_e000;
        if code & 0xff38_e000 == 0x6400_a000
            || code & 0x1fff != 0
            || (!matches!(
                family,
                0x0400_a000 | 0x0520_8000 | 0x0520_a000 | 0x4400_a000 | 0x6500_a000 | 0x6400_a000
            ) && code & 0xff38_8000 != 0x6418_8000)
        {
            return None;
        }
        let f = op.form()?;
        matches!(f.args, [VecReg(_, 0), Pg(_, 10, 3), VecReg(_, 5), End, End]).then_some(Self(op))
    }
    /// The form of a decoded or assembled instruction, including an
    /// unavailable one, or None when it is not in this catalog.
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

    /// Match an exact element arrangement. Use 128 for the Q view.
    pub fn select(name: &str, dst_bits: u16, src_bits: u16, policy: Policy) -> Option<Self> {
        forms().find(|f| {
            f.op().form().is_some_and(|form| {
                let [VecReg(d, _), Pg(p, ..), VecReg(n, _), ..] = form.args else {
                    return false;
                };
                p == policy
                    && bits(d) == dst_bits
                    && bits(n) == src_bits
                    && form.name.eq_ignore_ascii_case(name)
            })
        })
    }
    /// Return a template with the required non-streaming profile.
    pub fn example(self) -> Result<Instruction<'static>> {
        self.op().example()
    }
    /// Assemble from register numbers: destination `zd`, governing predicate
    /// `pg` (P0–P7) and source `zn`. Fails when a number does not fit its
    /// field or the profile lacks the form.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        profile: Profile,
        ip: u64,
        zd: u8,
        pg: u8,
        zn: u8,
    ) -> Result<Instruction<'static>> {
        super::assemble(profile, ip, self.op(), &[z(zd)?, p(pg)?, z(zn)?])
    }
}
