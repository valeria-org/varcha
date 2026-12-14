//! Unpredicated SVE integer extensions, including indexed, widening,
//! narrowing, dot product, and two-register source forms in maps 44 and 45.
//! The width of each operand and enabled profile path are available via
//! [super::info]. Indices count elements, complex pairs, or dot-product
//! groups in each 128-bit segment.
use super::*;
use float::Lane;

pub(super) fn contains(w: u32) -> bool {
    let k = w >> 10 & 63;
    match w & 0xff20_0000 {
        0x4400_0000 => k < 32 || matches!(k, 50 | 51 | 53 | 55),
        0x4420_0000 | 0x4500_0000 => true,
        0x4520_0000 => k < 32,
        _ => false,
    }
}

fn revision1(f: Form) -> Form {
    f.sve2().requires_ext(ext::SVE2P1).streaming(SME2, 0)
}
fn revision3(f: Form) -> Form {
    f.sve2()
        .requires_ext(ext::SVE2P3)
        .streaming(SME2, ext::SME2P3)
}
fn product(name: &'static str, result: u8, input: u8) -> Form {
    form(
        name,
        [VecReg(result, 0), VecReg(input, 5), VecReg(input, 16), End],
        7,
    )
}

fn indexed(s: u8, k: u8) -> Option<Form> {
    let lane = [Lane::Half, Lane::Half, Lane::Single, Lane::Double][s as usize];
    let size = s.max(1);
    let operation = |name, result, input, layout, reads| {
        form(
            name,
            [
                VecReg(result, 0),
                VecReg(input, 5),
                Indexed(input, layout),
                Index(layout),
            ],
            reads,
        )
    };
    let mul = |name, reads| operation(name, size, size, lane, reads);
    let f = match k {
        0 | 1 => {
            let f = operation(
                if k == 0 { "sdot" } else { "udot" },
                size,
                size.saturating_sub(2),
                lane,
                7,
            );
            return Some(if size == 1 {
                revision3(f)
            } else {
                f.streaming(SME, 0)
            });
        }
        2..=5 => mul(
            (&["mla", "mls", "sqrdmlah", "sqrdmlsh"])[usize::from(k - 2)],
            7,
        ),
        6 | 7 if s == 2 => {
            let name = if k == 6 { "usdot" } else { "sudot" };
            return Some(
                operation(name, 2, 0, lane, 7)
                    .requires(I8MM)
                    .streaming(SME | I8MM, 0),
            );
        }
        // Widening forms split the low lane bit into bit 11. The
        // width of Zm grows from three to four bits for .D results.
        8..=15 | 32..=59 if s >= 2 => {
            let op = ((k >> 1) & !1) | (k & 1);
            let name = if k < 16 {
                (&["sqdmlalb", "sqdmlalt", "sqdmlslb", "sqdmlslt"])[usize::from(op - 4)]
            } else {
                (&[
                    "smlalb", "smlalt", "umlalb", "umlalt", "smlslb", "smlslt", "umlslb", "umlslt",
                    "smullb", "smullt", "umullb", "umullt", "sqdmullb", "sqdmullt",
                ])[usize::from(op - 16)]
            };
            let layout = if s == 2 { Lane::Wide } else { Lane::WideSingle };
            operation(name, s, s - 1, layout, if k < 48 { 7 } else { 6 })
        }
        16..=19 if s >= 2 => operation("cdot", s, s - 2, lane, 7).rotation(Rotation),
        24..=31 if s >= 2 => {
            let name = if k < 28 { "cmla" } else { "sqrdcmlah" };
            operation(name, s - 1, s - 1, lane, 7).rotation(Rotation)
        }
        60..=62 => mul((&["sqdmulh", "sqrdmulh", "mul"])[usize::from(k - 60)], 6),
        _ => return None,
    };
    Some(f.sve2().streaming(SME, 0))
}

fn pair(w: u32, s: u8, k: u8, m: u8) -> Option<Form> {
    // The pair is encoded as Zn:'0'. Bit 5 is reserved, including
    // when the destination overlaps the source register group.
    if w & 32 != 0 {
        return None;
    }
    let pair = |name, size, shift| form(name, [VecReg(size, 0), Pair(size + 1), List(2), shift], 2);
    if s == 0 && m == 17 {
        let name = match k {
            16 => "sqcvtn",
            18 => "uqcvtn",
            20 => "sqcvtun",
            _ => return None,
        };
        return Some(revision1(pair(name, 1, End)));
    }
    if s != 2 || m < 8 {
        return None;
    }
    let name = match k {
        0 => "sqshrn",
        2 => "sqrshrun",
        4 => "uqshrn",
        8 => "sqshrun",
        10 => "sqrshrn",
        14 => "uqrshrn",
        _ => return None,
    };
    let size = u8::from(m >= 16);
    let f = pair(name, size, Shift(size, 16, false));
    Some(if size == 1 && k & 2 != 0 {
        revision1(f)
    } else {
        revision3(f)
    })
}

pub(super) fn lookup(w: u32, s: u8, k: u8, m: u8) -> Option<Form> {
    let signed = |a, b| if k & 1 == 0 { a } else { b };
    Some(match (w & 0xff20_0000, k) {
        (0x4420_0000, _) => return indexed(s, k),
        (0x4400_0000, 0 | 1) if s == 1 => revision3(product(signed("sdot", "udot"), 1, 0)),
        (0x4400_0000, 30) if s == 2 => product("usdot", 2, 0)
            .requires(I8MM)
            .streaming(SME | I8MM, 0),
        (0x4400_0000, 50 | 51) if s == 0 || s == 2 => {
            let name = signed("sdot", "udot");
            revision1(if s == 0 {
                product(name, 2, 1)
            } else {
                form(
                    name,
                    [
                        VecReg(2, 0),
                        VecReg(1, 5),
                        Indexed(1, Lane::Single),
                        Index(Lane::Single),
                    ],
                    7,
                )
            })
        }
        (0x4400_0000, 53 | 55) if s > 0 => {
            revision3(product(if k == 53 { "sabal" } else { "uabal" }, s, s - 1))
        }
        (0x4500_0000, 26 | 27) if s == 0 => form(
            signed("pmullb", "pmullt"),
            [VecReg(QUAD, 0), VecReg(3, 5), VecReg(3, 16), End],
            6,
        )
        .sve2()
        .requires_ext(ext::SVE_PMULL128)
        .streaming(SME2, ext::SSVE_AES | ext::SVE_PMULL128),
        (0x4500_0000, 38) if s != 1 => product(
            match s {
                0 => "smmla",
                2 => "usmmla",
                _ => "ummla",
            },
            2,
            0,
        )
        .requires(I8MM),
        (0x4500_0000, 44..=46) => form(
            (&["bext", "bdep", "bgrp"])[usize::from(k - 44)],
            [VecReg(s, 0), VecReg(s, 5), VecReg(s, 16), End],
            6,
        )
        .sve2()
        .requires_ext(ext::SVE_BITPERM)
        .streaming(SME2, ext::SSVE_BITPERM),
        (0x4500_0000, 54 | 55) if m < 2 => {
            let d = VecReg(s, 0);
            form(
                if m == 0 { "cadd" } else { "sqcadd" },
                [d, d, VecReg(s, 5), OddRotation],
                6,
            )
            .sve2()
            .streaming(SME, 0)
        }
        (0x4520_0000, _) if s == 2 && k < 16 || s == 0 && m == 17 && k >= 16 => {
            return pair(w, s, k, m);
        }
        _ => integer::lookup(w, s, k, m)?.streaming(SME, 0),
    })
}

/// Integer arrangement selected by mnemonic, operand element widths and
/// presence of a lane index. `source_bits` refers to Zn, including the first
/// member of a pair. It distinguishes SDOT/UDOT of bytes from halfwords.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Integer(Op);

/// Register numbers and immediates for `Integer::build`. Only the inputs
/// required by the selected form may be set. The destination is repeated
/// automatically for CADD and SQCADD. A paired input takes the even number
/// in `zn` and consumes the next Z register implicitly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Arguments {
    /// Destination Z register number, 0–31.
    pub zd: u8,
    /// First source Z register number, the even first register of a pair.
    pub zn: u8,
    /// Second source Z register number, including the indexed source of an
    /// indexed form.
    pub zm: Option<u8>,
    /// Element, complex pair or group index within each 128-bit segment.
    pub index: Option<u8>,
    /// Rotation in degrees: 0, 90, 180 or 270, or 90 and 270 only for CADD
    /// and SQCADD.
    pub rotation: Option<u16>,
    /// Shift amount as printed, for shift forms.
    pub shift: Option<u8>,
}

/// All supported integer forms in these groups, in code order. Form IDs
/// omit the writable bits, including the extra lane bit in a halfword form.
pub fn forms() -> impl Iterator<Item = Integer> {
    (0x440..=0x45f).flat_map(|top: u32| {
        // For each high 12-bit prefix, retain only the canonical Zm
        // or shift field. Its low four bits are zero, 1, or 8.
        [0u32, 1, 8].into_iter().flat_map(move |low| {
            (0..64).filter_map(move |k| Integer::from_code(top << 20 | low << 16 | k << 10))
        })
    })
}

impl Integer {
    /// Resolve an exact form ID returned by [`Integer::code`]. Returns None
    /// for words outside these groups and for words with operand fields set.
    pub fn from_code(code: u32) -> Option<Self> {
        if !contains(code) {
            return None;
        }
        let op = Op(code);
        op.form()?;
        Some(Self(op))
    }
    /// The form ID: the instruction word with every operand field clear.
    pub const fn code(self) -> u32 {
        self.0.code()
    }
    /// The general SVE identity of this form.
    pub const fn op(self) -> Op {
        self.0
    }
    /// The form of a decoded or assembled instruction, including an
    /// unavailable one, or None when it is not in these groups.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        Self::from_code(Op::of(i)?.code())
    }
    /// True for a lane or group selected within each 128-bit segment.
    pub fn indexed(self) -> bool {
        self.0
            .form()
            .is_some_and(|f| matches!(f.args[2], Indexed(..)))
    }
    /// Case-insensitive mnemonic and exact arrangement in bits.
    pub fn named(
        name: &str,
        destination_bits: u16,
        source_bits: u16,
        indexed: bool,
    ) -> Option<Self> {
        forms().find(|f| {
            f.op().form().is_some_and(|recipe| {
                if !recipe.name.eq_ignore_ascii_case(name)
                    || indexed != matches!(recipe.args[2], Indexed(..))
                {
                    return false;
                }
                let [VecReg(d, _), VecReg(n, _) | Pair(n), ..] = recipe.args else {
                    return false;
                };
                (bits(d), bits(n)) == (destination_bits, source_bits)
            })
        })
    }
    /// Editable zero-field template with the minimum primary profile.
    pub fn example(self) -> Result<Instruction<'static>> {
        let f = self.0.form().ok_or(Error::Unsupported)?;
        let p = A64.with_options(f.feature).with_extensions(f.extensions);
        let mut i = Instruction::new(p, 0, &[], 0, "");
        super::decode(&mut i, self.code())?;
        i.advance = 4;
        Ok(i)
    }
    /// Assemble register numbers, an optional segment index and shift or
    /// rotation amounts. The form checks ties, pair alignment and field widths.
    #[cfg(feature = "asm")]
    pub fn build(self, p: Profile, ip: u64, mut a: Arguments) -> Result<Instruction<'static>> {
        let f = self.0.form().ok_or(Error::Unsupported)?;
        let mut ops = [Operand::None; 5];
        let mut len = 0;
        for arg in f.args {
            ops[len] = match arg {
                VecReg(_, 0) => z(a.zd)?,
                VecReg(_, 5) | Pair(_) => z(a.zn)?,
                VecReg(_, 16) | Indexed(..) => z(a.zm.take().ok_or(Error::Operand)?)?,
                Rotation | OddRotation => Imm(a.rotation.take().ok_or(Error::Operand)?.into()),
                Index(_) => Imm(a.index.take().ok_or(Error::Operand)?.into()),
                List(n) => Imm(n.into()),
                Shift(..) => Imm(a.shift.take().ok_or(Error::Operand)?.into()),
                End => break,
                _ => return Err(Error::Unsupported),
            };
            len += 1;
        }
        if a.zm.is_some() || a.index.is_some() || a.shift.is_some() || a.rotation.is_some() {
            return Err(Error::Operand);
        }
        super::assemble(p, ip, self.op(), &ops[..len])
    }
}
