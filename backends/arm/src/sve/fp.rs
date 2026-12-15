//! SVE floating-point arithmetic, widening, matrix products, reductions,
//! and conversions with aligned vector pairs or a zeroing top predicate.
//! Predicated scalar-width unary operations also have a [super::unary] API.
use super::{Form as Recipe, *};
use float::Lane;

const B: u8 = 0;
const H: u8 = 1;
const S: u8 = 2;
const D: u8 = 3;
const MERGE: Arg = Pg(Policy::Merge, 10, 3);
const ZERO: Arg = Pg(Policy::Zero, 10, 3);

// Arm DDI features use independent gates for streaming FP8. A processor
// supporting SME2 and a corresponding FP8 product also supports the SSVE form.
pub(super) fn implications(options: &mut u64, extensions: &mut u64) {
    if *extensions & ext::SVE_B16MM != 0 {
        *options |= SVE_BFSCALE;
    }
    if *options & (SVE_BFSCALE | SME_B16B16) != 0 {
        *options |= SVE_B16B16;
    }
    if *options & SME2 != 0 {
        if *options & FP8DOT2 != 0 {
            *extensions |= ext::SSVE_FP8DOT2;
        }
        if *options & FP8DOT4 != 0 {
            *extensions |= ext::SSVE_FP8DOT4;
        }
        if *options & FP8FMA != 0 {
            *extensions |= ext::SSVE_FP8FMA;
        }
        if *extensions & ext::SSVE_FP8DOT2 != 0 {
            *extensions |= ext::SSVE_FP8DOT4;
        }
        if *extensions & ext::SSVE_FP8DOT4 != 0 {
            *extensions |= ext::SSVE_FP8FMA;
        }
    }
}

fn both(f: Recipe, feature: u64) -> Recipe {
    f.sve2().requires(feature).streaming(SME2 | feature, 0)
}
fn rev1(f: Recipe) -> Recipe {
    f.sve2().requires_ext(ext::SVE2P1).streaming(SME2, 0)
}
fn fp8(f: Recipe, feature: u64) -> Recipe {
    let streaming = match feature {
        FP8DOT2 => ext::SSVE_FP8DOT2,
        FP8DOT4 => ext::SSVE_FP8DOT4,
        _ => ext::SSVE_FP8FMA,
    };
    f.sve2().requires(feature).streaming(SME2, streaming)
}

pub(super) fn lookup(w: u32, s: u8, k: u8, m: u8) -> Option<Recipe> {
    // The high five-bit operation field in 0x65 includes the separate
    // merging unary family. Its profile and conversions live in float.rs.
    let op = w & 0xff20_0000;
    if op == 0x6500_0000 && k >> 3 == 5 {
        return float::lookup(w, s, k, m);
    }
    // Each candidate writes the result in place rather than through a
    // local option that would be copied.
    match op {
        0x6400_0000 if k >> 3 == 5 => {
            if let Some(f) = upper(s, m) {
                return Some(f);
            }
        }
        0x6420_0000 => {
            if let Some(f) = products(s, k) {
                return Some(f);
            }
        }
        0x6500_0000 => {
            if let Some(f) = arithmetic(w, s, k, m) {
                return Some(f);
            }
        }
        0x6520_0000 if s == B && k < 16 => {
            return Some(both(
                form(
                    if k < 8 { "bfmla" } else { "bfmls" },
                    [VecReg(H, 0), MERGE, VecReg(H, 5), VecReg(H, 16)],
                    15,
                ),
                SVE_B16B16,
            ));
        }
        _ => (),
    }
    let mut found = float::lookup(w, s, k, m);
    // These legacy operations have no alternative SME feature gate.
    if let Some(f) = &mut found
        && !matches!(f.name, "ftsmul" | "ftmad" | "fadda" | "fmmla" | "bfmmla")
    {
        f.streaming_feature = SME | (f.feature & BF16);
        f.streaming_extensions = 0;
    }
    found
}

fn upper(s: u8, m: u8) -> Option<Recipe> {
    if matches!(m, 16 | 20..=23) && s != B {
        let name = if m == 16 {
            "faddqv"
        } else {
            (&["fmaxnmqv", "fminnmqv", "fmaxqv", "fminqv"])[(m - 20) as usize]
        };
        return Some(
            form(
                name,
                [Vector128(s), Pg(Policy::Filter, 10, 3), VecReg(s, 5), End],
                6,
            )
            .sve2()
            .requires_ext(ext::SVE2P1)
            .streaming(SME2, ext::SME2P1),
        );
    }
    let (name, d, n) = match (s, m) {
        (B, 2) => ("fcvtxnt", S, D),
        (S, 0) => ("fcvtnt", H, S),
        (S, 1) => ("fcvtlt", S, H),
        (S, 2) => ("bfcvtnt", H, S),
        (D, 2) => ("fcvtnt", S, D),
        (D, 3) => ("fcvtlt", D, S),
        _ => return None,
    };
    // A narrowing top conversion zeroes inactive upper elements only.
    // The original lower elements come from Zd even with /z.
    Some(
        form(
            name,
            [VecReg(d, 0), ZERO, VecReg(n, 5), End],
            if d < n { 7 } else { 6 },
        )
        .sve2()
        .requires_ext(ext::SVE2P2)
        .streaming(SME2, ext::SME2P2),
    )
}

fn arithmetic(w: u32, s: u8, k: u8, m: u8) -> Option<Recipe> {
    if (12..=15).contains(&k) && (8..=13).contains(&m) {
        let n = (k - 12) as usize;
        let f = match (m, s) {
            (8 | 9, B) => {
                let name = (&[
                    ["f1cvt", "f2cvt", "bf1cvt", "bf2cvt"],
                    ["f1cvtlt", "f2cvtlt", "bf1cvtlt", "bf2cvtlt"],
                ])[(m - 8) as usize][n];
                form(name, [VecReg(H, 0), VecReg(B, 5), End, End], 2)
            }
            (10, B) if w & 32 == 0 => {
                let name = (&["fcvtn", "fcvtnb", "bfcvtn", "fcvtnt"])[n];
                // FCVTNT inserts the upper bytes. FCVTNB clears them.
                form(
                    name,
                    [VecReg(B, 0), Pair(if n & 1 == 0 { H } else { S }), End, End],
                    if n == 3 { 3 } else { 2 },
                )
            }
            (12 | 13, H..=D) => {
                let f = if m == 12 {
                    form(
                        (&["scvtf", "ucvtf", "scvtflt", "ucvtflt"])[n],
                        [VecReg(s, 0), VecReg(s - 1, 5), End, End],
                        2,
                    )
                } else if n < 2 && w & 32 == 0 {
                    form(
                        (&["fcvtzsn", "fcvtzun"])[n],
                        [VecReg(s - 1, 0), Pair(s), End, End],
                        2,
                    )
                } else {
                    return None;
                };
                return Some(
                    f.sve2()
                        .requires_ext(ext::SVE2P3)
                        .streaming(SME2, ext::SME2P3),
                );
            }
            _ => return None,
        };
        return Some(both(f, FP8));
    }
    let zd = VecReg(H, 0);
    let zn = VecReg(H, 5);
    if s == B && k <= 2 {
        return Some(both(
            form(
                (&["bfadd", "bfsub", "bfmul"])[k as usize],
                [zd, zn, VecReg(H, 16), End],
                6,
            ),
            SVE_B16B16,
        ));
    }
    if k >> 3 != 4 {
        return None;
    }
    if s != B && (m == 14 || m == 15) {
        let dst = VecReg(s, 0);
        return Some(both(
            form(
                if m == 14 { "famax" } else { "famin" },
                [dst, MERGE, dst, VecReg(s, 5)],
                14,
            ),
            FAMINMAX,
        ));
    }
    if s != B {
        return None;
    }
    let name = match m {
        0..=2 => (&["bfadd", "bfsub", "bfmul"])[m as usize],
        4..=7 => (&["bfmaxnm", "bfminnm", "bfmax", "bfmin"])[(m - 4) as usize],
        9 => "bfscale",
        _ => return None,
    };
    Some(both(
        form(name, [zd, MERGE, zd, zn], 14),
        if m == 9 { SVE_BFSCALE } else { SVE_B16B16 },
    ))
}

fn products(s: u8, k: u8) -> Option<Recipe> {
    let zd = VecReg(H, 0);
    let zn = VecReg(H, 5);
    let zm = VecReg(H, 16);
    let product = |name, d, n| form(name, [VecReg(d, 0), VecReg(n, 5), VecReg(n, 16), End], 7);
    let indexed = |name, d, n, lane| {
        form(
            name,
            [VecReg(d, 0), VecReg(n, 5), Indexed(n, lane), Index(lane)],
            if name == "bfmul" { 6 } else { 7 },
        )
    };
    let fused = &["fmlallbb", "fmlallbt", "fmlalltb", "fmlalltt"];
    Some(match (s, k) {
        (B | H, 2 | 3 | 10) => {
            let name = if k == 10 {
                "bfmul"
            } else if k == 2 {
                "bfmla"
            } else {
                "bfmls"
            };
            both(indexed(name, H, H, Lane::Half), SVE_B16B16)
        }
        (B, 9) => both(form("bfclamp", [zd, zn, zm, End], 7), SVE_B16B16),
        (_, 9) => rev1(product("fclamp", s, s)),
        (B, 16) => rev1(indexed("fdot", S, H, Lane::Single)),
        (B, 32) => rev1(product("fdot", S, H)),
        (D, 24..=27) => rev1(indexed(
            if k & 1 == 0 { "bfmlslb" } else { "bfmlslt" },
            S,
            H,
            Lane::Wide,
        )),
        (D, 40 | 41) => rev1(product(
            if k & 1 == 0 { "bfmlslb" } else { "bfmlslt" },
            S,
            H,
        )),
        (B, 17 | 19) => fp8(indexed("fdot", H, B, Lane::Wide), FP8DOT2),
        (H, 17) => fp8(indexed("fdot", S, B, Lane::Single), FP8DOT4),
        (B, 33) => fp8(product("fdot", H, B), FP8DOT2),
        (H, 33) => fp8(product("fdot", S, B), FP8DOT4),
        (B | S, 20..=23) => fp8(
            indexed(if s == B { "fmlalb" } else { "fmlalt" }, H, B, Lane::Byte),
            FP8FMA,
        ),
        (S, 34 | 38) => fp8(
            product(if k == 34 { "fmlalb" } else { "fmlalt" }, H, B),
            FP8FMA,
        ),
        (_, 48..=51) => fp8(indexed(fused[s as usize], S, B, Lane::Byte), FP8FMA),
        (B, 34 | 38 | 42 | 46) => fp8(product(fused[((k - 34) / 4) as usize], S, B), FP8FMA),
        (B, 56) => product("fmmla", S, B).sve2().requires(F8F32MM),
        (H, 56) => product("fmmla", H, B).sve2().requires(F8F16MM),
        (S, 56) => product("fmmla", H, H)
            .sve2()
            .requires_ext(ext::SVE2P2 | ext::F16MM),
        (D, 56) => product("bfmmla", H, H).sve2().requires_ext(ext::SVE_B16MM),
        (B, 57) => product("fmmla", S, H)
            .sve2()
            .requires_ext(ext::SVE_F16F32MM),
        _ => return None,
    })
}

/// A normalized arithmetic, product, comparison, reduction or conversion
/// identity. The separate unary catalog owns the general unary groups.
/// Merging top conversions are available in both catalogs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Form(Op);

/// Kind of value supplied to `Form::assemble`. Register fields contain
/// architectural numbers rather than Varcha register IDs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Field {
    /// No operand in this position.
    End,
    /// A Z register number, 0–31. An indexed source takes its lane as a
    /// separate [`Field::Lane`] value.
    Z,
    /// First Z register of an even-aligned pair.
    Pair,
    /// A P register number, 0–15. A governing predicate accepts only P0–P7.
    Predicate,
    /// A V register number, 0–31, for a scalar floating-point view such as
    /// the destination of a reduction.
    Scalar,
    /// The low 128-bit SIMD view of the destination.
    Vector128,
    /// Index into a 128-bit segment. A lane can itself be a pair or group.
    Lane,
    /// A rotation in degrees: 0, 90, 180 or 270, or 90 and 270 only for
    /// FCADD.
    Degrees,
    /// An unsigned immediate, such as the FTMAD coefficient index 0–7.
    Unsigned,
    /// Exact IEEE-754 element bits, including the fixed positive zero.
    FloatBits,
}

/// Form metadata independent of streaming state, VL and actual operands.
/// See [super::info] for the register masks of an instruction.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Description {
    /// Canonical lowercase mnemonic, for example `"fmla"`.
    pub mnemonic: &'static str,
    /// Kind of each value in assembly order, [`Field::End`] after the last.
    pub fields: [Field; 5],
    /// Element width in bits of each operand. Zero for operands without an
    /// element view: governing predicates, lanes, rotations and unsigned
    /// immediates.
    pub element_bits: [u16; 5],
    /// Inactive-lane policy of the governing predicate, [`Policy::None`]
    /// without one.
    pub policy: Policy,
    /// Operand masks, indexed from the first value in assembly order.
    pub reads: u8,
    /// Operands written, indexed as [`Self::reads`].
    pub writes: u8,
    /// Zero if unindexed.
    pub lanes: u8,
    /// Uses the floating-point mode register for FP8 format or scaling.
    pub reads_fpmr: bool,
    /// Minimum `Profile::options` bits on the primary path, as in
    /// [`super::Info::options`].
    pub options: u64,
    /// Additional minimum `Profile::extensions` bits on the primary path.
    pub extensions: u64,
    /// Alternative SME gate in `Profile::options`, zero if absent. See
    /// [`super::Info::streaming_options`].
    pub streaming_options: u64,
    /// Minimum `Profile::extensions` bits on the SME path.
    pub streaming_extensions: u64,
}

/// All normalized keys. Only compare forms encode an operation in bit 4.
/// Restrict iteration to selector positions to avoid scanning register values.
pub fn forms() -> impl Iterator<Item = Form> {
    (0..4)
        .flat_map(|s| {
            let base = 0x6400_0000 | s << 22;
            let upper = [32, 40]
                .into_iter()
                .flat_map(move |k| (0..24).map(move |m| base | m << 16 | k << 10));
            let product = (0..64).map(move |k| base | 0x20_0000 | k << 10);
            let pred = (0..8).map(move |k| base | 0x120_0000 | k << 13);
            let arithmetic = [8, 12, 13, 14, 15, 32]
                .into_iter()
                .flat_map(move |k| (0..32).map(move |m| base | 0x100_0000 | m << 16 | k << 10));
            let compare = [
                0x0010_2010,
                0x0011_2010,
                0x4000,
                0x4010,
                0x6000,
                0x6010,
                0xc000,
                0xc010,
                0xe010,
            ]
            .into_iter()
            .map(move |w| base | 0x100_0000 | w);
            core::iter::once(base)
                .chain(upper)
                .chain(product)
                .chain(pred)
                .chain((0..8).map(move |k| base | 0x100_0000 | k << 10))
                .chain(arithmetic)
                .chain(compare)
        })
        .filter_map(Form::from_code)
}
impl Form {
    /// Resolve an exact form ID returned by [`Form::code`]. Returns None for
    /// other words, for words with operand fields set and for the unary
    /// forms that [`super::unary`] owns.
    pub fn from_code(code: u32) -> Option<Self> {
        if !matches!(code >> 24, 0x64 | 0x65)
            || code & 0xff20_e000 == 0x6500_a000
            || code & 0xff38_8000 == 0x6418_8000
        {
            return None;
        }
        let op = Op(code);
        op.form()?;
        Some(Self(op))
    }
    /// The form of a decoded or assembled instruction, including an
    /// unavailable one, or None when it is not in this catalog.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        Self::from_code(Op::of(i)?.code())
    }
    /// The general SVE identity, for [`Op::example`] and the SVE assembler.
    pub const fn op(self) -> Op {
        self.0
    }
    /// The form ID: the instruction word with every operand field clear.
    pub const fn code(self) -> u32 {
        self.0.code()
    }
    /// Metadata of this form: mnemonic, operand kinds and widths, policy,
    /// read and write masks and profile gates. See `SVE-FP.md`.
    pub fn describe(self) -> Description {
        let f = self.0.form().expect("checked SVE FP identity");
        let mut policy = Policy::None;
        let mut lanes = 0;
        let fields = f.args.map(|a| match a {
            End => Field::End,
            VecReg(..) | Indexed(..) => Field::Z,
            Pair(_) => Field::Pair,
            Pg(p, ..) => {
                policy = p;
                Field::Predicate
            }
            PredReg(..) => Field::Predicate,
            Scalar(..) => Field::Scalar,
            Vector128(_) => Field::Vector128,
            Index(lane) => {
                lanes = 1 + lane.decode(lane.mask()) as u8;
                Field::Lane
            }
            Rotation | ComplexRotation(_) => Field::Degrees,
            Float(..) => Field::FloatBits,
            UImm(..) => Field::Unsigned,
            _ => unreachable!(),
        });
        let element_bits = f.args.map(|a| match a {
            VecReg(s, _)
            | Indexed(s, _)
            | Pair(s)
            | PredReg(s, _)
            | Scalar(s, _)
            | Vector128(s)
            | Float(s, _) => bits(s),
            _ => 0,
        });
        Description {
            mnemonic: f.name,
            fields,
            element_bits,
            policy,
            reads: f.reads,
            writes: f.writes,
            lanes,
            reads_fpmr: f.feature & (FP8 | FP8DOT2 | FP8DOT4 | FP8FMA | F8F16MM | F8F32MM) != 0,
            options: f.feature,
            extensions: f.extensions,
            streaming_options: f.streaming_feature,
            streaming_extensions: f.streaming_extensions,
        }
    }
    /// Build using the numbers identified by [Field]. Repeat any tied register
    /// exactly. Indexed forms take the source and its lane as separate values.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        profile: Profile,
        ip: u64,
        values: &[u64],
    ) -> Result<Instruction<'static>> {
        let f = self.0.form().ok_or(Error::Unsupported)?;
        if values.len() != f.args.iter().take_while(|a| !matches!(a, End)).count() {
            return Err(Error::Operand);
        }
        let mut operands = [Operand::None; 5];
        for ((operand, a), &v) in operands.iter_mut().zip(f.args).zip(values) {
            *operand = match a {
                VecReg(..) | Indexed(..) | Pair(_) => {
                    z(u8::try_from(v).map_err(|_| Error::Operand)?)?
                }
                PredReg(..) | Pg(..) => p(u8::try_from(v).map_err(|_| Error::Operand)?)?,
                Scalar(..) | Vector128(_) if v < 32 => a.get((v as u32) << a.field().0),
                Scalar(..) | Vector128(_) => return Err(Error::Operand),
                _ => Imm(v),
            };
        }
        super::assemble(profile, ip, self.op(), &operands[..values.len()])
    }
}
