//! Arithmetic on ZA single-, double- and quad-vector groups.
//! Subclasses distinguish a single vector, an unaligned group plus a
//! vector, two aligned groups and a group times an indexed element.
//!
//! Use [forms] for discovery or [Arithmetic::select] with the accumulator
//! width, source width, VGx and [Shape]. The canonical operand list starts
//! with W8–W11 and the first ZA offset, then one Z register per source
//! (the first of each group) and a lane for [Shape::Indexed].
use super::*;
use fields::group;

/// Arrangement of the vector sources contributing to ZA.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Shape {
    /// One aligned group.
    Unary,
    /// A single register or wrapping group, followed by one of Z0–Z15.
    Vector,
    /// Two aligned groups of equal size.
    Group,
    /// A single register or aligned group, followed by Z0–Z15 and a lane.
    Indexed,
}

/// One checked ZA arithmetic arrangement. The widths in bits refer to
/// the accumulator and the source elements, including on dot products.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Arithmetic {
    op: Op,
    name: &'static str,
    shape: Shape,
    za: u8,
    src: u8,
    slices: u8,
    vgx: u8,
    left: u8,
    aligned: bool,
    right: u8,
    lanes: u8,
}

/// Enumerate the normalized forms, excluding the unrelated grouped Z
/// operations in the same opcode space. Order is not part of the identity.
pub fn forms() -> impl Iterator<Item = Arithmetic> {
    [Shape::Unary, Shape::Vector, Shape::Group, Shape::Indexed]
        .into_iter()
        .flat_map(variants)
}

// Vary only the selector bits. Widths, register groups, legal combinations
// and operand fields come from the same recipe as the ordinary decoder.
fn variants(shape: Shape) -> impl Iterator<Item = Arithmetic> {
    // Bits 22, 18 and 16 select the unary width, family and group count.
    // In the binary classes alignment bits can select FP8 arrangements.
    // Indexed single-source forms reuse bit 15 as part of the lane.
    let runs: &[(u32, u32)] = match shape {
        Shape::Unary => &[(0xc1a0_1c00, 0x0045_0018)],
        Shape::Vector => &[(0xc120_0000, 0x0050_1c1e)],
        Shape::Group => &[(0xc1a0_0000, 0x0041_1c3c)],
        Shape::Indexed => &[
            (0xc100_0000, 0x00c0_101c),
            (0xc110_0000, 0x00c0_1838),
            (0xc110_8000, 0x00c0_1878),
        ],
    };
    runs.iter().flat_map(move |&(base, mask)| {
        // Ascending subsets of the disjoint selector runs.
        core::iter::successors(Some(0u32), move |&n| {
            (n != mask).then_some(n.wrapping_sub(mask) & mask)
        })
        .filter_map(move |n| Arithmetic::from_code(base | n))
        .filter(move |f| f.shape == shape)
    })
}

impl Arithmetic {
    /// Select by canonical mnemonic (case insensitive), ZA and source
    /// element widths, explicit VGx (zero when absent), and source shape.
    pub fn select(
        name: &str,
        za_bits: u16,
        source_bits: u16,
        vgx: u8,
        shape: Shape,
    ) -> Option<Self> {
        variants(shape).find(|f| {
            f.vgx == vgx
                && f.za_bits() == za_bits
                && f.source_bits() == source_bits
                && f.name.eq_ignore_ascii_case(name)
        })
    }

    /// Only canonical IDs with all writable operand bits cleared qualify.
    pub fn from_code(code: u32) -> Option<Self> {
        if code >> 24 != 0xc1 {
            return None;
        }
        let op = Op::from_code(code);
        let f = op.form()?;
        let Kind::Array {
            size, count, vgx, ..
        } = f.kind
        else {
            return None;
        };
        let [
            W(13, 8),
            Number(..),
            Vect {
                size: src,
                mask,
                count: left,
                ..
            },
            rhs,
            lane,
        ] = f.args
        else {
            return None;
        };
        let (shape, right, lanes) = match (rhs, lane) {
            (End, End) => (Shape::Unary, 0, 0),
            (Vect { count: 1, .. }, End) => (Shape::Vector, 1, 0),
            (Vect { count, .. }, End) => (Shape::Group, count, 0),
            (Vect { count: 1, .. }, Number(field, 1)) => {
                (Shape::Indexed, 1, 1 << field.0.count_ones())
            }
            _ => return None,
        };
        Some(Self {
            op,
            name: f.name,
            shape,
            za: size,
            src,
            slices: count,
            vgx,
            left,
            aligned: mask != 31,
            right,
            lanes,
        })
    }

    /// Recover the form of a decoded or assembled instruction, even when disabled.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        Self::from_code(Op::of(i)?.code())
    }

    /// The SME identity of this form.
    pub const fn op(self) -> Op {
        self.op
    }
    /// The form ID: the instruction word with every operand field clear.
    pub const fn code(self) -> u32 {
        self.op.code()
    }
    /// Canonical lowercase mnemonic, for example `"fmla"`.
    pub const fn mnemonic(self) -> &'static str {
        self.name
    }
    /// Arrangement of the vector sources.
    pub const fn shape(self) -> Shape {
        self.shape
    }
    /// Element width of the ZA accumulator in bits.
    pub fn za_bits(self) -> u16 {
        bits(self.za)
    }
    /// Element width of the source vectors in bits.
    pub fn source_bits(self) -> u16 {
        bits(self.src)
    }
    /// The VGx qualifier, or zero when absent. On FVDOTB/T, VGx4 uses
    /// a pair of source registers. Use [Self::left_count] for that count.
    pub const fn vgx(self) -> u8 {
        self.vgx
    }
    /// Number of ZA slices in each offset range, also the offset step.
    pub const fn slices(self) -> u8 {
        self.slices
    }
    /// Number of Z registers in the first source group, 1, 2 or 4.
    pub const fn left_count(self) -> u8 {
        self.left
    }
    /// Whether the first Z number must be a multiple of [Self::left_count].
    pub const fn left_aligned(self) -> bool {
        self.aligned
    }
    /// Zero for unary forms. A group on the right always requires alignment.
    pub const fn right_count(self) -> u8 {
        self.right
    }
    /// Legal index count for the last source. Zero for non-indexed forms.
    pub const fn lanes(self) -> u8 {
        self.lanes
    }

    /// Zero-field template (W8, first offset zero, Z0 sources) on the
    /// primary feature route. ZA and streaming state are checked separately.
    pub fn example(self) -> Result<Instruction<'static>> {
        self.op.template()
    }

    /// Construct with canonical operands as in [super::assemble].
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        args: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        super::assemble(p, ip, self.op, args)
    }
}

#[derive(Clone, Copy)]
struct Product {
    name: &'static str,
    za: u8,
    src: u8,
    slices: u8,
}
fn product(name: &'static str, za: u8, src: u8, slices: u8) -> Product {
    Product {
        name,
        za,
        src,
        slices,
    }
}
impl Product {
    fn build(self, vgx: u8, left: Arg, right: Arg, lane: Arg) -> Form {
        let Self {
            name,
            za,
            src,
            slices,
        } = self;
        let fp8 = src == B && name.starts_with('f');
        let feature = SME2
            | match za {
                _ if fp8 => 0,
                H if name.starts_with('b') => SME_B16B16,
                H => SME_F16F16,
                D if name.starts_with('f') => SME_F64F64,
                D => SME_I16I64,
                _ => 0,
            };
        let limit: u32 = if vgx == 0 { 16 } else { 8 };
        // `slices` is always 1, 2, or 4, so `slices >> 1` is log2(slices).
        let off = Number(Field((limit >> (slices >> 1)) - 1), slices);
        let args = [W(13, 8), off, left, right, lane];
        let reads = if matches!(right, End) { 5 } else { 13 };
        let extension = match (fp8, za) {
            (true, H) => ext::SME_F8F16,
            (true, S) => ext::SME_F8F32,
            _ => 0,
        };
        form(name, feature, args, reads, 0)
            .requiring(extension)
            .shape(
                Kind::Array {
                    at: 0,
                    size: za,
                    count: slices,
                    vgx,
                    read: true,
                    write: true,
                },
                BOTH,
            )
    }
}

pub(super) fn lookup(w: u32) -> Option<Form> {
    if w & 0x20_0000 == 0 {
        return indexed(w);
    }
    if w & 0x8000 != 0 {
        return None;
    }
    if let Some(f) = fp8_vectors(w) {
        return Some(f);
    }
    let wide = w & 0x40_0000 != 0;
    let both = w & 0x80_0000 != 0;
    let class = (w >> 10) & 7;
    let d = if wide { D } else { S };
    let op = w & 0x18;
    let single = class == 1 || class == 3;
    let unary = class == 7 && both;
    let group_bit = if both { 0x10000 } else { 0x10_0000 };
    let vgx = if single {
        if w & 0x90_0000 != 0 {
            return None;
        }
        0
    } else if w & group_bit == 0 {
        2
    } else {
        4
    };
    let p = match class {
        0 | 1 => {
            let name = quad(w & 0x1c, !wide, !single && !both)?;
            product(name, d, if wide { H } else { B }, 4)
        }
        2 | 3 => double(op, wide),
        4 => match (wide, op, both) {
            (false, 0, _) => product("fdot", S, H, 1),
            (false, 16, _) => product("bfdot", S, H, 1),
            (true, 8, true) => product("bfmla", H, H, 1),
            (true, 24, true) => product("bfmls", H, H, 1),
            (false, 8, true) => product("fmla", H, H, 1),
            (false, 24, true) => product("fmls", H, H, 1),
            _ => return None,
        },
        5 => match (wide, op) {
            (false, 0) => product("sdot", S, B, 1),
            (false, 8) => product("usdot", S, B, 1),
            (false, 16) => product("udot", S, B, 1),
            (false, 24) if !both => product("sudot", S, B, 1),
            (true, 0) => product("sdot", D, H, 1),
            (true, 8) => product("sdot", S, H, 1),
            (true, 16) => product("udot", D, H, 1),
            (true, 24) => product("udot", S, H, 1),
            _ => return None,
        },
        6 => product(
            (&["fmla", "fmls", "add", "sub"])[(op >> 3) as usize],
            d,
            d,
            1,
        ),
        7 if both => {
            let rm = w & 0x1e0000;
            if rm == 0x40000 && op < 16 {
                let n = 2 * usize::from(wide) + (op >> 3) as usize;
                product((&["fadd", "fsub", "bfadd", "bfsub"])[n], H, H, 1)
            } else if rm == 0 {
                product(
                    (&["fadd", "fsub", "add", "sub"])[(op >> 3) as usize],
                    d,
                    d,
                    1,
                )
            } else {
                return None;
            }
        }
        7 if op < 16 => {
            let n = 2 * usize::from(wide) + (op >> 3) as usize;
            product((&["fmla", "fmls", "bfmla", "bfmls"])[n], H, H, 1)
        }
        _ => return None,
    };
    let left = group(p.src, 5, vgx.max(1), if both { 32 - vgx } else { 31 });
    let right = if unary {
        End
    } else if both {
        group(p.src, 16, vgx, 32 - vgx)
    } else {
        group(p.src, 16, 1, 15)
    };
    let mut f = p.build(vgx, left, right, End);
    // FADD/FSUB on half-precision ZA groups also accumulate FP8
    // results. Other half-precision arithmetic keeps its original gate.
    if unary && p.za == H && !wide {
        f.alternative = Alternative::F8F16;
    }
    // Some combinations leave a reserved low offset bit or alignment bit.
    let operands =
        0x3e0 | (if both && !unary { 0x1e_0000 } else { 0 }) | if p.slices == 4 { 3 } else { 7 };
    (w & operands & !f.mask() == 0).then_some(f)
}

fn quad(op: u32, mixed: bool, reverse: bool) -> Option<&'static str> {
    Some(match op {
        0 => "smlall",
        8 => "smlsll",
        16 => "umlall",
        24 => "umlsll",
        4 if mixed => "usmlall",
        20 if mixed && reverse => "sumlall",
        _ => return None,
    })
}
fn double(op: u32, integer: bool) -> Product {
    let names = if integer {
        ["smlal", "smlsl", "umlal", "umlsl"]
    } else {
        ["fmlal", "fmlsl", "bfmlal", "bfmlsl"]
    };
    product(names[(op >> 3) as usize], S, H, 2)
}

// FP8 uses former alignment bits in the integer and halfword layouts
// as selectors. Match the fixed bits after subtracting the *actual* source
// masks, including the short offset of a quad result.
fn fp8_vectors(w: u32) -> Option<Form> {
    let both = w & (1 << 23) != 0;
    let class = w & 0x1c00;
    let (base, count, p) = if both {
        let count = if w & 0x10000 == 0 { 2 } else { 4 };
        let (key, p) = match class {
            0 => (0x20, product("fmlall", S, B, 4)),
            0x800 => (0x820, product("fmlal", H, B, 2)),
            0x1000 if w & 0x10 == 0 => (0x1020, product("fdot", H, B, 1)),
            0x1000 => (0x1030, product("fdot", S, B, 1)),
            _ => return None,
        };
        (0xc1a0_0000 | (w & 0x10000) | key, count, p)
    } else {
        let (key, p) = match class {
            0 => (2, product("fmlall", S, B, 4)),
            0x400 => (0x400, product("fmlall", S, B, 4)),
            0x800 => (0x804, product("fmlal", H, B, 2)),
            0xc00 => (0xc00, product("fmlal", H, B, 2)),
            0x1000 if w & 0x10 == 0 => (0x1008, product("fdot", H, B, 1)),
            0x1000 => (0x1018, product("fdot", S, B, 1)),
            _ => return None,
        };
        let count = if class & 0x400 != 0 {
            0
        } else if w & 0x10_0000 == 0 {
            2
        } else {
            4
        };
        let base = if count == 2 { 0xc120_0000 } else { 0xc130_0000 };
        (base | key, count, p)
    };
    let left = group(B, 5, count.max(1), if both { 32 - count } else { 31 });
    let right = if both {
        group(B, 16, count, 32 - count)
    } else {
        group(B, 16, 1, 15)
    };
    let f = p.build(count, left, right, End);
    (w & !f.mask() == base).then_some(f)
}

fn fp8_index(w: u32) -> Option<Form> {
    // The FMLAL[L] lane can span up to three runs in the encoding.
    // FDOT and FVDOT index pairs for ZA.H or quads for ZA.S.
    let (base, count, p, lane) = match (w >> 20 & 0xf, w & 0x9000, w & 0x70) {
        (4, _, _) => (0xc140_0000, 0, product("fmlall", S, B, 4), 0x9c00),
        (12, _, _) => (0xc1c0_0000, 0, product("fmlal", H, B, 2), 0x8c08),
        (5, 0, _) => (0xc150_0038, 2, product("fdot", S, B, 1), 0xc00),
        (9, 0, _) => (0xc190_0020, 2, product("fmlall", S, B, 4), 0xc06),
        (9, 0x1000, _) => (0xc190_1030, 2, product("fmlal", H, B, 2), 0xc0c),
        (13, 0, 0 | 0x40) => (0xc1d0_0800, 2, product("fvdotb", S, B, 1), 0x408),
        (13, 0, 0x10 | 0x50) => (0xc1d0_0810, 2, product("fvdott", S, B, 1), 0x408),
        (13, 0, _) => (0xc1d0_0020, 2, product("fdot", H, B, 1), 0xc08),
        (13, 0x1000, _) => (0xc1d0_1020, 2, product("fvdot", H, B, 1), 0xc08),
        (1, 0x8000, _) => (0xc110_8040, 4, product("fmlall", S, B, 4), 0xc06),
        (1, 0x9000, _) => (0xc110_9040, 4, product("fdot", H, B, 1), 0xc08),
        (5, 0x8000, _) => (0xc150_8008, 4, product("fdot", S, B, 1), 0xc00),
        (9, 0x9000, _) => (0xc190_9020, 4, product("fmlal", H, B, 2), 0xc0c),
        _ => return None,
    };
    let left = group(B, 5, count.max(1), 32 - count.max(1));
    // Vertical bottom/top dots consume a pair of source registers, but
    // select four ZA vector groups for the single-precision result.
    let vgx = if matches!(p.name, "fvdotb" | "fvdott") {
        4
    } else {
        count
    };
    let f = p.build(vgx, left, group(B, 16, 1, 15), Number(Field(lane), 1));
    (w & !f.mask() == base).then_some(f)
}

fn indexed(w: u32) -> Option<Form> {
    if let Some(f) = fp8_index(w) {
        return Some(f);
    }
    let count = if w & 0x10_0000 == 0 {
        0
    } else if w & 0x8000 == 0 {
        2
    } else {
        4
    };
    let size = (w >> 22 & 3) as u8;
    let op = w & 0x38;
    let high = w & 0x1000 != 0;
    let (p, lane) = match (size, count, high) {
        (B, 0, _) | (S, 0, false) => {
            let name = quad(w & 0x1c, size == B, true)?;
            if size == B {
                (product(name, S, B, 4), 0x9c00)
            } else {
                (product(name, D, H, 4), 0x8c00)
            }
        }
        (B | S, 2 | 4, false) => {
            let name = match op {
                32 if size == B => "usmlall",
                48 if size == B => "sumlall",
                _ if op < 32 => quad(op, false, false)?,
                _ => return None,
            };
            if size == B {
                (product(name, S, B, 4), 0xc06)
            } else {
                (product(name, D, H, 4), 0x406)
            }
        }
        (S | D, _, true) => (
            double(op & 0x18, size == D),
            if count == 0 { 0x8c00 } else { 0xc04 },
        ),
        (B, 2 | 4, true) => {
            let n = (op >> 4) as usize;
            (
                product((&["fmla", "fmls", "bfmla", "bfmls"])[n], H, H, 1),
                0xc08,
            )
        }
        (D, 2 | 4, false) => {
            let (name, s) = match op {
                0 if w & 0x800 == 0 => ("fmla", D),
                16 if w & 0x800 == 0 => ("fmls", D),
                8 if w & 0x800 == 0 => ("sdot", H),
                24 if w & 0x800 == 0 => ("udot", H),
                8 if count == 4 => ("svdot", H),
                24 if count == 4 => ("uvdot", H),
                _ => return None,
            };
            (product(name, D, s, 1), 0x400)
        }
        (H, 2 | 4, _) => {
            let (name, s) = match (high, op) {
                (false, 0) => ("fmla", S),
                (false, 16) => ("fmls", S),
                (false, 8) if count == 2 => ("fvdot", H),
                (false, 24) if count == 2 => ("bfvdot", H),
                (false, 32) => ("svdot", if count == 2 { H } else { B }),
                (false, 48) => ("uvdot", if count == 2 { H } else { B }),
                (false, 40) if count == 4 => ("usvdot", B),
                (false, 56) if count == 4 => ("suvdot", B),
                (true, 0) => ("sdot", H),
                (true, 8) => ("fdot", H),
                (true, 16) => ("udot", H),
                (true, 24) => ("bfdot", H),
                (true, 32) => ("sdot", B),
                (true, 40) => ("usdot", B),
                (true, 48) => ("udot", B),
                (true, 56) => ("sudot", B),
                _ => return None,
            };
            (product(name, S, s, 1), 0xc00)
        }
        _ => return None,
    };
    let left = group(p.src, 5, count.max(1), 32 - count.max(1));
    let f = p.build(count, left, group(p.src, 16, 1, 15), Number(Field(lane), 1));
    let reserved = if p.slices == 2 && count != 0 {
        0x20
    } else if p.slices == 4 && size == S && count != 0 {
        0x800
    } else {
        0
    };
    (w & reserved == 0 && (count != 4 || w & 0x40 == 0)).then_some(f)
}
