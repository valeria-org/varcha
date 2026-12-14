//! Arithmetic on ZA single-, double- and quad-vector groups.
//! Subclasses distinguish a single vector, an unaligned group plus a
//! vector, two aligned groups and a group times an indexed element.
use super::*;
use fields::group;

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
        let limit = if vgx == 0 { 16 } else { 8 };
        let off = Number(Field(limit / u32::from(slices) - 1), slices);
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
        6 => product(["fmla", "fmls", "add", "sub"][(op >> 3) as usize], d, d, 1),
        7 if both => {
            let rm = w & 0x1e0000;
            if rm == 0x40000 && op < 16 {
                let n = 2 * usize::from(wide) + (op >> 3) as usize;
                product(["fadd", "fsub", "bfadd", "bfsub"][n], H, H, 1)
            } else if rm == 0 {
                product(["fadd", "fsub", "add", "sub"][(op >> 3) as usize], d, d, 1)
            } else {
                return None;
            }
        }
        7 if op < 16 => {
            let n = 2 * usize::from(wide) + (op >> 3) as usize;
            product(["fmla", "fmls", "bfmla", "bfmls"][n], H, H, 1)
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
    let f = p.build(vgx, left, right, End);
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
                product(["fmla", "fmls", "bfmla", "bfmls"][n], H, H, 1),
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
