//! Arithmetic and permutations. Fields named here select the underlying
//! form only. The existing encoder supplies register and immediate bits.
use super::*;
use a64::simd::{FLOAT, INTEGER, LOGIC};

fn entry<const N: usize>(rows: &[[&str; N]], name: &str) -> Option<(u32, u32)> {
    let n = rows
        .iter()
        .flatten()
        .position(|&s| !s.is_empty() && s == name)?;
    Some(((n / N) as u32, (n % N) as u32))
}

fn same(name: &str, d: Shape) -> Option<u32> {
    let class = d.class();
    if let Some((u, size)) = entry(&LOGIC, name) {
        return Some(0x0e20_1c00 | d.q | (u << 29) | (size << 22));
    }
    if let Some((op, col)) = entry(&FLOAT, name) {
        let base = match d.size {
            1 => 0x0e40_0400,
            2 => 0x0e20_c400,
            3 => 0x0e60_c400,
            _ => return None,
        };
        return Some(base | class | ((col >> 1) << 29) | ((col & 1) << 23) | (op << 11));
    }
    let (op, u) = entry(&INTEGER, name)?;
    Some(0x0e20_0400 | class | (u << 29) | (d.size << 22) | (op << 11))
}

fn permutation(name: &str, d: Shape) -> Option<u32> {
    let base = match name {
        "uzp1" => 0x0e00_1800,
        "trn1" => 0x0e00_2800,
        "zip1" => 0x0e00_3800,
        "uzp2" => 0x0e00_5800,
        "trn2" => 0x0e00_6800,
        "zip2" => 0x0e00_7800,
        "ext" => return Some(0x2e00_0000 | d.q),
        "tbl" => return Some(0x0e00_0000 | d.q),
        "tbx" => return Some(0x0e00_1000 | d.q),
        _ => return None,
    };
    Some(base | d.q | (d.size << 22))
}

pub(super) fn shift(name: &str, s: Shape) -> Option<u32> {
    let (op, u) = match name {
        "sshr" => (0, 0),
        "ushr" => (0, 1),
        "ssra" => (2, 0),
        "usra" => (2, 1),
        "srshr" => (4, 0),
        "urshr" => (4, 1),
        "srsra" => (6, 0),
        "ursra" => (6, 1),
        "sri" => (8, 1),
        "shl" => (10, 0),
        "sli" => (10, 1),
        "sqshlu" => (12, 1),
        "sqshl" => (14, 0),
        "uqshl" => (14, 1),
        "shrn" | "shrn2" => (16, 0),
        "sqshrun" | "sqshrun2" => (16, 1),
        "rshrn" | "rshrn2" => (17, 0),
        "sqrshrun" | "sqrshrun2" => (17, 1),
        "sqshrn" | "sqshrn2" => (18, 0),
        "uqshrn" | "uqshrn2" => (18, 1),
        "sqrshrn" | "sqrshrn2" => (19, 0),
        "uqrshrn" | "uqrshrn2" => (19, 1),
        "sshll" | "sshll2" => (20, 0),
        "ushll" | "ushll2" => (20, 1),
        "scvtf" => (28, 0),
        "ucvtf" => (28, 1),
        "fcvtzs" => (31, 0),
        "fcvtzu" => (31, 1),
        _ => return None,
    };
    Some(0x0f00_0400 | s.class() | (u << 29) | (8 << (16 + s.size)) | (op << 11))
}

fn reduce(name: &str, n: Shape) -> Option<u32> {
    let base = match name {
        "saddlv" => 0x0e30_3800,
        "uaddlv" => 0x2e30_3800,
        "smaxv" => 0x0e30_a800,
        "umaxv" => 0x2e30_a800,
        "sminv" => 0x0e31_a800,
        "uminv" => 0x2e31_a800,
        "addv" => 0x0e31_b800,
        "addp" => return Some(0x5ef1_b800),
        "fmaxnmv" | "fminnmv" | "fmaxv" | "fminv" | "fmaxnmp" | "fminnmp" | "fmaxp" | "fminp"
        | "faddp" => {
            let pair = name.ends_with('p');
            let class = if pair { 0x5000_0000 } else { n.q };
            let op = if name == "faddp" {
                13
            } else if name.contains("nm") {
                12
            } else {
                15
            };
            let ty = match n.size {
                1 => 0,
                2 => 0x2000_0000,
                3 => 0x2040_0000,
                _ => return None,
            };
            return Some(
                0x0e30_0800 | class | ty | (u32::from(name.starts_with("fmin")) << 23) | (op << 12),
            );
        }
        _ => return None,
    };
    Some(base | n.q | (n.size << 22))
}

fn unary(name: &str, d: Shape, n: Shape) -> Option<u32> {
    let base = match name {
        "rev64" => 0x0e20_0800,
        "rev32" => 0x2e20_0800,
        "rev16" => 0x0e20_1800,
        "saddlp" | "uaddlp" | "sadalp" | "uadalp" => {
            return Some(
                0x0e20_2800
                    | n.q
                    | (n.size << 22)
                    | (u32::from(name.starts_with('u')) << 29)
                    | (u32::from(name.ends_with("alp")) << 14),
            );
        }
        "suqadd" => 0x0e20_3800,
        "usqadd" => 0x2e20_3800,
        "cls" => 0x0e20_4800,
        "clz" => 0x2e20_4800,
        "cnt" => 0x0e20_5800,
        "not" => 0x2e20_5800,
        "rbit" => return Some(0x2e60_5800 | d.q),
        "sqabs" => 0x0e20_7800,
        "sqneg" => 0x2e20_7800,
        "cmgt" => 0x0e20_8800,
        "cmge" => 0x2e20_8800,
        "cmeq" => 0x0e20_9800,
        "cmle" => 0x2e20_9800,
        "cmlt" => 0x0e20_a800,
        "abs" => 0x0e20_b800,
        "neg" => 0x2e20_b800,
        "xtn" | "xtn2" => 0x0e21_2800,
        "sqxtun" | "sqxtun2" => 0x2e21_2800,
        "sqxtn" | "sqxtn2" => 0x0e21_4800,
        "uqxtn" | "uqxtn2" => 0x2e21_4800,
        "shll" | "shll2" => return Some(0x2e21_3800 | n.q | (n.size << 22)),
        "urecpe" => 0x0e21_c800,
        "ursqrte" => 0x2e21_c800,
        _ => return None,
    };
    Some(base | d.class() | (d.size << 22))
}

fn fp(name: &str, d: Shape) -> Option<u32> {
    let layout = match d.size {
        1 => 0x0e78_0800,
        2 => 0x0e20_0800,
        3 => 0x0e60_0800,
        _ => return None,
    };
    // Op, U, bit 23. The half form differs only in its layout.
    let (op, u, high) = match name {
        "fcmgt" => (12, 0, 1),
        "fcmge" => (12, 1, 1),
        "fcmeq" => (13, 0, 1),
        "fcmle" => (13, 1, 1),
        "fcmlt" => (14, 0, 1),
        "fabs" => (15, 0, 1),
        "fneg" => (15, 1, 1),
        "frintn" => (24, 0, 0),
        "frinta" => (24, 1, 0),
        "frintp" => (24, 0, 1),
        "frintm" => (25, 0, 0),
        "frintx" => (25, 1, 0),
        "frintz" => (25, 0, 1),
        "frinti" => (25, 1, 1),
        "fcvtns" => (26, 0, 0),
        "fcvtnu" => (26, 1, 0),
        "fcvtps" => (26, 0, 1),
        "fcvtpu" => (26, 1, 1),
        "fcvtms" => (27, 0, 0),
        "fcvtmu" => (27, 1, 0),
        "fcvtzs" => (27, 0, 1),
        "fcvtzu" => (27, 1, 1),
        "fcvtas" => (28, 0, 0),
        "fcvtau" => (28, 1, 0),
        "scvtf" => (29, 0, 0),
        "ucvtf" => (29, 1, 0),
        "frecpe" => (29, 0, 1),
        "frsqrte" => (29, 1, 1),
        "frecpx" => (31, 0, 1),
        "fsqrt" => (31, 1, 1),
        _ => return None,
    };
    Some(layout | d.class() | (u << 29) | (high << 23) | (op << 12))
}

// The selector accepts base-only addresses. A post-index change to a base
// register always requires an explicit instruction form.
pub(in crate::select) fn structure(name: &str, d: Shape, args: &[Operand<'_>]) -> Option<u32> {
    let count = ["ld1r", "ld2r", "ld3r", "ld4r"]
        .iter()
        .position(|&x| x == name);
    let list = |k: u32| ((k & 1) << 21) | ((k & 2) << 12);
    if let Some(k) = count {
        return Some(0x0d40_c000 | d.q | list(k as u32) | (d.size << 10));
    }
    let op = ["st1", "st2", "st3", "st4", "ld1", "ld2", "ld3", "ld4"]
        .iter()
        .position(|&x| x == name)?;
    let load = ((op as u32 >> 2) & 1) << 22;
    let k = op as u32 & 3;
    if args.len() == 4 {
        let scale = [0, 0x4000, 0x8000, 0x8400].get(d.size as usize)?;
        return Some(0x0d00_0000 | load | list(k) | scale);
    }
    let mode = match (k, args[1]) {
        (0, Imm(1)) => 7,
        (0, Imm(2)) => 10,
        (0, Imm(3)) => 6,
        (0, Imm(4)) => 2,
        (1, _) => 8,
        (2, _) => 4,
        (3, _) => 0,
        _ => return None,
    };
    Some(0x0c00_0000 | d.q | load | (mode << 12) | (d.size << 10))
}

fn convert(name: &str, d: Shape, n: Shape) -> Option<u32> {
    let fp_size = |s: Shape| match s.size {
        1 => Some(0),
        2 => Some(0x400000),
        _ => None,
    };
    match name {
        "fcvtn" | "fcvtn2" => Some(0x0e21_6800 | d.q | fp_size(d)?),
        "fcvtxn" | "fcvtxn2" => Some(0x2e61_6800 | d.class()),
        "fcvtl" | "fcvtl2" => Some(0x0e21_7800 | n.q | fp_size(n)?),
        "bfcvtn" | "bfcvtn2" => Some(0x0ea1_6800 | d.q),
        "frint32z" | "frint64z" | "frint32x" | "frint64x" if d.size >= 2 => Some(
            0x0e21_e800
                | d.q
                | ((d.size & 1) << 22)
                | (u32::from(name.ends_with('x')) << 29)
                | (u32::from(name.contains("64")) << 12),
        ),
        _ => None,
    }
}

pub(super) fn code(name: &str, args: &[Operand<'_>], d: Shape) -> Option<u32> {
    let n = view(args[1]).map(Shape::new);
    if let [_, Imm(_), Mem(_), ..] = args {
        return structure(name, d, args);
    }
    let n = n?;
    if let Some(op) = permutation(name, d) {
        return Some(op);
    }
    if let [_, _, m @ Reg(_)] = args {
        return same(name, d)
            .or_else(|| products::extra(name, d))
            .or_else(|| products::widen(name, d, n, Shape::new(view(*m)?)));
    }
    if let [_, _, Reg(_), Imm(_), ..] = args {
        return products::element(name, d, n, args.len());
    }
    if let [_, _, Imm(_)] = args {
        let s = if matches!(name, "sshll" | "sshll2" | "ushll" | "ushll2") {
            n
        } else {
            d
        };
        if let Some(op) = shift(name, s) {
            return Some(op);
        }
    }
    if args.len() == 2
        && let Some(op) = reduce(name, n)
    {
        return Some(op);
    }
    unary(name, d, n)
        .or_else(|| convert(name, d, n))
        .or_else(|| fp(name, d))
}

// These lookups compute only a candidate, without assembling any operand.
// A 32-bit element covers every precision branch in the name tables.
pub(super) fn known(name: &str) -> bool {
    let v = Shape::new(V4S);
    matches!(
        name,
        "ld1"
            | "ld2"
            | "ld3"
            | "ld4"
            | "st1"
            | "st2"
            | "st3"
            | "st4"
            | "ld1r"
            | "ld2r"
            | "ld3r"
            | "ld4r"
    ) || same(name, v).is_some()
        || permutation(name, v).is_some()
        || shift(name, v).is_some()
        || reduce(name, v).is_some()
        || unary(name, v, v).is_some()
        || convert(name, v, v).is_some()
        || fp(name, v).is_some()
        || products::extra(name, v).is_some()
        || products::widen(name, v, v, v).is_some()
        || products::element(name, v, v, 4).is_some()
}
