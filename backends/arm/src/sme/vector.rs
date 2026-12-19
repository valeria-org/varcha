//! SME2 operations with explicit Z groups and no implicit ZA.
use super::*;
use fields::{Address as Addr, Pred::*, group, vec};

pub(super) fn memory(w: u32) -> Option<Form> {
    let count = if w & 0x8000 == 0 { 2 } else { 4 };
    let size = (w >> 13 & 3) as u8;
    let store = w & 0x20_0000 != 0;
    let strided = w & 0x1000000 != 0;
    let hint = if strided { 8 } else { 1 };
    let name = match (store, w & hint != 0) {
        (false, false) => ["ld1b", "ld1h", "ld1w", "ld1d"],
        (true, false) => ["st1b", "st1h", "st1w", "st1d"],
        (false, true) => ["ldnt1b", "ldnt1h", "ldnt1w", "ldnt1d"],
        (true, true) => ["stnt1b", "stnt1h", "stnt1w", "stnt1d"],
    };
    let addr = if w & 0x40_0000 != 0 {
        if w & 0x10_0000 != 0 {
            return None;
        }
        Addr::Scaled(size, count)
    } else {
        Addr::Index(size, count)
    };
    let list = if strided {
        let stride = 16 / count;
        if w & 7 >= u32::from(stride) {
            return None;
        }
        Vect {
            size,
            bank: fields::Bank::Direct,
            at: 0,
            mask: 16 | (stride - 1),
            count,
            stride,
        }
    } else {
        if count == 4 && w & 2 != 0 {
            return None;
        }
        list(size, 0, count)
    };
    let mut f = form(
        name[size as usize],
        SME2,
        [
            list,
            P(10, if store { Counter } else { CounterZero }),
            Address(addr),
            End,
            End,
        ],
        if store { 3 } else { 6 },
        if store { 4 } else { 1 },
    );
    // Only contiguous multi-vector transfers (0xa0) are shared with SVE2.1.
    if !strided {
        f.alternative = Alternative::Sve2p1;
    }
    Some(f)
}

fn list(size: u8, at: u8, count: u8) -> Arg {
    group(size, at, count, 32 - count)
}

pub(super) fn lookup(w: u32) -> Option<Form> {
    if w & 0x20_8000 != 0x20_8000 {
        return None;
    }
    let size = (w >> 22 & 3) as u8;
    let count = if w & 0x10000 == 0 { 2 } else { 4 };
    let (base, f) = match w & 0xfc00 {
        0x8000..=0x9c00 => (
            0x8000,
            form(
                "sel",
                SME2,
                [
                    list(size, 0, count),
                    P(10, Counter),
                    list(size, 5, count),
                    list(size, 16, count),
                    End,
                ],
                14,
                1,
            ),
        ),
        0xa000..=0xbc00 => return destructive(w, size),
        0xc000..=0xcc00 => {
            let count = if w & 0x800 == 0 { 2 } else { 4 };
            let (name, s, feature) = match w & 0x401 {
                0 if size == B => ("bfclamp", H, SME2 | SVE_B16B16),
                0 => ("fclamp", size, SME2),
                0x400 => ("sclamp", size, SME2),
                0x401 => ("uclamp", size, SME2),
                _ => return None,
            };
            (
                w & 0xfc01,
                form(
                    name,
                    feature,
                    [list(s, 0, count), vec(s, 5), vec(s, 16), End, End],
                    7,
                    1,
                ),
            )
        }
        0xd000 | 0xd400 if w & 0x400 == 0 || size == B => {
            let s = if w & 0x400 != 0 { Q } else { size };
            (
                w & 0xfc01,
                form(
                    if w & 1 == 0 { "zip" } else { "uzp" },
                    SME2,
                    [list(s, 0, 2), vec(s, 5), vec(s, 16), End, End],
                    6,
                    1,
                ),
            )
        }
        0xd400..=0xdc00 => return shift(w, size),
        0xe000 => return unary(w, size),
        0xe400 | 0xe800 => {
            let (name, s, feature, extensions) = if size == B {
                ("bfmul", H, SME2 | SVE_BFSCALE, 0)
            } else {
                ("fmul", size, SME2, ext::SME2P2)
            };
            let rhs = if w & 0x800 != 0 {
                group(s, 17, 1, 15)
            } else {
                list(s, 16, count)
            };
            (
                w & 0xfc00,
                form(
                    name,
                    feature,
                    [list(s, 0, count), list(s, 5, count), rhs, End, End],
                    6,
                    1,
                )
                .requiring(extensions),
            )
        }
        0xf400 | 0xfc00 => return lookup::halfword(w),
        _ => return None,
    };
    let fixed = 0xc120_0000
        | (u32::from(size) << 22)
        | base
        | if base == 0x8000 || base >= 0xe400 {
            w & 0x10000
        } else {
            0
        };
    (w & !f.mask() == fixed).then_some(f)
}

fn destructive(w: u32, size: u8) -> Option<Form> {
    let count = if w & 0x800 == 0 { 2 } else { 4 };
    let many = w & 0x1000 != 0;
    let bf = size == B;
    let (name, s, ext) = match w & 0x7e1 {
        0 => ("smax", size, 0),
        1 => ("umax", size, 0),
        0x20 => ("smin", size, 0),
        0x21 => ("umin", size, 0),
        0x100..=0x121 => {
            let n = (((w >> 4) & 2) | (w & 1)) as usize;
            if bf {
                (
                    (&["bfmax", "bfmin", "bfmaxnm", "bfminnm"])[n],
                    H,
                    SVE_B16B16,
                )
            } else {
                ((&["fmax", "fmin", "fmaxnm", "fminnm"])[n], size, 0)
            }
        }
        0x140 if many && !bf => ("famax", size, FAMINMAX),
        0x141 if many && !bf => ("famin", size, FAMINMAX),
        0x180 if bf => ("bfscale", H, SVE_BFSCALE),
        0x180 => ("fscale", size, FP8),
        0x220 => ("srshl", size, 0),
        0x221 => ("urshl", size, 0),
        0x300 if !many => ("add", size, 0),
        0x400 => ("sqdmulh", size, 0),
        _ => return None,
    };
    let dst = list(s, 0, count);
    let src = if many {
        list(s, 16, count)
    } else {
        group(s, 16, 1, 15)
    };
    let f = form(name, SME2 | ext, [dst, dst, src, End, End], 6, 1);
    (w & !f.mask() & 0x1f_001e == 0).then_some(f)
}

fn shift(w: u32, size: u8) -> Option<Form> {
    let (d, s, count, mask, limit, op) = if w & 0x800 == 0 {
        if size != D {
            return None;
        }
        (H, S, 2, 0xf0000, 16, (w >> 5 & 1) | (w >> 19 & 2))
    } else {
        let op = (w >> 5 & 3) | (w >> 8 & 4);
        match size {
            H => (B, S, 4, 0x1f0000, 32, op),
            S | D => (H, D, 4, 0x5f0000, 64, op),
            _ => return None,
        }
    };
    let name = match op {
        0 => "sqrshr",
        1 => "uqrshr",
        2 => "sqrshru",
        4 => "sqrshrn",
        5 => "uqrshrn",
        6 => "sqrshrun",
        _ => return None,
    };
    Some(form(
        name,
        SME2,
        [
            vec(d, 0),
            list(s, 5, count),
            Shift(Field(mask), limit),
            End,
            End,
        ],
        2,
        1,
    ))
}

fn unary(w: u32, size: u8) -> Option<Form> {
    let convert = match w & !0x3ff {
        0xc124_e000 | 0xc164_e000 if w & 0x20 == 0 => Some((
            if size == B { "fcvt" } else { "bfcvt" },
            vec(B, 0),
            list(H, 5, 2),
        )),
        0xc134_e000 if w & 0x40 == 0 => Some((
            if w & 0x20 == 0 { "fcvt" } else { "fcvtn" },
            vec(B, 0),
            list(S, 5, 4),
        )),
        0xc126_e000 | 0xc166_e000 | 0xc1a6_e000 | 0xc1e6_e000 => {
            let names = &[
                ["f1cvt", "f1cvtl"],
                ["bf1cvt", "bf1cvtl"],
                ["f2cvt", "f2cvtl"],
                ["bf2cvt", "bf2cvtl"],
            ];
            Some((
                names[size as usize][(w & 1) as usize],
                list(H, 0, 2),
                vec(B, 5),
            ))
        }
        _ => None,
    };
    if let Some((name, dst, src)) = convert {
        return Some(form(name, SME2 | FP8, [dst, src, End, End, End], 2, 1));
    }
    if w & !0x3ff == 0xc1a0_e000 {
        return Some(form(
            if w & 1 == 0 { "fcvt" } else { "fcvtl" },
            SME2 | SME_F16F16,
            [list(S, 0, 2), vec(H, 5), End, End, End],
            2,
            1,
        ));
    }
    let count = if w & 0x10_0000 != 0 { 4 } else { 2 };
    let selector = (w >> 16 & 15, w >> 5 & 1, w >> 6 & 1);
    let (name, dst, src) = match selector {
        (0, round, _) if count == 2 && size <= H => {
            let n = 2 * size as usize + round as usize;
            (
                (&["fcvt", "fcvtn", "bfcvt", "bfcvtn"])[n],
                vec(H, 0),
                list(S, 5, 2),
            )
        }
        (1 | 2, sign, _) if size == B => {
            let n = 2 * ((w >> 16 & 3) - 1) + sign;
            (
                (&["fcvtzs", "fcvtzu", "scvtf", "ucvtf"])[n as usize],
                list(S, 0, count),
                list(S, 5, count),
            )
        }
        (3, unsigned, nearest) if count == 4 || size <= H => {
            let (d, s) = match (size >> 1, count) {
                (0, 2) => (H, S),
                (0, 4) => (B, S),
                _ => (H, D),
            };
            let n = match (size & 1, unsigned) {
                (0, x) => x,
                (1, 0) => 2,
                _ => return None,
            };
            let names = if count == 4 && nearest != 0 {
                ["sqcvtn", "uqcvtn", "sqcvtun"]
            } else {
                ["sqcvt", "uqcvt", "sqcvtu"]
            };
            (names[n as usize], vec(d, 0), list(s, 5, count))
        }
        (5, _, _) if size > B => (
            if w & 1 != 0 { "uunpk" } else { "sunpk" },
            list(size, 0, count),
            list(size - 1, 5, count / 2),
        ),
        (6 | 7, _, _) if count == 4 && (selector.0 == 6 || size == B) => {
            let s = if selector.0 == 7 { Q } else { size };
            (
                if w & 2 != 0 { "uzp" } else { "zip" },
                list(s, 0, 4),
                list(s, 5, 4),
            )
        }
        (8 | 9 | 10 | 12, 0, _) if size == S => {
            let name = match selector.0 {
                8 => "frintn",
                9 => "frintp",
                10 => "frintm",
                _ => "frinta",
            };
            (name, list(S, 0, count), list(S, 5, count))
        }
        _ => return None,
    };
    let f = form(name, SME2, [dst, src, End, End, End], 2, 1);
    let extra = match selector.0 {
        0..=2 => 0x20,
        3 => 0x60,
        5 => 1,
        6 | 7 => 2,
        _ => 0,
    };
    (w & 0x3ff & !(f.mask() | extra) == 0).then_some(f)
}
