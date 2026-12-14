//! Permutations, comparisons with zero, unary arithmetic and conversions.
use super::*;

pub(super) fn describe(w: u32) -> Option<Form> {
    let q = w & 64 != 0;
    let view = View::vector(q);
    if w >> 24 == 0xf2 {
        let mut f = Form::three(w & !0xf00, "vext", "8", [view; 3]);
        f.shape = Extract;
        return Some(f);
    }
    if w & 0x0c00 == 0x0800 {
        let mut f = Form::three(w & !0x300, if q { "vtbx" } else { "vtbl" }, "8", [D; 3]);
        f.shape = Table;
        f.reads = 0b1010 | u8::from(q);
        return Some(f);
    }
    if w & 0x0f80 == 0x0c00 {
        let imm4 = w >> 16 & 15;
        if imm4 & 7 == 0 {
            return None;
        }
        let size = imm4.trailing_zeros();
        let mut f = Form::two(
            (w & !0xf0000) | (1 << (size + 16)),
            "vdup",
            BITS[size as usize],
            [view, D],
        );
        f.shape = Duplicate(size);
        return Some(f);
    }
    if w & 0x0800 != 0 {
        return None;
    }
    let s = (w >> 18 & 3) as usize;
    if s == 3 {
        return None;
    }
    let key = w & 0x30780;
    let two = |name, suffix| Form::two(w, name, suffix, [view; 2]);
    let u = w & 0x80 != 0;
    let half = s == 1;
    let f = match key {
        0 => two("vrev64", BITS[s]),
        0x80 if s < 2 => two("vrev32", BITS[s]),
        0x100 if s == 0 => two("vrev16", BITS[s]),
        0x200 | 0x280 => two("vpaddl", signed(u, s)),
        0x400 => two("vcls", SIGNED[s]),
        0x480 => two("vclz", INT[s]),
        0x500 if s == 0 => two("vcnt", "8"),
        0x580 if s == 0 => two("vmvn", ""),
        0x600 | 0x680 => two("vpadal", signed(u, s)).accumulate(true),
        0x700 | 0x780 => two(if u { "vqneg" } else { "vqabs" }, SIGNED[s]).saturated(true),
        0x10000..=0x10780 => {
            let fp = key & 0x400 != 0;
            if fp && s == 0 {
                return None;
            }
            let op = key & 0x380;
            let name = match op {
                0 => "vcgt",
                0x80 => "vcge",
                0x100 => "vceq",
                0x180 => "vcle",
                0x200 => "vclt",
                0x300 => "vabs",
                0x380 => "vneg",
                _ => return None,
            };
            let suffix = if fp {
                float(half)
            } else if op == 0x100 {
                INT[s]
            } else {
                SIGNED[s]
            };
            let mut f = two(name, suffix);
            if op < 0x300 {
                f.shape = Zero
            }
            if fp {
                // Floating ABS and NEG change only the sign bit.
                f = f.floating(half);
                f.fp = op < 0x300;
            }
            f
        }
        0x20000..=0x20180 => {
            let (name, suffix) = match key {
                0x20000 if s == 0 => ("vswp", ""),
                0x20080 => ("vtrn", BITS[s]),
                0x20100 if q || s < 2 => ("vuzp", BITS[s]),
                0x20180 if q || s < 2 => ("vzip", BITS[s]),
                _ => return None,
            };
            let mut f = two(name, suffix);
            f.reads = 3;
            f.writes = 3;
            f
        }
        0x20200 | 0x20280 => {
            let (name, ty) = match (u, q) {
                (false, false) => ("vmovn", INT[s + 1]),
                (false, true) => ("vqmovun", SIGNED[s + 1]),
                _ => ("vqmovn", signed(q, s + 1)),
            };
            Form::two(w, name, ty, [D, Q]).saturated(u || q)
        }
        0x20300 if !q => {
            let mut f = Form::two(w, "vshll", INT[s], [Q, D]);
            f.shape = Maximum(8 << s);
            f
        }
        0x20600 if half => {
            if q {
                Form::two(w, "vcvt", "bf16.f32", [D, Q])
                    .needs(BF16)
                    .floating(false)
            } else {
                Form::two(w, "vcvt", "f16.f32", [D, Q]).floating(false)
            }
        }
        0x20700 if half && !q => Form::two(w, "vcvt", "f32.f16", [Q, D]).floating(false),
        0x20400..=0x20780 if s != 0 => {
            let name = match key {
                0x20400 => "vrintn",
                0x20480 => "vrintx",
                0x20500 => "vrinta",
                0x20580 => "vrintz",
                0x20680 => "vrintm",
                0x20780 => "vrintp",
                _ => return None,
            };
            two(name, float(half)).floating(half).unconditional()
        }
        0x30000..=0x30380 if s != 0 => {
            let name = ["vcvta", "vcvtn", "vcvtp", "vcvtm"][(key >> 8 & 3) as usize];
            two(name, conversion(half, u, true))
                .floating(half)
                .unconditional()
        }
        0x30400 | 0x30480 if s == 2 => two(if u { "vrsqrte" } else { "vrecpe" }, "u32"),
        0x30500 | 0x30580 if s != 0 => {
            two(if u { "vrsqrte" } else { "vrecpe" }, float(half)).floating(half)
        }
        0x30600..=0x30780 if s != 0 => {
            two("vcvt", conversion(half, u, key & 0x100 != 0)).floating(half)
        }
        _ => return None,
    };
    Some(f)
}
