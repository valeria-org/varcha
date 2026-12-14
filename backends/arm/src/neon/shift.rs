//! Immediate shifts and conversions share the leading size bit. If that bit
//! is below bit 3, the same fields instead carry an AdvSIMDExpandImm value.
use super::*;

pub(super) fn describe(w: u32) -> Option<Form> {
    let u = w >> 24 & 1 != 0;
    let field = (w >> 16 & 63) | (w >> 1 & 64);
    let q = w & 64 != 0;
    let view = View::vector(q);
    let op = (w >> 8 & 15) as usize;
    if field < 8 {
        return modified(w, op, view);
    }
    let log = field.ilog2();
    let size = 1 << log;
    let index = log as usize - 3;
    let key = w & !((size - 1) << 16);
    let ty = signed(u, index);
    let two = |name, suffix| Form::two(key, name, suffix, [view; 2]);
    let mut f = match op {
        0..=3 => two(["vshr", "vsra", "vrshr", "vrsra"][op], ty).accumulate(op & 1 != 0),
        4 if u => two("vsri", BITS[index]).accumulate(true),
        5 if u => two("vsli", BITS[index]).accumulate(true),
        5 => two("vshl", INT[index]),
        6 if u => two("vqshlu", SIGNED[index]).saturated(true),
        7 => two("vqshl", ty).saturated(true),
        8 | 9 if size <= 32 => {
            let (name, suffix) = match (op, u) {
                (8, false) => (if q { "vrshrn" } else { "vshrn" }, INT[index + 1]),
                (8, true) => (if q { "vqrshrun" } else { "vqshrun" }, SIGNED[index + 1]),
                _ => (if q { "vqrshrn" } else { "vqshrn" }, signed(u, index + 1)),
            };
            Form::two(key, name, suffix, [D, Q]).saturated(op == 9 || u)
        }
        10 if size <= 32 && !q => {
            if field == size {
                return Some(Form::two(key, "vmovl", ty, [Q, D]));
            }
            // Reserve the zero encoding for VMOVL. The representative
            // shift in the key is one, cleared when packing the count.
            Form::two(key | 1 << 16, "vshll", ty, [Q, D])
        }
        12..=15 if size == 32 => {
            let half = op < 14;
            // AArch32 VCVT_XS requires imm6[5:4] == 11 for half.
            if half && field < 48 {
                return None;
            }
            let fixed = if half { 16 } else { 32 };
            let mut f = Form::two(
                key | ((32 - fixed) << 16),
                "vcvt",
                conversion(half, u, op & 1 != 0),
                [view; 2],
            )
            .floating(half);
            f.shape = Shift {
                size: fixed,
                right: true,
            };
            return Some(f);
        }
        _ => return None,
    };
    f.shape = Shift {
        size,
        right: !matches!(op, 5..=7 | 10),
    };
    Some(f)
}

fn modified(w: u32, cmode: usize, view: View) -> Option<Form> {
    let op = w & 32 != 0;
    if cmode == 15 && op {
        return None;
    }
    let logic = cmode < 12 && cmode & 1 != 0;
    let name = match (logic, op) {
        (false, true) if cmode != 14 => "vmvn",
        (true, true) => "vbic",
        (true, false) => "vorr",
        _ => "vmov",
    };
    let suffix = match cmode {
        8..=11 => "i16",
        14 if op => "i64",
        14 => "i8",
        15 => "f32",
        _ => "i32",
    };
    let mut f = Form::two(w, name, suffix, [view, D]);
    f.shape = Modified;
    f.op = Op(w & !0x0147_f00f);
    f.reads = u8::from(logic);
    Some(f)
}

pub(crate) fn expanded(w: u32, imm8: u32) -> u64 {
    let n = u64::from(imm8);
    match w >> 8 & 15 {
        k @ 0..=11 => n << ((k & 6) * 4),
        12 => n << 8 | 0xff,
        13 => n << 16 | 0xffff,
        14 if w & 32 != 0 => {
            let mut mask = 0;
            for k in 0..8 {
                mask |= ((n >> k & 1) * 255) << (8 * k);
            }
            mask
        }
        14 => n,
        _ => a64::float::expand(imm8, 0),
    }
}
#[cfg(feature = "encode")]
pub(crate) fn compressed(w: u32, value: u64) -> Result<u32> {
    let x = match w >> 8 & 15 {
        k @ 0..=11 => (value >> ((k & 6) * 4)) as u32,
        12 => (value >> 8) as u32,
        13 => (value >> 16) as u32,
        14 if w & 32 != 0 => {
            let mut n = 0;
            for k in 0..8 {
                n |= ((value >> (k * 8)) as u32 & 1) << k;
            }
            n
        }
        14 => value as u32,
        _ => a64::float::compress(value, 0)?,
    };
    if x > 255 || expanded(w, x) != value {
        return Err(Error::Range);
    }
    Ok((x & 15) | (x & 0x70) << 12 | (x & 0x80) << 17)
}
