//! Scalar Advanced SIMD. Several selectors overlap vector instructions,
//! but the scalar forms admit different element widths and reductions.
use super::*;
use View::*;

pub(super) fn decode(i: &mut Row<impl Slots>, w: u32) -> Result<()> {
    let size = w >> 22 & 3;
    let u = (w >> 29 & 1) as usize;
    let ty = View::scalar(size);
    let mut half = || {
        i.available &= i.options & FP16 != 0;
        H
    };
    let pair = w & 0xffff_fc00;
    let tri = w & 0xffe0_fc00;
    let binary = match tri & !0x00c0_0000 {
        0x5e20_0c00 => Some("sqadd"),
        0x7e20_0c00 => Some("uqadd"),
        0x5e20_2c00 => Some("sqsub"),
        0x7e20_2c00 => Some("uqsub"),
        0x5e20_4c00 => Some("sqshl"),
        0x7e20_4c00 => Some("uqshl"),
        0x5e20_5c00 => Some("sqrshl"),
        0x7e20_5c00 => Some("uqrshl"),
        0x5e20_b400 | 0x7e20_b400 if matches!(size, 1 | 2) => Some(["sqdmulh", "sqrdmulh"][u]),
        0x5e20_9000 | 0x5e20_b000 | 0x5e20_d000 if matches!(size, 1 | 2) => {
            let name = match tri >> 12 & 15 {
                9 => "sqdmlal",
                11 => "sqdmlsl",
                _ => "sqdmull",
            };
            three(
                i,
                w,
                name,
                [View::scalar(size + 1), ty, ty],
                name != "sqdmull",
            );
            return Ok(());
        }
        _ => match tri {
            0x5ee0_3400 | 0x7ee0_3400 => Some(["cmgt", "cmhi"][u]),
            0x5ee0_3c00 | 0x7ee0_3c00 => Some(["cmge", "cmhs"][u]),
            0x5ee0_4400 | 0x7ee0_4400 => Some(["sshl", "ushl"][u]),
            0x5ee0_5400 | 0x7ee0_5400 => Some(["srshl", "urshl"][u]),
            0x5ee0_8400 | 0x7ee0_8400 => Some(["add", "sub"][u]),
            0x5ee0_8c00 | 0x7ee0_8c00 => Some(["cmtst", "cmeq"][u]),
            _ => None,
        },
    };
    if let Some(name) = binary {
        three(i, w, name, [ty; 3], false);
        return Ok(());
    }
    // Floating point three-same encodes H separately. Normalize only the
    // element type bits and keep operation bit 23 intact.
    let key = if tri & 0x0060_c000 == 0x0040_0000 {
        (tri & !0x0040_0000) | 0x0020_c000
    } else {
        tri & !0x0040_0000
    };
    let name = match key {
        0x5e20_dc00 => Some("fmulx"),
        0x5e20_e400 => Some("fcmeq"),
        0x5e20_fc00 => Some("frecps"),
        0x5ea0_fc00 => Some("frsqrts"),
        0x7e20_e400 => Some("fcmge"),
        0x7ea0_e400 => Some("fcmgt"),
        0x7e20_ec00 => Some("facge"),
        0x7ea0_ec00 => Some("facgt"),
        0x7ea0_d400 => Some("fabd"),
        _ => None,
    };
    if let Some(name) = name {
        let fp = if w & 1 << 21 == 0 {
            half()
        } else if size & 1 == 0 {
            S
        } else {
            D
        };
        three(i, w, name, [fp; 3], false);
        return Ok(());
    }
    let mut dst = ty;
    let mut src = ty;
    let mut arg = Operand::None;
    let mut merge = false;
    let name = match pair & !0x20c0_0000 {
        0x5e20_3800 => {
            merge = true;
            ["suqadd", "usqadd"][u]
        }
        0x5e20_7800 => ["sqabs", "sqneg"][u],
        0x5e21_4800 if size < 3 => {
            src = View::scalar(size + 1);
            ["sqxtn", "uqxtn"][u]
        }
        0x5e21_2800 if size < 3 && u == 1 => {
            src = View::scalar(size + 1);
            "sqxtun"
        }
        0x5e20_8800 if size == 3 => {
            arg = Imm(0);
            ["cmgt", "cmge"][u]
        }
        0x5e20_9800 if size == 3 => {
            arg = Imm(0);
            ["cmeq", "cmle"][u]
        }
        0x5e20_a800 if size == 3 && u == 0 => {
            arg = Imm(0);
            "cmlt"
        }
        0x5e20_b800 if size == 3 => ["abs", "neg"][u],
        0x5e21_6800 if size == 1 && u == 1 => {
            dst = S;
            src = D;
            "fcvtxn"
        }
        0x5e31_b800 if size == 3 && u == 0 => {
            src = V2D;
            "addp"
        }
        0x5e30_c800 | 0x5e30_d800 | 0x5e30_f800 => {
            (dst, src) = match (u, size & 1) {
                (0, 0) => (half(), V2H),
                (1, 0) => (S, V2S),
                (1, 1) => (D, V2D),
                _ => return Err(Error::Invalid),
            };
            let min = (size >> 1) as usize;
            match w >> 12 & 15 {
                12 => ["fmaxnmp", "fminnmp"][min],
                13 if min == 0 => "faddp",
                15 => ["fmaxp", "fminp"][min],
                _ => return Err(Error::Invalid),
            }
        }
        _ => {
            let is_half = w & 0x0078_0000 == 0x0078_0000;
            if !is_half && w & 0x0038_0000 != 0x0020_0000 {
                return Err(Error::Unsupported);
            }
            dst = if is_half {
                half()
            } else if size & 1 == 0 {
                S
            } else {
                D
            };
            src = dst;
            let op = pair & 0x0087_ffff;
            if matches!(op, 0x80c800 | 0x80d800 | 0x80e800) {
                arg = Imm(0)
            }
            match op {
                0x80c800 => ["fcmgt", "fcmge"][u],
                0x80d800 => ["fcmeq", "fcmle"][u],
                0x80e800 if u == 0 => "fcmlt",
                0x01a800 => ["fcvtns", "fcvtnu"][u],
                0x81a800 => ["fcvtps", "fcvtpu"][u],
                0x01b800 => ["fcvtms", "fcvtmu"][u],
                0x81b800 => ["fcvtzs", "fcvtzu"][u],
                0x01c800 => ["fcvtas", "fcvtau"][u],
                0x01d800 => ["scvtf", "ucvtf"][u],
                0x81d800 => ["frecpe", "frsqrte"][u],
                0x81f800 if u == 0 => "frecpx",
                _ => return Err(Error::Unsupported),
            }
        }
    };
    set(
        i,
        pair,
        name,
        &[dst.op(w), src.op(w >> 5), arg],
        2 | u8::from(merge),
        1,
    );
    Ok(())
}
