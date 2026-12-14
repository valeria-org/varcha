//! Advanced SIMD vector data processing. Q selects vector length or the
//! high half of an input/output, depending on the operation class.
use super::*;
use float::FpView as View;
mod extra;
mod index;
mod scalar;

fn three(i: &mut Instruction<'_>, w: u32, name: &'static str, views: [View; 3], merge: bool) {
    let [d, n, m] = views;
    set(
        i,
        w & 0xffe0_fc00,
        name,
        &[d.op(w), n.op(w >> 5), m.op(w >> 16)],
        6 | u8::from(merge),
        1,
    );
}

fn fp_view(p: Profile, size: u32, q: bool, half: bool) -> Result<View> {
    if half {
        if p.options & FP16 == 0 {
            return Err(Error::Unsupported);
        }
        Ok(View::vector(1, q))
    } else if size & 1 == 1 && !q {
        Err(Error::Invalid)
    } else {
        Ok(View::vector(2 + (size & 1), q))
    }
}

fn same(i: &mut Instruction<'_>, w: u32, size: u32, q: bool, u: usize) -> Result<()> {
    let half = w >> 21 & 1 == 0;
    let op = (w >> 11 & 31) as usize;
    if half || op >= 24 {
        let view = fp_view(i.profile, size, q, half)?;
        let select = 2 * u + (size >> 1) as usize;
        // Columns select U and the operation bit above the element size.
        let name = [
            ["fmaxnm", "fminnm", "fmaxnmp", "fminnmp"],
            ["fmla", "fmls", "", ""],
            ["fadd", "fsub", "faddp", "fabd"],
            ["fmulx", "", "fmul", ""],
            ["fcmeq", "", "fcmge", "fcmgt"],
            ["", "", "facge", "facgt"],
            ["fmax", "fmin", "fmaxp", "fminp"],
            ["frecps", "frsqrts", "fdiv", ""],
        ][op & 7][select];
        if name.is_empty() {
            return Err(Error::Unsupported);
        }
        three(i, w, name, [view; 3], op & 7 == 1);
    } else if op == 3 {
        let name = [["and", "bic", "orr", "orn"], ["eor", "bsl", "bit", "bif"]][u][size as usize];
        three(i, w, name, [View::vector(0, q); 3], u == 1 && size != 0);
    } else {
        if size == 3 && (!q || !matches!(op, 1 | 5..=11 | 16 | 17 | 23))
            || op == 22 && !matches!(size, 1 | 2)
            || op == 19 && u == 1 && size != 0
        {
            return Err(Error::Invalid);
        }
        let name = [
            ["shadd", "uhadd"],
            ["sqadd", "uqadd"],
            ["srhadd", "urhadd"],
            ["", ""],
            ["shsub", "uhsub"],
            ["sqsub", "uqsub"],
            ["cmgt", "cmhi"],
            ["cmge", "cmhs"],
            ["sshl", "ushl"],
            ["sqshl", "uqshl"],
            ["srshl", "urshl"],
            ["sqrshl", "uqrshl"],
            ["smax", "umax"],
            ["smin", "umin"],
            ["sabd", "uabd"],
            ["saba", "uaba"],
            ["add", "sub"],
            ["cmtst", "cmeq"],
            ["mla", "mls"],
            ["mul", "pmul"],
            ["smaxp", "umaxp"],
            ["sminp", "uminp"],
            ["sqdmulh", "sqrdmulh"],
            ["addp", ""],
        ][op][u];
        if name.is_empty() {
            return Err(Error::Unsupported);
        }
        three(
            i,
            w,
            name,
            [View::vector(size, q); 3],
            matches!(op, 15 | 18),
        );
    }
    Ok(())
}

fn different(i: &mut Instruction<'_>, w: u32, size: u32, q: bool, u: usize) -> Result<()> {
    let op = (w >> 12 & 15) as usize;
    if size == 3 || op == 15 {
        return Err(Error::Unsupported);
    }
    let names = match op {
        0 => [["saddl", "saddl2"], ["uaddl", "uaddl2"]],
        1 => [["saddw", "saddw2"], ["uaddw", "uaddw2"]],
        2 => [["ssubl", "ssubl2"], ["usubl", "usubl2"]],
        3 => [["ssubw", "ssubw2"], ["usubw", "usubw2"]],
        4 => [["addhn", "addhn2"], ["raddhn", "raddhn2"]],
        5 => [["sabal", "sabal2"], ["uabal", "uabal2"]],
        6 => [["subhn", "subhn2"], ["rsubhn", "rsubhn2"]],
        7 => [["sabdl", "sabdl2"], ["uabdl", "uabdl2"]],
        8 => [["smlal", "smlal2"], ["umlal", "umlal2"]],
        9 if size != 0 && u == 0 => [["sqdmlal", "sqdmlal2"]; 2],
        10 => [["smlsl", "smlsl2"], ["umlsl", "umlsl2"]],
        11 if size != 0 && u == 0 => [["sqdmlsl", "sqdmlsl2"]; 2],
        12 => [["smull", "smull2"], ["umull", "umull2"]],
        13 if size != 0 && u == 0 => [["sqdmull", "sqdmull2"]; 2],
        14 if size == 0 && u == 0 => [["pmull", "pmull2"]; 2],
        _ => return Err(Error::Unsupported),
    };
    let narrow = View::vector(size, q);
    let wide = View::vector(size + 1, true);
    let views = match op {
        1 | 3 => [wide, wide, narrow],
        4 | 6 => [narrow, wide, wide],
        _ => [wide, narrow, narrow],
    };
    let merge = matches!(op, 5 | 8..=11) || q && matches!(op, 4 | 6);
    three(i, w, names[u][q as usize], views, merge);
    Ok(())
}

fn misc(i: &mut Instruction<'_>, w: u32, size: u32, q: bool, u: usize) -> Result<()> {
    let half = w >> 19 & 3 == 3;
    let op = w >> 12 & 31;
    let mut dst = View::vector(size, q);
    let mut src = dst;
    let mut merge = false;
    let mut third = Operand::None;
    let name = match (op, u) {
        (0, 0) if !half && size < 3 => "rev64",
        (0, 1) if !half && size < 2 => "rev32",
        (1, 0) if !half && size == 0 => "rev16",
        (2 | 6, _) if !half && size < 3 => {
            dst = View::vector(size + 1, q);
            merge = op == 6;
            [["saddlp", "uaddlp"], ["sadalp", "uadalp"]][merge as usize][u]
        }
        (3, _) if !half && (size < 3 || q) => {
            merge = true;
            ["suqadd", "usqadd"][u]
        }
        (4, _) if !half && size < 3 => ["cls", "clz"][u],
        (5, _) if !half && size == 0 => ["cnt", "not"][u],
        (5, 1) if !half && size == 1 => {
            dst = View::vector(0, q);
            src = dst;
            "rbit"
        }
        (7..=11, _) if !half && (size < 3 || q) => {
            if matches!(op, 8..=10) {
                third = Imm(0);
            }
            match op {
                7 => ["sqabs", "sqneg"][u],
                8 => ["cmgt", "cmge"][u],
                9 => ["cmeq", "cmle"][u],
                10 if u == 0 => "cmlt",
                11 => ["abs", "neg"][u],
                _ => return Err(Error::Invalid),
            }
        }
        (18 | 20, _) if !half && size < 3 => {
            src = View::vector(size + 1, true);
            merge = q;
            if op == 18 {
                [["xtn", "xtn2"], ["sqxtun", "sqxtun2"]][u][q as usize]
            } else {
                [["sqxtn", "sqxtn2"], ["uqxtn", "uqxtn2"]][u][q as usize]
            }
        }
        (19, 1) if !half && size < 3 => {
            dst = View::vector(size + 1, true);
            third = Imm(8 << size);
            ["shll", "shll2"][q as usize]
        }
        (22, _) if !half && size < 2 && (u == 0 || size == 1) => {
            dst = View::vector(size + 1, q);
            src = View::vector(size + 2, true);
            merge = q;
            [["fcvtn", "fcvtn2"], ["fcvtxn", "fcvtxn2"]][u][q as usize]
        }
        (23, 0) if !half && size < 2 => {
            dst = View::vector(size + 2, true);
            src = View::vector(size + 1, q);
            ["fcvtl", "fcvtl2"][q as usize]
        }
        (28, _) if !half && size == 2 => ["urecpe", "ursqrte"][u],
        _ => {
            dst = fp_view(i.profile, size, q, half)?;
            src = dst;
            if matches!(op, 12..=14) {
                third = Imm(0);
            }
            match (op, size >> 1) {
                (12, 1) => ["fcmgt", "fcmge"][u],
                (13, 1) => ["fcmeq", "fcmle"][u],
                (14, 1) if u == 0 => "fcmlt",
                (15, 1) => ["fabs", "fneg"][u],
                (24, 0) => ["frintn", "frinta"][u],
                (24, 1) if u == 0 => "frintp",
                (25, 0) => ["frintm", "frintx"][u],
                (25, 1) => ["frintz", "frinti"][u],
                (26, 0) => ["fcvtns", "fcvtnu"][u],
                (26, 1) => ["fcvtps", "fcvtpu"][u],
                (27, 0) => ["fcvtms", "fcvtmu"][u],
                (27, 1) => ["fcvtzs", "fcvtzu"][u],
                (28, 0) => ["fcvtas", "fcvtau"][u],
                (29, 0) => ["scvtf", "ucvtf"][u],
                (29, 1) => ["frecpe", "frsqrte"][u],
                (31, 1) if u == 1 => "fsqrt",
                _ => return Err(Error::Unsupported),
            }
        }
    };
    set(
        i,
        w & 0xffff_fc00,
        name,
        &[dst.op(w), src.op(w >> 5), third],
        2 | u8::from(merge),
        1,
    );
    Ok(())
}

fn reduce(i: &mut Instruction<'_>, w: u32, size: u32, q: bool, u: usize) -> Result<()> {
    let op = w >> 12 & 31;
    let (name, width, source) = if matches!(op, 12 | 15) {
        if size & 1 != 0 || u == 1 && !q {
            return Err(Error::Invalid);
        }
        let name =
            [["fmaxnmv", "fminnmv"], ["fmaxv", "fminv"]][(op == 15) as usize][(size >> 1) as usize];
        (name, u as u32 + 1, fp_view(i.profile, size, q, u == 0)?)
    } else {
        if size == 3 || size == 2 && !q {
            return Err(Error::Invalid);
        }
        let name = match op {
            3 => ["saddlv", "uaddlv"][u],
            10 => ["smaxv", "umaxv"][u],
            26 => ["sminv", "uminv"][u],
            27 if u == 0 => "addv",
            _ => return Err(Error::Unsupported),
        };
        (name, size + u32::from(op == 3), View::vector(size, q))
    };
    set(
        i,
        w & 0xffff_fc00,
        name,
        &[View::scalar(width).op(w), source.op(w >> 5)],
        2,
        1,
    );
    Ok(())
}

fn shift(i: &mut Instruction<'_>, w: u32, q: bool, u: usize) -> Result<()> {
    let field = w >> 16 & 127;
    if field < 8 {
        return Err(Error::Unsupported);
    }
    let size = field.ilog2() - 3;
    let width = 8 << size;
    let op = w >> 11 & 31;
    let scalar = w & 1 << 28 != 0;
    if scalar && (op == 20 || matches!(op, 16 | 17) && u == 0 || op < 12 && size != 3) {
        return Err(Error::Invalid);
    }
    let mut dst = View::vector(size, q);
    let mut src = dst;
    let mut merge = matches!(op, 2 | 6 | 8) || op == 10 && u == 1;
    let name = match op {
        16..=19 if size < 3 => {
            src = View::vector(size + 1, true);
            merge = q && !scalar;
            [
                [["shrn", "shrn2"], ["sqshrun", "sqshrun2"]],
                [["rshrn", "rshrn2"], ["sqrshrun", "sqrshrun2"]],
                [["sqshrn", "sqshrn2"], ["uqshrn", "uqshrn2"]],
                [["sqrshrn", "sqrshrn2"], ["uqrshrn", "uqrshrn2"]],
            ][(op - 16) as usize][u][merge as usize]
        }
        20 if size < 3 => {
            dst = View::vector(size + 1, true);
            [["sshll", "sshll2"], ["ushll", "ushll2"]][u][q as usize]
        }
        _ if size == 3 && !q => return Err(Error::Invalid),
        0 => ["sshr", "ushr"][u],
        2 => ["ssra", "usra"][u],
        4 => ["srshr", "urshr"][u],
        6 => ["srsra", "ursra"][u],
        8 if u == 1 => "sri",
        10 => ["shl", "sli"][u],
        12 if u == 1 => "sqshlu",
        14 => ["sqshl", "uqshl"][u],
        28 | 31 if size != 0 => {
            if size == 1 && i.profile.options & FP16 == 0 {
                return Err(Error::Unsupported);
            }
            [["scvtf", "ucvtf"], ["fcvtzs", "fcvtzu"]][(op == 31) as usize][u]
        }
        _ => return Err(Error::Unsupported),
    };
    let amount = if matches!(op, 10 | 12 | 14 | 20) {
        field - width
    } else {
        2 * width - field
    };
    let code = w & 0xff80_fc00 | width << 16;
    if scalar {
        dst = View::scalar(size);
        src = View::scalar(size + u32::from(matches!(op, 16..=19)));
    }
    set(
        i,
        code,
        name,
        &[dst.op(w), src.op(w >> 5), Imm(amount as u64)],
        2 | u8::from(merge),
        1,
    );
    Ok(())
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    if i.profile.options & (NO_FP | NO_ASIMD) != 0 {
        return Err(Error::Unsupported);
    }
    if let Some(form) = crate::simd::mixed::vector(w) {
        return form.decode(i, w);
    }
    let q = w >> 30 & 1 != 0;
    let u = (w >> 29 & 1) as usize;
    let size = w >> 22 & 3;
    if w & 0x8f00_0400 == 0x0f00_0000 {
        index::decode(i, w)
    } else if w & 0x8f80_0400 == 0x0f00_0400 {
        shift(i, w, q, u)
    } else if w & 0x0100_0000 != 0 {
        Err(Error::Unsupported)
    } else if let Some(result) = extra::decode(i, w) {
        result
    } else if w & 1 << 28 != 0 {
        scalar::decode(i, w)
    } else if w & 0x9f20_0400 == 0x0e20_0400 || w & 0x9f60_c400 == 0x0e40_0400 {
        same(i, w, size, q, u)
    } else if w & 0x9f20_0c00 == 0x0e20_0000 {
        different(i, w, size, q, u)
    } else if w & 0x9f3e_0c00 == 0x0e20_0800 || w & 0x9f7e_0c00 == 0x0e78_0800 {
        misc(i, w, size, q, u)
    } else if w & 0x9f3e_0c00 == 0x0e30_0800 {
        reduce(i, w, size, q, u)
    } else if w & 0xbf20_8c00 == 0x0e00_0800 {
        if size == 3 && !q {
            return Err(Error::Invalid);
        }
        let name = match w >> 12 & 7 {
            1 => "uzp1",
            2 => "trn1",
            3 => "zip1",
            5 => "uzp2",
            6 => "trn2",
            7 => "zip2",
            _ => return Err(Error::Invalid),
        };
        three(i, w, name, [View::vector(size, q); 3], false);
        Ok(())
    } else if w & 0xbfe0_8400 == 0x2e00_0000 {
        let index = w >> 11 & 15;
        if index >= 8 && !q {
            return Err(Error::Invalid);
        }
        let view = View::vector(0, q);
        set(
            i,
            w & 0xffe0_8400,
            "ext",
            &[
                view.op(w),
                view.op(w >> 5),
                view.op(w >> 16),
                Imm(index as u64),
            ],
            6,
            1,
        );
        Ok(())
    } else {
        Err(Error::Unsupported)
    }
}

#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>) -> Result<u32> {
    let op = i.code;
    let [a, b, c, d, _] = i.operands;
    if let Some(form) = crate::simd::mixed::vector(op) {
        return form.encode(i);
    }
    let mut w = op | r(a)? | r(b)? << 5;
    if op & 0x8f00_0400 == 0x0f00_0000 {
        return index::encode(i);
    } else if op & 0xbfe0_8c00 == 0x0e00_0000 {
        let count = imm(c)?;
        if !(1..=4).contains(&count) {
            return Err(Error::Range);
        }
        w |= (count - 1) << 13 | r(d)? << 16;
    } else if matches!(op & 0xbf20_fc00, 0x2e00_c400 | 0x2e00_e400) {
        let angle = imm(d)?;
        let rot = if op & 0x2000 == 0 {
            if angle > 270 || angle % 90 != 0 {
                return Err(Error::Range);
            }
            (angle / 90) << 11
        } else {
            match angle {
                90 => 0,
                270 => 1 << 12,
                _ => return Err(Error::Range),
            }
        };
        w |= rot | r(c)? << 16;
    } else if op & 0x8f80_0400 == 0x0f00_0400 {
        let width = op >> 16 & 127;
        let amount = imm(c)?;
        let left = matches!(op >> 11 & 31, 10 | 12 | 14 | 20);
        let field = if left && amount < width {
            width + amount
        } else if !left && (1..=width).contains(&amount) {
            width * 2 - amount
        } else {
            return Err(Error::Range);
        };
        w |= field << 16;
    } else if op & 0xbfe0_8400 == 0x2e00_0000 {
        let index = imm(d)?;
        if index >= 8 << (op >> 30 & 1) {
            return Err(Error::Range);
        }
        w |= r(c)? << 16 | index << 11;
    } else if matches!(c, Reg(_)) {
        w |= r(c)? << 16;
    }
    Ok(w)
}
