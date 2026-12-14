//! Optional three-same extensions, conversions and table lookup.
use super::*;
use View::*;

/// A necessary condition for [decode]: TBL and TBX, BFCVTN, FRINT32 and
/// FRINT64, FCMLA and FCADD, and opcode bits 15:10 of the remaining
/// three-register forms. The tests combine without branches.
#[inline(always)]
pub(super) fn candidate(w: u32) -> bool {
    // 0x8400, 0x8c00, 0x9400, 0x9c00, 0xa400, 0xac00, 0xcc00, 0xec00 and
    // 0xfc00.
    const SAME: u64 =
        1 << 33 | 1 << 35 | 1 << 37 | 1 << 39 | 1 << 41 | 1 << 43 | 1 << 51 | 1 << 59 | 1 << 63;
    let code = w & 0xffe0_fc00;
    let pair = w & 0xffff_fc00;
    (w & 0xbfe0_8c00 == 0x0e00_0000)
        | (pair & 0xbfff_ffff == 0x0ea1_6800)
        | (pair & 0x9fbf_efff == 0x0e21_e800)
        | (code & 0xbf20_e400 == 0x2e00_c400)
        | (code & 0xbf20_ec00 == 0x2e00_e400)
        | (SAME >> (w >> 10 & 63) & 1 != 0)
}

#[inline(always)]
pub(super) fn decode(i: &mut Row<impl Slots>, w: u32) -> Option<Result<()>> {
    if !candidate(w) {
        return None;
    }
    matched(i, w)
}

fn matched(i: &mut Row<impl Slots>, w: u32) -> Option<Result<()>> {
    let q = w & 1 << 30 != 0;
    let size = w >> 22 & 3;
    let code = w & 0xffe0_fc00;
    let pair = w & 0xffff_fc00;
    let v = |n| View::vector(n, q);
    if w & 0xbfe0_8c00 == 0x0e00_0000 {
        let merge = w & 0x1000 != 0;
        set(
            i,
            w & 0xffe0_9c00,
            if merge { "tbx" } else { "tbl" },
            &[
                v(0).op(w),
                V16B.op(w >> 5),
                Imm(u64::from(w >> 13 & 3) + 1),
                v(0).op(w >> 16),
            ],
            10 | u8::from(merge),
            1,
        );
        return Some(Ok(()));
    }
    if pair & 0xbfff_ffff == 0x0ea1_6800 {
        i.available &= i.options & BF16 != 0;
        set(
            i,
            pair,
            if q { "bfcvtn2" } else { "bfcvtn" },
            &[v(1).op(w), V4S.op(w >> 5)],
            2 | u8::from(q),
            1,
        );
        return Some(Ok(()));
    }
    if pair & 0x9fbf_efff == 0x0e21_e800 {
        i.available &= i.options & FRINTTS != 0;
        if size == 1 && !q {
            return Some(Err(Error::Invalid));
        }
        let name = [["frint32z", "frint64z"], ["frint32x", "frint64x"]][(w >> 29 & 1) as usize]
            [(w >> 12 & 1) as usize];
        let view = v(size + 2);
        set(i, pair, name, &[view.op(w), view.op(w >> 5)], 2, 1);
        return Some(Ok(()));
    }
    let add = code & 0xbfe0_ec00;
    if size != 0 && (code & 0xbf20_e400 == 0x2e00_c400 || add & !0xc0_0000 == 0x2e00_e400) {
        let required = FCMA | if size == 1 { FP16 } else { 0 };
        i.available &= i.options & required == required;
        if size == 3 && !q {
            return Some(Err(Error::Invalid));
        }
        let mul = w & 0x2000 == 0;
        let angle = if mul { w >> 11 & 3 } else { (w >> 11 & 2) + 1 };
        let view = v(size);
        set(
            i,
            code & if mul { !0x1800 } else { !0x1000 },
            if mul { "fcmla" } else { "fcadd" },
            &[
                view.op(w),
                view.op(w >> 5),
                view.op(w >> 16),
                Imm(u64::from(angle * 90)),
            ],
            if mul { 7 } else { 6 },
            1,
        );
        return Some(Ok(()));
    }
    let (name, feature, views) = match code & 0xbfff_ffff {
        0x0e80_9400 => ("sdot", DOTPROD, [v(2), v(0), v(0)]),
        0x2e80_9400 => ("udot", DOTPROD, [v(2), v(0), v(0)]),
        0x0e80_9c00 => ("usdot", I8MM, [v(2), v(0), v(0)]),
        0x0e80_a400 if q => ("smmla", I8MM, [V4S, V16B, V16B]),
        0x2e80_a400 if q => ("ummla", I8MM, [V4S, V16B, V16B]),
        0x0e80_ac00 if q => ("usmmla", I8MM, [V4S, V16B, V16B]),
        0x2e40_fc00 => ("bfdot", BF16, [v(2), v(1), v(1)]),
        0x2e40_ec00 if q => ("bfmmla", BF16, [V4S, V8H, V8H]),
        0x2ec0_fc00 => (if q { "bfmlalt" } else { "bfmlalb" }, BF16, [V4S, V8H, V8H]),
        0x0e20_ec00 | 0x0ea0_ec00 | 0x2e20_cc00 | 0x2ea0_cc00 => {
            let src = if q { V4H } else { V2H };
            let names = [["fmlal", "fmlsl"], ["fmlal2", "fmlsl2"]];
            (
                names[(w >> 29 & 1) as usize][(size >> 1) as usize],
                FHM,
                [v(2), src, src],
            )
        }
        0x2e40_8400 | 0x2e80_8400 | 0x2e40_8c00 | 0x2e80_8c00 | 0x3e40_8400 | 0x3e80_8400
        | 0x3e40_8c00 | 0x3e80_8c00 => {
            let view = if code & 1 << 28 != 0 {
                View::scalar(size)
            } else {
                v(size)
            };
            (
                if w & 2048 == 0 {
                    "sqrdmlah"
                } else {
                    "sqrdmlsh"
                },
                RDM,
                [view; 3],
            )
        }
        _ => return None,
    };
    i.available &= i.options & feature != 0;
    three(i, w, name, views, true);
    Some(Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fields::Brief;

    // The selection never reads bits 9:0.
    #[test]
    fn candidate_is_necessary() {
        for high in 0..1u32 << 22 {
            let w = high << 10;
            let mut row = Row {
                options: 0,
                available: true,
                modifiers: 0,
                code: 0,
                name: "",
                reads: 0,
                writes: 0,
                slots: Brief,
            };
            if matched(&mut row, w).is_some() {
                assert!(candidate(w), "{w:08x}");
            }
        }
    }
}
