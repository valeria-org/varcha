//! SME2.1 strided table lookup, SME_LUTv2 and SME2.3 six-bit lookup.
use super::*;
use fields::{group, vec};

fn destination(s: u8, count: u8, strided: bool) -> Arg {
    if !strided {
        return group(s, 0, count, 32 - count);
    }
    let stride = 16 / count;
    Vect {
        size: s,
        bank: fields::Bank::Direct,
        at: 0,
        mask: 16 | (stride - 1),
        count,
        stride,
    }
}

pub(super) fn table(w: u32) -> Option<Form> {
    if w & !0x301f == 0xc04f_03e0 {
        let args = [
            Fixed(ZT0),
            Number(Field(0x3000), 1),
            vec(WHOLE, 0),
            End,
            End,
        ];
        return Some(
            form("movt", SME2, args, 4, 1)
                .requiring(ext::SME_LUTV2)
                .shape(Kind::MoveTableVector, BOTH),
        );
    }
    let strided = w & (1 << 20) != 0;
    let (name, ext, out, index, lane) = match w & !0x3ff {
        0xc0c8_4000 => ("luti6", ext::SME2P3, vec(B, 0), vec(WHOLE, 5), End),
        0xc08a_0000 | 0xc09a_0000 => (
            "luti6",
            ext::SME2P3,
            destination(B, 4, strided),
            group(WHOLE, 7, 3, 7),
            End,
        ),
        0xc08b_0000 | 0xc09b_0000 => (
            "luti4",
            ext::SME_LUTV2 | if strided { ext::SME2P1 } else { 0 },
            destination(B, 4, strided),
            group(WHOLE, 5, 2, 30),
            End,
        ),
        _ => {
            let s = (w >> 12 & 3) as u8;
            if s > H || w & 0xc00 != 0 {
                return None;
            }
            let (name, count, mask) = match w >> 16 {
                0xc09c..=0xc09f if w & 0x4000 != 0 => ("luti2", 2, 0x38000),
                0xc09a..=0xc09b if w & 0x4000 != 0 => ("luti4", 2, 0x18000),
                0xc09c..=0xc09f if w & 0x8000 != 0 => ("luti2", 4, 0x30000),
                0xc09a..=0xc09b if w & 0x8000 != 0 && s == H => ("luti4", 4, 0x10000),
                _ => return None,
            };
            (
                name,
                ext::SME2P1,
                destination(s, count, true),
                vec(WHOLE, 5),
                Number(Field(mask), 1),
            )
        }
    };
    let f = form(name, SME2, [out, Fixed(ZT0), index, lane, End], 6, 1)
        .requiring(ext)
        .shape(Kind::Lookup, BOTH);
    (w & !f.mask() & 0x3ff == 0).then_some(f)
}

// The halfword variant reads a Z pair in place of ZT0. Both sources
// allow an odd first register, including a pair wrapping Z31 to Z0.
pub(super) fn halfword(w: u32) -> Option<Form> {
    let strided = w & 0x800 != 0;
    let args = [
        destination(H, 4, strided),
        group(H, 5, 2, 31),
        group(WHOLE, 16, 2, 31),
        Number(Field(1 << 22), 1),
        End,
    ];
    let f = form("luti6", SME2, args, 6, 1)
        .requiring(ext::SME2P3)
        .shape(Kind::Lookup, SM);
    (w & !f.mask() & !0x800 == 0xc120_f400).then_some(f)
}
