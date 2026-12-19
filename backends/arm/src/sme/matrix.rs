//! SME streaming controls, outer products, ZA and ZT0 data movement.
use super::*;
use fields::{Address as Addr, Pred::*, group, vec};

/// The encodings in which [extra] can find a form outside the SME groups:
/// SMSTART and SMSTOP, RDSVL, ADDSVL and ADDSPL, REVD, SCLAMP and UCLAMP,
/// PSEL and the predicate-as-counter group.
#[inline]
pub(super) fn candidate(w: u32) -> bool {
    match w >> 24 {
        0x04 => w & !0x7ff == 0x04bf_5800 || w & !0x5f_07ff == 0x0420_5800,
        0x05 => w & !0x1fff == 0x052e_8000,
        0x25 => w & 0xff20_0000 == 0x2520_0000,
        0x44 => w & !0xdf_07ff == 0x4400_c000,
        0xd5 => matches!(w & !0x600, 0xd503_417f | 0xd503_407f),
        _ => false,
    }
}

/// Whether [extra] finds a form for a word of the SVE encoding space,
/// whose top byte is never 0xd5, without building it. The candidate tests
/// include the top byte, so they combine without branches on it.
#[inline(always)]
pub(super) fn claims_scalable(w: u32) -> bool {
    // RDSVL, ADDSVL and ADDSPL, REVD, SCLAMP and UCLAMP always have a form.
    let fixed = (w & !0x7ff == 0x04bf_5800)
        | (w & !0x5f_07ff == 0x0420_5800)
        | (w & !0x1fff == 0x052e_8000)
        | (w & !0xdf_07ff == 0x4400_c000);
    fixed || w & 0xff20_0000 == 0x2520_0000 && claims_predicate(w)
}

/// Whether [extra] finds PSEL or a [predicate] form for a word with top
/// byte 0x25. PSEL needs an element size in bits 23:22 and 20:18.
fn claims_predicate(w: u32) -> bool {
    if w & !0xdf_3def == 0x2520_4000 {
        return w & 0x5c_0000 != 0;
    }
    let v = w & !0xc0_0000;
    (0x2520_7810..=0x2520_7817).contains(&v)
        || (0x2520_8200..=0x2520_87ff).contains(&v) && w & 0x200 != 0
        || (0x2520_7010..=0x2520_75ff).contains(&v) && w & 16 != 0
        || w & !0xdf_2fef == 0x2520_4010
        || w & !0xdf_0fef == 0x2520_5010
}

pub(super) fn extra(w: u32) -> Option<Form> {
    let v = w & !0x600;
    if matches!(v, 0xd503_417f | 0xd503_407f) {
        let start = v & 0x100 != 0;
        return Some(
            form(
                if start { "smstart" } else { "smstop" },
                SME,
                [Number(Field(0x600), 1), End, End, End, End],
                0,
                0,
            )
            .shape(Kind::State(start), 0),
        );
    }
    if w & !0x7ff == 0x04bf_5800 {
        return Some(
            form("rdsvl", SME, [X(0, false), Signed6, End, End, End], 0, 1).shape(Kind::Simple, 0),
        );
    }
    if w & !0x5f_07ff == 0x0420_5800 {
        return Some(
            form(
                if w & 0x40_0000 == 0 {
                    "addsvl"
                } else {
                    "addspl"
                },
                SME,
                [X(0, true), X(16, true), Signed6, End, End],
                2,
                1,
            )
            .shape(Kind::Simple, 0),
        );
    }
    if w & !0x1fff == 0x052e_8000 {
        let mut f = form(
            "revd",
            SME,
            [vec(Q, 0), P(10, Merge), vec(Q, 5), End, End],
            7,
            1,
        );
        f.alternative = Alternative::Sve2p1;
        return Some(f);
    }
    if w & !0xdf_07ff == 0x4400_c000 {
        let size = (w >> 22 & 3) as u8;
        let mut f = form(
            if w & 0x400 == 0 { "sclamp" } else { "uclamp" },
            SME,
            [vec(size, 0), vec(size, 5), vec(size, 16), End, End],
            7,
            1,
        );
        f.alternative = Alternative::Sve2p1;
        return Some(f);
    }
    if w & !0xdf_3def == 0x2520_4000 {
        let tsz = Field(0xdc_0000).get(w);
        let s = tsz.trailing_zeros() as u8;
        let mask = *[0xd8_0000, 0xd0_0000, 0xc0_0000, 0x80_0000].get(s as usize)?;
        let mut f = form(
            "psel",
            SME,
            [
                P(0, Plain),
                P(10, Plain),
                P(5, Typed(s)),
                W(16, 12),
                Number(Field(mask), 1),
            ],
            0b1110,
            1,
        )
        .shape(Kind::SelectPredicate, SM);
        f.alternative = Alternative::Sve2p1;
        return Some(f);
    }
    if w >> 24 == 0x25 {
        return predicate(w);
    }
    None
}

// SME2 also supplies the streaming forms of the SVE2.1 PN instructions.
fn predicate(w: u32) -> Option<Form> {
    let s = (w >> 22 & 3) as u8;
    let pn = CounterSized(s, false);
    let mut f = match w & !0xc0_0000 {
        0x2520_7810..=0x2520_7817 => form("ptrue", SME2, [P(0, pn), End, End, End, End], 0, 1),
        0x2520_8200..=0x2520_87ff if w & 0x200 != 0 => form(
            "cntp",
            SME2,
            [
                X(0, false),
                P(5, CounterSized(s, true)),
                Length(10),
                End,
                End,
            ],
            2,
            1,
        ),
        0x2520_7010..=0x2520_73ff if w & 16 != 0 => form(
            "pext",
            SME2,
            [
                P(0, Typed(s)),
                P(5, Counter),
                Number(Field(0x300), 1),
                End,
                End,
            ],
            2,
            1,
        ),
        0x2520_7410..=0x2520_75ff if w & 16 != 0 => form(
            "pext",
            SME2,
            [
                P(0, WrappingPair(s)),
                P(5, Counter),
                Number(Field(0x100), 1),
                End,
                End,
            ],
            2,
            1,
        ),
        _ => {
            let args = if w & !0xdf_2fef == 0x2520_4010 {
                [P(0, pn), X(5, false), X(16, false), Length(13), End]
            } else if w & !0xdf_0fef == 0x2520_5010 {
                [P(0, Pair(s)), X(5, false), X(16, false), End, End]
            } else {
                return None;
            };
            let low = if w & 0x1000 == 0 { w >> 3 } else { w };
            let op = ((w >> 9 & 6) | (low & 1)) as usize;
            let name = (&[
                "whilege", "whilegt", "whilelt", "whilele", "whilehs", "whilehi", "whilelo",
                "whilels",
            ])[op];
            form(name, SME2, args, 6, 1)
        }
    };
    f.alternative = Alternative::Sve2p1;
    Some(f)
}

pub(super) fn predicated(w: u32) -> Option<Form> {
    let fp8 = w & 0xffe0_0000 == 0x80a0_0000;
    if fp8 && w & 16 != 0 {
        return None; // FP8 has no subtract encoding.
    }
    let (add, sub, d, s, feature) = match w & 0xffe0_0008 {
        0x8080_0000 => ("fmopa", "fmops", S, S, SME),
        0x80a0_0000 => ("fmopa", "fmopa", S, B, SME2),
        0x80a0_0008 => ("fmopa", "fmopa", H, B, SME2),
        0x80c0_0000 => ("fmopa", "fmops", D, D, SME | SME_F64F64),
        0x81a0_0000 => ("fmopa", "fmops", S, H, SME),
        0x8180_0000 => ("bfmopa", "bfmops", S, H, SME),
        0xa080_0000 => ("smopa", "smops", S, B, SME),
        0xa0a0_0000 => ("sumopa", "sumops", S, B, SME),
        0xa180_0000 => ("usmopa", "usmops", S, B, SME),
        0xa1a0_0000 => ("umopa", "umops", S, B, SME),
        0xa0c0_0000 => ("smopa", "smops", D, H, SME | SME_I16I64),
        0xa0e0_0000 => ("sumopa", "sumops", D, H, SME | SME_I16I64),
        0xa1c0_0000 => ("usmopa", "usmops", D, H, SME | SME_I16I64),
        0xa1e0_0000 => ("umopa", "umops", D, H, SME | SME_I16I64),
        0xa080_0008 => ("smopa", "smops", S, H, SME2),
        0xa180_0008 => ("umopa", "umops", S, H, SME2),
        0x8080_0008 => ("bmopa", "bmops", S, S, SME2),
        0x8180_0008 => ("fmopa", "fmops", H, H, SME2 | SME_F16F16),
        0x81a0_0008 => ("bfmopa", "bfmops", H, H, SME2 | SME_B16B16),
        _ => return None,
    };
    if w & 7 >= (1 << d) {
        return None;
    }
    let mut f = form(
        if w & 16 == 0 { add } else { sub },
        feature,
        [
            Tile(0, d),
            P(10, Merge),
            P(13, Merge),
            vec(s, 5),
            vec(s, 16),
        ],
        31,
        1,
    )
    .shape(Kind::Tile, BOTH);
    if fp8 {
        f.extensions = if d == H {
            ext::SME_F8F16
        } else {
            ext::SME_F8F32
        };
    }
    Some(f)
}

pub(super) fn transfer(w: u32) -> Option<Form> {
    let store = w & 0x20_0000 != 0;
    let name = if store { "str" } else { "ldr" };
    if w & !0x20_63ef == 0xe100_0000 {
        return Some(
            form(
                name,
                SME,
                [
                    Fixed(ZA),
                    W(13, 12),
                    Number(Field(15), 1),
                    Address(Addr::Row),
                    End,
                ],
                if store { 3 } else { 10 },
                if store { 8 } else { 1 },
            )
            .shape(Kind::Row, ZA_ENABLED),
        );
    }
    if w & !0x20_03e0 == 0xe11f_8000 {
        return Some(
            form(
                name,
                SME2,
                [Fixed(ZT0), Address(Addr::Fixed), End, End, End],
                if store { 1 } else { 2 },
                if store { 2 } else { 1 },
            )
            .shape(Kind::Simple, ZA_ENABLED),
        );
    }
    if w & 16 != 0 {
        return None;
    }
    let s = match w >> 22 & 7 {
        0..=3 => (w >> 22 & 3) as u8,
        7 => Q,
        _ => return None,
    };
    let name = if store {
        ["st1b", "st1h", "st1w", "st1d", "st1q"]
    } else {
        ["ld1b", "ld1h", "ld1w", "ld1d", "ld1q"]
    };
    let vertical = w & 0x8000 != 0;
    Some(
        form(
            name[s as usize],
            SME,
            [
                Tile(4 - s, s),
                W(13, 12),
                Number(Field((1 << (4 - s)) - 1), 1),
                P(10, if store { Plain3 } else { Zero }),
                Address(Addr::Index(s, 1)),
            ],
            if store { 11 } else { 26 },
            if store { 16 } else { 1 },
        )
        .shape(Kind::Slice { vertical, count: 1 }, BOTH),
    )
}

pub(super) fn movement(w: u32) -> Option<Form> {
    if w & 0x0200 != 0 && w & 0x3a_0000 == 0x02_0000 {
        return extract_and_zero(w);
    }
    if w >> 18 == 0xc00c_0000 >> 18 {
        return zero_slices(w);
    }
    match w {
        0xc008_0000..=0xc008_00ff => {
            return Some(
                form(
                    "zero",
                    SME,
                    [Number(Field(255), 1), End, End, End, End],
                    0,
                    0,
                )
                .shape(Kind::Zero, ZA_ENABLED),
            );
        }
        0xc048_0001 => {
            return Some(
                form("zero", SME2, [Fixed(ZT0), End, End, End, End], 0, 1)
                    .shape(Kind::Zero, ZA_ENABLED),
            );
        }
        _ => {}
    }
    if w & !0x41_ffe7 == 0xc090_0000 {
        let (s, feature) = if w & 0x40_0000 != 0 {
            (D, SME | SME_I16I64)
        } else {
            (S, SME)
        };
        if w & 7 >= 1 << s {
            return None;
        }
        return Some(
            form(
                if w & 0x10000 != 0 { "addva" } else { "addha" },
                feature,
                [Tile(0, s), P(10, Merge), P(13, Merge), vec(s, 5), End],
                15,
                1,
            )
            .shape(Kind::Tile, BOTH),
        );
    }
    if w & !0x02_701f == 0xc04c_03e0 {
        let index = Number(Field(0x7000), 8);
        let from = w & 0x20000 == 0;
        let (args, reads) = if from {
            ([X(0, false), Fixed(ZT0), index, End, End], 2)
        } else {
            ([Fixed(ZT0), index, X(0, false), End, End], 4)
        };
        return Some(form("movt", SME2, args, reads, 1).shape(Kind::MoveTable, ZA_ENABLED));
    }
    if w & 0x80000 != 0 {
        // ZT0 lookup_table (0xc0ca..=0xc0cf and 0xc08a..=0xc08f with bit 14 or 15)
        // is disjoint from lookup::table.
        return if w & 0x90_0000 == 0x80_0000 && ((w >> 16) & 0xf) >= 0xa && w & 0x40_c000 != 0 {
            lookup_table(w)
        } else {
            lookup::table(w)
        };
    }
    if w & 0x380000 != 0 {
        return None;
    }
    let from = w & 0x20000 != 0;
    let vertical = w & 0x8000 != 0;
    let at = if from { 5 } else { 0 };
    let size = (w >> 22 & 3) as u8;
    let (feature, count, s) = match w >> 16 & 5 {
        0 => (SME, 1, size),
        1 if size == D => (SME, 1, Q),
        4 => (SME2, if w & 0x400 == 0 { 2 } else { 4 }, size),
        _ => return None,
    };
    let vectors = group(s, 5 - at, count, 32 - count);
    if count > 1 && w & 0x1800 != 0 {
        if size != B || vertical || w & 0x1800 != 0x800 {
            return None;
        }
        let source = group(D, 5 - at, count, 32 - count);
        let imm = Number(Field(7 << at), 1);
        let args = if from {
            [source, W(13, 8), imm, End, End]
        } else {
            [W(13, 8), imm, source, End, End]
        };
        let f = form("mov", SME2, args, if from { 2 } else { 5 }, u8::from(from)).shape(
            Kind::Array {
                at: u8::from(from),
                size: D,
                count: 1,
                vgx: count,
                read: from,
                write: !from,
            },
            BOTH,
        );
        return (w & !f.mask() & 0x3ff == 0).then_some(f);
    }
    // A tile number and an aligned offset share a four-bit field.
    let free = (4 - s).saturating_sub(count.ilog2() as u8);
    let tile = Tile(at + free, s);
    let imm = Number(Field(((1 << free) - 1) << at), count);
    let (args, reads) = match (from, count) {
        (true, 1) => ([vectors, P(10, Merge), tile, W(13, 12), imm], 15),
        (false, 1) => ([tile, W(13, 12), imm, P(10, Merge), vectors], 27),
        (true, _) => ([vectors, tile, W(13, 12), imm, End], 6),
        (false, _) => ([tile, W(13, 12), imm, vectors, End], 10),
    };
    let f = form("mov", feature, args, reads, 1).shape(Kind::Slice { vertical, count }, BOTH);
    (w & !f.mask() & 0x3ff == 0).then_some(f)
}

// A slice move reads the indicated tile or array before zeroing it.
// The unpredicated single-register form repurposes the predicate bits.
fn extract_and_zero(w: u32) -> Option<Form> {
    let vertical = w & 0x8000 != 0;
    let size = (w >> 22 & 3) as u8;
    let (s, count) = match w >> 16 & 5 {
        0 => (size, 1),
        1 if size == D => (Q, 1),
        4 => (size, if w & 0x400 == 0 { 2 } else { 4 }),
        _ => return None,
    };
    let f = if count > 1 && w & 0x800 != 0 {
        if size != B || vertical {
            return None;
        }
        let args = [
            group(D, 0, count, 32 - count),
            W(13, 8),
            Number(Field(7 << 5), 1),
            End,
            End,
        ];
        form("movaz", SME2, args, 2, 1).shape(
            Kind::Array {
                at: 1,
                size: D,
                count: 1,
                vgx: count,
                read: true,
                write: true,
            },
            BOTH,
        )
    } else {
        let free = (4 - s).saturating_sub(count.ilog2() as u8);
        let tile = Tile(5 + free, s);
        let imm = Number(Field(((1 << free) - 1) << 5), count);
        let args = [group(s, 0, count, 32 - count), tile, W(13, 12), imm, End];
        form("movaz", SME2, args, 6, 3).shape(Kind::Slice { vertical, count }, BOTH)
    };
    let fixed = w & !f.mask() & 0x1fff;
    let selector = if count == 1 { 0x200 } else { w & 0xc00 | 0x200 };
    (fixed == selector).then_some(f.requiring(ext::SME2P1))
}

fn zero_slices(w: u32) -> Option<Form> {
    // The W register selects a row in one, two or four vector groups.
    // The offset is measured in slices, not in encoded groups.
    let (count, vgx) = [
        (1, 2),
        (2, 0),
        (2, 2),
        (2, 4),
        (1, 4),
        (4, 0),
        (4, 2),
        (4, 4),
    ][(w >> 15 & 7) as usize];
    let limit = if vgx == 0 { 16 } else { 8 };
    let off = Number(Field(limit / u32::from(count) - 1), count);
    let f = form("zero", SME2, [W(13, 8), off, End, End, End], 1, 0)
        .requiring(ext::SME2P1)
        .shape(
            Kind::Array {
                at: 0,
                size: D,
                count,
                vgx,
                read: false,
                write: true,
            },
            BOTH,
        );
    (w & !f.mask() & 0x1fff == 0).then_some(f)
}

fn lookup_table(w: u32) -> Option<Form> {
    let s = (w >> 12 & 3) as u8;
    if s > D - 1 || w & 0xc00 != 0 {
        return None;
    }
    let (name, count, mask) = match w >> 16 {
        0xc0cc..=0xc0cf => ("luti2", 1, 0x3c000),
        0xc0ca..=0xc0cb => ("luti4", 1, 0x1c000),
        0xc08c..=0xc08f if w & 0x4000 != 0 => ("luti2", 2, 0x38000),
        0xc08a..=0xc08b if w & 0x4000 != 0 => ("luti4", 2, 0x18000),
        0xc08c..=0xc08f if w & 0x8000 != 0 => ("luti2", 4, 0x30000),
        0xc08a..=0xc08b if w & 0x8000 != 0 && s != B => ("luti4", 4, 0x10000),
        _ => return None,
    };
    if w & (count as u32 - 1) != 0 {
        return None;
    }
    Some(
        form(
            name,
            SME2,
            [
                group(s, 0, count, 32 - count),
                Fixed(ZT0),
                vec(WHOLE, 5),
                Number(Field(mask), 1),
                End,
            ],
            6,
            1,
        )
        .shape(Kind::Lookup, BOTH),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every word of the SVE space whose top byte has an SME candidate.
    #[test]
    fn scalable_claims_match_the_forms() {
        for top in [0x04u32, 0x05, 0x25, 0x44] {
            for low in 0..1u32 << 24 {
                let w = top << 24 | low;
                if candidate(w) || claims_scalable(w) {
                    assert_eq!(
                        claims_scalable(w),
                        candidate(w) && extra(w).is_some(),
                        "{w:08x}"
                    );
                }
            }
        }
    }
}
