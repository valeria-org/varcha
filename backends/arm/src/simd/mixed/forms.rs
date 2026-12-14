//! Fixed fields follow DDI0602, SIMD&FP. A normalized code keeps Q,
//! precision, group size, and significant table-width selector bits.
use super::*;

const HIGH: u32 = 1 << 30;
const SCALAR: [u32; 4] = [0x1e60_0000, 0x1ee0_0000, 0x9e20_0000, 0x9ee0_0000];
const KEYS: [u32; 12] = [10, 11, 18, 19, 20, 21, 22, 23, 26, 27, 28, 29];
// Each of these has both Q variants, sometimes with a different mnemonic.
const BOTH: &[u32] = &[
    0x0ec0_1c00,
    0x2ec0_1c00,
    0x2ec0_3c00,
    0x0ea0_dc00,
    0x2ea0_dc00,
    0x2ea0_fc00,
    0x2e21_7800,
    0x2e61_7800,
    0x2ea1_7800,
    0x2ee1_7800,
    0x0e00_f400,
    0x0e40_f400,
    0x0e00_fc00,
    0x0e40_fc00,
    0x0f00_0000,
    0x0f40_0000,
    0x0ec0_fc00,
    0x0e00_c400,
    0x0e40_c400,
    0x0fc0_0000,
    0x2f00_8000,
    0x2f40_8000,
];
const FULL: &[u32] = &[
    0x4ee0_dc00,
    0x6ee0_dc00,
    0x6ee0_fc00,
    0x6e00_ec00,
    0x6e80_ec00,
    0x4e40_1000,
    0x4e40_2000,
    0x4e80_1000,
    0x4ec0_0000,
];

/// Iterate the 48 scalar and 59 Advanced SIMD forms of this module.
pub fn forms() -> impl Iterator<Item = Form> {
    let scalar_ids = SCALAR
        .into_iter()
        .flat_map(|base| KEYS.map(|k| base | k << 16));
    let paired = BOTH.iter().flat_map(|&base| [base, base | HIGH]);
    scalar_ids
        .chain(paired)
        .chain(FULL.iter().copied())
        .chain([
            0x0e80_fc00,
            0x4e80_fc00,
            0x0f40_9000,
            0x4f40_9000,
            0x4ec0_ec00,
            0x4e40_ec00,
        ])
        .filter_map(Form::from_code)
}

pub(crate) fn scalar(w: u32) -> Option<Form> {
    if w & 0x7f20_fc00 != 0x1e20_0000 {
        return None;
    }
    let op = match w >> 16 & 31 {
        10 => Fcvtns,
        11 => Fcvtnu,
        18 => Fcvtps,
        19 => Fcvtpu,
        20 => Fcvtms,
        21 => Fcvtmu,
        22 => Fcvtzs,
        23 => Fcvtzu,
        26 => Fcvtas,
        27 => Fcvtau,
        28 => Scvtf,
        29 => Ucvtf,
        _ => return None,
    };
    let (int, float) = match (w >> 31, w >> 22 & 3) {
        (0, 1) => (S, D),
        (0, 3) => (S, H),
        (1, 0) => (D, S),
        (1, 3) => (D, H),
        _ => return None,
    };
    let (dst, src) = if matches!(op, Scvtf | Ucvtf) {
        (float, int)
    } else {
        (int, float)
    };
    Some(Form {
        code: w & 0xffff_fc00,
        op,
        feature: FPRCVT,
        shape: Shape::Pair,
        dst,
        src,
    })
}

fn table(w: u32) -> Option<Form> {
    let (code, op, dst, count, segments) = match (w >> 22 & 3, w >> 12 & 3) {
        (1, 1 | 3) => (0x4e40_1000, Luti4, V8H, 2, 4),
        (1, 2) => (0x4e40_2000, Luti4, V16B, 1, 2),
        (2, 1 | 3) => (0x4e80_1000, Luti2, V16B, 1, 4),
        (3, _) => (0x4ec0_0000, Luti2, V8H, 1, 8),
        _ => return None,
    };
    Some(Form {
        code,
        op,
        feature: LUT,
        dst,
        src: dst,
        shape: Shape::Lookup { count, segments },
    })
}

/// A necessary condition for [vector]: the lookup tables, the FP8 widening
/// conversions, and opcode bits 15:10 of the full-register forms or 15:12
/// and 10 of the by-element forms. The tests combine without branches.
#[inline(always)]
pub(crate) fn vector_candidate(w: u32) -> bool {
    // Bits 15:10 of the full-register forms: 0x1c00, 0x3c00, 0xc400,
    // 0xdc00, 0xec00, 0xf400 and 0xfc00.
    const FULL: u64 = 1 << 7 | 1 << 15 | 1 << 49 | 1 << 55 | 1 << 59 | 1 << 61 | 1 << 63;
    // Bits 15:12 of the by-element forms, whose bit 10 is clear.
    const ELEMENT: u32 = 1 | 1 << 8 | 1 << 9;
    let indexed = w & (1 << 24) != 0;
    (w & 0xff20_8c00 == 0x4e00_0000)
        | (w & 0xbf3f_fc00 == 0x2e21_7800)
        | (!indexed & (FULL >> (w >> 10 & 63) & 1 != 0))
        | (indexed & (w & 0x400 == 0) & (ELEMENT >> (w >> 12 & 15) & 1 != 0))
}

/// The mixed-precision form of an Advanced SIMD vector word.
#[inline(always)]
pub(crate) fn vector(w: u32) -> Option<Form> {
    if !vector_candidate(w) {
        return None;
    }
    vector_form(w)
}

#[inline(never)]
fn vector_form(w: u32) -> Option<Form> {
    let q = w & HIGH != 0;
    let v8 = if q { V16B } else { V8B };
    let v16 = if q { V8H } else { V4H };
    let v32 = if q { V4S } else { V2S };
    if w & 0xff20_8c00 == 0x4e00_0000 {
        return table(w);
    }
    if w & 0xbf3f_fc00 == 0x2e21_7800 {
        let op = [
            [F1cvtl, F1cvtl2],
            [F2cvtl, F2cvtl2],
            [Bf1cvtl, Bf1cvtl2],
            [Bf2cvtl, Bf2cvtl2],
        ][(w >> 22 & 3) as usize][usize::from(q)];
        return Some(Form {
            code: w & 0xffff_fc00,
            op,
            feature: FP8,
            shape: Shape::Pair,
            dst: V8H,
            src: v8,
        });
    }
    let long = |bottom, top| if q { top } else { bottom };
    // H, L and the excess Rm bits are all operands in by-element forms.
    // Bit 21 is part of the opcode for the full-register forms.
    let indexed = w & (1 << 24) != 0;
    let code = if indexed {
        w & 0xffc0_f400
    } else {
        w & 0xffe0_fc00
    };
    let (op, feature, dst, src) = match code & !HIGH {
        0x0ec0_1c00 => (Famax, FAMINMAX, v16, v16),
        0x2ec0_1c00 => (Famin, FAMINMAX, v16, v16),
        0x2ec0_3c00 => (Fscale, FP8, v16, v16),
        0x0ea0_dc00 => (Famax, FAMINMAX, v32, v32),
        0x2ea0_dc00 => (Famin, FAMINMAX, v32, v32),
        0x2ea0_fc00 => (Fscale, FP8, v32, v32),
        0x0ee0_dc00 if q => (Famax, FAMINMAX, V2D, V2D),
        0x2ee0_dc00 if q => (Famin, FAMINMAX, V2D, V2D),
        0x2ee0_fc00 if q => (Fscale, FP8, V2D, V2D),
        0x0e00_f400 => (long(Fcvtn, Fcvtn2), FP8, v8, V4S),
        0x0e40_f400 => (Fcvtn, FP8, v8, v16),
        // These forms use Profile.extensions instead of Profile.options.
        0x0e80_fc00 | 0x0f40_9000 => (Fdot, 0, v32, v16),
        0x0ec0_ec00 if q => (Fmmla, 0, V8H, V8H),
        0x0e40_ec00 if q => (Fmmla, 0, V4S, V8H),
        0x0e00_fc00 | 0x0f00_0000 => (Fdot, FP8DOT4, v32, v8),
        0x0e40_fc00 | 0x0f40_0000 => (Fdot, FP8DOT2, v16, v8),
        0x0ec0_fc00 | 0x0fc0_0000 => (long(Fmlalb, Fmlalt), FP8FMA, V8H, V16B),
        0x0e00_c400 | 0x2f00_8000 => (long(Fmlallbb, Fmlalltb), FP8FMA, V4S, V16B),
        0x0e40_c400 | 0x2f40_8000 => (long(Fmlallbt, Fmlalltt), FP8FMA, V4S, V16B),
        0x2e00_ec00 if q => (Fmmla, F8F16MM, V8H, V16B),
        0x2e80_ec00 if q => (Fmmla, F8F32MM, V4S, V16B),
        _ => return None,
    };
    let shape = if indexed {
        Shape::Indexed {
            bytes: match feature {
                0 | FP8DOT4 => 4,
                FP8DOT2 => 2,
                _ => 1,
            },
        }
    } else {
        Shape::Three
    };
    Some(Form {
        code,
        op,
        feature,
        shape,
        dst,
        src,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // The selection never reads bits 9:0.
    #[test]
    fn vector_candidate_is_necessary() {
        for high in 0..1u32 << 22 {
            let w = high << 10;
            if vector_form(w).is_some() {
                assert!(vector_candidate(w), "{w:08x}");
            }
        }
    }
}
