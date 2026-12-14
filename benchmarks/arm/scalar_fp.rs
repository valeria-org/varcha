//! Scalar FP selectors, conversions, upper-lane moves and neighboring SIMD.
use super::*;

pub(super) fn check() {
    use current::{BF16, FP16, FPRCVT, FRINTTS, JSCVT, NO_ASIMD, NO_FP};

    let mut counts = Counts::default();
    let mut seed = 0x6670_7363_616c_6172;
    let profiles = [
        0,
        NO_FP,
        NO_ASIMD,
        FP16,
        FPRCVT,
        FP16 | FPRCVT | FRINTTS | JSCVT | BF16,
    ]
    .map(|bits| A64.with_options(bits));
    for p in profiles {
        CompactDecoder::new(p).unwrap();
    }
    // Every combination of bits 31:10 in the 1E/1F dispatch slots.
    // Include 9E/9F, neighboring SIMD and reserved encodings.
    for prefix in 0..8 {
        for low in 0..32768 {
            let fields = match low & 3 {
                0 => 0x3ff,
                1 => 0,
                2 => 31 << 5,
                _ => random(&mut seed) & 0x3ff,
            };
            let word = prefix << 29 | 0x1e00_0000 | low << 10 | fields;
            for p in profiles {
                compare(
                    &mut counts,
                    p,
                    &word.to_le_bytes(),
                    u64::MAX - 3,
                    State::default(),
                    true,
                );
            }
        }
    }
    // FCMP(E) against a register or zero. Check all low selectors and
    // all Should-Be-Zero values, then the conditional compare alternatives.
    for ty in 0..4 {
        for rm in 0..32 {
            for op in [0x2000, 0x0400, 0x7400, 0xe400, 0xf400] {
                for rd in 0..32 {
                    let word = 0x1e20_0000u32 | ty << 22 | rm << 16 | op | 31 << 5 | rd;
                    for p in profiles {
                        compare(
                            &mut counts,
                            p,
                            &word.to_le_bytes(),
                            0,
                            State::default(),
                            false,
                        );
                    }
                }
            }
        }
    }
    assert_eq!(counts.cases, 1_695_744);
    println!("Scalar FP and neighbors {counts:?}");
}
