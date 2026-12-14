//! All selectors for Advanced SIMD data processing and structural transfers.
//! Bits 9:0 carry registers, with a rotating sample of zero, 31 and mixed values.
use super::*;

pub(super) fn check() {
    use current::{
        BF16, CRYPTO_EXT, DOTPROD, FCMA, FHM, FP16, FRINTTS, I8MM, NO_ASIMD, NO_FP, RDM, ext,
    };
    let mut counts = Counts::default();
    let mut seed = 0x7369_6d64_776f_7264;
    let profiles = [
        A64,
        A64.with_options(NO_FP),
        A64.with_options(NO_ASIMD),
        A64.with_options(FP16 | FRINTTS | FCMA),
        A64.with_options(DOTPROD | RDM | BF16 | I8MM | FHM),
        A64.with_options(CRYPTO_EXT | FP16 | FHM | FCMA | DOTPROD | RDM | BF16 | I8MM | FRINTTS)
            .with_extensions(ext::LRCPC3),
    ];
    for p in profiles {
        CompactDecoder::new(p).unwrap();
    }
    for high in [
        0x0c, 0x0d, 0x4c, 0x4d, 0x0e, 0x0f, 0x2e, 0x2f, 0x4e, 0x4f, 0x5e, 0x5f, 0x6e, 0x6f, 0x7e,
        0x7f, 0xce, 0x1e, 0x9e, 0x9f,
    ] {
        for low in 0..16384 {
            for fields in [
                random(&mut seed) & 0x3ff,
                [0, 31, 31 << 5, 0x3ff][low as usize & 3],
            ] {
                let w = high << 24 | low << 10 | fields;
                for p in profiles {
                    compare(
                        &mut counts,
                        p,
                        &w.to_le_bytes(),
                        u64::MAX - 3,
                        State::default(),
                        true,
                    );
                }
            }
        }
    }
    assert_eq!(counts.cases, 3_932_160);
    println!("Advanced SIMD selectors and neighbors {counts:?}");
}
