//! Exercise the selector bits of regular and neighboring FP transfer regions.
use super::*;

pub(super) fn check() {
    // All possible bits 31:10 from the four dispatch groups. Complementary
    // low fields include stack bases, register 31 and equal pair targets.
    let mut counts = Counts::default();
    let mut seed = 0x29b0_3cb6_1fc6_7a5a;
    let profiles = [
        A64,
        A64.with_options(current::NO_FP),
        A64.with_options(current::NO_ASIMD),
        A64.with_extensions(current::ext::LSUI | current::ext::LSFE | current::ext::LRCPC3),
    ];
    for upper in 0..=u16::MAX {
        if !matches!(upper >> 8 & 31, 0x0c | 0x0d | 0x1c | 0x1d) {
            continue;
        }
        for low in 0..64 {
            let fixed = (u32::from(upper) << 16) | (low << 10);
            let reg = match (upper & 3) as u32 ^ (low & 3) {
                0 => 31 << 5 | (low & 31),
                1 => 0x3ff,
                2 => 0,
                _ => random(&mut seed) & 0x3ff,
            };
            for p in profiles {
                compare(
                    &mut counts,
                    p,
                    &(fixed | reg).to_le_bytes(),
                    u64::MAX - 3,
                    State::default(),
                    true,
                );
            }
        }
    }
    assert_eq!(counts.cases, 2_097_152);
    println!("FP transfer and adjacent selectors {counts:?}");
}
