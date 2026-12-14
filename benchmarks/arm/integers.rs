//! A64 scalar integer extensions and adjacent dispatch classes.
use super::*;

pub(super) fn check() {
    let mut counts = Counts::default();
    let mut seed = 0x9a42_197d_bcf3_55c0;
    let profiles = [
        A64,
        A64.with_options(current::FLAGM),
        A64.with_options(current::CSSC | current::FLAGM2 | current::CPA),
    ];
    // Exercise every possible bits 31:10 in the integer form regions,
    // including neighboring fixed-width classes and unallocated selectors.
    for top in 0..=u16::MAX {
        if !matches!(
            top >> 8 & 31,
            0x00 | 0x0b | 0x11 | 0x14 | 0x15 | 0x1a | 0x1b
        ) {
            continue;
        }
        for low in 0..64 {
            let regs = match (u32::from(top) ^ low) & 3 {
                0 => 31 << 5 | (low & 31),
                1 => 0x3ff,
                2 => 0,
                _ => random(&mut seed) & 0x3ff,
            };
            let word = u32::from(top) << 16 | low << 10 | regs;
            for profile in profiles {
                compare(
                    &mut counts,
                    profile,
                    &word.to_le_bytes(),
                    u64::MAX - 3,
                    State::default(),
                    true,
                );
            }
        }
    }
    // Exception immediates use the bottom five bits as selector.
    for base in [
        0u32,
        0xd400_0001,
        0xd400_0002,
        0xd400_0003,
        0xd420_0000,
        0xd440_0000,
    ] {
        for imm in 0..=65535 {
            let word = if base == 0 { imm } else { base | imm << 5 };
            compare(
                &mut counts,
                A64,
                &word.to_le_bytes(),
                0,
                State::default(),
                true,
            );
        }
    }
    assert_eq!(counts.cases, 3_145_728);
    println!("Integer extensions and neighbors {counts:?}");
}
