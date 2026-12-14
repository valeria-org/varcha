//! AMD64 map 0F and broadcast vector stress. Compare public views with the frozen
//! decoder, including exact spans, profile rejection and incomplete input.
use super::{Counts, IP, Site, next, old, original};

pub(super) fn run() {
    // DEFAULT also enables AVX10 in extensions_hi. A narrower options
    // word alone cannot isolate AVX, AVX2 or an AVX-512 subset.
    let bare = old::Profile::new(old::Target::X86, 64);
    let profiles = [
        original::DEFAULT,
        original::DEFAULT.with_options(original::ALL_FEATURES | original::STRICT_ENCODING),
        bare,
        bare.with_options(original::AVX),
        bare.with_options(original::AVX2),
        bare.with_options(original::AVX512F),
        bare.with_options(original::AVX512F | original::AVX512VL),
        bare.with_options(
            original::AVX512F | original::AVX512VL | original::AVX512DQ | original::AVX512BW,
        ),
        original::processor("amd-ryzen-9-3900x")
            .unwrap()
            .profile(64)
            .unwrap(),
        original::processor("intel-i9-13900-p")
            .unwrap()
            .profile(64)
            .unwrap(),
        original::DEFAULT.with_extensions_hi(original::KNC),
        old::Profile::new(old::Target::X86, 64).with_extensions_hi(original::HISTORICAL),
    ];
    let mut counts = Counts::default();
    let mut row = 0;
    let mut check = |prefix: &[u8], op: u8, mr: u8, cut: bool| {
        let mut bytes = [0u8; 16];
        let tail = [
            op, mr, 0x25, 0x80, 0xfa, 0x7f, 0x01, 0x81, 0xf0, 0x0f, 0x0b, 0xcd, 0x55, 0x11,
        ];
        bytes[..prefix.len()].copy_from_slice(prefix);
        bytes[prefix.len()..].copy_from_slice(&tail[..16 - prefix.len()]);
        let site = Site {
            label: "AMD64 vector selectors",
            row,
            mode: 64,
            bytes: &bytes,
            ip: IP.wrapping_add(row as u64),
        };
        let p = profiles[row % profiles.len()];
        site.check_profile(&mut counts, p, 16, row & 1 == 0);
        if cut {
            for n in 0..=13 {
                for last in [true, false] {
                    site.check_profile(&mut counts, p, n, last);
                }
            }
        }
        row += 1;
    };
    // ModRM, address tails, mandatory prefix selection, VEX source
    // register use and EVEX register/memory interpretation.
    for prefix in [
        &[0x66, 0x0f][..],
        &[0xf2, 0x0f],
        &[0xf3, 0x0f],
        &[0x66, 0x4f, 0x0f],
        &[0xc5, 0xf8],
        &[0xc5, 0xe5],
        &[0xc5, 0xfe],
        &[0xc4, 0x01, 0xfb],
        &[0xc4, 0xe1, 0x74],
        &[0x62, 0xf1, 0x7c, 0x48],
        &[0x62, 0x01, 0xfd, 0xa9],
        &[0x62, 0x51, 0x6e, 0x18],
        &[0x62, 0xf1, 0x7f, 0x88],
    ] {
        for op in 0..=255 {
            for mr in 0..=255 {
                check(
                    prefix,
                    op,
                    mr,
                    matches!(mr, 0x04 | 0x05 | 0x44 | 0x85 | 0xc1),
                );
            }
        }
    }
    // Map 0F 38 broadcasts include register/memory feature differences,
    // memory-only tuples, reserved vvvv, extended registers and masking.
    // Include adjacent opcodes that must stay on the general path.
    for op in [
        0x17, 0x18, 0x19, 0x1a, 0x1b, 0x58, 0x59, 0x5a, 0x5b, 0x78, 0x79, 0x7a,
    ] {
        for mr in 0..=255 {
            for prefix in [
                &[0xc4, 0xe2, 0x79][..],
                &[0xc4, 0x02, 0x7d],
                &[0xc4, 0xe2, 0x75],
                &[0x62, 0xf2, 0x7d, 0x08],
                &[0x62, 0x02, 0x7d, 0x29],
                &[0x62, 0xf2, 0xfd, 0xc9],
                &[0x62, 0xfa, 0x7d, 0x48],
                &[0x62, 0xf2, 0x79, 0x48],
            ] {
                check(
                    prefix,
                    op,
                    mr,
                    matches!(mr, 0x04 | 0x05 | 0x44 | 0x85 | 0xc1),
                );
            }
        }
        for payload in 0..=255 {
            for mr in [0x44, 0xc1] {
                check(&[0x62, 0xf2, 0x7d, payload], op, mr, false);
                check(&[0x62, 0xf2, payload, 0x48], op, mr, false);
                check(&[0xc4, 0x42, payload], op, mr, false);
            }
        }
    }
    // VZEROUPPER and VZEROALL end at the opcode, even when the next
    // instruction starts with a byte resembling a memory ModRM.
    for payload in 0..=255 {
        check(&[0xc5, payload], 0x77, 0x04, true);
        check(&[0xc4, 0x01, payload], 0x77, 0x85, true);
    }
    // Sweep each payload byte independently, including malformed widths,
    // address extension bits, invalid masks and embedded rounding.
    let mut seed = 0x1066_f20f_58c4_e143;
    for byte in 0..=255 {
        for op in 0..=255 {
            let other = next(&mut seed).to_le_bytes();
            for prefix in [
                &[0xc5, byte][..],
                &[0xc4, 0x41, byte],
                &[0xc4, byte, 0x7d],
                &[0x62, byte, 0x7d, 0x48],
                &[0x62, 0xf1, byte, other[1]],
                &[0x62, 0xf1, other[2] | 4, byte],
            ] {
                check(prefix, op, other[0], other[3] == 0);
            }
        }
    }
    println!("Vector matrix {row} buffers, {counts:?}");
}

/// Use only with a matched archive implementing AVX10 as an alternative
/// to the converged AVX-512 subsets. VEX requirements remain separate.
#[cfg(compare_avx10)]
pub(super) fn convergence() {
    let mut counts = Counts::default();
    let mut row = 0;
    for (bytes, converged) in [
        (&[0xc5, 0xf8, 0x77][..], false),
        (&[0xc4, 0xe2, 0x7d, 0x18, 0x00], false),
        (&[0xc4, 0xe2, 0x7d, 0x18, 0xc0], false),
        (&[0x62, 0xf1, 0x7c, 0x48, 0x58, 0xc1], true),
        (&[0x62, 0xf2, 0x7d, 0x08, 0x18, 0xc0], true),
        (&[0x62, 0xf2, 0x7d, 0x48, 0x19, 0xc0], true),
        (&[0x62, 0xf2, 0x7d, 0x48, 0x78, 0x00], true),
        (&[0x62, 0xf2, 0xfd, 0xc9, 0x5a, 0x44, 0x25, 0xfe], true),
    ] {
        for high in [0, original::AVX10] {
            for options in [0, original::STRICT_ENCODING] {
                let profile = old::Profile::new(old::Target::X86, 64)
                    .with_extensions_hi(high)
                    .with_options(options);
                let (i, _) = original::decode_fields(profile, bytes, IP, true).unwrap();
                assert_eq!(i.bytes, bytes);
                assert_eq!(
                    i.available,
                    converged && high != 0,
                    "{bytes:02x?} {profile:?}"
                );
                let site = Site {
                    label: "AVX10 availability",
                    row,
                    mode: 64,
                    bytes,
                    ip: IP,
                };
                for n in 0..=bytes.len() {
                    for last in [true, false] {
                        site.check_profile(&mut counts, profile, n, last);
                    }
                }
                row += 1;
            }
        }
    }
    println!("AVX10 availability {row} buffers, {counts:?}");
}
