//! Exercise both hits and misses against decode_inner. The public direct
//! and compact paths share the optimized recognizer, so neither is an oracle.
use super::*;

const IP: u64 = u64::MAX - 4;

fn profiles() -> [Profile; 7] {
    let bare = Profile::new(Target::X86, 64);
    [
        DEFAULT,
        DEFAULT.with_options(ALL_FEATURES | STRICT_ENCODING),
        bare,
        bare.with_options(AVX),
        bare.with_options(AVX2),
        bare.with_options(AVX512F),
        bare.with_extensions_hi(AVX10),
    ]
}

fn check(p: Profile, bytes: &[u8], last: bool) {
    let expected = ordinary(p, bytes, IP, last);
    let summary = expected.map(|(i, _)| Summary::from_instruction(&i, 71));
    let decoder = CompactDecoder::new(p).unwrap();
    let result = decoder.decode(bytes, IP, last);
    assert_eq!(
        decode_fields(p, bytes, IP, last),
        expected,
        "{bytes:02x?} {p:?} {last}"
    );
    assert_eq!(
        result.map(|v| v.expand_fields()),
        expected,
        "{bytes:02x?} {p:?} {last}"
    );
    assert_eq!(
        decoder.summary_at(bytes, IP, 71, last),
        summary,
        "{bytes:02x?} {p:?} {last}"
    );
    if let Ok((i, fields)) = expected {
        let v = result.unwrap();
        assert_eq!(v.summary(71), summary.unwrap());
        assert_eq!(v.modifiers(), i.modifiers);
        assert_eq!(v.fields(), fields);
        let mut operands = [Operand::Imm(u64::MAX); 5];
        assert_eq!(v.operands_into(&mut operands), fields);
        assert_eq!(operands, i.operands);
    }
}

#[test]
fn packed_moves_and_neighboring_selectors() {
    // Rotate profiles rather than multiplying all dimensions. The short
    // input test below checks every profile on each representative.
    let policies = profiles();
    let mut cases = 0;
    for op in [0x10, 0x11, 0x28, 0x29, 0x6f, 0x7f] {
        for pp in 0..4 {
            // High register, SIB+disp8, RIP-relative and no-base SIB.
            for (mr, next) in [(0xc7, 0xff), (0x4c, 0x9a), (0x0d, 0xf6), (0x04, 0x25)] {
                let mut probe = |prefix: &[u8]| {
                    let mut data = [0x90; 16];
                    let at = prefix.len();
                    data[..at].copy_from_slice(prefix);
                    data[at..at + 7].copy_from_slice(&[op, mr, next, 0x80, 0xff, 0xff, 0xff]);
                    check(policies[cases % policies.len()], &data, cases & 1 == 0);
                    cases += 1;
                };
                for payload in [0xf8, 0x7c, 0x74] {
                    probe(&[0xc5, payload | pp]);
                }
                for w in [0, 0x80] {
                    for (vex, evex) in [(0xe1, 0xf1), (0x01, 0x01)] {
                        for payload in [0x78, 0x7c, 0x04] {
                            probe(&[0xc4, vex, w | payload | pp]);
                        }
                        // Reserved V' and vvvv, merging and zeroing,
                        // zeroing without a mask, b and reserved LL.
                        for ll in [0, 0x20, 0x40, 0x60] {
                            for (v, flags) in [
                                (0x7c, 0x08),
                                (0x7c, 0x00),
                                (0x04, 0x08),
                                (0x7c, 0x0b),
                                (0x7c, 0x89),
                                (0x7c, 0x88),
                                (0x7c, 0x18),
                            ] {
                                probe(&[0x62, evex, w | v | pp, ll | flags]);
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(cases, 12_192);
}

#[test]
fn move_cuts_and_following_bytes() {
    for raw in [
        &[0xc5, 0xf8, 0x77][..], // no ModRM
        &[0xc5, 0xfc, 0x11, 0x4c, 0x24, 0x80],
        &[0xc4, 0x01, 0xfd, 0x7f, 0x05, 0xf7, 0xff, 0xff, 0xff],
        &[0x62, 0x01, 0x7c, 0x48, 0x10, 0xc7],
        &[0x62, 0xf1, 0xfe, 0x48, 0x7f, 0x04, 0x25, 1, 2, 3, 4],
        &[0x62, 0x81, 0x7c, 0x28, 0x11, 0x4c, 0x9a, 0x80],
        &[0x62, 0xf1, 0x7c, 0xc9, 0x11, 0x4c, 0x9a, 0x80], // zeroing store
        &[0x62, 0xf9, 0x7c, 0x48, 0x10, 0x08],             // APX base
        &[0x62, 0xf1, 0x78, 0x48, 0x10, 0x04, 0xa2],       // APX index
        &[0x62, 0xf1, 0x7c, 0x68, 0x10, 0xc0],             // reserved length
        &[0x62, 0xf1, 0x7c, 0x58, 0x58, 0x44, 0x24, 0x80], // broadcast
        &[0x62, 0xf1, 0x7c, 0x78, 0x58, 0xc1],             // rounding
    ] {
        let mut data = [0xff; 16];
        data[..raw.len()].copy_from_slice(raw);
        for p in profiles()
            .into_iter()
            .chain([DEFAULT.with_extensions_hi(KNC)])
        {
            for n in 0..=data.len() {
                for last in [true, false] {
                    check(p, &data[..n], last);
                }
            }
        }
    }
}

// Both readers use evex::length. Pin the length decision independently
// of form selection, source validity and subsequent decorator validation.
#[test]
fn evex_length_controls() {
    let original = EVEX | (3 << 16);
    for ll in 0u8..=3 {
        let length = |byte, pp, b, register| {
            let mut mods = original;
            let p2 = (ll << 5) | b | 0x0b;
            evex::length(byte, pp, false, p2, register, &mut mods).map(|size| (size, mods))
        };
        let invalid = Err(Error::Invalid);
        let normal = |size| {
            if ll == 3 {
                invalid
            } else {
                Ok((size, original))
            }
        };
        let packed = [16, 32, 64, 0][usize::from(ll)];
        for register in [true, false] {
            assert_eq!(length(0x10, 0, 0, register), normal(packed));
            assert_eq!(length(0x10, 2, 0, register), normal(16));
            for op in [0x2e, 0x2f] {
                assert_eq!(
                    length(op, 2, 0, register),
                    if ll == 0 { normal(16) } else { invalid }
                );
            }
        }
        let rounded = original | (u64::from(ll + 1) << 21);
        assert_eq!(length(0x58, 0, 0x10, true), Ok((64, rounded)));
        assert_eq!(length(0x58, 2, 0x10, true), Ok((16, rounded)));
        assert_eq!(length(0x5d, 0, 0x10, true), Ok((64, original | (5 << 21))));
        assert_eq!(length(0xe6, 2, 0x10, true), Ok((64, original)));
        assert_eq!(length(0x10, 0, 0x10, true), invalid);
        assert_eq!(
            length(0x58, 0, 0x10, false),
            normal(packed).map(|(n, m)| (n, m | BROADCAST))
        );
    }
}
