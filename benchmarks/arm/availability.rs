//! Differential for the A64 Advanced SIMD availability change. Compare against
//! the snapshot with structural scalar FP but before structural Advanced SIMD.
//! Assigned overlapping FP pair loads use the adjacent distinct-destination
//! reference word. Every other positive must match the old enabled profile.
use current::*;
use varcha_core::{Error, Instruction, State};
fn main() {
    let full = A64.with_options(
        FP16 | CRYPTO_EXT
            | RDM
            | DOTPROD
            | FHM
            | FCMA
            | BF16
            | I8MM
            | JSCVT
            | FRINTTS
            | CRC32
            | FPRCVT,
    );
    let mut baseline = 0u64;
    let mut retained = 0u64;
    let mut invalid = 0u64;
    let mut constrained = 0u64;
    let profiles = [
        0,
        FP16,
        FRINTTS | FCMA,
        DOTPROD | RDM | BF16,
        I8MM | FHM,
        NO_FP,
        NO_ASIMD,
        NO_ASIMD | FP16 | FRINTTS,
        NO_ASIMD | NO_FP,
    ];
    let readers = profiles.map(|f| CompactDecoder::new(A64.with_options(f)).unwrap());
    for prefix in [
        0x0eu32, 0x2e, 0x4e, 0x6e, 0x5e, 0x7e, 0x0f, 0x2f, 0x4f, 0x6f, 0x5f, 0x7f, 0xce, 0x1e,
        0x9e, 0x1f, 0x1c, 0x5c, 0x9c, 0xdc, 0x2c, 0x2d, 0x6c, 0x6d, 0xac, 0xad, 0xec, 0xed, 0x3c,
        0x3d, 0x7c, 0x7d, 0xbc, 0xbd, 0xfc, 0xfd, 0x0c, 0x4c, 0x0d, 0x4d,
    ] {
        for k in 0u32..16384 {
            for tail in [0x20, 0x41] {
                let w = (prefix << 24) | (k << 10) | tail;
                let bytes = w.to_le_bytes();
                let src = archived::decode(full, &bytes, 4, State::default(), true);
                let dst = current::decode(full, &bytes, 4, State::default(), true);
                let overlap =
                    w & 0x3e40_0000 == 0x2c40_0000 && w >> 30 != 3 && w & 31 == w >> 10 & 31;
                if overlap {
                    assert_eq!(src, Err(Error::Invalid));
                    // Compare with the archived reading after changing only Rt2.
                    let distinct = (w ^ (1 << 10)).to_le_bytes();
                    let (mut pair, state) =
                        archived::decode(full, &distinct, 4, State::default(), true).unwrap();
                    pair.bytes = &bytes;
                    pair.available = false;
                    pair.operands[1] = pair.operands[0];
                    assert_eq!(dst, Ok((pair, state)), "{w:08x}");
                    assert!(load::effects(&pair).unwrap().constrained);
                    constrained += 1;
                } else {
                    assert_eq!(src, dst, "{w:08x} enabled");
                }
                baseline += 1;
                for reader in &readers {
                    let p = reader.profile();
                    let a = archived::decode(p, &bytes, 4, State::default(), true);
                    let b = current::decode(p, &bytes, 4, State::default(), true);
                    if a == b {
                        continue;
                    }
                    let old = if overlap && p.options & NO_FP == 0 {
                        Error::Invalid
                    } else {
                        Error::Unsupported
                    };
                    assert_eq!(a, Err(old), "{w:08x} {b:?}");
                    match b {
                        Ok((i, s)) => {
                            let (x, t) = dst.expect("expected known reference shape");
                            assert_eq!(s, t);
                            assert_eq!(
                                i,
                                Instruction {
                                    profile: p,
                                    available: false,
                                    ..x
                                }
                            );
                            assert_eq!(simd::effects(&i), simd::effects(&x));
                            let (v, next) = reader.read(&bytes, 4, State::default(), true).unwrap();
                            assert_eq!(next, s);
                            assert_eq!(
                                reader.scan(&bytes, 4, State::default(), 11, true),
                                Ok((varcha_core::Summary::from_instruction(&i, 11), s))
                            );
                            assert!(!v.is_available());
                            assert_eq!(v.expand(), i);
                            let mut out = [0xdd; 4];
                            let op = simd::Op::of(&i).expect("ASIMD only");
                            let refusal = if overlap {
                                Error::Operand
                            } else {
                                Error::Profile
                            };
                            assert_eq!(
                                simd::assemble(p, 4, op, i.operands()),
                                Err(refusal),
                                "{w:08x} {i:?}"
                            );
                            for available in [true, false] {
                                assert_eq!(
                                    encode(&Instruction { available, ..i }, 4, &mut out),
                                    Err(refusal),
                                    "{w:08x} {i:?}"
                                );
                            }
                            assert_eq!(out, [0xdd; 4]);
                            if overlap {
                                assert!(load::effects(&i).unwrap().constrained);
                                constrained += 1;
                            } else {
                                retained += 1;
                            }
                        }
                        Err(Error::Invalid) => {
                            assert_eq!(src, Err(Error::Invalid), "{w:08x}");
                            invalid += 1;
                        }
                        err => panic!("{w:08x} {a:?} {err:?}"),
                    }
                }
            }
        }
    }
    assert_eq!(
        (baseline, retained, invalid, constrained),
        (1_310_720, 1_547_226, 794_672, 30_720)
    );
    println!(
        "full={baseline} compared={} retained={retained} invalid={invalid} constrained={constrained}",
        baseline * profiles.len() as u64
    );
}
