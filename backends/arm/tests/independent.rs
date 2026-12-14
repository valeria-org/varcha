//! Independent boundary checks. Exact spellings and words were checked with
//! LLVM MC 21.1.0, -triple=aarch64 -mattr=+fullfp16 -show-encoding.
use varcha_arm::*;
#[cfg(all(feature = "encode", feature = "format"))]
use varcha_core::Error;
use varcha_core::{Operand, State};

#[test]
#[cfg(all(feature = "encode", feature = "format"))]
fn llvm_high_registers_and_transfer_limits() {
    // Decimal floats are shortened without changing their numerical value.
    // The final literal offsets use a nonzero IP for absolute target display.
    let samples = [
        (0x1e77f01fu32, "fmov d31, #-31.0"),
        (0x1ee8301f, "fmov h31, #0.1328125"),
        (0x6f06f5ff, "fmov v31.2d, #-0.2421875"),
        (0x0f01ffdf, "fmov v31.4h, #30.0"),
        (0x4f00f5ff, "fmov v31.4s, #3.875"),
        (0x9e6603ff, "fmov xzr, d31"),
        (0x1ee703ff, "fmov h31, wzr"),
        (0x9eae03ff, "fmov xzr, v31.d[1]"),
        (0x1e1883ff, "fcvtzs wzr, s31, #32"),
        (0x9ec303ff, "ucvtf h31, xzr, #64"),
        (0x1ffdf3df, "fnmsub h31, h30, h29, h28"),
        (0x1efef7ff, "fccmpe h31, h30, #15, nv"),
        (0x1e7defdf, "fcsel d31, d30, d29, al"),
        (0x1e6023e8, "fcmp d31, #0.0"),
        (0x6e5d17df, "faddp v31.8h, v30.8h, v29.8h"),
        (0x6e7dc7df, "fmaxnmp v31.2d, v30.2d, v29.2d"),
        (0x6eb0cbdf, "fminnmv s31, v30.4s"),
        (0x4e216bdf, "fcvtn2 v31.8h, v30.4s"),
        (0x4e217bdf, "fcvtl2 v31.4s, v30.8h"),
        (0x4f40ffdf, "fcvtzs v31.2d, v30.2d, #64"),
        (0x6e1f7fdf, "mov v31.b[15], v30.b[15]"),
        (0x4e181fff, "mov v31.d[1], xzr"),
        (0x0e1e3fff, "umov wzr, v31.h[7]"),
        (0x3dffffff, "ldr q31, [sp, #65520]"),
        (0xada07fff, "stp q31, q31, [sp, #-1024]!"),
        (0xacdffbff, "ldp q31, q30, [sp], #1008"),
        (0xfc5003ff, "ldur d31, [sp, #-256]"),
        (0x5c80001f, "ldr d31, 0x0"),
        (0x9c7fffff, "ldr q31, 0x1ffffc"),
    ];
    for (word, expected) in samples {
        let bytes = word.to_le_bytes();
        let ip = 0x100000;
        let (i, _) = decode(A64.with_options(FP16), &bytes, ip, State::default(), true).unwrap();
        let mut text = String::new();
        format(&i, varcha_core::Syntax::Default, &mut text).unwrap();
        assert_eq!(text, expected, "{word:08x}");
        let mut out = [0xaa; 4];
        assert_eq!(encode(&i, ip, &mut out[..3]), Err(Error::Capacity(4)));
        assert_eq!(out, [0xaa; 4]);
        assert_eq!(encode(&i, ip, &mut out), Ok(4));
        assert_eq!(out, bytes);
    }
}

#[test]
fn every_fmov_immediate_has_exact_ieee_bits() {
    use FpView::*;
    for (base, view, vector) in [
        (0x1ee01000, H, false),
        (0x1e201000, S, false),
        (0x1e601000, D, false),
        (0x0f00fc00, V4H, true),
        (0x4f00fc00, V8H, true),
        (0x0f00f400, V2S, true),
        (0x4f00f400, V4S, true),
        (0x6f00f400, V2D, true),
    ] {
        for encoded in 0u32..256 {
            let fields = if vector {
                (encoded / 32) << 16 | (encoded % 32) << 5
            } else {
                encoded << 13
            };
            let raw = (base | fields | 31).to_le_bytes();
            let (i, _) = decode(A64.with_options(FP16), &raw, 0, State::default(), true).unwrap();
            let sign = if encoded >= 128 { -1.0 } else { 1.0 };
            let magnitude = 1.0 + f64::from(encoded % 16) / 16.0;
            let scale = [2.0, 4.0, 8.0, 16.0, 0.125, 0.25, 0.5, 1.0][(encoded as usize / 16) % 8];
            let value: f64 = sign * magnitude * scale;
            assert_eq!(fp_immediate(&i), Some(value), "{view:?} {encoded}");
            let single = (value as f32).to_bits();
            let bits = match view.element_bits() {
                16 => {
                    // All expanded immediates are normalized and exactly representable in half precision.
                    let sign = (single >> 16) & 0x8000;
                    let fraction = (single >> 13) & 0x3ff;
                    let exponent = ((single >> 23) & 255) - 112;
                    u64::from(sign | (exponent << 10) | fraction)
                }
                32 => u64::from(single),
                64 => value.to_bits(),
                _ => unreachable!(),
            };
            assert_eq!(
                i.operands(),
                &[Operand::Reg(view.reg(31).unwrap()), Operand::Imm(bits)]
            );
            assert_eq!((i.effects.reads, i.effects.writes), (0, 1));
            if view.element_bits() == 16 {
                let mut expected = i;
                expected.profile = A64;
                expected.available = false;
                assert_eq!(
                    decode(A64, &raw, 0, State::default(), true).unwrap().0,
                    expected
                );
            }
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 4];
                assert_eq!(encode(&i, 0, &mut out), Ok(4));
                assert_eq!(out, raw);
            }
        }
    }
}

#[test]
fn conditional_flags_and_upper_lane_merges() {
    for cc in 0u8..16 {
        let expected = match cc {
            0 | 1 => ZF,
            2 | 3 => CF,
            4 | 5 => NF,
            6 | 7 => VF,
            8 | 9 => CF | ZF,
            10 | 11 => NF | VF,
            12 | 13 => NF | VF | ZF,
            _ => 0,
        };
        for (base, written) in [(0x1e7d0fdf, 0), (0x1efe07ff, NZCV), (0x1efe07ef, NZCV)] {
            let bytes = (base | (u32::from(cc) << 12)).to_le_bytes();
            let (i, _) = decode(A64.with_options(FP16), &bytes, 0, State::default(), true).unwrap();
            assert_eq!(condition(&i), Some(cc));
            assert_eq!((i.effects.read, i.effects.written), (expected, written));
        }
    }
    for (word, reads) in [
        (0x4e216bdfu32, 3), // FCVTN2 retains the low half.
        (0x4e217bdf, 2),    // FCVTL2 reads the upper half of the source.
        (0x6e1f7fdf, 3),    // INS retains unselected lanes.
        (0x9eaf03ff, 3),    // FMOV writes the high half.
        (0x9eae03ff, 2),    // FMOV reads the high half.
    ] {
        let raw = word.to_le_bytes();
        let (i, _) = decode(A64, &raw, 0, State::default(), true).unwrap();
        assert_eq!((i.effects.reads, i.effects.writes), (reads, 1));
    }
}
