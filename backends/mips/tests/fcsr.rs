//! Physical fields follow MIPS64 Volume I-A 6.01, tables 6.8–6.13.
//! Standard words use Volume II-A 6.06. The microMIPS counterparts are
//! independently assembled LLVM witnesses and the pre-R6 PS table.
use varcha_core::{Error, Operand::Reg, Profile, State};
use varcha_mips::{
    fcsr::{self, Rounding::*},
    *,
};

fn bytes(p: Profile, w: u32) -> [u8; 4] {
    if p.options & BIG_ENDIAN != 0 {
        w.to_be_bytes()
    } else if p.options & MICROMIPS != 0 {
        w.rotate_left(16).to_le_bytes()
    } else {
        w.to_le_bytes()
    }
}

fn fields(p: Profile, w: u32) -> fcsr::Effects {
    let wire = bytes(p, w);
    let i = decode(p, &wire, 0, State::default(), true).unwrap().0;
    let e = fcsr::effects(&i).unwrap_or_else(|| panic!("{i:?}"));
    assert_eq!(e.written & e.conditional, 0);
    #[cfg(feature = "asm")]
    if i.available {
        let copy = fp_from_code(p, 0, i.code, i.operands()).unwrap();
        assert_eq!(fcsr::effects(&copy), Some(e));
    } else {
        assert_eq!(
            fp_from_code(p, 0, i.code, i.operands()).unwrap_err(),
            Error::Profile
        );
    }
    e
}
#[test]
fn control_aliases_in_physical_positions() {
    for mode in [MIPS32, MIPS64] {
        for order in [0, BIG_ENDIAN] {
            for micro in [0, MICROMIPS] {
                for r6 in [0, R6] {
                    let p = mode.with_options(order | micro | r6);
                    for (sel, mask, old_input) in [
                        (25, 0xfe80_0000, 0),
                        (26, 0x0003_f07c, 0x0000_0f80),
                        (28, 0x0100_0f83, 0x0003_f000),
                        (31, if r6 != 0 { 0x0103_ffff } else { 0xff83_ffff }, 0),
                    ] {
                        for write in [0, 1] {
                            let w = if micro != 0 {
                                0x5440_103b | sel << 16 | write << 11
                            } else {
                                0x4442_0000 | sel << 11 | write << 23
                            };
                            if sel == 25 && r6 != 0 {
                                assert_eq!(
                                    decode(p, &bytes(p, w), 0, State::default(), true).unwrap_err(),
                                    Error::Unsupported
                                );
                                continue;
                            }
                            let e = fields(p, w);
                            assert_eq!((e.exceptions, e.rounding), (0, None));
                            if write == 0 {
                                assert_eq!(e.read, mask | if sel == 31 { 0x006c_0000 } else { 0 });
                                assert_eq!(e.written | e.conditional, 0);
                            } else {
                                assert_eq!(e.read, old_input);
                                assert_eq!(e.written, mask);
                                assert_eq!(e.conditional, if sel == 31 { 0x0060_0000 } else { 0 });
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn cc0_is_separated_from_cc1_by_fs() {
    for cc in 0..8 {
        for micro in [0, MICROMIPS] {
            let p = MIPS32.with_options(micro);
            let cc_bit = 1 << [23, 25, 26, 27, 28, 29, 30, 31][cc as usize];
            let cmp = if micro == 0 {
                0x46062032 | cc << 8
            } else {
                0x54c400bc | cc << 13
            };
            let br = if micro == 0 {
                0x45010003 | cc << 18
            } else {
                0x43a00003 | cc << 18
            };
            let compare = fields(p, cmp);
            assert_eq!(compare.written, cc_bit | 0x3f000);
            assert_eq!(
                (compare.conditional, compare.exceptions, compare.rounding),
                (0x40, 16, None)
            );
            assert_eq!(
                fields(p, br),
                fcsr::Effects {
                    read: cc_bit,
                    ..Default::default()
                }
            );
            if cc & 1 == 0 {
                let ps = if micro == 0 {
                    0x46c62032 | cc << 8
                } else {
                    0x54c408bc | cc << 13
                };
                let mask = if cc == 0 { 0x0280_0000 } else { cc_bit * 3 };
                assert_eq!(fields(p, ps).written, mask | 0x3f000);
            }
        }
    }
}

#[test]
fn arithmetic_fields_and_rounding() {
    let vectors = [
        (0, 0x46062080, 0x54c41030, 23, Current),        // ADD.S
        (0, 0x46262083, 0x54c411f0, 31, Current),        // DIV.D
        (0, 0x46202084, 0x54444a3b, 17, Current),        // SQRT.D
        (0, 0x46202095, 0x5444523b, 31, Implementation), // RECIP.D
        (0, 0x46202096, 0x5444423b, 31, Implementation), // RSQRT.D
        (0, 0x4600208c, 0x54443b3b, 17, NearestEven),    // ROUND.W.S
        (0, 0x4620208d, 0x54446b3b, 17, TowardZero),     // TRUNC.W.D
        (0, 0x4600208e, 0x54441b3b, 17, TowardPositive), // CEIL.W.S
        (0, 0x4620208f, 0x54444b3b, 17, TowardNegative), // FLOOR.W.D
        (0, 0x460020a5, 0x5444013b, 17, Current),        // CVT.L.S
        (0, 0x46a020a0, 0x54445b7b, 1, Current),         // CVT.S.L
        (0, 0x468020a1, 0x5444337b, 0, None),            // CVT.D.W
        (0, 0x460020a1, 0x5444137b, 16, None),           // CVT.D.S
        (0, 0x462020a0, 0x54441b7b, 23, Current),        // CVT.S.D
        (0, 0x4c8830a0, 0x55061101, 23, Current),        // MADD.S
        (0, 0x46c62080, 0x54c41230, 23, Current),        // ADD.PS
        (R6, 0x4600209a, 0x54820020, 23, Current),       // RINT.S
        (R6, 0x46062098, 0x54c411b8, 23, Current),       // MADDF.S
        (R6, 0x4606209c, 0x54c41003, 16, None),          // MIN.S
        (R6, 0x46862091, 0x54c41445, 16, None),          // CMP.OR.S
    ];
    for (r6, std, micro, exception, rounding) in vectors {
        for order in [0, BIG_ENDIAN] {
            let p = MIPS64.with_options(r6 | order);
            let a = fields(p, std);
            let b = fields(p.with_options(p.options | MICROMIPS), micro);
            assert_eq!(a, b, "{std:08x}, {micro:08x}");
            assert_eq!(
                (a.rounding, a.exceptions),
                (rounding, exception),
                "{std:08x}"
            );
            assert_eq!(a.written, 0x3f000);
            assert_eq!(a.conditional, u32::from(exception) << 2);
            assert_eq!(a.read & 0xf80, u32::from(exception) << 7);
            assert_eq!(
                a.read & 3 != 0,
                matches!(rounding, Current | Implementation)
            );
        }
    }
}

#[test]
fn non_arithmetic_and_legacy_abs() {
    let old = MIPS64;
    let new = MIPS64.with_options(R6);
    for abs in [0x46002085, 0x46202087] {
        assert_eq!(
            fields(old, abs),
            fcsr::Effects {
                read: 0x8_0800,
                conditional: 0x3_f040,
                exceptions: 16,
                ..Default::default()
            }
        );
        assert_eq!(fields(new, abs), fcsr::Effects::default());
    }
    for (p, w) in [
        (old, 0x46002086),
        (old, 0x460620a6),
        (old, 0x46c620ac),
        (old, 0x4c86100f),
        (new, 0x4620209b),
        (new, 0x46062090),
        (new, 0xd482fff8),
    ] {
        assert_eq!(fields(p, w), fcsr::Effects::default());
    }
    let plain = decode(MIPS32, &[0; 4], 0, State::default(), true)
        .unwrap()
        .0;
    assert!(fcsr::effects(&plain).is_none());
}

#[test]
fn unavailable_branch_retains_delay_context() {
    for (mode, word, stride) in [(0, 0x450d0004, 4), (MICROMIPS, 0x43ac0004, 2)] {
        let p = MIPS32.with_options(mode | NO_FPU);
        let wire = bytes(p, word);
        let (i, slot) = decode(p, &wire, 0x1000, State::default(), true).unwrap();
        assert!(!i.available);
        assert_eq!(
            i.operands(),
            [Reg(131), varcha_core::Operand::Target(0x1004 + 4 * stride)]
        );
        assert_eq!(fcsr::effects(&i).unwrap().read, 1 << 27);
        let follower = decode(p, &[0; 4], 0x1004, slot, true).unwrap().0;
        assert_eq!(delay_slot(&follower).unwrap().origin, 0x1000);
        #[cfg(feature = "encode")]
        {
            let mut out = [0xaa; 8];
            assert_eq!(
                encode_pair(&i, &follower, 0x2000, &mut out),
                Err(Error::Profile)
            );
            assert_eq!(out, [0xaa; 8]);
        }
    }
}
