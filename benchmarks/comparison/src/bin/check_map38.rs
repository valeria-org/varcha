//! Independent map 0F38 decoder and instruction-info comparison. See MAP38.md.
mod map_check;
use map_check::{Census, Comparison, fixtures};
use std::collections::BTreeSet;

fn legacy(check: &mut Comparison) -> Census {
    let mut census = Census::default();
    for mode in [16, 32, 64] {
        let mut visit = |b: &[u8]| check.case(&mut census, mode, b, false);
        for op in 0..=255 {
            for mr in [0x53, 0xd3, 0x33] {
                visit(&[0x66, 0x0f, 0x38, op, mr, 0x7f, 0, 0]);
                visit(&[0x66, 0x67, 0x0f, 0x38, op, mr, 0x7f, 0, 0]);
                visit(&[0x66, 0x66, 0x0f, 0x38, op, mr, 0x7f, 0, 0]);
                if mode == 64 {
                    for rex in 0x40..=0x4f {
                        visit(&[0x66, rex, 0x0f, 0x38, op, mr, 0x7f, 0, 0]);
                    }
                }
            }
        }
    }
    census
}

fn vector(check: &mut Comparison) -> Census {
    let mut census = Census::default();
    for mode in [16, 32, 64] {
        let mut visit = |b: &[u8]| check.case(&mut census, mode, b, false);
        for op in 0..=255 {
            for mr in [0x53, 0xd3, 0x0e, 0x87] {
                for pp in 0..=3 {
                    for w in [0, 128] {
                        for source in [0x78, 0x48] {
                            let x = pp | w | source;
                            for l in [0, 4] {
                                visit(&[0xc4, 0xe2, x | l, op, mr, 0x82, 0, 0, 0]);
                            }
                            if pp == 0 {
                                continue;
                            }
                            for ll in [0, 32, 64, 96] {
                                for dec in [0, 3, 0x83, 0x10, 0x93] {
                                    for extensions in
                                        [0xf2, 0xd2, 0xe2, 0xc2, 0x12, 0x22, 0x82, 0xb2]
                                    {
                                        visit(&[
                                            0x62,
                                            extensions,
                                            x | 4,
                                            ll | 8 | dec,
                                            op,
                                            mr,
                                            0x02,
                                            0,
                                            0,
                                            0,
                                        ]);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    census
}

fn ignored_vex_bit(check: &mut Comparison) -> Census {
    let mut census = Census::default();
    for mode in [16, 32, 64] {
        for op in 0..=255 {
            for mr in [0x53, 0xd3] {
                for pp in 0..=3 {
                    for w in [0, 128] {
                        for source in [0x20, 0x38] {
                            for l in [0, 4] {
                                check.case(
                                    &mut census,
                                    mode,
                                    &[0xc4, 0xe2, pp | w | source | l, op, mr, 0x82],
                                    false,
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    census
}

fn bmi(check: &mut Comparison) -> Census {
    let mut census = Census::default();
    for mode in [16, 32, 64] {
        for op in [0xf2, 0xf3, 0xf5, 0xf6, 0xf7] {
            for mr in 0..=255 {
                for pp_l in 0..8 {
                    for w in [0, 128] {
                        for src in [0x18, 0x48] {
                            let bytes = [0xc4, 0xe2, w | src | pp_l, op, mr, 0x15, 0x80, 0, 0, 0];
                            check.case(&mut census, mode, &bytes, false);
                        }
                    }
                }
            }
        }
    }
    census
}

fn scalar_legacy(check: &mut Comparison) -> Census {
    let mut census = Census::default();
    for mode in [16, 32, 64] {
        for addr in [&[][..], &[0x67]] {
            for rex in [0, 0x40, 0x41, 0x44, 0x48, 0x4e, 0x4f] {
                if mode != 64 && rex != 0 {
                    continue;
                }
                let rex_byte = [rex];
                let rex = &rex_byte[..usize::from(rex != 0)];
                for prefixes in [
                    &[][..],
                    &[0x66],
                    &[0xf2],
                    &[0x66, 0xf2],
                    &[0xf2, 0x66],
                    &[0xf3],
                    &[0x66, 0xf3],
                    &[0xf3, 0x66],
                ] {
                    for op in [
                        0x80, 0x81, 0x82, 0x8a, 0x8b, 0xf0, 0xf1, 0xf5, 0xf6, 0xf8, 0xf9, 0xc8,
                        0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xcf, 0xd8, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
                        0xfa, 0xfb, 0xfc,
                    ] {
                        for mr in [0x13, 0x24, 0x35, 0x3e, 0x64, 0xad, 0xc3, 0xe4, 0xff] {
                            let body = [0x0f, 0x38, op, mr, 0x88, 0x12, 0xff, 0xff, 0xff];
                            check.case(
                                &mut census,
                                mode,
                                &[addr, prefixes, rex, &body].concat(),
                                false,
                            );
                        }
                    }
                }
            }
        }
    }
    census
}

fn scalar_vex(check: &mut Comparison) -> Census {
    let mut census = Census::default();
    let (map, ops): (u8, &[u8]) = if check.only_masks {
        (
            1,
            &[
                0x41, 0x42, 0x44, 0x45, 0x46, 0x47, 0x4a, 0x4b, 0x90, 0x91, 0x92, 0x93, 0x98, 0x99,
            ],
        )
    } else {
        (
            2,
            &[
                0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed,
                0xee, 0xef,
            ],
        )
    };
    for mode in [16, 32, 64] {
        for addr in [&[][..], &[0x67]] {
            for ext in (0..=0xe0).step_by(0x20) {
                if mode != 64 && ext < 0xc0 {
                    continue;
                }
                for w in [0, 0x80] {
                    for v in [0, 0x38, 0x40, 0x78] {
                        for pl in 0..8 {
                            for &op in ops {
                                for mr in [0x13, 0x24, 0x35, 0x3e, 0x64, 0xad, 0xc3, 0xe4, 0xff] {
                                    let body = [op, mr, 0x88, 0x12, 0xff, 0xff, 0xff];
                                    let mut visit = |prefix: &[u8]| {
                                        check.case(
                                            &mut census,
                                            mode,
                                            &[addr, prefix, &body].concat(),
                                            false,
                                        );
                                    };
                                    visit(&[0xc4, ext | map, w | v | pl]);
                                    // Two-byte VEX cannot express X, B or W. In
                                    // 16/32-bit code avoid the LDS encodings.
                                    if map == 1
                                        && w == 0
                                        && ext & 0x60 == 0x60
                                        && (mode == 64 || v & 0x40 != 0)
                                    {
                                        visit(&[0xc5, (ext & 0x80) | v | pl]);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    census
}

fn vex_gather(check: &mut Comparison) -> Census {
    let mut census = Census::default();
    for mode in [64, 32, 16] {
        for op in 0x90..=0x93 {
            for ext in [0xe2, 0xc2, 0x82, 0x62, 0x22, 0x02] {
                if mode != 64 && ext < 0xc0 {
                    continue;
                }
                for size in [1, 5, 0x81, 0x85] {
                    for mask in 0..16 {
                        for reg in 0..8 {
                            for sib in [0x24, 0x14, 0x05, 0xbd, 0xa2] {
                                let raw = [
                                    0x67,
                                    0xc4,
                                    ext,
                                    size | mask << 3,
                                    op,
                                    0x44 | reg << 3,
                                    sib,
                                    0x82,
                                ];
                                for bytes in [&raw[1..], &raw[..]] {
                                    check.case(&mut census, mode, bytes, false);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    census
}

fn indexed(check: &mut Comparison) -> Census {
    let mut census = Census::default();
    for mode in [64, 32, 16] {
        for op in [0x90, 0x91, 0x92, 0x93, 0xa0, 0xa1, 0xa2, 0xa3, 0xc6, 0xc7] {
            for group in 0..8 {
                for sib in [0x24, 0x14, 0x05, 0xbd, 0xa2] {
                    for w in [0, 128] {
                        for ll in [0, 32, 64, 96] {
                            for dec in [0, 3, 11, 0x8b, 0x1b] {
                                for ext in [0xf2, 0xd2, 0xe2, 0xc2, 0x12, 0x22, 0x82, 0xb2] {
                                    if mode != 64 && ext < 0xc0 {
                                        continue;
                                    }
                                    for mr in [4, 0x44] {
                                        let raw = [
                                            0x67,
                                            0x62,
                                            ext,
                                            w | 0x7d,
                                            ll | dec,
                                            op,
                                            mr | group << 3,
                                            sib,
                                            0x82,
                                            0,
                                            0,
                                            0,
                                        ];
                                        for bytes in [&raw[1..], &raw[..]] {
                                            check.case(&mut census, mode, bytes, false);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    census
}

fn mmx(check: &mut Comparison, map38: bool) -> Census {
    let mut census = Census::default();
    for mode in [16, 32, 64] {
        for op in 0..=255 {
            let candidate = if map38 {
                matches!(op, 0x00..=0x0b | 0x1c..=0x1e)
            } else {
                matches!(op, 0x2a | 0x2c | 0x2d | 0x60..=0x77 | 0x7e | 0x7f | 0xc4 | 0xc5 | 0xd1..=0xfe)
            };
            if !candidate {
                continue;
            }
            for addr in [&[][..], &[0x67]] {
                for pp in [
                    &[][..],
                    &[0x66],
                    &[0xf2],
                    &[0xf3],
                    &[0x66, 0xf2],
                    &[0x66, 0xf3],
                ] {
                    if map38 && !pp.is_empty() {
                        continue;
                    }
                    for rex in core::iter::once(0).chain(0x40..=0x4f) {
                        if mode != 64 && rex != 0 {
                            continue;
                        }
                        let prefix = [rex];
                        let head = &prefix[..usize::from(rex != 0)];
                        let map = if map38 {
                            &[0x0f, 0x38][..]
                        } else {
                            &[0x0f][..]
                        };
                        for mr in [
                            0x00, 0x0d, 0x2c, 0x44, 0x7e, 0x80, 0xc0, 0xcb, 0xd3, 0xda, 0xe3, 0xeb,
                            0xf3, 0xff,
                        ] {
                            let body = [op, mr, 0x88, 0x12, 0xff, 0xff, 0xff, 0xa5];
                            check.case(
                                &mut census,
                                mode,
                                &[addr, pp, head, map, &body].concat(),
                                false,
                            );
                        }
                    }
                }
            }
        }
    }
    census
}

fn main() {
    let mut mixed = Comparison::new(map_check::MMX0F);
    for (name, census, expected) in [
        (
            "MMX 0F InstructionInfo",
            fixtures(&mut mixed, true),
            (12_473, 182),
        ),
        (
            "MMX 0F DecoderTest",
            fixtures(&mut mixed, false),
            (581, 581),
        ),
        ("MMX 0F sweep", mmx(&mut mixed, false), (245_784, 38_836)),
    ] {
        println!(
            "{name} matched {} out of {} inputs, {} forms",
            census.accepted,
            census.candidates,
            census.forms.len()
        );
        assert_eq!((census.candidates, census.accepted), expected, "{name}");
        assert_eq!(census.forms.len(), 87, "{name}");
    }
    assert_eq!(mixed.supported.len(), 87);
    let mut check = Comparison::new(1 << 30);
    let examples = fixtures(&mut check, true);
    let mut all = BTreeSet::new();
    let mut movrs = 0;
    for (name, census, expected) in [
        ("InstructionInfo", examples, (12_473, 3_168, 1262)),
        (
            "DecoderTest",
            fixtures(&mut check, false),
            (20_867, 20_537, 1262),
        ),
        ("legacy", legacy(&mut check), (19_200, 4_350, 73)),
        ("MMX 0F38 sweep", mmx(&mut check, true), (7_980, 7_980, 15)),
        (
            "scalar legacy",
            scalar_legacy(&mut check),
            (34_992, 8_100, 64),
        ),
        (
            "VEX CMPccXADD",
            scalar_vex(&mut check),
            (221_184, 12_288, 32),
        ),
        ("VEX/EVEX", vector(&mut check), (5_996_544, 323_194, 1052)),
        ("VEX BMI", bmi(&mut check), (122_880, 28_800, 24)),
        ("VSIB", indexed(&mut check), (1_024_000, 155_200, 64)),
        ("VEX gather", vex_gather(&mut check), (204_800, 125_440, 16)),
        (
            "VEX.vvvv",
            ignored_vex_bit(&mut check),
            (49_152, 3_958, 283),
        ),
    ] {
        println!(
            "{name} matched {} accepted out of {} inputs, {} forms",
            census.accepted,
            census.candidates,
            census.forms.len()
        );
        assert_eq!(
            (census.candidates, census.accepted, census.forms.len()),
            expected,
            "{name}"
        );
        movrs += census.movrs;
        all.extend(census.forms);
    }
    println!(
        "{} Varcha forms, {} iced codes",
        all.len(),
        check.supported.len()
    );
    assert_eq!(all.len(), 1262);
    assert_eq!(check.supported.len(), 1265);
    println!("{movrs} MOVRS cases outside the fork's overlap");
    assert_eq!(movrs, 412);

    let mut masks = Comparison::new(1 << 30);
    masks.only_masks = true;
    for (name, census, expected) in [
        (
            "VEX mask InstructionInfo",
            fixtures(&mut masks, true),
            (12_473, 59),
        ),
        (
            "VEX mask DecoderTest",
            fixtures(&mut masks, false),
            (474, 474),
        ),
        ("VEX mask sweep", scalar_vex(&mut masks), (217_728, 6_822)),
    ] {
        println!(
            "{name} matched {} accepted out of {} inputs, {} forms",
            census.accepted,
            census.candidates,
            census.forms.len()
        );
        assert_eq!((census.candidates, census.accepted), expected, "{name}");
        assert_eq!(census.forms.len(), 59, "{name}");
        assert!(all.is_disjoint(&census.forms));
    }
    assert_eq!(masks.supported.len(), 55);
}
