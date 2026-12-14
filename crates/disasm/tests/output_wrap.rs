//! A wrapped destination occupies low bytes even when map IPs stay linear.
#![cfg(all(
    feature = "layout",
    any(
        feature = "x86",
        feature = "wip-arm32",
        feature = "wip-power",
        feature = "wip-mips"
    )
))]
use varcha::*;

fn check_tail(p: Profile, bytes: &[u8], base: u64, low: u64, expected_len: usize) {
    let i = step(p, bytes, 0x100, State::default(), true).unwrap().0;
    let high = Block {
        base,
        statements: &[Statement::Instruction(i)],
    };
    for (addr, overlap) in [(0, true), (low - 1, true), (low, false)] {
        let other = Block {
            base: addr,
            statements: &[Statement::Data(&[0x5a])],
        };
        for blocks in [[other, high], [high, other]] {
            let mut out = [0xcc; 16];
            let mut map = [Mapping::default(); 2];
            let result = assemble(&blocks, &mut map, &mut out);
            if overlap {
                let expected = Err(Failure {
                    statement: 1,
                    reason: Error::Overlap,
                });
                assert_eq!(result, expected, "{p:?}");
                assert_eq!(out, [0xcc; 16]);
                assert_eq!(assemble(&blocks, &mut map, &mut []), expected);
            } else {
                assert_eq!(result, Ok(expected_len + 1), "{p:?}");
                let mut records = 0;
                visit_layout(&blocks, &map, &out[..expected_len + 1], |_| records += 1).unwrap();
                assert_eq!(layout_record_count(&blocks, &map).unwrap(), records);
            }
        }
    }
}

#[test]
fn narrow_instructions_cover_low_output_bytes() {
    #[cfg(feature = "wip-power")]
    check_tail(
        power::PPC32.with_options(power::VLE),
        &[0x18, 0xe1, 1, 62],
        0xffff_fffe,
        2,
        4,
    );
    #[cfg(feature = "wip-arm32")]
    check_tail(arm::THUMB, &[0xaf, 0xf3, 0, 0x80], 0xffff_fffe, 2, 4);
    #[cfg(feature = "wip-mips")]
    check_tail(
        mips::MIPS32.with_options(mips::MICROMIPS),
        &[0x64, 0x30, 0xf4, 0xff],
        0xffff_fffe,
        2,
        4,
    );
    #[cfg(feature = "x86")]
    for mode in [16, 32] {
        let p = Profile::new(Target::X86, mode);
        check_tail(p, &[0x83, 0xc0, 1], (1u64 << mode) - 2, 1, 3);
    }
}

#[cfg(any(feature = "wip-arm32", feature = "wip-power"))]
#[test]
fn final_width_controls_overlap_after_expansion() {
    let cases: &[(Profile, &[u8], u64, usize)] = &[
        #[cfg(feature = "wip-arm32")]
        (arm::THUMB, &[0, 0xb1], 0xffff_fffc, 6),
        #[cfg(feature = "wip-power")]
        (
            power::PPC32.with_options(power::VLE),
            &[0xe1, 0],
            0xffff_fff6,
            12,
        ),
    ];
    for &(p, raw, base, len) in cases {
        let i = step(p, raw, 0, State::default(), true).unwrap().0;
        let blocks = [
            Block {
                base,
                statements: &[Statement::Reference(i, i.operands().len() - 1, Label(1))],
            },
            Block {
                base: 0,
                statements: &[Statement::Data(&[1])],
            },
        ];
        let mut map = [Mapping::default(); 2];
        let mut out = [0xcc; 16];
        let options = Options {
            branches: BranchPolicy::Direct,
            symbols: &[Symbol {
                label: Label(1),
                address: 0x200000,
            }],
        };
        assert_eq!(
            assemble_with(&blocks, &mut map, &mut out, options),
            Err(Failure {
                statement: 1,
                reason: Error::Overlap
            })
        );
        assert_eq!(out, [0xcc; 16]);
        assert_eq!(
            assemble_with(&blocks[..1], &mut map, &mut out, options),
            Ok(len)
        );
        let mut targets = Vec::new();
        visit_layout(&blocks[..1], &map[..1], &out[..len], |r| {
            if let Record::Fixup(f) = r {
                targets.push((f.target, f.label));
            }
        })
        .unwrap();
        assert_eq!(
            targets[targets.len() - 2..],
            [(2, None), (0x200000, Some(Label(1)))]
        );
    }
}

#[cfg(feature = "x86")]
#[test]
fn lifted_origins_remain_linear_and_padding_counts() {
    let p = Profile::new(Target::X86, 16);
    let i = step(p, &[0x90], 0, State::default(), true).unwrap().0;
    let items = [
        Statement::Instruction(i),
        Statement::Data(&[1]),
        Statement::Align {
            alignment: 4,
            fill: 0,
        },
    ];
    let mut map = [Mapping::default(); 4];
    let mut out = [0xcc; 8];
    for (addr, n) in [(0, 2), (2, 3)] {
        let low = Block {
            base: addr,
            statements: &[Statement::Data(&[0])],
        };
        let normal = Block {
            base: 0xffff,
            statements: &items,
        };
        let lifted = Block {
            base: 0x1_ffff,
            statements: &items,
        };
        assert_eq!(
            assemble(&[low, normal], &mut map, &mut out),
            Err(Failure {
                statement: n,
                reason: Error::Overlap
            })
        );
        assert_eq!(assemble(&[low, lifted], &mut map, &mut out), Ok(6));
        assert_eq!(map[2].ip, 0x2_0000);
    }
    // Exactly one window of bytes fits. One extra byte aliases the first.
    let spans = [
        Statement::Instruction(i),
        Statement::Data(&[0; 65535]),
        Statement::Data(&[0]),
    ];
    assert_eq!(
        assemble(
            &[Block {
                base: 0,
                statements: &spans[..2]
            }],
            &mut map,
            &mut []
        ),
        Err(Failure {
            statement: 2,
            reason: Error::Capacity(65536)
        })
    );
    assert_eq!(
        assemble(
            &[Block {
                base: 0,
                statements: &spans
            }],
            &mut map,
            &mut []
        ),
        Err(Failure {
            statement: 2,
            reason: Error::Overlap
        })
    );
}

#[cfg(feature = "x86")]
#[test]
fn two_different_widths_share_the_low_tail() {
    let i = |mode, ip| {
        step(
            Profile::new(Target::X86, mode),
            &[0x83, 0xc0, 1],
            ip,
            State::default(),
            true,
        )
        .unwrap()
        .0
    };
    let high = Block {
        base: 0xfffe,
        statements: &[Statement::Instruction(i(16, 0))],
    };
    let higher = Block {
        base: 0xffff_fffe,
        statements: &[Statement::Instruction(i(32, 8))],
    };
    let mut map = [Mapping::default(); 2];
    assert_eq!(
        assemble(&[high, higher], &mut map, &mut []),
        Err(Failure {
            statement: 1,
            reason: Error::Overlap
        })
    );
}
