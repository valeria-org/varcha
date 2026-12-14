//! Old IPs wrap in the decoder. Output maps still hold checked absolute spans.
#![cfg(all(
    feature = "relocate",
    any(
        feature = "x86",
        feature = "wip-arm32",
        feature = "wip-mips",
        feature = "wip-power"
    )
))]
use varcha::*;

#[cfg(feature = "x86")]
#[test]
fn source_interiors_across_ip_wrap_are_not_external_targets() {
    for (name, cc, limit, wide) in [
        ("x86-16-early", 0x64, 0xffff, false),
        ("x86-16", 0x74, 0xffff, false),
        ("x86-32", 0x74, 0xffff_ffff, true),
    ] {
        let profile = named_profile(Target::X86, name).unwrap();
        let mut slots = [Statement::Data(&[]); 3];
        let mut map = [Mapping::default(); 3];
        let mut out = [0xcc; 10];
        // The target lies in the displacement byte of the same jump.
        let self_target = [cc, 0xff];
        let b = CodeBlock {
            profile,
            bytes: &self_target,
            ip: limit,
            base: 0x10,
        };
        assert_eq!(
            relocate(b, &mut slots, &mut map, &mut out).unwrap_err(),
            Failure {
                statement: 0,
                reason: Error::Context
            }
        );
        // MOV starts at the last address. Its immediate occupies the low interval.
        let mut raw = [cc, 1, 0xb8, 0x33, 0x44, 0x55, 0x66, 0x90];
        let len = if wide {
            8
        } else {
            raw[5] = 0x90;
            6
        };
        for displacement in 1..len - 3 {
            raw[1] = displacement as u8;
            let block = CodeBlock {
                profile,
                bytes: &raw[..len],
                ip: limit - 2,
                base: 0x10,
            };
            let mut slots = [Statement::Data(&[]); 3];
            assert_eq!(
                relocate(block, &mut slots, &mut map, &mut out).unwrap_err(),
                Failure {
                    statement: 0,
                    reason: Error::Context
                }
            );
            assert_eq!(out, [0xcc; 10]);
        }
        // Exactly the first byte after the immediate is a valid instruction start.
        raw[1] = (len - 3) as u8;
        let block = CodeBlock {
            profile,
            bytes: &raw[..len],
            ip: limit - 2,
            base: 0x10,
        };
        let mut slots = [Statement::Data(&[]); 3];
        let done = relocate(block, &mut slots, &mut map, &mut out).unwrap();
        assert_eq!(done.bytes, len);
        assert_eq!(out[..2], [0x74, raw[1]]);
        assert_eq!(map[2].source, Some(((len - 4) as u64, 1)));
    }
}

#[cfg(feature = "x86")]
#[test]
fn wrapped_source_overlap_is_rejected_and_explicit_references_rebind() {
    let p = named_profile(Target::X86, "x86-16-early").unwrap();
    let ins = |b, ip| Statement::Instruction(step(p, b, ip, State::default(), true).unwrap().0);
    let tail = ins(&[0xb8, 0x33, 0x44], 0xffff);
    let low = ins(&[0x90], 1);
    let mut out = [0xcc; 6];
    let mut map = [Mapping::default(); 3];
    for items in [[tail, low], [low, tail]] {
        assert_eq!(
            assemble(
                &[Block {
                    base: 0x1000,
                    statements: &items
                }],
                &mut map,
                &mut out
            )
            .unwrap_err(),
            Failure {
                statement: 1,
                reason: Error::Overlap
            }
        );
    }
    let i = step(p, &[0x64, 1], 0xfffd, State::default(), true)
        .unwrap()
        .0;
    let items = [
        Statement::Reference(i, 0, Label(0)),
        tail,
        Statement::Bind(Label(0)),
    ];
    let len = assemble(
        &[Block {
            base: 0x1000,
            statements: &items,
        }],
        &mut map,
        &mut out,
    )
    .unwrap();
    assert_eq!(&out[..len], &[0x74, 3, 0xb8, 0x33, 0x44]);
}

#[cfg(any(feature = "wip-arm32", feature = "wip-mips", feature = "wip-power"))]
#[test]
fn variable_length_32_bit_profiles_reject_a_source_in_the_low_halfword() {
    let cases: &[(Profile, [u8; 4], [u8; 2])] = &[
        #[cfg(feature = "wip-arm32")]
        (arm::THUMB, [0, 0xf0, 0, 0xb8], [0, 0xbf]),
        #[cfg(feature = "wip-mips")]
        (
            mips::MIPS32.with_options(mips::MICROMIPS),
            [0x64, 0x30, 0xf4, 0xff],
            [0xd8, 5],
        ),
        #[cfg(feature = "wip-power")]
        (
            power::PPC32.with_options(power::VLE),
            [0x78, 0, 0, 0],
            [0xe8, 0],
        ),
    ];
    for &(p, wide, narrow) in cases {
        let ins = |b, ip| Statement::Instruction(step(p, b, ip, State::default(), true).unwrap().0);
        let tail = ins(&wide, 0xffff_fffe);
        let mut out = [0xcc; 10];
        let mut map = [Mapping::default(); 2];
        for ip in [0, 2] {
            let blocks = [Block {
                base: 0x100,
                statements: &[tail, ins(&narrow, ip)],
            }];
            let result = assemble(&blocks, &mut map, &mut out);
            if ip == 0 {
                assert_eq!(
                    result,
                    Err(Failure {
                        statement: 1,
                        reason: Error::Overlap
                    }),
                    "{p:?}"
                );
                assert_eq!(out, [0xcc; 10]);
            } else {
                assert_eq!(result, Ok(6), "{p:?}");
            }
        }
    }
}

#[cfg(feature = "x86")]
#[test]
fn output_placement_and_64_bit_overflow_remain_checked() {
    let mut slots = [Statement::Data(&[]); 2];
    let mut map = [Mapping::default(); 2];
    let mut out = [0xcc; 4];
    for (ip, base) in [(u64::MAX, 0), (0, u64::MAX)] {
        let block = CodeBlock {
            profile: x86::DEFAULT,
            bytes: &[0xeb, 0xff],
            ip,
            base,
        };
        assert_eq!(
            relocate(block, &mut slots, &mut map, &mut out)
                .unwrap_err()
                .reason,
            Error::Overflow
        );
        assert_eq!(out, [0xcc; 4]);
    }
}

#[cfg(any(feature = "wip-arm32", feature = "wip-mips", feature = "wip-power"))]
#[test]
fn branch_to_a_wrapped_low_halfword_requires_context() {
    let cases: &[(Profile, u64, &[u8])] = &[
        // B.w -2, with PC = 2.
        #[cfg(feature = "wip-arm32")]
        (arm::THUMB, 0xffff_fffe, &[0xff, 0xf7, 0xff, 0xbf]),
        // B16 +2 into the second halfword of a 32-bit delay slot.
        #[cfg(feature = "wip-mips")]
        (
            mips::MIPS32.with_options(mips::MICROMIPS),
            0xffff_fffc,
            &[1, 0xcc, 0x64, 0x30, 0xf4, 0xff],
        ),
        // e_b +2
        #[cfg(feature = "wip-power")]
        (
            power::PPC32.with_options(power::VLE),
            0xffff_fffe,
            &[0x78, 0, 0, 2],
        ),
    ];
    for &(profile, ip, bytes) in cases {
        let b = CodeBlock {
            profile,
            bytes,
            ip,
            base: 0x100,
        };
        let i = step(profile, bytes, ip, State::default(), true).unwrap().0;
        assert!(i.operands().contains(&Operand::Target(0)), "{i:?}");
        let mut out = [0xcc; 10];
        let mut slots = [Statement::Data(&[]); 2];
        assert_eq!(
            relocate(b, &mut slots, &mut [Mapping::default(); 2], &mut out).unwrap_err(),
            Failure {
                statement: 0,
                reason: Error::Context
            }
        );
        assert_eq!(out, [0xcc; 10]);
    }
}

#[cfg(feature = "wip-arm32")]
#[test]
fn a_low_data_address_is_not_an_implicit_branch() {
    let adr = step(
        arm::A32,
        &[0, 0, 0x8f, 0xe2],
        0xffff_fff8,
        State::default(),
        true,
    )
    .unwrap()
    .0;
    assert_eq!(adr.operands[1], Operand::Target(0));
    let b = step(
        arm::THUMB,
        &[0, 0xf0, 0, 0xb8],
        0xffff_fffe,
        State::default(),
        true,
    )
    .unwrap()
    .0;
    let items = [Statement::Instruction(adr), Statement::Instruction(b)];
    let mut out = [0; 8];
    let blocks = [Block {
        base: 0x100,
        statements: &items,
    }];
    assert_eq!(
        assemble(&blocks, &mut [Mapping::default(); 2], &mut out),
        Ok(8)
    );
    let moved = step(arm::A32, &out, 0x100, State::default(), true)
        .unwrap()
        .0;
    assert_eq!(moved.operands[1], Operand::Target(0));
}
