//! Tests for `CompactDecoder`, `CompactInstruction`, `Inst`, `format_inst`,
//! `encode_inst`, and `cil::exact`.
use varcha_cil::*;
use varcha_core::{Error, Operand, Profile, State, Summary, Target};

const LOCK: &str = include_str!("../FORMS.psv");

const ALL_PROFILES: [Profile; 9] = [
    DEFAULT,
    MONO_JUL_2002,
    MONO_MAR_2004,
    MONO_MAY_2004,
    MONO_JUN_2018,
    MONO_SEP_2018,
    MONO_612,
    MONO,
    MONO_RUNTIME,
];

const OPTION_SETS: [u64; 4] = [
    0,
    STATIC_VIRTUAL,
    RAW_PREFIXES,
    RAW_PREFIXES | STATIC_VIRTUAL,
];

fn decode_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn is_prefix(code: u32) -> bool {
    matches!(code, 0xfe12..=0xfe14 | 0xfe16 | 0xfe19 | 0xfe1e)
}

fn parse_forms() -> Vec<(u32, u32, Vec<u8>, &'static str)> {
    let mut lines = LOCK.lines();
    assert_eq!(lines.next(), Some("profile|form|bytes|mnemonic"));
    lines
        .map(|line| {
            let cols: Vec<&str> = line.split('|').collect();
            assert_eq!(cols.len(), 4);
            (
                cols[0].parse().unwrap(),
                u32::from_str_radix(cols[1], 16).unwrap(),
                decode_hex(cols[2]),
                cols[3],
            )
        })
        .collect()
}

fn assert_matches_decode(profile: Profile, bytes: &[u8], ip: u64, state: State, pos: usize) {
    let dec = CompactDecoder::new(profile).unwrap();
    assert_eq!(dec.profile(), profile);

    for split in 0..=bytes.len() {
        for final_input in [false, true] {
            let slice = &bytes[..split];
            let expected = decode(profile, slice, ip, state, final_input);
            let got_read = dec.read(slice, ip, state, final_input);
            let got_scan = dec.scan(slice, ip, state, pos, final_input);
            match expected {
                Err(err) => {
                    assert_eq!(
                        got_read.err(),
                        Some(err),
                        "{profile:?} {bytes:02x?} split={split} final={final_input}"
                    );
                    assert_eq!(
                        got_scan.err(),
                        Some(err),
                        "{profile:?} {bytes:02x?} split={split} final={final_input}"
                    );
                    if split < bytes.len() {
                        assert_eq!(dec.decode_inst(slice, ip, final_input).err(), Some(err));
                    }
                }
                Ok((full, next_state)) => {
                    let (compact, read_state) = got_read.unwrap();
                    let (summary, scan_state) = got_scan.unwrap();
                    assert_eq!(read_state, next_state);
                    assert_eq!(scan_state, next_state);
                    assert_eq!(summary, Summary::from_instruction(&full, pos));
                    assert_eq!(compact.summary(pos), summary);
                    assert_eq!(compact.profile(), profile);
                    assert_eq!(compact.bytes(), full.bytes);
                    assert_eq!(compact.ip(), full.ip);
                    assert_eq!(compact.len(), full.bytes.len());
                    assert!(!compact.is_empty());
                    assert_eq!(compact.code(), full.code);
                    assert_eq!(compact.flow(), full.flow);
                    assert_eq!(compact.is_available(), full.available);
                    assert_eq!(compact.modifiers(), full.modifiers);
                    assert_eq!(compact.opcode_offset(), full.opcode_offset);
                    assert_eq!(compact.mnemonic(), full.mnemonic);
                    assert_eq!(compact.operands(), full.operands);
                    assert_eq!(compact.expand(), full);

                    if full.code == 0x45 {
                        assert_eq!(compact.try_inst(), Err(Error::Unsupported));
                        assert_eq!(
                            dec.decode_inst(slice, ip, final_input),
                            Err(Error::Unsupported)
                        );
                        assert_eq!(Inst::from_instruction(&full), Err(Error::Unsupported));
                    } else {
                        let inst = compact.try_inst().unwrap();
                        assert_eq!(dec.decode_inst(slice, ip, final_input).unwrap(), inst);
                        assert_eq!(Inst::from_instruction(&full).unwrap(), inst);
                        assert_eq!(inst.ip(), full.ip);
                        assert_eq!(inst.len(), full.bytes.len());
                        assert!(!inst.is_empty());
                        assert_eq!(inst.advance(), full.advance);
                        assert_eq!(inst.code(), full.code);
                        assert_eq!(inst.modifiers(), full.modifiers);
                        assert_eq!(inst.flow(), full.flow);
                        assert_eq!(inst.is_available(), full.available);
                        assert_eq!(inst.opcode_offset(), full.opcode_offset);
                        assert_eq!(inst.profile(), profile);
                        assert_eq!(inst.mnemonic(), full.mnemonic);
                        assert_eq!(inst.to_instruction(profile, full.bytes), full);

                        let mut pre = [0u8; 20];
                        let pre_len = inst.prefix_bytes(&mut pre);
                        assert_eq!(&pre[..pre_len], &full.bytes[..full.opcode_offset]);

                        if full.opcode_offset == 0 {
                            assert_eq!(inst.operands(), full.operands);
                            assert_eq!(inst.operand(0), full.operands[0]);
                            for slot in 1..5 {
                                assert_eq!(inst.operand(slot), Operand::None);
                            }
                        } else {
                            assert_eq!(
                                inst.operand(0),
                                if full.operands[1] != Operand::None {
                                    full.operands[0]
                                } else {
                                    Operand::None
                                }
                            );
                            for slot in 1..5 {
                                assert_eq!(inst.operand(slot), Operand::None);
                            }
                        }

                        #[cfg(feature = "format")]
                        {
                            let mut expected_text = String::new();
                            let mut actual_text = String::new();
                            varcha_cil::format(
                                &full,
                                varcha_core::Syntax::Default,
                                &mut expected_text,
                            )
                            .unwrap();
                            format_inst(&inst, &mut actual_text).unwrap();
                            assert_eq!(actual_text, expected_text, "format mismatch for {full:?}");
                        }

                        #[cfg(feature = "encode")]
                        {
                            let mut expected_buf = vec![0u8; full.bytes.len()];
                            let mut actual_buf = vec![0u8; full.bytes.len()];
                            let expected_n = encode(&full, ip, &mut expected_buf).unwrap();
                            let actual_n = encode_inst(&inst, ip, &mut actual_buf).unwrap();
                            assert_eq!(actual_n, expected_n);
                            assert_eq!(actual_buf, expected_buf);
                            assert_eq!(actual_buf, full.bytes);
                            let mut short = vec![0u8; full.bytes.len() - 1];
                            assert_eq!(
                                encode_inst(&inst, ip, &mut short),
                                Err(Error::Capacity(full.bytes.len()))
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn record_sizes_are_32_bytes() {
    assert_eq!(core::mem::size_of::<CompactInstruction<'_>>(), 32);
    assert_eq!(core::mem::size_of::<Inst>(), 32);
}

#[test]
fn invalid_profile_rejected() {
    let bad = DEFAULT.with_options(1 << 2);
    assert_eq!(CompactDecoder::new(bad).err(), Some(Error::Profile));
    let mut dummy = decode(DEFAULT, &[0x00], 0, State::default(), true)
        .unwrap()
        .0;
    dummy.profile = bad;
    assert_eq!(Inst::from_instruction(&dummy), Err(Error::Profile));
}

#[test]
fn all_locked_forms_match_decode_across_profiles() {
    let forms = parse_forms();
    assert_eq!(forms.len(), 414);
    let state = State { a: 7, b: 13 };
    let ip = 0x1040;
    for (mode, code, bytes, mnemonic) in &forms {
        if *mode == 335 {
            for profile in ALL_PROFILES {
                for opts in OPTION_SETS {
                    let p = profile.with_options(opts);
                    if is_prefix(*code) && opts & RAW_PREFIXES == 0 {
                        let dec = CompactDecoder::new(p).unwrap();
                        assert_eq!(
                            dec.read(bytes, ip, state, true).err(),
                            decode(p, bytes, ip, state, true).err()
                        );
                        assert_eq!(
                            dec.scan(bytes, ip, state, 3, true).err(),
                            decode(p, bytes, ip, state, true).err()
                        );
                        continue;
                    }
                    assert_matches_decode(p, bytes, ip, state, 3);
                    let (compact, _) = CompactDecoder::new(p)
                        .unwrap()
                        .read(bytes, ip, state, true)
                        .unwrap();
                    assert_eq!(compact.mnemonic(), *mnemonic);
                }
            }
        } else {
            let own = Profile::new(Target::Cil, *mode);
            for opts in OPTION_SETS {
                let p = own.with_options(opts);
                assert_matches_decode(p, bytes, ip, state, 5);
                let (compact, _) = CompactDecoder::new(p)
                    .unwrap()
                    .read(bytes, ip, state, true)
                    .unwrap();
                assert_eq!(compact.mnemonic(), *mnemonic);
            }
            for profile in ALL_PROFILES {
                if profile.mode != *mode {
                    let dec = CompactDecoder::new(profile).unwrap();
                    assert_eq!(
                        dec.read(bytes, ip, state, true).err(),
                        decode(profile, bytes, ip, state, true).err()
                    );
                }
            }
        }
    }
}

#[test]
fn non_zero_operand_shapes_and_branch_range() {
    let cases: &[(Profile, &[u8])] = &[
        (DEFAULT, &[0x1f, 0x80]),                   // ldc.i4.s -128
        (DEFAULT, &[0x1f, 0xff]),                   // ldc.i4.s -1
        (DEFAULT, &[0x1f, 0x7f]),                   // ldc.i4.s 127
        (DEFAULT, &[0x20, 0x00, 0x00, 0x00, 0x80]), // ldc.i4 i32::MIN
        (DEFAULT, &[0x20, 0x18, 0xfc, 0xff, 0xff]), // ldc.i4 -1000
        (
            DEFAULT,
            &[0x21, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
        ), // ldc.i8 i64::MAX
        (
            DEFAULT,
            &[0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80],
        ), // ldc.i8 i64::MIN
        (DEFAULT, &[0x22, 0x00, 0x00, 0x80, 0xbf]), // ldc.r4 -1.0
        (
            DEFAULT,
            &[0x23, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0xbf],
        ), // ldc.r8 -1.0
        (DEFAULT, &[0x2b, 0xfe]),                   // br.s -2 (self)
        (DEFAULT, &[0x2b, 0x7f]),                   // br.s +127
        (DEFAULT, &[0xde, 0x80]),                   // leave.s -128
        (DEFAULT, &[0x38, 0xf0, 0xff, 0xff, 0xff]), // br -16
        (DEFAULT, &[0xdd, 0x78, 0x56, 0x34, 0x12]), // leave +0x12345678
        (DEFAULT, &[0xfe, 0x09, 0x34, 0x12]),       // ldarg 0x1234
        (DEFAULT, &[0xfe, 0x0c, 0xfe, 0xff]),       // ldloc 0xfffe
        (DEFAULT, &[0x72, 0x00, 0x00, 0x00, 0x70]), // ldstr #US offset 0
        (MONO_JUL_2002, &[0xf0, 0x00, 0xab]),       // mono_func1 0xab
        (MONO, &[0xf0, 0x02, 0x78, 0x56, 0x34, 0x12]), // mono_ldptr 0x12345678
    ];
    for &(profile, bytes) in cases {
        assert_matches_decode(profile, bytes, 0x2000, State::default(), 9);
    }

    #[cfg(feature = "encode")]
    {
        let br_short = CompactDecoder::new(DEFAULT)
            .unwrap()
            .decode_inst(&[0x2b, 0x04], 0x100, true)
            .unwrap();
        let mut out = [0u8; 2];
        assert_eq!(encode_inst(&br_short, 0x100, &mut out), Ok(2));
        assert_eq!(out, [0x2b, 0x04]);
        assert_eq!(encode_inst(&br_short, 0x200, &mut out), Err(Error::Range));
    }
}

#[test]
fn multi_prefix_wire_order_permutations() {
    let cases: &[(Profile, &[u8])] = &[
        // volatile. unaligned.2 ldind.i4
        (DEFAULT, &[0xfe, 0x13, 0xfe, 0x12, 0x02, 0x4a]),
        // unaligned.1 volatile. stind.i4
        (DEFAULT, &[0xfe, 0x12, 0x01, 0xfe, 0x13, 0x54]),
        // unaligned.4 volatile. cpblk
        (DEFAULT, &[0xfe, 0x12, 0x04, 0xfe, 0x13, 0xfe, 0x17]),
        // unaligned.2 volatile. no.4 ldfld 0x04000001
        (
            DEFAULT,
            &[
                0xfe, 0x12, 0x02, 0xfe, 0x13, 0xfe, 0x19, 0x04, 0x7b, 0x01, 0x00, 0x00, 0x04,
            ],
        ),
        // no.4 volatile. unaligned.1 stfld 0x04000002
        (
            DEFAULT,
            &[
                0xfe, 0x19, 0x04, 0xfe, 0x13, 0xfe, 0x12, 0x01, 0x7d, 0x02, 0x00, 0x00, 0x04,
            ],
        ),
        // constrained. 0x02000001 tail. no.4 callvirt 0x06000001
        (
            DEFAULT,
            &[
                0xfe, 0x16, 0x01, 0x00, 0x00, 0x02, 0xfe, 0x14, 0xfe, 0x19, 0x04, 0x6f, 0x01, 0x00,
                0x00, 0x06,
            ],
        ),
        // tail. constrained. 0x1b000002 callvirt 0x0a000003
        (
            DEFAULT,
            &[
                0xfe, 0x14, 0xfe, 0x16, 0x02, 0x00, 0x00, 0x1b, 0x6f, 0x03, 0x00, 0x00, 0x0a,
            ],
        ),
        // readonly. constrained. 0x01000003 call 0x06000004 (STATIC_VIRTUAL)
        (
            DEFAULT.with_options(STATIC_VIRTUAL),
            &[
                0xfe, 0x1e, 0xfe, 0x16, 0x03, 0x00, 0x00, 0x01, 0x28, 0x04, 0x00, 0x00, 0x06,
            ],
        ),
        // readonly. no.7 ldelema 0x02000005
        (
            DEFAULT,
            &[0xfe, 0x1e, 0xfe, 0x19, 0x07, 0x8f, 0x05, 0x00, 0x00, 0x02],
        ),
        // no.5 readonly. ldelema 0x02000005
        (
            DEFAULT,
            &[0xfe, 0x19, 0x05, 0xfe, 0x1e, 0x8f, 0x05, 0x00, 0x00, 0x02],
        ),
        // no.7 stelem 0x02000006
        (DEFAULT, &[0xfe, 0x19, 0x07, 0xa4, 0x06, 0x00, 0x00, 0x02]),
        // constrained. 0x02000008 tail. readonly. no.4 callvirt 0x06000009
        (
            DEFAULT,
            &[
                0xfe, 0x16, 0x08, 0x00, 0x00, 0x02, 0xfe, 0x14, 0xfe, 0x1e, 0xfe, 0x19, 0x04, 0x6f,
                0x09, 0x00, 0x00, 0x06,
            ],
        ),
    ];
    for &(profile, bytes) in cases {
        assert_matches_decode(profile, bytes, 0x400, State::default(), 0);
        let inst = CompactDecoder::new(profile)
            .unwrap()
            .decode_inst(bytes, 0x400, true)
            .unwrap();
        let expanded_empty = inst.to_instruction(profile, &[]);
        assert_eq!(expanded_empty.bytes, &[]);
        assert_eq!(expanded_empty.opcode_offset, inst.opcode_offset());
        assert_eq!(expanded_empty.advance, inst.advance());
    }
}

#[test]
fn switch_arms_and_inst_rejection() {
    for arms in [0usize, 1, 64] {
        let mut bytes = Vec::with_capacity(5 + arms * 4);
        bytes.push(0x45);
        bytes.extend_from_slice(&(arms as u32).to_le_bytes());
        for i in 0..arms {
            let delta = (i as i32) * 3 - (arms as i32);
            bytes.extend_from_slice(&delta.to_le_bytes());
        }
        assert_matches_decode(DEFAULT, &bytes, 0x800, State::default(), 4);
        let (compact, _) = CompactDecoder::new(DEFAULT)
            .unwrap()
            .read(&bytes, 0x800, State::default(), true)
            .unwrap();
        assert_eq!(compact.try_inst(), Err(Error::Unsupported));
        assert_eq!(
            CompactDecoder::new(DEFAULT)
                .unwrap()
                .decode_inst(&bytes, 0x800, true),
            Err(Error::Unsupported)
        );
        let full = decode(DEFAULT, &bytes, 0x800, State::default(), true)
            .unwrap()
            .0;
        assert_eq!(compact.expand(), full);
        assert_eq!(Inst::from_instruction(&full), Err(Error::Unsupported));
    }
}

#[test]
fn invalid_prefixes_rejected_identically() {
    let cases: &[&[u8]] = &[
        &[0xfe, 0x13, 0xfe, 0x13, 0x4a], // duplicate volatile.
        &[0xfe, 0x12, 0x03, 0x4a],       // bad alignment 3
        &[0xfe, 0x19, 0x00, 0x74, 0x01, 0x00, 0x00, 0x02], // no.0
        &[0xfe, 0x19, 0x04, 0x4a],       // no.4 on ldind.i4
        &[
            0xfe, 0x16, 0x01, 0x00, 0x00, 0x02, 0x28, 0x01, 0x00, 0x00, 0x06,
        ], // constrained. call without STATIC_VIRTUAL
        // Over-long prefix sequence (> 20 bytes)
        &[
            0xfe, 0x16, 0x01, 0x00, 0x00, 0x02, 0xfe, 0x16, 0x01, 0x00, 0x00, 0x02, 0xfe, 0x16,
            0x01, 0x00, 0x00, 0x02, 0xfe, 0x16, 0x01, 0x00, 0x00, 0x02, 0x6f, 0x01, 0x00, 0x00,
            0x06,
        ],
    ];
    let dec = CompactDecoder::new(DEFAULT).unwrap();
    for bytes in cases {
        let err = decode(DEFAULT, bytes, 0, State::default(), true).unwrap_err();
        assert_eq!(dec.read(bytes, 0, State::default(), true).unwrap_err(), err);
        assert_eq!(
            dec.scan(bytes, 0, State::default(), 0, true).unwrap_err(),
            err
        );
        assert_eq!(dec.decode_inst(bytes, 0, true).unwrap_err(), err);
    }
}

#[cfg(feature = "asm")]
#[test]
fn inst_from_with_prefixes_uses_current_group() {
    let base = asm::simple(DEFAULT, asm::Simple::LdindI4).unwrap();
    let mut pre_buf = [0u8; 20];
    let prefixed = asm::prefixed(
        base,
        &[asm::Prefix::Volatile, asm::Prefix::Unaligned(2)],
        &mut pre_buf,
    )
    .unwrap();
    let inst = Inst::from_instruction(&prefixed).unwrap();
    assert_eq!(inst.len(), 0);
    assert!(inst.is_empty());
    assert_eq!(inst.opcode_offset(), 5);
    assert_eq!(inst.advance(), 6);
    let mut out = [0u8; 20];
    let n = inst.prefix_bytes(&mut out);
    assert_eq!(&out[..n], &[0xfe, 0x13, 0xfe, 0x12, 0x02]);

    // Replacing a decoded 1-byte instruction's prefixes changes length; Inst::len() becomes 0.
    let decoded = decode(DEFAULT, &[0x4a], 0x100, State::default(), true)
        .unwrap()
        .0;
    let mut buf2 = [0u8; 20];
    let edited = asm::with_prefixes(&decoded, &[asm::Prefix::Volatile], &mut buf2).unwrap();
    let edited_inst = Inst::from_instruction(&edited).unwrap();
    assert_eq!(edited_inst.len(), 0);
    assert_eq!(edited_inst.advance(), 3);
    assert_eq!(edited_inst.opcode_offset(), 2);

    let mut enc = [0u8; 8];
    assert_eq!(encode_inst(&edited_inst, 0x100, &mut enc), Ok(3));
    assert_eq!(&enc[..3], &[0xfe, 0x13, 0x4a]);
    #[cfg(feature = "format")]
    {
        let mut s = String::new();
        format_inst(&edited_inst, &mut s).unwrap();
        assert_eq!(s, "volatile. ldind.i4");
    }
}

#[cfg(feature = "encode")]
#[test]
fn exact_validates_refreshes_and_detaches_bytes() {
    let source = [0xfe, 0x13, 0x4a];
    let decoded = decode(DEFAULT, &source, 0x1234, State::default(), true)
        .unwrap()
        .0;
    let detached = exact(&decoded).unwrap();
    assert_eq!(detached.bytes, &[]);
    assert_eq!(detached.ip, 0x1234);
    assert_eq!(detached.opcode_offset, 2);
    assert_eq!(detached.advance, 3);
    assert_eq!(detached.operands, decoded.operands);
    assert_eq!(detached.mnemonic, "ldind.i4");
    assert_eq!(detached.flow, varcha_core::Flow::Next);

    #[cfg(feature = "asm")]
    {
        let kept = asm::checked(&decoded).unwrap();
        assert_eq!(kept.bytes, &source);
    }

    // Mutated code/mnemonic/flow/advance/opcode_offset get refreshed.
    let mut mutated = decode(DEFAULT, &[0x00], 0x50, State::default(), true)
        .unwrap()
        .0;
    mutated.code = 0x2a; // ret
    mutated.mnemonic = "stale";
    mutated.flow = varcha_core::Flow::Trap;
    mutated.advance = 99;
    mutated.opcode_offset = 7;
    let refreshed = exact(&mutated).unwrap();
    assert_eq!(refreshed.bytes, &[]);
    assert_eq!(refreshed.ip, 0x50);
    assert_eq!(refreshed.mnemonic, "ret");
    assert_eq!(refreshed.flow, varcha_core::Flow::Return);
    assert_eq!(refreshed.opcode_offset, 0);
    assert_eq!(refreshed.advance, 1);
    #[cfg(feature = "info")]
    {
        assert_eq!(refreshed.effects.reads, 0);
        let mut with_prefix = decode(DEFAULT, &[0x4a], 0x60, State::default(), true)
            .unwrap()
            .0;
        let pre = [0xfe, 0x13];
        with_prefix.operands[0] = Operand::Bytes(&pre);
        with_prefix.effects.reads = 0;
        let fixed = exact(&with_prefix).unwrap();
        assert_eq!(fixed.effects.reads, 1);
        assert_eq!(fixed.opcode_offset, 2);
        assert_eq!(fixed.advance, 3);
    }

    // Rejects unavailable record.
    let mut unavailable = decoded;
    unavailable.available = false;
    assert_eq!(exact(&unavailable), Err(Error::Profile));

    // Rejects bad operands.
    let mut bad_op = decode(DEFAULT, &[0x00], 0, State::default(), true)
        .unwrap()
        .0;
    bad_op.operands[0] = Operand::Index(1);
    assert_eq!(exact(&bad_op), Err(Error::Operand));
    let mut bad_range = decode(DEFAULT, &[0x1f, 0x00], 0, State::default(), true)
        .unwrap()
        .0;
    bad_range.operands[0] = Operand::Signed(200);
    assert_eq!(exact(&bad_range), Err(Error::Range));
    let mut trailing = decode(DEFAULT, &[0x00], 0, State::default(), true)
        .unwrap()
        .0;
    trailing.operands[1] = Operand::Imm(1);
    assert_eq!(exact(&trailing), Err(Error::Operand));
    let mut empty_pre = decode(DEFAULT, &[0x2a], 0, State::default(), true)
        .unwrap()
        .0;
    empty_pre.operands[0] = Operand::Bytes(&[]);
    assert_eq!(exact(&empty_pre), Err(Error::Operand));

    // Rejects bad metadata tokens (nil row, wrong table tag, wrong constrained. tag).
    let nil_call = decode(
        DEFAULT,
        &[0x28, 0x00, 0x00, 0x00, 0x06],
        0,
        State::default(),
        true,
    )
    .unwrap()
    .0;
    assert_eq!(exact(&nil_call), Err(Error::Invalid));
    let wrong_tag = decode(
        DEFAULT,
        &[0x28, 0x01, 0x00, 0x00, 0x04],
        0,
        State::default(),
        true,
    )
    .unwrap()
    .0;
    assert_eq!(exact(&wrong_tag), Err(Error::Invalid));
    let bad_constrained = decode(
        DEFAULT,
        &[
            0xfe, 0x16, 0x01, 0x00, 0x00, 0x06, 0x6f, 0x01, 0x00, 0x00, 0x06,
        ],
        0,
        State::default(),
        true,
    )
    .unwrap()
    .0;
    assert_eq!(exact(&bad_constrained), Err(Error::Invalid));

    // Accepts ldstr with #US offset 0.
    let ldstr0 = decode(
        DEFAULT,
        &[0x72, 0x00, 0x00, 0x00, 0x70],
        0,
        State::default(),
        true,
    )
    .unwrap()
    .0;
    assert_eq!(exact(&ldstr0).unwrap().bytes, &[]);

    // Rejects bad prefixes.
    let mut dup_pre = decode(DEFAULT, &[0x4a], 0, State::default(), true)
        .unwrap()
        .0;
    dup_pre.operands[0] = Operand::Bytes(&[0xfe, 0x13, 0xfe, 0x13]);
    assert_eq!(exact(&dup_pre), Err(Error::Invalid));
    let mut bad_target_pre = decode(DEFAULT, &[0x00], 0, State::default(), true)
        .unwrap()
        .0;
    bad_target_pre.operands[0] = Operand::Bytes(&[0xfe, 0x13]);
    assert_eq!(exact(&bad_target_pre), Err(Error::Invalid));

    // Unplaced direct branch validates regardless of ip.
    let mut far = decode(DEFAULT, &[0x2b, 0x00], 0, State::default(), true)
        .unwrap()
        .0;
    far.operands[0] = Operand::Target(0x2_0000);
    let far_exact = exact(&far).unwrap();
    assert_eq!(far_exact.bytes, &[]);
    assert_eq!(far_exact.ip, 0);
    assert_eq!(far_exact.advance, 2);
}
