//! Tests for `CompactDecoder`, `CompactInstruction`, `Inst`, `format_inst`,
//! `encode_inst`, and `cil::exact`.
#[path = "../../../tools/test_support.rs"]
mod test_support;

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
                test_support::decode_hex(cols[2]),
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

                    #[cfg(feature = "format")]
                    {
                        let mut expected_text = String::new();
                        let mut view_text = String::new();
                        varcha_cil::format(&full, varcha_core::Syntax::Default, &mut expected_text)
                            .unwrap();
                        compact
                            .format(varcha_core::Syntax::Default, &mut view_text)
                            .unwrap();
                        assert_eq!(
                            view_text, expected_text,
                            "view format mismatch for {full:?}"
                        );
                    }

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
                        assert_eq!(inst.next_ip(), full.ip.wrapping_add(full.advance));
                        assert_eq!(
                            inst.operand_count(),
                            usize::from(inst.operand(0) != Operand::None)
                        );
                        assert_eq!(Inst::from_bits(inst.to_bits()), Some(inst));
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
    assert_eq!(edited_inst.next_ip(), 0x103);
    assert_eq!(edited_inst.operand_count(), 0);
    assert_eq!(edited_inst.opcode_offset(), 2);
    assert_eq!(Inst::from_bits(edited_inst.to_bits()), Some(edited_inst));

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

#[test]
fn to_bits_from_bits_prefix_boundaries_and_forged_words() {
    let dec = CompactDecoder::new(DEFAULT).unwrap();
    let raw_dec = CompactDecoder::new(DEFAULT.with_options(RAW_PREFIXES)).unwrap();

    // unaligned. boundaries (1, 2, 4 valid; 0, 3, 5..=255 invalid).
    for align in [1u8, 2, 4] {
        let grouped = [0xfe, 0x12, align, 0x4a];
        let inst = dec.decode_inst(&grouped, 0x10, true).unwrap();
        assert_eq!(inst.next_ip(), 0x14);
        assert_eq!(inst.operand_count(), 0);
        assert_eq!(Inst::from_bits(inst.to_bits()), Some(inst));
        let raw = [0xfe, 0x12, align];
        let raw_inst = raw_dec.decode_inst(&raw, 0x20, true).unwrap();
        assert_eq!(raw_inst.next_ip(), 0x23);
        assert_eq!(raw_inst.operand_count(), 1);
        assert_eq!(Inst::from_bits(raw_inst.to_bits()), Some(raw_inst));
    }
    for bad in [0u8, 3, 5, 6, 7, 8, 255] {
        assert_eq!(
            dec.decode_inst(&[0xfe, 0x12, bad, 0x4a], 0, true)
                .unwrap_err(),
            Error::Invalid
        );
        assert_eq!(
            raw_dec
                .decode_inst(&[0xfe, 0x12, bad], 0, true)
                .unwrap_err(),
            Error::Invalid
        );
    }

    // no. boundaries (1..=7 valid on ldelema/stelem; 0 rejected grouped, 0..=7 raw, 8..=255 invalid).
    for checks in 1u8..=7 {
        let grouped = [0xfe, 0x19, checks, 0x8f, 0x05, 0x00, 0x00, 0x02];
        let inst = dec.decode_inst(&grouped, 0x30, true).unwrap();
        assert_eq!(inst.next_ip(), 0x38);
        assert_eq!(inst.operand_count(), 1);
        assert_eq!(Inst::from_bits(inst.to_bits()), Some(inst));
    }
    for checks in 0u8..=7 {
        let raw = [0xfe, 0x19, checks];
        let raw_inst = raw_dec.decode_inst(&raw, 0x40, true).unwrap();
        assert_eq!(raw_inst.operand(0), Operand::Imm(u64::from(checks)));
        assert_eq!(Inst::from_bits(raw_inst.to_bits()), Some(raw_inst));
    }
    assert_eq!(
        dec.decode_inst(&[0xfe, 0x19, 0x00, 0x8f, 0x05, 0x00, 0x00, 0x02], 0, true)
            .unwrap_err(),
        Error::Invalid
    );
    for bad in [8u8, 16, 127, 128, 255] {
        assert_eq!(
            dec.decode_inst(&[0xfe, 0x19, bad, 0x8f, 0x05, 0x00, 0x00, 0x02], 0, true)
                .unwrap_err(),
            Error::Invalid
        );
        assert_eq!(
            raw_dec
                .decode_inst(&[0xfe, 0x19, bad], 0, true)
                .unwrap_err(),
            Error::Invalid
        );
    }

    // Detached/constructed record (len == 0) keeps exact encoded length in advance/next_ip.
    let mut full_nop = decode(DEFAULT, &[0x00], u64::MAX, State::default(), true)
        .unwrap()
        .0;
    full_nop.bytes = &[];
    let detached = Inst::from_instruction(&full_nop).unwrap();
    assert_eq!(detached.len(), 0);
    assert_eq!(detached.advance(), 1);
    assert_eq!(detached.next_ip(), 0);
    assert_eq!(Inst::from_bits(detached.to_bits()), Some(detached));

    // Helper to clone and mutate words.
    let nop = dec.decode_inst(&[0x00], 0x100, true).unwrap();
    let nop_w = nop.to_bits();
    let ldc_s = dec.decode_inst(&[0x1f, 0x80], 0x100, true).unwrap();
    let ldc_i4 = dec
        .decode_inst(&[0x20, 0x00, 0x00, 0x00, 0x80], 0x100, true)
        .unwrap();
    let ldc_r4 = dec
        .decode_inst(&[0x22, 0x00, 0x00, 0x80, 0xbf], 0x100, true)
        .unwrap();
    let ldloc_s = dec.decode_inst(&[0x11, 0x05], 0x100, true).unwrap();
    let ldarg = dec
        .decode_inst(&[0xfe, 0x09, 0x34, 0x12], 0x100, true)
        .unwrap();
    let br_s = dec.decode_inst(&[0x2b, 0xfe], 0x100, true).unwrap();
    let call_prefixed = dec
        .decode_inst(
            &[
                0xfe, 0x16, 0x01, 0x00, 0x00, 0x02, 0xfe, 0x14, 0xfe, 0x19, 0x04, 0x6f, 0x01, 0x00,
                0x00, 0x06,
            ],
            0x200,
            true,
        )
        .unwrap();
    let mem_prefixed = dec
        .decode_inst(
            &[
                0xfe, 0x12, 0x02, 0xfe, 0x13, 0xfe, 0x19, 0x04, 0x7b, 0x01, 0x00, 0x00, 0x04,
            ],
            0x300,
            true,
        )
        .unwrap();
    let mono_func1 = CompactDecoder::new(MONO_JUL_2002)
        .unwrap()
        .decode_inst(&[0xf0, 0x00, 0xab], 0x400, true)
        .unwrap();

    // High unused meta bits and available == 0.
    for bit in 57..64 {
        let mut w = nop_w;
        w[3] |= 1u64 << bit;
        assert_eq!(Inst::from_bits(w), None, "meta bit {bit}");
    }
    let mut unavail = nop_w;
    unavail[3] &= !(1u64 << 56);
    assert_eq!(Inst::from_bits(unavail), None);

    // Unused high bits in prefixes (bits 30..32 of prefixes, i.e. bits 62..64 of word 2).
    for bit in 62..64 {
        let mut w = nop_w;
        w[2] |= 1u64 << bit;
        assert_eq!(Inst::from_bits(w), None, "word2 bit {bit}");
    }

    // All 256 possible profile tags: exactly 9 * 4 = 36 are accepted.
    let mut valid_tags = 0usize;
    for tag in 0..=255u8 {
        let mut w = nop_w;
        w[3] = (w[3] & !(0xffu64 << 40)) | (u64::from(tag) << 40);
        let expect_ok = (tag & 0x0f) <= 8 && (tag >> 6) == 0;
        assert_eq!(Inst::from_bits(w).is_some(), expect_ok, "tag {tag:#x}");
        if expect_ok {
            valid_tags += 1;
        }
    }
    assert_eq!(valid_tags, 36);

    // Invalid op_kind (5..=255).
    for kind in 5u8..=255 {
        let mut w = nop_w;
        w[3] = (w[3] & !(0xffu64 << 48)) | (u64::from(kind) << 48);
        assert_eq!(Inst::from_bits(w), None, "op_kind {kind}");
    }

    // Forbidden/invalid opcodes (switch, unassigned, Mono on ECMA, Mono 612 > f020, raw prefix without option).
    for bad_code in [0x45u16, 0x24, 0xfe08, 0xf000, 0xfe13] {
        let mut w = nop_w;
        w[3] = (w[3] & !0xffff) | u64::from(bad_code);
        assert_eq!(Inst::from_bits(w), None, "code {bad_code:#x}");
    }
    let mut m612_bad = mono_func1.to_bits();
    m612_bad[3] = (m612_bad[3] & !(0xffu64 << 40)) | (1u64 << 40); // MONO_612
    m612_bad[3] = (m612_bad[3] & !0xffff) | 0xf021;
    assert_eq!(Inst::from_bits(m612_bad), None);

    // Wrong flow byte.
    for flow in 1u8..=255 {
        let mut w = nop_w;
        w[3] = (w[3] & !(0xffu64 << 32)) | (u64::from(flow) << 32);
        assert_eq!(Inst::from_bits(w), None, "flow {flow}");
    }

    // Prefix slot violations: slot value 7, hole (nonzero after zero), duplicate, incompatible, RAW_PREFIXES with group.
    let mut slot7 = nop_w;
    slot7[2] |= 7u64 << 32;
    assert_eq!(Inst::from_bits(slot7), None);
    let mut hole = mem_prefixed.to_bits();
    hole[2] = (hole[2] & !7u64.wrapping_shl(32)) | (2u64 << (32 + 12)); // zero slot 0, volatile in slot 4
    assert_eq!(Inst::from_bits(hole), None);
    let mut dup = mem_prefixed.to_bits();
    dup[2] = (dup[2] & !(7u64 << 32)) | (2u64 << 32); // volatile. volatile.
    assert_eq!(Inst::from_bits(dup), None);
    let mut with_raw_opt = mem_prefixed.to_bits();
    with_raw_opt[3] |= RAW_PREFIXES << (40 + 4);
    assert_eq!(Inst::from_bits(with_raw_opt), None);
    let mut bad_offset = mem_prefixed.to_bits();
    bad_offset[3] = (bad_offset[3] & !(0xffu64 << 24)) | (7u64 << 24);
    assert_eq!(Inst::from_bits(bad_offset), None);
    let mut stray_constrained = nop_w;
    stray_constrained[2] |= 0x0200_0001;
    assert_eq!(Inst::from_bits(stray_constrained), None);
    let mut stray_align = nop_w;
    stray_align[2] |= 1u64 << (32 + 18);
    assert_eq!(Inst::from_bits(stray_align), None);
    let mut stray_no = nop_w;
    stray_no[2] |= 1u64 << (32 + 21);
    assert_eq!(Inst::from_bits(stray_no), None);
    let mut bad_align = mem_prefixed.to_bits();
    bad_align[2] = (bad_align[2] & !(7u64 << (32 + 18))) | (3u64 << (32 + 18));
    assert_eq!(Inst::from_bits(bad_align), None);
    let mut zero_no = mem_prefixed.to_bits();
    zero_no[2] &= !(7u64 << (32 + 21));
    assert_eq!(Inst::from_bits(zero_no), None);
    let mut bad_no_bit = mem_prefixed.to_bits();
    bad_no_bit[2] = (bad_no_bit[2] & !(7u64 << (32 + 21))) | (2u64 << (32 + 21)); // ldfld only allows 4
    assert_eq!(Inst::from_bits(bad_no_bit), None);
    // constrained. on call without STATIC_VIRTUAL.
    let static_virt_call = CompactDecoder::new(DEFAULT.with_options(STATIC_VIRTUAL))
        .unwrap()
        .decode_inst(
            &[
                0xfe, 0x16, 0x03, 0x00, 0x00, 0x01, 0x28, 0x04, 0x00, 0x00, 0x06,
            ],
            0,
            true,
        )
        .unwrap();
    let mut call_no_sv = static_virt_call.to_bits();
    call_no_sv[3] &= !(STATIC_VIRTUAL << (40 + 4));
    assert_eq!(Inst::from_bits(call_no_sv), None);

    // Mismatched stored_len or len (len == 0 accepted, wrong nonzero len rejected).
    for bad_stored in [0u64, 2, 63] {
        let mut w = nop_w;
        w[2] = (w[2] & !(0x3fu64 << (32 + 24))) | (bad_stored << (32 + 24));
        assert_eq!(Inst::from_bits(w), None, "stored_len {bad_stored}");
    }
    let mut zero_len = nop_w;
    zero_len[3] &= !(0xffu64 << 16);
    assert_eq!(Inst::from_bits(zero_len).unwrap().len(), 0);
    assert_eq!(Inst::from_bits(zero_len).unwrap().advance(), 1);
    for bad_len in [2u64, 3, 255] {
        let mut w = nop_w;
        w[3] = (w[3] & !(0xffu64 << 16)) | (bad_len << 16);
        assert_eq!(Inst::from_bits(w), None, "len {bad_len}");
    }

    // Operand / op_kind mismatches and non-canonical extensions.
    let mut nop_nonzero = nop_w;
    nop_nonzero[1] = 1;
    assert_eq!(Inst::from_bits(nop_nonzero), None);
    let mut nop_target = nop_w;
    nop_target[3] = (nop_target[3] & !(0xffu64 << 48)) | (4u64 << 48);
    assert_eq!(Inst::from_bits(nop_target), None);
    let mut br_imm = br_s.to_bits();
    br_imm[3] = (br_imm[3] & !(0xffu64 << 48)) | (2u64 << 48);
    assert_eq!(Inst::from_bits(br_imm), None);
    let mut ldc_s_zero_ext = ldc_s.to_bits();
    ldc_s_zero_ext[1] = 0x80; // not sign-extended to i64
    assert_eq!(Inst::from_bits(ldc_s_zero_ext), None);
    let mut ldc_i4_zero_ext = ldc_i4.to_bits();
    ldc_i4_zero_ext[1] = 0x8000_0000;
    assert_eq!(Inst::from_bits(ldc_i4_zero_ext), None);
    let mut ldc_r4_wide = ldc_r4.to_bits();
    ldc_r4_wide[1] |= 1u64 << 32;
    assert_eq!(Inst::from_bits(ldc_r4_wide), None);
    let mut ldloc_s_hi = ldloc_s.to_bits();
    ldloc_s_hi[1] = 256;
    assert_eq!(Inst::from_bits(ldloc_s_hi), None);
    let mut ldloc_s_upper = ldloc_s.to_bits();
    ldloc_s_upper[1] |= 1u64 << 32;
    assert_eq!(Inst::from_bits(ldloc_s_upper), None);
    let mut ldarg_hi = ldarg.to_bits();
    ldarg_hi[1] = 65536;
    assert_eq!(Inst::from_bits(ldarg_hi), None);
    let mut ldarg_upper = ldarg.to_bits();
    ldarg_upper[1] |= 1u64 << 32;
    assert_eq!(Inst::from_bits(ldarg_upper), None);
    let mut mono_hi = mono_func1.to_bits();
    mono_hi[1] = 256;
    assert_eq!(Inst::from_bits(mono_hi), None);

    // Exhaustive single-bit flip canonical bijection check across all 256 bits.
    for sample in [
        nop,
        ldc_s,
        ldc_i4,
        ldc_r4,
        ldloc_s,
        ldarg,
        br_s,
        call_prefixed,
        mem_prefixed,
        mono_func1,
    ] {
        let base = sample.to_bits();
        assert_eq!(Inst::from_bits(base), Some(sample));
        for word_idx in 0..4 {
            for bit in 0..64 {
                let mut flipped = base;
                flipped[word_idx] ^= 1u64 << bit;
                if let Some(decoded) = Inst::from_bits(flipped) {
                    assert_eq!(
                        decoded.to_bits(),
                        flipped,
                        "non-canonical round-trip word={word_idx} bit={bit} sample={sample:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn core_traits_and_prefix_effects() {
    use varcha_core::{CompactBackend, CompactRecordView, PackedRecord};

    fn check<B: CompactBackend>(
        profile: Profile,
        wrong: Profile,
        bytes: &[u8],
        ip: u64,
    ) -> B::Record {
        let dec = B::new(profile).unwrap();
        assert_eq!(B::TARGET, Target::Cil);
        let (view, _) = dec.read_view(bytes, ip, State::default(), true).unwrap();
        let (sum, _) = dec
            .scan_summary(bytes, ip, State::default(), 0, true)
            .unwrap();
        assert_eq!(view.profile(), profile);
        assert_eq!(view.advance(), sum.advance);
        assert_eq!(view.bytes(), bytes);
        assert_eq!(view.expand().code, view.code());
        let (rec, len, adv, _) = dec
            .decode_record(bytes, ip, State::default(), true)
            .unwrap();
        assert_eq!(rec, view.try_record().unwrap());
        assert_eq!((len, adv), (bytes.len(), bytes.len() as u64));
        assert_eq!(B::Record::TARGET, Target::Cil);
        assert_eq!(rec.code(), sum.code);
        assert_eq!(rec.next_ip(), ip + adv);
        assert_eq!(rec.effects(wrong), Err(Error::Profile));
        #[cfg(feature = "format")]
        {
            let text = format!("{}", varcha_core::InstText::new(&rec, profile));
            assert!(!text.is_empty());
            let mut buf = String::new();
            assert!(
                rec.format_record(wrong, &[], varcha_core::Syntax::Default, &mut buf)
                    .is_err()
            );
        }
        rec
    }

    #[cfg(feature = "encode")]
    fn check_encode<R: varcha_core::EncodeRecord>(
        rec: &R,
        profile: Profile,
        wrong: Profile,
        ip: u64,
        bytes: &[u8],
    ) {
        let mut out = [0u8; 32];
        assert_eq!(rec.encode_record(profile, ip, &mut out), Ok(bytes.len()));
        assert_eq!(&out[..bytes.len()], bytes);
        assert_eq!(rec.encode_record(wrong, ip, &mut out), Err(Error::Profile));
    }

    // volatile. ldind.i4
    let bytes = [0xfe, 0x13, 0x4a];
    let inst = check::<CompactDecoder>(DEFAULT, MONO, &bytes, 0x10);
    #[cfg(feature = "encode")]
    check_encode(&inst, DEFAULT, MONO, 0x10, &bytes);
    let (decoded, _) = decode(DEFAULT, &bytes, 0x10, State::default(), true).unwrap();
    assert_eq!(inst.effects(), decoded.effects);
    assert_eq!(inst.effects(), effects_inst(&inst));
    assert_eq!(inst.expand().effects, decoded.effects);
    assert!(inst.expand().bytes.is_empty());
    assert_eq!(PackedRecord::effects(&inst, DEFAULT), Ok(decoded.effects));
}

#[test]
fn mono_f0_exhaustive_all_profiles_and_subopcodes() {
    let ip = 0x4000;
    let state = State { a: 1, b: 2 };
    for profile in ALL_PROFILES {
        let dec = CompactDecoder::new(profile).unwrap();
        for sub in 0u8..=255 {
            let bytes = [0xf0, sub, 0x11, 0x22, 0x33, 0x44];
            let expected_op = mono::operator(profile, sub);
            let expected_dec = decode(profile, &bytes, ip, state, true);
            let got_read = dec.read(&bytes, ip, state, true);
            let got_scan = dec.scan(&bytes, ip, state, 7, true);
            let got_inst = dec.decode_inst(&bytes, ip, true);
            match expected_op {
                None => {
                    let err = expected_dec.unwrap_err();
                    assert_eq!(got_read.unwrap_err(), err, "{profile:?} sub={sub:#x}");
                    assert_eq!(got_scan.unwrap_err(), err, "{profile:?} sub={sub:#x}");
                    assert_eq!(got_inst.unwrap_err(), err, "{profile:?} sub={sub:#x}");
                }
                Some(op) => {
                    let (full, _) = expected_dec.unwrap();
                    let (view, _) = got_read.unwrap();
                    let (sum, _) = got_scan.unwrap();
                    let inst = got_inst.unwrap();
                    assert_eq!(full.code, 0xf000 | u32::from(sub));
                    assert_eq!(full.mnemonic, op.name);
                    assert_eq!(full.flow, op.flow);
                    assert_eq!(full.bytes.len(), 2 + op.width());
                    assert_eq!(view.expand(), full);
                    assert_eq!(sum, Summary::from_instruction(&full, 7));
                    assert_eq!(inst.to_instruction(profile, full.bytes), full);
                    #[cfg(feature = "format")]
                    {
                        let mut a = String::new();
                        let mut b = String::new();
                        let mut c = String::new();
                        varcha_cil::format(&full, varcha_core::Syntax::Default, &mut a).unwrap();
                        view.format(varcha_core::Syntax::Default, &mut b).unwrap();
                        format_inst(&inst, &mut c).unwrap();
                        assert_eq!(b, a, "view format mismatch {profile:?} sub={sub:#x}");
                        assert_eq!(c, a, "inst format mismatch {profile:?} sub={sub:#x}");
                    }
                }
            }
        }
    }
}
