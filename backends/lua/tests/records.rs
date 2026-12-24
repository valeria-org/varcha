//! Tests for `opt`, `check_profile`, `CompactDecoder`, `CompactInstruction`,
//! `Inst`, `effects_inst`, `format_inst`, `encode_inst`, and `exact`.
use varcha_core::{Error, Instruction, Operand, Profile, State, Summary, Target};
use varcha_lua::*;

fn pack_word(profile: Profile, word: u32) -> [u8; 4] {
    if profile.options & BIG_ENDIAN != 0 {
        word.to_be_bytes()
    } else {
        word.to_le_bytes()
    }
}

fn pack_words(profile: Profile, words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|&w| pack_word(profile, w)).collect()
}

fn extra_code(d: Dialect) -> Option<u32> {
    match d {
        Dialect::Lua52 => Some(39),
        Dialect::Lua53 => Some(46),
        Dialect::Lua54 => Some(82),
        _ => None,
    }
}

fn companion_word(d: Dialect, op: u8, word: u32) -> Option<u32> {
    match (d, op) {
        (Dialect::Lua51, 34) if (word >> 14) & 511 == 0 => Some(0x1234_5678),
        (Dialect::Lua52, 2) | (Dialect::Lua53, 2) | (Dialect::Lua54, 4) => {
            Some(extra_code(d).unwrap() | (0x155 << d.opcode_bits()))
        }
        (Dialect::Lua52, 36) | (Dialect::Lua53, 43) if (word >> 14) & 511 == 0 => {
            Some(extra_code(d).unwrap() | (0x42 << d.opcode_bits()))
        }
        (Dialect::Lua54, 19) => Some(extra_code(d).unwrap() | (0x07 << d.opcode_bits())),
        (Dialect::Lua54, 78) if word & (1 << 15) != 0 => {
            Some(extra_code(d).unwrap() | (0x09 << d.opcode_bits()))
        }
        _ => None,
    }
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
            let got_inst = dec.decode_inst(slice, ip, final_input);
            match expected {
                Err(err) => {
                    assert_eq!(got_read.err(), Some(err));
                    assert_eq!(got_scan.err(), Some(err));
                    assert_eq!(got_inst.err(), Some(err));
                }
                Ok((full, next_state)) => {
                    let (compact, read_state) = got_read.unwrap();
                    let (summary, scan_state) = got_scan.unwrap();
                    let inst = got_inst.unwrap();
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

                    assert_eq!(compact.try_inst().unwrap(), inst);
                    assert_eq!(Inst::from_instruction(&full).unwrap(), inst);
                    assert_eq!(Inst::from_bits(inst.to_bits()), Some(inst));
                    assert_eq!(inst.ip(), full.ip);
                    assert_eq!(inst.len(), full.bytes.len());
                    assert!(!inst.is_empty());
                    assert_eq!(inst.advance(), full.advance);
                    assert_eq!(inst.next_ip(), full.ip.wrapping_add(full.advance));
                    assert_eq!(inst.operand_count(), full.operands().len());
                    assert_eq!(inst.code(), full.code);
                    assert_eq!(inst.opcode(), full.code as u8);
                    assert_eq!(inst.modifiers(), full.modifiers);
                    assert_eq!(inst.flow(), full.flow);
                    assert_eq!(inst.is_available(), full.available);
                    assert_eq!(inst.opcode_offset(), 0);
                    assert_eq!(inst.profile(), profile);
                    assert_eq!(inst.mnemonic(), full.mnemonic);
                    assert_eq!(inst.operands(), full.operands);
                    assert_eq!(inst.effects(), full.effects);
                    assert_eq!(effects_inst(&inst), full.effects);
                    assert_eq!(inst.to_instruction(profile, full.bytes), full);
                    assert_eq!(inst.capture_words(), &[]);
                    let mut cap = [0u8; 16];
                    assert_eq!(inst.capture_bytes(&mut cap), 0);

                    #[cfg(feature = "format")]
                    {
                        let mut expected_text = String::new();
                        let mut actual_text = String::new();
                        varcha_lua::format(&full, varcha_core::Syntax::Default, &mut expected_text)
                            .unwrap();
                        format_inst(&inst, &mut actual_text).unwrap();
                        assert_eq!(actual_text, expected_text);
                    }

                    #[cfg(feature = "encode")]
                    {
                        let mut expected_buf = vec![0u8; full.bytes.len()];
                        let mut actual_buf = vec![0u8; full.bytes.len()];
                        assert_eq!(
                            encode(&full, ip, &mut expected_buf).unwrap(),
                            full.bytes.len()
                        );
                        assert_eq!(
                            encode_inst(&inst, ip, &mut actual_buf).unwrap(),
                            full.bytes.len()
                        );
                        assert_eq!(actual_buf, expected_buf);
                        assert_eq!(actual_buf, full.bytes);
                        let mut short = vec![0u8; full.bytes.len() - 1];
                        assert_eq!(
                            encode_inst(&inst, ip, &mut short),
                            Err(Error::Capacity(full.bytes.len()))
                        );

                        let checked_exact = exact(&full).unwrap();
                        assert!(checked_exact.bytes.is_empty());
                        assert_eq!(checked_exact.operands, full.operands);
                        assert_eq!(checked_exact.modifiers, full.modifiers);
                        assert_eq!(checked_exact.advance, full.advance);
                        assert_eq!(checked_exact.flow, full.flow);
                        assert_eq!(checked_exact.effects, full.effects);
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
fn opt_constants_and_check_profile() {
    assert_eq!(opt::DEFAULT, 0);
    assert_eq!(opt::BIG_ENDIAN, BIG_ENDIAN);
    assert_eq!(opt::RAW_WORDS, RAW_WORDS);
    assert_eq!(opt::MASK, BIG_ENDIAN | RAW_WORDS);

    for d in DIALECTS {
        for opts in [0, BIG_ENDIAN, RAW_WORDS, BIG_ENDIAN | RAW_WORDS] {
            let p = d.profile().with_options(opts);
            assert_eq!(check_profile(p), Ok(()));
            assert!(CompactDecoder::new(p).is_ok());
        }
    }

    assert_eq!(
        check_profile(Profile::new(Target::Cil, 54)),
        Err(Error::Unsupported)
    );
    assert_eq!(
        CompactDecoder::new(Profile::new(Target::X86, 54)).err(),
        Some(Error::Unsupported)
    );
    for bad in [
        Profile::new(Target::Lua, 50),
        Profile::new(Target::Lua, 55),
        Profile::new(Target::Lua, 212),
        DEFAULT.with_options(4),
        DEFAULT.with_extensions(1),
        DEFAULT.with_extensions_1(1),
        DEFAULT.with_extensions_2(1),
    ] {
        assert_eq!(check_profile(bad), Err(Error::Profile));
        assert_eq!(CompactDecoder::new(bad).err(), Some(Error::Profile));
    }
}

#[test]
fn compact_and_inst_match_decode_across_all_409_forms() {
    let state = State { a: 11, b: 22 };
    let mut seen = 0usize;
    for d in DIALECTS {
        let slots = 1u32 << d.opcode_bits();
        for op in 0..slots {
            if d.form(op as u8).is_none() {
                continue;
            }
            seen += 1;
            let body = 0x53a7_0000u32 & !(slots - 1) | op;
            for options in [0, BIG_ENDIAN, RAW_WORDS, BIG_ENDIAN | RAW_WORDS] {
                let p = d.profile().with_options(options);
                let mut words = vec![body];
                if options & RAW_WORDS == 0
                    && let Some(extra) = companion_word(d, op as u8, body)
                {
                    words.push(extra);
                }
                let bytes = pack_words(p, &words);
                assert_matches_decode(p, &bytes, 0x1000, state, seen);
            }
        }
    }
    assert_eq!(seen, 409);
}

#[test]
fn companions_and_isolated_extraarg() {
    for (d, head, payload) in [
        (Dialect::Lua51, 34u32, 0x0102_0304u32),
        (Dialect::Lua52, 2, 39 | (555 << 6)),
        (Dialect::Lua52, 36, 39 | (17 << 6)),
        (Dialect::Lua53, 2, 46 | (900 << 6)),
        (Dialect::Lua53, 43, 46 | (11 << 6)),
        (Dialect::Lua54, 4, 82 | (256 << 7)),
        (Dialect::Lua54, 19, 82 | (5 << 7)),
        (Dialect::Lua54, 78 | 0x8000, 82 | (3 << 7)),
    ] {
        for order in [0, BIG_ENDIAN] {
            let p = d.profile().with_options(order);
            let bytes = pack_words(p, &[head, payload]);
            assert_matches_decode(p, &bytes, 0x200, State::default(), 7);
            let dec = CompactDecoder::new(p).unwrap();
            let inst = dec.decode_inst(&bytes, 0x200, true).unwrap();
            assert_eq!(inst.companion_word(), Some(payload));
            assert_eq!(inst.advance(), 8);
            assert_eq!(inst.next_ip(), 0x208);

            let raw_p = d.profile().with_options(order | RAW_WORDS);
            assert_matches_decode(raw_p, &bytes[..4], 0x200, State::default(), 8);
        }
    }

    for (d, extra_op) in [
        (Dialect::Lua52, 39u32),
        (Dialect::Lua53, 46),
        (Dialect::Lua54, 82),
    ] {
        let word = extra_op | (0x123 << d.opcode_bits());
        let grouped = d.profile();
        let raw = d.profile().with_options(RAW_WORDS);
        let bytes = pack_word(grouped, word);
        let dec_grouped = CompactDecoder::new(grouped).unwrap();
        assert_eq!(
            dec_grouped.read(&bytes, 0, State::default(), true),
            Err(Error::Context)
        );
        assert_eq!(
            dec_grouped.decode_inst(&bytes, 0, true),
            Err(Error::Context)
        );
        let mut fake = Instruction::new(grouped, 0, &[], d.form_id(extra_op as u8), "EXTRAARG");
        fake.operands[0] = Operand::Imm(0x123);
        assert_eq!(Inst::from_instruction(&fake), Err(Error::Context));

        assert_matches_decode(raw, &bytes, 0x40, State::default(), 3);
    }
}

#[test]
fn lua51_closure_captures_0_through_5() {
    let head = 36u32 | (2 << 6) | (1 << 14);
    let make_cap = |in_stack: bool, idx: u32| -> u32 { (idx << 23) | if in_stack { 0 } else { 4 } };
    let all_caps = [
        make_cap(true, 0),
        make_cap(false, 1),
        make_cap(true, 5),
        make_cap(false, 9),
        make_cap(true, 12),
    ];
    for order in [0, BIG_ENDIAN] {
        let p = Dialect::Lua51.profile().with_options(order);
        let dec = CompactDecoder::new(p).unwrap();
        for count in 0..=5 {
            let mut words = vec![head];
            words.extend_from_slice(&all_caps[..count]);
            let bytes = pack_words(p, &words);
            let (compact, _) = dec
                .read_closure(&bytes, 0x80, count, State::default(), true)
                .unwrap();
            assert_eq!(compact.len(), 4 + count * 4);
            let expanded = compact.expand();
            assert_eq!(expanded.bytes, bytes.as_slice());
            assert_eq!(expanded.advance, (4 + count * 4) as u64);
            if count == 0 {
                assert_eq!(expanded.operands[2], Operand::None);
                assert_eq!(expanded.effects.reads, 0b010);
            } else {
                assert_eq!(expanded.operands[2], Operand::Bytes(&bytes[4..]));
                assert_eq!(expanded.effects.reads, 0b110);
            }
            assert_eq!(expanded.effects.writes, 0b001);

            if count <= 4 {
                let inst = compact.try_inst().unwrap();
                assert_eq!(Inst::from_instruction(&expanded).unwrap(), inst);
                assert_eq!(Inst::from_bits(inst.to_bits()), Some(inst));
                assert_eq!(inst.len(), 4 + count * 4);
                assert_eq!(inst.advance(), (4 + count * 4) as u64);
                assert_eq!(inst.next_ip(), 0x80 + (4 + count * 4) as u64);
                assert_eq!(inst.operand_count(), if count == 0 { 2 } else { 3 });
                assert_eq!(inst.capture_words(), &all_caps[..count]);
                assert_eq!(inst.effects(), expanded.effects);
                assert_eq!(effects_inst(&inst), expanded.effects);
                let mut cap_buf = [0u8; 16];
                let written = inst.capture_bytes(&mut cap_buf);
                assert_eq!(written, count * 4);
                assert_eq!(&cap_buf[..written], &bytes[4..]);
                assert_eq!(inst.to_instruction(p, &bytes), expanded);
                assert_eq!(inst.operand(2), Operand::None);

                #[cfg(feature = "format")]
                {
                    let mut expected_text = String::new();
                    let mut actual_text = String::new();
                    varcha_lua::format(&expanded, varcha_core::Syntax::Default, &mut expected_text)
                        .unwrap();
                    format_inst(&inst, &mut actual_text).unwrap();
                    assert_eq!(actual_text, expected_text);
                }

                #[cfg(feature = "encode")]
                {
                    let mut out = vec![0u8; bytes.len()];
                    assert_eq!(encode_inst(&inst, 0x80, &mut out).unwrap(), bytes.len());
                    assert_eq!(out, bytes);
                }
            } else {
                assert_eq!(compact.try_inst(), Err(Error::Unsupported));
                assert_eq!(Inst::from_instruction(&expanded), Err(Error::Unsupported));
            }
        }
        // Invalid capture opcode or wrong profile/raw mode rejected.
        let bad_bytes = pack_words(p, &[head, 1]);
        assert_eq!(
            dec.read_closure(&bad_bytes, 0, 1, State::default(), true),
            Err(Error::Context)
        );
        let raw_dec = CompactDecoder::new(p.with_options(order | RAW_WORDS)).unwrap();
        assert_eq!(
            raw_dec.read_closure(&bad_bytes, 0, 1, State::default(), true),
            Err(Error::Profile)
        );
        assert_eq!(
            dec.read_closure(&pack_words(p, &[0]), 0, 0, State::default(), true),
            Err(Error::Operand)
        );
        assert_eq!(
            dec.read_closure(&pack_words(p, &[head]), 0, 256, State::default(), true),
            Err(Error::Range)
        );
    }
}

#[test]
fn unplaced_targets_wrap_and_from_bits_rejects_corrupt_bits() {
    // Full 64-bit target far beyond 24-bit sJ displacement round-trips through Inst.
    let mut jmp = Instruction::new(DEFAULT, 0, &[], Dialect::Lua54.form_id(56), "JMP");
    jmp.operands[0] = Operand::Target(0x1234_5678_9abc_def0);
    let inst = Inst::from_instruction(&jmp).unwrap();
    assert!(inst.is_empty());
    assert_eq!(inst.advance(), 4);
    assert_eq!(inst.next_ip(), 4);
    assert_eq!(inst.operand(0), Operand::Target(0x1234_5678_9abc_def0));
    assert_eq!(Inst::from_bits(inst.to_bits()), Some(inst));
    #[cfg(feature = "encode")]
    {
        assert_eq!(exact(&jmp).unwrap().bytes, &[]);
        let mut out = [0u8; 4];
        assert_eq!(encode_inst(&inst, 0, &mut out), Err(Error::Range));
        assert_eq!(encode_inst(&inst, 0x1234_5678_9abc_dee0, &mut out), Ok(4));
    }

    // Wrapping next_ip near u64::MAX.
    let dec = CompactDecoder::new(DEFAULT).unwrap();
    let wrapped = dec.decode_inst(&[0, 0, 0, 0], u64::MAX - 1, true).unwrap();
    assert_eq!(wrapped.next_ip(), 2);

    // Bit corruption checks in from_bits.
    let bits = inst.to_bits();
    // Clear available bit.
    assert_eq!(
        Inst::from_bits([bits[0], bits[1], bits[2], bits[3] & !(1u64 << 38)]),
        None
    );
    // Set reserved top tag bit.
    assert_eq!(
        Inst::from_bits([bits[0], bits[1], bits[2], bits[3] | (1u64 << 39)]),
        None
    );
    // Wrong flow byte.
    assert_eq!(
        Inst::from_bits([bits[0], bits[1], bits[2], bits[3] ^ (1u64 << 40)]),
        None
    );
    // Wrong length byte.
    assert_eq!(
        Inst::from_bits([bits[0], bits[1], bits[2], bits[3] | (8u64 << 48)]),
        None
    );
    // Nonzero extra_words on branch.
    assert_eq!(
        Inst::from_bits([bits[0], bits[1], bits[2], bits[3] | (1u64 << 56)]),
        None
    );
    // Nonzero displacement field inside primary word of branch.
    assert_eq!(
        Inst::from_bits([bits[0], bits[1] | (1u64 << 7), bits[2], bits[3]]),
        None
    );
    // Nonzero trailing tail word on branch.
    assert_eq!(
        Inst::from_bits([bits[0], bits[1], bits[2] | (1u64 << 32), bits[3]]),
        None
    );
    // Invalid dialect tag (6).
    let base = dec.decode_inst(&[0, 0, 0, 0], 0, true).unwrap().to_bits();
    let bad_tag = (base[3] & !(0x0f << 32)) | (6u64 << 32);
    assert_eq!(Inst::from_bits([base[0], base[1], base[2], bad_tag]), None);
    // Nonzero tail on ordinary instruction.
    assert_eq!(
        Inst::from_bits([base[0], base[1] | (1u64 << 32), base[2], base[3]]),
        None
    );
    // Invalid capture word in Lua 5.1 CLOSURE.
    let p51 = Dialect::Lua51.profile();
    let mut c51 = Instruction::new(p51, 0, &[], Dialect::Lua51.form_id(36), "CLOSURE");
    c51.operands[0] = Operand::Reg(0);
    c51.operands[1] = Operand::Index(0);
    c51.operands[2] = Operand::Bytes(&[0, 0, 0, 0]);
    let cbits = Inst::from_instruction(&c51).unwrap().to_bits();
    assert_eq!(
        Inst::from_bits([cbits[0], cbits[1] | (1u64 << 32), cbits[2], cbits[3]]),
        None
    );
    // Unavailable instruction rejected by from_instruction and exact.
    let mut unavail = jmp;
    unavail.available = false;
    assert_eq!(Inst::from_instruction(&unavail), Err(Error::Profile));
    #[cfg(feature = "encode")]
    assert_eq!(exact(&unavail), Err(Error::Profile));
}

#[test]
fn core_traits_round_trip() {
    use varcha_core::{CompactBackend, CompactRecordView, PackedRecord, Target};

    fn check<B: CompactBackend>(
        profile: Profile,
        wrong: Profile,
        bytes: &[u8],
        ip: u64,
    ) -> B::Record {
        let dec = B::new(profile).unwrap();
        assert_eq!(B::TARGET, Target::Lua);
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
        assert_eq!(B::Record::TARGET, Target::Lua);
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
        let mut out = [0u8; 8];
        assert_eq!(rec.encode_record(profile, ip, &mut out), Ok(bytes.len()));
        assert_eq!(&out[..bytes.len()], bytes);
        assert_eq!(rec.encode_record(wrong, ip, &mut out), Err(Error::Profile));
    }

    let p = Dialect::Lua54.profile();
    let wrong = Dialect::Lua51.profile();
    let word = 0x0000_0000u32.to_le_bytes(); // MOVE R0, R0
    let inst = check::<CompactDecoder>(p, wrong, &word, 0x20);
    #[cfg(feature = "encode")]
    check_encode(&inst, p, wrong, 0x20, &word);
    assert_eq!(inst.expand(), inst.to_instruction(p, &[]));
    assert_eq!(inst.effects(), varcha_lua::effects_inst(&inst));
}
