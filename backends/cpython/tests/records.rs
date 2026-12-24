//! Tests for `check_profile`, `opt`, `CompactDecoder`, `CompactInstruction`,
//! `Inst`, `effects_inst`, `format_inst`, `encode_inst`, and `exact`.
use varcha_core::{Error, Operand, Profile, State, Summary, Target};
use varcha_cpython::*;

const ALL_PROFILES: [Profile; 5] = [
    PY311,
    PY312,
    PY311_ADAPTIVE,
    PY312_ADAPTIVE,
    PY312_MONITORED,
];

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

                    let base = baseline_opcode(profile, full.code as u8).unwrap();
                    let caches = cache_words_for(profile.with_options(0), base);
                    let exceeds_inline = profile.options & ADAPTIVE != 0 && caches > 6;
                    if exceeds_inline {
                        assert_eq!(compact.try_inst(), Err(Error::Unsupported));
                        assert_eq!(
                            dec.decode_inst(slice, ip, final_input),
                            Err(Error::Unsupported)
                        );
                        assert_eq!(Inst::from_instruction(&full), Err(Error::Unsupported));
                        continue;
                    }

                    let inst = compact.try_inst().unwrap();
                    assert_eq!(dec.decode_inst(slice, ip, final_input).unwrap(), inst);
                    assert_eq!(Inst::from_instruction(&full).unwrap(), inst);
                    assert_eq!(inst.ip(), full.ip);
                    assert_eq!(inst.len(), full.bytes.len());
                    assert!(!inst.is_empty());
                    assert_eq!(inst.advance(), full.advance);
                    assert_eq!(inst.next_ip(), full.ip.wrapping_add(full.advance));
                    assert_eq!(inst.operand_count(), full.operands().len());
                    assert_eq!(inst.code(), full.code);
                    assert_eq!(inst.baseline_code(), base);
                    assert_eq!(inst.modifiers(), full.modifiers);
                    assert_eq!(inst.flow(), full.flow);
                    assert_eq!(inst.is_available(), full.available);
                    assert_eq!(inst.opcode_offset(), full.opcode_offset);
                    assert_eq!(inst.profile(), profile);
                    assert_eq!(inst.mnemonic(), full.mnemonic);
                    assert_eq!(inst.operands(), full.operands);
                    assert_eq!(inst.operand(0), full.operands[0]);
                    assert_eq!(inst.operand(5), Operand::None);
                    assert_eq!(inst.cache_words(), caches);
                    assert_eq!(inst.effects(), full.effects);
                    assert_eq!(effects_inst(&inst), full.effects);
                    assert_eq!(Inst::from_bits(inst.to_bits()), Some(inst));
                    assert_eq!(inst.to_instruction(profile, full.bytes), full);

                    let mut rebuilt = [0xaa; 28];
                    let rebuilt_len = inst.reconstruct_bytes(&mut rebuilt);
                    assert_eq!(&rebuilt[..rebuilt_len], full.bytes);

                    if profile.options & ADAPTIVE != 0 {
                        assert_eq!(
                            inst.cache_bytes(),
                            &full.bytes[full.opcode_offset + 2..full.bytes.len()]
                        );
                    } else {
                        assert!(inst.cache_bytes().iter().all(|&b| b == 0));
                    }

                    #[cfg(feature = "format")]
                    {
                        let mut expected_text = String::new();
                        let mut actual_text = String::new();
                        varcha_cpython::format(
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
                        let mut actual_buf = vec![0x55u8; full.bytes.len()];
                        if profile.options & ADAPTIVE != 0 {
                            assert_eq!(
                                encode_inst(&inst, ip, &mut actual_buf),
                                Err(Error::Context)
                            );
                        } else {
                            let mut expected_buf = vec![0x55u8; full.bytes.len()];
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
fn check_profile_and_opt_module() {
    assert_eq!(opt::DEFAULT, 0);
    assert_eq!(opt::ADAPTIVE, ADAPTIVE);
    assert_eq!(opt::MONITORING, MONITORING);
    assert_eq!(opt::MASK, ADAPTIVE | MONITORING);
    for p in ALL_PROFILES {
        assert_eq!(check_profile(p), Ok(()));
    }
    assert_eq!(
        check_profile(Profile::new(Target::Cil, 335)),
        Err(Error::Unsupported)
    );
    assert_eq!(
        check_profile(Profile::new(Target::X86, 64)),
        Err(Error::Unsupported)
    );
    for bad in [
        Profile::new(Target::CPython, 310),
        PY311.with_options(MONITORING),
        PY311.with_options(ADAPTIVE | MONITORING),
        PY312.with_options(MONITORING),
        PY312.with_options(4),
        PY311.with_extensions(1),
        PY312.with_extensions_1(1),
        PY312.with_extensions_2(1),
    ] {
        assert_eq!(check_profile(bad), Err(Error::Profile), "{bad:?}");
        assert_eq!(CompactDecoder::new(bad).err(), Some(Error::Profile));
    }
}

#[test]
fn all_slots_across_all_five_profiles() {
    let state = State { a: 7, b: 19 };
    for profile in ALL_PROFILES {
        for code in 0u8..=255 {
            let mut bytes = vec![code, 3];
            let total = 2 + cache_words_for(profile, code) * 2;
            bytes.resize(total, 0);
            if profile.options & ADAPTIVE != 0 {
                for (idx, b) in bytes[2..].iter_mut().enumerate() {
                    *b = (idx as u8).wrapping_mul(37).wrapping_add(0xa1);
                }
            }
            assert_matches_decode(profile, &bytes, 0x100, state, 42);
        }
    }
}

#[test]
fn prefixes_quick_prefixes_and_six_word_budget() {
    let state = State::default();
    // 3.11 baseline LOAD_METHOD (10 zero cache words) fits in Inst.
    let mut method = vec![144, 1, 160, 2];
    method.resize(24, 0);
    assert_matches_decode(PY311, &method, 0, state, 0);

    // 3.11 adaptive LOAD_GLOBAL_MODULE (5 cache words = 10 bytes) with mixed EXTENDED_ARG_QUICK.
    let global = [
        34, 0, 144, 1, 34, 2, 55, 3, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
    ];
    assert_matches_decode(PY311_ADAPTIVE, &global, 0x20, state, 1);

    // 3.12 baseline LOAD_ATTR (9 zero cache words) fits; adaptive exceeds 6-word inline budget.
    let mut attr312 = vec![106, 5];
    attr312.resize(20, 0);
    assert_matches_decode(PY312, &attr312, 0, state, 0);
    attr312[2] = 1;
    assert_matches_decode(PY312_ADAPTIVE, &attr312, 0, state, 0);

    // 3.12 monitored INSTRUMENTED_FOR_ITER with nonzero cache word.
    assert_matches_decode(
        PY312_MONITORED,
        &[144, 1, 248, 4, 0xde, 0xad],
        0x40,
        state,
        3,
    );

    // 3.12 LOAD_SUPER_ATTR with both flags set and prefix.
    assert_matches_decode(PY312, &[144, 2, 141, 7, 0, 0], 0, state, 0);

    // 3.12 COMPARE_OP with mask.
    assert_matches_decode(PY312, &[107, 40, 0, 0], 0, state, 0);

    // No-argument opcode with nonzero unused argument byte.
    assert_matches_decode(PY311, &[9, 0xa5], 8, state, 2);
}

#[test]
fn from_bits_rejects_corrupted_words() {
    let (decoded, _) = decode(PY312, &[107, 40, 0, 0], 0x10, State::default(), true).unwrap();
    let inst = Inst::from_instruction(&decoded).unwrap();
    let words = inst.to_bits();
    assert_eq!(Inst::from_bits(words), Some(inst));

    let mut bad_tag = words;
    bad_tag[3] |= 7 << 56;
    assert_eq!(Inst::from_bits(bad_tag), None);

    let mut bad_meta = words;
    bad_meta[3] |= 0x40 << 40;
    assert_eq!(Inst::from_bits(bad_meta), None);

    let mut bad_flow = words;
    bad_flow[3] ^= 1 << 48;
    assert_eq!(Inst::from_bits(bad_flow), None);

    let mut bad_cache = words;
    bad_cache[2] |= 1;
    assert_eq!(Inst::from_bits(bad_cache), None);

    // Unattached baseline jump with 64-bit target outside u32 range.
    #[cfg(feature = "asm")]
    {
        let far = assemble_for(PY312, 110, Argument::Target(0x1_0000_0004)).unwrap();
        let packed = Inst::from_instruction(&far).unwrap();
        assert!(packed.is_empty());
        assert_eq!(packed.target(), Some(0x1_0000_0004));
        assert_eq!(packed.arg(), None);
        assert_eq!(Inst::from_bits(packed.to_bits()), Some(packed));
    }
}

#[cfg(feature = "encode")]
#[test]
fn exact_validates_and_detaches() {
    let (decoded, _) = decode(PY312, &[144, 0, 110, 1], 0x10, State::default(), true).unwrap();
    let checked_rec = exact(&decoded).unwrap();
    assert!(checked_rec.bytes.is_empty());
    assert_eq!(checked_rec.operands, decoded.operands);
    assert_eq!(checked_rec.modifiers, decoded.modifiers);
    assert_eq!(checked_rec.ip, 0x10);

    let mut unavailable = decoded;
    unavailable.available = false;
    assert_eq!(exact(&unavailable), Err(Error::Profile));

    let (adapt, _) = decode(PY312_ADAPTIVE, &[122, 1, 0, 0], 0, State::default(), true).unwrap();
    assert_eq!(exact(&adapt), Err(Error::Context));
}

#[test]
fn empty_input_at_odd_ip_reports_truncated_or_need_more() {
    for profile in [
        PY311,
        PY312,
        PY311_ADAPTIVE,
        PY312_ADAPTIVE,
        PY312_MONITORED,
    ] {
        let dec = CompactDecoder::new(profile).unwrap();
        assert_eq!(
            dec.read(&[], 1, State::default(), true),
            Err(Error::Truncated)
        );
        assert_eq!(
            dec.read(&[], 1, State::default(), false),
            Err(Error::NeedMore(2))
        );
        assert_eq!(
            dec.scan(&[], 1, State::default(), 0, true),
            Err(Error::Truncated)
        );
        assert_eq!(
            dec.scan(&[], 1, State::default(), 0, false),
            Err(Error::NeedMore(2))
        );
        assert_eq!(
            decode(profile, &[9, 0], 1, State::default(), true),
            Err(Error::Alignment)
        );
    }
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
        assert_eq!(B::TARGET, Target::CPython);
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
        assert_eq!(B::Record::TARGET, Target::CPython);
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

    let inst = check::<CompactDecoder>(PY311, PY312, &[124, 3], 0x10);
    #[cfg(feature = "encode")]
    check_encode(&inst, PY311, PY312, 0x10, &[124, 3]);
    #[cfg(not(feature = "encode"))]
    let _ = inst;
}
