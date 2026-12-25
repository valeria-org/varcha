use varcha_core::{Error, Flow, Operand, Profile, State, Summary, Target};
use varcha_evm::{
    CompactDecoder, CompactInstruction, DEFAULT, FORKS, Inst, check_profile, decode, effects_inst,
    opt,
};

#[test]
fn sizes_and_profile_checks() {
    assert_eq!(core::mem::size_of::<CompactInstruction<'_>>(), 32);
    assert_eq!(core::mem::size_of::<Inst>(), 32);
    assert_eq!(opt::DEFAULT, 0);
    assert_eq!(opt::MASK, 0);
    assert_eq!(check_profile(DEFAULT), Ok(()));
    assert_eq!(
        check_profile(Profile::new(Target::X86, 0)),
        Err(Error::Unsupported)
    );
    assert_eq!(
        check_profile(Profile::new(Target::Evm, FORKS.len() as u32)),
        Err(Error::Profile)
    );
    assert_eq!(check_profile(DEFAULT.with_options(1)), Err(Error::Profile));
    assert_eq!(
        check_profile(DEFAULT.with_extensions(1)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(DEFAULT.with_extensions_1(1)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(DEFAULT.with_extensions_2(1)),
        Err(Error::Profile)
    );
}

#[test]
fn compact_parity_and_scan_read() {
    let decoder = CompactDecoder::new(DEFAULT).unwrap();
    let state = State { a: 5, b: 9 };
    let wire = [0x62u8, 0xab];
    let (view, after) = decoder.read(&wire, 17, state, true).unwrap();
    assert_eq!(after, state);
    assert_eq!(view.profile(), DEFAULT);
    assert_eq!(view.ip(), 17);
    assert_eq!(view.bytes(), &wire);
    assert_eq!(view.len(), 2);
    assert_eq!(view.advance(), 4);
    assert_eq!(view.code(), 0x62);
    assert_eq!(view.opcode_offset(), 0);
    assert_eq!(view.flow(), Flow::Next);
    assert!(view.is_available());
    assert!(view.is_available());
    assert_eq!(view.mnemonic(), "PUSH3");
    assert_eq!(view.modifiers(), 0);
    assert_eq!(view.operand_count(), 1);
    assert_eq!(view.operand(0), Operand::Bytes(&[0xab]));
    assert_eq!(view.operand(1), Operand::None);
    assert_eq!(view.operands()[0], Operand::Bytes(&[0xab]));
    let (sum, after_scan) = decoder.scan(&wire, 17, state, 3, true).unwrap();
    assert_eq!(after_scan, state);
    assert_eq!(
        sum,
        Summary {
            position: 3,
            ip: 17,
            len: 2,
            advance: 4,
            code: 0x62,
            flow: Flow::Next,
            available: true,
        }
    );
    #[cfg(feature = "format")]
    {
        let mut s = String::new();
        view.format(varcha_core::Syntax::Default, &mut s).unwrap();
        assert_eq!(s, "PUSH3 0xab0000");
    }
    let inst = decoder.decode_inst(&wire, 17, true).unwrap();
    assert_eq!(view.try_inst().unwrap(), inst);
    assert_eq!(inst.len(), 2);
    assert_eq!(inst.advance(), 4);
    assert_eq!(inst.next_ip(), 21);
    assert!(inst.is_short());
    assert_eq!(inst.raw_len(), 1);
    assert_eq!(inst.value_u128(), Some(0xab_00_00));
    assert_eq!(inst.operand_count(), 1);
    assert_eq!(inst.operand(0), Operand::Imm(0xab_00_00));
    assert_eq!(effects_inst(&inst), view.effects());
    assert_eq!(inst.expand(&wire), view.expand());
}

#[test]
fn inst_round_trip_all_forks_and_opcodes() {
    let mut raw = [0u8; 33];
    for version in FORKS {
        let p = version.profile();
        let dec = CompactDecoder::new(p).unwrap();
        for byte in 0u8..=255 {
            raw[0] = byte;
            let width = varcha_evm::push_width(u32::from(byte)).unwrap_or(0);
            if width > 0 {
                // Keep high 128 bits zero so every PUSH1..32 fits inline.
                raw[1..1 + width].fill(0);
                raw[width] = 0x5a;
            }
            let wire = &raw[..1 + width];
            let (full, _) = decode(p, wire, 0x42, State::default(), true).unwrap();
            let inst = Inst::from_instruction(&full).unwrap();
            assert_eq!(dec.decode_inst(wire, 0x42, true).unwrap(), inst);
            assert_eq!(inst.profile(), p);
            assert_eq!(inst.fork(), version);
            assert_eq!(inst.ip(), 0x42);
            assert_eq!(inst.len(), wire.len());
            assert_eq!(inst.advance(), wire.len() as u64);
            assert_eq!(inst.next_ip(), 0x42 + wire.len() as u64);
            assert_eq!(inst.code(), u32::from(byte));
            assert_eq!(inst.opcode_offset(), 0);
            assert_eq!(inst.modifiers(), 0);
            assert_eq!(inst.flow(), full.flow);
            assert_eq!(inst.is_available(), full.available);
            assert_eq!(inst.mnemonic(), full.mnemonic);
            assert_eq!(effects_inst(&inst), full.effects);
            assert_eq!(inst.to_instruction(p, wire), full);

            let bits = inst.to_bits();
            assert_eq!(Inst::from_bits(bits), Some(inst));

            #[cfg(feature = "format")]
            {
                let mut a = String::new();
                let mut b = String::new();
                varcha_evm::format(&full, varcha_core::Syntax::Default, &mut a).unwrap();
                varcha_evm::format_inst(&inst, &mut b).unwrap();
                assert_eq!(a, b);
            }
            #[cfg(feature = "encode")]
            if full.available {
                let mut a = [0u8; 33];
                let mut b = [0u8; 33];
                let na = varcha_evm::encode(&full, 0x42, &mut a).unwrap();
                let nb = varcha_evm::encode_inst(&inst, 0x42, &mut b).unwrap();
                assert_eq!(&a[..na], &b[..nb]);
            }
        }
    }
}

#[test]
fn push17_to_32_zero_vs_nonzero_high_limb() {
    let dec = CompactDecoder::new(DEFAULT).unwrap();
    for width in 17usize..=32 {
        let mut wire = [0u8; 33];
        wire[0] = 0x5f + width as u8;
        // Fill low 128 bits with nonzero pattern; high 128 bits remain zero.
        for b in &mut wire[1 + width - 16..1 + width] {
            *b = 0xab;
        }
        let ok_inst = dec.decode_inst(&wire[..1 + width], 7, true).unwrap();
        assert_eq!(
            ok_inst.value_u128(),
            Some(0xabab_abab_abab_abab_abab_abab_abab_abab)
        );
        assert_eq!(ok_inst.operand_count(), 1);
        assert_eq!(ok_inst.operand(0), Operand::None);
        let mut expected = [0u8; 32];
        expected[16..].fill(0xab);
        assert_eq!(ok_inst.push_value(), Ok(expected));
        assert_eq!(Inst::from_bits(ok_inst.to_bits()), Some(ok_inst));
        #[cfg(feature = "encode")]
        {
            let mut out = [0u8; 33];
            let n = varcha_evm::encode_inst(&ok_inst, 7, &mut out).unwrap();
            assert_eq!(&out[..n], &wire[..1 + width]);
        }
        #[cfg(feature = "format")]
        {
            let (full, _) = decode(DEFAULT, &wire[..1 + width], 7, State::default(), true).unwrap();
            let mut a = String::new();
            let mut b = String::new();
            varcha_evm::format(&full, varcha_core::Syntax::Default, &mut a).unwrap();
            varcha_evm::format_inst(&ok_inst, &mut b).unwrap();
            assert_eq!(a, b);
        }

        // Setting any bit in the high 128 bits must fail with Error::Unsupported.
        wire[1] = 1;
        assert_eq!(
            dec.decode_inst(&wire[..1 + width], 7, true),
            Err(Error::Unsupported)
        );
        let (full_hi, _) = decode(DEFAULT, &wire[..1 + width], 7, State::default(), true).unwrap();
        assert_eq!(Inst::from_instruction(&full_hi), Err(Error::Unsupported));
    }

    // Short PUSH32 with nonzero first byte lands in high 128 bits -> Unsupported.
    assert_eq!(
        dec.decode_inst(&[0x7f, 0xaa], 0, true),
        Err(Error::Unsupported)
    );
    // Short PUSH32 with empty payload is all zeros -> packs cleanly with len=1, advance=33.
    let empty_p32 = dec.decode_inst(&[0x7f], 0, true).unwrap();
    assert_eq!(
        (empty_p32.len(), empty_p32.advance(), empty_p32.raw_len()),
        (1, 33, 0)
    );
    assert!(empty_p32.is_short());
    assert_eq!(Inst::from_bits(empty_p32.to_bits()), Some(empty_p32));
}

#[test]
fn from_bits_rejects_corrupted_words() {
    let dec = CompactDecoder::new(DEFAULT).unwrap();
    let push3 = dec.decode_inst(&[0x62, 0xab], 0x10, true).unwrap();
    let base = push3.to_bits();
    assert_eq!(Inst::from_bits(base), Some(push3));
    // Nonzero padding byte.
    let mut bad = base;
    bad[3] |= 1 << 56;
    assert_eq!(Inst::from_bits(bad), None);
    // Unused flag bits.
    bad = base;
    bad[3] |= 0x40 << 48;
    assert_eq!(Inst::from_bits(bad), None);
    // Unknown fork ID.
    bad = base;
    bad[3] = (bad[3] & !(0xff << 32)) | (11 << 32);
    assert_eq!(Inst::from_bits(bad), None);
    // Wrong flow byte.
    bad = base;
    bad[3] = (bad[3] & !(0xff << 40)) | (u64::from(Flow::Trap as u8) << 40);
    assert_eq!(Inst::from_bits(bad), None);
    // Nonzero trailing right-pad byte in OP_BYTES.
    bad = base;
    bad[2] |= 1;
    assert_eq!(Inst::from_bits(bad), None);
    // Nonzero byte above PUSH3 width.
    bad = base;
    bad[1] |= 1;
    assert_eq!(Inst::from_bits(bad), None);
    // Mismatched physical length vs raw_len.
    bad = base;
    bad[3] = (bad[3] & !(0xff << 8)) | (3 << 8);
    assert_eq!(Inst::from_bits(bad), None);
    // Wrong advance.
    bad = base;
    bad[3] = (bad[3] & !(0xff << 16)) | (3 << 16);
    assert_eq!(Inst::from_bits(bad), None);

    // Unavailable opcode must stay unavailable with Flow::Trap.
    let hole = dec.decode_inst(&[0xef], 0, true).unwrap();
    assert!(!hole.is_available());
    assert_eq!(hole.flow(), Flow::Trap);
    assert_eq!(Inst::from_bits(hole.to_bits()), Some(hole));
    let mut bad_hole = hole.to_bits();
    bad_hole[3] |= (1u64 << 5) << 48;
    assert_eq!(Inst::from_bits(bad_hole), None);
}

#[cfg(feature = "encode")]
#[test]
fn exact_and_declared_jump_inst() {
    let (push_raw, _) = decode(DEFAULT, &[0x61, 0x00, 0x04], 5, State::default(), true).unwrap();
    let ex = varcha_evm::exact(&push_raw).unwrap();
    assert!(ex.bytes.is_empty());
    assert_eq!(ex.advance, 3);
    assert_eq!(ex.code, 0x61);

    // Unavailable opcode and nonzero opcode_offset are rejected.
    let (hole, _) = decode(DEFAULT, &[0xef], 0, State::default(), true).unwrap();
    assert_eq!(varcha_evm::exact(&hole), Err(Error::Profile));
    let mut shifted = ex;
    shifted.opcode_offset = 1;
    assert_eq!(varcha_evm::exact(&shifted), Err(Error::Invalid));

    // AUTO_WIDTH | JUMP_TARGET preserves source span and resolved advance in Inst.
    let declared = varcha_evm::declare_jump(&push_raw, true).unwrap();
    let inst = Inst::from_instruction(&declared).unwrap();
    assert_eq!(inst.len(), 3);
    assert_eq!(inst.advance(), 2);
    assert!(!inst.is_short());
    assert_eq!(
        inst.modifiers(),
        varcha_evm::AUTO_WIDTH | varcha_evm::JUMP_TARGET
    );
    assert_eq!(inst.operand(0), Operand::Target(4));
    assert_eq!(Inst::from_bits(inst.to_bits()), Some(inst));
    let mut out = [0u8; 9];
    assert_eq!(varcha_evm::encode_inst(&inst, 0, &mut out), Ok(2));
    assert_eq!(&out[..2], &[0x60, 0x04]);

    let exact_decl = varcha_evm::exact(&declared).unwrap();
    assert!(exact_decl.bytes.is_empty());
    assert_eq!(exact_decl.advance, 2);
    assert_eq!(exact_decl.code, 0x60);
}

#[cfg(feature = "encode")]
#[test]
fn encode_inst_rejects_unavailable_and_unassigned_with_profile() {
    let dec = CompactDecoder::new(varcha_evm::Fork::Byzantium.profile()).unwrap();
    let mut out = [0u8; 4];
    for bytes in [&[0x5du8][..], &[0xefu8][..]] {
        let inst = dec.decode_inst(bytes, 0, true).unwrap();
        assert!(!inst.is_available());
        assert_eq!(
            varcha_evm::encode_inst(&inst, 0, &mut out),
            Err(Error::Profile)
        );
    }
}

#[test]
fn core_traits_round_trip() {
    use varcha_core::{CompactBackend, CompactRecordView, PackedRecord, Syntax, Target};

    fn check_view<B: CompactBackend>(
        profile: Profile,
        wrong: Profile,
        bytes: &[u8],
        ip: u64,
    ) -> (B::Record, usize, u64) {
        let dec = B::new(profile).unwrap();
        assert_eq!(B::TARGET, Target::Evm);
        assert_eq!(dec.profile(), profile);
        let (view, _) = dec.read_view(bytes, ip, State::default(), true).unwrap();
        let (sum, _) = dec
            .scan_summary(bytes, ip, State::default(), 0, true)
            .unwrap();
        assert_eq!(view.ip(), ip);
        assert_eq!(view.len(), bytes.len());
        assert_eq!(view.advance(), sum.advance);
        assert_eq!(view.code(), sum.code);
        assert_eq!(view.flow(), sum.flow);
        assert_eq!(view.is_available(), sum.available);
        assert_eq!(view.bytes(), bytes);
        assert!(!view.mnemonic().is_empty());
        assert_eq!(view.expand().code, view.code());
        let from_view = view.try_record().unwrap();
        let (rec, len, adv, _) = dec
            .decode_record(bytes, ip, State::default(), true)
            .unwrap();
        assert_eq!(rec, from_view);
        assert_eq!(len, bytes.len());
        assert_eq!(adv, sum.advance);
        assert_eq!(B::Record::TARGET, Target::Evm);
        assert_eq!(rec.next_ip(), ip.wrapping_add(adv));
        assert_eq!(rec.operand(9), Operand::None);
        assert_eq!(rec.effects(wrong), Err(Error::Profile));
        #[cfg(feature = "format")]
        {
            let text = format!("{}", varcha_core::InstText::new(&rec, profile));
            assert!(!text.is_empty());
            let mut buf = String::new();
            assert!(
                rec.format_record(wrong, &[], Syntax::Default, &mut buf)
                    .is_err()
            );
        }
        #[cfg(not(feature = "format"))]
        let _ = Syntax::Default;
        (rec, len, adv)
    }

    #[cfg(feature = "encode")]
    fn check_encode<R: varcha_core::EncodeRecord>(
        rec: &R,
        profile: Profile,
        wrong: Profile,
        ip: u64,
        expected: &[u8],
    ) {
        let mut out = [0u8; 40];
        assert_eq!(rec.encode_record(profile, ip, &mut out), Ok(expected.len()));
        assert_eq!(&out[..expected.len()], expected);
        assert_eq!(rec.encode_record(wrong, ip, &mut out), Err(Error::Profile));
    }

    let p = varcha_evm::Fork::Shanghai.profile();
    let wrong = varcha_evm::Fork::Frontier.profile();
    let (rec, len, adv) = check_view::<CompactDecoder>(p, wrong, &[0x61, 0xaa], 0x10);
    assert_eq!((len, adv), (2, 3));
    assert_eq!(PackedRecord::effects(&rec, p), Ok(rec.effects()));
    #[cfg(feature = "encode")]
    check_encode(&rec, p, wrong, 0x10, &[0x61, 0xaa, 0x00]);
}
