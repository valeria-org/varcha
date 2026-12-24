use varcha_core::{CompactBackend, CompactRecordView, PackedRecord, Profile, State, Target};
use varcha_x86::{CompactDecoder, DEFAULT, effects_inst};

fn exercise<B: CompactBackend>(profile: Profile, bytes: &[u8], ip: u64) {
    assert_eq!(B::TARGET, profile.target);
    assert_eq!(<B::Record as PackedRecord>::TARGET, profile.target);
    let dec = B::new(profile).unwrap();
    assert_eq!(dec.profile(), profile);

    let state = State::default();
    let (view, st_view) = dec.read_view(bytes, ip, state, true).unwrap();
    let (sum, st_sum) = dec.scan_summary(bytes, ip, state, 7, true).unwrap();
    let (rec, len, adv, st_rec) = dec.decode_record(bytes, ip, state, true).unwrap();
    assert_eq!((st_view, st_sum, st_rec), (state, state, state));
    assert_eq!(view.profile(), profile);
    assert_eq!(view.ip(), ip);
    assert_eq!(view.len(), len);
    assert!(!view.is_empty());
    assert_eq!(view.advance(), adv);
    assert_eq!(
        (sum.position, sum.ip, sum.len, sum.advance),
        (7, ip, len, adv)
    );
    assert_eq!(
        (sum.code, sum.flow, sum.available),
        (view.code(), view.flow(), view.is_available())
    );
    assert_eq!(view.try_record().unwrap(), rec);

    let expanded = view.expand();
    assert_eq!(rec.ip(), ip);
    assert_eq!(rec.len(), len);
    assert_eq!(rec.next_ip(), profile.next_ip(ip, adv));
    assert_eq!(rec.code(), view.code());
    assert_eq!(rec.modifiers(), view.modifiers());
    assert_eq!(rec.flow(), view.flow());
    assert_eq!(rec.is_available(), view.is_available());
    assert_eq!(rec.mnemonic(), view.mnemonic());
    assert_eq!(rec.operand_count(), expanded.operands().len());
    for i in 0..5 {
        assert_eq!(rec.operand(i), rec.operands()[i]);
    }
    assert_eq!(rec.effects(profile), Ok(expanded.effects));
    let mut rec_expanded = rec.to_instruction(profile, view.bytes());
    rec_expanded.effects = rec.effects(profile).unwrap();
    assert_eq!(rec_expanded, expanded);
    assert_eq!(B::Record::from_instruction(&expanded).unwrap(), rec);
}

#[cfg(feature = "format")]
fn format_via_trait<R: PackedRecord>(
    rec: &R,
    profile: Profile,
    source: &[u8],
    syntax: varcha_core::Syntax,
) -> String {
    varcha_core::InstText(rec, profile, source, syntax).to_string()
}

#[cfg(feature = "encode")]
fn encode_via_trait<R: varcha_core::EncodeRecord>(
    rec: &R,
    profile: Profile,
    ip: u64,
    out: &mut [u8],
) -> varcha_core::Result<usize> {
    rec.encode_record(profile, ip, out)
}

#[test]
fn x86_core_traits_and_parity() {
    let bytes = [0x48, 0x01, 0xd8]; // add rax, rbx
    exercise::<CompactDecoder>(DEFAULT, &bytes, 0x1000);

    let dec = CompactDecoder::new(DEFAULT).unwrap();
    let (view, st) = dec.read(&bytes, 0x1000, State::default(), true).unwrap();
    assert_eq!(st, State::default());
    let (sum, st2) = dec.scan(&bytes, 0x1000, State::default(), 3, true).unwrap();
    assert_eq!(st2, State::default());
    assert_eq!(sum, view.summary(3));
    let rec = view.try_inst().unwrap();
    assert_eq!(rec.effects(DEFAULT), effects_inst(&rec, DEFAULT));
    assert_eq!(
        rec.effects(Profile::new(Target::Arm, 64)),
        Err(varcha_core::Error::Profile)
    );
    assert_eq!(
        effects_inst(&rec, Profile::new(Target::X86, 32)),
        Err(varcha_core::Error::Profile)
    );

    #[cfg(feature = "format")]
    {
        let text = format_via_trait(&rec, DEFAULT, &bytes, varcha_core::Syntax::Intel);
        assert_eq!(text, "add rax, rbx");
        assert_eq!(
            varcha_core::InstText::new(&rec, DEFAULT).to_string(),
            "add rax, rbx"
        );
        let mut out = String::new();
        assert!(
            rec.format_record(
                Profile::new(Target::X86, 32),
                &bytes,
                varcha_core::Syntax::Intel,
                &mut out,
            )
            .is_err()
        );
    }

    #[cfg(feature = "encode")]
    {
        let mut out = [0u8; 15];
        assert_eq!(encode_via_trait(&rec, DEFAULT, 0x2000, &mut out), Ok(3));
        assert_eq!(&out[..3], &bytes);
        assert_eq!(
            encode_via_trait(&rec, Profile::new(Target::Arm, 64), 0x2000, &mut out),
            Err(varcha_core::Error::Profile)
        );
    }

    let words = rec.to_bits();
    assert_eq!(varcha_x86::Inst::from_bits(words), Some(rec));
    let mut bad_mode = words;
    bad_mode[5] |= 3u64 << (32 + 29);
    assert_eq!(varcha_x86::Inst::from_bits(bad_mode), None);
    let mut high_bit = words;
    high_bit[5] |= 1u64 << 63;
    assert_eq!(varcha_x86::Inst::from_bits(high_bit), None);
}
