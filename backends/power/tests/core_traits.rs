use varcha_core::{CompactBackend, CompactRecordView, PackedRecord, Profile, State, Target};
use varcha_power::{CompactDecoder, PPC64, effects_inst};

fn exercise<B: CompactBackend>(profile: Profile, bytes: &[u8], ip: u64) {
    assert_eq!(B::TARGET, profile.target);
    assert_eq!(<B::Record as PackedRecord>::TARGET, profile.target);
    let dec = B::new(profile).unwrap();
    assert_eq!(dec.profile(), profile);

    let state = State::default();
    let (view, st_view) = dec.read_view(bytes, ip, state, true).unwrap();
    let (sum, st_sum) = dec.scan_summary(bytes, ip, state, 11, true).unwrap();
    let (rec, len, adv, st_rec) = dec.decode_record(bytes, ip, state, true).unwrap();
    assert_eq!((st_view, st_sum, st_rec), (state, state, state));
    assert_eq!(view.profile(), profile);
    assert_eq!(view.ip(), ip);
    assert_eq!(view.len(), len);
    assert!(!view.is_empty());
    assert_eq!(view.advance(), adv);
    assert_eq!(
        (sum.position, sum.ip, sum.len, sum.advance),
        (11, ip, len, adv)
    );
    assert_eq!(
        (sum.code, sum.flow, sum.available),
        (view.code(), view.flow(), view.is_available())
    );
    assert_eq!(view.try_record().unwrap(), rec);

    let expanded = view.expand();
    assert_eq!(rec.to_instruction(profile, view.bytes()), expanded);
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
    assert_eq!(B::Record::from_instruction(&expanded).unwrap(), rec);
}

#[cfg(feature = "format")]
fn format_via_trait<R: PackedRecord>(rec: &R, profile: Profile) -> String {
    varcha_core::InstText::new(rec, profile).to_string()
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
fn power_core_traits_and_parity() {
    let addi = 0x3864_0010u32.to_be_bytes(); // addi r3, r4, 16
    exercise::<CompactDecoder>(PPC64, &addi, 0x1000);

    let dec = CompactDecoder::new(PPC64).unwrap();
    let (view, _) = dec.read(&addi, 0x1000, State::default(), true).unwrap();
    let rec = view.to_inst();
    assert_eq!(rec, view.try_inst().unwrap());
    assert_eq!(rec.operand(0), rec.operands()[0]);
    assert_eq!(rec.operand(5), varcha_core::Operand::None);
    assert_eq!(rec.effects(), effects_inst(&rec));
    let other_p = Profile::new(Target::Power, 32);
    assert_eq!(
        PackedRecord::effects(&rec, other_p),
        Err(varcha_core::Error::Profile)
    );
    let with_bytes = rec.to_instruction_with(PPC64, &addi);
    assert_eq!(with_bytes.bytes, &addi);
    let detached = rec.to_instruction_with(other_p, &addi);
    assert_eq!(detached.profile, other_p);
    assert!(detached.bytes.is_empty());

    // Non-default state must fail with Error::Context on decode_record.
    assert_eq!(
        <CompactDecoder as CompactBackend>::decode_record(
            &dec,
            &addi,
            0x1000,
            State { a: 1, b: 0 },
            true,
        ),
        Err(varcha_core::Error::Context)
    );

    #[cfg(feature = "format")]
    {
        assert_eq!(format_via_trait(&rec, PPC64), "addi r3, r4, 16");
        let mut out = String::new();
        assert!(
            rec.format_record(other_p, &[], varcha_core::Syntax::Default, &mut out)
                .is_err()
        );
    }

    #[cfg(feature = "encode")]
    {
        let mut out = [0u8; 8];
        assert_eq!(encode_via_trait(&rec, PPC64, 0x1000, &mut out), Ok(4));
        assert_eq!(&out[..4], &addi);
        assert_eq!(encode_via_trait(&rec, PPC64, 0x2000, &mut out), Ok(4));
        assert_eq!(&out[..4], &addi);
        assert_eq!(
            encode_via_trait(&rec, other_p, 0x1000, &mut out),
            Err(varcha_core::Error::Profile)
        );

        // power::exact accepts an empty mnemonic on a valid byte-free instruction.
        let mut blank = rec.expand();
        blank.mnemonic = "";
        assert_eq!(varcha_power::exact(&blank).unwrap().mnemonic, "addi");

        // Unavailable record: encode_inst keeps Error::Invalid, EncodeRecord returns Error::Profile.
        let p9 = PPC64.with_options(varcha_power::POWER9);
        let p9_dec = CompactDecoder::new(p9).unwrap();
        let reserved = (31u32 << 26 | 3 << 21 | 1 << 16 | 31 << 11 | 582 << 1).to_be_bytes();
        let unavail_rec = p9_dec.decode_inst(&reserved, 0x1000, true).unwrap();
        assert!(!unavail_rec.is_available());
        assert_eq!(
            varcha_power::encode_inst(&unavail_rec, &mut out),
            Err(varcha_core::Error::Invalid)
        );
        assert_eq!(
            encode_via_trait(&unavail_rec, p9, 0x1000, &mut out),
            Err(varcha_core::Error::Profile)
        );
    }
}
