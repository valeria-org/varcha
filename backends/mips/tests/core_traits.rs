use varcha_core::{CompactBackend, CompactRecordView, PackedRecord, Profile, State, Target};
use varcha_mips::{CompactDecoder, MIPS32, effects_inst};

fn exercise<B: CompactBackend>(profile: Profile, bytes: &[u8], ip: u64) {
    assert_eq!(B::TARGET, profile.target);
    assert_eq!(<B::Record as PackedRecord>::TARGET, profile.target);
    let dec = B::new(profile).unwrap();
    assert_eq!(dec.profile(), profile);

    let state = State::default();
    let (view, st_view) = dec.read_view(bytes, ip, state, true).unwrap();
    let (sum, st_sum) = dec.scan_summary(bytes, ip, state, 9, true).unwrap();
    let (rec, len, adv, st_rec) = dec.decode_record(bytes, ip, state, true).unwrap();
    assert_eq!((st_view, st_sum, st_rec), (state, state, state));
    assert_eq!(view.profile(), profile);
    assert_eq!(view.ip(), ip);
    assert_eq!(view.len(), len);
    assert!(!view.is_empty());
    assert_eq!(view.advance(), adv);
    assert_eq!(
        (sum.position, sum.ip, sum.len, sum.advance),
        (9, ip, len, adv)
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
fn mips_core_traits_and_parity() {
    let addiu = 0x2484_0008u32.to_le_bytes(); // addiu $4, $4, 8
    exercise::<CompactDecoder>(MIPS32, &addiu, 0x1000);

    let dec = CompactDecoder::new(MIPS32).unwrap();
    let (view, _) = dec.read(&addiu, 0x1000, State::default(), true).unwrap();
    let rec = view.to_inst();
    assert_eq!(rec, view.try_inst().unwrap());
    assert_eq!(rec.operand(0), rec.operands()[0]);
    assert_eq!(rec.operand(5), varcha_core::Operand::None);
    assert_eq!(rec.effects(), effects_inst(&rec));
    assert_eq!(
        PackedRecord::effects(&rec, Profile::new(Target::Mips, 64)),
        Err(varcha_core::Error::Profile)
    );
    let with_bytes = rec.to_instruction_with(MIPS32, &addiu);
    assert_eq!(with_bytes.bytes, &addiu);
    let other_p = Profile::new(Target::Mips, 64);
    let detached = rec.to_instruction_with(other_p, &addiu);
    assert_eq!(detached.profile, other_p);
    assert!(detached.bytes.is_empty());

    #[cfg(feature = "format")]
    {
        assert_eq!(format_via_trait(&rec, MIPS32), "addiu $4, $4, 8");
        let mut out = String::new();
        assert!(
            rec.format_record(other_p, &[], varcha_core::Syntax::Default, &mut out)
                .is_err()
        );
    }

    #[cfg(feature = "encode")]
    {
        let mut out = [0u8; 4];
        assert_eq!(encode_via_trait(&rec, MIPS32, 0x1000, &mut out), Ok(4));
        assert_eq!(out, addiu);
        assert_eq!(encode_via_trait(&rec, MIPS32, 0x2000, &mut out), Ok(4));
        assert_eq!(out, addiu);
        assert_eq!(
            encode_via_trait(&rec, other_p, 0x1000, &mut out),
            Err(varcha_core::Error::Profile)
        );
    }
}
