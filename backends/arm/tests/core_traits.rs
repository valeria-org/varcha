use varcha_arm::{A64, CompactDecoder, THUMB, effects_inst};
use varcha_core::{CompactBackend, CompactRecordView, PackedRecord, Profile, State, Target};

fn exercise<B: CompactBackend>(profile: Profile, bytes: &[u8], ip: u64, state: State) {
    assert_eq!(B::TARGET, profile.target);
    assert_eq!(<B::Record as PackedRecord>::TARGET, profile.target);
    let dec = B::new(profile).unwrap();
    assert_eq!(dec.profile(), profile);

    let (view, st_view) = dec.read_view(bytes, ip, state, true).unwrap();
    let (sum, st_sum) = dec.scan_summary(bytes, ip, state, 5, true).unwrap();
    let (rec, len, adv, st_rec) = dec.decode_record(bytes, ip, state, true).unwrap();
    assert_eq!(st_view, st_sum);
    assert_eq!(st_sum, st_rec);
    assert_eq!(view.profile(), profile);
    assert_eq!(view.ip(), ip);
    assert_eq!(view.len(), len);
    assert!(!view.is_empty());
    assert_eq!(view.advance(), adv);
    assert_eq!(
        (sum.position, sum.ip, sum.len, sum.advance),
        (5, ip, len, adv)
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
fn format_via_trait<R: PackedRecord>(
    rec: &R,
    profile: Profile,
    syntax: varcha_core::Syntax,
) -> String {
    varcha_core::InstText(rec, profile, &[], syntax).to_string()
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
fn arm_core_traits_and_parity() {
    let add = 0x9100_0420u32.to_le_bytes(); // add x0, x1, #1
    exercise::<CompactDecoder>(A64, &add, 0x1000, State::default());

    let it_and_mov = [0x18u8, 0xbf, 0x01, 0x20]; // it ne; movne r0, #1
    let dec_t = CompactDecoder::new(THUMB).unwrap();
    let (_, it_state) = dec_t
        .read(&it_and_mov, 0x1000, State::default(), true)
        .unwrap();
    exercise::<CompactDecoder>(THUMB, &it_and_mov[2..], 0x1002, it_state);

    let dec = CompactDecoder::new(A64).unwrap();
    let (view, _) = dec.read(&add, 0x1000, State::default(), true).unwrap();
    assert_eq!(view.opcode_offset(), 0);
    let rec = view.to_inst();
    assert_eq!(rec, view.try_inst().unwrap());
    assert_eq!(rec.opcode_offset(), 0);
    assert_eq!(rec.next_ip(), 0x1004);
    assert_eq!(rec.effects(A64), effects_inst(&rec, A64));
    assert_eq!(
        rec.effects(Profile::new(Target::X86, 64)),
        Err(varcha_core::Error::Profile)
    );
    assert_eq!(effects_inst(&rec, THUMB), Err(varcha_core::Error::Profile));

    #[cfg(feature = "format")]
    {
        let text = format_via_trait(&rec, A64, varcha_core::Syntax::Default);
        assert_eq!(text, "add x0, x1, #1");
        assert_eq!(varcha_core::InstText::new(&rec, A64).to_string(), text);
        let mut out = String::new();
        assert!(
            rec.format_record(A64, &[], varcha_core::Syntax::Intel, &mut out)
                .is_err()
        );
        assert!(
            rec.format_record(THUMB, &[], varcha_core::Syntax::Default, &mut out)
                .is_err()
        );
    }

    #[cfg(feature = "encode")]
    {
        let mut out = [0u8; 4];
        assert_eq!(encode_via_trait(&rec, A64, 0x2000, &mut out), Ok(4));
        assert_eq!(out, add);
        assert_eq!(
            encode_via_trait(&rec, THUMB, 0x2000, &mut out),
            Err(varcha_core::Error::Profile)
        );
    }
}
