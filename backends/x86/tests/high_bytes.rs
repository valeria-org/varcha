use varcha_core::{Error, Profile};
use varcha_x86::{Register as R, *};

#[test]
fn high_registers_keep_their_legacy_fields() {
    // iced DecoderTest16:1450–1453, DecoderTest64:2926–2937.
    for (index, r) in [R::AH, R::CH, R::DH, R::BH].into_iter().enumerate() {
        let n = index as u8;
        assert_eq!(R::high8(n), Ok(r));
        assert_eq!((r.bits(), r.index(), r.is_high8()), (8, n, true));
        let raw = [0xb4 + n, if n & 1 == 0 { 0x5a } else { 0xa5 }];
        for mode in [16, 32, 64] {
            let p = Profile { mode, ..DEFAULT };
            let (i, _) = decode_fields(p, &raw, 0, true).unwrap();
            assert_eq!(i.operands[0], r.operand());
            #[cfg(feature = "asm")]
            {
                let j = select(p, Mnemonic::Mov, i.operands(), Modifiers::NONE).unwrap();
                assert_eq!(exact(&i, i.operands()), Ok(j));
                let mut out = [0; 2];
                assert_eq!(encode(&j, 0, &mut out), Ok(2));
                assert_eq!(out, raw);
            }
        }
        let low = R::gpr(n + 4, 8).unwrap();
        let other = [0x40, raw[0], raw[1]];
        let (i, _) = decode_fields(DEFAULT, &other, 0, true).unwrap();
        assert_eq!(i.operands[0], low.operand());
        assert_ne!(low, r);
    }
    for n in 4..=u8::MAX {
        assert_eq!(R::high8(n), Err(Error::Operand));
    }
}

#[cfg(feature = "asm")]
#[test]
fn high_registers_reject_rex_and_rex2() {
    use varcha_core::Operand;
    for n in 0..4 {
        let a = R::high8(n).unwrap().operand();
        for b in [
            R::SPL.operand(),
            R::gpr(8, 8).unwrap().operand(),
            R::gpr(16, 8).unwrap().operand(),
            Operand::Mem(R::gpr(8, 64).unwrap().memory(0, 8)),
            Operand::Mem(R::gpr(16, 64).unwrap().memory(0, 8)),
        ] {
            for args in [[a, b], [b, a]] {
                assert_eq!(
                    select(DEFAULT, Mnemonic::Mov, &args, Modifiers::NONE),
                    Err(Error::Operand)
                );
            }
        }
    }
}

#[test]
fn class_tests_match_the_constructors() {
    let mut counts = [0; 8];
    for id in 1..=R::BSR0.id() {
        let r = R::from_id(id).unwrap();
        let n = r.index();
        let classes = [
            (r.is_high8(), R::high8(n)),
            (r.is_st(), R::st(n)),
            (r.is_mm(), R::mm(n)),
            (r.is_xmm(), R::xmm(n)),
            (r.is_ymm(), R::ymm(n)),
            (r.is_zmm(), R::zmm(n)),
            (r.is_opmask(), R::opmask(n)),
            (r.is_tmm(), R::tmm(n)),
        ];
        assert!(
            classes.iter().filter(|(member, _)| *member).count() <= 1,
            "{id}"
        );
        for (k, (member, built)) in classes.into_iter().enumerate() {
            if member {
                assert_eq!(built, Ok(r), "{id}");
                counts[k] += 1;
            }
        }
    }
    assert_eq!(counts, [4, 8, 8, 32, 32, 32, 8, 8]);
    for n in 0..32 {
        assert_eq!(R::xmm(n).map(|r| (r.bits(), r.is_xmm())), Ok((128, true)));
        assert_eq!(R::ymm(n).map(|r| (r.bits(), r.is_ymm())), Ok((256, true)));
        assert_eq!(R::zmm(n).map(|r| (r.bits(), r.is_zmm())), Ok((512, true)));
    }
}
