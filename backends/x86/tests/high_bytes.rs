use varcha_core::{Error, Profile};
use varcha_x86::{Register as R, *};

#[test]
fn high_registers_keep_their_legacy_fields() {
    // iced DecoderTest16:1450–1453, DecoderTest64:2926–2937.
    for (index, r) in [R::AH, R::CH, R::DH, R::BH].into_iter().enumerate() {
        let n = index as u8;
        assert_eq!(R::high8(n), Ok(r));
        assert_eq!((r.bits(), r.index(), r.high_byte()), (8, n, true));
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
