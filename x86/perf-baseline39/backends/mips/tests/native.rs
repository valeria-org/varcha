use varcha_mips::*;
#[cfg(feature = "encode")]
#[test]
fn paired_movement_is_atomic() {
    let p = MIPS32;
    let b = [1, 0, 0x22, 0x50];
    let (branch, s) = decode(p, &b, 0x1000, State::default(), true).unwrap();
    let (slot, _) = decode(p, &[1, 0, 2, 0x24], 0x1004, s, true).unwrap();
    let mut out = [0xaa; 8];
    assert_eq!(check_move(&branch), Err(Error::Context));
    assert_eq!(check_move(&slot), Err(Error::Context));
    assert_eq!(
        encode_pair(&branch, &slot, 0x1004, &mut out[..7]),
        Err(Error::Capacity(8))
    );
    assert_eq!(out, [0xaa; 8]);
    assert_eq!(encode_pair(&branch, &slot, 0x1004, &mut out), Ok(8));
    assert_eq!(out, [0, 0, 0x22, 0x50, 1, 0, 2, 0x24]);
    let mut wrong = slot;
    wrong.modifiers &= !ANNUL_ON_FALSE;
    assert_eq!(
        encode_pair(&branch, &wrong, 0x1004, &mut out),
        Err(Error::Context)
    )
}
#[cfg(feature = "encode")]
#[test]
fn arithmetic_and_branch_word_sweep() {
    let mut word = 0x6da92e51u32;
    for p in [
        MIPS32,
        MIPS64.with_options(R6 | BIG_ENDIAN),
        MIPS32.with_options(MIPS16),
    ] {
        for _ in 0..50000 {
            word = word.wrapping_mul(1664525).wrapping_add(1013904223);
            let bytes = word.to_le_bytes();
            if let Ok((mut i, _)) = decode(p, &bytes, 0xffff_fffc, State::default(), true) {
                let mut raw = [0; 4];
                if !i.available {
                    let option = match i.code >> 26 {
                        16 if i.mnemonic == "eretnc" => LLB,
                        16 if matches!(i.mnemonic, "tlbinv" | "tlbinvf") => TLBINV,
                        16 if matches!(i.mnemonic, "mfhc0" | "mthc0") => XPA,
                        17 | 19 if p.options & R6 == 0 => FP64 | PAIRED_SINGLE | UFR,
                        17 => FRE,
                        31 => EVA,
                        18 | 50 | 54 | 58 | 62 => COP2,
                        _ => panic!("{i:?}"),
                    };
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(Error::Profile));
                    let enabled = p.with_options(p.options | option);
                    i = decode(enabled, &bytes, i.ip, State::default(), true)
                        .unwrap()
                        .0;
                    assert!(i.available);
                }
                if i.modifiers & UNPREDICTABLE != 0 {
                    assert!(matches!(
                        i.mnemonic,
                        "jalr"
                            | "jalr.hb"
                            | "bltzal"
                            | "bgezal"
                            | "bltzall"
                            | "bgezall"
                            | "clz"
                            | "clo"
                            | "dclz"
                            | "dclo"
                    ));
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(Error::Operand));
                    continue;
                }
                if i.modifiers & PAIR_UNPREDICTABLE != 0 {
                    assert_eq!(i.operands[0], i.operands[1]);
                    assert_eq!(encode(&i, i.ip, &mut raw), Err(Error::Operand));
                    continue;
                }
                let n = encode(&i, i.ip, &mut raw).unwrap_or_else(|e| panic!("{i:?} {e:?}"));
                assert_eq!(&raw[..n], i.bytes, "{i:?}")
            }
        }
    }
}
use varcha_core::Operand::Target as To;
use varcha_core::{Error, Instruction, Operand::*, Profile, State};
fn one(p: Profile, w: u32) -> Instruction<'static> {
    let bytes = if p.options & BIG_ENDIAN != 0 {
        w.to_be_bytes()
    } else {
        w.to_le_bytes()
    };
    let i = decode(p, &bytes, 0x1000, State::default(), true).unwrap().0;
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 4];
        encode(&i, i.ip, &mut out).unwrap();
        assert_eq!(out, bytes);
    }
    // A copy of the fixed fields for assertions.
    let mut result = Instruction::new(p, i.ip, &[], i.code, i.mnemonic);
    for (dst, src) in result.operands.iter_mut().zip(i.operands) {
        *dst = match src {
            Reg(x) => Reg(x),
            Signed(x) => Signed(x),
            Imm(x) => Imm(x),
            To(t) => To(t),
            Mem(m) => Mem(m),
            _ => continue,
        };
    }
    result.modifiers = i.modifiers;
    result.effects = i.effects;
    result.flow = i.flow;
    result.advance = 4;
    result
}
#[test]
fn arithmetic_and_movement() {
    for p in [MIPS32, MIPS64, MIPS32.with_options(BIG_ENDIAN)] {
        let i = one(p, 0x012a4021);
        assert_eq!(i.mnemonic, "addu");
        assert_eq!(i.operands(), &[Reg(8), Reg(9), Reg(10)]);
        assert_eq!(one(p, 0x2528ffff).operands[2], Signed(-1));
        for w in [
            0x03e00008,
            0x00000000,
            0x8c820004,
            0xafa4000c,
            0x00850019,
            0x00001012,
            0x0000000c,
            0x0085102b,
            0x012a0000 | 0x16 | 0x1800,
        ] {
            if w == 0x012a1816 && p.mode == 32 {
                continue;
            }
            one(p, w);
        }
    }
    #[cfg(feature = "encode")]
    {
        let i = one(MIPS32, 0x10220001);
        assert_eq!(i.operands[2], To(0x1008));
        let mut out = [0; 4];
        encode(&i, 0x1004, &mut out).unwrap();
        assert_eq!(out, [0, 0, 0x22, 0x10]);
        assert_eq!(encode(&i, 0x50000, &mut []), Err(Error::Range));
        let j = one(MIPS32, 0x08000000);
        assert_eq!(encode(&j, 0x0ffffffc, &mut []), Err(Error::Range))
    }
}
#[test]
fn pending_slot_and_retry() {
    for likely in [false, true] {
        let b = [1, 0, 0x22, if likely { 0x50 } else { 0x10 }];
        let (i, s) = decode(MIPS32, &b, 0x1000, State::default(), true).unwrap();
        assert_ne!(i.modifiers & DELAYED, 0);
        assert_eq!(i.modifiers & LIKELY != 0, likely);
        let next = [1, 0, 2, 0x24];
        for k in 0..4 {
            assert_eq!(
                decode(MIPS32, &next[..k], 0x1004, s, false),
                Err(Error::NeedMore(4 - k))
            )
        }
        assert_eq!(decode(MIPS64, &next, 0x1004, s, true), Err(Error::Context));
        assert_eq!(decode(MIPS32, &next, 0x1008, s, true), Err(Error::Context));
        let (j, t) = decode(MIPS32, &next, 0x1004, s, true).unwrap();
        assert_eq!(
            delay_slot(&j),
            Some(DelaySlot {
                origin: 0x1000,
                annul_on_false: likely
            })
        );
        assert_eq!(t, State::default());
        #[cfg(feature = "encode")]
        assert_eq!(encode(&j, 0x1008, &mut []), Err(Error::Context));
        assert!(
            delay_slot(
                &decode(MIPS32, &next, 0x1008, State::default(), true)
                    .unwrap()
                    .0
            )
            .is_none()
        );
    }
}
#[test]
fn contrasting_releases() {
    let r6 = MIPS32.with_options(R6);
    assert_eq!(
        decode(r6, &[0, 0, 0, 0x50], 0, State::default(), true),
        Err(Error::Unsupported)
    );
    let c = one(r6, 0xc8000001);
    assert_eq!(c.mnemonic, "bc");
    assert_eq!(c.operands[0], To(0x1008));
    assert_eq!(c.modifiers, COMPACT);
    assert_eq!(one(r6, 0x00851098).mnemonic, "mul");
}
#[test]
fn compressed_boundary() {
    // EXTEND bits 10:5 and 15:11 in the prefix, LI low five bits in the tail.
    for (options, b) in [
        (MIPS16, [0x22, 0xf2, 0x14, 0x6a]),
        (MIPS16 | BIG_ENDIAN, [0xf2, 0x22, 0x6a, 0x14]),
    ] {
        let p = MIPS32.with_options(options);
        for k in 0..4 {
            assert!(matches!(
                decode(p, &b[..k], 0, State::default(), false),
                Err(Error::NeedMore(_))
            ))
        }
        let (i, _) = decode(p, &b, 0, State::default(), true).unwrap();
        assert_eq!(i.operands(), &[Reg(2), Imm(0x1234)]);
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 4];
            assert_eq!(encode(&i, 0, &mut out), Ok(4));
            assert_eq!(out, b)
        }
    }
}
#[cfg(feature = "asm")]
#[test]
fn build() {
    let b = beq(MIPS32, 0x1000, 1, 2, 0x1008, false).unwrap();
    assert_eq!(b.code, 0x10000000);
    let add = addiu(MIPS32, 0, 8, 9, -1).unwrap();
    let mut out = [0; 4];
    encode(&add, 0, &mut out).unwrap();
    assert_eq!(out, [255, 255, 40, 37])
}
