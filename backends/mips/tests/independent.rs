//! Independent checks against the MIPS32 ISA manuals and LLVM 23.1.5.
//! R6 negative predicate encodings are from Vol II-A rev 6.06 table 3.9,
//! cross-checked against the MIPS instruction entries in QEMU disas/mips.c.
//! LLVM does not accept those six mnemonic stems.
use varcha_core::{
    Error,
    Operand::{Mem, Reg, Target},
    Profile, State,
};
use varcha_mips::*;

fn pack(p: Profile, w: u32) -> [u8; 4] {
    if p.options & BIG_ENDIAN != 0 {
        w.to_be_bytes()
    } else {
        w.to_le_bytes()
    }
}

#[test]
fn r6_symmetric_negative_predicates_and_reserved_encodings() {
    // All use $f31, $f29, $f1 to exercise different destination/source bits.
    let cases = [
        (17, "or", 0x4681efd1u32, 0x46a1efd1u32),
        (18, "une", 0x4681efd2, 0x46a1efd2),
        (19, "ne", 0x4681efd3, 0x46a1efd3),
        (25, "sor", 0x4681efd9, 0x46a1efd9),
        (26, "sune", 0x4681efda, 0x46a1efda),
        (27, "sne", 0x4681efdb, 0x46a1efdb),
    ];
    for base in [MIPS32, MIPS64] {
        for endian in [0, BIG_ENDIAN] {
            let p = base.with_options(R6 | endian);
            let legacy = base.with_options(FP64 | endian);
            let s = State::default();
            for (predicate, name, single, double) in cases {
                for (suffix, word, bank) in [("s", single, 32), ("d", double, 64)] {
                    let bytes = pack(p, word);
                    let (i, out) = decode(p, &bytes, 0, s, true).unwrap();
                    assert_eq!(out, s);
                    assert_eq!(i.mnemonic, format!("cmp.{name}.{suffix}"));
                    assert_eq!(i.code & 63, predicate);
                    assert_eq!(
                        i.operands(),
                        &[Reg(bank + 31), Reg(bank + 29), Reg(bank + 1)]
                    );
                    assert_eq!((i.effects.reads, i.effects.writes), (6, 1));
                    assert_eq!((i.effects.read, i.effects.written), (0, 0));
                    assert_eq!(fp_condition(&i), None);
                    assert!(decode(legacy, &bytes, 0, s, true).is_err());
                    let disabled = decode(p.with_options(p.options | NO_FPU), &bytes, 0, s, true)
                        .unwrap()
                        .0;
                    assert!(!disabled.available);
                    assert_eq!(disabled.operands(), i.operands());
                    #[cfg(feature = "encode")]
                    {
                        let mut buf = [0; 4];
                        encode(&i, 0, &mut buf).unwrap();
                        assert_eq!(buf, bytes);
                    }
                    #[cfg(feature = "asm")]
                    {
                        let fmt = if bank == 32 {
                            FpFormat::Single
                        } else {
                            FpFormat::Double
                        };
                        let j = fp_compare(p, 0, fmt, predicate as u8, 31, 29, 1).unwrap();
                        assert_eq!(j.code, i.code);
                        assert_eq!(j.operands, i.operands);
                        assert!(fp_compare(legacy, 0, fmt, predicate as u8, 1, 29, 1).is_err());
                    }
                }
            }
            for bad in [16, 20, 21, 22, 23, 24, 28, 29, 30, 31] {
                for code in [0x4681efc0, 0x46a1efc0] {
                    assert!(decode(p, &pack(p, code | bad), 0, s, true).is_err());
                }
                #[cfg(feature = "asm")]
                assert!(fp_compare(p, 0, FpFormat::Single, bad as u8, 0, 0, 0).is_err());
            }
        }
    }
}

#[test]
fn r6_retains_fexr_and_fenr_but_reserves_fccr() {
    // Vol I-A rev 6.01 §§6.5.5–6.5.7. Words assembled by LLVM with
    // -mtriple=mipsel -mcpu=mips32r6 -mattr=+fp64.
    for p in [
        MIPS32,
        MIPS64,
        MIPS32.with_options(R6),
        MIPS64.with_options(R6),
    ] {
        for (word, control, from) in [
            (0x445fd000u32, 26, true),
            (0x445fe000, 28, true),
            (0x44dfd000, 26, false),
            (0x44dfe000, 28, false),
        ] {
            let bytes = word.to_le_bytes();
            let i = decode(p, &bytes, 0, State::default(), true).unwrap().0;
            assert_eq!(i.mnemonic, if from { "cfc1" } else { "ctc1" });
            assert_eq!(i.operands(), &[Reg(31), Reg(136 + control)]);
            assert_eq!(
                (i.effects.reads, i.effects.writes),
                if from { (2, 1) } else { (1, 2) }
            );
            assert_eq!(i.effects.read | i.effects.written, 0);
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 4];
                encode(&i, 0, &mut out).unwrap();
                assert_eq!(out, bytes);
            }
        }
        for word in [0x445fc800u32, 0x44dfc800] {
            let bytes = word.to_le_bytes();
            let result = decode(p, &bytes, 0, State::default(), true);
            if p.options & R6 == 0 {
                let i = result.unwrap().0;
                assert_eq!(i.effects.read | i.effects.written, 0xff);
            } else {
                assert!(result.is_err());
            }
        }
    }
}

#[test]
fn indexed_register_zero_and_pair_boundaries() {
    for (word, base, index, width, ft, load) in [
        (0x4c000781u32, 0, 0, 64, 126, true), // ldxc1 $f30,$0($0)
        (0x4c1ff009, 0, 31, 64, 126, false),
        (0x4fe007c0, 31, 0, 32, 63, true),
        (0x4ffff808, 31, 31, 32, 63, false),
    ] {
        let bytes = word.to_le_bytes();
        let i = decode(MIPS32, &bytes, 0, State::default(), true).unwrap().0;
        assert_eq!(i.operands[0], Reg(ft));
        let Mem(mem) = i.operands[1] else { panic!() };
        assert_eq!(
            (mem.base, mem.index, mem.scale, mem.width),
            (base, index, 1, width)
        );
        assert_eq!(
            (i.effects.reads, i.effects.writes),
            if load { (2, 1) } else { (1, 2) }
        );
        assert!(decode(MIPS32.with_options(R6), &bytes, 0, State::default(), true).is_err());
        #[cfg(feature = "encode")]
        {
            let mut j = i;
            j.operands[1] = Mem(varcha_core::Memory { scale: 0, ..mem });
            let mut out = [0xaa; 4];
            assert_eq!(encode(&j, 0, &mut out), Err(Error::Operand));
            assert_eq!(out, [0xaa; 4]);
        }
    }
}

#[test]
fn delayed_control_transfer_at_wrap_and_range_limits() {
    for p in [
        MIPS32,
        MIPS64,
        MIPS32.with_options(R6),
        MIPS64.with_options(R6),
    ] {
        for endian in [0, BIG_ENDIAN] {
            let p = p.with_options(p.options | endian);
            let max = if p.mode == 32 {
                u32::MAX as u64
            } else {
                u64::MAX
            };
            let ip = max - 3;
            let r6 = p.options & R6 != 0;
            let follower = pack(p, if r6 { 0x44fff800 } else { 0x44fff000 }); // mthc1
            let words = if r6 {
                [0x453f8000, 0x45bf7fff]
            } else {
                [0x451e8000, 0x451d7fff]
            };
            for (word, negative) in [(words[0], true), (words[1], false)] {
                let bytes = pack(p, word);
                let (br, pending) = decode(p, &bytes, ip, State::default(), true).unwrap();
                let target = if negative { max - 131071 } else { 131068 };
                assert_eq!(br.operands[1], Target(target));
                assert_eq!(br.operands[0], Reg(if r6 { 63 } else { 135 }));
                let (slot, done) = decode(p, &follower, 0, pending, true).unwrap();
                let delay = delay_slot(&slot).unwrap();
                assert_eq!(delay.origin, ip);
                assert_eq!(delay.annul_on_false, !r6 && negative);
                assert_eq!(
                    slot.operands[1],
                    Reg(if r6 {
                        95
                    } else if p.mode == 64 {
                        94
                    } else {
                        126
                    })
                );
                assert_eq!(slot.effects.reads, 3);
                assert_eq!(done, State::default());
                assert_eq!(check_move(&br), Err(Error::Context));
                assert_eq!(check_move(&slot), Err(Error::Context));
                #[cfg(feature = "encode")]
                {
                    let mut out = [0x5a; 8];
                    let outside = if negative { 0 } else { ip - 4 };
                    assert_eq!(
                        encode_pair(&br, &slot, outside, &mut out),
                        Err(Error::Range)
                    );
                    assert_eq!(out, [0x5a; 8]);
                    assert_eq!(
                        encode_pair(&br, &slot, ip, &mut []),
                        Err(Error::Capacity(8))
                    );
                    let inside = if negative { ip - 4 } else { 0 };
                    assert_eq!(encode_pair(&br, &slot, inside, &mut out), Ok(8));
                    let moved = decode(p, &out, inside, State::default(), true).unwrap().0;
                    assert_eq!(moved.operands, br.operands);
                    assert_eq!(out[4..], follower);
                }
            }
        }
    }
}
