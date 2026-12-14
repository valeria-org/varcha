//! AARCHMRS 2026-03. Repeated load destinations and authenticated-load
//! writeback overlap are assigned, constrained unpredictable encodings.
//! The masks below describe the nominal accesses, never a choice of outcome.
use varcha_arm::*;
use varcha_core::{
    Error, Memory,
    Operand::{Mem, Reg},
    State, Summary,
};

fn inactive(reader: &CompactDecoder, word: u32) {
    let p = reader.profile();
    let bytes = word.to_le_bytes();
    let ip = 0x1000;
    let (i, state) = decode(p, &bytes, ip, State::default(), true).unwrap();
    assert_eq!(state, State::default());
    assert_eq!(i.bytes, bytes);
    assert!(!i.available, "{word:08x}");
    let (view, next) = reader.read(&bytes, ip, State::default(), true).unwrap();
    assert_eq!(state, next);
    assert!(!view.is_available());
    assert_eq!(view.bytes(), bytes);
    assert_eq!(view.operands(), i.operands);
    assert_eq!(view.expand(), i);
    assert_eq!(
        reader.scan(&bytes, ip, State::default(), 13, true),
        Ok((Summary::from_instruction(&i, 13), state))
    );

    let t = (word & 31) as u8;
    let n = ((word >> 5) & 31) as u16;
    let addr = 1u32 << n;
    let m = load::effects(&i).unwrap();
    assert!(m.constrained && !m.prefetch);
    assert_eq!(m.gpr_read, addr);
    assert_eq!(m.written_bytes, 0);
    if word >> 24 == 0xf8 {
        let reg = 32 + n;
        let imm = i64::from((word >> 12) & 511) - i64::from(word >> 22 & 1) * 512;
        let mem = Memory {
            base: reg,
            width: 64,
            displacement: imm * 8,
            ..Default::default()
        };
        assert_eq!(
            i.mnemonic,
            if word & (1 << 23) == 0 {
                "ldraa"
            } else {
                "ldrab"
            }
        );
        assert_eq!(i.operands(), &[Reg(reg), Mem(mem)]);
        assert_eq!(i.modifiers, WRITEBACK);
        assert_eq!((i.effects.reads, i.effects.writes), (2, 1));
        assert_eq!((m.gpr_written, m.read_bytes), (addr, 8));
        let auth = pauth::info(&i).unwrap();
        assert_eq!(
            (auth.gpr_read, auth.gpr_written, auth.read_bytes),
            (addr, addr, 8)
        );
        #[cfg(feature = "asm")]
        assert_eq!(
            pauth::Form::of(&i).unwrap().assemble(p, ip, i.operands()),
            Err(if p.options & (PAUTH | PAUTH_LR) == 0 {
                Error::Profile
            } else {
                Error::Operand
            })
        );
    } else {
        let size = word >> 30;
        let mode = (word >> 23) & 3;
        let reg = [FpView::S, FpView::D, FpView::Q][size as usize]
            .reg(t)
            .unwrap();
        let imm = i64::from((word >> 15) & 63) - i64::from(word >> 21 & 1) * 64;
        let mem = Memory {
            base: if n == 31 { SP } else { 32 + n },
            width: 32 << size,
            displacement: imm * (4 << size),
            ..Default::default()
        };
        let wback = if mode & 1 != 0 { addr } else { 0 };
        assert_eq!(i.mnemonic, if mode == 0 { "ldnp" } else { "ldp" });
        assert_eq!(i.operands(), &[Reg(reg), Reg(reg), Mem(mem)]);
        assert_eq!(
            i.modifiers,
            [0, WRITEBACK | POST_INDEX, 0, WRITEBACK][mode as usize]
        );
        assert_eq!((i.effects.reads, i.effects.writes), (4, 3));
        assert_eq!((m.gpr_written, m.read_bytes), (wback, 8 << size));
        assert_eq!(
            simd::effects(&i),
            Some(simd::Effects {
                vector_read: 0,
                vector_written: 1 << t,
                gpr_read: addr,
                gpr_written: wback,
            })
        );
        #[cfg(feature = "asm")]
        assert_eq!(
            simd::assemble(p, ip, simd::Op::of(&i).unwrap(), i.operands()),
            Err(Error::Operand)
        );
    }
    #[cfg(feature = "encode")]
    for available in [false, true] {
        let request = varcha_core::Instruction { available, ..i };
        let mut out = [0x55; 4];
        assert!(matches!(
            encode(&request, ip, &mut out),
            Err(Error::Profile | Error::Operand)
        ));
        assert_eq!(out, [0x55; 4]);
    }
}

#[test]
fn constrained_is_distinct_from_disabled_or_reserved() {
    for options in [
        0,
        PAUTH,
        PAUTH_LR | NO_ASIMD,
        NO_FP | PAUTH,
        NO_FP | NO_ASIMD,
    ] {
        let p = A64.with_options(options);
        let reader = CompactDecoder::new(p).unwrap();
        for w in [
            0xade0_0000,
            0x2c40_7fff,
            0x6cc0_0401,
            0x2d40_0000,
            0xf820_0c00,
            0xf8ff_efde,
        ] {
            inactive(&reader, w);
        }
        // Size 3 in the FP pair region belongs to the separate LSUI catalog.
        let pair = 0xede0_0000u32.to_le_bytes();
        let other = decode(p, &pair, 0, State::default(), true).unwrap().0;
        assert!(lsui::info(&other).unwrap().constrained);
        let access = load::effects(&other).unwrap();
        assert!(access.constrained && access.read_bytes == 32);
        assert_eq!(
            load::resolve_address(&other, Some(0), None),
            Err(Error::Profile)
        );
        // Unallocated FP literal size, invalid LS64 first register, reserved PAuth Z base.
        for w in [0xdc00_0000u32, 0xf83f_d001, 0xdac1_2000] {
            let b = w.to_le_bytes();
            assert_eq!(
                decode(p, &b, 0, State::default(), true),
                Err(Error::Invalid)
            );
            assert_eq!(
                reader.read(&b, 0, State::default(), true).err(),
                Some(Error::Invalid)
            );
        }
        // Same-source stores, register-file aliases and SP/XZR are legal.
        for (w, enabled) in [
            (0xada0_0000u32, options & NO_FP == 0),
            (0x2c00_7fff, options & NO_FP == 0),
            (0xade0_0400, options & NO_FP == 0),
            (0xf820_0fff, options & (PAUTH | PAUTH_LR) != 0),
            (0xf8a0_0400, options & (PAUTH | PAUTH_LR) != 0),
        ] {
            let b = w.to_le_bytes();
            let i = decode(p, &b, 0, State::default(), true).unwrap().0;
            assert_eq!(i.available, enabled, "{w:08x}");
            let meta = load::effects(&i).unwrap();
            assert!(!meta.constrained);
            if w == 0xada0_0000 {
                assert_eq!(
                    (
                        meta.gpr_read,
                        meta.gpr_written,
                        meta.read_bytes,
                        meta.written_bytes
                    ),
                    (1, 1, 0, 32)
                );
            }
            #[cfg(feature = "encode")]
            if enabled {
                let mut out = [0; 4];
                assert_eq!(encode(&i, 0, &mut out), Ok(4));
                assert_eq!(out, b);
            }
        }
    }
}

#[test]
#[ignore = "all 1,636,352 constrained transfer words"]
fn all_constrained_transfer_fields() {
    let reader = CompactDecoder::new(A64.with_options(PAUTH)).unwrap();
    let mut count = 0;
    for size in 0..3 {
        for mode in 0..4 {
            for disp in 0..128 {
                for base in 0..32 {
                    for reg in 0..32 {
                        inactive(
                            &reader,
                            0x2c40_0000
                                | size << 30
                                | mode << 23
                                | disp << 15
                                | reg << 10
                                | base << 5
                                | reg,
                        );
                        count += 1;
                    }
                }
            }
        }
    }
    assert_eq!(count, 1_572_864);
    for key in [0xf820_0c00, 0xf8a0_0c00] {
        for sign in [0, 1] {
            for imm in 0..512 {
                for reg in 0..31 {
                    inactive(&reader, key | sign << 22 | imm << 12 | reg << 5 | reg);
                    count += 1;
                }
            }
        }
    }
    assert_eq!(count, 1_636_352);
}
