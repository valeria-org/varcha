//! Independent PowerPC words from LLVM 23.1.5 powerpc64 with -mcpu=pwr10.
use varcha_core::{Error, Instruction, Operand, State};
use varcha_power::{vector::*, *};

#[cfg(feature = "format")]
fn render(i: &Instruction<'_>, aliases: bool) -> String {
    let mut text = String::new();
    format_aliases(i, aliases, &mut text).unwrap();
    text
}

#[test]
fn profiles_and_examples() {
    for (option, w, text) in [
        (VMX, 0x10221800u32, "vaddubm v1, v2, v3"),
        (VSX, 0xf0221b07, "xvadddp vs33, vs34, vs35"),
        (POWER8, 0x108530c0, "vaddudm v4, v5, v6"),
        (POWER9, 0x10e84c03, "vabsdub v7, v8, v9"),
        (POWER10, 0x10a63f84, "vclzdm v5, v6, v7"),
        (VMX, 0x13e00a00, "vaddubs v31, v0, v1"),
        (VMX, 0x13ea4c86, "vcmpequw. v31, v10, v9"),
        (VMX, 0x10a641ee, "vmaddfp v5, v6, v7, v8"),
        (VMX, 0x1047426b, "vperm v2, v7, v8, v9"),
        (POWER8, 0x1069be82, "vshasigmaw v3, v9, 1, 7"),
        (VMX, 0x10a00604, "mfvscr v5"),
        (VMX, 0x10003644, "mtvscr v6"),
        (VMX, 0x1110030c, "vspltisb v8, -16"),
        (POWER10, 0x10cdab55, "mtvsrbmi v6, 43867"),
        (POWER8, 0x13e21e01, "bcdadd. v31, v2, v3, 1"),
        (VMX, 0x7c8000ce, "lvx v4, 0, r0"),
        (VMX, 0x7c22194e, "stvehx v1, r2, r3"),
        (VSX, 0xf002fb0e, "xvmaddadp vs0, vs34, vs63"),
        (POWER9, 0xf001ffef, "xvtstdcdp vs32, vs63, 97"),
        (VSX, 0xf3a1f9fb, "xxsel vs61, vs1, vs63, vs39"),
        (VSX, 0xf0658356, "xxpermdi vs3, vs37, vs48, 3"),
        (VSX, 0xf21f015a, "xscmpodp 4, vs31, vs32"),
        (POWER10, 0xf3e3cf29, "xxgenpcvbm vs63, v25, 3"),
        (POWER10, 0xf07f4ad1, "lxvkq vs35, 9"),
        (POWER9, 0x7fa02b67, "mtvsrdd vs61, 0, r5"),
        (POWER8, 0x7e460067, "mfvsrd r6, vs50"),
        (POWER10, 0x1be0fff0, "lxvp vs62, -16(0)"),
        (POWER9, 0xf424ffed, "stxv vs33, -32(r4)"),
        (POWER9, 0x7f663a1b, "lxvl vs59, r6, r7"),
        (POWER8, 0x11095508, "vcipher v8, v9, v10"),
        (POWER9, 0x11034b8d, "vinsertw v8, v9, 3"),
        (POWER9, 0xf3e40ad5, "xxinsertw vs63, vs1, 4"),
    ] {
        let profile = if option == VMX { PPC32 } else { PPC64 };
        for order in [0, LITTLE_ENDIAN] {
            let p = profile.with_options(option | order);
            let b = if order == 0 {
                w.to_be_bytes()
            } else {
                w.to_le_bytes()
            };
            let (i, _) = decode(p, &b, 0, State::default(), true).unwrap();
            assert_eq!(i.mnemonic, text.split_once(' ').unwrap().0);
            assert!(required(&i).is_some());
            assert!(fp::effects(&i).is_none());
            #[cfg(feature = "format")]
            assert_eq!(render(&i, false), text);
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 4];
                assert_eq!(encode(&i, 0, &mut out), Ok(4));
                assert_eq!(out, b);
            }
        }
    }
}

fn inspect<R>(w: u32, f: impl FnOnce(&Instruction<'_>) -> R) -> R {
    let b = w.to_be_bytes();
    let i = decode(PPC64.with_options(POWER10), &b, 0, State::default(), true)
        .unwrap()
        .0;
    f(&i)
}
fn access(w: u32) -> Effects {
    inspect(w, |i| effects(i).unwrap())
}

#[test]
fn register_aliases_and_status() {
    assert_eq!(vsr_index(FPR + 31), vsr_index(VSR + 31));
    assert_eq!(vsr_index(VR), vsr_index(VSR + 32));
    assert_eq!(vsr_index(32), None);
    let add = access(0x13e00a00);
    assert_eq!(add.vsr_written, 1 << 63);
    assert_eq!(add.vsr_read, 3 << 32);
    assert_eq!((add.vscr_read, add.vscr_written), (1, 1));
    assert_eq!(access(0x10a641ee).vscr_read, 1 << 16);
    assert_eq!(access(0x10a00604).vscr_read, 0x10001);
    let mt = access(0x10003644);
    assert_eq!(
        (mt.vscr_written, mt.vsr_read, mt.vsr_written),
        (0x10001, 1 << 38, 0)
    );
    for w in [0x13ea4c86, 0x13e21e01, 0xf0221e18] {
        inspect(w, |i| {
            assert_eq!(i.effects.written, CR6);
            assert_eq!(i.modifiers & RECORD, RECORD);
        });
    }
    inspect(0xf21f015a, |i| assert_eq!(i.effects.written, CR0 >> 16));
    let fma = access(0xf002fb0e);
    assert_eq!(fma.vsr_read, 1 | 1 << 34 | 1 << 63);
    assert_eq!(fma.vsr_written, 1);
    assert_eq!(fma.fpscr_written & 0x7f000, 0);
    assert_ne!(fma.fpscr_written & (1 << 20), 0);
    assert_ne!(fma.fpscr_written & (1 << 23), 0);
    assert_eq!(fma.fpscr_read & 3, 3);
    for k in [0x028, 0x068, 0x128, 0x168, 0x228, 0x268, 0x328, 0x368] {
        let estimate = access(0xf0000000 | k);
        assert_eq!(estimate.fpscr_read & 3, 3);
        assert_eq!(
            estimate.fpscr_undefined,
            if k < 0x200 { 3 << 17 | 1 << 25 } else { 0 }
        );
    }
    assert_eq!(access(0xf3e40ad5).vsr_read, 1 << 63 | 2);
    assert_eq!(access(0x11034b8d).vsr_read, 3 << 40);
    #[cfg(feature = "format")]
    {
        inspect(0xf3e31c97, |i| {
            assert_eq!(render(i, true), "xxmr vs63, vs35")
        });
        inspect(0x101ffc84, |i| assert_eq!(render(i, true), "vmr v0, v31"));
    }
}

#[test]
fn address_and_gpr_masks() {
    let lvx = access(0x7c8000ce);
    assert_eq!((lvx.gpr_read, lvx.vsr_written), (1, 1 << 36));
    let st = access(0x7c22194e);
    assert_eq!((st.gpr_read, st.vsr_read, st.vsr_written), (12, 1 << 33, 0));
    let pair = access(0x1be0fff0);
    assert_eq!((pair.gpr_read, pair.vsr_written), (0, 3 << 62));
    let lv = access(0x7f663a1b);
    assert_eq!((lv.gpr_read, lv.vsr_written), (3 << 6, 1 << 59));
    assert_eq!(access(0x7fa02b67).gpr_read, 1 << 5);
    let mv = access(0x7e460067);
    assert_eq!((mv.gpr_written, mv.vsr_read), (1 << 6, 1 << 50));
}

#[test]
fn invalid_encodings_and_profiles() {
    let p = PPC64.with_options(POWER10);
    for w in [
        0xf0040728u32,
        0xf01f02d0,
        0x10010604,
        0x1001028e,
        0x1000042c,
        0x10000681,
        0xf001012c,
    ] {
        assert_eq!(
            decode(p, &w.to_be_bytes(), 0, State::default(), true).unwrap_err(),
            Error::Invalid,
            "{w:08x}"
        );
    }
    for p in [
        PPC32.with_options(POWER8),
        PPC32.with_options(VMX | VLE),
        PPC32.with_options(POWER9),
    ] {
        assert_eq!(
            decode(p, &[0; 4], 0, State::default(), true).unwrap_err(),
            Error::Profile
        )
    }
    assert_eq!(vr(32), Err(Error::Operand));
    assert_eq!(vsr(64), Err(Error::Operand));
    assert_eq!(vr(0), Ok(Operand::Reg(VR)));
}

#[cfg(feature = "asm")]
#[test]
fn assemble_and_edit() {
    use varcha_core::Memory;
    let p = PPC64.with_options(POWER10);
    let mut out = [0; 4];
    let mut i = binary(p, 0, XVADDDP, 1, 2, 3).unwrap();
    i.operands[..3].copy_from_slice(&[vsr(33).unwrap(), vsr(34).unwrap(), vsr(35).unwrap()]);
    encode(&i, 0, &mut out).unwrap();
    assert_eq!(out, 0xf0221b07u32.to_be_bytes());
    i.operands[0] = vr(1).unwrap();
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
    i.operands[0] = vsr(2).unwrap();
    i.modifiers |= RECORD;
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
    assert_eq!(
        binary(PPC32.with_options(VMX), 0, VADDUDM, 1, 2, 3).unwrap_err(),
        Error::Unsupported
    );
    let cmp = equal(p, 0, Lane::Word, [31, 10, 9], true).unwrap();
    encode(&cmp, 0, &mut out).unwrap();
    assert_eq!(out, 0x13ea4c86u32.to_be_bytes());
    let mem = |d| {
        Operand::Mem(Memory {
            width: 256,
            displacement: d,
            ..Memory::default()
        })
    };
    assert_eq!(
        assemble(p, 0, LXVP, &[vsr(61).unwrap(), mem(0)]).unwrap_err(),
        Error::Operand
    );
    assert_eq!(
        assemble(p, 0, LXVP, &[vsr(62).unwrap(), mem(-15)]).unwrap_err(),
        Error::Alignment
    );
    assert_eq!(
        assemble(p, 0, LXVP, &[vsr(62).unwrap(), mem(32768)]).unwrap_err(),
        Error::Range
    );
    assert!(assemble(p, 0, MTVSRBMI, &[vr(1).unwrap(), Operand::Imm(0x10000)]).is_err());
    assert!(assemble(p, 0, XXSEL, &[vsr(3).unwrap(); 5]).is_err());
}

#[cfg(feature = "asm")]
#[test]
fn prefixed_relocation_and_8rr() {
    use varcha_core::Memory;
    let p = PPC64.with_options(POWER10);
    let target = Operand::Mem(Memory {
        base: PC,
        target: Some(0x107b),
        width: 128,
        ..Memory::default()
    });
    let i = assemble(p, 0x1000, PLXV, &[vsr(61).unwrap(), target]).unwrap();
    let mut out = [0; 8];
    encode(&i, 0x1000, &mut out).unwrap();
    assert_eq!(out, 0x04100000_cfa0007bu64.to_be_bytes());
    assert_eq!(encode(&i, 0x1004, &mut []), Err(Error::Capacity(8)));
    assert_eq!(encode(&i, 1 << 40, &mut []), Err(Error::Range));
    encode(&i, 0x1004, &mut out).unwrap();
    assert_eq!(out, 0x04100000_cfa00077u64.to_be_bytes());
    let bad = 0x04100000_cfa1007bu64.to_be_bytes();
    assert_eq!(
        decode(p, &bad, 0, State::default(), true).unwrap_err(),
        Error::Invalid
    );
    for (word, base) in [
        (0x05000012_81c3d687u64, "xxsplti32dx vs46, 1, 1234567"),
        (0x0500ffff_83e5ffff, "xxspltidp vs63, 4294967295"),
        (0x05000007_8841bd8d, "xxpermx vs34, vs33, vs23, vs54, 7"),
        (0x050000c5_8becb85e, "xxeval vs31, vs44, vs55, vs33, 197"),
        (0x05000000_8429a805, "xxblendvb vs33, vs41, vs21, vs0"),
    ] {
        let b = word.to_be_bytes();
        let i = decode(p, &b, 0, State::default(), true).unwrap().0;
        assert_eq!(i.mnemonic, base.split_once(' ').unwrap().0);
        #[cfg(feature = "format")]
        assert_eq!(render(&i, false), base);
        encode(&i, 0, &mut out).unwrap();
        assert_eq!(out, b);
    }
}
