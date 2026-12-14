//! Apple M1 Max vendor forms. The literal words follow the public AMX
//! opcode assignments by Corsix and Johnson and the register fields in XNU,
//! Linux and Asahi m1n1. No test executes an instruction.
#![cfg(all(feature = "asm", feature = "format"))]
use varcha_arm::{
    apple::{self, Access, AmxOp::*, BANK_X, BANK_Y, BANK_Z},
    *,
};
use varcha_core::{
    Error, Instruction, Operand, State,
    printing::{Options, Printer, Role},
};

fn text(i: &Instruction<'_>, no_aliases: bool) -> String {
    let mut output = String::new();
    let options = Options {
        no_aliases,
        ..Options::default()
    };
    render(i, &mut Printer::new(&mut output, options, None, None)).unwrap();
    output
}

fn verify(i: &Instruction<'_>, word: u32) {
    let mut bytes = [0xcc; 4];
    assert_eq!(encode(i, 0x1000, &mut []), Err(Error::Capacity(4)));
    assert_eq!(encode(i, 0x1000, &mut bytes), Ok(4));
    assert_eq!(u32::from_le_bytes(bytes), word);
}

#[test]
fn observed_amx_words() {
    // All five GPR bits are exercised. Opcode 17 is tested separately.
    let samples = [
        (0x00201000, Ldx, "amxldx"),
        (0x00201020, Ldy, "amxldy"),
        (0x00201040, Stx, "amxstx"),
        (0x00201060, Sty, "amxsty"),
        (0x00201080, Ldz, "amxldz"),
        (0x002010a0, Stz, "amxstz"),
        (0x002010c0, Ldzi, "amxldzi"),
        (0x002010e0, Stzi, "amxstzi"),
        (0x00201100, Extrx, "amxextrx"),
        (0x00201120, Extry, "amxextry"),
        (0x00201140, Fma64, "amxfma64"),
        (0x00201160, Fms64, "amxfms64"),
        (0x00201180, Fma32, "amxfma32"),
        (0x002011a0, Fms32, "amxfms32"),
        (0x002011c0, Mac16, "amxmac16"),
        (0x002011e0, Fma16, "amxfma16"),
        (0x00201200, Fms16, "amxfms16"),
        (0x00201240, VecInt, "amxvecint"),
        (0x00201260, VecFp, "amxvecfp"),
        (0x00201280, MatInt, "amxmatint"),
        (0x002012a0, MatFp, "amxmatfp"),
        (0x002012c0, GenLut, "amxgenlut"),
    ];
    let p = A64.with_options(APPLE_AMX);
    for (base, op, name) in samples {
        for xt in 0..=31u8 {
            let word = base | u32::from(xt);
            let bytes = word.to_le_bytes();
            let (mut i, _) = decode(p, &bytes, 0, State::default(), true).unwrap();
            assert_eq!(apple::operation(&i), Some(op));
            assert_eq!((i.code, i.mnemonic), (base, name));
            assert_eq!(i.operands(), &[Operand::Reg(32 + u16::from(xt))]);
            assert_eq!((i.effects.reads, i.effects.writes), (1, 0));
            assert!(simd::effects(&i).is_none());
            let reg = if xt == 31 {
                "xzr".to_owned()
            } else {
                format!("x{xt}")
            };
            assert_eq!(text(&i, false), format!("{name} {reg}"));
            verify(&i, word);
            let built = apple::assemble(p, 0, op, Some(xt)).unwrap();
            assert_eq!(built.effects, i.effects);
            verify(&built, word);
            i.operands[0] = Operand::Reg(37);
            verify(&i, base | 5);
        }
    }
    for (word, op, name) in [(0x00201220u32, Set, "amxset"), (0x00201221, Clr, "amxclr")] {
        let bytes = word.to_le_bytes();
        let (i, _) = decode(APPLE_M1_MAX, &bytes, 0, State::default(), true).unwrap();
        assert_eq!(apple::operation(&i), Some(op));
        assert_eq!((i.code, text(&i, false).as_str()), (word, name));
        assert!(i.operands().is_empty());
        assert_eq!((i.effects.reads, i.effects.writes), (0, 0));
        verify(&i, word);
        verify(&apple::assemble(p, 0, op, None).unwrap(), word);
    }
}

#[test]
fn amx_profile_and_edit_boundaries() {
    let mut accepted = 0;
    for word in 0x00201000u32..0x00201400 {
        let bytes = word.to_le_bytes();
        let permitted = matches!(word, 0x00201000..=0x00201221 | 0x00201240..=0x002012df);
        assert_eq!(
            decode(APPLE_M1_MAX, &bytes, 0, State::default(), true).is_ok(),
            permitted
        );
        accepted += usize::from(permitted);
        for p in [A64, A64.with_options(APPLE_M1_SYS)] {
            let result = decode(p, &bytes, 0, State::default(), true);
            assert_eq!(result.is_ok(), permitted);
            if let Ok((i, _)) = result {
                assert!(!i.available);
                assert!(apple::operation(&i).is_some());
                assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
            }
        }
    }
    assert_eq!(accepted, 706);
    let bytes = 0x00201183u32.to_le_bytes();
    for p in [
        THUMB.with_options(APPLE_M1_SYS),
        A32.with_options(APPLE_AMX),
    ] {
        assert!(matches!(
            decode(p, &bytes, 0, State::default(), true),
            Err(Error::Profile)
        ));
    }
    for (op, xt) in [(Set, Some(0)), (Clr, Some(1)), (Ldz, None), (Ldz, Some(32))] {
        assert!(matches!(
            apple::assemble(APPLE_M1_MAX, 0, op, xt),
            Err(Error::Operand)
        ));
    }
    assert!(matches!(
        apple::assemble(A64, 0, Set, None),
        Err(Error::Profile)
    ));
    let p = A64.with_options(APPLE_AMX | NO_ASIMD | NO_FP);
    let i = apple::assemble(p, 0, Fma32, Some(3)).unwrap();
    let mut out = [0xcc; 4];
    for operand in [
        Operand::Reg(SP),
        Operand::Reg(WZR),
        Operand::Reg(u16::MAX),
        Operand::Imm(u64::MAX),
        Operand::None,
    ] {
        let mut bad = i;
        bad.operands[0] = operand;
        assert!(encode(&bad, 0, &mut out).is_err());
    }
    let mut bad = i;
    bad.operands[4] = Operand::Reg(42);
    assert!(encode(&bad, 0, &mut out).is_err());
    bad = i;
    bad.profile = A64;
    assert_eq!(encode(&bad, 0, &mut out), Err(Error::Profile));
    bad = i;
    bad.code |= 1;
    assert!(encode(&bad, 0, &mut out).is_err());
    assert_eq!(out, [0xcc; 4]);
}

#[test]
fn amx_descriptors_and_banks() {
    let all = BANK_X | BANK_Y | BANK_Z;
    assert_eq!(Set.effects().writes, all);
    assert_eq!(Clr.effects().undefined, all);
    assert_eq!(MatFp.effects().reads, all);
    assert_eq!(Fma32.effects().writes, BANK_Z);
    assert_eq!(GenLut.effects().writes, all);
    assert_eq!(Extry.effects().reads, BANK_X | BANK_Z);
    assert!(Extrx.transfer(0).is_none());
    for (load, store, bank, last) in [
        (Ldx, Stx, BANK_X, 7),
        (Ldy, Sty, BANK_Y, 7),
        (Ldz, Stz, BANK_Z, 63),
    ] {
        let operand = 0xff00_0000_0000_4080;
        for (op, access) in [(load, Access::Load), (store, Access::Store)] {
            let t = op.transfer(operand).unwrap();
            assert_eq!(
                (t.bank, t.access, t.address, t.bytes),
                (bank, access, 0x4080, 128)
            );
            assert_eq!((t.first, t.second, t.half), (last, Some(0), None));
            let t = op.transfer(0x10ff_ffff_ffff_ffff).unwrap();
            assert_eq!(
                (t.address, t.bytes, t.second),
                (0x00ff_ffff_ffff_ffff, 64, None)
            );
        }
    }
    for op in [Ldzi, Stzi] {
        for row in 0..64 {
            let t = op
                .transfer(0xc000_0000_0000_0055 | u64::from(row) << 56)
                .unwrap();
            assert_eq!(
                (t.first, t.second, t.half),
                (row & !1, Some(row | 1), Some(row & 1))
            );
            assert_eq!((t.address, t.bytes, t.bank), (0x55, 64, BANK_Z));
        }
    }
}

#[test]
fn apple_selector_aliases() {
    let p = A64.with_options(APPLE_M1_SYS);
    assert_eq!(apple::M1_REGISTERS.len(), 45);
    let mut prev = 0;
    for &(r, alias) in apple::M1_REGISTERS {
        assert!(r.id() > prev);
        prev = r.id();
        assert_eq!(apple::register(&alias.to_ascii_uppercase()), Some(r));
        for read in [true, false] {
            assert_eq!(r.name_for(p, read), Some(alias));
            assert_eq!(r.name_for(A64, read), None);
            assert_eq!(r.name_for(A64.with_options(APPLE_AMX), read), None);
            let i = system::transfer(p, 0, read, r, 30).unwrap();
            let j = system::transfer(A64, 0, read, r, 30).unwrap();
            assert_eq!(i.operands, j.operands);
            assert_eq!((i.effects.reads, i.effects.writes), (2, 1));
            assert_eq!(text(&i, true), text(&j, false));
            assert!(text(&i, false).contains(alias));
        }
    }
    assert_eq!(apple::register("unknown"), None);
    assert_eq!(system::FLAGS.name_for(p, true), Some("nzcv"));
    // Independent LLVM MC 21.1.0 examples with -mcpu=apple-m1.
    for (word, alias, raw) in [
        (0xd539f000u32, "mrs x0, pmcr0_el1", "mrs x0, s3_1_c15_c0_0"),
        (0xd53af901, "mrs x1, pmc8_el1", "mrs x1, s3_2_c15_c9_0"),
        (0xd53af801, "mrs x1, s3_2_c15_c8_0", "mrs x1, s3_2_c15_c8_0"),
        (0xd51cf504, "msr amx_ctx_el1, x4", "msr s3_4_c15_c5_0, x4"),
        (0xd51cf185, "msr amx_ctl_el1, x5", "msr s3_4_c15_c1_4, x5"),
        (
            0xd51df002,
            "msr ipi_rr_local_el1, x2",
            "msr s3_5_c15_c0_0, x2",
        ),
    ] {
        let bytes = word.to_le_bytes();
        let (i, _) = decode(APPLE_M1_MAX, &bytes, 0, State::default(), true).unwrap();
        assert_eq!(text(&i, false), alias);
        assert_eq!(text(&i, true), raw);
        verify(&i, word);
    }
}

#[test]
fn apple_register_tokens() {
    for (word, reg, slot) in [(0xd539f000u32, "PMCR0_EL1", 1), (0x00201183, "X3", 0)] {
        let bytes = word.to_le_bytes();
        let (i, _) = decode(APPLE_M1_MAX, &bytes, 0, State::default(), true).unwrap();
        let mut output = String::new();
        let mut parts = Vec::new();
        let opts = Options {
            uppercase_registers: true,
            ..Options::default()
        };
        render(
            &i,
            &mut Printer::new(&mut output, opts, None, Some(&mut |part| parts.push(part))),
        )
        .unwrap();
        assert!(parts.iter().any(|t| t.role == Role::Register
            && t.operand == Some(slot)
            && &output[t.offset..t.offset + t.len] == reg));
    }
}
