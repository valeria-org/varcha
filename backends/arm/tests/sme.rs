//! Explicit LLVM MC examples with independently stated Arm state and effect checks.
#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::{
    sme::{self, Op, Orientation, SM, ZA_ENABLED},
    *,
};
use varcha_core::{
    Error, Flow, Instruction,
    Operand::{Imm, Reg},
    Profile, State,
};
const FULL: Profile =
    A64.with_options(SME2 | SME_I16I64 | SME_F64F64 | SME_B16B16 | SME_F16F16 | SVE_BFSCALE);

fn one(bytes: &[u8]) -> Instruction<'_> {
    let (i, state) = decode(FULL, bytes, 0x1000, State::default(), true).unwrap();
    assert_eq!(state, State::default());
    assert_eq!(i.advance, 4);
    assert_eq!(i.bytes, bytes);
    assert_eq!(i.flow, Flow::Next);
    assert!(i.available);
    assert_ne!(i.modifiers & MATRIX, 0);
    assert_eq!(check_move(&i), Ok(()));
    assert_eq!(sve::info(&i), None);
    assert_eq!(Op::of(&i).unwrap().code(), i.code);
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 4];
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Capacity(4)));
        assert_eq!(encode(&i, 0x2000, &mut out), Ok(4));
        assert_eq!(out, bytes);
    }
    i
}
fn info(w: u32) -> sme::Info {
    sme::info(&one(&w.to_le_bytes())).unwrap()
}
#[test]
fn za_half_add_sub_have_two_feature_routes() {
    let primary = SME2 | SME_F16F16;
    let fp8 = ext::SME_F8F16;
    for (word, op, vgx) in [
        (0xc1a4_1c00u32, "fadd", 2),
        (0xc1a4_1c08, "fsub", 2),
        (0xc1a5_7f87, "fadd", 4),
        (0xc1a5_7f8f, "fsub", 4),
    ] {
        let bytes = word.to_le_bytes();
        for (options, extensions, active) in [
            (SME2, 0, false),
            (SME, fp8, false),
            (SME2, ext::SME_F8F32, false),
            (SME2, fp8, true),
            (primary, 0, true),
            (primary, fp8, true),
        ] {
            let profile = A64.with_options(options).with_extensions(extensions);
            let i = decode(profile, &bytes, 0, State::default(), true)
                .unwrap()
                .0;
            assert_eq!(i.mnemonic, op);
            assert_eq!(i.available, active);
            let m = sme::info(&i).unwrap();
            let route = if options == SME2 && extensions == fp8 {
                (SME2, fp8)
            } else {
                (primary, 0)
            };
            assert_eq!((m.feature, m.extensions), route);
            assert_eq!((m.za_bits, m.vgx), (16, vgx));
            assert_eq!(m.state_required, SM | ZA_ENABLED);
            assert_eq!(m.transition(SM), Err(Error::Context));
            assert_eq!((m.za_read, m.za_written), (0xffff, 0xffff));
            #[cfg(feature = "encode")]
            {
                let request = Instruction {
                    available: true,
                    ..i
                };
                let mut out = [0xcc; 4];
                if active {
                    assert_eq!(encode(&request, 0, &mut out), Ok(4));
                    assert_eq!(out, bytes);
                } else {
                    assert_eq!(encode(&request, 0, &mut out), Err(Error::Profile));
                    assert_eq!(out, [0xcc; 4]);
                }
            }
        }
    }
    let stream = A64.with_options(SME2).with_extensions(fp8);
    // FMLA H, FMOPA H and BFADD H are different feature requirements.
    for word in [0xc1a0_1008u32, 0x8180_0008, 0xc1e4_1c00] {
        let bytes = word.to_le_bytes();
        assert!(
            !decode(stream, &bytes, 0, State::default(), true)
                .unwrap()
                .0
                .available
        );
    }
}

#[test]
fn profiles_and_revisions() {
    for p in [
        A32.with_options(SME),
        THUMB.with_options(SME2),
        A64.with_options(SME2 | NO_FP),
        A64.with_options(SME | NO_ASIMD),
        A64.with_options(SME_I16I64),
        A64.with_options(SME_F64F64 | SVE2),
        A64.with_options(SME_B16B16 | SME),
        A64.with_options(SME_F16F16),
        A64.with_options(SME | SVE_BFSCALE),
        A64.with_options(SVE_B16B16),
    ] {
        assert_eq!(check_profile(p), Err(Error::Profile))
    }
    for (w, feature) in [
        (0xd503_477f, SME),
        (0x80c0_0000, SME | SME_F64F64),
        (0xc0d0_0000, SME | SME_I16I64),
        (0xa080_0008, SME2),
        (0xc199_6507, SME2 | SME_I16I64),
        (0xc160_1800, SME2 | SME_F64F64),
        (0x81bc_b959, SME2 | SME_B16B16),
        (0xc120_a100, SME2 | SVE_B16B16),
        (0xc120_e800, SME2 | SVE_BFSCALE),
        (0xc1a0_e001, SME2 | SME_F16F16),
        (0x8180_0008, SME2 | SME_F16F16),
        (0xc110_1000, SME2 | SME_F16F16),
    ] {
        let meta = info(w);
        assert_eq!(meta.feature, feature);
        let bytes = w.to_le_bytes();
        for options in [0, SVE2, SME, SME2, feature, NO_FP, NO_ASIMD] {
            let i = decode(A64.with_options(options), &bytes, 0, State::default(), true)
                .unwrap()
                .0;
            let expected = options == feature || feature == SME && options == SME2;
            assert_eq!(i.available, expected, "{w:08x}, {options:x}");
            assert_eq!(sme::info(&i), Some(meta));
            #[cfg(feature = "encode")]
            if !expected {
                assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile))
            }
        }
    }
}
#[test]
fn state_is_explicit_and_conditional() {
    for start in [false, true] {
        for mask in 1..=3u8 {
            let w = 0xd503_407f | (u32::from(mask) << 9) | (u32::from(start) << 8);
            let meta = info(w);
            assert_eq!(meta.state_required, 0);
            assert_eq!(meta.state_written, mask);
            assert_eq!(meta.state_value, if start { mask } else { 0 });
            for old in 0..4 {
                let t = meta.transition(old).unwrap();
                let new = if start { old | mask } else { old & !mask };
                assert_eq!(t.state, new);
                let switch = mask & SM != 0 && (old & SM != 0) != start;
                assert_eq!(t.reset_sve, switch);
                assert_eq!(t.fpsr_reset(), switch.then_some((1 << 27) | 0x9f));
                assert_eq!(t.fpmr_reset(), switch.then_some(0));
                assert_eq!(t.zero_za, (old ^ new) & ZA_ENABLED != 0 && start);
                assert_eq!(t.invalidate_za, (old ^ new) & ZA_ENABLED != 0 && !start);
            }
            assert_eq!(meta.transition(4), Err(Error::Context));
        }
    }
    for (word, required) in [
        (0x04bf5800, 0),
        (0x04205800, 0),
        (0x04605800, 0),
        (0xc00800ff, 2),
        (0xc0480001, 2),
        (0xe12063e9, 2),
        (0xe11f8000, 2),
        (0xc04e33eb, 2),
        (0x25bf6455, 1),
        (0xa145b559, 1),
        (0xc120a000, 1),
        (0xc08b93fc, 3),
        (0xc0046f87, 3),
        (0xe084b7ef, 3),
        (0xa090f3e3, 3),
    ] {
        let meta = info(word);
        assert_eq!(meta.state_required, required);
        for old in 0..4 {
            let result = meta.transition(old);
            assert_eq!(result.is_ok(), old & required == required);
            if let Ok(t) = result {
                assert_eq!(t.state, old)
            }
        }
    }
}
#[test]
fn overlapping_tiles_masks_and_arrays() {
    assert_eq!(sme::tile(0), Ok(Reg(672)));
    assert_eq!(sme::tile(16), Err(Error::Operand));
    assert_eq!(sme::tile_index(687), Some(15));
    assert_eq!(sme::tile_index(sme::ZA), None);
    let meta = info(0xa090_f3e3);
    assert_eq!(meta.element_bits, [32, 0, 0, 8, 8]);
    assert_eq!(meta.za_written, 0x8888);
    assert_eq!(meta.za_read, meta.za_written);
    assert_eq!(meta.predicate_read, 0x90);
    assert_eq!(meta.vector_read, 0x80010000);
    assert_eq!(meta.vector_written, 0);
    assert_eq!(info(0x81bc_b959).za_written, 0xaaaa);
    for mask in 0..256 {
        let m = info(0xc0080000 | mask);
        assert_eq!(m.za_written, mask as u16 * 0x101);
        assert_eq!(m.za_read, 0);
    }
    let m = info(0xc0c6_e4fc);
    assert_eq!(m.za_read, 0x8080);
    assert_eq!(m.vector_written, 0xf0000000);
    assert_eq!(m.gpr_read, 1 << 15);
    assert_eq!(m.za_slices, 4);
    assert_eq!(m.orientation, Orientation::Vertical);
    let m = info(0xc082_7d31);
    assert_eq!(m.za_read, 0x4444);
    assert_eq!(m.vector_read, 1 << 17);
    assert_eq!(m.vector_written, m.vector_read);
    let m = info(0xc004_6483);
    assert_eq!(m.za_read, 0);
    assert_eq!(m.za_written, 0xffff);
    assert_eq!(m.vector_read, 0xf0);
    let m = info(0xc004_6f87);
    assert_eq!((m.za_bits, m.za_slices, m.vgx), (64, 1, 4));
    assert_eq!(
        (m.za_written, m.za_read, m.vector_read),
        (0xffff, 0, 0xf0000000)
    );
    let m = info(0xc006_68be);
    assert_eq!(
        (m.za_read, m.za_written, m.vector_written),
        (0xffff, 0, 0xc0000000)
    );
    let m = info(0xc136_57e3);
    assert_eq!(m.vector_read, 0x80000047);
    assert_eq!((m.za_bits, m.za_slices, m.vgx), (32, 1, 4));
    assert_eq!((m.za_read, m.za_written), (0xffff, 0xffff));
    let m = info(0xc18f_bc85);
    assert_eq!((m.za_bits, m.za_slices, m.vgx), (32, 2, 0));
    let m = info(0xc199_6507);
    assert_eq!((m.za_bits, m.za_slices, m.vgx), (64, 4, 2));
    assert_eq!(m.gpr_read, 1 << 11);
    assert_eq!(m.vector_read, 0x300);
}
#[test]
fn address_units_and_table_state() {
    let m = info(0xe084_b7ef);
    assert_eq!(m.orientation, Orientation::Vertical);
    assert_eq!(m.gpr_read, (1 << 31) | (1 << 13) | 16);
    assert_eq!((m.za_written, m.za_read), (0x8888, 0));
    assert_eq!((m.memory_bits, m.memory_vectors, m.scaled), (32, 1, false));
    assert_eq!(m.transfer_bytes(512), Some(64));
    let m = info(0xe1ff_7e0d);
    assert_eq!((m.memory_bits, m.za_read, m.za_written), (128, 1 << 13, 0));
    assert_eq!(m.gpr_read, (1 << 16) | (1 << 15));
    let m = info(0xe120_63e9);
    assert_eq!(m.gpr_read, (1 << 31) | (1 << 15));
    assert_eq!(m.za_read, u16::MAX);
    assert_eq!(m.transfer_bytes(2048), Some(256));
    assert_eq!(m.byte_offset(2048, 9), Some(2304));
    let m = info(0xa145_b559);
    assert!(m.non_temporal);
    assert_eq!((m.registers[0], m.stride[0]), (4, 4));
    assert_eq!(m.vector_written, 0x22220000);
    assert_eq!(m.predicate_read, 1 << 13);
    assert_eq!(m.memory_bits, 16);
    assert_eq!(m.transfer_bytes(512), Some(256));
    assert_eq!(m.byte_offset(512, -20), Some(-1280));
    assert_eq!(m.byte_offset(512, i64::MAX), None);
    for svl in [0, 64, 127, 129, 384, 4096] {
        assert_eq!(m.transfer_bytes(svl), None);
        assert_eq!(m.byte_offset(svl, 2), None);
    }
    let m = info(0xa03f_981c);
    assert_eq!((m.registers[0], m.stride[0]), (4, 1));
    assert_eq!(m.vector_read, 0xf0000000);
    assert_eq!(m.gpr_read, 1);
    let m = info(0xe11f_8000);
    assert!(m.zt0_written);
    assert_eq!(m.transfer_bytes(0), Some(64));
    let m = info(0xc04e_33eb);
    assert!(m.zt0_written);
    assert_eq!(m.gpr_read, 1 << 11);
    let m = info(0xc08b_93fc);
    assert!(m.zt0_read && !m.zt0_written);
    assert_eq!(m.vector_read, 1 << 31);
    assert_eq!(m.vector_written, 0xf0000000);
}
#[test]
fn predicates_and_prefix() {
    let i = one(&[0x55, 0x64, 0xbf, 0x25]);
    let m = sme::info(&i).unwrap();
    assert_eq!(i.mnemonic, "whilelt");
    assert_eq!(i.operands(), [Reg(141), Reg(34), Reg(XZR), Imm(4)]);
    assert_eq!(i.effects.written, NF | ZF | CF);
    assert_eq!(i.effects.cleared, VF);
    assert_eq!(m.predicate_written, 1 << 13);
    assert_eq!(m.gpr_read, 4);
    let m = info(0x25a0_759e);
    assert_eq!(m.predicate_read, 1 << 12);
    assert_eq!(m.predicate_written, 0xc000);
    for (word, read, write) in [
        (0x0420_bf77u32, 1 << 27, 1 << 23),
        (0x04d0_2ce0, 128, 1),
        (0x04d1_2ce0, 129, 1),
    ] {
        for option in [0, SVE, SVE2, SME, SME2] {
            let bytes = word.to_le_bytes();
            let i = decode(A64.with_options(option), &bytes, 0, State::default(), true)
                .unwrap()
                .0;
            assert_eq!(i.mnemonic, "movprfx");
            let m = sve::info(&i).unwrap();
            assert_eq!((m.vector_read, m.vector_written), (read, write));
            assert_eq!(i.available, option != 0);
        }
    }
}
#[test]
fn invalid_reserved_fields_and_truncation() {
    // MSR SVCR with neither SM nor ZA selected has no PSTATE field. Keep the
    // word structurally, unavailable on every profile.
    for w in [0xd503_407fu32, 0xd503417f] {
        let bytes = w.to_le_bytes();
        let (i, _) = decode(FULL, &bytes, 0, State::default(), true).unwrap();
        assert_eq!((i.code, i.available), (system::UNALLOCATED_PSTATE, false));
        assert!(sme::Op::of(&i).is_none() && sme::info(&i).is_none());
    }
    for w in [
        0x8180_000au32,
        0xa0e0_0028, // 0xa0e0_0008 is a valid 64-bit SUMOP4A. Bit 5 is reserved.
        0xe000_0010,
        0xc0c0_0800 | 0x40000,
        0xe100_0010,
        0xa150_0000,
        0xa100_8004,
        0xc048_0003,
        0xc08b_8000,
    ] {
        assert!(
            decode(FULL, &w.to_le_bytes(), 0, State::default(), true).is_err(),
            "{w:08x}"
        );
    }
    let bytes = 0xc199_6507u32.to_le_bytes();
    for n in 0..4 {
        assert_eq!(
            decode(FULL, &bytes[..n], 0, State::default(), true),
            Err(Error::Truncated)
        );
        assert_eq!(
            decode(FULL, &bytes[..n], 0, State::default(), false),
            Err(Error::NeedMore(4 - n))
        );
    }
}
#[cfg(feature = "asm")]
#[test]
fn construct_and_edit() {
    use sme::assemble;
    use varcha_core::Operand::Mem;
    let build = |op, args: &[_]| assemble(FULL, 0x1000, op, args).unwrap();
    assert_eq!(build(Op::SMSTART, &[Imm(3)]).operands(), [Imm(3)]);
    let mut outer = build(
        Op::from_code(0xa080_0000),
        &[
            sme::tile(3).unwrap(),
            Reg(132),
            Reg(135),
            Reg(127),
            Reg(112),
        ],
    );
    let mut out = [0; 4];
    encode(&outer, 0, &mut out).unwrap();
    assert_eq!(out, 0xa090_f3e3u32.to_le_bytes());
    outer.operands[0] = sme::tile(1).unwrap();
    encode(&outer, 0, &mut out).unwrap();
    assert_eq!(out, 0xa090_f3e1u32.to_le_bytes());
    for (word, index, operand) in [
        (0xa090_f3e3u32, 0, Reg(676)),
        (0xa090_f3e3, 1, Reg(136)),
        (0xc0c6_e4fc, 0, Reg(97)),
        (0xc004_6483, 2, Imm(2)),
        (0xc199_6507, 4, Imm(8)),
        (0xc004_6f87, 0, Reg(12)),
        (0xd503_477f, 0, Imm(0)),
        (0xc04e_33eb, 1, Imm(7)),
        (0xc120_a000, 1, Reg(98)),
        (0xc120_1800, 3, Reg(112)),
        (0x25bf_6455, 3, Imm(8)),
        (0xe120_63e9, 2, Imm(4)),
        (0xc18f_bc85, 1, Imm(u64::MAX)),
    ] {
        let bytes = word.to_le_bytes();
        let mut i = one(&bytes);
        i.operands[index] = operand;
        out = [0xa5; 4];
        assert!(encode(&i, 0, &mut out).is_err(), "{word:08x}");
        assert_eq!(out, [0xa5; 4]);
        assert!(assemble(FULL, 0, Op::of(&i).unwrap(), i.operands()).is_err());
    }
    let mut row = one(&[0xe9, 0x63, 0x20, 0xe1]);
    let Mem(mut m) = row.operands[3] else {
        panic!()
    };
    m.displacement = 6;
    row.operands[2] = Imm(6);
    row.operands[3] = Mem(m);
    encode(&row, 0, &mut out).unwrap();
    assert_eq!(out, 0xe12063e6u32.to_le_bytes());
    assert!(assemble(A64, 0, Op::SMSTART, &[Imm(3)]).is_err());
    assert!(assemble(FULL, 0, Op::from_code(1), &[]).is_err());
}

#[cfg(feature = "format")]
#[test]
fn semantic_printing() {
    use varcha_core::printing::{Options, Printer, Role};
    for (word, expected, slots) in [
        (
            0xc199_6507u32,
            "smlall za.d[w11, 4:7, vgx2], {z8.h, z9.h}, z9.h[7]",
            vec![0, 0, 2, 2, 3],
        ),
        (
            0xe084_b7ef,
            "ld1w {za3v.s[w13, 3]}, p5/z, [sp, x4, lsl #2]",
            vec![0, 1, 3, 4, 4],
        ),
        (0x25a0_759e, "pext {p14.s, p15.s}, pn12[1]", vec![0, 0, 1]),
        (
            0xa145_b559,
            "ldnt1h {z17.h, z21.h, z25.h, z29.h}, pn13/z, [x10, #20, mul vl]",
            vec![0, 0, 0, 0, 1, 2],
        ),
    ] {
        let mut text = String::new();
        let mut parts = vec![];
        render(
            &one(&word.to_le_bytes()),
            &mut Printer::new(
                &mut text,
                Options::default(),
                None,
                Some(&mut |part| parts.push(part)),
            ),
        )
        .unwrap();
        assert_eq!(text, expected);
        let regs = parts
            .iter()
            .filter(|part| part.role == Role::Register)
            .map(|p| p.operand.unwrap())
            .collect::<Vec<_>>();
        assert_eq!(regs, slots);
    }
}
