//! Fixed LLVM MC encodings and architecture-derived MOVPRFX constraints.
use varcha_arm::*;
use varcha_core::{Instruction, State};
#[cfg(feature = "encode")]
use {
    sve::movprfx::{self, Verdict::*, Violation::*},
    varcha_core::Error,
};

fn load(word: u32, ip: u64) -> Instruction<'static> {
    let p = A64
        .with_options(SVE2 | SME2 | FP8 | FP8FMA)
        .with_extensions(ext::MASK);
    let bytes = word.to_le_bytes();
    let i = decode(p, &bytes, ip, State::default(), true).unwrap().0;
    let mut owned = Instruction::new(p, ip, &[], i.code, i.mnemonic);
    owned.advance = 4;
    owned.operands = i.operands.map(|o| match o {
        varcha_core::Operand::Reg(id) => varcha_core::Operand::Reg(id),
        varcha_core::Operand::Imm(n) => varcha_core::Operand::Imm(n),
        varcha_core::Operand::Signed(n) => varcha_core::Operand::Signed(n),
        varcha_core::Operand::None => varcha_core::Operand::None,
        _ => panic!(),
    });
    owned.modifiers = i.modifiers;
    owned.flow = i.flow;
    owned.effects = i.effects;
    owned.available = i.available;
    owned
}

#[test]
fn interleaving_xor_preserves_alternate_lanes() {
    // EORBT and EORTB replace alternate lanes and preserve the other half of Zd.
    for (base, name) in [(0x4508_90c4, "eorbt"), (0x4508_94c4, "eortb")] {
        for size in 0..4 {
            let word = base | size << 22;
            let i = load(word, 4);
            assert_eq!(i.mnemonic, name);
            let info = sve::info(&i).unwrap();
            assert_eq!(info.vector_read, (1 << 4) | (1 << 6) | (1 << 8));
            assert_eq!(info.vector_written, 1 << 4);
            assert_eq!(info.element_bits[..3], [8 << size; 3]);
            #[cfg(feature = "info")]
            assert_eq!((i.effects.reads, i.effects.writes), (7, 1));
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 4];
                encode(&i, 4, &mut out).unwrap();
                assert_eq!(out, word.to_le_bytes());
                assert_eq!(movprfx::classify(&load(0x0420_bce4, 0), &i), Ok(Compatible));
            }
        }
    }
}

#[cfg(feature = "encode")]
#[test]
fn predicate_width_and_tied_registers() {
    let plain = load(0x0420_bce4, 0); // movprfx z4,z7
    let zero = load(0x0490_2ce4, 0); // movprfx z4.s,p3/z,z7.s
    let merge = load(0x0491_2ce4, 0);
    let add = load(0x0480_0d04, 4); // add z4.s,p3/m,z4.s,z8.s
    for pre in [&plain, &zero, &merge] {
        assert_eq!(movprfx::classify(pre, &add), Ok(Compatible));
    }
    assert_eq!(
        movprfx::classify(&load(0x0490_2ce5, 0), &add),
        Ok(Rejected(Destination))
    );
    assert_eq!(
        movprfx::classify(&load(0x0490_28e4, 0), &add),
        Ok(Rejected(Predicate))
    );
    assert_eq!(
        movprfx::classify(&zero, &load(0x25a0_c024, 4)),
        Ok(Rejected(UnpredicatedRequired))
    );
    assert_eq!(
        movprfx::classify(&zero, &load(0x05ac_8cc4, 4)),
        Ok(Rejected(UnpredicatedRequired))
    );
    assert_eq!(
        movprfx::classify(&plain, &load(0x04a8_0084, 4)),
        Ok(Rejected(Follower))
    );
    assert_eq!(
        movprfx::classify(&plain, &load(0x0420_bce4, 4)),
        Ok(Rejected(Follower))
    );

    let convert = load(0x65ca_ad04, 4); // fcvt z4.s,p3/m,z8.d needs .d
    let shift = load(0x0458_8d04, 4); // asr z4.h,p3/m,z4.h,z8.d needs .h
    assert_eq!(
        movprfx::classify(&load(0x04d1_2ce4, 0), &convert),
        Ok(Compatible)
    );
    assert_eq!(
        movprfx::classify(&zero, &convert),
        Ok(Rejected(ElementSize))
    );
    assert_eq!(
        movprfx::classify(&load(0x0450_2ce4, 0), &shift),
        Ok(Compatible)
    );
    assert_eq!(
        movprfx::classify(&load(0x04d1_2ce4, 0), &shift),
        Ok(Rejected(ElementSize))
    );
}

#[cfg(feature = "encode")]
#[test]
fn source_aliases_and_uncertain_cases() {
    let pre = load(0x0420_bce4, 0);
    for (word, slot) in [
        (0x65a4_0cc4, 3), // FMLA Zm
        (0x65a8_0c84, 2), // FMLA Zn
        (0x64bc_00c4, 2), // FMLA indexed Zm
        (0x05b4_3884, 1), // INSR from S4 aliases Z4
        (0x4444_c464, 2), // UCLAMP Zm in the SME decoder
    ] {
        assert_eq!(
            movprfx::classify(&pre, &load(word, 4)),
            Ok(Rejected(SourceOverlap(slot)))
        );
    }
    for word in [
        0x05a4_3884, // INSR from W4 is disjoint from Z4
        0x4449_c064, // SCLAMP
        0x0593_4424, // merging CPY
    ] {
        assert_eq!(movprfx::classify(&pre, &load(word, 4)), Ok(Compatible));
    }
    let brk = load(0xd420_0000, 4); // Outside this SVE consumer check.
    assert_eq!(movprfx::classify(&pre, &brk), Ok(Unverified));
    let mut out = [0xff; 8];
    assert_eq!(
        movprfx::encode_pair(&[pre, brk], &mut out),
        Err(Error::Unsupported)
    );
    assert_eq!(out, [0xff; 8]);
}

#[cfg(feature = "encode")]
#[test]
fn arm_constraints_still_exclude_disputed_combinations() {
    let plain = load(0x0420_bce4, 0);
    let predicated = load(0x0490_2ce4, 0);
    for prefix in [plain, predicated] {
        for word in [
            0x052e_8004, // REVD.Q with disjoint source
            0x052e_8084, // REVD.Q with aliased source
            0x0593_0424, // zeroing CPY, also spelled MOV
        ] {
            let consumer = load(word, 4);
            assert_eq!(
                movprfx::classify(&prefix, &consumer),
                Ok(Rejected(Follower))
            );
            let mut bytes = [0x5a; 8];
            assert_eq!(
                movprfx::encode_pair(&[prefix, consumer], &mut bytes),
                Err(Error::Context)
            );
            assert_eq!(bytes, [0x5a; 8]);
        }
        let merging = load(0x0593_4424, 4);
        assert_eq!(movprfx::classify(&prefix, &merging), Ok(Compatible));
    }

    let convert = load(0x650a_3c44, 4); // fcvtnt z4.b,{z2.s,z3.s}
    assert_eq!(movprfx::classify(&plain, &convert), Ok(Rejected(Follower)));
    assert_eq!(
        movprfx::classify(&load(0x0420_bce5, 0), &convert),
        Ok(Rejected(Destination))
    );
    assert_eq!(
        movprfx::classify(&predicated, &convert),
        Ok(Rejected(UnpredicatedRequired))
    );
    // All 512 FCVTNT encodings with a matching plain prefix. Both source
    // registers occupy slot 1. Disjoint sources still lack permission.
    for source in (0..32).step_by(2) {
        for dst in 0..32 {
            let prefix = load(0x0420_bce0 | dst, 0);
            let word = 0x650a_3c00 | source << 5 | dst;
            let consumer = load(word, 4);
            let reason = if dst == source || dst == source + 1 {
                SourceOverlap(1)
            } else {
                Follower
            };
            assert_eq!(movprfx::classify(&prefix, &consumer), Ok(Rejected(reason)));
            let mut out = [0xa5; 8];
            assert_eq!(
                movprfx::encode_pair(&[prefix, consumer], &mut out),
                Err(Error::Context)
            );
            assert_eq!(out, [0xa5; 8]);
            assert_eq!(encode(&consumer, 4, &mut out), Ok(4));
            assert_eq!(out[..4], word.to_le_bytes());
        }
    }
}

#[cfg(feature = "encode")]
#[test]
fn llvm23_destructive_forms_and_exclusions() {
    let plain = load(0x0420_bdc0, 0); // movprfx z0,z14
    for word in [
        0x4442_0020, // sdot z0.h,z1.b,z2.b
        0x4442_0420, // udot
        0x4422_0020, // sdot z0.h,z1.b,z2.b[0]
        0x4422_0420, // udot indexed
        0x64a2_e020, // fmmla z0.h,z1.h,z2.h
        0x64e2_e020, // bfmmla z0.h,z1.h,z2.h
        0x4485_d5a0, // sabal z0.s,z13.h,z5.h
        0x4485_dda0, // uabal z0.s,z13.h,z5.h
    ] {
        let i = load(word, 4);
        assert_eq!(movprfx::classify(&plain, &i), Ok(Compatible));
        assert_eq!(
            movprfx::classify(&load(0x0410_25c0, 0), &i),
            Ok(Rejected(UnpredicatedRequired))
        );
    }
    let subp = load(0x4410_a420, 4); // subp z0.b,p1/m,z0.b,z1.b
    assert_eq!(movprfx::classify(&plain, &subp), Ok(Compatible));
    assert_eq!(
        movprfx::classify(&load(0x0410_25c0, 0), &subp),
        Ok(Compatible)
    );
    assert_eq!(
        movprfx::classify(&load(0x0420_bdc2, 0), &load(0x4423_0042, 4)),
        Ok(Rejected(SourceOverlap(1)))
    );
    for word in [0x0422_7820, 0x4522_ac20, 0x4562_ac20] {
        assert_eq!(
            movprfx::classify(&plain, &load(word, 4)),
            Ok(Rejected(Follower))
        );
    }
}

#[cfg(feature = "asm")]
#[test]
fn typed_prepend_and_checked_emission() {
    use sve::{Element::S, movprfx::Prefix};
    let add = load(0x0480_0d04, 4);
    let mut pair = Prefix::Zero(S, 3).prepend(7, &add).unwrap();
    let expected = [0xe4, 0x2c, 0x90, 0x04, 0x04, 0x0d, 0x80, 0x04];
    let mut out = [0x55; 8];
    assert_eq!(
        movprfx::encode_pair(&pair, &mut out[..7]),
        Err(Error::Capacity(8))
    );
    assert_eq!(out, [0x55; 8]);
    assert_eq!(movprfx::encode_pair(&pair, &mut out), Ok(8));
    assert_eq!(out, expected);
    assert_eq!(Prefix::Merge(S, 1).prepend(7, &add), Err(Error::Context));
    assert_eq!(Prefix::Zero(S, 8).prepend(7, &add), Err(Error::Range));
    assert_eq!(Prefix::Unpredicated.prepend(32, &add), Err(Error::Operand));
    assert_eq!(
        Prefix::Unpredicated.prepend(7, &load(0x0593_0424, 4)),
        Err(Error::Context)
    );
    assert_eq!(
        Prefix::Unpredicated.prepend(7, &load(0x650a_3c44, 4)),
        Err(Error::Context)
    );

    pair[1].ip += 4;
    assert_eq!(movprfx::encode_pair(&pair, &mut out), Err(Error::Context));
    pair[1] = add;
    pair[1].profile = A64;
    assert_eq!(movprfx::encode_pair(&pair, &mut out), Err(Error::Profile));
    pair[1] = add;
    pair[1].operands[2] = sve::z(5).unwrap();
    assert_eq!(movprfx::encode_pair(&pair, &mut out), Err(Error::Operand));
    pair[1] = add;
    pair[1].operands[3] = sve::z(4).unwrap();
    assert_eq!(movprfx::encode_pair(&pair, &mut out), Err(Error::Context));
    assert_eq!(out, expected);
}
