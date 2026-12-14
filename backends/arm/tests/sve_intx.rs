//! LLVM 23.1.5 examples and independent operand, role and availability checks.
use std::collections::BTreeSet;
use varcha_arm::{
    sve::{
        self,
        intx::{self, Integer},
    },
    *,
};
#[cfg(feature = "encode")]
use varcha_core::Error;
use varcha_core::{
    Instruction,
    Operand::{Imm, Reg},
    Profile, State,
};

const FULL: Profile = A64
    .with_options(SVE2 | I8MM)
    .with_extensions(ext::SVE2P3 | ext::SVE_PMULL128 | ext::SVE_BITPERM);
fn one(bytes: &[u8; 4]) -> Instruction<'_> {
    let (i, state) = decode(FULL, bytes, 0, State::default(), true).unwrap();
    assert!(i.available);
    assert_eq!(i.modifiers, SCALABLE);
    assert_eq!(state, State::default());
    assert_eq!(i.effects.written, 0);
    assert_eq!(i.effects.cleared, 0);
    assert_eq!(i.effects.writes, 1);
    i
}

#[test]
fn catalog() {
    let mut keys = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut indexed = 0;
    for op in intx::forms() {
        let i = op.example().unwrap();
        let m = sve::info(&i).unwrap();
        assert_eq!(Integer::of(&i), Some(op));
        assert_eq!(
            Integer::named(
                &i.mnemonic.to_ascii_uppercase(),
                m.element_bits[0],
                m.element_bits[1],
                op.indexed()
            ),
            Some(op)
        );
        assert!(i.available && i.bytes.is_empty());
        assert_eq!(i.advance, 4);
        assert!(keys.insert(op.code()));
        names.insert(i.mnemonic);
        indexed += usize::from(op.indexed());
        let bytes = op.code().to_le_bytes();
        let profiles = [
            (A64, false),
            (i.profile, true),
            (A64.with_extensions(m.extensions), false),
            (A64.with_options(m.options), m.extensions == 0),
            (
                A64.with_options(m.streaming_options)
                    .with_extensions(m.streaming_extensions),
                m.streaming_options != 0,
            ),
            (FULL, true),
        ];
        for (profile, expected) in profiles {
            let item = decode(profile, &bytes, 0, State::default(), true)
                .unwrap()
                .0;
            assert_eq!(item.available, expected, "{} {profile:?}", i.mnemonic);
            assert_eq!(sve::info(&item), Some(m));
            assert_eq!(item.operands(), i.operands());
            #[cfg(feature = "encode")]
            assert_eq!(
                encode(&item, 4, &mut []),
                Err(if expected {
                    Error::Capacity(4)
                } else {
                    Error::Profile
                })
            );
        }
        #[cfg(feature = "asm")]
        {
            // Recover each template's immediate arguments without relying on
            // any per-opcode tables. A shift of zero is a valid left shift.
            let mut args = intx::Arguments::default();
            if i.operands[2] == Reg(96) && !matches!(i.mnemonic, "cadd" | "sqcadd") {
                args.zm = Some(0);
            }
            if op.indexed() {
                args.index = Some(0);
            }
            let index_or_count = match i.operands[2] {
                Imm(2) => Some(2),
                _ if op.indexed() => Some(3),
                _ => None,
            };
            for (at, value) in i.operands().iter().enumerate() {
                if Some(at) == index_or_count {
                    continue;
                }
                if let Imm(v) = value {
                    if matches!(
                        i.mnemonic,
                        "cdot" | "cmla" | "sqrdcmlah" | "cadd" | "sqcadd"
                    ) {
                        args.rotation = Some(*v as u16)
                    } else {
                        args.shift = Some(*v as u8)
                    }
                }
            }
            let fresh = op
                .build(i.profile, 0, args)
                .unwrap_or_else(|e| panic!("{i:?} {args:?} {e:?}"));
            assert_eq!(fresh, i);
            let mut out = [0; 4];
            assert_eq!(encode(&fresh, 4, &mut out), Ok(4));
            assert_eq!(out, bytes);
        }
    }
    assert_eq!((keys.len(), names.len(), indexed), (441, 130, 73));
    assert_eq!(Integer::from_code(0x44a0_0001), None);
    assert_eq!(Integer::from_code(0x4420_fc00), None);
    assert_eq!(Integer::named("smmla", 32, 8, true), None);
    assert_eq!(Integer::named("sdot", 32, 32, true), None);
}

#[test]
fn indexed_fields_and_rotations() {
    let i = one(&[0xfe, 0x2f, 0xbf, 0x44]);
    assert_eq!(i.mnemonic, "sqdmlalt");
    assert_eq!(i.operands(), [Reg(126), Reg(127), Reg(103), Imm(7)]);
    let m = sve::info(&i).unwrap();
    assert_eq!(m.element_bits, [32, 16, 16, 0]);
    assert_eq!(i.effects.reads, 7);
    assert_eq!((m.vector_read, m.vector_written), (0xc0000080, 1 << 30));
    let i = one(&[0x20, 0xc8, 0xff, 0x44]);
    assert_eq!(i.mnemonic, "smullb");
    assert_eq!(i.operands(), [Reg(96), Reg(97), Reg(111), Imm(3)]);
    let m = sve::info(&i).unwrap();
    assert_eq!(m.element_bits, [64, 32, 32, 0]);
    assert_eq!((m.vector_read, m.vector_written), (0x8002, 1));
    assert_eq!(i.effects.reads, 6);
    let i = one(&[0xe3, 0x7f, 0xbf, 0x44]);
    assert_eq!(i.mnemonic, "sqrdcmlah");
    assert_eq!(
        i.operands(),
        [Reg(99), Reg(127), Reg(103), Imm(3), Imm(270)]
    );
    assert_eq!(sve::info(&i).unwrap().vector_read, 0x80000088);
    let i = one(&[0xe3, 0xdf, 0x00, 0x45]);
    assert_eq!(i.mnemonic, "cadd");
    assert_eq!(i.operands(), [Reg(99), Reg(99), Reg(127), Imm(270)]);
    assert_eq!(
        (i.effects.reads, sve::info(&i).unwrap().vector_read),
        (6, 0x80000008)
    );
}

#[test]
fn narrowed_pairs() {
    let i = one(&[0xc0, 0x2b, 0xa8, 0x45]);
    assert_eq!(i.mnemonic, "sqrshrn");
    assert_eq!(i.operands(), [Reg(96), Reg(126), Imm(2), Imm(8)]);
    let m = sve::info(&i).unwrap();
    assert_eq!(
        (i.effects.reads, m.vector_read, m.vector_written),
        (2, 0xc0000000, 1)
    );
    assert_eq!(m.element_bits, [8, 16, 0, 0]);
    assert_eq!(m.extensions, ext::SVE2P3);
    let i = one(&[0xdf, 0x23, 0xbf, 0x45]);
    assert_eq!(i.mnemonic, "sqshrun");
    let m = sve::info(&i).unwrap();
    assert_eq!(i.operands(), [Reg(127), Reg(126), Imm(2), Imm(1)]);
    assert_eq!((m.vector_read, m.vector_written), (0xc0000000, 0x80000000));
    let i = one(&[0x04, 0x40, 0x31, 0x45]);
    let m = sve::info(&i).unwrap();
    assert_eq!(i.mnemonic, "sqcvtn");
    assert_eq!(i.operands(), [Reg(100), Reg(96), Imm(2)]);
    assert_eq!((m.vector_read, m.vector_written), (3, 16));
    assert_eq!(
        (m.extensions, m.streaming_options, m.streaming_extensions),
        (ext::SVE2P1, SME2, 0)
    );
    // Reserved bit 5, invalid size for paired shift, invalid hybrid
    // widening multiply or reserved size for the bit-polynomial product.
    for w in [
        0x4531_4020u32,
        0x45a8_2820,
        0x45a0_0000,
        0x4420_8000,
        0x4580_6800,
        0x4400_d400,
        0x4502_d800,
    ] {
        assert!(
            decode(FULL, &w.to_le_bytes(), 0, State::default(), true).is_err(),
            "{w:08x}"
        );
    }
}

#[test]
fn gates() {
    let enabled = |p, w: u32| {
        decode(p, &w.to_le_bytes(), 0, State::default(), true)
            .unwrap()
            .0
            .available
    };
    let p = A64.with_options(SVE2);
    let s = A64.with_options(SME2);
    let a = A64.with_options(SME);
    assert!(enabled(p.with_extensions(ext::SVE2P2), 0x449f_c840));
    assert!(!enabled(p.with_extensions(ext::SVE2P2), 0x447f_0020));
    assert!(enabled(s.with_extensions(ext::SME2P3), 0x447f_0020));
    assert!(enabled(s.with_extensions(ext::SME2P3), 0x44c2_d425));
    assert!(!enabled(a, 0x449f_c840));
    assert!(enabled(s, 0x449f_c840));
    assert!(!enabled(a, 0x44a9_1847));
    assert!(enabled(A64.with_options(SME | I8MM), 0x44a9_1847));
    assert!(!enabled(A64.with_options(SME | I8MM), 0x4582_9bf5));
    assert!(enabled(A64.with_options(SVE | I8MM), 0x4582_9bf5));
    assert!(!enabled(A64.with_options(SVE2 | PMULL), 0x4502_6801));
    assert!(enabled(p.with_extensions(ext::SVE_PMULL128), 0x4502_6801));
    assert!(!enabled(p.with_extensions(ext::SVE_AES), 0x4502_6801));
    assert!(!enabled(s.with_extensions(ext::SSVE_AES), 0x4502_6801));
    assert!(enabled(
        s.with_extensions(ext::SSVE_AES | ext::SVE_PMULL128),
        0x4502_6801
    ));
    assert!(!enabled(p, 0x45c3_b03f));
    assert!(enabled(p.with_extensions(ext::SSVE_BITPERM), 0x45c3_b03f));
    assert!(enabled(s.with_extensions(ext::SSVE_BITPERM), 0x45c3_b03f));
    assert!(!enabled(s.with_extensions(ext::SVE_BITPERM), 0x45c3_b03f));
    let m = sve::info(&one(&[0x01, 0x68, 0x02, 0x45])).unwrap();
    assert_eq!(m.element_bits, [128, 64, 64, 0]);
    assert_eq!((m.vector_read, m.vector_written), (5, 2));
    let m = sve::info(&one(&[0xf5, 0x9b, 0x82, 0x45])).unwrap();
    assert_eq!(m.element_bits, [32, 8, 8, 0]);
    assert_eq!((m.vector_read, m.vector_written), (0x80200004, 1 << 21));
}

#[cfg(feature = "asm")]
#[test]
fn edits() {
    let f = Integer::named("smlalb", 64, 32, true).unwrap();
    let mut args = intx::Arguments {
        zd: 14,
        zn: 17,
        zm: Some(15),
        index: Some(3),
        ..Default::default()
    };
    let mut i = f.build(FULL, 0, args).unwrap();
    let mut out = [0; 4];
    assert_eq!(encode(&i, 0x1000, &mut out), Ok(4));
    assert_eq!(out, [0x2e, 0x8a, 0xff, 0x44]);
    assert_eq!(f.build(A64, 0, args), Err(Error::Profile));
    args.index = Some(4);
    assert_eq!(f.build(FULL, 0, args), Err(Error::Range));
    args.index = None;
    assert_eq!(f.build(FULL, 0, args), Err(Error::Operand));
    args.index = Some(2);
    args.zm = Some(16);
    assert_eq!(f.build(FULL, 0, args), Err(Error::Range));
    i.operands[3] = Imm(u64::MAX);
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Range));
    i.operands[3] = Imm(2);
    assert_eq!(encode(&i, 0, &mut out), Ok(4));
    assert_eq!(out, [0x2e, 0x82, 0xff, 0x44]);
    let mut i = one(&[0xe3, 0x7f, 0xbf, 0x44]);
    i.operands[3] = Imm(4);
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Range));
    i.operands[3] = Imm(2);
    i.operands[4] = Imm(45);
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
    let mut i = one(&[0xe3, 0xdf, 0x00, 0x45]);
    i.operands[1] = Reg(96);
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
    i.operands[1] = i.operands[0];
    i.operands[3] = Imm(180);
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
    let mut i = one(&[0xc0, 0x2b, 0xa8, 0x45]);
    i.operands[1] = Reg(127);
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
    i.operands[1] = Reg(98);
    i.operands[2] = Imm(1);
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
    i.operands[2] = Imm(2);
    for shift in [0, 9, u64::MAX] {
        i.operands[3] = Imm(shift);
        assert!(encode(&i, 0, &mut out).is_err());
    }
    assert_eq!(out, [0x2e, 0x82, 0xff, 0x44]);
    i.operands[3] = Imm(8);
    assert_eq!(encode(&i, 0, &mut out), Ok(4));
    assert_eq!(out, [0x40, 0x28, 0xa8, 0x45]);
}

#[cfg(feature = "format")]
#[test]
fn semantic_indices() {
    use varcha_core::printing::{Options, Printer, Role};
    for (bytes, expected) in [
        (
            [0xe3, 0x7f, 0xbf, 0x44],
            "sqrdcmlah z3.h, z31.h, z7.h[3], #270",
        ),
        ([0xc0, 0x2b, 0xa8, 0x45], "sqrshrn z0.b, {z30.h, z31.h}, #8"),
    ] {
        let mut output = String::new();
        let mut fields = Vec::new();
        let mut sink = |t: varcha_core::printing::Part| {
            if matches!(t.role, Role::Register | Role::Immediate) {
                fields.push(t.operand.unwrap())
            }
        };
        render(
            &one(&bytes),
            &mut Printer::new(&mut output, Options::default(), None, Some(&mut sink)),
        )
        .unwrap();
        assert_eq!(output, expected);
        if expected.starts_with("sqrd") {
            assert_eq!(fields, [0, 1, 2, 3, 4]);
        } else {
            assert_eq!(fields, [0, 1, 1, 3]);
        }
    }
}
