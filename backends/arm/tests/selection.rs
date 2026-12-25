#![cfg(feature = "asm")]
use varcha_arm::{A64, HBC, branch64, condition, encode, integer, select};
use varcha_core::{
    Error,
    Operand::{Imm, Reg, Target},
    Profile, Target as Arch,
};

#[test]
fn scalar_mnemonics_and_short_operands() {
    for (name, args, word) in [
        ("AdD", &[Reg(32), Reg(33), Reg(34)][..], 0x8b02_0020u32),
        ("adds", &[Reg(0), Reg(1), Reg(2)], 0x2b02_0020),
        ("sub", &[Reg(64), Reg(64), Imm(4096)], 0xd140_07ff),
        ("subs", &[Reg(1), Reg(2), Imm(4095)], 0x713f_fc41),
        ("cmp", &[Reg(0), Reg(1)], 0x6b01_001f),
        ("CMP", &[Reg(32), Imm(0x1000)], 0xf140_041f),
        ("ret", &[], 0xd65f_03c0),
        ("RET", &[Reg(33)], 0xd65f_0020),
        ("nop", &[], 0xd503_201f),
        ("ADR", &[Reg(33), Target(0x2004)], 0x1000_0021),
        ("tbz", &[Reg(33), Imm(0), Target(0x2008)], 0x3600_0041),
        ("tbnz", &[Reg(33), Imm(32), Target(0x2008)], 0xb700_0041),
        ("B", &[Target(0x1ffc)], 0x17ff_ffff),
    ] {
        let i = select(A64, 0x2000, name, args, None)
            .unwrap_or_else(|e| panic!("{name} {args:?} {e:?}"));
        assert!(i.available && i.bytes.is_empty());
        assert_eq!(i.ip, 0x2000);
        let mut bytes = [0; 4];
        assert_eq!(encode(&i, i.ip, &mut bytes), Ok(4));
        assert_eq!(bytes, word.to_le_bytes(), "{name} {args:?}");
    }
}

#[test]
fn no_silent_alias_or_truncation() {
    for op in ["add", "adds", "sub", "subs"] {
        let tuple = [Reg(0), Reg(1), Reg(2), Imm(0), Imm(1)];
        assert_eq!(select(A64, 0, op, &tuple, None), Err(Error::Context));
        let options = integer::forms()
            .filter(|f| f.mnemonic() == op && f.assemble(A64, 0, &tuple, None).is_ok())
            .count();
        assert_eq!(options, 2);
        for bad in [4097, 0x1000000, 1 << 32, u64::MAX] {
            assert_eq!(
                select(A64, 0, op, &[Reg(0), Reg(1), Imm(bad)], None),
                Err(Error::Range)
            );
        }
        assert_eq!(
            select(A64, 0, op, &[Reg(32), Reg(1), Reg(2)], None),
            Err(Error::Operand)
        );
        assert_eq!(
            select(A64, 0, op, &[Reg(32), Reg(33), Reg(34)], Some(0)),
            Err(Error::Operand)
        );
    }
    assert_eq!(
        select(A64, 0, "tbz", &[Reg(1), Imm(32), Target(0)], None),
        Err(Error::Range)
    );
    assert_eq!(
        select(A64, 0, "tbnz", &[Reg(32), Imm(64), Target(0)], None),
        Err(Error::Range)
    );
    assert_eq!(
        select(A64, 0, "b", &[Target(2)], None),
        Err(Error::Alignment)
    );
    assert_eq!(
        select(A64, 0, "b", &[Target(1 << 27)], None),
        Err(Error::Range)
    );
    assert_eq!(
        select(A64, 0, "BC", &[Target(0)], Some(0)),
        Err(Error::Profile)
    );
    assert_eq!(
        select(A64, 0, "B", &[Target(0)], Some(16)),
        Err(Error::Operand)
    );
    assert_eq!(select(A64, 0, "B", &[Imm(0)], None), Err(Error::Operand));
    assert_eq!(select(A64, 0, "nop", &[Reg(0)], None), Err(Error::Operand));
    assert_eq!(select(A64, 0, "nop\0", &[], None), Err(Error::Unsupported));
    assert_eq!(select(A64, 0, "", &[], None), Err(Error::Unsupported));
    assert_eq!(select(A64, 2, "nop", &[], None), Err(Error::Alignment));
    assert_eq!(
        select(Profile::new(Arch::X86, 64), 0, "nop", &[], None),
        Err(Error::Unsupported)
    );
    let hinted = select(A64.with_options(HBC), 0, "bc", &[Target(4)], Some(3)).unwrap();
    assert_eq!(condition(&hinted), Some(3));
}

#[test]
fn scalar_fp_mnemonics_and_dependencies() {
    use varcha_arm::{FP16, FPRCVT, FpView::*, simd, simd::scalar};
    let p = A64.with_options(FP16 | FPRCVT);
    let s = |n| simd::reg(S, n).unwrap();
    let d = |n| simd::reg(D, n).unwrap();
    let h = |n| simd::reg(H, n).unwrap();
    let hi = simd::reg(V2D, 4).unwrap();
    let imm = scalar::constant(D, 0.125).unwrap();
    for (name, args, cc, word) in [
        ("Fmov", &[d(31), imm][..], None, 0x1e68_101fu32),
        ("fmov", &[hi, Reg(38), Imm(1)], None, 0x9eaf_00c4),
        ("fmadd", &[d(0), d(1), d(2), d(3)], None, 0x1f42_0c20),
        ("fadd", &[h(2), h(3), h(4)], None, 0x1ee4_2862),
        ("fcmp", &[s(3), Imm(0)], None, 0x1e20_2068),
        ("Fccmp", &[d(1), d(2), Imm(10)], Some(0), 0x1e62_042a),
        ("FCCMPE", &[h(5), h(7), Imm(5)], Some(1), 0x1ee7_14b5),
        ("FCSEL", &[s(3), s(5), s(7)], Some(15), 0x1e27_fca3),
        ("fcvt", &[d(1), h(2)], None, 0x1ee2_c041),
        ("fcvtzs", &[Reg(36), d(1), Imm(12)], None, 0x9e58_d024),
        ("Scvtf", &[d(4), Reg(41)], None, 0x9e62_0124),
        ("fcvtns", &[s(31), h(2)], None, 0x1eea_005f),
    ] {
        let i = select(p, 0x104, name, args, cc).unwrap();
        assert_eq!(Ok(i), scalar::assemble(p, 0x104, name, args, cc));
        assert!(i.available && i.bytes.is_empty());
        assert_eq!((i.ip, condition(&i)), (0x104, cc));
        let mut bytes = [0; 4];
        assert_eq!(encode(&i, i.ip, &mut bytes), Ok(4));
        assert_eq!(bytes, word.to_le_bytes(), "{name}");
        if i.mnemonic == "fcsel" {
            assert_eq!(i.effects.reads, 2);
            assert_eq!(simd::effects(&i).unwrap().vector_read, 1 << 5);
        } else if i.mnemonic == "fccmp" {
            let failed = scalar::info_with_nzcv(&i, 0).unwrap().effects;
            assert_eq!((failed.reads, failed.set, failed.cleared), (0, 10, 5));
            assert_eq!(scalar::status_with_nzcv(&i, 0).unwrap().fpsr_may_set, 0);
        }
    }
}

#[test]
fn scalar_fp_errors_and_unknown_names() {
    use varcha_arm::{FpView::*, NO_FP, simd};
    let s = simd::reg(S, 1).unwrap();
    let d = simd::reg(D, 2).unwrap();
    let h = simd::reg(H, 3).unwrap();
    for p in [A64, A64.with_options(NO_FP)] {
        for name in ["", "f", "fcvtx", "fmov\0", "unknown"] {
            for args in [&[][..], &[s], &[s, d]] {
                assert_eq!(select(p, 0, name, args, None), Err(Error::Unsupported));
            }
        }
        assert!(select(p, 0, "add", &[Reg(0), Reg(1), Reg(2)], None).is_ok());
    }
    for (name, args, cc, error) in [
        ("fadd", &[h, h, h][..], None, Error::Profile),
        ("fcvtns", &[s, h], None, Error::Profile),
        ("fcvt", &[s, s], None, Error::Operand),
        ("fmov", &[s], None, Error::Operand),
        ("fmov", &[s, s], Some(0), Error::Operand),
        ("fcsel", &[s, s, d], Some(14), Error::Operand),
        ("fcsel", &[s, s, s], None, Error::Operand),
        ("fccmp", &[d, d, Imm(16)], Some(0), Error::Range),
        ("fcvtzu", &[Reg(0), s, Imm(33)], None, Error::Range),
    ] {
        assert_eq!(select(A64, 0, name, args, cc), Err(error), "{name}");
    }
    assert_eq!(
        select(A64.with_options(NO_FP), 0, "fmov", &[s, s], None),
        Err(Error::Profile)
    );
}

#[test]
fn all_canonical_branch_operands() {
    let mut cases = 0;
    for form in branch64::forms() {
        let i = form.example().unwrap();
        let selected = select(
            i.profile,
            i.ip,
            form.mnemonic(),
            i.operands(),
            condition(&i),
        )
        .unwrap();
        assert_eq!(selected, i);
        cases += 1;
    }
    assert_eq!(cases, 51);
}
