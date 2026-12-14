//! LLVM MC 21.1.0 examples with independently stated operand and effect checks.
#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::{
    sve::{self, Address, Policy},
    *,
};
#[cfg(feature = "encode")]
use varcha_core::Operand::Imm;
use varcha_core::{
    Error, Instruction,
    Operand::{Mem, Reg},
    Profile, State,
};

const FULL: Profile = A64.with_options(SVE2);

fn one(bytes: &[u8]) -> Instruction<'_> {
    let (i, state) = decode(FULL, bytes, 0x1000, State::default(), true).unwrap();
    assert_eq!(state, State::default());
    assert!(i.available);
    assert_eq!(i.advance, 4);
    assert_eq!(i.bytes, bytes);
    assert_ne!(i.modifiers & SCALABLE, 0);
    assert_eq!(check_move(&i), Ok(()));
    #[cfg(feature = "encode")]
    {
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Capacity(4)));
        let mut out = [0; 4];
        assert_eq!(encode(&i, 0x2000, &mut out), Ok(4));
        assert_eq!(out, bytes);
    }
    i
}

#[test]
fn profiles_and_streaming() {
    let bytes = [0x5f, 4, 0xc3, 0x45];
    for profile in [
        A64,
        A64.with_options(SVE),
        A64.with_options(NO_FP),
        A64.with_options(NO_ASIMD),
    ] {
        let i = decode(profile, &bytes, 0, State::default(), true)
            .unwrap()
            .0;
        assert!(!i.available);
        assert_eq!(i.mnemonic, "saddlt");
        let meta = sve::info(&i).unwrap();
        assert_eq!(meta.options, SVE2);
        assert_eq!(meta.element_bits, [64, 32, 32, 0]);
        assert_eq!(meta.vector_written, 1 << 31);
        assert_eq!(meta.vector_read, 12);
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
    }
    for p in [
        A32.with_options(SVE),
        THUMB.with_options(SVE2),
        A64.with_options(SVE2 | NO_FP),
        A64.with_options(SVE2 | NO_ASIMD),
    ] {
        assert_eq!(check_profile(p), Err(Error::Profile));
    }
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
    assert_eq!(
        decode(FULL, &bytes, 2, State::default(), true),
        Err(Error::Alignment)
    );
    assert_eq!(
        decode(FULL, &bytes, 0, State { a: 1, b: 0 }, true),
        Err(Error::Context)
    );
    assert!(sve::z(32).is_err());
    assert!(sve::p(16).is_err());
    assert_eq!(sve::z_index(127), Some(31));
    assert_eq!(sve::z_index(128), None);
    assert_eq!(sve::p_index(143), Some(15));
    assert_eq!(sve::p_index(0), None);
    assert!(
        sve::info(
            &decode(A64, &[0x1f, 0x20, 3, 0xd5], 0, State::default(), true)
                .unwrap()
                .0
        )
        .is_none()
    );
}

#[test]
fn fexpa_streaming_requires_its_own_extension() {
    use sve::Element::*;
    assert_eq!(B.fexpa(), Err(Error::Operand));
    let streaming = A64.with_options(SME2).with_extensions(ext::SSVE_FEXPA);
    for (size, word) in [(H, 0x0460_b83fu32), (S, 0x04a0_b83f), (D, 0x04e0_b83f)] {
        let bytes = word.to_le_bytes();
        let op = size.fexpa().unwrap();
        let operands = [sve::z(31).unwrap(), sve::z(1).unwrap()];
        for (profile, available) in [
            (A64, false),
            (A64.with_options(SVE), true),
            (FULL, true),
            (A64.with_extensions(ext::SSVE_FEXPA), false),
            (
                A64.with_options(SME).with_extensions(ext::SSVE_FEXPA),
                false,
            ),
            (A64.with_options(SME2).with_extensions(ext::SME2P3), false),
            (streaming, true),
        ] {
            let i = decode(profile, &bytes, 0, State::default(), true)
                .unwrap()
                .0;
            assert_eq!(i.mnemonic, "fexpa");
            assert_eq!(i.available, available);
            assert_eq!(sve::Op::of(&i), Some(op));
            assert_eq!(i.operands(), operands);
            let info = sve::info(&i).unwrap();
            assert_eq!((info.options, info.extensions), (SVE, 0));
            assert_eq!(
                (info.streaming_options, info.streaming_extensions),
                (SME2, ext::SSVE_FEXPA)
            );
            assert_eq!((info.vector_read, info.vector_written), (2, 1 << 31));
            #[cfg(feature = "asm")]
            {
                let built = sve::assemble(profile, 0, op, &operands);
                if available {
                    let mut out = [0; 4];
                    assert_eq!(encode(&built.unwrap(), 0, &mut out), Ok(4));
                    assert_eq!(out, bytes);
                } else {
                    assert_eq!(built, Err(Error::Profile));
                    let mut out = [0xcc; 4];
                    let request = Instruction {
                        available: true,
                        ..i
                    };
                    assert_eq!(encode(&request, 0, &mut out), Err(Error::Profile));
                    assert_eq!(out, [0xcc; 4]);
                }
            }
        }
    }
    // The adjacent trigonometric selector still requires SVE.
    let bytes = 0x0460_b03fu32.to_le_bytes();
    let i = decode(streaming, &bytes, 0, State::default(), true)
        .unwrap()
        .0;
    assert_eq!(i.mnemonic, "ftssel");
    assert!(!i.available);
    assert_eq!(sve::info(&i).unwrap().streaming_options, 0);
}

#[test]
fn predicates_and_merging() {
    let whilelo = one(&[0x00, 0x1c, 0xa1, 0x25]);
    assert_eq!(whilelo.operands(), &[Reg(128), Reg(32), Reg(33)]);
    assert_eq!(whilelo.effects.written, NF | ZF | CF);
    assert_eq!(whilelo.effects.cleared, VF);
    let meta = sve::info(&whilelo).unwrap();
    assert_eq!(meta.gpr_read, 3);
    assert_eq!(meta.predicate_written, 1);
    let add = one(&[0x47, 0x15, 0x80, 4]);
    assert_eq!(add.operands(), &[Reg(103), Reg(133), Reg(103), Reg(106)]);
    let meta = sve::info(&add).unwrap();
    assert_eq!(meta.policy, Policy::Merge);
    assert_eq!(meta.predicate_read, 32);
    assert_eq!(meta.vector_read, 1 << 7 | 1 << 10);
    assert_eq!(meta.vector_written, 1 << 7);
    let pred = sve::info(&one(&[0x44, 0x61, 0x07, 0x25])).unwrap();
    assert_eq!(pred.predicate_read, 1 << 8 | 1 << 10 | 1 << 7);
    assert_eq!(pred.predicate_written, 1 << 4);
    assert_eq!(pred.policy, Policy::Zero);
    let test = one(&[0x60, 0xf0, 0x50, 0x25]);
    assert_eq!((test.effects.writes, test.effects.reads), (0, 3));
    assert_eq!(sve::info(&test).unwrap().predicate_read, 1 << 12 | 1 << 3);
    let reduction = one(&[0x20, 0x30, 0x80, 4]);
    assert_eq!(simd::effects(&reduction), None);
    let r = sve::info(&reduction).unwrap();
    assert_eq!((r.vector_read, r.vector_written), (2, 1));
    assert_eq!(r.element_bits, [64, 0, 32, 0]);
    let narrow = sve::info(&one(&[0x23, 0x25, 0x30, 0x45])).unwrap();
    assert_eq!(narrow.vector_read, 1 << 3 | 1 << 9);
    assert_eq!(narrow.element_bits, [16, 32, 0, 0]);
    let shifted = one(&[0x41, 0xe0, 0x78, 0x25]);
    assert_eq!(sve::info(&shifted).unwrap().immediate_shift, 8);
    assert_eq!(shifted.operands[1], varcha_core::Operand::Signed(2));
}

#[test]
fn scalable_addresses() {
    let load = one(&[0xff, 0xbf, 0x88, 0xa4]);
    assert_eq!(load.mnemonic, "ld1sw");
    let Mem(m) = load.operands[2] else { panic!() };
    assert_eq!((m.base, m.width, m.displacement), (SP, 32, -8));
    let meta = sve::info(&load).unwrap();
    assert_eq!(meta.address, Address::Scaled);
    assert_eq!(meta.gpr_read, 1 << 31);
    assert_eq!(meta.element_bits, [64, 0, 0, 0]);
    assert_eq!(meta.footprint(512), Some(32));
    assert_eq!(meta.byte_offset(512, m.displacement), Some(-256));
    assert_eq!(meta.byte_offset(2048, i64::MAX), None);
    for vl in [0, 64, 129, 2176] {
        assert_eq!(meta.footprint(vl), None)
    }
    let group = one(&[0x3e, 0xf1, 0xf8, 0xe4]);
    let meta = sve::info(&group).unwrap();
    assert_eq!(meta.registers, 4);
    assert_eq!(meta.vector_read, 0xc000_0003);
    assert_eq!(meta.predicate_read, 16);
    assert_eq!(meta.footprint(128), Some(64));
    let Mem(m) = group.operands[3] else { panic!() };
    assert_eq!(m.displacement, -32);
    assert_eq!(meta.byte_offset(128, m.displacement), Some(-512));
    assert_eq!(group.effects.writes, 8);
    let whole = one(&[0xef, 3, 0xa0, 0x85]);
    let meta = sve::info(&whole).unwrap();
    assert_eq!(meta.predicate_written, 1 << 15);
    assert_eq!(meta.footprint(256), Some(4));
    let Mem(m) = whole.operands[1] else { panic!() };
    assert_eq!(meta.byte_offset(256, m.displacement), Some(-1024));
    let first = one(&[0x9f, 0x7d, 0x62, 0xa5]);
    assert_eq!(first.modifiers, SCALABLE | INDEXED);
    let meta = sve::info(&first).unwrap();
    assert!(meta.ffr_read && meta.ffr_written && meta.first_fault);
    assert_eq!(meta.gpr_read, 1 << 12 | 1 << 2);
    assert_eq!(meta.address, Address::Scalar);
    assert_eq!(meta.byte_offset(128, 0), None);
    assert_eq!(meta.vector_written, meta.vector_read);
    let nf = sve::info(&one(&[0xe1, 0xaf, 0x50, 0xa4])).unwrap();
    assert!(nf.ffr_read && nf.ffr_written && !nf.first_fault);
    let set = sve::info(&one(&[0, 0x90, 0x2c, 0x25])).unwrap();
    assert!(!set.ffr_read && set.ffr_written);
    let read = sve::info(&one(&[0xe1, 0xf1, 0x58, 0x25])).unwrap();
    assert!(read.ffr_read && !read.ffr_written);
    assert_eq!(read.predicate_read, 1 << 15);
}

#[cfg(feature = "asm")]
#[test]
fn typed_forms() {
    use sve::{Element::*, assemble, p, z};
    let add = assemble(
        FULL,
        0,
        S.add_merge(),
        &[z(7).unwrap(), p(5).unwrap(), z(7).unwrap(), z(10).unwrap()],
    )
    .unwrap();
    assert_eq!(add.operands, one(&[0x47, 0x15, 0x80, 4]).operands);
    let mut out = [0; 4];
    for (op, bytes) in [
        (S.whilelo(true), [0, 0x1c, 0xa1, 0x25]),
        (S.ptrue(), [0x8f, 0xe1, 0x98, 0x25]),
        (D.saddl(true), [0x5f, 4, 0xc3, 0x45]),
        (S.increment(), [0xc3, 0xe3, 0xbf, 4]),
        (S.sel(), [0x80, 0xdc, 0xa0, 5]),
    ] {
        let i = one(&bytes);
        let built = assemble(FULL, 0, op, i.operands()).unwrap();
        assert_eq!(sve::Op::of(&built), Some(op));
        assert_eq!(encode(&built, 0, &mut out), Ok(4));
        assert_eq!(out, bytes);
    }
    let mem = varcha_core::Memory {
        base: SP,
        width: 32,
        displacement: -1,
        ..Default::default()
    };
    let load = assemble(
        FULL,
        0,
        S.contiguous(false, false),
        &[z(0).unwrap(), p(7).unwrap(), Mem(mem)],
    )
    .unwrap();
    assert_eq!(load.mnemonic, "ld1w");
    assert_eq!(encode(&load, 0, &mut out), Ok(4));
    assert_eq!(out, 0xa54f_bfe0u32.to_le_bytes());
    assert_eq!(
        assemble(A64, 0, S.ptrue(), &[p(0).unwrap(), Imm(31)]),
        Err(Error::Profile)
    );
    assert!(assemble(FULL, 0, S.ptrue(), &[p(0).unwrap(), Imm(32)]).is_err());
    assert!(assemble(FULL, 0, S.count(), &[Reg(32), Imm(31), Imm(0)]).is_err());
}

#[cfg(feature = "encode")]
#[test]
fn edits_are_checked_before_writes() {
    let mut out = [0xaa; 4];
    let mut add = one(&[0x47, 0x15, 0x80, 4]);
    add.operands[0] = Reg(98);
    assert_eq!(encode(&add, 0, &mut out), Err(Error::Operand));
    add.operands[2] = Reg(98);
    add.operands[1] = Reg(136);
    assert!(encode(&add, 0, &mut out).is_err());
    add.operands[1] = Reg(5);
    assert_eq!(encode(&add, 0, &mut out), Err(Error::Operand));
    add.operands[1] = Reg(133);
    let mut group = one(&[0x3e, 0xf1, 0xf8, 0xe4]);
    let Mem(mut m) = group.operands[3] else {
        panic!()
    };
    for (d, e) in [
        (31, Error::Alignment),
        (-36, Error::Range),
        (32, Error::Range),
    ] {
        m.displacement = d;
        group.operands[3] = Mem(m);
        assert_eq!(encode(&group, 0, &mut out), Err(e));
    }
    let mut rot = one(&[0x43, 0x3c, 0xc1, 0x44]);
    rot.operands[3] = Imm(45);
    assert!(encode(&rot, 0, &mut out).is_err());
    let mut shift = one(&[4, 0x9c, 0x80, 4]);
    assert_eq!(shift.operands[3], Imm(64));
    for n in [0, 65, u64::MAX] {
        shift.operands[3] = Imm(n);
        assert_eq!(encode(&shift, 0, &mut out), Err(Error::Range));
    }
    assert_eq!(out, [0xaa; 4]);
    assert_eq!(encode(&add, 0, &mut out), Ok(4));
    assert_eq!(out, [0x42, 0x15, 0x80, 4]);
    shift.operands[3] = Imm(1);
    assert_eq!(encode(&shift, 0, &mut out), Ok(4));
    assert_eq!(out, [0xe4, 0x9f, 0xc0, 4]);
}

#[cfg(feature = "format")]
#[test]
fn alias_and_operand_links() {
    use varcha_core::printing::{Options, Printer, Role};
    for (no_aliases, expected, slots) in [
        (false, "mov z0.s, p7/m, z4.s", &[0, 1, 2][..]),
        (true, "sel z0.s, p7, z4.s, z0.s", &[0, 1, 2, 3][..]),
    ] {
        let mut text = String::new();
        let mut parts = vec![];
        let options = Options {
            no_aliases,
            ..Default::default()
        };
        render(
            &one(&[0x80, 0xdc, 0xa0, 5]),
            &mut Printer::new(&mut text, options, None, Some(&mut |part| parts.push(part))),
        )
        .unwrap();
        assert_eq!(text, expected);
        let regs = parts
            .iter()
            .filter(|part| part.role == Role::Register)
            .map(|part| part.operand.unwrap())
            .collect::<Vec<_>>();
        assert_eq!(regs, slots);
    }
}
