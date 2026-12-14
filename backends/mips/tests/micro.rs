use varcha_core::{Error, Flow, Operand::*, State};
use varcha_mips::*;

#[test]
fn length_profile_and_incomplete_input() {
    let p = MIPS32.with_options(MICROMIPS);
    let st = State::default();
    for (bytes, needed) in [
        (&[][..], 2),
        (&[0x64], 1),
        (&[0x64, 0x30], 2),
        (&[0x64, 0x30, 0xf4], 1),
    ] {
        assert_eq!(
            decode(p, bytes, 2, st, false).unwrap_err(),
            Error::NeedMore(needed)
        );
        assert_eq!(decode(p, bytes, 2, st, true).unwrap_err(), Error::Truncated);
    }
    let bytes = [0x64, 0x30, 0xf4, 0xff];
    assert_eq!(
        decode(p, &bytes, 1, st, true).unwrap_err(),
        Error::Alignment
    );
    for other in [MIPS16, FP64 | NO_FPU] {
        assert_eq!(
            decode(MIPS32.with_options(MICROMIPS | other), &bytes, 0, st, true).unwrap_err(),
            Error::Profile
        );
    }
    assert_eq!(fpr(p, 0, 32), Ok(32));
    assert_eq!(
        decode(p, &[0x01, 0x84], 0, st, true).unwrap_err(),
        Error::Unsupported
    );
    // Invalid INS field with msb below lsb, and JALR source equal to link destination.
    for bad in [[0x64, 0, 0x4c, 0], [0x63, 0, 0x3c, 0x0f]] {
        assert_eq!(decode(p, &bad, 0, st, true).unwrap_err(), Error::Invalid)
    }
    let i = decode(p, &bytes, 2, st, true).unwrap().0;
    assert_eq!(i.operands(), &[Reg(3), Reg(4), Signed(-12)]);
    assert_eq!((i.effects.reads, i.effects.writes), (2, 1));
    let s = decode(p, &[0xd8, 5, 0x64, 0x30], 0, st, true).unwrap().0;
    assert_eq!(s.bytes, [0xd8, 5]);
    assert_eq!(s.operands(), &[Reg(3), Reg(4), Reg(5)]);
}

#[test]
fn documented_call_register_slots() {
    // Volume II-B, JALR16 and JALRC16. LLVM lacks these short spellings.
    for rs in 0u16..32 {
        for (opts, word, name) in [
            (0, 0x45c0 | rs, "jalr16"),
            (R6, 0x440b | rs << 5, "jalrc16"),
        ] {
            let bytes = word.to_le_bytes();
            let p = MIPS32.with_options(MICROMIPS | opts);
            let (i, state) = decode(p, &bytes, 0, State::default(), true).unwrap();
            assert_eq!(i.mnemonic, name);
            assert_eq!(i.operands(), &[Reg(rs)]);
            assert_eq!(i.flow, Flow::Call);
            assert_eq!(i.effects.reads, 1);
            assert_eq!(
                i.modifiers,
                LINK | if opts == 0 { DELAYED | SLOT32 } else { COMPACT }
            );
            assert_eq!(state == State::default(), opts == R6);
        }
    }
}

#[test]
fn multiple_transfers_and_atomic_offsets() {
    let p = MIPS32.with_options(MICROMIPS);
    let (_, state) = decode(p, &[6, 0xcc], 0, State::default(), true).unwrap();
    for data in [[0x14, 0x45], [0x54, 0x45]] {
        assert!(decode(p, &data, 2, State::default(), true).is_ok());
        assert_eq!(
            decode(p, &data, 2, state, true).unwrap_err(),
            Error::Context
        );
    }
    // Volume II-B 6.05 p. 476 explicitly lists LLD in the R6 change
    // from signed 12-bit to signed 9-bit atomic displacements.
    for high in [0x31, 0xb1, 0x71, 0xf1] {
        for (revision, offset) in [(0, 256), (R6, -256)] {
            let profile = MIPS64.with_options(MICROMIPS | revision);
            let data = [0x64, 0x60, 0, high];
            let (i, _) = decode(profile, &data, 0, State::default(), true).unwrap();
            let Mem(m) = i.operands[1] else { panic!() };
            assert_eq!(m.displacement, offset);
            assert_ne!(i.modifiers & RESERVATION, 0);
            assert_eq!(i.effects.writes, if high >= 0x80 { 3 } else { 1 });
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 4];
                assert_eq!(encode(&i, 0, &mut out), Ok(4));
                assert_eq!(out, data);
            }
        }
    }
}

#[cfg(feature = "encode")]
#[test]
fn all_delay_group_sizes_and_width_checks() {
    let p = MIPS32.with_options(MICROMIPS);
    let short = &[0xd8, 5][..];
    let long = &[0x64, 0x30, 0xf4, 0xff][..];
    for (branch, good, bad) in [
        (&[0xe3, 0x45][..], short, long),
        (&[0xc3, 0x45], long, short),
        (&[0x64, 0, 0x3c, 0x4f], short, long),
        (&[0x64, 0, 0x3c, 0x0f], long, short),
    ] {
        let ip = 0x1002;
        let (lead, s) = decode(p, branch, ip, State::default(), true).unwrap();
        let pc = ip + lead.advance;
        assert_eq!(decode(p, bad, pc, s, true).unwrap_err(), Error::Context);
        assert_eq!(
            decode(p, good, pc + 2, s, true).unwrap_err(),
            Error::Context
        );
        assert_eq!(
            decode(MIPS32, good, pc & !3, s, true).unwrap_err(),
            Error::Context
        );
        let (slot, end) = decode(p, good, pc, s, true).unwrap();
        assert_eq!(delay_slot(&slot).unwrap().origin, ip);
        assert_eq!(end, State::default());
        assert_eq!(check_move(&lead), Err(Error::Context));
        assert_eq!(check_move(&slot), Err(Error::Context));
        assert_eq!(encode(&slot, 0x2000, &mut []), Err(Error::Context));
        let n = branch.len() + good.len();
        let mut out = [0xaa; 8];
        assert_eq!(
            encode_pair(&lead, &slot, 0x2002, &mut out[..n - 1]),
            Err(Error::Capacity(n))
        );
        assert_eq!(out, [0xaa; 8]);
        assert_eq!(encode_pair(&lead, &slot, 0x2002, &mut out), Ok(n));
        assert_eq!(&out[..n], &[branch, good].concat());
    }
    let (b, s) = decode(p, &[6, 0xcc], 0xffff_fffe, State::default(), true).unwrap();
    assert_eq!(b.operands(), &[Target(12)]);
    assert_eq!(
        decode(p, &[6, 0xcc], 0, s, true).unwrap_err(),
        Error::Context
    );
    let (slot, _) = decode(p, long, 0, s, true).unwrap();
    let mut out = [0; 6];
    assert_eq!(encode_pair(&b, &slot, 4, &mut out), Ok(6));
    assert_eq!(out, [3, 0xcc, 0x64, 0x30, 0xf4, 0xff]);
    assert_eq!(encode_pair(&b, &slot, 0x2000, &mut []), Err(Error::Range));
}

#[cfg(feature = "asm")]
#[test]
fn typed_construction_and_checked_edits() {
    use micro::{Branch16, branch16, li16};
    use micro::{Transfer16, addu16, compact_branch, transfer16};
    let p = MIPS32.with_options(MICROMIPS);
    let mut out = [0xaa; 4];
    let mut b = branch16(p, 0x1000, Branch16::Zero(3), 0x100e).unwrap();
    assert_eq!(encode(&b, b.ip, &mut out), Ok(2));
    assert_eq!(out, [0x86, 0x8d, 0xaa, 0xaa]);
    b.operands[1] = Target(0x1007);
    assert_eq!(encode(&b, b.ip, &mut []), Err(Error::Alignment));
    assert_eq!(li16(p, 0, 8, 7).unwrap_err(), Error::Operand);
    assert_eq!(li16(p, 0, 3, 127).unwrap_err(), Error::Range);
    let li = li16(p, 0, 16, -1).unwrap();
    assert_eq!(encode(&li, 2, &mut out), Ok(2));
    assert_eq!(&out[..2], &[127, 0xec]);
    let mut add = addiu(p, 2, 3, 4, -12).unwrap();
    add.operands[2] = Signed(32768);
    assert_eq!(encode(&add, 2, &mut out), Err(Error::Range));
    add.operands[2] = Signed(17);
    assert_eq!(encode(&add, 2, &mut out), Ok(4));
    assert_eq!(out, [0x64, 0x30, 17, 0]);
    let b = beq(p, 2, 3, 4, 18, false).unwrap();
    assert_eq!(encode(&b, 2, &mut out), Ok(4));
    assert_eq!(out, [0x83, 0x94, 6, 0]);
    let r6 = MIPS32.with_options(MICROMIPS | R6);
    for (profile, bytes) in [(p, [0xd8, 5]), (r6, [0x56, 6])] {
        let add = addu16(profile, 0, 3, 4, 5).unwrap();
        assert_eq!(encode(&add, 0, &mut out), Ok(2));
        assert_eq!(out[..2], bytes);
        let short = transfer16(profile, 0, Transfer16::LwSp, 3, 29, 28).unwrap();
        assert_eq!(encode(&short, 0, &mut out), Ok(2));
        assert_eq!(out[..2], [0x67, 0x48]);
        assert_eq!(
            transfer16(profile, 0, Transfer16::LwSp, 3, 28, 28).unwrap_err(),
            Error::Operand
        );
        assert_eq!(
            transfer16(profile, 0, Transfer16::LwSp, 3, 61, 28).unwrap_err(),
            Error::Operand
        );
    }
    let call = compact_branch(r6, 0, 16, true).unwrap();
    assert_eq!(call.modifiers, COMPACT | LINK);
    assert_eq!(encode(&call, 0, &mut out), Ok(4));
    assert_eq!(out, [0, 0xb4, 6, 0]);
    assert_eq!(beq(r6, 2, 3, 4, 18, false).unwrap_err(), Error::Unsupported);
    let compact = branch16(r6, 0, Branch16::Always, 14).unwrap();
    assert_eq!(compact.mnemonic, "bc16");
    assert_eq!(check_move(&compact), Ok(()));
    let mut load = decode(p, &[0xc4, 0x69], 0, State::default(), true)
        .unwrap()
        .0;
    let Mem(m) = &mut load.operands[1] else {
        panic!()
    };
    m.displacement = 18;
    assert_eq!(encode(&load, 0, &mut []), Err(Error::Alignment));
}

#[cfg(feature = "encode")]
#[test]
fn target_recalculation() {
    let p = MIPS32.with_options(MICROMIPS);
    let jump = decode(p, &[0, 0xd4, 0, 1], 0x07ff_fffc, State::default(), true)
        .unwrap()
        .0;
    assert_eq!(jump.operands(), &[Target(0x0800_0200)]);
    assert_eq!(encode(&jump, 0, &mut []), Err(Error::Range));
    let r = MIPS32.with_options(MICROMIPS | R6);
    let mut out = [0; 4];
    let i = decode(r, &[0x83, 0x74, 3, 0], 0x1002, State::default(), true)
        .unwrap()
        .0;
    assert_eq!(i.operands(), &[Reg(3), Reg(4), Target(0x1012)]);
    assert_eq!(encode(&i, 0x1004, &mut []), Err(Error::Alignment));
    assert_eq!(encode(&i, 0x1006, &mut out), Ok(4));
    assert_eq!(out, [0x83, 0x74, 2, 0]);
    let lwpc = decode(r, &[0x68, 0x78, 3, 0], 0x1002, State::default(), true)
        .unwrap()
        .0;
    let Mem(mem) = lwpc.operands[1] else { panic!() };
    assert_eq!(mem.target, Some(0x100c));
    assert_eq!(encode(&lwpc, 0x1004, &mut out), Ok(4));
    assert_eq!(out, [0x68, 0x78, 2, 0]);
    let add = decode(p, &[0x80, 0x79, 20, 0], 0x1002, State::default(), true)
        .unwrap()
        .0;
    assert_eq!(add.operands(), &[Reg(3), Target(0x1050)]);
    assert_eq!(encode(&add, 0x1004, &mut out), Ok(4));
    assert_eq!(out, [0x80, 0x79, 19, 0]);
}

#[cfg(all(feature = "encode", feature = "format"))]
#[test]
fn fixed_examples() {
    use varcha_core::Syntax;
    // LLVM 23.1.5 microMIPS32 encodings. The 64-bit rows follow Volume
    // II-B, tables 7.2 and 7.13 (5.04), 11.2 and 11.14 (6.05).
    for (base, revision, word, expected) in [
        (MIPS32, 0, 0x05d8_0000u32, "addu16 $3, $4, $5"),
        (MIPS32, R6, 0x0656_0000, "addu16 $3, $4, $5"),
        (MIPS32, 0, 0x4514_0000, "lwm16 $16, $17, $31, 16($29)"),
        (MIPS32, R6, 0x454a_0000, "swm16 $16, $17, $31, 16($29)"),
        (MIPS32, 0, 0x86b2_0000, "movep $4, $5, $17, $3"),
        (MIPS32, R6, 0x46b5_0000, "movep $4, $5, $17, $3"),
        (MIPS32, 0, 0x0085_1918, "lwxs $3, $4($5)"),
        (MIPS32, 0, 0x0064_296c, "ext $3, $4, 5, 6"),
        (MIPS32, 0, 0x0064_514c, "ins $3, $4, 5, 6"),
        (MIPS32, 0, 0x6064_3ff4, "ll $3, -12($4)"),
        (MIPS32, R6, 0x6064_31f4, "ll $3, -12($4)"),
        (MIPS32, R6, 0x00a4_1918, "div $3, $4, $5"),
        (MIPS32, R6, 0xd463_0003, "bltzc $3, 0x1010"),
        (MIPS64, 0, 0x58a4_1950, "daddu $3, $4, $5"),
        (MIPS64, 0, 0x5864_2808, "dsll32 $3, $4, 5"),
        (MIPS64, 0, 0x5c64_ffff, "daddiu $3, $4, -1"),
        (MIPS64, R6, 0x58a4_1818, "dmul $3, $4, $5"),
        (MIPS64, R6, 0xdc64_fff8, "ld $3, -8($4)"),
        (MIPS64, R6, 0xd864_fff8, "sd $3, -8($4)"),
    ] {
        for order in [0, BIG_ENDIAN] {
            let bytes = if order == 0 {
                word.rotate_left(16).to_le_bytes()
            } else {
                word.to_be_bytes()
            };
            let p = base.with_options(MICROMIPS | order | revision);
            let (i, _) = decode(p, &bytes, 0x1000, State::default(), true).unwrap();
            let mut line = String::new();
            format(&i, Syntax::Default, &mut line).unwrap();
            assert_eq!(line, expected);
            let mut out = [0; 4];
            assert_eq!(encode(&i, i.ip, &mut out), Ok(i.bytes.len()));
            assert_eq!(bytes, out);
            if p.mode == 64 {
                assert!(
                    decode(
                        MIPS32.with_options(p.options),
                        &bytes,
                        0,
                        State::default(),
                        true
                    )
                    .is_err()
                );
            }
        }
    }
}
