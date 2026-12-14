//! Hand-selected LLVM 23.1.5 examples and ISA field checks.
use varcha_core::{Error, Instruction, Operand::*, Profile, State};
use varcha_power::{integer::effects, *};
const FULL: Profile = PPC64.with_options(POWER10);

fn one(p: Profile, bytes: &[u8]) -> Instruction<'_> {
    let (i, _) = decode(p, bytes, 0x1000, State::default(), true).unwrap();
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 8];
        assert_eq!(encode(&i, i.ip, &mut []), Err(Error::Capacity(bytes.len())));
        let n = encode(&i, i.ip, &mut out).unwrap();
        assert_eq!(&out[..n], bytes);
    }
    #[cfg(feature = "asm")]
    {
        let a = integer::from_code(p, i.ip, i.code, i.operands()).unwrap();
        assert_eq!(a, Instruction { bytes: &[], ..i });
    }
    i
}

fn reject(p: Profile, w: u32) -> Error {
    decode(p, &w.to_be_bytes(), 0, State::default(), true).unwrap_err()
}

#[test]
fn memory_and_reservation_masks() {
    let i = one(PPC32, &[0x7c, 0x64, 0x28, 0x6e]);
    assert_eq!(i.mnemonic, "lwzux");
    assert_eq!(i.modifiers, WRITEBACK);
    let e = effects(&i).unwrap();
    assert_eq!((e.gpr_read, e.gpr_written), (0x30, 0x18));
    let i = one(PPC64, &[0x7c, 0x84, 0x01, 0x6a]);
    assert_eq!(i.mnemonic, "stdux");
    let e = effects(&i).unwrap();
    assert_eq!((e.gpr_read, e.gpr_written), (0x11, 0x10));
    let i = one(PPC64, &[0x7f, 0xe0, 0x04, 0x28]);
    assert_eq!(i.mnemonic, "ldbrx");
    assert_eq!(i.modifiers, ZERO_BASE);
    let e = effects(&i).unwrap();
    assert_eq!((e.gpr_read, e.gpr_written), (1, 1 << 31));
    let i = one(PPC32, &[0x7c, 0x64, 0x28, 0x28]);
    assert_eq!(i.modifiers, WRITE_RESERVATION);
    assert_eq!(i.operands[2], Imm(0));
    let i = one(PPC32, &[0x7c, 0x64, 0x29, 0x2d]);
    assert_eq!(i.mnemonic, "stwcx.");
    assert_eq!(
        i.modifiers,
        READ_RESERVATION | WRITE_RESERVATION | CONDITIONAL_STORE | READ_XER | RECORD
    );
    assert_eq!((i.effects.reads, i.effects.writes), (1, 2));
    assert_eq!((i.effects.written, i.effects.cleared), (CR0, 0xc000_0000));
    assert_eq!(effects(&i).unwrap().gpr_read, 0x38);
    for xo in [694, 726, 150, 214, 182] {
        let word = 0x7c83_2801u32 | xo << 1;
        let raw = word.to_be_bytes();
        let i = one(FULL, &raw);
        assert_eq!(i.effects.written, CR0);
        assert_eq!(i.effects.cleared, 0xc000_0000);
        assert_eq!(i.effects.undefined, 0x2000_0000);
    }
    assert_eq!(reject(PPC32, 0x7c64_292c), Error::Invalid); // mandatory Rc=1
    assert_eq!(reject(PPC32, 0x7c60_286e), Error::Invalid); // RA=0 on update
    assert_eq!(reject(PPC32, 0x7c63_286e), Error::Invalid); // RA=RT on update
    assert_eq!(reject(PPC32, 0x7fe0_0428), Error::Unsupported); // LDBRX
    assert_eq!(reject(PPC64, 0x7c64_282f), Error::Invalid); // reserved bit
}

#[test]
fn even_odd_register_pairs() {
    let i = one(PPC64.with_options(POWER8), &[0x7c, 0x83, 0x2a, 0x29]);
    assert_eq!(i.mnemonic, "lqarx");
    assert_eq!(i.modifiers, GPR_PAIR | WRITE_RESERVATION);
    assert_eq!(i.operands[2], Imm(1));
    let e = effects(&i).unwrap();
    assert_eq!((e.gpr_read, e.gpr_written), (0x28, 0x30));
    let i = one(FULL, &[0x7c, 0x83, 0x29, 0x6d]);
    assert_eq!(i.mnemonic, "stqcx.");
    assert_eq!(effects(&i).unwrap().gpr_read, 0x38);
    for w in [
        0x7ca3_2a29,
        0x7c84_2a29,
        0x7c83_2229,
        0x7ca3_296d,
        0xe000_0000,
        0xe0a3_0000,
        0xe083_0001,
        0xf8a3_0002,
    ] {
        assert_eq!(reject(FULL, w), Error::Invalid, "{w:08x}");
    }
    assert_eq!(reject(PPC64, 0x7c83_2a29), Error::Unsupported);
    let i = one(PPC64, &[0xe0, 0x83, 0, 16]);
    assert_eq!(i.mnemonic, "lq");
    assert_eq!(effects(&i).unwrap().gpr_written, 0x30);
    let i = one(PPC64, &[0xf8, 0x83, 0, 14]);
    assert_eq!(i.mnemonic, "stq");
    assert!(matches!(i.operands[1], Mem(m) if m.displacement==12 && m.width==128));
    assert_eq!(effects(&i).unwrap().gpr_read, 0x38);
}

#[test]
fn prefixed_pairs_and_pc_relative_movement() {
    // Power ISA Book I pp. 63-64, D0:D1 is signed and unscaled.
    let load = [4, 3, 255, 255, 0xe0, 0x83, 255, 251];
    let store = [4, 0x10, 0, 0, 0xf0, 0x80, 0, 5];
    for (bytes, name) in [(load, "plq"), (store, "pstq")] {
        for order in [0, LITTLE_ENDIAN] {
            let mut raw = bytes;
            if order != 0 {
                raw[..4].reverse();
                raw[4..].reverse()
            }
            let p = PPC64.with_options(order | POWER10);
            let i = one(p, &raw);
            assert_eq!(i.mnemonic, name);
            let Mem(m) = i.operands[1] else { panic!() };
            assert_eq!(m.width, 128);
            let e = effects(&i).unwrap();
            if name == "plq" {
                assert_eq!((m.base, m.displacement), (3, -5));
                assert_eq!((e.gpr_read, e.gpr_written), (8, 0x30));
            } else {
                assert_eq!(m.target, Some(0x1005));
                assert_eq!((e.gpr_read, e.gpr_written), (0x30, 0));
            }
            assert_eq!(
                decode(p, &raw[..4], 0, State::default(), false).unwrap_err(),
                Error::NeedMore(4)
            );
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 8];
                assert_eq!(encode(&i, 60, &mut out), Err(Error::Alignment));
                assert_eq!(encode(&i, 0x2000, &mut out), Ok(8));
                let fresh = decode(p, &out, 0x2000, State::default(), true).unwrap().0;
                assert_eq!(fresh.operands, i.operands);
            }
        }
    }
}

#[test]
fn multiple_and_wrapping_string_accesses() {
    let i = one(PPC32, &[0xbb, 0xa4, 0xff, 0xf4]);
    assert_eq!(i.mnemonic, "lmw");
    let e = effects(&i).unwrap();
    assert_eq!((e.gpr_read, e.gpr_written), (16, 0xe000_0000));
    let i = one(PPC64, &[0xbf, 0xa0, 0, 0]);
    assert_eq!(effects(&i).unwrap().gpr_read, 0xe000_0000);
    let i = one(PPC32, &[0x7f, 0xcc, 0x64, 0xaa]);
    assert_eq!(i.mnemonic, "lswi");
    assert!(matches!(i.operands[1], Mem(m) if m.width==96));
    let e = effects(&i).unwrap();
    assert_eq!((e.gpr_read, e.gpr_written), (1 << 12, 0xc000_0001));
    let i = one(PPC64, &[0x7f, 0xe1, 0x05, 0xaa]);
    assert_eq!(i.mnemonic, "stswi");
    assert_eq!(effects(&i).unwrap().gpr_read, 0x8000_007f);
    // Book I pp.70-71. The LSWX destination cannot reach RA or RB.
    let i = one(PPC64, &[0x7c, 0x67, 0x4c, 0x2a]);
    assert_eq!(i.mnemonic, "lswx");
    assert_eq!(i.modifiers, READ_XER);
    let e = effects(&i).unwrap();
    assert!(e.byte_count_from_xer);
    assert_eq!(
        (e.gpr_read, e.gpr_written, e.gpr_undefined),
        (0x280, 0x78, 8)
    );
    let i = one(PPC64, &[0x7c, 0x67, 0x4d, 0x2a]);
    assert_eq!(i.mnemonic, "stswx");
    assert_eq!(effects(&i).unwrap().gpr_read, u32::MAX);
    assert_eq!(reject(PPC32, 0xbbbd_0000), Error::Invalid);
    assert_eq!(reject(PPC32, 0x7fc0_64aa), Error::Invalid);
    assert_eq!(reject(PPC32, 0x7c63_4c2a), Error::Invalid);
    assert_eq!(reject(PPC32, 0x7c67_1c2a), Error::Invalid);
    assert_eq!(
        decode(
            PPC32.with_options(LITTLE_ENDIAN),
            &0xbba4_fff4u32.to_le_bytes(),
            0,
            State::default(),
            true
        )
        .unwrap_err(),
        Error::Unsupported
    );
}

#[test]
fn cr_masks_and_carry() {
    let f = one(PPC32, &[0x4f, 0x80, 0, 0]);
    assert_eq!(f.mnemonic, "mcrf");
    assert_eq!((f.effects.read, f.effects.written), (CR0, 15));
    let f = one(PPC32, &[0x7c, 0x68, 0x11, 0x20]);
    assert_eq!(f.mnemonic, "mtcrf");
    assert_eq!(f.effects.written, 0xf000_000f);
    let f = one(PPC32, &[0x7c, 0x70, 0x40, 0x26]);
    assert_eq!(f.mnemonic, "mfocrf");
    assert_eq!(f.effects.read, 0xf00);
    assert_eq!(effects(&f).unwrap().gpr_written, 8);
    let f = one(FULL, &[0x7c, 0x77, 3, 0xc0]);
    assert_eq!(f.mnemonic, "setnbcr");
    assert_eq!(f.effects.read, 1 << 8);
    let f = one(FULL, &[0x7c, 0x74, 1, 0]);
    assert_eq!(f.mnemonic, "setb");
    assert_eq!(f.effects.read, 0xc00);
    let f = one(FULL, &[0x7c, 0x60, 0x2f, 0x9e]);
    assert_eq!(f.mnemonic, "isel");
    assert_eq!(f.effects.read, 2);
    assert_eq!(effects(&f).unwrap().gpr_read, 1 << 5);
    let f = one(FULL, &[0x7e, 0x83, 0x21, 0xc0]);
    assert_eq!(f.mnemonic, "cmpeqb");
    assert_eq!((f.effects.written, f.effects.cleared), (0xf00, 0xb00));
    let f = one(FULL, &[0x7d, 0x80, 0x04, 0x80]);
    assert_eq!(f.mnemonic, "mcrxrx");
    assert_eq!(f.effects.written, 0xf0000);
    assert_eq!(f.modifiers, READ_XER);
    let f = one(PPC64, &[0x7c, 0x83, 0x66, 0x77]);
    assert_eq!(f.mnemonic, "sradi.");
    assert_eq!(f.modifiers, READ_XER | WRITE_XER | RECORD);
    assert_eq!(f.effects.written, CR0);
    assert_eq!(f.operands[2], Imm(44));
    assert_eq!(reject(PPC32, 0x7c83_6677), Error::Unsupported);
}

#[test]
fn all_single_field_masks_preserve_undefined_results() {
    // Power ISA Book I pp. 129–130. Test the architectural result for
    // every FXM, even where an assembler would refuse to emit this form.
    for mode in [PPC32, FULL] {
        for order in [0, LITTLE_ENDIAN] {
            let p = mode.with_options(mode.options | order);
            let bytes = |w: u32| {
                if order == 0 {
                    w.to_be_bytes()
                } else {
                    w.to_le_bytes()
                }
            };
            for fxm in 0u32..256 {
                let selected = if fxm.is_power_of_two() {
                    15 << (4 * fxm.trailing_zeros())
                } else {
                    0
                };
                let raw = bytes(0x7c70_0026 | fxm << 12);
                let from = one(p, &raw);
                assert_eq!(from.mnemonic, "mfocrf");
                assert_eq!(from.effects.read, selected);
                let gprs = effects(&from).unwrap();
                assert_eq!(gprs.gpr_written, 8);
                assert_eq!(gprs.gpr_undefined, if selected == 0 { 8 } else { 0 });
                let raw = bytes(0x7c70_0120 | fxm << 12);
                let to = one(p, &raw);
                assert_eq!(to.mnemonic, "mtocrf");
                let undef = if selected == 0 { u32::MAX } else { 0 };
                assert_eq!(to.effects.written, selected | undef);
                assert_eq!(to.effects.undefined, undef);
                assert_eq!(
                    effects(&to).unwrap().gpr_read,
                    if selected == 0 { 0 } else { 8 }
                );
            }
        }
    }
}

#[test]
fn levels_and_controls() {
    for (word, level, name) in [
        (0x7c83_66f6u32, POWER9, "extswsli"),
        (0x7c77_0300, POWER10, "setbc"),
        (0x7c83_2c76, POWER10, "cnttzdm"),
        (0x7c83_0176, POWER10, "brd"),
    ] {
        assert_eq!(reject(PPC64, word), Error::Unsupported);
        assert_eq!(
            one(PPC64.with_options(level), &word.to_be_bytes()).mnemonic,
            name
        );
    }
    for l in 0..8 {
        for sc in 0..4 {
            let word = 0x7c00_04acu32 | l << 21 | sc << 16;
            let valid = matches!((l, sc), (0 | 1 | 2 | 4 | 5, 0) | (1, 1) | (0, 2 | 3));
            for p in [PPC32, PPC64, PPC64.with_options(POWER9), FULL] {
                if valid {
                    let raw = word.to_be_bytes();
                    let i = one(p, &raw);
                    assert_eq!(i.mnemonic, "sync");
                    if (l, sc) != (0, 0) {
                        assert_eq!(i.operands(), &[Imm(l.into()), Imm(sc.into())]);
                    }
                } else {
                    assert_eq!(reject(p, word), Error::Invalid);
                }
            }
        }
    }
    let i = one(PPC64, &[0x7f, 0xed, 0x42, 0xa6]);
    assert_eq!(i.mnemonic, "mfspr");
    assert_eq!(i.modifiers, READ_TIME_BASE);
    let i = one(PPC64, &[0x7c, 0x6c, 0x42, 0xe6]);
    assert_eq!(i.mnemonic, "mftb");
    assert_eq!(i.operands(), &[Reg(3), Imm(268)]);
    assert_eq!(i.modifiers, READ_TIME_BASE);
}

#[cfg(all(feature = "asm", feature = "format"))]
#[test]
fn typed_builders_and_edits() {
    use integer::*;
    let text = |i: &Instruction<'_>, alias| {
        let mut s = String::new();
        format_aliases(i, alias, &mut s).unwrap();
        s
    };
    let mut i = indexed(PPC64, 0, IndexedOp::Lwarx, 3, 4, 5, false).unwrap();
    assert_eq!(text(&i, true), "lwarx r3, r4, r5");
    assert_eq!(text(&i, false), "lwarx r3, r4, r5, 0");
    let mut out = [0; 4];
    i.operands[2] = Imm(1);
    assert_eq!(encode(&i, 0, &mut out), Ok(4));
    assert_eq!(out, 0x7c64_2829u32.to_be_bytes());
    i.operands[2] = Imm(2);
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Range));
    i.operands[2] = Imm(0);
    let Mem(ref mut m) = i.operands[1] else {
        panic!()
    };
    m.width = 16;
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Operand));
    assert!(indexed(PPC32, 0, IndexedOp::Lwzx, 3, 4, 5, true).is_err());
    let mut i = rotate(PPC64, 0, RotateOp::Rldimi(63), 3, 4, 0, true).unwrap();
    assert_eq!((i.effects.reads, i.effects.writes), (3, 1));
    assert_eq!(i.modifiers, RECORD | READ_XER);
    assert_eq!(text(&i, false), "rldimi. r3, r4, 63, 0");
    encode(&i, 0, &mut out).unwrap();
    assert_eq!(out, 0x7883_f80fu32.to_be_bytes());
    i.operands[3] = Imm(64);
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Range));
    let i = rotate(PPC64, 0, RotateOp::Rldcr(31), 3, 4, 37, false).unwrap();
    assert_eq!(i.effects.reads, 6);
    encode(&i, 0, &mut out).unwrap();
    assert_eq!(out, 0x7883_f972u32.to_be_bytes());
    let i = rotate(PPC64, 0, RotateOp::Rldicr(3), 3, 4, 60, false).unwrap();
    assert_eq!(text(&i, true), "sldi r3, r4, 3");
    assert_eq!(text(&i, false), "rldicr r3, r4, 3, 60");
    let i = cr_logic(PPC32, 0, LogicOp::Crxor, 1, 1, 1).unwrap();
    assert_eq!(text(&i, true), "crclr 1");
    assert_eq!(i.effects.cleared, 1 << 30);
    let i = cr_logic(PPC32, 0, LogicOp::Creqv, 31, 31, 31).unwrap();
    assert_eq!(text(&i, true), "crset 31");
    assert_eq!(i.effects.set, 1);
    let i = one(PPC64, &[0x7c, 0x20, 0x04, 0xac]);
    assert_eq!(text(&i, true), "lwsync");
    assert_eq!(text(&i, false), "sync 1, 0");
    let i = one(PPC64, &[0x78, 0x83, 0x0b, 0x62]);
    assert_eq!(text(&i, false), "rldicl r3, r4, 33, 45");
}
