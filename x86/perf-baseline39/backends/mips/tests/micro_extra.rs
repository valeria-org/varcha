//! MD00594 revision 5.04 and 6.05. Words use architectural halfword order.
#![cfg(all(feature = "asm", feature = "info", feature = "format"))]
use varcha_core::{Error, Flow, Instruction, Memory, Operand::*, Profile, State, Syntax};
use varcha_mips::{
    standard::{Bank, PcRelative::*},
    *,
};

fn wire(p: Profile, w: u32) -> [u8; 4] {
    if p.options & BIG_ENDIAN != 0 {
        w.to_be_bytes()
    } else {
        w.rotate_left(16).to_le_bytes()
    }
}
fn one<'a>(p: Profile, b: &'a [u8]) -> Instruction<'a> {
    decode(p, b, 0x1006, State::default(), true).unwrap().0
}

#[test]
fn lists_pairs_and_restart_constraints() {
    // POOL32B. Counts 1..8 name contiguous saved GPRs. The ninth is
    // $30 and the top bit independently includes $31.
    for order in [0, BIG_ENDIAN] {
        let p = MIPS64.with_options(MICROMIPS | order);
        for (code, bits) in [
            (0x20005000, 32),
            (0x2000d000, 32),
            (0x20007000, 64),
            (0x2000f000, 64),
        ] {
            for field in 0..32 {
                for base in 0..32 {
                    let bytes = wire(p, code | field << 21 | base << 16 | 0x800);
                    if field == 0 || field & 15 > 9 {
                        assert_eq!(
                            decode(p, &bytes, 0x1006, State::default(), true).unwrap_err(),
                            Error::Invalid
                        );
                        continue;
                    }
                    let mut mask = if field >= 16 { 1u32 << 31 } else { 0 };
                    for r in (16..24).chain([30]).take((field & 15) as usize) {
                        mask |= 1 << r;
                    }
                    let count = mask.count_ones() as u16;
                    let load = code & 0x8000 == 0;
                    let overlap = load && mask & (1 << base) != 0;
                    let i = one(p, &bytes);
                    let a = micro::effects(&i).unwrap();
                    assert_eq!(
                        (a.unpredictable, a.register_mask, a.count),
                        (overlap, mask, count as u8)
                    );
                    assert_eq!((a.element_bits, a.memory_bits), (bits, bits * count));
                    assert_eq!((a.memory_read, a.memory_written), (load, !load));
                    assert_eq!(a.gpr_read, ((1 << base) & !1) | if load { 0 } else { mask });
                    assert_eq!(a.gpr_written, if load { mask } else { 0 });
                    let built = micro::multiple(p, i.ip, code, mask, base as u8, -2048);
                    let mut buf = [0xaa; 4];
                    if overlap {
                        assert_eq!(built.unwrap_err(), Error::Operand);
                        assert_eq!(encode(&i, i.ip, &mut buf), Err(Error::Operand));
                        assert_eq!(buf, [0xaa; 4]);
                    } else {
                        let made = built.unwrap();
                        assert!(made.bytes.is_empty());
                        assert_eq!(made.operands(), i.operands());
                        assert_eq!(encode(&made, i.ip, &mut buf), Ok(4));
                        assert_eq!(buf, bytes);
                    }
                }
            }
        }
        for (code, bits) in [
            (0x20001000, 32),
            (0x20009000, 32),
            (0x20004000, 64),
            (0x2000c000, 64),
        ] {
            for first in 0..32 {
                for base in 0..32 {
                    let bytes = wire(p, code | first << 21 | base << 16 | 2047);
                    let i = one(p, &bytes);
                    let a = micro::effects(&i).unwrap();
                    let load = code & 0x8000 == 0;
                    let invalid = first == 31 || load && base == first;
                    let mask = 3u32 << first;
                    assert_eq!(a.register_mask, mask);
                    assert_eq!(a.gpr_written, if load { mask & !1 } else { 0 });
                    assert_eq!(a.gpr_read, ((1 << base) | if load { 0 } else { mask }) & !1);
                    assert_eq!(
                        (a.count, a.element_bits, a.memory_bits, a.unpredictable),
                        (2, bits, bits * 2, invalid)
                    );
                    let mut buf = [0xaa; 4];
                    if invalid {
                        assert_eq!(encode(&i, i.ip, &mut buf), Err(Error::Operand));
                    } else {
                        let rebuilt = micro::from_code(p, i.ip, i.code, i.operands()).unwrap();
                        assert_eq!(encode(&rebuilt, i.ip, &mut buf), Ok(4));
                        assert_eq!(buf, bytes);
                    }
                }
            }
        }
    }
}

#[test]
fn short_and_long_edit_checks() {
    for r6 in [0, R6] {
        let p = MIPS32.with_options(MICROMIPS | BIG_ENDIAN | r6);
        for n in 1..=4 {
            let code = if r6 != 0 { 0x44020000 } else { 0x45000000 };
            let mask = 0x80000000 | ((1 << n) - 1) << 16;
            let made = micro::multiple(p, 2, code, mask, 29, 60).unwrap();
            let a = micro::effects(&made).unwrap();
            assert_eq!(a.gpr_read, 1 << 29);
            assert_eq!((a.count, a.gpr_written), (n + 1, mask));
            assert_eq!(encode(&made, 2, &mut []), Err(Error::Capacity(2)));
            assert!(micro::multiple(p, 2, code, mask, 28, 60).is_err());
            assert!(micro::multiple(p, 2, code, mask, 29, 64).is_err());
        }
        let mut i = micro::multiple(p, 2, 0x20005000, 0x80ff0000, 29, 2047).unwrap();
        i.operands[0] = Imm(0x80030000);
        let mut bytes = [0xaa; 4];
        assert_eq!(encode(&i, 2, &mut bytes), Err(Error::Operand));
        assert_eq!(bytes, [0xaa; 4]);
        i.operands[1] = Mem(Memory {
            base: 6,
            width: 96,
            displacement: -12,
            ..Memory::default()
        });
        assert_eq!(encode(&i, 2, &mut bytes), Ok(4));
        assert_eq!(bytes, 0x22465ff4u32.to_be_bytes());
        let mut text = String::new();
        format(&i, Syntax::Default, &mut text).unwrap();
        assert_eq!(text, "lwm32 $16, $17, $31, -12($6)");
        for mask in [0, 1, 1 << 17, 1 << 30, 0x80fe0000] {
            assert!(micro::multiple(p, 2, i.code, mask, 6, 0).is_err());
        }
        assert_eq!(
            micro::multiple(p, 2, i.code, 0x80000000, 6, 2048).unwrap_err(),
            Error::Range
        );
    }
}

#[test]
fn optional_features_and_reserved_fields() {
    for (word, feature, name) in [
        (0x00e418f4, XPA, "mfhc0"),
        (0x00e41af4, XPA, "mthc0"),
        (0x0000437c, TLBINV, "tlbinv"),
        (0x0000537c, TLBINV, "tlbinvf"),
        (0x0001f37c, LLB, "eretnc"),
        (0x00e44d3c, COP2, "mfc2"),
        (0x00e45d3c, COP2, "mtc2"),
        (0x00e49d3c, COP2, "mthc2"),
        (0x00000002, COP2, "cop2"),
        (0x20e60f88, COP2, "lwc2"),
        (0x60e66988, EVA, "lbe"),
        (0x60e66588, EVA, "lwle"),
        (0x60e6a188, EVA, "swle"),
        (0x6226a788, EVA, "cachee"),
    ] {
        let p = MIPS32.with_options(MICROMIPS);
        let bytes = wire(p, word);
        assert_eq!(
            decode(p, &bytes[..2], 2, State::default(), false).unwrap_err(),
            Error::NeedMore(2)
        );
        assert_eq!(
            decode(p, &bytes[..3], 2, State::default(), true).unwrap_err(),
            Error::Truncated
        );
        let i = one(p, &bytes);
        assert!(!i.available);
        assert_eq!(i.mnemonic, name);
        assert_eq!(encode(&i, 2, &mut []), Err(Error::Profile));
        let p = p.with_options(MICROMIPS | feature);
        let enabled = micro::from_code(p, 2, i.code, i.operands()).unwrap();
        assert!(enabled.available);
        let a = micro::effects(&enabled).unwrap();
        assert_eq!(a.partial, name == "lwle" || name == "swle");
        if name == "cachee" {
            assert_eq!(
                (a.gpr_read, a.memory_read, a.memory_written, a.count),
                (64, false, false, 0)
            );
        }
        if name == "mthc0" {
            assert_eq!((i.effects.reads, i.effects.writes), (3, 2));
            assert_eq!(
                i.operands(),
                &[Reg(7), Reg(Bank::Cop0.id(4).unwrap()), Imm(3)]
            );
        }
        let mut buf = [0; 4];
        assert_eq!(encode(&enabled, 2, &mut buf), Ok(4));
        assert_eq!(buf, bytes);
    }
    let p = MIPS32.with_options(MICROMIPS | R6 | BIG_ENDIAN);
    for w in [
        0x20000800u32,
        0x20006e00,
        0x60002200,
        0x781c0000,
        0x781d0000,
    ] {
        assert_eq!(
            decode(p, &w.to_be_bytes(), 2, State::default(), true).unwrap_err(),
            Error::Invalid
        );
    }
    for w in [
        0x20004000u32,
        0x20007000,
        0x58105b3c,
        0x78180000,
        0x78100000,
        0x0087197c,
    ] {
        assert_eq!(
            decode(p, &w.to_be_bytes(), 2, State::default(), true).unwrap_err(),
            Error::Unsupported
        );
    }
    for w in [0x437cu32, 0x537c, 0x1f37c] {
        assert!(one(p, &w.to_be_bytes()).available);
    }
}

#[test]
fn manual_r6_fields_and_immediate_ranges() {
    let p = MIPS64.with_options(MICROMIPS | R6 | BIG_ENDIAN | COP2);
    for (w, name, args) in [
        (0x8007ffc0u32, "jic", &[Reg(7), Signed(-64)][..]),
        (0xa007ffc0, "jialc", &[Reg(7), Signed(-64)]),
        (0x0080197c, "dvp", &[Reg(4)]),
        (0x00a0397c, "evp", &[Reg(5)]),
        (0x0064340f, "lsa", &[Reg(6), Reg(4), Reg(3), Imm(3)]),
        (0x58643500, "dlsa", &[Reg(6), Reg(4), Reg(3), Imm(3)]),
        (0x00861c1f, "align", &[Reg(3), Reg(6), Reg(4), Imm(2)]),
        (0x58861f1c, "dalign", &[Reg(3), Reg(6), Reg(4), Imm(7)]),
        (0x00645b3c, "clz", &[Reg(3), Reg(4)]),
        (0x58645b3c, "dclz", &[Reg(3), Reg(4)]),
        (0x00e329c0, "rdhwr", &[Reg(7), Reg(171), Imm(5)]),
        (0x42241234, "dahi", &[Reg(4), Reg(4), Imm(0x1234)]),
        (0x42041234, "dati", &[Reg(4), Reg(4), Imm(0x1234)]),
    ] {
        let bytes = w.to_be_bytes();
        let i = one(p, &bytes);
        assert_eq!((i.mnemonic, i.operands()), (name, args));
        let made = micro::from_code(p, i.ip, i.code, args).unwrap();
        let mut buf = [0; 4];
        assert_eq!(encode(&made, i.ip, &mut buf), Ok(4));
        assert_eq!(buf, bytes);
    }
    for (w, lo, hi) in [
        (0x20e60000u32, -1024, 1023),
        (0x60e62000, -256, 255),
        (0x20e66000, -256, 255),
    ] {
        let bytes = w.to_be_bytes();
        let mut i = one(p, &bytes);
        let Mem(m) = i.operands[1] else { panic!() };
        for displacement in [lo - 1, lo, hi, hi + 1] {
            i.operands[1] = Mem(Memory { displacement, ..m });
            let expected = if displacement < lo || displacement > hi {
                Error::Range
            } else {
                Error::Capacity(4)
            };
            assert_eq!(encode(&i, i.ip, &mut []), Err(expected));
        }
    }
    let bytes = 0x801f0000u32.to_be_bytes();
    assert_eq!(one(p, &bytes).flow, Flow::Return);
    let bytes = 0xa01f0000u32.to_be_bytes();
    let call = one(p, &bytes);
    assert_eq!(call.flow, Flow::Call);
    assert_eq!(micro::effects(&call).unwrap().gpr_written, 1 << 31);
}

#[test]
fn pcrel_alignment_wrap_and_width() {
    let p = MIPS64.with_options(MICROMIPS | R6 | BIG_ENDIAN);
    for (kind, target, w) in [
        (Addiupc, 0x1008, 0x78e00001u32),
        (Lwpc, 0x1008, 0x78e80001),
        (Lwupc, 0x100a, 0x78f00001),
        (Ldpc, 0x1008, 0x78f80001),
        (Auipc, 0x11006, 0x78fe0001),
        (Aluipc, 0x10000, 0x78ff0001),
    ] {
        let i = kind.build(p, 0x1006, 7, target).unwrap();
        let mut bytes = [0; 4];
        assert_eq!(encode(&i, 0x1006, &mut bytes), Ok(4));
        assert_eq!(bytes, w.to_be_bytes());
        assert_eq!(one(p, &bytes).operands(), i.operands());
        assert!(kind.build(p, 0x1006, 7, target + 1).is_err());
        let moved = 0x11006;
        assert_eq!(encode(&i, moved, &mut bytes), Ok(4));
        assert_eq!(
            decode(p, &bytes, moved, State::default(), true)
                .unwrap()
                .0
                .operands(),
            i.operands()
        );
    }
    let p = MIPS32.with_options(MICROMIPS | R6);
    let i = Addiupc.build(p, 0xffff_fffe, 7, 0).unwrap();
    let mut buf = [0; 4];
    assert_eq!(encode(&i, i.ip, &mut buf), Ok(4));
    assert_eq!(buf, [0xe0, 0x78, 1, 0]);
}

#[test]
fn shared_optional_standard_selectors() {
    for (word, feature, name) in [
        (0x40472003u32, XPA, "mfhc0"),
        (0x40c72003, XPA, "mthc0"),
        (0x42000003, TLBINV, "tlbinv"),
        (0x42000004, TLBINV, "tlbinvf"),
    ] {
        let bytes = word.to_le_bytes();
        let i = decode(MIPS32, &bytes, 0, State::default(), true).unwrap().0;
        assert_eq!(i.mnemonic, name);
        assert!(!i.available);
        let p = MIPS32.with_options(feature);
        let made = standard_from_code(p, 0, i.code, i.operands()).unwrap();
        let mut buf = [0; 4];
        encode(&made, 0, &mut buf).unwrap();
        assert_eq!(buf, bytes);
        assert_eq!(
            decode(
                MIPS32.with_options(feature | MIPS16),
                &bytes,
                0,
                State::default(),
                true
            )
            .unwrap_err(),
            Error::Profile
        );
    }
}

#[test]
fn no_pairs_in_legacy_slots_and_no_stale_state() {
    let p = MIPS64.with_options(MICROMIPS | BIG_ENDIAN | EVA | COP2 | TLBINV | XPA | LLB);
    let branch = 0x42880002u32.to_be_bytes();
    let (b, pending) = decode(p, &branch, 0x1006, State::default(), true).unwrap();
    assert_eq!(b.mnemonic, "bc2f");
    assert_ne!(b.modifiers & DELAYED, 0);
    for code in [
        0x20431000u32,
        0x20434000,
        0x20435000,
        0x20437000,
        0x20439000,
        0x2043c000,
        0x2043d000,
        0x2043f000,
        0x45000000,
        0x45400000,
        0xf37c,
        0x1f37c,
        0xe37c,
        0x937c,
        0x2800,
    ] {
        assert_eq!(
            decode(p, &code.to_be_bytes(), 0x100a, pending, true).unwrap_err(),
            Error::Context
        );
    }
    let bytes = 0x00e418f4u32.to_be_bytes();
    let (next, state) = decode(p, &bytes, 0x100a, pending, true).unwrap();
    assert_eq!(state, State::default());
    assert_eq!(delay_slot(&next).unwrap().origin, b.ip);
    for feature in [EVA, COP2, TLBINV, XPA, LLB] {
        let diff = p.with_options(p.options ^ feature);
        assert_eq!(
            decode(diff, &bytes, 0x100a, pending, true).unwrap_err(),
            Error::Context
        );
    }
    let mut buf = [0; 8];
    assert_eq!(encode_pair(&b, &next, 0x1008, &mut buf), Ok(8));
    assert_eq!(&buf[..4], &[0x42, 0x88, 0, 1]);
    assert_eq!(&buf[4..], bytes);
}

#[test]
fn implicit_gprs_and_merges() {
    let p = MIPS32.with_options(MICROMIPS | BIG_ENDIAN);
    let sp = 1 << 29;
    let ra = 1 << 31;
    for (w, r, writes) in [
        (0x47050000u32, ra | sp, sp),
        (0x4c0d0000, sp, sp),
        (0x6d010000, sp, 1 << 2),
        (0x45c40000, 1 << 4, ra),
        (0x00c40f3c, 1 << 4, 1 << 6),
        (0x00c41f3c, 1 << 4, 1 << 6),
        (0x60e60001, (1 << 7) | (1 << 6), 1 << 7),
    ] {
        let bytes = w.to_be_bytes();
        let i = one(p, &bytes);
        let a = micro::effects(&i).unwrap();
        assert_eq!((a.gpr_read, a.gpr_written), (r, writes), "{i:?}");
    }
}
