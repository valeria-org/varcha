//! Literal words follow MIPS64 MD00087 rev 6.06, particularly Tables A.16
//! (PCREL) and the COP2 instruction descriptions. Both byte orders consume the same logical fields.
#![cfg(all(feature = "asm", feature = "format"))]
use standard::{Bank, PcRelative::*, register};
use varcha_core::{Error, Flow, Instruction, Memory, Operand::*, Profile, State, Syntax};
use varcha_mips::*;

const IP: u64 = 0x1004;
const NEW: Profile = MIPS64.with_options(R6);
fn raw(p: Profile, w: u32) -> [u8; 4] {
    if p.options & BIG_ENDIAN == 0 {
        w.to_le_bytes()
    } else {
        w.to_be_bytes()
    }
}
fn checked(p: Profile, w: u32, text: &str) -> Instruction<'static> {
    let bytes = raw(p, w);
    let (i, state) =
        decode(p, &bytes, IP, State::default(), true).unwrap_or_else(|e| panic!("{w:08x} {e:?}"));
    assert_eq!(i.modifiers & DELAYED != 0, state != State::default());
    assert!(i.available);
    let mut rendered = String::new();
    format(&i, Syntax::Default, &mut rendered).unwrap();
    assert_eq!(rendered, text);
    let copy = standard_from_code(p, IP, i.code, i.operands()).unwrap();
    assert_eq!(i.effects, copy.effects);
    assert_eq!(i.modifiers, copy.modifiers);
    assert_eq!(i.flow, copy.flow);
    for inst in [&i, &copy] {
        let mut out = [0; 4];
        assert_eq!(encode(inst, IP, &mut []), Err(Error::Capacity(4)));
        assert_eq!(encode(inst, IP, &mut out), Ok(4));
        assert_eq!(out, bytes);
    }
    copy
}
fn rejected(p: Profile, w: u32, error: Error) {
    assert_eq!(
        decode(p, &raw(p, w), IP, State::default(), true).unwrap_err(),
        error,
        "{w:08x}"
    );
}
fn moved(i: &Instruction<'_>, ip: u64) -> Result<u32, Error> {
    let mut out = [0xaa; 4];
    encode(i, ip, &mut out).inspect_err(|_| assert_eq!(out, [0xaa; 4]))?;
    Ok(if i.profile.options & BIG_ENDIAN == 0 {
        u32::from_le_bytes(out)
    } else {
        u32::from_be_bytes(out)
    })
}

#[test]
fn pc_relative_scaling_alignment_and_wrap() {
    for endian in [0, BIG_ENDIAN] {
        let p = MIPS64.with_options(R6 | endian);
        for (form, word, text, t) in [
            (Addiupc, 0xece7ffe2, "addiupc $7, 0xf8c", 0xf8c),
            (Lwpc, 0xecefffe2, "lwpc $7, 0xf8c", 0xf8c),
            (Lwupc, 0xecf7ffe2, "lwupc $7, 0xf8c", 0xf8c),
            (Ldpc, 0xecfbfff1, "ldpc $7, 0xf88", 0xf88),
            (Auipc, 0xecfe0001, "auipc $7, 0x11004", 0x11004),
            (Aluipc, 0xecff0001, "aluipc $7, 0x10000", 0x10000),
        ] {
            let i = checked(p, word, text);
            assert_eq!(form.build(p, IP, 7, t).unwrap(), i);
            assert_eq!(i.effects.writes, 1);
            let load = matches!(form, Lwpc | Lwupc | Ldpc);
            assert_eq!(i.effects.reads, if load { 2 } else { 0 });
            let step = match form {
                Ldpc => 8,
                Auipc | Aluipc => 65536,
                _ => 4,
            };
            assert_eq!(moved(&i, IP + step), Ok(word - 1));
            assert_eq!(form.build(p, IP, 7, t + 1), Err(Error::Alignment));
            assert!(form.build(p, IP, 32, t).is_err());
            if matches!(form, Auipc) {
                assert_eq!(moved(&i, IP + 4), Err(Error::Alignment));
            }
            if matches!(form, Aluipc) {
                assert_eq!(moved(&i, IP + 4), Ok(word));
            }
            if load {
                let mut wrong = i;
                let Mem(ref mut m) = wrong.operands[1] else {
                    panic!()
                };
                m.width = 8;
                assert_eq!(moved(&wrong, IP), Err(Error::Operand));
            }
        }
        let p = MIPS32.with_options(R6 | endian);
        let i = Addiupc.build(p, 0xffff_fffc, 3, 0).unwrap();
        assert_eq!(moved(&i, 0xffff_fffc), Ok(0xec600001));
        assert_eq!(moved(&i, 0x100000), Ok(0xec640000));
        assert_eq!(moved(&i, 0x100004), Err(Error::Range));
        assert_eq!(Addiupc.build(p, 0, 3, 1 << 32), Err(Error::Range));
        rejected(p, 0xec180000, Error::Unsupported);
        rejected(p, 0xec100000, Error::Unsupported);
        rejected(p, 0xec1c0000, Error::Invalid);
        rejected(p, 0xec1dffff, Error::Invalid);
        rejected(MIPS64.with_options(endian), 0xec000000, Error::Unsupported);
    }
}

#[test]
fn release_width_and_field_checks() {
    for (p, w, text) in [
        (MIPS32, 0x70c31820, "clz $3, $6"),
        (NEW, 0x00c01850, "clz $3, $6"),
        (NEW, 0x00c01853, "dclo $3, $6"),
        (NEW, 0x00863885, "lsa $7, $4, $6, 3"),
        (NEW, 0x7c863be4, "dalign $7, $4, $6, 7"),
        (NEW, 0x3c87fdf3, "aui $7, $4, 65011"),
        (NEW, 0x7487fdf3, "daui $7, $4, 65011"),
        (NEW, 0x04e6fdf3, "dahi $7, $7, 65011"),
        (MIPS32, 0x04ecffff, "teqi $7, -1"),
        (MIPS32, 0x70000e3f, "sdbbp 56"),
        (NEW, 0x00000e0e, "sdbbp 56"),
        (NEW, 0x0417000d, "sigrie 13"),
    ] {
        checked(p, w, text);
    }
    let i = checked(MIPS32, 0x70660005, "msubu $3, $6");
    assert_eq!(
        (i.effects.reads, i.effects.writes, i.modifiers),
        (3, 0, READ_HI | READ_LO | WRITE_HI | WRITE_LO)
    );
    let mut lsa = checked(NEW, 0x00863805, "lsa $7, $4, $6, 1");
    for shift in [0, 5, u64::MAX] {
        lsa.operands[3] = Imm(shift);
        assert_eq!(moved(&lsa, IP), Err(Error::Range));
    }
    lsa.operands[3] = Imm(4);
    assert_eq!(moved(&lsa, IP), Ok(0x008638c5));
    let mut tied = checked(NEW, 0x04fe0017, "dati $7, $7, 23");
    tied.operands[1] = Reg(6);
    assert_eq!(moved(&tied, IP), Err(Error::Operand));
    rejected(NEW, 0x74000000, Error::Invalid);
    rejected(MIPS32.with_options(R6), 0x7487abcd, Error::Unsupported);
    rejected(MIPS32, 0x00c01850, Error::Unsupported);
    rejected(NEW, 0x70c31820, Error::Unsupported);
    rejected(NEW, 0x7c0000e0, Error::Unsupported);
    rejected(NEW, 0x0430abcd, Error::Invalid);
    rejected(NEW, 0x0431abcd, Error::Invalid);
    for w in [
        0x70c41820u32,
        0x00c03009,
        0x00c03409,
        0x07f00002,
        0x07f30002,
    ] {
        let bytes = w.to_le_bytes();
        let i = decode(MIPS32, &bytes, IP, State::default(), true)
            .unwrap()
            .0;
        assert_ne!(i.modifiers & UNPREDICTABLE, 0, "{w:08x}");
        assert_eq!(moved(&i, IP), Err(Error::Operand));
    }
}

#[test]
fn merge_transfers_and_hints() {
    let i = checked(MIPS32, 0x88c7ff88, "lwl $7, -120($6)");
    assert_eq!(i.modifiers, PARTIAL);
    assert_eq!((i.effects.reads, i.effects.writes), (3, 1));
    let i = checked(MIPS64, 0xb4c7ff88, "sdr $7, -120($6)");
    assert_eq!(i.modifiers, PARTIAL);
    assert_eq!((i.effects.reads, i.effects.writes), (1, 2));
    rejected(NEW, 0x88c7ff88, Error::Unsupported);
    let mut pref = checked(NEW, 0x7cc4c435, "pref 4, -120($6)");
    assert_eq!(
        pref.operands[1],
        Mem(Memory {
            base: 6,
            displacement: -120,
            ..Memory::default()
        })
    );
    pref.operands[0] = Imm(32);
    assert_eq!(moved(&pref, IP), Err(Error::Range));
    let p = MIPS32.with_options(EVA);
    let mut i = checked(p, 0x7cc7c42c, "lbe $7, -120($6)");
    assert_eq!((i.effects.reads, i.effects.writes), (2, 1));
    for d in [-257, -256, 255, 256] {
        i.operands[1] = Mem(Memory {
            base: 6,
            width: 8,
            displacement: d,
            ..Memory::default()
        });
        assert_eq!(moved(&i, IP).is_ok(), (-256..=255).contains(&d));
    }
    checked(p, 0x7cc7c419, "lwle $7, -120($6)");
    rejected(
        MIPS32.with_options(R6 | EVA),
        0x7cc7c419,
        Error::Unsupported,
    );
    checked(NEW, 0x04dfff88, "synci -120($6)");
}

#[test]
fn system_banks_and_optional_coprocessors() {
    for bank in [
        Bank::Hardware,
        Bank::Cop0,
        Bank::Cop2,
        Bank::Cop2Control,
        Bank::Shadow,
        Bank::Cop2Condition,
    ] {
        let count = if bank == Bank::Cop2Condition { 8 } else { 32 };
        for n in 0..count {
            assert_eq!(register(bank.id(n).unwrap()), Some((bank, n)));
        }
        assert_eq!(bank.id(count), Err(Error::Operand));
    }
    let i = checked(NEW, 0x7c0320fb, "rdhwr $3, $4, 3");
    assert_eq!(
        i.operands(),
        [Reg(3), Reg(Bank::Hardware.id(4).unwrap()), Imm(3)]
    );
    rejected(MIPS64, 0x7c0320fb, Error::Unsupported);
    let mut i = checked(MIPS32, 0x40072003, "mfc0 $7, $4, 3");
    i.operands[1] = Reg(Bank::Cop2.id(4).unwrap());
    assert_eq!(moved(&i, IP), Err(Error::Operand));
    checked(NEW, 0x41473000, "rdpgpr $6, $7");
    checked(NEW, 0x41c73000, "wrpgpr $6, $7");
    checked(NEW, 0x42000460, "wait 17");
    let eretnc = 0x42000058u32.to_le_bytes();
    let i = decode(MIPS32, &eretnc, IP, State::default(), true)
        .unwrap()
        .0;
    assert!(!i.available);
    assert_eq!(moved(&i, IP), Err(Error::Profile));
    assert_eq!(
        checked(MIPS32.with_options(LLB), 0x42000058, "eretnc").flow,
        Flow::Return
    );
    rejected(MIPS32.with_options(LLB | MIPS16), 0, Error::Profile);
    let p = MIPS32.with_options(COP2);
    let i = checked(p, 0x48e723ff, "mthc2 $7, $4, 1023");
    assert_eq!((i.effects.reads, i.effects.writes), (3, 2));
    checked(p, 0x48472000, "cfc2 $7, $4, 0");
    checked(p, 0x48c72000, "ctc2 $7, $4, 0");
    checked(p, 0x4bffffff, "cop2 33554431");
    checked(p, 0xc8c7ff88, "lwc2 $7, -120($6)");
    let mut i = checked(
        MIPS32.with_options(COP2 | R6),
        0x49473788,
        "lwc2 $7, -120($6)",
    );
    for d in [-1025, -1024, 1023, 1024] {
        i.operands[1] = Mem(Memory {
            base: 6,
            width: 32,
            displacement: d,
            ..Memory::default()
        });
        assert_eq!(moved(&i, IP).is_ok(), (-1024..=1023).contains(&d));
    }
    for w in [
        0x48e723ff_u32,
        0x4bffffff,
        0xc8c7ff88,
        0x49010040,
        0x7cc7c42c,
    ] {
        let bytes = w.to_le_bytes();
        let i = decode(MIPS32, &bytes, IP, State::default(), true)
            .unwrap()
            .0;
        assert!(!i.available);
        assert_eq!(moved(&i, IP), Err(Error::Profile));
        assert_eq!(
            standard_from_code(MIPS32, IP, i.code, i.operands()),
            Err(Error::Profile)
        );
        for n in 0..4 {
            assert_eq!(
                decode(MIPS32, &bytes[..n], IP, State::default(), false).unwrap_err(),
                Error::NeedMore(4 - n)
            );
            assert_eq!(
                decode(MIPS32, &bytes[..n], IP, State::default(), true).unwrap_err(),
                Error::Truncated
            );
        }
    }
    rejected(p, 0x48272003, Error::Unsupported);
    rejected(p, 0x49473788, Error::Unsupported);
    rejected(NEW, 0x49010040, Error::Unsupported);
    rejected(NEW, 0x40072008, Error::Unsupported);
    for option in [COP2, XPA, TLBINV] {
        rejected(MIPS32.with_options(option | MIPS16), 0, Error::Profile);
    }
}

#[test]
fn branch_dependencies_and_delay_restrictions() {
    let p = MIPS32.with_options(COP2);
    let i = checked(p, 0x490bffe2, "bc2tl $cc2, 0xf90");
    assert_eq!(i.modifiers, DELAYED | LIKELY);
    assert_eq!(i.flow, Flow::Conditional);
    let branch = 0x490bffe2u32.to_le_bytes();
    let (i, s) = decode(p, &branch, IP, State::default(), true).unwrap();
    let slot = [0; 4];
    let follower = decode(p, &slot, IP + 4, s, true).unwrap().0;
    assert_eq!(follower.modifiers, SLOT | ANNUL_ON_FALSE);
    assert_eq!(
        decode(MIPS32, &slot, IP + 4, s, true).unwrap_err(),
        Error::Context
    );
    let mut pair = [0; 8];
    assert_eq!(encode_pair(&i, &follower, IP + 4, &mut pair), Ok(8));
    assert_eq!(pair[..4], 0x490bffe1u32.to_le_bytes());
    assert_eq!(
        checked(p, 0x74000080, "jalx 0x200").modifiers,
        LINK | DELAYED | EXCHANGE
    );
    assert_eq!(
        checked(p, 0x00c00408, "jr.hb $6").modifiers,
        HAZARD_BARRIER | DELAYED
    );
    assert_eq!(
        checked(NEW, 0x00c01c09, "jalr.hb $3, $6").modifiers,
        HAZARD_BARRIER | DELAYED | LINK
    );
    let nal = checked(NEW, 0x0410abcd, "nal 43981");
    assert_eq!((nal.flow, nal.modifiers), (Flow::Next, LINK | DELAYED));
    assert_eq!(moved(&nal, 0x2004), Ok(0x0410abcd));
    let orig = 0x04110000u32.to_le_bytes();
    let (_, state) = decode(NEW, &orig, IP, State::default(), true).unwrap();
    let b = checked(NEW, 0x20640001, "beqc $3, $4, 0x100c");
    for w in [
        0x04100000_u32,
        0x42000018,
        0x42000058,
        0x4200001f,
        0x42000020,
    ] {
        let word = w.to_le_bytes();
        let i = decode(NEW, &word, IP + 4, State::default(), true)
            .unwrap()
            .0;
        assert_eq!(check_fallthrough(&b, &i), Err(Error::Context));
        assert_eq!(
            decode(NEW, &word, IP + 4, state, true).unwrap_err(),
            Error::Context
        );
    }
}
