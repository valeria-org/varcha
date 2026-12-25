//! Power ISA 3.1C-rc3, Books I–III. LLVM 23.1.5 independent words
//! except BCTAR[L] and PNOP, taken from the ISA diagrams.
use varcha_core::{Error, Flow, Instruction, Operand::*, Profile, State};
use varcha_power::{
    extended::{self, Family, Op, special::*},
    *,
};

const FULL: Profile = PPC64.with_options(POWER10);
const P9: Profile = PPC64.with_options(POWER9);
const P8: Profile = PPC64.with_options(POWER8);
const DRN: u64 = 7 << 32;
const FR_FI: u64 = 3 << 17;
const FPRF: u64 = 31 << 12;
const FPCC: u64 = 15 << 12;

fn one(word: u32) -> Instruction<'static> {
    let bytes = word.to_be_bytes();
    let i = decode(FULL, &bytes, 0, State::default(), true).unwrap().0;
    assert!(i.available);
    assert_eq!(i.advance, 4);
    let op = Op::of(&i).unwrap();
    assert_eq!(op.code(), i.code);
    assert_eq!(op.mnemonic(), i.mnemonic);
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 4];
        encode(&i, 0, &mut out).unwrap();
        assert_eq!(out, bytes);
    }
    let mut out = Instruction::new(FULL, 0, &[], i.code, i.mnemonic);
    out.effects = i.effects;
    out.flow = i.flow;
    out.modifiers = i.modifiers;
    out.advance = i.advance;
    for (dst, src) in out.operands.iter_mut().zip(i.operands()) {
        *dst = match *src {
            Reg(r) => Reg(r),
            Imm(v) => Imm(v),
            Signed(v) => Signed(v),
            Mem(m) => Mem(m),
            _ => panic!(),
        };
    }
    out
}

#[test]
fn decimal_pairs_and_rounding_sources() {
    for (word, name, pairs, read, write, drn) in [
        (0xffc4_3005u32, "daddq.", 7, 0xf0, 3 << 30, true),
        (0xffc5_6647, "drrndq.", 5, 0x3020, 3 << 30, true),
        (0xfd03_2544, "dtstsfq", 4, 0x38, 0, false),
        (0xfc90_3286, "dquaiq", 6, 0xc0, 0x30, false),
        (0xfc81_36c6, "drintxq", 6, 0xc0, 0x30, false),
        (0xfc48_2285, "ddedpdq.", 6, 0x30, 0xc, false),
        (0xec60_2a05, "dctdp.", 0, 0x20, 8, false),
    ] {
        let i = one(word);
        assert_eq!(i.mnemonic, name);
        assert!(integer::effects(&i).is_none());
        let m = extended::info(&i).unwrap();
        assert_eq!(m.family, Family::Decimal);
        assert_eq!(
            (m.pair_operands, m.fpr_read, m.fpr_written),
            (pairs, read, write)
        );
        assert_eq!((m.vsr_read, m.vsr_written), (read.into(), write.into()));
        assert_eq!(m.fpscr_read & DRN != 0, drn);
        assert_eq!(i.modifiers & RECORD != 0, name.ends_with('.'));
        if name.ends_with('.') {
            assert_eq!(i.effects.written, CR1);
            assert_eq!(m.fpscr_read & 0xf000_0000, 0xf000_0000);
        }
        let fp = fp::effects(&i).unwrap();
        assert_eq!((fp.fpr_read, fp.fpr_written), (read, write));
        assert_eq!(fp.fpscr_undefined, if name == "dctdp." { FR_FI } else { 0 });
        assert_eq!(fp.fpscr_written != 0, name != "ddedpdq.");
    }
    let d = one(0xfc90_3286);
    assert_eq!(
        d.operands(),
        &[Signed(-16), Reg(FPR + 4), Reg(FPR + 6), Imm(1)]
    );
    assert_eq!((d.effects.reads, d.effects.writes), (4, 2));
    let sf = one(0xfdbf_6546);
    assert_eq!(sf.operands(), &[Imm(3), Imm(63), Reg(FPR + 12)]);
    assert_eq!(sf.effects.written, 0xf0000);
    assert_eq!(extended::info(&sf).unwrap().fpscr_written, FPCC);
    let class = one(0xfd06_e184);
    assert_eq!(class.effects.cleared, 0x0050_0000);
    assert_eq!(class.operands(), &[Imm(2), Reg(FPR + 6), Imm(56)]);
}

#[test]
fn mixed_banks_and_binary_quad() {
    for (word, read, write) in [(0xfc40_3fc4, 1u64 << 39, 12), (0xfce1_17c4, 12, 1u64 << 39)] {
        let i = one(word);
        let m = extended::info(&i).unwrap();
        assert_eq!((m.vsr_read, m.vsr_written), (read, write));
        assert_eq!(fp::effects(&i).unwrap().fpr_read, read as u32);
        assert_eq!(vector::effects(&i).unwrap().vsr_written, write);
        assert_eq!(
            m.fpscr_undefined,
            if word == 0xfce1_17c4 { FPRF } else { 0 }
        );
        assert!(m.fpscr_read & DRN != 0);
    }
    for (word, name, reads, rn, odd) in [
        (0xfc44_3008, "xsaddqp", 6, true, false),
        (0xfc44_3009, "xsaddqpo", 6, false, true),
        (0xfc67_4b09, "xsmaddqpo", 7, false, true),
        (0xfc41_1a0a, "xsrqpi", 4, false, false),
        (0xfc40_1e0b, "xsrqpix", 4, true, false),
        (0xfc1f_3088, "xscmpeqqp", 6, false, false),
        (0xfc71_2688, "xscvqpudz", 2, false, false),
        (0xfc68_2688, "xscvqpsqz", 2, false, false),
        (0xfc74_2688, "xscvqpdp", 2, true, false),
        (0xfdff_2588, "xststdcqp", 2, false, false),
        (0xfc88_1e48, "xsnabsqp", 2, false, false),
    ] {
        let i = one(word);
        assert_eq!((i.mnemonic, i.effects.reads), (name, reads));
        let m = extended::info(&i).unwrap();
        assert_eq!(m.family, Family::BinaryQuad);
        assert_eq!(m.round_to_odd, odd);
        assert_eq!(m.fpscr_read & 3 != 0, rn);
        assert_eq!(m.fpscr_read & DRN, 0);
        assert_eq!(
            m.fpscr_undefined,
            if name.ends_with('z') { FPRF } else { 0 }
        );
        assert_eq!(m.fpscr_written != 0, name != "xsnabsqp");
        assert_eq!(i.modifiers & RECORD, 0);
        assert_eq!(vector::effects(&i).unwrap().vsr_read, m.vsr_read);
        assert!(fp::effects(&i).is_none());
        assert!(integer::effects(&i).is_none());
    }
    let i = one(0xfc67_4b09);
    let m = extended::info(&i).unwrap();
    assert_eq!((m.vsr_read, m.vsr_written), (0x288 << 32, 8 << 32));
    let class = one(0xfdff_2588);
    assert_eq!(class.operands(), &[Imm(3), Reg(VR + 4), Imm(127)]);
    assert_eq!(class.effects.cleared, 0x50000);
    assert_eq!(class.effects.written, 0xf0000);
}

#[test]
fn malformed_and_reserved() {
    for word in [
        0xffe4_3005u32,
        0xffc5_3005,
        0xffc4_3805, // odd DADDQ pair
        0xfc91_3287 ^ 1 << 21,
        0xfc40_47c4 ^ 1 << 21, // odd FRTp
        0xfdbf_6547,
        0xfc1f_3089,
        0xfc88_1e49,
        0x7c00_fda4,
        0x4c00_2124,
        0x7c10_035c,
    ] {
        assert_eq!(
            decode(FULL, &word.to_be_bytes(), 0, State::default(), true),
            Err(Error::Invalid),
            "{word:08x}"
        );
    }
    for word in [
        0x4400_0062u32,
        0x4400_0fe2,
        0xfc40_1a0a,
        0xfc40_1c0b,
        0xfc40_1a4a,
    ] {
        let raw = word.to_be_bytes();
        let i = decode(FULL, &raw, 0, State::default(), true).unwrap().0;
        assert!(!i.available);
        assert!(extended::info(&i).is_none());
        assert_eq!(i.effects.reads | i.effects.writes, 0);
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
    }
    for (p, word) in [
        (PPC32, 0x0823_fff9u32),
        (PPC64, 0x7fff_fa5c),
        (P8, 0xfc44_3008),
        (P8, 0xfdbf_6546),
        (P8, 0x4400_0001),
        (P9, 0xfc1f_3088),
        (P9, 0x7c03_fda4),
        (P9, 0xfce1_17c4),
    ] {
        assert_eq!(
            decode(p, &word.to_be_bytes(), 0, State::default(), true),
            Err(Error::Unsupported)
        );
    }
}

#[test]
fn book_one_control() {
    let i = one(0x7c03_fda4);
    assert_eq!(i.mnemonic, "hashst");
    let Mem(m) = i.operands[1] else { panic!() };
    assert_eq!((m.base, m.width, m.displacement), (3, 64, -512));
    assert_eq!(integer::effects(&i).unwrap().gpr_read, 0x8000_0008);
    assert_eq!((i.effects.reads, i.effects.writes), (1, 2));
    assert_eq!(extended::info(&i).unwrap().special_read, HASHKEYR);
    let check = one(0x7fff_1de5);
    let Mem(m) = check.operands[1] else { panic!() };
    assert_eq!((m.base, m.width, m.displacement), (31, 64, -8));
    assert_eq!((check.effects.reads, check.effects.writes), (3, 0));
    assert!(extended::info(&check).unwrap().conditional_trap);
    let index = one(0x7fff_fa5c);
    assert_eq!(index.operands(), &[Reg(31), Imm(1023)]);
    assert_eq!(extended::info(&index).unwrap().special_read, BHRB);
    assert_eq!(
        extended::info(&one(0x7c00_035c)).unwrap().special_written,
        BHRB
    );
    let r = one(0x4c00_0924);
    assert_eq!(r.flow, Flow::Return);
    assert_eq!(
        extended::info(&r).unwrap().special_read,
        EBBRR | BESCR | MSR
    );
    let sc = one(0x4400_0042);
    assert_eq!(
        extended::info(&sc).unwrap().special_written,
        SRR0 | SRR1 | MSR
    );
    let scv = one(0x4400_0fe1);
    assert_eq!(scv.operands(), &[Imm(127)]);
    assert_eq!(scv.modifiers, WRITE_CTR | WRITE_LR);
    assert_eq!(
        extended::info(&scv).unwrap().ctr_undefined,
        (15 << 27) | (63 << 16)
    );
    assert_eq!(
        extended::info(&scv).unwrap().special_written,
        CTR | LR | MSR
    );
    assert_eq!(one(0x7c03_2008).flow, Flow::Next);
    assert_eq!(one(0x0fe3_fff9).flow, Flow::Trap);
    assert!(extended::info(&one(0x0823_fff9)).unwrap().conditional_trap);
}

#[test]
fn branch_target_register() {
    for bo in 0..32u32 {
        for bi in 0..32u32 {
            for bh in 0..4 {
                for lk in 0..2 {
                    let i = one(0x4c00_0460 | bo << 21 | bi << 16 | bh << 11 | lk);
                    let m = extended::info(&i).unwrap();
                    assert_eq!(
                        i.flow,
                        if lk != 0 {
                            Flow::Call
                        } else if bo & 20 == 20 {
                            Flow::Indirect
                        } else {
                            Flow::Conditional
                        }
                    );
                    assert_eq!(
                        i.effects.read,
                        if bo & 16 == 0 { 1 << (31 - bi) } else { 0 }
                    );
                    let ctr = if bo & 4 == 0 { CTR } else { 0 };
                    assert_eq!(m.special_read, TAR | ctr);
                    assert_eq!(m.special_written, ctr | if lk != 0 { LR } else { 0 });
                    if bh == 1 || bh == 2 {
                        assert!(m.reserved_hint);
                    }
                }
            }
        }
    }
}

#[test]
fn prefixed_nop() {
    for (suffix, valid) in [
        (0u32, true),
        (0x6000_0000, true),
        (0x4c00_012c, true),
        (0x7c01_0124, true),
        (0x4800_0000, false),
        (0x4000_0000, false),
        (0x4e80_0020, false),
        (0x4e80_0420, false),
        (0x4e80_0460, false),
        (0x4c00_0924, false),
        (0x4400_0002, false),
        (0x4400_0001, false),
        (0x4c00_0024, false),
        (0x4c00_00a4, false),
        (0x4c00_0224, false),
        (0x4c00_0264, false),
        (0x7c00_0124, false),
        (0x7c00_0164, false),
        (0x0000_0200, false),
    ] {
        let mut raw = [7, 0, 0, 0, 0, 0, 0, 0];
        raw[4..].copy_from_slice(&suffix.to_be_bytes());
        let i = decode(FULL, &raw, 56, State::default(), true).unwrap().0;
        assert_eq!((i.mnemonic, i.available, i.advance), ("pnop", valid, 8));
        assert_eq!(i.operands(), &[Imm(suffix.into())]);
        assert_eq!(
            decode(FULL, &raw, 60, State::default(), true),
            Err(Error::Alignment)
        );
        assert_eq!(
            decode(P9, &raw, 56, State::default(), true),
            Err(Error::Unsupported)
        );
        #[cfg(feature = "encode")]
        {
            let mut out = [0xcc; 8];
            if valid {
                assert_eq!(encode(&i, 60, &mut out), Err(Error::Alignment));
                assert_eq!(encode(&i, 64, &mut out), Ok(8));
                assert_eq!(out, raw);
            } else {
                assert_eq!(encode(&i, 64, &mut out), Err(Error::Profile));
                assert_eq!(out, [0xcc; 8]);
            }
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn checked_edits() {
    let op = Op::select("DQUAIQ").unwrap();
    let mut i = op
        .assemble(FULL, 0, &[Signed(-16), Reg(FPR + 4), Reg(FPR + 6), Imm(1)])
        .unwrap();
    assert_eq!(i.code, 0xfc00_0086);
    let mut out = [0; 4];
    encode(&i, 0, &mut out).unwrap();
    assert_eq!(out, 0xfc90_3286u32.to_be_bytes());
    i.operands[0] = Signed(16);
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Range));
    i.operands[0] = Signed(0);
    i.operands[1] = Reg(FPR + 5);
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Invalid));
    i.operands[1] = Reg(VR + 4);
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Operand));
    assert_eq!(
        Op::select("sc").unwrap().assemble(FULL, 0, &[Imm(3)]),
        Err(Error::Invalid)
    );
    assert_eq!(
        Op::select("pnop")
            .unwrap()
            .assemble(FULL, 0, &[Imm(0x4800_0000)]),
        Err(Error::Invalid)
    );
    assert_eq!(
        Op::select("xsrqpi")
            .unwrap()
            .assemble(FULL, 0, &[Imm(0), Reg(VR), Reg(VR + 1), Imm(1)]),
        Err(Error::Invalid)
    );
    let mut transfer = one(0x7c03_fda4);
    let Mem(mut m) = transfer.operands[1] else {
        panic!()
    };
    for (d, e) in [
        (8, Error::Range),
        (-513, Error::Alignment),
        (-520, Error::Range),
    ] {
        m.displacement = d;
        transfer.operands[1] = Mem(m);
        assert_eq!(encode(&transfer, 0, &mut []), Err(e));
    }
}
