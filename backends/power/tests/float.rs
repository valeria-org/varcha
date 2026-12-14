use varcha_core::{Error, Instruction, Profile, State};
use varcha_power::{fp::*, *};

// Assembled independently with LLVM 23.1.5 for powerpc and powerpc64le.
// The numeric LLVM operands are spelled with Varcha's register prefixes.
const LLVM: &[(Op, u32, &str)] = &[
    (FADD, 0xffe0282a, "fadd f31, f0, f5"),
    (FADD, 0xffe0282b, "fadd. f31, f0, f5"),
    (FADDS, 0xefc1a82b, "fadds. f30, f1, f21"),
    (FSUB, 0xffb50829, "fsub. f29, f21, f1"),
    (FSUBS, 0xeca64028, "fsubs f5, f6, f8"),
    (FMUL, 0xfd2604b2, "fmul f9, f6, f18"),
    (FMULS, 0xed1101f3, "fmuls. f8, f17, f7"),
    (FDIV, 0xfc3f7024, "fdiv f1, f31, f14"),
    (FDIVS, 0xed1f0025, "fdivs. f8, f31, f0"),
    (FSQRT, 0xfe20282c, "fsqrt f17, f5"),
    (FSQRTS, 0xee40f02d, "fsqrts. f18, f30"),
    (FRE, 0xfca09830, "fre f5, f19"),
    (FRES, 0xefe00831, "fres. f31, f1"),
    (FRSQRTE, 0xfe600035, "frsqrte. f19, f0"),
    (FRSQRTES, 0xed402834, "frsqrtes f10, f5"),
    (FMADD, 0xfc2220fa, "fmadd f1, f2, f3, f4"),
    (FMADDS, 0xed80317b, "fmadds. f12, f0, f5, f6"),
    (FMSUB, 0xfc738ff8, "fmsub f3, f19, f31, f17"),
    (FMSUBS, 0xed4811b8, "fmsubs f10, f8, f6, f2"),
    (FNMADD, 0xfe8829fe, "fnmadd f20, f8, f7, f5"),
    (FNMADDS, 0xee662ffe, "fnmadds f19, f6, f31, f5"),
    (FNMSUB, 0xfd0729bd, "fnmsub. f8, f7, f6, f5"),
    (FNMSUBS, 0xec398fbc, "fnmsubs f1, f25, f30, f17"),
    (FSEL, 0xff9dffaf, "fsel. f28, f29, f30, f31"),
    (FTDIV, 0xfd80f900, "ftdiv 3, f0, f31"),
    (FTSQRT, 0xff009940, "ftsqrt 6, f19"),
    (FCMPO, 0xfc80f840, "fcmpo 1, f0, f31"),
    (FCMPU, 0xff9f0000, "fcmpu 7, f31, f0"),
    (FMR, 0xfee0c090, "fmr f23, f24"),
    (FNEG, 0xfd000051, "fneg. f8, f0"),
    (FABS, 0xfca08a10, "fabs f5, f17"),
    (FNABS, 0xfc801911, "fnabs. f4, f3"),
    (FCPSGN, 0xfff13810, "fcpsgn f31, f17, f7"),
    (FRSP, 0xff80e819, "frsp. f28, f29"),
    (FCTID, 0xfca0265c, "fctid f5, f4"),
    (FCTIDZ, 0xffe01e5f, "fctidz. f31, f3"),
    (FCTIDU, 0xfd001f5c, "fctidu f8, f3"),
    (FCTIDUZ, 0xfc80375e, "fctiduz f4, f6"),
    (FCTIW, 0xfe60101d, "fctiw. f19, f2"),
    (FCTIWZ, 0xfca0201e, "fctiwz f5, f4"),
    (FCTIWU, 0xfd00191d, "fctiwu. f8, f3"),
    (FCTIWUZ, 0xfca0211e, "fctiwuz f5, f4"),
    (FCFID, 0xfc20169c, "fcfid f1, f2"),
    (FCFIDU, 0xfce0379d, "fcfidu. f7, f6"),
    (FCFIDS, 0xef60ae9c, "fcfids f27, f21"),
    (FCFIDUS, 0xefe0079c, "fcfidus f31, f0"),
    (FRIN, 0xfce06310, "frin f7, f12"),
    (FRIZ, 0xfd006350, "friz f8, f12"),
    (FRIM, 0xfd2063d0, "frim f9, f12"),
    (FRIP, 0xfd406390, "frip f10, f12"),
    (MFFS, 0xfe60048e, "mffs f19"),
    (MFFS, 0xfe60048f, "mffs. f19"),
    (MFFSCE, 0xfc61048e, "mffsce f3"),
    (MFFSCDRN, 0xfc946c8e, "mffscdrn f4, f13"),
    (MFFSCDRNI, 0xfcb53c8e, "mffscdrni f5, 7"),
    (MFFSCRN, 0xfcd6fc8e, "mffscrn f6, f31"),
    (MFFSCRNI, 0xfcf71c8e, "mffscrni f7, 3"),
    (MFFSL, 0xfff8048e, "mffsl f31"),
    (MCRFS, 0xff940080, "mcrfs 7, 5"),
    (MTFSFI, 0xfc80e10c, "mtfsfi 1, 14"),
    (MTFSFI, 0xfd01910d, "mtfsfi. 2, 9, 1"),
    (MTFSF, 0xfd02fd8e, "mtfsf 129, f31"),
    (MTFSF, 0xfe060d8f, "mtfsf. 3, f1, 1, 0"),
    (MTFSF, 0xfc031d8e, "mtfsf 1, f3, 0, 1"),
    (MTFSB0, 0xffe0008c, "mtfsb0 31"),
    (MTFSB1, 0xfc00004c, "mtfsb1 0"),
    (LFS, 0xc3e08000, "lfs f31, -32768(0)"),
    (LFSU, 0xc5297fff, "lfsu f9, 32767(r9)"),
    (LFD, 0xc8870063, "lfd f4, 99(r7)"),
    (LFDU, 0xcce80011, "lfdu f7, 17(r8)"),
    (STFS, 0xd3ffffff, "stfs f31, -1(r31)"),
    (STFSU, 0xd7ff0008, "stfsu f31, 8(r31)"),
    (STFD, 0xdbc50040, "stfd f30, 64(r5)"),
    (STFDU, 0xdc6afc00, "stfdu f3, -1024(r10)"),
    (LFSX, 0x7fc0042e, "lfsx f30, 0, r0"),
    (LFSUX, 0x7fde046e, "lfsux f30, r30, r0"),
    (LFDX, 0x7d8d74ae, "lfdx f12, r13, r14"),
    (LFDUX, 0x7c221cee, "lfdux f1, r2, r3"),
    (LFIWAX, 0x7d0956ae, "lfiwax f8, r9, r10"),
    (LFIWZX, 0x7d6c6eee, "lfiwzx f11, r12, r13"),
    (STFSX, 0x7c20fd2e, "stfsx f1, 0, r31"),
    (STFSUX, 0x7c221d6e, "stfsux f1, r2, r3"),
    (STFDX, 0x7d8d75ae, "stfdx f12, r13, r14"),
    (STFDUX, 0x7d6c6dee, "stfdux f11, r12, r13"),
    (STFIWX, 0x7e7f07ae, "stfiwx f19, r31, r0"),
];

// Power ISA 3.1C Book I §§4.6.4–5. LLVM 23.1.5 lacks these mnemonics.
const SPEC: &[(Op, u32, &str)] = &[
    (FMRGEW, 0xfc653f8c, "fmrgew f3, f5, f7"),
    (FMRGOW, 0xfc653e8c, "fmrgow f3, f5, f7"),
    (LFDP, 0xe7c0ffb8, "lfdp f30, -72(0)"),
    (STFDP, 0xf41f0004, "stfdp f0, 4(r31)"),
    (LFDPX, 0x7c0a4e2e, "lfdpx f0, r10, r9"),
    (STFDPX, 0x7fc3272e, "stfdpx f30, r3, r4"),
];

fn check(p: Profile, bytes: &[u8], op: Op, text: &str) {
    let state = State::default();
    let ip = 0x1000;
    for n in 0..bytes.len() {
        assert!(matches!(
            decode(p, &bytes[..n], ip, state, false),
            Err(Error::NeedMore(_))
        ));
        assert_eq!(
            decode(p, &bytes[..n], ip, state, true),
            Err(Error::Truncated)
        );
    }
    let i = decode(p, bytes, ip, state, true).unwrap().0;
    let mnemonic = text.split_once(' ').unwrap().0;
    let rc = mnemonic.ends_with('.');
    assert_eq!(i.mnemonic, mnemonic);
    assert_eq!(
        i.code,
        op.code() | u32::from(rc || i.modifiers & PC_RELATIVE != 0)
    );
    assert_eq!(i.modifiers & RECORD != 0, rc);
    let access = effects(&i).unwrap();
    assert_eq!(access.fpscr_written != 0, i.modifiers & WRITE_FPSCR != 0);
    assert_eq!(access.fpscr_read != 0, i.modifiers & READ_FPSCR != 0);
    #[cfg(feature = "encode")]
    {
        let mut out = [0xa5; 8];
        assert_eq!(
            encode(&i, ip, &mut out[..bytes.len() - 1]),
            Err(Error::Capacity(bytes.len()))
        );
        assert_eq!(out, [0xa5; 8]);
        assert_eq!(encode(&i, ip, &mut out), Ok(bytes.len()));
        assert_eq!(&out[..bytes.len()], bytes);
    }
    #[cfg(feature = "asm")]
    {
        let rebuilt = assemble(p, ip, op, rc, i.operands()).unwrap();
        assert_eq!(rebuilt, Instruction { bytes: &[], ..i });
    }
    #[cfg(feature = "format")]
    {
        let mut s = String::new();
        format_aliases(&i, true, &mut s).unwrap();
        assert_eq!(s, text);
    }
}

#[test]
fn scalar_llvm_and_isa_examples() {
    let mut ids = std::collections::BTreeSet::new();
    for &(op, word, text) in LLVM.iter().chain(SPEC) {
        ids.insert(op.code());
        for p in [PPC32, PPC64] {
            check(p, &word.to_be_bytes(), op, text);
            check(p.with_options(LITTLE_ENDIAN), &word.to_le_bytes(), op, text);
        }
    }
    assert_eq!(ids.len(), 86);
}

#[test]
fn power10_llvm_prefixed_examples() {
    for (op, pair, text) in [
        (PLFS, 0x06020000_c3e00000u64, "plfs f31, -8589934592(0), 0"),
        (PLFD, 0x0601ffff_c83fffff, "plfd f1, 8589934591(r31), 0"),
        (PSTFS, 0x06100000_d0a00020, "pstfs f5, 0x1020(pc), 1"),
        (PSTFD, 0x0613ffff_d980ffe0, "pstfd f12, 0xfe0(pc), 1"),
    ] {
        let bytes = pair.to_be_bytes();
        let p = PPC64.with_options(POWER10);
        check(p, &bytes, op, text);
        check(
            p.with_options(POWER10 | LITTLE_ENDIAN),
            &pair.rotate_right(32).to_le_bytes(),
            op,
            text,
        );
        assert_eq!(
            decode(PPC64, &bytes, 0, State::default(), true),
            Err(Error::Unsupported)
        );
        assert_eq!(
            decode(p, &bytes, 60, State::default(), true),
            Err(Error::Alignment)
        );
        #[cfg(feature = "encode")]
        if matches!(op, PSTFS | PSTFD) {
            let i = decode(p, &bytes, 0x1000, State::default(), true).unwrap().0;
            let mut out = [0; 8];
            encode(&i, 0x2000, &mut out).unwrap();
            let moved = decode(p, &out, 0x2000, State::default(), true).unwrap().0;
            assert_eq!(i.operands, moved.operands);
            assert_eq!(encode(&i, 0x1000000000, &mut []), Err(Error::Range));
        }
    }
}

fn classic(bytes: &[u8]) -> Instruction<'_> {
    decode(PPC32, bytes, 0, State::default(), true).unwrap().0
}

#[test]
fn record_writes_cr1_and_samples_the_fpscr_summary() {
    let mut ids = std::collections::BTreeSet::new();
    for &(op, word, text) in LLVM.iter().chain(SPEC) {
        if !matches!(word >> 26, 59 | 63)
            || matches!(
                op,
                FMRGEW
                    | FMRGOW
                    | FTDIV
                    | FTSQRT
                    | FCMPU
                    | FCMPO
                    | MFFSCE
                    | MFFSCDRN
                    | MFFSCDRNI
                    | MFFSCRN
                    | MFFSCRNI
                    | MFFSL
                    | MCRFS
            )
        {
            continue;
        }
        ids.insert(op.code());
        let (mnemonic, operands) = text.split_once(' ').unwrap();
        let plain = mnemonic.trim_end_matches('.');
        for rc in [false, true] {
            let bytes = (word & !1 | u32::from(rc)).to_be_bytes();
            let suffix = if rc { "." } else { "" };
            check(PPC64, &bytes, op, &format!("{plain}{suffix} {operands}"));
            let i = classic(&bytes);
            assert_eq!(i.effects.written, if rc { CR1 } else { 0 });
            assert_eq!(i.modifiers & (READ_XER | WRITE_XER), 0);
            if rc {
                assert_eq!(effects(&i).unwrap().fpscr_read & 0xf0000000, 0xf0000000);
            }
        }
    }
    assert_eq!(ids.len(), 50);
}

#[test]
fn evidence_for_register_masks_and_status() {
    let access = |word: u32| effects(&classic(&word.to_be_bytes())).unwrap();
    let fma = access(0xfc2220fa);
    assert_eq!((fma.fpr_read, fma.fpr_written), (0b11100, 2));
    assert_eq!((fma.gpr_read, fma.gpr_written), (0, 0));
    assert_eq!(fma.fpscr_written, 0xfb97f000);
    assert_eq!(access(0xfca0201e).fpscr_undefined, 0x1f000);
    assert_eq!(access(0xfca09830).fpscr_undefined, 0x02060000);
    assert_eq!(access(0xfd000051).fpscr_written, 0);
    assert_eq!(access(0xfd000051).fpscr_read, 0xf0000000);
    assert_eq!(access(0xfee0c090).fpscr_read, 0);
    assert_eq!(access(0xff9dffaf).fpscr_written, 0);
    assert_eq!(access(0xff009940).fpscr_written, 0);
    assert_eq!(access(0xfc80f840).fpscr_written, 0xe108f000);
    assert_eq!(access(0xff9f0000).fpscr_written, 0xe100f000);
    assert_eq!(access(0xfcf71c8e).fpscr_written, 3);
    assert_eq!(access(0xfcb53c8e).fpscr_written, 7 << 32);
    assert_eq!(access(0xfc031d8e).fpscr_written, 7 << 32);
    assert_eq!(access(0xff940080).fpscr_written, 0x60000700);
    assert_eq!(access(0xfe60048e).fpscr_written, 0);
    assert_eq!(access(0xffe0008c).fpscr_written, 1);
    assert_eq!(access(0xfc00004c).fpscr_written, 1 << 31);
    for bf in 0..8 {
        for op in [FTDIV, FTSQRT, FCMPU, FCMPO, MCRFS] {
            let bytes = (op.code() | bf << 23).to_be_bytes();
            let i = classic(&bytes);
            assert_eq!(i.effects.written, CR0 >> (bf * 4));
            assert_eq!(i.effects.writes, 0);
        }
    }
    let indexed = access(0x7fde046e);
    assert_eq!(
        (indexed.gpr_read, indexed.gpr_written),
        (1 << 30 | 1, 1 << 30)
    );
    assert_eq!((indexed.fpr_read, indexed.fpr_written), (0, 1 << 30));
    assert_eq!(access(0x7fc0042e).gpr_read, 1);
    assert_eq!(access(0xc3e08000).gpr_read, 0);
    assert_eq!(access(0xe7c0ffb8).fpr_written, 3 << 30);
    assert_eq!(access(0x7fc3272e).fpr_read, 3 << 30);
    assert_eq!(
        effects(&classic(&0x38600001u32.to_be_bytes())),
        Option::None
    );
}

#[test]
fn reserved_fields_and_impossible_addressing() {
    let s = State::default();
    for word in [
        FADD.code() | 1 << 6,
        FMUL.code() | 1 << 11,
        FNEG.code() | 1 << 16,
        FSQRT.code() | 1 << 16,
        FSQRTS.code() | 1 << 6,
        FTSQRT.code() | 1 << 16,
        FCMPU.code() | 1,
        FCMPO.code() | 1 << 21,
        FMRGEW.code() | 1,
        MCRFS.code() | 1 << 16,
        MTFSFI.code() | 1 << 11,
        MTFSFI.code() | 1 << 17,
        MTFSB1.code() | 1 << 11,
        MFFS.code() | 1 << 11,
        MFFSCRNI.code() | 4 << 11,
        MFFSCDRNI.code() | 8 << 11,
        MFFSCE.code() | 1,
        LFSU.code(),
        STFDUX.code(),
        LFDX.code() | 1,
        LFDP.code() | 1 << 21,
        STFDPX.code() | 31 << 21,
    ] {
        assert_eq!(
            decode(PPC64, &word.to_be_bytes(), 0, s, true),
            Err(Error::Invalid),
            "0x{word:08x}"
        );
    }
    for word in [LFDP.code() | 1, STFDP.code() | 2, 0xec00002e, 0xfc02048e] {
        assert_eq!(
            decode(PPC64, &word.to_be_bytes(), 0, s, true),
            Err(Error::Unsupported)
        );
    }
    let p = PPC64.with_options(POWER10);
    assert_eq!(
        decode(p, &0x06100000_c8210000u64.to_be_bytes(), 0, s, true),
        Err(Error::Invalid)
    );
}

#[test]
#[cfg(feature = "asm")]
fn typed_operands_edits_aliases_and_range_checks() {
    use varcha_core::{Memory, Operand::*};
    let f = |n| fpr(n).unwrap();
    assert_eq!(fpr(32), Err(Error::Operand));
    let mut i = classic(&[0xfc, 0x22, 0x20, 0xfa]);
    i.operands[2] = f(31);
    i.operands[3] = f(0);
    let mut out = [0; 4];
    encode(&i, 0, &mut out).unwrap();
    assert_eq!(u32::from_be_bytes(out), 0xfc2207fa);
    i.operands[3] = Reg(0);
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Operand));
    let mtfs = assemble(PPC32, 0, MTFSF, false, &[Imm(129), f(31)]).unwrap();
    assert_eq!(mtfs.operands(), &[Imm(129), f(31), Imm(0), Imm(0)]);
    #[cfg(feature = "format")]
    {
        let mut s = String::new();
        format_aliases(&mtfs, false, &mut s).unwrap();
        assert_eq!(s, "mtfsf 129, f31, 0, 0");
    }
    assert_eq!(
        assemble(PPC64, 0, MTFSFI, false, &[Imm(1), Imm(16)]),
        Err(Error::Range)
    );
    assert_eq!(
        assemble(PPC64, 0, MFFSCRNI, false, &[f(7), Imm(4)]),
        Err(Error::Range)
    );
    assert_eq!(
        assemble(PPC64, 0, FCMPO, true, &[Imm(1), f(0), f(1)]),
        Err(Error::Invalid)
    );
    assert_eq!(
        assemble(PPC32.with_options(VLE), 0, FABS, false, &[f(3), f(2)]),
        Err(Error::Profile)
    );
    let addr = |width, displacement| {
        Mem(Memory {
            width,
            displacement,
            ..Memory::default()
        })
    };
    assert_eq!(
        assemble(PPC64, 0, LFS, false, &[f(0), addr(64, 0)]),
        Err(Error::Operand)
    );
    assert_eq!(
        assemble(PPC64, 0, LFDP, false, &[f(0), addr(128, 2)]),
        Err(Error::Alignment)
    );
    assert_eq!(
        assemble(PPC64, 0, LFS, false, &[f(0), addr(32, 32768)]),
        Err(Error::Range)
    );
    assert_eq!(
        assemble(PPC64, 0, LFS, true, &[f(0), addr(32, 0)]),
        Err(Error::Invalid)
    );
    assert_eq!(
        assemble(PPC64, 0, PLFS, false, &[f(0), addr(32, 0)]),
        Err(Error::Unsupported)
    );
}
