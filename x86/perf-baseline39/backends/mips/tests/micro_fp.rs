//! Independent literal encodings and state checks for microMIPS floating point.
//! Values are architectural words with the first halfword in the high bits.
use varcha_core::{
    Error, Flow, Instruction,
    Operand::{Reg, Target},
    Profile, State,
};
use varcha_mips::*;

const PRE: Profile = MIPS32.with_options(MICROMIPS);
const WIDE: Profile = MIPS32.with_options(MICROMIPS | FP64);
const SIX: Profile = MIPS32.with_options(MICROMIPS | R6);
const PS: Profile = MIPS64.with_options(MICROMIPS | PAIRED_SINGLE);

fn bytes(p: Profile, w: u32) -> [u8; 4] {
    if p.options & BIG_ENDIAN != 0 {
        w.to_be_bytes()
    } else if p.options & MICROMIPS != 0 {
        w.rotate_left(16).to_le_bytes()
    } else {
        w.to_le_bytes()
    }
}

fn one(p: Profile, data: &[u8]) -> Instruction<'_> {
    decode(p, data, 0x1000, State::default(), true).unwrap().0
}

fn example(p: Profile, w: u32, text: &str) {
    for order in [0, BIG_ENDIAN] {
        let p = p.with_options(p.options | order);
        let b = bytes(p, w);
        for n in 0..4 {
            let len = if n < 2 && p.options & MICROMIPS != 0 {
                2
            } else {
                4
            };
            assert_eq!(
                decode(p, &b[..n], 0, State::default(), false),
                Err(Error::NeedMore(len - n))
            );
            assert_eq!(
                decode(p, &b[..n], 0, State::default(), true),
                Err(Error::Truncated)
            );
        }
        let i = one(p, &b);
        assert_eq!(i.mnemonic, text.split_once(' ').unwrap().0, "{w:08x}");
        assert_eq!(i.advance, 4);
        #[cfg(feature = "format")]
        {
            let mut out = String::new();
            format(&i, varcha_core::Syntax::Default, &mut out).unwrap();
            assert_eq!(out, text, "{w:08x}");
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 4];
            assert_eq!(encode(&i, i.ip, &mut out), Ok(4));
            assert_eq!(out, b);
        }
        #[cfg(feature = "asm")]
        {
            let rebuilt = fp_from_code(p, i.ip, i.code, i.operands()).unwrap();
            assert_eq!(rebuilt.effects, i.effects);
            assert_eq!(rebuilt.modifiers, i.modifiers);
            assert_eq!(rebuilt.operands, i.operands);
        }
    }
}

#[test]
fn llvm_examples() {
    // MIPS-enabled LLVM 23.1.5, .set micromips, .set noreorder.
    for (w, text) in [
        (0x54c41030, "add.s $f2, $f4, $f6"),
        (0x54c41170, "sub.d $f2, $f4, $f6"),
        (0x54c410b0, "mul.s $f2, $f4, $f6"),
        (0x54c411f0, "div.d $f2, $f4, $f6"),
        (0x54444a3b, "sqrt.d $f2, $f4"),
        (0x5444237b, "abs.d $f2, $f4"),
        (0x5444207b, "mov.d $f2, $f4"),
        (0x54440b7b, "neg.s $f2, $f4"),
        (0x5444523b, "recip.d $f2, $f4"),
        (0x5444423b, "rsqrt.d $f2, $f4"),
        (0x54441b7b, "cvt.s.d $f2, $f4"),
        (0x54443b7b, "cvt.s.w $f2, $f4"),
        (0x5444137b, "cvt.d.s $f2, $f4"),
        (0x5444337b, "cvt.d.w $f2, $f4"),
        (0x5444093b, "cvt.w.s $f2, $f4"),
        (0x5444493b, "cvt.w.d $f2, $f4"),
        (0x54440b3b, "floor.w.s $f2, $f4"),
        (0x54444b3b, "floor.w.d $f2, $f4"),
        (0x54441b3b, "ceil.w.s $f2, $f4"),
        (0x54443b3b, "round.w.s $f2, $f4"),
        (0x5444203b, "mfc1 $2, $f4"),
        (0x5444283b, "mtc1 $2, $f4"),
        (0x5444303b, "mfhc1 $2, $f4"),
        (0x5444383b, "mthc1 $2, $f4"),
        (0x545f103b, "cfc1 $2, $31"),
        (0x545f183b, "ctc1 $2, $31"),
        (0x9c44fff8, "lwc1 $f2, -8($4)"),
        (0xbc44fff8, "ldc1 $f2, -8($4)"),
        (0x9844fff8, "swc1 $f2, -8($4)"),
        (0xb844fff8, "sdc1 $f2, -8($4)"),
    ] {
        example(PRE, w, text);
        example(SIX, w, text);
    }
    for (w, text) in [
        (0x54445b7b, "cvt.s.l $f2, $f4"),
        (0x5444537b, "cvt.d.l $f2, $f4"),
        (0x5444013b, "cvt.l.s $f2, $f4"),
        (0x5444413b, "cvt.l.d $f2, $f4"),
        (0x5444033b, "floor.l.s $f2, $f4"),
        (0x5444633b, "trunc.l.d $f2, $f4"),
    ] {
        example(WIDE, w, text);
        example(SIX, w, text);
    }
    for (w, text) in [
        (0x5444617b, "movf $2, $4, $fcc3"),
        (0x5444697b, "movt $2, $4, $fcc3"),
        (0x54446020, "movf.s $f2, $f4, $fcc3"),
        (0x5444a260, "movt.d $f2, $f4, $fcc5"),
        (0x54c41038, "movn.s $f2, $f4, $6"),
        (0x54c41178, "movz.d $f2, $f4, $6"),
        (0x54c460bc, "c.eq.s $fcc3, $f4, $f6"),
        (0x54c467bc, "c.le.d $fcc3, $f4, $f6"),
        (0x43ac0004, "bc1t $fcc3, 0x100c"),
        (0x438c0004, "bc1f $fcc3, 0x100c"),
        (0x55061101, "madd.s $f2, $f4, $f6, $f8"),
        (0x55061102, "nmadd.s $f2, $f4, $f6, $f8"),
        (0x54c41048, "lwxc1 $f2, $6($4)"),
        (0x54c41088, "swxc1 $f2, $6($4)"),
        (0x54c411a0, "prefx 2, $6($4)"),
    ] {
        example(PRE, w, text);
    }
    example(WIDE, 0x54c41148, "luxc1 $f2, $6($4)");
    example(WIDE, 0x54c41188, "suxc1 $f2, $6($4)");
    for (w, text) in [
        (0x54820020, "rint.s $f2, $f4"),
        (0x54820260, "class.d $f2, $f4"),
        (0x54c410b8, "sel.s $f2, $f4, $f6"),
        (0x54c41038, "seleqz.s $f2, $f4, $f6"),
        (0x54c41278, "selnez.d $f2, $f4, $f6"),
        (0x54c411b8, "maddf.s $f2, $f4, $f6"),
        (0x54c413f8, "msubf.d $f2, $f4, $f6"),
        (0x54c41003, "min.s $f2, $f4, $f6"),
        (0x54c41223, "mina.d $f2, $f4, $f6"),
        (0x54c4100b, "max.s $f2, $f4, $f6"),
        (0x54c4122b, "maxa.d $f2, $f4, $f6"),
        (0x54c41085, "cmp.eq.s $f2, $f4, $f6"),
        (0x54c41195, "cmp.le.d $f2, $f4, $f6"),
        (0x41040004, "bc1eqzc $f4, 0x100c"),
        (0x41240004, "bc1nezc $f4, 0x100c"),
    ] {
        example(SIX, w, text);
    }
}

#[test]
fn manual_examples() {
    // Volume II-B microMIPS64 5.04 pp. 293 and 296, 6.05 pp. 225 and 228.
    for p in [
        MIPS64.with_options(MICROMIPS),
        MIPS64.with_options(MICROMIPS | FP32),
        MIPS64.with_options(MICROMIPS | R6),
    ] {
        example(p, 0x5444243b, "dmfc1 $2, $f4");
        example(p, 0x54442c3b, "dmtc1 $2, $f4");
    }
    // POOL32F minor opcode table 7.6. Standard PREFX is COP1X function 15.
    example(PRE, 0x54c410c8, "ldxc1 $f2, $6($4)");
    example(PRE, 0x54c41108, "sdxc1 $f2, $6($4)");
    example(MIPS32, 0x4c86100f, "prefx 2, $6($4)");
    // Negated predicate encodings in Table 5.23 of microMIPS64 6.05.
    example(SIX, 0x54c41445, "cmp.or.s $f2, $f4, $f6");
    example(SIX, 0x54c416d5, "cmp.sne.d $f2, $f4, $f6");
}

#[test]
fn paired_single_formats() {
    // Independent standard COP1 / COP1X and microMIPS64 5.04 PS forms,
    // checked against binutils opcode definitions. LLVM lacks this ISA.
    let standard = MIPS64.with_options(PAIRED_SINGLE);
    for (micro, legacy, text) in [
        (0x54c41230, 0x46c62080, "add.ps $f2, $f4, $f6"),
        (0x54c41270, 0x46c62081, "sub.ps $f2, $f4, $f6"),
        (0x54c412b0, 0x46c62082, "mul.ps $f2, $f4, $f6"),
        (0x5444437b, 0x46c02085, "abs.ps $f2, $f4"),
        (0x5444407b, 0x46c02086, "mov.ps $f2, $f4"),
        (0x54444b7b, 0x46c02087, "neg.ps $f2, $f4"),
        (0x54444420, 0x46c82091, "movf.ps $f2, $f4, $fcc2"),
        (0x54444460, 0x46c92091, "movt.ps $f2, $f4, $fcc2"),
        (0x54c41278, 0x46c62092, "movz.ps $f2, $f4, $6"),
        (0x54c41238, 0x46c62093, "movn.ps $f2, $f4, $6"),
        (0x54c448bc, 0x46c62232, "c.eq.ps $fcc2, $f4, $f6"),
        (0x54c41080, 0x46c620ac, "pll.ps $f2, $f4, $f6"),
        (0x54c410c0, 0x46c620ad, "plu.ps $f2, $f4, $f6"),
        (0x54c41100, 0x46c620ae, "pul.ps $f2, $f4, $f6"),
        (0x54c41140, 0x46c620af, "puu.ps $f2, $f4, $f6"),
        (0x54c41180, 0x460620a6, "cvt.ps.s $f2, $f4, $f6"),
        (0x5444213b, 0x46c020a8, "cvt.s.pl $f2, $f4"),
        (0x5444293b, 0x46c020a0, "cvt.s.pu $f2, $f4"),
        (0x54c41219, 0x4d06209e, "alnv.ps $f2, $f4, $f6, $8"),
        (0x54c41211, 0x4d0620a6, "madd.ps $f2, $f8, $f4, $f6"),
        (0x54c41231, 0x4d0620ae, "msub.ps $f2, $f8, $f4, $f6"),
        (0x54c41212, 0x4d0620b6, "nmadd.ps $f2, $f8, $f4, $f6"),
        (0x54c41232, 0x4d0620be, "nmsub.ps $f2, $f8, $f4, $f6"),
    ] {
        example(PS, micro, text);
        example(standard, legacy, text);
        let b = bytes(PS, micro);
        let a = legacy.to_le_bytes();
        let m = one(PS, &b);
        let s = one(standard, &a);
        assert_eq!(m.operands(), s.operands());
        assert_eq!(m.effects, s.effects);
        assert_eq!(m.modifiers, s.modifiers);
        let disabled_micro = decode(WIDE, &b, 0, State::default(), true).unwrap().0;
        let disabled_standard = decode(MIPS64, &a, 0, State::default(), true).unwrap().0;
        assert!(!disabled_micro.available && !disabled_standard.available);
        assert_eq!(disabled_micro.operands(), m.operands());
        assert_eq!(disabled_standard.operands(), s.operands());
    }
}

#[cfg(feature = "asm")]
#[test]
fn typed_selection_and_edits() {
    use FpFormat::*;
    for (i, w) in [
        (
            fp_binary(PRE, 0, FpBinary::Add, Double, 2, 4, 6),
            0x54c41130,
        ),
        (
            fp_binary(SIX, 0, FpBinary::MaxAbs, Double, 2, 4, 6),
            0x54c4122b,
        ),
        (
            fp_binary(PS, 0, FpBinary::Mul, PairedSingle, 2, 4, 6),
            0x54c412b0,
        ),
        (fp_transfer(PS, 0, FpTransfer::Dmtc1, 2, 4), 0x54442c3b),
        (
            fp_transfer(PRE, 0, FpTransfer::Cfc1, 2, FpControl::Fcsr.index()),
            0x545f103b,
        ),
        (fp_convert(SIX, 0, Double, Single, 2, 4), 0x5444137b),
        (fp_convert(SIX, 0, Single, Long, 2, 4), 0x54445b7b),
        (fp_convert(PRE, 0, Word, Double, 2, 4), 0x5444493b),
        (fp_convert(SIX, 0, Double, Long, 2, 4), 0x5444537b),
        (fp_convert(SIX, 0, Long, Double, 2, 4), 0x5444413b),
        (fp_compare(PRE, 0, Single, 2, 3, 4, 6), 0x54c460bc),
        (fp_compare(SIX, 0, Double, 6, 2, 4, 6), 0x54c41195),
        (fp_compare(PS, 0, PairedSingle, 2, 2, 4, 6), 0x54c448bc),
        (fp_branch(PRE, 2, 3, 14, true, false), 0x43ac0004),
        (fp_branch(SIX, 2, 4, 14, false, false), 0x41040004),
        (fp_branch(SIX, 0, 4, 0xffff0004, true, false), 0x41248000),
        (fp_branch(PRE, 0, 3, 0x10002, false, false), 0x438c7fff),
    ] {
        let i = i.unwrap_or_else(|e| panic!("{w:08x} {e:?}"));
        let mut out = [0; 4];
        encode(&i, i.ip, &mut out).unwrap();
        assert_eq!(out, bytes(i.profile, w), "{i:?}");
    }
    assert!(fp_compare(PS, 0, PairedSingle, 2, 3, 4, 6).is_err());
    assert!(fp_binary(PS, 0, FpBinary::Div, PairedSingle, 2, 4, 6).is_err());
    assert!(fp_branch(PRE, 0, 3, 10, false, true).is_err());
    assert_eq!(
        fp_branch(PRE, 0, 3, 0x10004, false, false),
        Err(Error::Range)
    );
    assert_eq!(
        fp_branch(SIX, 0, 3, 0xffff0002, false, false),
        Err(Error::Range)
    );
    assert_eq!(
        fp_branch(SIX, 0, 3, 13, false, false),
        Err(Error::Alignment)
    );
    assert!(
        fp_from_code(
            PRE,
            0,
            0xec00_0000,
            &[Reg(2), varcha_core::Operand::Signed(1)]
        )
        .is_err()
    );
    let mut add = fp_binary(PRE, 0, FpBinary::Add, Double, 2, 4, 6).unwrap();
    add.operands[1] = Reg(fpr(PRE, 30, 64).unwrap());
    let mut out = [0; 4];
    encode(&add, 0, &mut out).unwrap();
    assert_eq!(out, bytes(PRE, 0x54de1130));
    for n in [0, 32, 64, 97, 128, 167, u16::MAX] {
        add.operands[1] = Reg(n);
        assert!(encode(&add, 0, &mut out).is_err());
        assert_eq!(out, bytes(PRE, 0x54de1130));
    }
}

#[cfg(feature = "format")]
#[test]
fn token_roles_and_symbols() {
    use varcha_core::printing::{Options, Printer, ReferenceKind, Role, Symbol};
    let opts = Options {
        uppercase_mnemonics: true,
        uppercase_registers: true,
        ..Default::default()
    };
    for (w, text, regs) in [
        (
            0x54c460bc,
            "C.EQ.S $FCC3, $F4, $F6",
            vec![(0, "$FCC3"), (1, "$F4"), (2, "$F6")],
        ),
        (
            0x54c410c8,
            "LDXC1 $F2, $6($4)",
            vec![(0, "$F2"), (1, "$6"), (1, "$4")],
        ),
        (0x545f103b, "CFC1 $2, $31", vec![(0, "$2"), (1, "$31")]),
        (0x43ac0004, "BC1T $FCC3, entry", vec![(0, "$FCC3")]),
    ] {
        let b = bytes(PRE, w);
        let i = one(PRE, &b);
        let mut out = String::new();
        let mut parts = vec![];
        render(
            &i,
            &mut Printer::new(
                &mut out,
                opts,
                Some(&mut |r| {
                    assert_eq!(r.kind, ReferenceKind::Target);
                    assert_eq!((r.operand, r.address), (1, 0x100c));
                    Some(Symbol::new("entry"))
                }),
                Some(&mut |t| parts.push(t)),
            ),
        )
        .unwrap();
        assert_eq!(out, text);
        let actual: Vec<_> = parts
            .iter()
            .filter(|t| t.role == Role::Register)
            .map(|t| (t.operand.unwrap(), &out[t.offset..t.offset + t.len]))
            .collect();
        assert_eq!(actual, regs);
    }
}

#[test]
fn explicit_effects() {
    let access = |p, w| fp_effects(&one(p, &bytes(p, w))).unwrap();
    let pair = access(PRE, 0x54c41130);
    assert_eq!((pair.fpr_read, pair.fpr_written), (0xf0, 0x0c));
    assert_eq!(
        access(MIPS64.with_options(MICROMIPS | FP32), 0x54c41130),
        pair
    );
    let wide = access(WIDE, 0x54c41130);
    assert_eq!((wide.fpr_read, wide.fpr_written), (0x50, 0x04));
    assert_eq!(access(PS, 0x54c41230), wide);
    let move_hi = access(PRE, 0x5444383b);
    assert_eq!(
        (move_hi.gpr_read, move_hi.fpr_read, move_hi.fpr_written),
        (4, 0x30, 0x30)
    );
    let indexed = access(PRE, 0x54c410c8);
    assert_eq!((indexed.gpr_read, indexed.fpr_written), (0x50, 12));
    let hint = access(PRE, 0x54c411a0);
    assert_eq!(
        hint,
        FpEffects {
            gpr_read: 0x50,
            ..Default::default()
        }
    );
    let accum = access(SIX, 0x54c411b8);
    assert_eq!((accum.fpr_read, accum.fpr_written), (0x54, 4));
    let mov = access(PS, 0x54444420);
    assert_eq!((mov.fcc_read, mov.fpr_read, mov.fpr_written), (12, 20, 4));
    for cc in 0..8 {
        for predicate in 0..16 {
            let b = bytes(PS, 0x54c4083c | predicate << 6 | cc << 13);
            if cc & 1 == 0 {
                let i = one(PS, &b);
                assert_eq!(fp_condition(&i), Some(cc as u8));
                assert_eq!(fp_effects(&i).unwrap().fcc_written, 3 << cc);
            } else {
                assert_eq!(
                    decode(PS, &b, 0, State::default(), true),
                    Err(Error::Invalid)
                );
            }
        }
        assert_eq!(fcc_index(fcc(cc as u8).unwrap()), Some(cc as u8));
    }
    assert_eq!(fcc_index(127), None);
    assert_eq!(fcc_index(136), None);
    assert_eq!(fp_effects(&one(MIPS32, &[0; 4])), None);
}

#[test]
fn control_selectors() {
    use FpControl::*;
    for (control, n, name) in [
        (Fir, 0, "fir"),
        (Ufr, 1, "ufr"),
        (Unfr, 4, "unfr"),
        (Fre, 5, "fre"),
        (Nfre, 6, "nfre"),
        (Fccr, 25, "fccr"),
        (Fexr, 26, "fexr"),
        (Fenr, 28, "fenr"),
        (Fcsr, 31, "fcsr"),
    ] {
        assert_eq!(control.index(), n);
        assert_eq!(control.name(), name);
        assert_eq!(fp_control(control.id()), Some(control));
    }
    for mic in [0, MICROMIPS] {
        for opt in [0, UFR, R6, R6 | FRE] {
            let p = MIPS32.with_options(opt | mic);
            for write in [false, true] {
                for rt in [0, 2, 31] {
                    for selector in 0..32 {
                        let valid = match selector {
                            0 => !write,
                            1 => opt == UFR && (!write || rt == 0),
                            4 => opt == UFR && write && rt == 0,
                            5 => opt & FRE != 0 && (!write || rt == 0),
                            6 => opt & FRE != 0 && write && rt == 0,
                            25 => opt & R6 == 0,
                            26 | 28 | 31 => true,
                            _ => false,
                        };
                        let word = if mic != 0 {
                            0x5400103b | rt << 21 | selector << 16 | u32::from(write) << 11
                        } else {
                            0x44400000 | rt << 16 | selector << 11 | u32::from(write) << 23
                        };
                        let b = bytes(p, word);
                        let result = decode(p, &b, 0, State::default(), true);
                        let disabled = match selector {
                            1 => opt == 0 && (!write || rt == 0),
                            4 => opt == 0 && write && rt == 0,
                            5 => opt == R6 && (!write || rt == 0),
                            6 => opt == R6 && write && rt == 0,
                            _ => false,
                        };
                        assert_eq!(result.is_ok(), valid || disabled, "{p:?} {word:08x}");
                        if let Ok((i, _)) = &result {
                            assert_eq!(i.available, valid);
                        }
                        #[cfg(feature = "asm")]
                        {
                            let op = if write {
                                FpTransfer::Ctc1
                            } else {
                                FpTransfer::Cfc1
                            };
                            let typed = fp_transfer(p, 0, op, rt as u8, selector as u8);
                            assert_eq!(typed.is_ok(), valid);
                            if let Ok(i) = typed {
                                let mut out = [0; 4];
                                encode(&i, 0, &mut out).unwrap();
                                assert_eq!(out, b);
                            }
                        }
                        if let Ok((i, _)) = result {
                            assert_eq!(i.operands(), &[Reg(rt as u16), Reg(136 + selector as u16)]);
                            let effects = fp_effects(&i).unwrap();
                            let mask = if rt == 0 { 0 } else { 1 << rt };
                            let cc = if matches!(selector, 25 | 31) && opt & R6 == 0 {
                                255
                            } else {
                                0
                            };
                            let expected = if write {
                                FpEffects {
                                    gpr_read: mask,
                                    control_written: 1 << selector,
                                    fcc_written: cc,
                                    ..Default::default()
                                }
                            } else {
                                FpEffects {
                                    gpr_written: mask,
                                    control_read: 1 << selector,
                                    fcc_read: cc,
                                    ..Default::default()
                                }
                            };
                            assert_eq!(effects, expected);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn narrow_fpr_model_and_restrictions() {
    for profile in [MIPS32, MIPS64] {
        for mic in [0, MICROMIPS] {
            let pair = profile.with_options(FP32 | mic);
            let single = profile.with_options(FP32 | R6 | mic);
            assert_eq!(fpr(pair, 30, 64), Ok(126));
            assert_eq!(fpr(pair, 31, 64), Err(Error::Operand));
            assert_eq!(fpr(single, 30, 64), Err(Error::Unsupported));
            assert_eq!(fpr(single, 31, 32), Ok(63));
            for (standard, micro) in [
                (0x46262080, 0x54c41130),
                (0x460020a5, 0x5444013b),
                (0x468020a1, 0x5444337b),
                (0x44622000, 0x5444303b),
                (0xd482fff8, 0xbc44fff8),
                (0xf482fff8, 0xb844fff8),
            ] {
                let b = bytes(single, if mic != 0 { micro } else { standard });
                let i = decode(single, &b, 0, State::default(), true).unwrap().0;
                assert!(!i.available);
                #[cfg(feature = "encode")]
                assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
            }
        }
    }
    for opt in [
        FP32 | FP64,
        FP32 | PAIRED_SINGLE,
        R6 | PAIRED_SINGLE,
        R6 | UFR,
        FRE,
        R6 | FP32 | FRE,
        NO_FPU | UFR,
        NO_FPU | FP64,
        NO_FPU | PAIRED_SINGLE,
    ] {
        let p = MIPS64.with_options(MICROMIPS | opt);
        assert_eq!(fpr(p, 0, 32), Err(Error::Profile));
    }
    assert_eq!(
        fpr(MIPS32.with_options(PAIRED_SINGLE), 0, 32),
        Err(Error::Profile)
    );
    for (p, w) in [
        (PRE, 0x54c41930),
        (PRE, 0x5444243b),
        (PRE, 0x54442c3b),
        (PRE, 0x43810004),
        (SIX, 0x54c410c8),
        (SIX, 0x54c460bc),
        (SIX, 0x54c41048),
        (SIX, 0x54c41405),
        (SIX, 0x54c41505),
        (SIX, 0x54c417c5),
        (PS, 0x54c412f0),
        (PS, 0x54446420),
        (PS, 0x54c468bc),
        (PS, 0x54c41330),
        (PS, 0x5444637b),
        (PS, 0x5444183b),
    ] {
        assert!(
            decode(p, &bytes(p, w), 0, State::default(), true).is_err(),
            "{w:08x} {p:?}"
        );
    }
    let off = MIPS32.with_options(MICROMIPS | NO_FPU);
    for w in [
        0x54c41030, 0x54c411a0, 0x5444617b, 0x9c44fff8, 0x43ac0004, 0x545f103b,
    ] {
        let b = bytes(off, w);
        let i = decode(off, &b, 0, State::default(), true).unwrap().0;
        assert!(!i.available);
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
    }
    for word in [0x54445b7b, 0x54c41148, 0x54c41188] {
        let b = bytes(PRE, word);
        assert!(
            !decode(PRE, &b, 0, State::default(), true)
                .unwrap()
                .0
                .available
        );
    }
}

#[test]
fn branch_groups_and_movement() {
    // Halfword-scaled offsets even at halfword-aligned branch locations.
    let branch = bytes(PRE, 0x43ac0004);
    let (b, pending) = decode(PRE, &branch, 0x1002, State::default(), true).unwrap();
    assert_eq!(b.operands(), &[Reg(131), Target(0x100e)]);
    assert_eq!((b.flow, b.modifiers), (Flow::Conditional, DELAYED));
    assert_eq!(check_move(&b), Err(Error::Context));
    assert_eq!(fp_effects(&b).unwrap().fcc_read, 8);
    assert_eq!(
        decode(PRE, &branch, 0x1006, pending, true),
        Err(Error::Context)
    );
    for next in [&[0x01, 0xed][..], &[0xc4, 0x54, 0x30, 0x10]] {
        assert_eq!(
            decode(WIDE, next, 0x1006, pending, true),
            Err(Error::Context)
        );
        let (slot, done) = decode(PRE, next, 0x1006, pending, true).unwrap();
        assert_eq!(done, State::default());
        assert_eq!(delay_slot(&slot).unwrap().origin, b.ip);
        #[cfg(feature = "encode")]
        {
            let mut out = [0x55; 8];
            let size = 4 + next.len();
            assert_eq!(encode_pair(&b, &slot, 0x20000, &mut []), Err(Error::Range));
            assert_eq!(
                encode_pair(&b, &slot, 0x1004, &mut out[..size - 1]),
                Err(Error::Capacity(size))
            );
            assert_eq!(out, [0x55; 8]);
            assert_eq!(encode_pair(&b, &slot, 0x1004, &mut out), Ok(size));
            assert_eq!(&out[..4], &bytes(PRE, 0x43ac0003));
            assert_eq!(&out[4..size], next);
        }
    }
    let compact = bytes(SIX, 0x4124fffe);
    let (c, empty) = decode(SIX, &compact, 0x1002, State::default(), true).unwrap();
    assert_eq!(c.operands(), &[Reg(36), Target(0x1002)]);
    assert_eq!((c.flow, c.modifiers), (Flow::Conditional, COMPACT));
    assert_eq!(check_move(&c), Ok(()));
    assert_eq!(empty, State::default());
    assert_eq!(fp_effects(&c).unwrap().fpr_read, 16);
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 4];
        assert_eq!(encode(&c, 0x1004, &mut out), Ok(4));
        assert_eq!(out, bytes(SIX, 0x4124fffd));
    }
    let wrapped = decode(PRE, &branch, 0xffff_fffe, State::default(), true).unwrap();
    assert_eq!(wrapped.0.operands[1], Target(10));
    assert!(decode(PRE, &[0x01, 0xed], 2, wrapped.1, true).is_ok());
}
