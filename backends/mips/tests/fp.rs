//! Hand-selected LLVM 23.1.5 integrated assembler fixtures. Assembly uses
//! .set noreorder, and branch displays here use absolute addresses.
use varcha_core::{
    Error, Flow, Instruction,
    Operand::{Reg, Target},
    Profile, State,
};
use varcha_mips::*;

const R6_32: Profile = MIPS32.with_options(R6);
const R6_64: Profile = MIPS64.with_options(R6);

fn one(p: Profile, bytes: &[u8]) -> Instruction<'_> {
    decode(p, bytes, 0x1000, State::default(), true).unwrap().0
}

fn examples(p: Profile, cases: &[(u32, &str)]) {
    for &(word, text) in cases {
        for endian in [0, BIG_ENDIAN] {
            let p = p.with_options(p.options | endian);
            let bytes = if endian == 0 {
                word.to_le_bytes()
            } else {
                word.to_be_bytes()
            };
            for n in 0..4 {
                assert_eq!(
                    decode(p, &bytes[..n], 0, State::default(), false),
                    Err(Error::NeedMore(4 - n))
                );
            }
            let ins = one(p, &bytes);
            assert_eq!(ins.mnemonic, text.split_once(' ').unwrap().0);
            #[cfg(feature = "format")]
            {
                let mut out = String::new();
                format(&ins, varcha_core::Syntax::Default, &mut out).unwrap();
                assert_eq!(out, text, "{word:08x}");
            }
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 4];
                assert_eq!(encode(&ins, ins.ip, &mut out), Ok(4));
                assert_eq!(out, bytes);
            }
        }
    }
}

#[test]
fn release_two_words() {
    examples(
        MIPS32,
        &[
            (0x46051840, "add.s $f1, $f3, $f5"),
            (0x46262080, "add.d $f2, $f4, $f6"),
            (0x46241432, "c.eq.d $fcc4, $f2, $f4"),
            (0x4603083e, "c.le.s $fcc0, $f1, $f3"),
            (0x45090004, "bc1t $fcc2, 0x1014"),
            (0x4502fffd, "bc1fl $fcc0, 0xff8"),
            (0x463d2091, "movt.d $f2, $f4, $fcc7"),
            (0x461420d1, "movf.s $f3, $f4, $fcc5"),
            (0x01113801, "movt $7, $8, $fcc4"),
            (0x01544801, "movf $9, $10, $fcc5"),
            (0x46272092, "movz.d $f2, $f4, $7"),
            (0x46083953, "movn.s $f5, $f7, $8"),
            (0xc4a3fffc, "lwc1 $f3, -4($5)"),
            (0xe4c7000c, "swc1 $f7, 12($6)"),
            (0xd7a80008, "ldc1 $f8, 8($29)"),
            (0xf79efff0, "sdc1 $f30, -16($28)"),
            (0x44021800, "mfc1 $2, $f3"),
            (0x44853800, "mtc1 $5, $f7"),
            (0x44664000, "mfhc1 $6, $f8"),
            (0x44e74000, "mthc1 $7, $f8"),
            (0x4443f800, "cfc1 $3, $31"),
            (0x44c5f800, "ctc1 $5, $31"),
            (0x462020e0, "cvt.s.d $f3, $f4"),
            (0x460028a1, "cvt.d.s $f2, $f5"),
            (0x46202064, "cvt.w.d $f1, $f4"),
            (0x46800921, "cvt.d.w $f4, $f1"),
            (0x460028cc, "round.w.s $f3, $f5"),
            (0x46003955, "recip.s $f5, $f7"),
            (0x46202216, "rsqrt.d $f8, $f4"),
            (0x4c441860, "madd.s $f1, $f2, $f3, $f4"),
            (0x4c830040, "lwxc1 $f1, $3($4)"),
            (0x4c830081, "ldxc1 $f2, $3($4)"),
            (0x4c830808, "swxc1 $f1, $3($4)"),
            (0x4c831009, "sdxc1 $f2, $3($4)"),
        ],
    );
    examples(
        MIPS32.with_options(FP64),
        &[
            (0x462028c9, "trunc.l.d $f3, $f5"),
            (0x46003908, "round.l.s $f4, $f7"),
            (0x46251840, "add.d $f1, $f3, $f5"),
        ],
    );
    examples(
        MIPS64,
        &[
            (0x463befc1, "sub.d $f31, $f29, $f27"),
            (0x44a35800, "dmtc1 $3, $f11"),
            (0x44258800, "dmfc1 $5, $f17"),
            (0x4c6520b1, "nmadd.d $f2, $f3, $f4, $f5"),
            (0x4ce941b8, "nmsub.s $f6, $f7, $f8, $f9"),
            (0x46a048e1, "cvt.d.l $f3, $f9"),
            (0x46a03920, "cvt.s.l $f4, $f7"),
            (0x4600624a, "ceil.l.s $f9, $f12"),
            (0x46206a0f, "floor.w.d $f8, $f13"),
        ],
    );
}

#[test]
fn release_six_words() {
    for p in [R6_32, R6_64] {
        examples(
            p,
            &[
                (0x45230004, "bc1eqz $f3, 0x1014"),
                (0x45a5fffd, "bc1nez $f5, 0xff8"),
                (0x46051850, "sel.s $f1, $f3, $f5"),
                (0x46041894, "seleqz.s $f2, $f3, $f4"),
                (0x46273157, "selnez.d $f5, $f6, $f7"),
                (0x46062098, "maddf.s $f2, $f4, $f6"),
                (0x462941d9, "msubf.d $f7, $f8, $f9"),
                (0x460060da, "rint.s $f3, $f12"),
                (0x4620395b, "class.d $f5, $f7"),
                (0x4604189c, "min.s $f2, $f3, $f4"),
                (0x4624189e, "max.d $f2, $f3, $f4"),
                (0x4604189d, "mina.s $f2, $f3, $f4"),
                (0x4624189f, "maxa.d $f2, $f3, $f4"),
                (0x46831040, "cmp.af.s $f1, $f2, $f3"),
                (0x46a41882, "cmp.eq.d $f2, $f3, $f4"),
                (0x468520c7, "cmp.ule.s $f3, $f4, $f5"),
                (0x46a71848, "cmp.saf.d $f1, $f3, $f7"),
                (0x4686110f, "cmp.sule.s $f4, $f2, $f6"),
            ],
        );
    }
}

#[test]
fn paired_and_wide_register_models() {
    let pairs = one(MIPS32, &[0x80, 0x20, 0x26, 0x46]);
    let wide = one(MIPS64, &[0x80, 0x20, 0x26, 0x46]);
    for (slot, n) in [2, 4, 6].into_iter().enumerate() {
        let pair = fpr(MIPS32, n, 64).unwrap();
        let full = fpr(MIPS64, n, 64).unwrap();
        assert_eq!(pairs.operands[slot], Reg(pair));
        assert_eq!(wide.operands[slot], Reg(full));
        assert_eq!(fp_register(pair), Some((FpView::Pair, n)));
        assert_eq!(fp_register(full), Some((FpView::Double, n)));
    }
    assert_eq!(
        fp_register(fpr(MIPS32, 31, 32).unwrap()),
        Some((FpView::Word, 31))
    );
    assert_eq!(fpr(MIPS32, 31, 64), Err(Error::Operand));
    assert_eq!(fpr(MIPS64, 32, 64), Err(Error::Operand));
    assert_eq!(fpr(MIPS64, 0, 128), Err(Error::Operand));
    assert_eq!(fp_register(97), None);
    assert_eq!(fcc(8), Err(Error::Operand));
    let cvt = one(MIPS32, &[0xe0, 0x20, 0x20, 0x46]);
    assert_eq!(cvt.operands(), &[Reg(35), Reg(100)]);
    let mthc = one(MIPS32, &[0, 0x40, 0xe7, 0x44]);
    assert_eq!((mthc.effects.reads, mthc.effects.writes), (3, 2));
}

#[test]
fn condition_codes_and_conditional_writes() {
    for cc in 0..8 {
        let word = (0x46241032u32 | cc << 8).to_le_bytes();
        let cmp = one(MIPS32, &word);
        assert_eq!(fp_condition(&cmp), Some(cc as u8));
        assert_eq!(cmp.effects.written, 1 << cc);
        assert_eq!((cmp.effects.reads, cmp.effects.writes), (6, 1));
        let words = (0x45010004u32 | cc << 18).to_le_bytes();
        let br = one(MIPS32, &words);
        assert_eq!(br.effects.read, cmp.effects.written);
        assert_eq!(br.operands[0], cmp.operands[0]);
    }
    let mov = one(MIPS32, &[0x91, 0x20, 0x3d, 0x46]);
    assert_eq!(mov.effects.read, 1 << 7);
    assert_eq!(mov.modifiers, CONDITIONAL_WRITE);
    let cmp = one(R6_32, &[0x82, 0x18, 0xa4, 0x46]);
    assert_eq!(fp_condition(&cmp), None);
    assert_eq!(cmp.effects.written, 0);
    assert_eq!(cmp.operands[0], Reg(fpr(R6_32, 2, 64).unwrap()));
    assert_eq!(one(R6_32, &[0x98, 0x20, 0x06, 0x46]).effects.reads, 7);
    assert_eq!(one(MIPS32, &[0, 0xf8, 0x43, 0x44]).effects.read, 0xff);
    assert_eq!(one(R6_32, &[0, 0xf8, 0x43, 0x44]).effects.read, 0);
}

#[test]
fn branch_state_and_movement() {
    for (profile, word, likely) in [
        (MIPS32, 0x4502fffdu32, true),
        (MIPS64, 0x45090004, false),
        (R6_32, 0x45230004, false),
        (R6_64, 0x45a5fffd, false),
    ] {
        let bytes = word.to_le_bytes();
        let (br, state) = decode(profile, &bytes, 0x1000, State::default(), true).unwrap();
        assert_eq!(br.flow, Flow::Conditional);
        assert_eq!(br.modifiers, DELAYED | if likely { LIKELY } else { 0 });
        assert_eq!(check_move(&br), Err(Error::Context));
        let add = [0x40, 0x18, 0x05, 0x46];
        assert_eq!(
            decode(profile, &add[..3], 0x1004, state, false),
            Err(Error::NeedMore(1))
        );
        assert_eq!(
            decode(profile, &bytes, 0x1004, state, true),
            Err(Error::Context)
        );
        assert_eq!(
            decode(
                profile.with_options(profile.options | BIG_ENDIAN),
                &add,
                0x1004,
                state,
                true
            ),
            Err(Error::Context)
        );
        let (slot, end) = decode(profile, &add, 0x1004, state, true).unwrap();
        assert_eq!(end, State::default());
        assert_eq!(
            delay_slot(&slot),
            Some(DelaySlot {
                origin: 0x1000,
                annul_on_false: likely
            })
        );
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 8];
            assert_eq!(encode_pair(&br, &slot, 0x2000, &mut out), Ok(8));
            let moved = decode(profile, &out, 0x2000, State::default(), true)
                .unwrap()
                .0;
            assert_eq!(moved.operands, br.operands);
            assert_eq!(out[4..], add);
        }
    }
    let b = decode(
        MIPS32,
        &[4, 0, 9, 0x45],
        0xffff_fffc,
        State::default(),
        true,
    )
    .unwrap();
    assert_eq!(b.0.operands[1], Target(16));
    assert!(decode(MIPS32, &[0; 4], 0, b.1, true).is_ok());
}

#[test]
fn rejected_encodings_and_revisions() {
    for (p, word) in [
        (MIPS32, 0x46251840u32),
        (MIPS32, 0x44a35800),
        (MIPS32, 0x46241472),
        (MIPS32, 0x460128a1),
        (MIPS32, 0x44021801),
        (MIPS32, 0x45230004),
        (MIPS64, 0x46831040),
        (R6_32, 0x46241432),
        (R6_64, 0x45090004),
        (R6_32, 0x4c441860),
        (R6_32, 0x463d2091),
        (MIPS32.with_options(MIPS16 | FP64), 0x46051840),
    ] {
        assert!(
            decode(p, &word.to_le_bytes(), 0, State::default(), true).is_err(),
            "{word:08x}"
        );
    }
}

#[test]
fn disabled_float_recovery() {
    for (p, word) in [
        (MIPS32, 0x46203089u32),
        (MIPS32.with_options(NO_FPU), 0x46051840),
        (MIPS32.with_options(NO_FPU), 0x01113801),
        (MIPS64.with_options(NO_FPU), 0xd7a80008),
    ] {
        let bytes = word.to_le_bytes();
        let i = decode(p, &bytes, 0, State::default(), true).unwrap().0;
        assert!(!i.available);
        assert!(fp_effects(&i).is_some());
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut []), Err(varcha_core::Error::Profile));
    }
}

#[cfg(feature = "encode")]
#[test]
fn check_edits_before_commit() {
    let mut add = one(MIPS32, &[0x80, 0x20, 0x26, 0x46]);
    add.operands[1] = Reg(fpr(MIPS32, 30, 64).unwrap());
    let mut buf = [0; 4];
    assert_eq!(encode(&add, 0, &mut []), Err(Error::Capacity(4)));
    assert_eq!(encode(&add, 0, &mut buf), Ok(4));
    assert_eq!(buf, [0x80, 0xf0, 0x26, 0x46]);
    for bad in [0, 32, 64, 97, 128, 65535] {
        add.operands[1] = Reg(bad);
        assert!(encode(&add, 0, &mut buf).is_err());
        assert_eq!(buf, [0x80, 0xf0, 0x26, 0x46]);
    }
    let mut br = one(MIPS32, &[4, 0, 9, 0x45]);
    br.operands[1] = Target(0x1011);
    assert_eq!(encode(&br, 0x1000, &mut []), Err(Error::Alignment));
    br.operands[1] = Target(0x50000);
    assert_eq!(encode(&br, 0x1000, &mut []), Err(Error::Range));
}

#[test]
#[cfg(feature = "asm")]
fn typed_constructors() {
    use FpFormat::*;
    for (i, word) in [
        (
            fp_binary(MIPS32, 0x1000, FpBinary::Add, Double, 2, 4, 6),
            0x46262080u32,
        ),
        (
            fp_binary(R6_64, 0x1000, FpBinary::MaxAbs, Double, 2, 3, 4),
            0x4624189f,
        ),
        (fp_convert(MIPS32, 0x1000, Word, Double, 1, 4), 0x46202064),
        (fp_compare(MIPS32, 0x1000, Double, 2, 4, 2, 4), 0x46241432),
        (fp_compare(R6_32, 0x1000, Double, 2, 2, 3, 4), 0x46a41882),
        (
            fp_branch(MIPS32, 0x1000, 2, 0x1014, true, false),
            0x45090004,
        ),
        (fp_branch(R6_32, 0x1000, 5, 0xff8, true, false), 0x45a5fffd),
    ] {
        let mut out = [0; 4];
        let i = i.unwrap();
        assert!(i.bytes.is_empty());
        assert_eq!(encode(&i, 0x1000, &mut out), Ok(4));
        assert_eq!(out, word.to_le_bytes());
        assert_eq!(one(i.profile, &out).effects, i.effects);
    }
    assert!(fp_compare(MIPS32, 0, Single, 2, 8, 2, 4).is_err());
    assert!(fp_binary(MIPS32, 0, FpBinary::Add, Double, 1, 2, 4).is_err());
    assert!(fp_branch(R6_32, 0, 2, 4, true, true).is_err());
    assert!(fp_convert(MIPS32, 0, Long, Single, 2, 4).is_err());
}
