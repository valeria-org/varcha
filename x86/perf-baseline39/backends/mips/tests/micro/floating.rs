//! Exercise all POOL32F low halves for two distinct register pairs, all
//! control selectors and both branch opcodes at representative offsets.
//! The census is independent of LLVM assembler availability.
use super::*;

fn visit(p: Profile, mut on_valid: impl FnMut(&Instruction<'_>, u32)) {
    let mut disabled = 0;
    let mut visit_word = |word: u32| {
        let bytes = word.rotate_left(16).to_le_bytes();
        match decode(p, &bytes, 0x100000, State::default(), true) {
            Ok((i, _)) => {
                check(&i);
                assert!(fp_effects(&i).is_some());
                let f = fcsr::effects(&i).unwrap();
                assert_eq!(f.written & f.conditional, 0);
                if !i.available {
                    disabled += 1;
                    return;
                }
                #[cfg(feature = "asm")]
                {
                    let copy = fp_from_code(i.profile, i.ip, i.code, i.operands()).unwrap();
                    assert_eq!(copy.operands(), i.operands());
                }
                on_valid(&i, word);
            }
            Err(Error::Unsupported | Error::Invalid) => {}
            other => panic!("{word:08x} {other:?}"),
        }
    };
    for reg in [0x00c4_0000, 0x03fd_0000] {
        for low in 0..=65535 {
            visit_word(0x5400_0000 | reg | low);
        }
        for op in [38, 39, 46, 47] {
            for disp in [0, 4, 32767, 32768, 65535] {
                visit_word(op << 26 | reg | disp);
            }
        }
    }
    for k in [0x103b, 0x183b] {
        for t in [0, 2] {
            for s in 0..32 {
                visit_word(0x54000000 | t << 21 | s << 16 | k)
            }
        }
    }
    let base = if p.options & R6 == 0 {
        0x4380_0000
    } else {
        0x4100_0000
    };
    for selector in 0..64 {
        for disp in [0, 4, 0x7fff, 0x8000, 0xfffc] {
            visit_word(base | selector << 16 | disp);
        }
    }
    let expected = match (p.mode, p.options & !MICROMIPS) {
        (32, 0) | (64, FP32) => 11190,
        (32, o) if o == FP64 | UFR => 11034,
        (64, o) if o == UFR | PAIRED_SINGLE => 0,
        (_, o) if o == R6 | FRE => 0,
        (32, o) if o == R6 | FP32 => 2324,
        (64, o) if o == R6 | FP32 => 2328,
        _ => panic!("missing profile census"),
    };
    assert_eq!(disabled, expected);
    println!(
        "microMIPS{} options {} {disabled} unavailable FP words",
        p.mode,
        p.options & !MICROMIPS
    );
}

#[test]
fn profile_census() {
    for (profile, options, expected) in [
        (MIPS32, 0, (10588, 101)),
        (MIPS32, FP64 | UFR, (18434, 115)),
        (MIPS64, FP32, (10590, 103)),
        (MIPS64, UFR | PAIRED_SINGLE, (29472, 155)),
        (MIPS32, R6 | FRE, (4950, 124)),
        (MIPS64, R6 | FRE, (4954, 126)),
        (MIPS32, R6 | FP32, (2626, 57)),
        (MIPS64, R6 | FP32, (2626, 57)),
    ] {
        let p = profile.with_options(MICROMIPS | options);
        let mut words = BTreeSet::new();
        let mut forms = BTreeSet::new();
        let mut names = BTreeSet::new();
        visit(p, |i, w| {
            assert!(words.insert(w));
            forms.insert(i.code);
            names.insert(i.mnemonic);
        });
        println!(
            "microMIPS{} options {options} accepted {} words and {} forms",
            p.mode,
            words.len(),
            forms.len()
        );
        assert_eq!(forms.len(), names.len());
        assert_eq!((words.len(), forms.len()), expected);
    }
}

#[test]
#[ignore = "Requires MIPS-enabled llc and llvm-objcopy"]
fn llvm_integrated_assembler() {
    for (cpu, options, features, expected) in [
        ("mips32r3", 0, "+micromips,-fp64", 10524),
        ("mips32r5", FP64 | UFR, "+micromips,+fp64", 9926),
        ("mips32r6", R6 | FRE, "+micromips,+fp64", 4180),
    ] {
        let mut words = vec![];
        visit(MIPS32.with_options(MICROMIPS | options), |i, w| {
            // LLVM 23 rejects LDXC1/SDXC1 or emits standard opcodes for them.
            // It has no assembler spellings for negated CMP predicates.
            if matches!(i.mnemonic, "ldxc1" | "sdxc1")
                || i.mnemonic.starts_with("cmp.") && w & 1024 != 0
            {
                return;
            }
            // These are rejected with +fp64 before Release 6.
            if options & FP64 != 0
                && matches!(
                    i.mnemonic,
                    "madd.d"
                        | "msub.d"
                        | "nmadd.d"
                        | "nmsub.d"
                        | "movn.d"
                        | "movz.d"
                        | "movt.d"
                        | "movf.d"
                        | "cvt.d.l"
                        | "cvt.s.l"
                        | "floor.w.d"
                        | "ceil.w.d"
                        | "trunc.w.d"
                        | "round.w.d"
                        | "floor.l.d"
                        | "ceil.l.d"
                        | "trunc.l.d"
                        | "round.l.d"
                        | "floor.l.s"
                        | "ceil.l.s"
                        | "trunc.l.s"
                        | "round.l.s"
                )
            {
                return;
            }
            // LLVM 23 warns about an odd R6 source in these two instructions.
            if options & R6 != 0
                && w & (1 << 16) != 0
                && matches!(i.mnemonic, "floor.w.d" | "ceil.w.d")
            {
                return;
            }
            words.push(w);
        });
        assert_eq!(words.len(), expected);
        for endian in [0, BIG_ENDIAN] {
            compare_features(
                cpu,
                MIPS32.with_options(MICROMIPS | options | endian),
                &words,
                4,
                features,
            );
        }
    }
}
