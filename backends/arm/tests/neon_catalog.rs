//! Public Advanced SIMD data processing selectors. All helpers below use
//! static decode and encode. The separate LLVM comparison checks key coverage.
use std::collections::BTreeSet;
use varcha_arm::{neon, *};
use varcha_core::Error;
#[cfg(feature = "asm")]
use varcha_core::State;

const FULL: u64 = FP16 | BF16 | RDM | DOTPROD | FCMA | I8MM | FHM;

#[test]
fn selectors_cover_both_states() {
    let mut keys = [BTreeSet::new(), BTreeSet::new()];
    let mut names = BTreeSet::new();
    let mut extra = 0;
    let mut gated = 0;
    let mut in_it = 0;
    for op in neon::forms() {
        names.insert(op.spelling().0);
        extra |= op.options();
        gated += usize::from(op.options() != 0);
        in_it += usize::from(op.allows_it());
        for (p, ids) in [A32, THUMB].into_iter().zip(&mut keys) {
            assert!(ids.insert(op.code(p)));
            assert_eq!(neon::Op::from_code(op.code(p)), Some(op));
            let i = op.example(p).unwrap();
            assert!(i.bytes.is_empty());
            assert_eq!(i.advance, 4);
            assert_eq!(i.code, op.code(p));
            assert_eq!(i.mnemonic, op.spelling().0);
            assert_eq!(i.available, op.options() == 0);
            assert_eq!(neon::Op::of(&i), Some(op));
            assert_eq!(neon::undefined_registers(&i), Some(0));
            assert!(vfp::Op::of(&i).is_none());
            assert!(!op.example(p.with_options(NO_ASIMD)).unwrap().available);
            assert!(!op.example(p.with_options(NO_FP)).unwrap().available);
            assert!(op.example(p.with_options(op.options())).unwrap().available);
        }
        assert_eq!(op.example(A64), Err(Error::Profile));
        assert_eq!(
            op.example(THUMB.with_options(M_PROFILE)),
            Err(Error::Profile)
        );
    }
    assert_eq!(keys.map(|set| set.len()), [1048, 1048]);
    assert_eq!((names.len(), extra, gated, in_it), (131, FULL, 172, 853));
}

#[test]
#[cfg(feature = "asm")]
fn examples_are_checked_assembly_inputs() {
    for mode in [A32, THUMB] {
        for endian in [0, BIG_ENDIAN] {
            for op in neon::forms() {
                let p = mode.with_options(op.options() | endian);
                let example = op.example(p).unwrap();
                let args = example.operands();
                let made = neon::assemble(p, 0, op, args).unwrap();
                assert_eq!(made, example);
                let mut raw = [0; 4];
                assert_eq!(encode(&made, 0, &mut raw), Ok(4));
                let i = decode(p, &raw, 0, State::default(), true).unwrap().0;
                assert_eq!(i.code, example.code);
                assert_eq!(i.operands, example.operands);
                assert_eq!(i.effects, example.effects);
                assert_eq!(simd::effects(&i), simd::effects(&example));
                assert_eq!(fp_immediate(&i), fp_immediate(&example));
                if p.mode == 16 {
                    let it = State { a: 0x18, b: 0 };
                    let selected = neon::assemble_thumb(p, 2, it, op, args);
                    let decoded = decode(p, &raw, 2, it, true);
                    if op.allows_it() {
                        let j = selected.unwrap();
                        assert_eq!(predicate_state(&j), it);
                        assert_eq!(condition(&j), Some(1));
                        assert_eq!(j.effects.read, i.effects.read | ZF);
                        assert_eq!(check_move(&j), Err(Error::Context));
                        let (k, next) = decoded.unwrap();
                        assert_eq!(k.effects, j.effects);
                        assert_eq!(k.modifiers, j.modifiers);
                        assert_eq!(next, State::default());
                    } else {
                        assert_eq!(selected, Err(Error::Context));
                        assert_eq!(decoded, Err(Error::Context));
                    }
                }
            }
        }
    }
}
