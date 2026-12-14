use varcha_arm::{
    sve::{
        Policy,
        unary::{Unary, forms},
    },
    *,
};
#[cfg(feature = "encode")]
use varcha_core::Error;
use varcha_core::State;

#[test]
fn views_and_predication() {
    for f in forms() {
        let example = f.example().unwrap();
        assert_eq!(Unary::of(&example), Some(f));
        assert!(example.available);
        let p = example.profile;
        for fields in [0, 0x020, 0x0801, 0x1fc0, 0x1fff] {
            let raw = (f.code() | fields).to_le_bytes();
            let i = decode(p, &raw, 0, State::default(), true).unwrap().0;
            assert!(i.available);
            assert_eq!(Unary::of(&i), Some(f));
            let m = sve::info(&i).unwrap();
            let d = fields & 31;
            let n = fields >> 5 & 31;
            let pg = fields >> 10;
            assert_eq!(m.vector_written, 1 << d);
            assert_eq!(m.predicate_read, 1 << pg);
            assert_eq!(
                m.vector_read,
                1 << n | if m.policy == Policy::Merge { 1 << d } else { 0 }
            );
            let disabled = decode(A64, &raw, 0, State::default(), true).unwrap().0;
            assert!(!disabled.available);
            assert_eq!(sve::info(&disabled), Some(m));
            #[cfg(feature = "encode")]
            assert_eq!(encode(&disabled, 0, &mut []), Err(Error::Profile));
            #[cfg(feature = "asm")]
            {
                let built = f.assemble(p, 4, d as u8, pg as u8, n as u8).unwrap();
                assert_eq!(built.operands, i.operands);
                assert_eq!(built.effects, i.effects);
                let mut out = [0; 4];
                encode(&built, 16, &mut out).unwrap();
                assert_eq!(out, raw);
                assert!(f.assemble(p, 0, 0, 8, 0).is_err());
                assert!(f.assemble(p, 0, 0, 0, 32).is_err());
                assert_eq!(f.assemble(A64, 0, 0, 0, 0), Err(Error::Profile));
            }
        }
    }
}

#[test]
fn pairwise_subtract() {
    for s in 0..4 {
        let b = (0x4410_a420u32 | s << 22).to_le_bytes();
        for (opt, ext, expected) in [
            (SME2, ext::SME2P3, true),
            (SVE2, ext::SVE2P3, true),
            (SME2, ext::SVE2P3, false),
            (SVE2, ext::SME2P2, false),
        ] {
            let p = A64.with_options(opt).with_extensions(ext);
            let i = decode(p, &b, 0, State::default(), true).unwrap().0;
            assert_eq!(i.mnemonic, "subp");
            assert_eq!(i.available, expected);
            assert_eq!(i.operands[0], i.operands[2]);
            let m = sve::info(&i).unwrap();
            assert_eq!(
                (m.vector_read, m.vector_written, m.policy),
                (3, 1, Policy::Merge)
            );
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 4];
                let r = encode(&i, 0, &mut out);
                if expected {
                    assert_eq!(r, Ok(4));
                    assert_eq!(out, b);
                } else {
                    assert_eq!(r, Err(Error::Profile));
                }
            }
        }
    }
}
