//! SME and non-streaming SVE routes to the same fields.
use varcha_arm::*;
use varcha_core::{Profile, State};

const NORMAL: Profile = A64.with_options(SVE2).with_extensions(ext::SVE2P1);
const STREAMING: Profile = A64.with_options(SME2);

fn shared_words() -> Vec<u32> {
    let mut words = vec![0x052e8420, 0x25a569ac];
    for s in 0..4 {
        let size = s << 22;
        words.extend([
            0x4402_c020 | size,
            0x4402_c420 | size,
            0x2520_7817 | size,
            0x2520_8620 | size,
        ]);
        for op in 0..8 {
            let comparison = 0x2522_4030 | size | (op >> 1) << 10;
            words.push(comparison | (op & 1) << 3);
            words.push(comparison | 0x100e | (op & 1));
        }
        for low in 0..512 {
            let bits = low & 15 | 16 | (low >> 4) << 5;
            if low < 256 {
                words.push(0x2520_7400 | size | bits);
            }
            words.push(0x2520_7000 | size | bits);
        }
    }
    for k in 0..64 {
        // Address kind, store, register count, memory width, nontemporal.
        words.push(0xa002_0420 | (k >> 4) << 21 | ((k >> 1) & 7) << 13 | k & 1);
    }
    words
}

#[test]
fn profiles_masks_and_lengths() {
    let words = shared_words();
    assert_eq!(words.len(), 3218);
    for w in words {
        let raw = w.to_le_bytes();
        let read = |p| decode(p, &raw, 0, State::default(), true).unwrap().0;
        let normal = read(NORMAL);
        let streaming = read(STREAMING);
        let n = sme::info(&normal).unwrap();
        let s = sme::info(&streaming).unwrap();
        assert!(normal.available && streaming.available, "{w:08x}");
        assert_eq!(n.feature, SVE2);
        assert_eq!(n.extensions, ext::SVE2P1);
        assert_eq!(n.state_required, 0);
        assert_eq!(s.state_required, sme::SM);
        assert!(n.transition(0).is_ok());
        assert!(s.transition(0).is_err());
        assert!(!read(A64.with_options(SVE2)).available);
        assert!(!read(A64.with_extensions(ext::SVE2P1)).available);
        assert!(read(A64.with_options(SVE2).with_extensions(ext::SVE2P3)).available);
        assert_eq!(normal.operands, streaming.operands);
        assert_eq!(normal.effects, streaming.effects);
        if w & 0xff3f_fe10 == 0x2520_7410 {
            let first = w & 15;
            assert_eq!(n.predicate_written, 1 << first | 1 << ((first + 1) & 15));
            assert_eq!(n.predicate_read, 1 << (8 + (w >> 5 & 7)));
        }
        if n.memory_vectors != 0 {
            assert_eq!(
                n.transfer_bytes(384),
                Some(48 * u32::from(n.memory_vectors))
            );
            assert_eq!(s.transfer_bytes(384), None);
        }
        #[cfg(feature = "asm")]
        {
            let moved = sme::assemble(
                NORMAL,
                4,
                sme::Op::of(&streaming).unwrap(),
                streaming.operands(),
            )
            .unwrap();
            let mut out = [0; 4];
            encode(&moved, 8, &mut out).unwrap();
            assert_eq!(out, raw);
        }
    }
    for w in [0xa142_0420u32, 0xc008_00ff, 0xd503_477f, 0x04bf_5800] {
        let raw = w.to_le_bytes();
        assert!(
            !decode(NORMAL, &raw, 0, State::default(), true)
                .unwrap()
                .0
                .available
        );
        assert!(
            decode(STREAMING, &raw, 0, State::default(), true)
                .unwrap()
                .0
                .available
        );
    }
}

#[cfg(all(feature = "asm", feature = "format"))]
mod sve_mc;

#[cfg(all(feature = "asm", feature = "format"))]
#[test]
#[ignore = "uses llvm-mc for SME2 and SVE2.1"]
fn llvm_shared_sve_predicates_and_transfers() {
    use varcha_core::printing::{Options, Printer};
    let words = shared_words();
    for (profile, attr) in [(NORMAL, "-mattr=+sve2p1"), (STREAMING, "-mattr=+sme2")] {
        let mut lines = String::new();
        for (w, source) in words.iter().zip(sve_mc::decode_lines(&words, attr)) {
            let bytes = w.to_le_bytes();
            let i = decode(profile, &bytes, 0, State::default(), true)
                .unwrap()
                .0;
            let mut text = String::new();
            render(
                &i,
                &mut Printer::new(&mut text, Options::default(), None, None),
            )
            .unwrap();
            assert_eq!(
                source.as_deref().map(sve_mc::compact),
                Some(sve_mc::compact(&text)),
                "{attr} {w:08x}"
            );
            lines.push_str(&text);
            lines.push('\n');
        }
        assert_eq!(sve_mc::assemble(&lines, false, attr), words);
    }
}
