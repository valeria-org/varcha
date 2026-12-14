use super::*;
use sve::unary::{Unary, forms};

fn samples() -> Vec<u32> {
    let mut out = vec![];
    for s in 0..4 {
        for low in [0x020, 0x1007, 0x1fff] {
            let fields = s << 22 | low;
            for k in 0..16 {
                out.push(0x0400_a000 | k << 16 | fields);
            }
            for k in [1, 17] {
                out.push(0x0520_8000 | k << 16 | fields);
            }
            for k in [4, 5, 6, 7, 14] {
                out.push(0x0520_a000 | k << 16 | fields);
            }
            for k in [0, 1, 2, 3, 10, 11] {
                out.push(0x4400_a000 | k << 16 | fields);
            }
            for op in 24..32 {
                for sub in 4..8 {
                    out.push(0x6400_0000 | op << 16 | sub << 13 | fields);
                }
            }
            if s == 0 {
                for k in 16..24 {
                    out.push(0x6500_a000 | k << 16 | fields);
                }
            }
        }
    }
    out
}

#[test]
#[ignore = "uses llvm-mc for both paths to predicated unary instructions"]
fn llvm_sve_unary() {
    let words = samples();
    let mut input = String::new();
    for w in &words {
        writeln!(
            input,
            "{}",
            w.to_le_bytes().map(|b| format!("0x{b:02x}")).join(" ")
        )
        .unwrap();
    }
    assert_eq!(words.len(), 756);
    for (name, options, extensions) in [
        ("sve2p2", SVE2, ext::SVE2P2),
        ("sme2p2", SME2, ext::SME2P2),
        ("sve2p1", SVE2, ext::SVE2P1),
        ("sme", SME, 0),
        ("sve", SVE, 0),
    ] {
        let p = A64.with_options(options).with_extensions(extensions);
        let attrs = format!("-mattr=+{name}");
        let out = llvm(input.clone(), "-disassemble", &attrs);
        let invalid = rejected_lines(&out, words.len());
        let listing = String::from_utf8(out.stdout).unwrap();
        let mut lines = listing
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('.'));
        let mut expected = vec![];
        let mut source = String::new();
        for (&w, rejected) in words.iter().zip(invalid) {
            let raw = w.to_le_bytes();
            let candidate = decode(p, &raw, 0, State::default(), true);
            let line = (!rejected).then(|| lines.next().unwrap());
            assert_eq!(
                candidate.as_ref().is_ok_and(|(i, _)| i.available),
                !rejected,
                "{name} {w:08x} {line:?} {candidate:?}"
            );
            let Some(line) = line else { continue };
            let i = candidate.unwrap().0;
            assert!(Unary::of(&i).is_some());
            let rendered = text(&i, false);
            assert_eq!(compact(&rendered), compact(line), "{name} {w:08x}");
            writeln!(source, "{rendered}").unwrap();
            expected.push(w);
        }
        assert_eq!(lines.next(), None);
        let assembled = llvm(source, "-show-encoding", &attrs);
        assert!(
            assembled.status.success() && assembled.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&assembled.stderr[..assembled.stderr.len().min(500)])
        );
        assert_eq!(
            encodings(&String::from_utf8(assembled.stdout).unwrap()).collect::<Vec<_>>(),
            expected
        );
        let count = match name {
            "sve2p2" | "sme2p2" => 477,
            "sve2p1" => 12,
            _ => 6,
        };
        assert_eq!(expected.len(), count, "{name}");
    }
}

#[test]
fn catalogue_grammar() {
    use sve::Policy::*;
    let mut codes = BTreeSet::new();
    let mut policies = BTreeMap::new();
    for f in forms() {
        let i = f.example().unwrap();
        let meta = sve::info(&i).unwrap();
        let [dst, _, src, _] = meta.element_bits;
        let found = Unary::select(i.mnemonic, dst, src, meta.policy);
        assert_eq!(found, Some(f), "{i:?}");
        assert!(codes.insert(i.code), "{i:?}");
        assert_eq!(Unary::from_code(i.code | 1), Option::None);
        *policies.entry(meta.policy as u8).or_insert(0) += 1;
    }
    assert_eq!(codes.len(), 301);
    assert_eq!(policies, BTreeMap::from([(1, 152), (2, 141), (4, 8)]));
    assert_eq!(Unary::select("sxtb", 8, 8, Zero), Option::None);
    assert_eq!(Unary::select("movprfx", 8, 8, Merge), Option::None);
}
