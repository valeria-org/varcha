//! Offline fixture checks. See VECTOR-SELECT.md.
use super::*;
use std::path::PathBuf;

#[derive(Default, Debug)]
struct Counts {
    checked: usize,
    unavailable: usize,
    ambiguous: usize,
    new_form: usize,
    shorter: usize,
    codes: BTreeSet<u32>,
    names: BTreeSet<&'static str>,
}

impl Counts {
    fn check(&mut self, index: &VectorIndex<'_>, i: &Instruction<'_>, c: VectorCandidate) {
        assert_eq!(i.mnemonic, c.mnemonic());
        if !i.available {
            self.unavailable += 1;
            return;
        }
        let op = index.named(i.mnemonic).unwrap();
        let base = VectorOptions {
            evex: evex_options(i).unwrap_or_default(),
            address: if i.operands().iter().any(|o| matches!(o, Operand::Mem(_))) {
                i.modifiers & (SEGMENT_MASK | ADDR_OVERRIDE)
            } else {
                0
            },
            ..VectorOptions::default()
        };
        let build = |options| select_vector(i.profile, op, i.operands(), options);
        let options = VectorOptions::of(i).unwrap();
        assert_eq!(
            options,
            VectorOptions {
                prefix: c.prefix(),
                bits: c.bits(),
                ..base
            }
        );
        let forced = build(options).unwrap();
        let auto = match build(base) {
            Err(Error::Context) => {
                self.ambiguous += 1;
                build(VectorOptions {
                    bits: c.bits(),
                    ..base
                })
                .unwrap()
            }
            result => result.unwrap(),
        };
        let check = |selected: Instruction<'_>| {
            let enc = bytes(&selected);
            let (fresh, _) = decode_fields(i.profile, &enc, 4096, true).unwrap();
            assert!(fresh.available);
            assert_eq!(fresh.code, selected.code);
            assert_eq!(fresh.operands(), i.operands());
            assert_eq!(fresh.effects, i.effects);
            assert_eq!(fresh.effects, selected.effects);
            assert_eq!(fresh.mnemonic, i.mnemonic);
            assert_eq!(evex_options(&fresh).unwrap_or_default(), base.evex);
            assert_eq!(
                VectorCandidate::from_code(selected.code).unwrap().bits(),
                c.bits()
            );
            enc.len()
        };
        let forced_len = check(forced);
        let auto_len = check(auto);
        assert_eq!(
            VectorCandidate::from_code(forced.code).unwrap().prefix(),
            c.prefix()
        );
        assert!(auto_len <= forced_len);
        let literal = from_code(i.profile, i.code, i.modifiers, i.operands()).unwrap();
        let original = bytes(&literal);
        assert!(forced_len <= original.len(), "{i:?}");
        self.new_form += usize::from(auto.code != i.code);
        self.shorter += usize::from(auto_len < original.len());
        self.checked += 1;
        self.codes.insert(c.code());
        self.names.insert(i.mnemonic);
    }
    fn report(&self, label: &str) {
        println!(
            "{label} checked={} unavailable={} ambiguous={} changed={} shorter={} codes={} names={}",
            self.checked,
            self.unavailable,
            self.ambiguous,
            self.new_form,
            self.shorter,
            self.codes.len(),
            self.names.len()
        );
    }
}

fn root(var: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(var).unwrap())
}

#[test]
#[ignore = "VARCHA_ICED_FIXTURES points to iced/src/UnitTests/Intel"]
fn iced_vector_selection() {
    let root = root("VARCHA_ICED_FIXTURES").join("Decoder");
    let mut storage = vec![0; 3614];
    let index = VectorIndex::build(&mut storage).unwrap();
    let mut codes = BTreeSet::new();
    let mut names = BTreeSet::new();
    for (mode, checked, unavailable) in [(16, 15807, 325), (32, 15808, 325), (64, 22177, 339)] {
        let mut count = Counts::default();
        for stem in ["DecoderTest", "DecoderTestMisc"] {
            let text = std::fs::read_to_string(root.join(format!("{stem}{mode}.txt"))).unwrap();
            for line in text
                .lines()
                .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
            {
                let row: Vec<_> = line.split(',').map(str::trim).collect();
                if row[1] == "INVALID" {
                    continue;
                }
                let p = fixture::fixture_profile(mode, row[4]).unwrap();
                let bytes = fixture::hex(row[0]);
                let (i, _) = decode_fields(p, &bytes, 4096, true).unwrap();
                if let Some(c) = VectorCandidate::from_code(i.code) {
                    assert!(i.mnemonic.eq_ignore_ascii_case(row[2]), "{line}");
                    count.check(&index, &i, c);
                }
            }
        }
        count.report(&format!("{mode}"));
        assert_eq!(
            (count.checked, count.unavailable, count.ambiguous),
            (checked, unavailable, 40)
        );
        codes.extend(count.codes);
        names.extend(count.names);
    }
    assert_eq!((codes.len(), names.len()), (3090, 1166));
    let mut kmov = Counts::default();
    for case in cases()
        .into_iter()
        .filter(|case| case.0.trim_start_matches("{evex} ").starts_with("kmov"))
    {
        let b = fixture::hex(case.3);
        let (i, _) = decode_fields(DEFAULT, &b, 4096, true).unwrap();
        kmov.check(&index, &i, VectorCandidate::from_code(i.code).unwrap());
    }
    kmov.report("APX KMOV");
    assert_eq!(kmov.codes.len(), 20);
    assert!(codes.is_disjoint(&kmov.codes));
    codes.extend(kmov.codes);
    let extra: BTreeSet<_> = VectorForm::all().map(VectorForm::code).collect();
    let all: BTreeSet<_> = VectorCandidate::all().map(VectorCandidate::code).collect();
    assert!(codes.is_disjoint(&extra));
    assert_eq!(codes.union(&extra).copied().collect::<BTreeSet<_>>(), all);

    // Reuse the repository's pinned XED comparison and its reviewed
    // supplements when available. The first example of every source pattern
    // covers the AVX10 selectors that aren't present in the iced fork.
    if let Some(path) = std::env::var_os("VARCHA_AVX_CENSUS") {
        let newer = avx_ace(&index, std::fs::read_to_string(path).unwrap());
        newer.report("XED, LLVM, GNU");
        // The two unavailable rows are the reviewed reserved-bf16-sae
        // literals, which avx_ace checks by their bytes.
        assert_eq!(
            (newer.checked, newer.unavailable, newer.ambiguous),
            (1113, 2, 26)
        );
        assert_eq!(newer.codes, extra);
        names.extend(newer.names);
        assert_eq!(names.len(), 1344);
    }
}

fn avx_ace(index: &VectorIndex<'_>, tsv: String) -> Counts {
    let mut count = Counts::default();
    let mut controls = 0;
    let mut reserved = BTreeSet::new();
    let mut check = |mode, bytes: Vec<u8>| {
        let (i, _) = decode_fields(Profile { mode, ..DEFAULT }, &bytes, 4096, true).unwrap();
        assert_eq!(i.bytes, bytes);
        if matches!(
            i.mnemonic,
            "tilezero" | "ldtilecfg" | "sttilecfg" | "tilerelease"
        ) {
            controls += 1;
            return;
        }
        if !i.available {
            // EVEX.b on the register form of VCVTTBF162IBS and VCVTTBF162IUBS
            // (reserved-bf16-sae in DIFFERENCES.psv, AVX-CENSUS.md).
            assert!(
                diagnostics(&i, None).unwrap().invalid_operand,
                "{bytes:02x?}"
            );
            reserved.insert(bytes.clone());
        }
        count.check(index, &i, VectorCandidate::from_code(i.code).unwrap());
    };
    assert_eq!(tsv.lines().count(), 926);
    for row in tsv.lines().skip(1) {
        let col: Vec<_> = row.split('\t').collect();
        check(col[6].parse().unwrap(), fixture::hex(col[7]));
    }
    for key in ["ace_op_fp", "ace_v1", "ace_v2", "amx-avx512"] {
        let path = root("VARCHA_BINUTILS_I386").join(format!("x86-64-{key}-intel.d"));
        for line in std::fs::read_to_string(path).unwrap().lines() {
            if let Some((_, tail)) = line
                .split_once(":[ \t]*")
                .or_else(|| line.split_once(":\\s*"))
            {
                let raw = tail.split(['[', '\\']).next().unwrap();
                check(64, fixture::hex(raw));
            }
        }
    }
    for file in [
        "sm4-evex-32-intel.s",
        "sm4-evex-64-intel.s",
        "movrs-avx10-intel-64.s",
    ] {
        let path = root("VARCHA_LLVM_X86").join(file);
        for line in std::fs::read_to_string(path).unwrap().lines() {
            if let Some((_, tail)) = line.split_once("encoding: [") {
                let raw = tail
                    .trim_end_matches(']')
                    .replace("0x", "")
                    .replace(',', "");
                check(
                    if file.contains("-32") { 32 } else { 64 },
                    fixture::hex(&raw),
                );
            }
        }
    }
    // Same LLVM MC 21.1 VMOVRS inputs as tools/check_avx_census.py.
    for data in [
        "62f57f086f13",
        "62f5ff086f13",
        "62f57e086f13",
        "62f5fe086f13",
        "62f57f286f13",
        "62f5ff286f13",
        "62f57e286f13",
        "62f5fe286f13",
    ] {
        check(64, fixture::hex(data));
    }
    assert_eq!(controls, 4);
    assert_eq!(
        reserved,
        BTreeSet::from(["62f57f1868d3", "62f57f186ad3"].map(fixture::hex))
    );
    count
}
