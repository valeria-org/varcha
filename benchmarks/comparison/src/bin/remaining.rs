//! Read-only inventory of all iced decoder fixtures, with a breakdown of
//! positive examples that return Unsupported and strict negative results.
//! See REMAINING.md. Reference metadata comes from the same tree as the bytes.
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::Path,
};
use varcha::{Error, Profile, Target, x86};

#[derive(Debug)]
struct Metadata {
    map: String,
    opcode: String,
    features: String,
}
fn read(root: &Path, file: &str) -> String {
    fs::read_to_string(root.join(file)).unwrap_or_else(|e| panic!("{file}: {e}"))
}
fn rows(text: &str) -> impl Iterator<Item = (usize, Vec<&str>)> {
    text.lines().enumerate().filter_map(|(n, line)| {
        let line = line.trim();
        (!line.is_empty() && !line.starts_with('#'))
            .then(|| (n + 1, line.split(',').map(str::trim).collect()))
    })
}
fn metadata(root: &Path) -> BTreeMap<String, Metadata> {
    let mut codes = BTreeMap::new();
    for (_, f) in rows(&read(root, "Encoder/OpCodeInfos.txt")) {
        let map = match (f[4], f[6]) {
            ("legacy", "legacy") => "legacy one-byte".to_string(),
            ("3DNow!", _) => "3DNow!".to_string(),
            (e, m) => format!("{e} {m}"),
        };
        let entry = Metadata {
            map,
            opcode: f[7].into(),
            features: String::new(),
        };
        assert!(codes.insert(f[0].to_string(), entry).is_none());
    }
    for mode in [16, 32, 64] {
        let data = read(
            root,
            &format!("InstructionInfo/InstructionInfoTest_{mode}.txt"),
        );
        for (_, f) in rows(&data) {
            let cpu = &mut codes.get_mut(f[1]).unwrap().features;
            if cpu.is_empty() {
                cpu.push_str(f[3]);
            }
            assert_eq!(cpu, f[3], "{}", f[1]);
        }
    }
    assert!(codes.values().all(|m| !m.features.is_empty()));
    codes
}
fn number(s: &str) -> u64 {
    if let Some(h) = s.strip_prefix("0x") {
        u64::from_str_radix(h, 16).unwrap()
    } else {
        s.parse().unwrap()
    }
}
// The fork combines repeated fields and semicolon lists. Never silently
// discard an unrecognized option, including one after NoInvalidCheck.
fn profile(mode: u32, attrs: &str) -> (Profile, bool) {
    let mut profile = Profile::new(Target::X86, mode)
        .with_options(x86::ALL_FEATURES)
        .with_extensions(x86::ALL_EXTENSIONS)
        .with_extensions_hi(x86::SYSTEM_EXTENSIONS);
    let mut relaxed = false;
    for opt in attrs
        .split_ascii_whitespace()
        .filter_map(|s| s.strip_prefix("decopt="))
        .flat_map(|opt| opt.split(';'))
    {
        match opt {
            "NoInvalidCheck" => relaxed = true,
            "KNC" => {
                assert_eq!(mode, 64);
                profile = x86::KNIGHTS_CORNER;
            }
            "AMD" => {
                profile.options |= x86::AMD_BRANCHES;
                profile.extensions |= x86::ALT_MOV_CR8 | x86::SHORT_UD0;
                profile.extensions_hi |= x86::AMD_SEGMENT_LOAD;
            }
            "NoMPFX_0FBC" => profile.options &= !x86::BMI1,
            "NoMPFX_0FBD" => profile.options &= !x86::LZCNT,
            "Cyrix" => {
                // Long-mode rows here exercise Cyrix 3DNow! rejection.
                profile.extensions |= x86::CYRIX_D3NOW;
                if mode != 64 {
                    profile.extensions_hi |= x86::CYRIX;
                }
            }
            _ => {
                profile.extensions_hi |= match opt {
                    "Cyrix_DMI" => x86::CYRIX_DMI,
                    "Cyrix_SMINT_0F7E" => x86::CYRIX_SMINT_0F7E,
                    "MPX" => x86::MPX,
                    "MovTr" => x86::MOV_TR,
                    "OldFpu" => x86::OLD_FPU,
                    "NoPause" => x86::NO_PAUSE,
                    "NoWbnoinvd" => x86::NO_WBNOINVD,
                    "NoLahfSahf64" => x86::NO_LAHF_SAHF64,
                    "ForceReservedNop" => x86::FORCE_RESERVED_NOP,
                    "Xbts" => x86::XBTS,
                    "Cmpxchg486A" => x86::CMPXCHG486A,
                    "Umov" => x86::UMOV,
                    "Jmpe" => x86::JMPE,
                    "Loadall286" => x86::LOADALL286,
                    "Loadall386" => x86::LOADALL386,
                    "Udbg" => x86::UDBG,
                    "Pcommit" => x86::PCOMMIT,
                    "ALTINST" => x86::ALTINST,
                    "Cl1invmb" => x86::CL1INVMB,
                    _ => panic!("unknown decoder option {opt}"),
                }
            }
        }
    }
    (profile, relaxed)
}

#[derive(Default)]
struct Negatives {
    structural: usize,
    matched: usize,
    wrong_error: usize,
    unsupported: usize,
    sm2: usize,
    mismatch: usize,
}
impl Negatives {
    fn total(&self) -> usize {
        self.matched + self.sm2 + self.wrong_error + self.unsupported + self.mismatch
    }
    fn compare(&mut self, p: Profile, bytes: &[u8], ip: u64, expected: Error, label: &str) {
        let strict = p.with_options(p.options | x86::STRICT_ENCODING);
        let structural = x86::decode_fields(p, bytes, ip, true);
        let result = x86::decode_fields(strict, bytes, ip, true);
        // Zhaoxin SM2 was assigned after the fork's invalid PadLock cases.
        if matches!(bytes, [0xf2, 15, 0xa6, 0xc0] | [0xf3, 0xf2, 15, 0xa6, 0xc0]) {
            assert_eq!(expected, Error::Invalid);
            for record in [structural, result] {
                let i = record.unwrap().0;
                assert!(
                    i.available && i.mnemonic == "sm2" && i.bytes == bytes,
                    "{label}"
                );
            }
            self.sm2 += 1;
            return;
        }
        self.structural += usize::from(structural.is_ok());
        match (expected, result) {
            (want, Err(got)) if want == got => self.matched += 1,
            (_, Err(Error::Unsupported)) => self.unsupported += 1,
            // These fixed selectors are already invalid for their profile.
            // The incomplete MOVs cannot fit the 15-byte instruction limit.
            (Error::Truncated, Err(Error::Invalid))
                if matches!(
                    bytes,
                    [0xdb, 0xe5] | [0xdf, 0xe1 | 0xe2] | [0x9e | 0x9f] | [0x0f, 0x04 | 0x0a]
                ) || bytes.starts_with(&[0x26; 6]) && bytes.contains(&0xb8) =>
            {
                self.wrong_error += 1;
            }
            (_, result) => {
                self.mismatch += 1;
                eprintln!(
                    "{label} expected {expected:?}, got {:?}",
                    result.map(|r| r.0.mnemonic)
                );
            }
        }
    }
}
// Disjoint, in precedence order. A partially covered code has another
// eligible fixture accepted in at least one mode.
fn family(m: &Metadata, code: &str, name: &str, partial: bool, hle: bool) -> &'static str {
    let cpu = m.features.as_str();
    let op = m.opcode.as_str();
    if partial {
        return if hle {
            "existing code: HLE"
        } else {
            "existing code: other prefix"
        };
    }
    if cpu.starts_with("PADLOCK_") {
        return "PadLock";
    }
    if name.starts_with("Prefetch") || name == "Reservednop" {
        return "reserved NOP and prefetch";
    }
    if m.map == "3DNow!" {
        return "3DNow!";
    }
    if code.contains("_mm") || name == "Emms" {
        return "MMX and mixed MMX";
    }
    match m.map.as_str() {
        "legacy one-byte" => match op {
            "A4" | "A5" | "A6" | "A7" | "AA" | "AB" | "AC" | "AD" | "AE" | "AF" | "6C" | "6D"
            | "6E" | "6F" => "strings including port strings",
            "82" | "F6" | "F7" => "one-byte ALU and TEST aliases",
            _ => "other one-byte",
        },
        "VEX 0F" | "legacy 0F"
            if matches!(cpu, "AVX" | "AVX2" | "SSE" | "SSE2" | "SSE3" | "SSE4A") =>
        {
            match op {
                "71" | "72" | "73" | "C2" | "C4" | "C5" | "C6" => {
                    "0F SIMD shifts, compare, insert, extract, shuffle"
                }
                "2A" | "2C" | "2D" | "50" | "6E" | "7E" | "D7" => "0F SIMD and GPR transfers",
                _ => "other SSE and VEX 0F",
            }
        }
        "VEX 0F" if name.starts_with("Kmov") => "VEX KMOV",
        "VEX 0F" => "other VEX mask operations",
        "VEX 0F38" => match cpu {
            "BMI1" | "BMI2" | "CMPCCXADD" => "VEX BMI and CMPccXADD",
            "AVX_VNNI" | "AVX_VNNI_INT8" | "AVX_VNNI_INT16" => "VEX dot products",
            "AVX2" => "VEX gather",
            _ => "other VEX 0F38",
        },
        "legacy 0F38"
            if matches!(
                cpu,
                "ADX"
                    | "MOVBE"
                    | "SSE4_2"
                    | "INVPCID"
                    | "VMX;INVEPT"
                    | "VMX;INVVPID"
                    | "MOVDIRI"
                    | "MOVDIR64B"
                    | "ENQCMD"
                    | "CET_SS"
            ) =>
        {
            "legacy APX counterparts on 0F38"
        }
        "legacy 0F38" => "other legacy 0F38",
        "legacy 0F" if matches!(name, "Shld" | "Shrd") => "legacy SHLD and SHRD",
        "legacy 0F"
            if op.starts_with("00")
                || op.starts_with("01")
                || op.starts_with("AE")
                || op.starts_with("C7") =>
        {
            "other 0F groups 00, 01, AE, C7"
        }
        "legacy 0F" => "other legacy 0F",
        "XOP X8" | "XOP X9" | "XOP XA" => "XOP maps",
        _ => "other",
    }
}
#[derive(Default)]
struct Count<'a> {
    modes: [usize; 3],
    codes: BTreeSet<&'a str>,
    names: BTreeSet<&'a str>,
}
impl Count<'_> {
    fn total(&self) -> usize {
        self.modes.iter().sum()
    }
}
fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../iced/src/UnitTests/Intel");
    let codes = metadata(&root);
    let mut seen = BTreeSet::new();
    let mut missing = Vec::new();
    let mut total = 0;
    let mut invalid = Negatives::default();
    let mut rejected = 0;
    let mut accepted = 0;
    let mut unavailable = 0;
    let mut relaxed_unavailable = 0;
    let mut relaxed = [0; 2];
    for (mode, default_ip) in [(16, 0x7ff0), (32, 0x7fff_fff0), (64, 0x7fff_ffff_ffff_fff0)] {
        for stem in ["DecoderTest", "DecoderTestMisc"] {
            let file = format!("{stem}{mode}.txt");
            for (line, f) in rows(&read(&root, &format!("Decoder/{file}"))) {
                total += 1;
                let attr = |key: &str| {
                    f[4].split_ascii_whitespace()
                        .find_map(|s| s.strip_prefix(key))
                };
                let (profile, unchecked) = profile(mode, f[4]);
                let ip = attr("ip=").map_or(default_ip, number);
                let hex = f[0].replace(' ', "");
                let bytes: Vec<_> = (0..hex.len())
                    .step_by(2)
                    .map(|p| u8::from_str_radix(&hex[p..p + 2], 16).unwrap())
                    .collect();
                relaxed[usize::from(f[1] == "INVALID")] += usize::from(unchecked);
                if f[1] == "INVALID" {
                    let expected = match attr("err=") {
                        Some("NoMoreBytes") => Error::Truncated,
                        Some("InvalidInstruction") | None => Error::Invalid,
                        other => panic!("unknown error {other:?}"),
                    };
                    invalid.compare(profile, &bytes, ip, expected, &format!("{file}:{line}"));
                    continue;
                }
                match x86::decode_fields(profile, &bytes, ip, true) {
                    Err(Error::Unsupported) => missing.push((
                        format!("{file}:{line}"),
                        mode,
                        hex,
                        f[1].to_owned(),
                        f[2].to_owned(),
                        f[4].split_ascii_whitespace()
                            .any(|a| matches!(a, "xacquire" | "xrelease")),
                    )),
                    Err(err) => {
                        eprintln!("{file}:{line} {} rejected {err:?}", f[1]);
                        rejected += 1;
                    }
                    Ok((i, _)) => {
                        assert_eq!(i.bytes, bytes, "{file}:{line}");
                        // The four relaxed TR3 examples are ordinary legal
                        // transfers on the selected historical profile.
                        assert_eq!(
                            i.available,
                            !unchecked || profile.extensions_hi & x86::MOV_TR != 0,
                            "{file}:{line}"
                        );
                        unavailable += usize::from(!i.available);
                        relaxed_unavailable += usize::from(unchecked && !i.available);
                        accepted += 1;
                        seen.insert(f[1].to_owned());
                    }
                }
            }
        }
    }
    eprintln!(
        "total={total} skipped_options=0 invalid={} accepted={accepted} rejected={rejected} unsupported={}",
        invalid.total(),
        missing.len()
    );
    eprintln!(
        "unavailable={unavailable} relaxed_valid={} relaxed_invalid={} relaxed_unavailable={relaxed_unavailable}",
        relaxed[0], relaxed[1]
    );
    eprintln!(
        "strict_match={} sm2_differences={} invalid_wrong_error={} invalid_unsupported={} unexpected={} default_structural_invalid={}",
        invalid.matched,
        invalid.sm2,
        invalid.wrong_error,
        invalid.unsupported,
        invalid.mismatch,
        invalid.structural
    );
    assert_eq!(total, invalid.total() + accepted + rejected + missing.len());
    assert_eq!((total, invalid.total(), invalid.sm2), (79770, 3743, 8));
    assert_eq!(relaxed, [2724, 75]);
    assert_eq!((rejected, invalid.mismatch, invalid.unsupported), (0, 0, 0));
    let details = env::args().any(|a| a == "--rows");
    let mut groups = [const { BTreeMap::<&str, Count>::new() }; 4];
    if details {
        println!("source\tmode\tbytes\tcode\tmnemonic\tmap\topcode\tfeatures\tpartial\tfamily");
    }
    for (source, mode, hex, code, name, hle) in &missing {
        let m = &codes[code];
        let partial = seen.contains(code);
        let group = family(m, code, name, partial, *hle);
        if details {
            println!(
                "{source}\t{mode}\t{hex}\t{code}\t{name}\t{}\t{}\t{}\t{partial}\t{group}",
                m.map, m.opcode, m.features
            );
            continue;
        }
        for (table, key) in
            groups
                .iter_mut()
                .zip(["total", m.map.as_str(), group, m.features.as_str()])
        {
            let count = table.entry(key).or_default();
            count.modes[mode.trailing_zeros() as usize - 4] += 1;
            count.codes.insert(code);
            count.names.insert(name);
        }
    }
    if details {
        return;
    }
    println!("group\tkey\trows\t16\t32\t64\tcodes\tmnemonics");
    for (kind, table) in ["all", "map", "family", "features"].into_iter().zip(groups) {
        let mut entries: Vec<_> = table.into_iter().collect();
        entries.sort_by_key(|(_, c)| std::cmp::Reverse(c.total()));
        assert_eq!(
            entries.iter().map(|(_, c)| c.total()).sum::<usize>(),
            missing.len()
        );
        for (name, c) in entries {
            let [a, b, d] = c.modes;
            println!(
                "{kind}\t{name}\t{}\t{a}\t{b}\t{d}\t{}\t{}",
                c.total(),
                c.codes.len(),
                c.names.len()
            );
        }
    }
}
