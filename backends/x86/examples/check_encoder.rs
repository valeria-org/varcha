//! Optional offline encoder comparison. Only the pinned test data are read.
//! No reference implementation or generated code is linked into this example.
#[cfg(feature = "encode")]
#[allow(dead_code)]
#[path = "check_decoder/fixture.rs"]
mod fixture;
#[cfg(feature = "encode")]
#[path = "check_encoder/inventory.rs"]
mod inventory;
#[cfg(feature = "encode")]
#[path = "check_encoder/refusal.rs"]
mod refusal;
#[cfg(feature = "encode")]
#[path = "check_encoder/roundtrip.rs"]
mod roundtrip;

#[cfg(not(feature = "encode"))]
fn main() {
    eprintln!("enable encode");
}

#[cfg(feature = "encode")]
fn main() {
    use fixture::{field, fixture_profile, hex};
    use std::{
        collections::{BTreeMap, BTreeSet},
        env, fs,
        path::PathBuf,
    };
    use varcha_x86::*;
    let mut args = env::args_os().skip(1);
    let root = PathBuf::from(
        args.next()
            .expect("Pass the iced src/UnitTests/Intel/Decoder directory"),
    );
    let details = args.next().is_some_and(|s| s == "--details");
    let mut eligible = BTreeSet::new();
    let mut emitted = BTreeSet::new();
    let mut totals = BTreeMap::new();
    let mut reasons = BTreeMap::new();
    let mut refusals = BTreeMap::new();
    for (mode, origin) in [(16, 0x7ff0), (32, 0x7fff_fff0), (64, 0x7fff_ffff_ffff_fff0)] {
        let mut counts = BTreeMap::new();
        for stem in ["DecoderTest", "DecoderTestMisc", "MemoryTest"] {
            let file = format!("{stem}{mode}.txt");
            let input = fs::read_to_string(root.join(&file)).unwrap();
            for (n, line) in input.lines().enumerate() {
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let label = format!("{file}:{}", n + 1);
                let row: Vec<_> = line.split(',').map(str::trim).collect();
                let code = row[1];
                let mut count = |key| {
                    *counts.entry(key).or_insert(0usize) += 1;
                    *totals.entry(key).or_insert(0usize) += 1;
                };
                if code == "INVALID" {
                    count("invalid");
                    continue;
                }
                let (attrs, co, elected) = if stem == "MemoryTest" {
                    assert!(matches!(row.len(), 11 | 12));
                    ("", Some(row[10]), row.get(11).copied())
                } else {
                    assert_eq!(row.len(), 5);
                    (row[4], field(row[4], "co="), field(row[4], "enc="))
                };
                let ip = field(attrs, "ip=").map_or(origin, |s| match s.strip_prefix("0x") {
                    Some(h) => u64::from_str_radix(h, 16).unwrap(),
                    None => s.parse().unwrap(),
                });
                let raw = hex(row[0]);
                let p = fixture_profile(mode, attrs).expect("unknown decoder option");
                let (i, f) =
                    decode_fields(p, &raw, ip, true).unwrap_or_else(|e| panic!("{label} {e:?}"));
                // Pristine spans are checked on their own, never passed to the encoder.
                assert_eq!(i.bytes, raw, "{label}");
                assert_eq!((i.ip, i.advance), (ip, raw.len() as u64), "{label}");
                let selector = roundtrip::offsets(&i, f, co, &label);
                let relaxed = fixture::decoder_options(attrs).any(|s| s == "NoInvalidCheck");
                if attrs.split_ascii_whitespace().any(|s| s == "noencode") {
                    assert!(relaxed && elected.is_none());
                    assert!(attrs.split_ascii_whitespace().any(|s| s == "vsib32"));
                    if let Some(options) = mvex_options(&i) {
                        assert_eq!(options.mask, 0);
                        count("excluded-mask");
                    } else {
                        assert_eq!(i.mnemonic, "vpgatherdd");
                        assert!(f.sib.is_none());
                        assert_ne!(i.modifiers & INVALID_ENCODING, 0);
                        count("excluded-vsib");
                    }
                    roundtrip::refused(&i, &label);
                    count("excluded");
                    if details {
                        println!("{label} {code} noencode {line}");
                    }
                    continue;
                }
                eligible.insert(code.to_owned());
                count("eligible");
                if selector {
                    count("selector");
                }
                if relaxed {
                    count("relaxed");
                }
                let expected = elected.map(hex);
                if let Some(ref bytes) = expected {
                    count("explicit");
                    if *bytes != raw {
                        count("changed");
                    }
                }
                let expected = expected.as_deref().unwrap_or(&raw);
                let (reference, rf) = decode_fields(p, expected, ip, true).unwrap();
                assert_eq!(reference.bytes, expected, "{label}");
                roundtrip::constant_tail((&i, f), (&reference, rf), &label);
                let result = if i.available {
                    emitted.insert(code.to_owned());
                    count("direct");
                    let report = roundtrip::checked(&i, &reference, rf, &label);
                    count(report.kind);
                    if report.knc {
                        count("ignored-mvex");
                    }
                    report
                } else {
                    assert!(relaxed, "{label}");
                    count("refused");
                    roundtrip::refused(&i, &label);
                    let report = roundtrip::unchecked(&i, &reference, rf, &label);
                    count(if reference.available {
                        "projected"
                    } else {
                        "still-invalid"
                    });
                    if !reference.available && raw != expected {
                        count("invalid-changed");
                    }
                    *reasons.entry(report.kind).or_insert(0usize) += 1;
                    let why = refusal::classify(&i, expected);
                    *refusals.entry((report.kind, why)).or_insert(0usize) += 1;
                    if details {
                        println!("{label} {code} refusal {} {why}", report.kind);
                    }
                    report
                };
                if details && (result.kind != "equal" || result.knc) {
                    println!(
                        "{label} {code} {} raw={:02x?} iced={:02x?} output={:02x?}",
                        if result.knc {
                            "ignored-mvex"
                        } else {
                            result.kind
                        },
                        raw,
                        expected,
                        result.output
                    );
                }
            }
        }
        println!("{mode}: {counts:?}");
        let mode_counts = [
            "invalid",
            "excluded",
            "eligible",
            "explicit",
            "changed",
            "direct",
            "equal",
            "projected",
            "still-invalid",
        ];
        assert_eq!(
            mode_counts.map(|k| counts[k]),
            match mode {
                16 => [697, 4, 21359, 6723, 6722, 20976, 20960, 142, 241],
                32 => [698, 4, 21360, 6724, 6723, 20977, 20961, 142, 241],
                _ => [2348, 19, 54909, 7380, 7358, 52982, 52944, 368, 1559],
            }
        );
    }
    println!("All modes: {totals:?}\nRefused: {reasons:?}");
    for ((kind, why), n) in &refusals {
        println!("refusal\t{kind}\t{why}\t{n}");
    }
    // Every refused input has one structural reason. See ENCODER.md.
    assert_eq!(
        refusals,
        BTreeMap::from([
            (("invalid-amx", "amx-tile-overlap"), 32),
            (("invalid-evex", "evex-destination-overlap"), 192),
            (("invalid-evex", "evex-zeroing-memory-destination"), 351),
            (("invalid-lock", "lock-control-register"), 62),
            (("invalid-lock", "lock-register-destination"), 9),
            (("invalid-montmul", "montmul-address-size"), 28),
            (("invalid-mpx", "mpx-16-bit-address"), 16),
            (("invalid-mpx", "mpx-rip-relative"), 6),
            (("invalid-mvex", "mvex-reserved-conversion"), 1164),
            (("invalid-mvex", "mvex-reserved-swizzle"), 70),
            (("invalid-register", "reserved-control-register"), 80),
            (("invalid-register", "reserved-debug-register"), 24),
            (("invalid-register", "reserved-segment-register"), 7),
            (("project-amx", "amx-missing-sib"), 3),
            (("project-amx", "amx-register-extension"), 28),
            (("project-bnd", "mpx-bound-register"), 12),
            (("project-cr8", "lock-control-register"), 2),
            (("project-evex", "evex-reserved-length"), 438),
            (("project-mvex", "mvex-reserved-rounding"), 161),
            (("project-ptwrite", "ptwrite-operand-size"), 8),
        ])
    );
    assert_eq!(
        totals,
        BTreeMap::from([
            ("invalid", 3743),
            ("excluded", 27),
            ("excluded-mask", 19),
            ("excluded-vsib", 8),
            ("eligible", 97628),
            ("explicit", 20827),
            ("changed", 20803),
            ("selector", 1328),
            ("relaxed", 2697),
            ("direct", 94935),
            ("equal", 94865),
            ("ignored-mvex", 366),
            ("address-override", 22),
            ("ignored-rc", 48),
            ("refused", 2693),
            ("projected", 652),
            ("still-invalid", 2041),
            ("invalid-changed", 130)
        ])
    );
    assert_eq!(
        reasons,
        BTreeMap::from([
            ("invalid-amx", 32),
            ("invalid-evex", 543),
            ("invalid-lock", 71),
            ("invalid-montmul", 28),
            ("invalid-mpx", 22),
            ("invalid-mvex", 1234),
            ("invalid-register", 111),
            ("project-amx", 31),
            ("project-bnd", 12),
            ("project-cr8", 2),
            ("project-evex", 438),
            ("project-mvex", 161),
            ("project-ptwrite", 8),
        ])
    );
    inventory::check(&root, &eligible, &emitted);
}
