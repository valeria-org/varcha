use super::*;
use std::io::Write;
use std::process::{Command, Stdio};

const CC: [&str; 14] = [
    "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
];

fn compare(triple: &str, samples: &[(String, Vec<u8>)]) {
    let mut child = Command::new("llvm-mc")
        .args(["-triple", triple, "-show-encoding"])
        .args((triple == "aarch64").then_some("-mattr=+cmpbr,+hbc"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stream = child.stdin.take().unwrap();
    let result = std::thread::scope(|s| {
        s.spawn(move || {
            for (text, _) in samples {
                writeln!(stream, "{text}").unwrap();
            }
        });
        child.wait_with_output().unwrap()
    });
    assert!(
        result.status.success() && result.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&result.stderr[..result.stderr.len().min(900)])
    );
    let listing = String::from_utf8(result.stdout).unwrap();
    let mut words = listing
        .lines()
        .filter_map(|line| line.split_once("encoding: ["))
        .map(|(_, tail)| tail.split_once(']').unwrap().0);
    for (text, want) in samples {
        let mut actual = Vec::new();
        for _ in text.lines() {
            let word = words.next().unwrap();
            actual
                .extend(word.split(',').map(|s| {
                    u8::from_str_radix(s.trim().strip_prefix("0x").unwrap(), 16).unwrap()
                }));
        }
        assert_eq!(&actual, want, "{triple} {text}");
    }
    assert!(words.next().is_none());
}

#[test]
#[ignore = "requires llvm-mc for AArch64 and Thumb"]
fn llvm_direct_branches() {
    let mut samples = Vec::new();
    let mut check = |word: u32, guard: String| {
        let out = case(arm::A64, &word.to_le_bytes(), FAR, BranchPolicy::Direct)
            .unwrap()
            .0;
        samples.push((format!("{guard} #8\nb #2097148"), out));
    };
    for cc in 0..14 {
        check(0x5400_0000 | cc, format!("b.{}", CC[(cc ^ 1) as usize]));
    }
    for reg in 0..32 {
        let name = if reg == 31 {
            "zr".to_owned()
        } else {
            reg.to_string()
        };
        for (nz, suffix) in [(0, "nz"), (1, "z")] {
            for (bit, size) in [(0, "w"), (1, "x")] {
                check(
                    0x3400_0000 | bit << 31 | nz << 24 | reg,
                    format!("cb{suffix} {size}{name},"),
                );
            }
            for bit in 0..64 {
                let size = if bit < 32 { "w" } else { "x" };
                check(
                    0x3600_0000 | (bit & 32) << 26 | (bit & 31) << 19 | nz << 24 | reg,
                    format!("tb{suffix} {size}{name}, #{bit},"),
                );
            }
        }
    }
    assert_eq!(samples.len(), 4238);
    compare("aarch64", &samples);
    #[cfg(feature = "wip-arm32")]
    for (opts, triple) in [
        (0, "thumbv8a"),
        (arm::BIG_ENDIAN, "thumbebv8a"),
        (arm::M_PROFILE, "thumbv8m.main-none-eabi"),
        (
            arm::M_PROFILE | arm::BIG_ENDIAN,
            "thumbebv8m.main-none-eabi",
        ),
    ] {
        let mut samples = Vec::new();
        let mut check = |word: u16, text: String, target: u64| {
            let raw = if opts & arm::BIG_ENDIAN != 0 {
                word.to_be_bytes()
            } else {
                word.to_le_bytes()
            };
            let out = case(
                arm::THUMB.with_options(opts),
                &raw,
                target,
                BranchPolicy::Direct,
            )
            .unwrap()
            .0;
            samples.push((text, out));
        };
        for (cc, name) in CC.iter().enumerate() {
            let word = 0xd000 | (cc as u16) << 8;
            check(word, format!("b{}.w #4\nb.w #2097144", CC[cc ^ 1]), FAR);
            check(word, format!("b{name}.w #4092"), 4096);
        }
        check(0xe000, "b.w #4092".into(), 4096);
        for reg in 0..8 {
            for (word, guard) in [(0xb100, "cbnz"), (0xb900, "cbz")] {
                check(word | reg, format!("{guard} r{reg}, #2\nb.w #2097146"), FAR);
            }
        }
        assert_eq!(samples.len(), 45);
        compare(triple, &samples);
    }
}

#[test]
#[ignore = "uses llvm-mc for A64 consistent and comparison branch expansion"]
fn llvm_compare_expansion() {
    let p = arm::A64.with_options(arm::CMPBR | arm::HBC);
    let mut samples = Vec::new();
    let mut check = |word: u32, text: String| {
        let out = case(p, &word.to_le_bytes(), FAR, BranchPolicy::Direct)
            .unwrap()
            .0;
        samples.push((text, out));
    };
    for cc in 0..14 {
        check(
            0x5400_0010 | cc,
            format!("bc.{} #8\nb #2097148", CC[(cc ^ 1) as usize]),
        );
    }
    for (base, op, reg) in [
        (0x7400_0000, "cb", "w"),
        (0xf400_0000, "cb", "x"),
        (0x7400_8000, "cbb", "w"),
        (0x7400_c000, "cbh", "w"),
    ] {
        for (c, inverse) in [
            (0, "le"),
            (1, "lt"),
            (2, "ls"),
            (3, "lo"),
            (6, "ne"),
            (7, "eq"),
        ] {
            check(
                base | c << 21 | 2 << 16 | 1,
                format!("{op}{inverse} {reg}1, {reg}2, #8\nb #2097148"),
            );
        }
    }
    for (base, reg) in [(0x7500_0000, "w"), (0xf500_0000, "x")] {
        for (c, cond, inverse) in [
            (0, "gt", "le"),
            (1, "lt", "ge"),
            (2, "hi", "ls"),
            (3, "lo", "hs"),
            (6, "eq", "ne"),
            (7, "ne", "eq"),
        ] {
            for n in 0..64 {
                let text = if matches!((c, n), (0 | 2, 63) | (1 | 3, 0)) {
                    format!("cb{cond} {reg}1, #{n}, #8\nb #8\nb #2097144")
                } else {
                    format!("cb{inverse} {reg}1, #{n}, #8\nb #2097148")
                };
                check(base | c << 21 | n << 15 | 1, text);
            }
        }
    }
    assert_eq!(samples.len(), 806);
    compare("aarch64", &samples);
}
