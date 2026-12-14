//! Independent AARCHMRS-driven pair comparison, including LLVM diagnostics.
#![cfg(feature = "asm")]
use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;
use varcha_arm::{
    sve::{
        Element::*,
        movprfx::{self, Prefix, Verdict, Violation},
    },
    *,
};
use varcha_core::{Error, Profile, State};

const FULL: Profile = A64
    .with_options(
        SVE2 | SME2
            | F32MM
            | F64MM
            | SME_B16B16
            | SME_F16F16
            | SVE_B16B16
            | SVE_BFSCALE
            | BF16
            | FAMINMAX
            | FP8
            | FP8DOT2
            | FP8DOT4
            | FP8FMA
            | F8F16MM
            | F8F32MM
            | CPA
            | FP16
            | I8MM
            | CRYPTO_EXT
            | SME_F64F64
            | SME_I16I64
            | LUT
            | FCMA
            | RDM
            | DOTPROD
            | FHM,
    )
    .with_extensions(ext::MASK);

fn category(v: Verdict) -> &'static str {
    match v {
        Verdict::Compatible => "ok",
        Verdict::Unverified => "unverified",
        Verdict::Rejected(reason) => match reason {
            Violation::Follower => "follower",
            Violation::Destination => "destination",
            Violation::SourceOverlap(_) => "overlap",
            Violation::UnpredicatedRequired => "plain",
            Violation::Predicate => "predicate",
            Violation::ElementSize => "size",
        },
    }
}

#[test]
#[ignore = "Set VARCHA_AARCHMRS and use LLVM MC 21.1.0 or VARCHA_LLVM23_BIN for LLVM 23.1.5"]
fn llvm_movprfx() {
    let source = std::env::var_os("VARCHA_AARCHMRS").expect("VARCHA_AARCHMRS");
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/movprfx/oracle.py");
    let llvm23 = std::env::var_os("VARCHA_LLVM23_BIN");
    let mut command = Command::new("python");
    command.arg("-B").arg(script).arg(source);
    if let Some(directory) = &llvm23 {
        command.arg("--llvm23-bin").arg(directory);
    }
    let output = command.output().unwrap();
    eprintln!("{}", String::from_utf8_lossy(&output.stderr));
    assert!(output.status.success());
    let data = String::from_utf8(output.stdout).unwrap();
    let mut groups = BTreeMap::new();
    let mut unverified = BTreeSet::new();
    let mut recognized = BTreeSet::new();
    let mut words = BTreeSet::new();
    let mut leaves = BTreeSet::new();

    for row in data.lines() {
        let mut cols = row.split_whitespace();
        let key = cols.next().unwrap();
        let tail = u32::from_str_radix(cols.next().unwrap(), 16)
            .unwrap()
            .to_le_bytes();
        let head = u32::from_str_radix(cols.next().unwrap(), 16).unwrap();
        let bytes = head.to_le_bytes();
        let _diagnostic = cols.next().unwrap();
        let expected = cols.next().unwrap();
        assert!(cols.next().is_none());
        let a = decode(FULL, &bytes, 0, State::default(), true).unwrap().0;
        let b = decode(FULL, &tail, 4, State::default(), true).unwrap().0;
        let verdict = movprfx::classify(&a, &b).unwrap_or_else(|e| panic!("{row} {e:?}"));
        let actual = category(verdict);
        *groups.entry(actual).or_insert(0usize) += 1;
        words.insert(tail);
        leaves.insert(key);
        assert_eq!(actual, expected, "{row}");
        if verdict == Verdict::Unverified {
            unverified.insert(key);
        }
        let mut out = [0xa5; 8];
        let size = movprfx::encode_pair(&[a, b], &mut out);
        if verdict == Verdict::Compatible {
            recognized.insert(key);
            assert_eq!(size, Ok(8));
            assert_eq!(out[..4], bytes);
            assert_eq!(out[4..], tail);
            let shape = if head & 0x0020_0000 != 0 {
                Prefix::Unpredicated
            } else {
                let element = [B, H, S, D][(head >> 22 & 3) as usize];
                let pg = (head >> 10 & 7) as u8;
                if head & 0x10000 != 0 {
                    Prefix::Merge(element, pg)
                } else {
                    Prefix::Zero(element, pg)
                }
            };
            let pair = shape.prepend(14, &b).unwrap();
            assert_eq!(movprfx::encode_pair(&pair, &mut out), Ok(8));
            assert_eq!(out[..4], bytes);
            assert_eq!(out[4..], tail);
        } else {
            assert_eq!(
                size,
                if verdict == Verdict::Unverified {
                    Err(Error::Unsupported)
                } else {
                    Err(Error::Context)
                }
            );
            assert_eq!(out, [0xa5; 8]);
        }
    }
    eprintln!(
        "{} leaves {} words {} paired {groups:?}",
        leaves.len(),
        words.len(),
        recognized.len()
    );
    eprintln!("{} unknown: {unverified:?}", unverified.len());
    let counts = if llvm23.is_some() {
        (1326, 14710, 420)
    } else {
        (1301, 14449, 411)
    };
    assert_eq!((leaves.len(), words.len(), recognized.len()), counts);
    assert!(unverified.is_empty());
    let expected = if llvm23.is_some() {
        [
            ("ok", 6498),
            ("follower", 117990),
            ("destination", 4654),
            ("overlap", 16346),
            ("plain", 21972),
            ("predicate", 6344),
            ("size", 9336),
        ]
    } else {
        [
            ("ok", 6412),
            ("follower", 115764),
            ("destination", 4552),
            ("overlap", 15930),
            ("plain", 21228),
            ("predicate", 6312),
            ("size", 9288),
        ]
    };
    assert_eq!(groups, BTreeMap::from(expected));
}
