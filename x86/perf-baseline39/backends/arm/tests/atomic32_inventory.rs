//! A32 and Thumb encoding comparison against LLVM MC 21.1.0.
#![cfg(all(feature = "encode", feature = "format"))]
use std::collections::BTreeSet;
use std::fmt::Write as _;
#[path = "common/arm_mc.rs"]
mod arm_mc;
use arm_mc::{llvm, profiles};
use varcha_arm::*;
use varcha_core::{Error, Instruction, Profile, State};

// Reference words from llvm-mc -show-encoding. Inputs use [r4], Rt=r3
// (r2,r3 for a pair), Rd=r7. T32 words are in architectural halfword order.
const WORDS: [(&str, u32, u32); 22] = [
    ("ldrex", 0xe194_3f9f, 0xe854_3f00),
    ("ldrexb", 0xe1d4_3f9f, 0xe8d4_3f4f),
    ("ldrexh", 0xe1f4_3f9f, 0xe8d4_3f5f),
    ("ldrexd", 0xe1b4_2f9f, 0xe8d4_237f),
    ("strex", 0xe184_7f93, 0xe844_3700),
    ("strexb", 0xe1c4_7f93, 0xe8c4_3f47),
    ("strexh", 0xe1e4_7f93, 0xe8c4_3f57),
    ("strexd", 0xe1a4_7f92, 0xe8c4_2377),
    ("lda", 0xe194_3c9f, 0xe8d4_3faf),
    ("ldab", 0xe1d4_3c9f, 0xe8d4_3f8f),
    ("ldah", 0xe1f4_3c9f, 0xe8d4_3f9f),
    ("ldaex", 0xe194_3e9f, 0xe8d4_3fef),
    ("ldaexb", 0xe1d4_3e9f, 0xe8d4_3fcf),
    ("ldaexh", 0xe1f4_3e9f, 0xe8d4_3fdf),
    ("ldaexd", 0xe1b4_2e9f, 0xe8d4_23ff),
    ("stl", 0xe184_fc93, 0xe8c4_3faf),
    ("stlb", 0xe1c4_fc93, 0xe8c4_3f8f),
    ("stlh", 0xe1e4_fc93, 0xe8c4_3f9f),
    ("stlex", 0xe184_7e93, 0xe8c4_3fe7),
    ("stlexb", 0xe1c4_7e93, 0xe8c4_3fc7),
    ("stlexh", 0xe1e4_7e93, 0xe8c4_3fd7),
    ("stlexd", 0xe1a4_7e92, 0xe8c4_23f7),
];

fn spelling(i: &Instruction<'_>) -> String {
    let mut s = String::new();
    format(i, Default::default(), &mut s).unwrap();
    s
}

type Case = (Vec<u8>, String);

fn samples(p: Profile) -> Vec<Case> {
    let big = p.options & BIG_ENDIAN != 0;
    let thumb = p.mode == 16;
    let m = p.options & M_PROFILE != 0;
    let mut cases = Vec::new();
    let mut ids = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut check = |name, word: u32, cc: u8| {
        let b = if big {
            word.to_be_bytes()
        } else if thumb {
            word.rotate_left(16).to_le_bytes()
        } else {
            word.to_le_bytes()
        };
        let mut state = State::default();
        if thumb && cc < 14 {
            let mut prefix = [cc << 4 | 8, 0xbf];
            if big {
                prefix.reverse();
            }
            let (it, next) = decode(p, &prefix, 0, state, true).unwrap();
            cases.push((prefix.to_vec(), spelling(&it)));
            state = next;
        }
        let (i, next) =
            decode(p, &b, 4, state, true).unwrap_or_else(|e| panic!("{word:08x} {e:?}"));
        assert_eq!(next, State::default());
        assert_eq!(i.mnemonic, name, "{word:08x}");
        assert_eq!(condition(&i), (cc < 14).then_some(cc));
        assert_eq!(predicate_state(&i), state);
        assert!(seen.insert((b, cc)));
        ids.insert(i.code);
        assert!(i.available, "{word:08x} {i:?}");
        let mut out = [0; 4];
        assert_eq!(encode(&i, 4, &mut out), Ok(4));
        assert_eq!(out, b);
        if thumb && cc < 14 {
            assert_eq!(encode(&i, 8, &mut out), Err(Error::Context));
        } else {
            assert_eq!(encode(&i, 8, &mut out), Ok(4));
            assert_eq!(out, b);
        }
        #[cfg(feature = "asm")]
        {
            use Condition32::*;
            let f = atomic::form(&i).unwrap();
            assert_eq!(f.code_for(p), Ok(i.code));
            let built = if thumb {
                let (t, after) = atomic::assemble_thumb(p, 4, state, f, i.operands()).unwrap();
                assert_eq!(after, next);
                t
            } else {
                let a = atomic::assemble(p, 4, f, i.operands()).unwrap();
                recondition(
                    &a,
                    [Eq, Ne, Hs, Lo, Mi, Pl, Vs, Vc, Hi, Ls, Ge, Lt, Gt, Le, Al][cc as usize],
                )
                .unwrap()
            };
            assert_eq!(built.operands, i.operands);
            assert_eq!(built.effects, i.effects);
            assert_eq!(built.modifiers, i.modifiers);
            assert_eq!(atomic::info(&built), atomic::info(&i));
            assert!(built.bytes.is_empty());
            assert_eq!(encode(&built, 4, &mut out), Ok(4));
            assert_eq!(out, b);
        }
        cases.push((b.to_vec(), spelling(&i)));
    };
    for (name, a, t) in WORDS {
        let pair = name.ends_with('d');
        if m && pair {
            continue;
        }
        let store = name.starts_with("st");
        let status = store && name.contains("ex");
        let rt = if pair { 2 } else { 3 };
        for (base, first, second, rd) in [
            (4, rt, 3, 7),
            (13, if pair { 12 } else { 14 }, 3, 0),
            (
                0,
                if pair && thumb {
                    3
                } else if pair {
                    4
                } else if m {
                    11
                } else {
                    13
                },
                11,
                14,
            ),
        ] {
            let mut word = if thumb { t } else { a };
            word ^= (base ^ 4) << 16 | (first ^ rt) << if thumb || !store { 12 } else { 0 };
            if status {
                word ^= (rd ^ 7)
                    << if !thumb {
                        12
                    } else if name == "strex" {
                        8
                    } else {
                        0
                    };
            }
            if thumb && pair {
                word ^= (second ^ 3) << 8;
            }
            for cc in 0..15u8 {
                let w = if thumb {
                    word
                } else {
                    word & 0x0fff_ffff | u32::from(cc) << 28
                };
                check(name, w, cc);
            }
        }
    }
    if thumb {
        for offset in 0..256 {
            check("ldrex", 0xe85d_1f00 | offset, 14);
            check("strex", 0xe84d_2100 | offset, 14);
        }
    }
    let count = if m { 18 } else { 22 };
    assert_eq!(ids.len(), count);
    assert_eq!(seen.len(), count * 45 + if thumb { 512 } else { 0 });
    assert_eq!(cases.len(), seen.len() + if thumb { count * 42 } else { 0 });
    cases
}

#[test]
fn profile_predicate_and_offset_sweep() {
    for (p, _) in profiles() {
        samples(p);
    }
}

#[test]
#[ignore = "Requires LLVM MC for A32, Thumb and Armv8-M Mainline"]
fn llvm_atomic32() {
    for (p, triple) in profiles() {
        let cases = samples(p);
        let mut assembly = String::from(".syntax unified\n");
        let mut binary = String::new();
        for (bytes, line) in &cases {
            writeln!(assembly, "{line}").unwrap();
            writeln!(
                binary,
                "{}",
                bytes
                    .iter()
                    .map(|b| format!("0x{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            )
            .unwrap();
        }
        let listing = llvm(assembly, triple, "-show-encoding");
        let mut words = listing
            .lines()
            .filter_map(|s| s.split_once("encoding: ["))
            .map(|(_, tail)| tail.split_once(']').unwrap().0);
        for (bytes, line) in &cases {
            let expected = bytes
                .iter()
                .map(|b| format!("0x{b:02x}"))
                .collect::<Vec<_>>()
                .join(",");
            assert_eq!(words.next(), Some(expected.as_str()), "{triple} {line}");
        }
        assert!(words.next().is_none());
        let transfers = cases.iter().filter(|(b, _)| b.len() == 4).count();
        println!(
            "{triple} matched {transfers} transfers and {} IT prefixes",
            cases.len() - transfers
        );
        // LLVM MC 21 reads little-endian instruction bytes for both Arm
        // triples when disassembling. The assembler checks both byte orders.
        if p.options & BIG_ENDIAN == 0 {
            let listing = llvm(binary, triple, "-disassemble");
            let mut lines = listing
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('.'));
            for (_, expected) in &cases {
                let actual = lines.next().unwrap();
                assert!(
                    actual.split_whitespace().eq(expected.split_whitespace()),
                    "LLVM {actual}, Varcha {expected}"
                );
            }
            assert!(lines.next().is_none());
        }
    }
}
