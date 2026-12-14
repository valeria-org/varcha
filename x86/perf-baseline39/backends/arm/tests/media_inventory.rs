//! Compare the actual assembly emitted for typed constructions against LLVM.
//! No instructions are executed. Include every condition where permitted.
#![cfg(all(feature = "asm", feature = "format"))]
#[path = "common/arm_mc.rs"]
mod arm_mc;
use arm_mc::{llvm, profiles};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use varcha_arm::{
    media::{Args::*, Op},
    *,
};
use varcha_core::{Error, Instruction, Profile, State};

fn line(i: &Instruction<'_>) -> String {
    let mut s = String::new();
    format(i, Default::default(), &mut s).unwrap();
    s
}
fn arguments(name: &str, j: usize) -> media::Args {
    let [a, b, c, d] = [[0, 1, 2, 3], [8, 9, 10, 11], [14, 12, 4, 0]][j];
    match name {
        "clz" | "rev" | "rev16" | "rbit" | "revsh" => Unary(a, b),
        "sxtb" | "sxth" | "sxtb16" | "uxtb" | "uxth" | "uxtb16" => {
            Extend(a, None, b, [0, 8, 24][j])
        }
        "sxtab" | "sxtah" | "sxtab16" | "uxtab" | "uxtah" | "uxtab16" => {
            Extend(a, Some(b), c, [0, 16, 24][j])
        }
        "udf" => Undefined([0, 0x459a, 0xffff][j]),
        "pkhtb" => Pack(a, b, c, [1, 16, 32][j]),
        "pkhbt" => Pack(a, b, c, [0, 12, 31][j]),
        "ssat" | "usat" => Saturate(
            a,
            [0, 13, 31][j] + u8::from(name == "ssat"),
            b,
            [Shift32::Lsl, Shift32::Lsl, Shift32::Asr][j],
            [0, 9, 31][j],
        ),
        "ssat16" | "usat16" => Saturate16(a, [0, 9, 15][j] + u8::from(name == "ssat16"), b),
        "bfc" | "bfi" | "sbfx" | "ubfx" => Bitfield(
            a,
            (name != "bfc").then_some(b),
            [0, 11, 31][j],
            [32, 13, 1][j],
        ),
        "smull" | "umull" | "smlal" | "umlal" | "umaal" | "smlalbb" | "smlalbt" | "smlaltb"
        | "smlaltt" | "smlald" | "smlaldx" | "smlsld" | "smlsldx" => Long(a, b, c, d),
        "mla" | "mls" | "smlabb" | "smlabt" | "smlatb" | "smlatt" | "smlawb" | "smlawt"
        | "smlad" | "smladx" | "smlsd" | "smlsdx" | "smmla" | "smmlar" | "smmls" | "smmlsr"
        | "usada8" => Accumulate(a, b, c, d),
        _ => Binary(a, b, c),
    }
}
type Case = (Vec<u8>, String);
fn samples(p: Profile) -> Vec<Case> {
    use Condition32::*;
    let thumb = p.mode == 16;
    let base_m = p.options & M_PROFILE != 0 && p.options & (MVE | DSP) == 0;
    let mut cases = Vec::new();
    let mut ids = BTreeSet::new();
    for op in Op::all() {
        let Some(code) = op.code(p) else { continue };
        if base_m && op.requires_dsp() {
            assert_eq!(
                op.assemble(p, 4, Al, arguments(op.name(), 0)),
                Err(Error::Unsupported)
            );
            continue;
        }
        assert!(ids.insert(code), "{op:?}");
        for j in 0..3 {
            for cc in [Eq, Ne, Hs, Lo, Mi, Pl, Vs, Vc, Hi, Ls, Ge, Lt, Gt, Le, Al] {
                if op.name() == "udf" && cc != Al {
                    continue;
                }
                let built = op
                    .assemble(p, 4, cc, arguments(op.name(), j))
                    .unwrap_or_else(|e| panic!("{op:?} {p:?} {j} {cc:?} {e:?}"));
                let mut state = State::default();
                if thumb && cc != Al {
                    let mut b = [(cc as u8) << 4 | 8, 0xbf];
                    if p.options & BIG_ENDIAN != 0 {
                        b.reverse();
                    }
                    let (it, next) = decode(p, &b, 2, state, true).unwrap();
                    state = next;
                    cases.push((b.to_vec(), line(&it)));
                }
                assert_eq!(predicate_state(&built), state);
                assert_eq!(
                    op.from_operands(
                        p,
                        4,
                        if thumb { 14 } else { cc as u8 },
                        state,
                        built.operands()
                    ),
                    Ok(built)
                );
                let mut buf = [0; 4];
                assert_eq!(
                    encode(&built, 4, &mut buf),
                    Ok(4),
                    "{op:?} {p:?} {j} {cc:?}"
                );
                let (i, next) = decode(p, &buf, 4, state, true).unwrap();
                assert_eq!(next, State::default());
                assert_eq!(Op::of(&i), Some(op));
                assert_eq!(i.operands, built.operands);
                assert_eq!(i.effects, built.effects);
                assert_eq!(i.code, code);
                assert!(i.available);
                let mut moved = [0; 4];
                if state != State::default() {
                    assert_eq!(encode(&i, 8, &mut moved), Err(Error::Context));
                } else {
                    assert_eq!(encode(&i, 8, &mut moved), Ok(4));
                    assert_eq!(moved, buf);
                }
                if thumb && op.requires_dsp() {
                    let disabled = p.with_options(M_PROFILE | p.options & BIG_ENDIAN);
                    let other = decode(disabled, &buf, 4, state, true).unwrap().0;
                    assert!(!other.available);
                    assert_eq!(other.operands, i.operands);
                    assert_eq!(encode(&other, 4, &mut moved), Err(Error::Unsupported));
                }
                cases.push((buf.to_vec(), line(&i)));
            }
        }
    }
    let count = ids.len();
    assert_eq!(
        count,
        if !thumb {
            115
        } else if base_m {
            33
        } else {
            123
        }
    );
    let words = (count - 1) * 45 + 3;
    assert_eq!(
        cases.len(),
        words + if thumb { (count - 1) * 42 } else { 0 }
    );
    cases
}

fn profiles32() -> impl Iterator<Item = (Profile, &'static str)> {
    profiles().into_iter().chain([
        (
            THUMB.with_options(M_PROFILE | DSP),
            "thumbv8m.main-none-eabi",
        ),
        (
            THUMB.with_options(M_PROFILE | DSP | BIG_ENDIAN),
            "thumbebv8m.main-none-eabi",
        ),
        (
            THUMB.with_options(M_PROFILE | MVE),
            "thumbv8.1m.main-none-eabi",
        ),
        (
            THUMB.with_options(M_PROFILE | MVE | BIG_ENDIAN),
            "thumbebv8.1m.main-none-eabi",
        ),
    ])
}

#[test]
fn media_constructions() {
    for (p, _) in profiles32() {
        samples(p);
    }
}

#[test]
#[ignore = "Requires LLVM MC for A-profile and Armv8-M Mainline"]
fn llvm_media() {
    for (p, triple) in profiles32() {
        let cases = samples(p);
        let mut assembly = String::from(".syntax unified\n");
        if p.options & MVE != 0 {
            assembly.push_str(".cpu cortex-m55\n");
        } else if p.options & DSP != 0 {
            assembly.push_str(".cpu cortex-m33\n");
        }
        for (_, s) in &cases {
            writeln!(assembly, "{s}").unwrap();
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
        let forms = cases.iter().filter(|(b, _)| b.len() == 4).count();
        println!(
            "{triple} matched {forms} instructions and {} IT prefixes",
            cases.len() - forms
        );
        if p.options & (BIG_ENDIAN | MVE | DSP) == 0 {
            let mut raw = String::new();
            for (bytes, _) in &cases {
                for b in bytes {
                    write!(raw, "0x{b:02x} ").unwrap();
                }
                raw.push('\n');
            }
            let listing = llvm(raw, triple, "-disassemble");
            let mut lines = listing
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('.'));
            for (b, expected) in &cases {
                let actual = lines.next().unwrap();
                assert!(
                    actual.split_whitespace().eq(expected.split_whitespace()),
                    "{triple} {b:02x?} LLVM {actual} Varcha {expected}"
                );
            }
            assert!(lines.next().is_none());
        }
    }
}
