//! Disjoint from the indexed integer inventory. Check the entire selector
//! space for SVE table lookup and cryptographic instructions. No execution.
#![cfg(all(feature = "asm", feature = "format"))]
mod sve_mc;
use std::fmt::Write as _;
use varcha_arm::*;
use varcha_core::{
    Profile, State,
    printing::{Options, Printer},
};

const FULL: Profile = A64
    .with_options(SVE2 | LUT)
    .with_extensions(ext::SVE_AES2 | ext::SVE_SM4 | ext::SVE_SHA3 | ext::SVE2P3);

fn words() -> impl Iterator<Item = u32> {
    (0u32..4).flat_map(|s| {
        (0..32).flat_map(move |m| {
            (41..48).chain(56..64).flat_map(move |k| {
                [0, 1, 2, 3, 4, 0x20, 0x44, 0x3fc, 0x3fe, 0x3ff]
                    .map(move |lo| 0x4520_0000 | s << 22 | m << 16 | k << 10 | lo)
            })
        })
    })
}

fn decode_line(w: u32) -> Option<(u32, String)> {
    let b = w.to_le_bytes();
    let i = decode(FULL, &b, 0, State::default(), true).ok()?.0;
    assert!(i.available);
    let mut line = String::new();
    render(
        &i,
        &mut Printer::new(&mut line, Options::default(), None, None),
    )
    .unwrap();
    let rebuilt = sve::assemble(FULL, 4, sve::Op::of(&i).unwrap(), i.operands()).unwrap();
    let mut out = [0; 4];
    encode(&rebuilt, 8, &mut out).unwrap();
    assert_eq!(out, b);
    Some((i.code, line))
}

#[test]
#[ignore = "llvm-mc 21.1.0"]
fn llvm_sve_lut_crypto() {
    let input = words().collect::<Vec<_>>();
    let mut counts = [0; 3];
    let mut lines = String::new();
    let mut expected = Vec::new();
    for (&w, oracle) in input
        .iter()
        .zip(sve_mc::decode_lines(&input, "-mattr=+all"))
    {
        match (oracle, decode_line(w)) {
            (None, None) => counts[0] += 1,
            (None, Some((0x4520_ac00 | 0x4560_ac00, _))) => counts[1] += 1,
            (Some(source), Some((_, actual))) => {
                assert_eq!(
                    sve_mc::compact(&actual),
                    sve_mc::compact(&source),
                    "{w:08x}"
                );
                writeln!(&mut lines, "{actual}").unwrap();
                expected.push(w);
                counts[2] += 1;
            }
            pair => panic!("{w:08x} {pair:?}"),
        }
    }
    assert_eq!(sve_mc::assemble(&lines, false, "-mattr=+all"), expected);
    assert_eq!(counts, [9_880, 960, 8_360]);
}

#[test]
#[ignore = "VARCHA_LLVM_ARM23 with SVE2.3"]
fn llvm_arm23_sve_lut_crypto() {
    let mut expected = Vec::new();
    let mut lines = String::new();
    for w in words() {
        if let Some((_, line)) = decode_line(w) {
            writeln!(&mut lines, "{line}").unwrap();
            expected.push(w);
        }
    }
    assert_eq!(sve_mc::assemble(&lines, true, "-mattr=+all"), expected);
    assert_eq!(expected.len(), 9_320);
}
