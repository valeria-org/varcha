//! Independent A32 and T32 assembler checks. No external tools are needed
//! for the complete 16-bit Thumb decode and encode census.
#![cfg(all(feature = "encode", feature = "format"))]
use std::{
    collections::BTreeSet,
    io::Write,
    process::{Command, Stdio},
};
use varcha_arm::*;
use varcha_core::{Profile, State, Syntax};

fn sample(p: Profile, word: u32) -> Option<(Vec<u8>, String)> {
    let bytes = if p == A32 {
        word.to_le_bytes().to_vec()
    } else if word <= 65535 {
        (word as u16).to_le_bytes().to_vec()
    } else {
        word.rotate_left(16).to_le_bytes().to_vec()
    };
    let (i, _) = decode(p, &bytes, 0, State::default(), true).ok()?;
    let mut out = [0; 4];
    let len = encode(&i, 0, &mut out).unwrap_or_else(|e| panic!("{i:?} {e:?}"));
    assert_eq!(&out[..len], bytes, "{i:?}");
    let mut text = String::new();
    format(&i, Syntax::Default, &mut text).unwrap();
    Some((bytes, text))
}

#[test]
fn narrow_census() {
    let mut names = BTreeSet::new();
    let mut forms = BTreeSet::new();
    let mut count = 0;
    for word in 0u16..0xe800 {
        let bytes = word.to_le_bytes();
        let Ok((i, _)) = decode(THUMB, &bytes, 0, State::default(), true) else {
            continue;
        };
        let mut out = [0; 2];
        assert_eq!(encode(&i, 0, &mut out), Ok(2), "{i:?}");
        assert_eq!(out, bytes);
        names.insert(i.mnemonic);
        forms.insert(i.code);
        count += 1;
    }
    println!(
        "Thumb accepted {count} words in {} forms with {} base names",
        forms.len(),
        names.len()
    );
    assert_eq!((count, forms.len(), names.len()), (58_277, 84, 63));
}

fn compare(triple: &str, items: &[(Vec<u8>, String)]) {
    let mut source = String::from(".syntax unified\n");
    for (_, line) in items {
        source.push_str(line);
        source.push('\n')
    }
    let mut child = Command::new("llvm-mc")
        .args([triple, "-show-encoding"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || input.write_all(source.as_bytes()));
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    let mut actual = text
        .lines()
        .filter_map(|line| line.split_once("encoding: ["));
    for (expected, src) in items {
        let (_, body) = actual.next().unwrap();
        let bytes: Vec<_> = body
            .split_once(']')
            .unwrap()
            .0
            .split(',')
            .map(|x| u8::from_str_radix(x.trim().trim_start_matches("0x"), 16).unwrap())
            .collect();
        assert_eq!(&bytes, expected, "{src}");
    }
    assert!(actual.next().is_none());
    println!("{triple} matched {} exact encodings", items.len());
}

#[test]
#[ignore = "Requires llvm-mc with Arm and Thumb support"]
fn llvm_shifted_registers() {
    let mut arm = Vec::new();
    let mut thumb = Vec::new();
    for op in 0..16 {
        for s in 0..=1 {
            for kind in 0..4 {
                for amount in [0, 1, 7, 16, 31] {
                    let shift = kind << 5 | amount << 7;
                    let thumb_shift = kind << 4 | (amount & 3) << 6 | (amount >> 2) << 12;
                    let top = 0xea00_0003 | op << 21 | s << 20 | thumb_shift;
                    if [0, 1, 2, 3, 4, 8, 10, 11, 13, 14].contains(&op) {
                        thumb.push(sample(THUMB, top | 0x20100).unwrap());
                        if matches!(op, 2 | 3) {
                            thumb.push(sample(THUMB, top | 0xf0100).unwrap())
                        }
                        if matches!(op, 0 | 4 | 8 | 13) && s != 0 {
                            thumb.push(sample(THUMB, top | 0x20f00).unwrap())
                        }
                    }
                    if s == 0 && (8..=11).contains(&op) {
                        continue;
                    }
                    let regs = match op {
                        8..=11 => 0x20003,
                        13 | 15 => 0x1003,
                        _ => 0x21003,
                    };
                    for cond in 0..=14 {
                        let top = cond << 28 | op << 21 | s << 20 | regs;
                        arm.push(sample(A32, top | shift).unwrap());
                        if amount == 0 {
                            arm.push(sample(A32, top | kind << 5 | 0x410).unwrap())
                        }
                    }
                }
            }
        }
    }
    assert_eq!(arm.len(), 15 * 28 * 4 * 6);
    assert_eq!(thumb.len(), 28 * 4 * 5);
    compare("-triple=armv8a", &arm);
    compare("-triple=thumbv8a", &thumb);
}

#[test]
#[ignore = "Requires llvm-mc with Arm and Thumb support"]
fn llvm_addressing_and_narrow_alu() {
    let mut arm = Vec::new();
    for mode in [0, 0x1000000, 0x1200000] {
        for add in [0, 0x800000] {
            for byte in [0, 0x400000] {
                for load in [0, 0x100000] {
                    let op = 0xe4021000 | mode | add | byte | load;
                    arm.push(sample(A32, op | 67).unwrap());
                    for kind in 0..4 {
                        for amount in [0, 1, 7, 31] {
                            arm.push(
                                sample(A32, op | 0x02000000 | kind << 5 | amount << 7 | 3).unwrap(),
                            );
                        }
                    }
                }
            }
            for op in [0xb0, 0x1000b0, 0x1000d0, 0x1000f0, 0xd0, 0xf0] {
                let base = 0xe0042000 | mode | add | op;
                arm.push(sample(A32, base | 5).unwrap());
                arm.push(sample(A32, base | 0x400405).unwrap());
            }
        }
    }
    // Exclude the PC-relative forms and alternative ADD/CMP/MOV encodings.
    let thumb: Vec<_> = (0..0x4400)
        .chain(0x5000..0xa000)
        .chain(0xb200..0xb300)
        .chain(0xba00..0xbb00)
        .filter_map(|word| sample(THUMB, word))
        .collect();
    assert_eq!(arm.len(), 480);
    // Includes every HLT immediate in 0xba80..0xbac0.
    assert_eq!(thumb.len(), 38_400);
    compare("-triple=armv8a", &arm);
    compare("-triple=thumbv8a", &thumb);
}
