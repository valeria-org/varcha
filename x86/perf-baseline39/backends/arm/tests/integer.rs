#![cfg(all(feature = "encode", feature = "format", feature = "asm"))]
use std::collections::BTreeSet;
use varcha_arm::{
    integer::{Form, forms},
    *,
};
use varcha_core::{
    Error, Flow,
    Operand::{self, Imm, Reg},
    Profile, State, Syntax,
};

const P: Profile = A64.with_options(CSSC | FLAGM2 | CPA);
fn vectors() -> BTreeSet<u32> {
    let mut words = BTreeSet::new();
    for f in forms() {
        let id = f.code();
        if f.feature() == CPA {
            for rd in 0..32 {
                let regs = rd | ((rd + 1) % 32) << 5 | ((rd + 2) % 32) << 16;
                let bound = if matches!(f.name(), "addpt" | "subpt") {
                    8
                } else {
                    32
                };
                for shift_or_ra in 0..bound {
                    words.insert(id | regs | shift_or_ra << 10);
                }
            }
            continue;
        }
        for (d, n, m) in [(0, 1, 2), (31, 31, 31), (15, 19, 21), (23, 31, 12)] {
            let regs = d | n << 5 | m << 16;
            match f.name() {
                "udf" => {
                    for imm in [0, 1, 32767, 65535] {
                        words.insert(imm);
                    }
                }
                "add" | "adds" | "sub" | "subs" => {
                    for ext in 0..8 {
                        for shift in 0..=4 {
                            words.insert(id | regs | ext << 13 | shift << 10);
                        }
                    }
                }
                "ccmp" | "ccmn" => {
                    for cond in 0..16 {
                        for flags in 0..16 {
                            words.insert(id | n << 5 | m << 16 | cond << 12 | flags);
                        }
                    }
                }
                "csel" | "csinc" | "csinv" | "csneg" => {
                    for cond in 0..16 {
                        words.insert(id | regs | cond << 12);
                    }
                }
                "smaddl" | "smsubl" | "umaddl" | "umsubl" => {
                    for a in [0, 31] {
                        words.insert(id | regs | a << 10);
                    }
                }
                "smulh" | "umulh" => {
                    words.insert(id | regs);
                }
                "smax" | "umax" | "smin" | "umin" if id & 0x7f00_0000 == 0x1100_0000 => {
                    for v in 0..256 {
                        words.insert(id | d | n << 5 | v << 10);
                    }
                }
                "smax" | "umax" | "smin" | "umin" => {
                    words.insert(id | regs);
                }
                "rmif" => {
                    for k in 0..64 {
                        for mask in 0..16 {
                            words.insert(id | n << 5 | k << 15 | mask);
                        }
                    }
                }
                "setf8" | "setf16" => {
                    words.insert(id | n << 5);
                }
                "cfinv" | "axflag" | "xaflag" => {
                    words.insert(id);
                }
                _ => {
                    words.insert(id | d | n << 5);
                }
            }
        }
    }
    words
}

fn verify(w: u32) -> String {
    let p = P;
    let b = w.to_le_bytes();
    assert_eq!(
        decode(
            P.with_options(P.options | BIG_ENDIAN),
            &b,
            0,
            State::default(),
            true
        )
        .unwrap_err(),
        Error::Profile
    );
    let (i, _) = decode(p, &b, 0, State::default(), true).unwrap();
    let f = Form::of(&i).unwrap();
    assert_eq!(f.name(), i.mnemonic);
    assert!(i.available);
    let built = f.assemble(p, 4, i.operands(), condition(&i)).unwrap();
    assert_eq!(built.effects, i.effects);
    assert!(built.bytes.is_empty());
    assert_eq!(built.advance, 4);
    let mut out = [0xaa; 4];
    assert_eq!(encode(&built, 4, &mut out[..3]), Err(Error::Capacity(4)));
    assert_eq!(out, [0xaa; 4]);
    assert_eq!(encode(&built, 4, &mut out), Ok(4));
    assert_eq!(out, b);
    let mut shown = String::new();
    format(&built, Syntax::Default, &mut shown).unwrap();
    if f.feature() != 0 {
        let base = A64;
        let (mut original, _) = decode(base, &b, 0, State::default(), true).unwrap();
        assert!(!original.available);
        assert_eq!(original.bytes, b);
        original.available = true;
        assert_eq!(encode(&original, 0, &mut out), Err(Error::Profile));
        assert_eq!(
            f.assemble(base, 0, i.operands(), condition(&i))
                .unwrap_err(),
            Error::Profile
        );
    }
    shown
}

#[test]
fn discovery_and_checks() {
    assert_eq!(forms().map(Form::code).collect::<BTreeSet<_>>().len(), 74);
    assert_eq!(forms().filter(|x| x.feature() == CPA).count(), 4);
    assert_eq!(forms().filter(|x| x.feature() == CSSC).count(), 22);
    assert_eq!(forms().filter(|x| x.feature() == FLAGM).count(), 4);
    assert_eq!(forms().filter(|x| x.feature() == FLAGM2).count(), 2);
    assert_eq!(forms().filter(|x| x.conditional()).count(), 16);
    let words = vectors();
    for &w in &words {
        verify(w);
    }
    assert_eq!(words.len(), 23_961);
}

#[test]
fn flags_immediates_and_roles() {
    let effects = |w: u32| {
        decode(P, &w.to_le_bytes(), 0, State::default(), true)
            .unwrap()
            .0
            .effects
    };
    for cond in 0..16 {
        let flags = [Z, C, N, V, C | Z, N | V, N | V | Z, 0][(cond / 2) as usize];
        for id in [0x7a400000, 0xba400800] {
            let f = effects(id | cond << 12);
            assert_eq!(
                (f.read, f.written, f.reads, f.writes),
                (flags, NZCV, if id & 0x800 == 0 { 3 } else { 1 }, 0)
            );
        }
        let f = effects(0xda800400 | cond << 12);
        assert_eq!((f.read, f.written, f.writes), (flags, 0, 1));
    }
    for mask in 0..16 {
        assert_eq!(effects(0xba00_0400 | mask).written, mask);
    }
    assert_eq!(effects(0x3a00_080d).written, N | Z | V);
    assert_eq!(effects(0x3a00_480d).written, N | Z | V);
    assert_eq!(effects(0xd500_401f).read, C);
    assert_eq!(effects(0xd500_401f).written, C);
    assert_eq!(effects(0xd500_403f).read, C | Z);
    assert_eq!(effects(0xd500_403f).written, NZCV);
    let f = effects(0xd500_405f);
    assert_eq!((f.read, f.written, f.cleared), (C | Z | V, C | Z, N | V));
    assert_eq!(verify(0x91c20020), "smax x0, x1, #-128");
    assert_eq!(verify(0x11c7fc20), "umax w0, w1, #255");
    assert_eq!(
        decode(A64, &[1, 2, 0, 0], 0, State::default(), true)
            .unwrap()
            .0
            .flow,
        Flow::Trap
    );
}

#[test]
fn edit_rejections_are_transactional() {
    let f = Form::from_code(0x8b20_0000).unwrap();
    let mut args = [Reg(SP), Reg(SP), Reg(1), Imm(6), Imm(4)];
    let mut i = f.assemble(P, 0, &args, None).unwrap();
    assert_eq!(verify(0x8b21_d3ff), "add sp, sp, w1, sxtw #4");
    args[2] = Reg(33);
    assert_eq!(f.assemble(P, 0, &args, None).unwrap_err(), Error::Operand);
    for value in [Imm(5), Imm(u64::MAX), Reg(0), Operand::None] {
        let mut out = [0xaa; 4];
        i.operands[4] = value;
        assert!(encode(&i, 0, &mut out).is_err());
        assert_eq!(out, [0xaa; 4]);
    }
    for raw in [
        0x8b20_1400u32,
        0x0b20_1c00,
        0x5ac0_0c00,
        0x5ac0_2400,
        0x9b40_0000,
    ] {
        assert!(decode(P, &raw.to_le_bytes(), 0, State::default(), true).is_err());
    }
    let f = Form::from_code(0x9a80_0000).unwrap();
    for cond in [None, Some(16), Some(255)] {
        assert!(
            f.assemble(P, 0, &[Reg(32), Reg(33), Reg(34)], cond)
                .is_err()
        );
    }
}

#[test]
#[ignore = "uses llvm-mc for A64 integer assembly"]
fn llvm_integer_forms() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let words = vectors();
    let mut source = String::new();
    for &w in &words {
        source.push_str(&verify(w));
        source.push('\n');
    }
    let mut child = Command::new("llvm-mc")
        .args(["-triple=aarch64", "-mattr=+all", "-show-encoding"])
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
        output.status.success() && output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(800)])
    );
    let text = String::from_utf8(output.stdout).unwrap();
    let encodings: Vec<_> = text
        .lines()
        .filter_map(|s| s.split_once("encoding: ["))
        .map(|(_, b)| {
            let mut bytes = [0; 4];
            for (i, t) in b.split(']').next().unwrap().split(',').enumerate() {
                bytes[i] = u8::from_str_radix(t.trim().trim_start_matches("0x"), 16).unwrap()
            }
            u32::from_le_bytes(bytes)
        })
        .collect();
    assert_eq!(encodings.len(), words.len());
    for (&word, encoded) in words.iter().zip(encodings) {
        assert_eq!(word, encoded, "{}", verify(word))
    }
}
