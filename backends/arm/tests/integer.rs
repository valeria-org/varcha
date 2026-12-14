#![cfg(all(feature = "encode", feature = "format", feature = "asm"))]
#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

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
    // Preserve the original 23,961-word LLVM corpus. The additional
    // immediate and register forms have independent coverage below.
    for f in forms().take(74) {
        let id = f.code();
        if f.options() == CPA {
            for rd in 0..32 {
                let regs = rd | ((rd + 1) % 32) << 5 | ((rd + 2) % 32) << 16;
                let bound = if matches!(f.mnemonic(), "addpt" | "subpt") {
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
            match f.mnemonic() {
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
    assert_eq!(f.mnemonic(), i.mnemonic);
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
    if f.options() != 0 {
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
    assert_eq!(forms().map(Form::code).collect::<BTreeSet<_>>().len(), 159);
    assert_eq!(forms().filter(|x| x.options() == CPA).count(), 4);
    assert_eq!(forms().filter(|x| x.options() == CSSC).count(), 22);
    assert_eq!(forms().filter(|x| x.options() == FLAGM).count(), 4);
    assert_eq!(forms().filter(|x| x.options() == FLAGM2).count(), 2);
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
        let flags = [ZF, CF, NF, VF, CF | ZF, NF | VF, NF | VF | ZF, 0][(cond / 2) as usize];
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
    assert_eq!(effects(0x3a00_080d).written, NF | ZF | VF);
    assert_eq!(effects(0x3a00_480d).written, NF | ZF | VF);
    assert_eq!(effects(0xd500_401f).read, CF);
    assert_eq!(effects(0xd500_401f).written, CF);
    assert_eq!(effects(0xd500_403f).read, CF | ZF);
    assert_eq!(effects(0xd500_403f).written, NZCV);
    let f = effects(0xd500_405f);
    assert_eq!(
        (f.read, f.written, f.cleared),
        (CF | ZF | VF, CF | ZF, NF | VF)
    );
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
        0x9b40_8000, // SMULH requires o0 == 0.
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

// Sample byte-free requests checked against LLVM MC 21.1.0, using
// canonical operands even when LLVM prints a preferred alias.
#[test]
fn base_operands_and_targets() {
    use Operand::Target;
    let cases: &[(u32, &[Operand<'_>], u32)] = &[
        (0x1000_0000, &[Reg(39), Target(0x1ff8)], 0x10ff_ffe7),
        (0x9000_0000, &[Reg(34), Target(0)], 0xf0ff_ffe2),
        (
            0x9100_0000,
            &[Reg(SP), Reg(SP), Imm(4095), Imm(12)],
            0x917f_ffff,
        ),
        (
            0x7100_0000,
            &[Reg(WZR), Reg(WSP), Imm(12), Imm(0)],
            0x7100_33ff,
        ),
        (0x3200_0000, &[Reg(0), Reg(WZR), Imm(0xff00ff)], 0x3200_9fe0),
        (
            0xb200_0000,
            &[Reg(32), Reg(XZR), Imm(0xffff0000ffff0000)],
            0xb210_3fe0,
        ),
        (0xf280_0000, &[Reg(32), Imm(65535), Imm(48)], 0xf2ff_ffe0),
        (0x1280_0000, &[Reg(1), Imm(32767), Imm(16)], 0x12af_ffe1),
        (
            0x5300_0000,
            &[Reg(4), Reg(3), Imm(31), Imm(12)],
            0x531f_3064,
        ),
        (
            0x93c0_0000,
            &[Reg(32), Reg(33), Reg(34), Imm(63)],
            0x93c2_fc20,
        ),
        (
            0x8a00_0000,
            &[Reg(32), Reg(33), Reg(34), Imm(3), Imm(63)],
            0x8ac2_fc20,
        ),
        (
            0x4b00_0000,
            &[Reg(0), Reg(1), Reg(2), Imm(2), Imm(31)],
            0x4b82_7c20,
        ),
        (0x9a00_0000, &[Reg(32), Reg(33), Reg(34)], 0x9a02_0020),
        (0x5a00_0000, &[Reg(5), Reg(6), Reg(7)], 0x5a07_00c5),
        (0x1ac0_0800, &[Reg(0), Reg(1), Reg(2)], 0x1ac2_0820),
        (0x9ac0_2c00, &[Reg(36), Reg(37), Reg(38)], 0x9ac6_2ca4),
        (
            0x9b00_0000,
            &[Reg(33), Reg(34), Reg(35), Reg(XZR)],
            0x9b03_7c41,
        ),
        (0x1b00_8000, &[Reg(4), Reg(5), Reg(6), Reg(7)], 0x1b06_9ca4),
        (0xd400_0001, &[Imm(65535)], 0xd41f_ffe1),
        (0xd400_0002, &[Imm(1)], 0xd400_0022),
        (0xd400_0003, &[Imm(42)], 0xd400_0543),
        (0xd420_0000, &[Imm(2)], 0xd420_0040),
        (0xd440_0000, &[Imm(100)], 0xd440_0c80),
    ];
    let ip = 0x1ffc;
    for &(code, args, expected) in cases {
        let form = Form::from_code(code).unwrap();
        let made = form.assemble(A64, ip, args, None).unwrap();
        assert!(made.bytes.is_empty());
        let mut out = [0; 4];
        encode(&made, ip, &mut out).unwrap();
        assert_eq!(u32::from_le_bytes(out), expected);
        let original = decode(A64, &out, ip, State::default(), true).unwrap().0;
        assert_eq!(Form::of(&original), Some(form));
        assert_eq!(original.operands(), args);
        assert_eq!(scalar64::info(&made), scalar64::info(&original));
        if code >> 24 == 0xd4 {
            assert_eq!(made.flow, Flow::Trap);
        }
        if let [_, Target(dest)] = args {
            let other = 0x3000;
            encode(&made, other, &mut out).unwrap();
            let moved = decode(A64, &out, other, State::default(), true).unwrap().0;
            assert_eq!(moved.operands[1], Target(*dest));
        }
    }
}

#[test]
fn base_checks_and_transactional_edits() {
    use Operand::Target;
    let cases: &[(u32, &[Operand<'_>], Error)] = &[
        (0x1000_0000, &[Reg(32), Target(1 << 20)], Error::Range),
        (0x9000_0000, &[Reg(32), Target(3)], Error::Alignment),
        (0x9000_0000, &[Reg(32), Target(1 << 32)], Error::Range),
        (
            0x9100_0000,
            &[Reg(XZR), Reg(SP), Imm(4), Imm(0)],
            Error::Operand,
        ),
        (
            0x9100_0000,
            &[Reg(32), Reg(SP), Imm(4096), Imm(0)],
            Error::Range,
        ),
        (
            0x9100_0000,
            &[Reg(32), Reg(SP), Imm(0), Imm(1)],
            Error::Range,
        ),
        (
            0x8b00_0000,
            &[Reg(32), Reg(33), Reg(34), Imm(3), Imm(0)],
            Error::Range,
        ),
        (
            0x0a00_0000,
            &[Reg(0), Reg(1), Reg(2), Imm(3), Imm(32)],
            Error::Range,
        ),
        (0x7280_0000, &[Reg(0), Imm(1), Imm(32)], Error::Range),
        (0xd280_0000, &[Reg(32), Imm(1), Imm(17)], Error::Range),
        (0xd280_0000, &[Reg(32), Imm(65536), Imm(0)], Error::Range),
        (0x9200_0000, &[Reg(32), Reg(33), Imm(0)], Error::Range),
        (
            0x1200_0000,
            &[Reg(0), Reg(1), Imm(u32::MAX.into())],
            Error::Range,
        ),
        (0xd420_0000, &[Imm(65536)], Error::Range),
    ];
    for &(id, args, err) in cases {
        let form = Form::from_code(id).unwrap();
        assert_eq!(form.assemble(A64, 0, args, None), Err(err));
        let raw = id.to_le_bytes();
        let mut i = decode(A64, &raw, 0, State::default(), true).unwrap().0;
        i.operands[..args.len()].copy_from_slice(args);
        let mut out = [0xa5; 4];
        assert_eq!(encode(&i, 0, &mut out), Err(err));
        assert_eq!(out, [0xa5; 4]);
    }
    for id in [
        0x1000_0001,
        0x9100_0400,
        0x3280_0000,
        0x7300_0000,
        0xd400_0021,
    ] {
        assert!(Form::from_code(id).is_none());
    }
}

#[test]
fn logical_masks_keep_existing_rotations_and_canonicalize_new_forms() {
    let mut totals = [0; 3];
    for id in [
        0x1200_0000,
        0x3200_0000,
        0x5200_0000,
        0x7200_0000,
        0x9200_0000,
        0xb200_0000,
        0xd200_0000,
        0xf200_0000,
    ] {
        let f = Form::from_code(id).unwrap();
        for fields in 0..8192 {
            let raw = (id | fields << 10 | 0x41).to_le_bytes();
            let Ok((i, _)) = decode(A64, &raw, 0, State::default(), true) else {
                totals[0] += 1;
                continue;
            };
            let mut out = [0; 4];
            encode(&i, 0, &mut out).unwrap();
            assert_eq!(out, raw);
            let j = f.assemble(A64, 0, i.operands(), None).unwrap();
            encode(&j, 0, &mut out).unwrap();
            totals[1 + usize::from(out != raw)] += 1;
            let canonical = decode(A64, &out, 0, State::default(), true).unwrap().0;
            assert_eq!(canonical.operands, i.operands);
            assert_eq!(canonical.code, i.code);
        }
    }
    assert_eq!(totals, [20224, 26544, 18768]);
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
