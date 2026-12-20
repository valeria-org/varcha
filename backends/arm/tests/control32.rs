//! Test both halfword orders, aliases and predication separately from LLVM.
use varcha_arm::{control32::Op, *};
use varcha_core::{
    Error, Flow, Instruction,
    Operand::{Imm, Reg},
    Profile, State,
};

fn raw(p: Profile, w: u32) -> Vec<u8> {
    let be = p.options & BIG_ENDIAN != 0;
    if p.mode == 16 && w <= 65535 {
        let v = w as u16;
        return if be { v.to_be_bytes() } else { v.to_le_bytes() }.to_vec();
    }
    if be {
        w.to_be_bytes()
    } else if p.mode == 16 {
        w.rotate_left(16).to_le_bytes()
    } else {
        w.to_le_bytes()
    }
    .to_vec()
}
fn sample(p: Profile, b: &[u8]) -> Instruction<'_> {
    let (i, _) = decode(p, b, 0, State::default(), true).unwrap();
    let f = Op::of(&i).unwrap();
    assert_eq!(f.name(), i.mnemonic);
    assert_eq!(Op::named(p, f.name(), i.operands().len()), Some(f));
    assert!(i.available);
    assert_eq!(i.bytes, b);
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 4];
        let n = encode(&i, 0, &mut out).unwrap();
        assert_eq!(&out[..n], b);
    }
    #[cfg(feature = "asm")]
    {
        let cc = condition(&i).unwrap_or(14).try_into().unwrap();
        let j = control32::assemble(p, 0, cc, State::default(), f, i.operands()).unwrap();
        assert!(j.bytes.is_empty());
        assert_eq!(
            (i.code, i.advance, i.flow, i.effects, i.modifiers),
            (j.code, j.advance, j.flow, j.effects, j.modifiers)
        );
        let mut out = [0; 4];
        let n = encode(&j, 0, &mut out).unwrap();
        assert_eq!(&out[..n], b);
    }
    i
}

fn cases(p: Profile) -> Vec<u32> {
    let t = p.mode == 16;
    let mut words = if t {
        vec![
            0xf3bf8f70, 0xb610, 0xb618, 0xb650, 0xb658, 0xf3de8f00, 0xf78f8001, 0xf78f8002,
            0xf78f8003, 0xbf00, 0xbf10, 0xbf20, 0xbf30, 0xbf40, 0xbf50,
        ]
    } else {
        vec![
            0xf57ff070, 0xf1010000, 0xf1010200, 0xf1100000, 0xf1100200, 0xe160006e,
        ]
    };
    let base = if t { 0xf3bf8f00 } else { 0xf57ff000 };
    words.push(base | if t { 0x2f } else { 0x1f });
    words.extend((0x40..=0x6f).map(|op| base | op));
    for v in 0..=255 {
        words.push(if t { 0xf3af8000 } else { 0xe320f000 } | v);
        if t && v != 0 {
            words.push(0xf3de8f00 | v);
        }
    }
    for reg in 0..=14 {
        words.push(if t {
            0xf3c08f00 | reg << 16
        } else {
            0xe12fff20 | reg
        });
    }
    for imm in 0..16 {
        words.push(if t {
            0xf7f08000 | imm << 16
        } else {
            0xe1600070 | imm
        });
    }
    for imm in [
        0, 1, 7, 15, 0x10, 0x30, 0x3f, 0x100, 0x1000, 0x7fff, 0xf000, 0xfeed, 0xffff,
    ] {
        let split = (imm & !15) << 4 | imm & 15;
        if t {
            words.push(0xf7e08000 | (imm >> 12) << 16 | imm & 4095);
            if imm < 64 {
                words.push(0xba80 | imm);
            }
        } else {
            words.push(0xe1000070 | split);
            words.push(0xe1400070 | split);
        }
    }
    for mask in 1..=7 {
        for disable in [false, true] {
            if t {
                words.push(0xb660 | mask | u32::from(disable) << 4);
                words.push(0xf3af8400 | mask << 5 | u32::from(disable) << 9);
                words.push(0xf3af8513 | mask << 5 | u32::from(disable) << 9);
            } else {
                words.push(0xf1080000 | mask << 6 | u32::from(disable) << 18);
                words.push(0xf10a0013 | mask << 6 | u32::from(disable) << 18);
            }
        }
    }
    for mode in [16, 17, 18, 19, 23, 27, 31] {
        words.push(if t {
            0xf3af8100 | mode
        } else {
            0xf1020000 | mode
        });
    }
    words
}

#[test]
fn catalog_and_control_state() {
    for p in [A32, THUMB] {
        for big in [0, BIG_ENDIAN] {
            let p = p.with_options(big);
            let mut seen = std::collections::BTreeSet::new();
            for w in cases(p) {
                let b = raw(p, w);
                let i = sample(p, &b);
                seen.insert(i.code);
                let op = Op::of(&i).unwrap();
                match op.name() {
                    "eret" | "subs" => {
                        assert_eq!(i.flow, Flow::Return);
                        assert_eq!(i.effects.written, NZCV | media::Q | media::GE);
                        assert_ne!(i.modifiers & EXCEPTION_RETURN, 0);
                        if op.name() == "subs" {
                            assert_eq!(i.operands(), [Reg(15), Reg(14), Imm((w & 255).into())]);
                        }
                    }
                    "hlt" | "hvc" | "smc" => assert_eq!(i.flow, Flow::Trap),
                    "bxj" => {
                        assert_eq!(i.flow, Flow::Indirect);
                        assert_eq!(i.effects.reads, 1);
                    }
                    _ => assert_eq!(i.flow, Flow::Next),
                }
                if p.mode == 16 {
                    let inside = decode(p, &b, 0, State { a: 8, b: 0 }, true);
                    let independent = !matches!(w, 0xf3bf8f40 | 0xf3bf8f44);
                    assert_eq!(
                        inside.is_ok(),
                        independent && op.allows_predicate(),
                        "{i:?}"
                    );
                    if let Ok((i, _)) = inside {
                        assert_eq!(condition(&i), Some(0));
                        assert_eq!(i.effects.read & ZF, ZF);
                    }
                    if i.flow != Flow::Next {
                        assert_eq!(
                            decode(p, &b, 0, State { a: 4, b: 0 }, true),
                            Err(Error::Context)
                        );
                    }
                } else if w >> 28 == 14 {
                    let alt = raw(p, w & 0x0fff_ffff);
                    let conditional = decode(p, &alt, 0, State::default(), true);
                    assert_eq!(conditional.is_ok(), op.allows_predicate(), "{i:?}");
                    if conditional.is_ok() {
                        assert_eq!(sample(p, &alt).effects.read & ZF, ZF);
                    }
                }
            }
            assert_eq!(seen, Op::all(p).map(|op| op.code(p).unwrap()).collect());
        }
    }
}
#[test]
fn mode_changes_and_rejected_fields() {
    for (p, w) in [
        (THUMB, 0xb660),
        (THUMB, 0xf3af8400),
        (THUMB, 0xf3af8441),
        (THUMB, 0xf3af8120),
        (THUMB, 0xf3cf8f00),
        (A32, 0xf1080000),
        (A32, 0xf1020053),
        (A32, 0xf10c0084),
        (A32, 0xe12fff2f),
        (THUMB.with_options(M_PROFILE), 0xb664),
    ] {
        assert!(
            decode(p, &raw(p, w), 0, State::default(), true).is_err(),
            "{w:x}"
        );
    }
    let p = THUMB.with_options(M_PROFILE);
    assert_eq!(sample(p, &[0x72, 0xb6]).operands(), [Imm(2)]);
    assert!(Op::named(p, "setend", 1).is_none());
    assert!(Op::named(p, "hvc", 1).is_none());
    assert!(Op::of(&sample(A32, &[0x20, 0xff, 0x2f, 0xe1])).is_some());
}
#[cfg(feature = "asm")]
#[test]
fn editing_cannot_cross_the_hint_or_return_boundary() {
    let p = THUMB;
    for (w, slot, v) in [
        (0xf3af8006, 0, 5),
        (0xf3af80f0, 0, 16),
        (0xf3de8f01, 2, 0),
        (0xba80, 0, 64),
        (0xb662, 0, 0),
    ] {
        let b = raw(p, w);
        let mut i = sample(p, &b);
        i.operands[slot] = Imm(v);
        let mut out = [0xcc; 4];
        assert!(encode(&i, 0, &mut out).is_err());
        assert_eq!(out, [0xcc; 4]);
        let op = Op::of(&i).unwrap();
        assert!(
            control32::assemble(p, 0, Condition32::Al, State::default(), op, i.operands()).is_err()
        );
    }
}

#[cfg(all(feature = "asm", feature = "format"))]
#[test]
#[ignore = "uses llvm-mc for A32/T32 hints and control operations"]
fn llvm_control_forms() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    use varcha_core::printing::{Options, Printer};
    for (p, triple) in [
        (A32, "armv8.9a"),
        (THUMB, "thumbv8.9a"),
        (A32.with_options(BIG_ENDIAN), "armebv8.9a"),
        (THUMB.with_options(BIG_ENDIAN), "thumbebv8.9a"),
    ] {
        let mut source = String::new();
        let mut rows = Vec::new();
        for w in cases(p) {
            let b = raw(p, w);
            let i = sample(p, &b);
            render(
                &i,
                &mut Printer::new(&mut source, Options::default(), None, None),
            )
            .unwrap();
            source.push('\n');
            rows.push(b);
        }
        let mut child = Command::new("llvm-mc")
            .args(["--triple", triple, "-mattr=+ras,+sb", "--show-encoding"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let writer = std::thread::spawn(move || {
            stdin.write_all(source.as_bytes()).unwrap();
            source
        });
        let output = child.wait_with_output().unwrap();
        let source = writer.join().unwrap();
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success()
                && errors
                    .lines()
                    .filter(|l| l.contains("warning:"))
                    .all(|l| l.contains("deprecated")),
            "{}",
            errors.chars().take(900).collect::<String>()
        );
        let lines = String::from_utf8(output.stdout).unwrap();
        let mut encodings = lines
            .lines()
            .filter_map(|line| line.split_once("encoding: ["))
            .map(|(_, tail)| tail.split_once(']').unwrap().0);
        for (raw, line) in rows.iter().zip(source.lines()) {
            let expected = raw
                .iter()
                .map(|b| format!("0x{b:02x}"))
                .collect::<Vec<_>>()
                .join(",");
            assert_eq!(encodings.next(), Some(expected.as_str()), "{line}");
        }
        assert_eq!(encodings.next(), None);
        println!("{triple} verified {} instructions", rows.len());
    }
}
