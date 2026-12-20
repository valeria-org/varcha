//! Independent assembly-first matrix for A32 and T32 prefetch addresses.
//! All bytes are treated as data. The normal suite needs no LLVM install.
#![cfg(all(feature = "format", feature = "asm"))]
use std::{
    collections::BTreeSet,
    io::Write,
    process::{Command, Stdio},
};
use varcha_arm::*;
use varcha_core::{
    Profile, State,
    printing::{Options, Printer},
};

fn llvm(triple: &str, lines: &[String]) -> Vec<(Vec<u8>, String)> {
    let mut cmd = Command::new("llvm-mc");
    cmd.args(["--show-encoding", "--triple", triple]);
    if triple.contains("main") {
        // LLVM gates PLDW assembly separately even on M Mainline.
        cmd.arg("-mattr=+mp");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let src = format!(".syntax unified\n{}\n", lines.join("\n"));
    let writer = std::thread::spawn(move || stdin.write_all(src.as_bytes()));
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    let notes = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && notes.is_empty(),
        "{triple} {}",
        notes.chars().take(900).collect::<String>()
    );
    let result = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| {
            let (assembly, tail) = line.split_once("@ encoding: [")?;
            let bytes = tail
                .split_once(']')?
                .0
                .split(',')
                .map(|b| u8::from_str_radix(&b[2..], 16).unwrap())
                .collect::<Vec<_>>();
            let text = assembly.split_whitespace().collect::<Vec<_>>().join(" ");
            Some((bytes, text))
        })
        .collect::<Vec<_>>();
    assert_eq!(result.len(), lines.len());
    result
}

fn addresses(p: Profile) -> Vec<String> {
    let arm = p.mode == 32;
    let mut src = Vec::new();
    let mut indices = vec!["r0", "r4", "r10", "r12", "lr"];
    if p.options & M_PROFILE == 0 {
        indices.push("sp");
    }
    for hint in ["pld", "pldw", "pli"] {
        for base in ["r0", "r2", "r12", "sp", "lr", "pc"] {
            if base == "pc" && hint == "pldw" {
                continue;
            }
            for offset in [
                "0", "-0", "1", "-1", "255", "-255", "256", "1056", "4095", "-256", "-1056",
                "-4095",
            ] {
                if !arm && base != "pc" && offset.parse::<i32>().unwrap() < -255 {
                    continue;
                }
                src.push(format!("{hint} [{base}, #{offset}]"));
            }
            if arm {
                for sign in ["", "-"] {
                    for shift in ["lsl", "lsr", "asr", "ror"] {
                        for n in 0..32 {
                            let index = indices[n % indices.len()];
                            let suffix = match (shift, n) {
                                ("lsl", 0) => String::new(),
                                ("ror", 0) => ", rrx".into(),
                                (_, 0) => format!(", {shift} #32"),
                                _ => format!(", {shift} #{n}"),
                            };
                            src.push(format!("{hint} [{base}, {sign}{index}{suffix}]"));
                        }
                    }
                }
            } else if base != "pc" {
                for index in &indices {
                    for n in 0..4 {
                        src.push(format!("{hint} [{base}, {index}, lsl #{n}]"));
                    }
                }
            }
        }
    }
    src
}

fn compare(p: Profile, triple: &str, expected: usize) {
    let source = addresses(p);
    assert_eq!(source.len(), expected);
    let ip = if p.mode == 16 { 0x1002 } else { 0x1000 };
    let reference = llvm(triple, &source);
    let mut rendered = Vec::new();
    let mut forms = BTreeSet::new();
    for (bytes, canonical) in &reference {
        let (i, _) = decode(p, bytes, ip, State::default(), true)
            .unwrap_or_else(|e| panic!("{triple} {canonical} {bytes:02x?} {e:?}"));
        let info = prefetch::info(&i).unwrap();
        forms.insert(i.code);
        let mut out = [0; 4];
        encode(&i, ip, &mut out).unwrap();
        assert_eq!(out, bytes.as_slice());
        let built = info.op.assemble(p, ip).unwrap();
        assert_eq!(
            (built.operands, built.modifiers, built.effects),
            (i.operands, i.modifiers, i.effects)
        );
        encode(&built, ip, &mut out).unwrap();
        assert_eq!(out != bytes.as_slice(), info.negative_zero, "{canonical}");
        let mut text = String::new();
        format(&i, Default::default(), &mut text).unwrap();
        assert_eq!(text, *canonical, "{triple} {bytes:02x?}");
        rendered.push(text);
    }
    assert_eq!(forms.len(), 8);
    assert_eq!(llvm(triple, &rendered), reference);
    eprintln!(
        "{triple} verified {expected} hint addresses, {} form keys",
        forms.len()
    );
}

#[test]
#[ignore = "requires llvm-mc 21 on PATH"]
fn llvm_prefetch_addressing() {
    for big in [0, BIG_ENDIAN] {
        let order = if big == 0 { "" } else { "eb" };
        compare(A32.with_options(big), &format!("arm{order}v8.9a"), 4556);
        compare(THUMB.with_options(big), &format!("thumb{order}v8.9a"), 519);
        compare(
            THUMB.with_options(big | M_PROFILE),
            &format!("thumb{order}v8.1m.main-none-eabi"),
            459,
        );
    }
}

#[test]
#[ignore = "requires llvm-mc 21 on PATH"]
fn llvm_prefetch_adr_explicit() {
    for (p, triple) in [
        (A32, "armv8.9a"),
        (A32.with_options(BIG_ENDIAN), "armebv8.9a"),
        (THUMB, "thumbv8.9a"),
        (THUMB.with_options(BIG_ENDIAN), "thumbebv8.9a"),
    ] {
        let lines = if p.mode == 32 {
            vec![
                "addls r2, pc, #2449473536",
                "subls r2, pc, #2449473536",
                "sub r2, pc, #4, #2",
                "sub r3, pc, #0",
                "add r4, pc, #0",
                "sub r5, pc, #12",
            ]
        } else {
            vec![
                "subw r2, pc, #0",
                "addw r1, pc, #0",
                "addw r4, pc, #4095",
                "subw r4, pc, #4095",
            ]
        }
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
        let reference = llvm(triple, &lines);
        let mut rendered = Vec::new();
        for (bytes, _) in &reference {
            let (i, _) = decode(p, bytes, 0x1000, State::default(), true).unwrap();
            let mut out = String::new();
            let options = Options {
                no_aliases: true,
                ..Options::default()
            };
            render(&i, &mut Printer::new(&mut out, options, None, None)).unwrap();
            rendered.push(out);
        }
        assert_eq!(rendered, lines);
        assert_eq!(llvm(triple, &rendered), reference);
    }
}

#[test]
#[ignore = "requires llvm-mc 21 on PATH"]
fn llvm_prefetch_it() {
    let mut lines = Vec::new();
    for cc in [
        "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
    ] {
        for name in ["pld", "pldw", "pli"] {
            for addr in ["[r1, #-255]", "[sp, r0, lsl #3]", "[pc, #-4095]"] {
                if name == "pldw" && addr.starts_with("[pc") {
                    continue;
                }
                lines.push(format!("it {cc}"));
                lines.push(format!("{name}{cc} {addr}"));
            }
        }
        lines.push(format!("it {cc}"));
        lines.push(format!("subw{cc} r1, pc, #255"));
    }
    assert_eq!(lines.len(), 252);
    for order in [0, BIG_ENDIAN] {
        let prefix = if order == 0 { "thumb" } else { "thumbeb" };
        for (profile, arch) in [(0, "v8.9a"), (M_PROFILE, "v8.1m.main-none-eabi")] {
            let triple = format!("{prefix}{arch}");
            let p = THUMB.with_options(order | profile);
            let reference = llvm(&triple, &lines);
            let mut rendered = Vec::new();
            let (pairs, rest) = reference.as_chunks::<2>();
            assert!(rest.is_empty());
            for pair in pairs {
                let (it, state) = decode(p, &pair[0].0, 0x1000, State::default(), true).unwrap();
                let (i, end) = decode(p, &pair[1].0, 0x1002, state, true).unwrap();
                assert_eq!(end, State::default());
                assert_eq!(predicate_state(&i), state);
                assert_ne!(i.effects.read, 0);
                if let Some(op) = prefetch::Op::of(&i) {
                    let built = op.assemble_thumb(p, i.ip, state).unwrap();
                    assert_eq!((built.operands, built.modifiers), (i.operands, i.modifiers));
                } else {
                    assert_eq!(i.mnemonic, "adr.w");
                }
                let mut out = [0; 6];
                assert_eq!(encode_group(&[it, i], it.ip, &mut out), Ok(6));
                assert_eq!(out[..2], pair[0].0);
                assert_eq!(out[2..], pair[1].0);
                for instruction in [it, i] {
                    let mut line = String::new();
                    render(
                        &instruction,
                        &mut Printer::new(
                            &mut line,
                            Options {
                                no_aliases: true,
                                ..Default::default()
                            },
                            None,
                            None,
                        ),
                    )
                    .unwrap();
                    rendered.push(line);
                }
            }
            assert_eq!(rendered, lines);
            assert_eq!(llvm(&triple, &rendered), reference);
        }
    }
}
