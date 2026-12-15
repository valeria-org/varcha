#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::{system::Form, *};
use varcha_core::{
    Error,
    Operand::{Imm, Index, Reg},
    Profile, State,
};
const P: Profile = A64.with_extensions(ext::MASK).with_options(MTE);

fn words() -> Vec<u32> {
    let mut list = vec![0xd503_30ff];
    for n in 0..32 {
        list.extend([0xd503_1000 | n, 0xd503_1020 | n]);
    }
    for n in [2, 6, 10, 14] {
        list.push(0xd503_303f | n << 8);
    }
    for n in 0..16 {
        for base in [
            0xd500_407f,
            0xd500_409f,
            0xd503_403f,
            0xd503_405f,
            0xd503_409f,
            0xd500_40bf,
            0xd503_40df,
            0xd503_40ff,
        ] {
            list.push(base | n << 8);
        }
    }
    for n in 0..4 {
        list.push(0xd501_401f | n << 8);
    }
    for n in 0..32 {
        if n & 1 == 0 {
            for op in [0xd550_0000, 0xd558_0000, 0xd570_0000, 0xd578_0000] {
                for selector in [0x20420, 0x77500, 0x7ffe0, 0] {
                    list.push(op | selector | n);
                }
            }
        }
        if n & 1 == 0 || n == 31 {
            for cr in 0..256 {
                list.push(0xd54a_0020 | cr << 8 | n);
            }
        }
    }
    list
}

#[test]
fn profiles_and_pairs() {
    assert_eq!(
        check_profile(A32.with_extensions(ext::XS)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(A64.with_extensions(1 << 63)),
        Err(Error::Profile)
    );
    let mut seen = std::collections::BTreeSet::new();
    for w in words() {
        let raw = w.to_le_bytes();
        let (i, _) = decode(P, &raw, 0, State::default(), true).unwrap();
        let op = Form::of(&i).unwrap();
        assert_eq!(i.mnemonic, op.mnemonic());
        seen.insert(i.code);
        assert!(i.available);
        let (inactive, _) = decode(A64, &raw, 0, State::default(), true).unwrap();
        assert_eq!(i.operands, inactive.operands);
        assert_eq!(
            inactive.available,
            op.options() == 0 && op.extensions() == 0
        );
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 4];
            if !inactive.available {
                assert_eq!(encode(&inactive, 0, &mut out), Err(Error::Profile));
                assert_eq!(out, [0; 4]);
            }
            encode(&i, 0, &mut out).unwrap();
            assert_eq!(out, raw);
        }
    }
    assert_eq!(seen.len(), 17);
    for base in [0xd548_0000u32, 0xd550_0000, 0xd570_0000] {
        for r in (1..32).step_by(2) {
            if base == 0xd548_0000 && r == 31 {
                continue;
            }
            let b = (base | r).to_le_bytes();
            assert_eq!(
                decode(P, &b, 0, State::default(), true),
                Err(Error::Invalid)
            );
        }
    }
    let i = decode(P, &[0x20, 0x04, 0x4a, 0xd5], 0, State::default(), true)
        .unwrap()
        .0;
    assert_eq!(i.operands(), [Imm(2), Index(4), Imm(1), Reg(32), Reg(33)]);
    assert_eq!(i.effects.reads, 24);
    let i = decode(P, &[0x3e, 0x04, 0x72, 0xd5], 0, State::default(), true)
        .unwrap()
        .0;
    assert_eq!(i.operands(), [Reg(62), Reg(63), Reg(0x9021)]);
    assert_eq!((i.effects.reads, i.effects.writes), (4, 1));
}

#[cfg(feature = "asm")]
#[test]
fn construction_and_pair_integrity() {
    let mut forms = std::collections::BTreeSet::new();
    for form in system::forms() {
        let i = form.example().unwrap();
        assert_eq!(i.code, form.code());
        assert_eq!(i.mnemonic, form.mnemonic());
        assert!(forms.insert(i.code));
        assert_eq!(i, form.assemble(i.profile, 0, i.operands()).unwrap());
        encode(&i, 0, &mut [0; 4]).unwrap();
    }
    assert_eq!(forms.len(), 36);
    let mut i = Form::from_code(0xd548_0000).unwrap().example().unwrap();
    i.operands[4] = Reg(34);
    let mut out = [0xaa; 4];
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
    assert_eq!(out, [0xaa; 4]);
    let op = Form::from_code(0xd501_421f).unwrap();
    assert_eq!(op.field_name(), Some("pm"));
    assert_eq!(op.assemble(P, 0, &[Imm(9), Imm(2)]), Err(Error::Range));
    assert_eq!(op.assemble(P, 0, &[Imm(8), Imm(1)]), Err(Error::Operand));
}

#[cfg(all(feature = "asm", feature = "format"))]
#[test]
#[ignore = "uses llvm-mc for A64 system pairs, barriers, waits and PSTATE writes"]
fn llvm_system_pairs() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    use varcha_core::printing::{Options, Printer};
    let triple = "aarch64";
    let mut source = String::new();
    let mut rows = Vec::new();
    for w in words() {
        let b = w.to_le_bytes();
        let (i, _) = decode(P, &b, 0, State::default(), true).unwrap();
        let f = Form::of(&i).unwrap();
        let j = f.assemble(P, 0, i.operands()).unwrap();
        let mut out = [0; 4];
        encode(&j, 0, &mut out).unwrap();
        assert_eq!(b, out);
        render(
            &i,
            &mut Printer::new(&mut source, Options::default(), None, None),
        )
        .unwrap();
        source.push('\n');
        rows.push(b);
    }
    assert_eq!(rows.len(), 4809);
    let mut child = Command::new("llvm-mc")
        .args(["--triple", triple, "-mattr=+all", "--show-encoding"])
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
        output.status.success() && errors.is_empty(),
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

#[test]
fn tindex_boundaries_and_register_effects() {
    use varcha_core::Flow;
    for (word, args, reads, writes, flow, ext, spelling) in [
        (
            0xd4e2_0fe0u32,
            &[Imm(127), Imm(1)][..],
            0,
            0,
            Flow::Trap,
            ext::TEV,
            "tenter #127, nb",
        ),
        (
            0xd6ff_03e0,
            &[Imm(0)],
            0,
            0,
            Flow::Return,
            ext::TEV,
            "texit",
        ),
        (
            0xd6ff_07e0,
            &[Imm(1)],
            0,
            0,
            Flow::Return,
            ext::TEV,
            "texit nb",
        ),
        (
            0xd582_03e0,
            &[Reg(32), Reg(63), Imm(1)],
            0,
            1,
            Flow::Next,
            ext::S1POE2,
            "tchangef x0, xzr, nb",
        ),
        (
            0xd584_003f,
            &[Reg(63), Reg(33), Imm(0)],
            2,
            0,
            Flow::Next,
            ext::S1POE2,
            "tchangeb xzr, x1",
        ),
        (
            0xd596_0fff,
            &[Reg(63), Imm(127), Imm(1)],
            0,
            0,
            Flow::Next,
            ext::S1POE2,
            "tchangeb xzr, #127, nb",
        ),
        (
            0xd590_0005,
            &[Reg(37), Imm(0), Imm(0)],
            0,
            1,
            Flow::Next,
            ext::S1POE2,
            "tchangef x5, #0",
        ),
    ] {
        let b = word.to_le_bytes();
        let p = A64.with_extensions(ext);
        let i = decode(p, &b, 0, State::default(), true).unwrap().0;
        assert!(i.available, "{spelling}");
        assert_eq!(i.operands(), args);
        assert_eq!(
            (i.effects.reads, i.effects.writes, i.flow),
            (reads, writes, flow)
        );
        let f = Form::of(&i).unwrap();
        assert_eq!(f.nb_index(), Some(args.len() - 1));
        let other = A64.with_extensions(ext ^ ext::TEV ^ ext::S1POE2);
        let disabled = decode(other, &b, 0, State::default(), true).unwrap().0;
        assert!(!disabled.available);
        #[cfg(feature = "format")]
        {
            let mut s = String::new();
            format(&i, Default::default(), &mut s).unwrap();
            assert_eq!(s, spelling);
        }
        #[cfg(feature = "asm")]
        {
            assert_eq!(f.assemble(other, 0, args), Err(Error::Profile));
            let mut bad = i.operands;
            bad[args.len() - 1] = Imm(2);
            assert_eq!(f.assemble(p, 0, &bad[..args.len()]), Err(Error::Range));
            if args.len() >= 2 && matches!(args[args.len() - 2], Imm(_)) {
                let mut bad = i.operands;
                bad[args.len() - 2] = Imm(128);
                assert_eq!(f.assemble(p, 0, &bad[..args.len()]), Err(Error::Range));
            }
        }
    }
}

#[test]
fn tindex_should_be_zero() {
    for base in [0xd4e0_0000u32, 0xd590_0000, 0xd594_0000] {
        for nb in 0..2 {
            for field in 1..32 {
                let b = (base | nb << 17 | field << 12).to_le_bytes();
                let i = decode(P, &b, 0, State::default(), true).unwrap().0;
                assert_eq!(i.code, base);
                assert_eq!(i.bytes, b);
                assert!(!i.available);
                assert_eq!(i.modifiers, SYSTEM_SBZ);
                #[cfg(feature = "encode")]
                {
                    let mut out = [0xcc; 4];
                    assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
                    assert_eq!(out, [0xcc; 4]);
                }
            }
        }
    }
}
