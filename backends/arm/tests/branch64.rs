#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::{
    branch64::{self, Form},
    *,
};
use varcha_core::{
    Error, Flow,
    Operand::{Imm, Reg, Target},
    State,
};
const P: varcha_core::Profile = A64.with_options(HBC | CMPBR);

#[test]
fn condition_and_comparison_effects() {
    for cc in 0..16 {
        let w = (0x5400_0010u32 | cc).to_le_bytes();
        let (i, _) = decode(P, &w, 0x1000, State::default(), true).unwrap();
        assert_eq!(
            i.flow,
            if cc < 14 {
                Flow::Conditional
            } else {
                Flow::Branch
            }
        );
        assert_eq!(i.operands(), [Target(0x1000)]);
        assert_eq!(
            i.effects.read,
            [ZF, CF, NF, VF, CF | ZF, NF | VF, NF | VF | ZF, 0][(cc >> 1) as usize]
        );
        assert_eq!(i.mnemonic, "bc");
        assert_eq!(condition(&i), Some(cc as u8));
        assert!(i.available);
    }
    for (w, name, left, right, bits, target) in [
        (0x7402_8420u32, "cbbgt", Reg(0), Reg(2), 8, 0x1084),
        (0x7462_c420, "cbhhs", Reg(0), Reg(2), 16, 0x1084),
        (0x7500_2020, "cbgt", Reg(0), Imm(0), 32, 0xc04),
        (0xf41f_3fff, "cbgt", Reg(63), Reg(63), 64, 0xffc),
        (0xf55f_9fe1, "cbhi", Reg(33), Imm(63), 64, 0x13fc),
    ] {
        let b = w.to_le_bytes();
        let (i, _) = decode(P, &b, 0x1000, State::default(), true).unwrap();
        let op = Form::of(&i).unwrap();
        assert_eq!(op.mnemonic(), name);
        assert_eq!(op.compare_bits(), Some(bits));
        assert_eq!(i.operands(), [left, right, Target(target)]);
        assert_eq!(i.flow, Flow::Conditional);
        assert_eq!(i.effects.reads, if matches!(right, Reg(_)) { 3 } else { 1 });
        assert_eq!(
            (i.effects.read, i.effects.written, i.effects.writes),
            (0, 0, 0)
        );
        assert_eq!(condition(&i), None);
    }
}
#[test]
fn optional_and_unallocated() {
    for w in [0x5400_0010u32, 0xf500_0000, 0x7400_8000] {
        let b = w.to_le_bytes();
        let (i, _) = decode(A64, &b, 0, State::default(), true).unwrap();
        assert!(!i.available);
        assert!(Form::of(&i).is_some());
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut [0; 4]), Err(Error::Profile));
    }
    let mut accepted = 0;
    for hi in [0x7400_0000u32, 0xf400_0000, 0x7500_0000, 0xf500_0000] {
        for cc in 0..8 {
            for size in 0..4 {
                let w = hi | cc << 21 | size << 14;
                let b = w.to_le_bytes();
                let result = decode(P, &b, 0, State::default(), true);
                let valid = cc != 4
                    && cc != 5
                    && match hi >> 24 {
                        0x74 => size != 1,
                        0xf4 => size == 0,
                        _ => size & 1 == 0,
                    };
                assert_eq!(result.is_ok(), valid, "{w:x}");
                accepted += usize::from(valid);
            }
        }
    }
    assert_eq!(accepted, 48);
    assert_eq!(branch64::forms().count(), 51);
    assert_eq!(check_profile(A32.with_options(CMPBR)), Err(Error::Profile));
    assert_eq!(check_profile(THUMB.with_options(HBC)), Err(Error::Profile));
}

#[cfg(feature = "asm")]
#[test]
fn examples_and_checked_aliases() {
    use varcha_core::Operand::Signed;
    let mut ids = std::collections::BTreeSet::new();
    for op in branch64::forms() {
        let i = op.example().unwrap();
        assert!(ids.insert(i.code));
        assert_eq!(Form::of(&i), Some(op));
        let j = op
            .assemble(i.profile, 0, i.operands(), condition(&i))
            .unwrap();
        assert_eq!(j, i);
        let mut buf = [0; 4];
        encode(&i, 0, &mut buf).unwrap();
    }
    let make = |name, rhs| branch64::compare(P, 0, name, 1, rhs, 8);
    for (alias, right, name, expected) in [
        ("cBbLt", Reg(2), "cbbgt", [Reg(2), Reg(1), Target(8)]),
        ("cbhle", Reg(2), "cbhge", [Reg(2), Reg(1), Target(8)]),
        ("cblo", Reg(2), "cbhi", [Reg(2), Reg(1), Target(8)]),
        ("cbls", Reg(2), "cbhs", [Reg(2), Reg(1), Target(8)]),
        ("cbge", Imm(64), "cbgt", [Reg(1), Imm(63), Target(8)]),
        ("cble", Signed(-1), "cblt", [Reg(1), Imm(0), Target(8)]),
        ("cbhs", Imm(1), "cbhi", [Reg(1), Imm(0), Target(8)]),
        ("cbls", Imm(62), "cblo", [Reg(1), Imm(63), Target(8)]),
    ] {
        let i = make(alias, right).unwrap();
        assert_eq!(i.mnemonic, name);
        assert_eq!(i.operands(), expected);
    }
    for (name, rhs) in [
        ("cbhi", Imm(64)),
        ("cbls", Imm(63)),
        ("cbgt", Reg(32)),
        ("cble", Signed(i64::MAX)),
        ("cbge", Signed(i64::MIN)),
        ("cbge", Imm(0)),
        ("cbbgt", Imm(0)),
        ("cbne", Reg(SP)),
    ] {
        assert!(make(name, rhs).is_err());
    }
    let mut i = make("cbeq", Imm(0)).unwrap();
    let mut out = [0xcc; 4];
    assert_eq!(encode(&i, 1036, &mut out), Err(Error::Range));
    i.operands[2] = Target(2);
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Alignment));
    assert_eq!(out, [0xcc; 4]);
}

#[cfg(all(feature = "asm", feature = "format"))]
#[test]
#[ignore = "uses llvm-mc for A64 FEAT_CMPBR and HBC"]
fn llvm_compare_branches() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    use varcha_core::printing::{Options, Printer};
    let triple = "aarch64";
    let mut source = String::new();
    let mut rows = Vec::new();
    let mut push = |w: u32| {
        let b = w.to_le_bytes();
        let (i, _) = decode(P, &b, 0, State::default(), true).unwrap();
        let f = Form::of(&i).unwrap();
        let j = f.assemble(P, 0, i.operands(), condition(&i)).unwrap();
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
    };
    for cc in 0..16 {
        for d in [0, 1, 0x3ffff, 0x40000, 0x7ffff] {
            push(0x5400_0010 | cc | d << 5);
        }
    }
    for base in [
        0x7400_0000u32,
        0xf400_0000,
        0x7400_8000,
        0x7400_c000,
        0x7500_0000,
        0xf500_0000,
    ] {
        for cmp in [0, 1, 2, 3, 6, 7] {
            for d in 0..512 {
                let b = if base >> 24 & 1 == 1 {
                    (d & 63) << 15
                } else {
                    (d & 31) << 16
                };
                push(base | cmp << 21 | b | d << 5 | (d >> 4));
            }
        }
    }
    assert_eq!(rows.len(), 18512);
    let mut child = Command::new("llvm-mc")
        .args(["--triple", triple, "-mattr=+cmpbr,+hbc", "--show-encoding"])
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
