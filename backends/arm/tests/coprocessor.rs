//! Independent AArch32 system-transfer field and displacement sweeps.
use varcha_arm::{
    coprocessor::{Op, Op::*},
    *,
};
use varcha_core::{
    Error, Instruction,
    Operand::{Imm, Index, Mem, Reg},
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
    assert_eq!(i.mnemonic, f.name());
    assert_eq!(i.operands().len(), f.arity());
    assert!(i.available);
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 4];
        encode(&i, 0, &mut out).unwrap();
        assert_eq!(&out, b);
    }
    #[cfg(feature = "asm")]
    {
        let cc = condition(&i).unwrap_or(14).try_into().unwrap();
        let j = coprocessor::assemble(p, 0, cc, State::default(), f, i.operands()).unwrap();
        assert_eq!((i.modifiers, i.effects), (j.modifiers, j.effects));
        let mut out = [0; 4];
        encode(&j, 0, &mut out).unwrap();
        let rebuilt = decode(p, &out, 0, State::default(), true).unwrap().0;
        assert_eq!(i.operands, rebuilt.operands);
        assert_eq!(i.code, rebuilt.code);
    }
    i
}

fn cases(p: Profile) -> Vec<u32> {
    let mut cases = Vec::new();
    for cp in [14, 15] {
        for load in [0, 1] {
            let bits = cp << 8 | load << 20;
            for a in 0..8 {
                for b in 0..8 {
                    cases.push(0xee03_4015 | bits | a << 21 | b << 5);
                }
            }
            for opc in 0..16 {
                cases.push(0xec42_1003 | bits | opc << 4);
            }
            if load == 1 {
                cases.push(0xee06_f015 | bits);
            }
        }
    }
    for hi in [0xd15, 0xd05, 0xd35, 0xd25, 0xc35, 0xc25, 0xd1f] {
        for sign in [0, 1] {
            for n in 0..256 {
                cases.push(0xe000_5e00 | hi << 16 | sign << 23 | n);
            }
        }
    }
    for n in 0..256 {
        cases.push(0xec95_5e00 | n);
        cases.push(0xec85_5e00 | n);
        if p.mode == 32 {
            cases.push(0xec9f_5e00 | n);
        }
    }
    cases
}

#[test]
fn sweep_offsets_options_selectors_and_endianness() {
    for p in [
        A32,
        THUMB,
        A32.with_options(BIG_ENDIAN),
        THUMB.with_options(BIG_ENDIAN),
    ] {
        let mut seen = std::collections::BTreeSet::new();
        for w in cases(p) {
            let b = raw(p, w);
            let i = sample(p, &b);
            seen.insert(i.code);
            if let Mem(m) = i.operands[2] {
                assert_eq!(m.width, 32);
                assert_eq!(i.modifiers & WRITEBACK != 0, w >> 21 & 1 != 0);
                assert_eq!(
                    i.modifiers & POST_INDEX != 0,
                    w >> 24 & 1 == 0 && w >> 21 & 1 != 0
                );
                if w >> 24 & 1 == 0 && w >> 21 & 1 == 0 {
                    assert_eq!(i.operands[3], Imm(u64::from(w & 255)));
                    assert_eq!(m.displacement, 0);
                } else {
                    let d = i64::from(w & 255) * if w >> 23 & 1 == 0 { -4 } else { 4 };
                    if m.base == 15 {
                        let pc = if p.mode == 32 { 8 } else { 4 };
                        assert_eq!(m.target, Some(u64::from((d + pc) as u32)));
                    } else {
                        assert_eq!(m.displacement, d);
                    }
                }
            }
        }
        assert_eq!(seen, Op::ALL.iter().map(|f| f.code(p).unwrap()).collect());
    }
}

#[test]
fn gprs_system_selector_and_predicates() {
    let i = sample(A32, &[0xd5, 0x3e, 0x44, 0x1e]);
    assert_eq!(condition(&i), Some(1));
    assert_eq!(
        i.operands(),
        [Index(14), Imm(2), Reg(3), Index(0x45), Imm(6)]
    );
    assert_eq!(
        (i.effects.reads, i.effects.writes, i.effects.read),
        (4, 1, ZF)
    );
    let s = State { a: 0x18, b: 0 };
    let (i, next) = decode(THUMB, &[0x97, 0xee, 0x78, 0xff], 0x1002, s, true).unwrap();
    assert_eq!(
        i.operands(),
        [Index(15), Imm(4), Reg(vfp::APSR_NZCV), Index(0x78), Imm(3)]
    );
    assert_eq!((i.effects.read, i.effects.written), (ZF, NZCV));
    assert_eq!(next, State::default());
    let i = sample(THUMB, &[0x52, 0xec, 0x43, 0x1e]);
    assert_eq!(i.operands(), [Index(14), Imm(4), Reg(1), Reg(2), Index(3)]);
    assert_eq!((i.effects.reads, i.effects.writes), (1, 12));
    let i = sample(A32, &[0, 14, 64, 236]);
    assert_eq!(Op::of(&i), Some(Mcrr));
    assert_eq!((i.effects.reads, i.effects.writes), (12, 1));
}

#[test]
fn reject_reserved_fields_and_cross_profile_reuse() {
    for p in [A32, THUMB] {
        for w in [
            0xee00_fe10,
            0xec40_fe00,
            0xec4f_0e00,
            0xec50_0e00,
            0xed8f_5e01,
            0xedbf_5e01,
            0xec3f_5e01,
        ] {
            assert_eq!(
                decode(p, &raw(p, w), 0, State::default(), true),
                Err(Error::Invalid),
                "{w:x}"
            );
        }
        for w in [
            0xec05_5e00,
            0xed85_5f01,
            0xed85_4e01,
            0xee00_0d10,
            0xfe00_0e10,
        ] {
            if let Ok((i, _)) = decode(p, &raw(p, w), 0, State::default(), true) {
                assert_eq!(Op::of(&i), None);
            }
        }
    }
    assert_eq!(
        decode(THUMB, &[0x9f, 0xec, 8, 0x5e], 0, State::default(), true),
        Err(Error::Invalid)
    );
    assert!(Mcr.code(THUMB.with_options(M_PROFILE)).is_none());
    assert!(Mcr.code(A64).is_none());
}

#[cfg(feature = "encode")]
#[test]
fn literal_relocation_and_invalid_edits_are_transactional() {
    let (mut i, _) = decode(
        THUMB,
        &[0x9f, 0xed, 2, 0x5e],
        0x1002,
        State::default(),
        true,
    )
    .unwrap();
    let Mem(m) = i.operands[2] else { panic!() };
    assert_eq!(m.target, Some(0x100c));
    let mut out = [0; 4];
    encode(&i, 0x1012, &mut out).unwrap();
    assert_eq!(out, [0x1f, 0xed, 2, 0x5e]);
    assert_eq!(encode(&i, 0x2000, &mut out), Err(Error::Range));
    i.operands[0] = Index(15);
    assert_eq!(encode(&i, i.ip, &mut out), Err(Error::Operand));
    let i = sample(A32, &[8, 0x5e, 0x9f, 0xec]);
    assert_eq!(encode(&i, 4, &mut out), Err(Error::Context));
    assert_eq!(out, [0x1f, 0xed, 2, 0x5e]);
    let mut i = sample(A32, &[0xd5, 0x3e, 0x44, 0xee]);
    i.operands[3] = Index(256);
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
}

#[cfg(all(feature = "asm", feature = "format"))]
#[test]
#[ignore = "uses llvm-mc for A32/T32 CP14 and CP15 transfers"]
fn llvm_system_transfers() {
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
            .args(["--triple", triple, "--show-encoding"])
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
