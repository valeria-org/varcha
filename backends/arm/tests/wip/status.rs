//! AArch32 status transfers and Mainline special-register accesses.
use varcha_arm::{
    status::{self, Action::*, Op, Register::*},
    *,
};
use varcha_core::{
    Error, Instruction,
    Operand::{Imm, Reg},
    Profile, State,
};

const MAIN: Profile = THUMB.with_options(M_PROFILE);
const DSP_MAIN: Profile = THUMB.with_options(M_PROFILE | DSP);
const FULL_MAIN: Profile =
    DSP_MAIN.with_extensions_1(mve::MAIN | status::SECURITY | status::PACBTI);
const ALL: u32 = NZCV | media::Q | media::GE;
const NE: State = State { a: 0x18, b: 0 };

fn raw(p: Profile, w: u32) -> [u8; 4] {
    if p.options & BIG_ENDIAN != 0 {
        w.to_be_bytes()
    } else if p.mode == 16 {
        w.rotate_left(16).to_le_bytes()
    } else {
        w.to_le_bytes()
    }
}

fn sample(p: Profile, b: &[u8]) -> Instruction<'_> {
    let (i, _) = decode(p, b, 0, State::default(), true).unwrap();
    let op = Op::of(&i).unwrap();
    assert_eq!(i.mnemonic, op.mnemonic());
    assert_eq!(i.operands().len(), 2);
    assert_eq!(i.operands[usize::from(op.action() == Read)], Reg(op.id()));
    assert_eq!(i.code, op.code(p).unwrap());
    assert!(i.available);
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 4];
        assert_eq!(encode(&i, 0x100, &mut out), Ok(4));
        assert_eq!(out, b);
    }
    i
}

#[test]
fn independent_aarchmrs_witnesses() {
    // Architecture Machine Readable Specification 2026-03_rel build 751.
    // These are the nine examples used by tools/check_aarchmrs.py.
    for (p, w, action, reg, mask, name) in [
        (A32, 0xe10f_0000, Read, Current, 0, "apsr"),
        (A32, 0xe102_0200, Read, Banked(2), 0, "r10_usr"),
        (A32, 0xe122_f000, Write, Current, 2, "cpsr_x"),
        (A32, 0xe122_f200, Write, Banked(2), 0, "r10_usr"),
        (A32, 0xe322_f420, Immediate, Current, 2, "cpsr_x"),
        (THUMB, 0xf382_8400, Write, Current, 4, "apsr_g"),
        (THUMB, 0xf382_8420, Write, Banked(4), 0, "r12_usr"),
        (THUMB, 0xf3ef_8400, Read, Current, 0, "apsr"),
        (THUMB, 0xf3e2_8420, Read, Banked(2), 0, "r10_usr"),
    ] {
        for p in [p, p.with_options(BIG_ENDIAN)] {
            let b = raw(p, w);
            let i = sample(p, &b);
            let op = Op::of(&i).unwrap();
            assert_eq!(op, Op::new(action, reg, mask).unwrap());
            assert_eq!(op.name(), name);
            if action == Immediate {
                assert_eq!(i.operands[1], Imm(0x20000000));
            }
        }
    }
}

#[test]
fn form_and_register_identity() {
    for (p, total) in [
        (A32, 128),
        (THUMB, 98),
        (MAIN, 90),
        (DSP_MAIN, 90),
        (A64, 0),
    ] {
        let mut keys = std::collections::BTreeSet::new();
        for op in status::forms(p) {
            let key = op.code(p).unwrap();
            assert!(keys.insert(key));
            assert_eq!(Op::from_code(p, key), Some(op));
            assert_eq!(Op::named(p, op.action(), op.name()), Some(op));
            let base = status::register_name(op.id(), false).unwrap();
            assert_eq!(Op::named(p, op.action(), base), Some(op));
        }
        assert_eq!(keys.len(), total);
    }
    assert!(Op::from_code(A32, 0xe10f_0000).is_none());
    assert!(Op::from_code(THUMB, 0xf3ef_8100).is_none());
    assert!(Op::named(MAIN, Read, "sp_usr").is_none());
    assert_eq!(Op::named(A32, Read, "CPSR").unwrap().id(), 736);
    assert_eq!(Op::named(THUMB, Write, "APSR_NZCVQ").unwrap().mask(), 8);
    assert!(Op::new(Write, Current, 0).is_err());
    assert!(Op::new(Immediate, Banked(0), 0).is_err());
    assert!(Op::new(Write, Mainline(5), 1).is_err());
    assert!(Op::new(Write, Mainline(20), 3).is_err());
    assert!(Op::new(Read, Banked(47), 0).is_err());
    for id in 0..=u16::MAX {
        if let Some(name) = status::register_name(id, false) {
            assert!(!name.is_empty());
        }
    }
}

#[test]
fn selectors_and_masks() {
    // Six-bit combined selector R:SYSm encodes 33 distinct banks.
    for n in 0u32..64 {
        let good = matches!(n,0..=6|8..=14|16..=23|28..=31|46|48|50|52|54|60|62);
        let a = ((n & 32) << 17) | ((n & 16) << 4) | ((n & 15) << 16);
        let t = ((n & 32) << 15) | (n & 16);
        for (p, w, kind) in [
            (A32, 0xe100_2200 | a, Read),
            (A32, 0xe120_f202 | a, Write),
            (THUMB, 0xf3e0_8220 | t | ((n & 15) << 16), Read),
            (THUMB, 0xf382_8020 | t | ((n & 15) << 8), Write),
        ] {
            let b = raw(p, w);
            if good {
                assert_eq!(
                    Op::of(&sample(p, &b)),
                    Some(Op::new(kind, Banked(n as u8), 0).unwrap())
                );
            } else {
                assert_eq!(
                    decode(p, &b, 0, State::default(), true),
                    Err(Error::Invalid)
                );
            }
        }
    }
    for n in 0..256 {
        let good = matches!(n,0..=3|5..=11|16..=20|32..=39|136..=139|144|145|147|148|152|160..=167);
        for mask in 0..=4 {
            let w = if mask == 4 {
                0xf3ef_8100
            } else {
                0xf381_8000 | (mask << 10)
            } | n;
            let b = raw(DSP_MAIN, w);
            let decoded = decode(DSP_MAIN, &b, 0, State::default(), true);
            let ok = good && (mask == 4 || mask == 2 || n <= 3 && matches!(mask, 1 | 3));
            assert_eq!(decoded.is_ok(), ok, "{w:08x}");
            if ok {
                sample(FULL_MAIN, &b);
            }
        }
    }
}

#[test]
fn reject_forbidden_operands_and_profiles() {
    for (p, w) in [
        (A32, 0xe10f_f000),
        (A32, 0xe12c_f00f),
        (A32, 0xe120_f000),
        (A32, 0xe160_f000),
        (A32, 0xe360_f000),
        (A32, 0xe100_f200),
        (A32, 0xe120_f20f),
        (THUMB, 0xf3ef_8f00),
        (THUMB, 0xf38f_8400),
        (THUMB, 0xf380_8000),
        (THUMB, 0xf38f_8420),
        (THUMB, 0xf3e0_8f20),
        (MAIN, 0xf3ef_8d00),
        (MAIN, 0xf38d_8800),
        (MAIN, 0xf380_8000),
        (MAIN, 0xf380_8c14),
    ] {
        assert_eq!(
            decode(p, &raw(p, w), 0, State::default(), true),
            Err(Error::Invalid),
            "{w:08x}"
        );
    }
    for w in [0xf3ef_8020, 0xf3ef_8088, 0xf380_8891] {
        let data = raw(MAIN, w);
        let i = decode(MAIN, &data, 0, State::default(), true).unwrap().0;
        assert!(!i.available);
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut [0; 4]), Err(Error::Profile));
    }
    // A32 high condition nibble 15 and the hint page are not PSR forms.
    for w in [0xf10f_0000, 0xf12f_f000, 0xe320_f000, 0xe320_f001] {
        if let Ok((i, _)) = decode(A32, &raw(A32, w), 0, State::default(), true) {
            assert!(Op::of(&i).is_none());
        }
    }
    // Unlike M-profile, Armv8-A permits R13.
    sample(THUMB, &raw(THUMB, 0xf3ef_8d00));
    sample(A32, &raw(A32, 0xe128_f00d));
    let b = raw(MAIN, 0xf381_8400);
    let i = decode(MAIN, &b, 0, State::default(), true).unwrap().0;
    assert!(!i.available);
    assert!(Op::of(&i).unwrap().requires_dsp());
    #[cfg(feature = "encode")]
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
    for opt in [DSP, MVE] {
        sample(THUMB.with_options(M_PROFILE | opt), &b);
    }
}

#[test]
fn status_effects_and_predication() {
    for (p, w, read, written, reads, writes) in [
        (A32, 0xe10f_0000, ALL, 0, 2, 1),
        (A32, 0x114f_0000, ZF, 0, 2, 1),
        (A32, 0x1128_f000, ZF, NZCV | media::Q, 2, 1),
        (A32, 0xe16f_f000, 0, 0, 2, 1),
        (THUMB, 0xf38d_8f00, 0, ALL, 2, 1),
        (THUMB, 0xf382_8400, 0, media::GE, 2, 1),
        (THUMB, 0xf3fe_8030, 0, 0, 2, 1),
        (MAIN, 0xf3ef_8000, NZCV | media::Q, 0, 2, 1),
        (DSP_MAIN, 0xf3ef_8003, ALL, 0, 2, 1),
        (DSP_MAIN, 0xf381_8c03, 0, ALL, 2, 1),
        (MAIN, 0xf3ef_8006, 0, 0, 0, 1),
        (MAIN, 0xf381_8805, 0, 0, 0, 0),
        (MAIN, 0xf381_8812, 0, 0, 3, 1),
    ] {
        let b = raw(p, w);
        let i = sample(p, &b);
        let e = i.effects;
        assert_eq!(
            (e.read, e.written, e.reads, e.writes),
            (read, written, reads, writes),
            "{w:08x}"
        );
        assert_eq!(e.set | e.cleared | e.undefined, 0);
    }
    let b = raw(THUMB, 0xf381_8c00);
    let (i, s) = decode(THUMB, &b, 0, NE, true).unwrap();
    assert_eq!(s, State::default());
    assert_eq!(i.effects.read, ZF);
    assert_eq!(i.effects.written, ALL);
    assert_eq!(condition(&i), Some(1));
    assert_eq!(predicate_state(&i), NE);
    assert_eq!(check_move(&i), Err(Error::Context));
    #[cfg(feature = "format")]
    {
        let mut t = String::new();
        format(&i, Default::default(), &mut t).unwrap();
        assert_eq!(t, "msrne apsr_nzcvqg, r1");
    }
}

#[cfg(feature = "format")]
#[test]
fn psr_aliases_and_semantic_registers() {
    use varcha_core::printing::{Options, Part, Printer, Role};
    for (w, alias, canonical) in [
        (0xe10f_1000, "mrs r1, apsr", "mrs r1, cpsr"),
        (0xe128_f001, "msr apsr_nzcvq, r1", "msr cpsr_f, r1"),
        (0xe124_f001, "msr apsr_g, r1", "msr cpsr_s, r1"),
        (0xe12c_f001, "msr apsr_nzcvqg, r1", "msr cpsr_fs, r1"),
    ] {
        let b = raw(A32, w);
        let i = sample(A32, &b);
        for (no_aliases, expected) in [(true, canonical), (false, alias)] {
            let mut t = String::new();
            let mut regs = Vec::new();
            let mut observe = |p: Part| {
                if p.role == Role::Register {
                    regs.push(p.operand);
                }
            };
            let opts = Options {
                no_aliases,
                ..Default::default()
            };
            render(
                &i,
                &mut Printer::new(&mut t, opts, None, Some(&mut observe)),
            )
            .unwrap();
            assert_eq!(t, expected);
            assert_eq!(regs, [Some(0), Some(1)]);
        }
    }
}

#[test]
fn immediate_expansion_and_preservation() {
    for p in [A32, A32.with_options(BIG_ENDIAN)] {
        for n in 0u32..4096 {
            let b = raw(p, 0xe32c_f000 | n);
            let i = sample(p, &b);
            let v = (n & 255).rotate_right(2 * (n >> 8));
            assert_eq!(i.operands[1], Imm(v.into()));
            let f = i.effects;
            assert_eq!(f.set | f.cleared, ALL);
            assert_eq!(f.set & f.cleared, 0);
            assert_eq!(f.written | f.read | u32::from(f.reads), 0);
            assert_eq!(f.writes, 1);
            assert_eq!(
                (f.set & 15) << 28 | (f.set & 16) << 23 | (f.set & media::GE) << 11,
                v & 0xf80f_0000
            );
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn checked_construction_and_edits() {
    for p in [A32, THUMB, FULL_MAIN] {
        for p in [p, p.with_options(p.options | BIG_ENDIAN)] {
            let t = p.mode == 16;
            for op in status::forms(p) {
                for n in 0..=15 {
                    let val = if op.action() == Immediate {
                        Imm(0x80000000)
                    } else {
                        Reg(n)
                    };
                    let pred = if t { Condition32::Al } else { Condition32::Ne };
                    let state = if t { NE } else { State::default() };
                    let result = op.assemble(p, 0, pred, state, val);
                    if op.action() != Immediate
                        && (n == 15 || n == 13 && p.options & M_PROFILE != 0)
                    {
                        assert_eq!(result, Err(Error::Operand));
                        continue;
                    }
                    let mut i = result.unwrap();
                    assert_eq!(condition(&i), Some(1));
                    assert_eq!(predicate_state(&i), state);
                    let mut out = [0; 4];
                    assert_eq!(encode(&i, 0, &mut out), Ok(4));
                    let j = decode(p, &out, 0, state, true).unwrap().0;
                    assert_eq!(i.operands, j.operands);
                    assert_eq!(i.effects, j.effects);
                    assert_eq!(Op::of(&j), Some(op));
                    let slot = usize::from(op.action() == Read);
                    i.operands[slot] = Reg(1);
                    assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
                }
            }
        }
    }
    let op = Op::new(Write, Mainline(2), 1).unwrap();
    assert_eq!(
        op.assemble(MAIN, 0, Condition32::Al, NE, Reg(0)),
        Err(Error::Profile)
    );
    assert_eq!(
        op.assemble(DSP_MAIN, 0, Condition32::Ne, NE, Reg(0)),
        Err(Error::Context)
    );
    assert_eq!(
        op.assemble(THUMB, 0, Condition32::Al, NE, Reg(0)),
        Err(Error::Profile)
    );
    let b = raw(A32, 0xe32c_ff00);
    let mut i = sample(A32, &b);
    i.operands[1] = Imm(1);
    let mut out = [0; 4];
    encode(&i, 0, &mut out).unwrap();
    assert_eq!(out, raw(A32, 0xe32c_f001));
    for v in [0x1234_5678, 1 << 32] {
        i.operands[1] = Imm(v);
        assert_eq!(encode(&i, 0, &mut out), Err(Error::Range));
        assert_eq!(out, raw(A32, 0xe32c_f001));
    }
}

#[cfg(all(feature = "asm", feature = "format"))]
#[test]
#[ignore = "independent LLVM assembly of every named form and both endiannesses"]
fn llvm_status() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    for (base, triple) in [
        (A32, "armv8.9a"),
        (THUMB, "thumbv8.9a"),
        (FULL_MAIN, "thumbv8.1m.main"),
    ] {
        for be in [false, true] {
            let p = base.with_options(base.options | if be { BIG_ENDIAN } else { 0 });
            let triple = if be {
                triple.replacen('v', "ebv", 1)
            } else {
                triple.to_owned()
            };
            let mut source = String::from(".syntax unified\n");
            let mut expected = Vec::new();
            for op in status::forms(p) {
                for pred in [false, true] {
                    let cc = if pred && p.mode == 32 {
                        Condition32::Ne
                    } else {
                        Condition32::Al
                    };
                    let state = if pred && p.mode == 16 {
                        source.push_str("it ne\n");
                        NE
                    } else {
                        State::default()
                    };
                    let val = if op.action() == Immediate {
                        Imm(0x8000_0000)
                    } else {
                        Reg(7)
                    };
                    let i = op.assemble(p, 0, cc, state, val).unwrap();
                    format(&i, Default::default(), &mut source).unwrap();
                    source.push('\n');
                    let mut b = [0; 4];
                    encode(&i, 0, &mut b).unwrap();
                    expected.push((b, state, i));
                }
            }
            let mut cmd = Command::new("llvm-mc");
            cmd.args(["--show-encoding", "--triple", &triple]);
            if base == FULL_MAIN {
                cmd.arg("--mattr=+dsp,+8msecext,+pacbti");
            }
            let mut child = cmd
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut input = child.stdin.take().unwrap();
            let send = std::thread::spawn(move || input.write_all(source.as_bytes()));
            let result = child.wait_with_output().unwrap();
            send.join().unwrap().unwrap();
            assert!(
                result.status.success() && result.stderr.is_empty(),
                "{triple} {}",
                String::from_utf8_lossy(&result.stderr)
            );
            let text = String::from_utf8(result.stdout).unwrap();
            let actual: Vec<_> = text
                .lines()
                .filter_map(|line| {
                    let s = line.split_once("encoding: [")?.1.split_once(']')?.0;
                    let b: Vec<_> = s
                        .split(',')
                        .map(|x| u8::from_str_radix(x.trim().trim_start_matches("0x"), 16).unwrap())
                        .collect();
                    if b.len() == 2 {
                        return None;
                    }
                    Some(<[u8; 4]>::try_from(b).unwrap())
                })
                .collect();
            assert_eq!(expected.len(), actual.len());
            for (n, ((a, state, made), b)) in expected.iter().zip(actual).enumerate() {
                assert_eq!(a, &b, "{triple} row {n}");
                let (decoded, next) = decode(p, &b, 0, *state, true).unwrap();
                assert_eq!(next, State::default());
                assert_eq!(decoded.operands, made.operands);
                assert_eq!(decoded.code, made.code);
                assert_eq!(decoded.modifiers, made.modifiers);
                assert_eq!(decoded.mnemonic, made.mnemonic);
                assert_eq!(decoded.bytes.len(), 4);
            }
            eprintln!("{triple}: {} matches", expected.len());
        }
    }
}
