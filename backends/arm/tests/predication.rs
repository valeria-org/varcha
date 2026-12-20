//! Independent A1/T1 branch fields, ITAdvance and DDI 0553B.v VPT mask table.
#![cfg(all(feature = "asm", feature = "format"))]
use varcha_arm::{branch32::Op::*, predication::Kind, *};
use varcha_core::{
    Error, Flow, Instruction,
    Operand::{self, Imm, Reg, Target},
    Profile, State, Syntax,
};

const MAIN: Profile = THUMB.with_options(M_PROFILE).with_extensions_1(mve::MAIN);
const VECTOR: Profile = THUMB.with_options(M_PROFILE | MVE);
const CC: [&str; 15] = [
    "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al",
];
const FLAGS: [u32; 8] = [ZF, CF, NF, VF, CF | ZF, NF | VF, NF | VF | ZF, 0];
// Armv8.1-M DDI0553B.v p.191, order by encoding, not by length.
const VPT: [&str; 16] = [
    "", "tttt", "ttt", "ttte", "tt", "ttee", "tte", "ttet", "t", "teee", "tee", "teet", "te",
    "tett", "tet", "tete",
];
fn endian(p: Profile) -> [Profile; 2] {
    [p, p.with_options(p.options | BIG_ENDIAN)]
}
fn bytes(p: Profile, w: u32) -> [u8; 4] {
    if p.options & BIG_ENDIAN != 0 {
        w.to_be_bytes()
    } else if p.mode == 16 {
        w.rotate_left(16).to_le_bytes()
    } else {
        w.to_le_bytes()
    }
}
fn narrow(p: Profile, w: u16) -> [u8; 2] {
    if p.options & BIG_ENDIAN != 0 {
        w.to_be_bytes()
    } else {
        w.to_le_bytes()
    }
}
fn show(i: &Instruction<'_>) -> String {
    let mut text = String::new();
    format(i, Syntax::Default, &mut text).unwrap();
    text
}
fn checked(i: &Instruction<'_>) -> Vec<u8> {
    let mut out = [0; 4];
    let n = encode(i, i.ip, &mut out).unwrap();
    out[..n].to_vec()
}
fn branches(mut visit: impl FnMut(branch32::Op, u8, Operand<'static>, u32)) {
    for c in 0..15u8 {
        let cond = u32::from(c) << 28;
        visit(B, c, Target(28), cond | 0x0a00_0005);
        visit(Bl, c, Target(28), cond | 0x0b00_0005);
        for (op, word) in [(Bx, 0x012fff10), (Blx, 0x012fff30), (Bxj, 0x012fff20)] {
            for r in 0..16 {
                visit(op, c, Reg(r), cond | word | u32::from(r));
            }
        }
    }
    visit(BlxImmediate, 14, Target(28), 0xfa000005);
    visit(BlxImmediate, 14, Target(30), 0xfb000005);
}

#[test]
fn branch_registers_predicates_and_halfwords() {
    for p in [A32, A32_R].into_iter().flat_map(endian) {
        let mut totals = [0; 2];
        branches(|op, cc, arg, w| {
            let b = bytes(p, w);
            let built = op.assemble(p, 0, cc.try_into().unwrap(), State::default(), arg);
            let got = decode(p, &b, 0, State::default(), true);
            if arg == Reg(15) && op != Bx {
                assert_eq!(got.unwrap_err(), Error::Invalid);
                assert_eq!(built.unwrap_err(), Error::Operand);
                totals[1] += 1;
                return;
            }
            let (a, next) = got.unwrap();
            let (i, after) = built.unwrap_or_else(|e| panic!("{p:?} {w:08x} {e:?}"));
            assert_eq!((next, after), (State::default(), State::default()));
            assert_eq!(a.operands(), &[arg]);
            assert!(a.available);
            assert_eq!(branch32::Op::of(&a), Some(op));
            assert_eq!(condition(&a), (cc < 14).then_some(cc));
            assert_eq!(a.effects.read, FLAGS[cc as usize / 2]);
            assert_eq!(a.effects.reads, u8::from(matches!(arg, Reg(_))));
            assert_eq!(
                a.modifiers & LINK != 0,
                matches!(op, Bl | Blx | BlxImmediate)
            );
            assert_eq!(a.modifiers & INTERWORK != 0, !matches!(op, B | Bl));
            assert_eq!(
                a.flow,
                match (op, arg) {
                    (Bl | Blx | BlxImmediate, _) => Flow::Call,
                    (Bx, Reg(14)) => Flow::Return,
                    (Bx | Bxj, _) => Flow::Indirect,
                    _ if cc < 14 => Flow::Conditional,
                    _ => Flow::Branch,
                }
            );
            assert!(i.bytes.is_empty());
            assert_eq!(show(&i), show(&a));
            assert_eq!(checked(&i), b);
            assert_eq!(checked(&a), b);
            if arg == Reg(15) {
                assert_eq!(encode(&a, 4, &mut [0; 4]), Err(Error::Context));
            } else {
                let mut moved = [0; 4];
                encode(&a, 4, &mut moved).unwrap();
                let reread = decode(p, &moved, 4, State::default(), true).unwrap().0;
                assert_eq!(reread.operands(), &[arg]);
            }
            totals[0] += 1;
        });
        assert_eq!(totals, [722, 30]);
    }
}

fn slots(cc: u8, mask: u8) -> Vec<u8> {
    let mut conds = vec![cc];
    for bit in (mask.trailing_zeros() + 1..4).rev() {
        conds.push(cc & 14 | ((mask >> bit) & 1));
    }
    conds
}
fn it_letters(conds: &[u8]) -> String {
    conds[1..]
        .iter()
        .map(|&cc| if cc == conds[0] { 't' } else { 'e' })
        .collect()
}
#[test]
fn all_it_masks() {
    for p in [THUMB, THUMB_R, MAIN].into_iter().flat_map(endian) {
        let mut totals = [0; 2];
        let base = THUMB
            .with_options(p.options & BIG_ENDIAN | M_PROFILE)
            .with_extensions_1(thumb16::BASELINE);
        for c in 0..16u8 {
            for m in 1..16u8 {
                let field = (c << 4) | m;
                let head = narrow(p, 0xbf00 | u16::from(field));
                let got = decode(p, &head, 0, State::default(), true);
                assert_eq!(
                    decode(base, &head, 0, State::default(), true).unwrap_err(),
                    Error::Profile
                );
                if c == 15 || c == 14 && !matches!(m, 1 | 2 | 4 | 8) {
                    assert_eq!(got.unwrap_err(), Error::Invalid);
                    totals[1] += 1;
                    continue;
                }
                let (prefix, mut s) = got.unwrap();
                let (built, next) = predication::it(p, 0, c.try_into().unwrap(), m).unwrap();
                assert_eq!(checked(&built), head);
                assert_eq!(s, next);
                let seq = slots(c, m);
                let meta = predication::info(&prefix).unwrap();
                assert_eq!(
                    (meta.kind, meta.after, meta.slots_after, meta.condition),
                    (Kind::It, s, seq.len() as u8, Some(c))
                );
                assert_eq!(
                    show(&prefix),
                    format!("it{} {}", it_letters(&seq), CC[c as usize])
                );
                let mut group = vec![prefix];
                let op = narrow(p, 0x4608);
                for (k, &cc) in seq.iter().enumerate() {
                    assert_eq!(
                        s,
                        State {
                            a: u64::from(cc << 4 | ((m << k) & 15)),
                            b: 0
                        }
                    );
                    let (ins, after) = decode(p, &op, 2 + 2 * k as u64, s, true).unwrap();
                    let x = predication::info(&ins).unwrap();
                    assert_eq!(
                        (x.kind, x.before, x.after, x.condition, x.slots_after),
                        (Kind::Scalar, s, after, Some(cc), (seq.len() - k - 1) as u8)
                    );
                    assert_eq!(ins.effects.read, FLAGS[cc as usize / 2]);
                    assert_eq!(condition(&ins), Some(cc));
                    group.push(ins);
                    s = after;
                }
                assert_eq!(s, State::default());
                let mut buf = [0; 10];
                let len = encode_group(&group, 0x400, &mut buf).unwrap();
                assert_eq!(buf[..len], [head.to_vec(), op.repeat(seq.len())].concat());
                totals[0] += 1;
            }
        }
        assert_eq!(totals, [214, 26]);
    }
}
fn vpst_word(m: u8) -> u32 {
    0xfe310f4d | (u32::from(m & 8) << 19) | (u32::from(m & 7) << 13)
}
#[test]
fn all_vpst_masks() {
    for p in endian(VECTOR) {
        let data = bytes(p, 0xef220844);
        let unpredicated = decode(p, &data, 4, State::default(), true).unwrap().0;
        assert_eq!(mve::info(&unpredicated).unwrap().q_read, 6);
        let mut incoming = std::collections::BTreeSet::new();
        for (m, seq) in VPT.iter().enumerate().skip(1) {
            let head = bytes(p, vpst_word(m as u8));
            let (prefix, mut s) = decode(p, &head, 0, State::default(), true).unwrap();
            assert_eq!(s.b, m as u64);
            assert_eq!(show(&prefix), format!("vps{seq}"));
            let (made, next) = predication::vpst(p, 0, m as u8).unwrap();
            assert_eq!(checked(&made), head);
            assert_eq!(next, s);
            let meta = predication::info(&prefix).unwrap();
            assert_eq!(
                (meta.kind, meta.slots_after, meta.after),
                (Kind::Vpst, seq.len() as u8, s)
            );
            let mut group = vec![prefix];
            let seq = seq.as_bytes();
            for (k, &letter) in seq.iter().enumerate() {
                let mut src = unpredicated;
                src.ip = 4 + 4 * k as u64;
                incoming.insert(s.b);
                let (ins, after) = decode(p, &data, src.ip, s, true).unwrap();
                assert_eq!(predication::with_state(&src, s).unwrap(), (ins, after));
                assert_eq!(
                    predication::with_state(&ins, State::default()).unwrap().0,
                    src
                );
                let x = predication::info(&ins).unwrap();
                let inv = seq.get(k + 1).is_some_and(|&n| n != letter);
                assert_eq!(x.vector_then, Some(letter == b't'));
                assert_eq!(
                    (x.kind, x.before, x.after, x.invert_p0, x.slots_after),
                    (Kind::Vector, s, after, inv, (seq.len() - k - 1) as u8)
                );
                let f = mve::info(&ins).unwrap();
                assert_eq!(
                    (f.q_read, f.q_written, f.p0_read, f.p0_written),
                    (7, 1, true, inv)
                );
                group.push(ins);
                s = after;
            }
            assert_eq!(s, State::default());
            let mut out = [0; 20];
            let n = encode_group(&group, 0x100, &mut out).unwrap();
            assert_eq!(out[..n], [head.to_vec(), data.repeat(seq.len())].concat());
        }
        assert_eq!(incoming.len(), 22);
        for b in 1..=32 {
            assert_eq!(
                decode(p, &data, 4, State { a: 0, b }, true).is_ok(),
                incoming.contains(&b)
            );
        }
        assert_eq!(
            decode(p, &bytes(p, vpst_word(0)), 0, State::default(), true)
                .unwrap()
                .0
                .mnemonic,
            "vpnot"
        );
        assert!(predication::vpst(p, 0, 0).is_err());
    }
}

#[test]
fn branches_end_it_and_wrap() {
    for p in endian(THUMB) {
        let (prefix, last) = predication::it(p, 0xffff_fffe, Condition32::Ne, 8).unwrap();
        let (_, middle) = predication::it(p, 2, Condition32::Ne, 4).unwrap();
        let none = State::default();
        let al = Condition32::Al;
        for op in branch32::Op::THUMB_FORMS {
            let arg = if op == BxjThumb {
                Reg(3)
            } else {
                Target(0x100)
            };
            if op == BCondWide {
                let (i, _) = op.assemble(p, 0, Condition32::Ne, none, arg).unwrap();
                assert_eq!(i.flow, Flow::Conditional);
                assert!(predication::info(&i).is_none());
                assert_eq!(
                    op.assemble(p, 0, Condition32::Ne, last, arg),
                    Err(Error::Context)
                );
                continue;
            }
            let (branch, after) = op.assemble(p, 0, al, last, arg).unwrap();
            assert_eq!(after, none);
            assert_eq!(predication::info(&branch).unwrap().condition, Some(1));
            assert_eq!(op.assemble(p, 0, al, middle, arg), Err(Error::Context));
            let mut out = [0xcd; 6];
            let group = [prefix, branch];
            assert_eq!(encode_group(&group, 0x10, &mut []), Err(Error::Capacity(6)));
            assert_eq!(encode_group(&group, 0x10, &mut out), Ok(6));
            assert_eq!(
                decode(p, &out[2..], 0x12, last, true).unwrap().0.operands(),
                &[arg]
            );
            assert_eq!(encode_group(&group, 0xffff_fffe, &mut out), Ok(6));
            assert_eq!(out[2..], checked(&branch));
            assert_eq!(branch32::Op::of(&branch), Some(op));
        }
    }
    for p in endian(A32) {
        for (op, t) in [(B, 8), (BlxImmediate, 6)] {
            let (i, _) = op
                .assemble(p, 0xffff_fffc, Condition32::Al, State::default(), Target(t))
                .unwrap();
            assert_eq!(
                checked(&i),
                bytes(p, if op == B { 0xea000001 } else { 0xfb000000 })
            );
            assert!(
                op.assemble(p, 0, Condition32::Al, State::default(), Target(t + 1))
                    .is_err()
            );
        }
    }
}

#[test]
fn replacement_state_recomputes_flags_preserves_source_and_rejects_reordering() {
    let p = THUMB;
    let (head, next) = predication::it(p, 0, Condition32::Ne, 8).unwrap();
    let mov = decode(p, &[1, 32], 2, State::default(), true).unwrap().0;
    assert_eq!(mov.effects.written, NF | ZF);
    let (slot, after) = predication::with_state(&mov, next).unwrap();
    assert_eq!(after, State::default());
    assert_eq!(slot.bytes, mov.bytes);
    assert_eq!((slot.effects.read, slot.effects.written), (ZF, 0));
    assert_eq!(show(&slot), "movne r0, #1");
    assert_eq!(
        predication::with_state(&slot, State::default()).unwrap().0,
        mov
    );
    let mut out = [0xcd; 4];
    let mut stale = slot;
    stale.advance = 4;
    assert_eq!(
        encode_group(&[head, stale], 0x20, &mut out),
        Err(Error::Context)
    );
    stale.advance = 2;
    stale.bytes = &[1, 32, 1, 32];
    assert_eq!(
        encode_group(&[head, stale], 0x20, &mut out),
        Err(Error::Context)
    );
    let mut eq = head;
    eq.operands[0] = Imm(0);
    for group in [[head, mov], [eq, slot], [slot, head]] {
        assert_eq!(encode_group(&group, 0x20, &mut out), Err(Error::Context));
        assert_eq!(out, [0xcd; 4]);
    }
    let (new, _) = predication::with_state(&slot, predication::info(&eq).unwrap().after).unwrap();
    encode_group(&[eq, new], 0x20, &mut out).unwrap();
    assert_eq!(out, [8, 0xbf, 1, 32]);
    let (bkpt, _) = decode(p, &[0, 0xbe], 2, next, true).unwrap();
    assert_eq!(predication::info(&bkpt).unwrap().condition, None);
    for a in [0x10, 0xec, 0xf8, 256, u64::MAX] {
        assert_eq!(
            predication::with_state(&slot, State { a, b: 0 }),
            Err(Error::Context)
        );
    }
    assert_eq!(predication::with_state(&head, next), Err(Error::Context));
    let (aligned, next) = predication::it(p, 2, Condition32::Ne, 8).unwrap();
    let bx = decode(THUMB, &[0x78, 0x47], 4, next, true).unwrap().0;
    assert_eq!(
        encode_group(&[aligned, bx], 0x102, &mut out),
        Err(Error::Context)
    );
}

#[test]
fn disabled_vector_slot_still_advances_but_cannot_emit() {
    let p = VECTOR;
    let (head, next) = predication::vpst(p, 0, 8).unwrap();
    let (slot, end) = decode(p, &[2, 0xef, 0x44, 0x0d], 4, next, true).unwrap();
    assert_eq!(end, State::default());
    assert!(!slot.available);
    assert_eq!(predication::info(&slot).unwrap().kind, Kind::Vector);
    let mut buf = [0xcd; 8];
    assert!(encode_group(&[head, slot], 0x200, &mut buf).is_err());
    assert_eq!(buf, [0xcd; 8]);
    assert_eq!(decode(p, &[0, 0xbf], 4, next, true), Err(Error::Context));
}

fn llvm(triple: &str, src: &str, expected: Vec<Vec<u8>>) {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let bin = std::env::var_os("LLVM_MC_BIN")
        .map(std::path::PathBuf::from)
        .unwrap_or_default()
        .join("llvm-mc");
    let mut cmd = Command::new(bin);
    if triple.contains("main") {
        cmd.arg("--mattr=+mve");
    }
    let mut child = cmd
        .args(["--show-encoding", "--triple", triple])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let text = format!(".syntax unified\n{src}");
    let writer = std::thread::spawn(move || stdin.write_all(text.as_bytes()));
    let result = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
            .chars()
            .take(700)
            .collect::<String>()
    );
    let encoded = String::from_utf8(result.stdout).unwrap();
    let encodings = encoded
        .lines()
        .filter_map(|line| line.split_once("@ encoding: ["))
        .map(|(_, tail)| {
            tail.split_once(']')
                .unwrap()
                .0
                .split(',')
                .map(|s| u8::from_str_radix(&s[2..], 16).unwrap())
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    assert_eq!(encodings.len(), expected.len());
    for ((line, got), want) in src.lines().zip(encodings).zip(expected) {
        assert_eq!(got, want, "{triple} {line}");
    }
}

#[test]
#[ignore = "requires llvm-mc with Arm"]
fn llvm_predication() {
    for (order, big) in [("", 0), ("eb", BIG_ENDIAN)] {
        let p = A32.with_options(big);
        let mut src = String::new();
        let mut expected = Vec::new();
        branches(|op, cc, arg, _| {
            if arg == Reg(15) && op != Bx {
                return;
            }
            let i = op
                .assemble(p, 0, cc.try_into().unwrap(), State::default(), arg)
                .unwrap()
                .0;
            let text = show(&i);
            // MC branch operands are offsets from architectural PC.
            if let Target(to) = arg {
                src.push_str(&format!(
                    "{} #{}\n",
                    text.split_whitespace().next().unwrap(),
                    to - 8
                ));
            } else {
                src.push_str(&format!("{text}\n"));
            }
            expected.push(checked(&i));
        });
        assert_eq!(expected.len(), 722);
        llvm(&format!("arm{order}v8.9a"), &src, expected);
        let p = VECTOR.with_options(VECTOR.options | big);
        let mut src = String::new();
        let mut expected = Vec::new();
        for c in 0..15u8 {
            for mask in 1..16u8 {
                if c == 14 && mask.count_ones() != 1 {
                    continue;
                }
                let (head, mut state) = predication::it(p, 0, c.try_into().unwrap(), mask).unwrap();
                src.push_str(&format!("{}\n", show(&head)));
                expected.push(checked(&head));
                for cc in slots(c, mask) {
                    src.push_str(&format!("mov{} r0, r1\n", CC[cc as usize]));
                    let bytes = narrow(p, 0x4608);
                    let (i, next) = decode(p, &bytes, 2, state, true).unwrap();
                    expected.push(checked(&i));
                    state = next;
                }
            }
        }
        assert_eq!(expected.len(), 910);
        for (mask, seq) in VPT.iter().enumerate().skip(1) {
            let (head, mut state) = predication::vpst(p, 0, mask as u8).unwrap();
            src.push_str(&format!("{}\n", show(&head)));
            expected.push(checked(&head));
            for _ in seq.chars() {
                let b = bytes(p, 0xef220844);
                let (i, next) = decode(p, &b, 4, state, true).unwrap();
                src.push_str(&format!("{}\n", show(&i)));
                expected.push(checked(&i));
                state = next;
            }
        }
        assert_eq!(expected.len(), 974);
        llvm(&format!("thumb{order}v8.1m.main-none-eabi"), &src, expected);
    }
}
