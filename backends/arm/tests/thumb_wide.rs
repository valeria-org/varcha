//! The fields and constraints below come from DDI0553B.v C2.3.3,
//! C2.3.5–6 and C2.3.8–10. No expected word is built using the encoder.
#![cfg(all(feature = "format", feature = "asm"))]
use std::collections::BTreeSet;
use varcha_arm::{
    thumb_shift::{Args, Op},
    *,
};
use varcha_core::{
    Error, Instruction,
    Operand::{Imm, Reg},
    Profile, State,
};

fn profile(big: bool) -> Profile {
    THUMB
        .with_options(M_PROFILE | DSP | if big { BIG_ENDIAN } else { 0 })
        .with_extensions_1(mve::MAIN)
}
fn bytes(w: u32, big: bool) -> [u8; 4] {
    if big {
        w.to_be_bytes()
    } else {
        w.rotate_left(16).to_le_bytes()
    }
}
fn read(p: Profile, raw: &[u8]) -> varcha_core::Result<Instruction<'_>> {
    decode(p, raw, 0x1002, State::default(), true).map(|p| p.0)
}
fn text(i: &Instruction<'_>) -> String {
    let mut s = String::new();
    format(i, Default::default(), &mut s).unwrap();
    s
}
fn build(i: &Instruction<'_>) -> Instruction<'static> {
    let p = i.profile;
    let s = predicate_state(i);
    let args = i.operands();
    let result = if let Some(op) = Op::of(i) {
        thumb_shift::assemble(p, i.ip, s, op, args)
    } else if let Some(op) = thumb_imm::Op::of(i) {
        thumb_imm::assemble(p, i.ip, s, op, args)
    } else {
        media::Op::of(i)
            .unwrap()
            .from_operands(p, i.ip, 14, s, args)
    };
    result.unwrap_or_else(|e| panic!("{i:?} {e:?}"))
}
fn verify(i: &Instruction<'_>, raw: &[u8]) {
    assert!(i.available);
    let j = build(i);
    assert_eq!(i.effects, j.effects);
    assert_eq!(i.operands, j.operands);
    assert_eq!(i.modifiers, j.modifiers);
    assert!(j.bytes.is_empty());
    let mut buf = [0; 4];
    assert_eq!(encode(i, i.ip, &mut buf), Ok(4));
    assert_eq!(buf, raw);
    let movable = condition(i).is_none() && thumb_imm::Op::of(i) != Some(thumb_imm::Op::Adr);
    let ip = if movable { 0x4000 } else { i.ip };
    assert_eq!(encode(&j, ip, &mut buf), Ok(4));
    assert_eq!(buf, raw);
}

const EDGE: [u32; 5] = [0, 12, 13, 14, 15];
fn g(x: u32) -> bool {
    x != 13 && x != 15
}
fn shifted_word(op: u32, d: u32, n: u32, m: u32, shift: u32) -> u32 {
    0xea00_0000 | op << 20 | n << 16 | d << 8 | m | (shift & 112) << 8 | (shift & 15) << 4
}

// DDI0553B.v MOV T3, ADD/SUB (SP plus/minus register) T3/T1,
// and the R15 compare/test aliases. The wide MVE shifts use other selectors.
fn defined(op: u32, d: u32, n: u32, m: u32, shift: u32) -> bool {
    if n == 15 && op == 4 && shift == 0 {
        return d != 15 && m != 15 && (d != 13 || m != 13);
    }
    if !g(m) {
        return false;
    }
    if d == 15 {
        return match op {
            1 | 9 => g(n),
            17 | 27 => n != 15,
            _ => false,
        };
    }
    if n == 15 {
        return matches!(op, 4..=7) && g(d);
    }
    if n == 13 {
        return matches!(op, 16 | 17 | 26 | 27) && (g(d) || matches!(shift, 0 | 4 | 8 | 12));
    }
    g(d)
}
fn shifts(op: u32) -> bool {
    matches!(op >> 1, 0..=4 | 8 | 10 | 11 | 13 | 14)
}

#[test]
fn every_shift_and_edge_register_combination() {
    let p = profile(false);
    let mut count = 0;
    for op in (0..32).filter(|&x| shifts(x)) {
        for d in EDGE {
            for n in EDGE {
                for m in EDGE {
                    for s in 0..128 {
                        let word = shifted_word(op, d, n, m, s);
                        let raw = bytes(word, false);
                        let result = read(p, &raw);
                        if !defined(op, d, n, m, s) {
                            // v8.1-M allocates some formerly constrained encodings to
                            // the separate wide shifts. Never accept as this family.
                            if op == 5 && matches!(m, 13 | 15) {
                                assert!(
                                    !result.as_ref().is_ok_and(|i| Op::of(i).is_some()),
                                    "{word:08x}"
                                );
                                assert!(read(THUMB.with_options(M_PROFILE), &raw).is_err());
                            } else {
                                assert!(result.is_err(), "{word:08x} {result:?}");
                            }
                            continue;
                        }
                        let i = result.unwrap_or_else(|e| panic!("{word:08x} {e:?}"));
                        assert!(Op::of(&i).is_some());
                        assert_eq!(
                            i.effects.read,
                            if matches!(op, 20..=23) || s == 3 {
                                CF
                            } else {
                                0
                            }
                        );
                        assert_eq!(
                            i.effects.written,
                            match (op & 1, op >= 16, s) {
                                (0, _, _) => 0,
                                (1, true, _) => NZCV,
                                (_, false, 0) => NF | ZF,
                                _ => NF | ZF | CF,
                            }
                        );
                        assert_eq!(
                            (i.effects.reads, i.effects.writes),
                            if d == 15 {
                                (3, 0)
                            } else if n == 15 {
                                (2, 1)
                            } else {
                                (6, 1)
                            }
                        );
                        verify(&i, &raw);
                        count += 1;
                    }
                }
            }
        }
    }
    assert_eq!(count, 83_766);
}

#[test]
fn checked_sp_edits_and_it() {
    let p = profile(false);
    let state = State { a: 8, b: 0 };
    let args = Args {
        rd: Some(13),
        rn: Some(13),
        rm: 10,
        shift: Shift32::Lsl,
        amount: 3,
    };
    let mut inst = Op::Adds.build(p, 0x1002, state, args).unwrap();
    assert_eq!(text(&inst), "addseq.w sp, sp, r10, lsl #3");
    assert_eq!(inst.effects.read, ZF);
    assert_eq!(inst.effects.written, NZCV);
    let (it, next) = decode(p, &[8, 0xbf], 0x1000, State::default(), true).unwrap();
    assert_eq!(next, state);
    let mut buf = [0; 6];
    assert_eq!(encode(&inst, 0x4002, &mut buf), Err(Error::Context));
    assert_eq!(encode_group(&[it, inst], 0x4000, &mut buf), Ok(6));
    assert_eq!(buf, [8, 0xbf, 0x1d, 0xeb, 0xca, 0x0d]);
    let (i, end) = decode(p, &buf[2..], 0x4002, next, true).unwrap();
    assert_eq!(end, State::default());
    verify(&i, &buf[2..]);
    for (n, arg) in [
        (0, Reg(15)),
        (1, Reg(2)),
        (2, Reg(13)),
        (2, Reg(16)),
        (3, Imm(1)),
        (4, Imm(4)),
        (4, Reg(1)),
        (4, Imm(u64::MAX)),
    ] {
        let mut bad = inst;
        bad.operands[n] = arg;
        let mut out = [0xcc; 4];
        assert!(encode(&bad, bad.ip, &mut out).is_err());
        assert_eq!(out, [0xcc; 4]);
        assert!(thumb_shift::assemble(p, inst.ip, state, Op::Adds, bad.operands()).is_err());
    }
    inst.operands[4] = Imm(1);
    assert_eq!(encode(&inst, inst.ip, &mut buf), Ok(4));
    assert_eq!(buf[..4], [0x1d, 0xeb, 0x4a, 0x0d]);
    for (op, shift, amount, mnemonic) in [
        (Op::Mov, Shift32::Lsl, 31, "lsl.w r0, r10, #31"),
        (Op::Movs, Shift32::Lsr, 32, "lsrs.w r0, r10, #32"),
        (Op::Movs, Shift32::Asr, 32, "asrs.w r0, r10, #32"),
        (Op::Mov, Shift32::Ror, 0, "rrx r0, r10"),
        (Op::Movs, Shift32::Ror, 0, "rrxs r0, r10"),
    ] {
        let i = op
            .build(
                p,
                0,
                State::default(),
                Args {
                    rn: None,
                    rd: Some(0),
                    shift,
                    amount,
                    ..args
                },
            )
            .unwrap();
        assert_eq!(text(&i), mnemonic);
    }
    assert!(Op::Mov.build(p, 0, state, args).is_err());
    assert!(Op::Adds.build(A32, 0, state, args).is_err());
    let raw = bytes(0xea01_0d02, false);
    assert!(read(THUMB, &raw).is_ok());
    assert_eq!(read(p, &raw), Err(Error::Invalid));
    assert_eq!(read(p, &raw[..2]), Err(Error::Truncated));
}

// Field partitions, using names from C2.3.8–10. Keep the expected selector
// logic independent of Varcha's mnemonic and operand tables.
fn register(op: u32, sub: u32, n: u32, d: u32, m: u32) -> Option<bool> {
    if !g(d) || !g(m) {
        return None;
    }
    match (op, sub) {
        (0..=7, 0) if g(n) => Some(false),
        (0..=5, 8..=11) if n != 13 => Some(n != 15 || matches!(op, 2 | 3)),
        (8..=10 | 12..=14, 0..=2 | 4..=6) if g(n) => Some(true),
        (8, 8..=11) | (10, 8) if g(n) => Some(true),
        (9, 8..=11) | (11, 8) if n == m => Some(false),
        _ => None,
    }
}
fn product(op: u32, sub: u32, a: u32, n: u32, d: u32, m: u32) -> Option<bool> {
    if !g(n) || !g(d) || !g(m) {
        return None;
    }
    match (op, sub) {
        (0, 0) if a != 13 => Some(false),
        (0, 1) if g(a) => Some(false),
        (1, 0..=3) | (2..=5, 0 | 1) | (7, 0) if a != 13 => Some(true),
        (6, 0 | 1) if g(a) => Some(true),
        (8 | 10 | 12 | 14, 0) if g(a) && a != d => Some(false),
        (9 | 11, 15) if a == 15 => Some(false),
        (12, 8..=13) | (13, 12 | 13) | (14, 6) if g(a) && a != d => Some(true),
        _ => None,
    }
}

fn check_media(w: u32, dsp: Option<bool>) -> bool {
    let p = profile(false);
    let raw = bytes(w, false);
    let decoded = read(p, &raw);
    let Some(required) = dsp else {
        assert!(
            !decoded.as_ref().is_ok_and(|i| media::Op::of(i).is_some()),
            "{w:08x} {decoded:?}"
        );
        return false;
    };
    let i = decoded.unwrap_or_else(|e| panic!("{w:08x} {e:?}"));
    let op = media::Op::of(&i).unwrap();
    assert_eq!(op.requires_dsp(), required, "{w:08x} {op:?}");
    let x = w >> 20 & 15;
    let y = w >> 4 & 15;
    let a = w >> 12 & 15;
    let ee = i.effects;
    use media::{GE, Q};
    let (reads, writes, flags_in, flags_out) = match w >> 24 {
        0xfa => match (x, y) {
            (1 | 3 | 5 | 7, 0) => (6, 1, CF, NF | ZF | CF),
            (0..=5, 8..=11) if w >> 16 & 15 == 15 => (2, 1, 0, 0),
            (9, 8..=11) | (11, 8) => (2, 1, 0, 0),
            (8..=14, 0 | 4) => (6, 1, 0, GE),
            (8, 8..=11) => (6, 1, Q, Q),
            (10, 8) => (6, 1, GE, 0),
            _ => (6, 1, 0, 0),
        },
        0xfb => match x {
            8 | 10 => (12, 3, 0, 0),
            12..=14 => (15, 3, 0, 0),
            2 if a == 15 => (6, 1, Q, Q),
            _ if a == 15 => (6, 1, 0, 0),
            1..=4 => (14, 1, Q, Q),
            _ => (14, 1, 0, 0),
        },
        0xf3 => match x {
            4 | 12 => (2, 1, 0, 0),
            6 if w >> 16 & 15 == 15 => (1, 1, 0, 0),
            6 => (3, 1, 0, 0),
            _ => (4, 1, Q, Q),
        },
        0xea => (6, 1, 0, 0),
        _ => unreachable!(),
    };
    assert_eq!(
        (ee.reads, ee.writes, ee.read, ee.written),
        (reads, writes, flags_in, flags_out),
        "{w:08x} {op:?}"
    );
    let base = p.with_options(M_PROFILE);
    let j = read(base, &raw).unwrap();
    assert_eq!(j.available, !required);
    if required {
        assert_eq!(encode(&j, j.ip, &mut [0; 4]), Err(Error::Unsupported));
        assert_eq!(
            op.from_operands(base, i.ip, 14, State::default(), i.operands()),
            Err(Error::Unsupported)
        );
        assert!(
            read(p.with_options(M_PROFILE | MVE), &raw)
                .unwrap()
                .available
        );
    }
    verify(&i, &raw);
    true
}

#[test]
fn register_and_product_partitions() {
    let mut counts = [0usize; 2];
    for x in 0..256 {
        let (op, sub) = (x >> 4, x & 15);
        for n in EDGE {
            for d in EDGE {
                for m in EDGE {
                    let bits = op << 20 | n << 16 | d << 8 | sub << 4 | m;
                    counts[0] +=
                        usize::from(check_media(0xfa00_f000 | bits, register(op, sub, n, d, m)));
                    for a in EDGE {
                        counts[1] += usize::from(check_media(
                            0xfb00_0000 | bits | a << 12,
                            product(op, sub, a, n, d, m),
                        ));
                    }
                }
            }
        }
    }
    assert_eq!(counts, [2232, 2511]);
}

// Construct numerical probes from the DDI partitions themselves. Use every
// shift encoding. The immediate probes include all true data-processing
// aliases, with ADR +/- offsets sharing a normalized Varcha key.
fn probes() -> Vec<u32> {
    let mut cases = Vec::new();
    for op in (0..32).filter(|&x| shifts(x)) {
        for (d, n) in [(8, 7), (15, 7), (8, 15)] {
            if !defined(op, d, n, 6, 0) {
                continue;
            }
            for s in 0..128 {
                cases.push(shifted_word(op, d, n, 6, s));
            }
            for bits in [1, 0x1af, 0x2af, 0x3af, 0x400, 0x800, 0xfff] {
                cases.push(
                    0xf000_0000
                        | op << 20
                        | n << 16
                        | d << 8
                        | (bits & 0x800) << 15
                        | (bits & 0x700) << 4
                        | (bits & 255),
                );
            }
        }
    }
    for op in [16, 17, 26, 27] {
        for (d, s) in [(13, 12), (8, 3), (8, 126), (8, 127)] {
            cases.push(shifted_word(op, d, 13, 6, s));
        }
    }
    cases.extend([0xea4f_080d, 0xea4f_0d06]);
    for op in [0xf200_0000, 0xf2a0_0000] {
        cases.push(op | 0x7_0000 | 0x1810);
        cases.push(op | 0xf_0000 | 0x1810);
    }
    cases.extend([0xf64f_78ff, 0xf6cf_78ff]);
    for x in 0..256 {
        let (op, sub) = (x >> 4, x & 15);
        let n = if matches!((op, sub), (9, 8..=11) | (11, 8)) {
            6
        } else {
            7
        };
        for r in [n, 15] {
            if register(op, sub, r, 8, 6).is_some() {
                cases.push(0xfa00_f806 | op << 20 | sub << 4 | r << 16);
            }
        }
        for a in [5, 15] {
            if product(op, sub, a, 7, 8, 6).is_some() {
                cases.push(0xfb07_0806 | op << 20 | sub << 4 | a << 12);
            }
        }
    }
    // Pack with LSL or ASR, saturate, saturate halves, extract and insert.
    cases.extend([
        0xeac7_18c6,
        0xeac7_1826,
        0xf307_181d,
        0xf327_181d,
        0xf387_181d,
        0xf3a7_181d,
        0xf327_080f,
        0xf3a7_080f,
        0xf347_181b,
        0xf3c7_181b,
        0xf36f_181f,
        0xf367_181f,
    ]);
    cases
}

#[test]
fn catalog_inventory() {
    let mut counts = [0usize; 3];
    let mut dsp = 0;
    for big in [false, true] {
        let p = profile(big);
        let mut keys = BTreeSet::new();
        for w in probes() {
            let raw = bytes(w, big);
            let i = read(p, &raw).unwrap_or_else(|e| panic!("{w:08x} {e:?}"));
            verify(&i, &raw);
            assert!(!text(&i).is_empty());
            if !big && keys.insert(i.code) {
                if Op::of(&i).is_some() {
                    counts[0] += 1;
                } else if thumb_imm::Op::of(&i).is_some() {
                    counts[1] += 1;
                } else {
                    counts[2] += 1;
                    dsp += usize::from(media::Op::of(&i).unwrap().requires_dsp());
                }
            }
        }
    }
    assert_eq!(probes().len(), 3964);
    assert_eq!(counts, [28, 33, 122]);
    assert_eq!(dsp, 90);
}

fn llvm(triple: &str, mode: &str, source: String) -> String {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let mut child = Command::new("llvm-mc")
        .args(["-triple", triple, "-mattr=+dsp", mode])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || input.write_all(source.as_bytes()));
    let result = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(
        result.status.success() && result.stderr.is_empty(),
        "{triple} {}",
        String::from_utf8_lossy(&result.stderr[..result.stderr.len().min(1024)])
    );
    String::from_utf8(result.stdout).unwrap()
}

#[test]
#[ignore = "uses llvm-mc for independent Thumb v8.1-M disassembly and assembly"]
fn llvm_wide_integer_assembly() {
    for big in [false, true] {
        let p = profile(big);
        let triple = if big {
            "thumbebv8.1m.main-none-eabi"
        } else {
            "thumbv8.1m.main-none-eabi"
        };
        let mut source = String::from(".syntax unified\n.thumb\n");
        let mut want = Vec::new();
        for w in probes() {
            let raw = bytes(w, big);
            let i = read(p, &raw).unwrap();
            let line = if let Some(thumb_imm::Op::Adr) = thumb_imm::Op::of(&i) {
                // LLVM consumes PC-relative offsets, unlike Varcha's absolute target.
                let varcha_core::Operand::Target(target) = i.operands[1] else {
                    unreachable!()
                };
                format!("adr.w r8, #{}", target as i64 - 0x1004)
            } else {
                text(&i)
            };
            source.push_str(&line);
            source.push('\n');
            want.push((raw, line));
        }
        let out = llvm(triple, "--show-encoding", source);
        let mut actual = out
            .lines()
            .filter_map(|s| s.split_once("encoding: ["))
            .map(|(_, tail)| tail.split_once(']').unwrap().0);
        if !big {
            let mut input = String::new();
            for (raw, _) in &want {
                input.push_str(&raw.map(|b| format!("0x{b:02x}")).join(" "));
                input.push('\n');
            }
            let listing = llvm(triple, "--disassemble", input);
            let mut actual = listing
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('.'));
            for (raw, line) in &want {
                let found = actual.next().unwrap();
                assert!(
                    found.split_whitespace().eq(line.split_whitespace()),
                    "{raw:02x?} LLVM {found} Varcha {line}"
                );
            }
            assert!(actual.next().is_none());
        }
        for (raw, line) in want {
            let expected = raw.map(|b| format!("0x{b:02x}")).join(",");
            assert_eq!(actual.next(), Some(expected.as_str()), "{triple} {line}");
        }
        assert_eq!(actual.next(), None);
    }
}

#[test]
fn immediate_boundaries() {
    let mut accepted = [0usize; 3];
    let p = profile(false);
    for d in EDGE {
        for n in EDGE {
            let regs = d << 8 | n << 16;
            // Modified immediates use the same test and move aliases as
            // the shifted-register family, except that MOV disallows SP.
            for op in (0..32).filter(|&x| shifts(x)) {
                let w = 0xf000_0001 | op << 20 | regs;
                let b = bytes(w, false);
                let result = read(p, &b);
                let valid = defined(op, d, n, 0, 4);
                assert_eq!(result.is_ok(), valid, "{w:08x}");
                if valid {
                    verify(&result.unwrap(), &b);
                    accepted[0] += 1;
                }
            }
            // ADDW/SUBW, ADR and MOVW/T. In MOVW/T the n field belongs to imm16.
            for key in [0xf200_0001, 0xf2a0_0001, 0xf240_0001, 0xf2c0_0001] {
                let w = key | regs;
                let b = bytes(w, false);
                let result = read(p, &b);
                let valid = g(d) || d == 13 && n == 13 && key & 0x0040_0000 == 0;
                assert_eq!(result.is_ok(), valid, "{w:08x}");
                if valid {
                    verify(&result.unwrap(), &b);
                    accepted[0] += 1;
                }
            }
            for amount in 0..32 {
                let bits = regs | (amount & 28) << 10 | (amount & 3) << 6;
                for m in EDGE {
                    for side in [0, 32] {
                        let valid = g(d) && g(n) && g(m);
                        let word = 0xeac0_0000 | bits | m | side;
                        accepted[1] += usize::from(check_media(word, valid.then_some(true)));
                    }
                }
                for v in 0..32 {
                    let field = bits | v;
                    for k in [0xf300_0000, 0xf320_0000, 0xf380_0000, 0xf3a0_0000] {
                        let halves = k & 0x0020_0000 != 0 && amount == 0;
                        let valid = g(d) && g(n) && (!halves || v < 16);
                        accepted[2] += usize::from(check_media(k | field, valid.then_some(halves)));
                    }
                    for k in [0xf340_0000, 0xf360_0000, 0xf3c0_0000] {
                        let valid = g(d)
                            && if k == 0xf360_0000 {
                                n != 13 && v >= amount
                            } else {
                                g(n) && v + amount < 32
                            };
                        accepted[2] += usize::from(check_media(k | field, valid.then_some(false)));
                    }
                }
            }
        }
    }
    assert_eq!(accepted, [284, 1728, 52_416]);
}
