//! Manual-derived selectors and operand ranges from Arm DDI0553B.v C2.4.
//! The optional second check compares the entire legal set to LLVM MC.
#![cfg(all(feature = "asm", feature = "format"))]
use std::collections::BTreeSet;
use std::io::Write;
use std::process::{Command, Stdio};
use varcha_arm::*;
use varcha_core::{
    Error,
    Operand::{Imm, Reg},
    Profile, State, Syntax,
};

const INT: Profile = THUMB.with_options(M_PROFILE | MVE);
const FULL: Profile = THUMB
    .with_options(M_PROFILE | MVE | M_FP | FP16)
    .with_extensions_hi(mve::FLOAT);

#[derive(Clone, Copy, Debug)]
struct Case {
    word: u32,
    bits: u8,
    fp: bool,
    keep: bool,
    qc: bool,
    constant: bool,
    imm: Option<u64>,
}

impl Case {
    fn constrained(self) -> bool {
        self.word & 0xfff3_1ff1 == 0xffb0_0040 && self.word >> 13 & 7 == self.word >> 1 & 7
    }
    fn bytes(self, big: bool) -> [u8; 4] {
        if big {
            self.word.to_be_bytes()
        } else {
            self.word.rotate_left(16).to_le_bytes()
        }
    }
}

// Independently expand the literal. The floating value has a signed
// 3-bit exponent with bias one and four fractional bits.
fn literal(cmode: u32, op: u32, v: u32) -> (u8, u64) {
    let n = u64::from(v);
    match cmode {
        0..=7 => (32, n << (8 * (cmode / 2))),
        8..=11 => (16, n << (8 * ((cmode - 8) / 2))),
        12 => (32, (n << 8) + 255),
        13 => (32, (n << 16) + 65535),
        14 if op == 0 => (8, n),
        14 => (
            64,
            u64::from_le_bytes(std::array::from_fn(
                |b| if v & (1 << b) != 0 { 255 } else { 0 },
            )),
        ),
        _ => {
            let exponent = 1 + ((v as i32 >> 4) & 3) - if v & 64 == 0 { 0 } else { 4 };
            let sign = if v & 128 == 0 { 1.0 } else { -1.0 };
            let value = sign * (1.0 + (v & 15) as f32 / 16.0) * 2f32.powi(exponent);
            (32, value.to_bits().into())
        }
    }
}

// These loops vary the architectural fields directly. No use of the
// implementation catalog, sample operands or its encoder to select words.
fn cases() -> Vec<Case> {
    let mut cases = Vec::new();
    let mut pair = |base: u32, bits: u32, fp, keep, qc, amount: Option<u32>| {
        for d in 0..8 {
            for m in 0..8 {
                cases.push(Case {
                    word: base | d << 13 | m << 1,
                    bits: bits as u8,
                    fp,
                    keep,
                    qc,
                    constant: false,
                    imm: amount.map(u64::from),
                });
            }
        }
    };
    for s in 0..3 {
        let bits = 8 << s;
        let base = 0xffb0_0000 | s << 18;
        // Count, absolute, negate, reverse and invert.
        for op in [
            0x440, 0x4c0, 0x740, 0x7c0, 0x10340, 0x103c0, 0x40, 0xc0, 0x140, 0x5c0,
        ] {
            if s > 0 && matches!(op, 0x140 | 0x5c0) || s == 2 && op == 0xc0 {
                continue;
            }
            pair(
                base | op,
                bits,
                false,
                false,
                matches!(op, 0x740 | 0x7c0),
                None,
            );
        }
        // Floating absolute and negate, VRINT, VCVT with and without rounding.
        if s != 0 {
            for op in [0x10740, 0x107c0]
                .into_iter()
                .chain([0, 1, 2, 3, 5, 7].map(|r| 0x20440 | r << 7))
                .chain((0..8).map(|r| 0x30040 | r << 7))
                .chain((0..4).map(|r| 0x30640 | r << 7))
            {
                pair(base | op, bits, true, false, false, None);
            }
        }
        for t in 0..2 {
            pair(
                0xee33_0e81 | s << 18 | t << 12,
                bits,
                false,
                true,
                false,
                None,
            );
        }
        for k in 0..bits {
            for (u, op) in [
                (0, 0),
                (1, 0),
                (0, 2),
                (1, 2),
                (1, 4),
                (0, 5),
                (1, 5),
                (1, 6),
                (0, 7),
                (1, 7),
            ] {
                let w = 0xef80_0050 | u << 28 | (bits + k) << 16 | op << 8;
                let shift = if op <= 4 { bits - k } else { k };
                pair(
                    w,
                    bits,
                    false,
                    u == 1 && matches!(op, 4 | 5),
                    op >= 6,
                    Some(shift),
                );
            }
        }
    }
    for u in 0..2 {
        for t in 0..2 {
            let flags = u << 28 | t << 12;
            let width = if u == 0 { 32 } else { 16 };
            pair(0xee3f_0e81 | flags, width, true, true, false, None);
            pair(0xee3f_0e01 | flags, width, true, u == 0, false, None);
            for s in 0..2 {
                let bits = 8 << s;
                let base = 0xee31_0e01 | flags | s << 18;
                pair(base, bits, false, false, false, Some(bits));
                pair(base | 0x80, bits * 2, false, true, u == 0, None);
                pair(base | 0x20000, bits * 2, false, true, true, None);
                for k in 0..bits {
                    // T1 shift, including the zero shift VMOVL variant.
                    let w = 0xeea0_0f40 | flags | (bits + k) << 16;
                    pair(w, bits, false, false, false, (k != 0).then_some(k));
                    for op in [0x40, 0x41, 0xc0, 0xc1] {
                        let w = 0xee80_0f00 | op | flags | (bits + k) << 16;
                        pair(w, bits * 2, false, true, op != 0xc1, Some(bits - k));
                    }
                }
                // VCVT with fixed-point scale. t selects the direction here.
                for n in 1..=bits * 2 {
                    let w = 0xef80_0c50 | u << 28 | t << 8 | s << 9 | (64 - n) << 16;
                    pair(w, bits * 2, true, false, false, Some(n));
                }
            }
        }
    }
    for cmode in 0..16 {
        for op in 0..=u32::from(cmode != 15) {
            for v in 0..256 {
                let (bits, imm) = literal(cmode, op, v);
                let payload = (v & 128) << 21 | (v & 112) << 12 | (v & 15);
                for d in 0..8 {
                    cases.push(Case {
                        word: 0xef80_0050 | payload | cmode << 8 | op << 5 | d << 13,
                        bits,
                        fp: false,
                        keep: cmode < 12 && cmode % 2 == 1,
                        qc: false,
                        constant: true,
                        imm: Some(imm),
                    });
                }
            }
        }
    }
    cases.sort_unstable_by_key(|x| x.word);
    assert_eq!(cases.len(), 148_928);
    assert!(cases.windows(2).all(|p| p[0].word != p[1].word));
    cases
}

#[test]
fn assignments_and_effects() {
    let mut ids = BTreeSet::new();
    let mut disabled = 0;
    let mut constrained = 0;
    for c in cases() {
        let w = c.word;
        let d = ((w >> 13) & 7) as u16;
        let m = ((w >> 1) & 7) as u16;
        let p = if c.fp { FULL } else { INT };
        let mut args = vec![Reg(160 + d)];
        if !c.constant {
            args.push(Reg(160 + m));
        }
        if let Some(n) = c.imm {
            args.push(Imm(n));
        }
        let reads = u8::from(c.keep) | if c.constant { 0 } else { 2 };
        let q_read = (if c.keep { 1 << d } else { 0 }) | if c.constant { 0 } else { 1 << m };
        let expected = mve::Info {
            q_read,
            q_written: 1 << d,
            may_set_qc: c.qc,
            floating_point: c.fp,
            constrained: c.constrained(),
            ..Default::default()
        };
        let state = State::default();
        for big in [false, true] {
            let b = c.bytes(big);
            let p = if big {
                p.with_options(p.options | BIG_ENDIAN)
            } else {
                p
            };
            let (i, after) =
                decode(p, &b, 0, state, true).unwrap_or_else(|e| panic!("{w:08x} {e:?}"));
            let op = mve::Op::of(&i).unwrap_or_else(|| panic!("{w:08x} {i:?}"));
            assert_eq!(i.operands(), args, "{w:08x}");
            assert_eq!((i.effects.reads, i.effects.writes), (reads, 1), "{w:08x}");
            assert_eq!(mve::info(&i), Some(expected), "{w:08x}");
            assert_eq!((op.element_bits(), op.floating_point()), (c.bits, c.fp));
            assert_eq!((i.available, after), (!c.constrained(), state));
            let mut out = [0; 4];
            if c.constrained() {
                constrained += usize::from(!big);
                assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
                assert_eq!(op.assemble(p, 0, state, &args), Err(Error::Operand));
                continue;
            }
            if c.constant && w >> 8 & 15 == 15 {
                let value = f32::from_bits(c.imm.unwrap() as u32);
                assert_eq!(fp_immediate(&i), Some(value.into()));
            }
            assert_eq!(encode(&i, 0x100, &mut out), Ok(4));
            assert_eq!(out, b);
            let (built, next) = op.assemble(p, 0, state, &args).unwrap();
            assert!(built.bytes.is_empty());
            assert_eq!((built.effects, next), (i.effects, after));
            assert_eq!(mve::info(&built), Some(expected));
            assert_eq!(encode(&built, 0, &mut out), Ok(4));
            assert_eq!(out, b);
            if c.fp && !big {
                disabled += 1;
                let (off, _) = decode(INT, &b, 0, state, true).unwrap();
                assert!(!off.available);
                assert_eq!(off.operands(), args);
                assert_eq!(mve::info(&off), Some(expected));
                assert_eq!(encode(&off, 0, &mut out), Err(Error::Profile));
                assert_eq!(op.assemble(INT, 0, state, &args), Err(Error::Profile));
            }
            if ids.insert(op.code()) {
                assert!(mve::forms().any(|f| f == op));
                assert_eq!(
                    decode(p, &b, 0, State { a: 8, b: 0 }, true),
                    Err(Error::Context)
                );
                for (mask, suffix) in [(8, "t"), (24, "e")] {
                    let before = State { a: 0, b: mask };
                    let (slot, after) = decode(p, &b, 0, before, true).unwrap();
                    assert_eq!(after, state);
                    assert_eq!(slot.effects.reads, reads | 1);
                    assert_eq!(check_move(&slot), Err(Error::Context));
                    let predicated = mve::Info {
                        q_read: q_read | 1 << d,
                        p0_read: true,
                        mask_before: mask as u8,
                        ..expected
                    };
                    assert_eq!(mve::info(&slot), Some(predicated));
                    let (typed, next) = op.assemble(p, 0, before, &args).unwrap();
                    assert_eq!((mve::info(&typed), next), (Some(predicated), after));
                    let mut text = String::new();
                    format(&slot, Syntax::Default, &mut text).unwrap();
                    let mut spelling = op.name().to_owned();
                    spelling.insert_str(spelling.find('.').unwrap_or(spelling.len()), suffix);
                    assert_eq!(text.split_whitespace().next(), Some(spelling.as_str()));
                }
            }
        }
    }
    assert_eq!((ids.len(), disabled, constrained), (220, 15_360, 24));
}

#[test]
fn rejected_fields_and_checked_edits() {
    for w in [
        0xffbc_0440,
        0xffb4_0140,
        0xffb0_0441,
        0xef80_0f70,
        0xffb6_0640,
        0xef88_0150,
        0xff88_0350,
        0xefa0_0c50,
        0xee80_0f40,
        0xeee8_0f40,
        0xefe0_0050,
        0xffb4_0460,
    ] {
        assert!(mve::Op::from_code(w).is_none(), "{w:08x}");
        let bytes = w.rotate_left(16).to_le_bytes();
        assert!(
            decode(FULL, &bytes, 0, State::default(), true).is_err(),
            "{w:08x}"
        );
    }
    for (id, lo, hi) in [
        (0xef88_0550, 0, 7),
        (0xff90_0450, 1, 16),
        (0xefa0_0e50, 1, 32),
        (0xee90_0f41, 1, 16),
        (0xeea9_0f40, 1, 7),
        (0xfe35_1e01, 16, 16),
    ] {
        let op = mve::Op::from_code(id).unwrap();
        for n in [0, lo, hi, hi + 1, u64::MAX] {
            let good = (lo..=hi).contains(&n);
            let args = [Reg(160), Reg(167), Imm(n)];
            let result = op.assemble(FULL, 0, State::default(), &args);
            assert_eq!(result.is_ok(), good, "{id:08x} {n}");
            let mut i = op.example().unwrap();
            i.operands[..3].copy_from_slice(&args);
            let mut out = [0xca; 4];
            assert_eq!(encode(&i, 0, &mut out).is_ok(), good);
            if !good {
                assert_eq!(out, [0xca; 4]);
            }
        }
        for args in [
            [Reg(168), Reg(160), Imm(lo)],
            [Reg(160), Reg(168), Imm(lo)],
            [Reg(160), Reg(0), Imm(lo)],
            [Reg(160), Reg(161), Reg(0)],
        ] {
            assert_eq!(
                op.assemble(FULL, 0, State::default(), &args),
                Err(Error::Operand)
            );
        }
    }
    // A selected cmode is part of the identity. Do not silently substitute
    // a different placement, truncate a mask or round a floating payload.
    for (id, bad) in [
        (0xef80_0250, 1),
        (0xef80_0e70, 0xfe),
        (0xef80_0f50, 0x3f80_0001),
        (0xef80_0d50, 0xff),
        (0xef80_0b70, u64::MAX),
    ] {
        let op = mve::Op::from_code(id).unwrap();
        let args = [Reg(160), Imm(bad)];
        assert!(op.assemble(FULL, 0, State::default(), &args).is_err());
    }
}

#[test]
fn predicate_group_roundtrip() {
    // LLVM MC 21.1.0, thumbv8.1m.main +mve.fp
    for (bytes, expected) in [
        (
            [
                0x71, 0xfe, 0x4d, 0x8f, 0x31, 0xee, 0x0f, 0x6e, 0x3f, 0xee, 0x0b, 0x5e,
            ],
            ["vpste", "vshllbt.s8 q3, q7, #8", "vcvtte.f16.f32 q2, q5"],
        ),
        (
            [
                0x71, 0xfe, 0x4d, 0x8f, 0x80, 0xef, 0x50, 0x2f, 0x88, 0xee, 0x46, 0xbf,
            ],
            ["vpste", "vmovt.f32 q1, #2.0", "vqshrnte.s16 q5, q3, #8"],
        ),
    ] {
        let mut group = Vec::new();
        let mut state = State::default();
        for (k, (word, text)) in bytes.as_chunks::<4>().0.iter().zip(expected).enumerate() {
            let ip = (k * 4) as u64;
            let (i, after) = decode(FULL, word, ip, state, true).unwrap();
            let op = mve::Op::of(&i).unwrap();
            let (typed, next) = op.assemble(FULL, ip, state, i.operands()).unwrap();
            let mut out = String::new();
            format(&typed, Syntax::Default, &mut out).unwrap();
            assert_eq!(out, text);
            assert_eq!(next, after);
            group.push(typed);
            state = next;
        }
        assert_eq!(state, State::default());
        let mut out = [0xca; 12];
        assert_eq!(
            encode_group(&group[..2], 0x100, &mut out),
            Err(Error::Context)
        );
        assert_eq!(out, [0xca; 12]);
        assert_eq!(encode_group(&group, 0x100, &mut out), Ok(12));
        assert_eq!(out, bytes);
    }
}

fn mc(input: String, fp: bool, big: bool, disassemble: bool) -> String {
    let mut child = Command::new("llvm-mc")
        .args([
            if big {
                "-triple=thumbebv8.1m.main"
            } else {
                "-triple=thumbv8.1m.main"
            },
            if fp { "-mattr=+mve.fp" } else { "-mattr=+mve" },
            if disassemble {
                "-disassemble"
            } else {
                "-show-encoding"
            },
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let sender = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child.wait_with_output().unwrap();
    sender.join().unwrap().unwrap();
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(900)])
    );
    String::from_utf8(output.stdout).unwrap()
}

fn normalized(text: &str) -> String {
    let text = text.split_ascii_whitespace().collect::<String>();
    if text.starts_with("vmov.f32") {
        let (op, decimal) = text.split_once('#').unwrap();
        return format!("{op}#{}", decimal.parse::<f32>().unwrap().to_bits());
    }
    text
}

#[test]
#[ignore = "uses llvm-mc to verify MVE unary and immediate forms"]
fn llvm_mve_unary() {
    use std::fmt::Write as _;
    let all = cases();
    for fp in [false, true] {
        let p = if fp { FULL } else { INT };
        let words: Vec<_> = all
            .iter()
            .filter(|x| x.fp == fp && !x.constrained())
            .collect();
        let mut bytes = String::new();
        let mut listing = String::new();
        for c in &words {
            let b = c.bytes(false);
            let (i, _) = decode(p, &b, 0, State::default(), true).unwrap();
            format(&i, Syntax::Default, &mut listing).unwrap();
            listing.push('\n');
            for v in b {
                write!(&mut bytes, "0x{v:02x} ").unwrap();
            }
            bytes.push('\n');
        }
        let reference = mc(bytes, fp, false, true);
        let mut rows = reference
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('.'));
        for (c, text) in words.iter().zip(listing.lines()) {
            let reference = rows.next().unwrap();
            assert_eq!(normalized(text), normalized(reference), "{:08x}", c.word);
        }
        assert!(rows.next().is_none());
        for big in [false, true] {
            let assembly = mc(listing.clone(), fp, big, false);
            let mut rows = assembly
                .lines()
                .filter_map(|s| s.split_once("encoding: [").map(|(_, x)| x));
            let mut aliases = 0;
            for c in &words {
                let row = rows.next().unwrap().split(']').next().unwrap();
                let mut values = row
                    .split(',')
                    .map(|x| u8::from_str_radix(x.trim().trim_start_matches("0x"), 16).unwrap());
                let b: [u8; 4] = std::array::from_fn(|_| values.next().unwrap());
                assert!(values.next().is_none());
                if b != c.bytes(big) {
                    let w = if big {
                        u32::from_be_bytes(b)
                    } else {
                        u32::from_le_bytes(b).rotate_left(16)
                    };
                    let actual = all[all.binary_search_by_key(&w, |x| x.word).unwrap()];
                    // Equal immediate value, opcode, element size and destination.
                    // An assembler can choose a different cmode for a duplicate.
                    assert!(c.constant && actual.constant);
                    assert_eq!(
                        (c.bits, c.keep, c.imm),
                        (actual.bits, actual.keep, actual.imm)
                    );
                    assert_eq!((w ^ c.word) & !0x1007_0f0f, 0, "{:08x} vs {w:08x}", c.word);
                    aliases += 1;
                }
            }
            assert!(rows.next().is_none());
            assert_eq!(aliases, if fp { 0 } else { 160 });
            eprintln!(
                "MVE fp={fp} big={big} {} cases, {aliases} alternate constants",
                words.len()
            );
        }
    }
}
