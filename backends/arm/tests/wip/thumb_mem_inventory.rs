//! Independent Arm DDI0553B.v C2.3.7 and C2.4.78–102, C2.4.224–236
//! probes. Source words come from the ISA fields, never from assembly.
#![cfg(all(feature = "asm", feature = "format"))]
#[allow(dead_code)]
#[path = "common/arm_mc.rs"]
mod arm_mc;
use std::collections::BTreeSet;
use varcha_arm::{
    thumb_mem::{self, Kind, info},
    *,
};
use varcha_core::{Flow, Instruction, Profile, State};

const M: Profile = THUMB.with_options(M_PROFILE).with_extensions_hi(mve::MAIN);
const SIZES: [u32; 8] = [0, 1, 2, 3, 4, 5, 17, 19];
const IP: u64 = 0x2000;
fn bytes(w: u32, big: bool) -> [u8; 4] {
    if big {
        w.to_be_bytes()
    } else {
        w.rotate_left(16).to_le_bytes()
    }
}
fn check(i: &Instruction<'_>, raw: &[u8]) {
    let meta = info(i).unwrap_or_else(|| panic!("{i:?}"));
    let mut buf = [0; 4];
    assert_eq!(encode(i, i.ip, &mut buf), Ok(4));
    assert_eq!(buf, raw);
    let canonical = meta.op.assemble(i.profile, i.ip, State::default()).unwrap();
    assert_eq!(canonical.operands, i.operands);
    assert_eq!(canonical.effects, i.effects);
    assert_eq!(canonical.modifiers, i.modifiers);
    assert_eq!(canonical.flow, i.flow);
    assert_eq!(encode(&canonical, i.ip, &mut buf), Ok(4));
    if !meta.negative_zero {
        assert_eq!(buf, raw);
    }
}

fn probe(p: Profile, word: u32, valid: bool) -> usize {
    let b = bytes(word, false);
    let result = decode(p, &b, IP, State::default(), true);
    let n = word >> 16 & 15;
    let t = word >> 12 & 15;
    let assigned = if word >> 28 == 14 {
        // A-profile also assigns the W=1 LDRD literal field space.
        n != 15 || word & (1 << 20) != 0 && (p == THUMB || word & (1 << 21) == 0)
    } else {
        let selector = word >> 20 & 0x17;
        let load = selector & 1 != 0;
        let small = n != 15 && word & (1 << 23) == 0;
        let sub = word >> 8 & 15;
        let address = !small || matches!(sub, 9 | 11..=15) || word & 0xfc0 == 0;
        let hint = t == 15 && load && selector != 5 && (!small || !matches!(sub, 9 | 11 | 13..=15));
        address && (n != 15 || load) && !hint
    };
    if !assigned {
        assert!(!valid);
        if let Ok((i, _)) = result {
            assert!(Kind::of(&i).is_none(), "{word:08x} {i:?}");
        }
        return 2;
    }
    let i = result
        .unwrap_or_else(|e| panic!("{p:?} {word:08x} {e:?}"))
        .0;
    let m = info(&i).unwrap_or_else(|| panic!("{word:08x} {i:?}"));
    assert_eq!(i.available, valid, "{word:08x}");
    assert_eq!(m.constrained, !valid);
    if !valid {
        assert_eq!(i.bytes, b);
        let mut out = [0xcc; 4];
        assert!(encode(&i, IP, &mut out).is_err());
        assert_eq!(out, [0xcc; 4]);
        assert!(m.op.assemble(p, IP, State::default()).is_err());
        return 1;
    }
    let load = word & 0x0010_0000 != 0;
    let pair = word >> 28 == 14;
    let t2 = word >> 8 & 15;
    let register = !pair && n != 15 && word & 0x0080_0800 == 0;
    let wb = if pair {
        word & 0x0020_0000 != 0
    } else {
        n != 15 && word & 0x0080_0900 == 0x900
    };
    let width = if pair { 8 } else { 1 << (word >> 21 & 3) };
    let data = 1u16 << t | if pair { 1u16 << t2 } else { 0 };
    let addr = 1u16 << n | if register { 1u16 << (word & 15) } else { 0 };
    assert_eq!(m.op.kind.bytes(), width);
    assert_eq!(m.op.kind.load(), load);
    assert_eq!(m.op.kind.signed(), word >> 24 == 0xf9);
    assert_eq!(m.gpr_read, addr | if load { 0 } else { data });
    assert_eq!(
        m.gpr_written,
        (if wb { 1 << n } else { 0 }) | if load { data } else { 0 }
    );
    assert_eq!(m.op.address.writeback().is_some(), wb);
    assert_eq!(
        (i.effects.reads, i.effects.writes),
        match (pair, load) {
            (false, true) => (2, 1),
            (false, false) => (1, 2),
            (true, true) => (4, 3),
            (true, false) => (3, 4),
        }
    );
    let flow = if t != 15 {
        Flow::Next
    } else if word == 0xf85d_fb04 {
        Flow::Return
    } else {
        Flow::Indirect
    };
    assert_eq!(i.flow, flow);
    assert_eq!(i.modifiers & INTERWORK != 0, t == 15);
    check(&i, &b);
    0
}

#[test]
fn single_register_fields() {
    for p in [M, THUMB] {
        let main = p == M;
        let mut count = [0usize; 3];
        for size in SIZES {
            let load = size & 1 != 0;
            let word = matches!(size, 4 | 5);
            for n in 0..16 {
                for t in 0..16 {
                    let top = 0xf800_0000 | size << 20 | n << 16 | t << 12;
                    let data = (t != 15 || size == 5) && (!main || t != 13 || word);
                    if n == 15 {
                        for mode in [0x0080_0000, 0] {
                            for d in [0, 1, 0x900, 0xf00, 0xfff] {
                                count[probe(
                                    p,
                                    top | mode | d,
                                    load && data && (t != 15 || d & 3 == 0),
                                )] += 1;
                            }
                        }
                        continue;
                    }
                    count[probe(p, top | 0x0080_0fff, data)] += 1;
                    for r in 0..16 {
                        for shift in 0..4 {
                            let valid = data && r != 15 && (!main || r != 13);
                            count[probe(p, top | r | shift << 4, valid)] += 1;
                        }
                    }
                    for sub in 8..16 {
                        let valid = data
                            && match sub {
                                9 | 11 | 13 | 15 => n != t,
                                12 => true,
                                14 => t != 15 && (!main || t != 13),
                                _ => false,
                            };
                        count[probe(p, top | sub << 8 | 4, valid)] += 1;
                    }
                    for bit in 6..11 {
                        count[probe(p, top | 1 << bit, false)] += 1;
                    }
                }
            }
        }
        assert_eq!(
            count,
            if main {
                [108_890, 24_230, 17_920]
            } else {
                [121_866, 11_254, 17_920]
            }
        );
    }
}

#[test]
fn doubleword_fields() {
    for p in [M, THUMB] {
        let mut count = [0usize; 3];
        for flags in 0..16 {
            if flags & 10 == 0 {
                continue;
            }
            let load = flags & 1 != 0;
            let wb = flags & 2 != 0;
            for n in 0..16 {
                for t in 0..16 {
                    for u in 0..16 {
                        let valid = (n != 15 || load && !wb)
                            && t != 15
                            && u != 15
                            && (!load || t != u)
                            && (!wb || n != t && n != u)
                            && (p != M || t != 13 && u != 13);
                        let word = 0xe840_0000
                            | (flags & 3) << 20
                            | (flags & 12) << 21
                            | n << 16
                            | t << 12
                            | u << 8
                            | 0xff;
                        count[probe(p, word, valid)] += 1;
                    }
                }
            }
        }
        assert_eq!(
            count,
            if p == M {
                [31_416, 15_176, 2560]
            } else {
                [36_150, 11_466, 1536]
            }
        );
    }
}

fn samples() -> Vec<u32> {
    let mut words = Vec::new();
    for size in SIZES {
        let w = 0xf800_0000 | size << 20;
        let base = w | 0x0007_8000;
        for d in 0..4096 {
            words.push(base | 0x0080_0000 | d);
            if size & 1 != 0 {
                words.push(w | 0x008f_8000 | d);
                words.push(w | 0x000f_8000 | d);
            }
        }
        for sub in [9, 11, 12, 13, 14, 15] {
            for d in 0..256 {
                words.push(base | sub << 8 | d);
            }
        }
        for r in (0..15).filter(|r| *r != 13) {
            for s in 0..4 {
                words.push(base | s << 4 | r);
            }
        }
    }
    for flags in 0..16 {
        if flags & 10 != 0 {
            for d in 0..256 {
                words.push(0xe847_8500 | (flags & 3) << 20 | (flags & 12) << 21 | d);
            }
        }
    }
    for d in 0..256 {
        words.push(0xe95f_8500 | d);
        words.push(0xe9df_8500 | d);
    }
    for r in (0..16).filter(|r| *r != 13) {
        words.push(0xf85d_0b04 | r << 12);
        if r != 15 {
            words.push(0xf84d_0d04 | r << 12)
        }
    }
    words
}

#[test]
fn every_offset_and_scaled_index() {
    let words = samples();
    let mut seen = BTreeSet::new();
    assert!(words.iter().all(|w| seen.insert(*w)));
    for p in [THUMB, M] {
        let mut keys = BTreeSet::new();
        for big in [false, true] {
            let p = p.with_options(p.options | if big { BIG_ENDIAN } else { 0 });
            for &w in &words {
                let b = bytes(w, big);
                let i = decode(p, &b, IP, State::default(), true).unwrap().0;
                check(&i, &b);
                keys.insert(i.code);
            }
        }
        assert_eq!(keys.len(), 76);
    }
    assert_eq!(words.len(), 90_077);
}

fn line(i: &Instruction<'_>) -> String {
    let mut s = String::new();
    format(i, Default::default(), &mut s).unwrap();
    let m = info(i).unwrap();
    if let thumb_mem::Address::Literal { target } = m.op.address {
        // The API prints absolute literal addresses. LLVM MC uses the signed
        // PC displacement. Preserve negative zero as an assembly distinction.
        s.truncate(s.rfind(", ").unwrap() + 2);
        let d = i64::from(target) - IP as i64 - 4;
        s.push_str(if m.negative_zero {
            "[pc, #-0]"
        } else if d == 0 && m.op.rt2.is_some() {
            "[pc]"
        } else {
            return s + &format!("[pc, #{d}]");
        });
    }
    s
}

#[test]
#[ignore = "uses llvm-mc for A-profile and M-profile Thumb disassembly and reassembly"]
fn llvm_wide_memory() {
    use std::fmt::Write as _;
    let words = samples();
    for (p, triple) in [(THUMB, "thumbv8a"), (M, "thumbv8.1m.main-none-eabi")] {
        let mut expected = Vec::new();
        let mut source = String::from(".syntax unified\n.thumb\n");
        let mut input = String::new();
        for &w in &words {
            let b = bytes(w, false);
            let i = decode(p, &b, IP, State::default(), true).unwrap().0;
            let s = line(&i);
            writeln!(source, "{s}").unwrap();
            writeln!(input, "{}", b.map(|x| format!("0x{x:02x}")).join(" ")).unwrap();
            // LLVM prints the backing transfer for single-register PUSH/POP.
            let expected_line = if let Some(stack) = info(&i).unwrap().stack {
                let reg = s.split_once('{').unwrap().1.trim_end_matches('}');
                match stack {
                    thumb_mem::Stack::Push => format!("str {reg}, [sp, #-4]!"),
                    thumb_mem::Stack::Pop => format!("ldr {reg}, [sp], #4"),
                }
            } else {
                s
            };
            expected.push(expected_line);
        }
        let listing = arm_mc::llvm(input, triple, "--disassemble");
        let mut actual = listing
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('.'));
        for (&w, s) in words.iter().zip(&expected) {
            let t = actual.next().unwrap();
            assert!(
                t.split_whitespace().eq(s.split_whitespace()),
                "{triple} {w:08x} LLVM {t} Varcha {s}"
            );
        }
        assert_eq!(actual.next(), None);
        for big in [false, true] {
            let arch = if big {
                triple.replace("thumb", "thumbeb")
            } else {
                triple.to_owned()
            };
            let listing = arm_mc::llvm(source.clone(), &arch, "--show-encoding");
            let mut actual = listing
                .lines()
                .filter_map(|s| s.split_once("encoding: ["))
                .map(|(_, tail)| tail.split_once(']').unwrap().0);
            for (&w, s) in words.iter().zip(source.lines().skip(2)) {
                let b = bytes(w, big).map(|x| format!("0x{x:02x}")).join(",");
                assert_eq!(actual.next(), Some(b.as_str()), "{arch} {w:08x} {s}");
            }
            assert_eq!(actual.next(), None);
        }
    }
}
