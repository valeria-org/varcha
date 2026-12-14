//! Independent assembly and disassembly in the Armv8.1-M vector space.
#![cfg(all(feature = "asm", feature = "format"))]
#[path = "mve_inventory/check.rs"]
mod check;
use check::{P, run};
use varcha_arm::*;
use varcha_core::{Profile, State};

#[test]
#[ignore = "uses llvm-mc to verify MVE vector operations"]
fn llvm_three_q() {
    // Distinct MC opcode families, including both register shift directions.
    let mut int = vec![
        0xfe310f01, 0xef000150, 0xef100150, 0xef200150, 0xef300150, 0xff000150,
    ];
    let mut float = vec![];
    for size in 0..3 {
        for op in [
            0x40, 0x50, 0x140, 0x240, 0x250, 0x440, 0x450, 0x540, 0x550, 0x640, 0x650, 0x740,
            0x840, 0xb40,
        ] {
            for u in 0..2 {
                int.push(0xef000000 | u << 28 | size << 20 | op)
            }
        }
        int.push(0xef000950 | size << 20);
    }
    for half in 0..2 {
        for base in [
            0xef000c50, 0xef200c50, 0xef000d40, 0xef200d40, 0xff000d50, 0xff200d40, 0xff000f50,
            0xff200f50,
        ] {
            float.push(base | half << 20);
        }
    }
    assert_eq!((int.len(), float.len()), (93, 16));
    for (bases, fp) in [(int, false), (float, true)] {
        for chunk in bases.chunks(12) {
            let mut words = vec![];
            for &base in chunk {
                for d in 0..8 {
                    for n in 0..8 {
                        for m in 0..8 {
                            words.push(base | d << 13 | n << 17 | m << 1);
                        }
                    }
                }
            }
            run(&words, fp);
        }
    }
}

#[test]
#[ignore = "uses llvm-mc to verify MVE comparisons and groups"]
fn llvm_vector_conditions() {
    let mut total = 0;
    for fp in [false, true] {
        let mut compares = vec![];
        for &base in if fp {
            &[0xee310f00, 0xfe310f00][..]
        } else {
            &[0xfe010f00, 0xfe110f00, 0xfe210f00][..]
        } {
            for fc in 0..8 {
                if fp && matches!(fc, 2 | 3) {
                    continue;
                }
                for n in 0..8 {
                    let w = base | (fc >> 2) << 12 | n << 17 | (fc & 1) << 7;
                    for m in 0..8 {
                        compares.push(w | m << 1 | fc >> 1 & 1)
                    }
                    for m in 0..16 {
                        if m != 13 {
                            compares.push(w | 0x40 | (fc & 2) << 4 | m)
                        }
                    }
                }
            }
        }
        run(&compares, fp);
        total += compares.len();
        let mut grouped = vec![];
        for (j, &w) in compares.iter().enumerate() {
            let mask = 1 + (j as u32 % 15);
            grouped.push(w | (mask >> 3) << 22 | (mask & 7) << 13);
            for _ in 0..4 - mask.trailing_zeros() {
                grouped.push(0xef022846)
            }
        }
        run(&grouped, fp);
    }
    assert_eq!(total, 6624);
    let mut words = vec![0xfe310f4d];
    for s in 0..4 {
        for r in 0..15 {
            if r != 13 {
                words.push(0xf000e801 | s << 20 | r << 16)
            }
        }
    }
    for mask in 1u32..=15 {
        words.push(0xfe310f4d | (mask >> 3) << 22 | (mask & 7) << 13);
        words.extend(std::iter::repeat_n(
            0xf020e801,
            (4 - mask.trailing_zeros()) as usize,
        ));
    }
    run(&words, false);
}

#[test]
#[ignore = "uses llvm-mc for MVE scalar, long and dual operations"]
fn llvm_register_forms() {
    let mut total = 0;
    let mut rejected = 0;
    let mut ids = std::collections::BTreeSet::new();
    let mut accept = |p: Profile, w: u32, valid: bool, list: &mut Vec<u32>| {
        let raw = w.rotate_left(16).to_le_bytes();
        let i = decode(p, &raw, 0, State::default(), true).unwrap().0;
        assert_eq!(i.available, valid, "{w:08x}");
        let m = mve::info(&i).unwrap();
        assert_eq!(m.constrained, !valid);
        ids.insert(i.code);
        total += 1;
        if valid {
            list.push(w)
        } else {
            rejected += 1;
            let mut out = [0xca; 4];
            assert_eq!(encode(&i, 0, &mut out), Err(varcha_core::Error::Operand));
            assert_eq!(out, [0xca; 4]);
        }
    };
    let mut positive = vec![];
    // Scalar multiply and arithmetic use two Q fields and all core registers except SP and PC.
    for size in 0..=3 {
        for u in 0..=1 {
            let hi = 0xee000000 | size << 20 | u << 28;
            let mut scalar = vec![];
            let mut vector = vec![];
            if size != 3 {
                scalar.extend([0xf40, 0xf60, 0x1f40, 0x1f60, 0x10e60, 0x11e60]);
                if u == 0 {
                    scalar.extend([
                        0xe40, 0xe60, 0x1e40, 0x1e60, 0x10e40, 0x10f40, 0x11e40, 0x11f40,
                    ]);
                }
                vector.extend([
                    0xe00, 0xe01, 0x1e00, 0x1e01, 0x10e00, 0x10e01, 0x11e00, 0x11e01,
                ]);
            } else {
                scalar.extend([0xf40, 0x1f40, 0xf60, 0x1f60, 0x10e40, 0x10e60, 0x11e40]);
                vector.extend([0x10e00, 0x11e00, 0xf01, 0x1f01]);
            }
            for d in 0..8 {
                for n in 0..8 {
                    let regs = hi | n << 17 | d << 13;
                    for &lo in &scalar {
                        let long = size == 3 && u == 1 && matches!(lo, 0xf60 | 0x1f60);
                        for m in 0..16 {
                            accept(
                                P,
                                regs | lo | m,
                                !matches!(m, 13 | 15) && (!long || d != n),
                                &mut positive,
                            );
                        }
                    }
                    for &lo in &vector {
                        let long = size == 2 && matches!(lo, 0x10e00 | 0x11e00)
                            || size == 3 && u == 1 && matches!(lo, 0xf01 | 0x1f01);
                        for m in 0..8 {
                            accept(
                                P,
                                regs | lo | m << 1,
                                !long || d != n && d != m,
                                &mut positive,
                            );
                        }
                    }
                }
            }
        }
    }
    for u in 0..2 {
        for sz in 0..3 {
            for round in 0..2 {
                for sat in 0..2 {
                    let hi = 0xee311e60 | u << 28 | sz << 18 | round << 17 | sat << 7;
                    for d in 0..8 {
                        for m in 0..16 {
                            accept(P, hi | d << 13 | m, !matches!(m, 13 | 15), &mut positive);
                        }
                    }
                }
            }
        }
    }
    assert_eq!(ids.len(), 154);
    assert_eq!(total, 74 * 1024 + 56 * 512 + 24 * 128);
    assert_eq!(rejected, 74 * 128 + 2 * 8 * 14 + 6 * 120 + 24 * 16);
    for chunk in positive.chunks(4000) {
        run(chunk, true)
    }
}

#[test]
#[ignore = "uses llvm-mc for Armv8.1-M long shifts and conditional selects"]
fn llvm_core_register_forms() {
    let mut groups = vec![];
    for lo in (0u32..=14).step_by(2) {
        for hi in (1u32..=11).step_by(2) {
            let pair = 0xea50_0000 | lo << 16 | hi << 8;
            for k in 0..32 {
                for code in [0x0f, 0x1f, 0x2f, 0x1000f, 0x1001f, 0x1002f, 0x1003f] {
                    groups.push(pair | code | (k & 28) << 10 | (k & 3) << 6);
                }
            }
            for m in 0..=14 {
                if m == lo || m == hi || m == 13 {
                    continue;
                }
                for code in [0xd, 0x2d, 0x1000d, 0x1008d, 0x1002d, 0x100ad] {
                    groups.push(pair | code | m << 12);
                }
            }
        }
    }
    for da in 0..=14 {
        if da == 13 {
            continue;
        }
        let base = 0xea50_0f00 | da << 16;
        for imm in 0..32 {
            for sub in 0..4 {
                groups.push(base | 0xf | sub << 4 | (imm & 28) << 10 | (imm & 3) << 6)
            }
        }
        for m in 0..=14 {
            if m != 13 && m != da {
                groups.extend([base | m << 12 | 0xd, base | m << 12 | 0x2d]);
            }
        }
    }
    assert_eq!(groups.len(), 16364);
    for chunk in groups.chunks(5000) {
        run(chunk, false)
    }
    let mut select = Vec::new();
    for d in 0..=14 {
        if d == 13 {
            continue;
        }
        for n in 0..16 {
            for m in 0..16 {
                if n == 13 || m == 13 {
                    continue;
                }
                for cc in 0..14 {
                    for sub in 0..4 {
                        select.push(0xea50_8000 | d << 8 | n << 16 | m | cc << 4 | sub << 12);
                    }
                }
            }
        }
    }
    assert_eq!(select.len(), 176400);
    for chunk in select.chunks(6000) {
        run(chunk, false)
    }
}

#[test]
#[ignore = "uses llvm-mc to verify MVE memory addressing and register lists"]
fn llvm_helium_transfers() {
    // Enumerate the Arm diagrams independently of Op::forms. Include every
    // valid list, scalar base and vector offset pair as well as both extrema
    // and both encodings of zero for immediate addressing.
    let mut list = Vec::new();
    let mut linear = Vec::new();
    let mut gather = Vec::new();
    let mut bases = Vec::new();
    for load in [false, true] {
        let l = u32::from(load) << 20;
        for r in 0..15 {
            for d in 0..8 {
                let regs = l | r << 16 | d << 13;
                for wb in [0, 1 << 21] {
                    if r == 13 && wb != 0 {
                        continue;
                    }
                    for size in 0..=2 {
                        for n in [2, 4] {
                            if d + n > 8 {
                                continue;
                            }
                            for pattern in 0..n {
                                list.push(
                                    0xfc80_1e00
                                        | regs
                                        | wb
                                        | size << 7
                                        | pattern << 5
                                        | u32::from(n == 4),
                                );
                            }
                        }
                    }
                    for p in [0, 1 << 24] {
                        if p | wb == 0 {
                            continue;
                        }
                        for a in [0, 1 << 23] {
                            for imm in [0, 1, 63, 64, 126, 127] {
                                let key = 0xec00_0e00 | regs | wb | p | a | imm;
                                for size in 0..=2 {
                                    linear.push(key | 0x1000 | size << 7);
                                    if r >= 8 {
                                        continue;
                                    }
                                    for m in 0..size {
                                        linear.push(key | m << 19 | size << 7);
                                        if load {
                                            linear.push(key | m << 19 | size << 7 | 1 << 28)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                for m in 0..8 {
                    if load && m == d {
                        continue;
                    }
                    for size in 0..=3 {
                        for width in 0..=size {
                            if size == 3 && width != 3 {
                                continue;
                            }
                            for scaled in 0..=u32::from(width != 0) {
                                let key = 0xec80_0e00
                                    | regs
                                    | size << 7
                                    | (width & 2) << 5
                                    | (width & 1) << 4
                                    | m << 1
                                    | scaled;
                                if load {
                                    gather.push(key | 1 << 28);
                                }
                                if !load || size > width {
                                    gather.push(key)
                                }
                            }
                        }
                    }
                    if r != 0 {
                        continue;
                    }
                    for width in [0, 256] {
                        for wb in [0, 1 << 21] {
                            for a in [0, 1 << 23] {
                                for imm in [0, 1, 63, 64, 126, 127] {
                                    bases.push(0xfd00_1e00 | regs | m << 17 | width | wb | a | imm)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(
        (list.len(), linear.len(), gather.len(), bases.len()),
        (5916, 45504, 23160, 5760)
    );
    for set in [&list, &linear, &gather, &bases] {
        for words in set.chunks(6000) {
            run(words, false)
        }
    }
}

#[test]
#[ignore = "uses llvm-mc for complex vector arithmetic and carry operations"]
fn llvm_rotations_and_carries() {
    let mut int = vec![];
    let mut fp = vec![];
    let mut rejected = 0;
    for d in 0..8 {
        for n in 0..8 {
            for m in 0..8 {
                let regs = d << 13 | n << 17 | m << 1;
                let mut check = |w: u32, ok: bool, v: &mut Vec<u32>| {
                    if ok {
                        v.push(w);
                        return;
                    }
                    let b = w.rotate_left(16).to_le_bytes();
                    let i = decode(P, &b, 0, State::default(), true).unwrap().0;
                    assert!(
                        !i.available && mve::info(&i).unwrap().constrained,
                        "{w:08x}"
                    );
                    assert!(encode(&i, 0, &mut [0; 4]).is_err());
                    rejected += 1;
                };
                for u in [0, 1 << 28] {
                    for rot in 0..2 {
                        int.push(0xee30_0f00 | u | rot << 12 | regs);
                        for size in 0..3 {
                            check(
                                0xee00_0f00 | u | size << 20 | regs | rot << 12,
                                size != 2 || d != m,
                                &mut int,
                            )
                        }
                    }
                }
                for size in 0..2 {
                    for rot in 0..2 {
                        check(
                            0xfc80_0840 | size << 20 | regs | rot << 24,
                            size == 0 || d != m,
                            &mut fp,
                        )
                    }
                    for rot in 0..4 {
                        let ok = size == 0 || d != m && d != n;
                        check(0xfc20_0840 | size << 20 | regs | rot << 23, ok, &mut fp);
                        check(
                            0xee30_0e00 | size << 28 | regs | (rot & 2) << 11 | rot & 1,
                            ok,
                            &mut fp,
                        )
                    }
                }
            }
        }
        for r in (0..=14).filter(|&r| r != 13) {
            for imm in 0..32 {
                int.push(0xeea0_0fc0 | d << 13 | imm << 16 | r)
            }
        }
    }
    assert_eq!((int.len(), fp.len(), rejected), (11520, 9152, 1344));
    run(&int, false);
    run(&fp, true);
}
