//! Independent assembly and disassembly comparison. All inputs are typed,
//! including IT state. No object files are executed.
#![cfg(all(feature = "asm", feature = "format"))]
#[path = "common/arm_mc.rs"]
mod arm_mc;
use arm_mc::{llvm, profiles};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use varcha_arm::{
    transfer::{Address::*, Index, ListOp::*, Offset, Op, Unprivileged::*, Width},
    *,
};
use varcha_core::{Instruction, Profile, State};

struct Case {
    bytes: Vec<u8>,
    text: String,
    code: u32,
}
fn sample(i: &Instruction<'_>) -> Case {
    let mut out = [0; 4];
    let len = encode(i, i.ip, &mut out).unwrap();
    let raw = &out[..len];
    let (j, _) = decode(i.profile, raw, i.ip, predicate_state(i), true).unwrap();
    assert_eq!(j, Instruction { bytes: raw, ..*i });
    let mut text = String::new();
    format(&j, Default::default(), &mut text).unwrap();
    Case {
        bytes: raw.to_vec(),
        text,
        code: i.code,
    }
}
fn inventory(p: Profile) -> Vec<Case> {
    use Condition32::*;
    let thumb = p.mode == 16;
    let m = p.options & M_PROFILE != 0;
    let mut cases = Vec::new();
    let mut seen = BTreeSet::new();
    let mut add = |op: Op, cc: Condition32| {
        let i = if thumb {
            let state = if cc != Al {
                let mut raw = [(cc as u8) << 4 | 8, 0xbf];
                if p.options & BIG_ENDIAN != 0 {
                    raw.reverse();
                }
                let (prefix, s) = decode(p, &raw, 0, State::default(), true).unwrap();
                cases.push(sample(&prefix));
                s
            } else {
                State::default()
            };
            let (i, end) = op
                .assemble_thumb(p, 2, state)
                .unwrap_or_else(|e| panic!("{op:?} {e:?}"));
            assert_eq!(end, State::default());
            assert_eq!(state, predicate_state(&i));
            i
        } else {
            op.assemble(p, 0, cc)
                .unwrap_or_else(|e| panic!("{op:?} {e:?}"))
        };
        assert_eq!(condition(&i), (cc != Al).then_some(cc as u8));
        let c = sample(&i);
        assert!(seen.insert((c.bytes.clone(), cc as u8)), "duplicate {op:?}");
        cases.push(c);
    };
    for cc in [Eq, Ne, Hs, Lo, Mi, Pl, Vs, Vc, Hi, Ls, Ge, Lt, Gt, Le, Al] {
        for address in [
            DecrementAfter,
            IncrementAfter,
            DecrementBefore,
            IncrementBefore,
        ] {
            if thumb && !matches!(address, IncrementAfter | DecrementBefore) {
                continue;
            }
            for writeback in [false, true] {
                for op in [Load, Store, LoadUser, StoreUser, ExceptionReturn] {
                    if thumb && !matches!(op, Load | Store)
                        || writeback && matches!(op, LoadUser | StoreUser)
                    {
                        continue;
                    }
                    let registers = if op == ExceptionReturn {
                        0x8103
                    } else {
                        0x0103
                    };
                    add(
                        Op::List {
                            op,
                            address,
                            base: 4,
                            registers,
                            writeback,
                            width: Width::Wide,
                        },
                        cc,
                    );
                }
                if !m && (thumb || cc == Al) {
                    add(
                        Op::Rfe {
                            address,
                            base: 3,
                            writeback,
                        },
                        cc,
                    );
                    add(
                        Op::Srs {
                            address,
                            mode: 19,
                            writeback,
                        },
                        cc,
                    );
                }
            }
        }
        for (op, address, registers) in [
            (Load, IncrementAfter, 0x8006),
            (Store, DecrementBefore, 0x4006),
        ] {
            add(
                Op::List {
                    op,
                    address,
                    base: 13,
                    registers,
                    writeback: true,
                    width: Width::Wide,
                },
                cc,
            );
            if thumb {
                add(
                    Op::List {
                        op,
                        address,
                        base: 13,
                        registers,
                        writeback: true,
                        width: Width::Narrow,
                    },
                    cc,
                );
            }
        }
        if thumb {
            for op in [Load, Store] {
                add(
                    Op::List {
                        op,
                        address: IncrementAfter,
                        base: 3,
                        registers: 6,
                        writeback: true,
                        width: Width::Narrow,
                    },
                    cc,
                );
            }
            for halfword in [false, true] {
                for (base, index) in [(4, 3), (15, 0), (12, 14)] {
                    add(
                        Op::Table {
                            base,
                            index,
                            halfword,
                        },
                        cc,
                    );
                }
            }
        }
        for load in [false, true] {
            for index in [Index::Offset, Index::Pre, Index::Post] {
                for v in [-20, 20] {
                    add(
                        Op::Pair {
                            load,
                            first: 2,
                            second: if thumb { 7 } else { 3 },
                            base: 4,
                            index,
                            offset: Offset::Immediate(v),
                        },
                        cc,
                    );
                    if !thumb {
                        add(
                            Op::Pair {
                                load,
                                first: 2,
                                second: 3,
                                base: 4,
                                index,
                                offset: Offset::Register {
                                    index: 5,
                                    subtract: v < 0,
                                    shift: Shift32::Lsl,
                                    amount: 0,
                                },
                            },
                            cc,
                        );
                    }
                }
            }
        }
        for op in [Ldrt, Ldrbt, Ldrht, Ldrsbt, Ldrsht, Strt, Strbt, Strht] {
            let x = |offset| Op::Unprivileged {
                op,
                reg: 3,
                base: 4,
                offset,
            };
            add(x(Offset::Immediate(67)), cc);
            if !thumb {
                add(x(Offset::Immediate(-67)), cc);
                for subtract in [false, true] {
                    let scaled = matches!(op, Ldrt | Ldrbt | Strt | Strbt);
                    add(
                        x(Offset::Register {
                            index: 5,
                            subtract,
                            shift: Shift32::Lsl,
                            amount: if scaled { 3 } else { 0 },
                        }),
                        cc,
                    );
                }
            }
        }
    }
    if thumb {
        for n in 0..256 {
            for op in [Ldrt, Ldrbt, Ldrht, Ldrsbt, Ldrsht, Strt, Strbt, Strht] {
                add(
                    Op::Unprivileged {
                        op,
                        reg: 7,
                        base: 5,
                        offset: Offset::Immediate(n),
                    },
                    Al,
                );
            }
            for load in [false, true] {
                for index in [Index::Offset, Index::Pre, Index::Post] {
                    for sign in [-1, 1] {
                        if n == 0 && sign < 0 {
                            continue;
                        }
                        add(
                            Op::Pair {
                                load,
                                first: 8,
                                second: 3,
                                base: 5,
                                index,
                                offset: Offset::Immediate(sign * n * 4),
                            },
                            Al,
                        );
                    }
                }
            }
        }
    }
    let ids = cases
        .iter()
        .filter(|c| c.code != 0xbf01)
        .map(|c| c.code)
        .collect::<BTreeSet<_>>();
    let expected = if m {
        (30, 5714, 560)
    } else if thumb {
        (38, 5834, 672)
    } else {
        (74, 1366, 0)
    };
    assert_eq!((ids.len(), seen.len(), cases.len() - seen.len()), expected);
    println!(
        "{p:?} {} IDs, {} transfers, {} IT prefixes",
        ids.len(),
        seen.len(),
        cases.len() - seen.len()
    );
    cases
}

#[test]
fn transfer_cases() {
    for (p, _) in profiles() {
        inventory(p);
    }
}

#[test]
#[ignore = "Requires llvm-mc with Arm, Thumb and Armv8-M Mainline targets"]
fn llvm_transfers() {
    for (p, triple) in profiles() {
        let cases = inventory(p);
        let mut input = String::from(".syntax unified\n");
        let mut binary = String::new();
        for c in &cases {
            writeln!(input, "{}", c.text).unwrap();
            for byte in &c.bytes {
                write!(binary, "0x{byte:02x} ").unwrap();
            }
            binary.push('\n');
        }
        let listing = llvm(input, triple, "-show-encoding");
        let mut words = listing
            .lines()
            .filter_map(|s| s.split_once("encoding: ["))
            .map(|(_, tail)| tail.split_once(']').unwrap().0);
        for c in &cases {
            let expected = c
                .bytes
                .iter()
                .map(|b| format!("0x{b:02x}"))
                .collect::<Vec<_>>()
                .join(",");
            assert_eq!(words.next(), Some(expected.as_str()), "{triple} {}", c.text);
        }
        assert!(words.next().is_none());
        // llvm-mc reads little-endian instruction bytes for either triple.
        if p.options & BIG_ENDIAN == 0 {
            let listing = llvm(binary, triple, "-disassemble");
            let mut lines = listing
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('.'));
            for c in cases {
                let actual = lines.next().unwrap();
                let clean = |line: &str| line.split_ascii_whitespace().collect::<String>();
                assert_eq!(
                    clean(actual),
                    clean(&c.text),
                    "{triple} {:02x?} LLVM {actual}, Varcha {}",
                    c.bytes,
                    c.text
                );
            }
            assert!(lines.next().is_none());
        }
    }
}
