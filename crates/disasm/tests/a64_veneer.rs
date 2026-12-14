#![cfg(all(feature = "layout", feature = "arm"))]
use BranchPolicy::*;
use Expansion::{A64PageIp0, A64PageIp1, A64WideIp0, A64WideIp1};
use Statement::{Bind, Instruction as Ins, Reference};
use varcha::*;
#[path = "a64_veneer/llvm.rs"]
mod llvm;

const P: Profile = arm::A64.with_options(arm::CMPBR | arm::HBC);
const L: Label = Label(71);
const BASE: u64 = 0x20_0000;
const PAGE: u64 = 0x1000_1234;
const WIDE: u64 = 0x1234_5678_9abc_de00;
const B: u32 = 0x1400_0000;
const BL: u32 = 0x9400_0000;

fn decode(p: Profile, data: &[u8], ip: u64) -> Instruction<'_> {
    step(p, data, ip, State::default(), true).unwrap().0
}

fn run(word: u32, ip: u64, target: u64, branches: BranchPolicy) -> Outcome<(Vec<u8>, Mapping)> {
    let raw = word.to_le_bytes();
    let i = decode(P, &raw, 0x1000);
    let groups = [Block {
        base: ip,
        statements: &[Reference(i, i.operands().len() - 1, L)],
    }];
    let options = Options {
        branches,
        symbols: &[Symbol {
            label: L,
            address: target,
        }],
    };
    let mut map = [Mapping::default()];
    let mut out = [0xaa; 32];
    let needed = assemble_with(&groups, &mut map, &mut [], options).unwrap_err();
    let Error::Capacity(n) = needed.reason else {
        assert_eq!(
            assemble_with(&groups, &mut map, &mut out, options),
            Err(needed)
        );
        assert_eq!(out, [0xaa; 32]);
        return Err(needed);
    };
    let count = layout_record_count(&groups, &map).unwrap();
    assert_eq!(
        assemble_with(&groups, &mut map, &mut out[..n - 1], options),
        Err(needed)
    );
    assert_eq!(out, [0xaa; 32]);
    assert_eq!(assemble_with(&groups, &mut map, &mut out, options), Ok(n));
    assert_eq!(out[n], 0xaa);
    let mut records = Vec::new();
    visit_layout(&groups, &map, &out[..n], |r| records.push(r)).unwrap();
    assert_eq!(records.len(), count);
    let m = map[0];
    assert_eq!(
        (m.ip, m.len, m.source, m.group_len),
        (ip, n, Some((0x1000, 4)), 0)
    );
    if let Some(scratch) = m.expansion.a64_scratch() {
        let info = a64_veneer_info(&i, ip, m.expansion).unwrap();
        assert_eq!(Some(scratch), branches.a64_scratch());
        assert_eq!(info.scratch, scratch);
        assert_eq!(info.len_bytes(), n);
        assert_eq!(info.return_ip, (word == BL).then_some(ip + n as u64));
        assert_eq!(info.btype, if word == BL { 2 } else { 1 });
        assert_eq!(
            info.gpr_written,
            (1u32 << scratch) | if word == BL { 1 << 30 } else { 0 }
        );
        assert_eq!(count, 2 * (n / 4) - 1);
        let guards = usize::from(info.guard_words);
        for k in 0..n / 4 {
            let at = ip + 4 * k as u64;
            let part = Part {
                statement: 0,
                kind: PartKind::Instruction,
                ip: at,
                offset: k * 4,
                len: 4,
            };
            assert_eq!(records[2 * k], Record::Part(part));
            let x = decode(P, &out[k * 4..], at);
            assert_eq!(
                x.effects.written | x.effects.set | x.effects.cleared | x.effects.undefined,
                0
            );
            if k + 1 == n / 4 {
                assert_eq!(x.code, if word == BL { 0xd63f_0000 } else { 0xd61f_0000 });
                assert_eq!(x.operands(), [Operand::Reg(32 + u16::from(scratch))]);
                break;
            }
            let (base, t, label) = if k < guards {
                let t = ip + if k == 0 && guards == 2 { 8 } else { n as u64 };
                assert_eq!(x.operands().last(), Some(&Operand::Target(t)));
                (at, t, None)
            } else {
                assert_eq!(x.operands[0], Operand::Reg(32 + u16::from(scratch)));
                let base = if info.address_words == 4 {
                    0
                } else if k == guards {
                    at & !4095
                } else {
                    target & !4095
                };
                (base, target, Some(L))
            };
            assert_eq!(
                records[2 * k + 1],
                Record::Fixup(Fixup {
                    statement: 0,
                    kind: FieldKind::Instruction,
                    offset: k * 4,
                    len: 4,
                    base,
                    address_bits: 0,
                    target: t,
                    label
                })
            );
        }
    }
    Ok((out[..n].to_vec(), m))
}

#[test]
fn explicit_authority_only_and_no_interworking() {
    for policy in [
        Exact,
        Widen,
        Direct,
        Indirect,
        Relax,
        RelaxDirect,
        RelaxIndirect,
    ] {
        assert_eq!(policy.a64_scratch(), None);
        for op in [B, BL, 0x5400_0000] {
            assert_eq!(
                run(op, BASE, PAGE, policy).unwrap_err().reason,
                Error::Range
            );
        }
    }
    #[cfg(feature = "wip-arm32")]
    for policy in [A64VeneerIp0, A64VeneerIp1, A64BtiIp0, A64BtiIp1] {
        for (profile, raw) in [
            (arm::THUMB, &[0x00, 0xe0][..]),
            (arm::A32, &[0, 0, 0, 0xea][..]),
        ] {
            let blocks = [Block {
                base: 0,
                statements: &[Ins(decode(profile, raw, 0))],
            }];
            assert_eq!(
                assemble_with(
                    &blocks,
                    &mut [Mapping::default()],
                    &mut [0; 4],
                    Options {
                        branches: policy,
                        ..Default::default()
                    }
                )
                .unwrap_err()
                .reason,
                Error::Profile
            );
        }
        let (_, m) = run(B, 0, 0x7ff_fffc, policy).unwrap();
        assert_eq!((m.len, m.expansion), (4, Expansion::None));
        let (_, m) = run(0x5400_0000, 0, 0x800_0000, policy).unwrap();
        assert_eq!((m.len, m.expansion), (8, Expansion::ConditionalDirect));
        for w in [0x5400_000e, 0x5400_000f, 0x5400_001e, 0x5400_001f] {
            let (out, m) = run(w, 0, 0x200000, policy).unwrap();
            assert!(m.widened);
            assert_eq!((m.len, m.expansion), (4, Expansion::None));
            assert_eq!(decode(P, &out, 0).code, B);
        }
        for target in [1, 2, 3, PAGE + 1, WIDE + 2] {
            assert_eq!(
                run(B, BASE, target, policy).unwrap_err().reason,
                Error::Alignment
            );
        }
    }
}

#[test]
fn boundaries_and_clobber_contract() {
    for (policy, page, wide) in [
        (A64VeneerIp0, A64PageIp0, A64WideIp0),
        (A64VeneerIp1, A64PageIp1, A64WideIp1),
    ] {
        for (ip, target, kind) in [
            (0, 0x800_0000, page),
            (0x800_0004, 0, page),
            (0xffc, 0xffff_fffc, page),
            (0xffc, 0x1_0000_0000, wide),
            (0x1_0000_0ffc, 0, page),
            (0x1_0000_1000, 0, wide),
            (0x1000, 0x8000_0000_0000_0000, wide),
        ] {
            for op in [B, BL] {
                assert_eq!(run(op, ip, target, policy).unwrap().1.expansion, kind);
            }
        }
        // The guard moves the ADRP to a different page.
        let m = run(0x5400_0001, 0xffc, 0x1_0000_0000, policy).unwrap().1;
        assert_eq!((m.len, m.expansion), (16, page));
        // A conditional test may read the same X register before it is overwritten.
        let scratch = policy.a64_scratch().unwrap();
        let data = run(0xb400_0000 | u32::from(scratch), BASE, WIDE, policy)
            .unwrap()
            .0;
        assert_eq!(
            decode(P, &data, BASE).operands[0],
            Operand::Reg(32 + u16::from(scratch))
        );
    }
    assert_eq!(
        run(B, u64::MAX - 7, WIDE, A64VeneerIp0).unwrap_err().reason,
        Error::Overflow
    );
    let (b, _) = run(B, BASE, PAGE, A64VeneerIp0).unwrap();
    // LLD 21.1.0 PIC branch thunk at 0x200004 for destination 0x10001234.
    assert_eq!(
        b,
        [0x10, 0xf0, 7, 0xb0, 0x10, 0xd2, 8, 0x91, 0, 2, 0x1f, 0xd6]
    );
    let (bl, _) = run(BL, BASE, PAGE, A64VeneerIp0).unwrap();
    assert_eq!(&bl[..8], &b[..8]);
    assert_eq!(&bl[8..], &[0, 2, 0x3f, 0xd6]);
}

#[test]
fn predicates_guards_and_disabled_features() {
    for (word, guards) in [
        (0x5400_0000, 1),
        (0x5400_0012, 1),
        (0x3500_0001, 1),
        (0xb6f8_0001, 1),
        (0x7402_c001, 1),
        (0xf500_0003, 1),
        (0xf51f_8001, 2),
        (0x7520_0002, 2),
        (0xf55f_8003, 2),
        (0x7560_0004, 2),
        (0x5400_000e, 0),
        (0x5400_001f, 0),
    ] {
        for (target, body) in [(PAGE, 12), (WIDE, 20)] {
            let (out, m) = run(word, BASE, target, A64VeneerIp1).unwrap();
            assert_eq!(out.len(), body + guards * 4);
            assert_eq!(m.widened, guards == 0);
        }
    }
    for word in [0x5400_0010u32, 0xf51f_8001] {
        let raw = word.to_le_bytes();
        let i = decode(arm::A64, &raw, 0);
        assert!(!i.available);
        let groups = [Block {
            base: 0,
            statements: &[Reference(i, i.operands().len() - 1, L)],
        }];
        let opts = Options {
            branches: A64VeneerIp1,
            symbols: &[Symbol {
                label: L,
                address: WIDE,
            }],
        };
        assert_eq!(
            assemble_with(&groups, &mut [Mapping::default()], &mut [], opts)
                .unwrap_err()
                .reason,
            Error::Profile
        );
        assert_eq!(a64_veneer_info(&i, 0, A64PageIp1), Err(Error::Profile));
    }
}

#[test]
fn guarded_landing_checks_reside_at_the_final_address() {
    for policy in [A64BtiIp0, A64BtiIp1] {
        for word in [B, BL, 0x5400_0000, 0xf51f_8001] {
            let code = word.to_le_bytes();
            let i = decode(P, &code, 0);
            let block = Block {
                base: BASE,
                statements: &[Reference(i, i.operands().len() - 1, L)],
            };
            for (hint, allowed) in [
                (0xd503_201fu32, false),   // nop
                (0xd503_241f, false),      // bti without an operand
                (0xd503_245f, true),       // bti c
                (0xd503_249f, word != BL), // bti j
                (0xd503_24df, true),       // bti jc
            ] {
                let bytes = hint.to_le_bytes();
                let mut dest = decode(P, &bytes, 4);
                let options = Options {
                    branches: policy,
                    ..Default::default()
                };
                let groups = [
                    block,
                    Block {
                        base: WIDE,
                        statements: &[Bind(L), Ins(dest)],
                    },
                ];
                let mut map = [Mapping::default(); 3];
                let mut out = [0xcc; 32];
                let result = assemble_with(&groups, &mut map, &mut out, options);
                if allowed {
                    let n = result.unwrap();
                    assert_eq!(&out[n - 4..n], &bytes);
                    assert_eq!(map[0].expansion.a64_scratch(), policy.a64_scratch());
                } else {
                    assert_eq!(
                        result,
                        Err(Failure {
                            statement: 0,
                            reason: Error::Context
                        })
                    );
                    assert_eq!(out, [0xcc; 32]);
                }
                // Validate an edit rather than reading the old raw BTI.
                if hint == 0xd503_245f {
                    dest.operands[0] = Operand::Imm(32);
                    let edited = [
                        block,
                        Block {
                            base: WIDE,
                            statements: &[Bind(L), Ins(dest)],
                        },
                    ];
                    assert_eq!(
                        assemble_with(&edited, &mut map, &mut [], options)
                            .unwrap_err()
                            .reason,
                        Error::Context
                    );
                }
            }
            assert_eq!(
                run(word, BASE, PAGE, policy).unwrap_err().reason,
                Error::Context
            );
        }
    }
}

#[test]
fn internal_relocation_follows_only_instruction_starts() {
    // Implicit B to the next source word, moved to a separate block.
    let branch = decode(P, &[1, 0, 0, 0x14], 0x1000);
    let landing = decode(P, &[0x5f, 0x24, 3, 0xd5], 0x1004);
    let groups = [
        Block {
            base: BASE,
            statements: &[Ins(branch)],
        },
        Block {
            base: WIDE,
            statements: &[Ins(landing)],
        },
    ];
    let mut map = [Mapping::default(); 2];
    let mut out = [0; 24];
    let options = Options {
        branches: A64BtiIp0,
        ..Default::default()
    };
    assert_eq!(
        assemble_with(&groups, &mut [], &mut out, options),
        Err(Failure {
            statement: 0,
            reason: Error::Scratch(2)
        })
    );
    assert_eq!(assemble_with(&groups, &mut map, &mut out, options), Ok(24));
    assert_eq!(map[0].expansion, A64WideIp0);
    assert_eq!(map[1].offset, 20);
    assert_eq!(layout_record_count(&groups, &map), Ok(10));
    let mut fields = 0;
    visit_layout(&groups, &map, &out, |r| {
        if let Record::Fixup(f) = r {
            assert_eq!((f.label, f.target), (None, WIDE));
            fields += 1;
        }
    })
    .unwrap();
    assert_eq!(fields, 4);
    // Mutating just BR to use a different scratch register invalidates the record walk.
    out[16] ^= 32;
    assert_eq!(
        visit_layout(&groups, &map, &out, |_| {})
            .unwrap_err()
            .reason,
        Error::Context
    );
    #[cfg(all(feature = "relocate", feature = "alloc"))]
    {
        let inputs = [
            CodeBlock {
                profile: P,
                ip: 0x1000,
                base: BASE,
                bytes: branch.bytes,
            },
            CodeBlock {
                profile: P,
                ip: 0x1004,
                base: WIDE,
                bytes: landing.bytes,
            },
        ];
        let (bytes, moved) = relocate_owned_with(&inputs, options).unwrap();
        out[16] ^= 32;
        assert_eq!(bytes, out);
        assert_eq!(map[..], moved);
    }
}

#[test]
fn reject_control_entries_into_veneers_and_unexecutable_data() {
    let source = decode(P, &[0, 0, 0, 0x14], 0x1000);
    let incoming = decode(P, &[0, 0, 0, 0x94], 0x1004);
    let block = Block {
        base: BASE,
        statements: &[Reference(source, 0, L)],
    };
    let mut map = [Mapping::default(); 4];
    let mut out = [0xcc; 48];
    for offset in [4, 8, 12, 16] {
        let options = Options {
            branches: A64VeneerIp0,
            symbols: &[
                Symbol {
                    label: L,
                    address: WIDE,
                },
                Symbol {
                    label: Label(5),
                    address: BASE + offset,
                },
            ],
        };
        let groups = [
            block,
            Block {
                base: BASE + 64,
                statements: &[Reference(incoming, 0, Label(5))],
            },
        ];
        assert_eq!(
            assemble_with(&groups, &mut map, &mut out, options),
            Err(Failure {
                statement: 1,
                reason: Error::Context
            })
        );
        assert_eq!(out, [0xcc; 48]);
    }
    let opts = Options {
        branches: A64VeneerIp1,
        symbols: &[Symbol {
            label: L,
            address: WIDE,
        }],
    };
    let data = Statement::Data(&[0x5f, 0x24, 3, 0xd5]);
    let groups = [
        block,
        Block {
            base: WIDE,
            statements: &[data],
        },
    ];
    assert_eq!(
        assemble_with(&groups, &mut map, &mut out, opts)
            .unwrap_err()
            .reason,
        Error::Context
    );
    let paired = [
        Ins(decode(P, &[3, 0, 0, 0x90], 0x1004)),
        Ins(decode(P, &[0x64, 0, 0, 0x91], 0x1008)),
    ];
    let groups = [
        block,
        Block {
            base: WIDE - 4,
            statements: &paired,
        },
    ];
    assert_eq!(
        assemble_with_pairs(
            &groups,
            &mut map,
            &mut out,
            opts,
            &[PagePair::absolute(1, WIDE, 0)]
        )
        .unwrap_err()
        .reason,
        Error::Context
    );
    assert_eq!(out, [0xcc; 48]);
}

#[test]
fn expansion_growth_moves_another_label_and_rechecks_alignment() {
    let jump = decode(P, &[0, 0, 0, 0x14], 0x1000);
    let page = decode(P, &[3, 0, 0, 0x90], 0x1004);
    let load = decode(P, &[0x64, 0, 0x40, 0xf9], 0x1008);
    let blocks = [Block {
        base: 0xff0,
        statements: &[
            Reference(jump, 0, L),
            Ins(page),
            Ins(load),
            Statement::Align {
                alignment: 8,
                fill: 0x55,
            },
            Bind(Label(5)),
        ],
    }];
    let opts = Options {
        branches: A64VeneerIp0,
        symbols: &[Symbol {
            label: L,
            address: WIDE,
        }],
    };
    let mut out = [0; 32];
    let mut map = [Mapping::default(); 5];
    let pairs = [PagePair::new(1, Label(5), 0)];
    assert_eq!(
        assemble_with_pairs(&blocks, &mut map, &mut out, opts, &pairs),
        Ok(32)
    );
    assert_eq!(map[4].ip, 0x1010);
    assert_eq!(&out[28..], &[0x55; 4]);
    assert_eq!(layout_record_count(&blocks, &map), Ok(14));
    visit_layout_with_pairs(&blocks, &map, &out, opts, &pairs, |r| {
        if let Record::Fixup(f) = r {
            assert_eq!(f.target, if f.label == Some(L) { WIDE } else { 0x1010 });
        }
    })
    .unwrap();
}
