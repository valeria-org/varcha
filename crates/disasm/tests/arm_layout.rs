#![cfg(all(feature = "layout", feature = "arm"))]
use varcha::*;
#[path = "arm_layout/llvm.rs"]
mod llvm;

const FAR: u64 = 0x20_0000;
const DEST: Label = Label(1);

fn case(
    p: Profile,
    raw: &[u8],
    target: u64,
    branches: BranchPolicy,
) -> Outcome<(Vec<u8>, Mapping)> {
    let (i, _) = step(p, raw, 0x4000, State::default(), true).unwrap();
    let index = i.operands().len() - 1;
    let blocks = [Block {
        base: 0,
        statements: &[Statement::Reference(i, index, DEST)],
    }];
    let opts = Options {
        branches,
        symbols: &[Symbol {
            label: DEST,
            address: target,
        }],
    };
    let mut m = [Mapping::default()];
    let mut out = [0xcc; 14];
    let needed = assemble_with(&blocks, &mut m, &mut [], opts).unwrap_err();
    let Error::Capacity(n) = needed.reason else {
        assert_eq!(assemble_with(&blocks, &mut m, &mut out, opts), Err(needed));
        assert_eq!(out, [0xcc; 14]);
        return Err(needed);
    };
    let count = layout_record_count(&blocks, &m).unwrap();
    assert_eq!(
        assemble_with(&blocks, &mut m, &mut out[..n - 1], opts),
        Err(needed)
    );
    assert_eq!(out, [0xcc; 14]);
    assert_eq!(assemble_with(&blocks, &mut m, &mut out, opts), Ok(n));
    assert_eq!(out[n], 0xcc);
    let mut records = Vec::new();
    visit_layout(&blocks, &m, &out[..n], |r| records.push(r)).unwrap();
    assert_eq!(count, records.len());
    let pair = m[0].expansion == Expansion::ConditionalDirect;
    let triple = m[0].expansion == Expansion::CountedDirect;
    assert_eq!(
        count,
        if triple {
            6
        } else if pair {
            4
        } else {
            2
        }
    );
    for (pos, &r) in records.as_chunks::<2>().0.iter().enumerate() {
        let start = if triple {
            pos * 4
        } else if pos == 0 {
            0
        } else {
            n - 4
        };
        let local = pair && pos == 0 || triple && pos < 2;
        let len = if triple {
            4
        } else if local {
            n - 4
        } else {
            n - start
        };
        assert_eq!(
            r,
            [
                Record::Part(Part {
                    kind: PartKind::Instruction,
                    statement: 0,
                    offset: start,
                    ip: start as u64,
                    len
                }),
                Record::Fixup(Fixup {
                    statement: 0,
                    kind: FieldKind::Instruction,
                    offset: start,
                    len,
                    base: start as u64,
                    address_bits: 0,
                    target: if triple && pos == 0 {
                        8
                    } else if local {
                        n as u64
                    } else {
                        target
                    },
                    label: (!local).then_some(DEST)
                }),
            ]
        );
    }
    Ok((out[..n].to_vec(), m[0]))
}

// Literal byte oracles from LLVM MC 21.1.0, aarch64 and thumbv7.
// The wide B follows the guard, so its PC input changes with guard width.
#[test]
fn direct_pairs_and_thumb_widening() {
    use BranchPolicy::*;
    let a = arm::A64;
    #[cfg(feature = "wip-arm32")]
    let t = arm::THUMB;
    for (p, raw, want) in [
        (
            a,
            &[0, 0, 0, 0x54][..],
            &[0x41, 0, 0, 0x54, 0xff, 0xff, 7, 0x14][..],
        ),
        (
            a,
            &[3, 0, 0, 0xb4],
            &[0x43, 0, 0, 0xb5, 0xff, 0xff, 7, 0x14],
        ),
        (
            a,
            &[3, 0, 0x68, 0xb7],
            &[0x43, 0, 0x68, 0xb6, 0xff, 0xff, 7, 0x14],
        ),
        #[cfg(feature = "wip-arm32")]
        (t, &[0, 0xd1], &[0, 0xf0, 2, 0x80, 0xff, 0xf1, 0xfc, 0xbf]),
        #[cfg(feature = "wip-arm32")]
        (t, &[3, 0xb1], &[0x0b, 0xb9, 0xff, 0xf1, 0xfd, 0xbf]),
        #[cfg(feature = "wip-arm32")]
        (
            t.with_options(arm::BIG_ENDIAN),
            &[0xb1, 3],
            &[0xb9, 0x0b, 0xf1, 0xff, 0xbf, 0xfd],
        ),
    ] {
        assert_eq!(case(p, raw, FAR, Widen).unwrap_err().reason, Error::Range);
        for policy in [Direct, Indirect] {
            let (out, m) = case(p, raw, FAR, policy).unwrap();
            assert_eq!(out, want);
            assert_eq!(m.expansion, Expansion::ConditionalDirect);
            assert_eq!(m.widened, raw == [0, 0xd1]);
        }
    }
    #[cfg(feature = "wip-arm32")]
    for (opcode, last) in [(0xd0, 0x87), (0xe0, 0xbf)] {
        let raw = [0, opcode];
        assert_eq!(case(t, &raw, 4096, Exact).unwrap_err().reason, Error::Range);
        let (out, m) = case(t, &raw, 4096, Widen).unwrap();
        assert_eq!(out, [0, 0xf0, 0xfe, last]);
        assert!(m.widened);
        assert_eq!(m.expansion, Expansion::None);
    }
}

#[test]
fn every_condition_and_test_bit_preserves_its_inputs() {
    for cc in 0..14u8 {
        for (p, raw) in [
            (arm::A64, &[cc, 0, 0, 0x54][..]),
            (arm::A64.with_options(arm::HBC), &[cc | 16, 0, 0, 0x54]),
            #[cfg(feature = "wip-arm32")]
            (arm::THUMB, &[0, 0xd0 | cc]),
            #[cfg(feature = "wip-arm32")]
            (arm::THUMB.with_options(arm::M_PROFILE), &[0, 0xd0 | cc]),
        ] {
            let (out, _) = case(p, raw, FAR, BranchPolicy::Direct).unwrap();
            let original = step(p, raw, 0, State::default(), true).unwrap().0;
            let skip = step(p, &out, 0, State::default(), true).unwrap().0;
            assert_eq!(arm::condition(&skip), Some(cc ^ 1));
            assert_eq!(skip.effects, original.effects);
        }
    }
    for base in [0x3600_0000u32, 0x3700_0000] {
        for bit in 0..64 {
            for reg in 0..32 {
                let w = base | (bit & 32) << 26 | (bit & 31) << 19 | reg;
                let (out, _) = case(arm::A64, &w.to_le_bytes(), FAR, BranchPolicy::Direct).unwrap();
                assert_eq!(&out[..4], &((w ^ 1 << 24) | 2 << 5).to_le_bytes());
            }
        }
    }
}

#[test]
fn range_alignment_and_always_conditions() {
    use BranchPolicy::*;
    let a = arm::A64;
    #[cfg(feature = "wip-arm32")]
    let t = arm::THUMB;
    // The signed immediate of the second branch is measured from its own PC.
    for (p, raw, pc, reach, step) in [
        (a, &[0, 0, 0, 0x54][..], 4u64, 1 << 27, 4),
        (a, &[3, 0, 0, 0xb4], 4, 1 << 27, 4),
        (a, &[3, 0, 0x68, 0xb7], 4, 1 << 27, 4),
        #[cfg(feature = "wip-arm32")]
        (t, &[0, 0xd0], 8, 1 << 24, 2),
        #[cfg(feature = "wip-arm32")]
        (t, &[0, 0xb1], 6, 1 << 24, 2),
    ] {
        let max = pc + reach - step;
        assert!(case(p, raw, max, Direct).is_ok());
        assert_eq!(
            case(p, raw, max + step, Indirect).unwrap_err().reason,
            Error::Range
        );
        assert_eq!(
            case(p, raw, max - 1, Direct).unwrap_err().reason,
            Error::Alignment
        );
        let min = p.next_ip(0, pc.wrapping_sub(reach));
        assert!(case(p, raw, min, Direct).is_ok());
        assert_eq!(
            case(p, raw, min - step, Direct).unwrap_err().reason,
            Error::Range
        );
    }
    for cc in [14, 15] {
        assert_eq!(
            case(a, &[cc, 0, 0, 0x54], FAR, Direct).unwrap_err().reason,
            Error::Range
        );
    }
    #[cfg(feature = "wip-arm32")]
    assert_eq!(
        case(t, &[0, 0xb1], 1 << 32, Direct).unwrap_err().reason,
        Error::Range
    );
}

#[cfg(feature = "wip-arm32")]
#[test]
fn relocation_rebinds_only_the_external_edge() {
    let p = arm::THUMB;
    let i = step(p, &[0, 0xb1], 0, State::default(), true).unwrap().0;
    let dest = step(p, &[0, 0xbf], 4, State::default(), true).unwrap().0;
    let blocks = [
        Block {
            base: 0x1000,
            statements: &[Statement::Instruction(i)],
        },
        Block {
            base: 0x100,
            statements: &[Statement::Instruction(dest)],
        },
    ];
    let mut map = [Mapping::default(); 2];
    let mut out = [0; 8];
    let options = Options {
        branches: BranchPolicy::Direct,
        ..Options::default()
    };
    assert_eq!(assemble_with(&blocks, &mut map, &mut out, options), Ok(8));
    let mut targets = Vec::new();
    visit_layout(&blocks, &map, &out, |r| {
        if let Record::Fixup(f) = r {
            targets.push(f.target)
        }
    })
    .unwrap();
    assert_eq!(targets, [0x1006, 0x100]);
    // IT groups retain their original widths.
    let (it, state) = step(p, &[8, 0xbf], 0, State::default(), true).unwrap();
    let (tail, _) = step(p, &[0, 0xe0], 2, state, true).unwrap();
    let group = [Block {
        base: 0x1000,
        statements: &[Statement::Instruction(it), Statement::Instruction(tail)],
    }];
    let old = out;
    assert_eq!(
        assemble_with(&group, &mut map, &mut out, options)
            .unwrap_err()
            .reason,
        Error::Range
    );
    assert_eq!(out, old);
}

#[cfg(feature = "wip-arm32")]
#[test]
fn thumb_address_widening_covers_unaligned_data_without_relaxing_branches() {
    use BranchPolicy::*;
    for big in [false, true] {
        let p = arm::THUMB.with_options(if big { arm::BIG_ENDIAN } else { 0 });
        let src = if big { [0xa1, 0] } else { [0, 0xa1] };
        for (target, error) in [
            (0, Error::Range),
            (0x800, Error::Range),
            (0x409, Error::Alignment),
            (5, Error::Alignment),
            (0xffff_ffff, Error::Alignment),
        ] {
            assert_eq!(case(p, &src, target, Exact).unwrap_err().reason, error);
            let (out, m) = case(p, &src, target, Widen).unwrap();
            assert!(m.widened);
            assert_eq!(out.len(), 4);
            let (i, _) = step(p, &out, 0, State::default(), true).unwrap();
            assert_eq!(i.mnemonic, "adr.w");
            assert_eq!(i.operands(), [Operand::Reg(1), Operand::Target(target)]);
        }
        let (_, m) = case(p, &src, 1024, Widen).unwrap();
        assert!(!m.widened);
        assert_eq!(
            case(p, &src, 4100, Direct).unwrap_err().reason,
            Error::Range
        );
        let b = if big { [0xe0, 0] } else { [0, 0xe0] };
        assert_eq!(case(p, &b, 5, Widen).unwrap_err().reason, Error::Alignment);
    }
}

#[test]
fn conditional_compare_widening_boundaries() {
    let p = arm::A64.with_options(arm::CMPBR | arm::HBC);
    for (word, first, triple) in [
        (0x5400_0012u32, 0x5400_0053u32, false),
        (0x7402_c001, 0x7421_c042, false),
        (0x75df_8003, 0x75ff_8043, false),
        (0xf500_0003, 0xf520_8043, false),
        (0xf560_8001, 0xf540_0041, false),
        (0xf51f_8001, 0xf51f_8041, true),
        (0x7520_0002, 0x7520_0042, true),
        (0xf55f_8003, 0xf55f_8043, true),
        (0x7560_0004, 0x7560_0044, true),
    ] {
        let raw = word.to_le_bytes();
        let (bytes, map) = case(p, &raw, FAR, BranchPolicy::Direct).unwrap();
        assert_eq!(&bytes[..4], &first.to_le_bytes());
        if triple {
            assert_eq!(map.expansion, Expansion::CountedDirect);
            assert_eq!(&bytes[4..8], &0x1400_0002u32.to_le_bytes());
        } else {
            assert_eq!(map.expansion, Expansion::ConditionalDirect);
        }
        let (near, map) = case(p, &raw, 1020, BranchPolicy::Direct).unwrap();
        assert_eq!(map.expansion, Expansion::None);
        assert_eq!(&near, &(word | 0x1fe0).to_le_bytes());
        if word >> 24 != 0x54 {
            assert_eq!(
                case(p, &raw, 1024, BranchPolicy::Widen).unwrap_err().reason,
                Error::Range
            );
            assert_eq!(
                case(p, &raw, 2, BranchPolicy::Direct).unwrap_err().reason,
                Error::Alignment
            );
        }
    }
}

#[test]
fn authentication_modifier_follows_moved_signing_address() {
    let p = arm::A64.with_options(arm::PAUTH_LR);
    for key in [0xf380_001fu32, 0xf3a0_001f, 0x5500_001f, 0x5520_001f] {
        let signature = (0xdac1_a3feu32 | (key >> 11 & 0x400)).to_le_bytes();
        let check = (key | 4 << 5).to_le_bytes();
        let sign = step(p, &signature, 0x1000, State::default(), true)
            .unwrap()
            .0;
        let auth = step(p, &check, 0x1010, State::default(), true).unwrap().0;
        let mut blocks = [
            Block {
                base: 0x2000,
                statements: &[Statement::Instruction(sign)],
            },
            Block {
                base: 0x2040,
                statements: &[Statement::Instruction(auth)],
            },
        ];
        let mut map = [Mapping::default(); 2];
        let mut out = [0; 8];
        assert_eq!(
            assemble_with(&blocks, &mut map, &mut out, Options::default()),
            Ok(8)
        );
        assert_eq!(&out[..4], &signature);
        assert_eq!(&out[4..], &(key | 16 << 5).to_le_bytes());
        let mut targets = Vec::new();
        visit_layout(&blocks, &map, &out, |record| {
            if let Record::Fixup(f) = record {
                targets.push((f.statement, f.target));
            }
        })
        .unwrap();
        assert_eq!(targets, [(1, 0x2000)]);
        // The encoded displacement only points backwards.
        let old = out;
        blocks[0].base = 0x2044;
        assert_eq!(
            assemble_with(&blocks, &mut map, &mut out, Options::default())
                .unwrap_err()
                .reason,
            Error::Range
        );
        assert_eq!(out, old);
    }
}
