#![cfg(all(feature = "layout", feature = "arm"))]
use Statement::{Bind, Instruction as Ins, Reference};
use varcha::*;

// The unrelocated words below are AArch64 LLVM MC assembly of
// adrp x3, #0 and add x4, x3, #0 / ldr x4, [x3] / str q5, [x3].
const ADD: [u8; 8] = [3, 0, 0, 0x90, 0x64, 0, 0, 0x91];
const LOAD: [u8; 8] = [3, 0, 0, 0x90, 0x64, 0, 0x40, 0xf9];
const STORE: [u8; 8] = [3, 0, 0, 0x90, 0x65, 0, 0x80, 0x3d];
const L: Label = Label(73);

fn decode(bytes: &[u8], ip: u64) -> Instruction<'_> {
    step(arm::A64, bytes, ip, State::default(), true).unwrap().0
}
fn templates(bytes: &[u8; 8]) -> [Statement<'_>; 2] {
    [Ins(decode(bytes, 0)), Ins(decode(&bytes[4..], 4))]
}
fn check_failure(
    blocks: &[Block<'_>],
    options: Options<'_>,
    pairs: &[PagePair],
    statement: usize,
    reason: Error,
) {
    let mut out = [0xaa; 64];
    let mut map = [Mapping::default(); 12];
    assert_eq!(
        assemble_with_pairs(blocks, &mut map, &mut out, options, pairs),
        Err(Failure { statement, reason })
    );
    assert_eq!(out, [0xaa; 64]);
}

#[test]
fn label_with_addend_carries_across_page_and_records_complete_address() {
    let members = templates(&LOAD);
    let groups = [Block {
        base: 0xffc,
        statements: &members,
    }];
    let options = Options {
        symbols: &[Symbol {
            label: L,
            address: 0xff8,
        }],
        ..Default::default()
    };
    let pairs = [PagePair::new(0, L, 32)];
    let mut map = [Mapping::default(); 2];
    let mut out = [0xaa; 8];

    // Without an explicit association the original page and offset are retained.
    assert_eq!(assemble_with(&groups, &mut map, &mut out, options), Ok(8));
    assert_eq!(out, LOAD);
    assert_eq!(layout_record_count(&groups, &map), Ok(3));
    assert_eq!(map[0].group_len, 0);

    assert_eq!(
        assemble_with_pairs(&groups, &mut map[..1], &mut out, options, &pairs),
        Err(Failure {
            statement: 0,
            reason: Error::Scratch(2)
        })
    );
    assert_eq!(out, LOAD);
    assert_eq!(
        assemble_with_pairs(&groups, &mut map, &mut out[..7], options, &pairs),
        Err(Failure {
            statement: 2,
            reason: Error::Capacity(8)
        })
    );
    assert_eq!(out, LOAD);
    assert_eq!(layout_record_count(&groups, &map), Ok(4));
    assert_eq!(
        assemble_with_pairs(&groups, &mut map, &mut out, options, &pairs),
        Ok(8)
    );
    assert_eq!(out, [3, 0, 0, 0xb0, 0x64, 0x0c, 0x40, 0xf9]);
    assert_eq!(
        map.map(|m| (m.ip, m.group_len, m.group_index)),
        [(0xffc, 2, 0), (0x1000, 2, 1)]
    );
    let mut records = Vec::new();
    visit_layout_with_pairs(&groups, &map, &out, options, &pairs, |r| records.push(r)).unwrap();
    assert_eq!(records.len(), 4);
    for index in 0..2 {
        assert_eq!(
            records[index * 2],
            Record::Part(Part {
                statement: index,
                kind: PartKind::Instruction,
                ip: map[index].ip,
                offset: index * 4,
                len: 4
            })
        );
        assert_eq!(
            records[index * 2 + 1],
            Record::Fixup(Fixup {
                statement: index,
                kind: FieldKind::Instruction,
                offset: index * 4,
                len: 4,
                base: (index as u64) * 4096,
                address_bits: 0,
                target: 0x1018,
                label: Some(L)
            })
        );
    }
    let mut fields = 0;
    visit_layout(&groups, &map, &out, |r| {
        if let Record::Fixup(f) = r {
            assert_eq!((f.label, f.target), (None, 0x1018));
            fields += 1;
        }
    })
    .unwrap();
    assert_eq!(fields, 2);
    assert_eq!(
        visit_layout_with_pairs(&groups, &map, &out, options, &[], |_| {})
            .unwrap_err()
            .reason,
        Error::Context
    );
    out[5] = 0;
    assert_eq!(
        visit_layout_with_pairs(&groups, &map, &out, options, &pairs, |_| {})
            .unwrap_err()
            .reason,
        Error::Context
    );
    assert_eq!(
        visit_layout(&groups, &map, &out[..7], |_| {})
            .unwrap_err()
            .reason,
        Error::Truncated
    );
}

#[test]
fn strict_address_space_and_page_reach() {
    for (ip, address, addend, result) in [
        (0x1_0000_0ffcu64, 0, 0, Ok(8)), // -2^20 pages
        (0x1_0000_1000, 0xfff, 0, Err(Error::Range)),
        (0xffc, 0xffff_ffff, 0, Ok(8)),
        (0xffc, 0x1_0000_0000, 0, Err(Error::Range)),
        (0, u64::MAX, 0, Err(Error::Range)), // no modular PC subtraction
        (u64::MAX - 11, 0, 0, Err(Error::Range)),
        (u64::MAX - 11, u64::MAX, 0, Ok(8)),
        (0, u64::MAX, 1, Err(Error::Overflow)),
        (0, 0, -1, Err(Error::Overflow)),
        (0, 1 << 63, i64::MIN, Ok(8)),
        (0, 1, i64::MIN, Err(Error::Overflow)),
        (2, 0, 0, Err(Error::Alignment)),
    ] {
        let groups = [Block {
            base: ip,
            statements: &templates(&ADD),
        }];
        let pairs = [PagePair::absolute(0, address, addend)];
        let mut out = [0xaa; 8];
        let r = assemble_with_pairs(
            &groups,
            &mut [Mapping::default(); 2],
            &mut out,
            Options::default(),
            &pairs,
        );
        assert_eq!(
            r,
            result.map_err(|reason| Failure {
                statement: 0,
                reason
            }),
            "ip={ip:x}, address={address:x}"
        );
        if result.is_ok() {
            let pair = arm::page::Head::new(decode(&out, ip))
                .unwrap()
                .pair(decode(&out[4..], ip + 4))
                .unwrap();
            assert_eq!(pair.address(), address.checked_add_signed(addend).unwrap());
        } else {
            assert_eq!(out, [0xaa; 8]);
        }
    }
}

#[test]
fn split_groups_conflicts_and_unresolved_names() {
    let [a, b] = templates(&ADD);
    let default = Options::default();
    let pair = PagePair::absolute(0, 0x1234, 0);
    check_failure(
        &[Block {
            base: 0,
            statements: &[a],
        }],
        default,
        &[pair],
        0,
        Error::Context,
    );
    check_failure(
        &[
            Block {
                base: 0,
                statements: &[a],
            },
            Block {
                base: 4,
                statements: &[b],
            },
        ],
        default,
        &[pair],
        1,
        Error::Context,
    );
    for gap in [
        Bind(L),
        Statement::Data(&[]),
        Statement::Align {
            alignment: 4,
            fill: 0,
        },
    ] {
        check_failure(
            &[Block {
                base: 0,
                statements: &[a, gap, b],
            }],
            default,
            &[pair],
            1,
            Error::Context,
        );
    }
    let blocks = [Block {
        base: 0,
        statements: &[a, b],
    }];
    check_failure(&blocks, default, &[pair, pair], 0, Error::Overlap);
    check_failure(
        &blocks,
        default,
        &[PagePair::new(usize::MAX, L, 0)],
        usize::MAX,
        Error::Context,
    );
    check_failure(
        &blocks,
        default,
        &[PagePair::new(0, L, 0)],
        0,
        Error::Unbound,
    );
    check_failure(
        &blocks,
        default,
        &[PagePair::source(0, 0x80, 0)],
        0,
        Error::Unbound,
    );
    check_failure(
        &blocks,
        default,
        &[PagePair::source(0, 1, 0)],
        0,
        Error::Context,
    );
    check_failure(
        &blocks,
        default,
        &[PagePair::source(0, 4, 0)],
        0,
        Error::Context,
    );
    check_failure(
        &[Block {
            base: 0,
            statements: &[Reference(a.instruction().unwrap(), 1, L), b],
        }],
        default,
        &[pair],
        0,
        Error::Context,
    );
    let c = Ins(decode(&ADD[4..], 8));
    check_failure(
        &[Block {
            base: 0,
            statements: &[a, c],
        }],
        default,
        &[pair],
        1,
        Error::Context,
    );
    let mut c = b.instruction().unwrap();
    c.bytes = &[];
    check_failure(
        &[Block {
            base: 0,
            statements: &[a, Ins(c)],
        }],
        default,
        &[pair],
        1,
        Error::Context,
    );
    c.bytes = &ADD[4..];
    c.profile = arm::A64.with_options(arm::NO_FP);
    check_failure(
        &[Block {
            base: 0,
            statements: &[a, Ins(c)],
        }],
        default,
        &[pair],
        1,
        Error::Profile,
    );
}

#[test]
fn only_unsigned_lo12_consumers_with_matching_base() {
    let pair = [PagePair::absolute(0, 0x2030, 0)];
    let a = templates(&ADD)[0];
    for (word, reason) in [
        (0x9100_0084u32, Error::Operand), // add x4,x4,0
        (0x1100_0064, Error::Operand),    // 32-bit
        (0xb100_0064, Error::Operand),    // adds
        (0x9140_0064, Error::Operand),    // shift
        (0xf940_0084, Error::Operand),    // unrelated base
        (0xf840_1064, Error::Operand),    // ldur
        (0xf840_8c64, Error::Operand),    // pre-index
        (0xf860_6864, Error::Operand),    // register offset
        (0xf980_0060, Error::Operand),    // prfm
        (0xf908_0064, Error::Range),      // byte displacement 4096
    ] {
        let bytes = word.to_le_bytes();
        let b = Ins(decode(&bytes, 4));
        check_failure(
            &[Block {
                base: 0,
                statements: &[a, b],
            }],
            Options::default(),
            &pair,
            1,
            reason,
        );
    }
    for high in [[31, 0, 0, 0x90], [3, 0, 0, 0x10]] {
        check_failure(
            &[Block {
                base: 0,
                statements: &[Ins(decode(&high, 0)), templates(&ADD)[1]],
            }],
            Options::default(),
            &pair,
            0,
            Error::Operand,
        );
    }
    let mut low = templates(&LOAD)[1].instruction().unwrap();
    if let Operand::Mem(ref mut m) = low.operands[1] {
        m.width = 8;
    }
    check_failure(
        &[Block {
            base: 0,
            statements: &[a, Ins(low)],
        }],
        Options::default(),
        &pair,
        1,
        Error::Operand,
    );
}

#[test]
fn branch_growth_and_alignment_recompute_both_halves() {
    // At first the label is at 0xffc. Expanding the conditional transfer
    // moves it to the next page, fixing the Q transfer's alignment too.
    let [a, b] = templates(&STORE);
    let branch = decode(&[0, 0, 0, 0x54], 8);
    let statements = [Reference(branch, 0, Label(4)), a, b, Bind(L)];
    let blocks = [Block {
        base: 0xff0,
        statements: &statements,
    }];
    let options = Options {
        branches: BranchPolicy::Direct,
        symbols: &[Symbol {
            label: Label(4),
            address: 0x200000,
        }],
    };
    let mut map = [Mapping::default(); 4];
    let mut out = [0; 16];
    for addend in [0, -4096] {
        let pairs = [PagePair::new(1, L, addend)];
        assert_eq!(
            assemble_with_pairs(&blocks, &mut map, &mut out, options, &pairs),
            Ok(16)
        );
        assert_eq!(map[0].expansion, Expansion::ConditionalDirect);
        assert_eq!(map[3].ip, 0x1000);
        let target = if addend == 0 { 0x1000 } else { 0 };
        assert_eq!(out[11], if addend == 0 { 0xb0 } else { 0x90 });
        assert_eq!(&out[12..], &STORE[4..]);
        assert_eq!(layout_record_count(&blocks, &map), Ok(8));
        let mut count = 0;
        visit_layout_with_pairs(&blocks, &map, &out, options, &pairs, |r| {
            if let Record::Fixup(f) = r
                && f.label == Some(L)
            {
                count += 1;
                assert_eq!(f.target, target);
            }
        })
        .unwrap();
        assert_eq!(count, 2);
    }
    check_failure(
        &blocks,
        options,
        &[PagePair::new(1, L, 8)],
        2,
        Error::Alignment,
    );
}

#[test]
fn branch_targets_cannot_enter_either_source_or_emitted_interior() {
    let [a, b] = templates(&ADD);
    let mut branch = decode(&[0, 0, 0, 0x14], 8);
    let pair = [PagePair::absolute(0, 0x2000, 0)];
    branch.operands[0] = Operand::Target(4);
    check_failure(
        &[Block {
            base: 0x2000,
            statements: &[a, b, Ins(branch)],
        }],
        Options::default(),
        &pair,
        2,
        Error::Context,
    );
    branch.bytes = &[];
    branch.operands[0] = Operand::Target(0x2004);
    check_failure(
        &[Block {
            base: 0x2000,
            statements: &[a, b, Ins(branch)],
        }],
        Options::default(),
        &pair,
        2,
        Error::Context,
    );
    let options = Options {
        symbols: &[Symbol {
            label: L,
            address: 0x2004,
        }],
        ..Options::default()
    };
    check_failure(
        &[
            Block {
                base: 0x2000,
                statements: &[a, b],
            },
            Block {
                base: 0x3000,
                statements: &[Reference(branch, 0, L)],
            },
        ],
        options,
        &pair,
        2,
        Error::Context,
    );
    // Materializing a data address inside the pair is legal.
    let data = [PagePair::absolute(0, 0x2004, 0)];
    branch.operands[0] = Operand::Target(0x2000);
    let blocks = [Block {
        base: 0x2000,
        statements: &[a, b, Ins(branch)],
    }];
    assert_eq!(
        assemble_with_pairs(
            &blocks,
            &mut [Mapping::default(); 3],
            &mut [0; 12],
            options,
            &data
        ),
        Ok(12)
    );
}

#[test]
fn datum_size_and_exact_scale() {
    for (word, scale) in [
        (0x3980_0064u32, 1), // ldrsb x4, [x3]
        (0x7980_0064, 2),    // ldrsh x4, [x3]
        (0xb980_0064, 4),    // ldrsw x4, [x3]
        (0xf940_0064, 8),
        (0x3d80_0065, 16),
    ] {
        let bytes = word.to_le_bytes();
        let low = decode(&bytes, 4);
        let high = decode(&ADD, 0);
        let pair = arm::page::Head::new(high).unwrap().pair(low).unwrap();
        assert_eq!(pair.scale(), scale);
        let mut out = [0xaa; 8];
        let last = 4096 - u64::from(scale);
        assert_eq!(pair.encode(0, last, &mut out[..7]), Err(Error::Capacity(8)));
        assert_eq!(out, [0xaa; 8]);
        assert_eq!(pair.encode(0, last, &mut out), Ok(8));
        assert_eq!(
            u32::from_le_bytes(out[4..].try_into().unwrap()),
            word | ((last as u32 / u32::from(scale)) << 10)
        );
        for misalign in 1..scale {
            check_failure(
                &[Block {
                    base: 0,
                    statements: &[Ins(high), Ins(low)],
                }],
                Options::default(),
                &[PagePair::absolute(0, last, misalign.into())],
                1,
                Error::Alignment,
            );
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn constructed_forward_label_across_blocks() {
    let [high, low] = arm::page_address(arm::A64, 0x2004, 12, 0x5050).unwrap();
    let groups = [
        Block {
            base: 0x1000,
            statements: &[Statement::Data(&[0; 4]), Ins(high), Ins(low)],
        },
        Block {
            base: 0x3ff4,
            statements: &[
                Statement::Align {
                    alignment: 16,
                    fill: 0xff,
                },
                Bind(L),
            ],
        },
    ];
    let mut map = [Mapping::default(); 5];
    let mut out = [0; 24];
    let pairs = [PagePair::new(1, L, -8)];
    assert_eq!(
        assemble_with_pairs(&groups, &mut map, &mut out, Options::default(), &pairs),
        Ok(24)
    );
    assert_eq!(out[12..], [0xff; 12]);
    assert_eq!(map[4].ip, 0x4000);
    assert_eq!(
        decode(&out[4..], 0x1004).operands[1],
        Operand::Target(0x3000)
    );
    assert_eq!(decode(&out[8..], 0x1008).operands[2], Operand::Imm(0xff8));
    #[cfg(feature = "alloc")]
    assert_eq!(
        assemble_owned_with_pairs(&groups, Options::default(), &pairs).unwrap(),
        (out.to_vec(), map.to_vec())
    );
}

#[cfg(feature = "relocate")]
#[test]
fn explicit_source_and_absolute_are_distinct() {
    let mut data = [0; 12];
    data[..8].copy_from_slice(&ADD);
    data[8..].copy_from_slice(&[0x1f, 0x20, 3, 0xd5]);
    let input = CodeBlock {
        profile: arm::A64,
        bytes: &data,
        ip: 0x1000,
        base: 0x4ffc,
    };
    for (pair, target) in [
        (PagePair::source(0, 0x1008, 2), 0x5006u64),
        (PagePair::absolute(0, 0x1008, 2), 0x100a),
    ] {
        let mut slots = [Statement::Data(&[]); 3];
        let mut map = [Mapping::default(); 3];
        let mut out = [0; 12];
        assert_eq!(
            relocate_with_pairs(
                input,
                &mut slots,
                &mut map,
                &mut out,
                Options::default(),
                &[pair]
            ),
            Ok(Relocated {
                bytes: 12,
                instructions: 3
            })
        );
        assert_eq!(
            decode(&out, 0x4ffc).operands[1],
            Operand::Target(target & !4095)
        );
        assert_eq!(
            decode(&out[4..], 0x5000).operands[2],
            Operand::Imm(target & 4095)
        );
        #[cfg(feature = "alloc")]
        {
            let inputs = [
                CodeBlock {
                    bytes: &data[..8],
                    ..input
                },
                CodeBlock {
                    bytes: &data[8..],
                    ip: 0x1008,
                    base: 0x5004,
                    ..input
                },
            ];
            let (owned, m) =
                relocate_owned_with_pairs(&inputs, Options::default(), &[pair]).unwrap();
            assert_eq!(owned, out);
            assert_eq!(m[2].block, 1);
        }
    }
}

mod support;

#[test]
#[ignore = "uses llvm-mc and llvm-objcopy, plus ld.lld when VARCHA_LLD is set"]
fn llvm_a64_page_pairs() {
    use std::{fmt::Write, fs, process::Command};

    // Explicit, unaliased templates. A sign-extending load is scaled by
    // memory element size. Include both general and FP/SIMD register banks.
    let consumers = [
        "add x4", "strb w4", "ldrb w4", "ldrsb w4", "ldrsb x4", "strh w4", "ldrh w4", "ldrsh w4",
        "ldrsh x4", "str w4", "ldr w4", "ldrsw x4", "str x4", "ldr x4", "str b4", "ldr b4",
        "str h4", "ldr h4", "str s4", "ldr s4", "str d4", "ldr d4", "str q4", "ldr q4",
    ];
    let object = |asm: String| {
        support::llvm(
            "llvm-mc",
            &["-triple=aarch64", "-filetype=obj", "-o", "-"],
            asm.into_bytes(),
        )
    };
    let text = |obj| {
        support::llvm(
            "llvm-objcopy",
            &["-O", "binary", "--only-section=.text", "-", "-"],
            obj,
        )
    };
    for (base, symbol) in [(0xffcu64, 0x40_fff0u64), (0x80_0000, 0x41_0010)] {
        let mut relocatable = String::from(".text\n.global entry\nentry:\n");
        let mut numeric = String::from(".text\n");
        let mut pairs = Vec::new();
        for addend in [0i64, 32, -32, -4096] {
            for op in consumers {
                let ip = base + pairs.len() as u64 * 8;
                let target = symbol.checked_add_signed(addend).unwrap();
                let delta = (target & !4095) as i64 - (ip & !4095) as i64;
                let reg = if op.starts_with("add") {
                    "x3, "
                } else {
                    "[x3, "
                };
                let end = if op.starts_with("add") { "" } else { "]" };
                writeln!(
                    relocatable,
                    "adrp x3, sym{addend:+}\n{op}, {reg}:lo12:sym{addend:+}{end}"
                )
                .unwrap();
                writeln!(
                    numeric,
                    "adrp x3, #{delta}\n{op}, {reg}#{}{end}",
                    target & 4095
                )
                .unwrap();
                pairs.push(PagePair::new(pairs.len() * 2, L, addend));
            }
        }
        let obj = object(relocatable);
        let expected = text(object(numeric));
        assert_eq!(pairs.len(), 96);
        assert_eq!(expected.len(), 96 * 8);
        if let Some(linker) = std::env::var_os("VARCHA_LLD") {
            // LLD needs a named input. Keep the temporary object beside this
            // test binary. The binary output is data, never an executed image.
            let path = std::env::current_exe()
                .unwrap()
                .with_extension(format!("{}.o", std::process::id()));
            fs::write(&path, &obj).unwrap();
            let linked = Command::new(linker)
                .args([
                    "--no-relax",
                    "--image-base=0",
                    "-e",
                    "entry",
                    "--oformat=binary",
                    "-o",
                    "-",
                ])
                .arg(format!("-Ttext={base:#x}"))
                .arg(format!("--defsym=sym={symbol:#x}"))
                .arg(&path)
                .output();
            fs::remove_file(&path).unwrap();
            let linked = linked.unwrap();
            assert!(
                linked.status.success(),
                "{}",
                String::from_utf8_lossy(&linked.stderr)
            );
            assert_eq!(linked.stdout, expected);
        }
        let raw = text(obj);
        assert_eq!(raw.len(), expected.len());
        let statements: Vec<_> = raw
            .chunks(4)
            .enumerate()
            .map(|(k, word)| Ins(decode(word, k as u64 * 4)))
            .collect();
        let blocks = [Block {
            base,
            statements: &statements,
        }];
        let mut map = vec![Mapping::default(); statements.len()];
        let options = Options {
            symbols: &[Symbol {
                label: L,
                address: symbol,
            }],
            ..Options::default()
        };
        let mut out = vec![0; raw.len()];
        assert_eq!(
            assemble_with_pairs(&blocks, &mut map, &mut out, options, &pairs),
            Ok(expected.len())
        );
        for (k, (actual, want)) in out.chunks(8).zip(expected.chunks(8)).enumerate() {
            assert_eq!(actual, want, "{} {:?}", consumers[k % 24], pairs[k]);
        }
        let mut fields = 0;
        visit_layout_with_pairs(&blocks, &map, &out, options, &pairs, |r| {
            if let Record::Fixup(f) = r {
                assert_eq!(
                    f.target,
                    symbol.checked_add_signed(pairs[fields / 2].addend).unwrap()
                );
                assert_eq!(f.label, Some(L));
                fields += 1;
            }
        })
        .unwrap();
        assert_eq!(fields, 192);
    }
}
