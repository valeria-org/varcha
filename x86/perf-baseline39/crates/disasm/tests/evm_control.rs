#![cfg(all(feature = "asm", feature = "evm"))]
use Statement::{Align, Bind, Data, Instruction as Ins, Reference};
use evm::{Dependency, FORKS, Fork};
use varcha::*;
const L: Label = Label(13);

fn decoded(f: Fork, code: &[u8], ip: u64) -> Instruction<'_> {
    step(f.profile(), code, ip, State::default(), true)
        .unwrap()
        .0
}

fn block<'a>(base: u64, statements: &'a [Statement<'a>]) -> Block<'a> {
    Block { base, statements }
}

fn rejected(blocks: &[Block<'_>], options: Options<'_>, error: Error) {
    let mut map = [Mapping::default(); 12];
    let mut out = [0xaa; 100];
    let dry = assemble_with(blocks, &mut map, &mut [], options).unwrap_err();
    assert_eq!(dry.reason, error);
    assert_eq!(
        assemble_with(blocks, &mut map, &mut out, options).unwrap_err(),
        dry
    );
    assert_eq!(out, [0xaa; 100]);
}

#[test]
fn explicit_pairs_retain_original_spans_and_choose_the_least_fixed_point() {
    for f in FORKS {
        for branch in [0x56, 0x57] {
            let code = [0x61, 0, 4, branch, 0x5b];
            let literal = decoded(f, &code, 0);
            let jump = decoded(f, &code[3..], 3);
            let dest = decoded(f, &code[4..], 4);
            rejected(
                &[block(252, &[Ins(literal), Ins(jump), Ins(dest)])],
                Options::default(),
                Error::Context,
            );
            for (base, auto, expected) in [
                (252, true, &[0x60, 0xff, branch, 0x5b][..]),
                (252, false, &[0x61, 1, 0, branch, 0x5b]),
                (253, true, &[0x61, 1, 1, branch, 0x5b]),
                (65531, true, &[0x61, 0xff, 0xff, branch, 0x5b]),
                (65532, true, &[0x62, 1, 0, 1, branch, 0x5b]),
            ] {
                let staged = evm::declare_jump(&literal, auto).unwrap();
                assert_eq!(evm::dependency(&staged), Ok(Some(Dependency::JumpAddress)));
                let statements = [Ins(staged), Ins(jump), Ins(dest)];
                let blocks = [block(base, &statements)];
                let mut out = [0; 8];
                let mut map = [Mapping::default(); 3];
                let len = expected.len();
                assert_eq!(
                    assemble(&blocks, &mut map, &mut []).unwrap_err().reason,
                    Error::Capacity(len)
                );
                assert_eq!(assemble(&blocks, &mut map, &mut out), Ok(len));
                assert_eq!(&out[..len], expected);
                assert_eq!(
                    map.map(|m| m.source),
                    [Some((0, 3)), Some((3, 1)), Some((4, 1))]
                );
                assert_eq!(layout_record_count(&blocks, &map), Ok(4));
                let mut refs = vec![];
                visit_layout(&blocks, &map, &out[..len], |r| {
                    if let Record::Fixup(f) = r {
                        refs.push(f)
                    }
                })
                .unwrap();
                assert_eq!(
                    refs,
                    [Fixup {
                        statement: 0,
                        kind: FieldKind::BigEndian,
                        offset: 1,
                        len: len - 3,
                        base: 0,
                        address_bits: 0,
                        target: map[2].ip,
                        label: None
                    }]
                );
            }
        }
    }
}

#[test]
fn reverse_block_order_and_zero_width_fixups() {
    for f in FORKS {
        let target = [Bind(L), Ins(evm::simple(f, 0x5b).unwrap())];
        let caller = [
            Reference(evm::jump_address(f, u64::MAX, 0).unwrap(), 0, L),
            Bind(Label(1)),
            Ins(evm::simple(f, 0x56).unwrap()),
        ];
        let blocks = [block(200, &caller), block(0, &target)];
        let mut map = [Mapping::default(); 5];
        let mut out = [0; 4];
        let n = assemble(&blocks, &mut map, &mut out).unwrap();
        let width = usize::from(f < Fork::Shanghai);
        assert_eq!(n, width + 3);
        assert_eq!(
            (out[0], &out[n - 2..n]),
            (0x5f + width as u8, &[0x56, 0x5b][..])
        );
        let mut refs = vec![];
        visit_layout(&blocks, &map, &out[..n], |r| {
            if let Record::Fixup(f) = r {
                refs.push(f)
            }
        })
        .unwrap();
        assert_eq!(
            refs,
            [Fixup {
                statement: 0,
                kind: FieldKind::BigEndian,
                offset: 1,
                len: width,
                base: 0,
                address_bits: 0,
                target: 0,
                label: Some(L)
            }]
        );
        let fixed = [
            Reference(evm::jump_address(f, 0, 1).unwrap(), 0, L),
            caller[2],
        ];
        rejected(
            &[block(0, &fixed), block(256, &target)],
            Options::default(),
            Error::Range,
        );
        if f >= Fork::Shanghai {
            let push = decoded(f, &[0x5f], 1);
            let jump = decoded(f, &[0x56], 2);
            let dest = decoded(f, &[0x5b], 0);
            rejected(
                &[
                    block(
                        100,
                        &[Ins(evm::declare_jump(&push, false).unwrap()), Ins(jump)],
                    ),
                    block(32, &[Ins(dest)]),
                ],
                Options::default(),
                Error::Range,
            );
            let moved = [Ins(evm::declare_jump(&push, true).unwrap()), Ins(jump)];
            assert_eq!(
                assemble(
                    &[block(100, &moved), block(32, &[Ins(dest)])],
                    &mut map,
                    &mut out
                ),
                Ok(4)
            );
            assert_eq!(out, [0x60, 32, 0x56, 0x5b]);
        }
    }
}

#[test]
fn destination_requires_a_real_boundary_across_statements_regions_and_padding() {
    let f = Fork::Shanghai;
    let push = Reference(evm::jump_address(f, 0, 0).unwrap(), 0, L);
    let jump = Ins(evm::simple(f, 0x56).unwrap());
    let dest = Ins(evm::simple(f, 0x5b).unwrap());
    let call = [push, jump];
    for tail in [
        &[Bind(L), Data(&[0x5b])][..],
        &[Data(&[0x61]), Data(&[0]), Bind(L), dest],
        &[Bind(L), Ins(evm::simple(f, 0).unwrap())],
        &[
            Align {
                alignment: 8,
                fill: 0x60,
            },
            Bind(L),
            dest,
        ],
        &[Bind(L)],
    ] {
        rejected(
            &[block(0, &call), block(7, tail)],
            Options::default(),
            Error::Context,
        );
    }
    for body in [
        &[push, Bind(L), dest][..],
        &[push, Data(&[0]), jump, Bind(L), dest],
        &[
            push,
            Align {
                alignment: 1,
                fill: 0,
            },
            jump,
            Bind(L),
            dest,
        ],
        &[Data(&[0x60]), push, jump, Bind(L), dest],
        &[Bind(L), dest, push],
    ] {
        rejected(&[block(0, body)], Options::default(), Error::Context);
    }
    rejected(
        &[block(0, &[push]), block(2, &[jump, Bind(L), dest])],
        Options::default(),
        Error::Context,
    );
    rejected(&[block(0, &call)], Options::default(), Error::Unbound);
    let target = [Bind(L), dest];
    let raw = [Data(&[0x62]), Data(&[0x5b, 0])];
    // The byte at 103 belongs to a PUSH3 in an adjacent block even when
    // the packed output lists the target block before the raw prefix.
    for blocks in [
        [block(103, &target), block(10, &call), block(100, &raw)],
        [block(100, &raw), block(103, &target), block(10, &call)],
    ] {
        rejected(&blocks, Options::default(), Error::Context);
    }
    let mut map = [Mapping::default(); 10];
    let mut out = [0; 20];
    assert_eq!(
        assemble(
            &[block(104, &target), block(10, &call), block(100, &raw)],
            &mut map,
            &mut out
        ),
        Ok(7)
    );
    assert_eq!(
        assemble(
            &[
                block(0, &call),
                block(
                    6,
                    &[
                        Align {
                            alignment: 8,
                            fill: 0x60
                        },
                        Bind(L),
                        dest
                    ]
                )
            ],
            &mut map,
            &mut out
        ),
        Ok(6)
    );
    let options = Options {
        symbols: &[Symbol {
            label: L,
            address: 103,
        }],
        ..Default::default()
    };
    rejected(&[block(0, &call)], options, Error::Context);
    assert_eq!(
        assemble_with(
            &[block(0, &call), block(103, &[dest])],
            &mut map,
            &mut out,
            options
        ),
        Ok(4)
    );
    let data_ref = Reference(evm::push_address(f, 0), 0, L);
    assert_eq!(
        assemble_with(&[block(0, &[data_ref, jump])], &mut map, &mut out, options),
        Ok(3)
    );
}

#[test]
fn a_new_address_cannot_accidentally_resolve_a_missing_old_target() {
    let f = Fork::Shanghai;
    let push = evm::declare_jump(&decoded(f, &[0x60, 17], 0), true).unwrap();
    let jump = Ins(decoded(f, &[0x56], 2));
    let dest = Ins(decoded(f, &[0x5b], 30));
    let source = [Ins(push), jump];
    let target = [Bind(L), dest];
    rejected(
        &[block(0, &source), block(17, &target)],
        Options::default(),
        Error::Context,
    );
    rejected(
        &[
            block(0, &source),
            block(20, &[Ins(decoded(f, &[0x61, 0x5b, 0x5b], 16))]),
        ],
        Options::default(),
        Error::Context,
    );
    rejected(
        &[
            block(0, &[Ins(push), Ins(decoded(f, &[0x56], 3))]),
            block(30, &[Ins(decoded(f, &[0x5b], 17))]),
        ],
        Options::default(),
        Error::Context,
    );
    let redirect = [Reference(push, 0, L), jump];
    let mut out = [0; 4];
    assert_eq!(
        assemble(
            &[block(0, &redirect), block(17, &target)],
            &mut [Mapping::default(); 4],
            &mut out
        ),
        Ok(4)
    );
    assert_eq!(out, [0x60, 17, 0x56, 0x5b]);
}

#[test]
fn final_push_virtual_bytes_are_never_valid_source_starts() {
    for f in FORKS {
        let short = decoded(f, &[0x61, 0x5b], 1);
        assert_eq!(evm::dependency(&short), Ok(Some(Dependency::ShortPush)));
        assert_eq!(evm::declare_jump(&short, true).unwrap_err(), Error::Context);
        let mut map = [Mapping::default(); 2];
        let mut out = [0; 4];
        assert_eq!(
            assemble(&[block(90, &[Ins(short)])], &mut map, &mut out),
            Ok(3)
        );
        assert_eq!(&out[..3], &[0x61, 0x5b, 0]);
        assert_eq!((map[0].source, map[0].len), (Some((1, 2)), 3));
        rejected(
            &[
                block(0, &[Ins(short)]),
                block(90, &[Ins(decoded(f, &[0x5b], 3))]),
            ],
            Options::default(),
            Error::Context,
        );
        assert_eq!(
            assemble(
                &[block(90, &[Ins(short), Ins(decoded(f, &[0x5b], 4))])],
                &mut map,
                &mut out
            ),
            Ok(4)
        );
    }
}
