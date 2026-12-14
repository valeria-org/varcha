#![cfg(all(feature = "asm", feature = "lua", feature = "cpython", feature = "cil"))]
use Statement::{Align, Bind, Data, Instruction as Ins, Reference};
use lua::Dialect::*;
use varcha::*;

fn block<'a>(base: u64, statements: &'a [Statement<'a>]) -> Block<'a> {
    Block { base, statements }
}

fn decode_at(p: Profile, raw: &[u8], ip: u64) -> Instruction<'_> {
    step(p, raw, ip, State::default(), true).unwrap().0
}

fn verify(blocks: &[Block<'_>], options: Options<'_>, expected: Option<usize>) -> Vec<u8> {
    let mut map = [Mapping::default(); 8];
    let mut out = [0x55; 512];
    let probe = assemble_with(blocks, &mut map, &mut [], options).unwrap_err();
    let result = assemble_with(blocks, &mut map, &mut out, options);
    if let Some(statement) = expected {
        assert_eq!(
            probe,
            Failure {
                statement,
                reason: Error::Context
            }
        );
        assert_eq!(result.unwrap_err(), probe);
        assert!(out.iter().all(|&b| b == 0x55));
        vec![]
    } else {
        let n = result.unwrap();
        assert_eq!(probe.reason, Error::Capacity(n));
        out[..n].to_vec()
    }
}

#[test]
fn python_extenders_opcode_cache_and_new_labels() {
    for profile in [cpython::PY311, cpython::PY312] {
        let short = decode_at(profile, &[110, 1], 0);
        let cached = decode_at(profile, &[122, 0, 0, 0], 100);
        verify(
            &[block(0, &[Ins(short), Ins(cached)])],
            Options::default(),
            Some(0),
        );
        let grouped = decode_at(profile, &[144, 0, 144, 0, 122, 0, 0, 0], 300);
        let jump = |t| cpython::assemble_for(profile, 110, cpython::Argument::Target(t)).unwrap();
        for address in [10, 12, 14, 16, 18, 42] {
            let expected = matches!(address, 12 | 14 | 16).then_some(1);
            let output = [Ins(grouped)];
            let caller = [Ins(jump(address))];
            verify(
                &[block(10, &output), block(0, &caller)],
                Options::default(),
                expected,
            );
            let o = Options {
                symbols: &[Symbol {
                    label: Label(0),
                    address,
                }],
                ..Default::default()
            };
            let symbolic = [Reference(short, 0, Label(0))];
            verify(&[block(10, &output), block(0, &symbolic)], o, expected);
        }
        let ok = verify(
            &[block(0, &[Ins(jump(4)), Data(&[0; 4])])],
            Options::default(),
            None,
        );
        assert_eq!(ok, [110, 1, 0, 0, 0, 0]);
        // A wider jump's final span moves the second instruction from 2 to 4.
        let widened = Ins(jump(1024));
        verify(
            &[
                block(0, &[widened, Ins(cached)]),
                block(
                    10,
                    &[Ins(cpython::assemble_for(
                        profile,
                        140,
                        cpython::Argument::Target(6),
                    )
                    .unwrap())],
                ),
            ],
            Options::default(),
            Some(2),
        );
        // Preserve a direct hit on the first EXTENDED_ARG and an end-of-fragment label.
        let bound = verify(
            &[block(
                0,
                &[Reference(short, 0, Label(1)), Bind(Label(1)), Ins(grouped)],
            )],
            Options::default(),
            None,
        );
        assert_eq!(&bound[..2], &[110, 0]);
        assert_eq!(
            verify(
                &[block(0, &[Reference(short, 0, Label(1)), Bind(Label(1))])],
                Options::default(),
                None
            ),
            [110, 0]
        );
    }
}

fn br(p: Profile, target: u64) -> Instruction<'static> {
    cil::asm::branch(
        p,
        cil::asm::Branch::Br,
        cil::asm::BranchWidth::Short,
        target,
    )
    .unwrap()
}

#[test]
fn cil_prefix_group_and_relative_field_boundaries() {
    let p = cil::DEFAULT;
    let branch = decode_at(p, &[0x2b, 1], 0);
    let load = decode_at(p, &[0x20, 0, 0, 0, 0], 100);
    verify(
        &[block(0, &[Ins(branch), Ins(load)])],
        Options::default(),
        Some(0),
    );
    // A branch to a prefix group's first byte is legal. The prefix's second
    // opcode byte, argument and grouped operation are all internal.
    let group = decode_at(p, &[0xfe, 0x12, 1, 0x4a], 100);
    for address in 16..=20 {
        let bad = (17..20).contains(&address).then_some(0);
        verify(
            &[block(0, &[Ins(br(p, address))]), block(16, &[Ins(group)])],
            Options::default(),
            bad,
        );
    }
    let raw = p.with_options(cil::RAW_PREFIXES);
    let pre = decode_at(raw, &[0xfe, 0x12, 1], 100);
    let op = decode_at(raw, &[0x4a], 103);
    verify(
        &[
            block(0, &[Ins(br(raw, 19))]),
            block(16, &[Ins(pre), Ins(op)]),
        ],
        Options::default(),
        None,
    );
    verify(
        &[block(
            0,
            &[
                Ins(br(p, 3)),
                Align {
                    alignment: 8,
                    fill: 0,
                },
            ],
        )],
        Options::default(),
        None,
    );
    // Short branch expands to five bytes. Only the settled span is authoritative.
    verify(
        &[block(0, &[Ins(br(p, 1000)), Ins(br(p, 3))])],
        Options::default(),
        Some(1),
    );
}

#[test]
fn cil_switch_all_arms_known_old_targets_and_fresh_absolute_targets() {
    let p = cil::DEFAULT;
    let mut storage = [0; 256];
    let mut targets = [300; 64];
    targets[63] = 302;
    let table = cil::asm::switch(p, 0, &targets, &mut storage).unwrap();
    let load = decode_at(p, &[0x20, 0, 0, 0, 0], 500);
    verify(
        &[block(300, &[Ins(load)]), block(0, &[Ins(table)])],
        Options::default(),
        Some(1),
    );
    let bytes = [0x45, 1, 0, 0, 0, 1, 0, 0, 0];
    let old = decode_at(p, &bytes, 0);
    let moved = decode_at(p, &[0x20, 0, 0, 0, 0], 10);
    // The old address 10 would now hit a field in the switch, but its source
    // instruction was explicitly supplied and moved to 100. Follow that map.
    let plain = verify(
        &[block(2, &[Ins(old)]), block(100, &[Ins(moved)])],
        Options::default(),
        None,
    );
    assert_eq!(
        cil::switch_targets(&decode_at(p, &plain, 2))
            .unwrap()
            .next(),
        Some(100)
    );
    let explicit = cil::asm::switch(p, 0, &[10], &mut storage).unwrap();
    verify(
        &[block(2, &[Ins(explicit)]), block(100, &[Ins(moved)])],
        Options::default(),
        Some(0),
    );
    verify(
        &[block(0, &[Ins(old), Ins(load)])],
        Options::default(),
        Some(0),
    );
    // An external reference, including invalid-looking bytes in raw data,
    // stays the caller's responsibility.
    assert_eq!(
        verify(
            &[block(0, &[Ins(old), Data(&[0; 4])])],
            Options::default(),
            None
        )
        .len(),
        13
    );
    verify(&[block(0, &[Ins(old)])], Options::default(), None);
}

#[test]
fn signed_wrapping_destinations_use_linear_output_spans() {
    let p = cil::DEFAULT;
    let mut storage = [0; 4];
    let high = u64::MAX - 10;
    let moved = decode_at(p, &[0x20, 0, 0, 0, 0], 100);
    for address in [0, 1, 5, 8] {
        let table = cil::asm::switch(p, high, &[address], &mut storage).unwrap();
        let wanted = (address == 1).then_some(0);
        verify(
            &[block(high, &[Ins(table)]), block(0, &[Ins(moved)])],
            Options::default(),
            wanted,
        );
        verify(
            &[block(high, &[Ins(br(p, address))]), block(0, &[Ins(moved)])],
            Options::default(),
            wanted,
        );
    }
    // A negative displacement from a low address can instead wrap upwards.
    let mut raw = [0x45, 1, 0, 0, 0, 0, 0, 0, 0];
    raw[5..].copy_from_slice(&(-18i32).to_le_bytes());
    let switch = decode_at(p, &raw, 0);
    assert_eq!(cil::switch_targets(&switch).unwrap().next(), Some(high + 2));
    verify(
        &[block(0, &[Ins(switch)]), block(high, &[Ins(moved)])],
        Options::default(),
        Some(0),
    );
}

fn lua_jump(p: Profile, target: u64) -> Instruction<'static> {
    let opcode = match p.mode {
        51 => 22,
        52 => 23,
        53 => 30,
        54 => 56,
        _ => 88,
    };
    let address = Operand::Target(target);
    match p.mode {
        51 | 54 => lua::assemble(p, opcode, &[address]),
        52 | 53 => lua::assemble(p, opcode, &[Operand::Imm(0), address]),
        _ => lua::assemble(p, opcode, &[Operand::Reg(0), address]),
    }
    .unwrap()
}

fn words(p: Profile, list: &[u32]) -> Vec<u8> {
    list.iter()
        .flat_map(|w| {
            if p.options & lua::BIG_ENDIAN != 0 {
                w.to_be_bytes()
            } else {
                w.to_le_bytes()
            }
        })
        .collect()
}

#[test]
fn lua_extraarg_setlist_and_captures() {
    for endian in [0, lua::BIG_ENDIAN] {
        for (dialect, pair) in [
            (Lua51, [34 | 1 << 23, 512]),
            (Lua52, [2, 39]),
            (Lua53, [2, 46]),
            (Lua54, [4, 82]),
        ] {
            for mode in [0, lua::RAW_WORDS] {
                if dialect == Lua51 && mode != 0 {
                    continue;
                }
                let p = dialect.profile().with_options(mode | endian);
                let wire = words(p, &pair);
                let mut tail = vec![Ins(decode_at(p, &wire, 100))];
                if mode != 0 {
                    tail.push(Ins(decode_at(p, &wire[4..], 104)));
                }
                for address in [4, 8, 12, 16] {
                    verify(
                        &[block(0, &[Ins(lua_jump(p, address))]), block(4, &tail)],
                        Options::default(),
                        (address == 8).then_some(0),
                    );
                }
            }
        }
        let p = Lua51.profile().with_options(endian);
        let closure = lua::assemble(
            p,
            36,
            &[Operand::Reg(0), Operand::Index(0), Operand::Bytes(&[0; 8])],
        )
        .unwrap();
        for address in [4, 8, 12, 16] {
            verify(
                &[block(0, &[Ins(lua_jump(p, address)), Ins(closure)])],
                Options::default(),
                matches!(address, 8 | 12).then_some(0),
            );
        }
    }
}

#[test]
fn lua_wrapping_destinations_still_respect_group_boundaries() {
    let high = u64::MAX - 7;
    for endian in [0, lua::BIG_ENDIAN] {
        let p = Lua54.profile().with_options(endian);
        let wire = words(p, &[4, 82]);
        let grouped = Ins(decode_at(p, &wire, 100));
        for (src, dest) in [(high, 0), (0, high - 4)] {
            for delta in [0, 4] {
                let branch = Ins(lua_jump(p, dest + delta));
                let code = verify(
                    &[block(src, &[branch]), block(dest, &[grouped])],
                    Options::default(),
                    (delta != 0).then_some(0),
                );
                if delta == 0 {
                    assert_eq!(decode_at(p, &code, src).operands[0], Operand::Target(dest));
                }
            }
        }
    }
}

#[test]
fn lua_private_followers_and_ordinary_skip_entries() {
    for (dialect, pair, private) in [
        (Lua51, [0x4021, 22], true),
        (Lua52, [0x40a2, 0x123], true),
        (Lua53, [0x40a9, 0x12a], true),
        (Lua54, [0x0100_014c, 0x14d], true),
        (Jit21, [0x0203_0345, 0x8000_0352], true),
        (Jit21BitOps, [0x0303_0346, 0x8000_0352], true),
        (Jit21, [0, 88], true),
        (Jit21BitOps, [15, 88], true),
        (Lua54, [0x0702_81a2, 0x0607_812e], true),
        (Lua54, [0x0002_0195, 0x07fe_012f], true),
        (Lua54, [0x9d, 0x0d00_8030], true),
        (Lua54, [6, 7], false), // LFALSESKIP followed by LOADTRUE
        (Lua53, [3 | 1 << 14, 0], false),
        (Lua52, [3 | 1 << 14, 0], false),
        (Lua51, [2 | 1 << 14, 0], false),
        (Lua54, [57, 56], false), // comparison followed by an ordinary JMP
    ] {
        for endian in [0, lua::BIG_ENDIAN] {
            let p = dialect.profile().with_options(endian);
            let wire = words(p, &pair);
            let head = decode_at(p, &wire, 100);
            let mut tail = decode_at(p, &wire[4..], 104);
            for arg in &mut tail.operands {
                if matches!(arg, Operand::Target(_)) {
                    *arg = Operand::Target(4);
                }
            }
            for address in [4, 8] {
                let b = [Ins(lua_jump(p, address)), Ins(head), Ins(tail)];
                verify(
                    &[block(0, &b)],
                    Options::default(),
                    (private && address == 8).then_some(0),
                );
            }
        }
    }
}
