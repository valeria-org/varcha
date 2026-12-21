#![cfg(all(feature = "asm", feature = "cil"))]
use Statement::{Align, Data, Instruction as Ins};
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

#[test]
fn one_cil_dialect_per_layout() {
    fn stmt(p: Profile, bytes: &[u8], ip: u64) -> Statement<'_> {
        let (i, _) = step(p, bytes, ip, State::default(), true).unwrap();
        assert!(i.available);
        Ins(i)
    }
    let statements = [
        Statement::Bind(Label(0)),
        stmt(cil::DEFAULT, &[0], 0),
        stmt(cil::MONO, &[0], 16),
    ];
    let single = [block(0, &statements)];
    let multiple = [block(0, &statements[..2]), block(16, &statements[2..])];
    for blocks in [&single[..], &multiple[..]] {
        let mut out = [0x55; 32];
        let mut map = [Mapping::default(); 3];
        let f = assemble(blocks, &mut map, &mut out).unwrap_err();
        assert_eq!((f.statement, f.reason), (2, Error::Profile));
        assert_eq!(out, [0x55; 32]);
    }
}
