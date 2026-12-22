use varcha_core::Error;
use varcha_evm::analyze::{
    BasicBlock, BlockStackState, JumpKind, JumpStatus, MAX_STACK_DEPTH, StaticJump, analyze_stack,
    bitmap_len, build_blocks, build_jumpdests, validate_jumps,
};
use varcha_evm::{DEFAULT, Fork};

fn dummy_block() -> BasicBlock {
    BasicBlock {
        start: 0,
        end: 0,
        inst_count: 0,
        min_stack: 0,
        max_growth: 0,
        delta: 0,
        end_flow: varcha_core::Flow::Next,
        fallthrough: None,
        static_target: None,
        dynamic_jump: false,
    }
}

fn dummy_state() -> BlockStackState {
    BlockStackState {
        start: 0,
        reachable: false,
        entry_min: u16::MAX,
        entry_max: 0,
        underflow: false,
        overflow: false,
        joined: false,
    }
}

#[test]
fn jumpdest_bitmap_and_truncated_push() {
    // 0: PUSH2 0x5b 0x5b | 3: JUMPDEST | 4: PUSH32 0x5b (truncated)
    let code = [0x61u8, 0x5b, 0x5b, 0x5b, 0x7f, 0x5b, 0x5b];
    let mut small = [0u8; 0];
    assert_eq!(
        build_jumpdests(&code, &mut small),
        Err(Error::Scratch(bitmap_len(code.len())))
    );
    let mut bits = [0xffu8; 2];
    let map = build_jumpdests(&code, &mut bits).unwrap();
    assert_eq!(map.code_len(), code.len());
    assert_eq!(map.count(), 1);
    let offsets: Vec<usize> = map.iter().collect();
    assert_eq!(offsets, vec![3]);
    for off in 0..=code.len() + 2 {
        assert_eq!(map.contains(off), off == 3);
    }
}

#[test]
fn validate_static_jumps_and_push0_forks() {
    // Valid PUSH1 0x0c JUMP -> JUMPDEST(12)
    // Invalid PUSH1 0x00 JUMPI -> not a JUMPDEST
    // PUSH0 JUMPI -> invalid dest on Shanghai+, ignored on Paris
    // OutOfRange PUSH9 (1 << 64) JUMP
    let mut code = Vec::new();
    // 0: PUSH1 0x0c, JUMP (3 bytes) -> valid
    code.extend([0x60, 0x0c, 0x56]);
    // 3: PUSH1 0x00, JUMPI (3 bytes) -> invalid dest
    code.extend([0x60, 0x00, 0x57]);
    // 6: PUSH0, JUMPI (2 bytes) -> invalid dest on Shanghai+, ignored on Paris
    code.extend([0x5f, 0x57]);
    // 8: JUMPDEST at 12: pad 4 STOPs
    code.extend([0x00, 0x00, 0x00, 0x00, 0x5b]);
    // 13: PUSH9 (1 << 64) JUMP (11 bytes) -> OutOfRange
    code.push(0x68);
    code.push(0x01);
    code.extend([0x00; 8]);
    code.push(0x56);

    let mut bits = [0u8; 8];
    let map = build_jumpdests(&code, &mut bits).unwrap();
    let mut too_small = [StaticJump {
        push_offset: 0,
        jump_offset: 0,
        kind: JumpKind::Jump,
        raw_target: [0; 32],
        target: None,
        status: JumpStatus::Valid,
    }; 2];
    assert_eq!(
        validate_jumps(DEFAULT, &code, &map, &mut too_small),
        Err(Error::Scratch(4))
    );

    let mut sites = [too_small[0]; 8];
    let n = validate_jumps(DEFAULT, &code, &map, &mut sites).unwrap();
    assert_eq!(n, 4);
    assert_eq!(
        (sites[0].kind, sites[0].target, sites[0].status),
        (JumpKind::Jump, Some(12), JumpStatus::Valid)
    );
    assert_eq!(
        (sites[1].kind, sites[1].target, sites[1].status),
        (JumpKind::Jumpi, Some(0), JumpStatus::InvalidDest)
    );
    assert_eq!(
        (sites[2].kind, sites[2].target, sites[2].status),
        (JumpKind::Jumpi, Some(0), JumpStatus::InvalidDest)
    );
    assert_eq!(
        (sites[3].kind, sites[3].target, sites[3].status),
        (JumpKind::Jump, None, JumpStatus::OutOfRange)
    );

    // Pre-Shanghai: 0x5f is NOT PUSH0, so only 3 sites are recognized.
    let n_paris = validate_jumps(Fork::Paris.profile(), &code, &map, &mut sites).unwrap();
    assert_eq!(n_paris, 3);

    // Mismatched map length returns Error::Context.
    assert_eq!(
        validate_jumps(DEFAULT, &code[..1], &map, &mut sites),
        Err(Error::Context)
    );
}

#[test]
fn stack_analysis_underflow_overflow_diamond_and_loops() {
    // 1. Empty code.
    let mut bits = [0u8; 4];
    let empty_map = build_jumpdests(&[], &mut bits).unwrap();
    let res = analyze_stack(DEFAULT, &[], &empty_map, &mut [], &mut []).unwrap();
    assert_eq!(res.block_count, 0);
    assert!(!res.may_underflow && !res.may_overflow && !res.has_dynamic_jump);

    // 2. DUP2 / SWAP1 underflow on height 1.
    let dup_bad = [0x60u8, 0x01, 0x81, 0x00]; // PUSH1 1, DUP2, STOP
    let mut bbits = [0u8; 4];
    let map = build_jumpdests(&dup_bad, &mut bbits).unwrap();
    let mut blocks = [dummy_block(); 4];
    let mut states = [dummy_state(); 4];
    let res = analyze_stack(DEFAULT, &dup_bad, &map, &mut blocks, &mut states).unwrap();
    assert!(res.may_underflow);
    assert!(!res.may_overflow);

    let swap_bad = [0x60u8, 0x01, 0x90, 0x00]; // PUSH1 1, SWAP1, STOP
    let map = build_jumpdests(&swap_bad, &mut bbits).unwrap();
    let res = analyze_stack(DEFAULT, &swap_bad, &map, &mut blocks, &mut states).unwrap();
    assert!(res.may_underflow);

    // 3. Overflow at 1025 pushes vs valid at 1024 pushes.
    let mut ok_1024 = vec![0x5fu8; usize::from(MAX_STACK_DEPTH)];
    ok_1024.push(0x90); // SWAP1 fits at depth 1024
    ok_1024.push(0x00);
    let mut big_bits = vec![0u8; bitmap_len(ok_1024.len())];
    let map = build_jumpdests(&ok_1024, &mut big_bits).unwrap();
    let res = analyze_stack(DEFAULT, &ok_1024, &map, &mut blocks, &mut states).unwrap();
    assert!(!res.may_underflow && !res.may_overflow);

    let mut bad_1025 = vec![0x5fu8; usize::from(MAX_STACK_DEPTH) + 1];
    bad_1025.push(0x00);
    let mut big_bits2 = vec![0u8; bitmap_len(bad_1025.len())];
    let map = build_jumpdests(&bad_1025, &mut big_bits2).unwrap();
    let res = analyze_stack(DEFAULT, &bad_1025, &map, &mut blocks, &mut states).unwrap();
    assert!(res.may_overflow);

    // 4. Diamond join keeps exact interval [1, 2] without spurious overflow/underflow.
    let diamond2 = [
        0x60u8, 0x01, 0x60, 0x0a, 0x57, // 0..5: cond=1, target=10, exit h=0
        0x60, 0x07, 0x60, 0x0f, 0x56, // 5..10: push 1, jump 15 (exit h=1)
        0x5b, 0x60, 0x08, 0x60, 0x09, // 10..15: push 2, fallthrough to 15 (exit h=2)
        0x5b, 0x50, 0x00, // 15..18: JUMPDEST, POP, STOP (min_stack=1)
    ];
    let map = build_jumpdests(&diamond2, &mut bbits).unwrap();
    let mut blocks = [dummy_block(); 8];
    let mut states = [dummy_state(); 8];
    let res = analyze_stack(DEFAULT, &diamond2, &map, &mut blocks, &mut states).unwrap();
    assert_eq!(res.block_count, 4);
    assert!(!res.may_underflow && !res.may_overflow && !res.has_dynamic_jump);
    assert!(states[3].joined);
    assert_eq!((states[3].entry_min, states[3].entry_max), (1, 2));

    // 5. Non-growing loop terminates cleanly with exact [0, 0].
    let flat_loop = [0x5bu8, 0x60, 0x01, 0x50, 0x60, 0x00, 0x56];
    let map = build_jumpdests(&flat_loop, &mut bbits).unwrap();
    let res = analyze_stack(DEFAULT, &flat_loop, &map, &mut blocks, &mut states).unwrap();
    assert!(!res.may_underflow && !res.may_overflow);
    assert_eq!((states[0].entry_min, states[0].entry_max), (0, 0));

    // 6. Growing loop widens and reports overflow.
    let grow_loop = [0x5bu8, 0x60, 0x01, 0x60, 0x00, 0x56];
    let map = build_jumpdests(&grow_loop, &mut bbits).unwrap();
    let res = analyze_stack(DEFAULT, &grow_loop, &map, &mut blocks, &mut states).unwrap();
    assert!(res.may_overflow);

    // 7. Dynamic jump without preceding PUSH flags has_dynamic_jump.
    let dyn_jump = [0x56u8];
    let map = build_jumpdests(&dyn_jump, &mut bbits).unwrap();
    let res = analyze_stack(DEFAULT, &dyn_jump, &map, &mut blocks, &mut states).unwrap();
    assert!(res.has_dynamic_jump);
    assert!(res.may_underflow);

    // 8. Scratch error reporting on build_blocks and analyze_stack.
    let map = build_jumpdests(&diamond2, &mut bbits).unwrap();
    assert_eq!(
        build_blocks(DEFAULT, &diamond2, &map, &mut []),
        Err(Error::Scratch(4))
    );
    assert_eq!(
        analyze_stack(DEFAULT, &diamond2, &map, &mut blocks, &mut states[..2]),
        Err(Error::Scratch(4))
    );
}
