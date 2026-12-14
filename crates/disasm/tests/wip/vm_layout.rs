#![cfg(all(
    feature = "layout",
    feature = "wip-lua",
    feature = "wip-evm",
    feature = "wip-cil",
    feature = "wip-cpython",
    feature = "wip-wasm"
))]
use varcha::*;

#[test]
fn lua_companions_are_inseparable_even_around_zero_width_labels() {
    let p = lua::DEFAULT;
    let a = stmt(p, &[0x9d, 0, 0, 0], 0);
    let b = stmt(p, &[0x30, 0x80, 0, 0x0d], 4);
    let c = stmt(p, &[0xc8, 0, 0, 0], 8);
    let mut out = [0x55; 16];
    let mut map = [Mapping::default(); 4];
    for bad in [
        &[a][..],
        &[b, c],
        &[a, stmt(p, &[0; 4], 12), b, c],
        &[a, Statement::Bind(Label(3)), b, c],
        &[a, Statement::Data(&[]), b],
        &[
            a,
            Statement::Align {
                alignment: 4,
                fill: 0,
            },
            b,
        ],
    ] {
        let err = assemble(
            &[Block {
                base: 0x100,
                statements: bad,
            }],
            &mut map,
            &mut out,
        )
        .unwrap_err();
        assert_eq!(err.reason, Error::Context);
        assert_eq!(out, [0x55; 16]);
    }
    let blocks = [
        Block {
            base: 0x100,
            statements: &[a],
        },
        Block {
            base: 0x104,
            statements: &[b, c],
        },
    ];
    assert_eq!(
        assemble(&blocks, &mut map, &mut out).unwrap_err().reason,
        Error::Context
    );
    assert_eq!(out, [0x55; 16]);
    let complete = [Block {
        base: 0x100,
        statements: &[a, b, c],
    }];
    assert_eq!(assemble(&complete, &mut map, &mut out), Ok(12));
    assert_eq!(out[..8], [0x9d, 0, 0, 0, 0x30, 0x80, 0, 0x0d]);
}

fn stmt(p: Profile, bytes: &[u8], ip: u64) -> Statement<'_> {
    let (i, _) = step(p, bytes, ip, State::default(), true).unwrap();
    assert!(i.available);
    Statement::Instruction(i)
}

fn conflict(a: Profile, b: Profile, raw: &[u8]) {
    let statements = [Statement::Bind(Label(0)), stmt(a, raw, 0), stmt(b, raw, 16)];
    let single = [Block {
        base: 0,
        statements: &statements,
    }];
    let multiple = [
        Block {
            base: 0,
            statements: &statements[..2],
        },
        Block {
            base: 16,
            statements: &statements[2..],
        },
    ];
    for blocks in [&single[..], &multiple[..]] {
        let mut out = [0x55; 32];
        let mut map = [Mapping::default(); 3];
        let f = assemble(blocks, &mut map, &mut out).unwrap_err();
        assert_eq!((f.statement, f.reason), (2, Error::Profile));
        assert_eq!(out, [0x55; 32]);
    }
}

#[test]
fn same_opcode_different_meaning() {
    // Backward conditional jump becomes CALL_INTRINSIC_1 in 3.12.
    conflict(cpython::PY311, cpython::PY312, &[0xad, 1]);
    // FUNCF becomes BNOT in the LuaJIT bit-operations dialect.
    conflict(
        lua::Dialect::Jit21.profile(),
        lua::Dialect::Jit21BitOps.profile(),
        &[89, 0, 0, 0],
    );
}

#[test]
fn one_vm_dialect_per_layout() {
    conflict(
        lua::DEFAULT,
        lua::DEFAULT.with_options(lua::BIG_ENDIAN),
        &[0; 4],
    );
    conflict(cpython::PY311, cpython::PY311_ADAPTIVE, &[9, 0]);
    conflict(evm::Fork::Frontier.profile(), evm::DEFAULT, &[0]);
    conflict(cil::DEFAULT, cil::MONO, &[0]);
    conflict(wasm::MVP, wasm::DEFAULT, &[1]);
    conflict(
        wasm::DEFAULT,
        wasm::DEFAULT.with_options(wasm::MEMORY64),
        &[1],
    );
}

#[test]
fn common_vm_profile_across_blocks() {
    let p = wasm::DEFAULT.with_options(wasm::FUNCTION_REFERENCES | wasm::GC);
    let blocks = [
        Block {
            base: 0,
            statements: &[stmt(p, &[1], 0x40)],
        },
        Block {
            base: 16,
            statements: &[stmt(p, &[0xfb, 0x1c], 0x50)],
        },
    ];
    let mut out = [0; 3];
    let mut map = [Mapping::default(); 2];
    assert_eq!(assemble(&blocks, &mut map, &mut out), Ok(3));
    assert_eq!(out, [1, 0xfb, 0x1c]);
}
