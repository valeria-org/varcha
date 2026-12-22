#![cfg(all(feature = "riscv", feature = "asm"))]
use varcha::{
    Block, BranchPolicy, Error, Expansion, FieldKind, Fixup, Mapping, Options, Record, Statement,
    Symbol, riscv, step, visit_layout,
};
#[cfg(feature = "relocate")]
use varcha::{CodeBlock, relocate};

#[test]
fn compressed_jumps_and_branches_widen_and_respect_exact_policy() {
    // c.j -> jal zero across > 2046 bytes
    let mut slots = [Statement::Data(&[]); 8];
    let mut a = riscv::Assembler::with_storage(riscv::RV64, &mut slots).unwrap();
    let far = a.label().unwrap();
    let pad = [0u8; 2100];
    a.c_j(far).unwrap();
    a.data(&pad).unwrap();
    a.bind(far).unwrap();
    a.ret().unwrap();

    let mut map = [Mapping::default(); 8];
    let mut out = [0u8; 2200];
    assert_eq!(
        a.assemble_into(
            0x1000,
            &mut map,
            &mut out,
            Options {
                branches: BranchPolicy::Exact,
                symbols: &[],
            },
        )
        .unwrap_err()
        .reason,
        Error::Range
    );
    let len = a
        .assemble_into(0x1000, &mut map, &mut out, Options::default())
        .unwrap();
    assert_eq!(len, 4 + pad.len() + 2);
    assert!(map[0].widened);
    let (widened, _) = step(riscv::RV64, &out[..4], 0x1000, Default::default(), true).unwrap();
    assert_eq!(widened.code, riscv::Form::Jal as u32);
    assert_eq!(widened.operands[0], varcha::Operand::Reg(riscv::REG_ZERO));
    assert_eq!(
        widened.operands[1],
        varcha::Operand::Target(0x1004 + pad.len() as u64)
    );

    // c.jal on RV32 -> jal ra across > 2046 bytes
    let mut a32 = riscv::Assembler::with_storage(riscv::RV32, &mut slots).unwrap();
    let far32 = a32.label().unwrap();
    a32.c_jal(far32).unwrap();
    a32.data(&pad).unwrap();
    a32.bind(far32).unwrap();
    a32.ret().unwrap();
    let len32 = a32
        .assemble_into(0x2000, &mut map, &mut out, Options::default())
        .unwrap();
    assert_eq!(len32, 4 + pad.len() + 2);
    let (w32, _) = step(riscv::RV32, &out[..4], 0x2000, Default::default(), true).unwrap();
    assert_eq!(w32.code, riscv::Form::Jal as u32);
    assert_eq!(w32.operands[0], varcha::Operand::Reg(riscv::REG_RA));

    // c.beqz / c.bnez -> beq / bne across > 254 bytes
    let med = [0u8; 300];
    for is_nz in [false, true] {
        let mut ab = riscv::Assembler::with_storage(riscv::RV64, &mut slots).unwrap();
        let target = ab.label().unwrap();
        if is_nz {
            ab.c_bnez(riscv::REG_A0, target).unwrap();
        } else {
            ab.c_beqz(riscv::REG_A0, target).unwrap();
        }
        ab.data(&med).unwrap();
        ab.bind(target).unwrap();
        ab.ret().unwrap();
        let n = ab
            .assemble_into(0x4000, &mut map, &mut out, Options::default())
            .unwrap();
        assert_eq!(n, 4 + med.len() + 2);
        let (br, _) = step(riscv::RV64, &out[..4], 0x4000, Default::default(), true).unwrap();
        let expected = if is_nz {
            riscv::Form::Bne
        } else {
            riscv::Form::Beq
        };
        assert_eq!(br.code, expected as u32);
        assert_eq!(br.operands[0], varcha::Operand::Reg(riscv::REG_A0));
        assert_eq!(br.operands[1], varcha::Operand::Reg(riscv::REG_ZERO));
        assert_eq!(
            br.operands[2],
            varcha::Operand::Target(0x4004 + med.len() as u64)
        );
    }
}

#[test]
fn conditional_branch_expands_to_inverted_branch_plus_jal() {
    let mut slots = [Statement::Data(&[]); 8];
    let mut a = riscv::Assembler::with_storage(riscv::RV64, &mut slots).unwrap();
    let far = a.label().unwrap();
    a.c_beqz(riscv::REG_A0, far).unwrap();
    a.ret().unwrap();

    let sym = [Symbol {
        label: far,
        address: 0x10_000,
    }];
    let opts_widen = Options {
        branches: BranchPolicy::Widen,
        symbols: &sym,
    };
    let opts_direct = Options {
        branches: BranchPolicy::Direct,
        symbols: &sym,
    };
    let mut map = [Mapping::default(); 8];
    let mut out = [0u8; 32];
    assert_eq!(
        a.assemble_into(0x1000, &mut map, &mut out, opts_widen)
            .unwrap_err()
            .reason,
        Error::Range
    );
    let len = a
        .assemble_into(0x1000, &mut map, &mut out, opts_direct)
        .unwrap();
    assert_eq!(len, 8 + 2);
    assert!(map[0].widened);
    assert_eq!(map[0].expansion, Expansion::ConditionalDirect);
    let (guard, _) = step(riscv::RV64, &out[..4], 0x1000, Default::default(), true).unwrap();
    let (jump, _) = step(riscv::RV64, &out[4..8], 0x1004, Default::default(), true).unwrap();
    assert_eq!(guard.code, riscv::Form::Bne as u32);
    assert_eq!(guard.operands[2], varcha::Operand::Target(0x1008));
    assert_eq!(jump.code, riscv::Form::Jal as u32);
    assert_eq!(jump.operands[1], varcha::Operand::Target(0x10_000));

    let blocks = [a.block(0x1000)];
    let mut fixups = Vec::new();
    visit_layout(&blocks, &map[..2], &out[..len], |r| {
        if let Record::Fixup(f) = r {
            fixups.push(f);
        }
    })
    .unwrap();
    assert_eq!(
        fixups,
        [
            Fixup {
                statement: 0,
                kind: FieldKind::Instruction,
                offset: 0,
                len: 4,
                base: 0x1000,
                address_bits: 0,
                target: 0x1008,
                label: None,
            },
            Fixup {
                statement: 0,
                kind: FieldKind::Instruction,
                offset: 4,
                len: 4,
                base: 0x1004,
                address_bits: 0,
                target: 0x10_000,
                label: Some(far),
            },
        ]
    );

    // Direct expansion on a 32-bit blt -> bge + jal
    let mut ab = riscv::Assembler::with_storage(riscv::RV32, &mut slots).unwrap();
    let target = ab.label().unwrap();
    ab.blt(riscv::REG_A0, riscv::REG_A1, target).unwrap();
    ab.ret().unwrap();
    let sym32 = [Symbol {
        label: target,
        address: 0x8000,
    }];
    let n = ab
        .assemble_into(
            0x1000,
            &mut map,
            &mut out,
            Options {
                branches: BranchPolicy::Direct,
                symbols: &sym32,
            },
        )
        .unwrap();
    assert_eq!(n, 10);
    let (g, _) = step(riscv::RV32, &out[..4], 0x1000, Default::default(), true).unwrap();
    assert_eq!(g.code, riscv::Form::Bge as u32);
    assert_eq!(g.operands[2], varcha::Operand::Target(0x1008));
}

#[test]
fn auipc_pairs_relocate_with_labels_and_reject_moved_bare_auipc() {
    let mut slots = [Statement::Data(&[]); 8];
    let mut a = riscv::Assembler::with_storage(riscv::RV64, &mut slots).unwrap();
    let target = a.label().unwrap();
    a.auipc_addi_label(riscv::REG_A0, target).unwrap();
    a.auipc_jalr_label(riscv::REG_RA, riscv::REG_T0, target)
        .unwrap();
    a.addi(riscv::REG_A0, riscv::REG_A0, 1).unwrap();
    a.ret().unwrap();

    let dest = 0x12_3456u64;
    let base = 0x1000u64;
    let opts = Options {
        branches: BranchPolicy::Widen,
        symbols: &[Symbol {
            label: target,
            address: dest,
        }],
    };
    let mut map = [Mapping::default(); 8];
    let mut out = [0u8; 32];
    let len = a.assemble_into(base, &mut map, &mut out, opts).unwrap();
    assert_eq!(len, 4 + 4 + 4 + 4 + 4 + 2);

    // Check materialized address from auipc + addi
    let (au1, _) = step(riscv::RV64, &out[0..4], base, Default::default(), true).unwrap();
    let (ad1, _) = step(riscv::RV64, &out[4..8], base + 4, Default::default(), true).unwrap();
    let varcha::Operand::Imm(hi1) = au1.operands[1] else {
        panic!()
    };
    let varcha::Operand::Signed(lo1) = ad1.operands[2] else {
        panic!()
    };
    let computed1 = base
        .wrapping_add_signed((((hi1 as u32) << 12) as i32) as i64)
        .wrapping_add_signed(lo1);
    assert_eq!(computed1, dest);

    // Check materialized target from auipc + jalr
    let base2 = base + 8;
    let (au2, _) = step(riscv::RV64, &out[8..12], base2, Default::default(), true).unwrap();
    let (jl2, _) = step(
        riscv::RV64,
        &out[12..16],
        base2 + 4,
        Default::default(),
        true,
    )
    .unwrap();
    let varcha::Operand::Imm(hi2) = au2.operands[1] else {
        panic!()
    };
    let varcha::Operand::Signed(lo2) = jl2.operands[2] else {
        panic!()
    };
    let computed2 = base2
        .wrapping_add_signed((((hi2 as u32) << 12) as i32) as i64)
        .wrapping_add_signed(lo2);
    assert_eq!(computed2, dest);

    // Fixed auipc_addi helper and relocate check
    let fixed_pair = riscv::auipc_addi(riscv::RV64, 0x1000, riscv::REG_A0, 0x5000).unwrap();
    let mut raw = [0u8; 8];
    let n0 = riscv::encode(&fixed_pair[0], 0x1000, &mut raw[..4]).unwrap();
    let n1 = riscv::encode(&fixed_pair[1], 0x1004, &mut raw[4..]).unwrap();
    assert_eq!((n0, n1), (4, 4));

    #[cfg(feature = "relocate")]
    {
        let mut rslots = [Statement::Data(&[]); 4];
        let mut rmap = [Mapping::default(); 4];
        let mut rout = [0u8; 16];
        // Relocating at the same base succeeds.
        assert!(
            relocate(
                CodeBlock {
                    profile: riscv::RV64,
                    bytes: &raw,
                    ip: 0x1000,
                    base: 0x1000,
                },
                &mut rslots,
                &mut rmap,
                &mut rout,
            )
            .is_ok()
        );
        // Moving a bare decoded auipc fails loudly with Context.
        assert_eq!(
            relocate(
                CodeBlock {
                    profile: riscv::RV64,
                    bytes: &raw,
                    ip: 0x1000,
                    base: 0x2000,
                },
                &mut rslots,
                &mut rmap,
                &mut rout,
            )
            .unwrap_err()
            .reason,
            Error::Context
        );
    }

    // Explicitly mis-paired addi referencing a label without matching auipc is rejected.
    let mut bad = riscv::Assembler::with_storage(riscv::RV64, &mut slots).unwrap();
    let l = bad.label().unwrap();
    let mut orphan = riscv::select(
        riscv::RV64,
        0,
        "addi",
        &[
            varcha::Operand::Reg(riscv::REG_A0),
            varcha::Operand::Reg(riscv::REG_A0),
            varcha::Operand::Signed(0),
        ],
    )
    .unwrap();
    orphan.operands[2] = varcha::Operand::Target(0);
    bad.push(Statement::Reference(orphan, 2, l)).unwrap();
    assert_eq!(
        bad.assemble_into(
            0x1000,
            &mut map,
            &mut out,
            Options {
                branches: BranchPolicy::Widen,
                symbols: &[Symbol {
                    label: l,
                    address: 0x2000,
                }],
            },
        )
        .unwrap_err()
        .reason,
        Error::Context
    );
    // Keep Block referenced for clarity
    let _ = Block {
        base: 0,
        statements: &[],
    };
}
