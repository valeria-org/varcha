#![cfg(all(feature = "asm", feature = "x86"))]

use varcha::{
    x86::{self, Assembler, Mnemonic, Modifiers, Register as R},
    *,
};

const EXPECTED: &[u8] = &[
    0x62, 0xf4, 0xec, 0x14, 0x01, 0xd8, 0x74, 4, 0xd5, 0x48, 0x89, 0xd1, 0xc3,
];

fn fill(a: &mut Assembler<'_, '_>) {
    let exit = a.label().unwrap();
    let dst = R::gpr(18, 64).unwrap();
    a.emit(Mnemonic::Add, (dst, R::RAX, R::RBX), Modifiers::NF)
        .unwrap();
    a.jz(exit).unwrap();
    a.mov(R::RCX, dst).unwrap();
    a.bind(exit).unwrap();
    a.ret().unwrap();
}

#[test]
fn caller_owned_and_statement_errors() {
    let mut slots = [Statement::Data(&[]); 5];
    let mut a = Assembler::with_storage(x86::DEFAULT, &mut slots).unwrap();
    assert!(a.is_empty());
    fill(&mut a);
    assert_eq!(a.len(), 5);
    assert_eq!(
        a.nop(),
        Err(Failure {
            statement: 5,
            reason: Error::Scratch(6)
        })
    );
    let mut out = [0xaa; 32];
    let mut map = [Mapping::default(); 5];
    let opts = Options::default();
    assert_eq!(
        a.assemble_into(0x1000, &mut map, &mut out[..12], opts)
            .unwrap_err()
            .reason,
        Error::Capacity(13)
    );
    assert_eq!(out, [0xaa; 32]);
    let n = a.assemble_into(0x1000, &mut map, &mut out, opts).unwrap();
    assert_eq!(&out[..n], EXPECTED);
    assert_eq!((map[1].ip, map[3].ip), (0x1006, 0x100c));
    assert!(map.iter().all(|m| m.source.is_none()));
}

#[test]
fn forwarding_failures_and_exact_detachment() {
    let mut slots = [Statement::Data(&[]); 8];
    let mut a = Assembler::with_storage(x86::DEFAULT, &mut slots).unwrap();
    a.add(R::RAX, 1).unwrap();
    let error = a
        .emit(Mnemonic::Mov, (R::RAX, 2), Modifiers::NF)
        .unwrap_err();
    assert_eq!(
        error,
        Failure {
            statement: 1,
            reason: Error::Operand
        }
    );
    assert_eq!(a.len(), 1);
    a.sub(R::RAX, 2).unwrap();
    {
        let local = [0x48, 0x83, 0xc0, 1];
        let (original, _) = x86::decode_fields(x86::DEFAULT, &local, 0x30, true).unwrap();
        a.exact(&original).unwrap();
    }
    let missing = a.label().unwrap();
    a.jnz(missing).unwrap();
    let mut out = [0; 160];
    let mut map = [Mapping::default(); 8];
    assert_eq!(
        a.assemble_into(0, &mut map, &mut out, Options::default()),
        Err(Failure {
            statement: 3,
            reason: Error::Unbound
        })
    );
    a.data(&[0; 128]).unwrap();
    a.bind(missing).unwrap();
    a.ret().unwrap();
    let n = a
        .assemble_into(0, &mut map, &mut out, Options::default())
        .unwrap();
    assert_eq!(
        &out[..12],
        &[
            0x48, 0x83, 0xc0, 1, 0x48, 0x83, 0xe8, 2, 0x48, 0x83, 0xc0, 1
        ]
    );
    assert!(map[3].widened);
    assert_eq!(n, 147);
    assert_eq!(map[5].ip, 146);
}

#[test]
fn typed_blocks_share_symbol_and_memory_resolution() {
    let mut slots = [Statement::Data(&[]); 3];
    let mut tail = [Statement::Data(&[]); 2];
    let mut a = Assembler::with_storage(x86::DEFAULT, &mut slots).unwrap();
    let mut b = Assembler::with_label_base(x86::DEFAULT, &mut tail, 100).unwrap();
    let table = b.label().unwrap();
    let load = x86::lea(
        x86::DEFAULT,
        R::RCX,
        Memory {
            scale: 1,
            target: Some(0),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        a.reference(&load, 0, table).unwrap_err().reason,
        Error::Operand
    );
    a.reference(&load, 1, table).unwrap();
    a.call(Label(42)).unwrap();
    a.ret().unwrap();
    b.bind(table).unwrap();
    b.data(&[0x41]).unwrap();
    let mut out = [0; 16];
    let mut map = [Mapping::default(); 5];
    let blocks = [a.block(0x1000), b.block(0x2000)];
    let symbols = [Symbol {
        label: Label(42),
        address: 0x1010,
    }];
    let n = assemble_with(
        &blocks,
        &mut map,
        &mut out,
        Options {
            symbols: &symbols,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        &out[..n],
        &[
            0x48, 0x8d, 0x0d, 0xf9, 0x0f, 0, 0, 0xe8, 4, 0, 0, 0, 0xc3, 0x41
        ]
    );
}

#[test]
fn jmpabs_cross_block_fixup_has_no_relative_base() {
    let dest = 0x1122_3344_5566_7788;
    let mut slots = [Statement::Data(&[]); 1];
    let mut a = Assembler::with_storage(x86::DEFAULT, &mut slots).unwrap();
    let entry = a.label().unwrap();
    a.jmpabs(entry).unwrap();
    let tail = [Statement::Bind(entry), Statement::Data(&[0xc3])];
    let blocks = [
        a.block(0x1000),
        Block {
            base: dest,
            statements: &tail,
        },
    ];
    let mut map = [Mapping::default(); 3];
    let mut out = [0; 12];
    let n = assemble(&blocks, &mut map, &mut out).unwrap();
    assert_eq!(n, 12);
    // llvm-mc 21.1.0, jmpabs 0x1122334455667788 followed by ret
    assert_eq!(
        out,
        [
            0xd5, 0, 0xa1, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0xc3
        ]
    );
    let mut fixups = Vec::new();
    visit_layout(&blocks, &map, &out, |r| {
        if let Record::Fixup(f) = r {
            fixups.push(f);
        }
    })
    .unwrap();
    assert_eq!(
        fixups,
        [Fixup {
            statement: 0,
            kind: FieldKind::Absolute,
            offset: 3,
            len: 8,
            base: 0,
            address_bits: 0,
            target: dest,
            label: Some(entry),
        }]
    );
}

#[cfg(feature = "alloc")]
#[test]
fn owned_assembler_returns_fixups_without_a_borrow() {
    let result = {
        let mut a = Assembler::new(x86::DEFAULT).unwrap();
        fill(&mut a);
        a.assemble(0x1000).unwrap()
    };
    assert_eq!(result.bytes, EXPECTED);
    assert_eq!(result.map.len(), 5);
    assert_eq!(result.records.len(), 5);
    assert!(matches!(
        result.records[2],
        Record::Fixup(Fixup {
            statement: 1,
            offset: 7,
            len: 1,
            target: 0x100c,
            ..
        })
    ));
}
