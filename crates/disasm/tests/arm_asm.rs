#![cfg(all(feature = "arm", feature = "asm"))]
use arm::{
    Assembler, Condition,
    Gpr::{Sp, W, Wsp, X},
};
use varcha::{Error, Failure, Label, Mapping, Operand, Options, State, Statement, arm, assemble};

#[path = "arm_asm/narrow.rs"]
mod narrow;

#[test]
fn forward_and_back() {
    let mut slots = [Statement::Data(&[]); 7];
    let mut a = Assembler::with_storage(arm::A64, &mut slots).unwrap();
    let top = a.label().unwrap();
    let done = a.label().unwrap();
    a.bind(top).unwrap();
    a.add(X(0), X(1), X(2)).unwrap();
    a.subs(W(3), W(3), 1).unwrap();
    a.b_cond(Condition::Ne, top).unwrap();
    a.cbz(X(0), done).unwrap();
    a.bind(done).unwrap();
    a.ret().unwrap();
    assert_eq!(
        a.nop(),
        Err(Failure {
            statement: 7,
            reason: Error::Scratch(8)
        })
    );
    let mut out = [0xcc; 20];
    let mut map = [Mapping::default(); 7];
    assert_eq!(
        a.assemble_into(0x1000, &mut map, &mut out[..19], Options::default())
            .unwrap_err()
            .reason,
        Error::Capacity(20)
    );
    assert_eq!(out, [0xcc; 20]);
    assert_eq!(
        a.assemble_into(0x1000, &mut map, &mut out, Options::default()),
        Ok(20)
    );
    let words = [
        0x8b02_0020u32,
        0x7100_0463,
        0x54ff_ffc1,
        0xb400_0020,
        0xd65f_03c0,
    ];
    assert_eq!(out, words.map(u32::to_le_bytes).as_flattened());
    assert!(map.iter().all(|m| m.source.is_none()));
    assert_eq!((map[0].ip, map[5].ip), (0x1000, 0x1010));
}

#[test]
fn local_errors_never_advance() {
    let mut slots = [Statement::Data(&[]); 12];
    assert!(matches!(
        Assembler::with_storage(varcha::Profile::new(varcha::Target::X86, 64), &mut slots),
        Err(Error::Profile)
    ));
    let mut a = Assembler::with_label_base(arm::A64, &mut slots, u32::MAX).unwrap();
    a.add(Sp, Sp, 4096).unwrap();
    assert_eq!(
        a.label(),
        Err(Failure {
            statement: 1,
            reason: Error::Overflow
        })
    );
    assert!(a.add(W(32), W(0), 1).is_err());
    assert!(a.add(X(0), X(1), W(1)).is_err());
    assert!(a.add(X(0), X(1), 4097).is_err());
    assert!(a.add(W(0), W(1), 1 << 24).is_err());
    assert!(a.sub(W(31), W(0), 3).is_err());
    assert!(a.add(X(0), Sp, X(1)).is_err());
    assert!(a.subs(Wsp, Wsp, 3).is_err());
    assert!(a.tbz(W(2), 32, Label(0)).is_err());
    assert!(a.tbnz(X(2), 64, Label(0)).is_err());
    assert!(a.adr(W(1), Label(0)).is_err());
    assert!(a.br(W(0)).is_err());
    assert!(a.blr(Sp).is_err());
    assert!(a.align(0, 0).is_err());
    assert!(
        a.push(Statement::Align {
            alignment: 3,
            fill: 0
        })
        .is_err()
    );
    assert_eq!(a.len(), 1);
    a.cmp(Wsp, 0).unwrap();
    a.add(X(0), X(0), 0xfff000).unwrap();
    a.b(Label(9)).unwrap();
    let mut out = [0xcc; 24];
    let mut map = [Mapping::default(); 12];
    assert_eq!(
        a.assemble_into(0, &mut map, &mut out, Options::default()),
        Err(Failure {
            statement: 3,
            reason: Error::Unbound
        })
    );
    assert_eq!(out, [0xcc; 24]);
    a.bind(Label(9)).unwrap();
    a.ret().unwrap();
    assert_eq!(
        a.assemble_into(0, &mut map, &mut out, Options::default()),
        Ok(20)
    );
}

#[test]
fn detached_edits_do_not_replay_stale_operands() {
    let mut slots = [Statement::Data(&[]); 2];
    let mut a = Assembler::with_storage(arm::A64, &mut slots).unwrap();
    {
        let local = 0x9100_0420u32.to_le_bytes(); // add x0, x1, #1
        let (mut i, _) = arm::decode(arm::A64, &local, 0x800, State::default(), true).unwrap();
        i.operands[2] = Operand::Imm(4096);
        assert!(a.exact(&i).is_err());
        i.operands[2] = Operand::Imm(2);
        i.mnemonic = "stale";
        i.flow = varcha::Flow::Return;
        assert!(a.reference(&i, 0, Label(0)).is_err());
        a.exact(&i).unwrap();
        i.profile.options ^= arm::SVE;
        assert_eq!(a.exact(&i).unwrap_err().reason, Error::Profile);
    }
    let i = a.block(0).statements[0].instruction().unwrap();
    assert!(i.bytes.is_empty());
    assert_eq!(i.mnemonic, "add");
    assert_ne!(i.flow, varcha::Flow::Return);
    let mut out = [0; 4];
    let mut map = [Mapping::default()];
    assert_eq!(
        a.assemble_into(0x1000, &mut map, &mut out, Options::default()),
        Ok(4)
    );
    assert_eq!(out, 0x9100_0820u32.to_le_bytes());
    assert_eq!(map[0].source, None);
}

#[test]
fn retained_sources_and_explicit_references() {
    let p = arm::A64;
    let read = |raw: &'static [u8], ip| arm::decode(p, raw, ip, State::default(), true).unwrap().0;
    let branch = read(&[1, 0, 0, 0x14], 0x40);
    let next = read(&[0x1f, 0x20, 3, 0xd5], 0x44);
    for explicit in [false, true] {
        let mut slots = [Statement::Data(&[]); 4];
        let mut a = Assembler::with_storage(p, &mut slots).unwrap();
        let other = a.label().unwrap();
        assert_eq!(
            a.push(Statement::Reference(branch, 1, other))
                .unwrap_err()
                .reason,
            Error::Operand
        );
        let mut bad = next;
        bad.profile.options ^= arm::SVE;
        assert_eq!(
            a.push(Statement::Instruction(bad)).unwrap_err().reason,
            Error::Profile
        );
        a.push(if explicit {
            Statement::Reference(branch, 0, other)
        } else {
            Statement::Instruction(branch)
        })
        .unwrap();
        a.push(Statement::Instruction(next)).unwrap();
        a.bind(other).unwrap();
        a.ret().unwrap();
        let mut map = [Mapping::default(); 4];
        let mut out = [0; 12];
        assert_eq!(
            a.assemble_into(0x2000, &mut map, &mut out, Options::default()),
            Ok(12)
        );
        assert_eq!(map[0].source, Some((0x40, 4)));
        assert_eq!(map[1].source, Some((0x44, 4)));
        assert_eq!(out[0], if explicit { 2 } else { 1 });
    }
}

#[test]
fn multiple_blocks_and_unaligned_data() {
    let mut s = [Statement::Data(&[]); 5];
    let mut t = [Statement::Data(&[]); 2];
    let mut a = Assembler::with_storage(arm::A64, &mut s).unwrap();
    let mut b = Assembler::with_label_base(arm::A64, &mut t, 100).unwrap();
    let target = b.label().unwrap();
    b.bind(target).unwrap();
    b.ret().unwrap();
    a.adr(X(1), target).unwrap();
    a.bl(target).unwrap();
    a.data(&[9]).unwrap();
    a.align(4, 0).unwrap();
    a.nop().unwrap();
    let mut out = [0; 20];
    let mut map = [Mapping::default(); 7];
    assert_eq!(
        assemble(&[a.block(0x1000), b.block(0x1100)], &mut map, &mut out),
        Ok(20)
    );
    let words = [0x1000_0801u32, 0x9400_003f, 9, 0xd503_201f, 0xd65f_03c0];
    assert_eq!(out, words.map(u32::to_le_bytes).as_flattened());
}

#[cfg(feature = "alloc")]
#[test]
fn owned_storage_and_fixups() {
    let mut a = Assembler::new_with_label_base(arm::A64, 120).unwrap();
    let done = a.label().unwrap();
    assert_eq!(done, Label(120));
    a.tbnz(X(9), 1, done).unwrap();
    a.tbz(X(9), 60, done).unwrap();
    a.bind(done).unwrap();
    a.ret().unwrap();
    let result = a.assemble(0x1000).unwrap();
    assert_eq!(result.map.len(), 4);
    assert!(!result.records.is_empty());
    assert_eq!(result.bytes.len(), 12);
}

#[cfg(feature = "x86")]
#[test]
fn borrowed_x86_instructions_share_source_tracking() {
    use varcha::x86;
    let p = x86::DEFAULT;
    let j = x86::decode(p, &[0xeb, 0], 0x20, State::default(), true)
        .unwrap()
        .0;
    let n = x86::decode(p, &[0x90], 0x22, State::default(), true)
        .unwrap()
        .0;
    for explicit in [false, true] {
        let mut storage = [Statement::Data(&[]); 4];
        let mut a = x86::Assembler::with_storage(p, &mut storage).unwrap();
        let target = a.label().unwrap();
        a.push(if explicit {
            Statement::Reference(j, 0, target)
        } else {
            Statement::Instruction(j)
        })
        .unwrap();
        a.push(Statement::Instruction(n)).unwrap();
        a.bind(target).unwrap();
        a.ret().unwrap();
        let mut out = [0; 4];
        let mut map = [Mapping::default(); 4];
        assert_eq!(
            a.assemble_into(0x3000, &mut map, &mut out, Options::default()),
            Ok(4)
        );
        assert_eq!(out, [0xeb, u8::from(explicit), 0x90, 0xc3]);
        assert_eq!(
            (map[0].source, map[1].source),
            (Some((0x20, 2)), Some((0x22, 1)))
        );
    }
}
