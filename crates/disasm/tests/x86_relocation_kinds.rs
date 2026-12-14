//! Relocation kinds of the x86 block layout in 16-, 32- and 64-bit code.
//!
//! Each kind is exercised through the typed block assembler, a label and
//! the finalized layout records. `KINDS` is the machine-checked ledger:
//! `Yes` kinds must lay out, decode to the bound address and report the
//! expected fixup; `NotApplicable` kinds have no encoding in that mode and
//! must be refused; `Missing` kinds have an encoding the layout engine
//! cannot yet bind to a label and must still be refused with
//! `Error::Operand`. BLOCKS.md lists the same table.
#![cfg(all(feature = "x86", feature = "asm", feature = "alloc"))]
use varcha::x86::{self, Assembler, Condition, Mnemonic, Modifiers as M, Register};
use varcha::{
    BranchPolicy, Error, FieldKind, Fixup, Instruction, Label, Memory, Operand::*, Options,
    Outcome, Profile, Record, Statement, Symbol, Target as Isa,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Yes,
    NotApplicable,
    Missing,
}
use Status::*;

/// Kind, then 16-, 32- and 64-bit status.
const KINDS: [(&str, [Status; 3]); 17] = [
    ("rel8 branch", [Yes, Yes, Yes]),
    ("rel16 branch", [Yes, Yes, Yes]),
    ("rel32 branch", [Yes, Yes, Yes]),
    ("short to near widening", [Yes, Yes, Yes]),
    ("near to short relaxation", [Yes, Yes, Yes]),
    ("counted branch expansion", [Yes, Yes, Yes]),
    ("xbegin fallback", [Yes, Yes, Yes]),
    ("ip wrap", [Yes, Yes, NotApplicable]),
    ("ip wrap within a block", [Missing, Missing, NotApplicable]),
    ("external symbol", [Yes, Yes, Yes]),
    ("rip-relative data", [NotApplicable, NotApplicable, Yes]),
    ("eip-relative data", [NotApplicable, NotApplicable, Yes]),
    (
        "absolute branch (jmpabs)",
        [NotApplicable, NotApplicable, Yes],
    ),
    (
        "absolute pointer literal",
        [NotApplicable, NotApplicable, Yes],
    ),
    ("absolute data address", [Missing, Missing, Missing]),
    ("address immediate", [Missing, Missing, Missing]),
    ("far pointer", [Missing, Missing, NotApplicable]),
];

fn profile(mode: u32) -> Profile {
    Profile {
        mode,
        ..x86::DEFAULT
    }
}

fn amd(mode: u32) -> Profile {
    let p = profile(mode);
    p.with_options(p.options | x86::AMD_BRANCHES)
}

fn options(branches: BranchPolicy, symbols: &[Symbol]) -> Options<'_> {
    Options { branches, symbols }
}

fn fixups(records: &[Record]) -> Vec<Fixup> {
    records
        .iter()
        .filter_map(|r| match r {
            Record::Fixup(f) => Some(*f),
            _ => Option::None,
        })
        .collect()
}

fn decode(p: Profile, bytes: &[u8], ip: u64) -> Instruction<'_> {
    x86::decode_fields(p, bytes, ip, true).unwrap().0
}

/// The single labelled fixup of a layout, checked against the decoded
/// instruction at its offset.
fn labelled(p: Profile, out: &x86::Assembled, label: Label) -> Fixup {
    let mut found: Vec<Fixup> = fixups(&out.records)
        .into_iter()
        .filter(|f| f.label == Some(label))
        .collect();
    assert_eq!(found.len(), 1, "{found:?}");
    let f = found.pop().unwrap();
    // Decode the emitted part that holds the field, even inside a sequence.
    let part = out
        .records
        .iter()
        .find_map(|r| match r {
            Record::Part(x) if x.offset <= f.offset && f.offset < x.offset + x.len => Some(*x),
            _ => Option::None,
        })
        .unwrap();
    let i = decode(p, &out.bytes[part.offset..part.offset + part.len], part.ip);
    let target = i
        .operands()
        .iter()
        .find_map(|o| match o {
            Target(t) => Some(*t),
            Mem(Memory {
                target: Some(t), ..
            }) => Some(*t),
            _ => Option::None,
        })
        .unwrap();
    assert_eq!(target, f.target, "{i:?}");
    f
}

fn bound(out: &x86::Assembled, label: Label) -> u64 {
    out.map.iter().find(|m| m.label == Some(label)).unwrap().ip
}

/// A branch selected by name with a label, `nops` single-byte NOPs and the
/// label. Returns the layout.
fn branch_over(
    p: Profile,
    op: Mnemonic,
    flags: M,
    nops: usize,
    base: u64,
    policy: BranchPolicy,
) -> Outcome<(x86::Assembled, Label)> {
    let mut asm = Assembler::new(p).unwrap();
    let l = asm.label()?;
    asm.branch(op, l, flags)?;
    for _ in 0..nops {
        asm.nop()?;
    }
    asm.bind(l)?;
    asm.nop()?;
    Ok((asm.assemble_with(base, options(policy, &[]))?, l))
}

fn relative(p: Profile, out: &x86::Assembled, l: Label, len: usize, bits: u8) -> bool {
    let f = labelled(p, out, l);
    assert_eq!(f.kind, FieldKind::Relative);
    assert_eq!(f.target, bound(out, l) & (u64::MAX >> (64 - bits)));
    assert_eq!((f.len, f.address_bits), (len, bits), "{f:?}");
    true
}

fn rel8(mode: u32) -> Status {
    let p = profile(mode);
    for op in [
        Mnemonic::Jmp,
        Mnemonic::Jcc(Condition::E),
        Mnemonic::Loop,
        Mnemonic::Jcxz,
    ] {
        if op == Mnemonic::Jcxz && mode == 64 {
            continue;
        }
        let (out, l) = branch_over(p, op, M::NONE, 3, 0x100, BranchPolicy::Exact).unwrap();
        assert!(relative(p, &out, l, 1, mode as u8));
    }
    Yes
}

fn rel16(mode: u32) -> Status {
    // Native in 16-bit code, with 66h in 32-bit code and AMD's long-mode
    // 16-bit IP arithmetic.
    let (p, flags) = match mode {
        16 => (profile(16), M::NEAR),
        32 => (profile(32), M::NEAR | M::BRANCH16),
        _ => (amd(64), M::NEAR | M::BRANCH16),
    };
    for op in [Mnemonic::Jmp, Mnemonic::Jcc(Condition::Ne)] {
        let (out, l) = branch_over(p, op, flags, 300, 0x100, BranchPolicy::Exact).unwrap();
        assert!(relative(p, &out, l, 2, 16));
    }
    let flags = if mode == 16 { M::NONE } else { M::BRANCH16 };
    let mut asm = Assembler::new(p).unwrap();
    let l = asm.label().unwrap();
    asm.branch(Mnemonic::Call, l, flags).unwrap();
    asm.bind(l).unwrap();
    let out = asm.assemble(0x200).unwrap();
    assert!(relative(p, &out, l, 2, 16));
    Yes
}

fn rel32(mode: u32) -> Status {
    let (flags, call) = match mode {
        16 => (M::NEAR | M::BRANCH32, M::BRANCH32),
        _ => (M::NEAR, M::NONE),
    };
    let p = profile(mode);
    let bits = if mode == 64 { 64 } else { 32 };
    for op in [Mnemonic::Jmp, Mnemonic::Jcc(Condition::B)] {
        let (out, l) = branch_over(p, op, flags, 3, 0x100, BranchPolicy::Exact).unwrap();
        assert!(relative(p, &out, l, 4, bits));
    }
    let mut asm = Assembler::new(p).unwrap();
    let l = asm.label().unwrap();
    asm.branch(Mnemonic::Call, l, call).unwrap();
    asm.bind(l).unwrap();
    let out = asm.assemble(0x200).unwrap();
    assert!(relative(p, &out, l, 4, bits));
    Yes
}

fn widening(mode: u32) -> Status {
    let p = profile(mode);
    let near = if mode == 16 { 2 } else { 4 };
    for op in [Mnemonic::Jmp, Mnemonic::Jcc(Condition::L)] {
        // Exact keeps the short form and reports the range.
        let err = branch_over(p, op, M::NONE, 200, 0x100, BranchPolicy::Exact).unwrap_err();
        assert_eq!(err.reason, Error::Range);
        let (out, l) = branch_over(p, op, M::NONE, 200, 0x100, BranchPolicy::Widen).unwrap();
        assert!(out.map[0].widened);
        assert!(relative(p, &out, l, near, mode as u8));
    }
    Yes
}

fn relaxation(mode: u32) -> Status {
    let p = profile(mode);
    for op in [Mnemonic::Jmp, Mnemonic::Jcc(Condition::G)] {
        let (out, l) = branch_over(p, op, M::NEAR, 3, 0x100, BranchPolicy::Relax).unwrap();
        assert!(relative(p, &out, l, 1, mode as u8));
    }
    Yes
}

fn counted(mode: u32) -> Status {
    let p = profile(mode);
    let err = branch_over(p, Mnemonic::Loop, M::NONE, 300, 0x100, BranchPolicy::Widen).unwrap_err();
    assert_eq!(err.reason, Error::Range);
    let (out, l) =
        branch_over(p, Mnemonic::Loop, M::NONE, 300, 0x100, BranchPolicy::Direct).unwrap();
    assert_eq!(out.map[0].expansion, varcha::Expansion::CountedDirect);
    assert!(relative(
        p,
        &out,
        l,
        if mode == 16 { 2 } else { 4 },
        mode as u8
    ));
    Yes
}

fn xbegin(mode: u32) -> Status {
    let p = profile(mode);
    for (flags, len) in [(M::BRANCH16, 2), (M::BRANCH32, 4)] {
        let mut asm = Assembler::new(p).unwrap();
        let l = asm.label().unwrap();
        asm.branch(Mnemonic::Xbegin, l, flags).unwrap();
        asm.nop().unwrap();
        asm.bind(l).unwrap();
        let out = asm.assemble(0x300).unwrap();
        let f = labelled(p, &out, l);
        assert_eq!(
            (f.kind, f.len, f.target),
            (FieldKind::Relative, len, bound(&out, l))
        );
    }
    Yes
}

fn wrap(mode: u32) -> Status {
    if mode == 64 {
        return NotApplicable;
    }
    // A forward branch at the top of the address space reaches a label at
    // the bottom, bound in a second block. The fixup computes modulo 2^mode.
    let p = profile(mode);
    let top = (1u64 << mode) - 4;
    for (op, flags) in [
        (Mnemonic::Jmp, M::NONE),
        (Mnemonic::Jcc(Condition::E), M::NEAR),
        (Mnemonic::Call, M::NONE),
    ] {
        let mut high = Assembler::new(p).unwrap();
        let l = high.label().unwrap();
        high.branch(op, l, flags).unwrap();
        let slots = [Statement::Bind(l), Statement::Data(&[0x90])];
        let blocks = [
            high.block(top - 4),
            varcha::Block {
                base: 6,
                statements: &slots,
            },
        ];
        let mut map = [varcha::Mapping::default(); 3];
        let mut out = [0u8; 32];
        let n = varcha::assemble(&blocks, &mut map, &mut out).unwrap();
        let mut fields = Vec::new();
        varcha::visit_layout(&blocks, &map, &out[..n], |r| {
            if let Record::Fixup(f) = r {
                fields.push(f)
            }
        })
        .unwrap();
        let [f] = fields[..] else {
            panic!("{fields:?}")
        };
        assert_eq!(
            (f.kind, f.address_bits, f.target),
            (FieldKind::Relative, mode as u8, 6)
        );
        let i = decode(p, &out[..map[0].len], top - 4);
        assert_eq!(i.operands()[0], Target(6), "{i:?}");
    }
    Yes
}

/// A label bound in the same block after the address wraps keeps its
/// linear map address, which the encoder refuses as out of range.
fn wrap_same_block(mode: u32) -> Status {
    if mode == 64 {
        return NotApplicable;
    }
    let p = profile(mode);
    let top = (1u64 << mode) - 4;
    let err = branch_over(p, Mnemonic::Jmp, M::NONE, 6, top, BranchPolicy::Exact).unwrap_err();
    assert_eq!(err.reason, Error::Range);
    Missing
}

fn symbol(mode: u32) -> Status {
    let p = profile(mode);
    let mut asm = Assembler::new(p).unwrap();
    let l = asm.label().unwrap();
    asm.call(l).unwrap();
    let symbols = [Symbol {
        label: l,
        address: 0x1234,
    }];
    let out = asm
        .assemble_with(0x1000, options(BranchPolicy::Widen, &symbols))
        .unwrap();
    let f = labelled(p, &out, l);
    assert_eq!((f.kind, f.target), (FieldKind::Relative, 0x1234));
    // An unbound label is reported, not guessed.
    assert_eq!(asm.assemble(0x1000).unwrap_err().reason, Error::Unbound);
    Yes
}

fn pc_memory(mode: u32, flags: M) -> Status {
    let p = profile(mode);
    let rip = Mem(Memory {
        target: Some(0),
        width: 32,
        ..Memory::default()
    });
    let Ok(load) = x86::select(p, Mnemonic::Mov, &[Register::EAX.operand(), rip], flags) else {
        return NotApplicable;
    };
    let mut asm = Assembler::new(p).unwrap();
    let l = asm.label().unwrap();
    if asm.reference(&load, 1, l).is_err() || asm.nop().is_err() {
        return NotApplicable;
    }
    asm.bind(l).unwrap();
    asm.data(&[1, 2, 3, 4]).unwrap();
    let Ok(out) = asm.assemble(0x4000_0000) else {
        return NotApplicable;
    };
    let f = labelled(p, &out, l);
    let bits = if flags == M::ADDRESS_OVERRIDE { 32 } else { 64 };
    assert_eq!(
        (f.kind, f.len, f.address_bits),
        (FieldKind::Relative, 4, bits)
    );
    assert_eq!(f.target, bound(&out, l));
    Yes
}

fn jmpabs(mode: u32) -> Status {
    let p = profile(mode);
    let mut asm = Assembler::new(p).unwrap();
    let l = asm.label().unwrap();
    if asm.jmpabs(l).is_err() {
        return NotApplicable;
    }
    asm.bind(l).unwrap();
    let out = asm.assemble(0x5000).unwrap();
    let f = labelled(p, &out, l);
    assert_eq!(
        (f.kind, f.len, f.target),
        (FieldKind::Absolute, 8, 0x5000 + 11)
    );
    Yes
}

fn literal(mode: u32) -> Status {
    // An out-of-range JMP under the indirect policy loads an inline pointer.
    let p = profile(mode);
    let mut asm = Assembler::new(p).unwrap();
    let l = asm.label().unwrap();
    asm.jmp(l).unwrap();
    let far = [Symbol {
        label: l,
        address: 0x7000_0000_0000,
    }];
    let out = asm.assemble_with(0x1000, options(BranchPolicy::Indirect, &far));
    let Ok(out) = out else {
        return NotApplicable;
    };
    let pointer = fixups(&out.records)
        .into_iter()
        .find(|f| f.kind == FieldKind::Absolute)
        .unwrap();
    assert_eq!((pointer.len, pointer.target), (8, 0x7000_0000_0000));
    assert_eq!(pointer.label, Some(l));
    Yes
}

/// The engine binds labels only to direct targets and IP-relative memory.
/// Each of these operands has an absolute encoding in the instruction.
fn refused(p: Profile, i: &Instruction<'_>, operand: usize) -> Status {
    let mut asm = Assembler::new(p).unwrap();
    let l = asm.label().unwrap();
    let e = asm.reference(i, operand, l).unwrap_err();
    assert_eq!(e.reason, Error::Operand);
    // The raw statement is refused as well.
    let blocks = [varcha::Block {
        base: 0,
        statements: &[Statement::Reference(*i, operand, l), Statement::Bind(l)],
    }];
    let mut map = [varcha::Mapping::default(); 2];
    assert!(varcha::assemble(&blocks, &mut map, &mut [0; 32]).is_err());
    Missing
}

fn absolute_data(mode: u32) -> Status {
    let p = profile(mode);
    let address = Mem(Memory {
        displacement: 0x1000,
        width: 32,
        ..Memory::default()
    });
    let i = x86::select(
        p,
        Mnemonic::Mov,
        &[Register::EAX.operand(), address],
        M::NONE,
    )
    .unwrap();
    refused(p, &i, 1)
}

fn address_immediate(mode: u32) -> Status {
    let p = profile(mode);
    let dst = if mode == 64 {
        Register::RAX
    } else {
        Register::EAX
    };
    let i = x86::select(
        p,
        Mnemonic::Mov,
        &[dst.operand(), Imm(0x1000)],
        M::FULL_IMMEDIATE,
    )
    .unwrap();
    refused(p, &i, 1)
}

fn far_pointer(mode: u32) -> Status {
    let p = profile(mode);
    let far = x86::select(p, Mnemonic::JmpFar, &[Imm(0x0008_0000_1000)], M::BRANCH32);
    match far {
        Ok(i) => refused(p, &i, 0),
        Err(e) => {
            assert_eq!(mode, 64, "{e:?}");
            NotApplicable
        }
    }
}

fn observe(kind: &str, mode: u32) -> Status {
    match kind {
        "rel8 branch" => rel8(mode),
        "rel16 branch" => rel16(mode),
        "rel32 branch" => rel32(mode),
        "short to near widening" => widening(mode),
        "near to short relaxation" => relaxation(mode),
        "counted branch expansion" => counted(mode),
        "xbegin fallback" => xbegin(mode),
        "ip wrap" => wrap(mode),
        "ip wrap within a block" => wrap_same_block(mode),
        "external symbol" => symbol(mode),
        "rip-relative data" => pc_memory(mode, M::NONE),
        "eip-relative data" => pc_memory(mode, M::ADDRESS_OVERRIDE),
        "absolute branch (jmpabs)" => jmpabs(mode),
        "absolute pointer literal" => literal(mode),
        "absolute data address" => absolute_data(mode),
        "address immediate" => address_immediate(mode),
        "far pointer" => far_pointer(mode),
        _ => unreachable!("{kind}"),
    }
}

#[test]
fn relocation_kinds_in_every_mode() {
    assert_eq!(profile(16).target, Isa::X86);
    let mut failures = Vec::new();
    for (kind, expected) in KINDS {
        for (k, mode) in [16, 32, 64].into_iter().enumerate() {
            let got = observe(kind, mode);
            if got != expected[k] {
                failures.push(format!(
                    "{kind} in {mode}-bit: {got:?}, ledger {:?}",
                    expected[k]
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
