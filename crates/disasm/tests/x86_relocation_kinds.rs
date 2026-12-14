//! Relocation kinds of the x86 block layout in 16-, 32- and 64-bit code.
//!
//! Each kind is exercised through the typed block assembler, a label and
//! the finalized layout records. `KINDS` is the machine-checked ledger:
//! `Yes` kinds must lay out, decode to the bound address and report the
//! expected fixup; `NotApplicable` kinds have no encoding in that mode and
//! must be refused. BLOCKS.md lists the same table. Further tests check
//! how relocation treats IP-relative and absolute data addresses in moved
//! code, and an ignored test compares every absolute kind with LLVM MC and
//! LLD.
#![cfg(all(feature = "x86", feature = "asm", feature = "alloc"))]
use varcha::x86::{self, Assembler, Condition, Mnemonic, Modifiers as M, Register};
use varcha::{
    BranchPolicy, Error, FieldKind, Fixup, Instruction, Label, Mapping, Memory, Operand::*,
    Options, Outcome, Profile, Record, Statement, Symbol, Target as Isa,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Yes,
    NotApplicable,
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
    ("ip wrap within a block", [Yes, Yes, NotApplicable]),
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
    ("absolute data address", [Yes, Yes, Yes]),
    ("address immediate", [Yes, Yes, Yes]),
    ("far pointer", [Yes, Yes, NotApplicable]),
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

/// A label bound in the same block after the address wraps lies at its low
/// address. Branches before and after the wrap reach it modulo 2^mode, as
/// do absolute fields. A block lifted above the address space keeps its
/// linear addresses, which a narrow branch cannot reach.
fn wrap_same_block(mode: u32) -> Status {
    if mode == 64 {
        return NotApplicable;
    }
    let p = profile(mode);
    let mask = u64::MAX >> (64 - mode);
    let top = mask - 3;
    for (op, flags) in [
        (Mnemonic::Jmp, M::NONE),
        (Mnemonic::Jcc(Condition::E), M::NEAR),
        (Mnemonic::Call, M::NONE),
        (Mnemonic::Loop, M::NONE),
    ] {
        let (out, l) = branch_over(p, op, flags, 6, top, BranchPolicy::Exact).unwrap();
        assert!(bound(&out, l) > mask);
        let len = out.map[0].len;
        let f = labelled(p, &out, l);
        assert_eq!(f.target, (top + len as u64 + 6) & mask);
        assert!(relative(
            p,
            &out,
            l,
            len - if op == Mnemonic::Jcc(Condition::E) {
                2
            } else {
                1
            },
            mode as u8
        ));
    }
    // A backward branch after the wrap to a label before it.
    let mut asm = Assembler::new(p).unwrap();
    let l = asm.label().unwrap();
    asm.bind(l).unwrap();
    for _ in 0..6 {
        asm.nop().unwrap();
    }
    asm.jmp(l).unwrap();
    let out = asm.assemble(top).unwrap();
    assert!(out.map[7].ip > mask);
    assert!(relative(p, &out, l, 1, mode as u8));
    // An absolute address and an address immediate past the wrap.
    let (dst, mem) = if mode == 16 {
        (Register::BX, 16)
    } else {
        (Register::EBX, 32)
    };
    let load = x86::select(p, Mnemonic::Mov, &[dst.operand(), data(mem, 0)], M::NONE).unwrap();
    let (f, address) = bind(p, &load, 1, top, 8, false, &[]).unwrap();
    let len = 2 + u64::from(mode / 8);
    assert_eq!((f.target, address), ((top + len + 8) & mask, f.target));
    let mov = x86::select(p, Mnemonic::Mov, &[dst.operand(), Imm(0)], M::NONE).unwrap();
    let (f, _) = bind(p, &mov, 1, top, 8, false, &[]).unwrap();
    assert!(f.target < 0x20, "{f:?}");
    // A lifted block keeps its linear addresses.
    let err = branch_over(p, Mnemonic::Jmp, M::NONE, 6, mask + 1, BranchPolicy::Exact).unwrap_err();
    assert_eq!(err.reason, Error::Range);
    Yes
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

/// A displacement-only memory operand of `width` bits at `address`.
fn data(width: u16, address: i64) -> varcha::Operand<'static> {
    Mem(Memory {
        width,
        displacement: address,
        ..Memory::default()
    })
}

/// The single labelled fixup of a layout, which binds an absolute field.
/// The field holds the low bytes of the address, and the decoded operand
/// reads the same address back.
fn absolute(p: Profile, out: &x86::Assembled, label: Label, operand: usize) -> Fixup {
    let found: Vec<Fixup> = fixups(&out.records)
        .into_iter()
        .filter(|f| f.label == Some(label))
        .collect();
    let [f] = found[..] else { panic!("{found:?}") };
    assert_eq!(
        (f.kind, f.base, f.address_bits),
        (FieldKind::Absolute, 0, 0)
    );
    let part = out
        .records
        .iter()
        .find_map(|r| match r {
            Record::Part(x) if x.offset <= f.offset && f.offset < x.offset + x.len => Some(*x),
            _ => Option::None,
        })
        .unwrap();
    let bytes = &out.bytes[part.offset..part.offset + part.len];
    let (i, fields) = x86::decode_fields(p, bytes, part.ip, true).unwrap();
    assert_eq!(
        x86::address_operand(&i, operand).map(|(_, a)| a),
        Some(f.target),
        "{i:?}"
    );
    let span = x86::address_span(&i, &fields, operand).unwrap();
    assert_eq!(
        (part.offset + span.offset as usize, span.len as usize),
        (f.offset, f.len)
    );
    let mut raw = [0u8; 8];
    raw[..f.len].copy_from_slice(&out.bytes[f.offset..f.offset + f.len]);
    let low = u64::MAX >> (64 - 8 * f.len);
    assert_eq!(u64::from_le_bytes(raw), f.target & low);
    f
}

/// Lay out `i` with operand `operand` bound to a label, `gap` bytes of data
/// after it or, with `back`, before it, followed by a NOP. With symbols the
/// label is imported. Returns the absolute fixup and the label's address.
fn bind(
    p: Profile,
    i: &Instruction<'_>,
    operand: usize,
    base: u64,
    gap: usize,
    back: bool,
    symbols: &[u64],
) -> Outcome<(Fixup, u64)> {
    let pad = vec![0u8; gap];
    let mut asm = Assembler::new(p).unwrap();
    let l = asm.label()?;
    if back && symbols.is_empty() {
        asm.bind(l)?;
        asm.data(&pad)?;
        asm.reference(i, operand, l)?;
    } else {
        asm.reference(i, operand, l)?;
        asm.data(&pad)?;
        if symbols.is_empty() {
            asm.bind(l)?;
        }
    }
    asm.nop()?;
    let imported: Vec<Symbol> = symbols
        .iter()
        .map(|&address| Symbol { label: l, address })
        .collect();
    let out = asm.assemble_with(base, options(BranchPolicy::Widen, &imported))?;
    let f = absolute(p, &out, l, operand);
    let mask = u64::MAX >> (64 - p.mode);
    let address = match symbols {
        [s] => *s,
        _ => bound(&out, l) & mask,
    };
    assert_eq!(f.target, address);
    // The fixup is the statement's only record besides its part.
    assert_eq!(fixups(&out.records).len(), 1);
    Ok((f, address))
}

/// Each case binds a label forwards and backwards at a low and a high base,
/// then imports the given accepted and refused symbol addresses.
/// An instruction, the operand bound to a label, the field length, and the
/// imported addresses the field accepts and refuses.
type Binding = (
    Instruction<'static>,
    usize,
    usize,
    &'static [u64],
    &'static [u64],
);

fn check_cases(p: Profile, cases: &[Binding], high: u64) {
    for (i, operand, len, accepted, refused) in cases {
        for base in [0x100, high] {
            for back in [false, true] {
                let (f, _) = bind(p, i, *operand, base, 0x40, back, &[])
                    .unwrap_or_else(|e| panic!("{i:?} at {base:#x}: {e:?}"));
                assert_eq!(f.len, *len, "{i:?}");
            }
        }
        for &address in accepted.iter() {
            bind(p, i, *operand, 0x100, 4, false, &[address])
                .unwrap_or_else(|e| panic!("{i:?} {address:#x}: {e:?}"));
        }
        for &address in refused.iter() {
            let e = bind(p, i, *operand, 0x100, 4, false, &[address]).unwrap_err();
            assert_eq!(e.reason, Error::Range, "{i:?} {address:#x}");
        }
    }
}

fn absolute_data(mode: u32) -> Status {
    let p = profile(mode);
    let mov = |a: varcha::Operand<'static>, b, flags| {
        x86::select(p, Mnemonic::Mov, &[a, b], flags).unwrap()
    };
    let moffs = |a, b, bits| x86::mov_moffs(p, a, b, bits).unwrap();
    let (ax, cx, bx, al) = match mode {
        16 => (Register::AX, Register::CX, Register::BX, Register::AL),
        32 => (Register::EAX, Register::ECX, Register::EBX, Register::AL),
        _ => (Register::RAX, Register::ECX, Register::EBX, Register::AL),
    };
    let w = ax.bits();
    let narrow: &[u64] = &[0xffff, 0x8000];
    let wide: &[u64] = &[0xffff_ffff, 0x1_0000];
    let cases: Vec<Binding> = match mode {
        16 => vec![
            (
                mov(bx.operand(), data(16, 0), M::NONE),
                1,
                2,
                narrow,
                &[0x1_0000],
            ),
            (
                mov(data(16, 0), cx.operand(), M::NONE),
                0,
                2,
                narrow,
                &[0x1_0000],
            ),
            (
                moffs(ax.operand(), data(w, 0), 16),
                1,
                2,
                narrow,
                &[0x1_0000],
            ),
            (
                moffs(data(8, 0), al.operand(), 16),
                0,
                2,
                narrow,
                &[0x1_0000],
            ),
            // 67h selects a 32-bit address.
            (
                mov(Register::EBX.operand(), data(32, 0), M::ADDRESS_OVERRIDE),
                1,
                4,
                wide,
                &[0x1_0000_0000],
            ),
            (
                moffs(Register::EAX.operand(), data(32, 0), 32),
                1,
                4,
                wide,
                &[0x1_0000_0000],
            ),
        ],
        32 => vec![
            (
                mov(bx.operand(), data(32, 0), M::NONE),
                1,
                4,
                wide,
                &[0x1_0000_0000],
            ),
            (
                mov(data(32, 0), cx.operand(), M::NONE),
                0,
                4,
                wide,
                &[0x1_0000_0000],
            ),
            (
                moffs(ax.operand(), data(w, 0), 32),
                1,
                4,
                wide,
                &[0x1_0000_0000],
            ),
            (
                moffs(data(8, 0), al.operand(), 32),
                0,
                4,
                wide,
                &[0x1_0000_0000],
            ),
            // 67h selects a 16-bit address.
            (
                mov(bx.operand(), data(32, 0), M::ADDRESS_OVERRIDE),
                1,
                2,
                narrow,
                &[0x1_0000],
            ),
            (
                moffs(Register::AX.operand(), data(16, 0), 16),
                1,
                2,
                narrow,
                &[0x1_0000],
            ),
        ],
        _ => vec![
            // ModRM addresses sign-extend from 32 bits.
            (
                mov(bx.operand(), data(32, 0), M::NONE),
                1,
                4,
                &[0x7fff_ffff, 0xffff_ffff_8000_0000],
                &[0x8000_0000, 0x1_0000_0000, 0xffff_ffff_7fff_ffff],
            ),
            (
                mov(data(32, 0), cx.operand(), M::NONE),
                0,
                4,
                &[0xffff_ffff_ffff_fff0],
                &[0x8000_0000],
            ),
            // moffs holds the whole address.
            (
                moffs(ax.operand(), data(w, 0), 64),
                1,
                8,
                &[0x7000_0000_0000, u64::MAX],
                &[],
            ),
            (moffs(data(8, 0), al.operand(), 64), 0, 8, &[1 << 63], &[]),
            // 67h selects a zero-extended 32-bit address.
            (
                mov(bx.operand(), data(32, 0), M::ADDRESS_OVERRIDE),
                1,
                4,
                wide,
                &[0x1_0000_0000, 0xffff_ffff_8000_0000],
            ),
            (
                moffs(Register::EAX.operand(), data(32, 0), 32),
                1,
                4,
                wide,
                &[0x1_0000_0000],
            ),
        ],
    };
    let high = match mode {
        16 => 0xf000,
        32 => 0xffff_0000,
        _ => 0x7fff_0000,
    };
    // A 16-bit address in 32-bit code cannot reach the high base.
    let (narrow, rest): (Vec<_>, Vec<_>) = cases.into_iter().partition(|c| mode == 32 && c.2 < 4);
    check_cases(p, &rest, high);
    check_cases(p, &narrow, 0x8000);
    // A 64-bit ModRM address beyond 2 GiB does not fit.
    if mode == 64 {
        let e = bind(p, &rest[0].0, 1, 0x8000_0000, 4, false, &[]).unwrap_err();
        assert_eq!(e.reason, Error::Range);
    }
    Yes
}

fn address_immediate(mode: u32) -> Status {
    let p = profile(mode);
    let select =
        |op, args: &[varcha::Operand<'static>], flags| x86::select(p, op, args, flags).unwrap();
    let base_bx = |width| {
        Mem(Memory {
            base: if mode == 16 {
                Register::BX.id()
            } else if mode == 32 {
                Register::EBX.id()
            } else {
                Register::RBX.id()
            },
            width,
            ..Memory::default()
        })
    };
    let cases: Vec<Binding> = match mode {
        16 => vec![
            (
                select(Mnemonic::Mov, &[Register::AX.operand(), Imm(0)], M::NONE),
                1,
                2,
                &[0xffff],
                &[0x1_0000],
            ),
            (
                select(Mnemonic::Mov, &[Register::EAX.operand(), Imm(0)], M::NONE),
                1,
                4,
                &[0xffff_ffff],
                &[0x1_0000_0000],
            ),
            (
                select(Mnemonic::Push, &[Imm(0)], M::FULL_IMMEDIATE),
                0,
                2,
                &[0x8000],
                &[0x1_0000],
            ),
            (
                select(Mnemonic::Mov, &[base_bx(16), Imm(0)], M::NONE),
                1,
                2,
                &[0xfffe],
                &[0x2_0000],
            ),
        ],
        32 => vec![
            (
                select(Mnemonic::Mov, &[Register::EAX.operand(), Imm(0)], M::NONE),
                1,
                4,
                &[0xffff_ffff],
                &[0x1_0000_0000],
            ),
            (
                select(Mnemonic::Push, &[Imm(0)], M::FULL_IMMEDIATE),
                0,
                4,
                &[0x8000_0000],
                &[0x1_0000_0000],
            ),
            (
                select(Mnemonic::Mov, &[base_bx(32), Imm(0)], M::NONE),
                1,
                4,
                &[0xffff_fff0],
                &[0x1_0000_0000],
            ),
            (
                select(Mnemonic::Mov, &[Register::AX.operand(), Imm(0)], M::NONE),
                1,
                2,
                &[0xffff],
                &[0x1_0000],
            ),
        ],
        _ => vec![
            // Zero-extended 32-bit immediate.
            (
                select(Mnemonic::Mov, &[Register::EAX.operand(), Imm(0)], M::NONE),
                1,
                4,
                &[0xffff_ffff],
                &[0x1_0000_0000],
            ),
            // Full 64-bit immediate.
            (
                select(
                    Mnemonic::Mov,
                    &[Register::RAX.operand(), Imm(0)],
                    M::FULL_IMMEDIATE,
                ),
                1,
                8,
                &[u64::MAX, 0x7000_0000_0000],
                &[],
            ),
            // Sign-extended 32-bit immediates.
            (
                select(Mnemonic::Push, &[Imm(0)], M::FULL_IMMEDIATE),
                0,
                4,
                &[0x7fff_ffff, 0xffff_ffff_8000_0000],
                &[0x8000_0000, 0x1_0000_0000],
            ),
            (
                select(Mnemonic::Mov, &[base_bx(64), Imm(0)], M::NONE),
                1,
                4,
                &[0xffff_ffff_ffff_ff00],
                &[0x8000_0000],
            ),
            (
                select(Mnemonic::Mov, &[base_bx(32), Imm(0)], M::NONE),
                1,
                4,
                &[0xffff_ffff],
                &[0x1_0000_0000],
            ),
        ],
    };
    let high = match mode {
        16 => 0xf000,
        32 => 0xffff_0000,
        _ => 0x7fff_0000,
    };
    // A 16-bit field in 32-bit code cannot reach the high base.
    let (narrow, rest): (Vec<_>, Vec<_>) = cases.into_iter().partition(|c| mode == 32 && c.2 < 4);
    check_cases(p, &rest, high);
    check_cases(p, &narrow, 0x8000);
    // A sign-extended byte holds the operand-size value. Only addresses
    // near zero or the top of the address space fit.
    if mode != 64 {
        let push = select(Mnemonic::Push, &[Signed(0)], M::NONE);
        let top = u64::MAX >> (64 - mode);
        for address in [0, 0x7f, top - 0x7f] {
            let (f, _) = bind(p, &push, 0, 0x100, 4, false, &[address]).unwrap();
            assert_eq!(f.len, 1);
        }
        for address in [0x80, top - 0x80, top + 1] {
            let e = bind(p, &push, 0, 0x100, 4, false, &[address]).unwrap_err();
            assert_eq!(e.reason, Error::Range, "{address:#x}");
        }
    }
    Yes
}

fn far_pointer(mode: u32) -> Status {
    let p = profile(mode);
    let p16 = x86::FarPointer::new16(0x1234, 0).operand();
    let p32 = x86::FarPointer::new32(0x1234, 0).operand();
    let select = |op, pointer, flags| x86::select(p, op, &[pointer], flags);
    if mode == 64 {
        assert!(select(Mnemonic::JmpFar, p32, M::BRANCH32).is_err());
        assert!(select(Mnemonic::CallFar, p16, M::BRANCH16).is_err());
        return NotApplicable;
    }
    let mut cases: Vec<Binding> = Vec::new();
    for op in [Mnemonic::JmpFar, Mnemonic::CallFar] {
        cases.push((
            select(op, p16, M::BRANCH16).unwrap(),
            0,
            2,
            &[0xffff],
            &[0x1_0000],
        ));
        cases.push((
            select(op, p32, M::BRANCH32).unwrap(),
            0,
            4,
            &[0xffff_ffff],
            &[0x1_0000_0000],
        ));
    }
    let (narrow, wide): (Vec<_>, Vec<_>) = cases.into_iter().partition(|c| c.2 == 2);
    check_cases(p, &narrow, 0xf000);
    check_cases(p, &wide, if mode == 16 { 0xf000 } else { 0xffff_0000 });
    // The selector stays.
    let (f, address) = bind(p, &narrow[0].0, 0, 0x2000, 3, false, &[]).unwrap();
    let mut asm = Assembler::new(p).unwrap();
    let l = asm.label().unwrap();
    asm.reference(&narrow[0].0, 0, l).unwrap();
    asm.bind(l).unwrap();
    let out = asm.assemble(0x2000).unwrap();
    let i = decode(p, &out.bytes, 0x2000);
    let pointer = x86::far_pointer(&i).unwrap();
    assert_eq!(
        (pointer.selector(), pointer.offset()),
        (0x1234, 0x2000 + out.map[0].len as u32)
    );
    assert_eq!(address, f.target);
    Yes
}

/// The operands the engine cannot bind: registers, based memory, the
/// implicit count of a shift by one and a trailing control byte.
#[test]
fn other_operands_are_refused() {
    let p = profile(64);
    let refused = |i: &Instruction<'_>, operand: usize| {
        let mut asm = Assembler::new(p).unwrap();
        let l = asm.label().unwrap();
        let e = asm.reference(i, operand, l).unwrap_err();
        assert_eq!(e.reason, Error::Operand, "{i:?} {operand}");
        // The raw statement is refused as well.
        let blocks = [varcha::Block {
            base: 0,
            statements: &[Statement::Reference(*i, operand, l), Statement::Bind(l)],
        }];
        let mut map = [Mapping::default(); 2];
        let e = varcha::assemble(&blocks, &mut map, &mut [0; 32]).unwrap_err();
        assert_eq!(e.reason, Error::Operand, "{i:?} {operand}");
    };
    let mov = x86::select(
        p,
        Mnemonic::Mov,
        &[Register::EAX.operand(), Register::ECX.operand()],
        M::NONE,
    )
    .unwrap();
    refused(&mov, 0);
    refused(&mov, 1);
    refused(&mov, 2);
    let based = Mem(Memory {
        base: Register::RBX.id(),
        width: 32,
        ..Memory::default()
    });
    let load = x86::select(p, Mnemonic::Mov, &[Register::EAX.operand(), based], M::NONE).unwrap();
    refused(&load, 1);
    let shift = x86::select(
        p,
        Mnemonic::Shl,
        &[Register::EAX.operand(), Imm(1)],
        M::NONE,
    )
    .unwrap();
    refused(&shift, 1);
    // The trailing control byte of a 0F 3A form is no immediate field.
    let shuffle = x86::select_vector(
        p,
        x86::VectorMnemonic::named("roundps").unwrap(),
        &[
            Register::xmm(0).unwrap().operand(),
            Register::xmm(1).unwrap().operand(),
            Imm(0),
        ],
        x86::VectorOptions::default(),
    )
    .unwrap();
    refused(&shuffle, 2);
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

/// Relocate `bytes` from `ip` to `base` through both relocation entry
/// points, which must agree. Implicitly moved addresses report no fixup.
fn moved(p: Profile, bytes: &[u8], ip: u64, base: u64) -> Outcome<Vec<u8>> {
    let code = varcha::CodeBlock {
        profile: p,
        bytes,
        ip,
        base,
    };
    let mut slots = vec![Statement::Data(&[]); bytes.len()];
    let mut map = vec![Mapping::default(); bytes.len()];
    let mut out = vec![0xcc; 4 * bytes.len() + 16];
    let result = varcha::relocate(code, &mut slots, &mut map, &mut out);
    let owned = varcha::relocate_owned(&[code]);
    let Ok(r) = result else {
        assert_eq!(owned.unwrap_err(), result.unwrap_err());
        assert!(out.iter().all(|&b| b == 0xcc), "written before failing");
        return Err(result.unwrap_err());
    };
    let (bytes_owned, map_owned) = owned.unwrap();
    assert_eq!(bytes_owned, out[..r.bytes]);
    assert_eq!(map_owned, map[..r.instructions]);
    let blocks = [varcha::Block {
        base,
        statements: &slots[..r.instructions],
    }];
    let mut records = Vec::new();
    varcha::visit_layout(&blocks, &map_owned, &bytes_owned, |r| records.push(r)).unwrap();
    assert_eq!(
        varcha::layout_record_count(&blocks, &map_owned).unwrap(),
        records.len()
    );
    assert!(
        !fixups(&records)
            .iter()
            .any(|f| f.kind == FieldKind::Absolute),
        "{records:?}"
    );
    Ok(bytes_owned)
}

/// In moved code, a data address that names a moved instruction start
/// follows that instruction and any other stays, including one inside a
/// moved instruction, as in iced's block encoder. This holds for RIP- and
/// EIP-relative targets and for absolute addresses in the code's own
/// segment: CS, DS, ES and SS in 32- and 64-bit code, an explicit CS
/// override in 16-bit code. Immediates and far pointers keep their values.
/// Legacy modes have no IP-relative memory.
#[test]
fn data_addresses_in_moved_code() {
    let p32 = profile(32);
    let at = |bytes: &[u8]| moved(p32, bytes, 0x40_1000, 0x50_0000);
    // moffs and ModRM addresses of the following NOP.
    assert_eq!(
        at(&[0xa1, 0x05, 0x10, 0x40, 0, 0x90]).unwrap(),
        [0xa1, 0x05, 0, 0x50, 0, 0x90]
    );
    assert_eq!(
        at(&[0x8b, 0x1d, 0x06, 0x10, 0x40, 0, 0x90]).unwrap(),
        [0x8b, 0x1d, 0x06, 0, 0x50, 0, 0x90]
    );
    // An address computation and the instruction's own first byte.
    assert_eq!(
        at(&[0x8d, 0x05, 0x06, 0x10, 0x40, 0, 0x90]).unwrap(),
        [0x8d, 0x05, 0x06, 0, 0x50, 0, 0x90]
    );
    assert_eq!(
        at(&[0xa1, 0, 0x10, 0x40, 0]).unwrap(),
        [0xa1, 0, 0, 0x50, 0]
    );
    // CS, DS, ES and SS overrides share the flat code segment.
    for segment in [0x2e, 0x3e, 0x26, 0x36] {
        assert_eq!(
            at(&[segment, 0xa1, 0x06, 0x10, 0x40, 0, 0x90]).unwrap(),
            [segment, 0xa1, 0x06, 0, 0x50, 0, 0x90]
        );
    }
    // FS and GS have their own bases.
    for segment in [0x64, 0x65] {
        let code = [segment, 0xa1, 0x06, 0x10, 0x40, 0, 0x90];
        assert_eq!(at(&code).unwrap(), code);
    }
    // An address outside the moved code stays.
    let outside = [0xa1, 0, 0x20, 0x40, 0, 0x90];
    assert_eq!(at(&outside).unwrap(), outside);
    // An address inside a moved instruction stays.
    let inside = [0xa1, 0x02, 0x10, 0x40, 0, 0x90];
    assert_eq!(at(&inside).unwrap(), inside);
    // Immediates and far pointers are not known to be addresses.
    let push = [0x68, 0x05, 0x10, 0x40, 0, 0x90];
    assert_eq!(at(&push).unwrap(), push);
    let far = [0xea, 0x07, 0x10, 0x40, 0, 0x08, 0, 0x90];
    assert_eq!(at(&far).unwrap(), far);
    // The address follows the final placement after an earlier branch
    // widens: JMP rel8 to 0x401081 becomes JMP rel32.
    let grown = at(&[0xeb, 0x7f, 0xa1, 0x07, 0x10, 0x40, 0, 0x90]).unwrap();
    assert_eq!(grown[0], 0xe9);
    assert_eq!(grown[5..], [0xa1, 0x0a, 0, 0x50, 0, 0x90]);

    let p64 = profile(64);
    let load = [0x8b, 0x04, 0x25, 0x07, 0x10, 0, 0, 0x90];
    assert_eq!(
        moved(p64, &load, 0x1000, 0x2000).unwrap(),
        [0x8b, 0x04, 0x25, 0x07, 0x20, 0, 0, 0x90]
    );
    // A sign-extended disp32 cannot reach the new place.
    assert_eq!(
        moved(p64, &load, 0x1000, 0x1_0000_0000).unwrap_err().reason,
        Error::Range
    );
    // 67h selects a zero-extended 32-bit address.
    assert_eq!(
        moved(
            p64,
            &[0x67, 0x8b, 0x04, 0x25, 0x08, 0x10, 0, 0, 0x90],
            0x1000,
            0x8000_0000
        )
        .unwrap(),
        [0x67, 0x8b, 0x04, 0x25, 0x08, 0, 0, 0x80, 0x90]
    );
    // moffs holds a 64-bit address.
    assert_eq!(
        moved(
            p64,
            &[0xa1, 0x09, 0x10, 0, 0, 0, 0, 0, 0, 0x90],
            0x1000,
            0x1_4000_0000
        )
        .unwrap(),
        [0xa1, 0x09, 0, 0, 0x40, 1, 0, 0, 0, 0x90]
    );
    let gs = [0x65, 0x8b, 0x04, 0x25, 0x08, 0x10, 0, 0, 0x90];
    assert_eq!(moved(p64, &gs, 0x1000, 0x2000).unwrap(), gs);
    // RIP-relative data follows the NOP: MOV EAX, [0x1006].
    let rip = [0x8b, 0x05, 0, 0, 0, 0, 0x90];
    assert_eq!(moved(p64, &rip, 0x1000, 0x2000).unwrap(), rip);
    // Across a branch that widens, to the NOP before it: the displacement
    // grows by the branch's three extra bytes.
    let before = [0x90, 0xeb, 0x7f, 0x8b, 0x05, 0xf7, 0xff, 0xff, 0xff, 0x90];
    let out = moved(p64, &before, 0x1000, 0x2000).unwrap();
    assert_eq!(out[1], 0xe9);
    assert_eq!(out[6..], [0x8b, 0x05, 0xf4, 0xff, 0xff, 0xff, 0x90]);
    // Inside the MOV itself, or outside the moved code, the target stays.
    assert_eq!(
        moved(
            p64,
            &[0x8b, 0x05, 0xfd, 0xff, 0xff, 0xff, 0x90],
            0x1000,
            0x2000
        )
        .unwrap(),
        [0x8b, 0x05, 0xfd, 0xef, 0xff, 0xff, 0x90]
    );
    assert_eq!(
        moved(p64, &[0x8b, 0x05, 0xfa, 0x3f, 0, 0, 0x90], 0x1000, 0x2000).unwrap(),
        [0x8b, 0x05, 0xfa, 0x2f, 0, 0, 0x90]
    );
    // A kept target beyond the RIP-relative reach reports Range.
    assert_eq!(
        moved(
            p64,
            &[0x8b, 0x05, 0xfa, 0x3f, 0, 0, 0x90],
            0x1000,
            0x7000_0000_0000
        )
        .unwrap_err()
        .reason,
        Error::Range
    );
    // EIP-relative (67h) targets follow modulo 2^32 and must fit 32 bits.
    let eip = [0x67, 0x8b, 0x05, 0, 0, 0, 0, 0x90];
    assert_eq!(moved(p64, &eip, 0x1000, 0x8000_0000).unwrap(), eip);
    assert_eq!(
        moved(p64, &eip, 0x1000, 0x1_0000_0000).unwrap_err().reason,
        Error::Range
    );
    // Other IP-relative operations move the same way: LEA and a vector load.
    let lea = [0x48, 0x8d, 0x05, 0, 0, 0, 0, 0x90];
    assert_eq!(moved(p64, &lea, 0x1000, 0x7fff_0000).unwrap(), lea);
    let load = [0x0f, 0x10, 0x05, 0, 0, 0, 0, 0x90];
    assert_eq!(moved(p64, &load, 0x1000, 0x7fff_0000).unwrap(), load);
    // In legacy modes the same bytes name an absolute address.
    assert_eq!(
        moved(p32, &[0x8b, 0x05, 0x06, 0x10, 0, 0, 0x90], 0x1000, 0x2000).unwrap(),
        [0x8b, 0x05, 0x06, 0x20, 0, 0, 0x90]
    );

    let p16 = profile(16);
    // DS and ES need not be the code segment in 16-bit code.
    for code in [
        [0x90, 0xa1, 0x04, 0x01, 0x90],
        [0x26, 0xa1, 0x04, 0x01, 0x90],
    ] {
        assert_eq!(moved(p16, &code, 0x100, 0x200).unwrap(), code);
    }
    assert_eq!(
        moved(p16, &[0x2e, 0xa1, 0x04, 0x01, 0x90], 0x100, 0x200).unwrap(),
        [0x2e, 0xa1, 0x04, 0x02, 0x90]
    );
    assert_eq!(
        moved(p16, &[0x2e, 0x8b, 0x1e, 0x05, 0x01, 0x90], 0x100, 0x200).unwrap(),
        [0x2e, 0x8b, 0x1e, 0x05, 0x02, 0x90]
    );
    // Moved past the IP wrap, the NOP lies at address 0.
    assert_eq!(
        moved(p16, &[0x2e, 0xa1, 0x04, 0x01, 0x90], 0x100, 0xfffc).unwrap(),
        [0x2e, 0xa1, 0, 0, 0x90]
    );
    // So does a branch target: JMP +1 over the first NOP.
    assert_eq!(
        moved(p16, &[0xeb, 0x01, 0x90, 0x90], 0x100, 0xfffe).unwrap(),
        [0xeb, 0x01, 0x90, 0x90]
    );
    // A source that wraps owns its low bytes. An address there is inside
    // the instruction and stays, while a branch there fails.
    let wrapped = [0x2e, 0xa1, 0x01, 0x00, 0x90];
    assert_eq!(moved(p16, &wrapped, 0xfffe, 0x100).unwrap(), wrapped);
    assert_eq!(
        moved(p16, &[0x2e, 0xa1, 0x02, 0x00, 0x90], 0xfffe, 0x100).unwrap(),
        [0x2e, 0xa1, 0x04, 0x01, 0x90]
    );
}

mod support;

/// One instruction of the LLVM comparison: AT&T text with the label `L`,
/// the selected Varcha instruction and the operand bound to the label.
type Case = (&'static str, Instruction<'static>, usize);

fn llvm_cases(mode: u32) -> Vec<Case> {
    let p = profile(mode);
    let mov = |a: varcha::Operand<'static>, b, flags| {
        x86::select(p, Mnemonic::Mov, &[a, b], flags).unwrap()
    };
    let moffs = |a, b, bits| x86::mov_moffs(p, a, b, bits).unwrap();
    let push = || x86::select(p, Mnemonic::Push, &[Imm(0)], M::FULL_IMMEDIATE).unwrap();
    let based = |width| {
        let base = match mode {
            16 => Register::BX,
            32 => Register::EBX,
            _ => Register::RBX,
        };
        Mem(Memory {
            base: base.id(),
            width,
            ..Memory::default()
        })
    };
    let far = |op, flags| {
        let pointer = if flags == M::BRANCH16 {
            x86::FarPointer::new16(0x1234, 0).operand()
        } else {
            x86::FarPointer::new32(0x1234, 0).operand()
        };
        x86::select(p, op, &[pointer], flags).unwrap()
    };
    use Register as R;
    match mode {
        16 => vec![
            ("movw L, %bx", mov(R::BX.operand(), data(16, 0), M::NONE), 1),
            ("movw %cx, L", mov(data(16, 0), R::CX.operand(), M::NONE), 0),
            (
                "movl L, %ebx",
                mov(R::EBX.operand(), data(32, 0), M::NONE),
                1,
            ),
            ("movw L, %ax", moffs(R::AX.operand(), data(16, 0), 16), 1),
            ("movw %ax, L", moffs(data(16, 0), R::AX.operand(), 16), 0),
            ("movb L, %al", moffs(R::AL.operand(), data(8, 0), 16), 1),
            ("movb %al, L", moffs(data(8, 0), R::AL.operand(), 16), 0),
            ("movl L, %eax", moffs(R::EAX.operand(), data(32, 0), 16), 1),
            ("movw $L, %ax", mov(R::AX.operand(), Imm(0), M::NONE), 1),
            ("movl $L, %eax", mov(R::EAX.operand(), Imm(0), M::NONE), 1),
            ("movw $L, (%bx)", mov(based(16), Imm(0), M::NONE), 1),
            ("pushw $L", push(), 0),
            ("ljmpw $0x1234, $L", far(Mnemonic::JmpFar, M::BRANCH16), 0),
            ("lcallw $0x1234, $L", far(Mnemonic::CallFar, M::BRANCH16), 0),
            ("ljmpl $0x1234, $L", far(Mnemonic::JmpFar, M::BRANCH32), 0),
            ("lcalll $0x1234, $L", far(Mnemonic::CallFar, M::BRANCH32), 0),
        ],
        32 => vec![
            (
                "movl L, %ebx",
                mov(R::EBX.operand(), data(32, 0), M::NONE),
                1,
            ),
            (
                "movl %ecx, L",
                mov(data(32, 0), R::ECX.operand(), M::NONE),
                0,
            ),
            ("movw L, %bx", mov(R::BX.operand(), data(16, 0), M::NONE), 1),
            ("movl L, %eax", moffs(R::EAX.operand(), data(32, 0), 32), 1),
            ("movl %eax, L", moffs(data(32, 0), R::EAX.operand(), 32), 0),
            ("movb L, %al", moffs(R::AL.operand(), data(8, 0), 32), 1),
            ("movw L, %ax", moffs(R::AX.operand(), data(16, 0), 32), 1),
            ("movl $L, %eax", mov(R::EAX.operand(), Imm(0), M::NONE), 1),
            ("movw $L, %ax", mov(R::AX.operand(), Imm(0), M::NONE), 1),
            ("movl $L, (%ebx)", mov(based(32), Imm(0), M::NONE), 1),
            ("movw $L, (%ebx)", mov(based(16), Imm(0), M::NONE), 1),
            ("pushl $L", push(), 0),
            ("ljmpl $0x1234, $L", far(Mnemonic::JmpFar, M::BRANCH32), 0),
            ("lcalll $0x1234, $L", far(Mnemonic::CallFar, M::BRANCH32), 0),
            ("ljmpw $0x1234, $L", far(Mnemonic::JmpFar, M::BRANCH16), 0),
            ("lcallw $0x1234, $L", far(Mnemonic::CallFar, M::BRANCH16), 0),
        ],
        _ => vec![
            (
                "movl L, %ebx",
                mov(R::EBX.operand(), data(32, 0), M::NONE),
                1,
            ),
            (
                "movl %ecx, L",
                mov(data(32, 0), R::ECX.operand(), M::NONE),
                0,
            ),
            (
                "movl L, %eax",
                mov(R::EAX.operand(), data(32, 0), M::NONE),
                1,
            ),
            (
                "movq L, %rax",
                mov(R::RAX.operand(), data(64, 0), M::NONE),
                1,
            ),
            (
                "movabsl L, %eax",
                moffs(R::EAX.operand(), data(32, 0), 64),
                1,
            ),
            (
                "movabsq L, %rax",
                moffs(R::RAX.operand(), data(64, 0), 64),
                1,
            ),
            ("movabsb L, %al", moffs(R::AL.operand(), data(8, 0), 64), 1),
            (
                "movabsq %rax, L",
                moffs(data(64, 0), R::RAX.operand(), 64),
                0,
            ),
            ("movl $L, %eax", mov(R::EAX.operand(), Imm(0), M::NONE), 1),
            ("movq $L, %rax", mov(R::RAX.operand(), Imm(0), M::NONE), 1),
            (
                "movabsq $L, %rax",
                mov(R::RAX.operand(), Imm(0), M::FULL_IMMEDIATE),
                1,
            ),
            ("movl $L, (%rbx)", mov(based(32), Imm(0), M::NONE), 1),
            ("movq $L, (%rbx)", mov(based(64), Imm(0), M::NONE), 1),
            ("pushq $L", push(), 0),
            // LLVM MC applies R_X86_64_32S to this zero-extended field.
            // Compare it below 2 GiB, where both ranges agree.
            (
                "addr32 movl L, %ebx",
                mov(R::EBX.operand(), data(32, 0), M::ADDRESS_OVERRIDE),
                1,
            ),
        ],
    }
}

/// Assemble with LLVM MC and link with LLD at each base into flat binaries.
/// `None` where LLD reports a relocation out of range.
fn llvm_link(mode: u32, source: &str, bases: &[u64]) -> Vec<Option<Vec<u8>>> {
    use std::{fs, path::PathBuf, process::Command};
    let directive = match mode {
        16 => ".code16\n",
        32 => ".code32\n",
        _ => "",
    };
    let triple = if mode == 64 {
        "-triple=x86_64"
    } else {
        "-triple=i386"
    };
    let object = support::llvm(
        "llvm-mc",
        &[triple, "-filetype=obj", "-o", "-"],
        format!("{directive}{source}").into_bytes(),
    );
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("x86_relocation_kinds");
    fs::create_dir_all(&dir).unwrap();
    let o = dir.join(format!("{mode}.o"));
    let b = dir.join(format!("{mode}.bin"));
    fs::write(&o, object).unwrap();
    let lld = std::env::var_os("VARCHA_LLD")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::var_os("LLVM_BIN")
                .map(PathBuf::from)
                .unwrap_or_default()
                .join("ld.lld")
        });
    let emulation = if mode == 64 { "elf_x86_64" } else { "elf_i386" };
    bases
        .iter()
        .map(|base| {
            let _ = fs::remove_file(&b);
            let run = Command::new(&lld)
                .args([
                    "-m",
                    emulation,
                    "--image-base=0",
                    "--oformat=binary",
                    "-e",
                    "0",
                ])
                .arg(format!("-Ttext={base:#x}"))
                .arg("-o")
                .arg(&b)
                .arg(&o)
                .output()
                .unwrap_or_else(|e| panic!("cannot start {} (VARCHA_LLD): {e}", lld.display()));
            if run.status.success() {
                Some(fs::read(&b).unwrap())
            } else {
                let text = String::from_utf8_lossy(&run.stderr);
                assert!(text.contains("out of range"), "{source}\n{text}");
                Option::None
            }
        })
        .collect()
}

/// A program of one instruction and a label `gap` bytes of zeros away,
/// forwards or backwards, laid out by Varcha.
fn varcha_program(
    p: Profile,
    i: &Instruction<'_>,
    operand: usize,
    gap: usize,
    back: bool,
    base: u64,
) -> Outcome<Vec<u8>> {
    let pad = vec![0u8; gap];
    let mut asm = Assembler::new(p).unwrap();
    let l = asm.label()?;
    if back {
        asm.bind(l)?;
        asm.nop()?;
        asm.data(&pad)?;
        asm.reference(i, operand, l)?;
    } else {
        asm.reference(i, operand, l)?;
        asm.data(&pad)?;
        asm.bind(l)?;
        asm.nop()?;
    }
    Ok(asm.assemble(base)?.bytes)
}

/// Every absolute kind in every mode, forwards and backwards across three
/// gaps at several bases, against LLVM MC 21 and LLD 21. Both must produce
/// the same bytes, or LLD must report a relocation out of range where
/// Varcha reports `Range`. Branches that wrap the IP within a block must
/// match LLVM's bytes for the same program at a base without wrap.
#[test]
#[ignore = "requires llvm-mc and ld.lld 21 (LLVM_MC_BIN, VARCHA_LLD or LLVM_BIN)"]
fn llvm_absolute_kinds() {
    let mut agree = [0usize; 3];
    let mut refused = [0usize; 3];
    for (k, mode) in [16u32, 32, 64].into_iter().enumerate() {
        let p = profile(mode);
        let bases: &[u64] = match mode {
            16 => &[0, 0x1000, 0x7ffc, 0xef00],
            32 => &[0x1000, 0x1_0000, 0x7fff_f000, 0xfffe_e000],
            _ => &[
                0x1000,
                0x7ffe_e000,
                0x8000_0000,
                0xfffe_e000,
                0x1_0000_0000,
                0x7000_0000_0000,
                0xffff_ffff_8000_0000,
            ],
        };
        for (text, i, operand) in llvm_cases(mode) {
            for gap in [0usize, 0x80, 0x1000] {
                for back in [false, true] {
                    let source = if back {
                        format!("L: nop\n.space {gap}\n{text}\n")
                    } else {
                        format!("{text}\n.space {gap}\nL: nop\n")
                    };
                    let linked = llvm_link(mode, &source, bases);
                    for (&base, expected) in bases.iter().zip(linked) {
                        if text.starts_with("addr32") && base >= 0x8000_0000 {
                            continue;
                        }
                        let got = varcha_program(p, &i, operand, gap, back, base);
                        match expected {
                            Some(bytes) => {
                                assert_eq!(
                                    got.unwrap(),
                                    bytes,
                                    "{text} gap {gap} back {back} at {base:#x}"
                                );
                                agree[k] += 1;
                            }
                            Option::None => {
                                assert_eq!(
                                    got.unwrap_err().reason,
                                    Error::Range,
                                    "{text} gap {gap} back {back} at {base:#x}"
                                );
                                refused[k] += 1;
                            }
                        }
                    }
                }
            }
        }
        // Branches that wrap within one block, compared at a base without wrap.
        if mode != 64 {
            let top = (1u64 << mode) - 4;
            for (text, op, flags) in [
                ("jmp L", Mnemonic::Jmp, M::NONE),
                ("je L", Mnemonic::Jcc(Condition::E), M::NONE),
                ("call L", Mnemonic::Call, M::NONE),
                ("loop L", Mnemonic::Loop, M::NONE),
            ] {
                for back in [false, true] {
                    let source = if back {
                        format!("L: nop\n.space 6\n{text}\n")
                    } else {
                        format!("{text}\n.space 6\nL: nop\n")
                    };
                    let expected = llvm_link(mode, &source, &[0x1000]).pop().unwrap().unwrap();
                    let mut asm = Assembler::new(p).unwrap();
                    let l = asm.label().unwrap();
                    let pad = [0u8; 6];
                    if back {
                        asm.bind(l).unwrap();
                        asm.nop().unwrap();
                        asm.data(&pad).unwrap();
                        asm.branch(op, l, flags).unwrap();
                    } else {
                        asm.branch(op, l, flags).unwrap();
                        asm.data(&pad).unwrap();
                        asm.bind(l).unwrap();
                        asm.nop().unwrap();
                    }
                    let out = asm.assemble(top).unwrap();
                    assert_eq!(out.bytes, expected, "{text} back {back}");
                    agree[k] += 1;
                }
            }
        }
    }
    println!("identical bytes {agree:?}, both refused {refused:?} (16, 32, 64)");
}
