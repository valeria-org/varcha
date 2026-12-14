#![cfg(all(feature = "power", feature = "layout"))]
use varcha::*;
#[path = "../../../backends/power/tests/support/mod.rs"]
mod support;

const DEST: Label = Label(7);
const FAR: u64 = 0x20_0000;
const VLE: Profile = power::PPC32.with_options(power::VLE);

fn run(
    p: Profile,
    raw: &[u8],
    base: u64,
    target: u64,
    policy: BranchPolicy,
) -> Outcome<(Vec<u8>, Mapping)> {
    let i = step(p, raw, 0, State::default(), true).unwrap().0;
    let index = i.operands().len() - 1;
    let blocks = [Block {
        base,
        statements: &[Statement::Reference(i, index, DEST)],
    }];
    let opts = Options {
        branches: policy,
        symbols: &[Symbol {
            label: DEST,
            address: target,
        }],
    };
    let mut m = [Mapping::default()];
    let mut out = [0xcc; 12];
    let n = match assemble_with(&blocks, &mut m, &mut out, opts) {
        Ok(n) => n,
        Err(e) => {
            assert_eq!(out, [0xcc; 12]);
            return Err(e);
        }
    };
    let mut records = Vec::new();
    visit_layout(&blocks, &m, &out[..n], |r| records.push(r)).unwrap();
    assert_eq!(layout_record_count(&blocks, &m).unwrap(), records.len());
    if n == 12 {
        assert_eq!(m[0].expansion, Expansion::CountedDirect);
        let mut guard = step(p, &out, base, State::default(), true).unwrap().0;
        assert_eq!(&guard.operands()[..2], &i.operands()[..2]);
        assert_eq!(guard.effects, i.effects);
        assert_eq!(guard.modifiers, i.modifiers & !power::ABSOLUTE);
        for at in [4, 8] {
            guard = step(p, &out[at..], base + at as u64, State::default(), true)
                .unwrap()
                .0;
            assert_eq!(guard.flow, Flow::Branch);
            assert_eq!(
                guard.modifiers,
                if at == 4 {
                    0
                } else {
                    i.modifiers & power::ABSOLUTE
                }
            );
        }
        assert_eq!(records.len(), 6);
        for (k, t) in [base + 8, p.next_ip(base, 12), target]
            .into_iter()
            .enumerate()
        {
            let offset = k * 4;
            let ip = base + offset as u64;
            assert_eq!(
                records[k * 2],
                Record::Part(Part {
                    statement: 0,
                    kind: PartKind::Instruction,
                    ip,
                    offset,
                    len: 4
                })
            );
            assert_eq!(
                records[k * 2 + 1],
                Record::Fixup(Fixup {
                    statement: 0,
                    kind: FieldKind::Instruction,
                    offset,
                    len: 4,
                    base: ip,
                    address_bits: 0,
                    target: t,
                    label: (k == 2).then_some(DEST)
                })
            );
        }
    } else {
        assert_eq!(records.len(), 2);
        assert!(matches!(records[1],Record::Fixup(f) if f.target==target && f.label==Some(DEST)));
        assert_eq!(m[0].expansion, Expansion::None);
    }
    Ok((out[..n].to_vec(), m[0]))
}

#[test]
fn scalar_prefix_and_direct_branches_retain_the_selected_form() {
    for order in [0, power::LITTLE_ENDIAN] {
        let p = power::PPC64.with_options(power::POWER10 | order);
        let mut count = 0;
        for f in power::classic::forms()
            .filter(|f| f.prefix_relative() || matches!(f.code() >> 26, 16 | 18))
        {
            let i = f.example().unwrap();
            let mut raw = [0; 8];
            let j = Instruction { profile: p, ..i };
            let len = power::encode(&j, 0, &mut raw).unwrap();
            let input = &raw[..len];
            let target = if f.prefix_relative() { 0x2003 } else { 0x1020 };
            let bytes = run(p, input, 0x1000, target, BranchPolicy::Direct)
                .unwrap()
                .0;
            let k = step(p, &bytes, 0x1000, State::default(), true).unwrap().0;
            assert_eq!(
                (k.code, k.modifiers, k.effects, k.flow),
                (j.code, j.modifiers, j.effects, j.flow)
            );
            assert_eq!(bytes.len(), len);
            match k.operands().last().unwrap() {
                Operand::Target(t) => assert_eq!(*t, target),
                Operand::Mem(m) => assert_eq!(m.target, Some(target)),
                other => panic!("unexpected {other:?}"),
            }
            if f.prefix_relative() {
                assert_eq!(
                    run(p, input, 60, target, BranchPolicy::Direct)
                        .unwrap_err()
                        .reason,
                    Error::Alignment
                );
                assert_eq!(
                    run(p, input, 0, 1 << 33, BranchPolicy::Direct)
                        .unwrap_err()
                        .reason,
                    Error::Range
                );
            }
            count += 1;
        }
        assert_eq!(count, 25);
    }
}

#[test]
fn system_forms_preserve_all_fields_at_new_addresses() {
    for op in power::system::forms() {
        let i = op.example().unwrap();
        let mut bytes = [0; 4];
        power::encode(&i, 0, &mut bytes).unwrap();
        let mut out = [0; 4];
        let mut map = [Mapping::default()];
        let blocks = [Block {
            base: 0x1000,
            statements: &[Statement::Instruction(i)],
        }];
        let opts = Options {
            branches: BranchPolicy::Direct,
            symbols: &[],
        };
        assert_eq!(assemble_with(&blocks, &mut map, &mut out, opts).unwrap(), 4);
        assert_eq!(out, bytes);
        assert_eq!(layout_record_count(&blocks, &map).unwrap(), 1);
        let j = step(i.profile, &out, 0x1000, State::default(), true)
            .unwrap()
            .0;
        assert_eq!(power::system::info(&i), power::system::info(&j));
    }
}

#[test]
fn extended_control_and_quad_keep_bytes_when_moved() {
    let p = power::PPC64.with_options(power::POWER10);
    let raw = [
        0xfc, 0x44, 0x30, 9, // XSADDQPO
        0x4c, 0x20, 0x04, 0x60, // BCTAR, TAR supplies the destination
        7, 0, 0, 0, 0x60, 0, 0, 0, // PNOP with a nonzero suffix
    ];
    let mut statements = Vec::new();
    for pos in [0, 4, 8] {
        let i = step(p, &raw[pos..], pos as u64, State::default(), true)
            .unwrap()
            .0;
        statements.push(Statement::Instruction(i));
    }
    let mut map = [Mapping::default(); 3];
    let mut out = [0xcc; 16];
    let opts = Options {
        branches: BranchPolicy::Direct,
        symbols: &[],
    };
    let block = |base| {
        [Block {
            base,
            statements: &statements,
        }]
    };
    // At base 52 the prefix straddles the 64-byte boundary.
    assert_eq!(
        assemble_with(&block(52), &mut map, &mut out, opts)
            .unwrap_err()
            .reason,
        Error::Alignment
    );
    assert_eq!(out, [0xcc; 16]);
    assert_eq!(
        assemble_with(&block(48), &mut map, &mut out, opts).unwrap(),
        16
    );
    assert_eq!(out, raw);
    assert_eq!(layout_record_count(&block(48), &map).unwrap(), 3);
}

#[test]
fn addpcis_preserves_the_computed_address_at_a_block_boundary() {
    let p = power::PPC64.with_options(power::POWER9);
    let raw = 0x4c60_0004u32.to_be_bytes();
    let from = step(p, &raw, 0x1000, State::default(), true).unwrap().0;
    let pad = step(p, &[0x60, 0, 0, 0], 0x1004, State::default(), true)
        .unwrap()
        .0;
    let statements = [Statement::Instruction(from), Statement::Instruction(pad)];
    let mut m = [Mapping::default(); 2];
    let mut out = [0xcc; 8];
    let blocks = [Block {
        base: 0x11000,
        statements: &statements,
    }];
    let opts = Options {
        branches: BranchPolicy::Direct,
        symbols: &[],
    };
    assert_eq!(assemble_with(&blocks, &mut m, &mut out, opts).unwrap(), 8);
    assert_eq!(out[..4], 0x4c7f_ffc5u32.to_be_bytes());
    let mut target = None;
    visit_layout(&blocks, &m, &out, |entry| {
        if let Record::Fixup(f) = entry {
            assert_eq!((f.kind, f.base), (FieldKind::Instruction, 0x11000));
            target = Some(f.target);
        }
    })
    .unwrap();
    assert_eq!(target, Some(0x1004));
    out.fill(0xcc);
    assert_eq!(
        assemble_with(
            &[Block {
                base: 0x1004,
                statements: &statements
            }],
            &mut m,
            &mut out,
            opts
        )
        .unwrap_err()
        .reason,
        Error::Alignment
    );
    assert_eq!(out, [0xcc; 8]);
    // An explicit label can instead follow the new NIA.
    assert_eq!(
        run(p, &raw, 0x11000, 0x11004, BranchPolicy::Exact)
            .unwrap()
            .0,
        raw
    );
}

#[test]
fn widen_vle_with_link_or_without() {
    for link in [0, 1] {
        let b = [0xe8 | link, 0];
        let direct = BranchPolicy::Direct;
        assert_eq!(run(VLE, &b, 0, 254, direct).unwrap().0, [0xe8 | link, 127]);
        assert_eq!(
            run(VLE, &b, 0, 256, BranchPolicy::Exact)
                .unwrap_err()
                .reason,
            Error::Range
        );
        let (bytes, m) = run(VLE, &b, 0, 256, BranchPolicy::Widen).unwrap();
        assert_eq!(bytes, [0x78, 0, 1, link]);
        assert!(m.widened);
        assert_eq!(
            run(VLE, &b, 0, 1 << 24, direct).unwrap_err().reason,
            Error::Range
        );
        assert_eq!(
            run(VLE, &b, 0, 257, direct).unwrap_err().reason,
            Error::Alignment
        );
        assert_eq!(run(VLE, &b, 256, 0, direct).unwrap().0, [0xe8 | link, 128]);
        assert_eq!(
            run(VLE, &b, 258, 0, direct).unwrap().0,
            [0x79, 0xff, 0xfe, 0xfe | link]
        );
    }
}

#[test]
fn vle_condition_and_counted_transfers() {
    use BranchPolicy::*;
    for bo in 0..4 {
        for bi in 0..16 {
            let wide = [0x7a, bo << 4 | bi, 0, 0];
            let (mut bytes, m) = run(VLE, &wide, 0, 32768, Direct).unwrap();
            assert!(!m.widened);
            assert_eq!(
                bytes,
                [0x7a, bo << 4 | bi, 0, 8, 0x78, 0, 0, 8, 0x78, 0, 0x7f, 0xf8]
            );
            if bo < 2 && bi < 4 {
                let short = [0xe0 | bo << 2 | bi, 0];
                let (out, m) = run(VLE, &short, 0, 32768, Direct).unwrap();
                assert!(m.widened);
                assert_eq!(bytes, out);
                let (out, m) = run(VLE, &short, 0, 256, Widen).unwrap();
                assert!(m.widened);
                assert_eq!(out, [0x7a, bo << 4 | bi, 1, 0]);
                assert_eq!(
                    run(VLE, &short, 0, 256, Exact).unwrap_err().reason,
                    Error::Range
                );
            }
            bytes[3] = 1;
            assert_eq!(
                run(VLE, &bytes[..4], 0, 32768, Direct).unwrap_err().reason,
                Error::Range
            );
        }
    }
}

#[test]
fn classic_control_flow_and_range_limits() {
    use BranchPolicy::*;
    let p = power::PPC64;
    let bc = [0x40, 0x1f, 0, 0];
    assert_eq!(
        run(p, &bc, 0, 32764, Direct).unwrap().0,
        [0x40, 0x1f, 0x7f, 0xfc]
    );
    assert_eq!(
        run(p, &bc, 0, 32768, Widen).unwrap_err().reason,
        Error::Range
    );
    assert_eq!(
        run(p, &bc, 0, 32768, Direct).unwrap().0,
        [0x40, 0x1f, 0, 8, 0x48, 0, 0, 8, 0x48, 0, 0x7f, 0xf8]
    );
    assert_eq!(
        run(p, &bc, 0, 32769, Direct).unwrap_err().reason,
        Error::Alignment
    );
    assert_eq!(
        run(p, &bc, 0, (1 << 25) + 8, Direct).unwrap_err().reason,
        Error::Range
    );
    assert!(run(p, &bc, 0, (1 << 25) + 4, Direct).is_ok());
    assert!(run(p, &bc, (1 << 25) - 8, 0, Direct).is_ok());
    assert_eq!(
        run(p, &bc, (1 << 25) - 4, 0, Direct).unwrap_err().reason,
        Error::Range
    );
    assert_eq!(
        run(power::PPC32, &bc, 0, 1 << 32, Direct)
            .unwrap_err()
            .reason,
        Error::Range
    );
    for last in [1, 3] {
        assert_eq!(
            run(p, &[0x41, 0x82, 0, last], 0, FAR, Indirect)
                .unwrap_err()
                .reason,
            Error::Range
        );
    }
    assert_eq!(
        run(p, &[0x42, 0x80, 0, 0], 0, FAR, Direct)
            .unwrap_err()
            .reason,
        Error::Range
    );
    assert_eq!(
        run(p, &[0x41, 0x82, 0, 2], 0x8000_0000, FAR, Direct)
            .unwrap()
            .0,
        [0x41, 0x82, 0, 8, 0x48, 0, 0, 8, 0x48, 0x20, 0, 2]
    );
}

#[test]
#[ignore = "uses LLVM_BIN with PowerPC llc and llvm-objcopy"]
fn llvm_classic_branches() {
    use std::fmt::Write;
    for (p, triple) in [
        (power::PPC64, "-mtriple=powerpc64"),
        (power::PPC32, "-mtriple=powerpc"),
        (
            power::PPC32.with_options(power::LITTLE_ENDIAN),
            "-mtriple=powerpcle",
        ),
        (
            power::PPC64.with_options(power::LITTLE_ENDIAN),
            "-mtriple=powerpc64le",
        ),
    ] {
        let mut source = String::from("module asm \"");
        let mut output = Vec::new();
        for bo in 0..32u32 {
            if bo & 20 == 20 {
                continue;
            }
            for bi in 0..32 {
                for (aa, jump) in [(0, "b 2097144"), (2, "ba 2097152")] {
                    let w = 0x4000_0000 | bo << 21 | bi << 16 | aa;
                    let raw = if p.options & power::LITTLE_ENDIAN == 0 {
                        w.to_be_bytes()
                    } else {
                        w.to_le_bytes()
                    };
                    let bytes = run(p, &raw, 0, FAR, BranchPolicy::Direct).unwrap().0;
                    output.extend(bytes);
                    write!(source, "bc {bo},{bi},8\\0Ab 8\\0A{jump}\\0A").unwrap();
                }
            }
        }
        source.push_str("\"\n");
        let obj = support::llvm(
            "llc",
            &[triple, "-filetype=obj", "-o", "-"],
            source.into_bytes(),
        );
        let refs = support::llvm(
            "llvm-objcopy",
            &["-O", "binary", "--only-section=.text", "-", "-"],
            obj,
        );
        assert_eq!(output.len(), 1536 * 12);
        assert_eq!(output.len(), refs.len(), "{triple}");
        for (j, (actual, expected)) in output.chunks(12).zip(refs.chunks(12)).enumerate() {
            assert_eq!(actual, expected, "{triple} case {j}");
        }
    }
}
