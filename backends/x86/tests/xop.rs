//! AMD XOP maps 8, 9 and A. No instruction bytes are executed.
use varcha_core::{Error, Instruction, Operand, Profile, Target};
use varcha_x86::{Register as R, *};
#[cfg(all(feature = "encode", feature = "format"))]
mod llvm;

fn read(p: Profile, raw: &[u8]) -> Instruction<'_> {
    let (i, f) = decode_fields(p, raw, 0, true).unwrap_or_else(|e| panic!("{raw:02x?} {e:?}"));
    assert!(is_xop(&i));
    assert_eq!(i.bytes, raw);
    assert_eq!(i.effects, analyze(&i, None));
    assert_eq!(f.opcode.offset as usize, i.opcode_offset);
    assert_eq!(f.prefixes.len, f.opcode.offset);
    assert_eq!(f.modrm, Some(f.opcode.offset + 1));
    assert_eq!(
        decode_summary(p, raw, 0, 9, true),
        Ok(varcha_core::Summary::from_instruction(&i, 9))
    );
    i
}
fn x(n: u8) -> Operand<'static> {
    R::xmm(n).unwrap().operand()
}

#[test]
fn scalar_extensions_effects_and_width() {
    let tbm = Profile::new(Target::X86, 64).with_extensions(TBM);
    let lwp = Profile::new(Target::X86, 64).with_extensions(LWP);
    for &(raw, name, reads, writes, written, cleared, undefined, p) in &[
        (
            &[0x8f, 0xe9, 0xc8, 0x01, 0xcb][..],
            "blcfill",
            2,
            1,
            CF | SF | ZF,
            OF,
            PF | AF,
            tbm,
        ),
        (
            &[0x8f, 0xea, 0xf8, 0x10, 0xd3, 1, 2, 3, 4],
            "bextr",
            6,
            1,
            ZF,
            CF | OF,
            SF | PF | AF,
            tbm,
        ),
        (
            &[0x8f, 0xe9, 0xf8, 0x12, 0xc3],
            "llwpcb",
            1,
            0,
            0,
            0,
            0,
            lwp,
        ),
        (
            &[0x8f, 0xe9, 0xf8, 0x12, 0xcb],
            "slwpcb",
            0,
            1,
            0,
            0,
            0,
            lwp,
        ),
        (
            &[0x8f, 0xea, 0xc8, 0x12, 0xc3, 1, 2, 3, 4],
            "lwpins",
            7,
            0,
            CF,
            0,
            0,
            lwp,
        ),
        (
            &[0x8f, 0xea, 0xc8, 0x12, 0xcb, 1, 2, 3, 4],
            "lwpval",
            7,
            0,
            0,
            0,
            0,
            lwp,
        ),
    ] {
        let i = read(p, raw);
        assert!(i.available);
        assert_eq!(i.mnemonic, name);
        assert_eq!(width(&i), 64);
        let e = i.effects;
        assert_eq!(
            (e.reads, e.writes, e.written, e.cleared, e.undefined),
            (reads, writes, written, cleared, undefined)
        );
        if name.starts_with("lwp") {
            assert_eq!(
                i.operands(),
                [R::RSI.operand(), R::EBX.operand(), Operand::Imm(0x04030201)]
            );
        }
        let missing = read(DEFAULT.with_extensions(ALL_EXTENSIONS & !p.extensions), raw);
        assert!(!missing.available);
        #[cfg(feature = "encode")]
        assert_eq!(encode(&missing, 0, &mut []), Err(Error::Profile));
        for mode in [16, 32] {
            let j = read(Profile { mode, ..p }, raw);
            assert!(j.available);
            assert_eq!(width(&j), 32);
            #[cfg(feature = "encode")]
            assert_eq!(encoded(&j)[2], raw[2] & 0x7f);
        }
    }
}

#[test]
fn xop_prefix_pop_boundary_and_rejections() {
    for mode in [16, 32, 64] {
        let p = Profile { mode, ..DEFAULT };
        for mr in [0x00, 0x03, 0xc0, 0xc7] {
            let raw = [0x8f, mr];
            let pop = decode_fields(p, &raw, 0, true).unwrap().0;
            assert_eq!(pop.mnemonic, "pop");
            assert!(!is_xop(&pop));
        }
        let raw = [0x8f, 0xe8, 0x48, 0x85, 0xd3, 0x4f];
        let i = read(p, &raw);
        assert_eq!(i.operands(), [x(2), x(6), x(3), x(4)]);
        assert_eq!((i.effects.reads, i.effects.writes), (14, 1));
        for len in 1..raw.len() {
            let partial = &raw[..len];
            assert_eq!(
                decode_fields(p, partial, 0, true).unwrap_err(),
                Error::Truncated
            );
            assert!(matches!(
                decode_fields(p, partial, 0, false),
                Err(Error::NeedMore(_))
            ));
        }
        for options in [XOP, AVX, AVX2, 0, XOP | AVX, XOP | AVX2] {
            assert_eq!(
                read(p.with_options(options), &raw).available,
                options == XOP | AVX || options == XOP | AVX2
            );
        }
        for &(map, payload, op, mr) in &[
            (8, 0x48, 0x10, 0xd3), // map A only
            (8, 0x48, 0x12, 0xd3),
            (10, 0x48, 0x85, 0xd3),
            (11, 0x48, 0x85, 0xd3),
            (8, 0x48, 0x84, 0xd3),
            (8, 0x49, 0x85, 0xd3), // pp
            (8, 0x4c, 0x85, 0xd3), // L
            (8, 0xc8, 0x85, 0xd3), // W
            (9, 0x38, 0x80, 0xd3), // reserved vvvv, including bit 3
            (9, 0x7c, 0x82, 0xd3), // scalar VFRCZSS
            (9, 0x78, 0x01, 0xc0), // invalid TBM group
            (9, 0x78, 0x02, 0xd0),
            (9, 0x78, 0x12, 0x00), // LLWPCB requires register
            (9, 0x78, 0x12, 0x08),
            (9, 0x78, 0x12, 0xd0),
            (10, 0x70, 0x10, 0xc0),
            (10, 0x7c, 0x10, 0xc0),
            (10, 0x78, 0x12, 0xd0),
        ] {
            let bad = [0x8f, 0xe0 | map, payload, op, mr, 0, 0, 0, 0];
            assert_eq!(
                decode_fields(p, &bad, 0, true).unwrap_err(),
                Error::Invalid,
                "{mode} {bad:02x?}"
            );
        }
        for prefix in [0x66, 0xf2, 0xf3, 0xf0] {
            let mut bad = [prefix, 0, 0, 0, 0, 0, 0];
            bad[1..].copy_from_slice(&raw);
            let strict = p.with_options(ALL_FEATURES | STRICT_ENCODING);
            assert_eq!(
                decode_fields(strict, &bad, 0, true).unwrap_err(),
                Error::Invalid
            );
            if prefix == 0xf0 {
                let i = read(p, &bad);
                assert_ne!(i.modifiers & INVALID_LOCK, 0);
                assert!(!i.available);
            } else {
                assert!(decode_fields(p, &bad, 0, true).is_err());
            }
        }
    }
}

#[test]
fn selector_extensions_and_physical_fields() {
    for mode in [16, 32, 64] {
        let p = Profile { mode, ..DEFAULT };
        let raw = [0x8f, 0x08, 0x08, 0x85, 0xd3, 0xcf];
        let i = read(p, &raw);
        let k = if mode == 64 { 8 } else { 0 };
        assert_eq!(i.operands(), [x(k + 2), x(k + 6), x(k + 3), x(k + 4)]);
        let (_, fields) = decode_fields(p, &raw, 0, true).unwrap();
        assert_eq!(fields.immediate, Some(Span { offset: 5, len: 1 }));
        #[cfg(feature = "encode")]
        assert_eq!(
            encoded(&i),
            if mode == 64 {
                [0x8f, 0x48, 0x08, 0x85, 0xd3, 0xc0]
            } else {
                [0x8f, 0xe8, 0x48, 0x85, 0xd3, 0x40]
            }
        );
    }
    let raw = [0x8f, 0xe8, 0xc8, 0xa2, 0xd3, 0x40];
    let i = read(DEFAULT, &raw);
    assert_eq!(i.operands(), [x(2), x(6), x(4), x(3)]);
    let raw = [0x8f, 0xe9, 0xc8, 0x90, 0xd3];
    let i = read(DEFAULT, &raw);
    assert_eq!(i.operands(), [x(2), x(6), x(3)]);
    let raw = [0x8f, 0xe9, 0x48, 0x90, 0xd3];
    let i = read(DEFAULT, &raw);
    assert_eq!(i.operands(), [x(2), x(3), x(6)]);
}

#[cfg(feature = "encode")]
fn encoded(i: &Instruction<'_>) -> Vec<u8> {
    let mut out = [0u8; 15];
    let (n, f) = encode_fields(i, i.ip, &mut out).unwrap_or_else(|e| panic!("{e:?} {i:?}"));
    let (d, fields) = decode_fields(i.profile, &out[..n], i.ip, true).unwrap();
    assert_eq!(d.code, i.code);
    assert_eq!(d.operands(), i.operands());
    assert_eq!(d.effects, i.effects);
    assert_eq!(fields, f);
    assert_eq!(encode(i, i.ip, &mut []), Err(Error::Capacity(n)));
    out[..n].to_vec()
}

#[cfg(feature = "encode")]
#[test]
fn edits_and_relocation() {
    let redundant = [0x67, 0x8f, 0xe8, 0x48, 0x85, 0xc9, 0x40];
    let no_address = read(DEFAULT, &redundant);
    assert_eq!(no_address.modifiers & ADDR_OVERRIDE, 0);
    assert_eq!(encoded(&no_address), redundant[1..]);
    let mem32 = [0x67, 0x8f, 0xe8, 0x48, 0x85, 0x09, 0x40];
    let addressed = read(DEFAULT, &mem32);
    assert_ne!(addressed.modifiers & ADDR_OVERRIDE, 0);
    assert_eq!(encoded(&addressed), mem32);
    use Operand::{Imm, Mem};
    let raw = [0x8f, 0xe8, 0xc8, 0xa2, 0x15, 0x10, 0, 0, 0, 0x40];
    let i = read(DEFAULT, &raw);
    assert_eq!(encoded(&i), raw);
    let Mem(m) = i.operands[3] else { panic!() };
    assert_eq!(m.target, Some(26));
    let mut bytes = [0u8; 15];
    let (n, f) = encode_fields(&i, 8, &mut bytes).unwrap();
    assert_eq!(f.displacement, Some(Span { offset: 5, len: 4 }));
    assert_eq!(f.immediate, Some(Span { offset: 9, len: 1 }));
    assert_eq!(bytes[5], 8);
    let moved = decode_fields(DEFAULT, &bytes[..n], 8, true).unwrap().0;
    assert_eq!(&moved.operands[..3], &i.operands[..3]);
    assert_eq!(
        moved.operands[3],
        Mem(varcha_core::Memory {
            displacement: 8,
            ..m
        })
    );
    let args = [x(2), x(6), x(11), x(3)];
    let edit = exact(&i, &args).unwrap();
    assert_eq!(encoded(&edit), [0x8f, 0xe8, 0xc8, 0xa2, 0xd3, 0xb0]); // preserve W
    assert_eq!(
        encoded(&Xop::VPCMOV.build(DEFAULT, &args).unwrap()),
        [0x8f, 0xc8, 0x48, 0xa2, 0xd3, 0x30]
    );
    let change = [x(2), x(6), Mem(R::RBX.memory(8, 128)), x(3)];
    assert!(exact(&i, &change).is_err());
    let other = Xop::VPCMOV.build(DEFAULT, &change).unwrap();
    assert_ne!(i.code, other.code);
    assert_eq!(encoded(&other), [0x8f, 0xe8, 0x48, 0xa2, 0x53, 0x08, 0x30]);
    for bad in [x(16), R::ymm(2).unwrap().operand(), Imm(3)] {
        assert!(exact(&i, &[x(2), x(6), bad, x(3)]).is_err());
    }
    let good = [x(2), x(6), x(3), Imm(0xff)];
    let compare = Xop::VPCOMB.build(DEFAULT, &good).unwrap();
    assert_eq!(encoded(&compare), [0x8f, 0xe8, 0x48, 0xcc, 0xd3, 0xff]);
    assert!(exact(&compare, &[x(2), x(6), x(3), Imm(256)]).is_err());
    let b = R::RBX.operand();
    for (op, args) in [
        (Xop::VPROTB, &[x(1), x(2), Imm(256)][..]),
        (Xop::VPSHAW, &[x(1), x(2), Imm(1)]),
        (Xop::VPPERM, &[x(1), x(2), x(3)]),
        (Xop::VPMACSWW, &[x(1), x(2), x(3), Mem(m)]),
        (Xop::VFRCZSS, &[x(1), Mem(R::RBX.memory(0, 128))]),
        (Xop::LLWPCB, &[Mem(R::RBX.memory(0, 64))]),
        (Xop::LWPINS, &[b, b, Imm(1)]),
        (Xop::BEXTR, &[b, b, Imm(1 << 32)]),
        (Xop::BLCFILL, &[b, R::gpr(16, 64).unwrap().operand()]),
        (Xop::BLCI, &[b, Mem(R::gpr(16, 64).unwrap().memory(0, 64))]),
    ] {
        assert!(op.build(DEFAULT, args).is_err(), "{op:?}");
    }
    for mods in [LOCK, REX2, EVEX, NF, ZU, PPX, 1 << 63] {
        let mut bad = compare;
        bad.modifiers = mods;
        let mut output = [0xcc; 15];
        assert!(encode(&bad, 0, &mut output).is_err(), "{mods:x}");
        assert_eq!(output, [0xcc; 15]);
    }
}

#[cfg(feature = "asm")]
#[test]
fn scalar_selector_chooses_immediate_bextr_only() {
    use Operand::Imm;
    let (a, b) = (R::RAX.operand(), R::RBX.operand());
    let i = select(
        DEFAULT,
        Mnemonic::Bextr,
        &[a, b, Imm(0x1234)],
        Modifiers::NONE,
    )
    .unwrap();
    assert!(is_xop(&i));
    assert_eq!(
        encoded(&i),
        [0x8f, 0xea, 0xf8, 0x10, 0xc3, 0x34, 0x12, 0, 0]
    );
    assert!(select(DEFAULT, Mnemonic::Bextr, &[a, b, Imm(1)], Modifiers::NF).is_err());
    for last in [R::RDX.operand(), R::gpr(20, 64).unwrap().operand()] {
        let i = select(DEFAULT, Mnemonic::Bextr, &[a, b, last], Modifiers::NONE).unwrap();
        assert!(!is_xop(&i));
    }
}

#[cfg(feature = "encode")]
fn inventory() -> Vec<Instruction<'static>> {
    use Operand::{Imm, Mem};
    let mut list = Vec::new();
    let mut add = |op: Xop, args: &[Operand<'_>]| {
        list.push(
            op.build(DEFAULT, args)
                .unwrap_or_else(|e| panic!("{op:?} {args:?} {e:?}")),
        )
    };
    let base = R::gpr(13, 64).unwrap();
    let mem = |bits| Mem(base.memory(-8, bits));
    let (a, b, c, d) = (x(10), x(11), x(12), x(13));
    for bits in [32, 64] {
        let reg = |n| R::gpr(n, bits).unwrap().operand();
        for r in [reg(10), mem(bits)] {
            for op in [
                Xop::BLCFILL,
                Xop::BLSFILL,
                Xop::BLCS,
                Xop::TZMSK,
                Xop::BLCIC,
                Xop::BLSIC,
                Xop::T1MSKC,
                Xop::BLCMSK,
                Xop::BLCI,
            ] {
                add(op, &[reg(11), r]);
            }
            add(Xop::BEXTR, &[reg(11), r, Imm(0x1234)]);
        }
        for r in [R::gpr(10, 32).unwrap().operand(), mem(32)] {
            add(Xop::LWPINS, &[reg(14), r, Imm(0x12345678)]);
            add(Xop::LWPVAL, &[reg(14), r, Imm(0x12345678)]);
        }
        add(Xop::LLWPCB, &[reg(12)]);
        add(Xop::SLWPCB, &[reg(12)]);
    }
    for r in [c, mem(128)] {
        for op in [
            Xop::VPMACSSWW,
            Xop::VPMACSSWD,
            Xop::VPMACSSDQL,
            Xop::VPMACSSDD,
            Xop::VPMACSSDQH,
            Xop::VPMACSWW,
            Xop::VPMACSWD,
            Xop::VPMACSDQL,
            Xop::VPMACSDD,
            Xop::VPMACSDQH,
            Xop::VPMADCSSWD,
            Xop::VPMADCSWD,
        ] {
            add(op, &[a, b, r, d]);
        }
        for op in [
            Xop::VPCOMB,
            Xop::VPCOMW,
            Xop::VPCOMD,
            Xop::VPCOMQ,
            Xop::VPCOMUB,
            Xop::VPCOMUW,
            Xop::VPCOMUD,
            Xop::VPCOMUQ,
        ] {
            add(op, &[a, b, r, Imm(5)]);
        }
        for op in [Xop::VPROTB, Xop::VPROTW, Xop::VPROTD, Xop::VPROTQ] {
            add(op, &[a, r, Imm(7)]);
        }
        for op in [
            Xop::VPROTB,
            Xop::VPROTW,
            Xop::VPROTD,
            Xop::VPROTQ,
            Xop::VPSHLB,
            Xop::VPSHLW,
            Xop::VPSHLD,
            Xop::VPSHLQ,
            Xop::VPSHAB,
            Xop::VPSHAW,
            Xop::VPSHAD,
            Xop::VPSHAQ,
        ] {
            add(op, &[a, r, b]);
            if matches!(r, Mem(_)) {
                add(op, &[a, b, r]);
            }
        }
        for op in [
            Xop::VPHADDBW,
            Xop::VPHADDBD,
            Xop::VPHADDBQ,
            Xop::VPHADDWD,
            Xop::VPHADDWQ,
            Xop::VPHADDDQ,
            Xop::VPHADDUBW,
            Xop::VPHADDUBD,
            Xop::VPHADDUBQ,
            Xop::VPHADDUWD,
            Xop::VPHADDUWQ,
            Xop::VPHADDUDQ,
            Xop::VPHSUBBW,
            Xop::VPHSUBWD,
            Xop::VPHSUBDQ,
        ] {
            add(op, &[a, r]);
        }
    }
    for (op, bits) in [(Xop::VFRCZSS, 32), (Xop::VFRCZSD, 64)] {
        add(op, &[a, b]);
        add(op, &[a, mem(bits)]);
    }
    for bits in [128, 256] {
        let reg = |n| {
            if bits == 128 {
                x(n)
            } else {
                R::ymm(n).unwrap().operand()
            }
        };
        let (a, b, c, d) = (reg(10), reg(11), reg(12), reg(13));
        for op in [Xop::VPCMOV, Xop::VPPERM] {
            if bits == 256 && op == Xop::VPPERM {
                continue;
            }
            add(op, &[a, b, c, d]);
            add(op, &[a, b, mem(bits), d]);
            add(op, &[a, b, c, mem(bits)]);
        }
        for op in [Xop::VFRCZPS, Xop::VFRCZPD] {
            add(op, &[a, b]);
            add(op, &[a, mem(bits)]);
        }
    }
    list
}

#[cfg(feature = "encode")]
#[test]
fn all_typed_xop_forms() {
    let mut ids = std::collections::BTreeSet::new();
    for i in inventory() {
        let bytes = encoded(&i);
        let fresh = read(DEFAULT, &bytes);
        ids.insert(i.code);
        assert_eq!(i.mnemonic, fresh.mnemonic);
        assert_eq!(i.modifiers, fresh.modifiers);
        assert_eq!(i.flow, fresh.flow);
        let rebuilt = from_code(DEFAULT, i.code, i.modifiers, i.operands()).unwrap();
        assert_eq!(encoded(&rebuilt), bytes);
    }
    assert_eq!(ids.len(), 103);
}

#[cfg(all(feature = "encode", feature = "format"))]
#[test]
#[ignore = "Requires llvm-mc on PATH"]
fn llvm_xop() {
    use varcha_core::Syntax;
    let forms = inventory();
    for syntax in [Syntax::Intel, Syntax::Gas] {
        let lines: Vec<_> = forms
            .iter()
            .map(|i| {
                let mut s = String::new();
                format(i, syntax, &mut s).unwrap();
                s
            })
            .collect();
        let assembled = llvm::assemble(&lines, syntax);
        for ((i, src), bytes) in forms.iter().zip(&lines).zip(assembled) {
            assert_eq!(encoded(i), bytes, "{src}");
        }
        println!("{syntax:?}: {} XOP encodings", lines.len());
    }
}
