//! Static encoding checks only. These instructions are never executed.
use varcha_core::{Error, Instruction, Operand, Profile, Summary, Target};
use varcha_x86::{MsrOp::*, Register as R, *};

fn read(p: Profile, raw: &[u8]) -> Instruction<'_> {
    let (i, _) = decode_fields(p, raw, 0, true).unwrap_or_else(|e| panic!("{raw:02x?} {e:?}"));
    assert_eq!(i.bytes, raw);
    assert_eq!(
        decode_summary(p, raw, 0, 3, true),
        Ok(Summary::from_instruction(&i, 3))
    );
    i
}

fn reg(n: u8) -> Operand<'static> {
    R::gpr(n, 64).unwrap().operand()
}

#[cfg(feature = "encode")]
#[test]
fn all_register_pairs_follow_intel_field_order() {
    // Intel APX rev. 7 §§6.69-70. Separate the fields from source syntax.
    for (evex, limit) in [(false, 16), (true, 32)] {
        for data in 0..limit {
            for address in 0..limit {
                for (kind, pp) in [(Urdmsr, 3), (Uwrmsr, 2)] {
                    let mut raw = Vec::new();
                    if evex {
                        let r = ((!address & 8) << 4) | (!address & 16);
                        let b = ((!data & 8) << 2) | ((data & 16) >> 1);
                        raw.extend([0x62, 0x44 | r | b, 0x7c | pp, 8]);
                    } else {
                        raw.push(if pp == 3 { 0xf2 } else { 0xf3 });
                        if address >= 8 || data >= 8 {
                            raw.push(0x40 | ((address >> 3) << 2) | (data >> 3));
                        }
                        raw.extend([0x0f, 0x38]);
                    }
                    raw.extend([0xf8, 0xc0 | ((address & 7) << 3) | (data & 7)]);
                    let i = read(DEFAULT, &raw);
                    assert_eq!(msr_op(&i), Some(kind));
                    let args = if kind == Urdmsr {
                        [reg(data), reg(address)]
                    } else {
                        [reg(address), reg(data)]
                    };
                    assert_eq!(i.operands(), args);
                    assert_eq!(bytes(&i), raw);
                }
            }
        }
    }
}

#[cfg(feature = "encode")]
fn bytes(i: &Instruction<'_>) -> Vec<u8> {
    let mut raw = [0; 15];
    let n = encode(i, 0x1000, &mut raw).unwrap();
    assert_eq!(encode(i, 0, &mut []), Err(Error::Capacity(n)));
    raw[..n].to_vec()
}

#[test]
fn explicit_msr_forms() {
    use Operand::Imm;
    let mut codes = std::collections::BTreeSet::new();
    let low = reg(0);
    let imm = Imm(2);
    for (hex, kind, operands, apx) in [
        ("f20f38f8c8", Urdmsr, [low, reg(1)], false),
        ("f30f38f8c8", Uwrmsr, [reg(1), low], false),
        ("c4e77bf8c002000000", Urdmsr, [low, imm], false),
        ("c4e77af8c002000000", Uwrmsr, [imm, low], false),
        ("c4e77bf6c002000000", Rdmsr, [low, imm], false),
        ("c4e77af6c002000000", Wrmsrns, [imm, low], false),
        // Intel XED 65b44ab, tests/tests-apx/test-00029/stdout.reference.
        ("62ec7f08f8c8", Urdmsr, [reg(16), reg(17)], true),
        ("62ec7e08f8c1", Uwrmsr, [reg(16), reg(17)], true),
        ("62ff7f08f8c002000000", Urdmsr, [reg(16), imm], true),
        ("62ff7e08f8c102000000", Uwrmsr, [imm, reg(17)], true),
        // Intel APX §6 RDMSR and WRMSRNS, confirmed by LLVM.
        ("62ff7f08f6c002000000", Rdmsr, [reg(16), imm], true),
        ("62ff7e08f6c102000000", Wrmsrns, [imm, reg(17)], true),
    ] {
        let raw: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|j| u8::from_str_radix(&hex[j..j + 2], 16).unwrap())
            .collect();
        let raw = raw.as_slice();
        let feature = if matches!(kind, Rdmsr | Wrmsrns) {
            MSR_IMM
        } else {
            USER_MSR
        };
        let p = Profile::new(Target::X86, 64)
            .with_extensions_hi(feature)
            .with_options(if apx { APX } else { 0 });
        let i = read(p, raw);
        assert!(i.available && read(DEFAULT, raw).available);
        assert_eq!(i.modifiers, if apx { EVEX } else { 0 });
        assert_eq!(msr_op(&i), Some(kind));
        assert_eq!(i.mnemonic, kind.name());
        assert_eq!(i.operands(), operands);
        assert_eq!(width(&i), 64);
        assert!(codes.insert(i.code));
        let read_msr = matches!(kind, Urdmsr | Rdmsr);
        let mut expected = varcha_core::Effects::default();
        (expected.reads, expected.writes) = if read_msr { (2, 1) } else { (3, 0) };
        assert_eq!(i.effects, expected);
        let diag = diagnostics(&i, Some(3)).unwrap();
        assert_eq!(diag.requires_ring0, feature == MSR_IMM);
        assert_eq!(
            diag.fault,
            (feature == MSR_IMM).then_some(Exception::GeneralProtection)
        );
        assert_eq!(diagnostics(&i, Some(0)).unwrap().fault, None);
        let fields = decode_fields(p, raw, 0, true).unwrap().1;
        let offset = raw.len() as u8 - if operands.contains(&imm) { 4 } else { 0 };
        assert_eq!(fields.modrm, Some(offset - 1));
        assert_eq!(
            fields.immediate,
            operands.contains(&imm).then_some(Span { offset, len: 4 })
        );
        assert!(fields.displacement.is_none() && fields.immediate2.is_none());
        let disabled = read(
            DEFAULT.with_extensions_hi(DEFAULT.extensions_hi & !feature),
            raw,
        );
        assert!(!disabled.available);
        assert_eq!(read(p.with_options(NO_NCI_NDD_NF), raw).available, !apx);
        assert!(read(p.with_options(APX | NO_NCI_NDD_NF), raw).available);
        for n in 0..raw.len() {
            assert_eq!(decode_fields(p, &raw[..n], 0, true), Err(Error::Truncated));
            assert!(matches!(
                decode_fields(p, &raw[..n], 0, false),
                Err(Error::NeedMore(_))
            ));
        }
        let locked = [&[0xf0][..], raw].concat();
        let bad = read(p, &locked);
        assert!(!bad.available);
        assert_eq!(bad.modifiers & (LOCK | INVALID_LOCK), LOCK | INVALID_LOCK);
        assert_eq!(
            diagnostics(&bad, Some(3)).unwrap().fault,
            Some(Exception::InvalidOpcode)
        );
        assert!(
            decode_fields(
                p.with_options(p.options | STRICT_ENCODING),
                &locked,
                0,
                true
            )
            .is_err()
        );
        #[cfg(feature = "encode")]
        {
            assert_eq!(bytes(&i), raw);
            assert_eq!(bytes(&kind.build(p, &operands).unwrap()), raw);
            assert_eq!(
                bytes(&from_code(p, i.code, i.modifiers, i.operands()).unwrap()),
                raw
            );
            assert_eq!(encode(&disabled, 0, &mut []), Err(Error::Profile));
            assert!(encode(&bad, 0, &mut []).is_err());
        }
        #[cfg(feature = "asm")]
        {
            let m = Mnemonic::named(i.mnemonic).unwrap();
            assert_eq!(
                bytes(&select(p, m, &operands, Modifiers::NONE).unwrap()),
                raw
            );
            assert!(select(p, m, &operands, Modifiers::LOCK).is_err());
        }
    }
    assert_eq!(codes.len(), 12);
}

#[test]
fn adjacent_encodings_and_reserved_fields() {
    for (raw, name) in [
        (&[0xf2, 0x0f, 0x38, 0xf8, 0x10][..], "enqcmd"),
        (&[0xf3, 0x0f, 0x38, 0xf8, 0x10], "enqcmds"),
        (&[0x62, 0xf4, 0x7f, 8, 0xf8, 0x10], "enqcmd"),
        (&[0x62, 0xf4, 0x7e, 8, 0xf8, 0x10], "enqcmds"),
        (&[0xf3, 0x0f, 0x38, 0xf6, 0xc1], "adox"),
        (&[0xc4, 0xe2, 0xfb, 0xf6, 0xc1], "mulx"),
        (&[0x0f, 0x32], "rdmsr"),
        (&[0x0f, 1, 0xc6], "wrmsrns"),
    ] {
        let i = read(DEFAULT, raw);
        assert_eq!(i.mnemonic, name);
        assert!(msr_op(&i).is_none());
    }
    let vex = [0xc4, 0xe7, 0x7b, 0xf8, 0xc0, 0, 0, 0, 0];
    let evex = [0x62, 0xf7, 0x7f, 8, 0xf8, 0xc0, 0, 0, 0, 0];
    let evex_reg = [0x62, 0xf4, 0x7f, 8, 0xf8, 0xc1];
    for raw in [&vex[..], &evex, &evex_reg, &[0xf2, 0x0f, 0x38, 0xf8, 0xc1]] {
        for mode in [16, 32] {
            assert!(decode_fields(Profile::new(Target::X86, mode), raw, 0, true).is_err());
        }
    }
    for (raw, pos, mask) in [
        (&vex[..], 2, 0x80), // USER_MSR W must be zero
        (&vex, 2, 4),        // L
        (&vex, 2, 8),        // vvvv
        (&vex, 2, 2),        // pp
        (&vex, 4, 8),        // /1
        (&vex, 4, 0x40),     // memory
        (&evex, 2, 4),       // U
        (&evex, 3, 0x10),    // ND
        (&evex, 3, 4),       // NF
        (&evex, 3, 8),       // V4
        (&evex, 3, 1),       // aaa
        (&evex, 3, 0x40),    // LL
        (&evex, 5, 0x38),    // /7
        (&evex_reg, 2, 0x80),
        (&evex_reg, 2, 4),
        (&evex_reg, 3, 0x10),
        (&evex_reg, 3, 4),
    ] {
        let mut bad = raw.to_vec();
        bad[pos] ^= mask;
        for p in [
            DEFAULT,
            DEFAULT.with_options(ALL_FEATURES | STRICT_ENCODING),
        ] {
            assert!(decode_fields(p, &bad, 0, true).is_err(), "{bad:02x?}");
        }
    }
}

#[test]
#[cfg(feature = "encode")]
fn edited_operands_and_form_boundaries() {
    use Operand::{Imm, Mem};
    let i = Urdmsr.build(DEFAULT, &[reg(0), reg(1)]).unwrap();
    assert_eq!(
        bytes(&exact(&i, &[reg(8), reg(15)]).unwrap()),
        [0xf2, 0x45, 0xf, 0x38, 0xf8, 0xf8]
    );
    assert!(exact(&i, &[reg(16), reg(1)]).is_err());
    let apx = Urdmsr.build_evex(DEFAULT, &[reg(0), reg(1)]).unwrap();
    assert_ne!(i.code, apx.code);
    let knc = DEFAULT.with_extensions_hi(DEFAULT.extensions_hi | KNC);
    assert!(Urdmsr.build(knc, &[reg(0), reg(1)]).is_ok());
    assert_eq!(
        Urdmsr.build_evex(knc, &[reg(0), reg(1)]),
        Err(Error::Profile)
    );
    assert_eq!(Rdmsr.build(knc, &[reg(0), Imm(1)]), Err(Error::Profile));
    assert_eq!(
        bytes(&exact(&apx, &[reg(31), reg(30)]).unwrap()),
        bytes(&Urdmsr.build(DEFAULT, &[reg(31), reg(30)]).unwrap())
    );
    let m = Mem(R::RAX.memory(0, 64));
    let fail = [
        [reg(0), m],
        [m, reg(0)],
        [m, Imm(0)],
        [R::EAX.operand(), Imm(0)],
        [reg(0), R::EAX.operand()],
        [reg(1), Imm(1 << 32)],
    ];
    for args in fail {
        assert!(Urdmsr.build(DEFAULT, &args).is_err());
        assert!(Uwrmsr.build(DEFAULT, &[args[1], args[0]]).is_err());
    }
    assert!(Rdmsr.build(DEFAULT, &[reg(0), reg(1)]).is_err());
    let mut bad = i;
    bad.operands[0] = m;
    assert!(encode(&bad, 0, &mut []).is_err());
    let wr = Wrmsrns.build(DEFAULT, &[Imm(0), reg(31)]).unwrap();
    let max = exact(&wr, &[Imm(u32::MAX.into()), reg(0)]).unwrap();
    assert_eq!(
        bytes(&max),
        [0x62, 0xf7, 0x7e, 8, 0xf6, 0xc0, 255, 255, 255, 255]
    );
    assert_eq!(read(DEFAULT, &bytes(&max)).operands(), max.operands());
    assert_eq!(exact(&wr, &[Imm(1 << 32), reg(0)]), Err(Error::Range));
    for mods in [NDD, NF, ZU, REX2, LOCK] {
        assert!(from_code(DEFAULT, wr.code, wr.modifiers | mods, wr.operands()).is_err());
    }
    // XED leaves W unassigned for F6. Canonical encoding emits W=0.
    for raw in [
        &[0xc4, 0xe7, 0xfb, 0xf6, 0xc0, 1, 2, 3, 4][..],
        &[0x62, 0xf7, 0xfe, 8, 0xf6, 0xc0, 1, 2, 3, 4],
    ] {
        let i = read(DEFAULT, raw);
        let mut canonical = raw.to_vec();
        canonical[2] &= 0x7f;
        assert_eq!(bytes(&i), canonical);
    }
}

#[cfg(feature = "format")]
#[test]
fn explicit_syntax() {
    use varcha_core::Syntax;
    for (raw, intel, gas) in [
        (
            &[0xf2, 0x0f, 0x38, 0xf8, 0xc8][..],
            "urdmsr rax, rcx",
            "urdmsr %rcx, %rax",
        ),
        (
            &[0x62, 0xec, 0x7f, 8, 0xf8, 0xc8],
            "{evex} urdmsr r16, r17",
            "{evex} urdmsr %r17, %r16",
        ),
        (
            &[0xc4, 0xe7, 0x7a, 0xf6, 0xc0, 2, 0, 0, 0],
            "wrmsrns 2, rax",
            "wrmsrns %rax, $2",
        ),
    ] {
        let i = read(DEFAULT, raw);
        for (syntax, expected) in [(Syntax::Intel, intel), (Syntax::Gas, gas)] {
            let mut s = String::new();
            format(&i, syntax, &mut s).unwrap();
            assert_eq!(s, expected);
        }
    }
}

#[cfg(all(feature = "encode", feature = "format"))]
mod llvm;

#[cfg(all(feature = "encode", feature = "format"))]
#[test]
#[ignore = "Requires LLVM MC 21.1 on PATH, see MSR.md"]
fn llvm_msr() {
    use varcha_core::Syntax;
    for syntax in [Syntax::Intel, Syntax::Gas] {
        let mut lines = Vec::new();
        let mut records = Vec::new();
        for evex in [false, true] {
            let build = |op: MsrOp, args: [Operand<'static>; 2]| {
                if evex {
                    op.build_evex(DEFAULT, &args)
                } else {
                    op.build(DEFAULT, &args)
                }
                .unwrap()
            };
            let mut add = |op, args| {
                let i = build(op, args);
                let raw = bytes(&i);
                let decoded = read(DEFAULT, &raw);
                assert_eq!(decoded.operands(), args);
                assert_eq!(msr_op(&decoded), Some(op));
                assert_eq!(decoded.code, i.code);
                let mut s = String::new();
                format(&decoded, syntax, &mut s).unwrap();
                lines.push(s);
                records.push(raw);
            };
            let count = if evex { 32 } else { 16 };
            for d in 0..count {
                for a in 0..count {
                    add(Urdmsr, [reg(d), reg(a)]);
                    add(Uwrmsr, [reg(a), reg(d)]);
                }
                for v in [0, 2, 0x1b01, 0x7fff_ffff] {
                    let a = Operand::Imm(v);
                    add(Rdmsr, [reg(d), a]);
                    add(Wrmsrns, [a, reg(d)]);
                    add(Urdmsr, [reg(d), a]);
                    add(Uwrmsr, [a, reg(d)]);
                }
            }
        }
        let mut reversed = 0;
        for ((expected, actual), text) in records
            .iter()
            .zip(llvm::assemble(&lines, syntax))
            .zip(&lines)
        {
            if *expected == actual {
                continue;
            }
            // LLVM 21.1 reverses ModRM fields on the register read. Require
            // this exact difference. The XED cases above pin the Intel order.
            let i = read(DEFAULT, expected);
            let j = read(DEFAULT, &actual);
            assert_eq!(msr_op(&i), Some(Urdmsr), "{text}");
            assert_eq!(i.code, j.code, "{text}");
            assert!(matches!(i.operands()[1], Operand::Reg(_)));
            assert_eq!(j.operands(), [i.operands[1], i.operands[0]], "{text}");
            reversed += 1;
        }
        assert_eq!(lines.len(), 3328);
        assert!(matches!(reversed, 0 | 1232), "{reversed}");
        eprintln!(
            "{syntax:?} {} matches, {reversed} URDMSR operand reversals",
            lines.len() - reversed
        );
    }
}
