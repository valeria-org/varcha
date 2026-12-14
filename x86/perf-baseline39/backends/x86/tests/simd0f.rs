//! Independent checks for legacy/VEX 0F forms, including the MMX and
//! EVEX boundaries and AMD SSE4a's two independent immediate fields.
use varcha_core::{Error, Instruction, Operand, Profile, Target};
use varcha_x86::{Register as R, *};
#[cfg(feature = "encode")]
use varcha_x86::{
    Simd0f as S,
    VectorEncoding::{Legacy, Vex},
};
#[cfg(all(feature = "encode", feature = "format"))]
mod llvm;

fn x(n: u8) -> Operand<'static> {
    R::xmm(n).unwrap().operand()
}
fn y(n: u8) -> Operand<'static> {
    R::ymm(n).unwrap().operand()
}
fn gp(n: u8, bits: u16) -> Operand<'static> {
    R::gpr(n, bits).unwrap().operand()
}

fn read(p: Profile, raw: &[u8]) -> Instruction<'_> {
    let (i, f) = decode_fields(p, raw, 0, true).unwrap_or_else(|e| panic!("{raw:02x?} {e:?}"));
    assert!(is_simd0f(&i), "{i:?}");
    assert_eq!(i.bytes, raw);
    let has_escape = (i.code & 0x100) == 0 && i.modifiers & REX2 == 0;
    assert_eq!(f.prefixes.len + u8::from(has_escape), f.opcode.offset);
    assert_eq!(f.modrm, Some(f.opcode.offset + 1));
    assert_eq!(i.effects, analyze(&i, None));
    assert_eq!(
        i.effects.read
            | i.effects.written
            | i.effects.cleared
            | i.effects.set
            | i.effects.undefined,
        0
    );
    assert_eq!(
        decode_summary(p, raw, 0, 9, true),
        Ok(varcha_core::Summary::from_instruction(&i, 9))
    );
    i
}

#[cfg(feature = "encode")]
fn bytes(i: &Instruction<'_>) -> Vec<u8> {
    let mut dst = [0; 15];
    let (n, f) = encode_fields(i, i.ip, &mut dst).unwrap_or_else(|e| panic!("{e:?} {i:?}"));
    assert_eq!(encode(i, i.ip, &mut []), Err(Error::Capacity(n)));
    let (j, fields) = decode_fields(i.profile, &dst[..n], i.ip, true).unwrap();
    assert_eq!(f, fields);
    assert_eq!(j.operands(), i.operands(), "{i:?}");
    assert_eq!(j.code, i.code);
    assert_eq!(j.mnemonic, i.mnemonic);
    assert_eq!(j.effects, i.effects);
    assert_eq!(j.modifiers, i.modifiers);
    dst[..n].to_vec()
}

#[test]
fn shift_groups_and_map_boundaries() {
    use Operand::Imm;
    for (op, group, name) in [
        (0x71, 2, "psrlw"),
        (0x71, 4, "psraw"),
        (0x71, 6, "psllw"),
        (0x72, 2, "psrld"),
        (0x72, 4, "psrad"),
        (0x72, 6, "pslld"),
        (0x73, 2, "psrlq"),
        (0x73, 3, "psrldq"),
        (0x73, 6, "psllq"),
        (0x73, 7, "pslldq"),
    ] {
        let mr = 0xc3 | (group << 3);
        let b = [0x66, 0x0f, op, mr, 9];
        let legacy = read(DEFAULT, &b);
        assert_eq!(legacy.mnemonic, name);
        assert_eq!(legacy.operands(), [x(3), Imm(9)]);
        assert_eq!((legacy.effects.reads, legacy.effects.writes), (3, 1));
        assert!(read(DEFAULT.with_options(0), &b).available);
        let v = [0xc5, 0xed, op, mr, 9];
        let vex = read(DEFAULT, &v);
        assert_eq!(vex.mnemonic, format!("v{name}"));
        assert_eq!(vex.operands(), [y(2), y(3), Imm(9)]);
        assert_eq!((vex.effects.reads, vex.effects.writes), (6, 1));
        assert!(read(DEFAULT.with_options(AVX2), &v).available);
        assert!(!read(DEFAULT.with_options(AVX), &v).available);
        let narrow = [0xc5, 0xe9, op, mr, 9];
        assert!(read(DEFAULT.with_options(AVX), &narrow).available);
        assert!(!read(DEFAULT.with_options(0), &narrow).available);
        for n in 1..v.len() {
            assert_eq!(
                decode_fields(DEFAULT, &v[..n], 0, true).unwrap_err(),
                Error::Truncated
            );
            assert!(matches!(
                decode_fields(DEFAULT, &v[..n], 0, false),
                Err(Error::NeedMore(_))
            ));
        }
    }
    for raw in [
        &[0x0f, 0x71, 0xd3, 9][..],
        &[0x0f, 0x63, 0xca],
        &[0x62, 0xf1, 0x6d, 0x48, 0x71, 0xd3, 9],
    ] {
        assert!(!is_simd0f(&decode_fields(DEFAULT, raw, 0, true).unwrap().0));
    }
    let arpl = decode_fields(Profile::new(Target::X86, 32), &[0x63, 0xca], 0, true)
        .unwrap()
        .0;
    assert!(!is_simd0f(&arpl));
    assert_eq!(arpl.effects.written, ZF);
    let pack = read(DEFAULT, &[0x66, 0x0f, 0x63, 0xca]);
    assert_eq!(pack.mnemonic, "packsswb");
    assert_eq!(pack.effects.reads, 3);
}

#[test]
fn conversion_widths_predicates_and_profile_gates() {
    use Operand::{Imm, Mem};
    let raw = [0xc4, 0xe1, 0xee, 0x2a, 0xd3];
    for mode in [16, 32, 64] {
        let i = read(Profile { mode, ..DEFAULT }, &raw);
        assert_eq!(
            i.operands(),
            [x(2), x(2), gp(3, if mode == 64 { 64 } else { 32 })]
        );
        assert_eq!(i.effects.reads, 6);
        #[cfg(feature = "encode")]
        assert_eq!(
            bytes(&i),
            if mode == 64 {
                vec![0xc4, 0xe1, 0xea, 0x2a, 0xd3]
            } else {
                vec![0xc5, 0xea, 0x2a, 0xd3]
            }
        );
    }
    let i = read(DEFAULT, &[0xf2, 0x48, 0x0f, 0x2c, 0x13]);
    assert_eq!(i.operands(), [R::RDX.operand(), Mem(R::RBX.memory(0, 64))]);
    let i = read(DEFAULT, &[0xc5, 0xef, 0xc2, 0x13, 0x1f]);
    assert_eq!(
        i.operands(),
        [x(2), x(2), Mem(R::RBX.memory(0, 64)), Imm(31)]
    );
    assert_eq!(i.effects.reads, 14);
    let i = read(DEFAULT, &[0xc5, 0xed, 0xc2, 0x13, 0xff]);
    assert_eq!(
        i.operands(),
        [y(2), y(2), Mem(R::RBX.memory(0, 256)), Imm(255)]
    );
    let i = read(DEFAULT, &[0x66, 0x0f, 0xc4, 0x13, 0xff]);
    assert_eq!(i.operands(), [x(2), Mem(R::RBX.memory(0, 16)), Imm(255)]);
    assert_eq!(i.effects.reads, 7);
    let i = read(DEFAULT, &[0x66, 0x48, 0x0f, 0xc5, 0xd3, 2]);
    assert_eq!(i.operands(), [R::RDX.operand(), x(3), Imm(2)]);
    let i = read(DEFAULT, &[0xc5, 0xfd, 0xd7, 0xd3]);
    assert_eq!(i.operands(), [R::EDX.operand(), y(3)]);
    let excluded = DEFAULT.with_options(ALL_FEATURES | NO_SSE3);
    for raw in [
        &[0xf3, 0x0f, 0x16, 0xd3][..],
        &[0xf2, 0x0f, 0x7c, 0xd3],
        &[0x66, 0x0f, 0xd0, 0xd3],
        &[0xf2, 0x0f, 0xf0, 0x13],
    ] {
        assert!(!read(excluded, raw).available);
    }
    assert!(read(excluded, &[0xc5, 0xeb, 0x7c, 0xd3]).available);
    assert!(!read(DEFAULT.with_options(AVX), &[0xc5, 0xfd, 0xd7, 0xd3]).available);
    assert!(read(DEFAULT.with_options(AVX), &[0xc5, 0xfd, 0x50, 0xd3]).available);
}

#[test]
fn scalar_controls_and_two_independent_immediates() {
    use Operand::{Imm, Mem};
    let ext = Profile::new(Target::X86, 64).with_extensions(SSE4A);
    let raw = [0xf2, 0x0f, 0x78, 0xd3, 16, 32];
    let i = read(ext, &raw);
    assert_eq!(i.mnemonic, "insertq");
    assert_eq!(i.operands(), [x(2), x(3), Imm(16), Imm(32)]);
    assert_eq!((i.effects.reads, i.effects.writes), (15, 1));
    let f = decode_fields(ext, &raw, 0, true).unwrap().1;
    assert_eq!(f.immediate, Some(Span { offset: 4, len: 1 }));
    assert_eq!(f.immediate2, Some(Span { offset: 5, len: 1 }));
    assert_eq!(
        decode_fields(ext, &raw[..5], 0, true).unwrap_err(),
        Error::Truncated
    );
    let missing = read(DEFAULT.with_extensions(ALL_EXTENSIONS & !SSE4A), &raw);
    assert!(!missing.available);
    #[cfg(feature = "encode")]
    {
        assert_eq!(encode(&missing, 0, &mut []), Err(Error::Profile));
        let j = exact(&i, &[x(8), x(6), Imm(8), Imm(17)]).unwrap();
        assert_eq!(bytes(&j), [0xf2, 0x44, 0x0f, 0x78, 0xc6, 8, 17]);
        assert!(exact(&i, &[x(2), x(3), Imm(16), Imm(256)]).is_err());
    }
    let i = read(ext, &[0x66, 0x0f, 0x78, 0xc3, 9, 10]);
    assert_eq!(i.operands(), [x(3), Imm(9), Imm(10)]);
    assert_eq!(i.effects.reads, 7);
    for (mr, access) in [(0x13, (1, 0)), (0x1b, (0, 1))] {
        let raw = [0x0f, 0xae, mr];
        let i = read(DEFAULT, &raw);
        assert_eq!(i.operands(), [Mem(R::RBX.memory(0, 32))]);
        assert_eq!((i.effects.reads, i.effects.writes), access);
    }
    let mut ids = std::collections::BTreeSet::new();
    for mr in 0xe8..=0xff {
        let raw = [0x0f, 0xae, mr];
        let i = read(DEFAULT, &raw);
        assert!(ids.insert(i.code));
        assert!(i.operands().is_empty());
        assert_eq!(
            i.mnemonic,
            ["lfence", "mfence", "sfence"][((mr - 0xe8) >> 3) as usize]
        );
        assert_eq!(i.effects, varcha_core::Effects::default());
        #[cfg(feature = "encode")]
        assert_eq!(bytes(&i), raw);
    }
}

#[test]
fn reject_reserved_fields_and_retain_invalid_lock() {
    for raw in [
        &[0x66, 0x0f, 0x71, 0x13, 2][..], // register required
        &[0xc5, 0xe9, 0x72, 0xc3, 2],     // no VPROLD on VEX
        &[0xc5, 0xe9, 0x73, 0xe3, 2],
        &[0xc5, 0xf5, 0xc4, 0xc3, 2], // L=1
        &[0xc5, 0xfd, 0x6e, 0xc3],
        &[0xc5, 0xf1, 0xc5, 0xc3, 2], // reserved vvvv
        &[0xc5, 0xf1, 0xd7, 0xc3],
        &[0xc5, 0xfb, 0xf0, 0xd3], // LDDQU requires memory
        &[0x0f, 0x50, 0x13],
        &[0x66, 0x0f, 0x12, 0xd3],
        &[0x0f, 0x13, 0xd3],
        &[0x0f, 0x2b, 0xd3],
        &[0x66, 0x0f, 0x78, 0xd3, 3, 7],
        &[0xf2, 0x0f, 0x79, 0x13],
        &[0x66, 0x0f, 0xc5, 0x13, 2],
        &[0x66, 0x0f, 0xd7, 0x13],
        &[0x66, 0x0f, 0xf7, 0x13],
        &[0xc5, 0xf8, 0xae, 0xd0],
        &[0xc5, 0xfc, 0xae, 0x10],
    ] {
        assert!(decode_fields(DEFAULT, raw, 0, true).is_err(), "{raw:02x?}");
    }
    let strict = DEFAULT.with_options(ALL_FEATURES | STRICT_ENCODING);
    for raw in [
        &[0xf0, 0x66, 0x0f, 0x71, 0xd3, 8][..],
        &[0xf0, 0xc5, 0xe9, 0x71, 0xd3, 8],
        &[0xf0, 0x0f, 0xae, 0xe8],
    ] {
        let i = read(DEFAULT, raw);
        assert_ne!(i.modifiers & INVALID_LOCK, 0);
        assert!(!i.available);
        assert_eq!(
            decode_fields(strict, raw, 0, true).unwrap_err(),
            Error::Invalid
        );
    }
}

#[test]
fn implicit_destination_and_extended_registers() {
    use Operand::{Imm, Mem};
    let raw = [0x64, 0x67, 0xc5, 0xf9, 0xf7, 0xd3];
    let i = read(DEFAULT, &raw);
    assert_eq!(i.operands(), [Mem(R::EDI.memory(0, 128)), x(2), x(3)]);
    assert_eq!((i.effects.reads, i.effects.writes), (6, 1));
    assert_eq!(i.modifiers, 0x6400 | ADDR_OVERRIDE);
    #[cfg(feature = "encode")]
    assert_eq!(bytes(&i), raw);
    let raw = [0x66, 0xd5, 0x90, 0xc4, 0xf9, 3];
    let i = read(DEFAULT, &raw);
    assert_eq!(i.operands(), [x(7), gp(17, 32), Imm(3)]);
    assert!(!read(DEFAULT.with_options(ALL_FEATURES & !APX), &raw).available);
    let i = read(DEFAULT, &[0x66, 0xd5, 0xc1, 0xc5, 0xd0, 1]);
    assert_eq!(i.operands(), [gp(18, 32), x(8), Imm(1)]);
    let i = read(DEFAULT, &[0xf3, 0xd5, 0xcc, 0x2d, 0xdb]);
    assert_eq!(i.operands(), [gp(27, 64), x(3)]);
    let m = read(DEFAULT, &[0x66, 0xd5, 0xb0, 0xc6, 0x4c, 0x51, 0x20, 6]);
    assert!(
        matches!(m.operands[1],Mem(a) if (a.base,a.index,a.scale,a.displacement,a.width)==(R::gpr(17,64).unwrap().id(),R::gpr(18,64).unwrap().id(),2,32,128))
    );
}

#[cfg(feature = "encode")]
fn inventory() -> Vec<Instruction<'static>> {
    use Operand::{Imm, Mem};
    let mut list = Vec::new();
    let mut add = |op: S, enc: VectorEncoding, args: &[Operand<'_>]| {
        list.push(
            op.build(DEFAULT, enc, args)
                .unwrap_or_else(|e| panic!("{op:?} {enc:?} {args:?} {e:?}")),
        )
    };
    let mem = |n| Mem(R::gpr(13, 64).unwrap().memory(-8, n));
    let (a, b, c) = (x(11), x(12), x(13));
    for enc in [Legacy, Vex] {
        let v = enc == Vex;
        for (op, r) in [
            (S::MOVLPS, mem(64)),
            (S::MOVHLPS, b),
            (S::MOVLPD, mem(64)),
            (S::MOVHPS, mem(64)),
            (S::MOVLHPS, b),
            (S::MOVHPD, mem(64)),
        ] {
            if v {
                add(op, enc, &[a, c, r]);
            } else {
                add(op, enc, &[a, r]);
            }
        }
        for op in [
            S::MOVLPS_STORE,
            S::MOVLPD_STORE,
            S::MOVHPS_STORE,
            S::MOVHPD_STORE,
            S::MOVQ_STORE,
        ] {
            add(op, enc, &[mem(64), b]);
        }
        for op in [S::LDMXCSR, S::STMXCSR] {
            add(op, enc, &[mem(32)]);
        }
        for r in [mem(64), b] {
            add(S::MOVQ, enc, &[a, r]);
        }
        add(S::MASKMOVDQU, enc, &[a, b]);
        for bits in [32, 64] {
            let d = gp(10, bits);
            let (load, store) = if bits == 32 {
                (S::MOVD, S::MOVD_STORE)
            } else {
                (S::MOVQ_FROM_GPR, S::MOVQ_TO_GPR)
            };
            add(load, enc, &[a, d]);
            add(store, enc, &[d, a]);
            if bits == 32 {
                add(load, enc, &[a, mem(32)]);
                add(store, enc, &[mem(32), a]);
            }
            for op in [S::CVTSI2SS, S::CVTSI2SD] {
                for src in [d, mem(bits)] {
                    if v {
                        add(op, enc, &[a, b, src]);
                    } else {
                        add(op, enc, &[a, src]);
                    }
                }
            }
            for (op, n) in [
                (S::CVTTSS2SI, 32),
                (S::CVTTSD2SI, 64),
                (S::CVTSS2SI, 32),
                (S::CVTSD2SI, 64),
            ] {
                for src in [b, mem(n)] {
                    add(op, enc, &[d, src]);
                }
            }
            add(S::PEXTRW, enc, &[d, b, Imm(3)]);
            if v {
                add(S::PINSRW, enc, &[a, b, d, Imm(5)]);
            } else {
                add(S::PINSRW, enc, &[a, d, Imm(5)]);
            }
        }
        if v {
            add(S::PINSRW, enc, &[a, b, mem(16), Imm(5)]);
        } else {
            add(S::PINSRW, enc, &[a, mem(16), Imm(5)]);
        }
        for (op, n) in [(S::CMPSS, 32), (S::CMPSD, 64)] {
            for src in [c, mem(n)] {
                if v {
                    add(op, enc, &[a, b, src, Imm(1)]);
                } else {
                    add(op, enc, &[a, src, Imm(1)]);
                }
            }
        }
        for bits in [128, 256] {
            if bits == 256 && !v {
                continue;
            }
            let (a, b, c) = if bits == 128 {
                (a, b, c)
            } else {
                (y(11), y(12), y(13))
            };
            for op in [S::MOVMSKPS, S::MOVMSKPD, S::PMOVMSKB] {
                for width in [32, 64] {
                    add(op, enc, &[gp(10, width), b]);
                }
            }
            for op in [S::MOVSLDUP, S::MOVDDUP, S::MOVSHDUP] {
                add(op, enc, &[a, b]);
                add(
                    op,
                    enc,
                    &[
                        a,
                        mem(if op == S::MOVDDUP && bits == 128 {
                            64
                        } else {
                            bits
                        }),
                    ],
                );
            }
            for op in [S::MOVNTPS, S::MOVNTPD, S::MOVNTDQ] {
                add(op, enc, &[mem(bits), b]);
            }
            add(S::LDDQU, enc, &[a, mem(bits)]);
            for op in [
                S::PACKSSWB,
                S::HADDPD,
                S::HADDPS,
                S::HSUBPD,
                S::HSUBPS,
                S::ADDSUBPD,
                S::ADDSUBPS,
            ] {
                for src in [c, mem(bits)] {
                    if v {
                        add(op, enc, &[a, b, src]);
                    } else {
                        add(op, enc, &[a, src]);
                    }
                }
            }
            for op in [S::CMPPS, S::CMPPD, S::SHUFPS, S::SHUFPD] {
                for src in [c, mem(bits)] {
                    if v {
                        add(op, enc, &[a, b, src, Imm(3)]);
                    } else {
                        add(op, enc, &[a, src, Imm(3)]);
                    }
                }
            }
            for op in [
                S::PSRLW,
                S::PSRAW,
                S::PSLLW,
                S::PSRLD,
                S::PSRAD,
                S::PSLLD,
                S::PSRLQ,
                S::PSRLDQ,
                S::PSLLQ,
                S::PSLLDQ,
            ] {
                if v {
                    add(op, enc, &[a, b, Imm(9)]);
                } else {
                    add(op, enc, &[a, Imm(9)]);
                }
            }
        }
    }
    for op in [S::LFENCE, S::MFENCE, S::SFENCE] {
        for rm in 0..8 {
            add(op.fence_alias(rm).unwrap(), Legacy, &[]);
        }
    }
    add(S::MOVNTSS, Legacy, &[mem(32), a]);
    add(S::MOVNTSD, Legacy, &[mem(64), a]);
    for bits in [32, 64] {
        add(S::MOVNTI, Legacy, &[mem(bits), gp(10, bits)]);
    }
    add(S::EXTRQ, Legacy, &[a, b]);
    add(S::EXTRQ_IMM, Legacy, &[a, Imm(5), Imm(6)]);
    add(S::INSERTQ, Legacy, &[a, b]);
    add(S::INSERTQ_IMM, Legacy, &[a, b, Imm(5), Imm(6)]);
    // APX extends the legacy GPR and address fields only.
    add(S::PINSRW, Legacy, &[a, gp(17, 32), Imm(3)]);
    add(S::PEXTRW, Legacy, &[gp(18, 32), a, Imm(1)]);
    add(S::MOVQ_FROM_GPR, Legacy, &[a, gp(19, 64)]);
    add(S::MOVQ_TO_GPR, Legacy, &[gp(19, 64), a]);
    add(S::CVTSI2SS, Legacy, &[a, gp(23, 64)]);
    add(S::CVTSS2SI, Legacy, &[gp(27, 64), b]);
    add(S::MOVMSKPD, Legacy, &[gp(25, 32), a]);
    let high = |bits| Mem(R::gpr(24, 64).unwrap().memory(0, bits));
    add(S::MOVNTI, Legacy, &[high(64), gp(17, 64)]);
    add(S::LDMXCSR, Legacy, &[high(32)]);
    add(S::SHUFPD, Legacy, &[a, high(128), Imm(1)]);
    list
}

#[cfg(feature = "encode")]
#[test]
fn all_typed_ids_rebuild_and_redecode() {
    let mut ids = std::collections::BTreeSet::new();
    for i in inventory() {
        let raw = bytes(&i);
        let fresh = read(DEFAULT, &raw);
        let edit = from_code(DEFAULT, i.code, i.modifiers, fresh.operands()).unwrap();
        assert_eq!(bytes(&edit), raw);
        if i.modifiers & REX2 == 0 {
            ids.insert(i.code);
        }
    }
    assert_eq!(ids.len(), 208);
}

#[cfg(feature = "encode")]
#[test]
fn checked_edits_and_rip_relative_immediate() {
    use Operand::{Imm, Mem};
    let raw = [0xc5, 0xec, 0xc6, 0x0d, 7, 0, 0, 0, 6];
    let i = read(DEFAULT, &raw);
    let mut dst = [0; 15];
    let (n, f) = encode_fields(&i, 4, &mut dst).unwrap();
    assert_eq!(n, 9);
    assert_eq!(f.immediate, Some(Span { offset: 8, len: 1 }));
    assert_eq!(f.displacement, Some(Span { offset: 4, len: 4 }));
    assert_eq!(dst[4], 3);
    let j = decode_fields(DEFAULT, &dst[..n], 4, true).unwrap().0;
    assert!(matches!(j.operands[2],Mem(m) if m.target==Some(16)));
    let edited = exact(&i, &[y(1), y(2), y(3), Imm(0xff)]).unwrap();
    assert_eq!(bytes(&edited), [0xc5, 0xec, 0xc6, 0xcb, 0xff]);
    assert!(exact(&i, &[y(1), y(2), y(3), Imm(256)]).is_err());
    let m = Mem(R::RBX.memory(0, 128));
    for (op, enc, args) in [
        (S::SHUFPS, Legacy, &[x(1), x(16), Imm(1)][..]),
        (S::SHUFPS, Vex, &[x(1), x(2), x(16), Imm(1)]),
        (S::CVTSI2SS, Vex, &[x(1), x(2), gp(19, 32)]),
        (S::CVTSI2SD, Legacy, &[x(3), x(4)]),
        (S::MOVHLPS, Legacy, &[x(1), m]),
        (S::MOVLPS, Vex, &[x(1), x(2), x(3)]),
        (S::PEXTRW, Legacy, &[R::EAX.operand(), m, Imm(3)]),
        (S::MOVQ_FROM_GPR, Vex, &[x(1), R::EAX.operand()]),
        (S::MOVD_STORE, Vex, &[R::RAX.operand(), x(1)]),
        (S::MASKMOVDQU, Vex, &[m, x(1), x(2)]),
        (S::MOVNTDQ, Vex, &[x(1), x(2)]),
        (S::PSRLD, Vex, &[x(1), m, Imm(1)]),
        (S::PSLLDQ, Legacy, &[y(1), Imm(1)]),
        (S::LFENCE, Vex, &[]),
        (S::LDMXCSR, Legacy, &[R::EAX.operand()]),
        (S::CMPSS, Vex, &[y(1), y(2), y(3), Imm(1)]),
        (
            S::MOVNTI,
            Vex,
            &[Mem(R::RBX.memory(0, 32)), R::EAX.operand()],
        ),
    ] {
        assert!(
            op.build(DEFAULT, enc, args).is_err(),
            "{op:?} {enc:?} {args:?}"
        );
    }
    assert!(S::LFENCE.fence_alias(8).is_err());
    assert!(S::PINSRW.fence_alias(0).is_err());
    for mods in [LOCK, EVEX, NDD, NF, ZU, REX2, HINT_F2, ZEROING] {
        let mut bad = i;
        bad.modifiers |= mods;
        let mut dst = [0xcc; 15];
        assert!(encode(&bad, 0, &mut dst).is_err());
        assert_eq!(dst, [0xcc; 15]);
    }
    assert_eq!(
        S::MOVNTSS
            .build(
                DEFAULT.with_extensions(0),
                Legacy,
                &[Mem(R::RBX.memory(0, 32)), x(1)]
            )
            .unwrap_err(),
        Error::Profile
    );
}

#[cfg(all(feature = "encode", feature = "format"))]
#[test]
#[ignore = "Requires llvm-mc with APX on PATH"]
fn llvm_assembles_simd0f() {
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
        let (mut exact, mut aliases, mut ignored_w) = (0, 0, 0);
        for ((i, src), raw) in forms.iter().zip(&lines).zip(assembled) {
            let want = bytes(i);
            if raw == want {
                exact += 1;
            } else if matches!(i.mnemonic, "lfence" | "mfence" | "sfence") {
                assert_ne!(want[2] & 7, 0);
                assert_eq!(raw, [0x0f, 0xae, want[2] & !7], "{src}");
                aliases += 1;
            } else {
                // LLVM canonicalizes ignored W on mask and word transfers.
                let op = match i.mnemonic.trim_start_matches('v') {
                    "pinsrw" => S::PINSRW,
                    "pextrw" => S::PEXTRW,
                    "movmskps" => S::MOVMSKPS,
                    "movmskpd" => S::MOVMSKPD,
                    "pmovmskb" => S::PMOVMSKB,
                    _ => panic!("{src} {raw:02x?} vs {want:02x?}"),
                };
                let mut args = i.operands;
                let vex = i.mnemonic.starts_with('v');
                let n = if op == S::PINSRW {
                    1 + usize::from(vex)
                } else {
                    0
                };
                let Operand::Reg(id) = args[n] else {
                    panic!("{src}")
                };
                let reg = R::from_id(id).unwrap();
                assert_eq!(reg.bits(), 64);
                args[n] = gp(reg.index(), 32);
                let normalized = op
                    .build(
                        DEFAULT,
                        if vex { Vex } else { Legacy },
                        &args[..i.operands().len()],
                    )
                    .unwrap();
                assert_eq!(bytes(&normalized), raw, "{src}");
                ignored_w += 1;
            }
        }
        println!("{syntax:?}: {exact} exact, {aliases} fence aliases, {ignored_w} ignored W");
        assert_eq!((exact, aliases, ignored_w), (262, 21, 13));
    }
}
