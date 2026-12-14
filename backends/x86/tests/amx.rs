//! No AMX hardware or runtime tile state is required.
use varcha_core::{Effects, Error, Instruction, Operand, Profile, Target};
use varcha_x86::{Register as R, *};
#[cfg(all(feature = "encode", feature = "format"))]
mod llvm;

fn tile(index: u8) -> Operand<'static> {
    R::tmm(index).unwrap().operand()
}

fn decoded(profile: Profile, bytes: &[u8]) -> Instruction<'_> {
    let (i, f) =
        decode_fields(profile, bytes, 0, true).unwrap_or_else(|e| panic!("{bytes:02x?}: {e:?}"));
    assert!(is_amx(&i));
    assert_eq!(i.bytes, bytes);
    assert_eq!(f.prefixes.len, f.opcode.offset);
    assert_eq!(f.modrm, Some(f.opcode.offset + 1));
    assert_eq!(i.effects, analyze(&i, None));
    assert_eq!(
        decode_summary(profile, bytes, 0, 9, true),
        Ok(varcha_core::Summary::from_instruction(&i, 9))
    );
    i
}

#[test]
fn register_file_and_tile_shape() {
    assert_eq!(R::tmm(8), Err(Error::Operand));
    assert!(!R::from_id(269).is_ok_and(R::is_tmm));
    for n in 0..8 {
        let r = R::tmm(n).unwrap();
        assert_eq!(r.index(), n);
        assert!(r.is_tmm());
        assert_eq!(r.bits(), 0);
        assert_eq!(R::from_id(261 + u16::from(n)), Ok(r));
    }
    for (bytes, name, args, reads, writes) in [
        (
            &[0xc4, 0x62, 0x78, 0x49, 0x00][..],
            "ldtilecfg",
            vec![Operand::Mem(R::RAX.memory(0, 512))],
            1,
            0,
        ),
        (
            &[0xc4, 0xe2, 0x79, 0x49, 0x01],
            "sttilecfg",
            vec![Operand::Mem(R::RCX.memory(0, 512))],
            0,
            1,
        ),
        (&[0xc4, 0x02, 0x78, 0x49, 0xc0], "tilerelease", vec![], 0, 0),
        (
            &[0xc4, 0x82, 0x7b, 0x49, 0xd0],
            "tilezero",
            vec![tile(2)],
            0,
            1,
        ),
        (
            &[0xc4, 0xe2, 0x7b, 0x4b, 0x14, 0x24],
            "tileloadd",
            vec![tile(2), Operand::Mem(R::RSP.memory(0, 0))],
            2,
            1,
        ),
        (
            &[0xc4, 0xe2, 0x7a, 0x4b, 0x14, 0x24],
            "tilestored",
            vec![Operand::Mem(R::RSP.memory(0, 0)), tile(2)],
            2,
            1,
        ),
        (
            &[0xc4, 0xe2, 0x5a, 0x5c, 0xd3],
            "tdpbf16ps",
            vec![tile(2), tile(3), tile(4)],
            7,
            1,
        ),
        (
            &[0xc4, 0xa2, 0x5b, 0x5e, 0xd3],
            "tdpbssd",
            vec![tile(2), tile(3), tile(4)],
            7,
            1,
        ),
        (
            &[0xc4, 0xe5, 0x5b, 0xfd, 0xd3],
            "tdpbhf8ps",
            vec![tile(2), tile(3), tile(4)],
            7,
            1,
        ),
        (
            &[0xc4, 0xe2, 0x79, 0x6b, 0xc9],
            "tconjtfp16",
            vec![tile(1), tile(1)],
            2,
            1,
        ),
    ] {
        let i = decoded(DEFAULT, bytes);
        assert!(i.available);
        assert_eq!(i.mnemonic, name);
        assert_eq!(i.operands(), args);
        assert_eq!(
            i.effects,
            Effects {
                reads,
                writes,
                ..Effects::default()
            }
        );
        for end in 0..bytes.len() {
            assert_eq!(
                decode_fields(DEFAULT, &bytes[..end], 0, true).unwrap_err(),
                Error::Truncated
            );
            assert!(matches!(
                decode_fields(DEFAULT, &bytes[..end], 0, false),
                Err(Error::NeedMore(_))
            ));
        }
    }
}

#[test]
fn mode_prefix_register_and_memory_restrictions() {
    let strict = DEFAULT.with_options(DEFAULT.options | STRICT_ENCODING);
    for mode in [16, 32] {
        assert!(
            decode_fields(
                Profile::new(Target::X86, mode),
                &[0xc4, 0xe2, 0x7b, 0x49, 0xd0],
                0,
                true
            )
            .is_err()
        );
    }
    for bytes in [
        &[0xc4, 0xe2, 0xfb, 0x49, 0xd0][..], // W=1
        &[0xc4, 0xe2, 0x7f, 0x49, 0xd0],     // L=1
        &[0xc4, 0xe2, 0x73, 0x49, 0xd0],     // reserved vvvv
        &[0xc4, 0xe2, 0x7b, 0x49, 0xd1],     // TILEZERO requires rm=0
        &[0xc4, 0xe2, 0x78, 0x49, 0xc1],     // TILERELEASE fixes C0
        &[0xc4, 0xe2, 0x78, 0x49, 0x08],     // config /0 only
        &[0xc4, 0xe2, 0x79, 0x49, 0xc0],     // STTILECFG needs memory
        &[0xc4, 0xe2, 0x79, 0x4b, 0x08],     // no SIB
        &[0xc4, 0xe2, 0x7b, 0x4b, 0xc4],
        &[0xc4, 0x62, 0x7a, 0x4b, 0x14, 0x91], // VEX.R requests tmm10
        &[0xc4, 0x62, 0x5a, 0x5c, 0xd3],
        &[0xc4, 0xc2, 0x5a, 0x5c, 0xd3], // VEX.B
        &[0xc4, 0xe2, 0x1a, 0x5c, 0xd3], // vvvv beyond tmm7
        &[0xc4, 0xe2, 0x5a, 0x5c, 0x13],
        &[0xc4, 0xe2, 0x5a, 0xfd, 0xd3], // map 5 opcode on 0F38
        &[0xc4, 0xe5, 0x5a, 0x5c, 0xd3],
    ] {
        assert!(decode_fields(strict, bytes, 0, true).is_err(), "{bytes:x?}");
        if let Ok((i, _)) = decode_fields(DEFAULT, bytes, 0, true) {
            assert_ne!(i.modifiers & INVALID_ENCODING, 0, "{bytes:x?}");
            assert!(!i.available);
        }
    }
    for bytes in [
        &[0xc4, 0xe2, 0x5a, 0x5c, 0xd2][..],
        &[0xc4, 0xe2, 0x6a, 0x5c, 0xd3],
        &[0xc4, 0xe2, 0x62, 0x5c, 0xd3],
        &[0xf0, 0xc4, 0xe2, 0x7b, 0x49, 0xd0],
    ] {
        let i = decoded(DEFAULT, bytes);
        assert!(!i.available);
        let d = diagnostics(&i, None).unwrap();
        assert_eq!(d.fault, Some(Exception::InvalidOpcode));
        assert_eq!(d.invalid_operand, bytes[0] != 0xf0);
        assert_eq!(
            decode_fields(strict, bytes, 0, true).unwrap_err(),
            Error::Invalid
        );
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
    }
}

#[cfg(feature = "encode")]
fn bytes(i: &Instruction<'_>) -> Vec<u8> {
    let mut out = [0u8; 15];
    let (n, f) = encode_fields(i, 0, &mut out).unwrap();
    assert_eq!(f.modrm, Some(f.opcode.offset + 1));
    assert_eq!(encode(i, 0, &mut []), Err(Error::Capacity(n)));
    out[..n].to_vec()
}

#[cfg(feature = "encode")]
#[test]
fn memory_edits_sib_address_size_and_pair_alias() {
    use AmxOp::*;
    let m = R::RAX.memory(0, 0);
    let load = Tileloadd
        .build(DEFAULT, &[tile(1), Operand::Mem(m)])
        .unwrap();
    assert_eq!(bytes(&load), [0xc4, 0xe2, 0x7b, 0x4b, 0x0c, 0x20]); // force SIB without index
    let mut m32 = R::gpr(12, 32).unwrap().memory(-130, 0);
    m32.index = R::gpr(10, 32).unwrap().id();
    m32.scale = 4;
    let store = Tilestored
        .build(DEFAULT, &[Operand::Mem(m32), tile(7)])
        .unwrap();
    let raw = bytes(&store);
    let (i, f) = decode_fields(DEFAULT, &raw, 0, true).unwrap();
    assert_eq!(i.operands(), store.operands());
    assert_eq!(i.modifiers, ADDR_OVERRIDE);
    assert_eq!(f.sib, Some(6));
    assert_eq!(f.displacement, Some(Span { offset: 7, len: 4 }));
    for invalid in [
        Operand::Mem(varcha_core::Memory {
            target: Some(0x1000),
            scale: 1,
            ..Default::default()
        }),
        Operand::Mem(R::RAX.memory(0, 512)),
        Operand::Mem(R::tmm(1).unwrap().memory(0, 0)),
        tile(0),
    ] {
        let mut edit = load;
        edit.operands[1] = invalid;
        assert!(Tileloadd.build(DEFAULT, edit.operands()).is_err());
        assert_eq!(encode(&edit, 0, &mut []), Err(Error::Operand));
    }
    let cfg = decoded(DEFAULT, &[0xc4, 0xe2, 0x78, 0x49, 5, 0x10, 0, 0, 0]);
    let Operand::Mem(addr) = cfg.operands[0] else {
        panic!()
    };
    assert_eq!(addr.target, Some(0x19));
    let mut buf = [0u8; 15];
    let n = encode(&cfg, 8, &mut buf).unwrap();
    assert_eq!(buf[..n], [0xc4, 0xe2, 0x78, 0x49, 5, 8, 0, 0, 0]);
    let mut pair = decoded(DEFAULT, &[0xc4, 0xe5, 0x79, 0xf9, 0x1c, 0x20]);
    assert_eq!(pair.operands[0], tile(2));
    assert_eq!(
        amx_destination_pair(&pair),
        Some([R::tmm(2).unwrap(), R::tmm(3).unwrap()])
    );
    assert_eq!(bytes(&pair), [0xc4, 0xe5, 0x79, 0xf9, 0x14, 0x20]);
    pair.operands[0] = tile(3);
    assert_eq!(encode(&pair, 0, &mut []), Err(Error::Operand));
    for r in [
        R::RAX,
        R::xmm(0).unwrap(),
        R::mm(0).unwrap(),
        R::opmask(0).unwrap(),
    ] {
        assert!(Tilezero.build(DEFAULT, &[r.operand()]).is_err());
    }
}

#[cfg(feature = "encode")]
fn inventory() -> Vec<(AmxOp, Instruction<'static>)> {
    use AmxOp::*;
    let mut out = Vec::new();
    for op in AmxOp::ALL {
        let mut push = |args: &[Operand<'_>]| out.push((op, op.build(DEFAULT, args).unwrap()));
        match op {
            Ldtilecfg | Sttilecfg => push(&[Operand::Mem(R::RCX.memory(8, 512))]),
            Tilerelease => push(&[]),
            Tilezero => {
                for n in 0..8 {
                    push(&[tile(n)])
                }
            }
            Ttransposed | Tconjtfp16 => {
                for n in 0..8 {
                    for k in 0..8 {
                        push(&[tile(n), tile(k)])
                    }
                }
            }
            _ if op.mnemonic().starts_with("tile") || op.mnemonic().starts_with("t2rp") => {
                let step = if op.mnemonic().starts_with("t2rp") {
                    2
                } else {
                    1
                };
                for n in (0..8).step_by(step) {
                    let mut addr = R::gpr(12, 64).unwrap().memory(-137, 0);
                    addr.index = R::gpr(11, 64).unwrap().id();
                    addr.scale = 4;
                    for m in [R::RAX.memory(0, 0), R::RSP.memory(8, 0), addr] {
                        if op == Tilestored {
                            push(&[Operand::Mem(m), tile(n)])
                        } else {
                            push(&[tile(n), Operand::Mem(m)])
                        }
                    }
                }
            }
            _ => {
                for a in 0..8 {
                    for b in 0..8 {
                        for c in 0..8 {
                            if a != b && a != c && b != c {
                                push(&[tile(a), tile(b), tile(c)])
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

#[cfg(feature = "encode")]
#[test]
fn checked_profiles_and_all_operations() {
    use std::collections::BTreeSet;
    let mut seen = BTreeSet::new();
    for (op, i) in inventory() {
        let raw = bytes(&i);
        let fresh = decoded(DEFAULT, &raw);
        assert!(fresh.available);
        assert_eq!(fresh.code, i.code);
        assert_eq!(fresh.operands(), i.operands());
        assert_eq!(fresh.effects, i.effects);
        if !seen.insert(i.code) {
            continue;
        }
        let again = from_code(DEFAULT, i.code, i.modifiers, fresh.operands()).unwrap();
        assert_eq!(bytes(&again), raw);
        let ext = op.extensions();
        let base = Profile::new(Target::X86, 64).with_extensions(ext);
        assert!(decoded(base, &raw).available);
        for b in 31..=39 {
            if ext & (1 << b) == 0 {
                continue;
            }
            let no = DEFAULT
                .with_extensions(ALL_EXTENSIONS & !(1 << b))
                .with_extensions_1(DEFAULT.extensions_1 & !ACE1);
            assert!(!decoded(no, &raw).available);
            assert!(matches!(op.build(no, i.operands()), Err(Error::Profile)));
        }
        #[cfg(feature = "asm")]
        {
            let name = Mnemonic::named(op.mnemonic()).unwrap();
            assert_eq!(name, Mnemonic::Amx(op));
            let sel = select(DEFAULT, name, i.operands(), Modifiers::NONE).unwrap();
            assert_eq!(sel.code, i.code);
            assert!(select(DEFAULT, name, i.operands(), Modifiers::LOCK).is_err());
        }
    }
    assert_eq!(seen.len(), 38);
}

#[cfg(all(feature = "encode", feature = "format"))]
#[test]
#[ignore = "Requires llvm-mc 21.1 on PATH, including historical AMX"]
fn llvm_amx() {
    use varcha_core::Syntax;
    let forms = inventory();
    for syntax in [Syntax::Intel, Syntax::Gas] {
        let lines: Vec<_> = forms
            .iter()
            .map(|(_, i)| {
                let mut s = String::new();
                format(i, syntax, &mut s).unwrap();
                s
            })
            .collect();
        let assembled = llvm::assemble(&lines, syntax);
        assert_eq!(assembled.len(), lines.len());
        for (((_, i), line), raw) in forms.iter().zip(&lines).zip(assembled) {
            assert_eq!(bytes(i), raw, "{line}");
        }
        println!("{syntax:?}: {} AMX encodings", lines.len());
    }
}

#[test]
fn promoted_tile_memory_fields() {
    let b = &[0x62, 0xba, 0x7b, 8, 0x4b, 0x7c, 0x31, 0x40];
    let i = decoded(DEFAULT, b);
    assert_eq!(i.mnemonic, "tileloadd");
    let mut m = R::gpr(17, 64).unwrap().memory(64, 0);
    m.index = R::gpr(30, 64).unwrap().id();
    assert_eq!(i.operands(), &[tile(7), Operand::Mem(m)]);
    assert_eq!(i.modifiers, EVEX);
    assert!(i.available && evex_options(&i).is_none());
    assert!(decoded(DEFAULT.with_options(APX | NO_NCI_NDD_NF), b).available);
    for p in [
        DEFAULT.with_options(ALL_FEATURES & !APX),
        DEFAULT.with_extensions(ALL_EXTENSIONS & !AMX_TILE),
    ] {
        let inactive = decoded(p, b);
        assert_eq!(inactive.code, i.code);
        assert!(!inactive.available);
        #[cfg(feature = "encode")]
        assert_eq!(encode(&inactive, 0, &mut []), Err(Error::Profile));
    }
    for end in 0..b.len() {
        assert!(matches!(
            decode_fields(DEFAULT, &b[..end], 0, false),
            Err(Error::NeedMore(_))
        ));
        assert_eq!(
            decode_fields(DEFAULT, &b[..end], 0, true),
            Err(Error::Truncated)
        );
    }
    for (field, mask) in [
        (2, 0x80),
        (2, 8),
        (3, 1),
        (3, 4),
        (3, 8),
        (3, 16),
        (3, 32),
        (3, 64),
        (3, 128),
    ] {
        let mut bad = *b;
        bad[field] ^= mask;
        assert_eq!(
            decode_fields(DEFAULT, &bad, 0, true),
            Err(Error::Invalid),
            "{bad:02x?}"
        );
    }
    for bad in [
        [0x62, 0xf2, 0x7c, 8, 0x49, 0xc0],
        [0x62, 0xf2, 0x7f, 8, 0x49, 0xc0],
        [0x62, 0xf2, 0x7f, 8, 0x4b, 0xc0],
    ] {
        assert!(decode_fields(DEFAULT, &bad, 0, true).is_err());
    }
    let cfg = decoded(DEFAULT, &[0x62, 0xfa, 0x7c, 8, 0x49, 0x40, 0x40]);
    assert_eq!(
        cfg.operands(),
        &[Operand::Mem(R::gpr(16, 64).unwrap().memory(64, 512))]
    );
    #[cfg(feature = "encode")]
    {
        let low = Operand::Mem(R::RAX.memory(64, 512));
        let vex = AmxOp::Ldtilecfg.build(DEFAULT, &[low]).unwrap();
        let evex = AmxOp::Ldtilecfg.build_evex(DEFAULT, &[low]).unwrap();
        assert_ne!(vex.code, evex.code);
        assert_eq!(bytes(&evex), [0x62, 0xf2, 0x7c, 8, 0x49, 0x40, 0x40]);
        assert_eq!(bytes(&vex), [0xc4, 0xe2, 0x78, 0x49, 0x40, 0x40]);
        assert!(AmxOp::Tilezero.build_evex(DEFAULT, &[tile(1)]).is_err());
        assert!(AmxOp::Tilerelease.build_evex(DEFAULT, &[]).is_err());
        let mut edited = evex;
        edited.operands[0] = cfg.operands[0];
        assert_eq!(bytes(&edited), cfg.bytes);
        let mut impossible = vex;
        impossible.operands[0] = cfg.operands[0];
        assert!(encode(&impossible, 0, &mut [0; 15]).is_err());
    }
}

#[cfg(feature = "encode")]
fn promoted_examples() -> Vec<Instruction<'static>> {
    use AmxOp::*;
    let mut cases = Vec::new();
    let mut ids = std::collections::BTreeSet::new();
    for op in AmxOp::ALL.into_iter().filter(|k| k.supports_evex()) {
        for width in [32, 64] {
            for (base, index) in [
                (0, 1),
                (8, 9),
                (16, 7),
                (2, 31),
                (16, 31),
                (28, 20),
                (29, 12),
                (31, 29),
            ] {
                for scale in [1, 2, 4, 8] {
                    for disp in [-129, -128, -1, 0, 1, 64, 127, 128] {
                        let config = matches!(op, Ldtilecfg | Sttilecfg);
                        let mut m = R::gpr(base, width)
                            .unwrap()
                            .memory(disp, if config { 512 } else { 0 });
                        m.index = R::gpr(index, width).unwrap().id();
                        m.scale = scale;
                        let mem = Operand::Mem(m);
                        // A pair load names the even register of its pair.
                        let pair = amx_destination_pair_op(op);
                        let args: &[_] = match op {
                            Ldtilecfg | Sttilecfg => &[mem],
                            Tilestored => &[mem, tile(7)],
                            _ if pair => &[tile(6), mem],
                            _ => &[tile(7), mem],
                        };
                        let i = op.build_evex(DEFAULT, args).unwrap();
                        ids.insert(i.code);
                        let raw = bytes(&i);
                        let fresh = decoded(DEFAULT, &raw);
                        assert_eq!(fresh.operands(), args);
                        assert_eq!(fresh.code, i.code);
                        assert_eq!(fresh.effects, i.effects);
                        assert_eq!(fresh.modifiers, i.modifiers);
                        assert_eq!(
                            from_code(DEFAULT, i.code, i.modifiers, args).unwrap().code,
                            i.code
                        );
                        let automatic = op.build(DEFAULT, args).unwrap();
                        assert_eq!(automatic.code == i.code, base >= 16 || index >= 16);
                        #[cfg(feature = "asm")]
                        assert_eq!(
                            select(DEFAULT, Mnemonic::Amx(op), args, Modifiers::NONE)
                                .unwrap()
                                .code,
                            automatic.code
                        );
                        cases.push(i);
                    }
                }
            }
        }
    }
    // Seven current forms and the eight historical AMX-TRANSPOSE pair loads.
    assert_eq!(ids.len(), 15);
    cases
}

#[cfg(feature = "encode")]
fn amx_destination_pair_op(op: AmxOp) -> bool {
    use AmxOp::*;
    matches!(
        op,
        T2rpntlvwz0
            | T2rpntlvwz0t1
            | T2rpntlvwz1
            | T2rpntlvwz1t1
            | T2rpntlvwz0rs
            | T2rpntlvwz0rst1
            | T2rpntlvwz1rs
            | T2rpntlvwz1rst1
    )
}

#[cfg(feature = "encode")]
#[test]
fn promoted_tile_address_matrix() {
    assert_eq!(promoted_examples().len(), 7680);
}

// LLVM 21.1.0 assembles these promoted AMX-TRANSPOSE pair loads, which
// XED's pinned kit does not list. They keep the VEX operand layout.
#[test]
fn promoted_transpose_pair_loads() {
    for (raw, name) in [
        (
            &[0x62, 0xf2, 0x7c, 8, 0x6e, 0x54, 0x4b, 0x40][..],
            "t2rpntlvwz0",
        ),
        (
            &[0x62, 0xf2, 0x7c, 8, 0x6f, 0x54, 0x4b, 0x40],
            "t2rpntlvwz0t1",
        ),
        (
            &[0x62, 0xf2, 0x7d, 8, 0x6e, 0x54, 0x4b, 0x40],
            "t2rpntlvwz1",
        ),
        (
            &[0x62, 0xf2, 0x7d, 8, 0x6f, 0x54, 0x4b, 0x40],
            "t2rpntlvwz1t1",
        ),
        (
            &[0x62, 0xf5, 0x7c, 8, 0xf8, 0x54, 0x4b, 0x40],
            "t2rpntlvwz0rs",
        ),
        (
            &[0x62, 0xf5, 0x7c, 8, 0xf9, 0x54, 0x4b, 0x40],
            "t2rpntlvwz0rst1",
        ),
        (
            &[0x62, 0xf5, 0x7d, 8, 0xf8, 0x54, 0x4b, 0x40],
            "t2rpntlvwz1rs",
        ),
        (
            &[0x62, 0xf5, 0x7d, 8, 0xf9, 0x54, 0x4b, 0x40],
            "t2rpntlvwz1rst1",
        ),
    ] {
        let i = decoded(DEFAULT, raw);
        assert_eq!(i.mnemonic, name);
        assert_ne!(i.modifiers & EVEX, 0);
        assert!(i.available);
        assert_eq!(
            amx_destination_pair(&i),
            Some([R::tmm(2).unwrap(), R::tmm(3).unwrap()])
        );
        let mut m = R::RBX.memory(0x40, 0);
        m.index = R::RCX.id();
        m.scale = 2;
        assert_eq!(i.operands(), &[tile(2), Operand::Mem(m)]);
        // Without APX the promoted form stays structural.
        let mut p = DEFAULT;
        p.options &= !APX;
        assert!(!decoded(p, raw).available);
        // Reserved fields: W, LL, pp=F3 and a nonzero vvvv are invalid.
        for (index, bit) in [(2, 0x80), (3, 0x40), (2, 2), (2, 0x08)] {
            let mut bad = raw.to_vec();
            bad[index] ^= bit;
            assert!(decode_fields(DEFAULT, &bad, 0, true).is_err());
        }
        #[cfg(feature = "encode")]
        assert_eq!(bytes(&i), raw);
    }
}
#[cfg(all(feature = "encode", feature = "format"))]
#[test]
#[ignore = "Requires LLVM MC with APX and AMX"]
fn llvm_promoted_amx() {
    use varcha_core::Syntax;
    let forms = promoted_examples();
    for syntax in [Syntax::Intel, Syntax::Gas] {
        let lines: Vec<String> = forms
            .iter()
            .map(|i| {
                let mut s = String::new();
                format(i, syntax, &mut s).unwrap();
                s
            })
            .collect();
        let assembled = llvm::assemble(&lines, syntax);
        assert_eq!(lines.len(), assembled.len());
        for ((i, line), raw) in forms.iter().zip(lines).zip(assembled) {
            assert_eq!(bytes(i), raw, "{line}");
        }
    }
}
