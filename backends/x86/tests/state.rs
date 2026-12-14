//! Legacy 0F AE and 0F C7. These tests inspect bytes only.
use varcha_core::{Error, Instruction, Operand, Profile, Summary};
use varcha_x86::{Register as R, StateOp::*, *};
#[cfg(all(feature = "encode", feature = "format"))]
mod llvm;
#[path = "state/rex2.rs"]
mod rex2;

fn profile(mode: u32) -> Profile {
    Profile { mode, ..DEFAULT }
}
#[test]
fn privilege_and_state_dependent_faults_are_distinct() {
    for (bytes, ring0) in [
        (&[0xf3, 15, 0xae, 0x30][..], true),
        (&[15, 0xc7, 0x18], true),
        (&[0x48, 15, 0xc7, 0x18], true),
        (&[15, 0xc7, 0x28], true),
        (&[0x48, 15, 0xc7, 0x28], true),
        (&[15, 0xc7, 0x30], true),
        (&[15, 0xc7, 0x38], true),
        (&[0x66, 15, 0xc7, 0x30], true),
        (&[0xf3, 15, 0xc7, 0x30], true),
        (&[15, 0xc7, 0x20], false),
        (&[15, 0xae, 0x20], false),
        (&[15, 0xae, 0x28], false),
        (&[15, 0xc7, 0xf0], false),
        (&[15, 0xc7, 0xf8], false),
    ] {
        let i = decode_one(DEFAULT, bytes);
        let d = diagnostics(&i, Some(3)).unwrap();
        assert_eq!(d.requires_ring0, ring0, "{}", i.mnemonic);
        assert_eq!(d.fault, None);
    }
}
fn gp(index: u8, bits: u16) -> Operand<'static> {
    R::gpr(index, bits).unwrap().operand()
}
fn decode_one(p: Profile, bytes: &[u8]) -> Instruction<'_> {
    let (i, f) = decode_fields(p, bytes, 0, true).unwrap_or_else(|e| panic!("{e:?} {bytes:02x?}"));
    assert_eq!(i.bytes, bytes);
    assert!(is_state(&i));
    assert_eq!(f.modrm, Some(f.opcode.offset + 1));
    assert_eq!(i.effects, analyze(&i, None));
    assert_eq!(
        decode_summary(p, bytes, 0, 9, true),
        Ok(Summary::from_instruction(&i, 9))
    );
    i
}

#[test]
fn layout_width_and_explicit_memory_effects() {
    // Intel SDM Vol. 1, chapter 13. XSAVE and XSAVEOPT update
    // XSTATE_BV partly from its prior value. The compact forms write it.
    for (op, mr, kind, bits, r, w) in [
        (0xae, 0x00, Fxsave, 4096, 0, 1),
        (0xae, 0x08, Fxrstor, 4096, 1, 0),
        (0xae, 0x20, Xsave, 0, 1, 1),
        (0xae, 0x28, Xrstor, 0, 1, 0),
        (0xae, 0x30, Xsaveopt, 0, 1, 1),
        (0xc7, 0x18, Xrstors, 0, 1, 0),
        (0xc7, 0x20, Xsavec, 0, 0, 1),
        (0xc7, 0x28, Xsaves, 0, 0, 1),
        (0xc7, 0x30, Vmptrld, 64, 1, 0),
        (0xc7, 0x38, Vmptrst, 64, 0, 1),
        (0xae, 0x38, Clflush, 8, 1, 0),
    ] {
        let raw = [0x0f, op, mr];
        let i = decode_one(DEFAULT, &raw);
        assert_eq!(state_op(&i), Some(kind));
        assert_eq!(i.operands(), &[Operand::Mem(R::RAX.memory(0, bits))]);
        assert_eq!((i.effects.reads, i.effects.writes), (r, w));
    }
    let raw = [0x49, 0x0f, 0xae, 0x4c, 0x88, 0xe0];
    let i = decode_one(DEFAULT, &raw);
    assert_eq!(state_op(&i), Some(Fxrstor64));
    assert!(
        matches!(i.operands[0],Operand::Mem(m) if m.base==R::gpr(8,64).unwrap().id()
        && m.index==R::RCX.id() && m.displacement == -32 && m.scale==4 && m.width==4096)
    );
}

#[test]
fn overlapping_selectors_and_flags() {
    for (raw, kind, r, w, changed, clear) in [
        (&[0x0f, 0xc7, 0xf2][..], Rdrand, 0, 1, CF, STATUS & !CF),
        (&[0x66, 0x0f, 0xc7, 0xfa], Rdseed, 0, 1, CF, STATUS & !CF),
        (&[0xf3, 0x0f, 0xc7, 0xfa], Rdpid, 0, 1, 0, 0),
        (&[0xf3, 0x0f, 0xc7, 0xf2], Senduipi, 1, 0, 0, 0),
        (
            &[0x66, 0x0f, 0xc7, 0x32],
            Vmclear,
            1,
            0,
            CF | ZF,
            STATUS & !(CF | ZF),
        ),
        (
            &[0xf3, 0x0f, 0xc7, 0x32],
            Vmxon,
            1,
            0,
            CF | ZF,
            STATUS & !(CF | ZF),
        ),
        (&[0x0f, 0xc7, 0x3a], Vmptrst, 0, 1, 0, STATUS),
        (&[0xf3, 0x0f, 0xae, 0x32], Clrssbsy, 1, 1, CF, STATUS & !CF),
        (&[0xf3, 0x0f, 0xae, 0xf2], Umonitor, 1, 0, 0, 0),
        (&[0xf2, 0x0f, 0xae, 0xf2], Umwait, 1, 0, CF, STATUS & !CF),
        (&[0x66, 0x0f, 0xae, 0xf2], Tpause, 1, 0, CF, STATUS & !CF),
        (&[0xf3, 0x0f, 0xae, 0xc2], Rdfsbase, 0, 1, 0, 0),
        (&[0xf3, 0x0f, 0xae, 0xd2], Wrfsbase, 1, 0, 0, 0),
        (&[0x66, 0x0f, 0xae, 0x32], Clwb, 1, 0, 0, 0),
        (&[0x66, 0x0f, 0xae, 0x3a], Clflushopt, 1, 0, 0, 0),
    ] {
        let i = decode_one(DEFAULT, raw);
        assert_eq!(state_op(&i), Some(kind));
        assert_eq!(
            i.effects,
            varcha_core::Effects {
                reads: r,
                writes: w,
                written: changed,
                cleared: clear,
                ..Default::default()
            }
        );
    }
    for (op, mr, kind) in [
        (0xc7, 0x08, "cmpxchg8b"),
        (0xae, 0x10, "ldmxcsr"),
        (0xae, 0x18, "stmxcsr"),
        (0xae, 0xe8, "lfence"),
        (0xae, 0xf0, "mfence"),
        (0xae, 0xf8, "sfence"),
    ] {
        let raw = [0x0f, op, mr];
        let i = decode_fields(DEFAULT, &raw, 0, true).unwrap().0;
        assert_eq!(i.mnemonic, kind);
        assert!(!is_state(&i));
    }
}

#[test]
fn operand_address_and_mode_rules() {
    for (mode, normal, other) in [(16, 16, 32), (32, 32, 16), (64, 64, 32)] {
        let p = profile(mode);
        assert_eq!(
            decode_one(p, &[0xf3, 0x0f, 0xae, 0xf5]).operands[0],
            gp(5, normal)
        );
        assert_eq!(
            decode_one(p, &[0x67, 0xf3, 0x0f, 0xae, 0xf5]).operands[0],
            gp(5, other)
        );
        let rdpid = decode_one(p, &[0x66, 0xf3, 0x0f, 0xc7, 0xfa]);
        assert_eq!(rdpid.operands[0], gp(2, if mode == 64 { 64 } else { 32 }));
        assert_eq!(
            decode_one(p, &[0x66, 0x0f, 0xc7, 0xfa]).operands[0],
            gp(2, if mode == 16 { 32 } else { 16 })
        );
        if mode != 64 {
            for raw in [[0xf3, 0x0f, 0xae, 0xc0], [0xf3, 0x0f, 0xc7, 0xf0]] {
                assert!(decode_fields(p, &raw, 0, true).is_err());
            }
        }
    }
    for raw in [
        &[0xf2, 0x0f, 0xc7, 0xf2][..],
        &[0x66, 0xf3, 0x0f, 0xae, 0xe5],
        &[0x66, 0x0f, 0xae, 0x08],
        &[0x0f, 0xc7, 0xe0],
        &[0xf3, 0x0f, 0xae, 0x00],
        &[0x0f, 0xae, 0xc0],
        &[0x0f, 0xc7, 0x10],
        &[0x0f, 0xc7, 0x00],
    ] {
        assert!(
            decode_fields(
                DEFAULT.with_options(DEFAULT.options | varcha_x86::STRICT_ENCODING),
                raw,
                0,
                true
            )
            .is_err(),
            "{raw:02x?}"
        );
    }
    for (op, group) in [
        (0xae, 4),
        (0xae, 5),
        (0xae, 6),
        (0xc7, 3),
        (0xc7, 4),
        (0xc7, 5),
    ] {
        for rex in [0x80, 0x98] {
            let raw = [0xd5, rex, op, group << 3];
            let strict = DEFAULT.with_options(ALL_FEATURES | STRICT_ENCODING);
            assert_eq!(decode_fields(strict, &raw, 0, true), Err(Error::Invalid));
        }
    }
    let bad = [0xf0, 0x0f, 0xc7, 0xf2];
    let i = decode_one(DEFAULT, &bad);
    assert!(!i.available);
    assert_eq!(i.modifiers, LOCK | INVALID_LOCK);
    assert!(
        decode_fields(
            DEFAULT.with_options(ALL_FEATURES | STRICT_ENCODING),
            &bad,
            0,
            true
        )
        .is_err()
    );
}

#[cfg(feature = "encode")]
fn inventory() -> Vec<Instruction<'static>> {
    let mut list = Vec::new();
    for (mode, base) in [(16, 3), (32, 3), (64, 10), (64, 20)] {
        let p = profile(mode);
        let mem = |bits| Operand::Mem(R::gpr(base, mode as u16).unwrap().memory(0, bits));
        let mut add = |op: StateOp, arg| {
            list.push(
                op.build(p, arg)
                    .unwrap_or_else(|e| panic!("{mode} {op:?} {arg:?} {e:?}")),
            )
        };
        for op in [Fxsave, Fxrstor] {
            add(op, mem(4096))
        }
        if mode == 64 {
            for op in [Fxsave64, Fxrstor64] {
                add(op, mem(4096))
            }
        }
        if base < 16 {
            for op in [Xsave, Xrstor, Xsaveopt, Xsavec, Xsaves, Xrstors] {
                add(op, mem(0))
            }
            if mode == 64 {
                for op in [Xsave64, Xrstor64, Xsaveopt64, Xsavec64, Xsaves64, Xrstors64] {
                    add(op, mem(0))
                }
            }
        }
        for op in [Clwb, Clflush, Clflushopt] {
            add(op, mem(8))
        }
        for op in [Clrssbsy, Vmptrld, Vmptrst, Vmclear, Vmxon] {
            add(op, mem(64))
        }
        let reg = |bits| gp(base, bits);
        for bits in [16, 32, 64] {
            if bits == 64 && mode != 64 {
                continue;
            }
            for op in [Rdrand, Rdseed] {
                add(op, reg(bits))
            }
            if bits == 32 || (bits == 64) == (mode == 64) {
                add(Umonitor, reg(bits))
            }
            if bits == 16 {
                continue;
            }
            for op in [Umwait, Tpause, Ptwrite] {
                add(op, reg(bits))
            }
            add(Ptwrite, mem(bits));
            if mode == 64 {
                for op in [Rdfsbase, Rdgsbase, Wrfsbase, Wrgsbase] {
                    add(op, reg(bits))
                }
            }
        }
        add(Incsspd, reg(32));
        add(Rdpid, reg(if mode == 64 { 64 } else { 32 }));
        if mode == 64 {
            add(Incsspq, reg(64));
            add(Senduipi, reg(64));
        }
    }
    list
}

#[cfg(feature = "encode")]
fn bytes(i: &Instruction<'_>) -> Vec<u8> {
    let mut dst = [0; 15];
    let (n, f) = encode_fields(i, i.ip, &mut dst).unwrap_or_else(|e| panic!("{i:?} {e:?}"));
    assert_eq!(encode(i, i.ip, &mut []), Err(Error::Capacity(n)));
    let (j, observed) = decode_fields(i.profile, &dst[..n], i.ip, true).unwrap();
    assert_eq!(f, observed);
    assert_eq!(
        (i.code, i.modifiers, i.effects),
        (j.code, j.modifiers, j.effects)
    );
    assert_eq!(j.operands(), i.operands());
    dst[..n].to_vec()
}

#[cfg(feature = "encode")]
#[test]
fn public_forms_profiles_and_short_reads() {
    let mut ids = std::collections::BTreeSet::new();
    let mut names = std::collections::BTreeSet::new();
    for template in inventory() {
        let raw = bytes(&template);
        let p = template.profile;
        for n in 0..raw.len() {
            assert_eq!(decode_fields(p, &raw[..n], 0, true), Err(Error::Truncated));
            assert!(matches!(
                decode_fields(p, &raw[..n], 0, false),
                Err(Error::NeedMore(_))
            ));
        }
        let i = decode_one(p, &raw);
        let kind = state_op(&i).unwrap();
        names.insert(i.mnemonic);
        assert_eq!(kind.mnemonic(), i.mnemonic);
        if i.modifiers & REX2 == 0 {
            ids.insert(i.code);
        }
        let disabled = if i.modifiers & REX2 != 0 {
            p.with_options(p.options & !APX)
        } else if matches!(kind, Vmptrld | Vmptrst | Vmxon | Vmclear) {
            p.with_options(p.options & !VMX)
        } else if matches!(kind, Clrssbsy | Incsspd | Incsspq) {
            p.with_options(p.options & !CET_SS)
        } else {
            p.with_extensions(0)
        };
        let unavailable = decode_one(disabled, &raw);
        assert!(!unavailable.available, "{i:?}");
        assert_eq!((i.code, i.effects), (unavailable.code, unavailable.effects));
        assert_eq!(encode(&unavailable, 0, &mut []), Err(Error::Profile));
        assert_eq!(kind.build(disabled, i.operands[0]), Err(Error::Profile));
        assert_eq!(bytes(&exact(&i, i.operands()).unwrap()), raw);
        assert_eq!(
            bytes(&from_code(p, i.code, i.modifiers, i.operands()).unwrap()),
            raw
        );
        #[cfg(feature = "asm")]
        {
            let op = Mnemonic::named(i.mnemonic).unwrap();
            assert_eq!(op, Mnemonic::StateForm(kind));
            assert_eq!(
                bytes(&select(p, op, i.operands(), Modifiers::NONE).unwrap()),
                raw
            );
        }
    }
    assert_eq!(ids.len(), 52);
    assert_eq!(names.len(), StateOp::ALL.len());
}

#[cfg(feature = "encode")]
#[test]
fn checked_edits_canonicalization_and_relocation() {
    for (input, expected) in [
        (
            &[0x66, 0xf3, 0x49, 0x0f, 0xc7, 0xfa][..],
            &[0xf3, 0x41, 0x0f, 0xc7, 0xfa][..],
        ),
        (&[0x67, 0x48, 0x0f, 0xc7, 0xf3], &[0x48, 0x0f, 0xc7, 0xf3]),
        (&[0x66, 0x4c, 0x0f, 0xc7, 0x30], &[0x66, 0x0f, 0xc7, 0x30]),
        (&[0xf3, 0x48, 0x0f, 0xae, 0xf1], &[0xf3, 0x0f, 0xae, 0xf1]),
    ] {
        let i = decode_one(DEFAULT, input);
        assert_eq!(bytes(&i), expected);
    }
    let rip = [0x48, 0x0f, 0xae, 0x05, 0x10, 0, 0, 0];
    let i = decode_one(DEFAULT, &rip);
    let mut dst = [0xcc; 15];
    let (n, fields) = encode_fields(&i, 0x10, &mut dst).unwrap();
    assert_eq!(&dst[..n], &[0x48, 0x0f, 0xae, 0x05, 0, 0, 0, 0]);
    assert_eq!(fields.displacement, Some(Span { offset: 4, len: 4 }));
    assert_eq!(encode(&i, 1u64 << 40, &mut []), Err(Error::Range));
    let changed = exact(&i, &[Operand::Mem(R::RDX.memory(12, 4096))]).unwrap();
    assert_eq!(bytes(&changed), [0x48, 0x0f, 0xae, 0x42, 12]);
    for (kind, arg) in [
        (Fxsave, gp(0, 32)),
        (Fxrstor, Operand::Mem(R::RAX.memory(0, 512))),
        (Xsave, Operand::Mem(R::RAX.memory(0, 4096))),
        (Xrstors, Operand::Mem(R::gpr(17, 64).unwrap().memory(0, 0))),
        (Umonitor, gp(1, 16)),
        (Ptwrite, gp(2, 16)),
        (Rdpid, gp(2, 32)),
        (Incsspd, gp(0, 64)),
        (Rdseed, gp(0, 8)),
        (Vmxon, gp(1, 64)),
        (Senduipi, Operand::Mem(R::RDX.memory(0, 64))),
    ] {
        assert!(kind.build(DEFAULT, arg).is_err(), "{kind:?} {arg:?}");
    }
    let original = dst;
    for mods in [LOCK, EVEX, NDD, NF, HINT_F3, HINT_66, PPX, u64::MAX] {
        let mut invalid = i;
        invalid.modifiers |= mods;
        assert!(encode(&invalid, 0, &mut dst).is_err());
        assert_eq!(dst, original);
    }
}

#[cfg(all(feature = "encode", feature = "format"))]
#[test]
#[ignore = "Requires llvm-mc with APX on PATH"]
fn llvm_state_groups() {
    use varcha_core::Syntax;
    let forms = inventory();
    for syntax in [Syntax::Intel, Syntax::Gas] {
        let lines = forms
            .iter()
            .map(|i| {
                let mut text = format!(".code{}\n", i.profile.mode);
                format(i, syntax, &mut text).unwrap();
                text
            })
            .collect::<Vec<_>>();
        let assembled = llvm::assemble(&lines, syntax);
        let mut ignored_w = 0;
        for ((i, src), actual) in forms.iter().zip(lines).zip(assembled) {
            let mut expected = bytes(i);
            if matches!(state_op(i), Some(Umwait | Tpause)) && width(i) == 64 {
                let Operand::Reg(id) = i.operands[0] else {
                    panic!()
                };
                let r = R::from_id(id).unwrap();
                expected = bytes(
                    &state_op(i)
                        .unwrap()
                        .build(i.profile, gp(r.index(), 32))
                        .unwrap(),
                );
                ignored_w += 1;
            }
            assert_eq!(actual, expected, "{src}");
        }
        println!(
            "{syntax:?} {} assembled, {ignored_w} ignored W",
            forms.len()
        );
        assert_eq!((forms.len(), ignored_w), (148, 4));
    }
}

// Counts independently checked against the iced fork's decoder and encoder.
// Include old CMPXCHG, MXCSR and fence forms to catch dispatch regressions.
#[cfg(feature = "encode")]
#[test]
fn prefix_grid() {
    for mode in [16, 32, 64] {
        let p = profile(mode).with_options(ALL_FEATURES | STRICT_ENCODING);
        let mut counts = [0usize; 3];
        let mut codes = std::collections::BTreeSet::new();
        let mut check = |raw: &[u8]| {
            let Ok((i, _)) = decode_fields(p, raw, 0, true) else {
                counts[0] += 1;
                return;
            };
            if !is_state(&i) {
                assert!(is_simd0f(&i) || matches!(i.mnemonic, "cmpxchg8b" | "cmpxchg16b"));
                counts[1] += 1;
                return;
            }
            assert!(i.available);
            counts[2] += 1;
            codes.insert(i.code);
            let mut dst = [0; 15];
            let (n, f) = encode_fields(&exact(&i, i.operands()).unwrap(), 0, &mut dst).unwrap();
            let (j, g) = decode_fields(p, &dst[..n], 0, true).unwrap();
            assert_eq!(
                (f, i.code, i.effects, i.modifiers),
                (g, j.code, j.effects, j.modifiers)
            );
            match (i.operands[0], j.operands[0]) {
                (Operand::Mem(a), Operand::Mem(b)) if a.target.is_some() => {
                    assert_eq!((a.target, a.width), (b.target, b.width))
                }
                (a, b) => assert_eq!(a, b),
            }
        };
        for op in [0xae, 0xc7] {
            for mr in 0..=255 {
                for prefix in [
                    0u16, 0x66, 0xf2, 0xf3, 0x66f2, 0x66f3, 0xf266, 0xf366, 0xf2f3, 0xf3f2,
                ] {
                    for rex in 0x3f..=if mode == 64 { 0x4f } else { 0x3f } {
                        let mut raw = [
                            0, 0, 0, 0, 0x0f, op, mr, 0x8c, 0xf5, 0x82, 0x44, 0x41, 0x22, 0x31,
                        ];
                        let mut start = 4;
                        if rex != 0x3f {
                            start -= 1;
                            raw[start] = rex;
                        }
                        for b in prefix.to_le_bytes() {
                            if b != 0 {
                                start -= 1;
                                raw[start] = b;
                            }
                        }
                        check(&raw[start..]);
                        raw[start - 1] = 0x67;
                        check(&raw[start - 1..]);
                    }
                }
            }
        }
        let expected = if mode == 64 {
            ([132192, 10608, 31280], 50)
        } else {
            ([8096, 624, 1520], 27)
        };
        assert_eq!((counts, codes.len()), expected);
    }
}
