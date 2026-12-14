//! A64 pointer authentication. These are static instruction words.
#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::{
    pauth::{self, Form, info},
    *,
};
use varcha_core::{
    Error, Flow, Instruction, Memory,
    Operand::{Mem, Reg, Target as To},
    Profile, State,
};

const BASE: Profile = A64.with_options(PAUTH);
const FULL: Profile = A64.with_options(PAUTH_LR);
const X15: u32 = 1 << 15;
const X16: u32 = 1 << 16;
const X17: u32 = 1 << 17;
const LR: u32 = 1 << 30;
const STACK: u32 = 1 << 31;

fn sample(p: Profile, raw: &[u8; 4], ip: u64) -> Instruction<'_> {
    let (i, s) = decode(p, raw, ip, State::default(), true).unwrap();
    assert_eq!(s, State::default());
    assert_eq!(i.advance, 4);
    let form = Form::of(&i).unwrap();
    assert_eq!(form.mnemonic(), i.mnemonic);
    assert_eq!(form.arity(), i.operands().len());
    assert_eq!(form.code(), i.code);
    assert_eq!(
        i.available,
        p.options & PAUTH_LR != 0 || p.options & form.options() != 0
    );
    #[cfg(feature = "encode")]
    {
        let mut out = [0x55; 4];
        if i.available {
            assert_eq!(encode(&i, ip, &mut out), Ok(4));
            assert_eq!(&out, raw);
        } else {
            assert_eq!(encode(&i, ip, &mut out), Err(Error::Profile));
            assert_eq!(out, [0x55; 4]);
        }
    }
    i
}

#[test]
fn profiles_and_catalog() {
    assert_eq!(check_profile(A32.with_options(PAUTH)), Err(Error::Profile));
    assert_eq!(
        check_profile(THUMB.with_options(PAUTH_LR)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(A64.with_options(PAUTH_LR | NO_FP | NO_ASIMD)),
        Ok(())
    );
    let mut keys = std::collections::BTreeSet::new();
    let mut totals = [0; 2];
    for f in pauth::forms() {
        assert!(keys.insert(f.code()));
        assert_eq!(Form::from_code(f.code()), Some(f));
        assert_eq!(
            Form::named(&f.mnemonic().to_ascii_uppercase(), f.writeback()),
            Some(f)
        );
        totals[usize::from(f.options() == PAUTH_LR)] += 1;
        let w = f.code() | if f.is_load() { 1 << 5 } else { 0 };
        for p in [A64, BASE, FULL, A64.with_options(PAUTH | PAUTH_LR)] {
            let b = w.to_le_bytes();
            let i = sample(p, &b, 0);
            assert_eq!(Form::of(&i), Some(f));
            assert_eq!(info(&i).unwrap().options, f.options());
            #[cfg(feature = "asm")]
            {
                let j = f.assemble(p, 0, i.operands());
                if !i.available {
                    assert_eq!(j, Err(Error::Profile));
                    continue;
                }
                let j = j.unwrap();
                assert!(j.bytes.is_empty());
                assert_eq!(
                    (j.code, j.modifiers, j.effects, j.flow),
                    (i.code, i.modifiers, i.effects, i.flow)
                );
                assert_eq!(info(&i), info(&j));
                let k = f.example().unwrap();
                assert_eq!(Form::of(&k), Some(f));
                assert!(k.available);
            }
        }
    }
    assert_eq!(totals, [35, 16]);
    assert!(Form::named("pacia", true).is_none());
    assert!(Form::from_code(0xdac1_0020).is_none());
    assert!(Form::from_code(0xf820_0420).is_none());
}

#[test]
fn data_and_control_accesses() {
    // Mandatory reads and writes. PACM-dependent additions are checked separately.
    for (w, name, flow, r, writes, reads, changed) in [
        (0xdac1_03e4u32, "pacia", Flow::Next, 3, 1, 16 | STACK, 16),
        (0xdac1_1ca7, "autdb", Flow::Next, 3, 1, 128 | 32, 128),
        (0xdac1_33ff, "autiza", Flow::Next, 1, 1, 0, 0),
        (0xdac1_47ea, "xpacd", Flow::Next, 1, 1, 1 << 10, 1 << 10),
        (0x9adf_3022, "pacga", Flow::Next, 6, 1, STACK | 2, 4),
        (0xd61f_083f, "braaz", Flow::Indirect, 1, 0, 2, 0),
        (0xd73f_0c3f, "blrab", Flow::Call, 3, 0, 2 | STACK, LR),
        (0xd63f_0fff, "blrabz", Flow::Call, 1, 0, 0, LR),
        (0xd65f_0bff, "retaa", Flow::Return, 0, 0, LR | STACK, 0),
        (
            0xd65f_0be0,
            "retaasppcr",
            Flow::Return,
            1,
            0,
            LR | STACK | 1,
            0,
        ),
        (0xd69f_0fff, "eretab", Flow::Return, 0, 0, STACK, 0),
        (0xdac1_83fe, "pacnbiasppc", Flow::Next, 0, 0, LR | STACK, LR),
        (0xdac1_a7fe, "pacibsppc", Flow::Next, 0, 0, LR | STACK, LR),
        (
            0xdac1_8bfe,
            "pacia171615",
            Flow::Next,
            0,
            0,
            X17 | X16 | X15,
            X17,
        ),
        (
            0xdac1_bffe,
            "autib171615",
            Flow::Next,
            0,
            0,
            X17 | X16 | X15,
            X17,
        ),
        (
            0xdac1_901e,
            "autiasppcr",
            Flow::Next,
            1,
            0,
            LR | STACK | 1,
            LR,
        ),
        (0xdac1_97fe, "autibsppcr", Flow::Next, 1, 0, LR | STACK, LR),
    ] {
        let b = w.to_le_bytes();
        let i = sample(FULL, &b, 16);
        let e = info(&i).unwrap();
        assert_eq!((i.mnemonic, i.flow), (name, flow));
        assert_eq!((i.effects.reads, i.effects.writes), (r, writes));
        assert_eq!((e.gpr_read, e.gpr_written), (reads, changed), "{name}");
        assert_eq!(i.modifiers & LINK != 0, flow == Flow::Call);
        assert_eq!(e.pc_read, name.ends_with("sppc"));
        assert_eq!(e.exception_return, name == "eretab");
        assert_eq!(i.effects.written, if e.exception_return { NZCV } else { 0 });
        assert_eq!(e.gpr_read_if_pacm, if name == "retaa" { X16 } else { 0 });
        assert_eq!(i.effects.read, 0);
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut [0; 4]), Ok(4));
    }
}

#[test]
fn aliases_and_implicit_registers() {
    let mut names = Vec::new();
    for h in pauth::hints() {
        let imm = h.immediate();
        let b = (0xd503_201fu32 | (u32::from(imm) << 5)).to_le_bytes();
        names.push(h.spelling().unwrap().0);
        for p in [A64, BASE, FULL] {
            let (i, _) = decode(p, &b, 0, State::default(), true).unwrap();
            assert!(i.available);
            assert_eq!(system::Hint::of(&i), Some(h));
            assert!(Form::of(&i).is_none());
            let e = info(&i).unwrap();
            let inactive = p == A64 || p == BASE && imm == 39;
            assert_eq!(e.inactive_hint, inactive);
            let triple = matches!(imm, 8 | 10 | 12 | 14);
            let sp = matches!(imm, 25 | 27 | 29 | 31);
            let out = if inactive || imm == 39 {
                0
            } else if triple {
                X17
            } else {
                LR
            };
            let read = if inactive {
                0
            } else if triple {
                X16 | X17
            } else if sp {
                LR | STACK
            } else {
                out
            };
            assert_eq!((e.gpr_read, e.gpr_written), (read, out));
            assert_eq!(
                e.gpr_read_if_pacm,
                match (p == FULL, imm) {
                    (true, 8 | 10 | 12 | 14) => X15,
                    (true, 29 | 31) => X16,
                    _ => 0,
                }
            );
            assert_eq!(e.pc_read_if_pacm, p == FULL && matches!(imm, 25 | 27));
            assert_eq!(e.pacm_written, p == FULL && imm == 39);
            #[cfg(feature = "format")]
            {
                let mut s = String::new();
                format(&i, Default::default(), &mut s).unwrap();
                assert_eq!(s, h.spelling().unwrap().0);
            }
            #[cfg(feature = "asm")]
            {
                let j = h.assemble(p, 0).unwrap();
                assert_eq!(info(&j), Some(e));
                let mut bytes = [0; 4];
                encode(&j, 0, &mut bytes).unwrap();
                assert_eq!(bytes, b);
            }
        }
    }
    assert_eq!(names.len(), 14);
    let b = 0xd503_201fu32.to_le_bytes();
    assert!(info(&decode(FULL, &b, 0, State::default(), true).unwrap().0).is_none());
}

#[test]
fn register_boundaries_and_reserved_selectors() {
    for n in 0u32..32 {
        for sel in 8..=15 {
            let b = (0xdac1_0001 | sel << 10 | n << 5).to_le_bytes();
            if n == 31 {
                sample(FULL, &b, 0);
            } else {
                assert_eq!(
                    decode(FULL, &b, 0, State::default(), true),
                    Err(Error::Invalid)
                );
            }
        }
        let b = (0xd65f_0be0 | n).to_le_bytes();
        let i = sample(BASE, &b, 0);
        if n == 31 {
            assert_eq!(i.mnemonic, "retaa");
            assert!(i.available);
            assert!(i.operands().is_empty());
        } else {
            assert_eq!(i.mnemonic, "retaasppcr");
            assert!(!i.available);
            assert_eq!(i.operands(), &[Reg(32 + n as u16)]);
        }
    }
    for w in [
        0xdac1_4000u32,
        0xdac1_4800,
        0xdac1_83ff,
        0xdac1_8bff,
        0xdac1_a3e0,
        0xdac1_903f,
        0xd61f_0800,
        0xd65f_0800,
        0xd69f_0bfe,
        0xf380_0000,
        0x5520_0000,
    ] {
        assert!(
            decode(FULL, &w.to_le_bytes(), 0, State::default(), true).is_err(),
            "{w:08x}"
        );
    }
    for w in [
        0xd61f_0000u32,
        0xd63f_0000,
        0xd65f_03c0,
        0xd69f_03e0,
        0xdac0_0001,
        0xf840_8420,
        0x5400_0000,
    ] {
        let b = w.to_le_bytes();
        let (i, _) = decode(FULL, &b, 0, State::default(), true).unwrap();
        assert_eq!(info(&i), None);
    }
}

#[test]
fn scaled_signed_load_offsets() {
    for top in [0xf820_0400u32, 0xf8a0_0400] {
        for wb in [false, true] {
            for scaled in -512i32..=511 {
                let s = scaled as u32;
                let b = (top
                    | u32::from(wb) << 11
                    | (s & 511) << 12
                    | u32::from(scaled < 0) << 22
                    | (31 << 5)
                    | 4)
                .to_le_bytes();
                let i = sample(BASE, &b, 0);
                assert_eq!(
                    i.operands(),
                    &[
                        Reg(36),
                        Mem(Memory {
                            base: SP,
                            width: 64,
                            displacement: i64::from(scaled) * 8,
                            ..Default::default()
                        })
                    ]
                );
                assert_eq!(i.modifiers & WRITEBACK != 0, wb);
                assert_eq!((i.effects.reads, i.effects.writes), (2, 1));
                let m = load::effects(&i).unwrap();
                assert_eq!(m.read_bytes, 8);
                assert_eq!(m.gpr_read, STACK);
                assert_eq!(m.gpr_written, 16 | if wb { STACK } else { 0 });
                let e = info(&i).unwrap();
                assert_eq!(
                    (e.read_bytes, e.gpr_read, e.gpr_written),
                    (8, m.gpr_read, m.gpr_written)
                );
            }
        }
    }
    for n in 0..=31u32 {
        let b = (0xf820_0c00 | n << 5 | n).to_le_bytes();
        if n == 31 {
            sample(BASE, &b, 0);
        } else {
            let (i, _) = decode(BASE, &b, 0, State::default(), true).unwrap();
            assert!(!i.available);
            assert!(load::effects(&i).unwrap().constrained);
        }
    }
}

#[test]
fn backward_label_and_wrap() {
    for top in [0x5500_001fu32, 0x5520_001f, 0xf380_001f, 0xf3a0_001f] {
        let returning = top >> 24 == 0x55;
        for imm in [0u32, 1, 9, 32767, 32768, 65535] {
            let b = (top | imm << 5).to_le_bytes();
            for ip in [0u64, 4, 0x40000, u64::MAX - 3] {
                let i = sample(FULL, &b, ip);
                let address = ip.wrapping_sub(u64::from(imm) * 4);
                assert_eq!(i.operands(), &[To(address)]);
                #[cfg(feature = "format")]
                {
                    // The low selector bits of AUTIASPPC also match an
                    // overly broad EXTR-to-ROR alias test.
                    let mut text = String::new();
                    format(&i, Default::default(), &mut text).unwrap();
                    assert_eq!(text, format!("{} 0x{address:x}", i.mnemonic));
                }
                assert_eq!(i.flow, if returning { Flow::Return } else { Flow::Next });
                let e = info(&i).unwrap();
                assert!(e.pc_read);
                assert_eq!(e.gpr_read, LR | STACK);
                assert_eq!(e.gpr_written, if returning { 0 } else { LR });
                #[cfg(feature = "encode")]
                {
                    for d in [0, 4, 262140, 262144, u64::MAX - 3] {
                        let dest = address.wrapping_add(d);
                        let mut out = [0x55; 4];
                        let result = encode(&i, dest, &mut out);
                        if d > 262140 {
                            assert_eq!(result, Err(Error::Range));
                            assert_eq!(out, [0x55; 4]);
                        } else {
                            assert_eq!(result, Ok(4));
                            let j = sample(FULL, &out, dest);
                            assert_eq!(j.operands(), i.operands());
                        }
                    }
                    assert_eq!(
                        encode(&i, ip.wrapping_add(2), &mut []),
                        Err(Error::Alignment)
                    );
                }
            }
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn typed_validation_and_edits() {
    let f = |name| Form::named(name, false).unwrap();
    for (name, args) in [
        ("pacia", vec![Reg(SP), Reg(32)]),
        ("pacia", vec![Reg(32), Reg(XZR)]),
        ("autiza", vec![Reg(1)]),
        ("autiasppcr", vec![Reg(SP)]),
        ("retaasppcr", vec![Reg(XZR)]),
        ("braaz", vec![Reg(SP)]),
        ("brab", vec![Reg(32), Reg(XZR)]),
        ("pacga", vec![Reg(32), Reg(1), Reg(SP)]),
        ("pacga", vec![Reg(32), Reg(33), Reg(XZR)]),
        ("retaa", vec![Reg(62)]),
    ] {
        assert_eq!(
            f(name).assemble(FULL, 0, &args),
            Err(Error::Operand),
            "{name}"
        );
    }
    assert_eq!(f("paciasppc").assemble(BASE, 0, &[]), Err(Error::Profile));
    assert_eq!(
        f("autiasppc").assemble(FULL, 16, &[To(1)]),
        Err(Error::Alignment)
    );
    assert_eq!(
        f("autiasppc").assemble(FULL, 16, &[To(20)]),
        Err(Error::Range)
    );
    let mut i = f("autiasppcr").assemble(FULL, 16, &[Reg(32)]).unwrap();
    i.operands[0] = Reg(XZR);
    let mut bytes = [0; 4];
    encode(&i, 0, &mut bytes).unwrap();
    assert_eq!(bytes, 0xdac1_93feu32.to_le_bytes());
    let load = Form::named("ldrab", true).unwrap();
    let mem = Memory {
        width: 64,
        base: SP,
        displacement: -4096,
        ..Default::default()
    };
    let mut i = load.assemble(BASE, 8, &[Reg(XZR), Mem(mem)]).unwrap();
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Capacity(4)));
    for (m, err) in [
        (Memory { base: XZR, ..mem }, Error::Operand),
        (Memory { width: 32, ..mem }, Error::Operand),
        (Memory { index: 34, ..mem }, Error::Operand),
        (
            Memory {
                target: Some(0),
                ..mem
            },
            Error::Operand,
        ),
        (
            Memory {
                displacement: 1,
                ..mem
            },
            Error::Alignment,
        ),
        (
            Memory {
                displacement: -4104,
                ..mem
            },
            Error::Range,
        ),
        (
            Memory {
                displacement: 4096,
                ..mem
            },
            Error::Range,
        ),
    ] {
        i.operands[1] = Mem(m);
        assert_eq!(encode(&i, 8, &mut []), Err(err));
    }
    let mut i = f("retabsppcr").assemble(FULL, 16, &[Reg(62)]).unwrap();
    i.operands[0] = Reg(XZR);
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Operand));
}
