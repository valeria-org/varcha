//! DDI0568A.b Part D, B1.1 and the banked-register pseudocode on pp.270,272.
use varcha_arm::{control32::Op, r_profile::*, *};
use varcha_core::{Error, Instruction, Operand::Imm, Profile, State};

fn raw(p: Profile, w: u32) -> [u8; 4] {
    if p.options & BIG_ENDIAN != 0 {
        w.to_be_bytes()
    } else if p.mode == 16 {
        w.rotate_left(16).to_le_bytes()
    } else {
        w.to_le_bytes()
    }
}
fn profiles() -> [(Profile, &'static str); 4] {
    [
        (A32_R, "armv8r"),
        (A32_R.with_options(BIG_ENDIAN), "armebv8r"),
        (THUMB_R, "thumbv8r"),
        (THUMB_R.with_options(BIG_ENDIAN), "thumbebv8r"),
    ]
}
fn word(p: Profile, a32: u32, t32: u32) -> u32 {
    if p.mode == 32 { a32 } else { t32 }
}
fn read(p: Profile, bytes: &[u8], available: bool) -> Instruction<'_> {
    let (i, _) = decode(p, bytes, 0, State::default(), true)
        .unwrap_or_else(|e| panic!("{p:?} {bytes:02x?}: {e:?}"));
    assert_eq!(i.available, available, "{p:?} {i:?}");
    assert_eq!(i.bytes, bytes);
    #[cfg(feature = "encode")]
    {
        let mut out = [0x55; 4];
        if available {
            let n = encode(&i, 0, &mut out).unwrap_or_else(|e| panic!("{i:?}: {e:?}"));
            assert_eq!(bytes, &out[..n]);
        } else {
            assert!(encode(&i, 0, &mut out).is_err(), "{i:?}");
            assert_eq!(out, [0x55; 4]);
        }
    }
    i
}

#[cfg(feature = "format")]
fn text(i: &Instruction<'_>, no_aliases: bool) -> String {
    use varcha_core::printing::{Options, Printer};
    let mut s = String::new();
    let opts = Options {
        no_aliases,
        ..Default::default()
    };
    render(i, &mut Printer::new(&mut s, opts, None, None)).unwrap();
    s
}

#[test]
fn revision_and_combinations() {
    for profile in [
        A64.with_extensions_hi(R_PROFILE),
        THUMB_R.with_options(M_PROFILE),
        THUMB_R.with_options(M_PROFILE | MVE),
        A32.with_extensions_hi(R_SP_ONLY),
        THUMB_R.with_extensions_hi(R_PROFILE | status::SECURITY),
        A32.with_extensions_hi(R_SP_ONLY | R_PROFILE)
            .with_options(NO_FP),
        THUMB
            .with_extensions_hi(R_SP_ONLY | R_PROFILE)
            .with_options(AES),
    ] {
        assert_eq!(check_profile(profile), Err(Error::Profile));
    }
    for p in [A32_R, THUMB_R] {
        for late in [RDM, DOTPROD, FHM, I8MM, FP16, JSCVT, BF16, FCMA] {
            assert_eq!(check_profile(p.with_options(late)), Err(Error::Profile));
        }
        for options in [
            0,
            NO_FP,
            NO_ASIMD,
            NO_FP | NO_ASIMD,
            BIG_ENDIAN | CRYPTO | CRC32,
        ] {
            check_profile(p.with_options(options)).unwrap();
        }
        let bytes = raw(p, word(p, 0xf57ff04c, 0xf3bf8f4c));
        assert_eq!(
            decode(p, &bytes[..3], 0, State::default(), true).unwrap_err(),
            Error::Truncated
        );
        assert_eq!(
            decode(p, &bytes[..3], 0, State::default(), false).unwrap_err(),
            Error::NeedMore(1)
        );
        assert!(Op::named(p.with_extensions_hi(0), "dfb", 0).is_none());
        let ordinary = read(p.with_extensions_hi(0), &bytes, true);
        assert_eq!(barrier(&ordinary, 2, 0, true), Err(Error::Profile));
        #[cfg(feature = "format")]
        assert_eq!(text(&ordinary, false), "dsb #12");
    }
}

#[test]
fn every_dmb_dsb_option_and_execution_context() {
    use Access::*;
    use Domain::*;
    for (p, _) in profiles() {
        for n in 0..32_u32 {
            let bytes = raw(p, word(p, 0xf57ff040, 0xf3bf8f40) + n);
            let i = read(p, &bytes, true);
            let selector = (n & 15) as u8;
            let name = if n < 16 { "dsb" } else { "dmb" };
            assert_eq!(i.mnemonic, name);
            assert_eq!(i.operands(), [Imm(selector.into())]);
            assert_eq!(Op::of(&i), Op::named(p, name, 1));
            #[cfg(feature = "format")]
            {
                let explicit = format!("{name} #{selector}");
                assert_eq!(text(&i, true), explicit);
                if n == 12 {
                    assert_eq!(text(&i, false), "dfb");
                } else if n & 3 == 0 {
                    assert_eq!(text(&i, false), explicit);
                }
            }
            #[cfg(feature = "asm")]
            {
                let j = control32::assemble(
                    p,
                    4,
                    Condition32::Al,
                    State::default(),
                    Op::of(&i).unwrap(),
                    i.operands(),
                )
                .unwrap();
                assert_eq!((j.code, j.operands()), (i.code, i.operands()));
                let mut out = [0; 4];
                assert_eq!(encode(&j, 8, &mut out), Ok(4));
                assert_eq!(out, bytes);
            }
            for el in 0..=2 {
                for bsu in 0..=3 {
                    for implemented in [false, true] {
                        let b = barrier(&i, el, bsu, implemented).unwrap();
                        let kind = if n == 12 {
                            Kind::Dfb
                        } else if n < 16 {
                            Kind::Dsb
                        } else {
                            Kind::Dmb
                        };
                        assert_eq!((b.kind, b.option), (kind, selector));
                        assert_eq!(b.reserved, matches!(n, 0 | 4 | 8 | 16 | 20 | 24 | 28));
                        assert_eq!(b.optional, matches!(selector,1..=3|5..=7|9..=11|13..=14));
                        let domain = if !implemented {
                            FullSystem
                        } else {
                            match selector {
                                1..=3 => OuterShareable,
                                5..=7 => NonShareable,
                                9..=11 => InnerShareable,
                                _ => FullSystem,
                            }
                        };
                        let min = if el == 2 { 0 } else { bsu };
                        assert_eq!(b.domain as u8, min.max(domain as u8));
                        let access = match (implemented, selector) {
                            (true, 1 | 5 | 9 | 13) => Reads,
                            (true, 2 | 6 | 10 | 14) => Writes,
                            _ => All,
                        };
                        assert_eq!(b.access, access);
                        assert_eq!(
                            b.scope,
                            match (el, n) {
                                (2, 12) => Scope::All,
                                (2, _) => Scope::El2,
                                _ => Scope::SameVmid,
                            }
                        );
                    }
                }
            }
            assert_eq!(barrier(&i, 3, 0, true), Err(Error::Range));
            assert_eq!(barrier(&i, 1, 4, true), Err(Error::Range));
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn dfb_alias_edit_and_predication() {
    for (p, _) in profiles() {
        let op = Op::named(p, "DFB", 0).unwrap();
        let code = word(p, 0xf57ff04c, 0xf3bf8f4c);
        assert_eq!(op.code(p), Some(code));
        assert_eq!(op.allows_predicate(), p.mode == 16);
        assert_eq!(Op::from_code(p, code), Some(op));
        let state = if p.mode == 16 {
            State { a: 8, b: 0 }
        } else {
            State::default()
        };
        let mut i = control32::assemble(p, 0, Condition32::Al, state, op, &[]).unwrap();
        let mut out = [0; 4];
        assert_eq!(encode(&i, 0, &mut out), Ok(4));
        assert_eq!(out, raw(p, code));
        let (j, after) = decode(p, &out, 0, state, true).unwrap();
        assert_eq!(after, State::default());
        assert_eq!(
            (j.code, j.modifiers, j.operands()),
            (i.code, i.modifiers, i.operands())
        );
        #[cfg(feature = "format")]
        assert_eq!(text(&j, false), if p.mode == 16 { "dfbeq" } else { "dfb" });
        if p.mode == 16 {
            assert_eq!(check_move(&j), Err(Error::Context));
            assert_ne!(i.effects.read, 0);
        }
        i.operands[0] = Imm(4);
        assert_eq!(encode(&i, 0, &mut out), Ok(4));
        assert_eq!(out, raw(p, code - 8));
        i.operands[0] = Imm(16);
        assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
        assert_eq!(barrier(&i, 2, 0, true), Err(Error::Operand));
        assert!(control32::assemble(p, 0, Condition32::Eq, State::default(), op, &[]).is_err());
    }
}

#[test]
fn unimplemented_operations_keep_fields_and_raw_bytes() {
    for (p, _) in profiles() {
        for (arm, thumb, name) in [
            (0xe1600079, 0xf7f98000, "smc"),
            (0xf57ff070, 0xf3bf8f70, "sb"),
            (0xf1100200, 0xb618, "setpan"),
            (0xf1020016, 0xf3af8116, "cps"),
            (0xf96d0516, 0xe82dc016, "srsdb"),
            (0, 0xf78f8003, "dcps3"),
        ] {
            let code = word(p, arm, thumb);
            if code == 0 {
                continue;
            }
            let b = raw(p, code);
            let data = if code > 65535 { &b[..] } else { &b[2..] };
            let i = read(p, data, false);
            assert_eq!(i.mnemonic, name);
            if name == "smc" {
                assert_eq!(i.operands(), [Imm(9)])
            }
            if let Some(op) = Op::of(&i) {
                assert_eq!(op.available(p), name == "cps");
                #[cfg(feature = "asm")]
                assert_eq!(
                    control32::assemble(p, 0, Condition32::Al, State::default(), op, i.operands())
                        .unwrap_err(),
                    Error::Profile
                );
            }
            read(p.with_extensions_hi(0), data, true);
        }
        for (arm, thumb) in [
            (0xe1400072, 0xf7e08002),
            (0xe160006e, 0xf3de8f00),
            (0xf1020013, 0xf3af8113),
            (0xf96d0513, 0xe82dc013),
        ] {
            read(p, &raw(p, word(p, arm, thumb)), true);
        }
        for selector in [16, 18, 20, 22] {
            let bytes = raw(p, word(p, 0xe320f000, 0xf3af8000) | selector);
            let hint = read(p, &bytes, true);
            assert!(Op::of(&hint).unwrap().no_effect(p));
            assert_eq!(hint.operands(), [Imm(selector.into())]);
        }
    }
}

#[test]
fn el2_without_monitor_mode() {
    use status::{Action, Register};
    for (p, _) in profiles() {
        for (arm, thumb, n) in [
            (0xe10c3300, 0xf3ec8330, 28),
            (0xe10d3300, 0xf3ed8330, 29),
            (0xe10e3300, 0xf3ee8330, 30),
            (0xe10f3300, 0xf3ef8330, 31),
            (0xe14c3300, 0xf3fc8330, 60),
            (0xe14e3300, 0xf3fe8330, 62),
        ] {
            let op = status::Op::new(Action::Read, Register::Banked(n), 0).unwrap();
            let bytes = raw(p, word(p, arm, thumb));
            let i = read(p, &bytes, n == 30);
            assert_eq!(status::Op::of(&i), Some(op));
            for action in [Action::Read, Action::Write] {
                let op = status::Op::new(action, Register::Banked(n), 0).unwrap();
                assert_eq!(op.available(p), n == 30);
                assert!(op.available(p.with_extensions_hi(0)));
            }
        }
    }
}

// LLVM 21 armv8r -mattr=+crc,+crypto.
#[test]
fn optional_crc_and_crypto_keep_raw_fields() {
    for (p, _) in profiles() {
        for (arm, thumb, feature) in [
            (0xe108404c, 0xfac8f48c, CRC32),
            (0xf3b0230c, 0xffb0230c, AES),
            (0xf3ba63ce, 0xffba63ce, SHA2),
        ] {
            let bytes = raw(p, word(p, arm, thumb));
            let i = read(p, &bytes, false);
            let enabled = p.with_options(p.options | feature);
            let j = read(enabled, &bytes, true);
            assert_eq!(
                (i.code, i.operands(), i.effects),
                (j.code, j.operands(), j.effects)
            );
            let op = crypto::operation(&i).unwrap();
            assert_eq!(op.feature(), feature);
            #[cfg(feature = "asm")]
            {
                assert_eq!(
                    crypto::assemble(p, 0, op, i.operands()).unwrap_err(),
                    Error::Profile
                );
                assert_eq!(
                    crypto::assemble(enabled, 0, op, j.operands()).unwrap().code,
                    j.code
                );
            }
        }
    }
}

// Independently assembled with LLVM 21 armv8r and -mcpu=cortex-r52.
const FP: &[(u32, u32, &str, bool)] = &[
    (0xee321a03, 0xee321a03, "vadd.f32 s2, s4, s6", true),
    (0xee7ffa6e, 0xee7ffa6e, "vsub.f32 s31, s30, s29", true),
    (0xeef30a61, 0xeef30a61, "vcvtb.f16.f32 s1, s3", true),
    (0xee310b02, 0xee310b02, "vadd.f64 d0, d1, d2", false),
    (0xec443b1f, 0xec443b1f, "vmov d15, r3, r4", true),
    (0xec443b30, 0xec443b30, "vmov d16, r3, r4", false),
    (0xee214b10, 0xee214b10, "vmov.32 d1[1], r4", true),
    (0xee014b70, 0xee014b70, "vmov.16 d1[1], r4", false),
    (0xecb1eb04, 0xecb1eb04, "vldmia r1!, {d14-d15}", true),
    (0xecb1fb04, 0xecb1fb04, "vldmia r1!, {d15-d16}", false),
    (0xed91fb03, 0xed91fb03, "vldr d15, [r1, #12]", true),
    (0xedd10b03, 0xedd10b03, "vldr d16, [r1, #12]", false),
    (0xf22a684e, 0xef2a684e, "vadd.i32 q3, q5, q7", false),
    (0xf423070f, 0xf923070f, "vld1.8 {d0}, [r3]", false),
];
#[test]
fn single_only_is_a_d16_transfer_bank() {
    for (p, _) in profiles() {
        for &(arm, thumb, _, valid) in FP {
            let bytes = raw(p, word(p, arm, thumb));
            read(p, &bytes, true);
            read(p.with_options(p.options | NO_FP), &bytes, false);
            let sp = p.with_extensions_hi(R_PROFILE | R_SP_ONLY);
            let _i = read(sp, &bytes, valid);
            #[cfg(feature = "asm")]
            if let Some(f) = vfp::Op::of(&_i) {
                assert_eq!(
                    vfp::assemble(sp, 0, Condition32::Al, f, _i.operands()).is_ok(),
                    valid
                );
            }
        }
    }
}

// Independent vectors include Thumb EB instruction halfwords and A32 EB words.
#[cfg(feature = "format")]
#[allow(dead_code)]
#[path = "common/arm_mc.rs"]
mod arm_mc;

#[cfg(feature = "format")]
#[test]
#[ignore = "uses llvm-mc for armv8r and cortex-r52"]
fn llvm_r_profile() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let mut total = 0;
    for (p, triple) in profiles() {
        let mut source = String::from(".syntax unified\n");
        let mut expected = Vec::new();
        for n in 0..32_u32 {
            let bytes = raw(p, word(p, 0xf57ff040, 0xf3bf8f40) + n);
            let i = read(p, &bytes, true);
            for explicit in [false, true] {
                source.push_str(&text(&i, explicit));
                source.push('\n');
                expected.push(bytes.to_vec());
            }
        }
        if p.mode == 16 {
            source.push_str("it eq\ndfbeq\n");
            expected.push(if p.options & BIG_ENDIAN != 0 {
                vec![0xbf, 8]
            } else {
                vec![8, 0xbf]
            });
            expected.push(raw(p, 0xf3bf8f4c).to_vec());
        }
        for (a, t, line) in [
            (0xe1400072, 0xf7e08002, "hvc #2"),
            (0xe160006e, 0xf3de8f00, "eret"),
            (0xe10e3300, 0xf3ee8330, "mrs r3, elr_hyp"),
            (0xf1020013, 0xf3af8113, "cps #19"),
            (0xf96d0513, 0xe82dc013, "srsdb sp!, #19"),
        ] {
            source.push_str(line);
            source.push('\n');
            expected.push(raw(p, word(p, a, t)).to_vec());
        }
        for full in [false, true] {
            if full {
                source.push_str(".cpu cortex-r52\n");
            }
            for &(a, t, line, sp) in FP {
                if full || sp {
                    source.push_str(line);
                    source.push('\n');
                    expected.push(raw(p, word(p, a, t)).to_vec());
                }
            }
        }
        let output = arm_mc::llvm(source.clone(), triple, "--show-encoding");
        let mut rows = output
            .lines()
            .filter_map(|line| line.split_once("encoding: ["))
            .map(|(_, tail)| tail.split_once(']').unwrap().0);
        for (bytes, line) in expected
            .iter()
            .zip(source.lines().filter(|s| !s.starts_with('.')))
        {
            let list = bytes
                .iter()
                .map(|b| format!("0x{b:02x}"))
                .collect::<Vec<_>>()
                .join(",");
            assert_eq!(rows.next(), Some(list.as_str()), "{triple} {line}");
            total += 1;
        }
        assert!(rows.next().is_none());

        // LLVM's generic R target matches the SP-only subset for these rows.
        let mut child = Command::new("llvm-mc")
            .args(["--triple", triple, "--show-encoding"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b".syntax unified\nsmc #9\nvadd.f64 d0, d1, d2\nvmov d16, r3, r4\n")
            .unwrap();
        let err = child.wait_with_output().unwrap();
        assert!(!err.status.success());
        let diagnostic = String::from_utf8_lossy(&err.stderr);
        for line in ["smc #9", "vadd.f64 d0, d1, d2", "vmov d16, r3, r4"] {
            assert!(diagnostic.contains(line), "{triple} {diagnostic}");
        }
    }
    assert_eq!(total, 364);
}
