//! Thumb immediate classes, carry, PC alignment, IT and operand restrictions.
use varcha_arm::{
    thumb_imm::{FORMS, Op, Op::*},
    *,
};
#[cfg(feature = "asm")]
use varcha_core::Operand::Target;
use varcha_core::{
    Error,
    Operand::{Imm, Reg},
    State,
};

fn bytes(w: u32, big: bool) -> [u8; 4] {
    if big {
        w.to_be_bytes()
    } else {
        w.rotate_left(16).to_le_bytes()
    }
}
fn read(p: varcha_core::Profile, raw: &[u8]) -> varcha_core::Result<varcha_core::Instruction<'_>> {
    decode(p, raw, 0x1002, State::default(), true).map(|p| p.0)
}
fn spread(bits: u32) -> u32 {
    (bits & 255) | ((bits >> 8 & 7) << 12) | ((bits >> 11 & 1) << 26)
}

#[test]
fn every_modified_immediate_and_carry() {
    for bits in 0..4096 {
        let w = 0xf05f_0200 | spread(bits);
        let b = bits as u8;
        let v = match bits {
            0..=255 => u32::from(b),
            256..=511 => u32::from_be_bytes([0, b, 0, b]),
            512..=767 => u32::from_be_bytes([b, 0, b, 0]),
            768..=1023 => u32::from_be_bytes([b; 4]),
            _ => u32::from(b | 128) << (32 - bits / 128),
        };
        let raw = bytes(w, false);
        let i = read(THUMB, &raw).unwrap();
        assert_eq!(i.operands(), [Reg(2), Imm(v.into())]);
        assert_eq!(Op::of(&i), Some(Movs));
        let fx = i.effects;
        assert_eq!(
            (fx.read, fx.written, fx.reads, fx.writes),
            (0, NF | ZF, 0, 1)
        );
        assert_eq!(fx.set, if bits >= 1024 && v >> 31 != 0 { CF } else { 0 });
        assert_eq!(
            fx.cleared,
            if bits >= 1024 && v >> 31 == 0 { CF } else { 0 }
        );
        assert_eq!(
            read(THUMB.with_options(M_PROFILE), &raw).is_err(),
            matches!(bits, 256 | 512 | 768)
        );
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 4];
            encode(&i, i.ip, &mut out).unwrap();
            assert_eq!(out, raw);
        }
        #[cfg(feature = "asm")]
        {
            let j = thumb_imm::assemble(THUMB, i.ip, State::default(), Movs, i.operands()).unwrap();
            assert!(j.bytes.is_empty());
            assert_eq!(i.effects, j.effects);
            let mut out = [0; 4];
            encode(&j, j.ip, &mut out).unwrap();
            assert_eq!(
                out,
                if v == 0 {
                    bytes(0xf05f_0200, false)
                } else {
                    raw
                }
            );
        }
    }
}

#[test]
fn all_form_keys_with_it_and_both_byte_orders() {
    for (op, name) in FORMS {
        let unary = matches!(op, Mov | Movs | Mvn | Mvns | Movw | Movt | Adr);
        let test = matches!(op, Teq | Tst | Cmn | Cmp);
        let regs = if test {
            0x30000
        } else if unary {
            0x500
        } else {
            0x30500
        };
        for big in [false, true] {
            let p = THUMB.with_options(if big { BIG_ENDIAN } else { 0 });
            let word = op.code() | regs | spread(0xacf);
            let raw = bytes(word, big);
            let state = State { a: 0x08, b: 0 };
            let (i, next) = decode(p, &raw, 0x1002, state, true).unwrap();
            assert_eq!(next, State::default());
            assert_eq!(condition(&i), Some(0));
            assert_eq!(Op::of(&i), Some(op));
            assert_eq!(i.mnemonic, name);
            let carry = matches!(op, Adc | Adcs | Sbc | Sbcs);
            assert_eq!(i.effects.read, if carry { CF | ZF } else { ZF });
            let arith = matches!(op, Adds | Subs | Adcs | Sbcs | Rsbs | Cmn | Cmp);
            let logic = matches!(
                op,
                Ands | Bics | Orrs | Orns | Movs | Mvns | Eors | Teq | Tst
            );
            assert_eq!(
                i.effects.written,
                if arith {
                    NZCV
                } else if logic {
                    NF | ZF
                } else {
                    0
                }
            );
            assert_eq!(i.effects.cleared, if logic { CF } else { 0 });
            assert_eq!(
                i.effects.reads,
                if test || op == Movt {
                    1
                } else if unary {
                    0
                } else {
                    2
                }
            );
            assert_eq!(i.effects.writes, u8::from(!test));
            for len in 0..4 {
                assert!(matches!(
                    decode(p, &raw[..len], i.ip, state, false),
                    Err(Error::NeedMore(_))
                ));
                assert_eq!(
                    decode(p, &raw[..len], i.ip, state, true),
                    Err(Error::Truncated)
                );
            }
            #[cfg(feature = "asm")]
            {
                let j = thumb_imm::assemble(p, i.ip, state, op, i.operands()).unwrap();
                assert_eq!((i.modifiers, i.effects), (j.modifiers, j.effects));
                assert_eq!(encode(&j, i.ip + 2, &mut [0; 4]), Err(Error::Context));
                let mut out = [0; 4];
                encode(&j, i.ip, &mut out).unwrap();
                assert_eq!(out, raw);
            }
        }
    }
}
#[test]
fn invalid_encodings_and_profile_specific_sp() {
    for w in [
        0xf010_0f01,
        0xf14d_0101,
        0xf041_0d80,
        0xf20f_0d00,
        0xf240_0d00,
    ] {
        let raw = bytes(w, false);
        assert!(read(THUMB, &raw).is_ok());
        let m = read(THUMB.with_options(M_PROFILE), &raw);
        assert_eq!(m.is_ok(), w == 0xf010_0f01);
    }
    for w in [
        0xf10d_0d01,
        0xf1ad_0d01,
        0xf11d_0f01,
        0xf2ad_0d01,
        0xf64d_0101,
    ] {
        let raw = bytes(w, false);
        assert!(read(THUMB.with_options(M_PROFILE), &raw).is_ok(), "{w:x}");
    }
    for w in [
        0xf00f_0001,
        0xf10f_0101,
        0xf14f_0101,
        0xf04f_0f01,
        0xf150_0f01,
        0xf000_0f00,
        0xf10f_0f00,
        0xf2af_0f12,
        0xf240_0f01,
    ] {
        assert_eq!(read(THUMB, &bytes(w, false)), Err(Error::Invalid), "{w:x}");
    }
}

#[cfg(feature = "asm")]
#[test]
fn address_sign_alignment_wrap_and_ignored_bits() {
    for big in [false, true] {
        let p = THUMB.with_options(if big { BIG_ENDIAN } else { 0 });
        for sub in [false, true] {
            for off in 0..=4095u32 {
                let word = if sub { 0xf2af_0100 } else { 0xf20f_0100 } | spread(off);
                let raw = bytes(word, big);
                let (i, _) = decode(p, &raw, 0xffff_fffe, State::default(), true).unwrap();
                assert_eq!(Op::of(&i), Some(Adr));
                assert_eq!(
                    i.operands(),
                    [
                        Reg(1),
                        Target((if sub { off.wrapping_neg() } else { off }).into())
                    ]
                );
                let mut out = [0; 4];
                encode(&i, i.ip, &mut out).unwrap();
                assert_eq!(raw, out);
                let j = thumb_imm::assemble(p, i.ip, State::default(), Adr, i.operands()).unwrap();
                encode(&j, j.ip, &mut out).unwrap();
                assert_eq!(
                    out,
                    if off == 0 {
                        bytes(0xf20f_0100, big)
                    } else {
                        raw
                    }
                );
            }
        }
    }
    let raw = bytes(0xf20f_0040, false);
    let i = read(THUMB, &raw).unwrap();
    let mut out = [0xcc; 4];
    assert_eq!(encode(&i, 0x5000, &mut out), Err(Error::Range));
    assert_eq!(out, [0xcc; 4]);
    encode(&i, 0x1042, &mut out).unwrap();
    assert_eq!(out, bytes(0xf20f_0000, false));
    encode(&i, 0x1044, &mut out).unwrap();
    assert_eq!(out, bytes(0xf2af_0004, false));
}

#[cfg(feature = "asm")]
#[test]
fn builder_and_edits_reject_wrong_immediates_and_roles() {
    let make = |op, args: &[varcha_core::Operand<'_>]| {
        thumb_imm::assemble(THUMB, 0, State::default(), op, args)
    };
    for (op, args, err) in [
        (Mov, &[Reg(0), Imm(0x101)][..], Error::Range),
        (Movw, &[Reg(0), Imm(65536)], Error::Range),
        (Addw, &[Reg(0), Reg(1), Imm(4096)], Error::Range),
        (Add, &[Reg(0), Reg(1), Imm(0x12345678)], Error::Range),
        (Add, &[Reg(0), Reg(15), Imm(3)], Error::Operand),
        (Adr, &[Reg(0), Target(4100)], Error::Range),
        (Adr, &[Reg(0), Imm(1)], Error::Operand),
        (Mov, &[Reg(0), Imm(3), Imm(4)], Error::Operand),
    ] {
        assert_eq!(make(op, args), Err(err));
    }
    let mut i = make(Adcs, &[Reg(0), Reg(2), Imm(3)]).unwrap();
    i.operands[2] = Imm(0x12345678);
    let mut out = [0xcc; 4];
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Range));
    assert_eq!(out, [0xcc; 4]);
}

#[cfg(feature = "format")]
#[test]
fn rsbs_zero_stays_wide_with_low_registers() {
    use varcha_core::printing::{Options, Printer};
    for (a, expected) in [(0, "rsbs.w r1, r2, #0"), (0x18, "rsbsne.w r1, r2, #0")] {
        let raw = [0xd2, 0xf1, 0, 1];
        let (i, _) = decode(THUMB, &raw, 0x1002, State { a, b: 0 }, true).unwrap();
        let mut text = String::new();
        render(
            &i,
            &mut Printer::new(&mut text, Options::default(), None, None),
        )
        .unwrap();
        assert_eq!(text, expected);
    }
}

/// LLVM MC checks constants and spelling independently. Start from payload
/// bits, so the inverse operation never picks the expected machine bytes.
#[cfg(all(feature = "format", feature = "asm"))]
#[test]
#[ignore = "uses llvm-mc for Thumb modified constants, ADDW, SUBW, MOVW, MOVT and ADR"]
fn llvm_immediate_assembly() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    use varcha_core::printing::{Options, Printer};
    let mut source = String::new();
    let mut want = Vec::new();
    for (op, _) in FORMS {
        let regs = match op {
            Teq | Tst | Cmn | Cmp => 0x90000,
            Mov | Movs | Mvn | Mvns | Movw | Movt | Adr => 0x800,
            Rsbs => 0x20100, // Low registers allow a narrow NEG alias for #0.
            _ => 0x90800,
        };
        let count = match op {
            Movw | Movt => 65536,
            Adr => 8192,
            _ => 4096,
        };
        for n in 0..count {
            let v = n & 4095;
            if op == Adr && n == 4096 || op.code() < 0xf200_0000 && matches!(v, 256 | 512 | 768) {
                continue;
            }
            let extra = match op {
                Movw | Movt => (n >> 12) << 16,
                Adr if n >= 4096 => 0x00a0_0000,
                _ => 0,
            };
            let word = op.code() | extra | regs | spread(v);
            let raw = bytes(word, false);
            let i = read(THUMB, &raw).unwrap();
            assert_eq!(Op::of(&i), Some(op));
            let j = thumb_imm::assemble(THUMB, i.ip, State::default(), op, i.operands()).unwrap();
            let mut out = [0; 4];
            encode(&j, i.ip, &mut out).unwrap();
            assert_eq!(out, raw);
            if op == Adr {
                // LLVM consumes the signed offset here. The toolkit exposes
                // the absolute target even if the instruction is moved.
                let Target(target) = i.operands[1] else {
                    unreachable!()
                };
                source.push_str(&format!("adr.w r8, #{}", target as i64 - 0x1004));
            } else {
                render(
                    &i,
                    &mut Printer::new(&mut source, Options::default(), None, None),
                )
                .unwrap();
            }
            source.push('\n');
            want.push(raw);
        }
    }
    assert_eq!(want.len(), 262059);
    let mut child = Command::new("llvm-mc")
        .args(["--triple=thumbv8.9a", "--show-encoding"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let thread = std::thread::spawn(move || {
        stdin.write_all(source.as_bytes()).unwrap();
        source
    });
    let output = child.wait_with_output().unwrap();
    let source = thread.join().unwrap();
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(750)])
    );
    let listing = String::from_utf8(output.stdout).unwrap();
    let mut encodings = listing
        .lines()
        .filter_map(|line| line.split_once("encoding: ["))
        .map(|(_, tail)| tail.split_once(']').unwrap().0);
    for (raw, line) in want.iter().zip(source.lines()) {
        let expected = raw.map(|b| format!("0x{b:02x}")).join(",");
        assert_eq!(encodings.next(), Some(expected.as_str()), "{line}");
    }
    assert_eq!(encodings.next(), None);
}
