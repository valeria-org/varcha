//! Manual-derived selectors and list bounds from Arm DDI0553B.v.
#![cfg(all(feature = "asm", feature = "format"))]
use std::collections::BTreeSet;
use varcha_arm::{
    mstate::{Address, Op, Register::*, SECURITY},
    *,
};
use varcha_core::{
    Error, Memory,
    Operand::{Imm, Index, Mem, Reg},
    Profile, State, Syntax,
};
const INT: Profile = THUMB.with_options(M_PROFILE | MVE);
const FULL: Profile = INT.with_extensions_hi(SECURITY);
const BASE: Profile = THUMB.with_options(M_PROFILE);
fn bytes(w: u32, big: bool) -> [u8; 4] {
    if big {
        w.to_be_bytes()
    } else {
        w.rotate_left(16).to_le_bytes()
    }
}

fn words() -> Vec<u32> {
    let mut list = Vec::new();
    for read in 0..=1 {
        for sel in [1, 2, 12, 13, 14, 15] {
            for t in 0..16 {
                if t != 13 && (t != 15 || read == 1 && sel == 1) {
                    list.push(0xeee0_0a10 | read << 20 | sel << 16 | t << 12);
                }
            }
            // P:W is 10, 11 or 01. Split the four-bit selector
            // between bit 22 of the word and bits 15:13.
            for op in [0x100, 0x120, 0x020, 0x180, 0x1a0, 0x0a0] {
                for n in 0..15 {
                    for magnitude in 0..128 {
                        list.push(
                            0xec00_0f80
                                | op << 16
                                | read << 20
                                | n << 16
                                | (sel / 8) << 22
                                | (sel % 8) << 13
                                | magnitude,
                        );
                    }
                }
            }
        }
        for n in 0..15 {
            for variant in [0x0a00, 0x0a80] {
                list.push(0xec20_0000 | n << 16 | read << 20 | variant);
            }
        }
    }
    for start in 0..32 {
        for len in 0..=32 - start {
            list.push(0xec9f_0b00 | (start / 16) << 22 | (start % 16) << 12 | (len * 2));
        }
        for end in (start..=32).chain((34..=64).step_by(2)) {
            list.push(0xec9f_0a00 | (start % 2) << 22 | (start / 2) << 12 | (end - start));
        }
    }
    list.sort_unstable();
    assert!(list.windows(2).all(|p| p[0] != p[1]));
    assert_eq!(list.len(), 140_101);
    list
}

#[test]
fn assignments() {
    let mut ids = BTreeSet::new();
    let state = State::default();
    for w in words() {
        for big in [false, true] {
            let p = if big {
                FULL.with_options(FULL.options | BIG_ENDIAN)
            } else {
                FULL
            };
            let raw = bytes(w, big);
            let (i, next) =
                decode(p, &raw, 0, state, true).unwrap_or_else(|e| panic!("{w:08x} {e:?}"));
            let op = Op::of(&i).unwrap_or_else(|| panic!("{w:08x} {i:?}"));
            assert!(i.available, "{w:08x}");
            assert_eq!(next, state);
            let x = mstate::info(&i).unwrap();
            assert!(!x.constrained && !x.inactive_nop);
            if w & 0x0f80 == 0x0f80 {
                let base = w >> 16 & 15;
                let displacement = i64::from(w & 127) * if w & 0x800000 != 0 { 4 } else { -4 };
                let sel = (w >> 22 & 1) * 8 + (w >> 13 & 7);
                let m = Memory {
                    base: base as u16,
                    displacement,
                    width: 32,
                    ..Default::default()
                };
                assert_eq!(i.operands(), [Index(sel), Mem(m)]);
                let read = w & 0x100000 != 0;
                let wb = w & 0x200000 != 0;
                assert_eq!(
                    (x.memory_read, x.memory_written, x.memory_bytes),
                    (read, !read, 4)
                );
                assert_eq!(
                    (x.gpr_read, x.gpr_written),
                    (1 << base, if wb { 1 << base } else { 0 })
                );
                assert_eq!(i.modifiers & WRITEBACK != 0, wb);
                assert_eq!(i.modifiers & POST_INDEX != 0, w & 0x01000000 == 0);
                assert_eq!(x.register.unwrap() as u32, sel);
                assert_eq!(x.privileged, sel == 12);
                assert_eq!(x.secure_only, sel >= 14);
            }
            let mut out = [0; 4];
            assert_eq!(encode(&i, 0x100, &mut out), Ok(4));
            assert_eq!(out, raw);
            let (typed, next) = op.assemble(p, 0, state, i.operands()).unwrap();
            assert_eq!(next, state);
            assert!(typed.bytes.is_empty());
            assert_eq!(typed.effects, i.effects);
            assert_eq!(mstate::info(&typed), Some(x));
            out.fill(0);
            assert_eq!(encode(&typed, 0, &mut out), Ok(4));
            assert_eq!(out, raw);
            if ids.insert(op.code()) {
                let (it, after) = decode(p, &raw, 0, State { a: 8, b: 0 }, true).unwrap();
                assert_eq!(after, state);
                assert_eq!(condition(&it), Some(0));
                assert_ne!(it.effects.read & Z, 0);
                assert_eq!(check_move(&it), Err(Error::Context));
                let (built, next) = op
                    .assemble(p, 0, State { a: 8, b: 0 }, it.operands())
                    .unwrap();
                assert_eq!((built.effects, next), (it.effects, after));
                assert_eq!(
                    decode(p, &raw, 0, State { a: 0, b: 8 }, true),
                    Err(Error::Context)
                );
            }
        }
    }
    assert_eq!(ids.len(), 90);
    for f in mstate::forms() {
        assert!(ids.remove(&f.code()));
        assert_eq!(Op::from_code(f.code()), Some(f));
        let example = f.example().unwrap();
        assert_eq!(
            f.assemble(example.profile, 0, state, example.operands())
                .unwrap()
                .0,
            example
        );
    }
    assert!(ids.is_empty());
}

#[test]
fn feature_matrix() {
    let state = State::default();
    let scalar = BASE.with_options(M_PROFILE | M_FP);
    let secure = BASE.with_extensions_hi(SECURITY);
    let v81 = secure.with_extensions_hi(SECURITY | mve::MAIN);
    let scalar81 = scalar.with_extensions_hi(mve::MAIN);
    for (w, profiles) in [
        (0xeef1_0a10, &[scalar, scalar81, INT, FULL][..]),
        (0xeee2_0a10, &[scalar81, INT, FULL]),
        (0xed90_2f81, &[scalar81, INT, FULL]),
        (0xeefc_0a10, &[INT, FULL]),
        (0xedc0_af80, &[INT, FULL]),
        (0xeeee_0a10, &[v81, FULL]),
        (0xeeef_0a10, &[FULL]),
        (0xec20_0a00, &[secure, v81, FULL]),
        (0xec30_0a80, &[v81, FULL]),
        (0xec9f_0b04, &[v81, FULL]),
    ] {
        let b = bytes(w, false);
        for p in [BASE, scalar, secure, v81, scalar81, INT, FULL] {
            let (i, _) = decode(p, &b, 0, state, true).unwrap();
            let x = mstate::info(&i).unwrap();
            let op = Op::of(&i).unwrap();
            let ok = profiles.contains(&p);
            assert_eq!(i.available, ok, "{p:?} {w:08x}");
            assert_eq!(x.inactive_nop, ok && p.options & (MVE | M_FP) == 0);
            if x.inactive_nop {
                assert_eq!(i.effects, Default::default());
                assert_eq!(simd::effects(&i), Some(Default::default()));
            }
            if !ok {
                assert_eq!(encode(&i, 0, &mut [0; 4]), Err(Error::Profile));
                assert_eq!(op.assemble(p, 0, state, i.operands()), Err(Error::Profile));
            }
        }
        assert!(decode(INT, &b[..3], 0, state, true).is_err());
    }
    assert!(check_profile(THUMB.with_extensions_hi(SECURITY)).is_err());
    assert!(check_profile(A64.with_extensions_hi(SECURITY)).is_err());
    let b = bytes(0xeef1_fa10, false);
    let i = decode(FULL, &b, 0, state, true).unwrap().0;
    assert_eq!(vfp::Op::of(&i), Some(vfp::System::Fpscr.op(true).unwrap()));
    assert_eq!((i.effects.read, i.effects.written), (vfp::FPSCR_NZCV, NZCV));
    assert_eq!(mstate::info(&i).unwrap().fpscr_read, 0xf000_0000);
    assert!(mstate::info(&decode(THUMB, &b, 0, state, true).unwrap().0).is_none());
}

fn mc(input: String, disassemble: bool, big: bool) -> String {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let mut child = Command::new("llvm-mc")
        .args([
            if big {
                "-triple=thumbebv8.1m.main"
            } else {
                "-triple=thumbv8.1m.main"
            },
            "-mattr=+8msecext,+mve",
            if disassemble {
                "-disassemble"
            } else {
                "-show-encoding"
            },
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let sender = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child.wait_with_output().unwrap();
    sender.join().unwrap().unwrap();
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(900)])
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
#[ignore = "uses llvm-mc to verify M-profile context operations"]
fn llvm_mstate() {
    use std::fmt::Write;
    let all = words();
    let mut listing = String::new();
    let mut data = String::new();
    for &w in &all {
        let b = bytes(w, false);
        let i = decode(FULL, &b, 0, State::default(), true).unwrap().0;
        format(&i, Syntax::Default, &mut listing).unwrap();
        listing.push('\n');
        for byte in b {
            write!(&mut data, "0x{byte:02x} ").unwrap();
        }
        data.push('\n');
    }
    let reference = mc(data, true, false);
    let mut rows = reference
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('.'));
    let normalize = |s: &str| {
        s.split_ascii_whitespace()
            .collect::<String>()
            .to_ascii_lowercase()
    };
    for (text, w) in listing.lines().zip(&all) {
        assert_eq!(normalize(text), normalize(rows.next().unwrap()), "{w:08x}");
    }
    assert!(rows.next().is_none());
    // LLVM 21 prints post-index #-0 but cannot parse it back. The
    // architecture retains the sign bit. Only normalize for this call.
    let assembly = listing.replace("], #-0\n", "], #0\n");
    for big in [false, true] {
        let text = mc(assembly.clone(), false, big);
        let mut rows = text
            .lines()
            .filter_map(|s| s.split_once("encoding: [").map(|(_, x)| x));
        let mut post = 0;
        let mut empty = 0;
        for &w in &all {
            let row = rows.next().unwrap().split(']').next().unwrap();
            let mut fields = row
                .split(',')
                .map(|x| u8::from_str_radix(x.trim().trim_start_matches("0x"), 16).unwrap());
            let actual: [u8; 4] = std::array::from_fn(|_| fields.next().unwrap());
            assert!(fields.next().is_none());
            let expected = if w & 0xffa0_1fff == 0xec20_0f80 {
                post += 1;
                w | 0x800000
            } else if w & 0xffbf_0eff == 0xec9f_0a00 && w != 0xec9f_0a00 {
                // All 64 empty lists print the same {vpr}.
                empty += 1;
                0xec9f_0a00
            } else {
                w
            };
            assert_eq!(actual, bytes(expected, big), "{w:08x}");
        }
        assert!(rows.next().is_none());
        assert_eq!((post, empty), (180, 63));
    }
}

#[test]
fn selectors_and_context_masks() {
    let state = State::default();
    let make =
        |op: Op, args: &[varcha_core::Operand<'_>]| op.assemble(FULL, 0, state, args).unwrap().0;
    let status = make(FpscrNzcvqc.transfer(false), &[Index(2), Reg(8)]);
    let x = mstate::info(&status).unwrap();
    assert_eq!((x.fpscr_written, x.gpr_read), (0xf800_0000, 1 << 8));
    assert_eq!(status.effects.written, vfp::FPSCR_NZCV | neon::FPSCR_QC);
    let status = make(P0.transfer(true), &[Reg(14), Index(13)]);
    let x = mstate::info(&status).unwrap();
    assert_eq!(
        (x.vpr_read, x.gpr_written, x.privileged),
        (65535, 1 << 14, false)
    );
    let status = make(Vpr.transfer(false), &[Vpr.operand(), Reg(2)]);
    let x = mstate::info(&status).unwrap();
    assert_eq!(
        (x.vpr_written, x.gpr_read, x.privileged),
        (u32::MAX, 4, true)
    );
    let mem = Mem(Memory {
        base: 13,
        displacement: -508,
        width: 32,
        ..Default::default()
    });
    let save = make(FpcxtS.memory(false, Address::Pre, true), &[Index(15), mem]);
    let x = mstate::info(&save).unwrap();
    assert!(x.sfpa_read && x.sfpa_written && x.fpdscr_ns_read);
    assert_eq!((x.fpscr_read, x.fpscr_written), (0x0fff_ffff, u32::MAX));
    let regs = simd::effects(&save).unwrap();
    assert_eq!((regs.gpr_read, regs.gpr_written), (1 << 13, 1 << 13));
    let restore = make(FpcxtNs.memory(true, Address::Post, true), &[Index(14), mem]);
    let x = mstate::info(&restore).unwrap();
    assert!(!x.sfpa_read && x.sfpa_written && !x.fpdscr_ns_read);
    assert_eq!((x.fpscr_read, x.fpscr_written), (0, u32::MAX));
    let cleared = make(Op::CLEAR_S, &[Reg(287), Imm(7), Index(12)]);
    let x = mstate::info(&cleared).unwrap();
    assert_eq!((x.s_written, x.vpr_written), (1 << 31, u32::MAX));
    let regs = simd::effects(&cleared).unwrap();
    assert_eq!((regs.vector_read, regs.vector_written), (1 << 15, 1 << 15));
    let mut text = String::new();
    format(&cleared, Syntax::Default, &mut text).unwrap();
    assert_eq!(text, "vscclrm {s31, d16, d17, d18, vpr}");
    let upper = make(Op::CLEAR_D, &[Reg(304), Imm(16), Index(12)]);
    assert_eq!(mstate::info(&upper).unwrap().s_written, 0);
    for (count, span) in [(16, 136), (32, 264)] {
        let frame = Mem(Memory {
            base: 7,
            ..Default::default()
        });
        for load in [false, true] {
            let i = make(Op::lazy(load, count == 32), &[frame, Reg(288), Imm(count)]);
            let x = mstate::info(&i).unwrap();
            assert!(x.secure_only && x.context_dependent);
            assert_eq!(
                (x.memory_read, x.memory_written, x.memory_bytes),
                (load, !load, span)
            );
            assert_eq!(x.s_written, u32::MAX);
            assert_eq!(x.s_read, if load { 0 } else { u32::MAX });
            assert_eq!((x.gpr_read, x.gpr_written), (128, 0));
        }
    }
}

#[test]
fn constraints_and_boundaries() {
    let state = State::default();
    let mut bad = 0;
    for w in words() {
        let w = if w >> 24 == 0xee {
            continue;
        } else if w & 0x0f80 == 0x0f80 || w & 0xffe0_0000 == 0xec20_0000 {
            if w & 0x000f_0000 != 0 {
                continue;
            }
            w | 0xf0000
        } else {
            continue;
        };
        let raw = bytes(w, false);
        let i = decode(FULL, &raw, 0, state, true).unwrap().0;
        assert!(!i.available && mstate::info(&i).unwrap().constrained);
        assert_eq!(encode(&i, 0, &mut [0; 4]), Err(Error::Operand));
        bad += 1;
    }
    assert_eq!(bad, 9220);
    let mut bad = 0;
    for reg in mstate::Register::ALL {
        for load in [false, true] {
            for t in [13, 15] {
                if t == 15 && load && reg == Fpscr {
                    continue;
                }
                let raw = bytes(reg.transfer(load).code() | t << 12, false);
                let i = decode(FULL, &raw, 0, state, true).unwrap().0;
                assert!(!i.available && mstate::info(&i).unwrap().constrained);
                assert_eq!(encode(&i, 0, &mut [0; 4]), Err(Error::Operand));
                assert_eq!(
                    reg.transfer(load).assemble(FULL, 0, state, i.operands()),
                    Err(Error::Operand)
                );
                bad += 1;
            }
        }
    }
    assert_eq!(bad, 23);
    let fpscr = vfp::System::Fpscr.op(true).unwrap();
    assert_eq!(
        vfp::assemble_thumb(FULL, 0, state, fpscr, &[Reg(13), Index(1)]),
        Err(Error::Operand)
    );
    for r in [0, 3, 4, 5, 6, 7, 8, 9, 10, 11] {
        assert!(mstate::Register::from_selector(r).is_none());
        assert!(Op::from_code(0xeef0_0a10 | u32::from(r) << 16).is_none());
    }
    let mut bad = 0;
    for first in 0..32 {
        for count in 0..256 {
            let w = 0xec9f_0a00 | (first & 1) << 22 | (first >> 1) << 12 | count;
            if first + count > 64 || first + count > 32 && (first + count) % 2 != 0 {
                assert_eq!(
                    decode(FULL, &bytes(w, false), 0, state, true),
                    Err(Error::Invalid)
                );
                bad += 1;
            }
            if count < 128 && first + count > 32 {
                let w = 0xec9f_0b00 | (first >> 4) << 22 | (first & 15) << 12 | count << 1;
                assert_eq!(
                    decode(FULL, &bytes(w, false), 0, state, true),
                    Err(Error::Invalid)
                );
                bad += 1;
            }
        }
    }
    assert_eq!(bad, 10656);
    for op in [Op::CLEAR_S, Op::CLEAR_D] {
        let mut i = op.example().unwrap();
        i.operands[1] = Imm(u64::MAX);
        assert!(mstate::info(&i).is_none());
        assert!(encode(&i, 0, &mut [0; 4]).is_err());
    }
    let op = P0.memory(true, Address::Offset, true);
    let mut i = op.example().unwrap();
    for (n, width) in [(-512, 32), (-1, 32), (4, 32), (-4, 16), (i64::MIN, 32)] {
        i.operands[1] = Mem(Memory {
            base: 9,
            width,
            displacement: n,
            ..Default::default()
        });
        let mut out = [0xca; 4];
        assert!(encode(&i, 0, &mut out).is_err());
        assert!(op.assemble(FULL, 0, state, i.operands()).is_err());
        assert_eq!(out, [0xca; 4]);
    }
}

#[test]
fn complete_it_group() {
    let data = [0x08, 0xbf, 0xd0, 0xed, 0x80, 0x8f];
    let (it, state) = decode(FULL, &data, 0, State::default(), true).unwrap();
    let (slot, after) = decode(FULL, &data[2..], 2, state, true).unwrap();
    assert_eq!(after, State::default());
    let mut out = [0; 6];
    assert_eq!(encode_group(&[it, slot], 0x40, &mut out), Ok(6));
    assert_eq!(out, data);
    let mut text = String::new();
    format(&slot, Syntax::Default, &mut text).unwrap();
    assert_eq!(text, "vldreq vpr, [r0]");
}
