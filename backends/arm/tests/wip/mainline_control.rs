//! Independent register and mask coverage for Thumb Mainline control forms.
use varcha_arm::{control32::Op, *};
use varcha_core::{
    Error, Flow,
    Operand::{Imm, Reg},
    Profile, State,
};

const BASE: Profile = THUMB.with_options(M_PROFILE);
const FULL: Profile = THUMB
    .with_options(M_PROFILE | DSP)
    .with_extensions_1(mve::MAIN | status::SECURITY | status::PACBTI);
fn bytes(w: u32, big: bool) -> Vec<u8> {
    if w < 65536 {
        if big {
            (w as u16).to_be_bytes().to_vec()
        } else {
            (w as u16).to_le_bytes().to_vec()
        }
    } else if big {
        w.to_be_bytes().to_vec()
    } else {
        w.rotate_left(16).to_le_bytes().to_vec()
    }
}

#[test]
fn profiles_and_it() {
    let last = State { a: 8, b: 0 };
    let earlier = State { a: 12, b: 0 };
    let words = [
        (0xf3af_802d, "aut", 7, 0),
        (0xf3af_801d, "pac", 6, 1),
        (0xf3af_800d, "pacbti", 6, 1),
        (0xf3af_800f, "bti", 0, 0),
    ];
    for (w, name, reads, writes) in words {
        let data = bytes(w, false);
        for p in [BASE, FULL] {
            let i = decode(p, &data, 0, State::default(), true).unwrap().0;
            assert_eq!(i.mnemonic, name);
            let f = Op::of(&i).unwrap();
            assert!(i.available && f.available(p));
            assert_eq!(f.no_effect(p), p == BASE);
            assert_eq!(
                (i.effects.reads, i.effects.writes),
                if p == BASE { (0, 0) } else { (reads, writes) }
            );
            assert_eq!(decode(p, &data, 0, last, true), Err(Error::Context));
        }
        let a = decode(THUMB, &data, 0, State::default(), true).unwrap().0;
        assert_eq!(a.mnemonic, "hint.w");
    }
    for w in [
        0x4774,
        0x4784,
        0xfb51_2f13,
        0xfb61_f203,
        0xe89f_c001,
        0xe842_f1c0,
    ] {
        let data = bytes(w, false);
        let i = decode(BASE, &data, 0, State::default(), true).unwrap().0;
        assert!(!i.available && !Op::of(&i).unwrap().available(BASE));
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut [0; 4]), Err(Error::Profile));
        let (j, after) = decode(FULL, &data, 0, last, true).unwrap();
        assert!(j.available);
        assert_eq!(after, State::default());
        if w == 0xe89f_c001 {
            assert_eq!(j.operands(), [Imm(0xc001)]);
            assert_eq!(j.effects.cleared, NZCV | media::Q | media::GE)
        }
        if j.flow != Flow::Next {
            assert_eq!(decode(FULL, &data, 0, earlier, true), Err(Error::Context));
        }
    }
    let b = bytes(0xe97f_e97f, false);
    let (sg, next) = decode(FULL, &b, 0, earlier, true).unwrap();
    assert_eq!(sg.mnemonic, "sg");
    assert_eq!(predicate_state(&sg), earlier);
    assert_eq!(condition(&sg), None);
    assert_eq!(sg.effects.read, 0);
    assert_ne!(next, State::default());
    let t = bytes(0xe84d_f200, false);
    let tt = decode(BASE, &t, 0, State::default(), true).unwrap().0;
    assert_eq!(tt.operands(), [Reg(2), Reg(13)]);
    assert!(tt.available);
    for w in [
        0x476c,
        0x47fc,
        0xfb5d_2f13,
        0xfb5f_df03,
        0xfb61_ff03,
        0xe89f_0000,
        0xe84f_f100,
        0xe841_fd00,
    ] {
        let data = bytes(w, false);
        let i = decode(FULL, &data, 0, State::default(), true).unwrap().0;
        assert!(!i.available, "{w:08x}");
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut [0; 4]), Err(Error::Operand));
    }
}

#[cfg(all(feature = "asm", feature = "format"))]
#[test]
#[ignore = "uses llvm-mc for all Mainline control register and list choices"]
fn llvm_mainline_control() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let mut cases = vec![
        0xe97f_e97f,
        0xf3af_802d,
        0xf3af_801d,
        0xf3af_800d,
        0xf3af_800f,
    ];
    for d in (0..15).filter(|&d| d != 13) {
        cases.extend([0x4704 | d << 3, 0x4784 | d << 3]);
        for n in 0..15 {
            for op in 0..4 {
                cases.push(0xe840_f000 | n << 16 | d << 8 | op << 6);
            }
            for m in 0..15 {
                cases.push(0xfb50_0f00 | n << 16 | d << 12 | m);
                if n != 13 {
                    cases.push(0xfb50_0f10 | n << 16 | d << 12 | m)
                }
                cases.push(0xfb60_f000 | n << 16 | d << 8 | m);
            }
        }
    }
    cases.extend(
        (1..=0xffff)
            .filter(|x| x & 0x2000 == 0)
            .map(|x| 0xe89f_0000 | x),
    );
    assert_eq!(cases.len(), 42880);
    // All wide hint selectors including the four PACBTI assignments above.
    cases.extend((0xf3af_8000..=0xf3af_80ff).filter(|x| !matches!(x & 255, 13 | 15 | 29 | 45)));
    cases.push(0xf3bf_8f2f);
    cases.extend(0xf3bf_8f40..=0xf3bf_8f6f);
    assert_eq!(cases.len(), 43181);
    for big in [false, true] {
        let p = FULL.with_options(FULL.options | if big { BIG_ENDIAN } else { 0 });
        let mut lines = String::new();
        let mut expected = Vec::new();
        for &w in &cases {
            let raw = bytes(w, big);
            let i = decode(p, &raw, 0, State::default(), true).unwrap().0;
            let f = Op::of(&i).unwrap_or_else(|| panic!("{w:08x} {i:?}"));
            assert!(i.available, "{w:08x}");
            let made =
                control32::assemble(p, 0, Condition32::Al, State::default(), f, i.operands())
                    .unwrap();
            assert_eq!(i.effects, made.effects);
            let mut out = [0; 4];
            let used = encode(&made, 0, &mut out).unwrap();
            assert_eq!(out[..used], raw);
            format(&made, Default::default(), &mut lines).unwrap();
            lines.push('\n');
            expected.push(raw);
        }
        let mut child = Command::new("llvm-mc")
            .args([
                "--show-encoding",
                "--triple",
                if big {
                    "thumbebv8.1m.main"
                } else {
                    "thumbv8.1m.main"
                },
                "--mattr=+dsp,+8msecext,+pacbti,+ras",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let send = std::thread::spawn(move || input.write_all(lines.as_bytes()));
        let result = child.wait_with_output().unwrap();
        send.join().unwrap().unwrap();
        assert!(
            result.status.success() && result.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&result.stderr[..result.stderr.len().min(900)])
        );
        let listing = String::from_utf8(result.stdout).unwrap();
        let mut rows = listing
            .lines()
            .filter_map(|line| line.split_once("encoding: ["));
        for (w, raw) in cases.iter().zip(expected) {
            let actual: Vec<_> = rows
                .next()
                .unwrap()
                .1
                .trim_end_matches(']')
                .split(',')
                .map(|x| u8::from_str_radix(x.trim().trim_start_matches("0x"), 16).unwrap())
                .collect();
            assert_eq!(actual, raw, "{w:08x}")
        }
        assert!(rows.next().is_none());
    }
}

#[test]
fn all_hint_selectors_and_barrier_options() {
    // DDI0553B.v C2.3.4.1 lists the reserved combinations explicitly.
    for p in [BASE, FULL] {
        let it = State { a: 8, b: 0 };
        for sel in 0..=255 {
            let raw = bytes(0xf3af_8000 | sel, false);
            let name = match sel {
                0 => "nop.w",
                1 => "yield.w",
                2 => "wfe.w",
                3 => "wfi.w",
                4 => "sev.w",
                13 => "pacbti",
                15 => "bti",
                16 => "esb",
                20 => "csdb",
                29 => "pac",
                45 => "aut",
                240..=255 => "dbg",
                _ => "hint.w",
            };
            let (i, _) = decode(p, &raw, 0, State::default(), true).unwrap();
            assert!(i.available);
            assert_eq!(i.mnemonic, name);
            let op = Op::of(&i).unwrap();
            let idle = name == "hint.w" || p == BASE && matches!(sel, 13 | 15 | 16 | 29 | 45);
            assert_eq!(op.no_effect(p), idle);
            if name == "hint.w" {
                assert_eq!(i.operands(), [Imm(sel.into())]);
            }
            if matches!(sel, 13 | 15 | 20 | 29 | 45) {
                assert_eq!(decode(p, &raw, 0, it, true), Err(Error::Context));
            } else {
                let (predicated, after) = decode(p, &raw, 0, it, true).unwrap();
                assert_eq!(condition(&predicated), Some(0));
                assert_eq!(after, State::default());
                assert_eq!(predicated.effects.read & ZF, ZF);
            }
        }
        for sel in 0x40..=0x6f {
            let raw = bytes(0xf3bf_8f00 | sel, false);
            let (i, _) = decode(p, &raw, 0, State::default(), true).unwrap();
            assert_eq!(i.operands(), [Imm((sel & 15).into())]);
            let it_result = decode(p, &raw, 0, it, true);
            if matches!(sel, 0x40 | 0x44) {
                assert_eq!(it_result, Err(Error::Context));
            } else {
                assert_eq!(condition(&it_result.unwrap().0), Some(0));
            }
        }
    }
}
